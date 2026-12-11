//! Repository trait and SQLite persistence adapter for MaaS releases.

use super::domain::{
    manifest_to_value, parse_manifest, parse_tenant_overrides, tenant_overrides_to_value,
    ReleaseAction, ReleaseCommitPlan, ReleaseManifest, ReleaseRecord, ReplicaPublication,
    TenantReleaseOverrides,
};
use crate::control_plane::{audit, json::canonical_string, Error, Result};
use crate::domain::ReleaseRevision;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::collections::BTreeMap;

const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS maas_releases (
    revision INTEGER PRIMARY KEY, targets TEXT NOT NULL, change TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS maas_release_tenants (
    revision INTEGER PRIMARY KEY, targets TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS maas_release_publications (
    replica TEXT PRIMARY KEY, release_revision INTEGER NOT NULL,
    node_revision INTEGER NOT NULL, snapshot_digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS maas_release_requests (
    request_key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, revision INTEGER NOT NULL
);
"#;

pub trait ReleaseRepository {
    fn init_schema(&self) -> Result<()>;
    fn load_revision(
        &self,
        wanted: Option<ReleaseRevision>,
        bootstrap: &ReleaseManifest,
    ) -> Result<ReleaseRecord>;
    fn find_idempotency_receipt(
        &self,
        request_key: &str,
    ) -> Result<Option<(String, ReleaseRevision)>>;
    fn save_commit(
        &self,
        plan: &ReleaseCommitPlan,
        idempotency: Option<(&str, &str)>,
    ) -> Result<()>;
    fn load_publications(&self) -> Result<BTreeMap<String, ReplicaPublication>>;
    fn record_publication(&self, replica: &str, publication: &ReplicaPublication) -> Result<()>;
}

pub struct SqliteReleaseRepository<'a>(pub &'a Connection);

impl ReleaseRepository for SqliteReleaseRepository<'_> {
    fn init_schema(&self) -> Result<()> {
        self.0.execute_batch(DDL)?;
        Ok(())
    }

    fn load_revision(
        &self,
        wanted: Option<ReleaseRevision>,
        bootstrap: &ReleaseManifest,
    ) -> Result<ReleaseRecord> {
        let row = if let Some(wanted) = wanted {
            self.0
                .query_row(
                    "SELECT r.revision, r.targets, t.targets, r.change FROM maas_releases r
                     LEFT JOIN maas_release_tenants t ON t.revision = r.revision WHERE r.revision = ?1",
                    [wanted.value()],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()?
        } else {
            self.0
                .query_row(
                    "SELECT r.revision, r.targets, t.targets, r.change FROM maas_releases r
                     LEFT JOIN maas_release_tenants t ON t.revision = r.revision ORDER BY r.revision DESC LIMIT 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()?
        };

        let Some((number, targets, tenants, change)) = row else {
            if let Some(wanted) = wanted {
                let any = self
                    .0
                    .query_row("SELECT 1 FROM maas_releases LIMIT 1", [], |row| {
                        row.get::<_, i64>(0)
                    })
                    .optional()?;
                if wanted != ReleaseRevision::ZERO || any.is_some() {
                    return Err(Error::conflict("MaaS release revision is unavailable"));
                }
            }
            return Ok(ReleaseRecord {
                revision: ReleaseRevision::ZERO,
                targets: bootstrap.clone(),
                tenant_targets: TenantReleaseOverrides::new(),
                change: ReleaseAction::Bootstrap,
            });
        };

        let targets_value: Value = serde_json::from_str(&targets)?;
        let tenants_value: Value = serde_json::from_str(&tenants.unwrap_or_else(|| "{}".into()))?;
        let change_value: Value = serde_json::from_str(&change)?;
        Ok(ReleaseRecord {
            revision: ReleaseRevision::new(number)?,
            targets: parse_manifest(&targets_value)?,
            tenant_targets: parse_tenant_overrides(&tenants_value)?,
            change: ReleaseAction::from_json_value(&change_value)?,
        })
    }

    fn find_idempotency_receipt(
        &self,
        request_key: &str,
    ) -> Result<Option<(String, ReleaseRevision)>> {
        let receipt = self
            .0
            .query_row(
                "SELECT fingerprint, revision FROM maas_release_requests WHERE request_key = ?1",
                [request_key],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        receipt
            .map(|(fingerprint, rev)| Ok((fingerprint, ReleaseRevision::new(rev)?)))
            .transpose()
    }

    fn save_commit(
        &self,
        plan: &ReleaseCommitPlan,
        idempotency: Option<(&str, &str)>,
    ) -> Result<()> {
        if let Some(bootstrap_manifest) = &plan.bootstrap_seed {
            let bootstrap_json = manifest_to_value(bootstrap_manifest);
            self.0.execute(
                "INSERT INTO maas_releases VALUES (0, ?1, ?2)",
                params![
                    canonical_string(&bootstrap_json),
                    canonical_string(&ReleaseAction::Bootstrap.to_json_value()),
                ],
            )?;
        }

        if let Some(event) = &plan.tenant_event {
            audit::append_event(self.0, event)?;
        }

        let record = &plan.next_record;
        let targets_json = manifest_to_value(&record.targets);
        let change_json = record.change.to_json_value();
        self.0.execute(
            "INSERT INTO maas_releases VALUES (?1, ?2, ?3)",
            params![
                record.revision.value(),
                canonical_string(&targets_json),
                canonical_string(&change_json),
            ],
        )?;
        if !record.tenant_targets.is_empty() {
            let scoped_json = tenant_overrides_to_value(&record.tenant_targets);
            self.0.execute(
                "INSERT INTO maas_release_tenants VALUES (?1, ?2)",
                params![record.revision.value(), canonical_string(&scoped_json)],
            )?;
        }
        self.0.execute(
            "INSERT INTO audit (action, subject, at) VALUES (?1, ?2, ?3)",
            params![
                plan.global_audit_action,
                record.revision.value().to_string(),
                plan.global_audit_at,
            ],
        )?;
        if let Some((request_key, fingerprint)) = idempotency {
            self.0.execute(
                "INSERT INTO maas_release_requests VALUES (?1, ?2, ?3)",
                params![request_key, fingerprint, record.revision.value()],
            )?;
        }
        Ok(())
    }

    fn load_publications(&self) -> Result<BTreeMap<String, ReplicaPublication>> {
        let mut statement = self.0.prepare(
            "SELECT replica, release_revision, node_revision, snapshot_digest FROM maas_release_publications",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut publications = BTreeMap::new();
        for row in rows {
            let (replica, release_revision, node_revision, snapshot_digest) = row?;
            publications.insert(
                replica,
                ReplicaPublication {
                    release_revision,
                    node_revision,
                    snapshot_digest,
                },
            );
        }
        Ok(publications)
    }

    fn record_publication(&self, replica: &str, publication: &ReplicaPublication) -> Result<()> {
        self.0.execute(
            "INSERT INTO maas_release_publications VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (replica) DO UPDATE SET release_revision = excluded.release_revision,
             node_revision = excluded.node_revision, snapshot_digest = excluded.snapshot_digest
             WHERE excluded.release_revision >= maas_release_publications.release_revision",
            params![
                replica,
                publication.release_revision,
                publication.node_revision,
                publication.snapshot_digest,
            ],
        )?;
        Ok(())
    }
}

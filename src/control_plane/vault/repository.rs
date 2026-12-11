//! Repository trait and SQLite persistence adapter for Vault provider state.

use super::domain::{
    ActiveVaultBinding, RedeemCommand, VaultChange, VaultMutation, VaultProviderAggregate,
    VaultVersion, VaultVersionState,
};
use crate::control_plane::{
    util::{isoformat, parse_time},
    Error, Result,
};
use crate::domain::{Identifier, SealedCiphertext, VaultKeyId, VaultScope, VaultSecretRef};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use time::{Duration, OffsetDateTime};

const SCOPE: &str = "tenant = ?1 AND org = ?2 AND project = ?3 AND env = ?4 AND provider = ?5";

pub const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS vault_providers (
    tenant TEXT NOT NULL, org TEXT NOT NULL, project TEXT NOT NULL, env TEXT NOT NULL,
    provider TEXT NOT NULL, aggregate_version INTEGER NOT NULL CHECK (aggregate_version >= 1),
    version INTEGER NOT NULL CHECK (version >= 1),
    PRIMARY KEY (tenant, org, project, env, provider)
);
CREATE TABLE IF NOT EXISTS vault_versions (
    tenant TEXT NOT NULL, org TEXT NOT NULL, project TEXT NOT NULL, env TEXT NOT NULL,
    provider TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1),
    audience TEXT NOT NULL, secret_ref TEXT NOT NULL, ciphertext TEXT, key_id TEXT NOT NULL,
    expires_at TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('sealed','active','revoked')),
    CHECK ((state = 'revoked' AND ciphertext IS NULL) OR (state != 'revoked' AND ciphertext IS NOT NULL)),
    PRIMARY KEY (tenant, org, project, env, provider, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS vault_single_active_provider
    ON vault_versions (tenant, org, project, env, provider) WHERE state = 'active';
CREATE TABLE IF NOT EXISTS vault_admissions (
    request_id TEXT PRIMARY KEY, subject TEXT NOT NULL, audience TEXT NOT NULL,
    tenant TEXT NOT NULL, org TEXT NOT NULL, project TEXT NOT NULL, env TEXT NOT NULL,
    provider TEXT NOT NULL, secret_ref TEXT NOT NULL, version INTEGER NOT NULL, expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS vault_admissions_expiry ON vault_admissions (expires_at);
"#;

pub trait VaultRepository {
    fn load_aggregate(&self, scope: &VaultScope) -> Result<VaultProviderAggregate>;
    fn save_mutation(&self, mutation: &VaultMutation) -> Result<()>;
    fn find_active_binding(
        &self,
        scope: &VaultScope,
        audience: &str,
        now: OffsetDateTime,
    ) -> Result<ActiveVaultBinding>;
    fn reserve_admission(
        &self,
        request_id: &str,
        subject: &str,
        scope: &VaultScope,
        audience: &str,
        binding: &ActiveVaultBinding,
        now: OffsetDateTime,
    ) -> Result<()>;
    fn redeem_admission(
        &self,
        audience: &str,
        command: &RedeemCommand,
        require_witness: bool,
        now: OffsetDateTime,
    ) -> Result<(Identifier, String, String)>;
}

pub struct SqliteVaultRepository<'a>(pub &'a Connection);

impl VaultRepository for SqliteVaultRepository<'_> {
    fn load_aggregate(&self, scope: &VaultScope) -> Result<VaultProviderAggregate> {
        let head = self
            .0
            .query_row(
                &format!("SELECT aggregate_version, version FROM vault_providers WHERE {SCOPE}"),
                params![
                    scope.tenant(),
                    scope.org(),
                    scope.project(),
                    scope.env(),
                    scope.provider()
                ],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        let Some((aggregate_version, latest_version)) = head else {
            return Ok(VaultProviderAggregate::empty(scope.clone()));
        };

        let mut statement = self.0.prepare(&format!(
            "SELECT version, audience, secret_ref, ciphertext, key_id, expires_at, state
             FROM vault_versions WHERE {SCOPE}"
        ))?;
        let rows = statement.query_map(
            params![
                scope.tenant(),
                scope.org(),
                scope.project(),
                scope.env(),
                scope.provider()
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            },
        )?;
        let mut versions = BTreeMap::new();
        for row in rows {
            let (version, audience, secret_ref, ciphertext, key_id, expires_at, state) = row?;
            let state = VaultVersionState::parse(&state)?;
            let ciphertext = ciphertext.map(SealedCiphertext::parse).transpose()?;
            versions.insert(
                version,
                VaultVersion {
                    version,
                    audience: Identifier::parse(audience)?,
                    secret_ref: VaultSecretRef::parse(secret_ref)?,
                    ciphertext,
                    key_id: VaultKeyId::parse(key_id)?,
                    expires_at: parse_time(&expires_at)?,
                    state,
                },
            );
        }
        Ok(VaultProviderAggregate::reconstitute(
            scope.clone(),
            aggregate_version,
            latest_version,
            versions,
        ))
    }

    fn save_mutation(&self, mutation: &VaultMutation) -> Result<()> {
        let scope = &mutation.scope;
        match &mutation.change {
            VaultChange::InsertSealed(version) => {
                let ciphertext = version
                    .ciphertext
                    .as_ref()
                    .map(SealedCiphertext::as_str)
                    .ok_or_else(|| Error::contract("invalid sealed payload"))?;
                self.0.execute(
                    "INSERT INTO vault_versions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'sealed')",
                    params![
                        scope.tenant(),
                        scope.org(),
                        scope.project(),
                        scope.env(),
                        scope.provider(),
                        version.version,
                        version.audience.as_str(),
                        version.secret_ref.as_str(),
                        ciphertext,
                        version.key_id.as_str(),
                        isoformat(version.expires_at),
                    ],
                )?;
            }
            VaultChange::Activate {
                version,
                revoked_previous,
            } => {
                if let Some(previous) = revoked_previous {
                    self.0.execute(
                        &format!("UPDATE vault_versions SET state = 'revoked', ciphertext = NULL WHERE {SCOPE} AND version = ?6"),
                        params![
                            scope.tenant(),
                            scope.org(),
                            scope.project(),
                            scope.env(),
                            scope.provider(),
                            previous
                        ],
                    )?;
                }
                self.0.execute(
                    &format!(
                        "UPDATE vault_versions SET state = 'active' WHERE {SCOPE} AND version = ?6"
                    ),
                    params![
                        scope.tenant(),
                        scope.org(),
                        scope.project(),
                        scope.env(),
                        scope.provider(),
                        version
                    ],
                )?;
            }
            VaultChange::Revoke { version } => {
                self.0.execute(
                    &format!("UPDATE vault_versions SET state = 'revoked', ciphertext = NULL WHERE {SCOPE} AND version = ?6"),
                    params![
                        scope.tenant(),
                        scope.org(),
                        scope.project(),
                        scope.env(),
                        scope.provider(),
                        version
                    ],
                )?;
            }
        }
        self.0.execute(
            "INSERT INTO vault_providers VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (tenant, org, project, env, provider) DO UPDATE
             SET aggregate_version = excluded.aggregate_version, version = excluded.version",
            params![
                scope.tenant(),
                scope.org(),
                scope.project(),
                scope.env(),
                scope.provider(),
                mutation.aggregate_version,
                mutation.latest_version,
            ],
        )?;
        Ok(())
    }

    fn find_active_binding(
        &self,
        scope: &VaultScope,
        audience: &str,
        now: OffsetDateTime,
    ) -> Result<ActiveVaultBinding> {
        let row = self
            .0
            .query_row(
                &format!("SELECT secret_ref, version FROM vault_versions WHERE {SCOPE} AND audience = ?6 AND state = 'active' AND expires_at > ?7"),
                params![
                    scope.tenant(),
                    scope.org(),
                    scope.project(),
                    scope.env(),
                    scope.provider(),
                    audience,
                    isoformat(now)
                ],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        let Some((secret_ref, version)) = row else {
            return Err(Error::conflict("vault binding is unavailable"));
        };
        Ok(ActiveVaultBinding {
            secret_ref: VaultSecretRef::parse(secret_ref)?,
            version,
        })
    }

    fn reserve_admission(
        &self,
        request_id: &str,
        subject: &str,
        scope: &VaultScope,
        audience: &str,
        binding: &ActiveVaultBinding,
        now: OffsetDateTime,
    ) -> Result<()> {
        self.0.execute(
            "DELETE FROM vault_admissions WHERE expires_at <= ?1",
            [isoformat(now)],
        )?;
        self.0.execute(
            "INSERT INTO vault_admissions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                request_id,
                subject,
                audience,
                scope.tenant(),
                scope.org(),
                scope.project(),
                scope.env(),
                scope.provider(),
                binding.secret_ref.as_str(),
                binding.version,
                isoformat(now + Duration::minutes(4)),
            ],
        )?;
        Ok(())
    }

    fn redeem_admission(
        &self,
        audience: &str,
        command: &RedeemCommand,
        require_witness: bool,
        now: OffsetDateTime,
    ) -> Result<(Identifier, String, String)> {
        let now_iso = isoformat(now);
        let result = self
            .0
            .query_row(
                "SELECT a.tenant, v.ciphertext, v.key_id FROM vault_admissions a
                 JOIN vault_versions v ON (v.tenant, v.org, v.project, v.env, v.provider, v.version) =
                 (a.tenant, a.org, a.project, a.env, a.provider, a.version)
                 JOIN credentials c ON c.subject = a.subject
                 WHERE a.request_id = ?1 AND a.audience = ?2 AND a.secret_ref = ?3 AND a.version = ?4
                 AND v.audience = a.audience AND v.secret_ref = a.secret_ref AND v.state = 'active'
                 AND a.expires_at > ?5 AND v.expires_at > ?5 AND c.expires_at > ?5
                 AND (?6 = 0 OR EXISTS (SELECT 1 FROM audit_witness_receipts w WHERE w.request_id = a.request_id))
                 AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.subject = a.subject)",
                params![
                    command.request_id.as_str(),
                    audience,
                    command.secret_ref.as_str(),
                    command.version,
                    now_iso,
                    require_witness
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((tenant, ciphertext, key_id)) = result else {
            return Err(Error::conflict("vault redemption is unavailable"));
        };
        Ok((Identifier::parse(tenant)?, ciphertext, key_id))
    }
}

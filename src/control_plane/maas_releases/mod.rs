//! MaaS target revisions, tenant overrides, and exact publication receipts.

pub mod domain;
pub mod repository;

pub use domain::{
    manifest_to_value, parse_manifest, parse_route_targets, parse_tenant_overrides,
    route_targets_to_value, tenant_overrides_to_value, MaasReleaseAggregate, ReleaseAction,
    ReleaseCommand, ReleaseCommitPlan, ReleaseManifest, ReleaseRecord, ReplicaPublication,
    RouteTargets, TenantReleaseOverrides, AUDIENCE, MAX_REVISION, MAX_TENANT_TARGETS, PATH,
    READINESS_PATH,
};
pub use repository::{ReleaseRepository, SqliteReleaseRepository};

use crate::control_plane::{
    json::canonical_string,
    registry::{sha256_hex, Registry},
    replicas::Node,
    state::State,
    util::{self, field, isoformat, object, timestamp, valid_id},
    Error, Result,
};
use crate::domain::ReleaseRevision;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub fn revision(value: i64) -> Result<i64> {
    Ok(ReleaseRevision::new(value)?.value())
}

#[derive(Clone)]
pub struct Releases {
    state: State,
    aggregate: MaasReleaseAggregate,
}

impl Releases {
    pub fn new(state: State, registry: &Registry) -> Result<Self> {
        let configured_map = registry
            .routes
            .iter()
            .filter_map(|(name, route)| {
                (route.get("audience").and_then(Value::as_str) == Some(AUDIENCE))
                    .then(|| {
                        route
                            .pointer("/resource/targets")
                            .map(|targets| (name.clone(), targets.clone()))
                    })
                    .flatten()
            })
            .collect::<Map<String, Value>>();
        let configured = parse_manifest(&Value::Object(configured_map))?;
        let releases = Self {
            state,
            aggregate: MaasReleaseAggregate::new(configured),
        };
        releases
            .state
            .with_db(false, true, |db| SqliteReleaseRepository(db).init_schema())?;
        releases.policy_routes(&registry.routes)?;
        Ok(releases)
    }

    pub fn effective(&self, manifest: &Value) -> Result<Value> {
        let parsed = parse_manifest(manifest)?;
        Ok(manifest_to_value(
            &self.aggregate.effective_defaults(&parsed),
        ))
    }

    pub fn policy_routes(
        &self,
        routes: &BTreeMap<String, Value>,
    ) -> Result<(i64, BTreeMap<String, Value>)> {
        let record = self.state.with_read(|db| {
            SqliteReleaseRepository(db).load_revision(None, self.aggregate.configured())
        })?;
        let defaults = self.aggregate.effective_defaults(&record.targets);
        let tenants = self.aggregate.effective_tenants(&record.tenant_targets);
        MaasReleaseAggregate::validate_manifests(&defaults, &tenants)?;

        let mut routes = routes.clone();
        for (name, route_targets) in &defaults {
            let route = routes
                .get_mut(name)
                .ok_or_else(|| Error::contract("release route is unavailable"))?;
            let target_slot = route
                .pointer_mut("/resource/targets")
                .ok_or_else(|| Error::contract("release route has no targets"))?;
            *target_slot = route_targets_to_value(route_targets);
            if let Some(tenant_targets) = tenants.get(name) {
                let mut per_tenant = Map::new();
                for (tenant, aliases) in tenant_targets {
                    per_tenant.insert(tenant.clone(), route_targets_to_value(aliases));
                }
                object_mut(route)?.insert("tenant_targets".into(), Value::Object(per_tenant));
            }
        }
        Ok((record.revision.value(), routes))
    }

    pub fn status<N: Node>(
        &self,
        replicas: &BTreeMap<String, N>,
        wanted: Option<i64>,
    ) -> Result<Value> {
        let wanted = wanted.map(ReleaseRevision::new).transpose()?;
        self.state.with_read(|db| {
            let repo = SqliteReleaseRepository(db);
            let record = repo.load_revision(wanted, self.aggregate.configured())?;
            let mut publications = Map::new();
            if wanted.is_none() {
                for (replica, publication) in repo.load_publications()? {
                    if replicas.contains_key(&replica) {
                        publications.insert(replica, publication.to_json_value());
                    }
                }
            }
            let targets = if wanted.is_none() {
                manifest_to_value(&self.aggregate.effective_defaults(&record.targets))
            } else {
                manifest_to_value(&record.targets)
            };
            let tenant_targets = if wanted.is_none() {
                tenant_overrides_to_value(&self.aggregate.effective_tenants(&record.tenant_targets))
            } else {
                tenant_overrides_to_value(&record.tenant_targets)
            };
            Ok(json!({
                "revision": record.revision.value(),
                "change": record.change.to_json_value(),
                "targets": targets,
                "tenant_targets": tenant_targets,
                "replicas": Value::Object(publications),
            }))
        })
    }

    pub fn readiness<N: Node>(&self, replicas: &BTreeMap<String, N>, wanted: i64) -> Result<Value> {
        let status = self.status(replicas, None)?;
        let current = util::integer(&status, "revision")?;
        if current > wanted {
            return Ok(json!({"revision": current, "status": "superseded"}));
        }
        if current == wanted && !replicas.is_empty() {
            let publications = object(field(&status, "replicas")?)?;
            let ready = replicas.iter().all(|(id, replica)| {
                let Some(publication) = publications.get(id) else {
                    return false;
                };
                Self::replica_ready(replica, publication, wanted)
            });
            if ready {
                let record = self.state.with_read(|db| {
                    SqliteReleaseRepository(db).load_revision(None, self.aggregate.configured())
                })?;
                let current = record.revision.value();
                return Ok(json!({
                    "revision": current,
                    "status": if current == wanted { "ready" } else { "superseded" }
                }));
            }
        }
        Ok(json!({"revision": current, "status": "pending"}))
    }

    fn replica_ready<N: Node>(replica: &N, publication: &Value, wanted: i64) -> bool {
        if publication.get("release_revision").and_then(Value::as_i64) != Some(wanted) {
            return false;
        }
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("gateway_id", replica.id())
            .append_pair(
                "revision",
                &util::integer(publication, "revision")
                    .unwrap_or(0)
                    .to_string(),
            )
            .append_pair(
                "snapshot_digest",
                &util::string(publication, "snapshot_digest").unwrap_or_default(),
            )
            .finish();
        replica
            .get(&format!("/snapshots/status?{query}"))
            .ok()
            .and_then(|value| value.get("ready").and_then(Value::as_bool))
            == Some(true)
    }

    pub fn commit(
        &self,
        entry: &Value,
        rollback: bool,
        request_key: Option<&str>,
    ) -> Result<Value> {
        let command = ReleaseCommand::from_json(entry, rollback)?;
        if let Some(request_key) = request_key {
            if !valid_id(request_key) {
                return Err(Error::contract("invalid MaaS release idempotency key"));
            }
        }
        let fingerprint =
            request_key.map(|_| sha256_hex(canonical_string(&json!([rollback, entry])).as_bytes()));
        let now_iso = isoformat(timestamp());

        self.state.with_write(|db| {
            let repo = SqliteReleaseRepository(db);
            if let (Some(request_key), Some(fingerprint)) = (request_key, &fingerprint) {
                if let Some((recorded, recorded_revision)) =
                    repo.find_idempotency_receipt(request_key)?
                {
                    if &recorded != fingerprint {
                        return Err(Error::conflict(
                            "MaaS release idempotency key was already used",
                        ));
                    }
                    let prior_record =
                        repo.load_revision(Some(recorded_revision), self.aggregate.configured())?;
                    return Ok(json!({
                        "revision": prior_record.revision.value(),
                        "change": prior_record.change.to_json_value(),
                    }));
                }
            }

            let current = repo.load_revision(None, self.aggregate.configured())?;
            let prior_for_rollback = match &command {
                ReleaseCommand::Rollback {
                    rollback_revision, ..
                } => {
                    if *rollback_revision >= current.revision {
                        return Err(Error::conflict(
                            "rollback requires an earlier MaaS release revision",
                        ));
                    }
                    Some(repo.load_revision(Some(*rollback_revision), self.aggregate.configured())?)
                }
                ReleaseCommand::Publish { .. } => None,
            };

            let plan = self.aggregate.plan_commit(
                &current,
                prior_for_rollback.as_ref(),
                command,
                now_iso,
            )?;
            let idempotency = request_key.zip(fingerprint.as_deref());
            repo.save_commit(&plan, idempotency)?;
            Ok(json!({
                "revision": plan.next_record.revision.value(),
                "change": plan.next_record.change.to_json_value(),
            }))
        })
    }

    pub fn published(&self, replica: &str, release: i64, node: i64, digest: &str) -> Result<()> {
        let publication = ReplicaPublication {
            release_revision: release,
            node_revision: node,
            snapshot_digest: digest.to_owned(),
        };
        self.state
            .with_write(|db| SqliteReleaseRepository(db).record_publication(replica, &publication))
    }
}

fn object_mut(value: &mut Value) -> Result<&mut Map<String, Value>> {
    value
        .as_object_mut()
        .ok_or_else(|| Error::contract("expected object"))
}

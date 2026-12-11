//! Pure in-memory MaaS release aggregate, commands, and validation invariants.

use crate::control_plane::{
    util::{self, field, object},
    Error, Result,
};
use crate::domain::{
    valid_identifier, DeploymentTarget, DomainEvent, Identifier, ReleaseRevision, MAX_SAFE_INT,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const PATH: &str = "/v1/releases/maas";
pub const READINESS_PATH: &str = "/v1/releases/maas/readiness";
pub const AUDIENCE: &str = "urn:plat:maas:kstack";
pub const MAX_REVISION: i64 = MAX_SAFE_INT;
pub const MAX_TENANT_TARGETS: usize = 64;

/// Targets configured or published per model alias (`alias -> targets`).
pub type RouteTargets = BTreeMap<String, Vec<DeploymentTarget>>;
/// Route-level default targets (`route_name -> alias -> targets`).
pub type ReleaseManifest = BTreeMap<String, RouteTargets>;
/// Tenant-scoped overrides (`route_name -> tenant -> alias -> targets`).
pub type TenantReleaseOverrides = BTreeMap<String, BTreeMap<String, RouteTargets>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseAction {
    Bootstrap,
    Publish {
        alias: Identifier,
        previous_revision: ReleaseRevision,
        tenant: Option<Identifier>,
        actor: String,
        at: String,
    },
    Rollback {
        source_revision: ReleaseRevision,
        alias: Identifier,
        previous_revision: ReleaseRevision,
        tenant: Option<Identifier>,
        actor: String,
        at: String,
    },
}

impl ReleaseAction {
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::Publish { .. } => "publish",
            Self::Rollback { .. } => "rollback",
        }
    }

    pub fn to_json_value(&self) -> Value {
        match self {
            Self::Bootstrap => json!({"action": "bootstrap"}),
            Self::Publish {
                alias,
                previous_revision,
                tenant,
                actor,
                at,
            } => {
                let mut map = Map::new();
                map.insert("action".into(), json!("publish"));
                map.insert("alias".into(), json!(alias.as_str()));
                map.insert("previous_revision".into(), json!(previous_revision.value()));
                map.insert("actor".into(), json!(actor));
                map.insert("at".into(), json!(at));
                if let Some(tenant) = tenant {
                    map.insert("tenant".into(), json!(tenant.as_str()));
                }
                Value::Object(map)
            }
            Self::Rollback {
                source_revision,
                alias,
                previous_revision,
                tenant,
                actor,
                at,
            } => {
                let mut map = Map::new();
                map.insert("action".into(), json!("rollback"));
                map.insert("source_revision".into(), json!(source_revision.value()));
                map.insert("alias".into(), json!(alias.as_str()));
                map.insert("previous_revision".into(), json!(previous_revision.value()));
                map.insert("actor".into(), json!(actor));
                map.insert("at".into(), json!(at));
                if let Some(tenant) = tenant {
                    map.insert("tenant".into(), json!(tenant.as_str()));
                }
                Value::Object(map)
            }
        }
    }

    pub fn from_json_value(value: &Value) -> Result<Self> {
        let action = util::string(value, "action")?;
        match action.as_str() {
            "bootstrap" => Ok(Self::Bootstrap),
            "publish" => Ok(Self::Publish {
                alias: Identifier::parse(util::string(value, "alias")?)?,
                previous_revision: ReleaseRevision::new(util::integer(
                    value,
                    "previous_revision",
                )?)?,
                tenant: value
                    .get("tenant")
                    .and_then(Value::as_str)
                    .map(Identifier::parse)
                    .transpose()?,
                actor: util::string(value, "actor")?,
                at: util::string(value, "at")?,
            }),
            "rollback" => Ok(Self::Rollback {
                source_revision: ReleaseRevision::new(util::integer(value, "source_revision")?)?,
                alias: Identifier::parse(util::string(value, "alias")?)?,
                previous_revision: ReleaseRevision::new(util::integer(
                    value,
                    "previous_revision",
                )?)?,
                tenant: value
                    .get("tenant")
                    .and_then(Value::as_str)
                    .map(Identifier::parse)
                    .transpose()?,
                actor: util::string(value, "actor")?,
                at: util::string(value, "at")?,
            }),
            _ => Err(Error::contract("invalid MaaS release change action")),
        }
    }
}

/// Complete release state stored at a single monotonic revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRecord {
    pub revision: ReleaseRevision,
    pub targets: ReleaseManifest,
    pub tenant_targets: TenantReleaseOverrides,
    pub change: ReleaseAction,
}

/// Last confirmed snapshot state reported by a gateway replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaPublication {
    pub release_revision: i64,
    pub node_revision: i64,
    pub snapshot_digest: String,
}

impl ReplicaPublication {
    pub fn to_json_value(&self) -> Value {
        json!({
            "release_revision": self.release_revision,
            "revision": self.node_revision,
            "snapshot_digest": self.snapshot_digest,
        })
    }
}

/// Parsed operator command to advance a MaaS release revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseCommand {
    Publish {
        expected_revision: ReleaseRevision,
        alias: Identifier,
        tenant: Option<Identifier>,
        targets: Value,
    },
    Rollback {
        expected_revision: ReleaseRevision,
        alias: Identifier,
        tenant: Option<Identifier>,
        rollback_revision: ReleaseRevision,
    },
}

impl ReleaseCommand {
    pub fn from_json(entry: &Value, rollback: bool) -> Result<Self> {
        let value_field = if rollback {
            "rollback_revision"
        } else {
            "targets"
        };
        util::exact_fields(
            entry,
            &["alias", "expected_revision", value_field],
            &["tenant"],
        )?;
        let expected_revision = ReleaseRevision::new(util::integer(entry, "expected_revision")?)?;
        let alias = Identifier::parse(util::identifier(field(entry, "alias")?)?)?;
        let tenant = entry
            .get("tenant")
            .map(util::identifier)
            .transpose()?
            .map(Identifier::parse)
            .transpose()?;
        if rollback {
            let rollback_revision =
                ReleaseRevision::new(util::integer(entry, "rollback_revision")?)?;
            Ok(Self::Rollback {
                expected_revision,
                alias,
                tenant,
                rollback_revision,
            })
        } else {
            Ok(Self::Publish {
                expected_revision,
                alias,
                tenant,
                targets: field(entry, "targets")?.clone(),
            })
        }
    }
}

/// Atomic persistence plan returned by `MaasReleaseAggregate::plan_commit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseCommitPlan {
    pub bootstrap_seed: Option<ReleaseManifest>,
    pub next_record: ReleaseRecord,
    pub global_audit_action: &'static str,
    pub global_audit_at: String,
    pub tenant_event: Option<DomainEvent>,
}

/// Validates and converts an alias-to-targets JSON map into typed `RouteTargets`.
pub fn parse_route_targets(aliases: &Value) -> Result<RouteTargets> {
    let aliases = object(aliases)?;
    let mut seen = BTreeSet::new();
    let mut parsed = RouteTargets::new();
    for (alias, targets) in aliases {
        let targets = targets
            .as_array()
            .ok_or_else(|| Error::contract("invalid MaaS alias or target list"))?;
        if !valid_identifier(alias) || targets.is_empty() || targets.len() > 64 {
            return Err(Error::contract("invalid MaaS alias or target list"));
        }
        let mut typed_targets = Vec::with_capacity(targets.len());
        for item in targets {
            let target = DeploymentTarget::from_json_value(item)?;
            if !seen.insert(target.deployment_id) {
                return Err(Error::contract(
                    "invalid or duplicate MaaS deployment target",
                ));
            }
            if seen.len() > 64 {
                return Err(Error::contract(
                    "MaaS release exceeds the deployment scope limit",
                ));
            }
            typed_targets.push(target);
        }
        parsed.insert(alias.clone(), typed_targets);
    }
    Ok(parsed)
}

pub fn route_targets_to_value(aliases: &RouteTargets) -> Value {
    let mut map = Map::new();
    for (alias, targets) in aliases {
        map.insert(
            alias.clone(),
            Value::Array(
                targets
                    .iter()
                    .map(DeploymentTarget::to_json_value)
                    .collect(),
            ),
        );
    }
    Value::Object(map)
}

pub fn parse_manifest(value: &Value) -> Result<ReleaseManifest> {
    let mut manifest = ReleaseManifest::new();
    for (route, aliases) in object(value)? {
        manifest.insert(route.clone(), parse_route_targets(aliases)?);
    }
    Ok(manifest)
}

pub fn manifest_to_value(manifest: &ReleaseManifest) -> Value {
    let mut map = Map::new();
    for (route, aliases) in manifest {
        map.insert(route.clone(), route_targets_to_value(aliases));
    }
    Value::Object(map)
}

pub fn parse_tenant_overrides(value: &Value) -> Result<TenantReleaseOverrides> {
    let mut overrides = TenantReleaseOverrides::new();
    for (route, tenants) in object(value)? {
        let mut by_tenant = BTreeMap::new();
        for (tenant, aliases) in object(tenants)? {
            if !valid_identifier(tenant) {
                return Err(Error::contract("invalid MaaS release tenant"));
            }
            by_tenant.insert(tenant.clone(), parse_route_targets(aliases)?);
        }
        overrides.insert(route.clone(), by_tenant);
    }
    Ok(overrides)
}

pub fn tenant_overrides_to_value(overrides: &TenantReleaseOverrides) -> Value {
    let mut map = Map::new();
    for (route, tenants) in overrides {
        let mut by_tenant = Map::new();
        for (tenant, aliases) in tenants {
            by_tenant.insert(tenant.clone(), route_targets_to_value(aliases));
        }
        map.insert(route.clone(), Value::Object(by_tenant));
    }
    Value::Object(map)
}

fn validate_route_targets_unique(aliases: &RouteTargets) -> Result<()> {
    let mut seen = BTreeSet::new();
    for (alias, targets) in aliases {
        if !valid_identifier(alias) || targets.is_empty() || targets.len() > 64 {
            return Err(Error::contract("invalid MaaS alias or target list"));
        }
        for target in targets {
            if !seen.insert(target.deployment_id) {
                return Err(Error::contract(
                    "invalid or duplicate MaaS deployment target",
                ));
            }
            if seen.len() > 64 {
                return Err(Error::contract(
                    "MaaS release exceeds the deployment scope limit",
                ));
            }
        }
    }
    Ok(())
}

/// Pure domain aggregate governing MaaS route defaults, tenant overrides, and CAS rollouts.
#[derive(Debug, Clone)]
pub struct MaasReleaseAggregate {
    configured: ReleaseManifest,
}

impl MaasReleaseAggregate {
    pub fn new(configured: ReleaseManifest) -> Self {
        Self { configured }
    }

    pub fn configured(&self) -> &ReleaseManifest {
        &self.configured
    }

    pub fn effective_defaults(&self, manifest: &ReleaseManifest) -> ReleaseManifest {
        let mut effective = ReleaseManifest::new();
        for (route_name, configured_aliases) in &self.configured {
            let mut selected = RouteTargets::new();
            for (alias, default_targets) in configured_aliases {
                let targets = manifest
                    .get(route_name)
                    .and_then(|route| route.get(alias))
                    .unwrap_or(default_targets);
                selected.insert(alias.clone(), targets.clone());
            }
            effective.insert(route_name.clone(), selected);
        }
        effective
    }

    pub fn effective_tenants(&self, overrides: &TenantReleaseOverrides) -> TenantReleaseOverrides {
        let mut selected = TenantReleaseOverrides::new();
        for (route_name, tenants) in overrides {
            let Some(registered) = self.configured.get(route_name) else {
                continue;
            };
            let mut route_tenants = BTreeMap::new();
            for (tenant, aliases) in tenants {
                let mut scoped = RouteTargets::new();
                for (alias, targets) in aliases {
                    if registered.contains_key(alias) {
                        scoped.insert(alias.clone(), targets.clone());
                    }
                }
                if !scoped.is_empty() {
                    route_tenants.insert(tenant.clone(), scoped);
                }
            }
            if !route_tenants.is_empty() {
                selected.insert(route_name.clone(), route_tenants);
            }
        }
        selected
    }

    pub fn validate_manifests(
        defaults: &ReleaseManifest,
        tenants: &TenantReleaseOverrides,
    ) -> Result<()> {
        for (route_name, aliases) in defaults {
            validate_route_targets_unique(aliases)?;
            if let Some(overrides) = tenants.get(route_name) {
                if overrides.len() > MAX_TENANT_TARGETS {
                    return Err(Error::contract(
                        "too many MaaS tenant overrides on one route",
                    ));
                }
                for (tenant, scoped) in overrides {
                    if !valid_identifier(tenant) {
                        return Err(Error::contract("invalid MaaS release tenant"));
                    }
                    let mut merged = aliases.clone();
                    merged.extend(scoped.clone());
                    validate_route_targets_unique(&merged)?;
                }
            }
        }
        Ok(())
    }

    pub fn plan_commit(
        &self,
        current: &ReleaseRecord,
        prior_for_rollback: Option<&ReleaseRecord>,
        command: ReleaseCommand,
        now_iso: String,
    ) -> Result<ReleaseCommitPlan> {
        let (expected_revision, alias, tenant) = match &command {
            ReleaseCommand::Publish {
                expected_revision,
                alias,
                tenant,
                ..
            }
            | ReleaseCommand::Rollback {
                expected_revision,
                alias,
                tenant,
                ..
            } => (*expected_revision, alias.clone(), tenant.clone()),
        };

        if expected_revision != current.revision || current.revision.value() >= MAX_REVISION {
            return Err(Error::conflict("MaaS release revision changed"));
        }

        let mut targets = self.effective_defaults(&current.targets);
        let mut scoped = self.effective_tenants(&current.tenant_targets);
        let affected: Vec<String> = targets
            .iter()
            .filter(|(_, aliases)| aliases.contains_key(alias.as_str()))
            .map(|(route_name, _)| route_name.clone())
            .collect();
        if affected.is_empty() {
            return Err(Error::contract("MaaS release alias is not registered"));
        }

        let new_revision = current.revision.next()?;
        let (change, source_revision, action_name) = match command {
            ReleaseCommand::Rollback {
                rollback_revision, ..
            } => {
                if rollback_revision >= current.revision {
                    return Err(Error::conflict(
                        "rollback requires an earlier MaaS release revision",
                    ));
                }
                let prior = prior_for_rollback
                    .ok_or_else(|| Error::conflict("MaaS release revision is unavailable"))?;
                for route_name in &affected {
                    if let Some(tenant) = &tenant {
                        let previous_alias_targets = prior
                            .tenant_targets
                            .get(route_name)
                            .and_then(|tenants| tenants.get(tenant.as_str()))
                            .and_then(|aliases| aliases.get(alias.as_str()));
                        let route_tenants = scoped.entry(route_name.clone()).or_default();
                        let tenant_aliases =
                            route_tenants.entry(tenant.as_str().to_owned()).or_default();
                        if let Some(before) = previous_alias_targets {
                            tenant_aliases.insert(alias.as_str().to_owned(), before.clone());
                        } else {
                            tenant_aliases.remove(alias.as_str());
                        }
                    } else if let Some(previous_targets) = prior
                        .targets
                        .get(route_name)
                        .and_then(|aliases| aliases.get(alias.as_str()))
                    {
                        targets
                            .get_mut(route_name)
                            .unwrap()
                            .insert(alias.as_str().to_owned(), previous_targets.clone());
                    } else {
                        return Err(Error::conflict(
                            "rollback revision does not cover all routes of the alias",
                        ));
                    }
                }
                (
                    ReleaseAction::Rollback {
                        source_revision: rollback_revision,
                        alias: alias.clone(),
                        previous_revision: current.revision,
                        tenant: tenant.clone(),
                        actor: "operator".to_owned(),
                        at: now_iso.clone(),
                    },
                    Some(rollback_revision),
                    "rollback",
                )
            }
            ReleaseCommand::Publish {
                targets: candidate_value,
                ..
            } => {
                let candidate_array = candidate_value
                    .as_array()
                    .ok_or_else(|| Error::contract("invalid MaaS alias or target list"))?;
                if candidate_array.is_empty() || candidate_array.len() > 64 {
                    return Err(Error::contract("invalid MaaS alias or target list"));
                }
                let mut parsed_targets = Vec::with_capacity(candidate_array.len());
                for item in candidate_array {
                    parsed_targets.push(DeploymentTarget::from_json_value(item)?);
                }
                for route_name in &affected {
                    if let Some(tenant) = &tenant {
                        scoped
                            .entry(route_name.clone())
                            .or_default()
                            .entry(tenant.as_str().to_owned())
                            .or_default()
                            .insert(alias.as_str().to_owned(), parsed_targets.clone());
                    } else {
                        targets
                            .get_mut(route_name)
                            .unwrap()
                            .insert(alias.as_str().to_owned(), parsed_targets.clone());
                    }
                }
                (
                    ReleaseAction::Publish {
                        alias: alias.clone(),
                        previous_revision: current.revision,
                        tenant: tenant.clone(),
                        actor: "operator".to_owned(),
                        at: now_iso.clone(),
                    },
                    None,
                    "publish",
                )
            }
        };

        let scoped = self.effective_tenants(&scoped);
        Self::validate_manifests(&targets, &scoped)?;
        let bootstrap_seed = if current.revision == ReleaseRevision::ZERO {
            Some(current.targets.clone())
        } else {
            None
        };
        let tenant_event = tenant.map(|tenant_id| DomainEvent::MaasReleaseCommitted {
            action: action_name,
            revision: new_revision,
            previous_revision: current.revision,
            source_revision,
            alias,
            tenant: tenant_id,
            actor: "operator",
            at: now_iso.clone(),
        });

        Ok(ReleaseCommitPlan {
            bootstrap_seed,
            next_record: ReleaseRecord {
                revision: new_revision,
                targets,
                tenant_targets: scoped,
                change,
            },
            global_audit_action: if action_name == "rollback" {
                "maas.release.rollback"
            } else {
                "maas.release.publish"
            },
            global_audit_at: now_iso,
            tenant_event,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(id: i64, weight: u16) -> Value {
        json!({
            "deployment": {"id": id, "version": format!("sha256:{}", "a".repeat(64))},
            "weight": weight
        })
    }

    fn aggregate() -> MaasReleaseAggregate {
        let mut chat = RouteTargets::new();
        chat.insert(
            "m1".into(),
            vec![DeploymentTarget::from_json_value(&target(1, 1)).unwrap()],
        );
        let mut models = RouteTargets::new();
        models.insert(
            "m1".into(),
            vec![DeploymentTarget::from_json_value(&target(1, 1)).unwrap()],
        );
        let mut configured = ReleaseManifest::new();
        configured.insert("chat.create".into(), chat);
        configured.insert("models.list".into(), models);
        MaasReleaseAggregate::new(configured)
    }

    #[test]
    fn aggregate_publishes_tenant_override_and_rolls_back_to_default() {
        let agg = aggregate();
        let rev0 = ReleaseRecord {
            revision: ReleaseRevision::ZERO,
            targets: agg.configured().clone(),
            tenant_targets: TenantReleaseOverrides::new(),
            change: ReleaseAction::Bootstrap,
        };

        let publish = ReleaseCommand::Publish {
            expected_revision: ReleaseRevision::ZERO,
            alias: Identifier::parse("m1").unwrap(),
            tenant: Some(Identifier::parse("tenant-pilot").unwrap()),
            targets: json!([target(2, 3)]),
        };
        let plan1 = agg
            .plan_commit(&rev0, None, publish, "2026-12-05T00:00:00+00:00".into())
            .unwrap();
        assert_eq!(plan1.next_record.revision.value(), 1);
        assert!(plan1.bootstrap_seed.is_some());
        assert!(plan1.tenant_event.is_some());
        assert_eq!(
            plan1.next_record.tenant_targets["chat.create"]["tenant-pilot"]["m1"][0].deployment_id,
            2
        );
        assert_eq!(
            plan1.next_record.targets["chat.create"]["m1"][0].deployment_id,
            1
        );

        // Stale CAS conflicts.
        let stale = ReleaseCommand::Publish {
            expected_revision: ReleaseRevision::ZERO,
            alias: Identifier::parse("m1").unwrap(),
            tenant: None,
            targets: json!([target(3, 1)]),
        };
        assert!(matches!(
            agg.plan_commit(
                &plan1.next_record,
                None,
                stale,
                "2026-12-05T00:00:01+00:00".into()
            ),
            Err(Error::Conflict(_))
        ));

        // Rollback tenant to rev0 removes override and restores default without changing default targets.
        let rollback = ReleaseCommand::Rollback {
            expected_revision: ReleaseRevision::new(1).unwrap(),
            alias: Identifier::parse("m1").unwrap(),
            tenant: Some(Identifier::parse("tenant-pilot").unwrap()),
            rollback_revision: ReleaseRevision::ZERO,
        };
        let plan2 = agg
            .plan_commit(
                &plan1.next_record,
                Some(&rev0),
                rollback,
                "2026-12-05T00:00:02+00:00".into(),
            )
            .unwrap();
        assert_eq!(plan2.next_record.revision.value(), 2);
        assert!(plan2.next_record.tenant_targets.is_empty());
    }

    #[test]
    fn aggregate_rejects_partial_coverage_rollback() {
        let agg = aggregate();
        let mut only_chat = ReleaseManifest::new();
        only_chat.insert(
            "chat.create".into(),
            agg.configured()["chat.create"].clone(),
        );
        let partial_prior = ReleaseRecord {
            revision: ReleaseRevision::ZERO,
            targets: only_chat,
            tenant_targets: TenantReleaseOverrides::new(),
            change: ReleaseAction::Bootstrap,
        };
        let current = ReleaseRecord {
            revision: ReleaseRevision::new(1).unwrap(),
            targets: agg.configured().clone(),
            tenant_targets: TenantReleaseOverrides::new(),
            change: ReleaseAction::Bootstrap,
        };
        let rollback = ReleaseCommand::Rollback {
            expected_revision: ReleaseRevision::new(1).unwrap(),
            alias: Identifier::parse("m1").unwrap(),
            tenant: None,
            rollback_revision: ReleaseRevision::ZERO,
        };
        let err = agg
            .plan_commit(
                &current,
                Some(&partial_prior),
                rollback,
                "2026-12-05T00:00:00+00:00".into(),
            )
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)));
        assert!(err.to_string().contains("cover all routes"));
    }
}

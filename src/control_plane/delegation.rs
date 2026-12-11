//! Issue and consume single-use, scope-reducing A2A delegation grants.

use crate::control_plane::{
    audit,
    json::canonical_string,
    state::State,
    util::{self, field, isoformat, parse_time, timestamp},
    Error, Result,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{pkcs8::DecodePrivateKey, Signer as _, SigningKey};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const ISSUER: &str = "urn:plat:identity:delegation";
const KEY_ID: &str = "delegation-1";
const TOKEN_TYPE: &str = "kgateway-delegation";
const MAX_DEPTH: usize = 4;
const MAX_TARGETS: usize = 16;
const PARENT_LIFETIME: i64 = 4 * 60;

#[derive(Clone)]
pub struct Exchange {
    key: SigningKey,
    routes: BTreeMap<String, Value>,
}

pub type Target = crate::domain::DelegationCapability;

fn guarded(route: &Value) -> bool {
    route.get("method").and_then(Value::as_str) == Some("POST")
        && route.get("requires_audit_receipt").and_then(Value::as_bool) == Some(true)
        && route.pointer("/resource/kind").and_then(Value::as_str) == Some("rpc")
        && route
            .pointer("/resource/policy/protocol")
            .and_then(Value::as_str)
            == Some("a2a")
}

pub fn target_key(target: &Value) -> Result<Target> {
    Ok(Target::new(
        util::string(target, "operation")?,
        util::string(target, "action")?,
        util::string(target, "urn")?,
    ))
}

/// Pure domain policy evaluating scope narrowing, cycle-free chain extension, and remaining capabilities.
pub struct NarrowedDelegation {
    pub actors: Vec<Value>,
    pub remaining: Vec<Target>,
}

pub fn narrow_delegation_scope(
    source_limits: &BTreeSet<Target>,
    prior_remaining: Option<&BTreeSet<Target>>,
    prior_chain: &[Value],
    actor: &str,
    destination_audience: &str,
    target_key: &Target,
    grant_allows: impl Fn(&str, &str) -> bool,
) -> Result<NarrowedDelegation> {
    let mut limits = source_limits.clone();
    if let Some(remaining) = prior_remaining {
        limits = limits.intersection(remaining).cloned().collect();
    }
    if !limits.contains(target_key) || !grant_allows(&target_key.operation, &target_key.urn) {
        return Err(Error::conflict(
            "delegation exceeds the parent's remaining authority",
        ));
    }
    let mut actors = prior_chain.to_vec();
    actors.push(json!(actor));
    let unique: BTreeSet<_> = actors.iter().filter_map(Value::as_str).collect();
    if actors.len() > MAX_DEPTH
        || unique.len() != actors.len()
        || unique.contains(destination_audience)
    {
        return Err(Error::conflict(
            "delegation chain cannot revisit an audience",
        ));
    }
    let remaining = limits
        .into_iter()
        .filter(|item| item != target_key)
        .filter(|item| grant_allows(&item.operation, &item.urn))
        .collect();
    Ok(NarrowedDelegation { actors, remaining })
}

pub fn verify_targets(
    routes: &BTreeMap<String, Value>,
    clients: &BTreeMap<String, String>,
) -> Result<()> {
    for route in routes.values() {
        let targets = match route.get("delegate_to") {
            None => Vec::new(),
            Some(Value::Array(targets)) => targets.clone(),
            Some(_) => return Err(Error::contract("invalid delegation route configuration")),
        };
        let incoming = route
            .get("accept_delegation")
            .unwrap_or(&Value::Bool(false));
        if !incoming.is_boolean() || targets.len() > MAX_TARGETS {
            return Err(Error::contract("invalid delegation route configuration"));
        }
        if (!targets.is_empty() || incoming.as_bool() == Some(true))
            && (!guarded(route)
                || route
                    .get("audience")
                    .and_then(Value::as_str)
                    .is_none_or(|audience| !clients.contains_key(audience)))
        {
            return Err(Error::contract(
                "delegation requires an audited, configured A2A workload",
            ));
        }
        let mut seen = BTreeSet::new();
        for target in targets {
            util::exact_fields(&target, &["operation", "action", "urn"], &[])?;
            let key = target_key(&target)?;
            let Some(destination) = routes.get(&key.operation) else {
                return Err(Error::contract(
                    "delegation capability does not name a distinct audited A2A operation",
                ));
            };
            if destination
                .get("accept_delegation")
                .and_then(Value::as_bool)
                != Some(true)
                || !guarded(destination)
                || destination.get("audience") == route.get("audience")
                || destination
                    .pointer("/resource/policy/methods")
                    .and_then(Value::as_object)
                    .and_then(|methods| methods.get(&key.action))
                    != Some(&json!(key.urn))
                || !seen.insert(key)
            {
                return Err(Error::contract(
                    "delegation capability does not name a distinct audited A2A operation",
                ));
            }
        }
    }
    Ok(())
}

impl Exchange {
    pub fn new(signing_file: &Path, operations: BTreeMap<String, Value>) -> Result<Self> {
        let pem = std::fs::read_to_string(signing_file)?;
        let key = SigningKey::from_pkcs8_pem(&pem)
            .map_err(|_| Error::configuration("delegation signing key must be Ed25519"))?;
        Ok(Self {
            key,
            routes: operations,
        })
    }

    fn sign(&self, claims: &Value) -> String {
        let header = json!({"alg": "EdDSA", "typ": TOKEN_TYPE, "kid": KEY_ID});
        let segments = [&header, claims]
            .iter()
            .map(|value| URL_SAFE_NO_PAD.encode(canonical_string(value)))
            .collect::<Vec<_>>()
            .join(".");
        let signature = self.key.sign(segments.as_bytes());
        format!(
            "{segments}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    pub fn exchange(
        &self,
        state: &State,
        actor: &str,
        request: &Value,
        require_witness: bool,
    ) -> Result<Value> {
        util::exact_fields(request, &["parent_request_id", "target"], &[])?;
        let target = field(request, "target")?;
        util::exact_fields(target, &["operation", "action", "urn"], &[])?;
        let target_key = target_key(target)?;
        let parent_id = util::canonical_uuid_str(&util::string(request, "parent_request_id")?)?;
        let now = timestamp();
        state.with_write(|db| {
            let row = db
                .query_row(
                    "SELECT request, receipt FROM audit_admissions WHERE id = ?1",
                    [&parent_id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()?;
            let Some((parent, receipt)) = row else {
                return Err(Error::conflict("delegation parent is unavailable"));
            };
            let parent: Value = serde_json::from_str(&parent)?;
            let receipt: Value = serde_json::from_str(&receipt)?;
            let source = self
                .routes
                .get(&util::string(&parent, "operation")?)
                .ok_or_else(|| {
                    Error::conflict("delegation parent does not authorize this workload")
                })?;
            if source
                .get("delegate_to")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
                || parent.get("audience").and_then(Value::as_str) != Some(actor)
                || source.get("audience").and_then(Value::as_str) != Some(actor)
            {
                return Err(Error::conflict(
                    "delegation parent does not authorize this workload",
                ));
            }
            let sequence = util::integer(&receipt, "sequence")?;
            if require_witness {
                let acknowledged = db
                    .query_row(
                        "SELECT 1 FROM audit_witness_receipts WHERE request_id = ?1",
                        [&parent_id],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?;
                if acknowledged.is_none() {
                    return Err(Error::conflict(
                        "delegation parent has no independent audit acknowledgement",
                    ));
                }
            }
            let event = db
                .query_row(
                    "SELECT event FROM tenant_audit WHERE tenant = ?1 AND sequence = ?2",
                    params![util::string(&parent, "tenant")?, sequence],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .ok_or_else(|| Error::conflict("delegation parent audit record is unavailable"))?;
            let event: Value = serde_json::from_str(&event)?;
            let acknowledged_at = parse_time(&util::string(&event, "at")?)?;
            if acknowledged_at > now || now >= acknowledged_at + Duration::seconds(PARENT_LIFETIME)
            {
                return Err(Error::conflict("delegation parent has expired"));
            }
            let identity = live_credential(db, &util::string(&parent, "subject")?, now)?;
            if ["tenant", "project", "env"]
                .iter()
                .any(|name| parent.get(*name) != identity.get(*name))
            {
                return Err(Error::conflict("delegation parent identity changed"));
            }
            if parent.get("credential_generation") != identity.get("generation") {
                return Err(Error::conflict(
                    "delegation parent credential generation changed",
                ));
            }
            let grants = field(&identity, "grants")?;
            if !has_grant(
                grants,
                &util::string(&parent, "operation")?,
                &util::string(&parent, "urn")?,
            ) {
                return Err(Error::conflict(
                    "delegation parent has lost its authorization",
                ));
            }
            let source_limits: BTreeSet<Target> = source
                .get("delegate_to")
                .and_then(Value::as_array)
                .unwrap()
                .iter()
                .map(crate::control_plane::delegation::target_key)
                .collect::<Result<_>>()?;
            let mut prior_remaining: Option<BTreeSet<Target>> = None;
            let mut chain = Vec::new();
            let mut chain_deadline = acknowledged_at + Duration::seconds(PARENT_LIFETIME);
            if let Some(ticket) = parent.get("delegation_ticket") {
                let prior = issued(db, ticket.as_str().unwrap_or_default())?;
                let remaining: BTreeSet<Target> = prior
                    .get("remaining")
                    .and_then(Value::as_array)
                    .ok_or_else(|| Error::conflict("delegation ticket is unavailable"))?
                    .iter()
                    .map(crate::control_plane::delegation::target_key)
                    .collect::<Result<_>>()?;
                prior_remaining = Some(remaining);
                chain = prior
                    .get("chain")
                    .and_then(Value::as_array)
                    .ok_or_else(|| Error::conflict("delegation ticket is unavailable"))?
                    .clone();
                let prior_deadline = util::integer(&prior, "chain_deadline")?;
                chain_deadline =
                    chain_deadline.min(crate::control_plane::util::from_unix(prior_deadline)?);
                if prior.get("generation") != identity.get("generation") {
                    return Err(Error::conflict("delegated identity generation changed"));
                }
            }
            let destination = &self.routes[&target_key.operation];
            let destination_audience = util::string(destination, "audience")?;
            let narrowed = narrow_delegation_scope(
                &source_limits,
                prior_remaining.as_ref(),
                &chain,
                actor,
                &destination_audience,
                &target_key,
                |op, urn| has_grant(grants, op, urn),
            )?;
            let actors = narrowed.actors;
            let previous = db
                .query_row(
                    "SELECT claims, used_request FROM delegation_grants
                 WHERE parent = ?1 AND operation = ?2 AND action = ?3 AND urn = ?4",
                    params![
                        parent_id,
                        target_key.operation,
                        target_key.action,
                        target_key.urn
                    ],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
                )
                .optional()?;
            if let Some((claims, used_request)) = previous {
                let claims: Value = serde_json::from_str(&claims)?;
                if used_request.is_some()
                    || util::integer(&claims, "exp")? <= now.unix_timestamp()
                    || claims.get("generation") != identity.get("generation")
                {
                    return Err(Error::conflict(
                        "the delegation grant is no longer available",
                    ));
                }
                return self.reply(&claims);
            }
            chain_deadline =
                chain_deadline.min(parse_time(&util::string(&identity, "expires_at")?)?);
            let expiry = (now + Duration::minutes(2)).min(chain_deadline);
            let remaining: Vec<Value> = narrowed
                .remaining
                .iter()
                .map(Target::to_json_value)
                .collect();
            let mut claims = Map::new();
            claims.insert("v".into(), json!(1));
            claims.insert("iss".into(), json!(ISSUER));
            claims.insert("iat".into(), json!(now.unix_timestamp()));
            claims.insert("exp".into(), json!(expiry.unix_timestamp()));
            claims.insert(
                "chain_deadline".into(),
                json!(chain_deadline.unix_timestamp()),
            );
            claims.insert("jti".into(), json!(Uuid::new_v4().to_string()));
            claims.insert("parent_request_id".into(), json!(parent_id));
            claims.insert("aud".into(), destination["audience"].clone());
            claims.insert("sub".into(), parent["subject"].clone());
            for (target, source) in [
                ("generation", "generation"),
                ("tenant", "tenant"),
                ("project", "project"),
                ("env", "env"),
                ("org", "org"),
            ] {
                claims.insert(target.into(), identity[source].clone());
            }
            claims.insert("trace_id".into(), parent["trace_id"].clone());
            claims.insert("method".into(), destination["method"].clone());
            claims.insert("path".into(), destination["path"].clone());
            claims.insert("operation".into(), json!(target_key.operation));
            claims.insert("action".into(), json!(target_key.action));
            claims.insert("urn".into(), json!(target_key.urn));
            claims.insert("chain".into(), json!(actors));
            claims.insert("remaining".into(), json!(remaining));
            let claims = Value::Object(claims);
            if util::integer(&claims, "exp")? <= util::integer(&claims, "iat")? {
                return Err(Error::conflict("delegation has no remaining lifetime"));
            }
            db.execute(
                "INSERT INTO delegation_grants VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                params![
                    util::string(&claims, "jti")?,
                    parent_id,
                    target_key.operation,
                    target_key.action,
                    target_key.urn,
                    canonical_string(&claims)
                ],
            )?;
            audit::append(
                db,
                &util::string(&parent, "tenant")?,
                &json!({
                    "action": "a2a.delegation-issued", "actor": actor,
                    "subject": parent["subject"], "parent_request_id": parent_id,
                    "ticket_id": claims["jti"], "audience": claims["aud"],
                    "operation": target_key.operation,
                    "protocol_action": target_key.action,
                    "urn": target_key.urn,
                    "delegation_chain": actors,
                }),
            )?;
            self.reply(&claims)
        })
    }

    fn reply(&self, claims: &Value) -> Result<Value> {
        Ok(json!({
            "schema": "kgateway.delegation.v1",
            "access_token": format!("kdel.{}", self.sign(claims)),
            "token_type": "Bearer",
            "expires_at": util::integer(claims, "exp")?,
        }))
    }
}

fn has_grant(grants: &Value, operation: &str, urn: &str) -> bool {
    grants
        .get(operation)
        .and_then(Value::as_array)
        .is_some_and(|resources| {
            resources
                .iter()
                .any(|resource| resource.as_str() == Some(urn))
        })
}

fn live_credential(db: &Connection, subject: &str, now: OffsetDateTime) -> Result<Value> {
    let row = db
        .query_row(
            "SELECT entry FROM credentials WHERE subject = ?1 AND expires_at > ?2
         AND NOT EXISTS (SELECT 1 FROM revocations WHERE subject = ?1)",
            params![subject, isoformat(now)],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let Some(row) = row else {
        return Err(Error::conflict("delegation subject is unavailable"));
    };
    Ok(serde_json::from_str(&row)?)
}

pub fn issued(db: &Connection, ticket: &str) -> Result<Value> {
    let row = db
        .query_row(
            "SELECT claims FROM delegation_grants WHERE id = ?1",
            [ticket],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let Some(row) = row else {
        return Err(Error::conflict("delegation ticket is unavailable"));
    };
    Ok(serde_json::from_str(&row)?)
}

pub fn consume(db: &Connection, event: &Value, credential: &Value, route: &Value) -> Result<Value> {
    let ticket = util::canonical_uuid_str(&util::string(event, "delegation_ticket")?)?;
    let claims = issued(db, &ticket)?;
    if route.get("accept_delegation").and_then(Value::as_bool) != Some(true)
        || util::integer(&claims, "exp")? <= timestamp().unix_timestamp()
        || claims.get("sub") != event.get("subject")
        || claims.get("generation") != credential.get("generation")
        || claims.get("aud") != route.get("audience")
        || claims.get("action") != event.get("protocol_action")
        || [
            "tenant",
            "project",
            "env",
            "trace_id",
            "method",
            "path",
            "operation",
            "urn",
        ]
        .iter()
        .any(|name| event.get(*name) != claims.get(*name))
    {
        return Err(Error::conflict(
            "delegation grant does not authorize this admission",
        ));
    }
    let changed = db.execute(
        "UPDATE delegation_grants SET used_request = ?1 WHERE id = ?2 AND used_request IS NULL",
        params![util::string(event, "request_id")?, ticket],
    )?;
    if changed != 1 {
        return Err(Error::conflict(
            "delegation grant has already been consumed",
        ));
    }
    Ok(json!({
        "parent_request_id": claims["parent_request_id"],
        "delegation_chain": claims["chain"],
        "on_behalf_of": claims["sub"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_delegation_scope_enforces_intersection_cycle_depth_and_grants() {
        let cap_b = Target::new("op.b".into(), "send".into(), "urn:plat:b".into());
        let cap_c = Target::new("op.c".into(), "send".into(), "urn:plat:c".into());
        let cap_d = Target::new("op.d".into(), "send".into(), "urn:plat:d".into());

        let source_limits = BTreeSet::from([cap_b.clone(), cap_c.clone()]);
        let prior_remaining = BTreeSet::from([cap_b.clone(), cap_d.clone()]);

        // Intersection only contains cap_b; requesting cap_c must fail.
        assert!(narrow_delegation_scope(
            &source_limits,
            Some(&prior_remaining),
            &[json!("agent-a")],
            "agent-b",
            "agent-c",
            &cap_c,
            |_, _| true,
        )
        .is_err());

        // Cycle back to agent-a in chain is rejected.
        assert!(narrow_delegation_scope(
            &source_limits,
            Some(&prior_remaining),
            &[json!("agent-a")],
            "agent-b",
            "agent-a",
            &cap_b,
            |_, _| true,
        )
        .is_err());

        // Exceeding MAX_DEPTH (4) is rejected.
        assert!(narrow_delegation_scope(
            &source_limits,
            None,
            &[json!("a1"), json!("a2"), json!("a3"), json!("a4")],
            "a5",
            "dest",
            &cap_b,
            |_, _| true,
        )
        .is_err());

        // Valid hop removes consumed target and retains granted remainder.
        let narrowed = narrow_delegation_scope(
            &source_limits,
            None,
            &[json!("agent-a")],
            "agent-b",
            "agent-c",
            &cap_b,
            |op, _| op == "op.b" || op == "op.c",
        )
        .unwrap();
        assert_eq!(narrowed.actors, vec![json!("agent-a"), json!("agent-b")]);
        assert_eq!(narrowed.remaining, vec![cap_c]);
    }
}

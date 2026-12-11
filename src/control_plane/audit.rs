//! Append-only tenant audit chains and sensitive-admission receipts.

use crate::control_plane::{
    budget_window, delegation,
    json::canonical_string,
    registry::sha256_hex,
    state::State,
    util::{self, field, isoformat, object, timestamp},
    vault, Error, Result,
};
use crate::protocol_name;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

pub const SCHEMA: &str = "kfik.audit.v1";
pub const EMPTY_HEAD: &str = "0000000000000000000000000000000000000000000000000000000000000000";
static TRACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{32}$").unwrap());

pub type BudgetScope = (String, String, Option<String>, Option<String>);

pub fn append(db: &Connection, tenant: &str, event: &Value) -> Result<Value> {
    let tip = db.query_row(
        "SELECT sequence, digest FROM tenant_audit WHERE tenant = ?1 ORDER BY sequence DESC LIMIT 1",
        [tenant],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
    ).optional()?;
    let (previous_sequence, previous_digest) = tip.unwrap_or((0, EMPTY_HEAD.to_owned()));
    let sequence = previous_sequence + 1;
    let mut payload = object(event)?.clone();
    payload.insert("schema".into(), json!(SCHEMA));
    if payload
        .get("at")
        .and_then(Value::as_str)
        .is_none_or(|at| at.is_empty())
    {
        payload.insert("at".into(), json!(isoformat(timestamp())));
    }
    let payload = Value::Object(payload);
    let canonical = canonical_string(&payload);
    let prefix = format!("{SCHEMA}\0{tenant}\0{sequence}\0{previous_digest}\0");
    let digest = sha256_hex(format!("{prefix}{canonical}").as_bytes());
    db.execute(
        "INSERT INTO tenant_audit (tenant, sequence, previous, digest, event) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![tenant, sequence, previous_digest, digest, canonical],
    )?;
    db.execute(
        "INSERT INTO tenant_audit_heads (tenant, sequence) VALUES (?1, ?2)
         ON CONFLICT (tenant) DO UPDATE SET sequence = excluded.sequence",
        params![tenant, sequence],
    )?;
    Ok(json!({"sequence": sequence, "digest": digest}))
}

pub fn append_event(db: &Connection, event: &crate::domain::DomainEvent) -> Result<Value> {
    append(db, event.tenant(), &event.to_audit_value())
}

pub fn read_page(state: &State, tenant: &str, after: i64, limit: i64) -> Result<Value> {
    state.with_write(|db| {
        let receipt = append(
            db,
            tenant,
            &json!({
                "action": "audit.read", "actor": "auditor", "after": after
            }),
        )?;
        let mut statement = db.prepare(
            "SELECT sequence, previous, digest, event FROM tenant_audit
             WHERE tenant = ?1 AND sequence > ?2 ORDER BY sequence LIMIT ?3",
        )?;
        let rows = statement.query_map(params![tenant, after, limit], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (sequence, previous, digest, event) = row?;
            events.push(json!({
                "sequence": sequence, "previous": previous, "digest": digest,
                "event": serde_json::from_str::<Value>(&event)?
            }));
        }
        Ok(json!({
            "schema": SCHEMA, "tenant": tenant, "read_receipt": receipt, "events": events
        }))
    })
}

pub fn matches_admission_target(route: &Value, event: &Value) -> Result<bool> {
    if field(route, "method")? != field(event, "method")? {
        return Ok(false);
    }
    let query = event.get("query");
    let path = util::string(route, "path")?;
    let resource = field(route, "resource")?;
    if resource.get("kind").and_then(Value::as_str) != Some("maas-asset") {
        return Ok(
            query.is_none() && Some(path.as_str()) == event.get("path").and_then(Value::as_str)
        );
    }
    if let Some(query) = query {
        let operation = util::string(event, "operation")?;
        if !["maas.files.list", "maas.batches.list"].contains(&operation.as_str()) {
            return Ok(false);
        }
        let mut allowed: BTreeSet<&str> = ["after", "limit", "order"].into_iter().collect();
        if operation == "maas.files.list" {
            allowed.insert("purpose");
        }
        let query = query
            .as_str()
            .ok_or_else(|| Error::contract("invalid query"))?;
        if query.is_empty() || query.len() > 256 {
            return Ok(false);
        }
        let valid_value = Regex::new(r"^[A-Za-z0-9_-]*$").unwrap();
        for field in query.split('&') {
            let Some((key, value)) = field.split_once('=') else {
                return Ok(false);
            };
            if !allowed.remove(key) || !valid_value.is_match(value) {
                return Ok(false);
            }
        }
    }
    if !path.contains("{id}") {
        return Ok(Some(path.as_str()) == event.get("path").and_then(Value::as_str));
    }
    let (prefix, suffix) = path.split_once("{id}").unwrap();
    let id_prefix = if resource.get("urn").and_then(Value::as_str) == Some("urn:plat:maas:files") {
        "file-"
    } else {
        "batch_"
    };
    let pattern = format!(
        "^{}{}[0-9a-f]{{24}}{}$",
        regex::escape(prefix),
        id_prefix,
        regex::escape(suffix)
    );
    Ok(Regex::new(&pattern).unwrap().is_match(
        event
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    ))
}

pub fn confirm_admission(
    state: &State,
    replica: &str,
    event: &Value,
    routes: &BTreeMap<String, Value>,
    budget_scopes: &BTreeSet<BudgetScope>,
    consume_delegation: bool,
) -> Result<Value> {
    let required = [
        "schema",
        "gateway_id",
        "request_id",
        "reservation_id",
        "lease_id",
        "subject",
        "tenant",
        "project",
        "env",
        "trace_id",
        "method",
        "path",
        "operation",
        "urn",
        "protocol_action",
    ];
    let optional = [
        "query",
        "vault_provider",
        "audience",
        "credential_generation",
        "delegation_ticket",
        "scope_lease_ids",
    ];
    util::exact_fields(event, &required, &optional)?;
    let schema = event.get("schema").and_then(Value::as_str);
    if !protocol_name::matches(schema, "kfik.audit-admission.v1")
        || event.get("gateway_id").and_then(Value::as_str) != Some(replica)
        || !event.get("path").is_some_and(Value::is_string)
        || event.get("query").is_some_and(|query| !query.is_string())
        || !TRACE.is_match(
            event
                .get("trace_id")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )
    {
        return Err(Error::contract("invalid sensitive admission context"));
    }
    for name in ["request_id", "reservation_id", "lease_id", "subject"] {
        util::canonical_uuid_str(&util::string(event, name)?)?;
    }
    let operation = util::string(event, "operation")?;
    let route = routes.get(&operation);
    if route.is_none()
        || !route
            .unwrap()
            .get("requires_audit_receipt")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || !matches_admission_target(route.unwrap(), event)?
        || route.unwrap().get("vault_provider") != event.get("vault_provider")
        || event.get("vault_provider").is_some_and(|provider| {
            provider
                .as_str()
                .is_none_or(|provider| !util::valid_id(provider))
        })
    {
        return Err(Error::contract(
            "operation is not configured for sensitive admission",
        ));
    }
    let route = route.unwrap();
    let delegation_route = route
        .get("delegate_to")
        .and_then(Value::as_array)
        .is_some_and(|targets| !targets.is_empty())
        || route
            .get("accept_delegation")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    if delegation_route {
        if !consume_delegation
            || event.get("audience").is_none()
            || event.get("credential_generation").is_none()
            || event.get("audience") != route.get("audience")
            || event
                .get("credential_generation")
                .and_then(Value::as_i64)
                .is_none()
        {
            return Err(Error::contract("invalid A2A delegation admission context"));
        }
    } else if event.get("audience").is_some()
        || event.get("credential_generation").is_some()
        || event.get("delegation_ticket").is_some()
    {
        return Err(Error::contract("operation has no delegation policy"));
    }
    let request = util::string(event, "request_id")?;
    let canonical = canonical_string(event);
    state.with_write(|db| {
        let replay = db
            .query_row(
                "SELECT request, receipt FROM audit_admissions WHERE id = ?1",
                [&request],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        if replay
            .as_ref()
            .is_some_and(|(stored, _)| stored != &canonical)
        {
            return Err(Error::contract("sensitive request ID was reused"));
        }
        let provider = route.get("vault_provider").and_then(Value::as_str);
        if provider.is_none() {
            if let Some((_, receipt)) = &replay {
                return Ok(serde_json::from_str(receipt)?);
            }
        }
        let now = timestamp();
        let scope = (
            util::string(event, "tenant")?,
            operation.clone(),
            util::string(event, "project")?,
        );
        let required_leases = [
            None,
            event.get("env").and_then(Value::as_str).map(str::to_owned),
        ]
        .iter()
        .filter(|env| {
            budget_scopes.contains(&(
                scope.0.clone(),
                scope.1.clone(),
                Some(scope.2.clone()),
                (*env).clone(),
            ))
        })
        .count();
        if replay.is_none()
            && !budget_window::matches_leases(db, replica, event, now, required_leases)?
        {
            return Err(Error::contract(
                "audit admission does not match an issued lease",
            ));
        }
        let key = db
            .query_row(
                "SELECT c.entry FROM credentials c WHERE c.subject = ?1 AND c.expires_at > ?2
             AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.subject = c.subject)",
                params![util::string(event, "subject")?, isoformat(now)],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(key) = key else {
            return Err(Error::contract("audit admission subject is unavailable"));
        };
        let credential: Value = serde_json::from_str(&key)?;
        if ["tenant", "project", "env"]
            .iter()
            .any(|name| event.get(*name) != credential.get(*name))
            || credential
                .get("grants")
                .and_then(Value::as_object)
                .and_then(|grants| grants.get(&operation))
                .and_then(Value::as_array)
                .is_none_or(|resources| {
                    !resources.contains(field(event, "urn").unwrap_or(&Value::Null))
                })
        {
            return Err(Error::contract(
                "audit admission exceeds the subject's scope",
            ));
        }
        if delegation_route && event.get("credential_generation") != credential.get("generation") {
            return Err(Error::contract("delegation credential generation changed"));
        }
        let authority = if event.get("delegation_ticket").is_some() {
            delegation::consume(db, event, &credential, route)?
        } else {
            json!({})
        };
        let mut binding = None;
        if let Some(provider) = provider {
            let scope = crate::domain::VaultScope::from_parts(
                util::string(event, "tenant")?,
                util::string(&credential, "org")?,
                util::string(event, "project")?,
                util::string(event, "env")?,
                provider,
            )?;
            let audience = util::string(route, "audience")?;
            let active = vault::active_binding(db, &scope, &audience, now)?;
            if let Some((_, receipt)) = &replay {
                let receipt: Value = serde_json::from_str(receipt)?;
                if receipt.get("vault_binding") != Some(&active) {
                    return Err(Error::conflict("vault binding has changed since admission"));
                }
                return Ok(receipt);
            }
            vault::reserve_binding(
                db,
                &request,
                &util::string(event, "subject")?,
                &scope,
                &audience,
                &active,
                now,
            )?;
            binding = Some(active);
        }
        let mut audit_event = object(event)?.clone();
        audit_event.remove("schema");
        audit_event.insert("action".into(), json!("request.sensitive-admission"));
        audit_event.insert("actor".into(), json!(replica));
        for (name, value) in object(&authority)? {
            audit_event.insert(name.clone(), value.clone());
        }
        if let Some(binding) = &binding {
            audit_event.insert("vault_binding".into(), binding.clone());
        }
        let audit = append(
            db,
            &util::string(event, "tenant")?,
            &Value::Object(audit_event),
        )?;
        let mut receipt = Map::new();
        let receipt_schema = if protocol_name::is_legacy(schema) {
            "kgateway.audit-receipt.v1"
        } else {
            "kfik.audit-receipt.v1"
        };
        receipt.insert("schema".into(), json!(receipt_schema));
        receipt.insert("gateway_id".into(), json!(replica));
        receipt.insert("request_id".into(), json!(request));
        receipt.insert("sequence".into(), audit["sequence"].clone());
        receipt.insert("digest".into(), audit["digest"].clone());
        if let Some(binding) = binding {
            receipt.insert("vault_binding".into(), binding);
        }
        let receipt = Value::Object(receipt);
        db.execute(
            "INSERT INTO audit_admissions VALUES (?1, ?2, ?3)",
            params![request, canonical, canonical_string(&receipt)],
        )?;
        Ok(receipt)
    })
}

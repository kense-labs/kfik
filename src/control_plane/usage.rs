//! Validate, persist, and acknowledge ordered replica usage and MaaS events.

use crate::control_plane::{
    audit, budget_window,
    json::{canonical_string, default_sorted},
    registry::sha256_hex,
    state::State,
    util::{self, field, object, parse_time},
    Error, Result,
};
use crate::protocol_name;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use uuid::Uuid;

pub const BATCH_CREATE: &str = "maas.batches.create";
pub const BATCH_URN: &str = "urn:plat:maas:batches";
const MODEL_URN: &str = "urn:plat:maas:model:";
const EVENT_SCHEMA: &str = "kfik.platform-usage.v1";
const MAAS_SCHEMA: &str = "kfik.maas-usage.v1";

pub fn canonical_uuid(value: &Value) -> Result<String> {
    util::canonical_uuid(value)
}

fn cursor(value: &Value) -> Result<(String, i64)> {
    util::exact_fields(value, &["boot_epoch", "sequence"], &[])?;
    let epoch = canonical_uuid(field(value, "boot_epoch")?)?;
    let sequence = util::integer(value, "sequence")?;
    if !(0..i64::MAX).contains(&sequence) {
        return Err(Error::contract("invalid usage sequence"));
    }
    Ok((epoch, sequence))
}

fn continues(previous: Option<&(String, i64)>, current: &(String, i64)) -> bool {
    if let Some(previous) = previous {
        if current.0 == previous.0 {
            return current.1 == previous.1 + 1;
        }
    }
    current.1 == 1
}

pub fn ingest(state: &State, replica: &str, batch: &Value) -> Result<Value> {
    util::exact_fields(
        batch,
        &["schema", "gateway_id", "batch_id", "records"],
        &["after"],
    )?;
    let receipt_schema = match batch.get("schema").and_then(Value::as_str) {
        Some("kfik.usage-batch.v1") => "kfik.usage-batch-receipt.v1",
        Some("kgateway.usage-batch.v1") => "kgateway.usage-batch-receipt.v1",
        Some("a3s.gateway.usage-batch.v1") => "a3s.gateway.usage-batch-receipt.v1",
        _ => return Err(Error::contract("invalid usage batch")),
    };
    if batch.get("gateway_id").and_then(Value::as_str) != Some(replica) {
        return Err(Error::contract("invalid usage batch"));
    }
    let batch_id = canonical_uuid(field(batch, "batch_id")?)?;
    let records = field(batch, "records")?
        .as_array()
        .ok_or_else(|| Error::contract("invalid usage batch size"))?;
    if records.is_empty() || records.len() > 1024 {
        return Err(Error::contract("invalid usage batch size"));
    }
    let after = match batch.get("after") {
        None | Some(Value::Null) => None,
        Some(value) => Some(cursor(value)?),
    };
    let digest = sha256_hex(default_sorted(batch).as_bytes());
    let receipt = json!({
        "schema": receipt_schema, "gateway_id": replica, "batch_id": batch_id,
        "acknowledged_through": field(records.last().unwrap(), "cursor")?.clone()
    });
    state.with_write(|db| {
        let replay = db
            .query_row(
                "SELECT digest, receipt FROM usage_receipts WHERE replica = ?1 AND id = ?2",
                params![replica, batch_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        if let Some((stored_digest, stored_receipt)) = replay {
            if stored_digest != digest {
                return Err(Error::conflict("usage batch identity was reused"));
            }
            return Ok(serde_json::from_str(&stored_receipt)?);
        }
        if let Some(after) = &after {
            if position_at(db, replica, after)?.is_none() {
                return Err(Error::conflict("usage batch follows an unknown cursor"));
            }
        }
        let mut tip = db
            .query_row(
                "SELECT epoch, seq FROM usage_tips WHERE replica = ?1",
                [replica],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        let mut previous = after.clone();
        for record in records {
            let current = cursor(field(record, "cursor")?)?;
            if !continues(previous.as_ref(), &current) {
                return Err(Error::conflict("usage batch is discontinuous"));
            }
            let existing = position_at(db, replica, &current)?;
            let event_id = canonical_uuid(field(record, "event_id")?)?;
            if existing.is_none() {
                if previous.as_ref() != tip.as_ref() || !continues(tip.as_ref(), &current) {
                    return Err(Error::conflict(
                        "usage event cannot advance the durable cursor",
                    ));
                }
            } else if existing.as_deref() != Some(event_id.as_str()) {
                return Err(Error::conflict("usage cursor points to a different event"));
            }
            store_event(db, replica, &event_id, record)?;
            if existing.is_none() {
                if current.1 == 1 {
                    let epoch = db
                        .query_row(
                            "SELECT 1 FROM usage_positions WHERE replica = ?1 AND epoch = ?2",
                            params![replica, current.0],
                            |row| row.get::<_, i64>(0),
                        )
                        .optional()?;
                    if epoch.is_some() {
                        return Err(Error::conflict("usage epoch has already ended"));
                    }
                }
                db.execute(
                    "INSERT INTO usage_positions VALUES (?1, ?2, ?3, ?4)",
                    params![replica, current.0, current.1, event_id],
                )?;
                tip = Some(current.clone());
            }
            previous = Some(current);
        }
        let tip = tip.ok_or_else(|| Error::conflict("usage batch has no durable tip"))?;
        db.execute(
            "INSERT OR REPLACE INTO usage_tips VALUES (?1, ?2, ?3)",
            params![replica, tip.0, tip.1],
        )?;
        db.execute(
            "INSERT INTO usage_receipts VALUES (?1, ?2, ?3, ?4)",
            params![replica, batch_id, digest, canonical_string(&receipt)],
        )?;
        Ok(receipt)
    })
}

fn position_at(db: &Connection, replica: &str, position: &(String, i64)) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT event_id FROM usage_positions WHERE replica = ?1 AND epoch = ?2 AND seq = ?3",
            params![replica, position.0, position.1],
            |row| row.get(0),
        )
        .optional()?)
}

pub fn ingest_maas(state: &State, event: &Value) -> Result<Value> {
    let context_keys = [
        "request_id",
        "reservation_id",
        "trace_id",
        "tenant",
        "project",
        "env",
        "operation",
        "urn",
    ];
    let mut required = context_keys.to_vec();
    required.extend(["schema", "status", "outcome", "tokens"]);
    util::exact_fields(event, &required, &["batch_line"])?;
    let schema = event.get("schema").and_then(Value::as_str);
    if !protocol_name::matches(schema, MAAS_SCHEMA) {
        return Err(Error::contract("invalid MaaS usage event fields"));
    }
    let request = canonical_uuid(field(event, "request_id")?)?;
    let reservation = canonical_uuid(field(event, "reservation_id")?)?;
    let operation = util::string(event, "operation")?;
    let urn = util::string(event, "urn")?;
    if ![
        "maas.chat.create",
        "maas.completions.create",
        "maas.embeddings.create",
    ]
    .contains(&operation.as_str())
        || !urn.starts_with(MODEL_URN)
    {
        return Err(Error::contract(
            "MaaS usage requires a registered model operation",
        ));
    }
    let parent = event.get("batch_line");
    let mut parent_request = request.clone();
    if let Some(parent) = parent {
        util::exact_fields(parent, &["request_id", "reservation_id", "line"], &[])?;
        parent_request = canonical_uuid(field(parent, "request_id")?)?;
        let parent_reservation = canonical_uuid(field(parent, "reservation_id")?)?;
        let line = util::integer(parent, "line")?;
        if !(1..=50000).contains(&line)
            || Uuid::new_v5(
                &Uuid::parse_str(&parent_request)?,
                line.to_string().as_bytes(),
            )
            .to_string()
                != request
            || Uuid::new_v5(
                &Uuid::parse_str(&parent_reservation)?,
                line.to_string().as_bytes(),
            )
            .to_string()
                != reservation
        {
            return Err(Error::contract("invalid derived batch line identity"));
        }
    }
    let status = util::integer(event, "status")?;
    if status != 0 && !(100..=599).contains(&status) {
        return Err(Error::contract("invalid MaaS response status"));
    }
    if ![
        "ok",
        "upstream_error",
        "client_closed",
        "truncated",
        "unknown",
        "not-dispatched",
    ]
    .contains(
        &event
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    ) {
        return Err(Error::contract("invalid MaaS usage terminal outcome"));
    }
    let tokens = field(event, "tokens")?;
    if !tokens.is_null() {
        let tokens = object(tokens)?;
        if !tokens.contains_key("prompt")
            || !tokens.contains_key("completion")
            || tokens
                .keys()
                .any(|key| !["prompt", "completion", "cached"].contains(&key.as_str()))
            || tokens.values().any(|value| {
                value
                    .as_i64()
                    .is_none_or(|value| !(0..i64::MAX).contains(&value))
            })
        {
            return Err(Error::contract("invalid MaaS token dimensions"));
        }
    }
    let payload = default_sorted(event);
    state.with_write(|db| {
        let row = db
            .query_row(
                "SELECT payload FROM usage_events WHERE id = ?1 AND kind = 'request-started'",
                [&parent_request],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let Some(row) = row else {
            return Err(Error::conflict("MaaS usage is waiting for gateway start"));
        };
        let start: Value = serde_json::from_slice(&row)?;
        if let Some(parent) = parent {
            let models = start.get("batch_models").and_then(Value::as_array);
            if start.get("operation").and_then(Value::as_str) != Some(BATCH_CREATE)
                || start.get("urn").and_then(Value::as_str) != Some(BATCH_URN)
                || start.get("reservation_id") != parent.get("reservation_id")
                || util::integer(parent, "line")?
                    > start
                        .get("reserved_requests")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                || models.is_none_or(|models| {
                    !models
                        .iter()
                        .any(|model| model.as_str() == Some(&urn[MODEL_URN.len()..]))
                })
                || ["trace_id", "tenant", "project", "env"]
                    .iter()
                    .any(|key| event.get(*key) != start.get(*key))
            {
                return Err(Error::conflict(
                    "MaaS usage line does not match its batch reservation",
                ));
            }
        } else if context_keys
            .iter()
            .any(|key| event.get(*key) != start.get(*key))
        {
            return Err(Error::conflict(
                "MaaS usage context does not match its gateway start",
            ));
        }
        let existing = db.query_row(
            "SELECT payload FROM maas_usage_events WHERE request_id = ?1 OR reservation_id = ?2",
            params![request, reservation],
            |row| row.get::<_, String>(0),
        ).optional()?;
        if let Some(existing) = existing {
            let old: Value = serde_json::from_str(&existing)?;
            if &old != event {
                return Err(Error::conflict(
                    "MaaS usage event conflicts with an existing terminal",
                ));
            }
        } else {
            db.execute(
                "INSERT INTO maas_usage_events VALUES (?1, ?2, ?3)",
                params![request, reservation, payload],
            )?;
            let mut audit_event = Map::new();
            audit_event.insert("action".into(), json!("maas.usage"));
            audit_event.insert("actor".into(), json!("kstack"));
            for key in [
                "request_id",
                "reservation_id",
                "trace_id",
                "operation",
                "urn",
                "outcome",
            ] {
                audit_event.insert(key.into(), event[key].clone());
            }
            if let Some(parent) = parent {
                audit_event.insert("batch_line".into(), parent.clone());
            }
            audit::append(
                db,
                &util::string(event, "tenant")?,
                &Value::Object(audit_event),
            )?;
        }
        let receipt_schema = if protocol_name::is_legacy(schema) {
            "kgateway.maas-usage-receipt.v1"
        } else {
            "kfik.maas-usage-receipt.v1"
        };
        Ok(json!({"schema": receipt_schema, "request_id": request}))
    })
}

pub fn store_event(db: &Connection, replica: &str, event_id: &str, record: &Value) -> Result<()> {
    util::exact_fields(
        record,
        &["cursor", "event_id", "payload_base64", "payload_sha256"],
        &[],
    )?;
    let payload = STANDARD
        .decode(util::string(record, "payload_base64")?)
        .map_err(|_| Error::contract("invalid usage payload encoding"))?;
    let digest = sha256_hex(&payload);
    if digest != util::string(record, "payload_sha256")? {
        return Err(Error::contract("usage payload digest does not match"));
    }
    let event: Value = serde_json::from_slice(&payload)?;
    if !protocol_name::matches(event.get("schema").and_then(Value::as_str), EVENT_SCHEMA)
        || event.get("event_id").and_then(Value::as_str) != Some(event_id)
    {
        return Err(Error::contract("usage event does not match the record"));
    }
    let existing = db
        .query_row(
            "SELECT replica, digest FROM usage_events WHERE id = ?1",
            [event_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    if let Some(existing) = existing {
        if existing != (replica.to_owned(), digest) {
            return Err(Error::conflict("usage event identity was reused"));
        }
        return Ok(());
    }
    let mut common: BTreeSet<&str> = [
        "schema",
        "kind",
        "event_id",
        "request_id",
        "reservation_id",
        "lease_id",
        "trace_id",
        "tenant",
        "project",
        "env",
        "subject",
        "operation",
        "urn",
        "at",
    ]
    .into_iter()
    .collect();
    if let Some(action) = event.get("action") {
        if action
            .as_str()
            .is_none_or(|action| action.is_empty() || action.chars().count() > 64)
        {
            return Err(Error::contract("invalid protocol action"));
        }
        common.insert("action");
    }
    if event.get("scope_lease_ids").is_some() {
        common.insert("scope_lease_ids");
    }
    if event.get("operation").and_then(Value::as_str) == Some(BATCH_CREATE) {
        let reserved = event.get("reserved_requests").and_then(Value::as_i64);
        let models = event.get("batch_models").and_then(Value::as_array);
        let identifier = Regex::new(r"^[A-Za-z0-9._:-]{1,128}$").unwrap();
        if event.get("urn").and_then(Value::as_str) != Some(BATCH_URN)
            || reserved.is_none_or(|reserved| !(1..=50000).contains(&reserved))
            || models.is_none_or(|models| {
                models.is_empty()
                    || models.len() > 32
                    || models.iter().any(|model| {
                        model
                            .as_str()
                            .is_none_or(|model| !identifier.is_match(model))
                    })
                    || models
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<BTreeSet<_>>()
                        .len()
                        != models.len()
            })
        {
            return Err(Error::contract("invalid batch usage reservation"));
        }
        common.extend(["reserved_requests", "batch_models"]);
    }
    for name in ["request_id", "reservation_id", "lease_id", "subject"] {
        canonical_uuid(field(&event, name)?)?;
    }
    let kind = util::string(&event, "kind")?;
    let mut parent = None;
    if kind == "request-started" {
        if event.get("request_id").and_then(Value::as_str) != Some(event_id)
            || util::value_keys(&event)? != common
        {
            return Err(Error::contract("invalid usage start"));
        }
        if !budget_window::matches_leases(
            db,
            replica,
            &event,
            parse_time(&util::string(&event, "at")?)?,
            0,
        )? {
            return Err(Error::conflict(
                "usage start does not match an issued lease",
            ));
        }
    } else if kind == "request-terminal" {
        let parent_id = canonical_uuid(field(&event, "billing_parent")?)?;
        let start_common = common.clone();
        common.extend(["billing_parent", "status", "outcome", "egress_bytes"]);
        if event.get("request_id").and_then(Value::as_str) != Some(parent_id.as_str())
            || util::value_keys(&event)? != common
        {
            return Err(Error::contract("invalid terminal usage event"));
        }
        if !["succeeded", "failed", "disconnected"].contains(
            &event
                .get("outcome")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ) {
            return Err(Error::contract("invalid terminal usage outcome"));
        }
        if event
            .get("egress_bytes")
            .and_then(Value::as_i64)
            .is_none_or(|value| !(0..i64::MAX).contains(&value))
        {
            return Err(Error::contract("invalid usage byte count"));
        }
        let previous = db.query_row(
            "SELECT payload FROM usage_events WHERE id = ?1 AND replica = ?2 AND kind = 'request-started'",
            params![parent_id, replica],
            |row| row.get::<_, Vec<u8>>(0),
        ).optional()?;
        let Some(previous) = previous else {
            return Err(Error::conflict("usage terminal has no start"));
        };
        let start: Value = serde_json::from_slice(&previous)?;
        if util::value_keys(&start)? != start_common
            || start_common
                .difference(&BTreeSet::from(["at", "kind", "event_id"]))
                .any(|key| event.get(*key) != start.get(*key))
        {
            return Err(Error::conflict("usage terminal changed its start context"));
        }
        if db
            .query_row(
                "SELECT 1 FROM usage_events WHERE parent = ?1",
                [&parent_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .is_some()
        {
            return Err(Error::conflict(
                "usage request already has a terminal event",
            ));
        }
        parent = Some(parent_id);
    } else {
        return Err(Error::contract("invalid usage event kind"));
    }
    db.execute(
        "INSERT INTO usage_events VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![event_id, kind, parent, replica, payload, digest],
    )?;
    let mut audit_event = Map::new();
    audit_event.insert("action".into(), event["kind"].clone());
    audit_event.insert("actor".into(), json!(replica));
    for key in [
        "subject",
        "request_id",
        "reservation_id",
        "trace_id",
        "operation",
        "urn",
        "at",
    ] {
        audit_event.insert(key.into(), event[key].clone());
    }
    audit::append(
        db,
        &util::string(&event, "tenant")?,
        &Value::Object(audit_event),
    )?;
    Ok(())
}

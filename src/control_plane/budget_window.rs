//! Verify that a debit names replica leases for the same operation and scope.

use crate::control_plane::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::collections::BTreeSet;
use time::OffsetDateTime;

pub fn matches_leases(
    db: &Connection,
    replica: &str,
    event: &Value,
    at: OffsetDateTime,
    minimum_scoped_leases: usize,
) -> Result<bool> {
    let scoped_ids = match event.get("scope_lease_ids") {
        None => Vec::new(),
        Some(Value::Array(values)) if (1..=2).contains(&values.len()) => {
            let mut ids = Vec::new();
            for value in values {
                let Some(id) = value.as_str() else {
                    return Ok(false);
                };
                ids.push(id);
            }
            let unique: BTreeSet<_> = ids.iter().copied().collect();
            if unique.len() != ids.len()
                || event
                    .get("lease_id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| unique.contains(id))
            {
                return Ok(false);
            }
            ids
        }
        Some(_) => return Ok(false),
    };
    if scoped_ids.len() < minimum_scoped_leases {
        return Ok(false);
    }
    let cost = event
        .get("reserved_requests")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let lease = db
        .query_row(
            "SELECT leases.window, settings.value, prepared_leases.id IS NOT NULL, leases.requests
         FROM leases LEFT JOIN prepared_leases ON prepared_leases.id = leases.id
         JOIN settings ON settings.key = 'budget_window_seconds'
         WHERE leases.id = ?1 AND replica = ?2 AND tenant = ?3 AND operation = ?4",
            params![
                event
                    .get("lease_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                replica,
                event
                    .get("tenant")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                event
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((window, duration, prepared, requests)) = lease else {
        return Ok(false);
    };
    if requests < cost {
        return Ok(false);
    }
    if (prepared || !scoped_ids.is_empty())
        && !(window <= at.unix_timestamp() && at.unix_timestamp() < window + duration)
    {
        return Ok(false);
    }
    for (id, env) in scoped_ids.iter().zip([
        "",
        event.get("env").and_then(Value::as_str).unwrap_or_default(),
    ]) {
        let found = db
            .query_row(
                "SELECT 1 FROM scoped_leases WHERE id = ?1 AND replica = ?2 AND tenant = ?3
             AND operation = ?4 AND window = ?5 AND project = ?6 AND env = ?7 AND requests >= ?8",
                params![
                    id,
                    replica,
                    event
                        .get("tenant")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    event
                        .get("operation")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    window,
                    event
                        .get("project")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    env,
                    cost
                ],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        if found.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

//! Independent witness contracts for control-plane checkpoints.

use crate::control_plane::{audit_anchor::canonical, registry::sha256_hex, util, Error, Result};
use crate::protocol_name;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

pub const CHECKPOINT: &str = "kfik.control-checkpoint.v1";
pub const STATUS: &str = "kfik.control-checkpoint-status.v1";
pub const CLAIM: &str = "kfik.control-checkpoint-claim.v1";
pub const CHECKPOINT_PATH: &str = "/v1/recovery/checkpoints";
pub const CLAIM_PATH: &str = "/v1/recovery/claim";
static CHALLENGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{32}$").unwrap());
static DIGEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());

pub fn valid_challenge(value: &str) -> bool {
    CHALLENGE.is_match(value)
}

pub fn heads_digest(rows: &[(String, i64, String)]) -> String {
    sha256_hex(&canonical(&serde_json::json!(rows)))
}

pub fn validate_checkpoint(record: &Value) -> Result<()> {
    let fields = ["archive_sha256", "policy_sha256", "audit_heads_sha256"];
    util::exact_fields(
        record,
        &[
            "schema",
            "archive_sha256",
            "policy_sha256",
            "audit_heads_sha256",
        ],
        &[],
    )?;
    if !protocol_name::matches(record.get("schema").and_then(Value::as_str), CHECKPOINT)
        || fields.iter().any(|field| {
            util::string(record, field)
                .map(|value| !DIGEST.is_match(&value))
                .unwrap_or(true)
        })
    {
        return Err(Error::contract("invalid control-plane checkpoint"));
    }
    Ok(())
}

pub fn validate_claim(record: &Value) -> Result<()> {
    util::exact_fields(record, &["schema", "archive_sha256", "destination"], &[])?;
    if !protocol_name::matches(record.get("schema").and_then(Value::as_str), CLAIM)
        || util::string(record, "archive_sha256")
            .map(|value| !DIGEST.is_match(&value))
            .unwrap_or(true)
        || util::string(record, "destination")
            .map(|value| !CHALLENGE.is_match(&value))
            .unwrap_or(true)
    {
        return Err(Error::contract("invalid recovery claim"));
    }
    Ok(())
}

//! Anchor tenant audit entries at an independently operated HTTPS witness.

use crate::control_plane::{
    json::canonical_string,
    registry::sha256_hex,
    state::State,
    util::{field, object, Stop},
    Error, Result,
};
use crate::protocol_name;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{pkcs8::DecodePublicKey, Verifier as _, VerifyingKey};
use regex::Regex;
use reqwest::{blocking::Client, redirect::Policy, Certificate};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::{io::Read as _, path::Path, sync::LazyLock, time::Duration};
use url::Url;

pub const ANCHOR_SCHEMA: &str = "kfik.audit-anchor.v1";
const LEGACY_ANCHOR_SCHEMA: &str = "kgateway.audit-anchor.v1";
pub const RECEIPT_SCHEMA: &str = "kfik.audit-anchor-receipt.v1";
static DIGEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());

#[derive(Clone)]
pub struct AnchorClient {
    pub(crate) endpoint: String,
    pub(crate) token: String,
    pub(crate) public_key: VerifyingKey,
    pub(crate) client: Client,
    interval: u64,
}

pub fn canonical(value: &Value) -> Vec<u8> {
    crate::control_plane::json::canonical(value)
}

pub fn validate(record: &Value) -> Result<()> {
    crate::control_plane::util::exact_fields(
        record,
        &[
            "schema", "tenant", "sequence", "previous", "digest", "event",
        ],
        &[],
    )?;
    if !protocol_name::matches(record.get("schema").and_then(Value::as_str), ANCHOR_SCHEMA) {
        return Err(Error::contract("invalid audit anchor fields"));
    }
    let tenant = crate::control_plane::util::identifier(field(record, "tenant")?)?;
    let sequence = crate::control_plane::util::integer(record, "sequence")?;
    let previous = crate::control_plane::util::string(record, "previous")?;
    let digest = crate::control_plane::util::string(record, "digest")?;
    let event = field(record, "event")?;
    let event_schema = event
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !(0..i64::MAX).contains(&sequence)
        || !DIGEST.is_match(&previous)
        || !DIGEST.is_match(&digest)
        || !event.is_object()
        || !protocol_name::matches(Some(event_schema), crate::control_plane::audit::SCHEMA)
        || (sequence == 1 && previous != crate::control_plane::audit::EMPTY_HEAD)
    {
        return Err(Error::contract("invalid audit anchor context"));
    }
    // Each entry's original schema is part of its digest, including entries already anchored.
    let prefix = format!("{event_schema}\0{tenant}\0{sequence}\0{previous}\0");
    if sha256_hex(&[prefix.as_bytes(), &canonical(event)].concat()) != digest {
        return Err(Error::contract("audit anchor digest mismatch"));
    }
    Ok(())
}

pub fn receipt_body(record: &Value) -> Result<Value> {
    let schema = if record["schema"] == LEGACY_ANCHOR_SCHEMA {
        "kgateway.audit-anchor-receipt.v1"
    } else {
        RECEIPT_SCHEMA
    };
    Ok(json!({
        "schema": schema,
        "tenant": field(record, "tenant")?,
        "sequence": field(record, "sequence")?,
        "digest": field(record, "digest")?,
    }))
}

impl AnchorClient {
    pub fn new(spec: &Value, directory: &Path, token: String) -> Result<Self> {
        let endpoint = crate::control_plane::util::string(spec, "endpoint")?;
        let url = Url::parse(&endpoint)?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/v1/anchors"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::configuration(
                "audit witness must use an explicit HTTPS anchor endpoint",
            ));
        }
        let public_key = std::fs::read_to_string(directory.join(
            crate::control_plane::util::string(spec, "verification_key")?,
        ))?;
        let public_key = VerifyingKey::from_public_key_pem(&public_key)
            .map_err(|_| Error::configuration("audit witness verification key must be Ed25519"))?;
        let ca =
            std::fs::read(directory.join(crate::control_plane::util::string(spec, "ca_file")?))?;
        let ca =
            Certificate::from_pem(&ca).map_err(|error| Error::configuration(error.to_string()))?;
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .add_root_certificate(ca)
            .tls_built_in_root_certs(false)
            .timeout(Duration::from_millis(900))
            .build()
            .map_err(|error| Error::configuration(error.to_string()))?;
        let interval = match spec.get("interval_seconds") {
            Some(value) => value
                .as_i64()
                .ok_or_else(|| Error::configuration("invalid audit anchor interval"))?,
            None => 60,
        };
        if !(1..=3600).contains(&interval) {
            return Err(Error::configuration(
                "audit head anchor interval must be between 1 and 3600 seconds",
            ));
        }
        Ok(Self {
            endpoint,
            token,
            public_key,
            client,
            interval: interval as u64,
        })
    }

    pub fn run(self, state: State, stop: &Stop) {
        while !stop.wait(Duration::from_secs(self.interval)) {
            if let Err(error) = self.sync_heads(&state, stop) {
                tracing::warn!(error = %error, "audit head anchoring deferred");
            }
        }
    }

    pub fn sync_heads(&self, state: &State, stop: &Stop) -> Result<()> {
        let rows = state.with_read(|db| {
            let mut statement = db.prepare(
                "SELECT a.tenant, a.sequence, a.previous, a.digest, a.event
                 FROM tenant_audit_heads h JOIN tenant_audit a ON a.tenant = h.tenant AND a.sequence = h.sequence
                 WHERE h.sequence > h.witnessed ORDER BY h.witnessed, h.tenant LIMIT 32",
            )?;
            let rows = statement.query_map([], |row| Ok((
                row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, String>(2)?,
                row.get::<_, String>(3)?, row.get::<_, String>(4)?,
            )))?.collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })?;
        for (tenant, sequence, previous, digest, event) in rows {
            if stop.is_set() {
                return Ok(());
            }
            self.confirmed_delivery(&tenant, sequence, &previous, &digest, &event)?;
            state.with_write(|db| self.mark_head(db, &tenant, sequence))?;
        }
        Ok(())
    }

    pub fn confirm(&self, state: &State, tenant: &str, receipt: &Value) -> Result<()> {
        let sequence = crate::control_plane::util::integer(receipt, "sequence")?;
        let row = state.with_read(|db| {
            Ok(db.query_row(
                "SELECT previous, digest, event FROM tenant_audit WHERE tenant = ?1 AND sequence = ?2",
                params![tenant, sequence],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
            ).optional()?)
        })?;
        let Some((previous, digest, event)) = row else {
            return Err(Error::Unavailable(
                "audit witness admission record is unavailable".into(),
            ));
        };
        if digest != crate::control_plane::util::string(receipt, "digest")? {
            return Err(Error::Unavailable(
                "audit witness admission record is unavailable".into(),
            ));
        }
        let proof = self.confirmed_delivery(tenant, sequence, &previous, &digest, &event)?;
        state.with_write(|db| {
            db.execute(
                "INSERT OR IGNORE INTO audit_witness_receipts VALUES (?1, ?2, ?3, ?4)",
                params![
                    crate::control_plane::util::string(receipt, "request_id")?,
                    tenant,
                    sequence,
                    canonical_string(&proof)
                ],
            )?;
            self.mark_head(db, tenant, sequence)
        })
    }

    pub fn mark_head(&self, db: &Connection, tenant: &str, sequence: i64) -> Result<()> {
        db.execute(
            "UPDATE tenant_audit_heads SET witnessed = MAX(witnessed, ?1) WHERE tenant = ?2",
            params![sequence, tenant],
        )?;
        Ok(())
    }

    fn confirmed_delivery(
        &self,
        tenant: &str,
        sequence: i64,
        previous: &str,
        digest: &str,
        raw_event: &str,
    ) -> Result<Value> {
        let event: Value = serde_json::from_str(raw_event)?;
        let schema = if protocol_name::is_legacy(event["schema"].as_str()) {
            LEGACY_ANCHOR_SCHEMA
        } else {
            ANCHOR_SCHEMA
        };
        let record = json!({
            "schema": schema, "tenant": tenant, "sequence": sequence,
            "previous": previous, "digest": digest, "event": event,
        });
        self.deliver(&record).map_err(|_| {
            Error::Unavailable("independent audit witness did not confirm the record".into())
        })
    }

    pub fn deliver(&self, record: &Value) -> Result<Value> {
        let response = self
            .client
            .post(&self.endpoint)
            .bearer_auth(&self.token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(canonical(record))
            .send()
            .map_err(|error| Error::Unavailable(error.to_string()))?;
        let status = response.status();
        let mut data = Vec::new();
        response.take(4097).read_to_end(&mut data)?;
        if status != reqwest::StatusCode::OK || data.len() > 4096 {
            return Err(Error::contract("invalid audit witness response"));
        }
        let payload: Value = serde_json::from_slice(&data)?;
        let mut payload = object(&payload)?.clone();
        let proof = payload
            .remove("signature")
            .and_then(|value| value.as_str().map(str::to_owned))
            .ok_or_else(|| Error::contract("invalid audit witness signature"))?;
        let expected = receipt_body(record)?;
        if Value::Object(payload.clone()) != expected {
            return Err(Error::contract("audit witness signed a different record"));
        }
        let signature = STANDARD
            .decode(&proof)
            .map_err(|_| Error::contract("invalid audit witness signature encoding"))?;
        let signature: [u8; 64] = signature
            .try_into()
            .map_err(|_| Error::contract("invalid audit witness signature encoding"))?;
        self.public_key
            .verify(
                &canonical(&expected),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .map_err(|_| Error::contract("invalid audit witness signature"))?;
        let mut result: Map<String, Value> = object(&expected)?.clone();
        result.insert("signature".into(), json!(proof));
        Ok(Value::Object(result))
    }
}

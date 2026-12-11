use crate::control_plane::{Error, Result};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    path::Path,
};
use subtle::ConstantTimeEq;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

pub fn identifier(value: &Value) -> Result<String> {
    value
        .as_str()
        .filter(|value| valid_id(value))
        .map(str::to_owned)
        .ok_or_else(|| Error::contract("invalid identity field"))
}

pub fn valid_id(value: &str) -> bool {
    crate::domain::valid_identifier(value)
}

pub fn object(value: &Value) -> Result<&Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| Error::contract("expected a JSON object"))
}

pub fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value> {
    object(value)?
        .get(name)
        .ok_or_else(|| Error::contract(format!("missing field {name}")))
}

pub fn string(value: &Value, name: &str) -> Result<String> {
    field(value, name)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| Error::contract(format!("{name} must be a string")))
}

pub fn integer(value: &Value, name: &str) -> Result<i64> {
    field(value, name)?
        .as_i64()
        .ok_or_else(|| Error::contract(format!("{name} must be an integer")))
}

pub fn exact_fields(value: &Value, required: &[&str], optional: &[&str]) -> Result<()> {
    let object = object(value)?;
    let required: BTreeSet<_> = required.iter().copied().collect();
    let optional: BTreeSet<_> = optional.iter().copied().collect();
    let actual: BTreeSet<_> = object.keys().map(String::as_str).collect();
    let allowed: BTreeSet<_> = required.union(&optional).copied().collect();
    if !required.is_subset(&actual) || actual.difference(&allowed).next().is_some() {
        return Err(Error::contract(
            "request fields do not match the API contract",
        ));
    }
    Ok(())
}

pub fn canonical_uuid(value: &Value) -> Result<String> {
    let value = value
        .as_str()
        .ok_or_else(|| Error::contract("expected a canonical non-nil UUID"))?;
    canonical_uuid_str(value)
}

pub fn canonical_uuid_str(value: &str) -> Result<String> {
    Ok(crate::domain::CanonicalUuid::parse(value)?
        .as_str()
        .to_owned())
}

pub fn timestamp() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Python's `datetime.isoformat()` uses six fractional digits only when needed.
pub fn isoformat(value: OffsetDateTime) -> String {
    let value = value.to_offset(UtcOffset::UTC);
    let mut output = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        value.year(),
        u8::from(value.month()),
        value.day(),
        value.hour(),
        value.minute(),
        value.second()
    );
    let micros = value.microsecond();
    if micros != 0 {
        output.push_str(&format!(".{micros:06}"));
    }
    output.push_str("+00:00");
    output
}

pub fn now_iso() -> String {
    isoformat(timestamp())
}

pub fn parse_time(value: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map(|value| value.to_offset(UtcOffset::UTC))
        .map_err(|_| Error::contract("invalid RFC3339 timestamp"))
}

pub fn unix_seconds(value: OffsetDateTime) -> i64 {
    value.unix_timestamp()
}

pub fn from_unix(seconds: i64) -> Result<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| Error::contract("timestamp is outside the supported range"))
}

pub fn secret(name: &str) -> Result<String> {
    let token = env::var(name).unwrap_or_default();
    if !(32..=1024).contains(&token.len())
        || !token.bytes().all(|byte| (b'!'..=b'~').contains(&byte))
    {
        return Err(Error::configuration(format!(
            "{name} must hold a printable bearer token of at least 32 bytes"
        )));
    }
    Ok(token)
}

pub fn bearer_matches(headers: &axum::http::HeaderMap, token: &str) -> bool {
    let mut values = headers.get_all(axum::http::header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    value
        .as_bytes()
        .ct_eq(format!("Bearer {token}").as_bytes())
        .into()
}

pub fn load_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

pub fn value_keys(value: &Value) -> Result<BTreeSet<&str>> {
    Ok(object(value)?.keys().map(String::as_str).collect())
}

pub fn parse_query(
    query: &str,
    max_fields: usize,
    keep_blank_values: bool,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut result: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if query.is_empty() {
        return Ok(result);
    }
    let fields: Vec<_> = query.split('&').collect();
    if fields.len() > max_fields {
        return Err(Error::contract("too many query fields"));
    }
    for field in fields {
        let (key, value) = field
            .split_once('=')
            .ok_or_else(|| Error::contract("invalid strict query field"))?;
        let encoded = format!("{key}={value}");
        let mut decoded = url::form_urlencoded::parse(encoded.as_bytes());
        let (key, value) = decoded
            .next()
            .ok_or_else(|| Error::contract("invalid query field"))?;
        if keep_blank_values || !value.is_empty() {
            result
                .entry(key.into_owned())
                .or_default()
                .push(value.into_owned());
        }
    }
    Ok(result)
}

/// Cooperative shutdown with interruptible waits for blocking publisher threads.
pub struct Stop {
    stopped: std::sync::Mutex<bool>,
    wake: std::sync::Condvar,
}

impl Stop {
    pub fn new() -> Self {
        Self {
            stopped: std::sync::Mutex::new(false),
            wake: std::sync::Condvar::new(),
        }
    }

    pub fn set(&self) {
        let mut stopped = self
            .stopped
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *stopped = true;
        self.wake.notify_all();
    }

    pub fn is_set(&self) -> bool {
        *self
            .stopped
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub fn wait(&self, duration: std::time::Duration) -> bool {
        let stopped = self
            .stopped
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if *stopped {
            return true;
        }
        let (stopped, _) = self
            .wake
            .wait_timeout_while(stopped, duration, |stopped| !*stopped)
            .unwrap_or_else(|error| error.into_inner());
        *stopped
    }
}

impl Default for Stop {
    fn default() -> Self {
        Self::new()
    }
}

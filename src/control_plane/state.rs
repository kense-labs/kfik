//! Durable identity, replica allowance, and delivery state.

use crate::control_plane::{
    audit,
    json::canonical_string,
    util::{field, from_unix, integer, isoformat, timestamp},
    vault, Error, Result,
};
use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Argon2, Params, Version,
};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    time::Duration as StdDuration,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const LEASE_PREPARE_SECONDS: i64 = 30;

#[derive(Clone)]
pub struct State {
    path: PathBuf,
}

pub fn fenced_file(state_file: &Path) -> PathBuf {
    PathBuf::from(format!("{}.fenced", state_file.display()))
}

pub fn restore_file(state_file: &Path) -> PathBuf {
    PathBuf::from(format!("{}.restore", state_file.display()))
}

pub struct PrimaryLock {
    _file: File,
    path: PathBuf,
}

impl PrimaryLock {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn primary_lock(path: &Path) -> Result<PrimaryLock> {
    use fs2::FileExt;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let file = options.open(lock_path)?;
    file.try_lock_exclusive()
        .map_err(|_| Error::configuration("control-plane state already has an active writer"))?;
    Ok(PrimaryLock { _file: file, path })
}

impl State {
    pub fn new(path: impl AsRef<Path>, window_seconds: i64) -> Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let path = path.as_ref().to_path_buf();
        let mut options = OpenOptions::new();
        options.write(true).create(true);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let file = options.open(&path)?;
        drop(file);
        #[cfg(unix)]
        if std::fs::metadata(&path)?.permissions().mode() & 0o077 != 0 {
            return Err(Error::configuration(
                "control-plane state must be restricted to its owner",
            ));
        }
        let state = Self { path };
        state.with_db(false, true, |db| {
            db.execute_batch(DDL)?;
            db.execute_batch(vault::DDL)?;
            Ok(())
        })?;
        state.with_write(|db| {
            db.execute(
                "INSERT OR IGNORE INTO settings VALUES ('budget_window_seconds', ?1)",
                [window_seconds],
            )?;
            let stored: i64 = db.query_row(
                "SELECT value FROM settings WHERE key = 'budget_window_seconds'",
                [],
                |row| row.get(0),
            )?;
            if stored != window_seconds {
                return Err(Error::conflict(
                    "budget window must be preserved on state reopen",
                ));
            }
            Ok(())
        })?;
        Ok(state)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn with_read<T>(
        &self,
        operation: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        self.with_db(false, false, operation)
    }

    pub(crate) fn with_write<T>(
        &self,
        operation: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        self.with_db(true, false, operation)
    }

    pub(crate) fn with_db<T>(
        &self,
        write: bool,
        initialize: bool,
        operation: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let db = Connection::open(&self.path)?;
        db.busy_timeout(StdDuration::from_secs(5))?;
        db.execute_batch("PRAGMA synchronous = FULL")?;
        if initialize {
            configure_journal(&db)?;
        } else {
            db.execute_batch(if write { "BEGIN IMMEDIATE" } else { "BEGIN" })?;
        }
        match operation(&db) {
            Ok(value) => {
                if !initialize && !db.is_autocommit() {
                    db.execute_batch("COMMIT")?;
                }
                Ok(value)
            }
            Err(error) => {
                if !initialize && !db.is_autocommit() {
                    let _ = db.execute_batch("ROLLBACK");
                }
                Err(error)
            }
        }
    }

    pub fn create_key(
        &self,
        identity: &Map<String, Value>,
        grants: &Value,
        expires_at: &str,
    ) -> Result<Value> {
        let subject = Uuid::new_v4().to_string();
        let mut random = [0_u8; 12];
        OsRng.fill_bytes(&mut random);
        let prefix = format!("kense_{}", hex(&random));
        let mut secret = [0_u8; 32];
        OsRng.fill_bytes(&mut secret);
        let token = format!("{prefix}.{}", base64_url(&secret));
        let mut salt = [0_u8; 16];
        OsRng.fill_bytes(&mut salt);
        let salt = SaltString::encode_b64(&salt)
            .map_err(|_| Error::configuration("could not encode Argon2 salt"))?;
        let params = Params::new(19456, 2, 1, Some(32))
            .map_err(|error| Error::configuration(error.to_string()))?;
        let verifier = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params)
            .hash_password(token.as_bytes(), &salt)
            .map_err(|error| Error::configuration(error.to_string()))?
            .to_string();
        let mut entry = identity.clone();
        entry.insert("subject".into(), json!(subject));
        entry.insert("generation".into(), json!(1));
        entry.insert("verifier_hash".into(), json!(verifier));
        entry.insert("expires_at".into(), json!(expires_at));
        entry.insert("grants".into(), grants.clone());
        let entry = Value::Object(entry);
        self.with_write(|db| {
            db.execute(
                "INSERT INTO credentials VALUES (?1, ?2, ?3, ?4)",
                params![subject, prefix, canonical_string(&entry), expires_at],
            )?;
            Self::audit(
                db,
                field(&entry, "tenant")?.as_str().unwrap_or_default(),
                "key.created",
                &subject,
            )?;
            Ok(())
        })?;
        Ok(json!({"subject": subject, "key": token, "expires_at": expires_at}))
    }

    pub fn revoke_key(&self, subject: &str) -> Result<bool> {
        self.with_write(|db| {
            let entry: Option<String> = db
                .query_row(
                    "SELECT entry FROM credentials WHERE subject = ?1",
                    [subject],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(entry) = entry else {
                return Ok(false);
            };
            let credential: Value = serde_json::from_str(&entry)?;
            let changed = db.execute(
                "INSERT OR IGNORE INTO revocations (subject, generation) VALUES (?1, ?2)",
                params![
                    subject,
                    crate::control_plane::util::integer(&credential, "generation")?
                ],
            )?;
            if changed != 0 {
                Self::audit(
                    db,
                    field(&credential, "tenant")?.as_str().unwrap_or_default(),
                    "key.revoked",
                    subject,
                )?;
            }
            Ok(true)
        })
    }

    pub fn audit(db: &Connection, tenant: &str, action: &str, subject: &str) -> Result<()> {
        db.execute(
            "INSERT INTO audit (action, subject, at) VALUES (?1, ?2, ?3)",
            params![action, subject, isoformat(timestamp())],
        )?;
        audit::append(
            db,
            tenant,
            &json!({"action": action, "actor": "operator", "subject": subject}),
        )?;
        Ok(())
    }

    pub fn credentials(&self, at: OffsetDateTime) -> Result<BTreeMap<String, Value>> {
        self.with_read(|db| {
            let mut statement = db.prepare(
                "SELECT c.prefix, c.entry FROM credentials c
                 WHERE c.expires_at > ?1
                 AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.subject = c.subject)",
            )?;
            let rows = statement.query_map([isoformat(at)], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut credentials = BTreeMap::new();
            for row in rows {
                let (prefix, entry) = row?;
                credentials.insert(prefix, serde_json::from_str(&entry)?);
            }
            Ok(credentials)
        })
    }

    pub fn revocation_update(
        &self,
        replica: &str,
        remote_sequence: i64,
        at: OffsetDateTime,
    ) -> Result<Value> {
        self.with_write(|db| {
            db.execute(
                "INSERT OR IGNORE INTO revocation_delivery VALUES (?1, 0, 0, NULL, NULL)",
                [replica],
            )?;
            let (mut sequence, mut through, mut pending): (i64, i64, Option<String>) = db.query_row(
                "SELECT sequence, through, pending FROM revocation_delivery WHERE replica = ?1",
                [replica],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            let pending_through: Option<i64> = db.query_row(
                "SELECT pending_through FROM revocation_delivery WHERE replica = ?1",
                [replica],
                |row| row.get(0),
            )?;
            if remote_sequence == sequence + 1 && pending.is_some() {
                sequence = remote_sequence;
                through = pending_through.unwrap_or(through);
                pending = None;
            } else if remote_sequence != sequence {
                return Err(Error::conflict(
                    "replica revocation cursor does not match durable delivery state",
                ));
            }
            if let Some(raw) = &pending {
                let update: Value = serde_json::from_str(raw)?;
                if crate::control_plane::util::parse_time(&crate::control_plane::util::string(&update, "valid_until")?)?
                    > at + Duration::seconds(5)
                {
                    return Ok(update);
                }
            }
            let mut statement = db.prepare(
                "SELECT id, subject, generation FROM revocations WHERE id > ?1 ORDER BY id LIMIT 1025",
            )?;
            let rows = statement.query_map([through], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
            })?.collect::<std::result::Result<Vec<_>, _>>()?;
            let changes = &rows[..rows.len().min(1024)];
            let update = json!({
                "schema": "kgateway.platform-revocations.v1",
                "gateway_id": replica,
                "sequence": sequence + 1,
                "issued_at": isoformat(at),
                "valid_until": isoformat(at + Duration::seconds(75)),
                "more": rows.len() > changes.len(),
                "changes": changes.iter().map(|(_, subject, generation)| json!({
                    "subject": subject, "through_generation": generation
                })).collect::<Vec<_>>(),
            });
            db.execute(
                "UPDATE revocation_delivery SET sequence = ?1, through = ?2, pending = ?3, pending_through = ?4 WHERE replica = ?5",
                params![sequence, through, canonical_string(&update), changes.last().map(|row| row.0).unwrap_or(through), replica],
            )?;
            Ok(update)
        })
    }

    pub fn leases(
        &self,
        replica: &str,
        budgets: &[Value],
        now: OffsetDateTime,
        window_seconds: i64,
    ) -> Result<Vec<Value>> {
        let window = now.unix_timestamp().div_euclid(window_seconds) * window_seconds;
        let now_millis = now.unix_timestamp_nanos().div_euclid(1_000_000) as i64;
        self.with_write(|db| {
            let mut result = window_leases(db, replica, budgets, window, window_seconds, false)?;
            if (window + window_seconds) * 1000 - now_millis <= LEASE_PREPARE_SECONDS * 1000 {
                result.extend(window_leases(
                    db,
                    replica,
                    budgets,
                    window + window_seconds,
                    window_seconds,
                    true,
                )?);
            }
            Ok(result)
        })
    }
}

fn window_leases(
    db: &Connection,
    replica: &str,
    budgets: &[Value],
    window: i64,
    window_seconds: i64,
    prepare: bool,
) -> Result<Vec<Value>> {
    let starts = isoformat(from_unix(window)?);
    let expires = isoformat(from_unix(window + window_seconds)?);
    let mut result = Vec::new();
    for budget in budgets {
        let Some((id, requests, prepared)) = allocate_lease(db, replica, budget, window, prepare)?
        else {
            continue;
        };
        let mut entry = Map::new();
        entry.insert("id".into(), json!(id));
        entry.insert("requests".into(), json!(requests));
        entry.insert("gateway_id".into(), json!(replica));
        entry.insert("tenant".into(), field(budget, "tenant")?.clone());
        entry.insert("operation".into(), field(budget, "operation")?.clone());
        entry.insert("expires_at".into(), json!(expires));
        for name in ["project", "env"] {
            if let Some(value) = crate::control_plane::util::object(budget)?.get(name) {
                entry.insert(name.into(), value.clone());
            }
        }
        if prepared {
            entry.insert("starts_at".into(), json!(starts));
        }
        result.push(Value::Object(entry));
    }
    Ok(result)
}

fn allocate_lease(
    db: &Connection,
    replica: &str,
    budget: &Value,
    window: i64,
    prepare: bool,
) -> Result<Option<(String, i64, bool)>> {
    let scoped = crate::control_plane::util::object(budget)?.contains_key("project");
    let tenant = crate::control_plane::util::string(budget, "tenant")?;
    let operation = crate::control_plane::util::string(budget, "operation")?;
    let project = if scoped {
        crate::control_plane::util::string(budget, "project")?
    } else {
        String::new()
    };
    let env = if scoped {
        crate::control_plane::util::object(budget)?
            .get("env")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    } else {
        String::new()
    };
    let cap = integer(budget, "requests")?;
    let leases = if scoped { "scoped_leases" } else { "leases" };
    if scoped {
        db.execute(
            "INSERT OR IGNORE INTO scoped_budget_windows
             (tenant, operation, window, project, env, hard_limit, granted)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![tenant, operation, window, project, env, cap],
        )?;
    } else {
        db.execute(
            "INSERT OR IGNORE INTO budget_windows (tenant, operation, window, hard_limit, granted)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![tenant, operation, window, cap],
        )?;
    }
    let (hard_limit, granted): (i64, i64) = if scoped {
        db.query_row(
            "SELECT hard_limit, granted FROM scoped_budget_windows
             WHERE tenant = ?1 AND operation = ?2 AND window = ?3 AND project = ?4 AND env = ?5",
            params![tenant, operation, window, project, env],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
    } else {
        db.query_row(
            "SELECT hard_limit, granted FROM budget_windows
             WHERE tenant = ?1 AND operation = ?2 AND window = ?3",
            params![tenant, operation, window],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
    };
    let active_from_window = if scoped {
        "1".to_owned()
    } else {
        format!("EXISTS (SELECT 1 FROM prepared_leases WHERE prepared_leases.id = {leases}.id)")
    };
    let existing = if scoped {
        db.query_row(
            &format!(
                "SELECT id, requests, {active_from_window} FROM scoped_leases
                     WHERE tenant = ?1 AND operation = ?2 AND window = ?3
                     AND project = ?4 AND env = ?5 AND replica = ?6"
            ),
            params![tenant, operation, window, project, env, replica],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?
    } else {
        db.query_row(
            &format!(
                "SELECT id, requests, {active_from_window} FROM leases
                     WHERE tenant = ?1 AND operation = ?2 AND window = ?3 AND replica = ?4"
            ),
            params![tenant, operation, window, replica],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?
    };
    if let Some((id, requests, prepared)) = existing {
        return Ok(Some((id, requests, prepared != 0)));
    }
    let allowance = crate::control_plane::util::object(field(budget, "replicas")?)?
        .get(replica)
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let requests = if hard_limit != cap && granted != 0 {
        0
    } else {
        allowance.min(cap - granted)
    };
    if requests == 0 && !scoped {
        return Ok(None);
    }
    let id = Uuid::new_v4().to_string();
    if scoped {
        db.execute(
            "INSERT INTO scoped_leases
             (tenant, operation, window, project, env, replica, id, requests)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![tenant, operation, window, project, env, replica, id, requests],
        )?;
    } else {
        db.execute(
            "INSERT INTO leases (tenant, operation, window, replica, id, requests)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![tenant, operation, window, replica, id, requests],
        )?;
    }
    if prepare && !scoped {
        db.execute("INSERT INTO prepared_leases VALUES (?1)", [&id])?;
    }
    if requests != 0 {
        if scoped {
            db.execute(
                "UPDATE scoped_budget_windows SET hard_limit = ?6, granted = granted + ?7
                 WHERE tenant = ?1 AND operation = ?2 AND window = ?3 AND project = ?4 AND env = ?5",
                params![tenant, operation, window, project, env, cap, requests],
            )?;
        } else {
            db.execute(
                "UPDATE budget_windows SET hard_limit = ?4, granted = granted + ?5
                 WHERE tenant = ?1 AND operation = ?2 AND window = ?3",
                params![tenant, operation, window, cap, requests],
            )?;
        }
    }
    Ok(Some((id, requests, scoped || prepare)))
}

pub(crate) fn configure_journal(db: &Connection) -> Result<()> {
    let version = rusqlite::version();
    let mut parts = version
        .split('.')
        .filter_map(|part| part.parse::<u32>().ok());
    let version = (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    );
    let wal_safe = version >= (3, 51, 3)
        || (version.0 == 3 && version.1 == 50 && version.2 >= 7)
        || (version.0 == 3 && version.1 == 44 && version.2 >= 6);
    let mode = if wal_safe { "WAL" } else { "DELETE" };
    let actual: String = db.query_row(&format!("PRAGMA journal_mode = {mode}"), [], |row| {
        row.get(0)
    })?;
    if !actual.eq_ignore_ascii_case(mode) {
        return Err(Error::configuration(format!(
            "SQLite did not enter journal mode {mode}"
        )));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    URL_SAFE_NO_PAD.encode(bytes)
}

const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY, value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS credentials (
    subject TEXT PRIMARY KEY, prefix TEXT NOT NULL UNIQUE,
    entry TEXT NOT NULL, expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocations (
    id INTEGER PRIMARY KEY, subject TEXT NOT NULL UNIQUE,
    generation INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS revocation_delivery (
    replica TEXT PRIMARY KEY, sequence INTEGER NOT NULL,
    through INTEGER NOT NULL, pending TEXT, pending_through INTEGER
);
CREATE TABLE IF NOT EXISTS budget_windows (
    tenant TEXT NOT NULL, operation TEXT NOT NULL, window INTEGER NOT NULL,
    hard_limit INTEGER NOT NULL, granted INTEGER NOT NULL,
    PRIMARY KEY (tenant, operation, window)
);
CREATE TABLE IF NOT EXISTS leases (
    tenant TEXT NOT NULL, operation TEXT NOT NULL, window INTEGER NOT NULL,
    replica TEXT NOT NULL, id TEXT NOT NULL UNIQUE, requests INTEGER NOT NULL,
    PRIMARY KEY (tenant, operation, window, replica)
);
CREATE TABLE IF NOT EXISTS prepared_leases (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS scoped_budget_windows (
    tenant TEXT NOT NULL, operation TEXT NOT NULL, window INTEGER NOT NULL,
    project TEXT NOT NULL, env TEXT NOT NULL,
    hard_limit INTEGER NOT NULL, granted INTEGER NOT NULL,
    PRIMARY KEY (tenant, operation, window, project, env)
);
CREATE TABLE IF NOT EXISTS scoped_leases (
    tenant TEXT NOT NULL, operation TEXT NOT NULL, window INTEGER NOT NULL,
    project TEXT NOT NULL, env TEXT NOT NULL, replica TEXT NOT NULL,
    id TEXT NOT NULL UNIQUE, requests INTEGER NOT NULL,
    PRIMARY KEY (tenant, operation, window, project, env, replica)
);
CREATE TABLE IF NOT EXISTS usage_events (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, parent TEXT,
    replica TEXT NOT NULL, payload BLOB NOT NULL, digest TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS usage_one_terminal
    ON usage_events (parent) WHERE parent IS NOT NULL;
CREATE TABLE IF NOT EXISTS usage_positions (
    replica TEXT NOT NULL, epoch TEXT NOT NULL, seq INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    PRIMARY KEY (replica, epoch, seq)
);
CREATE TABLE IF NOT EXISTS usage_tips (
    replica TEXT PRIMARY KEY, epoch TEXT NOT NULL, seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_receipts (
    replica TEXT NOT NULL, id TEXT NOT NULL, digest TEXT NOT NULL,
    receipt TEXT NOT NULL, PRIMARY KEY (replica, id)
);
CREATE TABLE IF NOT EXISTS maas_usage_events (
    request_id TEXT PRIMARY KEY, reservation_id TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS maas_batch_reports (
    report_id TEXT PRIMARY KEY, payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS maas_batches (
    batch_id TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE,
    revision INTEGER NOT NULL, status TEXT NOT NULL,
    completed INTEGER NOT NULL, failed INTEGER NOT NULL, total INTEGER NOT NULL,
    reserved_requests INTEGER NOT NULL, attempts INTEGER, unused_requests INTEGER
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, action TEXT NOT NULL,
    subject TEXT NOT NULL, at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tenant_audit (
    tenant TEXT NOT NULL, sequence INTEGER NOT NULL, previous TEXT NOT NULL,
    digest TEXT NOT NULL, event TEXT NOT NULL, PRIMARY KEY (tenant, sequence)
);
CREATE TABLE IF NOT EXISTS tenant_audit_heads (
    tenant TEXT PRIMARY KEY, sequence INTEGER NOT NULL, witnessed INTEGER NOT NULL DEFAULT 0
);
INSERT INTO tenant_audit_heads (tenant, sequence)
    SELECT tenant, MAX(sequence) FROM tenant_audit GROUP BY tenant
    ON CONFLICT (tenant) DO UPDATE SET sequence = excluded.sequence;
CREATE TABLE IF NOT EXISTS audit_admissions (
    id TEXT PRIMARY KEY, request TEXT NOT NULL, receipt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_witness_receipts (
    request_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, sequence INTEGER NOT NULL,
    receipt TEXT NOT NULL, UNIQUE (tenant, sequence)
);
CREATE TABLE IF NOT EXISTS delegation_grants (
    id TEXT PRIMARY KEY, parent TEXT NOT NULL, operation TEXT NOT NULL,
    action TEXT NOT NULL, urn TEXT NOT NULL, claims TEXT NOT NULL,
    used_request TEXT UNIQUE,
    UNIQUE (parent, operation, action, urn)
);
"#;

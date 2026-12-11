//! Independent audit witness and its read-only recovery endpoint.

use crate::control_plane::{
    audit_anchor::{canonical, receipt_body, validate},
    recovery_protocol::{
        heads_digest, valid_challenge, validate_checkpoint, validate_claim, CHECKPOINT_PATH,
        CLAIM_PATH, STATUS,
    },
    state::configure_journal,
    util::{self, isoformat, object, timestamp},
    Error, Result,
};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::State as AxumState,
    http::{header, HeaderMap, Method, StatusCode, Uri},
    response::Response,
    routing::any,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{pkcs8::DecodePrivateKey, Signer as _, SigningKey};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Clone)]
pub struct Archive {
    state_file: PathBuf,
    key: Arc<SigningKey>,
}

impl Archive {
    pub fn new(state_file: &Path, key: SigningKey) -> Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut options = OpenOptions::new();
        options.create(true).write(true);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        options.open(state_file)?;
        #[cfg(unix)]
        if std::fs::metadata(state_file)?.permissions().mode() & 0o077 != 0 {
            return Err(Error::configuration(
                "audit witness state must be restricted to its owner",
            ));
        }
        let archive = Self {
            state_file: state_file.to_path_buf(),
            key: Arc::new(key),
        };
        let db = archive.connect()?;
        configure_journal(&db)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS anchors (
                tenant TEXT NOT NULL, sequence INTEGER NOT NULL, digest TEXT NOT NULL,
                previous TEXT NOT NULL, record BLOB NOT NULL, receipt BLOB NOT NULL,
                PRIMARY KEY (tenant, sequence)
            );
            CREATE TABLE IF NOT EXISTS audit_reads (
                id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, cursor INTEGER NOT NULL,
                read_at TEXT NOT NULL, returned INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS recovery_checkpoints (
                revision INTEGER PRIMARY KEY, archive_sha256 TEXT UNIQUE NOT NULL,
                record BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS recovery_claims (
                revision INTEGER PRIMARY KEY, destination TEXT NOT NULL, record BLOB NOT NULL
            );",
        )?;
        Ok(archive)
    }

    fn connect(&self) -> Result<Connection> {
        let db = Connection::open(&self.state_file)?;
        db.busy_timeout(Duration::from_secs(2))?;
        db.execute_batch("PRAGMA synchronous = FULL")?;
        Ok(db)
    }

    fn with_write<T>(&self, operation: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let db = self.connect()?;
        db.execute_batch("BEGIN IMMEDIATE")?;
        match operation(&db) {
            Ok(value) => {
                db.execute_batch("COMMIT")?;
                Ok(value)
            }
            Err(error) => {
                let _ = db.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    pub fn append(&self, record: &Value) -> Result<Value> {
        validate(record)?;
        let tenant = util::string(record, "tenant")?;
        let sequence = util::integer(record, "sequence")?;
        let body = canonical(record);
        self.with_write(|db| {
            let row = db.query_row(
                "SELECT record, receipt FROM anchors WHERE tenant = ?1 AND sequence = ?2",
                params![tenant, sequence],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            ).optional()?;
            if let Some((stored, receipt)) = row {
                if stored != body {
                    return Err(Error::conflict("different record at an anchored sequence"));
                }
                return Ok(serde_json::from_slice(&receipt)?);
            }
            let mut statement = db.prepare(
                "SELECT sequence, digest, previous FROM anchors WHERE tenant = ?1 AND sequence IN (?2, ?3)",
            )?;
            let adjacent = statement.query_map(
                params![tenant, sequence - 1, sequence + 1],
                |row| Ok((row.get::<_, i64>(0)?, (row.get::<_, String>(1)?, row.get::<_, String>(2)?))),
            )?.collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
            drop(statement);
            let previous_digest = util::string(record, "previous")?;
            let digest = util::string(record, "digest")?;
            if adjacent.get(&(sequence - 1)).is_some_and(|(adjacent, _)| adjacent != &previous_digest)
                || adjacent.get(&(sequence + 1)).is_some_and(|(_, previous)| previous != &digest)
            {
                return Err(Error::conflict("record conflicts with an adjacent audit anchor"));
            }
            let proof = self.sign(&receipt_body(record)?)?;
            db.execute(
                "INSERT INTO anchors VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    tenant, sequence, util::string(record, "digest")?,
                    util::string(record, "previous")?, body, canonical(&proof)
                ],
            )?;
            Ok(proof)
        })
    }

    pub fn read(&self, tenant: &str, after: i64) -> Result<Value> {
        self.with_write(|db| {
            let mut statement = db.prepare(
                "SELECT record, receipt FROM anchors WHERE tenant = ?1 AND sequence > ?2 ORDER BY sequence LIMIT 64",
            )?;
            let rows = statement.query_map(params![tenant, after], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?.collect::<std::result::Result<Vec<_>, _>>()?;
            drop(statement);
            let mut anchors = Vec::new();
            for (record, receipt) in rows {
                anchors.push(json!({
                    "record": serde_json::from_slice::<Value>(&record)?,
                    "receipt": serde_json::from_slice::<Value>(&receipt)?,
                }));
            }
            let now = isoformat(timestamp());
            db.execute(
                "INSERT INTO audit_reads (tenant, cursor, read_at, returned) VALUES (?1, ?2, ?3, ?4)",
                params![tenant, after, now, anchors.len() as i64],
            )?;
            let mut receipt = Map::new();
            receipt.insert("schema".into(), json!("kgateway.audit-anchor-read.v1"));
            receipt.insert("id".into(), json!(db.last_insert_rowid()));
            receipt.insert("tenant".into(), json!(tenant));
            receipt.insert("after".into(), json!(after));
            receipt.insert("at".into(), json!(now));
            receipt.insert("returned".into(), json!(anchors.len()));
            let receipt = self.sign(&Value::Object(receipt))?;
            Ok(json!({"anchors": anchors, "read_receipt": receipt}))
        })
    }

    pub fn checkpoint_heads(db: &Connection) -> Result<String> {
        let mut statement = db.prepare(
            "SELECT tenant, MAX(sequence), digest FROM anchors GROUP BY tenant ORDER BY tenant",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(heads_digest(&rows))
    }

    fn latest_checkpoint(db: &Connection) -> Result<Option<Value>> {
        let row = db
            .query_row(
                "SELECT record FROM recovery_checkpoints ORDER BY revision DESC LIMIT 1",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        row.map(|row| Ok(serde_json::from_slice(&row)?)).transpose()
    }

    fn sign(&self, record: &Value) -> Result<Value> {
        let mut signed = object(record)?.clone();
        let signature = self.key.sign(&canonical(record));
        signed.insert(
            "signature".into(),
            json!(STANDARD.encode(signature.to_bytes())),
        );
        Ok(Value::Object(signed))
    }

    pub fn seal_checkpoint(&self, draft: &Value) -> Result<Value> {
        validate_checkpoint(draft)?;
        self.with_write(|db| {
            if Self::checkpoint_heads(db)? != util::string(draft, "audit_heads_sha256")? {
                return Err(Error::conflict("checkpoint does not match the current audit heads"));
            }
            let latest = Self::latest_checkpoint(db)?;
            let saved = db.query_row(
                "SELECT record FROM recovery_checkpoints WHERE archive_sha256 = ?1",
                [util::string(draft, "archive_sha256")?],
                |row| row.get::<_, Vec<u8>>(0),
            ).optional()?;
            let record = if let Some(saved) = saved {
                let record: Value = serde_json::from_slice(&saved)?;
                if Some(&record) != latest.as_ref()
                    || object(draft)?.iter().any(|(key, value)| record.get(key) != Some(value))
                {
                    return Err(Error::conflict(
                        "checkpoint archive has already been superseded or recorded with different metadata",
                    ));
                }
                record
            } else {
                let revision = latest.as_ref().and_then(|latest| latest.get("revision"))
                    .and_then(Value::as_i64).unwrap_or(0) + 1;
                let mut record = object(draft)?.clone();
                record.insert("revision".into(), json!(revision));
                record.insert("at".into(), json!(isoformat(timestamp())));
                let record = Value::Object(record);
                db.execute(
                    "INSERT INTO recovery_checkpoints VALUES (?1, ?2, ?3)",
                    params![revision, util::string(draft, "archive_sha256")?, canonical(&record)],
                )?;
                record
            };
            self.sign(&record)
        })
    }

    pub fn recovery_status(&self, challenge: &str) -> Result<Value> {
        self.with_write(|db| {
            let checkpoint = Self::latest_checkpoint(db)?
                .ok_or_else(|| Error::conflict("no recovery checkpoint is available"))?;
            let now = isoformat(timestamp());
            let status = json!({
                "schema": STATUS, "challenge": challenge, "checkpoint": checkpoint,
                "audit_heads_sha256": Self::checkpoint_heads(db)?, "at": now,
            });
            let revision = util::integer(&status["checkpoint"], "revision")?;
            db.execute(
                "INSERT INTO audit_reads (tenant, cursor, read_at, returned) VALUES ('@recovery', ?1, ?2, 1)",
                params![revision, now],
            )?;
            self.sign(&status)
        })
    }

    pub fn claim_checkpoint(&self, draft: &Value) -> Result<Value> {
        validate_claim(draft)?;
        self.with_write(|db| {
            let checkpoint = Self::latest_checkpoint(db)?;
            let current_heads = Self::checkpoint_heads(db)?;
            if checkpoint.as_ref().is_none_or(|checkpoint| {
                checkpoint.get("archive_sha256") != draft.get("archive_sha256")
                    || checkpoint.get("audit_heads_sha256").and_then(Value::as_str)
                        != Some(current_heads.as_str())
            }) {
                return Err(Error::conflict("recovery checkpoint is stale"));
            }
            let checkpoint = checkpoint.unwrap();
            let revision = util::integer(&checkpoint, "revision")?;
            let current = db
                .query_row(
                    "SELECT destination, record FROM recovery_claims WHERE revision = ?1",
                    [revision],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )
                .optional()?;
            let record = if let Some((destination, record)) = current {
                if destination != util::string(draft, "destination")? {
                    return Err(Error::conflict(
                        "checkpoint already belongs to another recovery destination",
                    ));
                }
                serde_json::from_slice(&record)?
            } else {
                let mut record = object(draft)?.clone();
                record.insert("revision".into(), json!(revision));
                record.insert("at".into(), json!(isoformat(timestamp())));
                let record = Value::Object(record);
                db.execute(
                    "INSERT INTO recovery_claims VALUES (?1, ?2, ?3)",
                    params![
                        revision,
                        util::string(draft, "destination")?,
                        canonical(&record)
                    ],
                )?;
                record
            };
            self.sign(&record)
        })
    }
}

#[derive(Clone)]
struct WitnessApi {
    archive: Archive,
    reader: String,
    writer: String,
}

pub async fn serve(config_path: &Path) -> Result<()> {
    let config_path = config_path.canonicalize()?;
    let config = util::load_json(&config_path)?;
    let directory = config_path.parent().unwrap();
    let reader = std::env::var(util::string(&config, "audit_token_env")?).unwrap_or_default();
    let writer = std::env::var(util::string(&config, "append_token_env")?).unwrap_or_default();
    if reader == writer
        || [&reader, &writer].iter().any(|token| {
            token.len() < 32 || !token.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        })
    {
        return Err(Error::configuration(
            "the witness requires separate read and append credentials",
        ));
    }
    let key = std::fs::read_to_string(directory.join(util::string(&config, "signing_key_file")?))?;
    let key = SigningKey::from_pkcs8_pem(&key)
        .map_err(|_| Error::configuration("audit witness signing key must be Ed25519"))?;
    let archive = Archive::new(&directory.join(util::string(&config, "state_file")?), key)?;
    let bind: IpAddr = util::string(&config, "bind")?
        .parse()
        .map_err(|_| Error::configuration("invalid witness bind address"))?;
    let port = util::integer(&config, "port")?;
    let port: u16 = port
        .try_into()
        .map_err(|_| Error::configuration("invalid witness port"))?;
    let tls = config
        .get("tls")
        .ok_or_else(|| Error::configuration("witness TLS is required"))?;
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
        directory.join(util::string(tls, "cert")?),
        directory.join(util::string(tls, "key")?),
    )
    .await
    .map_err(|error| Error::configuration(error.to_string()))?;
    let api = WitnessApi {
        archive,
        reader,
        writer,
    };
    let app = Router::new()
        .fallback(any(handle))
        .with_state(Arc::new(api));
    let server_handle = axum_server::Handle::new();
    let shutdown_handle = server_handle.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_handle.graceful_shutdown(Some(Duration::from_secs(9)));
    });
    axum_server::bind_rustls(SocketAddr::new(bind, port), tls)
        .handle(server_handle)
        .serve(app.into_make_service())
        .await
        .map_err(|error| Error::Unavailable(error.to_string()))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = async {
                if let Some(signal) = &mut terminate {
                    signal.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {},
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn handle(
    AxumState(api): AxumState<Arc<WitnessApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if method == Method::GET && uri.path() == "/healthz" && uri.query().is_none() {
        return reply(StatusCode::OK, &json!({"ok": true}));
    }
    let is_post = method == Method::POST;
    let result = match method {
        Method::POST => handle_post(&api, &uri, &headers, body).await,
        Method::GET => handle_get(&api, &uri, &headers),
        _ => return reply(StatusCode::NOT_FOUND, &json!({"error": "unknown route"})),
    };
    match result {
        Ok((status, value)) => reply(status, &value),
        Err(Error::Conflict(_)) if is_post => reply(
            StatusCode::CONFLICT,
            &json!({"error": "record conflicts with durable evidence"}),
        ),
        Err(Error::Conflict(_)) => reply(
            StatusCode::CONFLICT,
            &json!({"error": "recovery checkpoint unavailable"}),
        ),
        Err(Error::State(_)) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "witness state is unavailable"}),
        ),
        Err(_) if is_post => reply(
            StatusCode::BAD_REQUEST,
            &json!({"error": "invalid audit anchor"}),
        ),
        Err(_) => reply(
            StatusCode::BAD_REQUEST,
            &json!({"error": "invalid anchor query"}),
        ),
    }
}

async fn handle_post(
    api: &WitnessApi,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<(StatusCode, Value)> {
    if uri.query().is_some() || ![ANCHOR_PATH, CHECKPOINT_PATH, CLAIM_PATH].contains(&uri.path()) {
        return Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"})));
    }
    if !util::bearer_matches(headers, &api.writer) {
        return Ok((
            StatusCode::UNAUTHORIZED,
            json!({"error": "witness writer credential required"}),
        ));
    }
    let record = read_json(headers, body, 65536).await?;
    let value = if uri.path() == CHECKPOINT_PATH {
        api.archive.seal_checkpoint(&record)?
    } else if uri.path() == CLAIM_PATH {
        api.archive.claim_checkpoint(&record)?
    } else {
        api.archive.append(&record)?
    };
    Ok((StatusCode::OK, value))
}

fn handle_get(api: &WitnessApi, uri: &Uri, headers: &HeaderMap) -> Result<(StatusCode, Value)> {
    if uri.path() != CHECKPOINT_PATH && !uri.path().starts_with(ANCHOR_PATH_PREFIX) {
        return Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"})));
    }
    if !util::bearer_matches(headers, &api.reader) {
        return Ok((
            StatusCode::UNAUTHORIZED,
            json!({"error": "witness reader credential required"}),
        ));
    }
    let query = util::parse_query(uri.query().unwrap_or_default(), 1, false)?;
    if uri.path() == CHECKPOINT_PATH {
        let challenge = query
            .get("challenge")
            .and_then(|values| (values.len() == 1).then(|| values[0].as_str()))
            .filter(|challenge| valid_challenge(challenge))
            .ok_or_else(|| Error::contract("invalid recovery challenge"))?;
        return Ok((StatusCode::OK, api.archive.recovery_status(challenge)?));
    }
    let tenant = uri
        .path()
        .strip_prefix(ANCHOR_PATH_PREFIX)
        .ok_or_else(|| Error::contract("invalid anchor query"))?;
    if !util::valid_id(tenant) || query.keys().any(|key| key != "after") {
        return Err(Error::contract("invalid anchor query"));
    }
    let after = query
        .get("after")
        .map(|values| {
            if values.len() != 1 {
                return Err(Error::contract("invalid anchor query"));
            }
            values[0]
                .parse::<i64>()
                .map_err(|_| Error::contract("invalid anchor query"))
        })
        .transpose()?
        .unwrap_or(0);
    if !(0..i64::MAX).contains(&after) {
        return Err(Error::contract("invalid anchor query"));
    }
    Ok((StatusCode::OK, api.archive.read(tenant, after)?))
}

async fn read_json(headers: &HeaderMap, body: Body, limit: usize) -> Result<Value> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let length = lengths
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if lengths.next().is_some()
        || headers.contains_key(header::TRANSFER_ENCODING)
        || length.is_none_or(|length| length == 0 || length > limit)
    {
        return Err(Error::contract("invalid anchor request length"));
    }
    let bytes: Bytes = to_bytes(body, limit + 1)
        .await
        .map_err(|_| Error::contract("invalid anchor body"))?;
    if bytes.len() != length.unwrap() {
        return Err(Error::contract("invalid anchor request length"));
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    if !value.is_object() {
        return Err(Error::contract("invalid audit anchor"));
    }
    Ok(value)
}

fn reply(status: StatusCode, value: &Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(canonical(value)))
        .unwrap()
}

const ANCHOR_PATH: &str = "/v1/anchors";
const ANCHOR_PATH_PREFIX: &str = "/v1/anchors/";

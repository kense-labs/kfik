//! Fence a writer and hand off an encrypted, witnessed checkpoint.
//!
//! Age encryption and decryption are performed in-process using the
//! `age-encryption.org/v1` X25519 specification over `ring` and `x25519-dalek`.
//! No Python or external encryption executable is involved.

use crate::control_plane::{
    age_v1::{decrypt, encrypt, Identity, Recipient},
    audit_anchor::{canonical, AnchorClient},
    recovery_protocol::{
        heads_digest, validate_checkpoint, validate_claim, CHECKPOINT, CHECKPOINT_PATH, CLAIM,
        CLAIM_PATH, STATUS,
    },
    registry::sha256_hex,
    state::{fenced_file, primary_lock, restore_file, State},
    util::{self, object, Stop},
    Error, Result,
};
use crate::protocol_name;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::Verifier as _;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Map, Value};
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, Read as _},
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

pub fn file_digest(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hash)?;
    use sha2::Digest as _;
    Ok(hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

pub fn policy_digest(config: &Value, directory: &Path) -> Result<String> {
    let mut replicas = Map::new();
    for entry in util::field(config, "replicas")?
        .as_array()
        .ok_or_else(|| Error::contract("invalid replicas"))?
    {
        replicas.insert(
            util::string(entry, "id")?,
            json!({
                "signer": util::field(entry, "signer")?,
                "acl_sha256": file_digest(&directory.join(util::string(entry, "snapshot_acl")?))?,
            }),
        );
    }
    let policy = json!({
        "routes": util::field(config, "routes")?,
        "budgets": util::field(config, "budgets")?,
        "window": config.get("budget_window_seconds").cloned().unwrap_or_else(|| json!(3600)),
        "replicas": Value::Object(replicas),
    });
    Ok(sha256_hex(&canonical(&policy)))
}

fn state_heads(db: &Connection) -> Result<String> {
    let mut statement = db.prepare(
        "SELECT tenant, MAX(sequence), digest FROM tenant_audit GROUP BY tenant ORDER BY tenant",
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

fn readonly(path: &Path) -> Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

pub fn checkpoint_heads(path: &Path) -> Result<String> {
    let db = readonly(path)?;
    let checks = db
        .prepare("PRAGMA quick_check")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if checks != ["ok"] {
        return Err(Error::contract("checkpoint SQLite integrity check failed"));
    }
    state_heads(&db)
}

fn sync_heads(state: &State, witness: &AnchorClient) -> Result<()> {
    loop {
        let pending = state.with_read(|db| {
            Ok(db
                .query_row(
                    "SELECT 1 FROM tenant_audit_heads WHERE sequence > witnessed LIMIT 1",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .is_some())
        })?;
        if !pending {
            return Ok(());
        }
        witness.sync_heads(state, &Stop::new())?;
    }
}

fn witness_request(
    witness: &AnchorClient,
    draft: Option<&Value>,
    challenge: Option<&str>,
    path: &str,
) -> Result<Value> {
    let mut url = format!("{}{path}", witness.endpoint.trim_end_matches("/v1/anchors"));
    if let Some(challenge) = challenge {
        url.push_str("?challenge=");
        url.push_str(challenge);
    }
    let request = match draft {
        Some(draft) => witness
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(canonical(draft)),
        None => witness.client.get(url),
    };
    let response = request
        .bearer_auth(&witness.token)
        .timeout(Duration::from_secs(5))
        .send()
        .map_err(|error| Error::Unavailable(error.to_string()))?;
    let status = response.status();
    let mut reply = Vec::new();
    response.take(8193).read_to_end(&mut reply)?;
    if status == reqwest::StatusCode::CONFLICT {
        return Err(Error::conflict(
            "independent witness rejected the checkpoint or destination",
        ));
    }
    if status != reqwest::StatusCode::OK || reply.len() > 8192 {
        return Err(Error::contract(format!(
            "independent witness returned HTTP {status} for recovery"
        )));
    }
    let signed: Value = serde_json::from_slice(&reply)?;
    let mut signed = object(&signed)?.clone();
    let signature = signed
        .remove("signature")
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| {
            Error::contract("independent witness did not verify the recovery checkpoint")
        })?;
    let signature = STANDARD
        .decode(signature)
        .map_err(|_| Error::contract("invalid witness signature"))?;
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| Error::contract("invalid witness signature"))?;
    let unsigned = Value::Object(signed);
    witness
        .public_key
        .verify(
            &canonical(&unsigned),
            &ed25519_dalek::Signature::from_bytes(&signature),
        )
        .map_err(|_| {
            Error::contract("independent witness did not verify the recovery checkpoint")
        })?;
    Ok(unsigned)
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn durable_publish(source: &Path, target: &Path) -> Result<()> {
    File::open(source)?.sync_all()?;
    std::fs::hard_link(source, target)?;
    sync_directory(target.parent().unwrap())?;
    Ok(())
}

fn write_marker(path: &Path, draft: &Value) -> Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir_in(path.parent().unwrap())?;
    let candidate = directory.path().join("fence");
    std::fs::write(&candidate, canonical(draft))?;
    #[cfg(unix)]
    std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))?;
    durable_publish(&candidate, path)
}

fn create_private(path: &Path) -> Result<File> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    Ok(options.open(path)?)
}

fn encrypt_file(recipients: &Path, source: &Path, destination: &Path) -> Result<()> {
    let mut parsed = Vec::new();
    for line in std::fs::read_to_string(recipients)?.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("age1") {
            parsed.push(Recipient::parse(line)?);
        } else {
            return Err(Error::contract("unsupported age recipient"));
        }
    }
    if parsed.is_empty() {
        return Err(Error::contract("at least one age recipient is required"));
    }
    let mut input = File::open(source)?;
    let mut output = create_private(destination)?;
    encrypt(&parsed, &mut input, &mut output)?;
    output.sync_all()?;
    Ok(())
}

fn decrypt_file(identity: &Path, source: &Path, destination: &Path) -> Result<()> {
    let contents = std::fs::read(identity)?;
    let mut identities = Vec::new();
    for line in String::from_utf8(contents)
        .map_err(|_| Error::contract("invalid age identity encoding"))?
        .lines()
    {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        identities.push(Identity::parse(line)?);
    }
    if identities.is_empty() {
        return Err(Error::contract("at least one age identity is required"));
    }
    let mut input = BufReader::new(File::open(source)?);
    let mut output = create_private(destination)?;
    decrypt(&identities, &mut input, &mut output)?;
    output.sync_all()?;
    Ok(())
}

pub fn handoff(config_file: &Path, archive: &Path, recipients: &Path) -> Result<Value> {
    let config_file = config_file.canonicalize()?;
    let config = util::load_json(&config_file)?;
    let directory = config_file.parent().unwrap();
    let witness_spec = util::field(&config, "audit_witness")?;
    let witness = AnchorClient::new(
        witness_spec,
        directory,
        std::env::var(util::string(witness_spec, "token_env")?)
            .map_err(|_| Error::configuration("missing audit witness credential"))?,
    )?;
    let lock = primary_lock(&directory.join(util::string(&config, "state_db")?))?;
    let source = lock.path();
    let marker = fenced_file(source);
    if restore_file(source).exists() {
        return Err(Error::contract(
            "handoff requires a completed recovery on the source",
        ));
    }
    let policy_sha = policy_digest(&config, directory)?;
    let draft = if marker.exists() {
        let draft = util::load_json(&marker)?;
        validate_checkpoint(&draft)?;
        if file_digest(archive)? != util::string(&draft, "archive_sha256")?
            || policy_sha != util::string(&draft, "policy_sha256")?
        {
            return Err(Error::contract(
                "fenced source requires its original checkpoint archive and policy",
            ));
        }
        draft
    } else {
        if !source.is_file() {
            return Err(Error::contract(
                "control-plane source database does not exist",
            ));
        }
        let state = State::new(
            source,
            config
                .get("budget_window_seconds")
                .and_then(Value::as_i64)
                .unwrap_or(3600),
        )?;
        sync_heads(&state, &witness)?;
        let database_tmp = tempfile::tempdir_in(source.parent().unwrap())?;
        let archive_parent = archive.parent().unwrap_or_else(|| Path::new("."));
        let archive_tmp = tempfile::tempdir_in(archive_parent)?;
        let snapshot = database_tmp.path().join("checkpoint.sqlite");
        let live = readonly(source)?;
        let mut backup = Connection::open(&snapshot)?;
        rusqlite::backup::Backup::new(&live, &mut backup)?.run_to_completion(
            128,
            Duration::from_millis(10),
            None,
        )?;
        drop(backup);
        drop(live);
        let snapshot_db = Connection::open(&snapshot)?;
        snapshot_db.execute_batch("PRAGMA journal_mode = DELETE")?;
        drop(snapshot_db);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&snapshot, std::fs::Permissions::from_mode(0o600))?;
        }
        let head_sha = checkpoint_heads(&snapshot)?;
        let sealed = archive_tmp.path().join("checkpoint.age");
        encrypt_file(recipients, &snapshot, &sealed)?;
        let draft = json!({
            "schema": CHECKPOINT, "archive_sha256": file_digest(&sealed)?,
            "policy_sha256": policy_sha, "audit_heads_sha256": head_sha,
        });
        durable_publish(&sealed, archive)?;
        write_marker(&marker, &draft)?;
        draft
    };
    let receipt = witness_request(&witness, Some(&draft), None, CHECKPOINT_PATH)?;
    if object(&draft)?
        .iter()
        .any(|(key, value)| receipt.get(key) != Some(value))
    {
        return Err(Error::contract(
            "independent witness confirmed a different checkpoint",
        ));
    }
    Ok(receipt)
}

pub fn recover(
    config_file: &Path,
    archive: &Path,
    identity: &Path,
    witness_reader_env: &str,
) -> Result<Value> {
    let config_file = config_file.canonicalize()?;
    let config = util::load_json(&config_file)?;
    let directory = config_file.parent().unwrap();
    let witness = AnchorClient::new(
        util::field(&config, "audit_witness")?,
        directory,
        std::env::var(witness_reader_env)
            .map_err(|_| Error::configuration("missing witness reader credential"))?,
    )?;
    let lock = primary_lock(&directory.join(util::string(&config, "state_db")?))?;
    let output = lock.path();
    let marker = restore_file(output);
    if (output.exists() && !marker.exists())
        || [
            fenced_file(output),
            PathBuf::from(format!("{}-wal", output.display())),
            PathBuf::from(format!("{}-shm", output.display())),
        ]
        .iter()
        .any(|path| path.exists())
    {
        return Err(Error::contract(
            "restore requires a fresh control-plane state path",
        ));
    }
    let challenge = Uuid::new_v4().simple().to_string();
    let status = witness_request(&witness, None, Some(&challenge), CHECKPOINT_PATH)?;
    let checkpoint = status
        .get("checkpoint")
        .cloned()
        .ok_or_else(|| Error::contract("missing checkpoint"))?;
    if !protocol_name::matches(status.get("schema").and_then(Value::as_str), STATUS)
        || status.get("challenge").and_then(Value::as_str) != Some(challenge.as_str())
        || checkpoint.get("audit_heads_sha256") != status.get("audit_heads_sha256")
        || checkpoint.get("policy_sha256").and_then(Value::as_str)
            != Some(policy_digest(&config, directory)?.as_str())
    {
        return Err(Error::contract(
            "checkpoint is stale or incompatible with the recovery policy",
        ));
    }
    let temporary = tempfile::tempdir_in(output.parent().unwrap())?;
    let sealed = temporary.path().join("checkpoint.age");
    let mut incoming = File::open(archive)?;
    let mut staging = create_private(&sealed)?;
    std::io::copy(&mut incoming, &mut staging)?;
    staging.sync_all()?;
    drop(staging);
    if file_digest(&sealed)? != util::string(&checkpoint, "archive_sha256")? {
        return Err(Error::contract(
            "archive does not match the latest witnessed checkpoint",
        ));
    }
    let recovered = temporary.path().join("checkpoint.sqlite");
    decrypt_file(identity, &sealed, &recovered)?;
    if checkpoint_heads(&recovered)? != util::string(&checkpoint, "audit_heads_sha256")? {
        return Err(Error::contract(
            "recovered database does not match the witnessed audit heads",
        ));
    }
    if output.exists() && file_digest(output)? != file_digest(&recovered)? {
        return Err(Error::contract(
            "incomplete recovery database differs from the checkpoint",
        ));
    }
    claim_destination(&config, directory, &marker, &checkpoint, output.exists())?;
    if !output.exists() {
        durable_publish(&recovered, output)?;
    }
    std::fs::remove_file(&marker)?;
    sync_directory(marker.parent().unwrap())?;
    Ok(checkpoint)
}

fn claim_destination(
    config: &Value,
    directory: &Path,
    marker: &Path,
    checkpoint: &Value,
    linked: bool,
) -> Result<()> {
    let archive_sha = util::string(checkpoint, "archive_sha256")?;
    let claim = if marker.exists() {
        let claim = util::load_json(marker)?;
        validate_claim(&claim)?;
        if util::string(&claim, "archive_sha256")? != archive_sha {
            return Err(Error::contract(
                "incomplete recovery belongs to another checkpoint",
            ));
        }
        claim
    } else {
        let claim = json!({
            "schema": CLAIM, "archive_sha256": archive_sha,
            "destination": Uuid::new_v4().simple().to_string(),
        });
        write_marker(marker, &claim)?;
        claim
    };
    let spec = util::field(config, "audit_witness")?;
    let witness = AnchorClient::new(
        spec,
        directory,
        std::env::var(util::string(spec, "token_env")?)
            .map_err(|_| Error::configuration("missing audit witness credential"))?,
    )?;
    let receipt = match witness_request(&witness, Some(&claim), None, CLAIM_PATH) {
        Ok(receipt) => receipt,
        Err(error) => {
            if !linked && matches!(error, Error::Conflict(_)) {
                std::fs::remove_file(marker)?;
                sync_directory(marker.parent().unwrap())?;
            }
            return Err(error);
        }
    };
    if receipt.get("revision") != checkpoint.get("revision")
        || object(&claim)?
            .iter()
            .any(|(key, value)| receipt.get(key) != Some(value))
    {
        return Err(Error::contract(
            "independent witness confirmed a different recovery destination",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn age_round_trip_is_native_rust() {
        let temporary = tempfile::tempdir().unwrap();
        let identity = Identity::generate();
        let recipients = temporary.path().join("recipients.txt");
        let identities = temporary.path().join("identities.txt");
        let source = temporary.path().join("source");
        let sealed = temporary.path().join("sealed");
        let recovered = temporary.path().join("recovered");
        std::fs::write(&recipients, format!("{}\n", identity.to_public_string())).unwrap();
        std::fs::write(&identities, identity.to_secret_string().as_str()).unwrap();
        std::fs::write(&source, b"kfik-native-age").unwrap();
        encrypt_file(&recipients, &source, &sealed).unwrap();
        decrypt_file(&identities, &sealed, &recovered).unwrap();
        assert_eq!(std::fs::read(recovered).unwrap(), b"kfik-native-age");
    }

    #[test]
    fn wrong_identity_reports_no_identity_matched() {
        let temporary = tempfile::tempdir().unwrap();
        let identity = Identity::generate();
        let wrong_identity = Identity::generate();
        let recipients = temporary.path().join("recipients.txt");
        let wrong_identities = temporary.path().join("wrong.txt");
        let source = temporary.path().join("source");
        let sealed = temporary.path().join("sealed");
        let recovered = temporary.path().join("recovered");
        std::fs::write(&recipients, format!("{}\n", identity.to_public_string())).unwrap();
        std::fs::write(
            &wrong_identities,
            wrong_identity.to_secret_string().as_str(),
        )
        .unwrap();
        std::fs::write(&source, b"kfik-native-age").unwrap();
        encrypt_file(&recipients, &source, &sealed).unwrap();
        let error = decrypt_file(&wrong_identities, &sealed, &recovered).unwrap_err();
        assert!(
            error.to_string().contains("no identity matched"),
            "unexpected error: {error}"
        );
    }
}

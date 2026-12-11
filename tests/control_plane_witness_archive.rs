use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
use kfik::control_plane::{
    audit_anchor::{canonical, ANCHOR_SCHEMA},
    recovery_protocol::{CHECKPOINT, CLAIM},
    registry::sha256_hex,
    util::isoformat,
    witness::Archive,
    Error,
};
use serde_json::{json, Value};

fn record(
    anchor_schema: &str,
    event_schema: &str,
    tenant: &str,
    sequence: i64,
    previous: &str,
    action: &str,
) -> Value {
    let event = json!({
        "schema": event_schema, "action": action, "at": isoformat(kfik::control_plane::util::timestamp()),
    });
    let prefix = format!("{event_schema}\0{tenant}\0{sequence}\0{previous}\0");
    let digest = sha256_hex(&[prefix.as_bytes(), &canonical(&event)].concat());
    json!({
        "schema": anchor_schema, "tenant": tenant, "sequence": sequence,
        "previous": previous, "digest": digest, "event": event,
    })
}

fn assert_signed(archive_key: &SigningKey, value: &Value) {
    let mut unsigned = value.as_object().unwrap().clone();
    let signature = unsigned.remove("signature").unwrap();
    let signature = STANDARD.decode(signature.as_str().unwrap()).unwrap();
    let signature: [u8; 64] = signature.try_into().unwrap();
    archive_key
        .verifying_key()
        .verify(
            &canonical(&Value::Object(unsigned)),
            &ed25519_dalek::Signature::from_bytes(&signature),
        )
        .unwrap();
}

#[test]
fn archive_signs_reads_and_single_destination_checkpoints() {
    let temporary = tempfile::tempdir().unwrap();
    let state = temporary.path().join("witness.sqlite");
    let key = SigningKey::from_bytes(&[17_u8; 32]);
    let archive = Archive::new(&state, key.clone()).unwrap();
    let first = record(
        "kgateway.audit-anchor.v1",
        "kgateway.audit.v1",
        "tenant-a",
        1,
        &"0".repeat(64),
        "one",
    );
    let first_receipt = archive.append(&first).unwrap();
    assert_signed(&key, &first_receipt);
    assert_eq!(first_receipt["schema"], "kgateway.audit-anchor-receipt.v1");
    assert_eq!(archive.append(&first).unwrap(), first_receipt);

    let second = record(
        ANCHOR_SCHEMA,
        "kfik.audit.v1",
        "tenant-a",
        2,
        first["digest"].as_str().unwrap(),
        "two",
    );
    let second_receipt = archive.append(&second).unwrap();
    assert_eq!(second_receipt["schema"], "kfik.audit-anchor-receipt.v1");
    let conflicting = record(
        ANCHOR_SCHEMA,
        "kfik.audit.v1",
        "tenant-a",
        1,
        &"0".repeat(64),
        "different",
    );
    assert!(matches!(
        archive.append(&conflicting),
        Err(Error::Conflict(_))
    ));
    let adjacent = record(
        ANCHOR_SCHEMA,
        "kfik.audit.v1",
        "tenant-a",
        3,
        &"f".repeat(64),
        "three",
    );
    assert!(matches!(archive.append(&adjacent), Err(Error::Conflict(_))));

    let read = archive.read("tenant-a", 0).unwrap();
    assert_eq!(read["anchors"].as_array().unwrap().len(), 2);
    assert_signed(&key, &read["read_receipt"]);
    assert_eq!(read["read_receipt"]["returned"], 2);

    let db = rusqlite::Connection::open(&state).unwrap();
    let heads = Archive::checkpoint_heads(&db).unwrap();
    drop(db);
    let draft = json!({
        "schema": CHECKPOINT,
        "archive_sha256": "1".repeat(64),
        "policy_sha256": "2".repeat(64),
        "audit_heads_sha256": heads,
    });
    let checkpoint = archive.seal_checkpoint(&draft).unwrap();
    assert_signed(&key, &checkpoint);
    assert_eq!(checkpoint["revision"], 1);
    assert_eq!(archive.seal_checkpoint(&draft).unwrap(), checkpoint);

    let claim = json!({
        "schema": CLAIM,
        "archive_sha256": "1".repeat(64),
        "destination": "3".repeat(32),
    });
    let claimed = archive.claim_checkpoint(&claim).unwrap();
    assert_signed(&key, &claimed);
    assert_eq!(archive.claim_checkpoint(&claim).unwrap(), claimed);
    let other = json!({
        "schema": CLAIM,
        "archive_sha256": "1".repeat(64),
        "destination": "4".repeat(32),
    });
    assert!(matches!(
        archive.claim_checkpoint(&other),
        Err(Error::Conflict(_))
    ));

    let status = archive.recovery_status(&"5".repeat(32)).unwrap();
    assert_signed(&key, &status);
    assert_eq!(status["checkpoint"]["revision"], 1);
    assert_eq!(status["challenge"], json!("5".repeat(32)));
}

#[test]
fn signing_key_fixture_is_real_ed25519() {
    let key = SigningKey::from_bytes(&[9_u8; 32]);
    let signature = key.sign(b"kfik-witness");
    key.verifying_key()
        .verify(b"kfik-witness", &signature)
        .unwrap();
}

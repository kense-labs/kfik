use argon2::{password_hash::PasswordHash, Argon2, PasswordVerifier};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use kgateway::control_plane::{
    audit, maas_releases,
    registry::sha256_hex,
    state::State,
    usage,
    util::{isoformat, object},
    vault,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

fn identity() -> Map<String, Value> {
    Map::from_iter([
        ("tenant".into(), json!("tenant-a")),
        ("project".into(), json!("project-a")),
        ("env".into(), json!("prod")),
        ("org".into(), json!("org-a")),
    ])
}

fn start_event(request: &str, reservation: &str, subject: &str, lease: &Value, at: &str) -> Value {
    json!({
        "schema": "kgateway.platform-usage.v1",
        "kind": "request-started",
        "event_id": request,
        "request_id": request,
        "reservation_id": reservation,
        "lease_id": lease["id"],
        "trace_id": "1".repeat(32),
        "tenant": "tenant-a",
        "project": "project-a",
        "env": "prod",
        "subject": subject,
        "operation": "maas.chat.create",
        "urn": "urn:plat:maas:model:a",
        "at": at,
    })
}

fn record(event: &Value, epoch: &str, sequence: i64) -> Value {
    let payload = serde_json::to_vec(event).unwrap();
    json!({
        "cursor": {"boot_epoch": epoch, "sequence": sequence},
        "event_id": event["event_id"],
        "payload_base64": STANDARD.encode(&payload),
        "payload_sha256": sha256_hex(&payload),
    })
}

fn batch(batch_id: &str, gateway: &str, records: Vec<Value>, after: Option<Value>) -> Value {
    let mut batch = json!({
        "schema": "kgateway.usage-batch.v1",
        "gateway_id": gateway,
        "batch_id": batch_id,
        "records": records,
    });
    if let Some(after) = after {
        batch["after"] = after;
    }
    batch
}

#[test]
fn key_usage_admission_and_vault_form_one_durable_flow() {
    let temporary = tempfile::tempdir().unwrap();
    let state = State::new(temporary.path().join("state.sqlite"), 3600).unwrap();
    let expires = isoformat(OffsetDateTime::now_utc() + Duration::hours(1));
    let grants = json!({"maas.chat.create": ["urn:plat:maas:model:a"]});
    let key = state.create_key(&identity(), &grants, &expires).unwrap();
    let subject = key["subject"].as_str().unwrap();
    assert!(key["key"].as_str().unwrap().starts_with("kense_"));

    let db = rusqlite::Connection::open(state.path()).unwrap();
    let stored: String = db
        .query_row(
            "SELECT entry FROM credentials WHERE subject = ?1",
            [subject],
            |row| row.get(0),
        )
        .unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    let verifier = stored["verifier_hash"].as_str().unwrap();
    Argon2::default()
        .verify_password(
            key["key"].as_str().unwrap().as_bytes(),
            &PasswordHash::new(verifier).unwrap(),
        )
        .unwrap();
    drop(db);

    let now = OffsetDateTime::now_utc();
    let budgets = vec![json!({
        "tenant": "tenant-a", "operation": "maas.chat.create", "requests": 10,
        "replicas": {"gateway-a": 10},
    })];
    let leases = state.leases("gateway-a", &budgets, now, 3600).unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0]["requests"], 10);

    let request = Uuid::new_v4().to_string();
    let reservation = Uuid::new_v4().to_string();
    let epoch = Uuid::new_v4().to_string();
    let start = start_event(&request, &reservation, subject, &leases[0], &isoformat(now));
    let first = batch(
        &Uuid::new_v4().to_string(),
        "gateway-a",
        vec![record(&start, &epoch, 1)],
        None,
    );
    let receipt = usage::ingest(&state, "gateway-a", &first).unwrap();
    assert_eq!(receipt["acknowledged_through"]["sequence"], 1);
    assert_eq!(usage::ingest(&state, "gateway-a", &first).unwrap(), receipt);
    let mut reused = first.clone();
    reused["records"][0]["payload_sha256"] = json!("0".repeat(64));
    assert!(usage::ingest(&state, "gateway-a", &reused).is_err());

    let mut terminal = start.clone();
    terminal["kind"] = json!("request-terminal");
    terminal["event_id"] = json!(Uuid::new_v4().to_string());
    terminal["billing_parent"] = json!(request);
    terminal["status"] = json!(200);
    terminal["outcome"] = json!("succeeded");
    terminal["egress_bytes"] = json!(42);
    let second = batch(
        &Uuid::new_v4().to_string(),
        "gateway-a",
        vec![record(&terminal, &epoch, 2)],
        Some(json!({"boot_epoch": epoch, "sequence": 1})),
    );
    assert_eq!(
        usage::ingest(&state, "gateway-a", &second).unwrap()["acknowledged_through"]["sequence"],
        2
    );

    let maas = json!({
        "schema": "kgateway.maas-usage.v1",
        "request_id": request,
        "reservation_id": reservation,
        "trace_id": start["trace_id"],
        "tenant": "tenant-a",
        "project": "project-a",
        "env": "prod",
        "operation": "maas.chat.create",
        "urn": "urn:plat:maas:model:a",
        "status": 200,
        "outcome": "ok",
        "tokens": {"prompt": 10, "completion": 5, "cached": 2},
    });
    assert_eq!(
        usage::ingest_maas(&state, &maas).unwrap()["request_id"],
        json!(request)
    );
    assert_eq!(
        usage::ingest_maas(&state, &maas).unwrap()["request_id"],
        json!(request)
    );

    let secret_ref = "urn:plat:vault:secret:upstream";
    let material = json!({
        "tenant": "tenant-a", "org": "org-a", "project": "project-a", "env": "prod",
        "provider": "provider-a", "secret_ref": secret_ref,
        "expected_aggregate_version": 0, "audience": "service-a",
        "ciphertext": STANDARD.encode([7_u8; 32]), "key_id": "openbao/transit/keys/test",
        "expires_at": expires,
    });
    let sealed = vault::update(&state, "materialize", &material).unwrap();
    assert_eq!(sealed["status"], "sealed");
    let applied = vault::update(
        &state,
        "apply",
        &json!({
            "tenant": "tenant-a", "org": "org-a", "project": "project-a", "env": "prod",
            "provider": "provider-a", "secret_ref": secret_ref,
            "expected_aggregate_version": 1, "version": 1,
        }),
    )
    .unwrap();
    assert_eq!(applied["status"], "active");

    let admission_request = Uuid::new_v4().to_string();
    let admission = json!({
        "schema": "kgateway.audit-admission.v1",
        "gateway_id": "gateway-a",
        "request_id": admission_request,
        "reservation_id": Uuid::new_v4().to_string(),
        "lease_id": leases[0]["id"],
        "subject": subject,
        "tenant": "tenant-a",
        "project": "project-a",
        "env": "prod",
        "trace_id": "2".repeat(32),
        "method": "POST",
        "path": "/v1/chat/completions",
        "operation": "maas.chat.create",
        "urn": "urn:plat:maas:model:a",
        "protocol_action": "chat",
        "vault_provider": "provider-a",
    });
    let route = json!({
        "operation": "maas.chat.create", "method": "POST", "path": "/v1/chat/completions",
        "audience": "service-a", "requires_audit_receipt": true,
        "vault_provider": "provider-a",
        "resource": {"kind": "model", "targets": {"a": []}},
    });
    let routes = BTreeMap::from([("maas.chat.create".into(), route)]);
    let receipt = audit::confirm_admission(
        &state,
        "gateway-a",
        &admission,
        &routes,
        &BTreeSet::new(),
        false,
    )
    .unwrap();
    assert_eq!(receipt["schema"], "kgateway.audit-receipt.v1");
    assert_eq!(receipt["vault_binding"]["version"], 1);
    assert_eq!(
        audit::confirm_admission(
            &state,
            "gateway-a",
            &admission,
            &routes,
            &BTreeSet::new(),
            false,
        )
        .unwrap(),
        receipt
    );

    let redeemed = vault::redeem(
        &state,
        "service-a",
        &json!({
            "request_id": admission_request, "secret_ref": secret_ref, "version": 1,
        }),
        false,
    )
    .unwrap();
    assert_eq!(redeemed["ciphertext"], material["ciphertext"]);
    let page = audit::read_page(&state, "tenant-a", 0, 256).unwrap();
    assert!(page["events"].as_array().unwrap().len() >= 5);
    assert_eq!(
        page["read_receipt"]["sequence"].as_i64().unwrap(),
        page["events"].as_array().unwrap().last().unwrap()["sequence"]
            .as_i64()
            .unwrap()
    );

    let revoked = vault::update(
        &state,
        "revoke",
        &json!({
            "tenant": "tenant-a", "org": "org-a", "project": "project-a", "env": "prod",
            "provider": "provider-a", "secret_ref": secret_ref,
            "expected_aggregate_version": 2, "version": 1,
        }),
    )
    .unwrap();
    assert_eq!(revoked["status"], "revoked");
    assert!(vault::redeem(
        &state,
        "service-a",
        &json!({
            "request_id": admission_request, "secret_ref": secret_ref, "version": 1,
        }),
        false
    )
    .is_err());

    assert!(state.revoke_key(subject).unwrap());
    let update = state
        .revocation_update("gateway-a", 0, OffsetDateTime::now_utc())
        .unwrap();
    assert_eq!(update["sequence"], 1);
    assert_eq!(update["changes"][0]["subject"], json!(subject));
}

#[test]
fn scoped_leases_guard_project_and_environment() {
    let temporary = tempfile::tempdir().unwrap();
    let state = State::new(temporary.path().join("state.sqlite"), 3600).unwrap();
    let now = OffsetDateTime::now_utc();
    let budgets = vec![
        json!({"tenant": "tenant-a", "operation": "maas.chat.create", "requests": 100,
            "replicas": {"gateway-a": 100}}),
        json!({"tenant": "tenant-a", "operation": "maas.chat.create", "project": "project-a",
            "requests": 50, "replicas": {"gateway-a": 50}}),
        json!({"tenant": "tenant-a", "operation": "maas.chat.create", "project": "project-a",
            "env": "prod", "requests": 20, "replicas": {"gateway-a": 20}}),
    ];
    let leases = state.leases("gateway-a", &budgets, now, 3600).unwrap();
    assert_eq!(leases.len(), 3);
    let primary = leases
        .iter()
        .find(|lease| lease.get("project").is_none())
        .unwrap();
    let project = leases
        .iter()
        .find(|lease| lease.get("project").is_some() && lease.get("env").is_none())
        .unwrap();
    let environment = leases
        .iter()
        .find(|lease| lease.get("env").is_some())
        .unwrap();
    assert_eq!(primary["requests"], 100);
    assert_eq!(project["requests"], 50);
    assert_eq!(environment["requests"], 20);

    let request = Uuid::new_v4().to_string();
    let mut start = start_event(
        &request,
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        primary,
        &isoformat(now),
    );
    start["scope_lease_ids"] = json!([project["id"], environment["id"]]);
    let event = batch(
        &Uuid::new_v4().to_string(),
        "gateway-a",
        vec![record(&start, &Uuid::new_v4().to_string(), 1)],
        None,
    );
    assert_eq!(
        usage::ingest(&state, "gateway-a", &event).unwrap()["acknowledged_through"]["sequence"],
        1
    );
}

#[test]
fn batch_checkpoints_and_derived_lines_match_the_reservation() {
    let temporary = tempfile::tempdir().unwrap();
    let state = State::new(temporary.path().join("state.sqlite"), 3600).unwrap();
    let now = OffsetDateTime::now_utc();
    let budgets = vec![json!({
        "tenant": "tenant-a", "operation": "maas.batches.create", "requests": 10,
        "replicas": {"gateway-a": 10},
    })];
    let lease = state
        .leases("gateway-a", &budgets, now, 3600)
        .unwrap()
        .remove(0);
    let parent = Uuid::new_v4().to_string();
    let reservation = Uuid::new_v4().to_string();
    let mut start = start_event(
        &parent,
        &reservation,
        &Uuid::new_v4().to_string(),
        &lease,
        &isoformat(now),
    );
    start["operation"] = json!("maas.batches.create");
    start["urn"] = json!("urn:plat:maas:batches");
    start["reserved_requests"] = json!(5);
    start["batch_models"] = json!(["a"]);
    usage::ingest(
        &state,
        "gateway-a",
        &batch(
            &Uuid::new_v4().to_string(),
            "gateway-a",
            vec![record(&start, &Uuid::new_v4().to_string(), 1)],
            None,
        ),
    )
    .unwrap();

    let report = |revision: i64, status: &str, attempts: Option<i64>| {
        let mut event = json!({
            "schema": "kgateway.maas-batch-report.v1",
            "report_id": Uuid::new_v5(&Uuid::parse_str(&parent).unwrap(),
                format!("batch-status:{revision}").as_bytes()).to_string(),
            "batch_id": format!("batch_{}", "a".repeat(24)),
            "revision": revision,
            "observed_at": isoformat(now),
            "request_id": parent,
            "reservation_id": reservation,
            "trace_id": start["trace_id"],
            "tenant": "tenant-a", "project": "project-a", "env": "prod",
            "status": status, "total": 3, "completed": if revision == 1 { 0 } else { 3 }, "failed": 0,
        });
        if let Some(attempts) = attempts {
            event["attempts"] = json!(attempts);
        }
        event
    };
    let first = report(1, "validating", None);
    assert_eq!(
        kgateway::control_plane::batch_reports::ingest_report(&state, &first).unwrap()["report_id"],
        first["report_id"]
    );
    assert_eq!(
        kgateway::control_plane::batch_reports::ingest_report(&state, &first).unwrap()["report_id"],
        first["report_id"]
    );
    let terminal = report(2, "completed", Some(3));
    kgateway::control_plane::batch_reports::ingest_report(&state, &terminal).unwrap();
    assert!(kgateway::control_plane::batch_reports::ingest_report(&state, &first).is_ok());
    assert!(kgateway::control_plane::batch_reports::ingest_report(
        &state,
        &report(3, "validating", None)
    )
    .is_err());

    let line = json!({
        "schema": "kgateway.maas-usage.v1",
        "request_id": Uuid::new_v5(&Uuid::parse_str(&parent).unwrap(), b"1").to_string(),
        "reservation_id": Uuid::new_v5(&Uuid::parse_str(&reservation).unwrap(), b"1").to_string(),
        "trace_id": start["trace_id"], "tenant": "tenant-a", "project": "project-a", "env": "prod",
        "operation": "maas.chat.create", "urn": "urn:plat:maas:model:a",
        "status": 200, "outcome": "ok", "tokens": {"prompt": 5, "completion": 2},
        "batch_line": {"request_id": parent, "reservation_id": reservation, "line": 1},
    });
    assert_eq!(
        usage::ingest_maas(&state, &line).unwrap()["request_id"],
        line["request_id"]
    );
    let db = rusqlite::Connection::open(state.path()).unwrap();
    let unused: i64 = db
        .query_row("SELECT unused_requests FROM maas_batches", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(unused, 2);
}

#[test]
fn release_revision_bounds_remain_exact() {
    assert_eq!(maas_releases::revision(0).unwrap(), 0);
    assert!(maas_releases::revision(maas_releases::MAX_REVISION + 1).is_err());
    assert_eq!(object(&json!({"a": 1})).unwrap().len(), 1);
}

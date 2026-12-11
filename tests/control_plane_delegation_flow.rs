use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{
    pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey},
    SigningKey,
};
use kgateway::control_plane::{audit, delegation, state::State, util::isoformat};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const SOURCE_URN: &str = "urn:plat:a2a:tasks:send";

fn routes() -> BTreeMap<String, Value> {
    let source = json!({
        "operation": "a2a.source", "method": "POST", "path": "/a2a/source",
        "audience": "source-a", "requires_audit_receipt": true,
        "resource": {"kind": "rpc", "policy": {
            "protocol": "a2a", "methods": {"tasks/send": SOURCE_URN},
        }},
        "delegate_to": [{"operation": "a2a.destination", "action": "tasks/send", "urn": SOURCE_URN}],
    });
    let destination = json!({
        "operation": "a2a.destination", "method": "POST", "path": "/a2a/destination",
        "audience": "destination-a", "requires_audit_receipt": true,
        "accept_delegation": true,
        "resource": {"kind": "rpc", "policy": {
            "protocol": "a2a", "methods": {"tasks/send": SOURCE_URN},
        }},
    });
    BTreeMap::from([
        ("a2a.source".into(), source),
        ("a2a.destination".into(), destination),
    ])
}

fn admission(
    route: &Value,
    request: &str,
    subject: &str,
    lease: &Value,
    parent: Option<&Value>,
) -> Value {
    let mut event = json!({
        "schema": "kgateway.audit-admission.v1",
        "gateway_id": "gateway-a",
        "request_id": request,
        "reservation_id": Uuid::new_v4().to_string(),
        "lease_id": lease["id"],
        "subject": subject,
        "tenant": "tenant-a",
        "project": "project-a",
        "env": "prod",
        "trace_id": "a".repeat(32),
        "method": route["method"],
        "path": route["path"],
        "operation": route["operation"],
        "urn": SOURCE_URN,
        "protocol_action": "tasks/send",
        "audience": route["audience"],
        "credential_generation": 1,
    });
    if let Some(parent) = parent {
        event["trace_id"] = parent["trace_id"].clone();
    }
    event
}

#[test]
fn delegation_ticket_is_signed_idempotent_and_single_use() {
    let temporary = tempfile::tempdir().unwrap();
    let state = State::new(temporary.path().join("state.sqlite"), 3600).unwrap();
    let routes = routes();
    let clients = BTreeMap::from([
        ("source-a".into(), "s".repeat(32)),
        ("destination-a".into(), "d".repeat(32)),
    ]);
    delegation::verify_targets(&routes, &clients).unwrap();

    let identity = Map::from_iter([
        ("tenant".into(), json!("tenant-a")),
        ("project".into(), json!("project-a")),
        ("env".into(), json!("prod")),
        ("org".into(), json!("org-a")),
    ]);
    let grants = json!({
        "a2a.source": [SOURCE_URN],
        "a2a.destination": [SOURCE_URN],
    });
    let key = state
        .create_key(
            &identity,
            &grants,
            &isoformat(OffsetDateTime::now_utc() + Duration::hours(1)),
        )
        .unwrap();
    let subject = key["subject"].as_str().unwrap();
    let budgets = vec![
        json!({"tenant": "tenant-a", "operation": "a2a.source", "requests": 10,
            "replicas": {"gateway-a": 10}}),
        json!({"tenant": "tenant-a", "operation": "a2a.destination", "requests": 10,
            "replicas": {"gateway-a": 10}}),
    ];
    let leases = state
        .leases("gateway-a", &budgets, OffsetDateTime::now_utc(), 3600)
        .unwrap();
    let source_lease = leases
        .iter()
        .find(|lease| lease["operation"] == "a2a.source")
        .unwrap();
    let destination_lease = leases
        .iter()
        .find(|lease| lease["operation"] == "a2a.destination")
        .unwrap();

    let parent_request = Uuid::new_v4().to_string();
    let parent = admission(
        &routes["a2a.source"],
        &parent_request,
        subject,
        source_lease,
        None,
    );
    let parent_receipt = audit::confirm_admission(
        &state,
        "gateway-a",
        &parent,
        &routes,
        &BTreeSet::new(),
        true,
    )
    .unwrap();
    assert_eq!(parent_receipt["request_id"], json!(parent_request));

    let signing = SigningKey::from_bytes(&[23_u8; 32]);
    let key_file = temporary.path().join("delegation.pem");
    let pem = signing.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    std::fs::write(&key_file, pem).unwrap();
    let exchange = delegation::Exchange::new(&key_file, routes.clone()).unwrap();
    let request = json!({
        "parent_request_id": parent_request,
        "target": {"operation": "a2a.destination", "action": "tasks/send", "urn": SOURCE_URN},
    });
    let issued = exchange
        .exchange(&state, "source-a", &request, false)
        .unwrap();
    assert_eq!(
        exchange
            .exchange(&state, "source-a", &request, false)
            .unwrap(),
        issued
    );
    let token = issued["access_token"].as_str().unwrap();
    assert!(token.starts_with("kdel."));
    let claims_segment = token.split('.').nth(2).unwrap();
    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims_segment).unwrap()).unwrap();
    assert_eq!(claims["chain"], json!(["source-a"]));
    assert_eq!(claims["aud"], "destination-a");
    assert_eq!(claims["sub"], json!(subject));

    let child_request = Uuid::new_v4().to_string();
    let mut child = admission(
        &routes["a2a.destination"],
        &child_request,
        subject,
        destination_lease,
        Some(&parent),
    );
    child["delegation_ticket"] = claims["jti"].clone();
    let child_receipt =
        audit::confirm_admission(&state, "gateway-a", &child, &routes, &BTreeSet::new(), true)
            .unwrap();
    assert_eq!(child_receipt["request_id"], json!(child_request));
    assert_eq!(
        audit::confirm_admission(&state, "gateway-a", &child, &routes, &BTreeSet::new(), true,)
            .unwrap(),
        child_receipt
    );
    assert!(exchange
        .exchange(&state, "source-a", &request, false)
        .is_err());

    let mut second_use = child.clone();
    second_use["request_id"] = json!(Uuid::new_v4().to_string());
    second_use["reservation_id"] = json!(Uuid::new_v4().to_string());
    assert!(audit::confirm_admission(
        &state,
        "gateway-a",
        &second_use,
        &routes,
        &BTreeSet::new(),
        true,
    )
    .is_err());
}

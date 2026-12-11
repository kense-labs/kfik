use kgateway::control_plane::registry::{sha256_hex, Registry};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn contract(operation: &str) -> Value {
    let mut units = vec!["requests", "egress_bytes"];
    if operation == "maas.chat.create" {
        units.extend(["prompt_tokens", "completion_tokens"]);
    }
    json!({
        "protocol": "openai", "metering_units": units,
        "quota_dimensions": ["tenant", "project", "env"],
        "slo": {"availability": 0.99, "p99_ms": 500},
    })
}

#[test]
fn registry_exports_self_contained_openapi_acl_and_clients() {
    let target = json!([{
        "deployment": {"id": 1, "version": format!("sha256:{}", "1".repeat(64))}, "weight": 1,
    }]);
    let routes = json!({
        "chat.create": {
            "operation": "maas.chat.create", "audience": "urn:plat:maas:kstack",
            "method": "POST", "path": "/v1/chat/completions",
            "resource": {"kind": "model", "targets": {"a": target}},
            "routing": {"service": "kstack", "entrypoints": ["websecure"]},
            "contract": contract("maas.chat.create"),
        },
        "files.list": {
            "operation": "maas.files.list", "audience": "urn:plat:maas:kstack",
            "method": "GET", "path": "/v1/files/{id}",
            "resource": {"kind": "maas-asset", "urn": "urn:plat:maas:files"},
            "routing": {"service": "kstack", "entrypoints": ["websecure"]},
            "contract": contract("maas.files.list"),
        },
    });
    let registry = Registry::new(&routes).unwrap();
    let openapi = registry.open_api().unwrap();
    assert_eq!(
        openapi["paths"]["/v1/files/{id}"]["get"]["parameters"][0]["name"],
        "id"
    );
    let temporary = tempfile::tempdir().unwrap();
    registry.write_artifacts(temporary.path()).unwrap();
    for name in [
        "openapi.json",
        "client.rs",
        "client.go",
        "routers.acl",
        "manifest.json",
    ] {
        assert!(temporary.path().join(name).is_file(), "missing {name}");
    }
    let rust = std::fs::read_to_string(temporary.path().join("client.rs")).unwrap();
    assert!(rust.contains("pub fn request_maas_chat_create"));
    assert!(rust.contains("Some((id, \"file-\"))"));
    assert!(!rust.contains("@CONTRACT_SHA256@"));
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(temporary.path().join("manifest.json")).unwrap())
            .unwrap();
    let spec = std::fs::read(temporary.path().join("openapi.json")).unwrap();
    assert_eq!(manifest["sha256"]["openapi.json"], json!(sha256_hex(&spec)));
    assert_eq!(manifest["schema"], "kgateway.registry-artifacts.v1");
}

#[test]
fn registry_rejects_duplicate_sdk_names() {
    let mut first: BTreeMap<String, Value> = BTreeMap::new();
    first.insert(
        "a-b".into(),
        json!({
            "operation": "a.b", "audience": "service", "method": "GET", "path": "/a",
            "resource": {"kind": "rest"},
        }),
    );
    first.insert(
        "a_b".into(),
        json!({
            "operation": "a_b", "audience": "service", "method": "GET", "path": "/b",
            "resource": {"kind": "rest"},
        }),
    );
    let registry = Registry::new(&serde_json::to_value(first).unwrap()).unwrap();
    assert!(registry.open_api().is_err());
}

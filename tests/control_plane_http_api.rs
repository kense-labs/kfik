use reqwest::{blocking::Client, StatusCode};
use serde_json::{json, Value};
use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Default)]
struct NodeState {
    revocation_sequence: i64,
    applied: Option<Value>,
}

fn node_response(stream: &mut TcpStream, status: &str, value: &Value) {
    let body = serde_json::to_vec(value).unwrap();
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ).unwrap();
    stream.write_all(&body).unwrap();
}

fn serve_node(listener: TcpListener, gateway: String, state: Arc<Mutex<NodeState>>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let mut request = Vec::new();
        let mut buffer = [0_u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut buffer).unwrap();
            if read == 0 {
                return;
            }
            request.extend(&buffer[..read]);
            if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
        let content_length = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|value| value.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            let read = stream.read(&mut buffer).unwrap();
            if read == 0 {
                break;
            }
            request.extend(&buffer[..read]);
        }
        let first = headers.lines().next().unwrap_or_default();
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or_default();
        let path = parts.next().unwrap_or_default();
        let body: Value = if content_length == 0 {
            Value::Null
        } else {
            serde_json::from_slice(&request[header_end..header_end + content_length]).unwrap()
        };
        let mut state = state.lock().unwrap();
        let value = match (method, path.split('?').next().unwrap()) {
            ("GET", "/platform/revocations") => json!({
                "gateway_id": gateway, "sequence": state.revocation_sequence,
            }),
            ("POST", "/platform/revocations") => {
                state.revocation_sequence = body["sequence"].as_i64().unwrap();
                json!({
                    "gateway_id": gateway, "sequence": body["sequence"],
                    "fresh": !body["more"].as_bool().unwrap(),
                })
            }
            ("GET", "/snapshots/status") => json!({
                "gateway_id": gateway, "ready": true, "applied": state.applied,
            }),
            ("POST", "/snapshots/apply") => {
                let applied = json!({
                    "revision": body["revision"], "snapshot_digest": body["snapshot_digest"],
                    "expires_at": body["expires_at"],
                });
                state.applied = Some(applied.clone());
                json!({"gateway_id": gateway, "ready": true, "applied": applied})
            }
            _ => {
                node_response(
                    &mut stream,
                    "404 Not Found",
                    &json!({
                        "gateway_id": gateway, "error": "unknown",
                    }),
                );
                continue;
            }
        };
        node_response(&mut stream, "200 OK", &value);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_health(client: &Client, base: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(response) = client.get(format!("{base}/healthz")).send() {
            if response.status() == StatusCode::OK {
                return;
            }
        }
        if Instant::now() > deadline {
            panic!("kgateway control did not become healthy");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn write_config(directory: &Path, node_port: u16, control_port: u16, gateway: &str) {
    let target = json!([{
        "deployment": {"id": 1, "version": format!("sha256:{}", "1".repeat(64))}, "weight": 1,
    }]);
    let config = json!({
        "admin_token_env": "TEST_CONTROL_ADMIN",
        "audit_token_env": "TEST_CONTROL_AUDITOR",
        "state_db": "state.sqlite",
        "bind": "127.0.0.1",
        "port": control_port,
        "routes": {"chat.create": {
            "operation": "maas.chat.create", "audience": "urn:plat:maas:kstack",
            "method": "POST", "path": "/v1/chat/completions",
            "resource": {"kind": "model", "targets": {"a": target}},
        }},
        "budgets": [],
        "replicas": [{
            "id": gateway, "node_api": format!("http://127.0.0.1:{node_port}"),
            "node_token_env": "TEST_NODE_TOKEN", "usage_token_env": "TEST_USAGE_TOKEN",
            "snapshot_acl": "acl.txt",
            "signer": {"authorized_until": kgateway::control_plane::util::isoformat(kgateway::control_plane::util::timestamp() + time::Duration::hours(1))},
        }],
    });
    std::fs::write(
        directory.join("control.json"),
        serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    std::fs::write(
        directory.join("acl.txt"),
        "base { rule = `PathPrefix(`/`)` }\n",
    )
    .unwrap();
}

#[test]
fn real_binary_serves_control_plane_contract() {
    let temporary = tempfile::tempdir().unwrap();
    let gateway = Uuid::new_v4().to_string();
    let node_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let node_port = node_listener.local_addr().unwrap().port();
    let node_state = Arc::new(Mutex::new(NodeState::default()));
    thread::spawn({
        let gateway = gateway.clone();
        let node_state = node_state.clone();
        move || serve_node(node_listener, gateway, node_state)
    });
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let control_port = reservation.local_addr().unwrap().port();
    drop(reservation);
    write_config(temporary.path(), node_port, control_port, &gateway);

    let admin = "a".repeat(32);
    let auditor = "b".repeat(32);
    let child = Command::new(env!("CARGO_BIN_EXE_kgateway"))
        .arg("control")
        .arg("--config")
        .arg(temporary.path().join("control.json"))
        .env("TEST_CONTROL_ADMIN", &admin)
        .env("TEST_CONTROL_AUDITOR", &auditor)
        .env("TEST_NODE_TOKEN", "c".repeat(32))
        .env("TEST_USAGE_TOKEN", "d".repeat(32))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut _child = ChildGuard(child);
    let base = format!("http://127.0.0.1:{control_port}");
    let client = Client::builder().build().unwrap();
    wait_health(&client, &base);

    assert_eq!(
        client
            .post(format!("{base}/v1/keys"))
            .json(&json!({}))
            .send()
            .unwrap()
            .status(),
        401
    );
    let create = json!({
        "tenant": "tenant-a", "project": "project-a", "env": "prod", "org": "org-a",
        "grants": {"maas.chat.create": ["urn:plat:maas:model:a"]}, "ttl_seconds": 3600,
    });
    let response = client
        .post(format!("{base}/v1/keys"))
        .bearer_auth(&admin)
        .json(&create)
        .send()
        .unwrap();
    assert_eq!(response.status(), 201);
    let key: Value = response.json().unwrap();
    assert!(key["key"].as_str().unwrap().starts_with("kense_"));

    let release = client
        .get(format!("{base}/v1/releases/maas"))
        .bearer_auth(&admin)
        .send()
        .unwrap();
    assert_eq!(release.status(), 200);
    let current: Value = release.json().unwrap();
    assert_eq!(current["revision"], 0);
    let publish = json!({
        "expected_revision": 0, "alias": "a",
        "targets": [{"deployment": {"id": 3, "version": format!("sha256:{}", "3".repeat(64))}, "weight": 1}],
    });
    let response = client
        .post(format!("{base}/v1/releases/maas"))
        .bearer_auth(&admin)
        .header("Idempotency-Key", "publish-test")
        .json(&publish)
        .send()
        .unwrap();
    assert_eq!(response.status(), 201);
    assert_eq!(response.json::<Value>().unwrap()["revision"], 1);
    let replay = client
        .post(format!("{base}/v1/releases/maas"))
        .bearer_auth(&admin)
        .header("Idempotency-Key", "publish-test")
        .json(&publish)
        .send()
        .unwrap();
    assert_eq!(replay.status(), 201);
    assert_eq!(replay.json::<Value>().unwrap()["revision"], 1);
    let rollback = client
        .post(format!("{base}/v1/releases/maas/rollback"))
        .bearer_auth(&admin)
        .json(&json!({
            "expected_revision": 1, "alias": "a", "rollback_revision": 0,
        }))
        .send()
        .unwrap();
    assert_eq!(rollback.status(), 201);
    assert_eq!(rollback.json::<Value>().unwrap()["revision"], 2);

    let openapi = client
        .get(format!("{base}/v1/registry/openapi.json"))
        .bearer_auth(&admin)
        .send()
        .unwrap();
    assert_eq!(openapi.status(), 200);
    assert_eq!(
        openapi.json::<Value>().unwrap()["paths"]["/v1/chat/completions"]["post"]["operationId"],
        "maas.chat.create"
    );
    let audit = client
        .get(format!("{base}/v1/audit/tenant-a?after=0&limit=10"))
        .bearer_auth(&auditor)
        .send()
        .unwrap();
    assert_eq!(audit.status(), 200);
    assert!(
        audit.json::<Value>().unwrap()["events"]
            .as_array()
            .unwrap()
            .len()
            >= 2
    );

    let revoke = client
        .delete(format!(
            "{base}/v1/keys/{}",
            key["subject"].as_str().unwrap()
        ))
        .bearer_auth(&admin)
        .send()
        .unwrap();
    assert_eq!(revoke.status(), 200);
    assert_eq!(revoke.json::<Value>().unwrap()["revoked"], true);
    assert_eq!(
        client
            .get(format!("{base}/missing"))
            .send()
            .unwrap()
            .status(),
        404
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while node_state.lock().unwrap().applied.is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(node_state.lock().unwrap().applied.is_some());

    #[cfg(unix)]
    {
        unsafe {
            libc::kill(_child.0.id() as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Some(status) = _child.0.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "kgateway control did not shut down cleanly: {status}"
                );
                return;
            }
            if Instant::now() > deadline {
                panic!("kgateway control did not stop after SIGTERM");
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = _child.0.kill();
        let _ = _child.0.wait();
    }
}

use kgateway::control_plane::{
    maas_releases::Releases, registry::Registry, replicas::Node, state::State, Error, Result,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tempfile::TempDir;

fn target(deployment_id: i64) -> Value {
    json!([{
        "deployment": {"id": deployment_id, "version": format!("sha256:{}", "1".repeat(64))},
        "weight": 1,
    }])
}

fn registry(a: i64, embeddings: bool) -> Registry {
    let mut routes = BTreeMap::new();
    for (operation, kind, method, path) in [
        ("models.list", "model-list", "GET", "/v1/models"),
        ("chat.create", "model", "POST", "/v1/chat/completions"),
    ] {
        routes.insert(
            operation.to_owned(),
            json!({
                "operation": format!("maas.{operation}"),
                "audience": "urn:plat:maas:kstack",
                "method": method,
                "path": path,
                "resource": {"kind": kind, "targets": {"a": target(a), "b": target(2)}},
            }),
        );
    }
    routes.get_mut("models.list").unwrap()["resource"]["urn"] = json!("urn:plat:maas:models");
    if embeddings {
        let mut route = routes["chat.create"].clone();
        route["operation"] = json!("maas.embeddings.create");
        route["path"] = json!("/v1/embeddings");
        routes.insert("embeddings.create".into(), route);
    }
    Registry::new(&serde_json::to_value(routes).unwrap()).unwrap()
}

struct Fixture {
    _temporary: TempDir,
    path: PathBuf,
    releases: Releases,
}

impl Fixture {
    fn new() -> Self {
        Self::with_registry(registry(1, false))
    }

    fn with_registry(registry: Registry) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("state.sqlite");
        let releases = Releases::new(State::new(&path, 3600).unwrap(), &registry).unwrap();
        Self {
            _temporary: temporary,
            path,
            releases,
        }
    }

    fn reopen(&self, registry: Registry) -> Releases {
        Releases::new(State::new(&self.path, 3600).unwrap(), &registry).unwrap()
    }

    fn publish(&self, expected: i64, alias: &str, deployment: i64, tenant: Option<&str>) {
        let mut change = json!({
            "expected_revision": expected, "alias": alias, "targets": target(deployment),
        });
        if let Some(tenant) = tenant {
            change["tenant"] = json!(tenant);
        }
        self.releases.commit(&change, false, None).unwrap();
    }

    fn status(&self) -> Value {
        self.releases
            .status(&BTreeMap::<String, MockNode>::new(), None)
            .unwrap()
    }
}

#[test]
fn rollback_keeps_another_alias_at_its_active_revision() {
    let fixture = Fixture::new();
    fixture.publish(0, "a", 3, None);
    fixture.publish(1, "b", 4, None);
    let releases = fixture.reopen(registry(9, false));
    assert_eq!(
        releases
            .commit(
                &json!({
                    "expected_revision": 2, "alias": "a", "rollback_revision": 0,
                }),
                true,
                None
            )
            .unwrap()["revision"],
        3
    );
    for targets in releases
        .status(&BTreeMap::<String, MockNode>::new(), None)
        .unwrap()["targets"]
        .as_object()
        .unwrap()
        .values()
    {
        assert_eq!(targets, &json!({"a": target(1), "b": target(4)}));
    }
    for targets in releases
        .status(&BTreeMap::<String, MockNode>::new(), Some(2))
        .unwrap()["targets"]
        .as_object()
        .unwrap()
        .values()
    {
        assert_eq!(targets, &json!({"a": target(3), "b": target(4)}));
    }
}

#[test]
fn rollback_refuses_partial_coverage_for_a_new_route() {
    let fixture = Fixture::new();
    fixture.publish(0, "a", 3, None);
    let releases = fixture.reopen(registry(1, true));
    let error = releases
        .commit(
            &json!({
                "expected_revision": 1, "alias": "a", "rollback_revision": 0,
            }),
            true,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(error, Error::Conflict(message) if message.contains("does not cover all routes"))
    );
    let status = releases
        .status(&BTreeMap::<String, MockNode>::new(), None)
        .unwrap();
    assert_eq!(status["revision"], 1);
    assert_eq!(status["targets"]["embeddings.create"]["a"], target(1));
}

#[test]
fn tenant_and_default_rollbacks_are_independent_and_durable() {
    let fixture = Fixture::new();
    fixture.publish(0, "a", 3, None);
    fixture.publish(1, "a", 4, Some("pilot"));
    fixture.publish(2, "b", 5, Some("pilot"));
    fixture.publish(3, "a", 6, Some("partner"));
    let releases = fixture.reopen(registry(1, false));
    assert_eq!(
        releases
            .commit(
                &json!({
                    "expected_revision": 4, "alias": "a", "rollback_revision": 0,
                }),
                true,
                None
            )
            .unwrap()["revision"],
        5
    );
    let (_, routes) = releases.policy_routes(&registry(1, false).routes).unwrap();
    for route in routes.values() {
        assert_eq!(route["resource"]["targets"]["a"], target(1));
        assert_eq!(
            route["tenant_targets"],
            json!({
                "pilot": {"a": target(4), "b": target(5)},
                "partner": {"a": target(6)},
            })
        );
    }
    assert_eq!(
        releases
            .commit(
                &json!({
                    "expected_revision": 5, "alias": "a", "rollback_revision": 0, "tenant": "pilot",
                }),
                true,
                None
            )
            .unwrap()["revision"],
        6
    );
    for tenants in releases
        .status(&BTreeMap::<String, MockNode>::new(), None)
        .unwrap()["tenant_targets"]
        .as_object()
        .unwrap()
        .values()
    {
        assert_eq!(
            tenants,
            &json!({"pilot": {"b": target(5)}, "partner": {"a": target(6)}})
        );
    }
    let restored = releases
        .commit(
            &json!({
                "expected_revision": 6, "alias": "a", "rollback_revision": 2, "tenant": "pilot",
            }),
            true,
            None,
        )
        .unwrap();
    assert_eq!(restored["revision"], 7);
    for tenants in releases
        .status(&BTreeMap::<String, MockNode>::new(), None)
        .unwrap()["tenant_targets"]
        .as_object()
        .unwrap()
        .values()
    {
        assert_eq!(
            tenants,
            &json!({
                "pilot": {"a": target(4), "b": target(5)}, "partner": {"a": target(6)},
            })
        );
    }
}

#[test]
fn tenant_validation_checks_the_effective_catalogue() {
    let fixture = Fixture::new();
    let duplicate = json!({
        "expected_revision": 0, "alias": "a", "tenant": "pilot", "targets": target(2),
    });
    assert!(fixture.releases.commit(&duplicate, false, None).is_err());
    assert_eq!(fixture.status()["revision"], 0);
    fixture.publish(0, "a", 3, Some("pilot"));
    let duplicate = json!({
        "expected_revision": 1, "alias": "b", "targets": target(3),
    });
    assert!(fixture.releases.commit(&duplicate, false, None).is_err());
    assert_eq!(fixture.status()["revision"], 1);
}

#[test]
fn idempotent_writes_survive_reopening_and_a_later_release() {
    let fixture = Fixture::new();
    let change = json!({
        "expected_revision": 0, "alias": "a", "tenant": "pilot", "targets": target(3),
    });
    let result = fixture
        .releases
        .commit(&change, false, Some("publish"))
        .unwrap();
    fixture.publish(1, "b", 4, None);
    let releases = fixture.reopen(registry(1, false));
    assert_eq!(
        releases.commit(&change, false, Some("publish")).unwrap(),
        result
    );
    let conflicting = json!({
        "expected_revision": 0, "alias": "a", "tenant": "pilot", "targets": target(5),
    });
    assert!(releases
        .commit(&conflicting, false, Some("publish"))
        .is_err());
    let rollback = json!({
        "expected_revision": 2, "alias": "a", "tenant": "pilot", "rollback_revision": 0,
    });
    let restored = releases.commit(&rollback, true, Some("rollback")).unwrap();
    assert_eq!(
        releases.commit(&rollback, true, Some("rollback")).unwrap(),
        restored
    );
    assert_eq!(
        releases
            .status(&BTreeMap::<String, MockNode>::new(), None)
            .unwrap()["revision"],
        3
    );
    let db = rusqlite::Connection::open(&fixture.path).unwrap();
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM audit WHERE action LIKE 'maas.release.%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 3);
}

#[derive(Clone)]
struct MockNode {
    id: String,
    ready: Arc<Mutex<bool>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl MockNode {
    fn new(id: &str, ready: bool) -> Self {
        Self {
            id: id.into(),
            ready: Arc::new(Mutex::new(ready)),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Node for MockNode {
    fn id(&self) -> &str {
        &self.id
    }

    fn get(&self, path: &str) -> Result<Value> {
        self.calls.lock().unwrap().push(path.into());
        Ok(json!({"gateway_id": self.id, "ready": *self.ready.lock().unwrap()}))
    }
}

#[test]
fn readiness_requires_the_live_snapshot_on_every_replica() {
    let fixture = Fixture::new();
    let first = MockNode::new("first", true);
    let second = MockNode::new("second", false);
    let replicas = BTreeMap::from([
        ("first".into(), first.clone()),
        ("second".into(), second.clone()),
    ]);
    fixture.publish(0, "a", 3, None);
    fixture
        .releases
        .published("first", 1, 4, &format!("sha256:{}", "1".repeat(64)))
        .unwrap();
    assert_eq!(
        fixture.releases.readiness(&replicas, 1).unwrap()["status"],
        "pending"
    );
    assert!(second.calls.lock().unwrap().is_empty());
    fixture
        .releases
        .published("second", 1, 5, &format!("sha256:{}", "2".repeat(64)))
        .unwrap();
    assert_eq!(
        fixture.releases.readiness(&replicas, 1).unwrap()["status"],
        "pending"
    );
    *second.ready.lock().unwrap() = true;
    assert_eq!(
        fixture.releases.readiness(&replicas, 1).unwrap()["status"],
        "ready"
    );
    assert_eq!(
        second.calls.lock().unwrap().last().unwrap(),
        &format!(
            "/snapshots/status?gateway_id=second&revision=5&snapshot_digest=sha256%3A{}",
            "2".repeat(64)
        ),
    );
    fixture.publish(1, "b", 4, None);
    assert_eq!(
        fixture.releases.readiness(&replicas, 1).unwrap()["status"],
        "superseded"
    );
}

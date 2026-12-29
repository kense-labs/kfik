"""Non-managed control and witness regression tests against temporary SQLite databases."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

from managed_snapshot_e2e import free_port


@contextmanager
def serve(binary, directory, witness=False):
    port = free_port()
    state = directory / "state.sqlite"
    config = directory / "control.json"
    config.write_text(json.dumps(dict(bind="127.0.0.1", port=port, state_db=str(state),
                                      admin_token_env="TEST_CONTROL_ADMIN")))
    env = dict(os.environ, TEST_CONTROL_ADMIN="temporary-control-token")
    args = (["witness", "--db", state, "--bind", "127.0.0.1", "--port", str(port)]
            if witness else ["control", "--config", config])

    def call(path, data=None):
        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=12)) as conn:
            conn.request("GET" if data is None else "POST", path,
                         None if data is None else json.dumps(data),
                         {"Connection": "close", "Authorization": "Bearer " + env["TEST_CONTROL_ADMIN"],
                          "Content-Type": "application/json"})
            response = conn.getresponse()
            return response.status, json.loads(response.read())

    with subprocess.Popen([binary, *args], cwd=directory, env=env) as child:
        try:
            for _ in range(200):
                assert child.poll() is None, child.returncode
                try:
                    if call("/healthz")[0] == 200:
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError("service startup")
            with closing(sqlite3.connect(state)) as db:
                yield call, db
        finally:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                raise


def parallel(fn, workers):
    barrier = threading.Barrier(workers)

    def invoke(i):
        barrier.wait(timeout=10)
        return fn(i)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(invoke, range(workers)))


def fail_insert(db, table, condition="1"):
    db.execute(f"""CREATE TRIGGER stop_write BEFORE INSERT ON {table} WHEN {condition}
                   BEGIN SELECT RAISE(FAIL,'simulated failure'); END;""")
    db.commit()


def enable_insert(db):
    db.execute("DROP TRIGGER stop_write")
    db.commit()


def test_control(call, db):
    print("SQLite", sqlite3.sqlite_version, db.execute("PRAGMA journal_mode").fetchone()[0])

    def budget(scope, limit=1, operation="infer", tier="tenant"):
        return call("/v1/budgets", dict(tier=tier, scope=scope, operation=operation, limit_requests=limit))[0]

    def reserve(tenant):
        return call("/v1/budgets/reserve", dict(tenant=tenant, operation="infer",
                                              project="p1", env="prod", units=1))[0]

    assert budget("units", 3) == 200
    request = dict(tenant="units", project="p1", env="prod", operation="infer")
    for value in (0, -1, 1.2, "5", {}, None, True, 2**63):
        assert call("/v1/budgets/reserve", request | {"units": value})[0] == 400, value
    assert db.execute("SELECT used_requests FROM budgets WHERE scope='units'").fetchone() == (0,)
    assert db.execute("SELECT COUNT(*) FROM budget_leases WHERE tenant='units'").fetchone() == (0,)
    assert call("/v1/budgets/reserve", request)[0] == 200
    assert call("/v1/budgets/reserve", request | {"units": 2})[0] == 200
    assert db.execute("SELECT used_requests FROM budgets WHERE scope='units'").fetchone() == (3,)
    assert db.execute("SELECT units FROM budget_leases WHERE tenant='units' ORDER BY units").fetchall() == [(1,), (2,)]
    print("PASS invalid units leave quota and leases unchanged, omitted units default to one")

    for i in range(8):
        tenant = f"t{i}"
        assert budget(tenant) == 200
        statuses = parallel(lambda _: reserve(tenant), 6)
        assert sorted(statuses) == [200] + [409] * 5, statuses
        assert db.execute("SELECT used_requests FROM budgets WHERE scope=?", (tenant,)).fetchall() == [(1,)]
        assert db.execute("SELECT count(*) FROM budget_leases WHERE tenant=?", (tenant,)).fetchone() == (1,)
    print("PASS 8 tenants x 6 concurrent reservations. One 200, five 409, one charge and one lease per tenant")
    assert budget("wild", 5) == budget("wild", 1, "*") == budget("all", 1, "*") == 200
    for tenant in ("all", "wild"):
        assert [reserve(tenant) for _ in range(2)] == [200, 409]
    assert db.execute("SELECT used_requests FROM budgets WHERE scope='wild'").fetchall() == [(1,), (1,)]
    assert budget("rollback") == budget("p1", tier="project") == budget("prod", tier="env") == 200
    fail_insert(db, "budget_leases")
    assert reserve("rollback") == 500
    assert db.execute("SELECT used_requests FROM budgets WHERE scope IN ('rollback','p1','prod')").fetchall() == [(0,)] * 3
    enable_insert(db)
    print("PASS exact and wildcard caps, three-tier rollback on failed lease insertion")

    reports = "/v1/batches/reports"
    for i, status in enumerate(("running", "completed", "failed")):
        bid = f"batch_{i+1:024x}"
        payload = dict(batch_id=bid, tenant="t1", total_requests=10)
        results = parallel(lambda _: call(reports, payload)[0], 5)
        assert sorted(results) == [200] * 4 + [201], results
        change = dict(completed_requests=7 if i == 0 else 8, failed_requests=2, status=status)
        code, existing = call(f"{reports}/{bid}/reconcile", change)
        assert code == 200 and all(existing[k] == v for k, v in change.items()), existing
        assert call(reports, payload) == (200, existing)
        for diff in (dict(tenant="other"), dict(total_requests=1)):
            assert call(reports, payload | diff)[0] == 409
        assert call(f"{reports}/{bid}") == (200, existing)
    assert db.execute("SELECT count(*) FROM batch_reports").fetchone() == (3,)
    print("PASS concurrent batch creation, replay preserves running, completed and failed totals. Conflicts rejected")

    releases = "/v1/maas/releases"
    release = dict(model_alias="model-a", deployment_id=7, digest="sha256:" + "1" * 64)
    assert call(releases, release)[0] == 200
    db.execute("ALTER TABLE maas_tenant_overrides RENAME TO missing")
    assert call(releases, release | {"digest": "sha256:" + "2" * 64})[0] == 500
    assert db.execute("SELECT revision,digest FROM maas_releases").fetchall() == [(1, release["digest"])]
    db.execute("ALTER TABLE missing RENAME TO maas_tenant_overrides")
    print("PASS failed release read leaves prior revision and digest unchanged")

    assert parallel(lambda i: budget(f"audit-{i}"), 16) == [200] * 16
    events = db.execute("SELECT prev_hash,event_hash FROM audit_events ORDER BY seq").fetchall()
    assert len(events) == 1 + 8 + 3 + 3 + 6 + 1 + 16, len(events)
    assert [r[0] for r in events] == ["0" * 64] + [r[1] for r in events[:-1]]
    print("PASS all", len(events), "audit events form one continuous sequence")
    fail_insert(db, "audit_events")
    assert budget("rollback", 100) == 500
    assert db.execute("SELECT limit_requests FROM budgets WHERE scope='rollback'").fetchone() == (1,)
    assert call(reports, payload | {"batch_id": "batch_" + "b" * 24})[0] == 500
    assert db.execute("SELECT count(*) FROM batch_reports").fetchone() == (3,)
    assert call(releases, release | {"digest": "sha256:" + "2" * 64})[0] == 500
    assert db.execute("SELECT revision FROM maas_releases").fetchall() == [(1,)]
    provider = dict(provider_id="test", tenant="t1", provider_url="https://vault.local:8200",
                    secret_ref="urn:plat:vault:secret:k1", kms_key_id="transit/k1")
    assert call("/v1/vault/providers", provider)[0] == 500
    assert db.execute("SELECT count(*) FROM vault_providers").fetchone() == (0,)
    assert db.execute("SELECT count(*) FROM audit_events").fetchone() == (len(events),)
    enable_insert(db)
    print("PASS injected audit failure rolls back budget, batch, release and vault writes")

    # RAISE(IGNORE) yields SQLITE_DONE with no affected row. A successful
    # statement alone must not cause a phantom lease or audit event.
    def ignored_write(clause, path, body):
        db.execute(f"CREATE TRIGGER stop_write BEFORE {clause} BEGIN SELECT RAISE(IGNORE); END;")
        db.commit()
        try:
            assert call(path, body)[0] == 500, clause
        finally:
            enable_insert(db)

    assert budget("rollback", 10, "*") == 200
    ignored_write("UPDATE ON budgets WHEN OLD.operation='*'", "/v1/budgets/reserve",
                  dict(tenant="rollback", operation="infer", project="p1", env="prod", units=1))
    assert db.execute("SELECT used_requests FROM budgets WHERE scope IN ('rollback','p1','prod')").fetchall() == [(0,)] * 4
    assert db.execute("SELECT count(*) FROM budget_leases WHERE tenant='rollback'").fetchone() == (0,)
    ignored_write("INSERT ON budgets", "/v1/budgets",
                  dict(tier="tenant", scope="ignored", operation="infer", limit_requests=1))
    ignored_write("INSERT ON maas_tenant_overrides", releases + "/model-a/override",
                  dict(tenant="t1", digest="sha256:" + "2" * 64))
    ignored_write("INSERT ON kense_keys", "/v1/keys", dict(tenant="t1", project="p1", env="prod", org="org"))
    assert db.execute("SELECT count(*) FROM audit_events").fetchone() == (len(events) + 1,)
    assert db.execute("SELECT revision FROM maas_releases").fetchall() == [(1,)]
    assert db.execute("SELECT count(*) FROM maas_tenant_overrides").fetchone() == (0,)
    assert db.execute("SELECT count(*) FROM kense_keys").fetchone() == (0,)
    print("PASS skipped wildcard update and skipped business inserts leave no partial charge, lease or phantom audit")

    usage = "/v1/usage"
    batch = {"batch_id": "batch-1", "records_jsonl": "".join(json.dumps(dict(
        tenant="t1", operation=op, requests=1)) + "\n" for op in ("first", "second", "third"))}
    fail_insert(db, "usage_events", "NEW.operation='second'")
    assert call(usage, batch)[0] == 500
    enable_insert(db)
    assert call(usage, batch | {"records_jsonl": '{}\ninvalid\n'})[0] == 422
    assert call(usage)[1]["event_rows"] == 0
    assert call(usage, batch) == (200, {"batch_id": "batch-1", "accepted": 3})
    assert call(usage, batch) == (200, {"batch_id": "batch-1", "accepted": 3})
    assert call(usage, batch | {"records_jsonl": "{}\n"})[0] == 409
    assert call(usage)[1]["event_rows"] == 3
    assert call(usage, batch | {"batch_id": "batch-2"})[1]["accepted"] == 3
    assert call(usage)[1]["total_requests"] == 6
    print("PASS usage rollback, idempotent retry, conflicting ID rejection and distinct identical deliveries")
    old = {"records_jsonl": batch["records_jsonl"]}
    assert call(usage, old) == (200, {"accepted": 3})
    assert call(usage, old) == (200, {"accepted": 3})
    assert call(usage)[1]["total_requests"] == 12
    print("PASS unkeyed legacy deliveries retain append semantics")


def test_witness(call, db):
    def send(i):
        code, receipt = call("/v1/witness/sign", {"payload_hash": f"{i:064x}"})
        assert code == 201 and receipt["payload_hash"] == f"{i:064x}"
        return receipt["seq"], receipt["prev_hash"], receipt["anchor_hash"]
    rows = sorted(parallel(send, 16))
    assert rows == db.execute("SELECT seq,prev_hash,anchor_hash FROM witness_anchors ORDER BY seq").fetchall()
    assert [r[0] for r in rows] == list(range(1, 17))
    assert [r[1] for r in rows[1:]] == [r[2] for r in rows[:-1]]
    print("PASS 16 simultaneous witness requests return distinct stored sequences and consecutive links")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    for test in (test_witness, test_control):
        with tempfile.TemporaryDirectory() as tmp:
            with serve(Path(sys.argv[1]).resolve(), Path(tmp), test is test_witness) as args:
                test(*args)

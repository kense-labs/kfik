"""Loopback managed publisher, MaaS and delayed witness regression tests."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from threading import Thread
import time
from uuid import uuid4, uuid5, UUID

import jsonschema
from managed_control_state_e2e import free_port, write_policy, running, request
from platform_audit_witness_e2e import WRITER_ENV
from witness_schemas import Witness, canonical, event_digest, fetch, process

ROOT = Path(__file__).resolve().parents[1]


def validate(name, value):
    schema = json.loads((ROOT / "contracts" / (name + "-v1.schema.json")).read_bytes())
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(value)


def wait(check, why):
    deadline = time.monotonic() + 16
    while not check():
        if time.monotonic() >= deadline:
            raise TimeoutError(why)
        time.sleep(.05)


class Replica(BaseHTTPRequestHandler):
    def reply(self, **fields):
        raw = json.dumps(dict(gateway_id=self.server.replica, **fields)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path.endswith("/platform/revocations"):
            self.reply(sequence=self.server.revocations[-1]["sequence"] if self.server.revocations else 0)
        else:
            self.reply()

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.endswith("/platform/revocations"):
            self.server.revocations.append(message)
            self.reply(sequence=message["sequence"], fresh=True)
        else:
            assert self.path.endswith("/snapshots/apply")
            line = message["acl"].split("platform_policy { json = ")[1]
            self.server.policy = json.loads(json.JSONDecoder().raw_decode(line)[0])
            self.reply(ready=True, applied=message)


def maas(base, env, db, replica):
    shared = dict(trace_id=uuid4().hex, tenant="tenant-test", project="test-project", env="test")
    cases = {
        "maas-usage": dict(**shared, urn="urn:plat:maas:model:m1", operation="maas.chat.create",
                           status=200, outcome="ok", tokens=dict(prompt=2, completion=1)),
        "maas-batch-report": dict(**shared, batch_id="batch_" + uuid4().hex[:24], revision=1,
                                  observed_at=datetime.now(timezone.utc).isoformat(),
                                  status="in_progress", total=2, completed=1, failed=0),
    }
    for name, event in cases.items():
        event.update(request_id=str(uuid4()), reservation_id=str(uuid4()), schema=f"kfik.{name}.v1")
        parent = dict(event)
        if name == "maas-batch-report":
            event.update(report_id=str(uuid5(UUID(event["request_id"]), "batch-status:1")))
            parent.update(urn="urn:plat:maas:batches", operation="maas.batches.create", reserved_requests=2)
        validate(name, event)
        payload = json.dumps(parent).encode()
        db.execute("INSERT INTO usage_events VALUES (?,?,?,?,?,?)",
                   (event["request_id"], "request-started", None, replica, payload, hashlib.sha256(payload).hexdigest()))
        db.commit()

        def submit(item):
            status, body = request(base + "/v1/maas-usage", token="Bearer " + env["TEST_CONTROL_MAAS"], body=item)
            return status, json.loads(body)
        tables = ("maas_usage_events",) if name == "maas-usage" else ("maas_batch_reports", "maas_batches")
        for table in tables:
            db.execute(f"CREATE TRIGGER skip BEFORE INSERT ON {table} BEGIN SELECT RAISE(IGNORE); END;")
            db.commit()
            try:
                status, _ = submit(event)
                assert status == 503, (table, status)
                assert all(db.execute(f"SELECT count(*) FROM {item}").fetchone() == (0,) for item in tables)
            finally:
                db.execute("DROP TRIGGER skip")
                db.commit()
        print("PASS", name, "skipped inserts returned no receipt or partial state")
        for prefix in ("kfik", "kfik", "kgateway", "kfik"):
            status, receipt = submit(event | {"schema": f"{prefix}.{name}.v1"})
            assert status == 200 and receipt["schema"] == f"{prefix}.{name}-receipt.v1", (status, receipt)
        delta = {"tokens": None} if name == "maas-usage" else {"completed": 0}
        assert submit(event | delta)[0] == 409
        assert submit(event | {"schema": f"kfik.{name}.v2"})[0] == 400
        print("PASS", name, "valid request, mixed-version receipt replay, conflict and version rejection")
    for table in ("maas_usage_events", "maas_batch_reports"):
        assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (1,)


def fairness(witness, db):
    # The first tenant has already archived a different first entry. Its 409
    # must leave all 32 other eligible tenants reachable within two sweeps.
    for i in range(33):
        name = f"case-{i:02d}"
        item = dict(schema="kgateway.audit-anchor.v1", tenant=name, sequence=1, previous="0" * 64,
                    event={"actor": "current", "schema": "kfik.audit.v1"})
        if not i:
            prior = item | {"event": {"actor": "prior", "schema": "kfik.audit.v1"}}
            prior["digest"] = event_digest(prior)
            status, _ = witness.call("/v1/anchors", witness.writer, data=canonical(prior),
                                     headers={"Content-Type": "application/json"})
            assert status == 200
        db.execute("INSERT INTO tenant_audit VALUES (?,?,?,?,?)",
                   (name, 1, item["previous"], event_digest(item), canonical(item["event"]).decode()))
        db.execute("INSERT INTO tenant_audit_heads VALUES (?,1,0)", (name,))
    db.commit()

    def acknowledged():
        return db.execute("SELECT witnessed FROM tenant_audit_heads WHERE tenant LIKE 'case-%' "
                          "ORDER BY tenant").fetchall() == [(0,)] + [(1,)] * 32
    wait(acknowledged, "witness starvation")
    print("PASS 33 tenants, first remains in conflict, remaining 32 witnessed including second page")


def run(binary, root, server):
    cert, key = root / "cert.pem", root / "cert.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1",
                    "-keyout", key, "-out", cert], check=True)
    witness = Witness(binary, root, free_port(), cert, cert, key, fetch, process)
    child = witness.start("worker.log")
    try:
        port = free_port()
        config, server.replica = write_policy(root, port)
        server.revocations, server.policy = [], None
        conf = json.loads(config.read_text())
        conf.update(maas_usage_token_env="TEST_CONTROL_MAAS", audit_witness=witness.settings)
        conf["replicas"][0]["node_api"] = f"http://127.0.0.1:{server.server_port}/api/gateway"
        config.write_text(json.dumps(conf))
        acl = root / "replica.acl"
        initial = acl.read_bytes()
        acl.unlink()
        env = os.environ.copy()
        for name in ("TEST_CONTROL_OPERATOR", "TEST_CONTROL_NODE", "TEST_CONTROL_USAGE", "TEST_CONTROL_MAAS"):
            env[name] = secrets.token_urlsafe(24)
        env[WRITER_ENV] = witness.writer
        base = f"http://127.0.0.1:{port}"
        log = root / "runtime.log"
        with running(binary, config, base, env, log), closing(sqlite3.connect(root / "control.sqlite")) as db:
            wait(lambda: "publisher initialization failed" in log.read_text(), "retry diagnostic")
            assert server.policy is None and not server.revocations
            # A pre-upgrade publisher can leave a valid but undelivered
            # revocation in the outbox. Its replay must use the current schema.
            issued = datetime.now(timezone.utc)
            pending = dict(schema="kgateway.platform-revocations.v1", gateway_id=server.replica,
                           sequence=1, issued_at=issued.isoformat(),
                           valid_until=(issued + timedelta(seconds=75)).isoformat(), more=False, changes=[])
            db.execute("INSERT OR REPLACE INTO revocation_delivery VALUES (?,0,0,?,0)",
                       (server.replica, json.dumps(pending)))
            db.commit()
            acl.write_bytes(initial)
            maas(base, env, db, server.replica)
            fairness(witness, db)
            wait(lambda: server.policy is not None, "publisher recovery")
            validate("platform-revocations", server.revocations[0])
            assert server.revocations[0] == pending | {"schema": "kfik.platform-revocations.v1"}
            print("PASS pending pre-upgrade revocation retained delivery fields and used the current schema")
            validate("platform-policy", server.policy)
            wait(lambda: db.execute("SELECT node_revision FROM maas_release_publications").fetchall() == [(1,)],
                 "snapshot application acknowledgement")
            wait(lambda: len(server.revocations) >= 2, "fresh revocation after replay")
            validate("platform-revocations", server.revocations[1])
            assert server.revocations[1]["sequence"] == 2
            print("PASS delayed replica ACL recovered without restart, both emitted schemas valid and revision 1 acknowledged")
    finally:
        child.terminate()
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            raise


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Replica) as srv:
        worker = Thread(target=srv.serve_forever, daemon=True)
        worker.start()
        try:
            run(Path(sys.argv[1]).resolve(), Path(tmp), srv)
        finally:
            srv.shutdown()
            worker.join()

"""Verify shared Rust and K credentials, revocations, audit and usage state."""

import argparse
import base64
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.error import URLError
from uuid import uuid4

from managed_snapshot_e2e import free_port, request


OPERATION = "directory.read"
RESOURCE = "urn:plat:directory:catalog"


@contextmanager
def running(binary, config, base, environment, log_path):
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [str(binary), "control", "--config", str(config)], cwd=log_path.parent,
            env=environment, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 12
            while True:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError(log_path.read_text())
                try:
                    status, body = request(f"{base}/healthz")
                except URLError:
                    time.sleep(0.05)
                    continue
                assert status == 200 and json.loads(body) == {"ok": True}, (status, body)
                break
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise


def rejected(binary, config, environment):
    stopped = subprocess.run(
        [str(binary), "control", "--config", str(config)], cwd=config.parent,
        env=environment, capture_output=True, timeout=5,
    )
    assert stopped.returncode != 0, stopped.stderr


def usage_batch(replica, lease, subject, epoch, sequence, after=None):
    request_id = str(uuid4())
    context = {
        "schema": "kgateway.platform-usage.v1", "request_id": request_id,
        "reservation_id": str(uuid4()), "subject": subject, "tenant": "tenant-test",
        "project": "test-project", "env": "test", "trace_id": uuid4().hex,
        "operation": OPERATION, "urn": RESOURCE, "lease_id": lease,
        "at": datetime.now(timezone.utc).isoformat(),
    }
    events = [
        {**context, "kind": "request-started", "event_id": request_id},
        {**context, "kind": "request-terminal", "event_id": str(uuid4()),
         "billing_parent": request_id, "status": 200, "outcome": "succeeded", "egress_bytes": 7},
    ]
    batch = {
        "schema": "kgateway.usage-batch.v1", "gateway_id": replica,
        "batch_id": str(uuid4()), "records": [],
    }
    if after is not None:
        batch["after"] = after
    for position, event in enumerate(events, sequence):
        raw = json.dumps(event).encode()
        batch["records"].append({
            "cursor": {"boot_epoch": epoch, "sequence": position}, "event_id": event["event_id"],
            "payload_base64": base64.b64encode(raw).decode(), "payload_sha256": hashlib.sha256(raw).hexdigest(),
        })
    return batch


def write_policy(directory, port):
    config = directory / "control.json"
    replica = str(uuid4())
    (directory / "replica.acl").write_text(f'managed {{ gateway_id = "{replica}" }}\n')
    config.write_text(json.dumps({
        "bind": "127.0.0.1", "port": port, "state_db": "control.sqlite",
        "admin_token_env": "TEST_CONTROL_OPERATOR", "budget_window_seconds": 3600,
        "replicas": [{
            "id": replica, "node_api": f"http://127.0.0.1:{free_port()}/api/gateway",
            "node_token_env": "TEST_CONTROL_NODE", "usage_token_env": "TEST_CONTROL_USAGE",
            "snapshot_acl": "replica.acl",
            "signer": {
                "issuer": "urn:plat:identity:fixture", "key_id": "fixture-key",
                "authorized_until": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            },
        }],
        "routes": {"directory": {
            "method": "GET", "path": "/directory", "audience": "urn:plat:service:directory",
            "operation": OPERATION, "resource": {"kind": "fixed", "urn": RESOURCE},
            "routing": {"service": "directory", "entrypoints": ["edge"]},
            "contract": {
                "protocol": "rest", "metering_units": ["requests", "egress_bytes"],
                "quota_dimensions": ["tenant", "project", "env"],
                "slo": {"availability": 0.999, "p99_ms": 1000},
            },
        }},
        "budgets": [{"tenant": "tenant-test", "operation": OPERATION, "requests": 4, "replicas": {replica: 4}}],
    }))

    return config, replica


def test_exchange(writer, reader, directory):
    environment = {**os.environ}
    for name in ("TEST_CONTROL_OPERATOR", "TEST_CONTROL_NODE", "TEST_CONTROL_USAGE"):
        environment[name] = secrets.token_urlsafe(32)
    token = "Bearer " + environment["TEST_CONTROL_OPERATOR"]
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    config, replica = write_policy(directory, port)
    keys = base + "/v1/keys"
    usage = base + "/v1/usage"
    producer = "Bearer " + environment["TEST_CONTROL_USAGE"]
    state = directory / "control.sqlite"
    lease = str(uuid4())
    epoch = str(uuid4())
    first_batch = None
    first_receipt = None
    credential = {
        "tenant": "tenant-test", "project": "test-project", "env": "test", "org": "org-test",
        "grants": {OPERATION: [RESOURCE]}, "ttl_seconds": 1800,
    }
    credentials = []
    for index, (binary, other) in enumerate(((writer, reader), (reader, writer))):
        with running(binary, config, base, environment, directory / f"controller-{index}.log"):
            rejected(other, config, environment)
            assert request(keys, body=credential)[0] == 401
            assert request(keys, token=token, body={**credential, "grants": {OPERATION: ["urn:plat:unlisted"]}})[0] == 400
            status, raw = request(keys, token=token, body=credential)
            assert status == 201, (status, raw)
            minted = json.loads(raw)
            assert set(minted) == {"subject", "key", "expires_at"}
            assert minted["key"].startswith("kense_") and minted["key"].count(".") == 1
            if credentials:
                subject = credentials[-1]["subject"]
                for _ in range(2):
                    status, raw = request(f"{keys}/{subject}", token=token, method="DELETE")
                    assert status == 200 and json.loads(raw) == {"subject": subject, "revoked": True}, (status, raw)
            credentials.append(minted)
            if index == 0:
                with closing(sqlite3.connect(state)) as db, db:
                    db.execute(
                        "INSERT INTO leases VALUES (?, ?, ?, ?, ?, ?)",
                        ("tenant-test", OPERATION, int(time.time()) // 3600 * 3600, replica, lease, 4),
                    )
                first_batch = usage_batch(replica, lease, minted["subject"], epoch, 1)
                assert request(usage, token=token, body=first_batch)[0] == 401
                damaged = json.loads(json.dumps(first_batch))
                damaged["records"][1]["payload_sha256"] = "0" * 64
                assert request(usage, token=producer, body=damaged)[0] == 400
                status, first_receipt = request(usage, token=producer, body=first_batch)
                assert status == 200, (status, first_receipt)
            else:
                assert request(usage, token=producer, body=first_batch) == (200, first_receipt)
                receipt = json.loads(first_receipt)
                after = {"boot_epoch": epoch, "sequence": 2}
                assert receipt["acknowledged_through"] == after
                assert request(usage, token=producer, body={**first_batch, "after": after})[0] == 409
                discontinuous = usage_batch(replica, lease, minted["subject"], epoch, 4, after)
                assert request(usage, token=producer, body=discontinuous)[0] == 409
                continued = usage_batch(replica, lease, minted["subject"], epoch, 3, after)
                status, raw = request(usage, token=producer, body=continued)
                assert status == 200 and json.loads(raw)["acknowledged_through"]["sequence"] == 4, (status, raw)

    with closing(sqlite3.connect(state)) as db, db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT count(*) FROM credentials").fetchone() == (2,)
        assert db.execute("SELECT subject, generation FROM revocations").fetchall() == [(credentials[0]["subject"], 1)]
        assert db.execute("SELECT count(*) FROM usage_receipts").fetchone() == (2,)
        assert db.execute("SELECT count(*) FROM usage_events").fetchone() == (4,)
        assert db.execute("SELECT epoch, seq FROM usage_tips").fetchone() == (epoch, 4)
        assert db.execute("SELECT sequence, witnessed FROM tenant_audit_heads").fetchone() == (7, 0)
        chain = db.execute("SELECT sequence, previous, digest, event FROM tenant_audit ORDER BY sequence").fetchall()
        events = ["key.created", "request-started", "request-terminal", "key.created",
                  "key.revoked", "request-started", "request-terminal"]
        previous = "0" * 64
        for expected, (sequence, parent, digest, event) in enumerate(chain, 1):
            assert sequence == expected and parent == previous
            schema = json.loads(event)["schema"]
            assert schema in ("kgateway.audit.v1", "kfik.audit.v1")
            preimage = f"{schema}\0tenant-test\0{sequence}\0{previous}\0{event}".encode()
            assert hashlib.sha256(preimage).hexdigest() == digest
            assert json.loads(event)["action"] == events[expected - 1]
            assert all(value["key"] not in event for value in credentials)
            previous = digest
    for suffix in (".fenced", ".restore"):
        fence = Path(str(state) + suffix)
        fence.write_text("{}\n")
        for binary in (writer, reader):
            rejected(binary, config, environment)
        fence.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("writer", type=Path)
    parser.add_argument("reader", type=Path)
    args = parser.parse_args()
    writer = args.writer.resolve(strict=True)
    reader = args.reader.resolve(strict=True)
    with TemporaryDirectory(prefix="kgateway-control-identity-") as temporary:
        test_exchange(writer, reader, Path(temporary))
    print(f"PASS {writer} -> {reader} shared credentials, revocations, audit, usage receipts and writer fencing")


if __name__ == "__main__":
    main()

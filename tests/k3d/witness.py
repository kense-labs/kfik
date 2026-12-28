"""Exercise a control plane whose only path to the witness is its TLS Service."""

from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from managed_control_state_e2e import OPERATION, RESOURCE, free_port, request, running, write_policy
from state_upgrade import DATABASE, TENANT, copy_policy, exchange, inspect_state, recover, sha256, verify_anchors

ROOT = Path("/data")
OLD = Path("/tmp/1.5.0/kfik")
NEW = Path("/tmp/1.5.2/kfik")
CERT = ROOT / "tls.crt"
PUBLIC = ROOT / "verification.pem"
EVIDENCE = ROOT / "control.json"
SERVICE = os.environ["WITNESS_IP"]
BASE = f"https://{SERVICE}:9443"


def serve():
    config = ROOT / "witness.json"
    if not config.exists():
        for command in (
            ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1", "-subj",
             "/CN=witness", "-addext", f"subjectAltName=IP:{SERVICE}", "-keyout", "tls.key", "-out", CERT],
            ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", "witness.key"],
            ["openssl", "pkey", "-in", "witness.key", "-pubout", "-out", PUBLIC],
        ):
            subprocess.run(command, check=True, capture_output=True, timeout=20)
        config.write_text(json.dumps({
            "bind": "0.0.0.0", "port": 9443, "state_file": "witness.sqlite",
            "append_token_env": "DRILL_WRITER", "audit_token_env": "DRILL_READER",
            "tls": {"cert": str(CERT), "key": "tls.key"}, "signing_key_file": "witness.key",
        }))
    os.execv(NEW, [NEW, "witness", "--config", config])


def verify_service():
    # Use the original certificate even after deletion and re-creation of the witness.
    context = ssl.create_default_context(cafile=str(CERT))
    deadline = time.monotonic() + 30
    while True:
        try:
            with urlopen(BASE + "/healthz", context=context, timeout=2) as response:
                assert response.status == 200
                return
        except URLError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.25)


def head(directory):
    uri = (directory / DATABASE).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return db.execute("SELECT sequence,witnessed FROM tenant_audit_heads WHERE tenant=?", (TENANT,)).fetchone()


def await_receipt(directory, expected):
    deadline = time.monotonic() + 20
    while head(directory) != (expected, expected):
        assert time.monotonic() < deadline, "missing witness confirmation"
        time.sleep(0.1)


def mint(base, token):
    status, raw = request(base + "/v1/keys", token=token, body={
        "tenant": TENANT, "project": "test-project", "env": "test", "org": "org-test",
        "grants": {OPERATION: [RESOURCE]}, "ttl_seconds": 1800,
    })
    assert status == 201
    return json.loads(raw)["subject"]


def revoke(base, token, subject):
    status, raw = request(base + "/v1/keys/" + subject, token=token, method="DELETE")
    assert status == 200 and json.loads(raw) == {"subject": subject, "revoked": True}


def control(stage):
    env = os.environ.copy()
    for name in ("TEST_CONTROL_OPERATOR", "TEST_CONTROL_NODE", "TEST_CONTROL_USAGE"):
        env[name] = secrets.token_urlsafe(32)
    token = "Bearer " + env["TEST_CONTROL_OPERATOR"]
    first, upgraded, rollback = ROOT / "original", ROOT / "upgraded", ROOT / "rollback"
    if stage == "initialize":
        verify_service()
        subprocess.run(["age-keygen", "-o", "identity"], check=True, capture_output=True, timeout=10)
        (ROOT / "recipient").write_bytes(subprocess.check_output(["age-keygen", "-y", "identity"]))
        first.mkdir()
        port = free_port()
        config, _ = write_policy(first, port)
        settings = {"endpoint": BASE + "/v1/anchors", "token_env": "DRILL_WRITER", "ca_file": str(CERT),
                    "verification_key": str(PUBLIC), "interval_seconds": 1}
        config.write_text(json.dumps({**json.loads(config.read_text()), "audit_witness": settings}))
        evidence = {"public_key_sha256": sha256(PUBLIC)}
        base = f"http://127.0.0.1:{port}"
        with running(OLD, config, base, env, first / "control.log"):
            subject = mint(base, token)
            await_receipt(first, 1)
            revoke(base, token, subject)
        _, evidence["upgrade"] = exchange(OLD, NEW, config, upgraded, env, 2)
        EVIDENCE.write_text(json.dumps(evidence))
        return

    config = upgraded / "control.json"
    base = f"http://127.0.0.1:{json.loads(config.read_text())['port']}"
    evidence = json.loads(EVIDENCE.read_text())
    pending = ROOT / "pending"
    if stage == "offline":
        with running(NEW, config, base, env, upgraded / "offline.log"):
            pending.write_text(mint(base, token))
            time.sleep(2)
            assert head(upgraded) == (3, 2)
        # No witness means an unconfirmed write cannot be published as a checkpoint.
        blocked = upgraded / "blocked.age"
        recover(NEW, config, blocked, env, error="could not reconcile source audit heads")
        assert not blocked.exists() and not (upgraded / (DATABASE + ".fenced")).exists()
        evidence["disconnected"] = {"sequence": 3, "witnessed": 2, "handoff_blocked": True}
        EVIDENCE.write_text(json.dumps(evidence))
        return

    verify_service()
    assert head(upgraded) == (3, 2)
    start = time.monotonic()
    with running(NEW, config, base, env, upgraded / "resume.log"):
        await_receipt(upgraded, 3)
        evidence["catch_up_seconds"] = time.monotonic() - start
    restored, evidence["rollback"] = exchange(NEW, OLD, config, rollback, env, 3)
    with running(OLD, restored, base, env, rollback / "control.log"):
        revoke(base, token, pending.read_text())
        await_receipt(rollback, 4)
    evidence["final"] = inspect_state(rollback / DATABASE, 4)
    stale = copy_policy(restored, ROOT / "stale")
    recover(OLD, stale, upgraded / "checkpoint.age", env, restore=True, error="stale")
    assert not (stale.parent / DATABASE).exists()
    evidence["stale_rejected"] = True
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("expected one phase with assertions enabled")
    os.chdir(ROOT)
    os.umask(0o077)
    mode = sys.argv[1]
    if mode == "serve":
        serve()
    elif mode == "verify":
        proof = json.load(sys.stdin)
        assert sha256(PUBLIC) == proof["public_key_sha256"]
        verify_anchors(ROOT, proof)
        print(json.dumps({"verified_sequences": [2, 3, 4], "public_key_sha256": sha256(PUBLIC)}))
    elif mode in ("initialize", "offline", "resume"):
        control(mode)
    else:
        raise SystemExit("unknown phase")

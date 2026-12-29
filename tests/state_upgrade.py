"""Crash a live control plane, replay its WAL and exchange witnessed checkpoints both ways."""
import argparse
import base64
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import sqlite3
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.error import URLError
from urllib.request import urlopen

from managed_control_state_e2e import OPERATION, RESOURCE, free_port, rejected, request, running, write_policy

ACTIONS = ["key.created", "key.revoked", "key.created", "key.revoked"]
DATABASE = "control.sqlite"
TENANT = "tenant-test"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def version(path):
    words = subprocess.check_output([path, "--version"], text=True, timeout=10).split()
    assert words[0] == "kfik"
    return words[1]


@contextmanager
def witness(binary, root, env):
    port = free_port()
    cert = root / "tls.crt"
    public = root / "verification.pem"
    config = root / "witness.json"
    for command in (
        ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1", "-subj",
         "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "tls.key", "-out", cert],
        ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", "witness.key"],
        ["openssl", "pkey", "-in", "witness.key", "-pubout", "-out", public],
        ["age-keygen", "-o", "identity"],
    ):
        subprocess.run(command, cwd=root, check=True, capture_output=True, timeout=20)
    (root / "recipient").write_bytes(subprocess.check_output(["age-keygen", "-y", "identity"], cwd=root))
    config.write_text(json.dumps({
        "bind": "127.0.0.1", "port": port, "state_file": "witness.sqlite",
        "append_token_env": "DRILL_WRITER", "audit_token_env": "DRILL_READER",
        "tls": {"cert": str(cert), "key": str(root / "tls.key")}, "signing_key_file": "witness.key",
    }))
    base = f"https://127.0.0.1:{port}"
    context = ssl.create_default_context(cafile=str(cert))
    with (root / "witness.log").open("wb") as log:
        proc = subprocess.Popen([binary, "witness", "--config", config], cwd=root, env=env,
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 15
            while True:
                assert proc.poll() is None and time.monotonic() < deadline, "witness did not start"
                try:
                    with urlopen(base + "/healthz", context=context, timeout=2) as response:
                        assert response.status == 200
                        break
                except URLError:
                    time.sleep(0.1)
            yield {"endpoint": base + "/v1/anchors", "token_env": "DRILL_WRITER",
                   "ca_file": str(cert), "verification_key": str(public), "interval_seconds": 1}
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def verify_anchors(root, evidence):
    """Verify the independent Ed25519 receipts even after a cold remount."""
    uri = (root / "witness.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn, TemporaryDirectory() as work:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        payload, signature = Path(work) / "receipt", Path(work) / "signature"
        for phase in ("upgrade", "rollback", "final"):
            state = evidence[phase]
            row = conn.execute("SELECT digest,receipt FROM anchors WHERE tenant=? AND sequence=?",
                               (TENANT, state["events"])).fetchone()
            assert row and row[0] == state["tip"]
            receipt = json.loads(row[1])
            signature.write_bytes(base64.b64decode(receipt.pop("signature"), validate=True))
            assert receipt == {"digest": state["tip"], "tenant": TENANT, "sequence": state["events"],
                               "schema": "kgateway.audit-anchor-receipt.v1"}
            payload.write_text(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
            subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", root / "verification.pem",
                            "-rawin", "-in", payload, "-sigfile", signature],
                           capture_output=True, timeout=10, check=True)


def inspect_state(path, count):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
        chain = conn.execute("SELECT tenant, sequence, previous, digest, event FROM tenant_audit ORDER BY sequence").fetchall()
        assert len(chain) == count
        tip = "0" * 64
        for index, (tenant, sequence, previous, digest, event) in enumerate(chain, 1):
            record = json.loads(event)
            assert record["schema"] in ("kfik.audit.v1", "kgateway.audit.v1")
            assert tenant == TENANT and sequence == index and previous == tip
            assert record["action"] == ACTIONS[index - 1]
            data = f"{record['schema']}\0{tenant}\0{index}\0{tip}\0{event}".encode()
            tip = hashlib.sha256(data).hexdigest()
            assert digest == tip
        heads = conn.execute("SELECT tenant,sequence,witnessed FROM tenant_audit_heads").fetchall()
        assert heads == [(TENANT, count, count)], heads
        creds = conn.execute("SELECT * FROM credentials ORDER BY subject").fetchall()
        revoked = conn.execute("SELECT subject,generation FROM revocations ORDER BY subject").fetchall()
        assert len(creds) == (count + 1) // 2 and len(revoked) == count // 2
        assert all(subject in {row[0] for row in creds} and gen == 1 for subject, gen in revoked)
        facts = hashlib.sha256(json.dumps([creds, revoked, chain, heads]).encode()).hexdigest()
        return {"events": count, "tip": tip, "facts_sha256": facts}


def recover(binary, config, archive, env, *, restore=False, error=None):
    root = config.parent.parent
    args = ["--identity", root / "identity", "--witness-reader-env", "DRILL_READER"] if restore else [
        "--recipients", root / "recipient"]
    result = subprocess.run([binary, "recovery", "restore" if restore else "handoff",
                             "--config", config, "--archive", archive, *args],
                            env=env, cwd=root, capture_output=True, timeout=30, text=True)
    if error:
        assert result.returncode != 0 and error in result.stderr, result.stderr
        return
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def copy_policy(source, destination):
    destination.mkdir(mode=0o700)
    for name in ("replica.acl", "control.json"):
        shutil.copyfile(source.parent / name, destination / name)
    return destination / "control.json"


def exchange(writer, reader, config, target, env, count):
    source = config.parent / DATABASE
    archive = config.parent / "checkpoint.age"
    receipt = recover(writer, config, archive, env)
    assert archive.read_bytes().startswith(b"age-encryption.org/v1\n")
    assert receipt["archive_sha256"] == sha256(archive)
    assert recover(writer, config, archive, env) == receipt
    assert (config.parent / (DATABASE + ".fenced")).exists()
    rejected(writer, config, env)
    expected = inspect_state(source, count)
    destination = copy_policy(config, target)
    damaged = config.parent / "corrupt.age"
    damaged.write_bytes(archive.read_bytes()[:-1])
    recover(reader, destination, damaged, env, restore=True, error="latest witnessed checkpoint")
    assert not (target / (DATABASE + "-wal")).exists()
    assert not (target / DATABASE).exists() and not (target / (DATABASE + ".restore")).exists()
    assert recover(reader, destination, archive, env, restore=True) == receipt
    assert inspect_state(target / DATABASE, count) == expected
    retry = copy_policy(config, target.with_name(target.name + "-replay"))
    recover(reader, retry, archive, env, restore=True, error="independent witness rejected")
    assert not (retry.parent / DATABASE).exists()
    return destination, {**expected, "archive_sha256": sha256(archive)}


def run(old, new, root, versions, candidate=False):
    env = os.environ.copy()
    for name in ("DRILL_WRITER", "DRILL_READER", "TEST_CONTROL_OPERATOR", "TEST_CONTROL_NODE", "TEST_CONTROL_USAGE"):
        env[name] = secrets.token_urlsafe(32)
    token = "Bearer " + env["TEST_CONTROL_OPERATOR"]
    first = root / "primary"
    first.mkdir(mode=0o700)
    credential = {"tenant": TENANT, "project": "test-project", "env": "test", "org": "org-test",
                  "grants": {OPERATION: [RESOURCE]}, "ttl_seconds": 1800}
    with witness(new, root, env) as settings:
        port = free_port()
        base = f"http://127.0.0.1:{port}"
        config, _ = write_policy(first, port)
        config.write_text(json.dumps({**json.loads(config.read_text()), "audit_witness": settings}))

        def mint():
            status, raw = request(base + "/v1/keys", token=token, body=credential)
            assert status == 201, status
            return json.loads(raw)["subject"]

        def revoke(subject):
            status, raw = request(base + "/v1/keys/" + subject, token=token, method="DELETE")
            assert status == 200 and json.loads(raw) == {"subject": subject, "revoked": True}

        state = first / DATABASE
        wal = first / (DATABASE + "-wal")
        with running(old, config, base, env, first / "control.log") as proc:
            # A read transaction prevents an automatic checkpoint from hiding a broken WAL replay.
            with closing(sqlite3.connect(state.as_uri() + "?mode=ro", uri=True)) as reader:
                mode = reader.execute("PRAGMA journal_mode").fetchone()[0]
                if mode == "wal":
                    reader.execute("BEGIN")
                else:
                    # Only the candidate job supports the rollback-journal fallback.
                    # The released binary compatibility drill still requires WAL.
                    assert candidate and mode == "delete", mode
                assert reader.execute("SELECT count(*) FROM credentials").fetchone() == (0,)
                before = sha256(state)
                subject = mint()
                proc.kill()
                assert proc.wait(timeout=10) == -signal.SIGKILL
                expected = 0 if mode == "wal" else 1
                assert reader.execute("SELECT count(*) FROM credentials").fetchone() == (expected,)
        evidence = {"versions": versions, "journal_mode": mode}
        if mode == "wal":
            assert before == sha256(state) and wal.stat().st_size > 32
            evidence.update(wal_bytes=wal.stat().st_size, wal_sha256=sha256(wal))
        else:
            assert before != sha256(state)
        with running(new, config, base, env, first / "replay.log"):
            revoke(subject)
        config, evidence["upgrade"] = exchange(old, new, config, root / "upgrade", env, 2)
        with running(new, config, base, env, config.parent / "control.log"):
            subject = mint()
        config, evidence["rollback"] = exchange(new, old, config, root / "rollback", env, 3)
        with running(old, config, base, env, config.parent / "control.log"):
            revoke(subject)
            deadline = time.monotonic() + 15
            with closing(sqlite3.connect(config.parent / DATABASE)) as db:
                while db.execute("SELECT witnessed FROM tenant_audit_heads").fetchone() != (4,):
                    assert time.monotonic() < deadline, "witness did not anchor rollback"
                    time.sleep(0.1)
        evidence["final"] = inspect_state(config.parent / DATABASE, 4)
        # The fourth event advanced the witness beyond the most recent checkpoint.
        stale = copy_policy(config, root / "stale")
        recover(old, stale, root / "upgrade" / "checkpoint.age", env, restore=True, error="stale")
        assert not (stale.parent / DATABASE).exists()
        return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--verify-restored", action="store_true")
    parser.add_argument("--candidate", action="store_true",
                        help="exercise the same current binary on both sides, independently of release compatibility")
    args = parser.parse_args()
    old, new, root = args.old.resolve(strict=True), args.new.resolve(strict=True), args.directory.resolve()
    versions = [version(old), version(new)]
    if args.candidate:
        if old != new or not __debug__:
            raise SystemExit("candidate mode requires the same binary and enabled assertions")
    elif versions != ["1.5.0", "1.5.2"] or not __debug__:
        raise SystemExit("requires 1.5.0 and 1.5.2 and enabled Python assertions")
    evidence = root / "evidence.json"
    if args.verify_restored:
        result = json.loads(evidence.read_text())
        assert result["versions"] == versions
        for name, transition, count in (("primary", "upgrade", 2), ("upgrade", "rollback", 3)):
            assert {**inspect_state(root / name / DATABASE, count),
                    "archive_sha256": sha256(root / name / "checkpoint.age")} == result[transition]
        assert inspect_state(root / "rollback" / DATABASE, 4) == result["final"]
    else:
        root.mkdir(mode=0o700)
        result = run(old, new, root, versions, args.candidate)
    verify_anchors(root, result)
    if not args.verify_restored:
        evidence.write_text(json.dumps(result, indent=2) + "\n")
    print("PASS", "remounted control state" if args.verify_restored else f"{result['journal_mode']} crash recovery and witnessed bidirectional handoff")


if __name__ == "__main__":
    main()

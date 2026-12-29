"""Exercise a mixed-schema audit chain against a real HTTPS witness."""
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

repo = Path(os.environ.get("RUST_REPO", Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(repo.resolve() / "tests"))
from platform_audit_witness_e2e import Witness, canonical, event_digest


def fetch(url, token, context, data=None, headers=None):
    target = urlsplit(url)
    client = http.client.HTTPSConnection(target.hostname, target.port, context=context, timeout=5)
    try:
        client.request("POST" if data else "GET", target.path, data,
                       {**(headers or {}), "Authorization": "Bearer " + token})
        response = client.getresponse()
        return response.status, response.read()
    finally:
        client.close()


def process(binary, args, log, env):
    with log.open("wb") as output:
        return subprocess.Popen([binary, *args], env=env, stderr=output, stdout=output)


def check(binary, root):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cert, key = root / "cert.pem", root / "cert.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1",
                    "-keyout", key, "-out", cert], check=True)
    witness = Witness(binary, root, port, cert, cert, key, fetch, process)
    valid_config = witness.config.read_text()
    bad_config = json.loads(valid_config)
    bad_config["signing_key_file"] = str(key)
    witness.config.write_text(json.dumps(bad_config))
    rejected = witness.start("invalid.log")
    try:
        assert rejected.wait(timeout=5) == 1
        assert "signing key must be Ed25519" in (witness.directory / "invalid.log").read_text()
        print("PASS incompatible signing key rejected before startup")
    finally:
        if rejected.poll() is None:
            rejected.kill()
            rejected.wait()
        witness.config.write_text(valid_config)

    def post(record, token=witness.writer):
        return witness.call("/v1/anchors", token, data=canonical(record),
                            headers={"Content-Type": "application/json"})

    records = []
    previous = "0" * 64
    for i, (anchor, event) in enumerate([("kgateway", "kgateway"), ("kfik", "kgateway"),
                                          ("kfik", "kfik"), ("kgateway", "kfik")], 1):
        record = dict(schema=anchor + ".audit-anchor.v1", tenant="tenant-test",
                      sequence=i, previous=previous,
                      event=dict(actor="test", schema=event + ".audit.v1"))
        previous = record["digest"] = event_digest(record)
        records.append(record)
    for attempt in range(2):
        child = witness.start(f"run-{attempt}.log")
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    assert post(records[0], witness.reader)[0] == 401
                    break
                except ConnectionRefusedError:
                    if child.poll() is not None or time.monotonic() > deadline:
                        raise
                    time.sleep(.05)
            zero = records[0] | {"sequence": 0}
            zero["digest"] = event_digest(zero)
            assert post(zero)[0] == 400
            print("PASS sequence zero rejected")
            for record in records:
                for bad in (record | {"schema": "kfik.audit-anchor.v2"},
                            record | {"event": {"schema": "kfik.audit.v2"}}):
                    bad["digest"] = event_digest(bad)
                    assert post(bad)[0] == 400
                assert post(record | {"digest": "f" * 64})[0] == 400
                status, body = post(record)
                assert status == 200, (status, body)
                assert json.loads(body)["schema"] == record["schema"].replace("anchor.", "anchor-receipt.")
            rows = witness.evidence(check_conflict=True)
            assert [row["record"] for row in rows] == records
        finally:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            assert child.returncode == 0
    print("PASS mixed anchor and event schemas, signatures, replay, conflicts and restart")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        check(sys.argv[1], Path(tmp))

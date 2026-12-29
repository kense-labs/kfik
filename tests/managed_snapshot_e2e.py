"""Verify the public Node API and exchange a managed snapshot journal across binaries."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import UTC, datetime, timedelta
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from threading import Thread
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4


NODE_TOKEN = "isolated-managed-snapshot-test"
PREFIX = "/api/gateway"


class Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"managed route active"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def request(url, *, body=None, token=None, method=None, extra_headers=None):
    headers = {"Connection": "close", **(extra_headers or {})}
    if isinstance(body, dict):
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    if token:
        headers["Authorization"] = token
    req = Request(url, data=body, headers=headers, method=method)
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, response.read()
    except HTTPError as error:
        with error:
            return error.code, error.read()


@contextlib.contextmanager
def gateway(binary, config, node_address, log_path, *, with_process=False):
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [str(binary), "--config", str(config)],
            env={**os.environ, "SNAPSHOT_TEST_NODE_TOKEN": NODE_TOKEN},
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 10
            while process.poll() is None:
                try:
                    status, raw = request(
                        node_address + PREFIX + "/health", token=f"bearer {NODE_TOKEN}"
                    )
                except URLError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
                    continue
                assert status == 200, (status, raw)
                health = json.loads(raw)
                assert health["state"] == "Running", health
                assert health["mode"] == "cloud-managed", health
                for counter in ("uptime_secs", "active_connections", "total_requests"):
                    assert isinstance(health[counter], int) and health[counter] >= 0
                yield process if with_process else health
                return
            raise AssertionError(f"{binary} exited with {process.returncode}")
        except Exception as error:
            log.flush()
            error.add_note(log_path.read_text(errors="replace")[-10000:])
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def envelope(gateway_id, revision, expected, acl, *, duration=timedelta(minutes=20)):
    now = datetime.now(UTC)
    return {
        "schema": "kgateway.managed-snapshot.v1",
        "gateway_id": gateway_id,
        "revision": revision,
        "expected_revision": expected,
        "snapshot_digest": "sha256:" + hashlib.sha256(acl.encode()).hexdigest(),
        "issued_at": now.isoformat(),
        "expires_at": (now + duration).isoformat(),
        "acl": acl,
    }


def verify(writer, reader, directory, upstream):
    node_port, edge_port = free_port(), free_port()
    node = f"http://127.0.0.1:{node_port}"
    edge = f"http://127.0.0.1:{edge_port}"
    gateway_id = str(uuid4())
    state = directory / "snapshot.json"
    config = directory / "bootstrap.acl"
    bootstrap = f"""
mode {{ kind = "cloud-managed" }}
managed {{
    gateway_id = "{gateway_id}"
    state_file = "{state}"
}}
management {{
    enabled = true
    address = "127.0.0.1:{node_port}"
    auth_token_env = "SNAPSHOT_TEST_NODE_TOKEN"
    allowed_ips = ["127.0.0.1"]
}}
entrypoints "http" {{ address = "127.0.0.1:{edge_port}" }}
"""
    config.write_text(bootstrap)

    def acl(path):
        return bootstrap + f'''
services "test" {{ load_balancer {{ servers = [{{ url = "{upstream}" }}] }} }}
routers "test" {{ rule = "Path(`{path}`)" service = "test" }}
'''

    def api(path, *, body=None, expected=200):
        status, raw = request(node + PREFIX + path, body=body, token=f"Bearer {NODE_TOKEN}")
        assert status == expected, (path, status, raw)
        return json.loads(raw)

    def select(snapshot):
        keys = ("gateway_id", "revision", "snapshot_digest")
        return "/snapshots/status/?" + urlencode({key: snapshot[key] for key in keys})

    first = envelope(gateway_id, 1, None, acl("/first"))
    with gateway(writer, config, node, directory / "writer.log") as health:
        assert health["gateway_id"] == gateway_id
        assert request(node + "/health", token=f"Bearer {NODE_TOKEN}") == (
            404, b'{"error":"Not found"}'
        )
        assert request(node + PREFIX + "/health") == (401, b'{"error":"Unauthorized"}')
        assert api("/platform/revocations", expected=404) == {
            "error": "Platform admission is not configured"
        }
        current = api("/snapshots/status")
        version = subprocess.check_output([writer, "--version"], text=True).strip()
        legacy = version.startswith("kgateway ") and "-klang" not in version
        assert current == {
            "schema": "kgateway.managed-snapshot-status.v1" if legacy else "kfik.managed-snapshot-status.v1",
            "gateway_id": gateway_id,
            "state": "uninitialized",
            "ready": False,
            "replayed": False,
        }, current
        assert request(edge + "/first")[0] == 404
        api("/snapshots/status?revision=1", expected=400)
        api("/snapshots/apply", body={}, expected=400)
        api("/snapshots/apply", body=b'{"acl":"one","acl":"two"}', expected=400)
        wrong_digest = {**first, "snapshot_digest": "sha256:" + "0" * 64}
        rejected = api("/snapshots/apply", body=wrong_digest, expected=422)
        assert rejected["state"] == "rejected" and not rejected["ready"], rejected
        assert api(select(wrong_digest))["state"] == "rejected"
        wrong_target = {**first, "gateway_id": str(uuid4())}
        api("/snapshots/apply", body=wrong_target, expected=409)
        protected = envelope(gateway_id, 1, None, acl("/first").replace("127.0.0.1", "localhost", 1))
        api("/snapshots/apply", body=protected, expected=422)
        assert api("/snapshots/status")["state"] == "rejected"
        result = api("/snapshots/apply/", body=first)
        assert result["ready"] and not result["replayed"], result
        assert result["schema"] == "kgateway.managed-snapshot-status.v1"
        if not legacy:
            replay = api("/snapshots/apply", body={**first, "schema": "kfik.managed-snapshot.v1"})
            assert replay["schema"] == "kfik.managed-snapshot-status.v1" and replay["replayed"], replay
        api("/snapshots/apply", body={**first, "schema": "kfik.managed-snapshot.v2"}, expected=422)
        assert result["applied"]["revision"] == 1
        assert datetime.fromisoformat(result["applied"]["expires_at"]) == datetime.fromisoformat(first["expires_at"])
        assert state.stat().st_mode & 0o077 == 0
        assert api(select(first))["ready"]
        assert not api("/snapshots/status")["ready"]
        assert api("/snapshots/apply", body=first)["replayed"]
        assert request(edge + "/first") == (200, b"managed route active")
        no_cas = envelope(gateway_id, 2, None, acl("/second"))
        api("/snapshots/apply", body=no_cas, expected=409)

        candidates = [
            envelope(gateway_id, 2, 1, acl("/second")),
            envelope(gateway_id, 3, 1, acl("/third")),
        ]
        with ThreadPoolExecutor(2) as pool:
            concurrent = list(pool.map(
                lambda candidate: request(
                    node + PREFIX + "/snapshots/apply", body=candidate, token=f"Bearer {NODE_TOKEN}"
                ),
                candidates,
            ))
        assert sorted(status for status, _ in concurrent) == [200, 409], concurrent
        winner = candidates[0 if concurrent[0][0] == 200 else 1]
        assert api(select(winner))["ready"]
        assert api(select(first))["state"] == "not-applied"

    with gateway(reader, config, node, directory / "reader.log"):
        assert api(select(winner))["ready"]
        assert api("/snapshots/apply", body=winner)["replayed"]
        assert request(edge + "/first")[0] == 404
        active_path = "/second" if winner["revision"] == 2 else "/third"
        assert request(edge + active_path) == (200, b"managed route active")

    prepared = json.loads(state.read_text())
    prepared["phase"] = "prepared"
    del prepared["applied_at"]
    state.write_text(json.dumps(prepared))
    with gateway(reader, config, node, directory / "prepared-reader.log"):
        assert api(select(winner))["ready"]
        assert json.loads(state.read_text())["phase"] == "applied"
        # The full unsigned revision range is part of the persisted wire contract.
        latest = envelope(
            gateway_id, (1 << 64) - (2 if writer == reader else 1), winner["revision"], acl("/expired"),
            duration=timedelta(seconds=3),
        )
        assert api("/snapshots/apply", body=latest)["ready"]
        assert request(edge + "/expired") == (200, b"managed route active")
        deadline = time.monotonic() + 5
        while api(select(latest))["state"] != "expired":
            assert time.monotonic() < deadline
            time.sleep(0.05)
        assert request(edge + "/expired")[0] == 503
    if writer == reader:
        with gateway(reader, config, node, directory / "expired-restart.log"):
            assert api(select(latest))["state"] == "expired"
            assert request(edge + "/expired")[0] == 503
            assert api("/snapshots/apply", body=latest, expected=422)["ready"] is False
            replacement = envelope(gateway_id, latest["revision"] + 1, latest["revision"], acl("/replacement"))
            assert api("/snapshots/apply", body=replacement)["ready"]
            assert request(edge + "/replacement") == (200, b"managed route active")
            print("PASS GW-34 expired snapshot restart accepted a higher revision")
    print(f"PASS {writer} -> {reader} managed snapshot API and journal exchange")


def verify_revocations(writer, reader, directory, fixture):
    node_port, edge_port = free_port(), free_port()
    node = f"http://127.0.0.1:{node_port}"
    gateway_id = str(uuid4())
    state = directory / "budget.json"
    spool = directory / "usage"
    key = directory / "signer.pem"
    source = json.loads(fixture.read_text())["test_private_key_pkcs8"]
    raw = base64.urlsafe_b64decode(source + "=" * (-len(source) % 4))
    key.write_bytes(
        b"-----BEGIN PRIVATE KEY-----\n"
        + base64.encodebytes(raw)
        + b"-----END PRIVATE KEY-----\n"
    )
    key.chmod(0o600)
    config = directory / "platform-bootstrap.acl"
    config.write_text(f"""
mode {{ kind = "cloud-managed" }}
managed {{
    gateway_id = "{gateway_id}"
    state_file = "{directory / "platform-snapshot.json"}"
    usage_spool {{ directory = "{spool}" }}
    platform {{ signing_key_file = "{key}" budget_state_file = "{state}" }}
}}
management {{
    enabled = true
    address = "127.0.0.1:{node_port}"
    auth_token_env = "SNAPSHOT_TEST_NODE_TOKEN"
}}
entrypoints "http" {{ address = "127.0.0.1:{edge_port}" }}
""")
    url = node + PREFIX + "/platform/revocations"

    def api(body=None, *, expected=200, method=None):
        status, raw = request(url, body=body, token=f"Bearer {NODE_TOKEN}", method=method)
        assert status == expected, (status, raw)
        return json.loads(raw)

    def update(sequence, changes=(), *, more=False):
        now = datetime.now(UTC)
        return {
            "schema": "kgateway.platform-revocations.v1",
            "gateway_id": gateway_id,
            "sequence": sequence,
            "issued_at": now.isoformat(),
            "valid_until": (now + timedelta(seconds=90)).isoformat(),
            "more": more,
            "changes": list(changes),
        }

    revoked = {"subject": "subject-integration", "through_generation": (1 << 64) - 1}
    first = update(1, [revoked], more=True)
    with gateway(writer, config, node, directory / "revocation-writer.log") as health:
        first_epoch = health["usage_spool"]["boot_epoch"]
        assert health["usage_spool"]["next_sequence"] == 1
        assert health["usage_spool"]["gateway_id"] == gateway_id
        assert api() == {"gateway_id": gateway_id, "sequence": 0, "valid_until": None, "fresh": False}
        assert request(url)[0] == 401
        api(method="PUT", expected=405)
        api({}, expected=400)
        api(update(2), expected=409)
        api(update(1, [revoked, revoked]), expected=400)
        assert not api(first)["fresh"]
        assert api(first) == api()
        api({**first, "more": False}, expected=409)
        assert state.stat().st_mode & 0o077 == 0
        assert json.loads(state.read_text())["revocations"]["revoked"] == {
            revoked["subject"]: revoked["through_generation"]
        }

    with gateway(reader, config, node, directory / "revocation-reader.log") as health:
        assert health["usage_spool"]["boot_epoch"] != first_epoch
        assert health["usage_spool"]["next_sequence"] == 1
        restored = api()
        assert restored["sequence"] == 1 and not restored["fresh"], restored
        assert api(first) == restored
        assert api(update(2))["fresh"]
        assert api()["sequence"] == 2
        api(first, expected=409)
        assert json.loads(state.read_text())["revocations"]["revoked"] == {
            revoked["subject"]: revoked["through_generation"]
        }
    print(f"PASS {writer} -> {reader} revocation API and budget ledger exchange")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("writer", type=Path)
    parser.add_argument("reader", type=Path, nargs="?")
    parser.add_argument(
        "--token-fixture",
        type=Path,
        default=Path(os.environ.get("RUST_REPO", Path(__file__).resolve().parents[1]))
        / "contracts/fixtures/signed-service-token-v1.json",
    )
    args = parser.parse_args()
    writer = args.writer.resolve(strict=True)
    reader = args.reader.resolve(strict=True) if args.reader else writer
    with (
        tempfile.TemporaryDirectory(prefix="kgateway-managed-snapshot-") as scratch,
        ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream,
    ):
        thread = Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        try:
            verify(writer, reader, Path(scratch), f"http://127.0.0.1:{upstream.server_port}")
            verify_revocations(writer, reader, Path(scratch), args.token_fixture)
        finally:
            upstream.shutdown()
            thread.join()


if __name__ == "__main__":
    main()

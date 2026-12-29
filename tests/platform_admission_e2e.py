"""Compare signed fixed-resource admission and durable allowance across gateway builds."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
from pathlib import Path
import secrets
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.x509.oid import NameOID

from grpc_duplex import Client
from grpc_forwarding import MESSAGE
from managed_snapshot_e2e import NODE_TOKEN, PREFIX, envelope, free_port, gateway, request


def key_bytes(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def fixture_tls(directory):
    ca = Ed25519PrivateKey.generate()
    root = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Gateway fixture CA")])
    now = datetime.now(UTC)

    def cert(name, key, issuer, ca_key, is_ca):
        result = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), True)
        )
        if not is_ca:
            from ipaddress import ip_address

            result = result.add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),
                False,
            )
        return result.sign(ca_key, None).public_bytes(serialization.Encoding.PEM)

    cert_path, server_key, ca_path, identity = [
        directory / name for name in ("server.pem", "server.key", "ca.pem", "client.pem")
    ]
    ca_path.write_bytes(cert(root, ca, root, ca, True))
    label = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Gateway fixture client")])
    client = Ed25519PrivateKey.generate()
    identity.write_bytes(cert(label, client, root, ca, False) + key_bytes(client))
    label = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Gateway fixture server")])
    server = Ed25519PrivateKey.generate()
    cert_path.write_bytes(cert(label, server, root, ca, False))
    server_key.write_bytes(key_bytes(server))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_path, server_key)
    tls.load_verify_locations(cafile=str(ca_path))
    tls.verify_mode = ssl.CERT_REQUIRED
    return tls, ca_path, identity


def verify_token(token, verifier):
    def decode(value):
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    header, claims, signature = token.removeprefix("Bearer ").split(".")
    verifier.verify(decode(signature), f"{header}.{claims}".encode())
    assert json.loads(decode(header))["kid"] == "test-signer"
    return json.loads(decode(claims))


def verify(writer, reader, directory, fault=None):
    tls, ca, identity = fixture_tls(directory)
    signer = Ed25519PrivateKey.generate()
    private = directory / "signing.key"
    private.write_bytes(key_bytes(signer))
    private.chmod(0o600)
    seen = []
    arrived, closed = Event(), Event()
    urn = "urn:plat:directory:catalog"

    class Backend(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(dict(self.headers))
            if fault == "kill":
                arrived.set()
                closed.wait(5)
                return
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        do_POST = do_GET

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Backend) as upstream:
        upstream.socket = tls.wrap_socket(upstream.socket, server_side=True)
        thread = Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        try:
            verify_gateway(writer, reader, directory, upstream.server_port, ca, identity, private, urn, seen, fault, arrived, closed)
        finally:
            upstream.shutdown()
            thread.join()
    assert len(seen) == 1, seen
    headers = {key.lower(): value for key, value in seen[0].items()}
    claims = verify_token(headers["authorization"], signer.public_key())
    assert claims["sub"] == headers["x-kense-subject"] == "subject-test", claims
    assert claims["tenant"] == "tenant-test" and claims["org"] == headers["x-kense-org"] == "org-test"
    assert claims["operation"] == "directory.read" and claims["urn"] == urn and claims["deployments"] == []
    assert claims["request_id"] == headers["x-request-id"]
    assert headers.get("x-kense-tenant") is None and headers.get("cookie") is None
    print(f"PASS {writer} -> {reader} signed platform admission and three-tier allowance")


def verify_gateway(writer, reader, directory, backend, ca, identity, signing, urn, seen, fault, arrived, closed):
    gateway_id = str(uuid4())
    node_port, edge_port = free_port(), free_port()
    node = f"http://127.0.0.1:{node_port}"
    edge = f"http://127.0.0.1:{edge_port}"
    config = directory / "bootstrap.acl"
    budget = directory / "budget.json"
    bootstrap = f"""
mode {{ kind = "cloud-managed" }}
managed {{
    gateway_id = "{gateway_id}"
    state_file = "{directory / "snapshot.json"}"
    usage_spool {{ directory = "{directory / "usage"}" }}
    platform {{ signing_key_file = "{signing}" budget_state_file = "{budget}" }}
}}
management {{
    enabled = true
    address = "127.0.0.1:{node_port}"
    auth_token_env = "SNAPSHOT_TEST_NODE_TOKEN"
}}
entrypoints "http" {{ address = "127.0.0.1:{edge_port}" }}
"""
    config.write_text(bootstrap)
    now = datetime.now(UTC)
    expires = now + timedelta(minutes=20)
    token = "kense_test." + secrets.token_urlsafe(32)
    phc = Argon2id(salt=secrets.token_bytes(16), length=32, iterations=2, lanes=1, memory_cost=19456)
    scope = {
        "gateway_id": gateway_id,
        "tenant": "tenant-test",
        "operation": "directory.read",
        "expires_at": expires.isoformat(),
    }
    tenant = {**scope, "id": str(uuid4()), "requests": 4}
    project = {**scope, "id": str(uuid4()), "requests": 3, "project": "project-test", "starts_at": now.isoformat()}
    environment = {**project, "id": str(uuid4()), "requests": 1, "env": "test"}
    stream_leases = [{**lease, "id": str(uuid4()), "operation": "directory.stream"}
                     for lease in (tenant, project, environment)]
    policy = {
        "schema": "kgateway.platform-policy.v1",
        "expires_at": expires.isoformat(),
        "signer": {"issuer": "urn:plat:identity:test", "key_id": "test-signer", "authorized_until": expires.isoformat()},
        "credentials": {
            "kense_test": {
                "subject": "subject-test", "tenant": "tenant-test", "project": "project-test",
                "env": "test", "org": "org-test", "generation": 1,
                "verifier_hash": phc.derive_phc_encoded(token.encode()), "expires_at": expires.isoformat(),
                "grants": {"directory.read": [urn], "directory.stream": [urn]},
            },
        },
        "routes": {
            "catalog": {
                "method": "GET", "path": "/directory", "audience": "urn:plat:service:directory",
                "operation": "directory.read", "resource": {"kind": "fixed", "urn": urn},
            },
            "catalog-grpc": {
                "method": "POST", "path": "/directory.Grpc/Stream", "audience": "urn:plat:service:directory",
                "operation": "directory.stream", "resource": {"kind": "fixed", "urn": urn},
            },
        },
        "leases": [tenant, project, environment, *stream_leases],
    }
    active = bootstrap + f"""
services "directory" {{
    load_balancer {{
        tls_ca_file = "{ca}"
        tls_client_identity_file = "{identity}"
        servers = [{{ url = "https://127.0.0.1:{backend}" }}]
    }}
}}
routers "catalog" {{ rule = "Path(`/directory`)" service = "directory" }}
routers "catalog-grpc" {{ rule = "Path(`/directory.Grpc/Stream`)" service = "directory" }}
platform_policy {{ json = {json.dumps(json.dumps(policy))} }}
"""
    snapshot = envelope(gateway_id, 1, None, active, duration=timedelta(minutes=21))

    def api(path, body):
        status, raw = request(node + PREFIX + path, body=body, token=f"Bearer {NODE_TOKEN}")
        assert status == 200, (path, status, raw)
        return json.loads(raw)

    def invoke(_=None):
        return request(
            edge + "/directory",
            token="Bearer " + token,
            extra_headers={"X-Kense-Tenant": "untrusted", "X-Kense-Subject": "untrusted", "Cookie": "session=fixture"},
        )[0]

    def verify_protocol_rejections():
        authorization = "Bearer " + token
        rejection = {"error": "Platform operation is not registered"}
        status, raw = request(edge + "/directory.Grpc/Stream", body=MESSAGE, token=authorization,
                              extra_headers={"Content-Type": "application/grpc"})
        assert (status, json.loads(raw)) == (404, rejection), (status, raw)
        status, raw = request(edge + "/directory", token=authorization, extra_headers={
            "Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": "AAECAwQFBgcICQoLDA0ODw==",
        })
        assert (status, json.loads(raw)) == (404, rejection), (status, raw)
        with socket.create_connection(("127.0.0.1", edge_port), timeout=2) as conn:
            grpc = Client(conn, edge_port)
            grpc.start(path=b"/directory.Grpc/Stream", headers=((b"authorization", authorization.encode()),))
            assert grpc.until(lambda: grpc.ended), "managed gRPC must be rejected before the request body"
            assert json.loads(grpc.data) == rejection, grpc.data
        assert not seen
        if budget.exists():
            assert not json.loads(budget.read_text()).get("spent")

    def events():
        return [json.loads(base64.b64decode(record["payload_base64"]))
                for f in (directory / "usage").glob("*.jsonl")
                for line in f.read_text().splitlines() if "payload_base64" in (record := json.loads(line))]

    with ExitStack() as stack:
        process = stack.enter_context(gateway(writer, config, node, directory / "platform-writer.log", with_process=True))
        assert api("/snapshots/apply", snapshot)["ready"]
        assert invoke() == 503 and not seen
        update = {
            "schema": "kgateway.platform-revocations.v1", "gateway_id": gateway_id,
            "sequence": 1, "issued_at": datetime.now(UTC).isoformat(),
            "valid_until": (datetime.now(UTC) + timedelta(seconds=90)).isoformat(), "changes": [],
        }
        assert api("/platform/revocations", update)["fresh"]
        verify_protocol_rejections()
        assert request(edge + "/directory", token="Bearer invalid")[0] == 401
        if writer == reader:
            # Exercise the local writer in isolation. Unavailable spool space
            # must leave all three tier balances untouched.
            database = Path(str(budget) + ".runtime.sqlite")
            assert database.is_file()
            with sqlite3.connect(database) as db:
                original = db.execute("SELECT capacity FROM managed_usage_writer").fetchone()[0]
                db.execute("UPDATE managed_usage_writer SET capacity=retained_bytes")
                db.commit()
                assert invoke() == 503 and not seen
                assert not json.loads(budget.read_text())["spent"]
                db.execute("UPDATE managed_usage_writer SET capacity=?", (original,))
                db.commit()
                if fault in ("missing", "appended"):
                    # Fail before appending the terminal, or after the append
                    # but before SQLite has committed its new writer offset.
                    clause = ("BEFORE DELETE ON platform_pending_usage" if fault == "missing" else
                              "AFTER UPDATE ON managed_usage_writer WHEN NEW.reserved_bytes < OLD.reserved_bytes")
                    db.execute(f"CREATE TRIGGER stop_terminal {clause} BEGIN SELECT RAISE(ABORT, 'fixture'); END")
                    db.commit()
                if fault in ("start", "commit"):
                    # Updating the writer offset and its pending row must fail
                    # together without publishing an orphan start.
                    failure = "SELECT RAISE(ABORT, 'fixture')"
                    if fault == "commit":
                        # A deferred constraint lets UPDATE and the file append
                        # succeed, then fails COMMIT just before the debit.
                        db.execute("CREATE TABLE fixture_parent(id INTEGER PRIMARY KEY)")
                        db.execute("CREATE TABLE fixture_child(id INTEGER REFERENCES fixture_parent(id) "
                                   "DEFERRABLE INITIALLY DEFERRED)")
                        failure = "INSERT INTO fixture_child VALUES (1)"
                    db.execute("CREATE TRIGGER stop_start AFTER UPDATE ON managed_usage_writer "
                               "WHEN NEW.reserved_bytes > OLD.reserved_bytes "
                               f"BEGIN {failure}; END")
                    db.commit()
                    assert invoke() == 503 and not seen
                    assert not json.loads(budget.read_text())["spent"]
                    db.execute("DROP TRIGGER stop_start")
                    db.commit()
            if fault in ("start", "commit"):
                process.kill()
                process.wait(timeout=3)
                if fault == "commit":
                    # Preserve evidence when the old writer cannot be read.
                    with sqlite3.connect(database) as db:
                        db.execute("ALTER TABLE managed_usage_writer RENAME COLUMN next_sequence TO fixture_next")
                    invalid = directory / "unreadable-writer.log"
                    try:
                        with gateway(reader, config, node, invalid):
                            raise RuntimeError("unreadable writer was discarded")
                    except AssertionError:
                        assert "could not recover managed usage spool" in invalid.read_text()
                    with sqlite3.connect(database) as db:
                        db.execute("ALTER TABLE managed_usage_writer RENAME COLUMN fixture_next TO next_sequence")
                        db.execute("UPDATE managed_usage_writer SET segment='/prior-mount'||segment")
                    print("PASS GW-24 rejected unreadable writer, retrying from remounted volume")
                stack.enter_context(gateway(reader, config, node, directory / "platform-retry.log"))
                kinds = [event["kind"] for event in events()]
                assert not kinds, f"uncommitted start survived restart: {kinds}"
                with sqlite3.connect(database) as db:
                    assert db.execute("SELECT COUNT(*) FROM platform_pending_usage").fetchone()[0] == 0
                assert not json.loads(budget.read_text())["spent"] and not seen
                print(f"PASS GW-24 fault={fault} left no orphan start, pending usage or debit after restart")
            history = json.loads(budget.read_text())
            for _ in range(50):
                old = dict(tenant, id=str(uuid4()), expires_at=(now - timedelta(days=2)).isoformat())
                history["spent"][old["id"]] = {"lease": old, "requests": 1}
            budget.write_text(json.dumps(history))
            print("PASS GW-24 full usage queue left all tiers unchanged")
        if fault == "kill":
            with ThreadPoolExecutor(1) as pool:
                res = pool.submit(invoke)
                try:
                    assert arrived.wait(3) and len(events()) == 1
                    process.kill()
                    process.wait(timeout=3)
                finally:
                    closed.set()
                assert res.exception() is not None
        else:
            with ThreadPoolExecutor(2) as pool:
                statuses = list(pool.map(invoke, range(2)))
            assert sorted(statuses) == [200, 429], statuses
        first = json.loads(budget.read_text())["spent"]
        assert set(first) == {tenant["id"], project["id"], environment["id"]}
        assert all(item["requests"] == 1 for item in first.values())
        if writer == reader:
            print("PASS GW-07 expired windows reclaimed, active grants retained")

    if writer == reader:
        if fault in ("missing", "appended", "kill"):
            with sqlite3.connect(database) as db:
                if fault != "kill":
                    db.execute("DROP TRIGGER stop_terminal")
                assert db.execute("SELECT COUNT(*) FROM platform_pending_usage").fetchone()[0] == 1
            assert len(events()) == (2 if fault == "appended" else 1)
        # Repopulate a nearly full on-disk ledger *after* shutdown. A new
        # revocation must still fit before any request can reclaim space.
        history = json.loads(budget.read_text())
        old = dict(tenant, id=str(uuid4()), expires_at=(now - timedelta(days=2)).isoformat())
        history["spent"][old["id"]] = {"lease": old, "requests": 1, "padding": ""}
        encode = lambda: json.dumps(history, separators=(",", ":")).encode()
        limit = 16 * 1024 * 1024
        history["spent"][old["id"]]["padding"] = "x" * (limit - 2 - len(encode()))
        budget.write_bytes(encode())
        assert budget.stat().st_size == limit - 2

    with gateway(reader, config, node, directory / "platform-reader.log"):
        assert invoke() == 429 and len(seen) == 1
        if writer == reader:
            starts = [e for e in events() if e["kind"] == "request-started"]
            ends = [e for e in events() if e["kind"] == "request-terminal"]
            assert len(starts) == len(ends) == 1
            assert ends[0]["billing_parent"] == starts[0]["request_id"]
            assert ends[0]["outcome"] == ("disconnected" if fault in ("kill", "missing") else "succeeded")
            with sqlite3.connect(database) as db:
                assert db.execute("SELECT COUNT(*) FROM platform_pending_usage").fetchone()[0] == 0
            print(f"PASS GW-24 restart, fault={fault}, exactly one debit, one upstream call and one matched terminal")
        update.update(
            sequence=2,
            issued_at=datetime.now(UTC).isoformat(),
            valid_until=(datetime.now(UTC) + timedelta(seconds=90)).isoformat(),
            changes=[{"subject": "subject-test", "through_generation": 1}],
        )
        assert api("/platform/revocations", update)["fresh"]
        if writer == reader:
            assert budget.stat().st_size < 16384
            assert json.loads(budget.read_text())["spent"] == first
            print("PASS GW-07 first revocation after restart reclaimed a near-16 MiB ledger, preserving active spending")
        assert invoke() == 401 and len(seen) == 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("writer", type=Path)
    parser.add_argument("reader", type=Path)
    args = parser.parse_args()
    writer, reader = args.writer.resolve(strict=True), args.reader.resolve(strict=True)
    for fault in ([None, "start", "commit", "missing", "appended", "kill"] if writer == reader else [None]):
        with TemporaryDirectory(prefix="kgateway-platform-admission-") as scratch:
            verify(writer, reader, Path(scratch), fault)

"""Test concurrent platform requests, MCP header protection, and usage terminals."""

import argparse
from base64 import b64decode, urlsafe_b64decode
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from datetime import UTC, datetime, timedelta
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import secrets
import socket
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from grpc_forwarding import send_frame
from h2_metered_relay import FIRST_EVENT, header_value, send_request
from h2_route_policy import RecordingClient
from managed_snapshot_e2e import NODE_TOKEN, PREFIX, envelope, free_port, gateway, request
from platform_admission_e2e import fixture_tls, key_bytes, verify_token


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        claims = verify_token(self.headers["Authorization"], self.server.signer)
        assert claims["sub"] == "relay-subject", claims
        if self.path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(FIRST_EVENT) + 100))
            self.end_headers()
            self.wfile.write(FIRST_EVENT)
            self.wfile.flush()
            self.connection.settimeout(4)
            try:
                self.connection.recv(1)
            except ConnectionError:
                pass
            self.server.closed.set()
            self.close_connection = True
        else:
            self.publish(b'{"known":true}')

    def do_POST(self):
        value = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.actions.append((value["id"], self.headers.get("Mcp-Session-Id")))
        if value["method"] == "initialize":
            self.server.waiting.set()
            self.server.waiting_ids.put(value["id"])
            assert self.server.release.wait(8)
        session = "wrong-origin-session" if value["method"] == "ping" and value["id"] == 3 else "stable-origin-session"
        self.publish(json.dumps({"seen": self.headers.get("Mcp-Session-Id")}).encode(), session)

    def publish(self, data, session=None):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if session is not None:
            self.send_header("Mcp-Session-Id", session)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args):
        pass


class BackendServer(ThreadingHTTPServer):
    request_queue_size = 64


def decode(value):
    return urlsafe_b64decode(value + b"=" * (-len(value) % 4))


def verify_streams(port, token, key, upstream):
    headers = [(b"authorization", f"Bearer {token}".encode())]
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        client = RecordingClient(conn, port)
        send_request(client, 1, "/mcp", {"jsonrpc": "2.0", "method": "initialize", "id": 1}, headers)
        assert upstream.waiting.wait(2)
        send_request(client, 3, "/directory", headers=headers)
        assert client.until(lambda: client.ended) and json.loads(client.data) == {"known": True}
        assert not client.pending[1]
        upstream.release.set()
        client.focus(1)
        assert client.until(lambda: client.ended)
        session = header_value(client.response_headers[1][0], b"mcp-session-id")
        assert session and b"stable-origin-session" not in client.response_headers[1][0]
        head, claim, signature = session.split(b".")
        assert hmac.compare_digest(decode(signature), hmac.digest(key, head + b"." + claim, hashlib.sha256))
        payload = json.loads(decode(claim))
        assert payload["owner"]["generation"] == 1 and payload["upstream"] == "stable-origin-session", payload

        with_session = headers + [(b"mcp-session-id", session)]
        send_request(client, 5, "/mcp", {"jsonrpc": "2.0", "method": "ping", "id": 2}, with_session)
        assert client.until(lambda: client.ended) and json.loads(client.data) == {"seen": "stable-origin-session"}
        assert header_value(client.response_headers[5][0], b"mcp-session-id") == session
        send_request(client, 7, "/mcp", {"jsonrpc": "2.0", "method": "ping", "id": 3}, with_session)
        assert client.until(lambda: client.ended) and b"502" in client.response_headers[7][0]
        assert b"mcp-session-id" not in client.response_headers[7][0]

        send_request(client, 9, "/stream", headers=headers)
        assert client.until(lambda: client.data == FIRST_EVENT)
        send_frame(conn, 3, 0, 9, b"\x00\x00\x00\x08")
        assert upstream.closed.wait(2)
    assert upstream.actions == [(1, None), (2, "stable-origin-session"), (3, "stable-origin-session")]


def verify_http1(port, token, key, upstream):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    with ExitStack() as stack:
        def connect():
            return stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=3)))

        clients = [connect() for _ in range(20)]
        for i, client in enumerate(clients):
            client.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "method": "initialize", "id": i + 10}), headers)
        waiting = {upstream.waiting_ids.get(timeout=2) for _ in clients}
        assert waiting == set(range(10, 30))
        with closing(HTTPConnection("127.0.0.1", port, timeout=1)) as directory:
            directory.request("GET", "/directory", headers=headers)
            response = directory.getresponse()
            assert response.status == 200 and json.load(response) == {"known": True}

        upstream.release.set()
        for client in clients:
            response = client.getresponse()
            assert response.status == 200 and json.load(response) == {"seen": None}
            session = response.getheader("Mcp-Session-Id").encode()
            head, claim, signature = session.split(b".")
            assert hmac.compare_digest(decode(signature), hmac.digest(key, head + b"." + claim, hashlib.sha256))
            payload = json.loads(decode(claim))
            assert payload["owner"]["generation"] == 1 and payload["upstream"] == "stable-origin-session"

        target = clients[0]
        with_session = {**headers, "Mcp-Session-Id": session.decode()}
        target.request("POST", "/mcp", '{"jsonrpc":"2.0","method":"ping","id":2}', with_session)
        response = target.getresponse()
        assert response.status == 200 and response.getheader("Mcp-Session-Id") == session.decode()
        assert json.load(response) == {"seen": "stable-origin-session"}
        target.request("POST", "/mcp", '{"jsonrpc":"2.0","method":"ping","id":3}', with_session)
        response = target.getresponse()
        assert response.status == 502 and response.getheader("Mcp-Session-Id") is None
        response.read()


def run(binary, directory, upstream, ca, identity, key_file, http1):
    gateway_id, node_port, edge_port = str(uuid4()), free_port(), free_port()
    node = f"http://127.0.0.1:{node_port}"
    signing, usage = directory / "signing.pem", directory / "usage"
    signer = Ed25519PrivateKey.generate()
    signing.write_bytes(key_bytes(signer))
    signing.chmod(0o600)
    upstream.signer = signer.public_key()
    config = directory / "bootstrap.acl"
    bootstrap = f'''
mode {{ kind = "cloud-managed" }}
managed {{
  gateway_id = "{gateway_id}"
  state_file = "{directory / 'snapshot.json'}"
  usage_spool {{ directory = "{usage}" }}
  platform {{
    signing_key_file = "{signing}"
    budget_state_file = "{directory / 'budget.json'}"
    mcp_session_key_file = "{key_file}"
  }}
}}
management {{ enabled = true address = "127.0.0.1:{node_port}" auth_token_env = "SNAPSHOT_TEST_NODE_TOKEN" }}
entrypoints "web" {{ address = "127.0.0.1:{edge_port}" }}
'''
    config.write_text(bootstrap)
    now = datetime.now(UTC)
    expires = (now + timedelta(minutes=20)).isoformat()
    token = "kense_relay." + secrets.token_urlsafe(32)
    phc = Argon2id(salt=secrets.token_bytes(16), length=32, iterations=2, lanes=1, memory_cost=19456)
    catalog, init, ping = "urn:plat:directory:list", "urn:plat:mcp:relay:initialize", "urn:plat:mcp:relay:ping"
    scopes = {"directory.read": [catalog], "directory.stream": [catalog], "mcp.relay": [init, ping]}
    audience = "urn:plat:service:relay"
    org = {"tenant": "relay-tenant", "project": "relay-project", "env": "test"}
    policy = {
        "schema": "kgateway.platform-policy.v1", "expires_at": expires,
        "signer": {"issuer": "urn:plat:identity:relay", "key_id": "test-signer", "authorized_until": expires},
        "credentials": {"kense_relay": {**org, "subject": "relay-subject", "org": "relay-org", "generation": 1,
            "verifier_hash": phc.derive_phc_encoded(token.encode()), "expires_at": expires, "grants": scopes}},
        "routes": {
            "mcp": {"method": "POST", "path": "/mcp", "audience": audience, "operation": "mcp.relay",
                    "resource": {"kind": "rpc", "policy": {"protocol": "mcp", "methods": {"initialize": init, "ping": ping}}}},
            "directory": {"method": "GET", "path": "/directory", "audience": audience, "operation": "directory.read",
                          "resource": {"kind": "fixed", "urn": catalog}},
            "stream": {"method": "GET", "path": "/stream", "audience": audience, "operation": "directory.stream",
                       "resource": {"kind": "fixed", "urn": catalog}},
        },
        "leases": [{"id": str(uuid4()), "gateway_id": gateway_id, "tenant": org["tenant"], "operation": operation,
                    "requests": 32, "expires_at": expires, **tier}
                   for operation in scopes for tier in (
                       {}, {"project": org["project"], "starts_at": now.isoformat()},
                       {"project": org["project"], "env": org["env"], "starts_at": now.isoformat()},
                   )],
    }
    active = bootstrap + f'''
services "origin" {{ load_balancer {{
  servers = [{{ url = "https://127.0.0.1:{upstream.server_port}" }}]
  tls_ca_file = "{ca}"
  tls_client_identity_file = "{identity}"
}} }}
routers "mcp" {{ rule = "Path(`/mcp`)" service = "origin" }}
routers "directory" {{ rule = "Path(`/directory`)" service = "origin" }}
routers "stream" {{ rule = "Path(`/stream`)" service = "origin" }}
platform_policy {{ json = {json.dumps(json.dumps(policy))} }}
'''
    with gateway(binary, config, node, directory / "gateway.log"):
        def api(path, body):
            status, raw = request(node + PREFIX + path, body=body, token=f"Bearer {NODE_TOKEN}")
            assert status == 200, (path, status, raw)
            return json.loads(raw)

        assert api("/snapshots/apply", envelope(gateway_id, 1, None, active, duration=timedelta(minutes=21)))["ready"]
        assert api("/platform/revocations", {"schema": "kgateway.platform-revocations.v1", "gateway_id": gateway_id,
            "sequence": 1, "issued_at": datetime.now(UTC).isoformat(), "changes": [],
            "valid_until": (datetime.now(UTC) + timedelta(seconds=90)).isoformat()})["fresh"]
        if http1:
            verify_http1(edge_port, token, key_file.read_bytes(), upstream)
            expected_outcomes = ["disconnected", "failed"] + ["succeeded"] * 22
        else:
            verify_streams(edge_port, token, key_file.read_bytes(), upstream)
            expected_outcomes = ["disconnected", "disconnected", "failed"] + ["succeeded"] * 3
        upstream.closed.clear()
        with closing(HTTPConnection("127.0.0.1", edge_port, timeout=2)) as client:
            client.request("GET", "/stream", headers={"Authorization": f"Bearer {token}"})
            with client.getresponse() as response:
                assert response.status == 200 and response.read(len(FIRST_EVENT)) == FIRST_EVENT
        assert upstream.closed.wait(2)
        deadline = time.monotonic() + 2
        while True:
            events = [json.loads(b64decode(row["payload_base64"])) for path in usage.glob("epoch-*.jsonl")
                      for row in (json.loads(line) for line in path.read_text().splitlines()) if "payload_base64" in row]
            if len(events) >= 2 * len(expected_outcomes) or time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        assert len(events) == 2 * len(expected_outcomes), events
        starts = {event["request_id"] for event in events if event["kind"] == "request-started"}
        terminal = [event for event in events if event["kind"] == "request-terminal"]
        assert len(starts) == len(terminal) == len(expected_outcomes) and {event["billing_parent"] for event in terminal} == starts
        assert sorted(event["outcome"] for event in terminal) == expected_outcomes, terminal
        for cancelled in (event for event in terminal if event["outcome"] == "disconnected"):
            assert cancelled["egress_bytes"] == len(FIRST_EVENT), cancelled
            assert len(cancelled["scope_lease_ids"]) == 2 and cancelled["lease_id"], cancelled
        print(f"PASS {'HTTP/1.1' if http1 else 'HTTP/2'} concurrent platform forwarding, signed MCP sessions, and usage terminals")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda value: Path(value).resolve())
    parser.add_argument("--http1", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as work, BackendServer(("127.0.0.1", 0), Backend) as upstream:
        directory = Path(work)
        tls, ca, identity = fixture_tls(directory)
        upstream.socket = tls.wrap_socket(upstream.socket, server_side=True)
        upstream.waiting, upstream.release, upstream.closed = Event(), Event(), Event()
        upstream.waiting_ids = Queue()
        upstream.actions = []
        mcp_key = directory / "mcp.key"
        mcp_key.write_bytes(secrets.token_bytes(32))
        mcp_key.chmod(0o600)
        thread = Thread(target=upstream.serve_forever)
        thread.start()
        try:
            run(args.binary, directory, upstream, ca, identity, mcp_key, args.http1)
        finally:
            upstream.release.set()
            upstream.shutdown()
            thread.join()
    print("PASS: platform MCP protection and durable terminal usage after HTTP/1.1 and HTTP/2 cancellation")

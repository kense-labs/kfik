"""Control-plane collections, policy publication and durable state under real process restarts."""
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import tempfile

from listener_reload import HttpHandler, free_port, start_server, wait_for
from policy_sync import process, request


def run(binary, root, stack):
    origin = start_server(stack, ThreadingHTTPServer, HttpHandler)
    ports = set()
    while len(ports) < 3:
        ports.add(free_port(socket.SOCK_STREAM))
    web, node, control = ports
    config = root / "control.json"
    options = dict(bind="127.0.0.1", port=control, state_db=str(root / "state.sqlite"),
                   admin_token_env="POLICY_SYNC_TEST")
    gateway = root / "gateway.acl"
    acl = f'''
entrypoints "web" {{ address = "127.0.0.1:{web}" }}
management {{ enabled = true address = "127.0.0.1:{node}" auth_token_env = "POLICY_SYNC_TEST" }}
services "echo" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{origin}" }}] }} }}
routers "test" {{ rule = "PathPrefix(`/test`)" service = "echo" }}
'''
    gateway.write_text(acl)
    stack.enter_context(process(binary, gateway))
    wait_for(lambda: request(web, "/test")[0] == 204, "gateway startup")
    replica = dict(id="r1", node_api=f"http://127.0.0.1:{node}/api/gateway/",
                   node_token="local-fixture")

    def call(path, data=None, status=200):
        code, body = request(control, "/v1/" + path, "local-fixture", data)
        assert code == status, (path, code, status, body if path == "replicas/sync" else b"")
        return json.loads(body)

    def chunked(path, data, status):
        raw = json.dumps(data).encode()
        with closing(HTTPConnection("127.0.0.1", control, timeout=4)) as client:
            client.putrequest("POST", "/v1/" + path)
            client.putheader("Content-Type", "application/json")
            client.putheader("Authorization", "Bearer local-fixture")
            client.putheader("Transfer-Encoding", "chunked")
            client.putheader("Trailer", "X-Probe")
            client.putheader("Connection", "close")
            client.endheaders()
            for offset in range(0, len(raw), 8192):
                part = raw[offset:offset+8192]
                client.send(f"{len(part):x};part={offset}\r\n".encode() + part + b"\r\n")
            client.send(b"0\r\nX-Probe: complete\r\n\r\n")
            reply = client.getresponse()
            assert reply.status == status, (path, reply.status)
            return json.loads(reply.read())

    def collection(path, field, key):
        rows = call(path)[field]
        assert len(rows) == 2
        index = {row[key]: row for row in rows}
        assert len(index) == 2
        return index

    def check(credential, status):
        code, _ = request(web, "/test", credential)
        assert code == status, (code, status)

    def start():
        wait_for(lambda: request(control, "/healthz")[0] == 200, "control startup")

    vault = "vault/providers"
    redeem = "api/__local/vault/redeem"
    batch = "batches/reports"
    sync = "replicas/sync"
    ids = ("alpha", "beta")
    tokens = {}
    config.write_text(json.dumps(options))
    with process(binary, config, "control"):
        start()
        for i, name in enumerate(ids):
            key = call("keys", dict(id=name, tenant="tenant", project=name, env="stage", org="demo"), 201)
            assert key["id"] == name
            tokens[name] = key["token"]
            call(vault, dict(provider_id=name, tenant="tenant", provider_url="https://vault.invalid:8200",
                             secret_ref="urn:plat:vault:secret:" + name, kms_key_id="transit/k1"), 201)
            call(batch, dict(batch_id="batch_" + str(i+1)*24, tenant="tenant", total_requests=4+i), 201)
        assert call(redeem, dict(provider_id="alpha", consumer="probe"))["version"] == 1
        call(redeem, dict(provider_id="unknown", consumer="probe"), 404)
        rotate = vault + "/alpha/rotate"
        call(rotate, "{", 400)
        call(rotate, {}, 422)
        rotation = dict(secret_ref="urn:plat:vault:secret:updated", kms_key_id="transit/k2")
        assert chunked(rotate, dict(rotation, fixture="x"*73728), 200)["version"] == 2
        call(vault + "/beta/revoke", {})
        call(vault + "/beta/revoke", {}, 409)
        call(vault + "/beta/rotate", rotation, 409)
        call(redeem, dict(provider_id="beta", consumer="probe"), 403)
        for tier, scope in (("tenant", "tenant"), ("project", "alpha")):
            call("budgets", dict(tier=tier, scope=scope, operation="*", limit_requests=3))
        mixed = call(sync, dict(replicas=[replica, dict(replica, node_token="other")]), 502)
        assert mixed == dict(all_ok=False, synced_replicas=1)
        check("", 401)
        check("kk_absent_fixture", 401)
        check("kk_alpha_invalid", 401)
        check(tokens["beta"], 204)
        call("keys/beta/revoke", {})
        assert call(sync, dict(replicas=[replica], acl=acl)) == dict(all_ok=True, synced_replicas=1)
        check(tokens["beta"], 401)
        check(tokens["alpha"], 204)
        check(tokens["alpha"], 204)
        check(tokens["alpha"], 429)
        call(batch + "/batch_" + "1"*24 + "/reconcile",
             dict(completed_requests=2, failed_requests=1, status="running"))

        def read_back():
            keys = collection("keys", "keys", "id")
            assert set(keys) == set(ids)
            for name in ids:
                row = keys[name]
                assert row["revoked"] == (name == "beta") and row["project"] == name
                assert "token" not in row and "phc_hash" not in row and tokens[name] not in json.dumps(keys)
            providers = collection(vault, "providers", "provider_id")
            assert providers["beta"]["status"] == "revoked"
            assert providers["alpha"]["version"] == 2
            assert all(providers["alpha"][k] == v for k, v in rotation.items())
            batches = collection(batch, "reports", "batch_id")
            first = batches["batch_" + "1"*24]
            assert first["completed_requests"] == 2 and first["failed_requests"] == 1
            assert first["status"] == "running" and batches["batch_" + "2"*24]["total_requests"] == 5
            return keys, providers, batches

        original = read_back()
    configured = dict(replica, node_token_env="POLICY_SYNC_TEST")
    del configured["node_token"]
    config.write_text(json.dumps(dict(options, replicas=[configured])))
    with process(binary, config, "control"):
        start()
        assert read_back() == original
        assert call(sync, {}) == dict(all_ok=True, synced_replicas=1)
        check(tokens["beta"], 401)
        check(tokens["alpha"], 429)
    print("PASS populated key, provider and batch lists, rotation, chunked transfer, restart, partial sync and shared quota")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        run(Path(sys.argv[1]).resolve(), Path(tmp), stack)

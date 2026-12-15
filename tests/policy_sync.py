"""End-to-end policy replacement against an isolated control plane and gateway."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from h2_metered_relay import hpack_string
from h2_route_policy import RecordingClient, send_frame
from listener_reload import free_port, start_server, HttpHandler, wait_for


@contextmanager
def process(binary, config, *args):
    child = subprocess.Popen([binary, *args, "--config", config], cwd=config.parent,
                             env=dict(os.environ, POLICY_SYNC_TEST="local-fixture"))
    try:
        yield child
    finally:
        child.terminate()
        try:
            child.wait(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise


def request(port, path, token="", payload=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json", "Connection": "close"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if payload is not None and not isinstance(payload, str):
        payload = json.dumps(payload)
    try:
        connection.request("GET" if payload is None else "POST", path, payload, headers)
        reply = connection.getresponse()
        return reply.status, reply.read()
    finally:
        connection.close()


def exercise(binary, temp, stack):
    origin = start_server(stack, ThreadingHTTPServer, HttpHandler)
    ports = set()
    while len(ports) < 3:
        ports.add(free_port(socket.SOCK_STREAM))
    web, admin, control = ports
    issuer = temp / "test-control.json"
    db = temp / "test-control.sqlite"
    issuer.write_text(json.dumps(dict(bind="127.0.0.1", port=control, state_db=str(db),
                                      admin_token_env="POLICY_SYNC_TEST")))
    with process(binary, issuer, "control"):
        wait_for(lambda: request(control, "/healthz")[0] == 200, "control startup")
        status, body = request(control, "/v1/keys", "local-fixture",
                               dict(id="demo", tenant="tenant", project="demo", env="test", org="org"))
        assert status == 201, status
        token = json.loads(body)["token"]
        with closing(sqlite3.connect(db)) as fixture:
            phc, = fixture.execute("SELECT phc_hash FROM kense_keys WHERE id='demo'").fetchone()
    gateway = temp / "gateway.acl"
    gateway.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{web}" }}
management {{ enabled = true address = "127.0.0.1:{admin}" auth_token_env = "POLICY_SYNC_TEST" }}
managed {{ state_file = "{temp}/snapshot.json" }}
services "echo" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{origin}" }}] }} }}
routers "test" {{ rule = "PathPrefix(`/test`)" service = "echo" }}
''')
    key = dict(id="demo", phc_hash=phc, tenant="tenant", project="demo", env="test", org="org",
               allowed_ops="another.GET, echo.GET", revoked=False)
    timestamp = time.time_ns() // 1000
    policy = dict(keys=[key], budgets=[], revocation_synced_at_us=timestamp)

    def sync(data, expected=200):
        code, reply = request(admin, "/api/gateway/policy/sync", "local-fixture", data)
        if code != expected:
            raise AssertionError((expected, code, reply, "anonymous status", request(web, "/test")[0]))
        if expected == 400:
            assert json.loads(reply)["error"]["code"] == "invalid_policy"
        else:
            assert json.loads(reply)["ok"]

    def check(want, credential=token):
        code, reply = request(web, "/test", credential)
        assert code == want, (want, code, reply)

    def race(limited):
        sync(limited)
        check(204)
        sync(dict(limited, budgets=[budget, {}]), 400)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: request(web, "/test", token)[0], range(8)))
        assert sorted(results) == [204] * 3 + [429] * 5, results
        check(429)
        sync(limited)
        check(429)

    with process(binary, gateway):
        wait_for(lambda: request(web, "/test")[0] == 204, "gateway startup")
        for invalid in ("", "wrong"):
            assert request(admin, "/api/gateway/policy/sync", invalid, policy)[0] == 401
            check(204, "")
        sync(policy)
        for invalid in ("", "wrong"):
            assert request(admin, "/api/gateway/policy/sync", invalid, {"keys": []})[0] == 401
            check(401, "")
        check(204)
        budget = dict(scope="tenant", tier="tenant", operation="*", limit_requests=4, used_requests=0)
        bad = ["null", "[]", "{}", '{"keys":[],"keys":[]}', '{"keys":null}', '{"keys":[null]}',
               '{"keys":[{"revoked":true,' + json.dumps(key)[1:] + ']}',
               dict(keys=[{"id": "incomplete"}]), dict(keys=[key, key]), dict(keys=[key, {}]),
               dict(policy, max_revocation_age_us=-1), dict(policy, revocation_synced_at_us="1"),
               dict(policy, ttl_sec=0), dict(policy, budgets={}), dict(policy, budgets=[budget, budget])]
        for change in (dict(revoked="true"), dict(expires_at_us=-1), dict(allowed_ops=[]),
                       dict(tenant=""), dict(plane=False), dict(phc_hash="")):
            bad.append(dict(policy, keys=[dict(key, **change)]))
        for change in (dict(tier="bad"), dict(limit_requests=-1), dict(used_requests="0"),
                       dict(scope=""), dict(operation=None), dict(limit_requests=False)):
            bad.append(dict(policy, budgets=[budget, dict(budget, **change)]))
        for invalid in bad:
            sync(invalid, 400)
            check(401, "")
        check(204)
        with closing(HTTPConnection("127.0.0.1", web, timeout=5)) as client:
            headers = {"Authorization": "Bearer " + token}
            client.request("GET", "/test", headers=headers)
            response = client.getresponse()
            response.read()
            assert response.status == 204 and client.sock is not None
            original = client.sock
            sync(dict(policy, keys=[dict(key, revoked=True)]))
            client.request("GET", "/test", headers=headers)
            assert client.sock is original
            response = client.getresponse()
            response.read()
            assert response.status == 401, response.status
        check(401)
        with socket.create_connection(("127.0.0.1", web), timeout=5) as conn:
            h2 = RecordingClient(conn, web)
            block = b"\x82\x86"
            for name, value in ((b":path", b"/test"), (b":authority", f"127.0.0.1:{web}".encode()),
                                (b"authorization", ("Bearer " + token).encode())):
                block += b"\x00" + hpack_string(name) + hpack_string(value)
            for stream, expected in ((1, 204), (3, 401), (5, 204)):
                sync(dict(policy, keys=[dict(key, revoked=expected == 401)]))
                h2.focus(stream)
                send_frame(conn, 1, 5, stream, block)
                assert h2.until(lambda: h2.ended)
                raw = h2.response_headers[stream][0]
                # Indexed :status 204 or literal value with indexed name :status.
                prefix = b"\x89" if expected == 204 else b"\x08\x03401"
                assert raw.startswith(prefix), (stream, expected, raw[:8])
        sync(dict(policy, keys=[dict(key, expires_at_us=timestamp-1)]))
        check(401)
        sync(dict(policy, keys=[dict(key, allowed_ops="other.GET")]))
        check(403)
        sync(dict(policy, max_revocation_age_us=1))
        check(503)
        limited = dict(policy, budgets=[budget], max_revocation_age_us=0)
        ledger = temp / "snapshot.json.runtime.sqlite"
        assert ledger.exists()
        project = dict(budget, tier="project", scope="demo")
        environment = dict(budget, tier="env", scope="test", operation="echo.GET")
        limited["budgets"] = [budget, project, environment]
        with closing(sqlite3.connect(ledger, isolation_level=None)) as db:
            sync(dict(limited, budgets=[budget, project, dict(environment, limit_requests=0)]))
            check(429)
            assert db.execute("SELECT count(*) FROM budget_usage").fetchone() == (0,)
            db.execute("CREATE TRIGGER reject_last BEFORE INSERT ON budget_usage "
                       "WHEN NEW.tier='env' BEGIN SELECT RAISE(ABORT, 'rollback'); END")
            sync(limited)
            check(503)
            assert db.execute("SELECT count(*) FROM budget_usage").fetchone() == (0,)
            db.execute("DROP TRIGGER reject_last")
            race(limited)
            assert dict(db.execute("SELECT tier, used_requests FROM budget_usage")) == {
                "tenant": 4, "project": 4, "env": 4}
    with process(binary, gateway):
        wait_for(lambda: request(web, "/test")[0] == 204, "gateway restart")
        sync(limited)
        check(429)
    gateway.write_text("\n".join(line for line in gateway.read_text().splitlines()
                                  if not line.startswith("managed ")) + "\n")
    with process(binary, gateway):
        wait_for(lambda: request(web, "/test")[0] == 204, "volatile gateway")
        race(limited)
    print("PASS atomic policy replacement, HTTP/1.1 and HTTP/2 revocation, scope, expiry, freshness, "
          "three-tier rollback and concurrent persistent and volatile quotas")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, ExitStack() as resources:
        exercise(Path(sys.argv[1]).resolve(), Path(directory), resources)

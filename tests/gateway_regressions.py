"""Loopback regressions for connection reuse, probe generation and revision routing."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time

from listener_reload import tcp_listening
from health_probe_timeout import free_port, wait_for


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.models.append(body.get("model"))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def do_GET(self):
        srv = self.server
        status = 200
        if self.path == "/health":
            srv.probed.set()
            srv.release.wait(2)
            status = srv.health
        elif self.path == "/hold":
            srv.held += 1
            srv.resume.wait(6)
        body = srv.label.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def origin(stack, label):
    srv = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Backend))
    srv.label, srv.health, srv.held = label, 200, 0
    srv.probed, srv.release, srv.resume = Event(), Event(), Event()
    srv.models = []
    srv.release.set()
    worker = Thread(target=srv.serve_forever, args=(.05,), daemon=True)
    worker.start()
    stack.callback(worker.join, 2)
    stack.callback(srv.shutdown)
    stack.callback(srv.resume.set)
    stack.callback(srv.release.set)
    return srv


def exchange(conn, path, method="GET", data=None):
    headers = {"Authorization": "Bearer regression-token"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, data, headers)
    response = conn.getresponse()
    return response.status, response.read()


def call(port, *args):
    with closing(HTTPConnection("127.0.0.1", port, timeout=9)) as conn:
        return exchange(conn, *args)


def verify(binary, folder, stack):
    a, b = origin(stack, "a"), origin(stack, "b")
    edge, admin = free_port(), free_port()
    acl = folder / "test.acl"

    def configure(probe):
        acl.write_text(f"""
management {{ enabled = true address = "127.0.0.1:{admin}" auth_token_env = "TEST_GATEWAY_ADMIN" }}
entrypoints "web" {{ address = "127.0.0.1:{edge}" }}
services "probe" {{ load_balancer {{ health_path = "/health" health_interval_ms = 1000
    servers = [{{ url = "http://127.0.0.1:{probe.server_port}" }}] }} }}
services "pool" {{ load_balancer {{ strategy = "least_connections"
    servers = [{{ url = "http://127.0.0.1:{a.server_port}" }}, {{ url = "http://127.0.0.1:{b.server_port}" }}] }} }}
services "child" {{ allowed_models = ["first", "alias"] load_balancer {{ servers = ["http://127.0.0.1:{a.server_port}"] }} }}
services "models" {{ revisions = [{{ name = "v1", service = "child", traffic_percent = 100 }}] }}
routers "probe" {{ rule = "Path(`/status`)" service = "probe" }}
routers "pool" {{ rule = "Path(`/hold`)" service = "pool" }}
routers "models" {{ rule = "PathPrefix(`/v1/`)" service = "models" }}
""")

    configure(a)
    out = stack.enter_context((folder / "test.log").open("wb"))
    proc = subprocess.Popen([binary, "--config", acl], cwd=folder, stdout=out, stderr=out,
                            env={**os.environ, "TEST_GATEWAY_ADMIN": "regression-token"})

    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
    stack.callback(stop)
    wait_for(lambda: tcp_listening(edge), "edge listen")
    with closing(HTTPConnection("127.0.0.1", admin, timeout=3)) as node:
        assert exchange(node, "/api/gateway/health")[0] == 200
        started = time.monotonic()
        assert call(edge, "/status") == (200, b"a")
        assert time.monotonic() - started < 1.5
        print("PASS GW-60 idle management client did not block a new edge connection")

    with socket.create_connection(("127.0.0.1", admin), timeout=3) as partial:
        partial.sendall(b"GET /api/gateway/health HTTP/1.1\r\nHost: localhost\r\n")
        time.sleep(.05)
        started = time.monotonic()
        for _ in range(3):
            assert call(admin, "/api/gateway/health")[0] == 200
            assert call(edge, "/status") == (200, b"a")
        assert time.monotonic() - started < 1.5
        print("PASS GW-60 partial management headers did not delay polling or business traffic")

    for revisions in [[], [{}], [{"name": "v1", "traffic_percent": 20}, {}],
                      [{"name": "v1", "traffic_percent": 20}] * 2,
                      [{"name": "v1", "traffic_percent": 20}] * 9]:
        result = call(admin, "/api/gateway/v1/revisions/models", "PUT",
                      json.dumps({"revisions": revisions}))
        assert result[0] == 422, result
    print("PASS GW-10 empty, partial, duplicated and oversized revisions rejected")
    response = call(edge, "/v1/models")
    assert [r["id"] for r in json.loads(response[1])["data"]] == ["first", "alias"], response
    for model in ("first", "alias"):
        assert json.loads(call(edge, "/v1/models/" + model)[1])["id"] == model
    assert call(edge, "/v1/models/absent")[0] == 404
    for model, expected in [(None, 200), ("alias", 200), ("absent", 404), ("", 400), (42, 400)]:
        data = {"messages": [{"role": "user", "content": "hello"}]}
        if model is not None:
            data["model"] = model
        res = call(edge, "/v1/chat/completions", "POST", json.dumps(data))
        assert res[0] == expected, (model, res)
    assert a.models == [None, "alias"], a.models
    print("PASS GW-59 model list, alias details, default routing and missing model")

    with closing(HTTPConnection("127.0.0.1", edge, timeout=3)) as client:
        assert exchange(client, "/status") == (200, b"a")
        peer = client.sock.getsockname()
        a.health = 503
        wait_for(lambda: exchange(client, "/status")[0] == 503, "active probe removal")
        a.health = 200
        wait_for(lambda: exchange(client, "/status") == (200, b"a"), "active probe restoration")
        assert client.sock.getsockname() == peer
        print("PASS GW-62 same connection saw unhealthy then healthy")

    a.release.clear()
    a.health = 503
    a.probed.clear()
    assert a.probed.wait(3)
    configure(b)
    proc.send_signal(signal.SIGHUP)
    wait_for(lambda: call(edge, "/status") == (200, b"b"), "backend replacement")
    a.release.set()
    for _ in range(12):
        time.sleep(.025)
        assert call(edge, "/status") == (200, b"b")
    print("PASS GW-61 delayed failed probe did not evict replacement")

    with ThreadPoolExecutor(36) as pool:
        futures = []
        try:
            for n in range(36):
                futures.append(pool.submit(call, edge, "/hold"))
                wait_for(lambda: a.held + b.held >= n + 1, "origin lease", timeout=2)
            assert a.held and b.held, (a.held, b.held)
        finally:
            a.resume.set()
            b.resume.set()
        assert all(f.result()[0] == 200 for f in futures)
    print(f"PASS GW-01 GW-64 simultaneous held requests split {a.held}/{b.held}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        try:
            verify(Path(sys.argv[1]).resolve(), Path(tmp), stack)
        except Exception:
            if (Path(tmp) / "test.log").exists(): print((Path(tmp) / "test.log").read_text()[-1500:], file=sys.stderr)
            raise

#!/usr/bin/env python3
"""Check JSON router bindings at the CLI and across live listener reloads."""
from contextlib import ExitStack
from copy import deepcopy
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

from listener_reload import free_port, start_server, wait_for


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def get(port):
    conn = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/api/probe", headers={"Connection": "close"})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def run(binary, temp, stack):
    origin = start_server(stack, ThreadingHTTPServer, Origin)
    web = free_port(socket.SOCK_STREAM)
    private = free_port(socket.SOCK_STREAM)
    while private == web:
        private = free_port(socket.SOCK_STREAM)
    config = temp / "gateway.json"
    log = temp / "gateway.log"
    base = {
        "gateway_id": "json-test",
        "entrypoints": {key: {"address": f"127.0.0.1:{port}", "protocol": "http"}
                        for key, port in (("web", web), ("private", private))},
        "services": {"echo": {"load_balancer": {
            "strategy": "round_robin",
            "servers": [{"url": f"http://127.0.0.1:{origin}", "weight": 1}]}}},
        "middlewares": {"strip": {"type": "strip_prefix", "prefix": "/api"},
                        "again": {"kind": "retry", "max_retries": 1}},
        "routers": {"probe": {"rule": "PathPrefix(`/api`)", "priority": 2,
                              "entrypoints": ["web"], "service": "echo",
                              "middlewares": ["strip"]}},
    }

    def write(data):
        pending = config.with_suffix(".tmp")
        pending.write_text(json.dumps(data) if isinstance(data, dict) else data)
        pending.replace(config)

    def cli(command, *args, error=None):
        result = subprocess.run([binary, command, "--config", config, *args], cwd=temp,
                                text=True, capture_output=True, timeout=10)
        output = result.stdout + result.stderr
        if error:
            assert result.returncode > 0 and error in output, (error, result, config.read_text())
        else:
            assert result.returncode == 0, result
        return result.stdout

    write(base)
    assert "OK:" in cli("validate")
    with log.open("wb") as logs:
        child = subprocess.Popen([binary, "--config", config], cwd=temp, stdout=logs, stderr=logs)
        try:
            wait_for(lambda: get(web) == (200, b"/probe"), "prefix rewrite failed")
            denied = get(private)
            assert denied[0] == 404, ("route exposed on unbound listener", denied)
            assert "entrypoints=web" in cli("config", "routes")
            updated = deepcopy(base)
            route = updated["routers"]["probe"]
            route.update(entrypoints=["private"], middlewares=["absent"])
            write(updated)
            child.send_signal(signal.SIGHUP)
            wait_for(lambda: "unknown middleware" in log.read_text(), "no reload rejection")
            assert get(web) == (200, b"/probe") and get(private)[0] == 404
            route["middlewares"] = []
            write(updated)
            child.send_signal(signal.SIGHUP)
            wait_for(lambda: get(private) == (200, b"/api/probe"), "new route not activated")
            assert get(web)[0] == 404
            route["entrypoints"] = []
            write(updated)
            child.send_signal(signal.SIGHUP)
            wait_for(lambda: get(web) == (200, b"/api/probe"), "empty binding must allow both")
            assert get(private) == (200, b"/api/probe")
        except Exception:
            print(log.read_text()[-1600:], file=sys.stderr)
            raise
        finally:
            child.terminate()
            try:
                child.wait(timeout=6)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
        assert child.returncode == 0, child.returncode

    for field, name, limit in (("entrypoints", "web", 16), ("middlewares", "strip", 8)):
        for invalid in (None, name, {}, [True], [""], [name] * (limit + 1)):
            data = deepcopy(base)
            data["routers"]["probe"][field] = invalid
            write(data)
            cli("validate", error=f"invalid router {field} list")
        data["routers"]["probe"][field] = [name] * limit
        write(data)
        cli("validate")
    for field, value, error in (
        ("entrypoints", ["missing"], "unknown entrypoint"),
        ("middlewares", ["missing"], "unknown middleware"),
        ("middlewares", ["again", "again"], "retry middleware more than once"),
        ("service", "missing", "unknown service"),
        ("rule", "", "non-empty rule"),
    ):
        data = deepcopy(base)
        data["routers"]["probe"][field] = value
        write(data)
        cli("validate", error=error)
    for options, error in (
        ({"failover": {"service": "echo"}}, "different service"),
        ({"failover": {"service": "missing"}}, "failover references unknown"),
        ({"fallback_service": "missing"}, "unknown fallback_service"),
        ({"scaling": {"min_replicas": 4, "max_replicas": 2}}, "min_replicas exceeds"),
        ({"revisions": [{"name": "a", "service": "missing", "traffic_percent": 50}]},
         "unknown target service"),
    ):
        data = deepcopy(base)
        data["services"]["echo"].update(options)
        write(data)
        cli("validate", error=error)
    for text, error in ((" ", "empty gateway"), ("{", "json: expected a key"),
                        (json.dumps(base) + " false", "json: trailing input")):
        write(text)
        cli("validate", error=error)
    acl = ('entrypoints "web" { address = "127.0.0.1:8080" }\n'
           'services "echo" { load_balancer { servers = [{ url = "http://127.0.0.1:1" }] } }\n'
           'routers "probe" { rule = "PathPrefix(`/`)" service = "echo" ')
    write(acl + 'entrypoints = ["web"] }')
    assert "entrypoints=web" in cli("config", "routes")
    for field, name, limit in (("entrypoints", "web", 16), ("middlewares", "strip", 8)):
        for value in (name, [name] * (limit + 1), [""]):
            write(acl + field + " = " + json.dumps(value) + " }")
            cli("validate", error="invalid routers block")
        write(acl + field + ' = ["missing"] }')
        cli("validate", error="unknown " + field[:-1])
    print("PASS JSON listener isolation, reload rollback, routing and validation")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, ExitStack() as resources:
        run(Path(sys.argv[1]).resolve(), Path(directory), resources)

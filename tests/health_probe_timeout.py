#!/usr/bin/env python3
"""Verify a frozen health backend cannot serialize the probe worker."""

from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
from threading import Event, Lock
import tempfile
import time


class ProbeServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, kind):
        super().__init__(("127.0.0.1", 0), ProbeHandler)
        self.kind = kind
        self.frozen = Event()
        self.release = Event()
        self.initial_probe = Event()
        self.blocked = Event()
        self.blocked_at = None
        self.observed_at = None
        self.healthy_probe_after_freeze = Event()
        self._lock = Lock()
        self.request_count = 0


class ProbeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        server = self.server
        with server._lock:
            server.request_count += 1
        if self.path == "/health":
            if server.kind == "blackhole":
                server.initial_probe.set()
                if server.frozen.is_set():
                    with server._lock:
                        if not server.blocked.is_set():
                            server.blocked_at = time.monotonic()
                            server.blocked.set()
                    server.release.wait(5)
                    self.close_connection = True
                    return
            elif server.blocked.is_set() and not server.healthy_probe_after_freeze.is_set():
                server.observed_at = time.monotonic()
                server.healthy_probe_after_freeze.set()
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if server.kind == "blackhole" and server.frozen.is_set():
            server.release.wait(5)
            self.close_connection = True
            return
        body = server.kind.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def free_port():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


def wait_for(predicate, description, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(description)


def request(port):
    started = time.monotonic()
    try:
        with closing(HTTPConnection("127.0.0.1", port, timeout=0.7)) as client:
            client.request("GET", "/payload")
            response = client.getresponse()
            body = response.read()
            return response.status == 200 and body == b"healthy", time.monotonic() - started
    except (OSError, TimeoutError):
        return False, time.monotonic() - started


def verify(binary):
    with tempfile.TemporaryDirectory(prefix="kfik-health-probe-") as directory, ExitStack() as stack:
        blackhole = ProbeServer("blackhole")
        healthy = ProbeServer("healthy")
        healthy.blocked = blackhole.blocked
        stack.callback(blackhole.server_close)
        stack.callback(healthy.server_close)
        for server in (blackhole, healthy):
            thread = __import__("threading").Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(server.shutdown)

        edge_port = free_port()
        config = Path(directory) / "gateway.acl"
        config.write_text(f'''\
entrypoints "web" {{ address = "127.0.0.1:{edge_port}" }}
services "freeze" {{
  load_balancer {{
    connect_timeout = "1s"
    request_timeout = "400ms"
    health_path = "/health"
    health_interval_ms = 200
    passive_eject_ms = 10000
    servers = [{{ url = "http://127.0.0.1:{blackhole.server_port}" }}, {{ url = "http://127.0.0.1:{healthy.server_port}" }}]
  }}
}}
routers "freeze" {{ rule = "PathPrefix(`/`)" service = "freeze" }}
''')
        log = Path(directory) / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([binary, "--config", str(config)], cwd=directory,
                                       stdout=output, stderr=output)
        def stop_gateway():
            if gateway.poll() is None:
                gateway.terminate()
                try:
                    gateway.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gateway.kill()
                    gateway.wait(timeout=5)
        stack.callback(stop_gateway)
        wait_for(lambda: _can_connect(edge_port), "gateway did not listen")
        wait_for(blackhole.initial_probe.is_set, "blackhole did not receive its initial health probe")

        stack.callback(blackhole.release.set)
        blackhole.frozen.set()
        wait_for(blackhole.blocked.is_set, "no probe entered the frozen backend")
        try:
            wait_for(healthy.healthy_probe_after_freeze.is_set,
                     "healthy probe was serialized behind the frozen backend", timeout=4)
        except Exception:
            print(f"probe counts blackhole={blackhole.request_count} healthy={healthy.request_count}", file=sys.stderr)
            print(log.read_text(), file=sys.stderr)
            raise
        assert not blackhole.release.is_set()
        probe_recovery_ms = (healthy.observed_at - blackhole.blocked_at) * 1000
        assert probe_recovery_ms >= 0

        results = []
        deadline = time.monotonic() + 1.2
        while time.monotonic() < deadline:
            results.append(request(edge_port))
            time.sleep(0.05)
        successes = [elapsed for ok, elapsed in results if ok]
        if len(successes) < 4:
            raise AssertionError(f"healthy backend did not receive traffic after freeze: {results}")
        if probe_recovery_ms >= 3000:
            raise AssertionError(f"health probe recovery exceeded bound: {probe_recovery_ms:.1f}ms")
        print(f"PASS bounded health probe recovery {probe_recovery_ms:.1f}ms, "
              f"{len(successes)}/{len(results)} healthy requests after freeze")
        blackhole.release.set()


def _can_connect(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
            return True
    except OSError:
        return False


if __name__ == "__main__":
    verify(str(Path(sys.argv[1]).resolve()))

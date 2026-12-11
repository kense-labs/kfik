"""Verify shared rate limiting across two gateway processes and a Redis restart."""

import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.request import urlopen
from uuid import uuid4


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args):
        pass


def docker(*args, check=True):
    return subprocess.run(["docker", *args], text=True, capture_output=True,
                          check=check, timeout=40).stdout.strip()


def available_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ready(port, health=None):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2) as conn:
                if health is None:
                    return
                conn.sendall(health)
                if conn.recv(32).startswith(b"+PONG"):
                    return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"listener {port} did not become ready")


def ping_redis(port):
    ready(port, b"*1\r\n$4\r\nPING\r\n")


def request(port, expected):
    try:
        with urlopen(f"http://127.0.0.1:{port}/", timeout=4) as response:
            status = response.status
    except HTTPError as error:
        with error:
            status = error.code
    print(f"gateway {port}: HTTP {status} (expected {expected})", flush=True)
    if status != expected:
        raise RuntimeError(f"gateway returned {status}, expected {expected}")


def configuration(port, backend_port, redis_port):
    return f'''
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
routers "shared" {{
    rule = "PathPrefix(`/`)"
    entrypoints = ["web"]
    service = "backend"
    middlewares = ["distributed"]
}}
services "backend" {{
    load_balancer {{
        servers = [{{ url = "http://127.0.0.1:{backend_port}" }}]
    }}
}}
middlewares "distributed" {{
    type = "rate-limit-redis"
    redis_url = "redis://127.0.0.1:{redis_port}"
    rate = 1
    burst = 1
}}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=Path)
    args = parser.parse_args()
    image = "redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"
    name = f"kgateway-redis-e2e-{uuid4().hex[:8]}"
    with ThreadingHTTPServer(("127.0.0.1", 0), Backend) as backend, \
            tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as stack:
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        redis_port = available_port()
        container = docker("run", "-d", "--name", name, "-p",
                           f"127.0.0.1:{redis_port}:6379", image)
        try:
            ping_redis(redis_port)
            ports = [available_port(), available_port()]
            for replica, port in enumerate(ports):
                acl = Path(temp) / f"replica-{replica}.acl"
                acl.write_text(configuration(port, backend.server_port, redis_port))
                process = stack.enter_context(subprocess.Popen(
                    [args.gateway.resolve(), "--config", acl, "--log-level", "error"],
                    stdout=subprocess.DEVNULL,
                ))
                stack.callback(process.terminate)
                ready(port)

            request(ports[0], 200)
            request(ports[1], 429)
            docker("stop", container)
            request(ports[0], 503)
            request(ports[1], 503)
            docker("start", container)
            ping_redis(redis_port)
            # Redis can persist the rate-limit bucket across a graceful restart.
            time.sleep(1.1)
            request(ports[0], 200)
            request(ports[1], 429)
        finally:
            docker("stop", container, check=False)
            docker("container", "rm", container, check=False)


if __name__ == "__main__":
    main()

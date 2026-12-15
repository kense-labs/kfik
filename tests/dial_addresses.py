#!/usr/bin/env python3
"""Compare IPv4 and IPv6 address fallback with a pending first socket."""

import argparse
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import time

from h2_admission_queue import free_port, running
from h2_metered_relay import send_request
from h2_route_policy import RecordingClient
from grpc_forwarding import send_frame


CASES = {
    "v6-first": ("v6-first.test", "2s", "3s", "v4"),
    "v4-first": ("v4-first.test", "2s", "3s", "v6"),
    "v4-only": ("v4-only.test", "800ms", "3s", "v4"),
    "v6-refused": ("v6-refused.test", "2s", "3s", "v4"),
    "short-budget": ("short-budget.test", "2s", "160ms", "v4"),
    "cancel": ("cancel-dial.test", "2s", "3s", "v4"),
}


class IPv6Origin(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/v1/scale/"):
            self.server.auxiliary_paths.append(self.path)
            body = b'{"replicas":0,"ready_replicas":0,"endpoints":[],"revision":null}'
        else:
            self.server.paths.append(self.path)
            body = self.server.family.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def make_env(directory):
    fixture = Path(__file__).with_name("dial_address_fixture.c")
    macos = sys.platform == "darwin"
    library = directory / ("dial.dylib" if macos else "dial.so")
    compiler = shlex.split(os.environ.get("CC", "cc"))
    flags = ["-dynamiclib"] if macos else ["-shared", "-fPIC"]
    libraries = [] if macos else ["-ldl"]
    subprocess.run([*compiler, *flags, str(fixture), "-o", str(library), *libraries], check=True)
    env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
    env["DYLD_INSERT_LIBRARIES" if macos else "LD_PRELOAD"] = str(library)
    return env


def configure(directory, port, upstreams):
    lines = [
        'mode { kind = "standalone" }', f'entrypoints "web" {{ address = "127.0.0.1:{port}" }}',
    ]
    for name, (host, connect, request, origin) in CASES.items():
        lines.append(f'''
services "{name}" {{
    load_balancer {{
        servers = [{{ url = "http://{host}:{upstreams[origin].server_port}" }}]
        connect_timeout = "{connect}"
        request_timeout = "{request}"
    }}
}}
routers "{name}" {{ rule = "Path(`/{name}`)" service = "{name}" }}
''')
    lines.append(f'''services "aux-slow" {{
  load_balancer {{ strategy = "round-robin" }}
  scaling {{
    min_replicas = 0
    max_replicas = 1
    container_concurrency = 1
    executor = "box"
    executor_endpoint = "http://slow-aux.test:{upstreams["aux-good"].server_port}"
    executor_timeout_secs = 1
  }}
}}
''')
    config = directory / "gateway.acl"
    config.write_text("\n".join(lines))
    return config


def http1(port, name):
    connection = HTTPConnection("127.0.0.1", port, timeout=4)
    started = time.monotonic()
    try:
        connection.request("GET", "/" + name)
        response = connection.getresponse()
        value = response.read().decode()
        return {"status": response.status, "body": value, "elapsed_ms": round((time.monotonic() - started) * 1000)}
    finally:
        connection.close()


def http2(port, log):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        client = RecordingClient(conn, port)
        started = time.monotonic()
        send_request(client, 1, "/v6-first")
        assert client.until(lambda: client.ended, timeout=4)
        result = {"body": bytes(client.data).decode(), "elapsed_ms": round((time.monotonic() - started) * 1000)}

        send_request(client, 3, "/cancel")
        deadline = time.monotonic() + 2
        while "dial fixture started a5" not in log.read_text() and time.monotonic() < deadline:
            time.sleep(0.005)
        assert "dial fixture started a5" in log.read_text()
        send_frame(conn, 3, 0, 3, b"\x00\x00\x00\x08")
        # A sibling request on the same connection verifies progress after cancellation.
        send_request(client, 5, "/v6-refused")
        assert client.until(lambda: client.ended, timeout=4) and client.data == b"v4"
        time.sleep(0.42)
        return result


def run(binary, directory, upstreams):
    env = make_env(directory)
    stall = directory / "stall-aux"
    env["KGW_DIAL_AUX_STALL"] = str(stall)
    port = free_port()
    config = configure(directory, port, upstreams)
    log = directory / "gateway.log"
    with log.open("w") as stderr, subprocess.Popen([binary, "--config", str(config)],
                                                   env=env, cwd=directory,
                                                   stdout=subprocess.DEVNULL, stderr=stderr) as gateway:
        try:
            deadline = time.monotonic() + 4
            while True:
                assert gateway.poll() is None, log.read_text()
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.15).close()
                    break
                except OSError:
                    assert time.monotonic() < deadline
                    time.sleep(0.02)
            deadline = time.monotonic() + 3
            while not upstreams["aux-good"].auxiliary_paths:
                assert time.monotonic() < deadline, log.read_text()
                time.sleep(0.01)
            stall.touch()
            results = {name: http1(port, name) for name in CASES if name != "cancel"}
            results["http2"] = http2(port, log)
            deadline = time.monotonic() + 4
            while "finished slow auxiliary lookup" not in log.read_text() and time.monotonic() < deadline:
                time.sleep(0.01)
            # Let a late DNS completion make its attempted HTTP call observable.
            time.sleep(0.15)
        finally:
            gateway.terminate()
            try:
                gateway.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gateway.kill()
                gateway.wait()
    messages = log.read_text()
    return {"requests": results, "origin_paths": {name: upstreams[name].paths for name in ("v4", "v6")},
            "auxiliary_paths": upstreams["aux-good"].auxiliary_paths,
            "late_auxiliary_paths": upstreams["aux-late"].auxiliary_paths,
            "auxiliary_resolution_finished": "finished slow auxiliary lookup" in messages,
            "dial_events": [line for line in messages.splitlines() if line.startswith(("dial fixture started", "dial fixture closed"))]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda text: str(Path(text).resolve()))
    parser.add_argument("--observe", action="store_true", help="record results from an unqualified baseline")
    parser.add_argument("--check-close", action="store_true", help="require closure evidence for each pending socket")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kgw-addresses-") as work, \
        running(ThreadingHTTPServer(("127.0.0.1", 0), Origin)) as v4, \
        running(IPv6Origin(("::1", 0), Origin)) as v6, \
        running(ThreadingHTTPServer(("127.0.0.1", 0), Origin)) as auxiliary, \
        running(IPv6Origin(("::1", auxiliary.server_port), Origin)) as late:
        upstreams = {"v4": v4, "v6": v6, "aux-good": auxiliary, "aux-late": late}
        for name, origin in upstreams.items():
            origin.family, origin.paths, origin.auxiliary_paths = name, [], []
        evidence = run(args.binary, Path(work), upstreams)
    print(json.dumps(evidence, indent=2))
    if args.observe:
        return
    requests = evidence["requests"]
    for name, expected in (("v6-first", "v4"), ("v4-first", "v6"), ("v4-only", "v4")):
        result = requests[name]
        assert result["status"] == 200 and result["body"] == expected, evidence
        assert 230 <= result["elapsed_ms"] < 1100, evidence
    assert requests["v6-refused"]["status"] == 200 and requests["v6-refused"]["body"] == "v4", evidence
    assert requests["v6-refused"]["elapsed_ms"] < 250, evidence
    assert requests["short-budget"]["status"] == 504, evidence
    assert requests["short-budget"]["elapsed_ms"] < 450, evidence
    assert requests["http2"]["body"] == "v4" and requests["http2"]["elapsed_ms"] < 1100, evidence
    assert evidence["origin_paths"] == {
        "v4": ["/v6-first", "/v4-only", "/v6-refused", "/v6-first", "/v6-refused"],
        "v6": ["/v4-first"],
    }, evidence
    assert evidence["auxiliary_resolution_finished"], evidence
    assert set(evidence["auxiliary_paths"]) == {"/v1/scale/aux-slow"}, evidence
    assert not evidence["late_auxiliary_paths"], evidence
    if args.check_close:
        active = set()
        for event in evidence["dial_events"]:
            fd = event.split("fd=")[1]
            if "started" in event:
                assert fd not in active, evidence
                active.add(fd)
            else:
                active.remove(fd)
        assert not active and len(evidence["dial_events"]) == 12, evidence


if __name__ == "__main__":
    main()

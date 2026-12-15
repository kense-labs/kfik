#!/usr/bin/env python3
"""Verify that retiring Box slots are removed before the executor handles a downscale."""

from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Queue
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time

from h2_admission_queue import free_port, running
from h2_metered_relay import send_request
from h2_route_policy import RecordingClient


def reply(handler, status, value):
    body = json.dumps(value).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class QuietHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass


class Backend(QuietHandler):
    def do_GET(self):
        if self.path == "/hold":
            self.server.holding.started.set()
            assert self.server.holding.release.wait(4), "fixture did not release the held request"
        reply(self, 200, {"slot": self.server.slot})


class Box(QuietHandler):
    def do_GET(self):
        if self.server.replicas == 1:
            if not self.server.resume_observations.is_set():
                reply(self, 503, {"message": "observation temporarily unavailable"})
                return
            self.server.confirmed.set()
        reply(self, 200, {
            "replicas": self.server.replicas,
            "revision": self.server.revision,
            "ready_replicas": sum(slot < self.server.replicas for slot in self.server.backends),
            "endpoints": [
                {"slot": slot, "instance_id": f"box-{slot}", "url": f"http://127.0.0.1:{port}"}
                for slot, port in self.server.backends.items()
                if slot < self.server.replicas
            ],
        })

    def do_POST(self):
        mutation = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        try:
            assert self.path == "/v1/scale/api", self.path
            assert (mutation["direction"], mutation["current_replicas"], mutation["desired_replicas"],
                    mutation["expected_revision"]) == ("Down", 3, 1, "1"), mutation
            observed = self.server.probes.sample(5)
            assert observed == ({0}, {0}), ("retiring endpoint still served during mutation", observed)
            if not self.server.rejected:
                self.server.rejected = True
                reply(self, 200, {
                    "accepted": False, "actual_replicas": 3, "revision": "1", "message": "rejected by fixture",
                })
            else:
                self.server.replicas = 1
                self.server.revision = "2"
                self.close_connection = True
            self.server.mutations.put((mutation, None))
        except Exception as error:
            self.server.mutations.put((mutation, error))
            reply(self, 500, {"message": "fixture assertion failed"})


class Holding:
    def __init__(self):
        self.started = Event()
        self.release = Event()


class Probes:
    def __init__(self, port, holding):
        self.port = port
        self.holding = holding
        self.http1 = HTTPConnection("127.0.0.1", port, timeout=1)
        self.socket = socket.create_connection(("127.0.0.1", port), timeout=1)
        self.http2 = RecordingClient(self.socket, port)
        self.stream = 1

    def http1_slot(self):
        self.http1.request("GET", "/probe")
        response = self.http1.getresponse()
        value = json.loads(response.read())
        return value.get("slot") if response.status == 200 else None

    def http2_slot(self):
        send_request(self.http2, self.stream, "/probe")
        self.stream += 2
        assert self.http2.until(lambda: self.http2.ended, timeout=2)
        return json.loads(self.http2.data).get("slot")

    def sample(self, count):
        # Rust prefers the least busy slot for scaled services.
        # Occupy one slot to exercise every available endpoint.
        self.holding.started.clear()
        self.holding.release.clear()
        result = Queue()

        def hold_request():
            connection = HTTPConnection("127.0.0.1", self.port, timeout=4)
            try:
                connection.request("GET", "/hold")
                response = connection.getresponse()
                result.put(json.loads(response.read()).get("slot"))
            except Exception as error:
                result.put(error)
            finally:
                connection.close()

        thread = Thread(target=hold_request)
        thread.start()
        try:
            assert self.holding.started.wait(2), "neither Box slot accepted the held request"
            http1 = {self.http1_slot() for _ in range(count)}
            http2 = {self.http2_slot() for _ in range(count)}
        finally:
            self.holding.release.set()
            thread.join()
        held = result.get_nowait()
        if isinstance(held, Exception):
            raise held
        return http1 | {held}, http2 | {held}

    def close(self):
        self.http1.close()
        self.socket.close()


def verify(gateway, port, box):
    deadline = time.monotonic() + 5
    startup = HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        while time.monotonic() < deadline:
            assert gateway.poll() is None, gateway.stderr.read()
            try:
                startup.request("GET", "/startup")
                response = startup.getresponse()
                value = json.loads(response.read())
                if response.status == 200:
                    assert value["slot"] in {0, 2}, value
                    break
            except (OSError, ValueError):
                startup.close()
            time.sleep(0.04)
        else:
            raise AssertionError("Gateway did not publish the initial healthy slots")
    finally:
        startup.close()

    probes = Probes(port, box.holding)
    box.probes = probes
    try:
        # Use the same downstream connections before, during, and after the mutation.
        initial = probes.sample(8)
        assert initial == ({0, 2}, {0, 2}), initial
        first, error = box.mutations.get(timeout=9)
        if error:
            raise error
        deadline = time.monotonic() + 2
        while True:
            restored = probes.sample(5)
            if restored == ({0, 2}, {0, 2}):
                break
            assert time.monotonic() < deadline, ("rejected withdrawal was not restored", restored)
            time.sleep(0.04)
        second, error = box.mutations.get(timeout=9)
        if error:
            raise error
        assert first["operation_id"] == second["operation_id"], (first, second)

        # The POST was applied without a reply. New traffic must still avoid slot 2
        # while the authoritative GET is unavailable.
        assert probes.sample(5) == ({0}, {0})
        box.resume_observations.set()
        assert box.confirmed.wait(4), "Gateway did not reobserve the authoritative replica count"
        assert probes.sample(5) == ({0}, {0})
        assert box.mutations.empty(), "Gateway repeated the applied downscale"
    finally:
        probes.close()


def run(binary):
    port = free_port()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        endpoints = {}
        holding = Holding()
        for slot in (2, 0):
            backend = stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1", 0), Backend)))
            backend.slot, backend.holding = slot, holding
            endpoints[slot] = backend.server_port
        box = stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1", 0), Box)))
        box.backends, box.replicas, box.revision, box.holding = endpoints, 3, "1", holding
        box.mutations, box.rejected = Queue(), False
        box.resume_observations, box.confirmed = Event(), Event()
        config = directory / "gateway.acl"
        config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
routers "api" {{ rule = "PathPrefix(`/`)" service = "api" entrypoints = ["web"] }}
services "api" {{
  load_balancer {{ strategy = "round-robin" }}
  scaling {{
    min_replicas = 1
    max_replicas = 3
    container_concurrency = 8
    target_utilization = 1.0
    scale_down_delay_secs = 3
    scale_to_zero_grace_secs = 0
    buffer_enabled = false
    executor = "box"
    executor_endpoint = "http://127.0.0.1:{box.server_port}"
  }}
}}
''')
        env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
        with subprocess.Popen([str(binary.resolve()), "--config", str(config), "--log-level", "error"],
                              cwd=directory, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as gateway:
            try:
                verify(gateway, port, box)
            finally:
                if gateway.poll() is None:
                    gateway.terminate()
                    try:
                        gateway.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        gateway.kill()
                        gateway.wait()


if __name__ == "__main__":
    run(Path(sys.argv[1]))
    print("PASS: Box withdraws retiring slots before POST, restores rejected withdrawal, and reconciles a lost reply")

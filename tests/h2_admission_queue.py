#!/usr/bin/env python3
"""Ensure HTTP/2 admission waits preserve sibling progress and release capacity."""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import socket
import subprocess
import sys
import tempfile
import threading
import time

from grpc_duplex import FIRST, Origin as GrpcOrigin, literal
from grpc_forwarding import Server, send_frame
from h2_metered_relay import expect_health, header_value, send_request
from h2_route_policy import RecordingClient


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.respond(self.path, self.path == "/limited/hold")

    def do_POST(self):
        model_request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.respond(model_request["model"], model_request.get("hold", False))

    def respond(self, identity, hold):
        self.server.hits[identity] += 1
        if hold:
            self.server.request_started.put(identity)
            assert self.server.release.wait(5)
        body = json.dumps({"served": identity, "usage": {"prompt_tokens": 1, "completion_tokens": 2}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@contextmanager
def running(server):
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        yield server
    finally:
        server.shutdown()
        worker.join()


def free_port():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


def end(client, stream, timeout=2):
    client.focus(stream)
    assert client.until(lambda: client.ended, timeout), (stream, bytes(client.data))
    return json.loads(client.data)


def check_queue(client, origin):
    send_request(client, 1, "/limited/hold")
    assert origin.request_started.get(timeout=2) == "/limited/hold"
    send_request(client, 3, "/limited/cancelled")
    expect_health(client, 5)
    send_frame(client.conn, 3, 0, 3, b"\x00\x00\x00\x08")

    send_request(client, 7, "/limited/expired")
    expect_health(client, 9)
    assert end(client, 7)["error"]["code"] == "concurrency_limit_exceeded"
    send_request(client, 11, "/limited/next")
    expect_health(client, 13)
    assert origin.hits["/limited/next"] == 0
    origin.release.set()
    assert end(client, 1)["served"] == "/limited/hold"
    response = end(client, 11)
    assert response.get("served") == "/limited/next", response
    assert origin.hits["/limited/cancelled"] == origin.hits["/limited/expired"] == 0
    origin.release.clear()


def check_grpc(client, grpc):
    client.start(1, path=b"/grpc/queued")
    client.send(FIRST)
    assert client.until(lambda: client.data == FIRST)
    client.start(3, path=b"/grpc/queued")
    client.send(FIRST)
    send_frame(client.conn, 1, 5, 3, literal(b"x-fixture", b"queued"))
    expect_health(client, 5)
    assert grpc.upload.get(timeout=2) == FIRST and grpc.upload.empty()
    client.focus(1)
    client.send(end=True)
    assert client.until(lambda: client.ended)
    client.focus(3)
    assert client.until(lambda: client.ended) and client.data == FIRST
    assert grpc.upload.get(timeout=2) == FIRST and grpc.errors.empty()
    assert b"queued" in grpc.trailers.get(timeout=2)


def check_inference(client, origin):
    def ask(stream, model, hold=False):
        send_request(client, stream, "/v1/chat/completions", {"model": model, "hold": hold})

    ask(1, "held", True)
    assert origin.request_started.get(timeout=2) == "held"
    ask(3, "cancelled")
    expect_health(client, 5)
    ask(7, "overflow")
    assert end(client, 7)["error"]["code"] == "pool_queue_full"
    send_frame(client.conn, 3, 0, 3, b"\x00\x00\x00\x08")
    time.sleep(0.1)
    ask(9, "expired")
    assert end(client, 9)["error"]["code"] == "pool_queue_timeout"
    ask(11, "ready")
    expect_health(client, 13)
    origin.release.set()
    assert end(client, 1)["served"] == "held"
    assert end(client, 11)["served"] == "ready"
    assert all(origin.hits[model] == 0 for model in ("cancelled", "overflow", "expired"))


def check_scaling(client, port):
    send_request(client, 1, "/cold/expired")
    expect_health(client, 3)
    send_request(client, 5, "/cold/overflow")
    assert end(client, 5)["error"]["code"] == "scale_buffer_full"
    assert end(client, 1, timeout=4)["error"]["code"] == "scale_buffer_timeout"

    send_request(client, 7, "/cold/cancelled")
    expect_health(client, 9)
    send_frame(client.conn, 3, 0, 7, b"\x00\x00\x00\x08")
    # Let the gateway observe the reset and release the scale buffer slot
    # before the next request asserts that capacity is available.
    time.sleep(0.1)
    send_request(client, 11, "/cold/ready")
    expect_health(client, 13)
    with ThreadingHTTPServer(("127.0.0.1", port), Origin) as cold:
        cold.hits = Counter()
        with running(cold):
            deadline = time.monotonic() + 2
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
            ready = end(client, 11)
            assert ready.get("served") == "/cold/ready", ready
            assert header_value(client.response_headers[11][0], b"x-kense-buffered") == b"1"
            assert cold.hits["/cold/cancelled"] == 0


def main(binary):
    with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as http, \
            Server(("127.0.0.1", 0), GrpcOrigin) as grpc:
        http.hits, http.request_started, http.release = Counter(), Queue(), threading.Event()
        grpc.mode, grpc.errors, grpc.upload, grpc.trailers = "queued_trailers", Queue(), Queue(), Queue()
        port, cold_port = free_port(), free_port()
        directory = Path(work)
        config = directory / "gateway.acl"
        now = datetime.now(timezone.utc).replace(microsecond=0)
        observed, expires = (x.strftime("%Y-%m-%dT%H:%M:%SZ") for x in (now, now + timedelta(minutes=2)))
        deployment = "12345678-1234-4234-8234-123456789abc"
        config.write_text(f'''
entrypoints "http" {{ address = "127.0.0.1:{port}" protocol = "http" }}
services "limited" {{
  scaling {{ container_concurrency = 1 max_queue_ms = 650 }}
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{http.server_port}" }}] }}
}}
services "grpc" {{
  scaling {{ container_concurrency = 1 max_queue_ms = 650 }}
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{grpc.server_address[1]}" }}] }}
}}
services "cold" {{
  scaling {{ buffer_enabled = true buffer_size = 1 buffer_timeout_secs = 2 }}
  load_balancer {{
    health_check_path = "/healthz"
    health_interval_ms = 100
    servers = [{{ url = "http://127.0.0.1:{cold_port}" }}]
  }}
}}
services "inference" {{
  load_balancer {{
    servers = [{{ url = "http://127.0.0.1:{http.server_port}" target = {{ target_id = "{deployment}" unit_id = "unit" generation = 1 }} }}]
  }}
  inference_scheduling {{
    target_id = "{deployment}"
    phase = "aggregated"
    max_concurrent_requests = 1
    max_queued_requests = 1
    queue_timeout_ms = 650
    prompt_cache_affinity = false
  }}
}}
inference {{
  workers "unit" {{
    target_id = "{deployment}"
    generation = 1
    schema = "a3s.power.worker-observation.v1"
    worker_epoch = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    observation_generation = 1
    observed_at = "{observed}"
    expires_at = "{expires}"
    phases = ["aggregated"]
    ready_phases = ["aggregated"]
    prompt_cache_capable = false
    state_transfer_capable = false
    active_limit = 8
    active = 0
    waiting = 0
    prompt_cache_supported = false
    prompt_cache_entries = 0
    prompt_cache_capacity = 0
    prompt_cache_pressure_basis_points = 0
    transfer_health = "unsupported"
  }}
}}
routers "limited" {{ rule = "PathPrefix(`/limited/`)" service = "limited" }}
routers "grpc" {{ rule = "PathPrefix(`/grpc/`)" service = "grpc" }}
routers "cold" {{ rule = "PathPrefix(`/cold/`)" service = "cold" }}
routers "inference" {{ rule = "PathPrefix(`/v1/`)" service = "inference" }}
''')
        with running(http), running(grpc), (directory / "gateway.log").open("w+") as log:
            process = subprocess.Popen([binary, "--config", str(config)], cwd=directory, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except ConnectionRefusedError:
                        assert process.poll() is None and time.monotonic() < deadline
                        time.sleep(0.03)
                for check, upstream in ((check_queue, http), (check_grpc, grpc),
                                        (check_inference, http), (check_scaling, cold_port)):
                    with socket.create_connection(("127.0.0.1", port), timeout=1) as conn:
                        check(RecordingClient(conn, port), upstream)
                    print(f"PASS: {check.__name__}", flush=True)
            except Exception:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                http.release.set()
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))

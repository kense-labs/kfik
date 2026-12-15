#!/usr/bin/env python3
"""Verify HTTP/1.1 and HTTP/2 scheduling and cleanup during three-phase inference."""

from collections import Counter, defaultdict
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from datetime import datetime, timedelta, timezone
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

from grpc_forwarding import send_frame
from h2_admission_queue import free_port, running
from h2_metered_relay import expect_health, header_value, send_request
from h2_route_policy import RecordingClient

BODY = {"id": "done", "usage": {"prompt_tokens": 9, "completion_tokens": 4, "total_tokens": 13}}
FIRST_EVENT = b'data: {"choices":[{"delta":{"content":"first"}}]}\n\n'
PREFILL_EPOCH = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
DECODE_EPOCH = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
PREFILL_PROFILE = "a" * 64
DECODE_PROFILE = "b" * 64
TARGET = "10000000-0000-4000-8000-000000000001"
LAST_EVENTS = b"data: " + json.dumps(BODY).encode() + b"\n\ndata: [DONE]\n\n"


class WorkerServer(ThreadingHTTPServer):
    request_queue_size = 64


class Workers(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/unified/v1/chat/completions":
            self.server.hits[payload["model"], "unified"] += 1
            self.reply({"unified": payload["model"]})
            return

        phase = self.path.removeprefix("/v1/distributed/")
        execution = payload["execution_id"]
        binding = tuple(payload[key] for key in ("schema", "execution_id", "worker_epoch", "execution_profile_sha256"))
        if phase == "decode/prepare":
            self.server.executions[execution] = payload["request"]["body"]["model"]
            self.server.binding[execution] = binding
        elif phase.startswith("decode/") or phase == "abort":
            assert self.server.binding[execution] == binding
        model = self.server.executions[execution]
        if model.startswith("scheduled"):
            assert self.headers["Authorization"] == "Bearer local-fixture"
            expected = (PREFILL_EPOCH, PREFILL_PROFILE) if phase == "prefill/execute" else (DECODE_EPOCH, DECODE_PROFILE)
            assert binding[2:] == expected, (phase, binding)
        else:
            assert self.headers.get("Authorization") is None
        self.server.hits[model, phase] += 1
        if phase == "decode/prepare":
            if model in ("cancel-prepare", "h1-cancel-prepare"):
                self.wait_for_cancellation(model)
                return
            self.reply({"target": {"exec": execution}})
        elif phase == "prefill/execute":
            assert payload["request"]["endpoint"] == "chat-completions"
            assert payload["target"] == {"exec": execution}
            if model in ("cancel-prefill", "h1-cancel-prefill"):
                self.wait_for_cancellation(model)
                return
            if model.startswith(("hold", "scheduled-hold")):
                self.server.stalled.put(model)
                assert self.server.release[model].wait(5)
            if model.startswith("fallback") or model in ("failure", "scheduled-failure"):
                self.reply({"failed": True}, 503)
            else:
                self.reply({"source": {"key": execution}})
        elif phase == "decode/execute":
            assert payload["source"] == {"key": execution}
            if model in ("streamed", "h1-streamed"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(FIRST_EVENT + LAST_EVENTS)))
                self.end_headers()
                self.wfile.write(FIRST_EVENT)
                self.wfile.flush()
                self.server.stalled.put(model)
                assert self.server.release[model].wait(5)
                self.wfile.write(LAST_EVENTS)
            else:
                self.reply(BODY)
        elif phase == "abort":
            self.server.aborted.put(model)
            self.reply({"accepted": True})
        else:
            self.reply({}, 404)

    def wait_for_cancellation(self, model):
        self.server.stalled.put(model)
        self.connection.settimeout(5)
        try:
            assert not self.connection.recv(1)
        except ConnectionResetError:
            pass
        self.server.disconnected.put(model)
        self.close_connection = True

    def reply(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def request(client, stream, model, route="distributed", streaming=False):
    send_request(client, stream, f"/{route}/v1/chat/completions", {"model": model, "stream": streaming})


def finish(client, stream):
    client.focus(stream)
    assert client.until(lambda: client.ended, timeout=2), (stream, bytes(client.data))
    return json.loads(client.data)


def verify(client, workers):
    request(client, 1, "hold-first")
    assert workers.stalled.get(timeout=2) == "hold-first"
    expect_health(client, 3)
    assert not client.pending[1], "distributed response completed before its prefill"
    workers.release["hold-first"].set()
    assert finish(client, 1) == BODY
    assert header_value(client.response_headers[1][0], b"x-kense-distributed") == b"1"
    assert header_value(client.response_headers[1][0], b"x-kense-execution-id")

    request(client, 5, "cancel-prefill")
    assert workers.stalled.get(timeout=2) == "cancel-prefill"
    send_frame(client.conn, 3, 0, 5, b"\x00\x00\x00\x08")
    expect_health(client, 7)
    assert workers.disconnected.get(timeout=2) == "cancel-prefill"
    assert workers.aborted.get(timeout=2) == "cancel-prefill"
    assert workers.hits["cancel-prefill", "decode/execute"] == 0
    request(client, 9, "after-cancel")
    assert finish(client, 9) == BODY

    request(client, 11, "fallback-worker", route="fallback")
    assert finish(client, 11) == {"unified": "fallback-worker"}
    assert header_value(client.response_headers[11][0], b"x-kense-fallback") == b"1"
    assert workers.aborted.get(timeout=2) == "fallback-worker"
    assert workers.hits["fallback-worker", "unified"] == 1

    request(client, 13, "failure")
    assert finish(client, 13)["error"]["code"] == "distributed_serving_failed"
    assert workers.aborted.get(timeout=2) == "failure"

    request(client, 15, "streamed", streaming=True)
    assert workers.stalled.get(timeout=2) == "streamed"
    assert client.until(lambda: bytes(client.data) == FIRST_EVENT)
    expect_health(client, 17)
    workers.release["streamed"].set()
    client.focus(15)
    assert client.until(lambda: client.ended) and bytes(client.data) == LAST_EVENTS


    request(client, 19, "cancel-prepare")
    assert workers.stalled.get(timeout=2) == "cancel-prepare"
    send_frame(client.conn, 3, 0, 19, b"\x00\x00\x00\x08")
    expect_health(client, 21)
    assert workers.disconnected.get(timeout=2) == "cancel-prepare"
    assert workers.aborted.get(timeout=2) == "cancel-prepare"
    assert workers.hits["cancel-prepare", "prefill/execute"] == 0

    request(client, 23, "scheduled-success", route="scheduled")
    assert finish(client, 23) == BODY
    request(client, 25, "scheduled-failure", route="scheduled")
    assert finish(client, 25)["error"]["code"] == "distributed_serving_failed"
    assert workers.aborted.get(timeout=2) == "scheduled-failure"
    assert workers.hits["scheduled-failure", "unified"] == 0


def verify_http1(port, workers):
    with ExitStack() as stack:
        def connect():
            return stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=2)))

        def send(connection, model, route="distributed", streaming=False):
            connection.request("POST", f"/{route}/v1/chat/completions",
                               json.dumps({"model": model, "stream": streaming}),
                               headers={"Content-Type": "application/json"})

        def health():
            fresh = connect()
            fresh.request("GET", "/healthz")
            response = fresh.getresponse()
            assert response.status == 200 and json.load(response) == {"status": "ok"}

        held = [connect() for _ in range(10)]
        labels = [f"hold-h1-{index}" for index in range(len(held))]
        for connection, label in zip(held, labels):
            send(connection, label, route="fallback")
            assert workers.stalled.get(timeout=2) == label
        health()
        for connection, label in zip(held, labels):
            workers.release[label].set()
            response = connection.getresponse()
            body = json.load(response)
            assert response.status == 200 and body == BODY, (label, response.status, body)
            assert response.getheader("X-Kense-Distributed") == "1"

        for phase in ("prepare", "prefill"):
            name = "h1-cancel-" + phase
            connection = connect()
            send(connection, name)
            assert workers.stalled.get(timeout=2) == name
            connection.close()
            assert workers.disconnected.get(timeout=2) == name
            assert workers.aborted.get(timeout=2) == name
            assert workers.hits[name, "decode/execute"] == 0

        common = connect()
        send(common, "fallback-h1", route="fallback")
        response = common.getresponse()
        assert response.status == 200 and json.load(response) == {"unified": "fallback-h1"}
        assert response.getheader("X-Kense-Fallback") == "1"
        assert workers.aborted.get(timeout=2) == "fallback-h1"
        assert workers.hits["fallback-h1", "unified"] == 1

        send(common, "h1-streamed", streaming=True)
        response = common.getresponse()
        assert response.status == 200 and response.read(len(FIRST_EVENT)) == FIRST_EVENT
        assert workers.stalled.get(timeout=2) == "h1-streamed"
        health()
        workers.release["h1-streamed"].set()
        assert response.read() == LAST_EVENTS

        send(common, "hold-h1-service")
        assert workers.stalled.get(timeout=2) == "hold-h1-service"
        waiting = [connect() for _ in range(10)]
        for index, connection in enumerate(waiting):
            send(connection, f"h1-service-queue-{index}")
        health()
        for connection in waiting[:-1]:
            connection.close()
        workers.release["hold-h1-service"].set()
        assert json.load(common.getresponse()) == BODY
        assert json.load(waiting[-1].getresponse()) == BODY

        send(common, "scheduled-hold-h1", route="scheduled")
        assert workers.stalled.get(timeout=2) == "scheduled-hold-h1"
        queued, overflow = connect(), connect()
        send(queued, "scheduled-h1-queued", route="scheduled")
        time.sleep(0.08)
        send(overflow, "scheduled-h1-overflow", route="scheduled")
        response = overflow.getresponse()
        assert response.status == 429 and json.load(response)["error"]["code"] == "pool_queue_full"
        health()
        workers.release["scheduled-hold-h1"].set()
        assert json.load(common.getresponse()) == BODY
        assert json.load(queued.getresponse()) == BODY
        assert workers.hits["scheduled-h1-overflow", "decode/prepare"] == 0


def observation(role, epoch, profile, observed, expires):
    return f'''workers "{role}" {{
      target_id = "{TARGET}"
      generation = 1
      schema = "a3s.power.worker-observation.v1"
      worker_epoch = "{epoch}"
      execution_profile_sha256 = "{profile}"
      observation_generation = 1
      observed_at = "{observed}"
      expires_at = "{expires}"
      phases = ["{role}"]
      ready_phases = ["{role}"]
      prompt_cache_capable = false
      state_transfer_capable = true
      active_limit = 8
      active = 0
      waiting = 0
      prompt_cache_supported = false
      prompt_cache_entries = 0
      prompt_cache_capacity = 0
      prompt_cache_pressure_basis_points = 0
      transfer_health = "ready"
    }}'''


def verify_accounting(directory):
    finish_by = time.monotonic() + 2
    while True:
        path = directory / "access.jsonl"
        records = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        rows = [r for r in records if r["path"].endswith("/v1/chat/completions")]
        if len(rows) >= 9 or time.monotonic() > finish_by:
            break
        time.sleep(0.01)
    assert Counter((r["prompt_tokens"], r["completion_tokens"], r["status"]) for r in rows) == {
        (9, 4, 200): 4,
        (0, 0, 200): 1,
        (0, 0, 502): 4,
    }, rows


def main(binary):
    with tempfile.TemporaryDirectory() as work, WorkerServer(("127.0.0.1", 0), Workers) as workers:
        workers.executions, workers.binding, workers.hits = {}, {}, Counter()
        workers.stalled, workers.aborted, workers.disconnected = Queue(), Queue(), Queue()
        workers.release = defaultdict(Event)
        port = free_port()
        origin = f"http://127.0.0.1:{workers.server_port}"
        directory = Path(work)
        config = directory / "gateway.acl"
        now = datetime.now(timezone.utc)
        observed, expires = (stamp.strftime("%Y-%m-%dT%H:%M:%SZ") for stamp in (now, now + timedelta(minutes=2)))
        prefill = observation("prefill", PREFILL_EPOCH, PREFILL_PROFILE, observed, expires)
        decode = observation("decode", DECODE_EPOCH, DECODE_PROFILE, observed, expires)
        config.write_text(f'''
entrypoints "http" {{ address = "127.0.0.1:{port}" protocol = "http" }}
access_log {{ enabled = true file = "{directory / 'access.jsonl'}" }}
managed {{ usage_spool {{ directory = "{directory}" }} }}
middlewares "strip-scheduled" {{ kind = "strip_prefix" prefix = "/scheduled" }}
middlewares "strip-distributed" {{ kind = "strip_prefix" prefix = "/distributed" }}
middlewares "strip-fallback" {{ kind = "strip_prefix" prefix = "/fallback" }}
services "distributed" {{
  scaling {{ container_concurrency = 1 max_queue_ms = 600 }}
  distributed {{
    prefill_url = "{origin}"
    decode_url = "{origin}"
    profile_sha256 = "sha256:fixture"
  }}
}}
services "fallback" {{
  distributed {{
    prefill_url = "{origin}"
    decode_url = "{origin}"
    profile_sha256 = "sha256:fixture"
    fallback_to_unified = true
  }}
  load_balancer {{ servers = [{{ url = "{origin}/unified" }}] }}
}}
services "scheduled" {{
  load_balancer {{
    servers = [
      {{ url = "{origin}" target = {{ target_id = "{TARGET}" unit_id = "prefill" generation = 1 }} }}
      {{ url = "{origin}" target = {{ target_id = "{TARGET}" unit_id = "decode" generation = 1 }} }}
    ]
  }}
  inference_scheduling {{
    target_id = "{TARGET}"
    phase = "decode"
    max_concurrent_requests = 1
    max_queued_requests = 1
    queue_timeout_ms = 650
    distributed_api_key_env = "KGW_DIST_FIXTURE_KEY"
    distributed_execution_timeout_ms = 2000
  }}
}}
inference {{ {prefill} {decode} }}
routers "scheduled" {{ rule = "PathPrefix(`/scheduled/`)" service = "scheduled" middlewares = ["strip-scheduled"] }}
routers "distributed" {{ rule = "PathPrefix(`/distributed/`)" service = "distributed" middlewares = ["strip-distributed"] }}
routers "fallback" {{ rule = "PathPrefix(`/fallback/`)" service = "fallback" middlewares = ["strip-fallback"] }}
''')
        with running(workers), (directory / "gateway.log").open("w+") as log:
            fixture_env = dict(os.environ, KGW_DIST_FIXTURE_KEY="local-fixture")
            process = subprocess.Popen([binary, "--config", str(config)], cwd=directory, stdout=log, stderr=log, env=fixture_env)
            try:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        connection = socket.create_connection(("127.0.0.1", port), timeout=0.15)
                        break
                    except ConnectionRefusedError:
                        assert process.poll() is None and time.monotonic() < deadline
                        time.sleep(0.03)
                with connection:
                    verify(RecordingClient(connection, port), workers)
                    verify_accounting(directory)
                verify_http1(port, workers)
            except Exception:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                for event in tuple(workers.release.values()):
                    event.set()
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=5)
    print("PASS: distributed HTTP/1.1 and HTTP/2 request progress, cancellation, fallback, scheduler, SSE, and accounting")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))

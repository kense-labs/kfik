#!/usr/bin/env python3
"""Exercise managed Power over HTTP/1.1 and HTTP/2, including durable accounting."""

import argparse
import asyncio
from collections import Counter
from base64 import b64decode
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import tempfile
import time
from pathlib import Path
import sys
from threading import Event, Thread

import httpx


from grpc_forwarding import send_frame
from h2_metered_relay import send_request
from h2_route_policy import RecordingClient

SCHEMA = "a3s.power.distributed-serving.v1"
STREAM_SCHEMA = "a3s.power.distributed-serving-stream.v1"
PREFIX = "/internal/v1/distributed-serving"
KEY_ENV = "KGW_POWER_PROBE_KEY"
FALLBACK_TARGET = "99999999-9999-4999-8999-999999999999"
AGGREGATE_TARGET = "77777777-7777-4777-8777-777777777777"
ROLES = {
    "prefill": ("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "a" * 64),
    "decode": ("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "b" * 64),
}


class PowerState:
    def __init__(self):
        self.scenarios = {}
        self.holding = Event()
        self.closed = Event()
        self.emit_bad_frame = Event()
        self.cleanup_started = Event()
        self.release_cleanup = Event()
        self.calls = Counter()
        self.preparations = []


class PowerWorker(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        path = self.path
        role = self.server.role
        state = self.server.fixture
        if path.startswith("/aggregate/"):
            state.calls["aggregate", role, path] += 1
            assert request["model"] == "internal-aggregate-model", request
            self.reply({"model": "aggregate-model", "usage": {
                "prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4,
            }})
            return
        execution = request["execution_id"]
        if path.endswith("/prepare"):
            inputs = request["request"]["body"]
            state.scenarios[execution] = inputs.get("prompt") or inputs["messages"][0]["content"]
        scenario = state.scenarios[execution]
        state.calls[scenario, role, path] += 1
        if path not in {
            f"{PREFIX}/decode/prepare",
            f"{PREFIX}/prefill/execute",
            f"{PREFIX}/decode/execute",
            f"{PREFIX}/abort",
        }:
            self.reply({"received": path}, 404)
            return
        assert self.headers["Authorization"] == "Bearer loopback-worker-key"
        assert request["schema"] == SCHEMA
        assert (request["worker_epoch"], request["execution_profile_sha256"]) == ROLES[role]
        identifiers = {
            field: request[field]
            for field in ("execution_id", "worker_epoch", "execution_profile_sha256")
        }
        if path.endswith(("/prepare", "/prefill/execute")):
            assert request["request"]["endpoint"] in ("chat-completions", "completions")
            assert request["request"]["body"]["model"] == "internal-conformance-model"
        if path.endswith("/prepare"):
            assert role == "decode"
            state.preparations.append((scenario, self.server.target, execution))
            if self.server.primary and scenario.endswith(" retryable prepare"):
                self.reply({"schema": SCHEMA, **identifiers, "outcome": {
                    "decision": "retryable-unavailable", "reason": "admission-pressure", "retry_after_ms": None,
                }}, 503)
                return
            outcome = {"decision": "ready", "result": {"target": {"nonce": request["execution_id"]}}}
            self.reply({"schema": SCHEMA, **identifiers, "outcome": outcome})
        elif path.endswith("/prefill/execute"):
            assert role == "prefill" and request["target"] == {"nonce": request["execution_id"]}
            outcome = {"decision": "ready", "result": {"source": {"nonce": request["execution_id"]}}}
            self.reply({"schema": SCHEMA, **identifiers, "outcome": outcome})
        elif path.endswith("/decode/execute"):
            assert role == "decode" and request["source"] == {"nonce": request["execution_id"]}
            self.decode(identifiers, scenario)
        else:
            if scenario == "slow cleanup" and role == "decode":
                state.cleanup_started.set()
                assert state.release_cleanup.wait(4)
            self.reply({"schema": SCHEMA, **identifiers, "accepted": True})

    def decode(self, identifiers, scenario):
        completion = scenario == "legacy completion"
        payloads = [
            {"event": "ready"},
            {"event": "chunk", "sequence": 0, "response": {
                "endpoint": "completions" if completion else "chat-completions",
                "chunk": {
                    "text" if completion else "content": "power result",
                    "done": True, "prompt_tokens": 3, "done_reason": "stop",
                },
            }},
            {"event": "completed", "sequence": 1},
        ]
        def frame(payload, binding=identifiers):
            return json.dumps({"schema": STREAM_SCHEMA, **binding, "payload": payload}).encode() + b"\n"

        ready, first, done = (frame(payload) for payload in payloads)
        if scenario == "bad binding":
            wrong = dict(identifiers, worker_epoch="00000000-0000-4000-8000-000000000000")
            self.write_payload(frame(payloads[0], wrong) + first + done, 200, "application/x-ndjson")
            return
        if scenario == "hold":
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.write_chunk(ready + first)
            self.server.fixture.holding.set()
            self.connection.settimeout(5)
            try:
                assert not self.connection.recv(1)
            except ConnectionResetError:
                pass
            self.server.fixture.closed.set()
            self.close_connection = True
            return
        if scenario == "bad sequence":
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.write_chunk(ready + first)
            assert self.server.fixture.emit_bad_frame.wait(4)
            self.write_chunk(frame({"event": "completed", "sequence": 2}))
            self.wfile.write(b"0\r\n\r\n")
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.write_chunk(ready[:12])
        self.write_chunk(ready[12:] + first[:25])
        self.write_chunk(first[25:] + done)
        self.wfile.write(b"0\r\nx-fixture: complete\r\n\r\n")

    def write_chunk(self, data):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def reply(self, value, status=200):
        self.write_payload(json.dumps(value).encode(), status, "application/json")

    def write_payload(self, value, status, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(value)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(value)

    def log_message(self, *_args):
        pass


def observation(role, observed, expires, target_id, unit=None, ready=True):
    epoch, profile = ROLES.get(role, ROLES["decode"])
    unit = unit or role
    ready_phases = f'["{role}"]' if ready else "[]"
    transfer = "ready" if role != "aggregated" else "unsupported"
    transfer_capable = "false" if role == "aggregated" else "true"
    return f'''
  workers "{unit}" {{
    target_id = "{target_id}"
    generation = 5
    schema = "a3s.power.worker-observation.v1"
    worker_epoch = "{epoch}"
    execution_profile_sha256 = "{profile}"
    observation_generation = 1
    observed_at = "{observed}"
    expires_at = "{expires}"
    phases = ["{role}"]
    ready_phases = {ready_phases}
    prompt_cache_capable = false
    state_transfer_capable = {transfer_capable}
    active_limit = 8
    active = 0
    waiting = 0
    prompt_cache_supported = false
    prompt_cache_entries = 0
    prompt_cache_capacity = 0
    prompt_cache_pressure_basis_points = 0
    transfer_health = "{transfer}"
  }}
'''


def power_gateway(base, server_by_role, fallback_by_role, usage_directory, target_id, gateway_id):
    class PowerGateway(base):
        def _bootstrap_acl(self):
            before = f'managed {{ gateway_id = "{gateway_id}" }}'
            after = f'managed {{ gateway_id = "{gateway_id}" usage_spool {{ directory = "{usage_directory}" }} }}'
            return super()._bootstrap_acl().replace(before, after)
        def _snapshot_acl(self, expires_at):
            acl = super()._snapshot_acl(expires_at)
            host, port = self.backend.address
            original = f'servers = [{{ url = "http://{host}:{port}", weight = 1 }}]'
            upstreams = "\n".join(
                f'servers {{ url = "http://127.0.0.1:{server.server_port}" '
                f'target {{ target_id = "{target_id}" unit_id = "{role}" generation = 5 }} }}'
                for role, server in server_by_role.items()
            )
            assert acl.count(original) == 1
            acl = acl.replace(original, upstreams)
            before = "        weight = 1\n      }\n    }"
            assert acl.count(before) == 1
            acl = acl.replace(before, f'''        weight = 1
      }}
      targets "{FALLBACK_TARGET}" {{
        service = "fallback-power-service"
        upstream_model = "internal-conformance-model"
        priority = 1
        weight = 1
      }}
      scheduling {{
        phase = "decode"
        max_concurrent_requests = 1
        max_queued_requests = 1
        queue_timeout_ms = 650
        prompt_cache_affinity = true
        distributed_serving {{
          api_key_env = "{KEY_ENV}"
          execution_timeout_ms = 10000
        }}
      }}
    }}''')
            now = datetime.now(timezone.utc).replace(microsecond=0)
            observed, expires = (stamp.strftime("%Y-%m-%dT%H:%M:%SZ") for stamp in (now, now + timedelta(seconds=60)))
            worker_port = server_by_role["decode"].server_port
            aggregate_workers = "\n".join(
                f'servers {{ url = "http://127.0.0.1:{worker_port}/aggregate/{unit}" '
                f'target {{ target_id = "{AGGREGATE_TARGET}" unit_id = "{unit}" generation = 5 }} }}'
                for unit in ("unready", "ready")
            )
            fallback_workers = "\n".join(
                f'servers {{ url = "http://127.0.0.1:{server.server_port}" '
                f'target {{ target_id = "{FALLBACK_TARGET}" unit_id = "fallback-{role}" generation = 5 }} }}'
                for role, server in fallback_by_role.items()
            )
            workers = "".join(observation(role, observed, expires, target_id) for role in ROLES)
            workers += "".join(observation(role, observed, expires, FALLBACK_TARGET, f"fallback-{role}") for role in ROLES)
            workers += observation("aggregated", observed, expires, AGGREGATE_TARGET, "unready", ready=False)
            workers += observation("aggregated", observed, expires, AGGREGATE_TARGET, "ready")
            service = (
                f'services "aggregate-service" {{ load_balancer {{ {aggregate_workers} }} }}\n'
                f'services "fallback-power-service" {{ load_balancer {{ {fallback_workers} }} }}\ninference {{\n'
            )
            acl = acl.replace("inference {\n", service + workers)
            grants = '    grants "'
            model = f'''    models "aggregate-model" {{
      model_id = "ffffffff-ffff-4fff-8fff-ffffffffffff"
      targets "{AGGREGATE_TARGET}" {{
        service = "aggregate-service"
        upstream_model = "internal-aggregate-model"
        priority = 0
        weight = 1
      }}
      scheduling {{
        phase = "aggregated"
        max_concurrent_requests = 1
        max_queued_requests = 1
        queue_timeout_ms = 650
        prompt_cache_affinity = true
      }}
    }}

'''
            acl = acl.replace(grants, model + grants)
            acl = acl.replace('models = ["sdk-model"]', 'models = ["sdk-model", "aggregate-model"]')
            acl = acl.replace('"models", "chat-completions", "completions", "embeddings"', '"models", "chat-completions", "completions"')
            acl = acl.replace("      limits {\n        max_concurrent_requests = 1", "      limits {\n        max_concurrent_requests = 4")
            return acl.replace("        request_burst = 16", "        request_burst = 32")
    return PowerGateway()


def send_chat(client, stream, scenario, token, stream_response=False):
    send_request(client, stream, "/v1/chat/completions", {
        "model": "sdk-model", "messages": [{"role": "user", "content": scenario}], "stream": stream_response,
    }, [(b"authorization", f"Bearer {token}".encode())])


def expect_directory(client, stream, token, timeout=2):
    send_request(client, stream, "/v1/models", headers=[(b"authorization", f"Bearer {token}".encode())])
    assert client.until(lambda: client.ended, timeout=timeout)
    response = json.loads(client.data)
    assert response["object"] == "list"
    assert {model["id"] for model in response["data"]} == {"sdk-model", "aggregate-model"}


def collect(client, stream):
    client.focus(stream)
    assert client.until(lambda: client.ended), (stream, bytes(client.data))
    return json.loads(client.data)


def read_usage(directory):
    return [
        json.loads(b64decode(record["payload_base64"]))
        for path in directory.glob("epoch-*.jsonl")
        for record in (json.loads(line) for line in path.read_text().splitlines())
        if "payload_base64" in record
    ]


def verify_multiplexing(port, token, fixture, usage_directory):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as connection:
        client = RecordingClient(connection, port)
        send_chat(client, 1, "hold", token, True)
        assert fixture.holding.wait(2)
        assert client.until(lambda: b"power result" in client.data)
        send_chat(client, 3, "cancel queued", token)
        # Allow the concurrent handler to enter the queue before testing overflow.
        time.sleep(0.08)
        send_chat(client, 5, "overflow", token)
        assert collect(client, 5)["error"]["code"] == "pool_queue_full"
        expect_directory(client, 7, token)
        send_frame(connection, 3, 0, 3, b"\x00\x00\x00\x08")
        send_chat(client, 9, "queue timeout", token)
        assert collect(client, 9)["error"]["code"] == "pool_queue_timeout"
        send_chat(client, 11, "after cancel", token)
        expect_directory(client, 13, token)
        send_frame(connection, 3, 0, 1, b"\x00\x00\x00\x08")
        assert fixture.closed.wait(2)
        response = collect(client, 11)
        assert response["model"] == "sdk-model" and response["usage"]["total_tokens"] == 4
        for name in ("cancel queued", "queue timeout", "overflow"):
            assert not any(label == name for label, _, _ in fixture.calls)

        send_chat(client, 15, "bad binding", token)
        assert collect(client, 15)["error"]["code"] == "distributed_inference_failed"

        send_chat(client, 17, "bad sequence", token, True)
        assert client.until(lambda: b"power result" in client.data)
        fixture.emit_bad_frame.set()
        deadline = time.monotonic() + 2
        while True:
            frame = client.next_frame(deadline)
            assert frame is not None, "invalid post-commit frame did not reset the stream"
            if frame[0] == 3 and frame[2] == 17:
                assert int.from_bytes(frame[3], "big") == 2
                break
        expect_directory(client, 19, token)
        send_request(client, 21, "/v1/completions", {
            "model": "sdk-model", "prompt": "legacy completion",
        }, [(b"authorization", f"Bearer {token}".encode())])
        response = collect(client, 21)
        assert response["object"] == "text_completion" and response["choices"][0]["text"] == "power result"
        assert response["usage"] == {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}

        send_chat(client, 23, "slow cleanup", token, True)
        assert client.until(lambda: b"data: [DONE]" in client.data) and not client.ended
        assert fixture.cleanup_started.wait(2)
        expect_directory(client, 25, token, timeout=0.8)
        fixture.release_cleanup.set()
        client.focus(23)
        assert client.until(lambda: client.ended)

        send_request(client, 27, "/v1/chat/completions", {
            "model": "aggregate-model", "messages": [{"role": "user", "content": "aggregate"}],
        }, [(b"authorization", f"Bearer {token}".encode())])
        response = collect(client, 27)
        assert response["model"] == "aggregate-model" and response["usage"]["total_tokens"] == 4
        assert fixture.calls["aggregate", "decode", "/aggregate/ready/v1/chat/completions"] == 1
        assert fixture.calls["aggregate", "decode", "/aggregate/unready/v1/chat/completions"] == 0

    terminal = []
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        terminal = [event for event in read_usage(usage_directory)
                    if event["kind"] == "request_terminal" and event["request"]["endpoint"] != "models"]
        if len(terminal) >= 7:
            break
        time.sleep(0.01)
    assert Counter(event["outcome"] for event in terminal) == {"succeeded": 4, "failed": 2, "disconnected": 1}, terminal
    assert all(event["total_tokens"] == 4 for event in terminal if event["outcome"] == "succeeded")
    for scenario in ("hold", "after cancel", "bad binding", "bad sequence", "legacy completion", "slow cleanup"):
        for role in ROLES:
            assert fixture.calls[scenario, role, f"{PREFIX}/abort"] == 1, fixture.calls


def verify_http1_queue(port, token, fixture, usage_directory):
    auth = {"Authorization": f"Bearer {token}"}

    def send(client, scenario, streaming=False, close=False):
        headers = {**auth, "Content-Type": "application/json"}
        if close:
            headers["Connection"] = "close"
        client.request("POST", "/v1/chat/completions", json.dumps({
            "model": "sdk-model", "messages": [{"role": "user", "content": scenario}], "stream": streaming,
        }), headers=headers)

    def models(client):
        client.request("GET", "/v1/models", headers=auth)
        reply = client.getresponse()
        assert reply.status == 200
        assert {model["id"] for model in json.load(reply)["data"]} == {"sdk-model", "aggregate-model"}

    fixture.closed.clear()
    with ExitStack() as stack:
        def connect():
            return stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=2)))

        held, queued, request, fresh = (connect() for _ in range(4))
        send(held, "hold", True)
        active = stack.enter_context(held.getresponse())
        assert active.status == 200 and b"power result" in active.readline()
        cancelled_id = active.getheader("X-Request-Id")

        send(queued, "h1 cancel queued")
        time.sleep(0.08)
        send(request, "h1 overflow")
        overflow = request.getresponse()
        assert overflow.status == 429 and json.load(overflow)["error"]["code"] == "pool_queue_full"
        models(fresh)
        queued.close()

        # Synchronize on the queue timeout response. Its presence proves that the
        # cancelled request relinquished the only queue slot.
        time.sleep(0.08)
        send(request, "h1 timeout queued")
        timed_out = request.getresponse()
        assert timed_out.status == 429 and json.load(timed_out)["error"]["code"] == "pool_queue_timeout"
        send(request, "h1 resumed")
        models(fresh)
        active.close()
        held.close()
        assert fixture.closed.wait(2)
        resumed = request.getresponse()
        resumed_id = resumed.getheader("X-Request-Id")
        assert resumed.status == 200 and json.load(resumed)["usage"]["total_tokens"] == 4

        fixture.cleanup_started.clear()
        fixture.release_cleanup.clear()
        send(request, "slow cleanup", True)
        cleaning = stack.enter_context(request.getresponse())
        assert cleaning.status == 200 and b"power result" in cleaning.readline()
        assert fixture.cleanup_started.wait(2)
        models(fresh)
        fixture.release_cleanup.set()
        assert b"data: [DONE]" in cleaning.read()

    closed_after_response = []
    for index in range(4):
        with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as client:
            send(client, f"h1 full response {index}", close=True)
            reply = client.getresponse()
            closed_after_response.append(reply.getheader("X-Request-Id"))
            body = json.load(reply)
            assert reply.status == 200 and body["usage"]["total_tokens"] == 4, (reply.status, body)

    expected = {cancelled_id, resumed_id, *closed_after_response}
    deadline = time.monotonic() + 2
    while True:
        terminal = {event["request"]["request_id"]: event for event in read_usage(usage_directory)
                    if event["kind"] == "request_terminal"
                    and event["request"]["request_id"] in expected}
        if set(terminal) == expected or time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    assert terminal[cancelled_id]["outcome"] == "disconnected", terminal
    for request_id in (resumed_id, *closed_after_response):
        event = terminal[request_id]
        assert event["outcome"] == "succeeded" and event["total_tokens"] == 4, terminal
    for scenario in ("h1 cancel queued", "h1 timeout queued", "h1 overflow"):
        assert not any(label == scenario for label, _, _ in fixture.calls), fixture.calls


async def verify_power_fallback(gateway, token, fixture, usage_directory, primary):
    def h2_request():
        with socket.create_connection(("127.0.0.1", gateway.traffic_port), timeout=2) as connection:
            client = RecordingClient(connection, gateway.traffic_port)
            send_chat(client, 1, "h2 retryable prepare", token)
            assert collect(client, 1)["choices"][0]["message"]["content"] == "power result"

    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=4) as client:
        response = await client.post(gateway.base_url + "/chat/completions", json={
            "model": "sdk-model", "messages": [{"role": "user", "content": "h1 retryable prepare"}],
        })
        assert response.status_code == 200, response.text
        assert response.json()["choices"][0]["message"]["content"] == "power result"
    await asyncio.to_thread(h2_request)

    for scenario in ("h1 retryable prepare", "h2 retryable prepare"):
        preparations = [(target, execution) for name, target, execution in fixture.preparations if name == scenario]
        assert [target for target, _ in preparations] == [primary, FALLBACK_TARGET], preparations
        assert len({execution for _, execution in preparations}) == 2, preparations
        executions = {execution for _, execution in preparations}
        deadline = time.monotonic() + 4
        while True:
            events = [event for event in read_usage(usage_directory)
                      if event.get("attempt", {}).get("attempt_id") in executions]
            if len(events) >= 4 or time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.05)
        assert [(event["kind"], event.get("outcome")) for event in events] == [
            ("attempt_started", None), ("attempt_terminal", "fallback"),
            ("attempt_started", None), ("attempt_terminal", "succeeded"),
        ], events
        assert len({event["request"]["request_id"] for event in events}) == 1, events
        assert events[-1]["total_tokens"] == 4, events
    assert all(target == primary or scenario.endswith(" retryable prepare")
               for scenario, target, _ in fixture.preparations), fixture.preparations


async def run(binary, rust_repo):
    sys.path.insert(0, str(rust_repo / "tests/openai_sdk"))
    from harness import GATEWAY_ID, GatewayHarness, TARGET_ID, TEST_API_KEY

    servers = {role: ThreadingHTTPServer(("127.0.0.1", 0), PowerWorker) for role in ROLES}
    fallback = {role: ThreadingHTTPServer(("127.0.0.1", 0), PowerWorker) for role in ROLES}
    threads = []
    fixture = PowerState()
    for target, workers in ((TARGET_ID, servers), (FALLBACK_TARGET, fallback)):
        for role, server in workers.items():
            server.role, server.fixture = role, fixture
            server.target, server.primary = target, target == TARGET_ID
            thread = Thread(target=server.serve_forever)
            thread.start()
            threads.append(thread)
    os.environ["KFIK_BINARY"] = os.environ["KGATEWAY_BINARY"] = str(binary.resolve())
    os.environ[KEY_ENV] = "loopback-worker-key"
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        gateway = power_gateway(GatewayHarness, servers, fallback, directory, TARGET_ID, GATEWAY_ID)
        try:
            await gateway.start()
            await asyncio.to_thread(verify_multiplexing, gateway.traffic_port, TEST_API_KEY, fixture, directory)
            await verify_power_fallback(gateway, TEST_API_KEY, fixture, directory, TARGET_ID)
            await asyncio.to_thread(verify_http1_queue, gateway.traffic_port, TEST_API_KEY, fixture, directory)
        finally:
            fixture.emit_bad_frame.set()
            fixture.release_cleanup.set()
            await gateway.close()
            for server in (*servers.values(), *fallback.values()):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rust-repo", type=Path, default=Path(__file__).resolve().parent.parent.parent / "kfik")
    args = parser.parse_args()
    asyncio.run(run(args.binary, args.rust_repo))
    print("PASS: managed Power HTTP/1.1 and HTTP/2 scheduling, cancellation, wire validation, multi-target fallback, and durable usage")

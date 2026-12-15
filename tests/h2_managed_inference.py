"""Exercise managed inference cancellation and usage over HTTP/1.1 and HTTP/2."""

from argparse import ArgumentParser
import asyncio
from base64 import b64decode
from contextlib import closing, suppress
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time

parser = ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
parser.add_argument("--rust-repo", type=Path, default=Path(__file__).resolve().parent.parent.parent / "kfik")
args = parser.parse_args()
sys.path.insert(0, str(args.rust_repo.resolve() / "tests/openai_sdk"))

from grpc_forwarding import send_frame
from fake_backend import FakeOpenAIBackend
from h2_metered_relay import expect_health, send_request
from h2_route_policy import RecordingClient
from harness import GATEWAY_ID, GatewayHarness, TEST_API_KEY
import httpx


class MeteredHarness(GatewayHarness):
    def __init__(self, usage_dir):
        super().__init__()
        self.usage_dir = usage_dir

    def _bootstrap_acl(self):
        old = f'managed {{ gateway_id = "{GATEWAY_ID}" }}'
        new = f'managed {{ gateway_id = "{GATEWAY_ID}" usage_spool {{ directory = "{self.usage_dir}" }} }}'
        return super()._bootstrap_acl().replace(old, new)


class HeldBackend(FakeOpenAIBackend):
    def __init__(self):
        super().__init__()
        self.arrivals = 0
        self.all_arrived = asyncio.Event()
        self.release = asyncio.Event()
        self.cancel_waiting = asyncio.Event()
        self.cancelled = asyncio.Event()

    async def _handle_connection(self, reader, writer):
        try:
            request = await self._read_request(reader)
            if self._scenario_name(request) == "cancel-before-headers":
                self.cancel_waiting.set()
                try:
                    await reader.read()
                finally:
                    self.cancelled.set()
                return
            self.arrivals += 1
            if self.arrivals == 20:
                self.all_arrived.set()
            await self.release.wait()
            await self._write_json_response(writer, request)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
            with suppress(ConnectionError):
                await writer.wait_closed()


class ParallelHarness(MeteredHarness):
    def __init__(self, usage_dir):
        super().__init__(usage_dir)
        self.backend = HeldBackend()

    def _snapshot_acl(self, expires_at):
        return (super()._snapshot_acl(expires_at)
                .replace('request_timeout = "2s"', 'request_timeout = "5s"')
                .replace("max_concurrent_requests = 1", "max_concurrent_requests = 32")
                .replace("request_burst = 16", "request_burst = 32"))


def completion(content, stream):
    return {"model": "sdk-model", "messages": [{"role": "user", "content": content}], "stream": stream}


def read_usage(directory):
    return [
        json.loads(b64decode(record["payload_base64"]))
        for path in directory.glob("epoch-*.jsonl")
        for record in (json.loads(line) for line in path.read_text().splitlines())
        if "payload_base64" in record
    ]


def exercise(port, disconnected, usage_dir):
    headers = [(b"authorization", f"Bearer {TEST_API_KEY}".encode())]
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        client = RecordingClient(conn, port)
        send_request(client, 1, "/v1/chat/completions", completion("cancel", True), headers)
        assert client.until(lambda: b"hello" in client.data) and not client.ended
        expect_health(client, 3)
        send_request(client, 5, "/v1/models", headers=headers)
        assert client.until(lambda: client.ended) and b"429" in client.response_headers[5][0]
        send_frame(conn, 3, 0, 1, b"\x00\x00\x00\x08")
        assert disconnected.result(timeout=2)
        deadline = time.monotonic() + 2
        while not any(item["kind"] == "request_terminal" for item in read_usage(usage_dir)):
            assert time.monotonic() < deadline
            time.sleep(0.01)

        send_request(client, 7, "/v1/chat/completions", completion("chat-usage", True), headers)
        assert client.until(lambda: client.ended) and b"[DONE]" in client.data and b'"completion_tokens":2' in client.data
        expect_health(client, 9)

    verify_terminal_usage(usage_dir)


def exercise_http1(port, disconnected, usage_dir):
    def connect():
        return closing(HTTPConnection("127.0.0.1", port, timeout=2))

    headers = {"Authorization": f"Bearer {TEST_API_KEY}", "Content-Type": "application/json"}
    with connect() as client, connect() as fresh:
        client.request("POST", "/v1/chat/completions", json.dumps(completion("cancel", True)), headers=headers)
        with client.getresponse() as response:
            assert response.status == 200 and b"hello" in response.readline()
            fresh.request("GET", "/healthz")
            health = fresh.getresponse()
            assert health.status == 200 and json.loads(health.read()) == {"status": "ok"}
            fresh.request("GET", "/v1/models", headers=headers)
            limited = fresh.getresponse()
            assert limited.status == 429
            limited.read()
    assert disconnected.result(timeout=2)
    deadline = time.monotonic() + 2
    while not any(item["kind"] == "request_terminal" for item in read_usage(usage_dir)):
        assert time.monotonic() < deadline
        time.sleep(0.01)
    with connect() as client:
        client.request("POST", "/v1/chat/completions", json.dumps(completion("chat-usage", True)), headers=headers)
        response = client.getresponse()
        content = response.read()
        assert response.status == 200 and b"[DONE]" in content and b'"completion_tokens":2' in content
    verify_terminal_usage(usage_dir)


def verify_terminal_usage(usage_dir):
    deadline = time.monotonic() + 2
    while True:
        events = read_usage(usage_dir)
        if len(events) >= 8 or time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    assert len(events) == 8, events
    for kind in ("request_terminal", "attempt_terminal"):
        terminal = [item for item in events if item["kind"] == kind]
        assert sorted(item["outcome"] for item in terminal) == ["disconnected", "succeeded"], terminal
        completed = next(item for item in terminal if item["outcome"] == "succeeded")
        assert completed["total_tokens"] == 3 and completed["http_status"] == 200, completed


async def exercise_http1_first_response(harness):
    headers = {"Authorization": f"Bearer {TEST_API_KEY}"}
    async with httpx.AsyncClient(base_url=harness.base_url, headers=headers, timeout=4) as client:
        (await client.get("models")).raise_for_status()
        cancelled = asyncio.create_task(client.post("chat/completions", json=completion("cancel-before-headers", False)))
        try:
            await asyncio.wait_for(harness.backend.cancel_waiting.wait(), 2)
        finally:
            cancelled.cancel()
            with suppress(asyncio.CancelledError):
                await cancelled
        await asyncio.wait_for(harness.backend.cancelled.wait(), 2)

        payload = {**completion("held", False), "max_tokens": 32}
        waiting = [asyncio.create_task(client.post("chat/completions", json=payload)) for _ in range(20)]
        try:
            await asyncio.wait_for(harness.backend.all_arrived.wait(), 2)
            catalog = await client.get("models", timeout=1)
            assert catalog.status_code == 200
            assert any(model["id"] == "sdk-model" for model in catalog.json()["data"])
        finally:
            harness.backend.release.set()
            replies = await asyncio.gather(*waiting, return_exceptions=True)
    for reply in replies:
        assert isinstance(reply, httpx.Response) and reply.status_code == 200, reply
        assert reply.json()["usage"]["total_tokens"] == 3
    deadline = asyncio.get_running_loop().time() + 3
    while True:
        events = read_usage(harness.usage_dir)
        if len(events) >= 21 * 4 or asyncio.get_running_loop().time() >= deadline:
            break
        await asyncio.sleep(0.02)
    for kind in ("request_terminal", "attempt_terminal"):
        terminals = [event for event in events if event["kind"] == kind]
        succeeded = [event for event in terminals if event["outcome"] == "succeeded"]
        assert len(terminals) == 21 and len(succeeded) == 20, terminals
        assert all(event["total_tokens"] == 3 for event in succeeded), succeeded
        assert sum(event["outcome"] == "disconnected" for event in terminals) == 1, terminals
    print("PASS 20 managed HTTP/1.1 requests waiting for headers leave the catalog available; cancellation closes its origin")


async def main():
    # Use the same paired fixture and gateway binary as the streaming tests.
    from inference_grants import main as check_grants
    await check_grants()
    for protocol, exercise_protocol in (("HTTP/2", exercise), ("HTTP/1.1", exercise_http1)):
        with tempfile.TemporaryDirectory() as directory:
            usage = Path(directory) / "usage"
            harness = MeteredHarness(usage)
            try:
                await harness.start()
                loop = asyncio.get_running_loop()
                released = asyncio.run_coroutine_threadsafe(harness.backend.scenario("cancel").disconnected.wait(), loop)
                await asyncio.to_thread(exercise_protocol, harness.traffic_port, released, usage)
            finally:
                await harness.close()
            print(f"PASS: managed inference {protocol} cancellation, allowance release, and terminal usage")
    with tempfile.TemporaryDirectory() as directory:
        harness = ParallelHarness(Path(directory) / "usage")
        try:
            await harness.start()
            await exercise_http1_first_response(harness)
        finally:
            await harness.close()


if __name__ == "__main__":
    os.environ["KFIK_BINARY"] = os.environ["KGATEWAY_BINARY"] = str(args.binary.resolve())
    asyncio.run(main())

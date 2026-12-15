#!/usr/bin/env python3
"""Compare managed inference replay boundaries and durable per-attempt usage."""

import argparse
import asyncio
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from threading import Thread
import time
from uuid import UUID

import httpx

from h2_metered_relay import send_request
from h2_route_policy import RecordingClient
from managed_power_e2e import read_usage

BACKUP = "77777777-7777-4777-8777-777777777777"
WEIGHTED_MODEL = "99999999-9999-4999-8999-999999999999"
USAGE = {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        scenario = body["messages"][0]["content"]
        self.server.calls.append((scenario, self.server.model, body["model"],
                                  self.headers["X-Request-Id"], self.headers["X-A3s-Attempt-Id"],
                                  body.get("prompt_cache_key")))
        primary = self.server.model == "vendor/primary"
        if primary and scenario.endswith("drop"):
            self.close_connection = True
            return
        status = 503 if primary and scenario.endswith("http-error") else 200
        data = json.dumps({"model": self.server.model, "usage": USAGE, "status": status}).encode()
        truncated = primary and scenario.endswith("truncated")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data) + (40 if truncated else 0)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def log_message(self, *_):
        pass


def payload(scenario, model="sdk-model"):
    return {"model": model, "messages": [{"role": "user", "content": scenario}],
            "prompt_cache_key": "fallback-test-cache-key"}


def http2_requests(port, token):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
        client = RecordingClient(sock, port)
        for stream, mode in zip((1, 3, 5), ("drop", "http-error", "truncated")):
            send_request(client, stream, "/v1/chat/completions", payload("h2-" + mode),
                         [(b"authorization", f"Bearer {token}".encode())])
            try:
                assert client.until(lambda: client.ended), (mode, bytes(client.data))
            except AssertionError as error:
                assert mode == "truncated" and error.args == ((3, stream, "00000002"),), error
            if mode != "truncated":
                reply = json.loads(client.data)
                assert reply["model"] == ("vendor/backup" if mode == "drop" else "vendor/primary"), reply


def scoped_key(credential, model):
    parts = (b"a3s.gateway.prompt-cache-key.v1", UUID(credential).bytes, UUID(model).bytes,
             b"chat-completions", b"fallback-test-cache-key")
    preimage = b"".join(len(part).to_bytes(8, "big") + part for part in parts)
    return "a3s-gw-pcache-v1:" + sha256(preimage).hexdigest()


async def run(binary, rust_repo):
    sys.path.insert(0, str(rust_repo / "tests/openai_sdk"))
    from harness import CREDENTIAL_ID, GATEWAY_ID, MODEL_ID, TARGET_ID, TEST_API_KEY, GatewayHarness

    calls = []
    origins = [ThreadingHTTPServer(("127.0.0.1", 0), Origin) for _ in range(2)]
    for origin, role in zip(origins, ("primary", "backup")):
        origin.calls, origin.model = calls, "vendor/" + role
    threads = [Thread(target=origin.serve_forever) for origin in origins]
    for thread in threads:
        thread.start()
    os.environ["KFIK_BINARY"] = os.environ["KGATEWAY_BINARY"] = str(binary.resolve())
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)

        class FallbackGateway(GatewayHarness):
            def _bootstrap_acl(self):
                return super()._bootstrap_acl().replace(
                    f'managed {{ gateway_id = "{GATEWAY_ID}" }}',
                    f'managed {{ gateway_id = "{GATEWAY_ID}" usage_spool {{ directory = "{directory}" }} }}',
                )

            def _snapshot_acl(self, expires_at):
                acl = super()._snapshot_acl(expires_at)
                host, port = self.backend.address
                acl = acl.replace(f"http://{host}:{port}", f"http://127.0.0.1:{origins[0].server_port}")
                acl = acl.replace('upstream_model = "internal-conformance-model"', 'upstream_model = "vendor/primary"')
                acl = acl.replace("inference {\n", f'''services "backup-service" {{
  load_balancer {{
    request_timeout = "2s"
    servers = [{{ url = "http://127.0.0.1:{origins[1].server_port}", weight = 1 }}]
  }}
}}
inference {{
''', 1)
                first_target = f'''      targets "{TARGET_ID}" {{
        service = "model-service"
        upstream_model = "vendor/primary"
        priority = 0
        weight = 1
      }}'''
                assert acl.count(first_target) == 1
                targets = first_target + f'''
      targets "{BACKUP}" {{
        service = "backup-service"
        upstream_model = "vendor/backup"
        priority = 1
        weight = 1
      }}'''
                acl = acl.replace(first_target, targets, 1)
                acl = acl.replace("inference {\n", f'''services "weighted-primary" {{
  load_balancer {{
    request_timeout = "2s"
    servers = [{{ url = "http://127.0.0.1:{origins[0].server_port}", weight = 1 }}]
  }}
}}
inference {{
''', 1)
                weighted_targets = (
                    targets.replace('service = "model-service"', 'service = "weighted-primary"', 1)
                    .replace("weight = 1", "weight = 2", 1).replace("priority = 1", "priority = 0")
                )
                grants = f'    grants "{CREDENTIAL_ID}"'
                acl = acl.replace(grants, f'''    models "weighted-model" {{
      model_id = "{WEIGHTED_MODEL}"
{weighted_targets}
    }}

{grants}''', 1)
                return acl.replace('models = ["sdk-model"]', 'models = ["sdk-model", "weighted-model"]', 1)

        gateway = FallbackGateway()
        try:
            await gateway.start()
            async with httpx.AsyncClient(timeout=4, headers={"Authorization": f"Bearer {TEST_API_KEY}"}) as client:
                for mode in ("drop", "http-error", "truncated"):
                    try:
                        response = await client.post(gateway.base_url + "/chat/completions", json=payload("h1-" + mode))
                    except httpx.RemoteProtocolError:
                        assert mode == "truncated"
                        continue
                    if mode == "drop":
                        assert (response.status_code, response.json()["model"]) == (200, "vendor/backup"), response.text
                    elif mode == "http-error":
                        assert response.status_code == 503 and response.json()["model"] == "vendor/primary", response.text
                for scenario in ("weighted-first", "weighted-second-drop", "weighted-third"):
                    response = await client.post(gateway.base_url + "/chat/completions", json=payload(scenario, "weighted-model"))
                    assert response.status_code == (503 if scenario.endswith("drop") else 200), response.text
                weighted = [(call[0], call[1]) for call in calls if call[0].startswith("weighted-")]
                assert weighted == [
                    ("weighted-first", "vendor/primary"), ("weighted-second-drop", "vendor/primary"),
                    ("weighted-third", "vendor/backup"),
                ], weighted
            await asyncio.to_thread(http2_requests, gateway.traffic_port, TEST_API_KEY)
            expected_cache = scoped_key(CREDENTIAL_ID, MODEL_ID)
            for protocol in ("h1", "h2"):
                for mode in ("drop", "http-error", "truncated"):
                    attempts = [call for call in calls if call[0] == f"{protocol}-{mode}"]
                    expected = ["vendor/primary", "vendor/backup"] if mode == "drop" else ["vendor/primary"]
                    assert [call[1] for call in attempts] == expected, attempts
                    assert all(call[1] == call[2] and call[5] == expected_cache for call in attempts), attempts
                    assert len({UUID(call[3]) for call in attempts}) == 1, attempts
                    assert len({UUID(call[4]) for call in attempts}) == len(expected), attempts
                    if mode == "drop":
                        deadline = time.monotonic() + 4
                        while True:
                            events = [e for e in read_usage(directory) if e["request"]["request_id"] == attempts[0][3]]
                            if len(events) >= 6 or time.monotonic() >= deadline:
                                break
                            await asyncio.sleep(0.06)
                        assert [e["kind"] for e in events] == [
                            "request_started", "attempt_started", "attempt_terminal",
                            "attempt_started", "attempt_terminal", "request_terminal"
                        ], events
                        assert [e.get("outcome") for e in events[2:]] == ["fallback", None, "succeeded", "succeeded"], events
                        assert [e["attempt"]["target_id"] for e in events[1:5]] == [TARGET_ID, TARGET_ID, BACKUP, BACKUP], events
                        assert [e["attempt"]["attempt_id"] for e in events[1:5]] == [
                            attempts[0][4], attempts[0][4], attempts[1][4], attempts[1][4],
                        ], events
                        assert events[-1]["total_tokens"] == 4, events
        finally:
            await gateway.close()
            for origin in origins:
                origin.shutdown()
                origin.server_close()
            for thread in threads:
                thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rust-repo", type=Path, required=True)
    args = parser.parse_args()
    asyncio.run(run(args.binary, args.rust_repo))
    print("PASS: managed fallback before response, no replay after response, and durable attempt usage on HTTP/1.1 and HTTP/2")

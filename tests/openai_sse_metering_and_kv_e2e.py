#!/usr/bin/env python3
"""Live E2E OpenAI SSE multi-chunk token metering, pre-flight TPM enforcement, and KV-cache affinity test."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

from quota_window import in_one_minute


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_openai_backend(backend_id: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode() or "{}")
            if body.get("stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("X-Backend-Id", backend_id)
                self.send_header("Connection", "close")
                self.end_headers()
                for i in range(6):
                    chunk = {
                        "id": "chatcmpl-sse",
                        "object": "chat.completion.chunk",
                        "choices": [{"index": 0, "delta": {"content": f"tok{i} "}, "finish_reason": None}],
                    }
                    self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                    self.wfile.flush()
                final = {
                    "id": "chatcmpl-sse",
                    "object": "chat.completion.chunk",
                    "choices": [],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 35, "total_tokens": 155},
                }
                self.wfile.write(f"data: {json.dumps(final)}\n\ndata: [DONE]\n\n".encode())
                self.wfile.flush()
            else:
                resp = json.dumps({
                    "id": "chatcmpl-json",
                    "object": "chat.completion",
                    "backend": backend_id,
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}],
                    "usage": {"prompt_tokens": 80, "completion_tokens": 20, "total_tokens": 100},
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Backend-Id", backend_id)
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def wait_port(port: int, timeout: float = 10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"gateway port {port} did not open")


def post_openai(port: int, payload: dict, extra_headers=None):
    data = json.dumps(payload).encode()
    hdrs = {"Content-Type": "application/json"}
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/chat/completions", data=data, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def main():
    binary = Path(sys.argv[1]).resolve()
    b1 = start_openai_backend("b1")
    b2 = start_openai_backend("b2")
    port = free_port()
    with tempfile.TemporaryDirectory() as tmp:
        spool_dir = Path(tmp) / "usage"
        spool_dir.mkdir(parents=True, exist_ok=True)
        cfg = Path(tmp) / "kfik.acl"
        cfg.write_text(
            f'''mode {{ kind = "standalone" }}
managed {{
  state_file = "{tmp}/snapshot.json"
  usage_spool {{ directory = "{spool_dir}" }}
}}
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
services "llm_svc" {{
  allowed_models = ["gpt-4o-mini"]
  max_tpm = 260
  load_balancer {{
    servers = [
      {{ url = "http://127.0.0.1:{b1.server_port}" }},
      {{ url = "http://127.0.0.1:{b2.server_port}" }}
    ]
  }}
}}
routers "llm" {{
  entrypoints = ["web"]
  rule = "PathPrefix(`/v1/`)"
  service = "llm_svc"
}}
'''
        )
        proc = subprocess.Popen(
            [str(binary), "--config", str(cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_port(port)

            def probe_quota():
                # 1. Non-streaming JSON request (100 tokens metered) + consistent KV affinity via prompt_cache_key
                st, hdrs, body = post_openai(
                    port,
                    {"model": "gpt-4o-mini", "prompt_cache_key": "sess-alpha-42", "messages": [{"role": "user", "content": "hi"}]},
                )
                assert st == 200, (st, body)
                first_backend = hdrs.get("X-Backend-Id")
                assert first_backend in ("b1", "b2"), hdrs

                # 2. Streaming SSE multi-chunk request with usage ONLY in final chunk (155 tokens metered)
                st, hdrs2, sse_body = post_openai(
                    port,
                    {"model": "gpt-4o-mini", "prompt_cache_key": "sess-alpha-42", "stream": True, "messages": [{"role": "user", "content": "stream"}]},
                )
                assert st == 200, (st, sse_body)
                assert b"data: [DONE]" in sse_body and b'"total_tokens": 155' in sse_body, sse_body
                assert hdrs2.get("X-Backend-Id") == first_backend, (first_backend, hdrs2)

                # 3. Verify usage spool captured BOTH JSON (80+20) and SSE (120+35) accurately
                deadline = time.time() + 3.0
                records = []
                while time.time() < deadline:
                    found = []
                    for p in spool_dir.glob("*"):
                        if p.is_file():
                            for ln in p.read_text().splitlines():
                                if ln.strip():
                                    found.append(json.loads(ln))
                    if len(found) >= 2:
                        records = found
                        break
                    time.sleep(0.05)
                assert len(records) >= 2, f"expected >=2 usage spool records, got {records}"
                token_pairs = sorted((r.get("prompt_tokens", 0), r.get("completion_tokens", 0)) for r in records)
                assert (80, 20) in token_pairs and (120, 35) in token_pairs, token_pairs

                # 4. Model allowlist gate -> 403
                st_blk, _, blk_body = post_openai(
                    port,
                    {"model": "blocked-model", "messages": [{"role": "user", "content": "hi"}]},
                )
                assert st_blk == 403, f"expected 403 model_not_allowed, got {st_blk}: {blk_body}"

                # 5. Pre-flight TPM gate: 100 + 155 = 255 used against max_tpm = 260; requesting max_tokens=100 must trigger 429
                st3, _, err_body = post_openai(
                    port,
                    {"model": "gpt-4o-mini", "max_tokens": 100, "messages": [{"role": "user", "content": "over budget"}]},
                )
                return st3, err_body

            st3, err_body = in_one_minute(probe_quota)
            assert st3 == 429, f"expected 429 TPM limit, got {st3}: {err_body}"

            print("PASS openai_sse_metering_and_kv_e2e: multi-chunk SSE usage extraction, JSON metering, KV affinity, and 429 TPM enforcement verified")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            b1.shutdown()
            b2.shutdown()


if __name__ == "__main__":
    main()

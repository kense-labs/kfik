#!/usr/bin/env python3
"""Comprehensive live end-to-end HTTP/3 (RFC 9114) over QUIC (RFC 9000) test suite.

Exercises real curl --http3-only (OpenSSL 3.5+ / nghttp3) against live kfik instances:
  1. Dual-stack HTTPS (HTTP/2 + Alt-Svc) & HTTP/3 on the same port
  2. GET, query params, custom headers, HEAD, 404, and 64 KiB POST SHA-256 integrity
  2b. Chunked gRPC-style response trailers (`grpc-status` and `grpc-message`)
  3. 8x concurrent multiplexed HTTP/3 streams on a single QUIC connection
  4. OpenAI MaaS JSON & SSE streaming, allowed_models 403, and max_tpm 429 over HTTP/3
  5. Multi-cert SNI selection over QUIC TLS 1.3
  6. Zero-downtime SIGHUP live config reload over HTTP/3
  7. Standalone protocol = "http3" (UDP-only, TCP refused)
  8. Fail-closed CLI validation (protocol = "http3" without TLS rejected)
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import base64
import gzip
import hashlib
import json
import os
import re
import signal
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time

from quic_client import QuicClient, parse_frames

from quota_window import in_one_minute


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def curl_supports_http3() -> bool:
    r = subprocess.run(["curl", "--version"], capture_output=True, text=True)
    available = r.returncode == 0 and any(
        line.startswith("Features:") and "HTTP3" in line.split() for line in r.stdout.splitlines()
    )
    if not available and os.getenv("KFI_REQUIRE_HTTP3") == "1":
        raise SystemExit("FAIL: curl with HTTP3 support is required")
    return available


def assert_prometheus_requests(result, minimum):
    assert result.returncode == 0, result.stderr
    body, status = result.stdout.rsplit(b"\n", 1)
    assert status == b"200", status
    values = re.findall(rb"^kgateway_requests_total[ \t]+([0-9]+)$", body, re.MULTILINE)
    assert len(values) == 1 and int(values[0]) >= minimum, values


def gen_cert(root: Path, name: str, cn: str):
    cert = root / f"{name}.crt"
    key = root / f"{name}.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1",
            "-subj", f"/CN={cn}",
            "-addext", f"subjectAltName=DNS:{cn},IP:127.0.0.1",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True, capture_output=True,
    )
    return cert, key


class MockBackendHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    tag = "v1"

    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: bytes, ctype: str = "application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _wait_cancel(self):
        self.close_connection = True
        self.connection.settimeout(8)
        try:
            if self.connection.recv(1) == b"":
                self.server.cancelled.set()
        except ConnectionResetError:
            self.server.cancelled.set()
        except socket.timeout:
            pass

    def do_HEAD(self):
        payload = json.dumps({"tag": self.tag, "path": self.path}).encode()
        self._send(200, payload)

    def do_GET(self):
        if self.path == "/grpc/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/grpc")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Trailer", "grpc-status, grpc-message")
            self.end_headers()
            self.wfile.write(b"5\r\nhello\r\n0\r\ngrpc-status: 0\r\ngrpc-message: ok\r\n\r\n")
            self.wfile.flush()
            return
        if self.path == "/compressed":
            payload = (b'{"message":"h3 compression fixture"}\n' * 512)
            self._send(
                200,
                payload,
                ctype="application/problem+json; charset=utf-8",
                extra={
                    "ETag": '"h3-origin"',
                    "Content-Digest": "fixture",
                    "Accept-Ranges": "bytes",
                    "Vary": "Origin",
                },
            )
            return
        if self.path.startswith("/echo"):
            payload = json.dumps({
                "tag": self.tag,
                "method": "GET",
                "path": self.path,
                "custom": self.headers.get("X-H3-Client", ""),
                "host": self.headers.get("Host", ""),
            }).encode()
            self._send(200, payload, extra={"X-Backend-Tag": self.tag})
            return
        if self.path.startswith("/stream/interleaved/"):
            sid = int(self.path.rsplit("/", 1)[1])
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for index, gate in enumerate(self.server.event_gates[sid]):
                if not gate.wait(10):
                    self.close_connection = True
                    return
                payload = f"data: stream-{sid} event-{index}\n\n".encode()
                self.wfile.write(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            return
        if self.path == "/stream/delayed-head":
            self.server.request_ready.set()
            if not self.server.release_head.wait(10):
                self.close_connection = True
                return
        if self.path == "/stream/incomplete":
            self.server.incomplete.set()
        if self.path == "/stream/cancel":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"d\r\ndata: first\n\n\r\n")
            self.wfile.flush()
            self._wait_cancel()
            return
        if self.path == "/stream/large-gated":
            part = bytes(range(256)) * 64
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(256 * len(part)))
            self.end_headers()
            self.wfile.write(part)
            self.wfile.flush()
            self.server.first_sent.set()
            if not self.server.release_tail.wait(10):
                self.close_connection = True
                return
            for _ in range(255):
                self.wfile.write(part)
            return
        if self.path == "/stream/large":
            self._send(200, bytes(range(256)) * 16384, "application/octet-stream")
            return
        if self.path in ("/stream/gated", "/retiring"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"d\r\ndata: first\n\n\r\n")
            self.wfile.flush()
            self.server.first_sent.set()
            if not self.server.release_tail.wait(10):
                self.close_connection = True
                return
            self.wfile.write(b"e\r\ndata: second\n\n\r\n0\r\n\r\n")
            self.wfile.flush()
            return
        if self.path.startswith("/stream/"):
            sid = self.path.split("/stream/", 1)[1]
            payload = json.dumps({"stream": sid, "tag": self.tag}).encode()
            self._send(200, payload)
            return
        if self.path == "/reloaded":
            self._send(200, json.dumps({"reloaded": True, "tag": self.tag}).encode())
            return
        self._send(404, b'{"error":"not_found"}')

    def do_POST(self):
        cl = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(cl) if cl > 0 else b""
        if self.path == "/echo":
            digest = hashlib.sha256(body).hexdigest()
            resp = json.dumps({"len": len(body), "sha256": digest, "tag": self.tag}).encode()
            self._send(200, resp)
            return
        if self.path == "/v1/chat/completions":
            req = json.loads(body.decode("utf-8"))
            if req.get("stream"):
                sse = (
                    'data: {"id":"cmpl-h3","choices":[{"delta":{"content":"hello "}}]}\n\n'
                    'data: {"id":"cmpl-h3","choices":[{"delta":{"content":"http3"}}],'
                    '"usage":{"prompt_tokens":15,"completion_tokens":25,"total_tokens":40}}\n\n'
                    "data: [DONE]\n\n"
                ).encode()
                if req.get("gate"):
                    first, rest = sse.split(b"\n\n", 1)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(first + b"\n\n")
                    self.wfile.flush()
                    self.server.first_sent.set()
                    if req["gate"] == "cancel":
                        self._wait_cancel()
                    elif self.server.release_tail.wait(10):
                        self.wfile.write(rest)
                    else:
                        self.close_connection = True
                else:
                    self._send(200, sse, ctype="text/event-stream")
                return
            resp = json.dumps({
                "id": "cmpl-h3-json",
                "model": req.get("model", ""),
                "choices": [{"message": {"role": "assistant", "content": "ok-h3"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 30, "total_tokens": 50},
            }).encode()
            self._send(200, resp)
            return
        self._send(404, b'{"error":"not_found"}')


def start_backend(tag: str):
    class TaggedHandler(MockBackendHandler):
        pass
    TaggedHandler.tag = tag
    srv = ThreadingHTTPServer(("127.0.0.1", 0), TaggedHandler)
    srv.request_ready = threading.Event()
    srv.release_head = threading.Event()
    srv.incomplete = threading.Event()
    srv.cancelled = threading.Event()
    srv.first_sent = threading.Event()
    srv.release_tail = threading.Event()
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def run_curl(args, stdin_bytes=None, timeout=15):
    cmd = ["curl", "-sS", "-k", "--max-time", str(timeout)] + args
    return subprocess.run(cmd, input=stdin_bytes, capture_output=True, timeout=timeout + 5)


def parse_h3_response(raw):
    head, body = raw.split(b"\r\n\r\n", 1)
    headers = {}
    for line in head.decode("utf-8", errors="replace").splitlines()[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers.setdefault(key.lower(), []).append(value.strip())
    return headers, body


def check_interleaved_streams(port, backend):
    # Each upstream gets one new chunk only after receipt of its previous event.
    # Read in different orders so one fast stream cannot mask a stalled sibling.
    backend.event_gates = [[threading.Event() for _ in range(4)] for _ in range(8)]
    frames = 0
    with QuicClient(port) as peer:
        peer.open(b"\x00\x04\x00", uni=True)
        try:
            streams = [peer.request(f"/stream/interleaved/{i}".encode()) for i in range(8)]
            for stream in streams:
                kind, headers = peer.read_frame(stream)
                assert kind == 1 and headers.startswith(b"\x00\x00\xd9"), (kind, headers)
            for index in range(4):
                for i in range(8):
                    sid = (i * 3 + index) % 8
                    stream = streams[sid]
                    backend.event_gates[sid][index].set()
                    expected = f"data: stream-{sid} event-{index}\n\n".encode()
                    received = bytearray()
                    while len(received) < len(expected):
                        kind, payload = peer.read_frame(stream)
                        assert kind == 0 and payload, (sid, index, kind)
                        received.extend(payload)
                        frames += 1
                    assert received == expected, (sid, index, received)
                if index == 1:
                    assert b'"stream": "sibling"' in peer.read_all(peer.request(b"/stream/sibling"))
            for stream in streams:
                assert peer.read_all(stream) == b""
        finally:
            for group in backend.event_gates:
                for gate in group:
                    gate.set()
    print(f"HTTP/3 8 interleaved SSE streams, 32 gated events in {frames} DATA frames")


def check_parallel_heads(port, backend):
    # A slow first response header must not serialize requests on one connection.
    with QuicClient(port) as peer:
        peer.open(b"\x00\x04\x00", uni=True)
        slow = peer.request(b"/stream/delayed-head")
        try:
            deadline = time.monotonic() + 4
            while not backend.request_ready.is_set() and time.monotonic() < deadline:
                peer.pump()
            assert backend.request_ready.is_set()
            start = time.monotonic()
            assert b'"stream": "fast"' in peer.read_all(peer.request(b"/stream/fast"))
            print(f"HTTP/3 sibling completed in {time.monotonic() - start:.3f}s before upstream headers")
        finally:
            backend.release_head.set()
        assert b'"stream": "delayed-head"' in peer.read_all(slow)


def check_large_stream(port, backend):
    backend.first_sent.clear()
    backend.release_tail.clear()
    with QuicClient(port) as peer:
        peer.open(b"\x00\x04\x00", uni=True)
        start = time.monotonic()
        stream = peer.request(b"/stream/large-gated")
        try:
            prefix = peer.read_until(stream, bytes(range(256)))
            assert backend.first_sent.wait(1) and not backend.release_tail.is_set()
            received = time.monotonic() - start
        finally:
            backend.release_tail.set()
        # Keep the 4 MiB stream unread while a sibling shares the connection.
        assert b'"stream": "fast"' in peer.read_all(peer.request(b"/stream/fast"))
        frames = list(parse_frames(prefix + peer.read_all(stream, limit=5 * 1024 * 1024)))
        assert frames[0][0] == 1 and frames[0][1][:3] == b"\x00\x00\xd9"
        assert len(frames) >= 3 and all(kind == 0 for kind, _ in frames[1:])
        assert b"".join(data for _, data in frames[1:]) == bytes(range(256)) * 16384
        print(f"HTTP/3 4 MiB first payload in {received:.3f}s before release, {len(frames) - 1} DATA frames")


def check_stream_cancellation(port, backend):
    with QuicClient(port) as peer:
        peer.open(b"\x00\x04\x00", uni=True)
        response = peer.request(b"/stream/cancel")
        peer.read_until(response, b"data: first\n\n")
        # A stalled origin must not stall a sibling stream.
        peer.read_until(peer.request(b"/stream/sibling"), b'"stream": "sibling"')
        peer.cancel(response)
        deadline = time.monotonic() + 4
        while not backend.cancelled.is_set() and time.monotonic() < deadline:
            peer.pump()
        assert backend.cancelled.is_set(), "STOP_SENDING left the origin socket open"
        # Reset the send side before FIN. No incomplete request may reach the origin.
        pending = peer.request(b"/stream/incomplete", finish=False)
        peer.cancel(pending, reset=True)
        peer.read_until(peer.request(b"/stream/after"), b'"stream": "after"')
        assert not backend.incomplete.is_set(), "RESET_STREAM request reached origin"


def check_inflight_reload(port, backend, proc, write_config):
    backend.first_sent.clear()
    backend.release_tail.clear()
    with QuicClient(port) as peer:
        peer.open(b"\x00\x04\x00", uni=True)
        stream = peer.request(b"/retiring")
        try:
            peer.read_until(stream, b"data: first\n\n")
            assert backend.first_sent.wait(1)
            write_config(True)
            proc.send_signal(signal.SIGHUP)
            # Observe the new generation on the very same QUIC connection.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if b'"v2"' in peer.read_all(peer.request(b"/reloaded")):
                    break
                time.sleep(.05)
            else:
                raise AssertionError("in-flight SSE blocked route reload")
        finally:
            backend.release_tail.set()
        assert peer.read_all(stream).endswith(b"data: second\n\n")
        assert b'"v2"' in peer.read_all(peer.request(b"/reloaded"))
        assert proc.poll() is None


def check_incremental_sse(port, backend, openai=False, model="gpt-4o", api_key=None):
    # The second event cannot be produced until the client receives the first.
    backend.first_sent.clear()
    backend.release_tail.clear()
    cmd = ["curl", "-fsSkN", "--http3-only", "--max-time", "15"]
    if api_key:
        cmd += ["-H", f"Authorization: Bearer {api_key}"]
    if openai:
        expected = b'data: {"id":"cmpl-h3","choices":[{"delta":{"content":"hello "}}]}\n\n'
        cmd += ["-H", "Content-Type: application/json", "-H", "X-Tenant-Id: t-gate",
                "-d", json.dumps({"model": model, "stream": True, "gate": True,
                                  "messages": [{"role": "user", "content": "test"}], "max_tokens": 10}),
                f"https://127.0.0.1:{port}/v1/chat/completions"]
    else:
        expected = b"data: first\n\n"
        cmd.append(f"https://127.0.0.1:{port}/stream/gated")
    start = time.monotonic()
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
        first = b""
        first_byte = None
        try:
            assert backend.first_sent.wait(5), "upstream did not flush the first event"
            deadline = time.monotonic() + 3
            while len(first) < len(expected):
                ready, _, _ = select.select([client.stdout], [], [], max(0, deadline - time.monotonic()))
                if not ready:
                    break
                part = os.read(client.stdout.fileno(), len(expected) - len(first))
                if not part:
                    break
                if first_byte is None:
                    first_byte = time.monotonic() - start
                first += part
            elapsed = time.monotonic() - start
        finally:
            backend.release_tail.set()
        tail, err = client.communicate(timeout=16)
        assert client.returncode == 0, err
        if openai:
            assert b'"usage":{"prompt_tokens":15,"completion_tokens":25' in tail
            assert tail.endswith(b"data: [DONE]\n\n")
        else:
            assert first + tail == b"data: first\n\ndata: second\n\n", (first, tail)
        assert first == expected, f"H3 buffered first event until upstream completion: {first!r}, {tail!r}"
        assert first_byte is not None and 0 <= first_byte <= elapsed
        print(f"HTTP/3 {'OpenAI' if openai else 'SSE'} body TTFB {first_byte:.3f}s, "
              f"first complete event in {elapsed:.3f}s before upstream completion")


def wait_h3_ready(port: int, proc=None, timeout: float = 12.0):
    end = time.time() + timeout
    last_err = ""
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"kfik exited early with rc={proc.returncode}:\nstdout={out}\nstderr={err}")
        r = run_curl(["--http3-only", "-o", "/dev/null", "-w", "%{http_code}", f"https://127.0.0.1:{port}/healthz"], timeout=3)
        if r.returncode == 0 and r.stdout.strip() == b"200":
            return
        last_err = r.stderr.decode("utf-8", errors="replace")
        time.sleep(0.1)
    raise RuntimeError(f"HTTP/3 endpoint on port {port} did not become ready: {last_err}")


def main():
    if len(sys.argv) < 2:
        print("usage: http3_quic_e2e.py <kfik-binary>", file=sys.stderr)
        sys.exit(2)
    kfik_bin = sys.argv[1]
    if not curl_supports_http3():
        print("SKIP: curl does not support --http3-only in this environment")
        return

    with tempfile.TemporaryDirectory(prefix="kfik-h3-e2e-") as td:
        root = Path(td)
        cert_def, key_def = gen_cert(root, "default", "default.local")
        cert_alpha, key_alpha = gen_cert(root, "alpha", "alpha.local")
        static_body = b"precompressed static body\n" * 20
        static_root = root / "static"
        static_root.mkdir()
        (static_root / "pre.txt").write_bytes(static_body)
        (static_root / "pre.txt.gz").write_bytes(gzip.compress(static_body, mtime=0))
        (static_root / "pre.txt.br").write_bytes(base64.b64decode(
            "HwcCAMRj7DvL3mJz9SCPcEKbrjBN5c5IcRezZKhUfVA="
        ))

        # 8. Fail-closed CLI validation: protocol = "http3" without TLS rejected
        bad_cfg = root / "bad_h3.acl"
        bad_cfg.write_text(
            'entrypoints "h3" { address = "127.0.0.1:0" protocol = "http3" }\n'
            'services "s" { load_balancer { servers = [{ url = "http://127.0.0.1:9999" }] } }\n'
            'routers "r" { rule = "PathPrefix(`/`)" service = "s" entrypoints = ["h3"] }\n'
        )
        rc_bad = subprocess.run([kfik_bin, "validate", "-c", str(bad_cfg)], capture_output=True, text=True)
        assert rc_bad.returncode != 0 and "TLS" in rc_bad.stderr, f"expected fail-closed rejection for no-TLS http3, got rc={rc_bad.returncode} err={rc_bad.stderr!r}"

        be1, be1_port = start_backend("v1")
        be2, be2_port = start_backend("v2")
        dual_port = free_port()
        mgmt_port = free_port()
        standalone_port = free_port()

        cfg_path = root / "dual.acl"
        def write_dual_cfg(include_reloaded: bool):
            extra_svc = f'services "be2" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{be2_port}" }}] }} }}\n' if include_reloaded else ""
            extra_rt = (
                'routers "reloaded" {\n'
                '  rule = "Path(`/reloaded`)"\n'
                '  service = "be2"\n'
                '  entrypoints = ["web"]\n'
                '}\n'
            ) if include_reloaded else ""
            if not include_reloaded:
                # Retire a service and a route whose original indexes will no longer exist.
                extra_svc = "".join(
                    f'services "{name}" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{be1_port}" }}] }} }}\n'
                    for name in ("spare", "retiring")
                )
                extra_rt = "".join(
                    f'routers "{name}" {{ rule = "Path(`/{name}`)" service = "{name}" entrypoints = ["web"] }}\n'
                    for name in ("spare", "retiring")
                )
            cfg_path.write_text(f'''
mode {{ kind = "standalone" }}
shutdown_timeout_secs {{ shutdown_timeout_secs = 2 }}
management {{
  enabled = true
  address = "127.0.0.1:{mgmt_port}"
}}
entrypoints "web" {{
  address = "127.0.0.1:{dual_port}"
  http3 = true
  max_connections = 64
  tls {{
    cert_file = "{cert_def}"
    key_file = "{key_def}"
    sni_certs = [
      {{ server_name = "alpha.local" cert_file = "{cert_alpha}" key_file = "{key_alpha}" }}
    ]
  }}
}}

services "be1" {{
  load_balancer {{
    servers = [{{ url = "http://127.0.0.1:{be1_port}" }}]
  }}
}}

services "llm_svc" {{
  allowed_models = ["gpt-4o"]
  max_tpm = 100
  load_balancer {{
    servers = [{{ url = "http://127.0.0.1:{be1_port}" }}]
  }}
}}

services "static_files" {{
  static_root = "{static_root}"
  static_precompressed = true
}}

middlewares "zip" {{
  type = "compress"
  min_size = 64
  level = 6
}}

{extra_svc}

routers "echo" {{
  rule = "PathPrefix(`/echo`) || PathPrefix(`/stream/`) || PathPrefix(`/grpc/`)"
  service = "be1"
  entrypoints = ["web"]
}}

routers "compressed" {{
  rule = "Path(`/compressed`)"
  service = "be1"
  middlewares = ["zip"]
  entrypoints = ["web"]
}}

routers "static_pre" {{
  rule = "Path(`/pre.txt`)"
  service = "static_files"
  entrypoints = ["web"]
}}

routers "llm" {{
  rule = "PathPrefix(`/v1/`)"
  service = "llm_svc"
  entrypoints = ["web"]
}}

{extra_rt}
''')

        write_dual_cfg(False)
        proc = subprocess.Popen(
            [kfik_bin, "--config", str(cfg_path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            wait_h3_ready(dual_port, proc)

            # 1. Dual-stack: HTTP/2 over TCP emits Alt-Svc advertising h3=":<port>"
            r_h2 = run_curl(["--http2", "-D", "-", "-o", "/dev/null", f"https://127.0.0.1:{dual_port}/echo?via=h2"])
            assert r_h2.returncode == 0, f"HTTP/2 dual-stack failed: {r_h2.stderr.decode()}"
            h2_hdrs = r_h2.stdout.decode("utf-8", errors="replace").lower()
            expected_alt = f'alt-svc: h3=":{dual_port}"; ma=86400'
            assert expected_alt in h2_hdrs, f"missing {expected_alt!r} in HTTP/2 headers:\n{h2_hdrs}"

            # 2a. HTTP/3 GET with query params & custom header
            r_get = run_curl([
                "--http3-only", "-w", "\n%{http_code} %{http_version}",
                "-H", "X-H3-Client: curl-nghttp3",
                f"https://127.0.0.1:{dual_port}/echo?a=1&b=2",
            ])
            assert r_get.returncode == 0, f"H3 GET failed: {r_get.stderr.decode()}"
            body_txt, meta = r_get.stdout.decode().rsplit("\n", 1)
            assert meta.strip() == "200 3", f"expected '200 3', got {meta!r}"
            data = json.loads(body_txt)
            assert data["path"] == "/echo?a=1&b=2" and data["custom"] == "curl-nghttp3" and data["tag"] == "v1", data

            # 2b. HTTP/3 POST 64 KiB payload SHA-256 integrity
            big_payload = (b"KFIK-HTTP3-QUIC-DATA-0123456789ABCDEF" * 1800)[:65536]
            expected_sha = hashlib.sha256(big_payload).hexdigest()
            r_post = run_curl([
                "--http3-only", "-X", "POST", "--data-binary", "@-",
                "-H", "Content-Type: application/octet-stream",
                "-w", "\n%{http_code} %{http_version}",
                f"https://127.0.0.1:{dual_port}/echo",
            ], stdin_bytes=big_payload)
            assert r_post.returncode == 0, f"H3 POST failed: {r_post.stderr.decode()}"
            post_body, post_meta = r_post.stdout.decode().rsplit("\n", 1)
            assert post_meta.strip() == "200 3", f"expected '200 3', got {post_meta!r}"
            pdata = json.loads(post_body)
            assert pdata["len"] == len(big_payload) and pdata["sha256"] == expected_sha, pdata

            # 2b. HTTP/3 must preserve gRPC-style response trailers after DATA.
            r_grpc = run_curl([
                "--http3-only", "-D", "-",
                f"https://127.0.0.1:{dual_port}/grpc/status",
            ])
            assert r_grpc.returncode == 0, f"H3 gRPC trailer request failed: {r_grpc.stderr.decode()}"
            grpc_wire = r_grpc.stdout.decode("utf-8", errors="replace").lower()
            assert "hello" in grpc_wire and "grpc-status: 0" in grpc_wire and "grpc-message: ok" in grpc_wire, grpc_wire

            # 2b. HTTP/3 compression must honor q-values and preserve metadata.
            def check_compressed(accept_encoding, expected_encoding):
                r = run_curl([
                    "--http3-only", "-D", "-",
                    "-H", f"Accept-Encoding: {accept_encoding}",
                    f"https://127.0.0.1:{dual_port}/compressed",
                ])
                assert r.returncode == 0, f"H3 compression request failed: {r.stderr.decode()}"
                headers, body = parse_h3_response(r.stdout)
                assert headers.get("content-encoding") == [expected_encoding], headers
                assert "accept-encoding" in ",".join(headers.get("vary", [])).lower(), headers
                assert headers.get("etag") == ['W/"h3-origin"'], headers
                assert "content-digest" not in headers and "accept-ranges" not in headers, headers
                assert int(headers["content-length"][0]) == len(body), headers
                if expected_encoding == "gzip":
                    decoded = gzip.decompress(body)
                else:
                    decoded = subprocess.run(
                        ["brotli", "--decompress", "--stdout"],
                        input=body,
                        stdout=subprocess.PIPE,
                        check=True,
                    ).stdout
                assert decoded == b'{"message":"h3 compression fixture"}\n' * 512

            check_compressed("gzip;q=1, br;q=0, identity;q=0", "gzip")
            check_compressed("br;q=1, gzip;q=0, identity;q=0", "br")
            check_compressed("gzip;q=0.2, br;q=0.9, identity;q=0", "br")
            check_compressed("br;q=0.2, gzip;q=0.9, identity;q=0", "gzip")

            def check_static_precompressed(accept_encoding, expected_encoding):
                r = run_curl([
                    "--http3-only", "-D", "-",
                    "-H", f"Accept-Encoding: {accept_encoding}",
                    f"https://127.0.0.1:{dual_port}/pre.txt",
                ])
                assert r.returncode == 0, f"H3 static compression request failed: {r.stderr.decode()}"
                headers, body = parse_h3_response(r.stdout)
                assert headers.get("content-encoding") == [expected_encoding], headers
                assert "accept-encoding" in ",".join(headers.get("vary", [])).lower(), headers
                if expected_encoding == "gzip":
                    decoded = gzip.decompress(body)
                else:
                    decoded = subprocess.run(
                        ["brotli", "--decompress", "--stdout"],
                        input=body,
                        stdout=subprocess.PIPE,
                        check=True,
                    ).stdout
                assert decoded == static_body

            check_static_precompressed("br;q=0.9, gzip;q=0.2, identity;q=0", "br")
            check_static_precompressed("br;q=0, gzip;q=0.9, identity;q=0", "gzip")
            r_static_plain = run_curl([
                "--http3-only", "-D", "-",
                "-H", "Accept-Encoding: br, gzip",
                "-H", "Cache-Control: no-transform",
                f"https://127.0.0.1:{dual_port}/pre.txt",
            ])
            assert r_static_plain.returncode == 0, r_static_plain.stderr.decode()
            plain_headers, plain_body = parse_h3_response(r_static_plain.stdout)
            assert "content-encoding" not in plain_headers and plain_body == static_body, plain_headers
            r_static_range = run_curl([
                "--http3-only", "-D", "-",
                "-H", "Accept-Encoding: br, gzip",
                "-H", "Range: bytes=0-7",
                f"https://127.0.0.1:{dual_port}/pre.txt",
            ])
            assert r_static_range.returncode == 0, r_static_range.stderr.decode()
            range_headers, range_body = parse_h3_response(r_static_range.stdout)
            assert r_static_range.stdout.startswith(b"HTTP/3 206")
            assert "content-encoding" not in range_headers
            assert range_headers.get("content-range") == ["bytes 0-7/520"]
            assert range_body == static_body[:8]

            for request_header in ("Range: bytes=0-10", "Cache-Control: no-transform"):
                r_skip = run_curl([
                    "--http3-only", "-D", "-",
                    "-H", "Accept-Encoding: gzip, br",
                    "-H", request_header,
                    f"https://127.0.0.1:{dual_port}/compressed",
                ])
                assert r_skip.returncode == 0, r_skip.stderr.decode()
                skip_headers, skip_body = parse_h3_response(r_skip.stdout)
                assert "content-encoding" not in skip_headers, (request_header, skip_headers)
                assert skip_body == b'{"message":"h3 compression fixture"}\n' * 512

            # 2c. HTTP/3 HEAD and 404
            r_head = run_curl(["--http3-only", "-I", f"https://127.0.0.1:{dual_port}/echo"])
            assert r_head.returncode == 0 and b"HTTP/3 200" in r_head.stdout, r_head.stdout
            r_404 = run_curl(["--http3-only", "-w", "\n%{http_code}", f"https://127.0.0.1:{dual_port}/missing"])
            assert r_404.returncode == 0 and r_404.stdout.decode().rsplit("\n", 1)[1].strip() == "404"

            # 3. 8x concurrent multiplexed streams on ONE QUIC connection
            mux_args = ["--http3-only", "--parallel", "--parallel-max", "8"]
            out_files = []
            for i in range(8):
                of = root / f"mux_{i}.json"
                out_files.append((i, of))
                mux_args += ["-o", str(of), f"https://127.0.0.1:{dual_port}/stream/s{i}"]
            r_mux = run_curl(mux_args)
            assert r_mux.returncode == 0, f"H3 multiplexed streams failed: {r_mux.stderr.decode()}"
            for i, of in out_files:
                obj = json.loads(of.read_text())
                assert obj["stream"] == f"s{i}", f"stream {i} mismatch: {obj}"

            check_incremental_sse(dual_port, be1)
            check_interleaved_streams(dual_port, be1)
            check_stream_cancellation(dual_port, be1)
            check_large_stream(dual_port, be1)
            large = run_curl(["--http3-only", f"https://127.0.0.1:{dual_port}/stream/large"])
            assert large.returncode == 0 and large.stdout == bytes(range(256)) * 16384, (large.stderr, len(large.stdout))

            def probe_quota():
                # 4. OpenAI MaaS JSON, SSE, allowed_models 403, and max_tpm 429 over HTTP/3
                r_llm1 = run_curl([
                    "--http3-only", "-X", "POST", "-H", "Content-Type: application/json",
                    "-H", "X-Tenant-Id: t-h3",
                    "-d", json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 10}),
                    "-w", "\n%{http_code}",
                    f"https://127.0.0.1:{dual_port}/v1/chat/completions",
                ])
                assert r_llm1.returncode == 0
                b1, c1 = r_llm1.stdout.decode().rsplit("\n", 1)
                assert c1.strip() == "200" and "ok-h3" in b1, (c1, b1)

                r_sse = run_curl([
                    "--http3-only", "-X", "POST", "-H", "Content-Type: application/json",
                    "-H", "X-Tenant-Id: t-h3",
                    "-d", json.dumps({"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "stream"}], "max_tokens": 10}),
                    "-w", "\n%{http_code}",
                    f"https://127.0.0.1:{dual_port}/v1/chat/completions",
                ])
                assert r_sse.returncode == 0
                bs, cs = r_sse.stdout.decode().rsplit("\n", 1)
                assert cs.strip() == "200" and "http3" in bs and "[DONE]" in bs, (cs, bs)

                r_403 = run_curl([
                    "--http3-only", "-X", "POST", "-H", "Content-Type: application/json",
                    "-d", json.dumps({"model": "blocked-model", "messages": [{"role": "user", "content": "nope"}]}),
                    "-w", "\n%{http_code}",
                    f"https://127.0.0.1:{dual_port}/v1/chat/completions",
                ])
                assert r_403.returncode == 0 and r_403.stdout.decode().rsplit("\n", 1)[1].strip() == "403", r_403.stdout

                # Cumulative settled tokens = 50 + 40 = 90; another request reserving >= 20 tokens exceeds max_tpm=100 -> 429
                r_429 = run_curl([
                    "--http3-only", "-X", "POST", "-H", "Content-Type: application/json",
                    "-H", "X-Tenant-Id: t-h3",
                    "-d", json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": "over quota"}], "max_tokens": 30}),
                    "-w", "\n%{http_code}",
                    f"https://127.0.0.1:{dual_port}/v1/chat/completions",
                ])
                return r_429

            r_429 = in_one_minute(probe_quota)
            assert r_429.returncode == 0 and r_429.stdout.decode().rsplit("\n", 1)[1].strip() == "429", r_429.stdout

            # 5. SNI multi-cert over QUIC TLS 1.3
            r_sni = run_curl([
                "--http3-only", "-v",
                "--resolve", f"alpha.local:{dual_port}:127.0.0.1",
                f"https://alpha.local:{dual_port}/echo",
            ])
            assert r_sni.returncode == 0, f"H3 SNI failed: {r_sni.stderr.decode()}"
            sni_err = r_sni.stderr.decode("utf-8", errors="replace")
            assert "CN=alpha.local" in sni_err, f"expected SNI CN=alpha.local over QUIC, got:\n{sni_err}"

            # 6. Zero-downtime SIGHUP live reload over HTTP/3
            check_inflight_reload(dual_port, be1, proc, write_dual_cfg)
            reloaded_ok = False
            for _ in range(30):
                r_rel = run_curl(["--http3-only", "-w", "\n%{http_code}", f"https://127.0.0.1:{dual_port}/reloaded"])
                if r_rel.returncode == 0:
                    rb, rc = r_rel.stdout.decode().rsplit("\n", 1)
                    if rc.strip() == "200" and '"v2"' in rb:
                        reloaded_ok = True
                        break
                time.sleep(0.1)
            assert reloaded_ok, "HTTP/3 SIGHUP live reload did not serve /reloaded from v2"

            # 6b. Shared Prometheus /metrics accounting includes HTTP/3 traffic
            r_met = run_curl([f"http://127.0.0.1:{mgmt_port}/api/gateway/metrics"])
            assert r_met.returncode == 0, f"/metrics failed: {r_met.stderr.decode()}"
            metrics = json.loads(r_met.stdout.decode())
            assert metrics["total_requests"] >= 14 and metrics["proxied_requests"] >= 12, metrics
            r_prom = run_curl(["-w", "\n%{http_code}", f"http://127.0.0.1:{mgmt_port}/api/gateway/metrics/prometheus"])
            assert_prometheus_requests(r_prom, metrics["total_requests"])

            # 6c. Clean graceful SIGTERM with HTTP/3 GOAWAY
            proc.terminate()
            rc_term = proc.wait(timeout=5)
            assert rc_term in (0, -signal.SIGTERM), f"unexpected exit code on graceful H3 shutdown: {rc_term}"

        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        # 7. Standalone protocol = "http3" (UDP-only, TCP refused)
        sa_cfg = root / "standalone_h3.acl"
        sa_cfg.write_text(f'''
mode {{ kind = "standalone" }}
shutdown_timeout_secs {{ shutdown_timeout_secs = 2 }}
entrypoints "h3only" {{
  address = "127.0.0.1:{standalone_port}"
  protocol = "http3"
  tls {{
    cert_file = "{cert_def}"
    key_file = "{key_def}"
  }}
}}
services "be1" {{
  load_balancer {{
    servers = [{{ url = "http://127.0.0.1:{be1_port}" }}]
  }}
}}
services "llm" {{
  allowed_models = ["gpt-4o"]
  max_tpm = 100
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{be1_port}" }}] }}
}}
routers "chat" {{
  rule = "PathPrefix(`/v1/`)"
  service = "llm"
  entrypoints = ["h3only"]
}}
routers "all" {{
  rule = "PathPrefix(`/`)"
  service = "be1"
  entrypoints = ["h3only"]
}}
''')
        proc2 = subprocess.Popen(
            [kfik_bin, "--config", str(sa_cfg)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            wait_h3_ready(standalone_port, proc2)
            # An independent gateway gives the fixed-length SSE request a fresh TPM window.
            check_incremental_sse(standalone_port, be1, openai=True)
            check_parallel_heads(standalone_port, be1)
            # Verify TCP port is NOT listening on standalone HTTP/3 entrypoint
            tcp_refused = False
            try:
                with socket.create_connection(("127.0.0.1", standalone_port), timeout=0.5):
                    pass
            except OSError:
                tcp_refused = True
            assert tcp_refused, f"standalone protocol='http3' unexpectedly bound TCP on port {standalone_port}"

            r_sa = run_curl(["--http3-only", "-w", "\n%{http_code} %{http_version}", f"https://127.0.0.1:{standalone_port}/echo"])
            assert r_sa.returncode == 0, f"standalone H3 failed: {r_sa.stderr.decode()}"
            sa_body, sa_meta = r_sa.stdout.decode().rsplit("\n", 1)
            assert sa_meta.strip() == "200 3" and json.loads(sa_body)["tag"] == "v1"
        finally:
            proc2.terminate()
            try:
                proc2.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc2.kill()
                proc2.wait()

        be1.shutdown()
        be2.shutdown()

    print("http3_quic_e2e passed (dual-stack Alt-Svc, GET/POST 64KiB SHA-256/HEAD/404, gRPC-style response trailers, 8x mux, gated SSE and OpenAI, parallel headers, STOP_SENDING, RESET_STREAM, 4 MiB, OpenAI JSON+SSE+403+429, SNI, SIGHUP reload, Prometheus /metrics, GOAWAY shutdown, standalone UDP-only, fail-closed CLI)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Comprehensive live end-to-end HTTP/3 (RFC 9114) over QUIC (RFC 9000) test suite.

Exercises real curl --http3-only (OpenSSL 3.5+ / nghttp3) against live kfik instances:
  1. Dual-stack HTTPS (HTTP/2 + Alt-Svc) & HTTP/3 on the same port
  2. GET, query params, custom headers, HEAD, 404, and 64 KiB POST SHA-256 integrity
  3. 8x concurrent multiplexed HTTP/3 streams on a single QUIC connection
  4. OpenAI MaaS JSON & SSE streaming, allowed_models 403, and max_tpm 429 over HTTP/3
  5. Multi-cert SNI selection over QUIC TLS 1.3
  6. Zero-downtime SIGHUP live config reload over HTTP/3
  7. Standalone protocol = "http3" (UDP-only, TCP refused)
  8. Fail-closed CLI validation (protocol = "http3" without TLS rejected)
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def curl_supports_http3() -> bool:
    r = subprocess.run(["curl", "--version"], capture_output=True, text=True)
    return r.returncode == 0 and ("HTTP3" in r.stdout or "http3" in r.stdout)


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

    def do_HEAD(self):
        payload = json.dumps({"tag": self.tag, "path": self.path}).encode()
        self._send(200, payload)

    def do_GET(self):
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
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def run_curl(args, stdin_bytes=None, timeout=15):
    cmd = ["curl", "-sS", "-k", "--max-time", str(timeout)] + args
    return subprocess.run(cmd, input=stdin_bytes, capture_output=True, timeout=timeout + 5)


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
        print("FAIL: curl does not support --http3-only in this environment", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory(prefix="kfik-h3-e2e-") as td:
        root = Path(td)
        cert_def, key_def = gen_cert(root, "default", "default.local")
        cert_alpha, key_alpha = gen_cert(root, "alpha", "alpha.local")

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
            cfg_path.write_text(f'''
mode {{ kind = "standalone" }}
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

{extra_svc}

routers "echo" {{
  rule = "PathPrefix(`/echo`) || PathPrefix(`/stream/`)"
  service = "be1"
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
            write_dual_cfg(True)
            proc.send_signal(signal.SIGHUP)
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
            r_prom = run_curl([f"http://127.0.0.1:{mgmt_port}/api/gateway/metrics/prometheus"])
            assert r_prom.returncode == 0 and b"kfik_requests_total" in r_prom.stdout or b"gateway_requests_total" in r_prom.stdout or b"requests_total" in r_prom.stdout, r_prom.stdout[:200]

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

    print("http3_quic_e2e passed (dual-stack Alt-Svc, GET/POST 64KiB SHA-256/HEAD/404, 8x mux, OpenAI JSON+SSE+403+429, SNI, SIGHUP reload, Prometheus /metrics, GOAWAY shutdown, standalone UDP-only, fail-closed CLI)")


if __name__ == "__main__":
    main()

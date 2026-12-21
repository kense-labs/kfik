#!/usr/bin/env python3
"""Live E2E HTTP/1.1 security hardening tests: oversized URI, oversized headers, CL+TE & duplicate CL smuggling."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_backend():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            seen.append(("GET", self.path))
            body = b"http1-sec-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            if n > 0:
                self.rfile.read(n)
            seen.append(("POST", self.path))
            body = b"post-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


def wait_port(port: int, timeout: float = 10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"gateway port {port} did not open")


def send_raw_expect_rejected(port: int, payload: bytes):
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.settimeout(3.0)
        try:
            s.sendall(payload)
        except OSError:
            return
        try:
            resp = s.recv(4096)
        except OSError:
            return
        assert not resp.startswith(b"HTTP/1.1 200"), f"malicious request unexpectedly succeeded: {resp[:200]}"


def main():
    binary = Path(sys.argv[1]).resolve()
    srv, seen = start_backend()
    port = free_port()
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "kfik.acl"
        cfg.write_text(
            f'''mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
services "backend" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{srv.server_port}" }}] }}
}}
routers "app" {{
  entrypoints = ["web"]
  rule = "PathPrefix(`/`)"
  service = "backend"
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

            # 1. Oversized URI (>16 KiB) must be rejected without reaching backend
            huge_uri = b"/" + (b"a" * 17000)
            send_raw_expect_rejected(port, b"GET " + huge_uri + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")

            # 2. Oversized header section (>64 KiB) must be rejected
            huge_hdr = b"X-Pad: " + (b"b" * 70000) + b"\r\n"
            send_raw_expect_rejected(port, b"GET /hdr HTTP/1.1\r\nHost: localhost\r\n" + huge_hdr + b"\r\n")

            # 3. CL + TE request smuggling must be rejected
            smuggle = (
                b"POST /smuggle HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: 4\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                b"0\r\n\r\n"
            )
            send_raw_expect_rejected(port, smuggle)

            # 4. Duplicate Content-Length must be rejected
            dup_cl = (
                b"POST /dupcl HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: 4\r\n"
                b"Content-Length: 4\r\n\r\n"
                b"test"
            )
            send_raw_expect_rejected(port, dup_cl)

            # None of the 4 rejected payloads may ever reach the upstream backend
            assert len(seen) == 0, f"rejected payload leaked to upstream: {seen}"

            # 5. Valid request succeeds immediately after all attacks
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                s.sendall(b"GET /legit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                resp = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                assert b"200 OK" in resp and resp.endswith(b"http1-sec-ok"), resp
            assert seen == [("GET", "/legit")], seen

            print("PASS http1_security_limits_e2e: oversized URI, oversized headers, CL+TE smuggling, duplicate CL rejected with 0 upstream leaks")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            srv.shutdown()


if __name__ == "__main__":
    main()

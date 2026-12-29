#!/usr/bin/env python3
"""End-to-end resilience (passive outlier ejection + failover), fixed-window rate limiting, and graceful drain test."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from quota_window import in_one_minute


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_healthy_backend():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path == "/slow":
                time.sleep(0.35)
                body = b"slow-ok"
            else:
                body = b"healthy-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)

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


def http_get(port: int, path: str, timeout: float = 5.0):
    c = HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", path, headers={"Connection": "close"})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def main():
    binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "build/kfik").resolve())
    good = start_healthy_backend()
    dead_port = free_port()  # nothing listens here -> connection refused
    gw_port = free_port()

    with tempfile.TemporaryDirectory(prefix="kgw-res-rl-") as tmp:
        root = Path(tmp)
        cfg = root / "res.acl"
        cfg.write_text(f"""
mode {{ kind = "standalone" }}
entrypoints "http" {{ address = "127.0.0.1:{gw_port}" }}
services "ha_pool" {{
  load_balancer {{
    strategy = "round_robin"
    servers = [
      {{ url = "http://127.0.0.1:{dead_port}" }},
      {{ url = "http://127.0.0.1:{good.server_port}" }}
    ]
  }}
}}
services "single_good" {{
  load_balancer {{
    servers = [{{ url = "http://127.0.0.1:{good.server_port}" }}]
  }}
}}
middlewares "rl5" {{
  kind = "rate_limit"
  rate_limit_rpm = 5
}}
routers "r_ha" {{
  rule = "PathPrefix(`/ha`)"
  service = "ha_pool"
}}
routers "r_rl" {{
  rule = "PathPrefix(`/limited`)"
  service = "single_good"
  middlewares = ["rl5"]
}}
routers "r_slow" {{
  rule = "PathPrefix(`/slow`)"
  service = "single_good"
}}
""")
        proc = subprocess.Popen([binary, "--config", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(gw_port)

            # 1. Failover & passive outlier ejection: dead backend never causes client-visible failure
            for _ in range(12):
                st, body = http_get(gw_port, "/ha")
                assert st == 200 and body == b"healthy-ok", (st, body)

            # 2. Fixed-window rate limiter: exactly 5 requests allowed, subsequent strictly 429
            statuses = in_one_minute(lambda: [http_get(gw_port, "/limited")[0] for _ in range(9)])
            assert statuses[:5] == [200] * 5, f"expected first 5 allowed, got {statuses}"
            assert all(s == 429 for s in statuses[5:]), f"expected remaining 429, got {statuses}"

            # 3. Graceful SIGTERM drain: in-flight slow request completes cleanly
            inflight = {}

            def run_slow():
                inflight["res"] = http_get(gw_port, "/slow", timeout=5.0)

            t = threading.Thread(target=run_slow)
            t.start()
            time.sleep(0.1)
            proc.send_signal(signal.SIGTERM)
            t.join(timeout=5.0)
            assert inflight.get("res") == (200, b"slow-ok"), f"in-flight request dropped on SIGTERM: {inflight}"
            proc.wait(timeout=5.0)
            print("PASS: resilience_and_ratelimit_e2e")
        finally:
            if proc.poll() is None:
                proc.kill()
            good.shutdown()


if __name__ == "__main__":
    main()

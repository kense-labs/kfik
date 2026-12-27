#!/usr/bin/env python3
"""High-concurrency capacity, UDP batching/cap, and 256 KiB TCP splice regression suite."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


def free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FastOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    BODY = b"ok-high-cap"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(self.BODY)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(self.BODY)

    def log_message(self, *_args):
        pass


class HighCapHTTPServer(ThreadingHTTPServer):
    request_queue_size = 512
    allow_reuse_address = True
    daemon_threads = True


def start_tcp_echo(stop_ev: threading.Event) -> tuple[int, threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(128)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    def handle(conn: socket.socket):
        with conn:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)

    def loop():
        with srv:
            while not stop_ev.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=handle, args=(c,), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return port, t


def start_udp_echo(stop_ev: threading.Event) -> tuple[int, threading.Thread]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    port = sock.getsockname()[1]

    def loop():
        with sock:
            while not stop_ev.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                sock.sendto(data, addr)

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return port, t


def wait_tcp(port: int, timeout: float = 8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"port {port} did not become ready")


def exercise(binary: str):
    stop_ev = threading.Event()
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        http_up = HighCapHTTPServer(("127.0.0.1", 0), FastOrigin)
        http_up_port = http_up.server_address[1]
        threading.Thread(target=http_up.serve_forever, daemon=True).start()
        stack.callback(http_up.shutdown)
        stack.callback(http_up.server_close)

        tcp_up_port, _ = start_tcp_echo(stop_ev)
        udp_up_port, _ = start_udp_echo(stop_ev)
        stack.callback(stop_ev.set)

        gw_http = free_port(socket.SOCK_STREAM)
        gw_tcp = free_port(socket.SOCK_STREAM)
        gw_udp = free_port(socket.SOCK_DGRAM)

        cfg = Path(work) / "gateway.acl"
        cfg.write_text(f"""
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{gw_http}" }}
entrypoints "tcp" {{ address = "127.0.0.1:{gw_tcp}" protocol = "tcp" tcp_service = "tcp_echo" }}
entrypoints "udp" {{
  address = "127.0.0.1:{gw_udp}"
  protocol = "udp"
  udp_service = "udp_echo"
  udp_session_timeout_secs = 5
  udp_max_sessions = 64
}}
routers "http" {{ rule = "PathPrefix(`/`)" service = "http_echo" entrypoints = ["web"] }}
services "http_echo" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{http_up_port}" }}] }} }}
services "tcp_echo" {{ load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{tcp_up_port}" }}] }} }}
services "udp_echo" {{ load_balancer {{ servers = [{{ url = "udp://127.0.0.1:{udp_up_port}" }}] }} }}
""")

        proc = stack.enter_context(subprocess.Popen(
            [binary, "--config", str(cfg)],
            cwd=work,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ))
        stack.callback(proc.kill)
        wait_tcp(gw_http)
        wait_tcp(gw_tcp)

        # Linux exercises the full capacity target. macOS process and socket
        # limits are lower in the default developer environment, so retain the
        # same request pattern with a smaller local burst there.
        http_clients = 256 if sys.platform.startswith("linux") else 64
        # 1. Burst concurrent HTTP/1.1 keep-alive connections (0 errors)
        barrier = threading.Barrier(http_clients, timeout=15)

        def http_worker(idx: int) -> int:
            barrier.wait()
            conn = HTTPConnection("127.0.0.1", gw_http, timeout=10)
            ok = 0
            try:
                for j in range(10):
                    conn.request("GET", f"/burst/{idx}/{j}", headers={"Connection": "keep-alive"})
                    resp = conn.getresponse()
                    body = resp.read()
                    assert resp.status == 200 and body == FastOrigin.BODY, (idx, j, resp.status, body)
                    ok += 1
            finally:
                conn.close()
            return ok

        with ThreadPoolExecutor(max_workers=http_clients) as pool:
            counts = list(pool.map(http_worker, range(http_clients)))
        assert sum(counts) == http_clients * 10, counts

        # 2. UDP batch echo across 64 concurrent sessions + strict 64-session cap enforcement
        udp_socks = []
        try:
            for i in range(64):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(3.0)
                udp_socks.append(s)
                for j in range(10):
                    msg = f"udp-{i:02d}-{j:02d}".encode()
                    s.sendto(msg, ("127.0.0.1", gw_udp))
                    reply, _ = s.recvfrom(4096)
                    assert reply == msg, (i, j, reply, msg)
            # 65th distinct UDP client must be rejected while 64 sessions remain active
            extra = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            extra.settimeout(0.35)
            try:
                extra.sendto(b"udp-overflow-65", ("127.0.0.1", gw_udp))
                try:
                    got, _ = extra.recvfrom(4096)
                    raise AssertionError(f"expected 65th UDP client rejection, got {got!r}")
                except socket.timeout:
                    pass
            finally:
                extra.close()
        finally:
            for s in udp_socks:
                s.close()

        # 3. 8 concurrent 256 KiB TCP large-stream echoes with exact SHA-256 integrity
        def tcp_large_worker(idx: int):
            payload = bytes(((idx * 37 + k) & 0xFF) for k in range(262144))
            expected_hash = hashlib.sha256(payload).hexdigest()
            with socket.create_connection(("127.0.0.1", gw_tcp), timeout=10) as s:
                s.settimeout(10.0)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                received = bytearray()

                def reader():
                    while len(received) < len(payload):
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        received.extend(chunk)

                rt = threading.Thread(target=reader)
                rt.start()
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)
                rt.join(timeout=10.0)
                assert len(received) == len(payload), (idx, len(received))
                assert hashlib.sha256(received).hexdigest() == expected_hash, idx

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(tcp_large_worker, range(8)))

        # Verify FD stability on Linux (/proc/<pid>/fd)
        if Path(f"/proc/{proc.pid}/fd").is_dir():
            time.sleep(0.3)
            open_fds = len(os.listdir(f"/proc/{proc.pid}/fd"))
            assert open_fds < 400, f"unexpected open FD count after burst: {open_fds}"

        assert proc.poll() is None
        proc.terminate()
        assert proc.wait(timeout=10) == 0

    print(f"PASS high_concurrency_capacity: {http_clients} HTTP clients ({http_clients * 10}/{http_clients * 10}), 64 UDP batch+cap, 8x256KiB TCP splice")


if __name__ == "__main__":
    exercise(str(Path(sys.argv[1]).resolve()))

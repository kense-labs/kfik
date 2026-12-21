#!/usr/bin/env python3
"""Live E2E HTTP/2 protocol abuse & RFC 9113 GOAWAY hardening tests.

Covers:
1. CVE-2024-27304 CONTINUATION flood (33 zero-byte CONTINUATION frames -> GOAWAY ENHANCE_YOUR_CALM 0xb)
2. CVE-2023-44487 Rapid Reset flood (101 RST_STREAM frames -> GOAWAY ENHANCE_YOUR_CALM 0xb)
3. Malformed SETTINGS payload (non-multiple of 6 bytes -> GOAWAY FRAME_SIZE_ERROR 0x6)
4. Invalid PING frame length (7 bytes -> GOAWAY FRAME_SIZE_ERROR 0x6)
5. Post-attack gateway liveness check on a fresh HTTP/2 connection
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from grpc_forwarding import PREFACE, recv_frame, send_frame


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def frame(kind, flags, stream, data=b""):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + struct.pack("!I", stream) + data


def hpack_req_path(path: bytes) -> bytes:
    return b"\x82\x86\x01\x09localhost\x04" + bytes([len(path)]) + path


def start_backend():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            body = b"h2-abuse-healthy"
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


def h2_handshake(conn):
    conn.sendall(PREFACE + frame(4, 0, 0, b""))
    seen_settings = False
    seen_ack = False
    while not (seen_settings and seen_ack):
        kind, flags, sid, _ = recv_frame(conn)
        assert sid == 0 and kind == 4, (kind, flags, sid)
        if flags & 1:
            seen_ack = True
        else:
            seen_settings = True
            send_frame(conn, 4, 1, 0)


def expect_goaway(conn, expected_code: int):
    conn.settimeout(4.0)
    while True:
        kind, flags, sid, payload = recv_frame(conn)
        if kind == 4 or kind == 8:
            continue
        assert kind == 7, f"expected GOAWAY (7), got frame kind={kind} sid={sid}"
        assert sid == 0 and len(payload) >= 8, (sid, payload)
        _, err_code = struct.unpack("!II", payload[:8])
        assert err_code == expected_code, f"expected GOAWAY code {expected_code:#x}, got {err_code:#x}"
        return


def main():
    binary = Path(sys.argv[1]).resolve()
    srv = start_backend()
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

            # 1. CVE-2024-27304: zero-byte CONTINUATION flood -> GOAWAY ENHANCE_YOUR_CALM (0xb)
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as c:
                h2_handshake(c)
                c.sendall(frame(1, 0x01, 1, hpack_req_path(b"/ok")))  # HEADERS without END_HEADERS
                flood = b"".join(frame(9, 0x00, 1, b"") for _ in range(33))
                c.sendall(flood)
                expect_goaway(c, 0xB)

            # 2. CVE-2023-44487: Rapid Reset flood -> GOAWAY ENHANCE_YOUR_CALM (0xb)
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as c:
                h2_handshake(c)
                burst = bytearray()
                for i in range(101):
                    sid = 1 + 2 * i
                    burst.extend(frame(3, 0x00, sid, struct.pack("!I", 0x8)))
                c.sendall(bytes(burst))
                expect_goaway(c, 0xB)

            # 3. Malformed SETTINGS payload (7 bytes != multiple of 6) -> FRAME_SIZE_ERROR (0x6)
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as c:
                h2_handshake(c)
                c.sendall(frame(4, 0x00, 0, b"\x00" * 7))
                expect_goaway(c, 0x6)

            # 4. Invalid PING payload length (7 bytes != 8) -> FRAME_SIZE_ERROR (0x6)
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as c:
                h2_handshake(c)
                c.sendall(frame(6, 0x00, 0, b"1234567"))
                expect_goaway(c, 0x6)

            # 5. Gateway remains healthy and serves valid HTTP/2 requests after all attacks
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as c:
                h2_handshake(c)
                c.sendall(frame(1, 0x05, 1, hpack_req_path(b"/healthy")))
                body = bytearray()
                while True:
                    kind, flags, sid, payload = recv_frame(c)
                    if kind in (4, 8):
                        continue
                    assert sid == 1
                    if kind == 0:
                        body.extend(payload)
                    if flags & 1:
                        break
                assert bytes(body) == b"h2-abuse-healthy", body

            print("PASS h2_protocol_abuse_and_goaway_e2e: CONTINUATION flood, Rapid Reset, bad SETTINGS, bad PING, and post-attack health verified")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            srv.shutdown()


if __name__ == "__main__":
    main()

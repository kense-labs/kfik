#!/usr/bin/env python3
"""End-to-end HTTP/2 coalesced HEADERS+DATA, multi-frame >16KiB, and flow-control test."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import select
import socket
import ssl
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
    # :method GET (0x82), :scheme http (0x86), :authority localhost (0x41 0x09 localhost), :path literal without indexing (0x04)
    return b"\x82\x86\x01\x09localhost\x04" + bytes([len(path)]) + path


def start_backend():
    payloads = {
        "/small": b"coalesced-small-response-payload-64b-0123456789abcdef0123456789!",
        "/exact16k": bytes((i % 251 for i in range(16384))),
        "/large48k": bytes(((i * 7 + 13) % 251 for i in range(49152))),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            body = payloads.get(self.path, b"not-found")
            self.send_response(200 if self.path in payloads else 404)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, payloads


def wait_port(port: int, timeout: float = 10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"gateway port {port} did not open")


def h2_handshake(conn, init_window=65535):
    conn.sendall(PREFACE + frame(4, 0, 0, struct.pack("!HI", 4, init_window)))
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


def read_stream(conn, target_sid):
    got_headers = False
    body = bytearray()
    while True:
        kind, flags, sid, payload = recv_frame(conn)
        if kind == 4 and (flags & 1):
            continue
        if kind == 8:
            continue
        assert sid == target_sid, (kind, flags, sid, target_sid)
        if kind == 1:
            got_headers = True
        elif kind == 0:
            body.extend(payload)
        else:
            raise AssertionError(f"unexpected frame {kind} flags={flags}")
        if flags & 1:
            assert got_headers, "END_STREAM before HEADERS"
            return bytes(body)


def run_protocol_checks(conn, payloads):
    # 1. Small response (exercises single-write HEADERS+DATA coalescing)
    send_frame(conn, 1, 5, 1, hpack_req_path(b"/small"))
    assert read_stream(conn, 1) == payloads["/small"]

    # 2. Exact 16,384-byte frame boundary (still coalescable!)
    send_frame(conn, 1, 5, 3, hpack_req_path(b"/exact16k"))
    b3 = read_stream(conn, 3)
    assert hashlib.sha256(b3).digest() == hashlib.sha256(payloads["/exact16k"]).digest()

    # 3. Large 48 KiB multi-frame response (> 16,384, exercises non-coalesced chunking + window credit)
    send_frame(conn, 8, 0, 0, struct.pack("!I", 131072))
    send_frame(conn, 1, 5, 5, hpack_req_path(b"/large48k"))
    b5 = read_stream(conn, 5)
    assert hashlib.sha256(b5).digest() == hashlib.sha256(payloads["/large48k"]).digest()

    # 4. Concurrent 4 streams on same connection
    sids = [7, 9, 11, 13]
    for sid in sids:
        send_frame(conn, 1, 5, sid, hpack_req_path(b"/small"))
    collected = {sid: bytearray() for sid in sids}
    done = set()
    while len(done) < len(sids):
        kind, flags, sid, payload = recv_frame(conn)
        if kind in (4, 8):
            continue
        assert sid in collected, (kind, flags, sid)
        if kind == 0:
            collected[sid].extend(payload)
        if flags & 1:
            done.add(sid)
    for sid in sids:
        assert bytes(collected[sid]) == payloads["/small"]


def main():
    binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "build/kfik").resolve())
    srv, payloads = start_backend()
    with tempfile.TemporaryDirectory(prefix="kgw-h2-coal-") as tmp:
        root = Path(tmp)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True,
        )
        web_port = free_port()
        https_port = free_port()
        cfg = root / "h2.acl"
        cfg.write_text(f"""
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{web_port}" }}
entrypoints "https" {{
  address = "127.0.0.1:{https_port}"
  tls {{ cert_file = "{cert}" key_file = "{key}" }}
}}
services "api" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{srv.server_port}" }}] }}
}}
routers "all" {{
  rule = "PathPrefix(`/`)"
  service = "api"
}}
""")
        proc = subprocess.Popen([binary, "--config", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(web_port)
            wait_port(https_port)

            # A. Cleartext h2c
            with socket.create_connection(("127.0.0.1", web_port), timeout=5.0) as s:
                s.settimeout(5.0)
                h2_handshake(s)
                run_protocol_checks(s, payloads)

            # B. TLS ALPN h2 (exercises coalesced single SSL_write fast path)
            ctx = ssl.create_default_context(cafile=str(cert))
            ctx.set_alpn_protocols(["h2"])
            with socket.create_connection(("127.0.0.1", https_port), timeout=5.0) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as s:
                    assert s.selected_alpn_protocol() == "h2"
                    s.settimeout(5.0)
                    h2_handshake(s)
                    run_protocol_checks(s, payloads)

            # C. Zero-window pause then WINDOW_UPDATE release (coalescing MUST NOT bypass window=0!)
            with socket.create_connection(("127.0.0.1", web_port), timeout=5.0) as s:
                s.settimeout(5.0)
                h2_handshake(s, init_window=0)
                send_frame(s, 1, 5, 1, hpack_req_path(b"/small"))
                kind, flags, sid, _ = recv_frame(s)
                assert kind == 1 and sid == 1 and (flags & 4) and not (flags & 1)
                assert not select.select([s], [], [], 0.05)[0], "DATA sent despite zero peer window"
                send_frame(s, 8, 0, 1, struct.pack("!I", 65535))
                body = bytearray()
                while True:
                    k, fl, st, pay = recv_frame(s)
                    assert st == 1 and k == 0
                    body.extend(pay)
                    if fl & 1:
                        break
                assert bytes(body) == payloads["/small"]

            print("PASS: h2_coalesced_and_flow_e2e")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            srv.shutdown()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Live E2E SIGHUP zero-downtime hot reload under simultaneous HTTP/1.1, HTTP/2, and L4 TCP load."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from grpc_forwarding import PREFACE, read_exact, recv_frame, send_frame


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def frame(kind, flags, stream, data=b""):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + struct.pack("!I", stream) + data


def hpack_req_path(path: bytes) -> bytes:
    return b"\x82\x86\x01\x09localhost\x04" + bytes([len(path)]) + path


def start_http_backend(tag: bytes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            body = tag + b":" + self.path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def start_tcp_echo():
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 0))
    ls.listen(16)
    stop = threading.Event()

    def serve():
        ls.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = ls.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            def echo(s):
                with s:
                    while True:
                        d = s.recv(4096)
                        if not d:
                            return
                        s.sendall(d)

            threading.Thread(target=echo, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return ls.getsockname()[1], stop, ls


def wait_port(port: int, timeout: float = 10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"gateway port {port} did not open")


def make_acl(http_port: int, tcp_port: int, b1_port: int, b2_port: int, tcp_up: int, include_v2: bool) -> str:
    v2_router = (
        '''
routers "v2" {
  entrypoints = ["web"]
  rule = "PathPrefix(`/v2-reloaded`)"
  service = "svc2"
}'''
        if include_v2
        else ""
    )
    return f'''mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{http_port}" }}
entrypoints "rawtcp" {{
  address = "127.0.0.1:{tcp_port}"
  protocol = "tcp"
}}
services "svc1" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{b1_port}" }}] }}
}}
services "svc2" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{b2_port}" }}] }}
}}
services "tcp_svc" {{
  load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{tcp_up}" }}] }}
}}
routers "v1" {{
  entrypoints = ["web"]
  rule = "PathPrefix(`/v1`)"
  service = "svc1"
}}{v2_router}
routers "echo" {{
  entrypoints = ["rawtcp"]
  rule = "HostSNI(`*`)"
  service = "tcp_svc"
}}
'''


def h2_handshake(conn):
    conn.sendall(PREFACE + frame(4, 0, 0, b""))
    seen_s = False
    seen_a = False
    while not (seen_s and seen_a):
        kind, flags, _, _ = recv_frame(conn)
        if kind == 4 and (flags & 1):
            seen_a = True
        elif kind == 4:
            seen_s = True
            send_frame(conn, 4, 1, 0)


def main():
    binary = Path(sys.argv[1]).resolve()
    b1 = start_http_backend(b"v1")
    b2 = start_http_backend(b"v2")
    tcp_up, tcp_stop, tcp_ls = start_tcp_echo()
    http_port = free_port()
    tcp_port = free_port()

    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "kfik.acl"
        cfg.write_text(make_acl(http_port, tcp_port, b1.server_port, b2.server_port, tcp_up, False))
        proc = subprocess.Popen(
            [str(binary), "--config", str(cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_port(http_port)
            wait_port(tcp_port)

            # Establish persistent HTTP/1.1 keep-alive, HTTP/2 h2c, and L4 TCP sockets BEFORE SIGHUP
            h1 = socket.create_connection(("127.0.0.1", http_port), timeout=5.0)
            h2 = socket.create_connection(("127.0.0.1", http_port), timeout=5.0)
            tcp = socket.create_connection(("127.0.0.1", tcp_port), timeout=5.0)
            h2_handshake(h2)

            def do_h1(path: bytes):
                h1.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
                data = bytearray()
                while b"\r\n\r\n" not in data:
                    chunk = h1.recv(4096)
                    if not chunk:
                        raise EOFError("connection closed before complete HTTP headers")
                    data.extend(chunk)
                head, rest = bytes(data).split(b"\r\n\r\n", 1)
                cl = 0
                for ln in head.split(b"\r\n"):
                    if ln.lower().startswith(b"content-length:"):
                        cl = int(ln.split(b":", 1)[1].strip())
                if len(rest) < cl:
                    rest += read_exact(h1, cl - len(rest))
                return head.split(b"\r\n", 1)[0], rest[:cl]

            def do_h2(sid: int, path: bytes):
                h2.sendall(frame(1, 0x05, sid, hpack_req_path(path)))
                body = bytearray()
                while True:
                    kind, flags, fsid, pl = recv_frame(h2)
                    if kind in (4, 8):
                        continue
                    assert fsid == sid
                    if kind == 0:
                        body.extend(pl)
                    if flags & 1:
                        return bytes(body)

            # Pre-reload baseline across all 3 protocols
            status, body = do_h1(b"/v1/before")
            assert b"200" in status and body == b"v1:/v1/before", (status, body)
            assert do_h2(1, b"/v1/h2-before") == b"v1:/v1/h2-before"
            tcp.sendall(b"tcp-before-reload")
            assert read_exact(tcp, len(b"tcp-before-reload")) == b"tcp-before-reload"

            # Trigger SIGHUP reload adding /v2-reloaded
            cfg.write_text(make_acl(http_port, tcp_port, b1.server_port, b2.server_port, tcp_up, True))
            proc.send_signal(signal.SIGHUP)

            # Poll until /v2-reloaded is active on the SAME keep-alive HTTP/1.1 socket
            activated = False
            for _ in range(40):
                status, body = do_h1(b"/v2-reloaded")
                if b"200" in status and body == b"v2:/v2-reloaded":
                    activated = True
                    break
                time.sleep(0.05)
            assert activated, "reloaded /v2-reloaded route did not activate after SIGHUP"

            # Existing HTTP/2 & L4 TCP sockets MUST survive SIGHUP with zero drops and see new route!
            assert do_h2(3, b"/v2-reloaded") == b"v2:/v2-reloaded"
            assert do_h2(5, b"/v1/still-live") == b"v1:/v1/still-live"
            for i in range(10):
                msg = f"tcp-after-reload-{i}".encode()
                tcp.sendall(msg)
                assert read_exact(tcp, len(msg)) == msg

            h1.close()
            h2.close()
            tcp.close()
            print("PASS sighup_live_multiplex_reload_e2e: zero-downtime SIGHUP preserved live HTTP/1.1, HTTP/2, and L4 TCP sockets while activating new route")
        finally:
            tcp_stop.set()
            tcp_ls.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            b1.shutdown()
            b2.shutdown()


if __name__ == "__main__":
    main()

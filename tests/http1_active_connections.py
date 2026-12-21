#!/usr/bin/env python3
"""Exercise the edge listener while independent HTTP/1.1 responses await I/O."""

import argparse
from contextlib import ExitStack, closing
from http.client import IncompleteRead
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Queue
import select
import signal
import socket
import ssl
import subprocess
import tempfile
from threading import Event, Thread
import time

from edge_idle_connections import health, http_connection
from h2_active_connections import FIRST, LAST, start_h2_request
from grpc_duplex import Client
from listener_reload import free_port, wait_for


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path in ("/plain", "/route-probe"):
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"plain")
            return
        if self.path == "/large":
            block = b"x" * (32 * 1024)
            self.send_response(200)
            self.send_header("Content-Length", str(len(block) * 512))
            self.end_headers()
            self.server.large_started.set()
            try:
                for _ in range(512):
                    self.wfile.write(block)
            except ConnectionError:
                self.close_connection = True
            finally:
                self.server.large_finished.set()
            return
        chunked = self.path.endswith("/chunked")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(FIRST) + len(LAST)))
        self.end_headers()
        if chunked:
            self.wfile.write(f"{len(FIRST):x};escaped=1\r\n".encode() + FIRST + b"\r")
        else:
            self.wfile.write(FIRST)
        self.wfile.flush()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.server.release.is_set() and self.path != "/stream/stalled":
                if chunked:
                    pieces = (b"\n", f"{len(LAST):x}\r\n".encode(), LAST,
                              b"\r\n0\r\nX-Origin: complete\r\n\r\n")
                    for piece in pieces:
                        self.wfile.write(piece)
                        self.wfile.flush()
                else:
                    self.wfile.write(LAST)
                return
            if select.select([self.connection], [], [], 0.02)[0]:
                try:
                    disconnected = not self.connection.recv(1, socket.MSG_PEEK)
                except ConnectionResetError:
                    disconnected = True
                if disconnected:
                    self.server.closed_streams.put(self.path)
                self.close_connection = True
                return
        self.close_connection = True

    def log_message(self, *_args):
        pass


def read_headers(reader):
    status = reader.readline()
    assert status.startswith(b"HTTP/1.1 200 "), status
    headers = {}
    while True:
        line = reader.readline()
        assert line, "connection closed before headers ended"
        if line == b"\r\n":
            return headers
        key, value = line.split(b":", 1)
        headers[key.lower()] = value.strip()


def read_chunk(reader):
    size = int(reader.readline(), 16)
    data = reader.read(size)
    assert reader.read(2) == b"\r\n"
    return data


def verify(binary, use_tls):
    label = "TLS HTTP/1.1" if use_tls else "HTTP/1.1"
    with tempfile.TemporaryDirectory(prefix="kgw-http1-active-") as work, ExitStack() as stack:
        directory = Path(work)
        origin = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        origin.daemon_threads = True
        origin.closed_streams = Queue()
        origin.release = Event()
        origin.large_started, origin.large_finished = Event(), Event()
        worker = Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        stack.callback(worker.join)
        stack.callback(origin.shutdown)
        port = free_port(socket.SOCK_STREAM)
        tls = h2_tls = None
        tls_config = ""
        if use_tls:
            cert, key = directory / "cert.pem", directory / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                           check=True, capture_output=True)
            tls = ssl.create_default_context(cafile=str(cert))
            tls.set_alpn_protocols(["http/1.1"])
            h2_tls = ssl.create_default_context(cafile=str(cert))
            h2_tls.set_alpn_protocols(["h2"])
            tls_config = f'tls {{ cert_file = "{cert}" key_file = "{key}" }}'

        acl = directory / "gateway.acl"

        def write_acl():
            acl.write_text(f"""
shutdown_timeout_secs {{ shutdown_timeout_secs = 2 }}
entrypoints "web" {{ address = "127.0.0.1:{port}" {tls_config} }}
routers "relay" {{ rule = "PathPrefix(`/`)" service = "origin" }}
services "origin" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{origin.server_port}" }}] }} }}
""")

        def connect(context, small_window=False):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            sock.settimeout(2)
            if small_window:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            sock.connect(("127.0.0.1", port))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if context:
                sock = stack.enter_context(context.wrap_socket(sock, server_hostname="localhost"))
            return sock

        def start_stream(path):
            downstream = stack.enter_context(closing(http_connection(port, tls)))
            downstream.request("GET", path)
            response = downstream.getresponse()
            assert response.status == 200 and response.chunked
            assert response.read(len(FIRST)) == FIRST
            return downstream, response

        write_acl()
        log = directory / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([binary, "--config", str(acl)], cwd=work, stdout=output, stderr=output)
        try:
            wait_for(lambda: health(port, tls), "gateway did not listen")
            active = [start_stream(f"/stream/{i}") for i in range(20)]
            assert health(port, tls), "active HTTP/1.1 transfers blocked a fresh HTTP/1.1 request"
            fresh = Client(connect(h2_tls), port)
            start_h2_request(fresh, 1, "/healthz")
            assert fresh.until(lambda: fresh.ended) and b'"status":"ok"' in fresh.data
            slow = connect(tls, small_window=True)
            slow.sendall(b"GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert origin.large_started.wait(2)
            assert not origin.large_finished.wait(0.1), "client window did not cause backpressure"
            assert health(port, tls), "a slow reader blocked a fresh request"
            slow.close()
            assert origin.large_finished.wait(2), "origin still sending after the slow client disconnected"
            print(f"PASS {label} serves fresh HTTP/1.1 and HTTP/2 requests while 20 SSE streams wait and while a client reads slowly")

            sock = connect(tls)
            reader = stack.enter_context(sock.makefile("rb"))
            sock.sendall(b"GET /stream/chunked HTTP/1.1\r\nHost: localhost\r\n\r\n"
                         b"GET /plain HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert read_headers(reader)[b"transfer-encoding"] == b"chunked"
            assert read_chunk(reader) == FIRST

            # HTTPResponse holds a file reference to the socket until explicitly closed.
            client, response = active.pop()
            response.close()
            client.close()
            assert origin.closed_streams.get(timeout=2) == "/stream/19"
            # Existing streams must finish under their original route even
            # after this listener has stopped admitting new stream requests.
            acl.write_text(acl.read_text().replace("PathPrefix(`/`)", "Path(`/plain`)"))
            gateway.send_signal(signal.SIGHUP)
            def changed():
                with closing(http_connection(port, tls)) as client:
                    client.request("GET", "/route-probe")
                    with client.getresponse() as pending:
                        return pending.status == 404
            wait_for(changed, "new route was not installed")
            origin.release.set()
            assert read_chunk(reader) == LAST and read_chunk(reader) == b""
            assert read_headers(reader)[b"content-length"] == b"5" and reader.read(5) == b"plain"
            for client, response in active:
                assert response.read() == LAST and not response.will_close
                client.request("GET", "/plain")
                same_socket = client.sock
                next_response = client.getresponse()
                assert next_response.read() == b"plain" and client.sock is same_socket
            print(f"PASS {label} cancels a disconnected stream and preserves transfers across reload, chunked framing and pipelined requests")

            write_acl()
            gateway.send_signal(signal.SIGHUP)
            wait_for(lambda: not changed(), "stream route was not restored")
            origin.release.clear()
            start_stream("/stream/retired")
            port = free_port(socket.SOCK_STREAM)
            write_acl()
            gateway.send_signal(signal.SIGHUP)
            wait_for(lambda: health(port, tls), "reloaded listener did not answer")
            assert origin.closed_streams.get(timeout=2) == "/stream/retired"
            print(f"PASS {label} listener retirement cancels a parked transfer")

            _, drained = start_stream("/stream/drain")
            stalled_client, stalled = start_stream("/stream/stalled")
            # Release the origin after seeing that the listener stops accepting.
            gateway.send_signal(signal.SIGTERM)
            wait_for(lambda: gateway.poll() is None and not can_connect(port), "listener kept accepting after SIGTERM")
            origin.release.set()
            assert drained.read() == LAST
            assert gateway.wait(timeout=4) == 0
            try:
                stalled.read()
            except IncompleteRead:
                pass
            else:
                raise AssertionError("a stalled stream reached a complete chunked response during shutdown")
            assert origin.closed_streams.get(timeout=2) == "/stream/stalled"
            stalled_client.close()
            print(f"PASS {label} drains parked transfers during the configured shutdown window")
        except Exception:
            print(log.read_text(), flush=True)
            raise
        finally:
            if gateway.poll() is None:
                gateway.kill()
                gateway.wait()


def can_connect(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
            return True
    except OSError:
        return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda name: str(Path(name).resolve()))
    args = parser.parse_args()
    verify(args.binary, False)
    verify(args.binary, True)

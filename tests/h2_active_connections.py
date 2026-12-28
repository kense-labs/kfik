#!/usr/bin/env python3
"""Check independent requests, cancellation, and shutdown with active HTTP/2 streams."""

import argparse
from contextlib import ExitStack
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

from edge_idle_connections import health
from grpc_duplex import Client, literal
from grpc_forwarding import send_frame
from listener_reload import free_port, wait_for


FIRST = b"data: first\n\n"
LAST = b"data: last\n\n"


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(FIRST) + len(LAST)))
        self.end_headers()
        self.wfile.write(FIRST)
        self.wfile.flush()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.server.release.is_set():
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


def start_h2_request(client, sid, path):
    client.focus(sid)
    scheme = b"\x87" if isinstance(client.conn, ssl.SSLSocket) else b"\x86"
    block = b"\x82" + scheme + literal(b":path", path.encode())
    block += literal(b":authority", f"127.0.0.1:{client.port}".encode())
    send_frame(client.conn, 1, 5, sid, block)


def verify(binary, use_tls):
    with tempfile.TemporaryDirectory(prefix="kgw-h2-active-") as temp, ExitStack() as stack:
        directory = Path(temp)
        origin = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        origin.daemon_threads = True
        origin.release = Event()
        origin.closed_streams = Queue()
        worker = Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        stack.callback(worker.join)
        stack.callback(origin.shutdown)
        port = free_port(socket.SOCK_STREAM)
        tls = probe_tls = None
        tls_config = ""
        label = "TLS ALPN" if use_tls else "h2c"
        if use_tls:
            cert, key = directory / "cert.pem", directory / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                           check=True, capture_output=True)
            tls = ssl.create_default_context(cafile=str(cert))
            tls.set_alpn_protocols(["h2"])
            probe_tls = ssl.create_default_context(cafile=str(cert))
            tls_config = f'tls {{ cert_file = "{cert}" key_file = "{key}" }}'
        acl = directory / "gateway.acl"
        def write_acl(listen_port):
            acl.write_text(f'''
shutdown_timeout_secs {{ shutdown_timeout_secs = 2 }}
entrypoints "web" {{ address = "127.0.0.1:{listen_port}" {tls_config} }}
routers "streams" {{ rule = "PathPrefix(`/stream/`)" service = "origin" }}
services "origin" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{origin.server_port}" }}] }} }}
''')
        write_acl(port)
        log = directory / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([binary, "--config", str(acl)], cwd=temp, stdout=output, stderr=output)

        def connect():
            connection = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if tls is not None:
                connection = stack.enter_context(tls.wrap_socket(connection, server_hostname="localhost"))
                assert connection.selected_alpn_protocol() == "h2"
            return Client(connection, port)

        def start_stream(path):
            client = connect()
            start_h2_request(client, 1, path)
            assert client.until(lambda: FIRST in client.data)
            assert not client.ended
            return client

        try:
            wait_for(lambda: health(port, probe_tls), "gateway did not listen")
            # The shared request pool has at most 16 edge workers.
            active = [start_stream(f"/stream/{i}") for i in range(20)]
            assert health(port, probe_tls), "active HTTP/2 transfers blocked a fresh HTTP/1.1 request"
            fresh = connect()
            start_h2_request(fresh, 1, "/healthz")
            assert fresh.until(lambda: fresh.ended) and b'"status":"ok"' in fresh.data
            start_h2_request(active[0], 3, "/healthz")
            assert active[0].until(lambda: active[0].ended) and b'"status":"ok"' in active[0].data
            print(f"PASS {label} serves fresh requests while 20 independent SSE streams await output")

            send_frame(active[-2].conn, 3, 0, 1, b"\x00\x00\x00\x08")
            active[-1].conn.close()
            cancelled = {origin.closed_streams.get(timeout=2), origin.closed_streams.get(timeout=2)}
            assert cancelled == {"/stream/18", "/stream/19"}, cancelled
            origin.release.set()
            active[0].focus(1)
            assert active[0].until(lambda: active[0].ended) and active[0].data == LAST
            for client in active[1:-2]:
                assert client.until(lambda: client.ended) and client.data == FIRST + LAST
            print(f"PASS {label} reset and disconnect cancel parked transfers while other streams complete")

            origin.release.clear()
            start_stream("/stream/retired")
            port = free_port(socket.SOCK_STREAM)
            write_acl(port)
            gateway.send_signal(signal.SIGHUP)
            wait_for(lambda: health(port, probe_tls), "reloaded listener did not answer")
            assert origin.closed_streams.get(timeout=2) == "/stream/retired"
            print(f"PASS {label} listener retirement cancels parked transfers")

            start_stream("/stream/shutdown")
            # The upstream never releases this SSE response. It must be
            # cancelled at the shutdown deadline, not at signal delivery.
            started = time.monotonic()
            gateway.terminate()
            assert origin.closed_streams.get(timeout=5) == "/stream/shutdown"
            elapsed = time.monotonic() - started
            assert 1.8 <= elapsed < 5, elapsed
            assert gateway.wait(timeout=5 - elapsed) == 0
            print(f"PASS {label} shutdown reaps parked HTTP/2 transfers")
        except Exception:
            print(log.read_text(errors="replace"))
            raise
        finally:
            origin.release.set()
            if gateway.poll() is None:
                gateway.kill()
                gateway.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: str(Path(path).resolve()))
    binary = parser.parse_args().binary
    for use_tls in (False, True):
        verify(binary, use_tls)

#!/usr/bin/env python3
"""Verify that a stalled origin handshake only holds its own HTTP/2 stream."""

from http.server import ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import socket
from socketserver import BaseRequestHandler
import subprocess
import sys
import tempfile
import threading
import time

from grpc_duplex import Client, FIRST, SECOND, Origin, literal
from grpc_forwarding import Server, send_frame
from h2_http_relay import HTTPOrigin, PLAIN, POST_BODY, request


class StalledTLS(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(12)
        hello = self.request.recv(16384)
        if not hello or hello[0] != 0x16:
            self.server.errors.put(f"expected TLS handshake, got {hello[:8].hex()}")
            return
        ended = threading.Event()
        self.server.handshakes.put((self.request, ended))
        try:
            while self.request.recv(16384):
                pass
        except ConnectionResetError:
            pass
        else:
            ended.set()


def verify(client, tls, http, grpc):
    request(client, 1, "/dial-http", POST_BODY)
    stalled, _ = tls.handshakes.get(timeout=3)
    client.start(3)
    client.send(FIRST, end=True)
    assert client.until(lambda: client.ended) and client.data == FIRST
    assert grpc.upload.get(timeout=2) == FIRST
    request(client, 5, "/ordinary")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert http.requests.get(timeout=2)[0] == "/ordinary"
    assert not client.pending[1]
    stalled.shutdown(socket.SHUT_RDWR)
    client.focus(1)
    assert client.until(lambda: client.ended) and client.data == POST_BODY
    assert http.post_requests.get(timeout=2) == (
        "/recovered/dial-http", f"127.0.0.1:{http.server_port}", POST_BODY,
    )
    assert http.post_requests.empty()

    client.start(7, path=b"/grpc.Probe/Dial")
    stalled, _ = tls.handshakes.get(timeout=3)
    client.send(FIRST)
    client.send(SECOND)
    send_frame(client.conn, 1, 5, 7, literal(b"x-fixture", b"queued-while-dialing"))
    request(client, 9, "/while-grpc-dials")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert http.requests.get(timeout=2)[0] == "/while-grpc-dials"
    assert grpc.upload.empty() and not client.pending[7]
    stalled.shutdown(socket.SHUT_RDWR)
    client.focus(7)
    assert client.until(lambda: client.ended) and client.data == FIRST + SECOND
    assert [grpc.upload.get(timeout=2) for _ in range(2)] == [FIRST, SECOND]
    assert b"queued-while-dialing" in grpc.trailers.get(timeout=2)
    assert grpc.upload.empty()

    for stream in (11, 13, 15, 17):
        request(client, stream, "/cancel-dial")
        _, ended = tls.handshakes.get(timeout=3)
        send_frame(client.conn, 3, 0, stream, b"\x00\x00\x00\x08")
        assert ended.wait(2), "origin still connected after downstream RST_STREAM"

    client.start(19, path=b"/grpc.Probe/Cancel")
    client.send(FIRST, end=True)
    _, ended = tls.handshakes.get(timeout=3)
    send_frame(client.conn, 3, 0, 19, b"\x00\x00\x00\x08")
    assert ended.wait(2), "gRPC origin still connected after downstream RST_STREAM"

    client.start(21, path=b"/grpc.Probe/Timeout")
    client.send(FIRST, end=True)
    _, ended = tls.handshakes.get(timeout=3)
    assert client.until(lambda: client.ended)
    assert json.loads(client.data)["error"]["code"] == "upstream_timeout"
    assert ended.wait(2) and grpc.upload.empty()

    request(client, 23, "/after-dial")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert http.requests.get(timeout=2)[0] == "/after-dial"
    assert tls.errors.empty() and grpc.errors.empty()


def main(binary):
    with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(("127.0.0.1", 0), HTTPOrigin) as http, \
            Server(("127.0.0.1", 0), Origin) as grpc, Server(("127.0.0.1", 0), StalledTLS) as tls:
        http.requests, http.post_requests = Queue(), Queue()
        grpc.mode, grpc.errors = "interleaved", Queue()
        grpc.upload, grpc.trailers = Queue(), Queue()
        tls.handshakes, tls.errors = Queue(), Queue()
        servers = (http, grpc, tls)
        workers = [threading.Thread(target=server.serve_forever) for server in servers]
        for worker in workers:
            worker.start()
        directory = Path(work)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = directory / "gateway.acl"
        slow = f"https://127.0.0.1:{tls.server_address[1]}"
        grpc_origin = f"http://127.0.0.1:{grpc.server_address[1]}"
        http_origin = f"http://127.0.0.1:{http.server_port}"
        config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
services "http" {{ load_balancer {{ servers = [{{ url = "{http_origin}" }}] }} }}
services "grpc" {{ load_balancer {{ servers = [{{ url = "{grpc_origin}" }}] }} }}
services "http-dial" {{ load_balancer {{
  request_timeout = "10s"
  servers = [{{ url = "{slow}" }}, {{ url = "{http_origin}/recovered" }}]
}} }}
services "grpc-dial" {{ load_balancer {{
  request_timeout = "10s"
  servers = [{{ url = "{slow}" }}, {{ url = "{grpc_origin}" }}]
}} }}
services "cancel-dial" {{ load_balancer {{
  request_timeout = "10s"
  servers = [{{ url = "{slow}" }}]
}} }}
services "grpc-timeout" {{ load_balancer {{
  request_timeout = "900ms"
  servers = [{{ url = "{slow}" }}, {{ url = "{grpc_origin}" }}]
}} }}
routers "grpc" {{ rule = "Path(`/grpc.Probe/Call`)" service = "grpc" priority = 10 }}
routers "http-dial" {{ rule = "Path(`/dial-http`)" service = "http-dial" priority = 10 }}
routers "grpc-dial" {{ rule = "Path(`/grpc.Probe/Dial`)" service = "grpc-dial" priority = 10 }}
routers "cancel-dial" {{ rule = "Path(`/cancel-dial`) || Path(`/grpc.Probe/Cancel`)" service = "cancel-dial" priority = 10 }}
routers "grpc-timeout" {{ rule = "Path(`/grpc.Probe/Timeout`)" service = "grpc-timeout" priority = 10 }}
routers "http" {{ rule = "PathPrefix(`/`)" service = "http" }}
''')
        try:
            with subprocess.Popen([binary, "--config", str(config)], cwd=directory,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
                try:
                    deadline = time.monotonic() + 5
                    while True:
                        try:
                            conn = socket.create_connection(("127.0.0.1", port), timeout=0.2)
                            break
                        except ConnectionRefusedError:
                            if time.monotonic() >= deadline or process.poll() is not None:
                                raise
                            time.sleep(0.02)
                    with conn:
                        verify(Client(conn, port), tls, http, grpc)
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        finally:
            for server in servers:
                server.shutdown()
            for worker in workers:
                worker.join()
    print("PASS: h2_dial_relay")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))

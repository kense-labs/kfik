#!/usr/bin/env python3
"""Exercise HTTP/1.1 forwarding while origins wait before and after headers."""

import argparse
from contextlib import ExitStack, closing
import gzip
from http.client import HTTPConnection, parse_headers
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Queue
import select
import socket
from socketserver import ThreadingTCPServer
import subprocess
import tempfile
from threading import Event, Thread
import time

from http1_active_connections import can_connect
from h2_dial_relay import StalledTLS
from listener_reload import free_port, wait_for


BODY = b"response from the upstream\n" * 256
REQUESTS = 20


class OriginServer(ThreadingHTTPServer):
    request_queue_size = 64

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Origin)
        self.arrived = Queue()
        self.disconnected = Queue()
        self.release = Event()
        self.retried = False


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def wait_for_release(self):
        self.server.arrived.put(self.path)
        deadline = time.monotonic() + 8
        while not self.server.release.is_set():
            if time.monotonic() >= deadline:
                self.close_connection = True
                return False
            if select.select([self.connection], [], [], 0.02)[0]:
                try:
                    closed = not self.connection.recv(1, socket.MSG_PEEK)
                except ConnectionResetError:
                    closed = True
                if closed:
                    self.server.disconnected.put(self.path)
                self.close_connection = True
                return False
        return True

    def do_GET(self):
        if self.path.startswith(("/hold/", "/cancel", "/timeout")) and not self.wait_for_release():
            return
        if self.path == "/chunked":
            self.wfile.write(b"HTTP/1.1 103 Early Hints\r\nLink: </hint>; rel=preload\r\n\r\n")
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(f"{len(BODY):016x};part=1\r\n".encode() + BODY + b"\r\n0\r\nX-Origin: complete\r\n\r\n")
            return
        status = 200
        body = BODY if self.path.startswith("/buffer/") else b"origin"
        if self.path == "/fallback":
            status = 503
        if self.path == "/backup/fallback":
            body = b"backup"
        if self.path == "/retry" and not self.server.retried:
            self.server.retried = True
            status = 503
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Origin-Connection", str(self.client_address[1]))
        self.end_headers()
        if self.path.startswith("/buffer/"):
            self.wfile.write(body[:8])
            self.wfile.flush()
            if not self.wait_for_release():
                return
            body = body[8:]
        try:
            self.wfile.write(body)
        except ConnectionError:
            self.close_connection = True

    def log_message(self, *_):
        pass


def serve(stack, server):
    origin = stack.enter_context(server)
    worker = Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    worker.start()
    stack.callback(worker.join)
    stack.callback(origin.shutdown)
    return origin


def read_response(reader):
    line = reader.readline()
    assert line.startswith(b"HTTP/1.1 "), line
    status = int(line.split()[1])
    headers = parse_headers(reader)
    return status, headers, reader.read(int(headers["Content-Length"]))


def verify(binary):
    with tempfile.TemporaryDirectory(prefix="kgw-http1-upstream-") as work, ExitStack() as stack:
        slow, fresh = serve(stack, OriginServer()), serve(stack, OriginServer())
        stack.callback(slow.release.set)
        tls_origin = serve(stack, ThreadingTCPServer(("127.0.0.1", 0), StalledTLS))
        tls_origin.handshakes, tls_origin.errors = Queue(), Queue()
        port = free_port(socket.SOCK_STREAM)
        acl = Path(work) / "gateway.acl"
        slow_url = f"http://127.0.0.1:{slow.server_port}"
        fresh_url = f"http://127.0.0.1:{fresh.server_port}"
        acl.write_text(f"""
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
routers "slow" {{ rule = "PathPrefix(`/hold/`) || Path(`/cancel`)" service = "slow" }}
routers "buffer" {{ rule = "PathPrefix(`/buffer/`)" service = "slow" middlewares = ["gzip"] }}
routers "fresh" {{ rule = "Path(`/fresh`)" service = "fresh" }}
routers "timeout" {{ rule = "Path(`/timeout`)" service = "deadline" }}
routers "dial" {{ rule = "Path(`/dial`)" service = "dial" }}
routers "chunked" {{ rule = "Path(`/chunked`)" service = "fresh" middlewares = ["gzip"] }}
routers "fallback" {{ rule = "Path(`/fallback`)" service = "primary" }}
routers "retry" {{ rule = "Path(`/retry`)" service = "fresh" middlewares = ["retry"] }}
services "slow" {{ load_balancer {{ servers = [{{ url = "{slow_url}" }}] }} }}
services "fresh" {{ load_balancer {{ servers = [{{ url = "{fresh_url}" }}] }} }}
services "primary" {{ fallback_service = "backup" load_balancer {{ servers = [{{ url = "{fresh_url}" }}] }} }}
services "backup" {{ load_balancer {{ servers = [{{ url = "{fresh_url}/backup" }}] }} }}
services "deadline" {{ load_balancer {{ request_timeout = "300ms" servers = [{{ url = "{slow_url}" }}] }} }}
services "dial" {{ load_balancer {{ request_timeout = "5s" servers = [{{ url = "https://127.0.0.1:{tls_origin.server_address[1]}" }}] }} }}
middlewares "gzip" {{ kind = "compress" min_size = 1 }}
middlewares "retry" {{ kind = "retry" attempts = 1 backoff_ms = 50 }}
""")
        log = Path(work) / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([binary, "--config", str(acl)], cwd=work, stdout=output, stderr=output)

        def connect(timeout=4):
            return stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=timeout)))

        def check_fresh():
            start = time.monotonic()
            with closing(HTTPConnection("127.0.0.1", port, timeout=1)) as client:
                client.request("GET", "/fresh")
                response = client.getresponse()
                assert response.status == 200 and response.read() == b"origin"
            return (time.monotonic() - start) * 1000

        def hold_and_check(prefix, headers, expected, waiting_for):
            slow.release.clear()
            clients = [connect() for _ in range(REQUESTS)]
            for index, client in enumerate(clients):
                client.request("GET", f"{prefix}/{index}", headers=headers)
            for _ in clients:
                assert slow.arrived.get(timeout=2).startswith(prefix)
            elapsed = check_fresh()
            slow.release.set()
            for client in clients:
                response = client.getresponse()
                assert response.status == 200
                data = response.read()
                if headers:
                    assert response.getheader("Content-Encoding") == "gzip"
                    data = gzip.decompress(data)
                assert data == expected
                client.close()
            print(f"PASS {REQUESTS} origins awaiting {waiting_for} leave the fresh proxy route available ({elapsed:.2f} ms)")

        try:
            wait_for(lambda: can_connect(port), "gateway did not listen")
            hold_and_check("/hold", {}, b"origin", "response headers")
            hold_and_check("/buffer", {"Accept-Encoding": "gzip"}, BODY, "a buffered response body")

            slow.release.clear()
            cancelled = connect()
            cancelled.request("GET", "/cancel")
            assert slow.arrived.get(timeout=2) == "/cancel"
            cancelled.close()
            assert slow.disconnected.get(timeout=2) == "/cancel"

            with socket.create_connection(("127.0.0.1", port), timeout=3) as pipeline, pipeline.makefile("rb") as reader:
                pipeline.sendall(b"GET /timeout HTTP/1.1\r\nHost: localhost\r\n\r\n"
                                 b"GET /fresh HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                assert slow.arrived.get(timeout=1) == "/timeout"
                status, _, body = read_response(reader)
                assert status == 504 and b"upstream_timeout" in body
                status, _, body = read_response(reader)
                assert status == 200 and body == b"origin"
            assert slow.disconnected.get(timeout=2) == "/timeout"
            print("PASS cancellation and the first-response timeout close their origins; pipelining survives a 504")

            dial = connect()
            dial.request("GET", "/dial")
            _, ended = tls_origin.handshakes.get(timeout=2)
            check_fresh()
            dial.close()
            assert ended.wait(2) and tls_origin.errors.empty()
            print("PASS a stalled TLS handshake permits unrelated forwarding and is cancelled by disconnection")

            with socket.create_connection(("127.0.0.1", port), timeout=3) as pipeline, pipeline.makefile("rb") as reader:
                pipeline.sendall(b"GET /fresh HTTP/1.1\r\nHost: localhost\r\n\r\n"
                                 b"GET /fresh HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                first, second = read_response(reader), read_response(reader)
                assert first[0] == second[0] == 200 and first[2] == second[2] == b"origin"
                assert first[1]["X-Origin-Connection"] == second[1]["X-Origin-Connection"]
            client = connect()
            client.request("GET", "/chunked", headers={"Accept-Encoding": "gzip"})
            response = client.getresponse()
            assert response.status == 200 and response.getheader("Content-Encoding") == "gzip", (response.status, response.headers)
            assert gzip.decompress(response.read()) == BODY
            client.request("GET", "/retry")
            response = client.getresponse()
            assert response.status == 200 and response.read() == b"origin"
            assert fresh.retried
            client.request("GET", "/fallback")
            response = client.getresponse()
            assert response.status == 200 and response.getheader("X-Kense-Fallback") == "1" and response.read() == b"backup"
            print("PASS warm upstream reuse, buffered chunk framing, route retry and fallback retain their behavior")
        except Exception:
            print(log.read_text(), flush=True)
            raise
        finally:
            if gateway.poll() is None:
                gateway.terminate()
                gateway.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda name: str(Path(name).resolve()))
    verify(parser.parse_args().binary)

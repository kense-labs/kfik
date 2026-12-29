#!/usr/bin/env python3
"""Exercise HTTP and gRPC simultaneously on one HTTP/2 client connection."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from grpc_duplex import Client, FIRST, Origin, literal
from grpc_forwarding import Server, send_frame


GREETING = b"data: ready\n\n"
ENDING = b"data: done\n\n"
PLAIN = b"ordinary response"
POST_BODY = b"process this request exactly once"
BURST_PARTS = tuple(f"data: {index:02d} ".encode() + b"x" * 4084 + b"\n\n" for index in range(32))
BURST_BODY = b"".join(BURST_PARTS)


class HTTPOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        peer = self.client_address[1]
        self.server.requests.put((self.path, peer))
        if self.path == "/wait-headers" and not self.server.release_headers.wait(4):
            self.close_connection = True
            return
        if self.path in ("/cancel-headers", "/timeout"):
            self.wait_for_disconnect(self.server.cancelled_headers if self.path == "/cancel-headers" else self.server.timed_out)
            return
        if self.path == "/stale/retry" and peer == self.server.warm_port:
            self.close_connection = True
            return
        if self.path == "/stale/warm":
            self.server.warm_port = peer
        if self.path == "/burst":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            wire = b"".join(f"{len(part):x}\r\n".encode() + part + b"\r\n" for part in BURST_PARTS)
            self.wfile.write(wire + b"0\r\n\r\n")
            return
        streaming = self.path in ("/sse", "/cancel", "/body")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if self.path in ("/sse", "/cancel") else "text/plain")
        self.send_header("Content-Length", str(len(GREETING + ENDING if streaming else PLAIN)))
        self.end_headers()
        if streaming:
            self.wfile.write(GREETING)
            self.wfile.flush()
            if self.path == "/cancel":
                self.wait_for_disconnect(self.server.cancelled)
            elif (self.server.release_body if self.path == "/body" else self.server.release).wait(4):
                self.wfile.write(ENDING)
        else:
            self.wfile.write(PLAIN)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.post_requests.put((self.path, self.headers["Host"], body))
        if self.path.startswith("/fail/"):
            self.server.release_failure.wait(4)
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def wait_for_disconnect(self, event):
        self.connection.settimeout(3)
        if self.connection.recv(1) == b"":
            event.set()
        self.close_connection = True

    def log_message(self, *_args):
        pass


def request(client, stream, path, body=None):
    client.focus(stream)
    head = (b"\x82\x86" if body is None else b"\x83\x86") + literal(b":path", path.encode())
    head += literal(b":authority", f"127.0.0.1:{client.port}".encode())
    send_frame(client.conn, 1, 5 if body is None else 4, stream, head)
    if body is not None:
        client.send(body, end=True)


def verify_before_headers(client, http, wait_completion):
    request(client, 17, "/wait-headers")
    assert http.requests.get(timeout=2)[0] == "/wait-headers"
    client.start(19)
    client.send(FIRST, end=True)
    assert client.until(lambda: client.ended) and client.data == FIRST
    request(client, 21, "/while-waiting")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert http.requests.get(timeout=2)[0] == "/while-waiting"
    assert not client.pending[17]
    http.release_headers.set()
    client.focus(17)
    assert client.until(lambda: client.ended) and client.data == PLAIN

    request(client, 23, "/cancel-headers")
    assert http.requests.get(timeout=2)[0] == "/cancel-headers"
    send_frame(client.conn, 3, 0, 23, b"\x00\x00\x00\x08")
    assert http.cancelled_headers.wait(2)

    request(client, 25, "/warm")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    path, warm_port = http.requests.get(timeout=2)
    assert path == "/stale/warm"
    wait_completion("/warm")
    request(client, 27, "/retry")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert http.requests.get(timeout=2) == ("/stale/retry", warm_port)
    path, fresh_port = http.requests.get(timeout=2)
    assert path == "/stale/retry" and fresh_port != warm_port

    request(client, 29, "/failover?foo=bar", POST_BODY)
    expected_host = f"127.0.0.1:{http.server_port}"
    assert http.post_requests.get(timeout=2) == ("/fail/failover?foo=bar", expected_host, POST_BODY)
    request(client, 31, "/while-retrying")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert http.requests.get(timeout=2)[0] == "/while-retrying"
    http.release_failure.set()
    client.focus(29)
    # The origin received this POST before closing. Replaying it could duplicate a write.
    assert client.until(lambda: client.ended)
    assert json.loads(client.data)["error"]["code"] == "bad_gateway"
    assert http.post_requests.empty()

    request(client, 33, "/timeout")
    assert http.requests.get(timeout=2)[0] == "/timeout"
    assert client.until(lambda: client.ended)
    assert json.loads(client.data)["error"]["code"] == "upstream_timeout"
    assert http.timed_out.wait(2)
    request(client, 35, "/after-timeout")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert http.requests.get(timeout=2)[0] == "/after-timeout"


def verify_blocked_output(port, http):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        client = Client(conn, port, response_window=0)
        request(client, 1, "/burst")
        assert http.requests.get(timeout=2)[0] == "/burst"
        deadline = time.monotonic() + 2
        while True:
            frame = client.next_frame(deadline)
            assert frame is not None
            kind, flags, stream, payload = frame
            if kind == 4:
                if not flags & 1:
                    send_frame(conn, 4, 1, 0)
                continue
            assert (kind, stream, payload[:1]) == (1, 1, b"\x88"), frame
            break

        # Open part of the stream window before letting the remaining response drain.
        first = 16384
        send_frame(conn, 8, 0, 1, first.to_bytes(4, "big"))
        assert client.until(lambda: len(client.data) >= first)
        assert client.data == BURST_BODY[:first] and not client.ended
        rest = (len(BURST_BODY) - first).to_bytes(4, "big")
        send_frame(conn, 8, 0, 0, rest)
        send_frame(conn, 8, 0, 1, rest)
        assert client.until(lambda: client.ended) and client.data == BURST_BODY

        request(client, 3, "/after-burst")
        send_frame(conn, 8, 0, 3, len(PLAIN).to_bytes(4, "big"))
        assert client.until(lambda: client.ended) and client.data == PLAIN
        assert http.requests.get(timeout=2)[0] == "/after-burst"


def verify(binary, directory, http, grpc, origin_cert=None):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    config = directory / "gateway.acl"
    origin_scheme = "https" if origin_cert else "http"
    origin_url = f"{origin_scheme}://127.0.0.1:{http.server_port}"
    origin_ca = f'tls_ca_file = "{origin_cert}"' if origin_cert else ""
    config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
access_log {{ enabled = true file = "{directory / 'access.jsonl'}" }}
managed {{ usage_spool {{ directory = "{directory}" }} }}
services "http" {{ load_balancer {{ servers = [{{ url = "{origin_url}" }}] {origin_ca} }} }}
services "grpc" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{grpc.server_address[1]}" }}] }} }}
services "stale" {{ load_balancer {{ servers = [{{ url = "{origin_url}/stale" }}] {origin_ca} }} }}
services "failover" {{
  load_balancer {{
    servers = [{{ url = "{origin_url}/fail" }}, {{ url = "{origin_url}/recover" }}]
    {origin_ca}
  }}
}}
services "timeout" {{
  load_balancer {{
    request_timeout = "600ms"
    servers = [{{ url = "{origin_url}" }}]
    {origin_ca}
  }}
}}
routers "stale" {{ rule = "Path(`/warm`) || Path(`/retry`)" service = "stale" priority = 10 }}
routers "failover" {{ rule = "Path(`/failover`)" service = "failover" priority = 10 }}
routers "timeout" {{ rule = "Path(`/timeout`)" service = "timeout" priority = 10 }}
routers "grpc" {{ rule = "Path(`/grpc.Probe/Call`)" service = "grpc" priority = 10 }}
routers "http" {{ rule = "PathPrefix(`/`)" service = "http" }}
''')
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
                client = Client(conn, port)
                request(client, 1, "/sse")
                assert client.until(lambda: client.data == GREETING) and not client.ended
                path, streaming_port = http.requests.get(timeout=2)
                assert path == "/sse"

                client.start(3)
                client.send(FIRST, end=True)
                assert client.until(lambda: client.ended) and client.data == FIRST
                request(client, 5, "/plain")
                assert client.until(lambda: client.ended) and client.data == PLAIN
                path, other_port = http.requests.get(timeout=2)
                assert path == "/plain" and other_port != streaming_port

                # END_STREAM can reach the client before the relay has returned
                # its socket. Establish the pool insertion order before checking LIFO.
                def wait_completion(route):
                    access = directory / "access.jsonl"
                    deadline = time.monotonic() + 2
                    while time.monotonic() < deadline:
                        if access.exists() and any(
                            json.loads(line)["path"] == route
                            for line in access.read_bytes().split(b"\n")[:-1]
                        ):
                            return
                        time.sleep(0.01)
                    raise AssertionError(f"missing completion record for {route}")

                wait_completion("/plain")
                http.release.set()
                client.focus(1)
                assert client.until(lambda: client.ended) and client.data == ENDING
                wait_completion("/sse")
                request(client, 7, "/reused")
                assert client.until(lambda: client.ended) and client.data == PLAIN
                reused = http.requests.get(timeout=2)
                assert reused == ("/reused", streaming_port), (reused, streaming_port)

                wait_completion("/reused")

                request(client, 9, "/cancel")
                assert client.until(lambda: client.data == GREETING) and not client.ended
                cancelled = http.requests.get(timeout=2)
                assert cancelled == ("/cancel", streaming_port), (cancelled, streaming_port)
                send_frame(conn, 3, 0, 9, b"\x00\x00\x00\x08")
                assert http.cancelled.wait(2)
                request(client, 11, "/after")
                assert client.until(lambda: client.ended) and client.data == PLAIN
                path, after_port = http.requests.get(timeout=2)
                assert path == "/after" and after_port != streaming_port

                request(client, 13, "/body")
                assert client.until(lambda: client.data == GREETING) and not client.ended
                request(client, 15, "/alongside")
                assert client.until(lambda: client.ended) and client.data == PLAIN
                http.release_body.set()
                client.focus(13)
                assert client.until(lambda: client.ended) and client.data == ENDING

                assert [http.requests.get(timeout=2)[0] for _ in range(2)] == ["/body", "/alongside"]
                verify_before_headers(client, http, wait_completion)
                verify_blocked_output(port, http)

                expected = sorted([len(GREETING + ENDING), len(FIRST), len(PLAIN),
                                   len(PLAIN), len(GREETING), len(PLAIN), len(GREETING + ENDING), len(PLAIN),
                                   len(PLAIN), len(FIRST), len(PLAIN), 0, len(PLAIN), len(PLAIN),
                                   0, len(PLAIN), 0, len(PLAIN), len(BURST_BODY), len(PLAIN)])
                deadline = time.monotonic() + 2
                for name, field in (("access.jsonl", "bytes"), ("usage.jsonl", "egress_bytes")):
                    path = directory / name
                    while True:
                        lines = path.read_text().splitlines() if path.exists() else []
                        if len(lines) >= len(expected) or time.monotonic() >= deadline:
                            break
                        time.sleep(0.01)
                    records = [json.loads(line) for line in lines]
                    assert sorted(record[field] for record in records) == expected, records
                    if name == "access.jsonl":
                        by_path = {record["path"]: record for record in records}
                        assert len(by_path) == len(records) - 1  # same gRPC route used twice
                        assert sum(record["path"] == "/grpc.Probe/Call" for record in records) == 2
                        assert by_path["/failover"]["status"] == 502
                        assert by_path["/timeout"]["status"] == 504
                assert grpc.errors.empty(), list(grpc.errors.queue)
        finally:
            http.release.set()
            http.release_body.set()
            http.release_headers.set()
            http.release_failure.set()
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main(binary, tls_origin=False):
    with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(("127.0.0.1", 0), HTTPOrigin) as http, \
            Server(("127.0.0.1", 0), Origin) as grpc:
        origin_cert = None
        if tls_origin:
            origin_cert = Path(work) / "origin.pem"
            origin_key = Path(work) / "origin-key.pem"
            subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                            "-subj", "/CN=http-origin", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", str(origin_key), "-out", str(origin_cert)], check=True, capture_output=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(origin_cert, origin_key)
            http.socket = context.wrap_socket(http.socket, server_side=True)
        http.release, http.cancelled, http.requests = threading.Event(), threading.Event(), Queue()
        http.release_body = threading.Event()
        http.release_headers, http.cancelled_headers = threading.Event(), threading.Event()
        http.release_failure, http.timed_out = threading.Event(), threading.Event()
        http.post_requests = Queue()
        grpc.mode, grpc.errors = "interleaved", Queue()
        grpc.upload, grpc.trailers = Queue(), Queue()
        grpc.cancelled, grpc.grant_upload = threading.Event(), threading.Event()
        workers = [threading.Thread(target=server.serve_forever) for server in (http, grpc)]
        for worker in workers:
            worker.start()
        try:
            verify(str(Path(binary).resolve()), Path(work), http, grpc, origin_cert)
        finally:
            for server in (http, grpc):
                server.shutdown()
            for worker in workers:
                worker.join()
    print("PASS: h2_http_relay with TLS origin" if tls_origin else "PASS: h2_http_relay")


if __name__ == "__main__":
    main(sys.argv[1], "--tls-origin" in sys.argv[2:])

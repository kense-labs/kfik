#!/usr/bin/env python3
"""Check HTTP/2 concurrency across buffered retry, fallback, and compression."""

from collections import Counter, defaultdict
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zlib

from grpc_duplex import Client, FIRST, Origin, literal
from grpc_forwarding import Server, send_frame


PLAIN = b"plain response"
BODY = b"response that benefits from compression\n" * 640
FAILED = b"try the next attempt"
BACKOFF = 0.65
FIXED_INTERVAL = 0.36


class HTTPOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.respond()

    def do_POST(self):
        assert self.rfile.read(int(self.headers["Content-Length"])) == b"post contents"
        self.respond()

    def respond(self):
        with self.server.lock:
            self.server.attempts[self.path] += 1
            attempt = self.server.attempts[self.path]
        status, body, kind = 200, PLAIN, "text/plain"
        gate = self.server.gates.get(self.path)
        if self.path in {"/cancel", "/fallback", "/exhausted", "/post"} or (self.path == "/retry" and attempt == 1):
            status, body = 503, FAILED
        elif self.path == "/fixed" and attempt < 3:
            status, body = 503, FAILED
        elif self.path in {"/compress", "/compress-deflate"}:
            body = BODY
        elif self.path == "/events":
            status, body, kind = 503, b"data: streamed error\n\n", "text/event-stream"

        if self.path == "/backup/fallback":
            self.server.backup_waiting.set()
            assert gate.wait(5)
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", kind)
        self.end_headers()
        if gate is not None and (self.path == "/compress" or (self.path == "/retry" and attempt == 1)):
            self.server.body_waiting[self.path].set()
            assert gate.wait(5)
        self.wfile.write(body)
        self.wfile.flush()
        if self.path == "/retry":
            self.server.retry_finished.put((attempt, time.monotonic()))
        if self.path == "/cancel":
            self.server.cancel_ready.set()
        if self.path == "/fixed":
            self.server.fixed_finished.put(time.monotonic())

    def log_message(self, *_args):
        pass


class RecordingClient(Client):
    def __init__(self, conn, port):
        super().__init__(conn, port)
        self.response_headers = defaultdict(list)

    def next_frame(self, deadline):
        frame = super().next_frame(deadline)
        if frame is not None and frame[0] == 1:
            self.response_headers[frame[2]].append(frame[3])
        return frame


def request(client, stream, path, body=None, encoding=None):
    client.focus(stream)
    head = (b"\x82\x86" if body is None else b"\x83\x86") + literal(b":path", path.encode())
    head += literal(b":authority", f"127.0.0.1:{client.port}".encode())
    if encoding is not None:
        head += literal(b"accept-encoding", encoding)
    send_frame(client.conn, 1, 5 if body is None else 4, stream, head)
    if body is not None:
        client.send(body, end=True)


def expect_plain(client, stream, path):
    request(client, stream, path)
    assert client.until(lambda: client.ended) and client.data == PLAIN, (path, client.data)


def verify(client, http, grpc):
    request(client, 1, "/retry")
    assert http.body_waiting["/retry"].wait(2)
    client.start(3)
    client.send(FIRST, end=True)
    assert client.until(lambda: client.ended) and client.data == FIRST
    assert grpc.upload.get(timeout=2) == FIRST and not client.pending[1]
    http.gates["/retry"].set()
    attempt, failed_at = http.retry_finished.get(timeout=2)
    assert attempt == 1
    expect_plain(client, 5, "/during-backoff")
    assert http.retry_finished.empty(), "second attempt ran before the unrelated request finished"
    client.focus(1)
    assert client.until(lambda: client.ended) and client.data == PLAIN
    attempt, retried_at = http.retry_finished.get(timeout=2)
    assert attempt == 2 and retried_at - failed_at >= BACKOFF - 0.04
    assert len(client.response_headers[1]) == 1
    assert client.response_headers[1][0].count(b"set-cookie") == 2

    request(client, 7, "/fallback")
    assert http.backup_waiting.wait(2)
    expect_plain(client, 9, "/while-backup-waits")
    assert not client.pending[7]
    http.gates["/backup/fallback"].set()
    client.focus(7)
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert b"x-kense-fallback" in client.response_headers[7][0]

    request(client, 11, "/compress", encoding=b"gzip")
    assert http.body_waiting["/compress"].wait(2)
    expect_plain(client, 13, "/while-compress-waits")
    assert not client.pending[11]
    http.gates["/compress"].set()
    client.focus(11)
    assert client.until(lambda: client.ended) and gzip.decompress(client.data) == BODY
    assert b"content-encoding" in client.response_headers[11][0]
    assert b"gzip" in client.response_headers[11][0]
    compressed_bytes = len(client.data)

    request(client, 15, "/cancel")
    assert http.cancel_ready.wait(2)
    expect_plain(client, 17, "/before-cancel")
    send_frame(client.conn, 3, 0, 15, b"\x00\x00\x00\x08")
    request(client, 19, "/post", body=b"post contents")
    assert client.until(lambda: client.ended) and client.data == FAILED
    request(client, 21, "/events")
    assert client.until(lambda: client.ended) and client.data == b"data: streamed error\n\n"
    request(client, 23, "/exhausted")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    assert b"x-kense-fallback" in client.response_headers[23][0]
    request(client, 25, "/offline")
    assert client.until(lambda: client.ended, timeout=3) and client.data == PLAIN, (client.data, http.attempts)
    assert b"x-kense-fallback" in client.response_headers[25][0]
    request(client, 27, "/compress-deflate", encoding=b"gzip;q=0.2, deflate;q=0.9, identity;q=0")
    assert client.until(lambda: client.ended) and zlib.decompress(client.data) == BODY
    assert b"deflate" in client.response_headers[27][0]

    request(client, 29, "/fixed")
    assert client.until(lambda: client.ended) and client.data == PLAIN
    first, second, third = (http.fixed_finished.get(timeout=2) for _ in range(3))
    for delay in (second - first, third - second):
        assert FIXED_INTERVAL - 0.04 <= delay < FIXED_INTERVAL * 1.7, (first, second, third)
    assert not client.pending[15]
    expected = {
        "/retry": 2, "/fallback": 1, "/backup/fallback": 1, "/cancel": 1, "/post": 1, "/events": 1,
        "/exhausted": 2, "/backup/exhausted": 1, "/backup/offline": 1, "/fixed": 3,
    }
    assert {path: http.attempts[path] for path in expected} == expected
    assert grpc.errors.empty()
    return compressed_bytes


def main(binary):
    with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(("127.0.0.1", 0), HTTPOrigin) as http, \
            Server(("127.0.0.1", 0), Origin) as grpc:
        http.attempts, http.lock = Counter(), threading.Lock()
        http.retry_finished, http.fixed_finished = Queue(), Queue()
        http.gates = {path: threading.Event() for path in ("/retry", "/backup/fallback", "/compress")}
        http.body_waiting = {path: threading.Event() for path in ("/retry", "/compress")}
        http.backup_waiting, http.cancel_ready = threading.Event(), threading.Event()
        grpc.mode, grpc.errors, grpc.upload, grpc.trailers = "interleaved", Queue(), Queue(), Queue()
        servers = (http, grpc)
        workers = [threading.Thread(target=server.serve_forever) for server in servers]
        for worker in workers:
            worker.start()

        directory = Path(work)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            offline_port = reservation.getsockname()[1]
            assert offline_port != port
        config = directory / "gateway.acl"
        origin = f"http://127.0.0.1:{http.server_port}"
        config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
access_log {{ enabled = true file = "{directory / 'access.jsonl'}" }}
managed {{ usage_spool {{ directory = "{directory}" }} }}
services "http" {{ load_balancer {{ servers = [{{ url = "{origin}" }}] }} }}
services "primary" {{
    fallback_service = "backup"
    load_balancer {{ servers = [{{ url = "{origin}" }}] }}
}}
services "offline" {{
    fallback_service = "backup"
    load_balancer {{ servers = [{{ url = "http://127.0.0.1:{offline_port}" }}] }}
}}
services "backup" {{ load_balancer {{ servers = [{{ url = "{origin}/backup" }}] }} }}
services "sticky-retry" {{ load_balancer {{ sticky_cookie = "node" servers = [{{ url = "{origin}" }}] }} }}
services "grpc" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{grpc.server_address[1]}" }}] }} }}
middlewares "retry" {{ kind = "retry" attempts = 1 backoff_ms = {int(BACKOFF * 1000)} }}
middlewares "compress" {{ kind = "compress" min_size = 1 }}
middlewares "fixed" {{ type = "retry" max_retries = 2 retry_interval_ms = {int(FIXED_INTERVAL * 1000)} }}
routers "grpc" {{ rule = "Path(`/grpc.Probe/Call`)" service = "grpc" priority = 20 }}
routers "retry" {{ rule = "Path(`/retry`)" service = "sticky-retry" middlewares = ["retry"] priority = 10 }}
routers "cancel" {{ rule = "Path(`/cancel`)" service = "http" middlewares = ["retry"] priority = 10 }}
routers "post" {{ rule = "Path(`/post`)" service = "http" middlewares = ["retry"] priority = 10 }}
routers "events" {{ rule = "Path(`/events`)" service = "http" middlewares = ["retry"] priority = 10 }}
routers "fallback" {{ rule = "Path(`/fallback`)" service = "primary" priority = 10 }}
routers "exhausted" {{ rule = "Path(`/exhausted`)" service = "primary" middlewares = ["retry"] priority = 10 }}
routers "offline" {{ rule = "Path(`/offline`)" service = "offline" priority = 10 }}
routers "fixed" {{ rule = "Path(`/fixed`)" service = "http" middlewares = ["fixed"] priority = 10 }}
routers "compress" {{ rule = "PathPrefix(`/compress`)" service = "http" middlewares = ["compress"] priority = 10 }}
routers "http" {{ rule = "PathPrefix(`/`)" service = "http" }}
''')
        try:
            with subprocess.Popen([binary, "--config", str(config)], cwd=directory,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
                try:
                    deadline = time.monotonic() + 5
                    while True:
                        if process.poll() is not None:
                            raise RuntimeError(process.stderr.read().decode())
                        try:
                            conn = socket.create_connection(("127.0.0.1", port), timeout=0.2)
                            break
                        except ConnectionRefusedError:
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.02)
                    with conn:
                        compressed = verify(RecordingClient(conn, port), http, grpc)
                    deadline = time.monotonic() + 2
                    while True:
                        records = [json.loads(line) for line in (directory / "access.jsonl").read_text().splitlines()]
                        usage = [json.loads(line) for line in (directory / "usage.jsonl").read_text().splitlines()]
                        if min(len(records), len(usage)) >= 15 or time.monotonic() >= deadline:
                            break
                        time.sleep(0.01)
                    by_path = {record["path"]: record for record in records}
                    assert len(records) == len(by_path) == len(usage) == 15, records
                    assert by_path["/retry"]["status"] == by_path["/fallback"]["status"] == 200
                    assert by_path["/compress"]["bytes"] == compressed
                    assert by_path["/post"]["status"] == by_path["/events"]["status"] == 503
                finally:
                    for gate in http.gates.values():
                        gate.set()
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
    print("PASS: h2_route_policy")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))

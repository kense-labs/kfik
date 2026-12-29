"""Verify gRPC uploads and responses can progress independently on HTTP/2."""

import argparse
import json
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from collections import defaultdict, deque
from contextlib import contextmanager
from pathlib import Path
from queue import Queue

import grpc_forwarding as h2


FIRST = h2.MESSAGE
SECOND = FIRST[:-1] + b"B"
GREETING = FIRST[:-1] + b"G"
PATH = b"/grpc.Probe/Call"


def literal(name, value):
    return bytes((0, len(name))) + name + bytes((len(value),)) + value


class Origin(h2.Origin):
    def send_large_response(self, conn):
        sent = 0
        stream_credit = connection_credit = 65535
        while sent < len(h2.LARGE_MESSAGE):
            count = min(16384, stream_credit, connection_credit, len(h2.LARGE_MESSAGE) - sent)
            if count > 0:
                h2.send_frame(conn, 0, 0, 1, h2.LARGE_MESSAGE[sent:sent + count])
                sent += count
                stream_credit -= count
                connection_credit -= count
                continue
            kind, flags, stream, data = h2.recv_frame(conn)
            if kind == 8:
                increment = struct.unpack("!I", data)[0]
                if stream == 1:
                    stream_credit += increment
                elif stream == 0:
                    connection_credit += increment
            elif kind == 4:
                if not flags & 1:
                    h2.send_frame(conn, 4, 1, 0)
            else:
                raise AssertionError(f"expected WINDOW_UPDATE while sending response, got {kind}")

    def handle(self):
        conn = self.request
        conn.settimeout(5)
        server = self.server
        granted = server.mode != "upload_window"
        got_headers = False
        reply_started = False
        queued = bytearray()
        sent_trailers = False
        expected_stream = 1
        try:
            if isinstance(conn, ssl.SSLSocket):
                assert conn.selected_alpn_protocol() == "h2"
            preface = h2.read_exact(conn, len(h2.PREFACE))
            assert preface == h2.PREFACE, (
                "HTTP/1 health probe reached gRPC origin" if preface.startswith(b"GET /healthz HTTP/")
                else "invalid HTTP/2 preface at gRPC origin"
            )
            h2.send_frame(conn, 4, 0, 0, b"" if granted else struct.pack("!HI", 4, 0))
            while True:
                if not granted and got_headers:
                    if server.grant_upload.is_set():
                        h2.send_frame(conn, 8, 0, 1, struct.pack("!I", len(FIRST + SECOND)))
                        granted = True
                    elif not (isinstance(conn, ssl.SSLSocket) and conn.pending()) and not select.select([conn], [], [], 0.02)[0]:
                        continue
                kind, flags, stream, payload = h2.recv_frame(conn)
                if kind == 4 and not flags & 1:
                    h2.send_frame(conn, 4, 1, 0)
                if stream != expected_stream:
                    continue
                if kind == 1 and not got_headers:
                    sent_trailers = False
                    if server.mode in ("buffered_trailers", "queued_trailers"):
                        assert b"x-fixture" not in payload, "request trailer reached upstream as an initial header"
                    got_headers = True
                    if server.mode == "upload_window":
                        h2.send_frame(conn, 1, 4, stream, h2.GRPC_HEADERS)
                        h2.send_frame(conn, 0, 0, 1, GREETING)
                        reply_started = True
                    continue
                if kind == 1:
                    assert flags & 1 and reply_started and not queued
                    server.trailers.put(payload)
                elif kind == 0:
                    assert granted and got_headers, (flags, payload)
                    queued.extend(payload)
                    while len(queued) >= len(FIRST):
                        echo = bytes(queued[:len(FIRST)])
                        del queued[:len(FIRST)]
                        server.upload.put(echo)
                        if not reply_started:
                            h2.send_frame(conn, 1, 4, stream, h2.GRPC_HEADERS)
                            reply_started = True
                        if server.mode in ("large_response", "concurrent_connection_window"):
                            self.send_large_response(conn)
                        else:
                            h2.send_frame(conn, 0, 0, stream, echo)
                elif kind == 3:
                    server.cancelled.set()
                    return
                else:
                    continue
                if flags & 1:
                    assert not queued
                    h2.send_frame(conn, 1, 5, stream, h2.GRPC_TRAILERS)
                    sent_trailers = True
                    if server.mode == "queued_trailers":
                        # A queued RPC may reuse the connection after the first
                        # one finishes. Keep parsing its own headers and trailers.
                        expected_stream += 2
                        got_headers = reply_started = False
                        continue
                    while True:
                        h2.recv_frame(conn)
        except (EOFError, ConnectionResetError, BrokenPipeError, ssl.SSLEOFError) as error:
            if server.mode in ("cancel", "concurrent_cancel") and not sent_trailers:
                server.cancelled.set()
            elif not sent_trailers:
                server.errors.put(repr(error))
        except Exception as error:
            server.errors.put(repr(error))


class Client:
    def __init__(self, conn, port, response_window=None, replenish_window=False):
        self.conn = conn
        self.port = port
        self.incoming = bytearray()
        self.data = bytearray()
        self.ended = False
        self.pending = defaultdict(deque)
        self.replenish_window = replenish_window
        conn.sendall(h2.PREFACE)
        settings = b"" if response_window is None else struct.pack("!HI", 4, response_window)
        h2.send_frame(conn, 4, 0, 0, settings)

    def focus(self, stream):
        self.stream, self.ended = stream, False
        self.data.clear()

    def start(self, stream=1, media=b"Application/GRPC+proto; charset=utf-8", *, path=PATH, headers=()):
        self.focus(stream)
        block = (b"\x83\x87" if isinstance(self.conn, ssl.SSLSocket) else b"\x83\x86") + literal(b":path", path)
        block += literal(b":authority", f"127.0.0.1:{self.port}".encode())
        block += literal(b"content-type", media) + literal(b"te", b"trailers")
        for name, value in headers:
            block += literal(name, value)
        h2.send_frame(self.conn, 1, 4, stream, block)

    def send(self, data=b"", end=False):
        h2.send_frame(self.conn, 0, int(end), self.stream, data)

    def next_frame(self, deadline):
        if self.pending[self.stream]:
            return self.pending[self.stream].popleft()
        return self.read_frame(deadline)

    def read_frame(self, deadline):
        """Read a new wire frame. Deferred frames must not pass through twice."""
        while len(self.incoming) < 9 or len(self.incoming) < 9 + int.from_bytes(self.incoming[:3], "big"):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.conn.settimeout(remaining)
            try:
                data = self.conn.recv(16384)
            except socket.timeout:
                return None
            assert data, bytes(self.data)
            self.incoming.extend(data)
        length = int.from_bytes(self.incoming[:3], "big")
        kind, flags = self.incoming[3:5]
        stream = int.from_bytes(self.incoming[5:9], "big") & 0x7FFFFFFF
        payload = bytes(self.incoming[9:9 + length])
        del self.incoming[:9 + length]
        return kind, flags, stream, payload

    def until(self, complete, timeout=2):
        deadline = time.monotonic() + timeout
        while not complete():
            frame = self.next_frame(deadline)
            if frame is None:
                return False
            kind, flags, stream, payload = frame
            if kind == 4 and not flags & 1:
                h2.send_frame(self.conn, 4, 1, 0)
            if kind in (0, 1, 3) and stream != self.stream:
                self.pending[stream].append(frame)
                continue
            assert kind != 7 and not (kind == 3 and stream == self.stream), (kind, stream, payload.hex())
            if stream == self.stream and kind in (0, 1):
                if kind == 0:
                    self.data.extend(payload)
                    if self.replenish_window and payload and not flags & 1:
                        update = struct.pack("!I", len(payload))
                        h2.send_frame(self.conn, 8, 0, 0, update)
                        h2.send_frame(self.conn, 8, 0, self.stream, update)
                self.ended = bool(flags & 1)
        return True


@contextmanager
def gateway(binary, origin, directory, middleware="", identity=None, accounting=None):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    config = directory / "gateway.acl"
    route_middleware = 'middlewares = ["check"]' if middleware else ""
    scheme = "https" if identity else "http"
    ingress_tls, upstream_ca = "", ""
    if identity:
        cert, key = identity
        ingress_tls = f'tls {{ cert_file = "{cert}" key_file = "{key}" }}'
        upstream_ca = f'tls_ca_file = "{cert}"'
    accounting_config = ""
    if accounting:
        accounting_config = f'''access_log {{ enabled = true file = "{accounting / 'access.jsonl'}" }}
managed {{ usage_spool {{ directory = "{accounting}" }} }}'''
    config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "grpc" {{ address = "127.0.0.1:{port}" {ingress_tls} }}
services "grpc" {{ load_balancer {{
    servers = [{{ url = "{scheme}://127.0.0.1:{origin.server_address[1]}" }}]
    {upstream_ca}
    request_timeout = "3s"
    stream_idle_timeout = "3s"
    stream_total_timeout = "8s"
}} }}
{middleware}
{accounting_config}
routers "grpc" {{ rule = "Path(`/grpc.Probe/Call`)" service = "grpc" {route_middleware} }}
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
                if identity:
                    context = ssl.create_default_context(cafile=str(cert))
                    context.set_alpn_protocols(["h2"])
                    conn.settimeout(3)
                    with context.wrap_socket(conn, server_hostname="127.0.0.1") as tls:
                        assert tls.selected_alpn_protocol() == "h2"
                        yield tls, port
                else:
                    yield conn, port
        finally:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def exercise(conn, port, origin):
    mode = origin.mode
    response_window = {"download_window": 0, "concurrent_window": 0, "large_response": 4096}.get(mode)
    client = Client(conn, port, response_window=response_window, replenish_window=mode == "large_response")
    client.start()
    if mode == "auth":
        assert client.until(lambda: client.ended) and b"basic auth failed" in client.data, client.data
        assert origin.upload.empty()
        return
    if mode == "body_limit":
        client.send(FIRST)
        assert not client.until(lambda: client.ended or bool(client.data), timeout=0.2)
        assert origin.upload.empty()
        client.send(SECOND, end=True)
        assert client.until(lambda: client.ended) and b"payload_too_large" in client.data, client.data
        assert origin.upload.empty()
        return
    if mode == "buffered_trailers":
        client.send(FIRST)
        assert not client.until(lambda: client.ended or bool(client.data), timeout=0.2)
        h2.send_frame(conn, 1, 5, client.stream, literal(b"x-fixture", b"finished"))
        assert client.until(lambda: client.ended) and client.data == FIRST, client.data
        assert origin.trailers.empty()
        return
    if mode == "queued_trailers":
        client.send(FIRST)
        assert client.until(lambda: client.data == FIRST)
        client.start(stream=3)
        client.send(SECOND)
        h2.send_frame(conn, 1, 5, client.stream, literal(b"x-fixture", b"finished"))
        client.focus(1)
        client.send(end=True)
        assert client.until(lambda: client.ended)
        client.focus(3)
        assert client.until(lambda: client.ended) and client.data == SECOND, client.data
        assert b"x-fixture" in origin.trailers.get(timeout=2)
        return
    if mode == "concurrent_window":
        client.send(FIRST, end=True)
        client.start(stream=3)
        client.send(SECOND, end=True)
        assert {origin.upload.get(timeout=2), origin.upload.get(timeout=2)} == {FIRST, SECOND}
        h2.send_frame(conn, 8, 0, 3, struct.pack("!I", len(SECOND)))
        assert client.until(lambda: client.ended) and client.data == SECOND
        assert all(frame[0] != 0 for frame in client.pending[1])
        client.focus(1)
        assert not client.until(lambda: bool(client.data) or client.ended, timeout=0.1)
        h2.send_frame(conn, 8, 0, 1, struct.pack("!I", len(FIRST)))
        assert client.until(lambda: client.ended) and client.data == FIRST
        return
    if mode == "concurrent_connection_window":
        client.send(FIRST)
        client.start(stream=3)
        client.send(SECOND)
        client.focus(1)
        assert {origin.upload.get(timeout=2), origin.upload.get(timeout=2)} == {FIRST, SECOND}

        def received_data():
            return len(client.data) + sum(len(frame[3]) for frame in client.pending[3] if frame[0] == 0)

        assert client.until(lambda: received_data() >= 65535) and received_data() == 65535
        assert not client.until(lambda: received_data() > 65535, timeout=0.1)
        h2.send_frame(conn, 8, 0, 0, struct.pack("!I", 2 * len(h2.LARGE_MESSAGE)))
        for stream in (1, 3):
            h2.send_frame(conn, 8, 0, stream, struct.pack("!I", len(h2.LARGE_MESSAGE)))
        assert client.until(lambda: len(client.data) == len(h2.LARGE_MESSAGE)) and client.data == h2.LARGE_MESSAGE
        client.send(end=True)
        assert client.until(lambda: client.ended)
        client.focus(3)
        assert client.until(lambda: len(client.data) == len(h2.LARGE_MESSAGE)) and client.data == h2.LARGE_MESSAGE
        client.send(end=True)
        assert client.until(lambda: client.ended)
        return
    if mode in ("concurrent", "concurrent_cancel"):
        client.send(FIRST)
        assert client.until(lambda: client.data == FIRST)
        client.start(stream=3)
        client.send(SECOND, end=mode == "concurrent")
        if mode == "concurrent":
            assert client.until(lambda: client.ended) and client.data == SECOND
            client.focus(1)
            client.send(SECOND, end=True)
            assert client.until(lambda: client.ended) and client.data == SECOND
        else:
            assert client.until(lambda: client.data == SECOND) and not client.ended
            h2.send_frame(conn, 3, 0, 1, struct.pack("!I", 8))
            assert origin.cancelled.wait(timeout=2)
            client.send(FIRST, end=True)
            assert client.until(lambda: client.ended) and client.data == SECOND + FIRST
        return
    client.send(FIRST)
    if mode == "large_response":
        assert client.until(lambda: len(client.data) >= len(h2.LARGE_MESSAGE))
        assert client.data == h2.LARGE_MESSAGE and not client.ended
        client.send(end=True)
        assert client.until(lambda: client.ended)
        return
    if mode == "upload_window":
        assert client.until(lambda: client.data == GREETING)
        assert origin.upload.empty()
        origin.grant_upload.set()
    if mode == "download_window":
        # Upload must continue while the origin's first reply is waiting on window credit.
        client.send(SECOND)
        assert origin.upload.get(timeout=2) == FIRST and origin.upload.get(timeout=2) == SECOND
        assert not client.until(lambda: bool(client.data), timeout=0.1)
        h2.send_frame(conn, 8, 0, client.stream, struct.pack("!I", len(FIRST + SECOND)))
        assert client.until(lambda: client.data == FIRST + SECOND)
    else:
        prefix = GREETING if mode == "upload_window" else b""
        assert client.until(lambda: client.data == prefix + FIRST)
        if mode == "cancel":
            h2.send_frame(conn, 3, 0, 1, struct.pack("!I", 8))
            assert origin.cancelled.wait(timeout=2)
            client.start(stream=3)
            client.send(SECOND, end=True)
            assert client.until(lambda: client.ended) and client.data == SECOND
            return
        client.send(SECOND)
        assert client.until(lambda: client.data == prefix + FIRST + SECOND)
    if mode == "trailers":
        h2.send_frame(conn, 1, 5, client.stream, literal(b"x-fixture", b"finished"))
        assert b"x-fixture" in origin.trailers.get(timeout=2)
    else:
        client.send(end=True)
    assert client.until(lambda: client.ended)


def run(binary, mode, directory, identity=None):
    middleware = {
        "body_limit": 'middlewares "check" { type = "body-limit" max_body_bytes = 8 }',
        "buffered_trailers": 'middlewares "check" { type = "body-limit" max_body_bytes = 64 }',
        "auth": 'middlewares "check" { kind = "basic_auth" credentials = "local-fixture:only" }',
    }.get(mode, "")
    accounting = Path(tempfile.mkdtemp(dir=directory, prefix="accounting-")) if mode == "concurrent" else None
    with h2.Server(("127.0.0.1", 0), Origin) as origin:
        if identity:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*identity)
            context.set_alpn_protocols(["h2"])
            origin.socket = context.wrap_socket(origin.socket, server_side=True)
        origin.mode, origin.errors = mode, Queue()
        origin.upload, origin.trailers = Queue(), Queue()
        origin.cancelled, origin.grant_upload = threading.Event(), threading.Event()
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            with gateway(binary, origin, directory, middleware, identity, accounting) as (conn, port):
                exercise(conn, port, origin)
                if accounting:
                    verify_accounting(accounting)
            assert origin.errors.empty(), list(origin.errors.queue)
        finally:
            origin.shutdown()
            thread.join()


def verify_accounting(directory):
    deadline = time.monotonic() + 2
    for name, size_field in (("access.jsonl", "bytes"), ("usage.jsonl", "egress_bytes")):
        path = directory / name
        while True:
            lines = path.read_text().splitlines() if path.exists() else []
            if len(lines) >= 2 or time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        events = [json.loads(line) for line in lines]
        assert sorted((record["status"], record[size_field]) for record in events) == [
            (200, len(SECOND)), (200, len(FIRST + SECOND))
        ], events
        if name == "usage.jsonl":
            assert all(record["requests"] == 1 for record in events), events


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda arg: str(Path(arg).resolve()))
    parser.add_argument("--tls", action="store_true", help="also test duplex gRPC with TLS on both hops")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        modes = ("interleaved", "download_window", "upload_window", "large_response", "trailers", "cancel",
                 "body_limit", "buffered_trailers", "queued_trailers", "auth", "concurrent", "concurrent_cancel",
                 "concurrent_window", "concurrent_connection_window")
        results = {}
        for mode in modes:
            try:
                run(options.binary, mode, directory)
            except Exception as error:
                raise AssertionError(f"gRPC duplex case {mode} failed") from error
            results[mode] = "passed"
        if options.tls:
            cert, key = directory / "cert.pem", directory / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                            "-subj", "/CN=grpc-fixture", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            for mode in ("interleaved", "download_window", "upload_window", "large_response", "trailers", "concurrent",
                         "concurrent_cancel", "concurrent_window"):
                try:
                    run(options.binary, mode, directory, (cert, key))
                except Exception as error:
                    raise AssertionError(f"TLS gRPC duplex case {mode} failed") from error
                results[f"tls_{mode}"] = "passed"
    print(json.dumps(results, indent=2))

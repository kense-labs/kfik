#!/usr/bin/env python3
"""Exercise MCP sessions and OpenAI metering on one HTTP/2 connection."""

from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gzip
from http.client import HTTPConnection
import json
from pathlib import Path
from queue import Queue
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

from grpc_forwarding import send_frame
from h2_route_policy import RecordingClient


SESSION = "origin-private-session"
MODEL = "relay-model"
USAGE = {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
FIRST_EVENT = b'data: {"delta":"hello"}\n\n'
LAST_EVENT = b'data: ' + json.dumps({"usage": USAGE}).encode() + b"\n\ndata: [DONE]\n\n"


def hpack_string(raw):
    if len(raw) < 127:
        return bytes((len(raw),)) + raw
    length = len(raw) - 127
    encoded = bytearray(b"\x7f")
    while length >= 128:
        encoded.append((length & 127) | 128)
        length >>= 7
    encoded.append(length)
    return bytes(encoded) + raw


def header_value(block, name):
    needle = b"\x00" + hpack_string(name)
    start = block.find(needle)
    if start < 0:
        return None
    start += len(needle)
    length = block[start]
    assert length < 128, "fixture expects complete HPACK strings without Huffman encoding"
    start += 1
    if length == 127:
        shift = 0
        while True:
            byte = block[start]
            start += 1
            length += (byte & 127) << shift
            if not byte & 128:
                break
            shift += 7
    return block[start:start + length]


def send_request(client, stream, path, data=None, headers=()):
    client.focus(stream)
    values = [(b":path", path.encode()), (b":authority", f"127.0.0.1:{client.port}".encode())]
    if data is not None:
        values.append((b"content-type", b"application/json"))
    values.extend(headers)
    block = b"\x82\x86" if data is None else b"\x83\x86"
    for name, value in values:
        block += b"\x00" + hpack_string(name) + hpack_string(value)
    send_frame(client.conn, 1, 5 if data is None else 4, stream, block)
    if data is not None:
        client.send(json.dumps(data).encode(), end=True)


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/mcp/rpc":
            upstream_session = self.headers.get("Mcp-Session-Id")
            self.server.mcp_calls.put(upstream_session)
            if body["method"] == "initialize":
                self.server.initializing.set()
                assert self.server.mcp_release.wait(5)
            self.respond(json.dumps({"session": upstream_session}).encode(), session=SESSION)
        elif body.get("stream"):
            cancel = body["messages"][0]["content"] == "cancel"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(FIRST_EVENT + LAST_EVENT)))
            self.end_headers()
            self.wfile.write(FIRST_EVENT)
            self.wfile.flush()
            if cancel:
                self.connection.settimeout(5)
                try:
                    self.connection.recv(1)
                except ConnectionResetError:
                    pass
                self.server.stream_closed.set()
                self.close_connection = True
            elif self.server.stream_release.wait(5):
                self.wfile.write(LAST_EVENT)
        elif body["messages"][0]["content"] == "compressed":
            self.respond(json.dumps({"usage": USAGE, "padding": "z" * 4096}).encode())
        else:
            self.respond(json.dumps({"usage": USAGE}).encode())

    def respond(self, body, session=None):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if session:
            self.send_header("Mcp-Session-Id", session)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def chat(content, stream=False):
    return {"model": MODEL, "stream": stream, "messages": [{"role": "user", "content": content}], "max_tokens": 8}


def expect_health(client, stream):
    send_request(client, stream, "/healthz")
    assert client.until(lambda: client.ended) and json.loads(client.data) == {"status": "ok"}


def verify(client, origin, directory):
    send_request(client, 1, "/mcp/rpc", {"jsonrpc": "2.0", "method": "initialize", "id": 1})
    assert origin.initializing.wait(2)
    send_request(client, 3, "/v1/chat/completions", chat("json"))
    assert client.until(lambda: client.ended) and json.loads(client.data) == {"usage": USAGE}
    assert not client.pending[1], "MCP initialized before the origin was released"
    origin.mcp_release.set()
    client.focus(1)
    assert client.until(lambda: client.ended)
    signed = header_value(client.response_headers[1][0], b"mcp-session-id")
    assert signed and signed != SESSION.encode() and signed.count(b".") == 2
    assert origin.mcp_calls.get(timeout=2) is None

    follow_up = {"jsonrpc": "2.0", "method": "tools/list", "id": 2}
    send_request(client, 5, "/mcp/rpc", follow_up, [(b"mcp-session-id", signed)])
    assert client.until(lambda: client.ended) and json.loads(client.data)["session"] == SESSION
    assert origin.mcp_calls.get(timeout=2) == SESSION
    send_request(client, 7, "/mcp/other", follow_up, [(b"mcp-session-id", signed)])
    assert client.until(lambda: client.ended) and json.loads(client.data)["error"]["code"] == "mcp_session_invalid"
    assert origin.mcp_calls.empty()

    send_request(client, 9, "/v1/chat/completions", chat("sse", True))
    assert client.until(lambda: client.data == FIRST_EVENT) and not client.ended
    expect_health(client, 11)
    origin.stream_release.set()
    client.focus(9)
    assert client.until(lambda: client.ended) and client.data == LAST_EVENT

    send_request(client, 13, "/v1/chat/completions", chat("cancel", True))
    assert client.until(lambda: client.data == FIRST_EVENT)
    send_frame(client.conn, 3, 0, 13, b"\x00\x00\x00\x08")
    assert origin.stream_closed.wait(2)
    send_request(client, 15, "/v1/chat/completions", chat("after cancel"))
    assert client.until(lambda: client.ended) and json.loads(client.data) == {"usage": USAGE}


    send_request(client, 17, "/v1/chat/completions", chat("compressed"),
                 [(b"accept-encoding", b"gzip")])
    assert client.until(lambda: client.ended) and json.loads(gzip.decompress(client.data))["usage"] == USAGE
    # The service allows one request. END_STREAM precedes final accounting.
    # An access record is written just before releasing the permit. A health
    # request on the same connection can only run once that handler returns.
    access = directory / "access.jsonl"
    until = time.monotonic() + 2
    while True:
        data = access.read_bytes() if access.exists() else b""
        records = [json.loads(line) for line in data.split(b"\n")[:-1] if line]
        if sum(record["path"] == "/v1/chat/completions" for record in records) >= 5:
            break
        assert time.monotonic() < until, records
        time.sleep(0.002)
    expect_health(client, 19)
    http = HTTPConnection("127.0.0.1", client.port, timeout=3)
    try:
        http.request("POST", "/v1/chat/completions", json.dumps(chat("compressed")),
                     {"Accept-Encoding": "gzip", "Content-Type": "application/json"})
        reply = http.getresponse()
        assert reply.status == 200 and reply.getheader("Content-Encoding") == "gzip", (reply.status, reply.getheaders())
        assert json.loads(gzip.decompress(reply.read()))["usage"] == USAGE
    finally:
        http.close()


def verify_usage(directory):
    until = time.monotonic() + 2
    while True:
        path = directory / "usage.jsonl"
        usage = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        access = directory / "access.jsonl"
        records = [json.loads(line) for line in access.read_text().splitlines()] if access.exists() else []
        openai = [record for record in records if record["path"] == "/v1/chat/completions"]
        if (len(usage) >= 8 and len(openai) >= 6) or time.monotonic() >= until:
            break
        time.sleep(0.01)
    assert len(usage) == 8, usage
    assert len(openai) == 6, records
    billed = [(r["prompt_tokens"], r["completion_tokens"]) for r in usage]
    assert sorted(billed) == [(0, 0)] * 3 + [(3, 2)] * 5, billed
    totals = sorted((r["prompt_tokens"], r["completion_tokens"], r["status"]) for r in openai)
    assert totals == [(0, 0, 200)] + [(3, 2, 200)] * 5, totals
    print("PASS HTTP/1.1 and HTTP/2 gzip responses preserve metered token counts")


def main(binary):
    with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as backend:
        directory = Path(work)
        key = directory / "signing.pem"
        # RFC 8410 PKCS#8 encoding for a freshly generated Ed25519 seed.
        der = bytes.fromhex("302e020100300506032b657004220420") + secrets.token_bytes(32)
        encoded = b64encode(der)
        key.write_bytes(b"-----BEGIN PRIVATE KEY-----\n" + encoded[:64] + b"\n" + encoded[64:] +
                        b"\n-----END PRIVATE KEY-----\n")
        key.chmod(0o600)
        backend.mcp_calls = Queue()
        backend.initializing, backend.mcp_release = threading.Event(), threading.Event()
        backend.stream_release, backend.stream_closed = threading.Event(), threading.Event()
        server = threading.Thread(target=backend.serve_forever)
        server.start()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = directory / "gateway.acl"
        config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
access_log {{ enabled = true file = "{directory / 'access.jsonl'}" }}
managed {{
  usage_spool {{ directory = "{directory}" }}
  platform {{ signing_key_file = "{key}" signing_kid = "session-test" issuer = "urn:plat:identity:test" }}
}}
services "mcp" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{backend.server_port}" }}] }} }}
services "model" {{
  max_tpm = 1000
  scaling {{ container_concurrency = 1 }}
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{backend.server_port}" }}] }}
}}
routers "mcp" {{ rule = "PathPrefix(`/mcp/`)" service = "mcp" }}
middlewares "zip" {{ type = "compress" min_size = 256 }}
routers "model" {{ rule = "Path(`/v1/chat/completions`)" service = "model" middlewares = ["zip"] }}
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
                        verify(RecordingClient(conn, port), backend, directory)
                        verify_usage(directory)
                finally:
                    backend.mcp_release.set()
                    backend.stream_release.set()
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        finally:
            backend.shutdown()
            server.join()
    print("PASS: h2_metered_relay")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))

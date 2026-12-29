"""Inspect actual HTTP/1 response bytes and representation metadata."""
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gzip
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import zlib

from listener_reload import free_port, start_server, wait_for, tcp_listening
from provider_listeners import launch

DATA = b"compressible test document\n" * 500


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path
        self.send_response(206 if path == "/partial" else 200)
        self.send_header("Content-Length", str(len(DATA)))
        self.send_header("Content-Type", "image/png" if path == "/png" else "application/problem+json; charset=utf-8")
        self.send_header("ETag", '"origin"')
        self.send_header("Content-Digest", "fixture")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Vary", "Origin, Accept-Encoding" if path == "/vary" else "Origin")
        if path == "/protected":
            self.send_header("Cache-Control", "private, no-transform")
        if path == "/range":
            self.send_header("Content-Range", f"bytes 0-{len(DATA)-1}/{len(DATA)}")
        self.end_headers()
        self.wfile.write(DATA)

    def log_message(self, *_):
        pass


def exercise(binary, temp, stack):
    upstream = start_server(stack, ThreadingHTTPServer, Origin)
    port = free_port(socket.SOCK_STREAM)
    config = temp / "compression.acl"
    config.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
services "origin" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{upstream}" }}] }} }}
middlewares "zip" {{ type = "compress" min_size = 64 level = 6 }}
routers "everything" {{ rule = "PathPrefix(`/`)" service = "origin" middlewares = ["zip"] }}
''')
    launch(stack, binary, config)
    wait_for(lambda: tcp_listening(port), "gateway startup")

    def check(path, preferences, expected):
        with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
            client.putrequest("GET", path, skip_accept_encoding=True)
            for entry in preferences:
                client.putheader("Accept-Encoding", entry)
            if path == "/request-range":
                client.putheader("Range", "bytes=0-10")
            if path == "/request-no-transform":
                client.putheader("Cache-Control", "no-transform")
            client.endheaders()
            response = client.getresponse()
            data = response.read()
            encoding = response.getheader("Content-Encoding")
            assert response.status == (206 if path == "/partial" else 200)
            assert encoding == expected, (path, preferences, expected, encoding)
            assert int(response.getheader("Content-Length")) == len(data)
            vary = [v.strip().lower() for v in response.getheader("Vary", "").split(",")]
            assert vary.count("origin") == 1
            if path in ("/", "/vary"):
                assert vary.count("accept-encoding") == 1, vary
            if encoding:
                if encoding == "gzip":
                    decoded = gzip.decompress(data)
                elif encoding == "br":
                    decoded = subprocess.run(
                        ["brotli", "--decompress", "--stdout"],
                        input=data,
                        stdout=subprocess.PIPE,
                        check=True,
                    ).stdout
                else:
                    decoded = zlib.decompress(data)
                assert decoded == DATA
                assert response.getheader("ETag") == 'W/"origin"'
                assert response.getheader("Content-Digest") is None
                assert response.getheader("Accept-Ranges") is None
            else:
                assert data == DATA and response.getheader("ETag") == '"origin"'
                assert response.getheader("Content-Digest") == "fixture"

    for preferences, expected in (
        (["gzip;q=0.1, deflate;q=0.9"], None),
        (["deflate;q=0.5, gzip;q=0.5"], None),
        (["gzip;Q=0, deflate"], "deflate"),
        (["gzip;q=0.8, identity;q=1"], None),
        (["gzip;q=0.8"], None),
        (["br;q=0.9"], None),
        (["gzip;q=0", "deflate"], "deflate"),
        (["gzip;q=0, gzip;q=1"], "gzip"),
        (["deflate;q=1.001, gzip;q=0"], None),
        (["gzip;q=bad"], None),
        (["gzip;q=0, deflate;q=0, br;q=0, *;q=1"], None),
        (["*;q=1"], "br"),
        (["*;q=0, gzip;q=0.5"], "gzip"),
        (["*;q=0, gzip;q=0.5, identity;q=1"], None),
        (["br;q=0, gzip;q=0, *;q=0.2"], None),
        (["br;q=0, gzip;q=0, *;q=0.2, identity;q=0"], "deflate"),
        (["gzip;q=0.8, identity;q=0"], "gzip"),
        ([], None),
    ):
        check("/", preferences, expected)
    check("/vary", ["gzip"], "gzip")
    for path in ("/partial", "/range", "/request-range", "/request-no-transform", "/protected", "/png"):
        check(path, ["gzip"], None)
    print("PASS compression checks covering quality, duplicate headers, ranges, metadata and no-transform")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        exercise(Path(sys.argv[1]).resolve(), Path(tmp), stack)

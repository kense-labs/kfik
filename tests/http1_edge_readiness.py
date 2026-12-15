#!/usr/bin/env python3
"""Check that HTTP/1.1 uploads and WebSockets leave other requests runnable."""

import argparse
from base64 import b64encode
from contextlib import ExitStack, closing
from hashlib import sha1
from http.client import HTTPConnection, HTTPSConnection, parse_headers
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
from queue import Queue
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import subprocess
import sys
import tempfile
from threading import Event
import time

from http1_active_connections import can_connect
from http1_upstream_readiness import serve
from listener_reload import free_port, wait_for


CONNECTIONS = 20
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class OriginServer(ThreadingHTTPServer):
    request_queue_size = 64

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Origin)
        self.upgrades = Queue()
        self.release = Event()

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        self.reply(self.rfile.read(int(self.headers["Content-Length"])))

    def do_GET(self):
        if self.path != "/ws":
            self.reply(b"ready")
            return
        self.close_connection = True
        self.server.upgrades.put(True)
        if not self.server.release.wait(8):
            return
        accept = b64encode(sha1(self.headers["Sec-WebSocket-Key"].encode() + GUID).digest())
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                         b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept +
                         b"\r\n\r\n\x81\x05hello")
        while True:
            lead = self.rfile.read(2)
            if not lead:
                return
            assert len(lead) == 2 and lead[1] & 0x80
            mask = self.rfile.read(4)
            size = lead[1] & 0x7f
            assert size < 126
            data = self.rfile.read(size)
            assert len(data) == size
            self.wfile.write(bytes([lead[0], size]) + bytes(byte ^ mask[i % 4] for i, byte in enumerate(data)))
            if lead[0] & 0x0f == 8:
                return

    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class EchoServer(ThreadingTCPServer):
    request_queue_size = 64
    daemon_threads = True


class TcpEcho(BaseRequestHandler):
    def handle(self):
        self.server.arrivals.put(True)
        try:
            while True:
                data = self.request.recv(16384)
                if not data:
                    return
                self.request.sendall(data)
        except ConnectionError:
            pass


def read_response(reader):
    line = reader.readline()
    assert line.startswith(b"HTTP/1.1 "), line
    return int(line.split()[1]), parse_headers(reader)


def send_frame(peer, message, code=0x81):
    mask = os.urandom(4)
    peer.sendall(bytes([code, len(message) | 0x80]) + mask +
                 bytes(byte ^ mask[i % 4] for i, byte in enumerate(message)))


def exercise(binary, scenario, observe_only, use_tls):
    with tempfile.TemporaryDirectory(prefix="kgw-http1-edge-") as work, ExitStack() as stack:
        origin = OriginServer()
        tls = None
        entrypoint_tls = ""
        origin_tls = ""
        origin_scheme = "http"
        stream_config = ""
        websocket_config = ""
        if scenario == "tcp":
            stream_port = free_port(socket.SOCK_STREAM)
            tcp_origin = EchoServer(("127.0.0.1", 0), TcpEcho)
            tcp_origin.arrivals = Queue()
            serve(stack, tcp_origin)
            stream_config = f"""
entrypoints "stream" {{ address = "127.0.0.1:{stream_port}" protocol = "tcp" }}
routers "stream" {{ rule = "HostSNI(`*`)" service = "echo" entrypoints = ["stream"] }}
services "echo" {{ load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{tcp_origin.server_address[1]}" }}] }} }}
"""
        if use_tls:
            cert, key = Path(work) / "cert.pem", Path(work) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(cert, key)
            server_tls.set_alpn_protocols(["http/1.1"])
            origin.socket = server_tls.wrap_socket(origin.socket, server_side=True)
            tls = ssl.create_default_context(cafile=str(cert))
            tls.set_alpn_protocols(["http/1.1"])
            entrypoint_tls = f'tls {{ cert_file = "{cert}" key_file = "{key}" }}'
            origin_tls = f'tls_ca_file = "{cert}"'
            origin_scheme = "https"
            if scenario == "tcp-sni":
                stream_port = free_port(socket.SOCK_STREAM)
                stream_config = f"""
entrypoints "stream" {{ address = "127.0.0.1:{stream_port}" protocol = "tcp" }}
routers "stream" {{ rule = "HostSNI(`localhost`)" service = "origin" entrypoints = ["stream"] }}
"""
        serve(stack, origin)
        if scenario == "websocket":
            websocket_scheme = "wss" if use_tls else "ws"
            websocket_config = f"""
routers "websocket" {{ rule = "Path(`/ws`)" service = "websocket-origin" priority = 1000 }}
services "websocket-origin" {{
  load_balancer {{ servers = [{{ url = "{websocket_scheme}://127.0.0.1:{origin.server_port}" }}] {origin_tls} }}
}}
"""
        port = free_port(socket.SOCK_STREAM)
        acl = Path(work) / "gateway.acl"
        acl.write_text(f"""
shutdown_timeout_secs {{ shutdown_timeout_secs = 2 }}
entrypoints "web" {{ address = "127.0.0.1:{port}" {entrypoint_tls} }}
routers "all" {{ rule = "PathPrefix(`/`)" service = "origin" }}
services "origin" {{
  load_balancer {{ servers = [{{ url = "{origin_scheme}://127.0.0.1:{origin.server_port}" }}] {origin_tls} }}
}}
{stream_config}
{websocket_config}
""")
        log = Path(work) / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([binary, "--config", str(acl)], cwd=work, stdout=output, stderr=output)

        def check_ready(label):
            start = time.monotonic()
            connection = HTTPSConnection("127.0.0.1", port, timeout=0.7, context=tls) if tls else HTTPConnection("127.0.0.1", port, timeout=0.7)
            with closing(connection) as client:
                try:
                    client.request("GET", "/ready")
                    response = client.getresponse()
                    status = response.status
                    assert response.read() == b"ready"
                except socket.timeout:
                    status = "timeout"
            print(f"{label}{' over TLS' if tls else ''}: fresh request {status} after {(time.monotonic() - start) * 1000:.2f} ms", flush=True)
            if not observe_only:
                assert status == 200, label

        def connect():
            peer = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=4))
            if tls:
                peer = stack.enter_context(tls.wrap_socket(peer, server_hostname="localhost"))
            return peer

        try:
            wait_for(lambda: can_connect(port), "gateway did not listen")
            if scenario == "tcp":
                clients = [stack.enter_context(socket.create_connection(("127.0.0.1", stream_port), timeout=3))
                           for _ in range(CONNECTIONS)]
                for peer in clients:
                    peer.sendall(b"ready")
                if observe_only:
                    time.sleep(0.4)
                    print(f"Open TCP relays: {tcp_origin.arrivals.qsize()}/{CONNECTIONS}", flush=True)
                else:
                    for _ in clients:
                        assert tcp_origin.arrivals.get(timeout=3)
                check_ready("established layer 4 TCP relays")
                if not observe_only:
                    for peer in clients:
                        peer.sendall(b"tcp")
                        with peer.makefile("rb") as reader:
                            assert reader.read(8) == b"readytcp"
                            peer.shutdown(socket.SHUT_WR)
                            assert reader.read(1) == b""
                return
            if scenario in ("handshake", "tcp-sni"):
                assert tls is not None
                handshake_port = stream_port if scenario == "tcp-sni" else port
                mode = "HostSNI passthrough" if scenario == "tcp-sni" else "TLS termination"
                handshakes = []
                for _ in range(CONNECTIONS):
                    peer = stack.enter_context(socket.create_connection(("127.0.0.1", handshake_port), timeout=4))
                    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
                    session = tls.wrap_bio(incoming, outgoing, server_hostname="localhost")
                    try:
                        session.do_handshake()
                    except ssl.SSLWantReadError:
                        hello = outgoing.read()
                    else:
                        raise AssertionError("expected ClientHello before the handshake could complete")
                    peer.sendall(hello[:7])
                    handshakes.append((peer, session, incoming, outgoing, hello[7:]))
                time.sleep(0.25)
                check_ready(f"partial ClientHello on 20 connections ({mode})")
                if not observe_only:
                    for peer, session, incoming, outgoing, remaining in handshakes:
                        peer.sendall(remaining)
                        while True:
                            try:
                                session.do_handshake()
                                peer.sendall(outgoing.read())
                                break
                            except ssl.SSLWantReadError:
                                peer.sendall(outgoing.read())
                                data = peer.recv(16384)
                                assert data
                                incoming.write(data)
                        assert session.selected_alpn_protocol() == "http/1.1"
                        session.write(b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        peer.sendall(outgoing.read())
                        reply = b""
                        while not reply.endswith(b"\r\n\r\nready"):
                            try:
                                data = session.read(16384)
                            except ssl.SSLWantReadError:
                                received = peer.recv(16384)
                                assert received
                                incoming.write(received)
                                continue
                            assert data
                            reply += data
                        assert reply.startswith(b"HTTP/1.1 200 ")
                return
            clients = [connect() for _ in range(CONNECTIONS)]
            if scenario == "upload":
                for peer in clients:
                    peer.sendall(b"POST /upload HTTP/1.1\r\nHost: localhost\r\n"
                                 b"Content-Length: 4\r\nExpect: 100-continue\r\n\r\nh")
                readers = {peer: stack.enter_context(peer.makefile("rb")) for peer in clients}
                awaiting = set(clients)
                until = time.monotonic() + (0.4 if observe_only else 3)
                while awaiting and time.monotonic() < until:
                    readable, _, _ = select.select(awaiting, [], [], max(0, until - time.monotonic()))
                    for peer in readable:
                        assert read_response(readers[peer])[0] == 100
                        awaiting.remove(peer)
                print(f"Uploads acknowledged: {CONNECTIONS - len(awaiting)}/{CONNECTIONS}", flush=True)
                if not observe_only:
                    assert not awaiting
                check_ready("partial HTTP/1.1 uploads")
                if observe_only:
                    return
                for peer, reader in readers.items():
                    peer.sendall(b"ereGET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    status, headers = read_response(reader)
                    assert status == 200 and reader.read(int(headers["Content-Length"])) == b"here"
                    status, headers = read_response(reader)
                    assert status == 200 and reader.read(int(headers["Content-Length"])) == b"ready"
                with connect() as peer, peer.makefile("rb") as reader:
                    peer.sendall(b"POST /upload HTTP/1.1\r\nHost: localhost\r\n"
                                 b"Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n")
                    assert read_response(reader)[0] == 100
                    for part in (b"2;part=1\r\nhe\r", b"\n2\r\n", b"re\r\n0\r\nX-End: done\r\n\r\n"):
                        peer.sendall(part)
                        time.sleep(0.025)
                    status, headers = read_response(reader)
                    assert status == 200 and reader.read(int(headers["Content-Length"])) == b"here"
                return

            key = b64encode(os.urandom(16))
            upgrade = (b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                       b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + b"\r\n\r\n")
            for peer in clients:
                peer.sendall(upgrade)
            if observe_only:
                time.sleep(0.4)
                print(f"Upgrades received: {origin.upgrades.qsize()}/{CONNECTIONS}", flush=True)
            else:
                for _ in clients:
                    assert origin.upgrades.get(timeout=3)
            check_ready("pending WebSocket upgrades")
            if observe_only:
                return
            origin.release.set()
            readers = [stack.enter_context(peer.makefile("rb")) for peer in clients]
            for reader in readers:
                status, headers = read_response(reader)
                assert status == 101
                assert headers["Sec-WebSocket-Accept"] == b64encode(sha1(key + GUID).digest()).decode()
                assert reader.read(7) == b"\x81\x05hello"
            check_ready("established WebSockets")
            for peer, reader in zip(clients, readers):
                send_frame(peer, b"echo")
                assert reader.read(6) == b"\x81\x04echo"
                send_frame(peer, b"\x03\xe8", code=0x88)
                assert reader.read(4) == b"\x88\x02\x03\xe8"
        except Exception:
            print(log.read_text(), flush=True)
            raise
        finally:
            origin.release.set()
            if gateway.poll() is None:
                gateway.terminate()
                try:
                    gateway.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gateway.kill()
                    gateway.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda name: str(Path(name).resolve()))
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--scenario", choices=["upload", "websocket", "handshake", "tcp", "tcp-sni"])
    args = parser.parse_args()
    scenarios = ("upload", "websocket", "handshake", "tcp-sni") if args.tls else ("upload", "websocket", "tcp")
    for scenario in (args.scenario,) if args.scenario else scenarios:
        exercise(args.binary, scenario, args.observe, args.tls)

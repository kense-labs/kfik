"""Hold live protocol exchanges over SIGTERM. Each case owns a separate gateway."""
from contextlib import contextmanager, ExitStack
import http.client
from pathlib import Path
from queue import Queue
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time

import grpc_duplex as grpc
from grpc_forwarding import Server, read_exact
from h2_http_relay import request
from http3_quic_e2e import gen_cert, start_backend
from listener_reload import TcpHandler, start_server
from websocket_fragment_and_ping_e2e import start_ws_echo_server, ws_decode_frame, ws_encode_frame, wait_port


HOST = "127.0.0.1"


@contextmanager
def proxy(binary, origin, protocol="http", timeout=3):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        config = root / "gateway.acl"
        # Keep the TCP readiness port distinct from the UDP data port.
        with socket.socket() as reservation:
            reservation.bind((HOST, 0))
            port = reservation.getsockname()[1]
            web = port
            settings = ""
            if protocol == "udp":
                with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as other:
                    other.bind((HOST, 0))
                    web = other.getsockname()[1]
                    udp.bind((HOST, port))
                settings = f'entrypoints "health" {{ address = "{HOST}:{web}" }}'
            if protocol == "http3":
                cert, key = gen_cert(root, "default", "localhost")
                settings = f'http3 = true tls {{ cert_file = "{cert}" key_file = "{key}" }}'
        scheme = protocol if protocol in ("tcp", "udp") else "http"
        transport = f'protocol = "{protocol}"' if scheme != "http" else settings
        config.write_text(f'''
mode {{ kind = "standalone" }}
shutdown_timeout_secs {{ shutdown_timeout_secs = {timeout} }}
{settings if protocol == "udp" else ""}
entrypoints "edge" {{ address = "{HOST}:{port}" {transport} }}
services "backend" {{ load_balancer {{ servers = [{{ url = "{scheme}://{HOST}:{origin}" }}] }} }}
routers "edge" {{ entrypoints = ["edge"] rule = "PathPrefix(`/`)" service = "backend" }}
''')
        proc = stack.enter_context(subprocess.Popen([binary, "--config", config], cwd=root))
        try:
            wait_port(web, timeout=6)
            yield proc, port, web
            assert proc.wait(timeout=timeout + 2) == 0
        finally:
            if proc.poll() is None:
                proc.kill()


def stop(proc, port):
    start = time.monotonic()
    proc.terminate()
    while time.monotonic() - start < 2:
        try:
            with socket.create_connection((HOST, port), timeout=.1):
                pass
        except (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            # A listener can reset or briefly stop servicing readiness
            # connections while it is being retired. Treat that race like
            # refusal, but still require the gateway process to remain alive
            # for the outstanding transfer.
            assert proc.poll() is None, "gateway exited with work outstanding"
            return start
        time.sleep(.01)
    raise AssertionError("listener kept accepting new connections")


def tcp(binary):
    with ExitStack() as stack:
        origin = start_server(stack, socketserver.ThreadingTCPServer, TcpHandler)
        with proxy(binary, origin, "tcp", timeout=2) as (proc, port, _):
            with socket.create_connection((HOST, port), timeout=4) as conn:
                conn.sendall(b"ready")
                assert read_exact(conn, 5) == b"ready"
                start = stop(proc, port)
                conn.sendall(b"tail")
                assert read_exact(conn, 4) == b"tail"
                # Keep the tunnel open. The global deadline must retire it.
                assert conn.recv(1) == b""
                assert 1.8 <= time.monotonic() - start < 4


def udp(binary):
    with socket.socket(type=socket.SOCK_DGRAM) as origin, socket.socket(type=socket.SOCK_DGRAM) as client:
        origin.bind((HOST, 0))
        origin.settimeout(2)
        client.settimeout(2)
        with proxy(binary, origin.getsockname()[1], "udp", timeout=1) as (proc, port, web):
            client.sendto(b"pending", (HOST, port))
            data, addr = origin.recvfrom(128)
            assert data == b"pending"
            stop(proc, web)
            client.sendto(b"late", (HOST, port))
            origin.sendto(b"reply", addr)
            assert client.recvfrom(128) == (b"reply", (HOST, port))
            assert proc.wait(timeout=2) == 0
            origin.setblocking(False)
            try:
                packet = origin.recv(128)
            except BlockingIOError:
                return
            raise AssertionError(packet)


def _assert_udp_client_datagram_not_forwarded(origin):
    previous_timeout = origin.gettimeout()
    origin.settimeout(.2)
    try:
        try:
            packet, _ = origin.recvfrom(128)
        except socket.timeout:
            return
        raise AssertionError(f"new datagram reached upstream during drain: {packet!r}")
    finally:
        origin.settimeout(previous_timeout)


def _udp_delayed_reply(binary, delay, expect_reply):
    with socket.socket(type=socket.SOCK_DGRAM) as origin, socket.socket(type=socket.SOCK_DGRAM) as client:
        origin.bind((HOST, 0))
        origin.settimeout(2)
        client.settimeout(2)
        # The one-second process deadline must be longer than the 750 ms
        # reply case and must still close before the 1.1 s late-reply case.
        with proxy(binary, origin.getsockname()[1], "udp", timeout=1) as (proc, port, web):
            client.sendto(b"pending", (HOST, port))
            data, addr = origin.recvfrom(128)
            assert data == b"pending"
            started = stop(proc, web)
            client.sendto(b"late", (HOST, port))
            _assert_udp_client_datagram_not_forwarded(origin)
            time.sleep(max(0, started + delay - time.monotonic()))
            actual = time.monotonic() - started
            if expect_reply and actual >= 1:
                raise TimeoutError(f"test missed UDP drain window: {actual:.3f}s")
            origin.sendto(b"reply", addr)
            print(f"UDP drain target={delay:.3f}s actual={actual:.3f}s")
            if expect_reply:
                assert client.recvfrom(128) == (b"reply", (HOST, port))
            else:
                client.settimeout(.4)
                try:
                    packet, _ = client.recvfrom(128)
                except socket.timeout:
                    pass
                else:
                    raise AssertionError(f"reply crossed shutdown deadline: {packet!r}")
            assert proc.wait(timeout=2) == 0
            elapsed = time.monotonic() - started
            if expect_reply:
                assert elapsed >= delay and elapsed < 1.8, elapsed
            else:
                assert elapsed >= .8 and elapsed < 2, elapsed


def udp_delayed(binary):
    _udp_delayed_reply(binary, .75, True)


def udp_deadline(binary):
    _udp_delayed_reply(binary, 1.1, False)


def websocket(binary):
    origin, done, listener = start_ws_echo_server()
    try:
        with proxy(binary, origin) as (proc, port, _), socket.create_connection((HOST, port), timeout=4) as conn:
            conn.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                         b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
            head = bytearray()
            while not head.endswith(b"\r\n\r\n"):
                head.extend(read_exact(conn, 1))
                assert len(head) < 4096
            assert head.startswith(b"HTTP/1.1 101 ")
            conn.sendall(ws_encode_frame(1, b"ready", masked=True))
            assert ws_decode_frame(conn) == (True, 1, b"ready")
            stop(proc, port)
            conn.sendall(ws_encode_frame(8, b"\x03\xe8", masked=True))
            assert ws_decode_frame(conn) == (True, 8, b"\x03\xe8")
    finally:
        done.set()
        listener.close()


def goaway(client, last):
    deadline = time.monotonic() + 2
    while True:
        frame = client.next_frame(deadline)
        assert frame is not None, "missing GOAWAY"
        kind, _, stream, data = frame
        if kind == 7:
            assert stream == 0 and data[:8] == struct.pack("!II", last, 0)
            return
        assert kind in (4, 8), frame


def duplex(binary):
    with Server((HOST, 0), grpc.Origin) as origin:
        origin.mode = "interleaved"
        origin.upload, origin.errors = Queue(), Queue()
        origin.cancelled, origin.grant_upload = Event(), Event()
        thread = Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            with proxy(binary, origin.server_address[1]) as (proc, port, _), socket.create_connection((HOST, port), timeout=4) as conn:
                client = grpc.Client(conn, port)
                client.start()
                client.send(grpc.FIRST)
                assert client.until(lambda: client.data == grpc.FIRST)
                stop(proc, port)
                goaway(client, 1)
                client.send(grpc.SECOND, end=True)
                assert client.until(lambda: client.ended) and client.data == grpc.FIRST + grpc.SECOND
                assert origin.errors.empty(), list(origin.errors.queue)
        finally:
            origin.shutdown()
            thread.join()


def http_drain(binary, version):
    backend, upstream = start_backend("drain")
    try:
        with proxy(binary, upstream, version) as (proc, port, _):
            if version == "http1":
                client = http.client.HTTPConnection(HOST, port, timeout=4)
                try:
                    client.request("GET", "/stream/fast")
                    assert b"fast" in client.getresponse().read()
                    same = client.sock
                    client.request("GET", "/stream/gated")
                    response = client.getresponse()
                    assert same is not None and client.sock is same
                    assert response.read(13) == b"data: first\n\n"
                    stop(proc, port)
                    backend.release_tail.set()
                    assert response.read() == b"data: second\n\n"
                    assert same.recv(1) == b""
                finally:
                    client.close()
            elif version == "http2":
                with socket.create_connection((HOST, port), timeout=4) as conn:
                    client = grpc.Client(conn, port)
                    request(client, 1, "/stream/gated")
                    assert client.until(lambda: client.data == b"data: first\n\n")
                    stop(proc, port)
                    goaway(client, 1)
                    first = bytes(client.data)
                    request(client, 3, "/stream/fast")
                    deadline = time.monotonic() + 2
                    while True:
                        frame = client.next_frame(deadline)
                        assert frame is not None, "missing REFUSED_STREAM for late request"
                        if frame[0] == 3:
                            assert frame == (3, 0, 3, struct.pack("!I", 7))
                            break
                        assert frame[0] in (4, 8), frame
                    client.focus(1)
                    backend.release_tail.set()
                    assert client.until(lambda: client.ended)
                    assert first + client.data == b"data: first\n\ndata: second\n\n"
    finally:
        backend.release_tail.set()
        backend.shutdown()
        backend.server_close()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions must be enabled")
    for case in (sys.argv[2:] or ["http1", "http2", "duplex", "websocket", "tcp", "udp", "udp_delayed", "udp_deadline"]):
        binary = str(Path(sys.argv[1]).resolve())
        if case in ("http1", "http2"):
            http_drain(binary, case)
        else:
            {"duplex": duplex, "websocket": websocket, "tcp": tcp, "udp": udp,
             "udp_delayed": udp_delayed, "udp_deadline": udp_deadline}[case](binary)
        print("PASS graceful drain", case, flush=True)

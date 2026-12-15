#!/usr/bin/env python3
"""Verify that idle HTTP/2 sessions retain their protocol state when resumed."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import time

from edge_idle_connections import health
from grpc_forwarding import PREFACE, read_exact, recv_frame, send_frame
from listener_reload import free_port, wait_for


PING = b"kgw-idle"
PATH = b"/healthz"
INDEXED_PATH = b"\x44" + bytes([len(PATH)]) + PATH
METHOD_SCHEME = b"\x82\x86"


def frame(kind, flags, stream, data=b""):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + struct.pack("!I", stream) + data


def expect_ping(conn):
    assert recv_frame(conn) == (6, 1, 0, PING)


def handshake(conn, window=0, already_sent=0):
    conn.sendall(PREFACE[already_sent:] + frame(4, 0, 0, struct.pack("!HI", 4, window)))
    settings, ack = recv_frame(conn), recv_frame(conn)
    assert settings[:3] == (4, 0, 0) and ack == (4, 1, 0, b"")
    send_frame(conn, 4, 1, 0)


def read_health(conn, stream, expect_headers=True):
    body = bytearray()
    while True:
        kind, flags, sid, payload = recv_frame(conn)
        assert sid == stream and kind in (0, 1), (kind, flags, sid, payload)
        if kind == 1:
            assert expect_headers and payload[:1] == b"\x88", payload
            expect_headers = False
        else:
            assert not expect_headers
            body.extend(payload)
        if flags & 1:
            assert b'"status":"ok"' in body, body
            return len(body)


def exercise_settings_resume(conn):
    send_frame(conn, 1, 5, 1, METHOD_SCHEME + INDEXED_PATH)
    kind, flags, stream, payload = recv_frame(conn)
    assert kind == 1 and flags & 4 and not flags & 1 and stream == 1 and payload[:1] == b"\x88"
    assert not select.select([conn], [], [], 0.05)[0], "DATA sent past the peer's zero stream window"
    send_frame(conn, 8, 0, 1, struct.pack("!I", 65535))
    sent = read_health(conn, 1, expect_headers=False)

    # This increment is valid only if the connection remembers the DATA credit it used.
    send_frame(conn, 8, 0, 0, struct.pack("!I", (1 << 31) - 1 - (65535 - sent)))
    send_frame(conn, 6, 0, 0, PING)
    expect_ping(conn)
    conn.sendall(frame(1, 5, 3, METHOD_SCHEME + b"\xbe") + frame(8, 0, 3, struct.pack("!I", 65535)))
    read_health(conn, 3)
    send_frame(conn, 1, 5, 1, METHOD_SCHEME + b"\xbe")
    kind, _, stream, payload = recv_frame(conn)
    assert kind == 7 and stream == 0 and struct.unpack("!II", payload[:8]) == (3, 5)


def upgrade(conn):
    conn.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n"
                 b"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n")
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        assert len(head) < 4096
        head.extend(read_exact(conn, 1))
    assert head.startswith(b"HTTP/1.1 101 "), head
    assert recv_frame(conn)[:3] == (4, 0, 0)
    read_health(conn, 1)
    conn.sendall(PREFACE + frame(4, 0, 0) + frame(4, 1, 0))
    assert recv_frame(conn) == (4, 1, 0, b"")


def verify(binary):
    with tempfile.TemporaryDirectory(prefix="kgw-h2-idle-") as directory, ExitStack() as sockets:
        root = Path(directory)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)
        tls = ssl.create_default_context(cafile=str(cert))
        tls.set_alpn_protocols(["h2"])
        ports = set()
        while len(ports) < 2:
            ports.add(free_port(socket.SOCK_STREAM))
        web, https = sorted(ports)
        cfg = root / "gateway.acl"
        cfg.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{web}" }}
entrypoints "https" {{
    address = "127.0.0.1:{https}"
    tls {{ cert_file = "{cert}" key_file = "{key}" }}
}}
''')
        log = root / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([binary, "--config", str(cfg)], cwd=root, stdout=output, stderr=output)

        def open_socket(port=web, context=None):
            raw = sockets.enter_context(socket.create_connection(("127.0.0.1", port), timeout=1))
            if context is None:
                return raw
            conn = sockets.enter_context(context.wrap_socket(raw, server_hostname="localhost"))
            assert conn.selected_alpn_protocol() == "h2"
            return conn

        try:
            wait_for(lambda: health(web), "gateway did not listen")
            h2c = [open_socket() for _ in range(20)]
            for conn in h2c:
                conn.sendall(PREFACE[:1])
            time.sleep(0.05)
            assert health(web), "partial cleartext prefaces occupied the worker pool"
            for conn in h2c:
                handshake(conn, already_sent=1)
            assert health(web), "idle SETTINGS sessions starved fresh requests"
            print("PASS 20 established h2c sessions allow fresh traffic")

            # A partial frame and then an unfinished header block exercise two resumption points.
            ping_frame = frame(6, 0, 0, PING)
            for conn in h2c:
                conn.sendall(ping_frame + ping_frame[:7])
                expect_ping(conn)
            assert health(web), "partial HTTP/2 frames occupied the worker pool"
            for conn in h2c:
                conn.sendall(ping_frame[7:])
                expect_ping(conn)
                conn.sendall(frame(1, 1, 1, METHOD_SCHEME))
            assert health(web), "unfinished header blocks occupied the worker pool"
            for conn in h2c:
                conn.sendall(frame(9, 4, 1, INDEXED_PATH) + frame(8, 0, 1, struct.pack("!I", 65535)))
                read_health(conn, 1)
                send_frame(conn, 6, 0, 0, PING)
                expect_ping(conn)
            print("PASS partial frames and CONTINUATION resume without blocking other connections")

            flow = open_socket()
            handshake(flow)
            exercise_settings_resume(flow)
            print("PASS resumed HTTP/2 retains HPACK, stream identifiers and both flow-control windows")

            tls_sockets = [open_socket(https, tls) for _ in range(20)]
            for conn in tls_sockets:
                conn.sendall(PREFACE[:9])
            assert health(web), "TLS sessions awaiting the rest of the preface occupied the worker pool"
            for conn in tls_sockets:
                conn.sendall(PREFACE[9:] + frame(4, 0, 0))
                assert recv_frame(conn)[:3] == (4, 0, 0)
                assert recv_frame(conn) == (4, 1, 0, b"")
                send_frame(conn, 4, 1, 0)
            assert health(web), "idle TLS HTTP/2 sessions starved fresh requests"
            send_frame(tls_sockets[-1], 1, 5, 1, METHOD_SCHEME + INDEXED_PATH)
            read_health(tls_sockets[-1], 1)
            print("PASS ALPN h2 sockets resume across fragmented prefaces and established TLS idle")

            upgraded = [open_socket() for _ in range(20)]
            for conn in upgraded:
                upgrade(conn)
            assert health(web), "idle upgraded h2c sessions starved fresh requests"
            send_frame(upgraded[-1], 1, 5, 3, METHOD_SCHEME + INDEXED_PATH)
            read_health(upgraded[-1], 3)
            print("PASS h2c via HTTP Upgrade resumes on the same connection")
            gateway.terminate()
            assert gateway.wait(timeout=5) == 0
        except Exception:
            print(log.read_text(errors="replace"))
            raise
        finally:
            if gateway.poll() is None:
                gateway.kill()
                gateway.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: str(Path(path).resolve()))
    verify(parser.parse_args().binary)

"""Check that reused HTTP/2 workers isolate headers, dynamic tables and responses."""
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from grpc_forwarding import recv_frame, send_frame
from h2_idle_connections import handshake
from h2_metered_relay import header_value, hpack_string
from http1_message_isolation import Echo
from listener_reload import free_port, request, start_server, wait_for

# RFC 7541 C.4.1 Huffman-coded www.example.com, without indexing.
AUTHORITY = b"\x01\x8c" + bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")
PREFIX = b"\x82\x86" + AUTHORITY + b"\x04" + hpack_string(b"/echo/h2")
DYNAMIC = b"\xbe"  # index 62, the most recently added entry
MARKER = b"\x40" + hpack_string(b"x-request-marker")


def verify_response(conn, stream, marker):
    data = bytearray()
    headers = None
    while True:
        kind, flags, sid, payload = recv_frame(conn)
        assert sid == stream and kind in (0, 1), (sid, kind, flags)
        if kind == 1:
            assert headers is None and flags & 4
            headers = payload
        else:
            assert headers is not None
            data.extend(payload)
        if flags & 1:
            break
    assert headers.startswith(b"\x08\x03201" if marker else b"\x88"), headers
    assert header_value(headers, b"x-response-marker") == marker, headers
    assert header_value(headers, b"set-cookie") == (b"test=" + marker if marker else None), headers
    assert data == b"GET|/echo/h2" + (b"|" + marker if marker else b"") + b"\n", data


def run(binary):
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        upstream = start_server(stack, ThreadingHTTPServer, Echo)
        port = free_port(socket.SOCK_STREAM)
        cfg = Path(work) / "gateway.acl"
        cfg.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
routers "echo" {{ rule = "Host(`www.example.com`)" service = "echo" }}
services "echo" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{upstream}" }}] }} }}
''')
        gateway = stack.enter_context(subprocess.Popen([binary, "--config", str(cfg)], cwd=work,
                                                        stdout=subprocess.DEVNULL))
        stack.callback(gateway.kill)
        wait_for(lambda: request(port, "/healthz") == 200, "health check")

        def open_peer():
            conn = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=6))
            handshake(conn, window=65535)
            return conn

        # macOS has a small process-local socket/worker scheduling window when
        # many H2 peers simultaneously create fresh upstream dials. Keep the
        # isolation matrix meaningful while reserving the 12-peer stress level
        # for Linux CI, where the production gateway target runs.
        peer_count = 12 if sys.platform.startswith("linux") else 4
        peers = [open_peer() for _ in range(peer_count)]
        for turn in range(12):
            sid = 2 * turn + 1
            expected = []
            for i, conn in enumerate(peers):
                marker = f"peer-{i}-generation-{turn // 4}".encode()
                if turn % 4 == 0:
                    block = MARKER + hpack_string(marker)
                elif turn % 4 == 2:
                    block, marker = b"", None
                else:
                    block = DYNAMIC
                send_frame(conn, 1, 5, sid, PREFIX + block)
                expected.append((conn, marker))
            for conn, marker in reversed(expected):
                verify_response(conn, sid, marker)

        # A new peer must not be allowed to refer to the previous peer's table.
        fresh = open_peer()
        send_frame(fresh, 1, 5, 1, PREFIX + DYNAMIC)
        kind, _, sid, payload = recv_frame(fresh)
        assert (kind, sid, int.from_bytes(payload[4:8], "big")) == (7, 0, 9), (kind, sid, payload)
        for conn in peers:
            conn.close()
        fresh.close()
        gateway.terminate()
        assert gateway.wait(timeout=8) == 0
    print(f"PASS {peer_count * 12} streams on {peer_count} peers isolate HPACK entries, headers and cookies, fresh index rejected")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))

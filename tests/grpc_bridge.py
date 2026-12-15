"""Exercise HTTP/1.1 requests relayed to a real HTTP/2 gRPC origin."""
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
import json
import socket
import struct
import sys
import tempfile
import time

from grpc_forwarding import (GRPC_HEADERS, GRPC_TRAILERS, LARGE_MESSAGE, MESSAGE, Origin, PREFACE,
                             Server, read_exact, recv_frame, send_frame)
from listener_reload import free_port, request, start_server, wait_for
from policy_sync import process


class BridgeOrigin(Origin):
    def handle(self):
        conn = self.request
        conn.settimeout(4)
        commands, records = self.server.label
        try:
            mode, expected = commands.get(timeout=2)
            assert read_exact(conn, len(PREFACE)) == PREFACE
            send_frame(conn, 4, 0, 0, struct.pack("!HI", 4, 4096))
            body = self.read_body()
            assert body == expected, (len(body), len(expected))
            records.put(mode)
            if mode == "first":
                time.sleep(0.55)
                return
            if mode == "reset":
                send_frame(conn, 3, 0, 1, struct.pack("!I", 8))
                return
            if mode in ("fragment", "interrupted"):
                send_frame(conn, 1, 0, 1, GRPC_HEADERS[:5])
                if mode == "interrupted":
                    send_frame(conn, 3, 0, 1, struct.pack("!I", 8))
                    return
                send_frame(conn, 9, 4, 1, GRPC_HEADERS[5:])
            else:
                send_frame(conn, 1, 4, 1, GRPC_HEADERS)
            if mode == "large":
                for i in range(0, len(LARGE_MESSAGE), 8192):
                    send_frame(conn, 0, 0, 1, LARGE_MESSAGE[i:i+8192])
                    if i == 32768:
                        while True:
                            kind, _, sid, _ = recv_frame(conn)
                            if kind == 8 and sid == 1:
                                break
                send_frame(conn, 1, 5, 1, GRPC_TRAILERS)
                recv_frame(conn)
                return
            send_frame(conn, 0, 8, 1, b"\x02" + MESSAGE + b"\0\0")
            if mode == "idle":
                time.sleep(0.55)
                return
            send_frame(conn, 1, 5, 1, GRPC_TRAILERS)
            recv_frame(conn)
        except (EOFError, BrokenPipeError, ConnectionResetError):
            pass
        except Exception as error:
            records.put(error)


def run(binary, folder, stack):
    commands, records = Queue(), Queue()
    origin = start_server(stack, Server, BridgeOrigin, (commands, records))
    web = free_port(socket.SOCK_STREAM)
    closed = stack.enter_context(socket.socket())
    closed.bind(("127.0.0.1", 0))
    unavailable = closed.getsockname()[1]
    config = folder / "bridge.acl"
    text = f'entrypoints "web" {{ address = "127.0.0.1:{web}" }}\n'
    for name, ports in (("echo", [origin]), ("offline", [unavailable]), ("retry", [unavailable, origin])):
        urls = ", ".join(f'{{ url = "h2c://127.0.0.1:{port}" }}' for port in ports)
        text += f'''
services "{name}" {{
    load_balancer {{
        servers = [{urls}]
        request_timeout = "300ms"
        stream_idle_timeout = "250ms"
        stream_total_timeout = "2500ms"
    }}
}}
routers "{name}" {{ rule = "PathPrefix(`/{name}/`)" service = "{name}" }}
'''
    config.write_text(text)
    stack.enter_context(process(binary, config))
    wait_for(lambda: request(web, "/ready") == 404, "bridge startup")
    for name, mode, body in (("echo", "small", MESSAGE), ("echo", "flow", LARGE_MESSAGE),
                             ("echo", "empty", b""), ("echo", "fragment", MESSAGE),
                             ("echo", "interrupted", MESSAGE), ("echo", "large", MESSAGE), ("echo", "reset", MESSAGE),
                             ("echo", "first", MESSAGE), ("echo", "idle", MESSAGE),
                             ("retry", "fallback", MESSAGE), ("offline", "offline", MESSAGE)):
        if name != "offline":
            commands.put((mode, body))
        with closing(HTTPConnection("127.0.0.1", web, timeout=4)) as client:
            client.request("POST", f"/{name}/Call", body, {
                "Content-Type": "Application/GRPC+proto; charset=utf-8", "Connection": "close"})
            reply = client.getresponse()
            data = reply.read()
            failures = {"reset": (502, "bad_gateway"), "interrupted": (502, "bad_gateway"),
                        "first": (504, "upstream_timeout"), "idle": (504, "upstream_timeout"),
                        "offline": (503, "service_unavailable")}
            if mode in failures:
                status, code = failures[mode]
                assert reply.status == status and json.loads(data)["error"]["code"] == code, (mode, reply.status)
            else:
                assert reply.status == 200 and reply.getheader("grpc-status") == "0", (mode, reply.status)
                assert data == (LARGE_MESSAGE if mode == "large" else MESSAGE), (mode, len(data))
            if name != "offline":
                observed = records.get(timeout=1)
                assert observed == mode, (mode, observed)
    assert commands.empty() and records.empty()
    print("PASS 11 HTTP/1.1 to gRPC cases including request and response flow control, trailers, retry and deadlines")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        run(Path(sys.argv[1]).resolve(), Path(tmp), stack)

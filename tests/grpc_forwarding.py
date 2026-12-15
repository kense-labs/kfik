"""Exercise upstream HTTP/2 flow control, TLS and gRPC response deadlines."""

import argparse
import json
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path


PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
GRPC_HEADERS = b"\x88\x00\x0ccontent-type\x10application/grpc"
GRPC_TRAILERS = b"\x00\x0bgrpc-status\x010"
MESSAGE = b"\x00\x00\x00\x00\x01A"
LARGE_MESSAGE = b"\x00" + struct.pack("!I", 81920) + b"A" * 81920


def read_exact(conn, count):
    result = bytearray()
    while len(result) < count:
        data = conn.recv(count - len(result))
        if not data:
            raise EOFError
        result.extend(data)
    return bytes(result)


def recv_frame(conn):
    header = read_exact(conn, 9)
    size = int.from_bytes(header[:3], "big")
    return header[3], header[4], int.from_bytes(header[5:9], "big") & 0x7FFFFFFF, read_exact(conn, size)


def send_frame(conn, kind, flags, stream, payload=b""):
    conn.sendall(len(payload).to_bytes(3, "big") + bytes((kind, flags)) + struct.pack("!I", stream) + payload)


class Origin(socketserver.BaseRequestHandler):
    def read_body(self):
        conn = self.request
        body = bytearray()
        credit = 65535
        conn_credit = 65535
        acknowledged = False
        while True:
            kind, flags, stream, payload = recv_frame(conn)
            if kind == 4 and not flags & 1:
                send_frame(conn, 4, 1, 0)
            elif kind == 4 and not acknowledged:
                acknowledged = True
                credit += 4096 - 65535
            elif kind == 0 and stream == 1:
                assert len(payload) <= min(credit, conn_credit), (len(payload), credit, conn_credit)
                credit -= len(payload)
                conn_credit -= len(payload)
                body.extend(payload)
                if flags & 1:
                    return bytes(body)
                update = struct.pack("!I", len(payload))
                if conn_credit == 0:
                    conn_credit = 65535
                    send_frame(conn, 8, 0, 0, struct.pack("!I", conn_credit))
                send_frame(conn, 8, 0, 1, update)
                credit += len(payload)
            elif kind == 1 and stream == 1 and flags & 1:
                return bytes(body)

    def handle(self):
        conn = self.request
        conn.settimeout(3)
        scenario = self.server.scenario
        try:
            if read_exact(conn, len(PREFACE)) != PREFACE:
                raise AssertionError("upstream HTTP/2 client preface missing")
            send_frame(conn, 4, 0, 0, struct.pack("!HI", 4, 4096))
            request = self.read_body()
            assert request == (LARGE_MESSAGE if scenario == "tls-flow" else MESSAGE), len(request)
            if scenario == "first":
                for _ in range(9):
                    send_frame(conn, 6, 0, 0, b"activity")
                    time.sleep(0.06)
                return
            if scenario == "tls-flow":
                assert conn.selected_alpn_protocol() == "h2"
            send_frame(conn, 1, 4, 1, GRPC_HEADERS)
            send_frame(conn, 0, 8, 1, b"\x02" + MESSAGE + b"\0\0")
            if scenario == "idle":
                for _ in range(9):
                    send_frame(conn, 6, 0, 0, b"activity")
                    time.sleep(0.06)
                return
            if scenario == "total":
                for _ in range(6):
                    time.sleep(0.095)
                    send_frame(conn, 0, 0, 1, MESSAGE)
            if scenario == "reset":
                time.sleep(0.045)
                send_frame(conn, 3, 0, 1, struct.pack("!I", 8))
            else:
                send_frame(conn, 1, 5, 1, GRPC_TRAILERS)
                # Allow the proxy to acknowledge received DATA before closing the transport.
                recv_frame(conn)
        except (EOFError, BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
            pass
        except Exception as error:
            self.server.errors.append(repr(error))


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


def proxy_probe(gateway, origin, scenario, config_dir, ca):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        local_port = reserved.getsockname()[1]
    scheme = "https" if scenario == "tls-flow" else "h2c"
    tls = f'tls_ca_file = "{ca}"' if scheme == "https" else ""
    request_ms = 140 if scenario == "first" else 1500
    idle_ms = 155 if scenario == "idle" else 1000
    total_ms = 355 if scenario == "total" else 2000
    config = config_dir / "gateway.acl"
    config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "grpc" {{ address = "127.0.0.1:{local_port}" }}
services "grpc" {{
    load_balancer {{
        servers = [{{ url = "{scheme}://127.0.0.1:{origin.server_address[1]}" }}]
        {tls}
        request_timeout = "{request_ms}ms"
        stream_idle_timeout = "{idle_ms}ms"
        stream_total_timeout = "{total_ms}ms"
    }}
}}
routers "grpc" {{ rule = "Path(`/grpc.Probe/Call`)" service = "grpc" }}
''')
    body = config_dir / "body.out"
    body.write_bytes(b"")
    with subprocess.Popen([gateway, "--config", str(config)], cwd=config_dir, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as child:
        try:
            deadline = time.monotonic() + 5
            while True:
                if child.poll() is not None:
                    raise RuntimeError(child.stderr.read().decode())
                try:
                    socket.create_connection(("127.0.0.1", local_port), timeout=0.1).close()
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
            result = subprocess.run([
                "curl", "--http2-prior-knowledge", "--silent", "--show-error", "--max-time", "4",
                "--header", "Content-Type: application/grpc", "--header", "te: trailers", "--data-binary", "@-",
                "--output", str(body), "--write-out", "%{http_version} %{http_code} %{time_total}",
                f"http://127.0.0.1:{local_port}/grpc.Probe/Call",
            ], input=LARGE_MESSAGE if scenario == "tls-flow" else MESSAGE, capture_output=True, timeout=6)
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    version, status, duration = result.stdout.decode().split()
    error = result.stderr.decode().strip()
    data = body.read_bytes()
    assert version == "2" and not origin.errors, (scenario, result.stdout, error, origin.errors)
    if scenario == "first":
        assert (status, result.returncode) == ("504", 0), (scenario, status, error)
    elif scenario == "tls-flow":
        assert status == "200", (scenario, status, error)
        assert result.returncode == 0 and data == MESSAGE, (scenario, error, data)
    else:
        expected_reset = "CANCEL" if scenario == "reset" else "INTERNAL_ERROR"
        assert status == "200" and result.returncode == 92 and expected_reset in error, (scenario, status, error, data)
        accepted = range(1, 7) if scenario == "total" else (1,)
        count = data.count(MESSAGE)
        assert count in accepted and data == MESSAGE * count, (scenario, data)
    elapsed_ms = round(float(duration) * 1000, 1)
    bounds = {"first": (100, 470), "idle": (110, 470), "total": (275, 675)}
    if scenario in bounds:
        lower, upper = bounds[scenario]
        assert lower < elapsed_ms < upper, (scenario, elapsed_ms, bounds[scenario])
    return {"status": int(status), "elapsed_ms": elapsed_ms, "curl_exit": result.returncode,
            "messages": data.count(MESSAGE), "curl_error": error}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=lambda arg: str(Path(arg).resolve()))
    parser.add_argument("ca", type=lambda arg: str(Path(arg).resolve()))
    parser.add_argument("cert")
    parser.add_argument("key")
    args = parser.parse_args()
    results = {}
    with tempfile.TemporaryDirectory(prefix="kgw-grpc-") as tmp:
        for scenario in ("first", "idle", "total", "reset", "tls-flow"):
            with Server(("127.0.0.1", 0), Origin) as origin:
                if scenario == "tls-flow":
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.load_cert_chain(args.cert, args.key)
                    ctx.set_alpn_protocols(["h2"])
                    origin.socket = ctx.wrap_socket(origin.socket, server_side=True)
                origin.scenario = scenario
                origin.errors = []
                thread = threading.Thread(target=origin.serve_forever, daemon=True)
                thread.start()
                try:
                    results[scenario] = proxy_probe(args.gateway, origin, scenario, Path(tmp), args.ca)
                finally:
                    origin.shutdown()
                    thread.join()
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

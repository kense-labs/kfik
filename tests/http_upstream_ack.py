#!/usr/bin/env python3
"""Measure ACK wait on a reused Linux HTTP connection with split responses."""

import argparse
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
from statistics import median
import struct
import subprocess
import tempfile
from threading import Thread
import time

from listener_reload import free_port


BODY = b'{"ok":true}'
# Linux uapi struct tcp_info starts with eight bytes and four u32 fields.
TCP_INFO_UNACKED_OFFSET = 24


def unacknowledged(sock):
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 64)
    return struct.unpack_from("=I", info, TCP_INFO_UNACKED_OFFSET)[0]


class SplitResponse(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(BODY)))
        start = time.monotonic()
        self.end_headers()
        # The origin only sends the next response fragment once its header
        # has been acknowledged, so client-side I/O cannot hide an ACK delay.
        while unacknowledged(self.connection):
            if time.monotonic() - start > 0.5:
                raise TimeoutError("upstream response headers were not acknowledged")
            time.sleep(0.0005)
        self.server.ack_ms.append((time.monotonic() - start) * 1000)
        self.wfile.write(BODY)

    def log_message(self, *_args):
        pass


class Origin(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), SplitResponse)
        self.connections = 0
        self.ack_ms = []

    def get_request(self):
        conn, address = super().get_request()
        self.connections += 1
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
        return conn, address


def wait_for_listener(port, gateway):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if gateway.poll() is not None:
            raise AssertionError(f"gateway exited with {gateway.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.02)
    raise AssertionError("gateway listener did not start")


def measure(binary):
    if not hasattr(socket, "TCP_INFO"):
        raise RuntimeError("Linux TCP_INFO is required")
    with tempfile.TemporaryDirectory(prefix="kgw-quickack-") as temp, Origin() as origin:
        worker = Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        port = free_port(socket.SOCK_STREAM)
        acl = Path(temp) / "gateway.acl"
        acl.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
routers "origin" {{ rule = "PathPrefix(`/`)" service = "origin" entrypoints = ["web"] }}
services "origin" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{origin.server_port}" }}] }} }}
''')
        log = Path(temp) / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([binary, "--config", str(acl)], cwd=temp, stdout=output, stderr=output)
        try:
            wait_for_listener(port, gateway)
            client = HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                for _ in range(64):
                    client.request("GET", "/")
                    response = client.getresponse()
                    assert response.status == 200 and response.read() == BODY
            finally:
                client.close()
            assert origin.connections == 1, origin.connections
            assert len(origin.ack_ms) == 64, origin.ack_ms
            samples = sorted(origin.ack_ms[16:])
            return {"upstream_connections": origin.connections, "samples": len(samples),
                    "ack_median_ms": round(median(samples), 3),
                    "ack_p95_ms": round(samples[int((len(samples) - 1) * .95)], 3)}
        except Exception:
            print(log.read_text(errors="replace")[-3500:], flush=True)
            raise
        finally:
            if gateway.poll() is None:
                gateway.terminate()
            try:
                gateway.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gateway.kill()
                gateway.wait()
            origin.shutdown()
            worker.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: str(Path(path).resolve()))
    parser.add_argument("--max-ack-median-ms", type=float)
    args = parser.parse_args()
    measurement = measure(args.binary)
    print(json.dumps(measurement), flush=True)
    if args.max_ack_median_ms is not None:
        assert measurement["ack_median_ms"] < args.max_ack_median_ms, measurement

#!/usr/bin/env python3
"""Exercise dual-stack fallback on Linux without interposing libc functions."""

from contextlib import ExitStack
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from dial_addresses import Origin, http1
from h2_admission_queue import free_port, running
from h2_metered_relay import send_request
from h2_route_policy import RecordingClient


HOST = "dual-loopback.test"


def saturate(listener, stack):
    """Fill the accept queue so later IPv6 SYNs stay pending."""
    listener.listen(1)
    stalled = 0
    for _ in range(8):
        filler = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
        filler.settimeout(0.14)
        try:
            filler.connect(listener.getsockname())
        except socket.timeout:
            stalled += 1
            filler.close()
            if stalled == 2:
                return
    raise AssertionError("IPv6 listener's accept queue did not saturate")


def run(binary):
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        listener.bind(("::1", 0))
        upstream_port = listener.getsockname()[1]
        origin = stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1", upstream_port), Origin)))
        origin.family, origin.paths = "v4", []
        families = [addr[0] for addr in socket.getaddrinfo(HOST, upstream_port, type=socket.SOCK_STREAM)]
        assert families[0] == socket.AF_INET6 and socket.AF_INET in families, families
        saturate(listener, stack)
        gateway_port = free_port()
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        config = directory / "gateway.acl"
        config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{gateway_port}" }}
routers "test" {{ rule = "Path(`/loopback`)" service = "test" }}
services "test" {{
  load_balancer {{
    connect_timeout = "2s"
    request_timeout = "3s"
    servers = [{{ url = "http://{HOST}:{upstream_port}" }}]
  }}
}}
''')
        with subprocess.Popen([binary, "--config", str(config)], cwd=directory,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as gateway:
            try:
                deadline = time.monotonic() + 4
                while True:
                    assert gateway.poll() is None, gateway.stderr.read()
                    try:
                        socket.create_connection(("127.0.0.1", gateway_port), timeout=0.1).close()
                        break
                    except OSError:
                        assert time.monotonic() < deadline
                        time.sleep(0.02)
                h1 = http1(gateway_port, "loopback")
                assert h1["status"] == 200 and h1["body"] == "v4" and 230 <= h1["elapsed_ms"] < 1100, h1
                with socket.create_connection(("127.0.0.1", gateway_port), timeout=2) as connection:
                    client = RecordingClient(connection, gateway_port)
                    started = time.monotonic()
                    send_request(client, 1, "/loopback")
                    assert client.until(lambda: client.ended, timeout=3)
                    elapsed = round((time.monotonic() - started) * 1000)
                    assert client.data == b"v4" and 230 <= elapsed < 1100, (client.data, elapsed)
                assert origin.paths == ["/loopback", "/loopback"], origin.paths
                print(json.dumps({"http1": h1, "http2": {"body": "v4", "elapsed_ms": elapsed}}))
            finally:
                gateway.terminate()
                try:
                    gateway.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gateway.kill()
                    gateway.wait()


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))

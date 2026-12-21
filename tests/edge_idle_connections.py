#!/usr/bin/env python3
"""Verify HTTP socket readiness, keep-alive handoff, and listener lifecycle."""

import argparse
from contextlib import ExitStack
import http.client
from http.server import ThreadingHTTPServer
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import time

from listener_reload import HttpHandler, free_port, start_server, wait_for


def http_connection(port, context=None):
    return (
        http.client.HTTPSConnection("localhost", port, context=context, timeout=1)
        if context else http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    )


def check_health(client, close=False):
    client.request("GET", "/healthz", headers={"Connection": "close"} if close else {})
    response = client.getresponse()
    return response.status == 200 and b'"status":"ok"' in response.read()


def health(port, context=None):
    client = http_connection(port, context)
    try:
        return check_health(client, close=True)
    finally:
        client.close()


def closed(sock):
    try:
        return sock.recv(1) == b""
    except ConnectionResetError:
        return True


def verify(binary):
    with tempfile.TemporaryDirectory(prefix="kgw-edge-idle-") as directory, ExitStack() as clients:
        upstream = start_server(clients, ThreadingHTTPServer, HttpHandler)
        root = Path(directory)
        cert = root / "cert.pem"
        key = root / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True,
        )
        tls = ssl.create_default_context(cafile=str(cert))
        ports = set()
        while len(ports) < 4:
            ports.add(free_port(socket.SOCK_STREAM))
        web, https, limited, shifted = sorted(ports)
        config = root / "gateway.acl"

        def write_config(web_port,enabled=False):
            route='routers "added" { rule = "Path(`/added`)" service = "upstream" }' if enabled else ""
            config.write_text(f'''
{route}
entrypoints "web" {{ address = "127.0.0.1:{web_port}" }}
entrypoints "https" {{
  address = "127.0.0.1:{https}"
  tls {{ cert_file = "{cert}" key_file = "{key}" }}
}}
entrypoints "limited" {{ address = "127.0.0.1:{limited}" max_connections = 1 }}
middlewares "rate" {{ kind = "rate_limit" rate_limit_rpm = 1 }}
routers "rate" {{ rule = "Path(`/limited`)" service = "upstream" middlewares = ["rate"] }}
services "upstream" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{upstream}" }}] }} }}
''')

        def connect(port):
            return clients.enter_context(socket.create_connection(("127.0.0.1", port), timeout=1))

        def keep_alives(port, context=None):
            held = []
            for _ in range(20):
                client = http_connection(port, context)
                clients.callback(client.close)
                assert check_health(client) and client.sock is not None
                held.append(client)
            assert health(port, context), "established keep-alives prevented a fresh request"
            for client in held:
                assert check_health(client), "parked keep-alive could not resume"
            return held

        write_config(web)
        log = root / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([binary, "--config", str(config)], cwd=root, stdout=output, stderr=output)
        try:
            wait_for(lambda: health(web), "HTTP listener did not start")
            # The edge worker pool has at most 16 threads.
            waiting_web = [connect(web) for _ in range(20)]
            assert health(web), "an idle HTTP socket prevented a fresh request"
            waiting_tls = [connect(https) for _ in range(20)]
            assert health(https, tls), "a socket without ClientHello prevented a fresh TLS request"

            waiting_web[-1].sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response = http.client.HTTPResponse(waiting_web[-1])
            response.begin()
            assert response.status == 200 and b'"status":"ok"' in response.read()
            print("PASS silent HTTP and TLS sockets allow fresh traffic and resume on data")

            held_web = keep_alives(web)
            held_tls = keep_alives(https, tls)
            print("PASS 20 established keep-alives per HTTP and HTTPS listener resume and allow fresh requests")

            with socket.create_connection(("127.0.0.1", web), timeout=1) as pipeline:
                pipeline.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc"
                                 b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                with pipeline.makefile("rb") as responses:
                    assert responses.read().count(b"HTTP/1.1 200 OK\r\n") == 2
            print("PASS pipelined requests retain the boundary after a request body")

            statuses = []
            minute = int(time.time()) // 60
            for client in held_web[:2] * 4:
                client.request("GET", "/limited")
                response = client.getresponse()
                response.read()
                statuses.append(response.status)
            allowance = 1 if int(time.time()) // 60 == minute else 2
            assert statuses[0] == 204 and statuses.count(204) <= allowance
            assert all(status in (204, 429) for status in statuses), statuses
            print("PASS rate limit is shared across resumed keep-alives with no state file")

            first = connect(limited)
            assert closed(connect(limited)), "a parked socket did not count toward max_connections"
            first.close()
            wait_for(lambda: health(limited), "a closed parked socket kept its max_connections slot")
            keep_alive = http_connection(limited)
            clients.callback(keep_alive.close)
            wait_for(lambda: check_health(keep_alive), "limited listener did not admit a keep-alive")
            assert closed(connect(limited)), "an idle keep-alive did not count toward max_connections"
            keep_alive.close()
            wait_for(lambda: health(limited), "a closed keep-alive kept its max_connections slot")
            print("PASS parked sockets and established keep-alives hold and release max_connections slots")

            def status(client):
                sock=client.sock
                client.request("GET", "/added")
                response=client.getresponse()
                response.read()
                assert client.sock is sock and sock is not None
                return response.status

            persistent=held_web+held_tls
            assert all(status(c)==404 for c in persistent)
            for enabled,expected in [(True,204),(False,404)]:
                write_config(web,enabled)
                gateway.send_signal(signal.SIGHUP)
                for client in persistent:
                    wait_for(lambda: status(client)==expected, "stale route on a reused HTTP/1 connection")
            print("PASS route addition and removal on established HTTP and HTTPS keep-alives")

            write_config(shifted)
            gateway.send_signal(signal.SIGHUP)
            wait_for(lambda: health(shifted), "replacement HTTP listener did not start")
            assert all(closed(client) for client in waiting_web[:-1]), "retired listener retained parked sockets"
            assert all(closed(client.sock) for client in held_web), "retired listener retained established keep-alives"
            assert health(https, tls), "reload interrupted the unchanged TLS listener"
            gateway.terminate()
            assert gateway.wait(timeout=5) == 0
            assert all(closed(client) for client in waiting_tls), "shutdown retained parked sockets"
            assert all(closed(client.sock) for client in held_tls), "shutdown retained established TLS keep-alives"
            print("PASS listener retirement and shutdown close parked sockets")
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

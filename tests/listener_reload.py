#!/usr/bin/env python3
"""Exercise listener changes and rollback through the real gateway process."""

import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
from threading import Thread
import time


class HttpHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_args):
        pass


class TcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while payload := self.request.recv(4096):
            self.request.sendall(payload)


class UdpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        payload, server = self.request
        source_port = str(self.client_address[1]).encode()
        server.sendto(self.server.label + b":" + source_port + b":" + payload, self.client_address)


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_server(stack, server_type, handler, label=None):
    server = stack.enter_context(server_type(("127.0.0.1", 0), handler))
    server.daemon_threads = True
    server.label = label
    worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    worker.start()
    stack.callback(worker.join)
    stack.callback(server.shutdown)
    return server.server_address[1]


def request(port, path, method="GET", body=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=0.6)
    headers = {"Connection": "close"}
    if body is not None:
        headers["Authorization"] = "Bearer reload-test"
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body, headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    except OSError:
        return 0
    finally:
        conn.close()


def wait_for(predicate, description):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        try:
            result = predicate()
            if result:
                return result
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError(description)


def tcp_reply(conn):
    conn.sendall(b"echo")
    return conn.recv(4) == b"echo"


def tcp_listening(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.15):
            return True
    except OSError:
        return False


def udp_reply(client, port):
    client.sendto(b"echo", ("127.0.0.1", port))
    reply, addr = client.recvfrom(256)
    assert addr[1] == port, addr
    label, backend_port, message = reply.split(b":")
    assert message == b"echo", reply
    return label, backend_port


def udp_closed(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def expect_tcp_closed(conn):
    conn.settimeout(1.5)
    try:
        assert conn.recv(1) == b"", "removed TCP listener retained an existing relay"
    except ConnectionResetError:
        pass


def verify(binary, snapshot=False):
    with tempfile.TemporaryDirectory(prefix="kgw-listener-reload-") as temp, ExitStack() as stack:
        http = start_server(stack, ThreadingHTTPServer, HttpHandler)
        tcp = start_server(stack, socketserver.ThreadingTCPServer, TcpHandler)
        udp_a = start_server(stack, socketserver.ThreadingUDPServer, UdpHandler, b"a")
        udp_b = start_server(stack, socketserver.ThreadingUDPServer, UdpHandler, b"b")
        ports = set()
        while len(ports) < 6:
            ports.add(free_port(socket.SOCK_STREAM))
        web, stream, shifted, staged, failed, management = sorted(ports)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
            reserved.bind(("127.0.0.1", 0))
            datagram = free_port(socket.SOCK_DGRAM)
            unavailable = reserved.getsockname()[1]

            config = Path(temp) / "gateway.acl"
            child_log = Path(temp) / "gateway.log"
            base = f'''
mode {{ kind = "standalone" }}
providers {{ file {{ watch = {str(not snapshot).lower()} }} }}
entrypoints "web" {{ address = "127.0.0.1:{web}" }}
routers "ready" {{ rule = "Path(`/ready`)" service = "http" entrypoints = ["web"] }}
services "http" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{http}" }}] }} }}
services "stream" {{ load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{tcp}" }}] }} }}
'''
            if snapshot:
                base += f'management {{ enabled = true address = "127.0.0.1:{management}" auth_token = "reload-test" }}\n'

            def add(l4_port, upstream, marker):
                return base + f'''
entrypoints "stream" {{ protocol = "tcp" address = "127.0.0.1:{l4_port}" max_connections = 2 }}
entrypoints "datagram" {{ protocol = "udp" address = "127.0.0.1:{datagram}" }}
routers "stream" {{ rule = "PathPrefix(`/`)" service = "stream" entrypoints = ["stream"] }}
routers "datagram" {{ rule = "PathPrefix(`/`)" service = "datagram" entrypoints = ["datagram"] }}
services "datagram" {{ load_balancer {{ servers = [{{ url = "udp://127.0.0.1:{upstream}" }}] }} }}
routers "changed" {{ rule = "Path(`{marker}`)" service = "http" entrypoints = ["web"] }}
'''

            config.write_text(base)
            with child_log.open("wb") as logs:
                child = subprocess.Popen([binary, "--config", str(config)], cwd=temp, stdout=logs, stderr=logs)
            try:
                wait_for(lambda: request(web, "/ready") == 204, "initial HTTP listener did not start")

                if snapshot:
                    assert request(management, "/api/gateway/snapshot") == 401

                def reload(text, status=200):
                    if snapshot:
                        body = json.dumps({"acl": text})
                        actual = request(management, "/api/gateway/snapshot", "PUT", body)
                        assert actual == status, (actual, status)
                    else:
                        # The reference watcher debounces from startup and after each event.
                        time.sleep(0.65)
                        pending = config.with_suffix(".next")
                        pending.write_text(text)
                        pending.replace(config)

                initial = add(stream, udp_a, "/added")
                reload(initial)
                wait_for(lambda: request(web, "/added") == 204, "config adding listeners did not activate")
                wait_for(lambda: tcp_listening(stream), "added TCP port never listened")
                tcp_client = stack.enter_context(socket.create_connection(("127.0.0.1", stream), timeout=1))
                tcp_client.settimeout(1)
                assert tcp_reply(tcp_client)
                udp_client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                udp_client.settimeout(0.4)
                seen = wait_for(lambda: udp_reply(udp_client, datagram), "added UDP port never forwarded")
                assert seen[0] == b"a", seen
                print("PASS TCP and UDP listeners activate with router-only configuration", flush=True)

                reload(add(stream, udp_a, "/kept"))
                wait_for(lambda: request(web, "/kept") == 204, "unchanged listeners blocked route update")
                assert udp_reply(udp_client, datagram) == seen, "unchanged UDP backend lost sticky session"
                assert tcp_reply(tcp_client), "unchanged TCP relay was interrupted"
                print("PASS unchanged TCP relay and UDP backend socket survive reload", flush=True)

                rejected = add(stream, udp_b, "/rejected") + f'''
entrypoints "extra" {{ protocol = "tcp" address = "127.0.0.1:{staged}" }}
entrypoints "blocked" {{ protocol = "udp" address = "127.0.0.1:{unavailable}" }}
entrypoints "extra-after" {{ protocol = "tcp" address = "127.0.0.1:{failed}" }}
'''
                reload(rejected, status=422)
                if not snapshot:
                    wait_for(lambda: any(word in child_log.read_text(errors="replace") for word in (
                        "Hot reload failed", "configuration reload rejected"
                    )), "conflicting bind was not reported")
                assert request(web, "/rejected") == 404
                assert request(web, "/kept") == 204
                assert not tcp_listening(staged) and not tcp_listening(failed), "rejected config left a listener bound"
                assert udp_reply(udp_client, datagram) == seen
                assert tcp_reply(tcp_client)
                print("PASS bind conflict leaves routes, listeners and sessions on the prior configuration", flush=True)

                reload(add(shifted, udp_b, "/moved"))
                wait_for(lambda: request(web, "/moved") == 204, "config moving TCP and rerouting UDP did not activate")
                wait_for(lambda: not tcp_listening(stream), "old TCP address is still listening")
                expect_tcp_closed(tcp_client)
                with socket.create_connection(("127.0.0.1", shifted), timeout=1) as replacement:
                    assert tcp_reply(replacement)
                wait_for(lambda: udp_reply(udp_client, datagram)[0] == b"b", "UDP kept a removed backend")
                print("PASS TCP rebind closes the old relay and the UDP route selects the new backend", flush=True)

                reload(base)
                wait_for(lambda: request(web, "/moved") == 404, "listener removal config did not activate")
                wait_for(lambda: not tcp_listening(shifted), "removed TCP address still listening")
                wait_for(lambda: udp_closed(datagram), "removed UDP socket remains bound")
                assert request(web, "/ready") == 204
                print("PASS removal stops both listener protocols and preserves the HTTP entrypoint", flush=True)
            except Exception:
                print(child_log.read_text(errors="replace")[-10000:], flush=True)
                raise
            finally:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: str(Path(path).resolve()))
    parser.add_argument("--snapshot", action="store_true")
    args = parser.parse_args()
    verify(args.binary, args.snapshot)

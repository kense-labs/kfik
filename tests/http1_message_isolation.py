"""Alternate marked and unmarked requests across concurrent keep-alive sockets."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from listener_reload import free_port, start_server, wait_for, request


class EchoServer(ThreadingHTTPServer):
    # Accept the full concurrent client burst before handler threads run.
    request_queue_size = 32


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def exchange(self):
        payload = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        marker = self.headers.get_all("X-Request-Marker", [])
        cookie = self.headers.get_all("Cookie", [])
        auth = self.headers.get_all("Authorization", [])
        body = "|".join([self.command, self.path, *marker, *cookie, *auth]).encode() + b"\n" + payload
        self.send_response(201 if marker else 200)
        if marker:
            self.send_header("X-Response-Marker", marker[0])
            self.send_header("Set-Cookie", "test=" + marker[0])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET = exchange

    def log_message(self, *_args):
        pass


def check(port, worker):
    with closing(HTTPConnection("127.0.0.1", port, timeout=8)) as client:
        client.connect()
        original = client.sock
        for i in range(32):
            marker = f"w{worker}-r{i}"
            path = f"/echo/{worker}?seq={i}"
            marked = (worker + i) % 2 == 0
            if marked:
                payload = (marker.encode() + b"\0") * (2048 if i < 4 else 7)
                headers = {"X-Request-Marker": marker, "Cookie": f"test={marker}"}
                client.request("POST", path, payload, headers)
                expected = f"POST|{path}|{marker}|test={marker}\n".encode() + payload
            else:
                client.request("GET", path)
                expected = f"GET|{path}\n".encode()
            response = client.getresponse()
            body = response.read()
            assert response.status == (201 if marked else 200), (marker, response.status)
            assert response.headers.get_all("X-Response-Marker", []) == ([marker] if marked else []), marker
            assert response.headers.get_all("Set-Cookie", []) == ([f"test={marker}"] if marked else []), marker
            assert body == expected, (marker, len(body), len(expected))
            assert client.sock is original, marker


def run(binary):
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        upstream = start_server(stack, EchoServer, Echo)
        port = free_port(socket.SOCK_STREAM)
        config = Path(work) / "gateway.acl"
        config.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
middlewares "public" {{ kind = "anonymous_upstream" }}
middlewares "marker" {{ kind = "headers" header_name = "X-Request-Marker" header_value = "gateway" }}
routers "public" {{ rule = "Path(`/public`)" service = "echo" middlewares = ["public", "marker"] }}
routers "echo" {{ rule = "PathPrefix(`/echo/`)" service = "echo" }}
services "echo" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{upstream}" }}] }} }}
''')
        gateway = stack.enter_context(subprocess.Popen([binary, "--config", str(config)], cwd=work,
                                                        stdout=subprocess.DEVNULL))
        stack.callback(gateway.kill)
        wait_for(lambda: request(port, "/healthz") == 200, "health check")
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            headers = {"Cookie": "sample", "Authorization": "test", "X-Request-Marker": "client"}
            for path, fields in [("/public", "gateway"), ("/echo/normal", "client|sample|test")]:
                client.request("POST", path, b"payload", headers)
                response = client.getresponse()
                assert response.status == 201
                assert response.read() == f"POST|{path}|{fields}\npayload".encode()
        with ThreadPoolExecutor(max_workers=12) as pool:
            results = [pool.submit(check, port, worker) for worker in range(12)]
            for result in results:
                result.result()
        gateway.terminate()
        assert gateway.wait(timeout=8) == 0
    print("PASS 384 HTTP/1 exchanges preserve request and response isolation on 12 keep-alive sockets")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))

#!/usr/bin/env python3
"""Check label changes and rejected Docker polls using a local Engine API fixture."""
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import signal
import socket
from socketserver import UnixStreamServer
import subprocess
import sys
import tempfile
from threading import Event, Thread

from listener_reload import free_port, request, start_server, wait_for


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass


class Backend(Handler):
    def do_GET(self):
        self.send_response(204 if self.path == "/ping" else 400)
        self.end_headers()


class Engine(Handler):
    def do_GET(self):
        event = None
        if self.path == "/v1.41/_ping":
            code, body = 200, b"OK"
        elif self.path == "/v1.41/containers/json":
            code, body, event = self.server.snapshot
        else:
            code, body = 404, b""
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if event:
            event.set()


def run(binary, temp, stack):
    origin = start_server(stack, ThreadingHTTPServer, Backend)
    web = free_port(socket.SOCK_STREAM)
    other = free_port(socket.SOCK_STREAM)
    while other == web:
        other = free_port(socket.SOCK_STREAM)
    sock = temp / "engine.sock"
    engine = stack.enter_context(UnixStreamServer(str(sock), Engine))
    engine.snapshot = 200, b"[]", Event()
    worker = Thread(target=engine.serve_forever, args=(0.05,), daemon=True)
    worker.start()
    stack.callback(worker.join)
    stack.callback(engine.shutdown)
    config = temp / "gateway.acl"
    state = temp / "snapshot.json"
    config.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{web}" }}
entrypoints "other" {{ address = "127.0.0.1:{other}" }}
managed {{ state_file = "{state}" }}
middlewares "strip" {{ kind = "strip_prefix" prefix = "/fixture" }}
providers {{ docker {{ host = "{sock}" label_prefix = "test" poll_interval_secs = 1 }} }}
''')

    def listing(**changes):
        labels = {"enable": "true", "service.port": str(origin), "service.strategy": "weighted",
                  "service.weight": "2", "router.rule": "PathPrefix(`/fixture`)",
                  "router.middlewares": "strip", "router.priority": "7",
                  "router.entrypoints": "web"}
        labels.update(changes)
        return json.dumps([{"Id": "abc123", "Names": ["/test-echo"],
                            "Labels": {"test." + k: v for k, v in labels.items()},
                            "NetworkSettings": {"Networks": {"private": {"IPAddress": "127.0.0.1"}}}}]).encode()

    def publish(body, code=200):
        sent = Event()
        engine.snapshot = code, body, sent
        assert sent.wait(5), "provider stopped polling"

    def expect(first, second):
        wait_for(lambda: request(web, "/fixture/ping") == first and
                 request(other, "/fixture/ping") == second, f"expected {first}/{second}")

    @contextmanager
    def gateway():
        child = subprocess.Popen([binary, "--config", config], cwd=temp)
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise

    with gateway():
        expect(404, 404)
        publish(listing())
        expect(204, 404)
        for field, value in (("service.strategy", "unknown"), ("service.port", "65536"),
                             ("service.weight", "0"), ("protocol", "invalid"),
                             ("router.priority", "NaN"), ("router.middlewares", "absent")):
            publish(listing(**{field: value, "router.entrypoints": "other"}))
            # A subsequent poll proves the previous response was consumed.
            publish(b"[]", 503)
            expect(204, 404)
        publish(listing(**{"router.entrypoints": "web, other", "service.strategy": "random"}))
        expect(204, 204)
        publish(listing(**{"router.entrypoints": "other", "service.strategy": "least-connections"}))
        expect(404, 204)
        publish(listing(enable="false"))
        expect(404, 404)
        publish(listing())
        expect(204, 404)

    # Keep the durable route through a failed first poll and file reload.
    # An empty successful poll must then withdraw it, even after restart.
    engine.snapshot = 503, b"", Event()
    with gateway() as child:
        assert engine.snapshot[2].wait(5), "no Docker poll after restart"
        expect(204, 404)
        generation = json.loads(state.read_bytes())["generation"]
        child.send_signal(signal.SIGHUP)
        wait_for(lambda: json.loads(state.read_bytes())["generation"] > generation, "file reload")
        expect(204, 404)
        publish(b"[]")
        expect(404, 404)
    print("PASS Docker Unix fixture, middleware, listener updates, invalid snapshots, restart and withdrawal")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, ExitStack() as resources:
        run(Path(sys.argv[1]).resolve(), Path(directory), resources)

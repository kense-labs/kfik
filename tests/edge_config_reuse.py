"""Exercise live HTTP/1.1 connections pinned to different ACL revisions."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from threading import Barrier, Event

from listener_reload import free_port, request, start_server, wait_for


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = self.server.label
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def probe(conn, revision):
    previous = conn.sock
    conn.request("GET", f"/revision/{revision}")
    response = conn.getresponse()
    body = response.read()
    assert (response.status, body) == (200, str(revision).encode()), (revision, response.status, body)
    assert conn.sock is not None and (previous is None or previous is conn.sock), revision


def exercise(binary):
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        origins = [start_server(stack, ThreadingHTTPServer, Origin, str(i).encode()) for i in range(6)]
        web = free_port(socket.SOCK_STREAM)
        management = free_port(socket.SOCK_STREAM)
        while management == web:
            management = free_port(socket.SOCK_STREAM)

        def config(revision):
            return f'''
mode {{ kind = "standalone" }}
providers {{ file {{ watch = false }} }}
entrypoints "web" {{ address = "127.0.0.1:{web}" }}
management {{ enabled = true address = "127.0.0.1:{management}" auth_token = "reload-test" }}
routers "test" {{ rule = "Path(`/revision/{revision}`)" service = "model" entrypoints = ["web"] }}
services "model" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{origins[revision]}" }}] }} }}
'''

        path = Path(work) / "gateway.acl"
        path.write_text(config(0))
        process = stack.enter_context(subprocess.Popen([binary, "--config", str(path)], cwd=work,
                                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        stack.callback(process.kill)
        wait_for(lambda: request(web, "/revision/0") == 200, "initial listener")
        clients = {}
        for revision in range(len(origins)):
            if revision:
                # Exercise each old socket while the next revision is installed.
                # Never let two threads use the same HTTPConnection.
                active = [(conn, gen) for gen, group in clients.items() for conn in group]
                start = Barrier(len(active) + 1, timeout=5)
                installed = Event()

                def keep_busy(conn, gen):
                    probe(conn, gen)
                    start.wait()
                    for _ in range(64):
                        probe(conn, gen)
                        if installed.is_set():
                            break
                    assert installed.wait(8)
                    probe(conn, gen)

                with ThreadPoolExecutor(max_workers=len(active)) as pool:
                    running = [pool.submit(keep_busy, conn, gen) for conn, gen in active]
                    try:
                        start.wait()
                        status = request(management, "/api/gateway/snapshot", "PUT", json.dumps({"acl": config(revision)}))
                        assert status == 200, status
                        wait_for(lambda: request(web, f"/revision/{revision}") == 200, "new revision did not activate")
                    finally:
                        installed.set()
                    for task in running:
                        task.result()
            group = []
            for _ in range(4):
                conn = HTTPConnection("127.0.0.1", web, timeout=3)
                stack.callback(conn.close)
                probe(conn, revision)
                group.append(conn)
            clients[revision] = group
            # Drop references out of order while older sockets are still parked.
            if revision == 4:
                for conn in clients.pop(2):
                    conn.close()
            for generation, saved in reversed(list(clients.items())):
                for conn in saved:
                    probe(conn, generation)
                if len(saved) > 1:
                    saved.pop().close()
        assert process.poll() is None
        for group in clients.values():
            for conn in group:
                conn.close()
        process.terminate()
        assert process.wait(timeout=8) == 0
    print("PASS old and new keep-alive connections retain their routes and origins across five reloads")


if __name__ == "__main__":
    exercise(str(Path(sys.argv[1]).resolve()))

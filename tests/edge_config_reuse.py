"""Exercise live HTTP/1.1 keep-alive connections across five ACL revision reloads."""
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


def probe(conn, revision, allow_404=False):
    previous = conn.sock
    conn.request("GET", f"/revision/{revision}")
    response = conn.getresponse()
    body = response.read()
    assert conn.sock is not None and (previous is None or previous is conn.sock), revision
    if allow_404 and response.status == 404:
        return 404
    assert (response.status, body) == (200, str(revision).encode()), (revision, response.status, body)
    return 200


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
                # Exercise existing keep-alive sockets concurrently across reload.
                # Never let two threads use the same HTTPConnection.
                active = [conn for group in clients.values() for conn in group]
                start = Barrier(len(active) + 1, timeout=5)
                installed = Event()

                def keep_busy(conn, prev_rev, next_rev):
                    probe(conn, prev_rev)
                    start.wait()
                    for _ in range(64):
                        st = probe(conn, prev_rev, allow_404=True)
                        if st == 404 or installed.is_set():
                            break
                    assert installed.wait(8)
                    wait_for(lambda: probe(conn, next_rev, allow_404=True) == 200,
                             f"existing keep-alive did not refresh to revision {next_rev}")
                    assert probe(conn, prev_rev, allow_404=True) == 404

                with ThreadPoolExecutor(max_workers=len(active)) as pool:
                    running = [pool.submit(keep_busy, conn, revision - 1, revision) for conn in active]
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
            connection_count = 4 if sys.platform.startswith("linux") else 2
            for _ in range(connection_count):
                conn = HTTPConnection("127.0.0.1", web, timeout=3)
                stack.callback(conn.close)
                probe(conn, revision)
                group.append(conn)
            clients[revision] = group
            # Drop references out of order while older sockets are still parked.
            if revision == 4:
                for conn in clients.pop(2):
                    conn.close()
            for saved in reversed(list(clients.values())):
                for conn in saved:
                    probe(conn, revision)
                if len(saved) > 1:
                    saved.pop().close()
        assert process.poll() is None
        for group in clients.values():
            for conn in group:
                conn.close()
        process.terminate()
        assert process.wait(timeout=8) == 0
    print("PASS existing and new keep-alive connections refresh routes and preserve sockets across five reloads")


if __name__ == "__main__":
    exercise(str(Path(sys.argv[1]).resolve()))

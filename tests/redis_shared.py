"""Real Redis token bucket shared by two HTTP gateway processes on Linux."""
from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def free():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


def run(root, binaries):
    with ExitStack() as stack:
        def start(command, port):
            child = subprocess.Popen(command, cwd=root, stdout=subprocess.DEVNULL)
            stack.callback(stop, child)
            deadline = time.monotonic() + 10
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=.2).close()
                    return child
                except OSError:
                    time.sleep(.03)
            raise RuntimeError(f"{command[0]} failed to start")

        host = "127.0.0.1"
        origin = stack.enter_context(ThreadingHTTPServer((host, 0), Origin))
        origin.hits = []
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        port = free()
        password = secrets.token_hex(16)
        conf = root / "redis.conf"
        conf.write_text(f'bind {host}\nport {port}\nrequirepass {password}\nsave ""\nappendonly no\n')
        redis = start(["redis-server", conf], port)
        def keys():
            return subprocess.check_output(["redis-cli", "-h", host, "-p", str(port), "-n", "2",
                                            "--raw", "KEYS", "*"],
                                           env={**os.environ, "REDISCLI_AUTH": password}).splitlines()

        ports = []
        for index, binary in enumerate(binaries):
            front = free()
            path = root / f"{index}.acl"
            path.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "{host}:{front}" }}
middlewares "limit" {{
  type = "rate-limit-redis"
  redis_url = "redis://:{password}@{host}:{port}/2"
  rate = 1
  burst = 2
  redis_fail_open = false
}}
routers "limited" {{
  rule = "PathPrefix(`/limited`)"
  service = "origin"
  middlewares = ["limit"]
}}
services "origin" {{
  load_balancer {{
    strategy = "round-robin"
    servers = [{{ url = "http://{host}:{origin.server_port}" }}]
  }}
}}
''')
            start([binary, "--config", path], front)
            ports.append(front)
        def call(index):
            client = HTTPConnection(host, ports[index], timeout=4)
            try:
                client.request("GET", "/limited", headers={"Authorization": "Bearer " + secrets.token_hex(12)})
                response = client.getresponse()
                response.read()
                return response.status
            finally:
                client.close()
        decisions = [call(i) for i in [0, 1, 0, 1]]
        stored = keys()
        if any(b"Bearer" in key for key in stored):
            raise RuntimeError("Authorization appeared in Redis key material")
        assert decisions == [200, 200, 429, 429], decisions
        assert stored == [b"a3s:ratelimit:limited:127.0.0.1"], len(stored)
        time.sleep(1.1)
        assert [call(1), call(0)] == [200, 429]
        stop(redis)
        assert [call(0), call(1)] == [503, 503]
        assert origin.hits == ["/limited"] * 3, origin.hits
        print("PASS shared burst, credential isolation, refill and fail-closed outage")


if __name__ == "__main__":
    if len(sys.argv) != 3 or not __debug__:
        raise SystemExit("expected two binaries and enabled assertions")
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), [str(Path(p).resolve()) for p in sys.argv[1:]])

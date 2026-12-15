"""Compare one or more wire-enabled gateway binaries using only loopback fixtures."""

import argparse
import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Queue


SECRET = b"sk-ABCDEF0123456789ghijkl"
BODY_LIMIT = 8 * 1024 * 1024
observed = Queue()
classified = Queue()


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        status = 201
        content_type = "application/octet-stream"
        if self.path.startswith("/judge/"):
            classified.put((self.path, json.loads(body)["model"]))
            content_type = "application/json"
            if self.path.startswith("/judge/unavailable/"):
                status, body = 503, b"{}"
            else:
                next_step = "block" if self.path.startswith("/judge/block/") else "allow"
                verdict = {"verdict": next_step, "severity": "high", "reason": "local test policy"}
                body = json.dumps({"choices": [{"message": {"content": json.dumps(verdict)}}]}).encode()
                status = 200
        else:
            observed.put((self.path, dict(self.headers.items()), body))
            if self.path.endswith("/egress"):
                body = b'{"content":"here is api_key=' + SECRET + b'"}'
            elif self.path.endswith("/redirect"):
                status, body = 307, b"redirect"
        self.send_response(status)
        if status == 307:
            self.send_header("Location", "/must-not-follow")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def post(port, target, body, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("POST", target, body, headers or {})
        response = connection.getresponse()
        return response.status, response.getheader("Content-Type"), response.read()
    finally:
        connection.close()


def read_response(stream):
    line = stream.readline().split()
    assert len(line) >= 2 and line[0].startswith(b"HTTP/1."), line
    status = int(line[1])
    fields = http.client.parse_headers(stream)
    return status, stream.read(int(fields.get("Content-Length", "0")))


def check_body_framing(port):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection, connection.makefile("rb") as stream:
        connection.sendall(
            b"POST /wire/alice/chunked HTTP/1.1\r\nHost: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n2\r\n\xffa\r\n2\r\nbc\r\n0\r\n\r\n"
            b"POST /wire/bob/after HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Length: 2\r\nConnection: close\r\n\r\n{}"
        )
        assert read_response(stream) == (201, b"\xffabc")
        assert read_response(stream) == (201, b"{}")
        assert observed.get(timeout=1)[0] == "/provider/chunked"
        assert observed.get(timeout=1)[0] == "/provider/after"

    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection, connection.makefile("rb") as stream:
        connection.sendall(
            b"POST /wire/alice/continue HTTP/1.1\r\nHost: localhost\r\n"
            b"Expect: 100-continue\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
        )
        assert read_response(stream) == (100, b"")
        connection.sendall(b"\xff")
        assert read_response(stream) == (201, b"\xff")
        assert observed.get(timeout=1)[0] == "/provider/continue"

    binary_body = b"\xff" + b"a" * (BODY_LIMIT - 1)
    status, _, result = post(port, "/wire/alice/maximum", binary_body)
    assert status == 201 and result == binary_body, (status, len(result))
    path, _, forwarded = observed.get(timeout=1)
    assert path == "/provider/maximum" and forwarded == binary_body

    for framing in [
        b"Content-Length: %d\r\n\r\n" % (BODY_LIMIT + 1),
        b"Transfer-Encoding: chunked\r\n\r\n%x\r\n" % (BODY_LIMIT + 1),
    ]:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as connection, connection.makefile("rb") as stream:
            try:
                connection.sendall(b"POST /wire/alice/overflow HTTP/1.1\r\nHost: localhost\r\n" + framing)
                connection.sendall(binary_body + b"a\r\n0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError):
                # Some servers reject the length before consuming the payload.
                pass
            assert read_response(stream)[0] == 413
    assert observed.empty()


@contextmanager
def wire(binary, origin, log_path, policy="", *, equals=False, ca_file=None):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    with log_path.open("w") as log:
        env = {**os.environ, "NO_PROXY": "127.0.0.1,localhost"}
        if ca_file is not None:
            env["SSL_CERT_FILE"] = str(ca_file)
        options = [("--listen", f"127.0.0.1:{port}"), ("--upstream", origin), ("--sentry-config", policy)]
        flags = [f"{name}={value}" for name, value in options] if equals else [item for option in options for item in option]
        proc = subprocess.Popen([binary, "wire", *flags], stdout=log, stderr=log, env=env)
        try:
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise AssertionError(f"wire did not start: {log_path.read_text()}")
            yield port, proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def check(binary, base, logs):
    for invalid in (["--sentry-config"], ["--unexpected"], [f"--upstream={base}"]):
        rejected = subprocess.run([binary, "wire", "--upstream", base, *invalid], capture_output=True, timeout=5)
        assert rejected.returncode != 0, invalid

    open_log, closed_log = logs / "default.log", logs / "strict.log"
    with wire(binary, base, open_log) as (port, _):
        content = b'{"content":"value ' + SECRET + b'"}'
        suffix = "/echo?api-version=2024-02-01&name=a%2Bb"
        headers = {"Authorization": "Bearer local-fixture", "Accept-Encoding": "gzip",
                   "Connection": "keep-alive, X-Local", "X-Local": "do-not-forward"}
        assert post(port, "/wire/alice" + suffix, content, headers) == (
            201, "application/octet-stream", content
        )
        path, upstream_headers, forwarded = observed.get(timeout=1)
        upstream_headers = {key.lower(): value for key, value in upstream_headers.items()}
        assert path == "/provider" + suffix
        assert SECRET not in forwarded and b"A3S_REDACTED" in forwarded
        assert upstream_headers["authorization"] == "Bearer local-fixture"
        assert "accept-encoding" not in upstream_headers and "x-local" not in upstream_headers

        binary_body = b"\xff\x80\x00\n"
        assert post(port, "/wire/alice?arg=1", binary_body) == (201, "application/octet-stream", binary_body)
        path, _, forwarded = observed.get(timeout=1)
        assert path == "/provider?arg=1" and forwarded == binary_body
        assert post(port, "/wire/alice/redirect", b"{}")[0] == 307
        assert observed.get(timeout=1)[0] == "/provider/redirect"
        assert post(port, "/different-path", b"{}")[0] == 404
        assert observed.empty()
        check_body_framing(port)

    with wire(binary, base, closed_log, "fail_closed = true\n") as (port, _):
        status, content_type, body = post(port, "/wire/alice/egress", b'{"content":"what is 2+2?"}')
        assert (status, content_type) == (403, "application/json"), (status, body)
        assert json.loads(body)["error"] == "blocked by a3s wire firewall" and SECRET not in body
        assert observed.get(timeout=1)[0] == "/provider/egress"

    local_policy = logs / "local-rule.acl"
    local_policy.write_text('''rules = [
      { name = "local-fixture", on = "SslContent", match = "restricted-fixture",
        verdict = "block", severity = "medium", reason = "local policy" },
    ]
    ''')
    request_log = logs / "request-block.log"
    with wire(binary, base, request_log, str(local_policy), equals=True) as (port, _):
        status, _, body = post(port, "/wire/alice/request-denied", b"restricted-fixture")
        assert status == 403 and "local policy" in json.loads(body)["reason"], (status, body)
        assert observed.empty()

    judge_logs = []
    for mode, expected in (("block", 403), ("allow", 201), ("unavailable", 403)):
        endpoint = base.removesuffix("/provider") + f"/judge/{mode}/v1"
        policy = f'''fail_closed = true
llm {{
  url = "{endpoint}"
  model = "local-judge"
  timeout_s = 2
}}
'''
        log_path = logs / f"judge-{mode}.log"
        judge_logs.append(log_path)
        with wire(binary, base, log_path, policy) as (port, _):
            status, _, body = post(port, "/wire/alice/egress", b"{}")
            assert status == expected, (mode, status, body)
            assert (SECRET in body) == (expected == 201)
            assert observed.get(timeout=1)[0] == "/provider/egress"
            calls = [classified.get(timeout=1)]
            while not classified.empty():
                calls.append(classified.get_nowait())
            assert all(call == (f"/judge/{mode}/v1/chat/completions", "local-judge") for call in calls), calls
            print(f"{Path(binary).name}: local judge {mode} evaluated {len(calls)} time(s)")

    traces = []
    for log_path in (open_log, closed_log, request_log, *judge_logs):
        raw = log_path.read_bytes()
        assert SECRET not in raw
        for line in raw.splitlines():
            if line.startswith(b"{"):
                traces.append(json.loads(line))
    assert any(t["direction"].lower() == "request" and t["redacted"] == 1 and not t["blocked"] for t in traces), traces
    assert any(t["direction"].lower() == "response" and t["blocked"] for t in traces), traces
    assert any(t["direction"].lower() == "request" and t["blocked"] for t in traces), traces
    print(f"PASS {Path(binary).name}: forwarding, body framing, inspection, masking and audit")


def check_tls(binary, logs):
    identities = []
    for ip in ("127.0.0.1", "127.0.0.2"):
        cert, key = logs / f"origin-{ip}.crt", logs / f"origin-{ip}.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1", "-subj", "/CN=local-wire",
             "-addext", f"subjectAltName=IP:{ip}", "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True,
        )
        identities.append((cert, key))
    matching, wrong_ip = identities
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"https://127.0.0.1:{server.server_port}/provider"
            for identity, trusted, expected in [(matching, False, 502), (wrong_ip, True, 502), (matching, True, 201)]:
                cert, key = identity
                ssl_context.load_cert_chain(cert, key)
                ca_file = cert if trusted else None
                with wire(binary, origin, logs / "tls.log", ca_file=ca_file) as (port, _):
                    status, _, body = post(port, "/wire/alice/tls", b"{}")
                    assert status == expected, (origin, ca_file, status, body)
                    if expected == 201:
                        assert body == b"{}" and observed.get(timeout=1)[0] == "/provider/tls"
                    else:
                        assert observed.empty()
        finally:
            server.shutdown()
            thread.join()
    print(f"PASS {Path(binary).name}: HTTPS trust, hostname and provider path")


class PausedOrigin(Origin):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/body":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"a")
        self.server.pending.put(self.path)
        self.server.resume.wait(timeout=10)


def stop_proxy(process):
    started = time.monotonic()
    process.terminate()
    assert process.wait(timeout=2) == 0, process.returncode
    return time.monotonic() - started


def check_shutdown(binary, logs):
    with ThreadingHTTPServer(("127.0.0.1", 0), PausedOrigin) as server:
        server.pending = Queue()
        server.resume = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with wire(binary, base, logs / "shutdown.log") as (port, process), ExitStack() as sockets:
                for path in ("headers", "body"):
                    downstream = sockets.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
                    downstream.sendall(f"POST /wire/alice/{path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}".encode())
                    assert server.pending.get(timeout=2) == f"/{path}"
                upload = sockets.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
                with upload.makefile("rb") as stream:
                    upload.sendall(b"POST /wire/alice/upload HTTP/1.1\r\nHost: localhost\r\n"
                                   b"Content-Length: 2\r\nExpect: 100-continue\r\n\r\n")
                    assert read_response(stream) == (100, b"")
                upload.sendall(b"a")
                for _ in range(32):
                    sockets.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
                http_stop_s = stop_proxy(process)
        finally:
            server.resume.set()
            server.shutdown()
            thread.join()

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        base = f"https://127.0.0.1:{listener.getsockname()[1]}"
        with wire(binary, base, logs / "shutdown-tls.log") as (port, process):
            with socket.create_connection(("127.0.0.1", port), timeout=2) as downstream:
                downstream.sendall(b"POST /wire/alice/tls HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}")
                upstream, _ = listener.accept()
                with upstream:
                    upstream.settimeout(2)
                    assert upstream.recv(1) == b"\x16"
                    tls_stop_s = stop_proxy(process)
    print(f"PASS {Path(binary).name}: shutdown with pending HTTP I/O and queued clients ({http_stop_s:.3f} s), "
          f"and pending TLS handshake ({tls_stop_s:.3f} s)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="+")
    parser.add_argument("--local-ca", action="store_true", help="test OpenSSL trust using a loopback certificate")
    parser.add_argument("--shutdown", action="store_true", help="test graceful shutdown of the K wire process")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server, tempfile.TemporaryDirectory() as directory:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for binary in args.binary:
                check(binary, f"http://127.0.0.1:{server.server_port}/provider", Path(directory))
                if args.local_ca:
                    check_tls(binary, Path(directory))
                if args.shutdown:
                    check_shutdown(binary, Path(directory))
        finally:
            server.shutdown()
            thread.join()

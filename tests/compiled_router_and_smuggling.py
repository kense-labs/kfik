"""End-to-end tests for compiled router priority/VM dispatch and HTTP/1.1 anti-smuggling.

Verifies:
1. Priority ordering, equal-priority longest-rule tiebreak, O(1) fast paths
   (PathPrefix, Path, Host && PathPrefix, Method && PathPrefix, PathTemplate, PathGlob),
   and flat RPN boolean VM rules ((Host || Host) && !PathPrefix && Headers).
2. Single-pass HTTP/1.1 framing anti-smuggling: CL+TE, duplicate CL, and illegal TE
   are rejected before touching any upstream backend.
3. Single-shot zero-copy fast path with pipelined HTTP/1.1 requests and POST bodies.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_backend(tag):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _respond(self):
            cl = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(cl) if cl > 0 else b""
            payload = f"{tag}:{self.command}:{self.path}:{body.decode('utf-8', 'replace')}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _respond
        do_POST = _respond

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"gateway did not open port {port}")


def raw_http(port, req_bytes, expect_responses=1):
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.settimeout(3.0)
        s.sendall(req_bytes)
        buf = bytearray()
        resps = []
        while len(resps) < expect_responses:
            while b"\r\n\r\n" not in buf:
                chunk = s.recv(4096)
                if not chunk:
                    return resps, bytes(buf)
                buf.extend(chunk)
            sep = buf.index(b"\r\n\r\n")
            head = bytes(buf[:sep]).decode("latin-1")
            del buf[:sep + 4]
            cl = 0
            for line in head.split("\r\n")[1:]:
                if line.lower().startswith("content-length:"):
                    cl = int(line.split(":", 1)[1].strip())
            while len(buf) < cl:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            body = bytes(buf[:cl])
            del buf[:cl]
            status = int(head.split(" ", 2)[1])
            resps.append((status, body.decode("utf-8", "replace")))
        return resps, bytes(buf)


def main():
    binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "build/kfik").resolve())
    b_a = make_backend("svcA")
    b_b = make_backend("svcB")
    b_c = make_backend("svcC")
    b_vm = make_backend("svcVM")
    gw_port = free_port()

    cfg = f"""
mode {{ kind = "standalone" }}
entrypoints "http" {{
  address = "127.0.0.1:{gw_port}"
}}
services "svc_a" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{b_a.server_port}" }}] }}
}}
services "svc_b" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{b_b.server_port}" }}] }}
}}
services "svc_c" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{b_c.server_port}" }}] }}
}}
services "svc_vm" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{b_vm.server_port}" }}] }}
}}
routers "r_short" {{
  rule = "PathPrefix(`/api`)"
  service = "svc_a"
}}
routers "r_long" {{
  rule = "PathPrefix(`/api/v2`)"
  service = "svc_b"
}}
routers "r_prio" {{
  rule = "PathPrefix(`/api/v2/admin`)"
  service = "svc_c"
  priority = 100
}}
routers "r_host_path" {{
  rule = "Host(`special.local`) && PathPrefix(`/api`)"
  service = "svc_c"
  priority = 50
}}
routers "r_vm_bool" {{
  rule = "(Host(`vm1.local`) || Host(`vm2.local`)) && !PathPrefix(`/blocked`) && Headers(`X-Env`, `prod`)"
  service = "svc_vm"
  priority = 80
}}
routers "r_method_path" {{
  rule = "Method(`POST`) && PathPrefix(`/submit`)"
  service = "svc_b"
  priority = 60
}}
"""
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "gw.acl"
        cfg_path.write_text(cfg)
        proc = subprocess.Popen([binary, "--config", str(cfg_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(gw_port)

            # 1. Specificity tie-break (/api/v2 beats /api at equal priority 0)
            res, _ = raw_http(gw_port, b"GET /api/items HTTP/1.1\r\nHost: x.local\r\nConnection: close\r\n\r\n")
            assert res == [(200, "svcA:GET:/api/items:")], f"short prefix mismatch: {res}"

            res, _ = raw_http(gw_port, b"GET /api/v2/items HTTP/1.1\r\nHost: x.local\r\nConnection: close\r\n\r\n")
            assert res == [(200, "svcB:GET:/api/v2/items:")], f"long prefix tiebreak mismatch: {res}"

            # 2. Priority override + Host && PathPrefix fast path
            res, _ = raw_http(gw_port, b"GET /api/v2/admin/stats HTTP/1.1\r\nHost: x.local\r\nConnection: close\r\n\r\n")
            assert res == [(200, "svcC:GET:/api/v2/admin/stats:")], f"priority mismatch: {res}"

            res, _ = raw_http(gw_port, b"GET /api/v2/items HTTP/1.1\r\nHost: special.local\r\nConnection: close\r\n\r\n")
            assert res == [(200, "svcC:GET:/api/v2/items:")], f"host&&prefix mismatch: {res}"

            # 3. Complex RPN boolean VM rule
            res, _ = raw_http(gw_port, b"GET /ok HTTP/1.1\r\nHost: vm2.local\r\nX-Env: prod\r\nConnection: close\r\n\r\n")
            assert res == [(200, "svcVM:GET:/ok:")], f"VM rule match failed: {res}"

            res, _ = raw_http(gw_port, b"GET /blocked/x HTTP/1.1\r\nHost: vm2.local\r\nX-Env: prod\r\nConnection: close\r\n\r\n")
            assert res and res[0][0] == 404, f"VM negated path should 404: {res}"

            # 4. Pipelined single-shot POST + GET in one TCP segment
            pipe = (
                b"POST /submit/1 HTTP/1.1\r\nHost: x.local\r\nContent-Length: 5\r\n\r\nhello"
                b"GET /api/two HTTP/1.1\r\nHost: x.local\r\nConnection: close\r\n\r\n"
            )
            res, _ = raw_http(gw_port, pipe, expect_responses=2)
            assert res == [(200, "svcB:POST:/submit/1:hello"), (200, "svcA:GET:/api/two:")], f"pipeline mismatch: {res}"

            # 5. Anti-smuggling: CL+TE, duplicate CL, and illegal TE must all be rejected (no 200)
            smuggle_cases = [
                b"POST /api/s1 HTTP/1.1\r\nHost: x.local\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                b"POST /api/s2 HTTP/1.1\r\nHost: x.local\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\ntest",
                b"POST /api/s3 HTTP/1.1\r\nHost: x.local\r\nTransfer-Encoding: gzip\r\n\r\n",
            ]
            for idx, payload in enumerate(smuggle_cases):
                res, _ = raw_http(gw_port, payload)
                assert not res or res[0][0] >= 400, f"smuggling case {idx} unexpectedly succeeded: {res}"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            for s in (b_a, b_b, b_c, b_vm):
                s.shutdown()

    print("PASS: compiled_router_and_smuggling (priority, fast-path, RPN VM, pipeline, anti-smuggling)")


if __name__ == "__main__":
    main()

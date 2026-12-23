#!/usr/bin/env python3
"""End-to-end TLS ClientHello HostSNI passthrough & malformed ClientHello resilience test."""
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_cert(root: Path, name: str, cn: str):
    cert = root / f"{name}.crt"
    key = root / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", f"/CN={cn}", "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )
    return cert, key


def start_tls_echo(cert: Path, key: Path, tag: bytes):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def run():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                raw, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(raw, server_side=True) as conn:
                    conn.settimeout(2.0)
                    req = conn.recv(1024)
                    conn.sendall(tag + b":" + req)
            except OSError:
                raw.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return port, stop, srv


def wait_port(port: int, timeout: float = 10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"gateway port {port} did not open")


def tls_roundtrip(port: int, sni: str, payload: bytes) -> bytes:
    ctx = ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as conn:
            conn.settimeout(5.0)
            conn.sendall(payload)
            return conn.recv(1024)


def main():
    binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "build/kfik").resolve())
    with tempfile.TemporaryDirectory(prefix="kgw-sni-e2e-") as tmp:
        root = Path(tmp)
        c_exact, k_exact = gen_cert(root, "exact", "exact.sni.test")
        c_wild, k_wild = gen_cert(root, "wild", "app.wild.test")
        c_any, k_any = gen_cert(root, "any", "fallback.other.test")

        p_exact, s1, l1 = start_tls_echo(c_exact, k_exact, b"EXACT")
        p_wild, s2, l2 = start_tls_echo(c_wild, k_wild, b"WILD")
        p_any, s3, l3 = start_tls_echo(c_any, k_any, b"CATCHALL")
        gw_port = free_port()

        cfg = root / "sni.acl"
        cfg.write_text(f"""
mode {{ kind = "standalone" }}
entrypoints "tcp_sni" {{
  address = "127.0.0.1:{gw_port}"
  protocol = "tcp"
}}
services "svc_exact" {{
  load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{p_exact}" }}] }}
}}
services "svc_wild" {{
  load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{p_wild}" }}] }}
}}
services "svc_any" {{
  load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{p_any}" }}] }}
}}
routers "r_exact" {{
  rule = "HostSNI(`exact.sni.test`)"
  entrypoints = ["tcp_sni"]
  service = "svc_exact"
  priority = 10
}}
routers "r_wild" {{
  rule = "HostSNI(`*.wild.test`)"
  entrypoints = ["tcp_sni"]
  service = "svc_wild"
  priority = 10
}}
routers "r_any" {{
  rule = "HostSNI(`*`)"
  entrypoints = ["tcp_sni"]
  service = "svc_any"
  priority = 1
}}
""")
        proc = subprocess.Popen([binary, "--config", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(gw_port)
            # 1. Exact HostSNI beats wildcard and catch-all
            assert tls_roundtrip(gw_port, "exact.sni.test", b"ping1") == b"EXACT:ping1"
            # 2. Wildcard HostSNI matches subdomain
            assert tls_roundtrip(gw_port, "app.wild.test", b"ping2") == b"WILD:ping2"
            # 3. Catch-all HostSNI(`*`) routes unmatched SNI
            assert tls_roundtrip(gw_port, "fallback.other.test", b"ping3") == b"CATCHALL:ping3"

            # 4. Malformed / truncated TLS ClientHello records must be safely rejected without crashing gateway
            bad_packets = [
                b"\x16\x03\x01\x00\x05hello",  # truncated record (< 43 bytes)
                b"\x16\x03\x01\x00\x40\x01\x00\x00\x3c\x03\x03" + b"\x00" * 32 + b"\xff",  # invalid session_id len past limit
                b"\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03" + b"\x00" * 32 + b"\x00\x00\x02\x00\x2f\x01\x00\x00\x20\x00\x00\x00\x50",  # extension overflow
            ]
            for pkt in bad_packets:
                with socket.create_connection(("127.0.0.1", gw_port), timeout=2.0) as raw:
                    raw.settimeout(1.0)
                    raw.sendall(pkt)
                    raw.shutdown(socket.SHUT_WR)
                    try:
                        _ = raw.recv(64)
                    except OSError:
                        pass

            # 5. Gateway remains completely healthy after malformed packets
            assert proc.poll() is None, "gateway crashed on malformed ClientHello"
            assert tls_roundtrip(gw_port, "exact.sni.test", b"after-bad") == b"EXACT:after-bad"
            print("PASS: tls_sni_passthrough_e2e")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            for ev in (s1, s2, s3):
                ev.set()
            for sock in (l1, l2, l3):
                sock.close()


if __name__ == "__main__":
    main()

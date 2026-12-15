"""Repeatedly stop a TLS witness after active requests using one persistent DB."""
import http.client
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def exercise(binary, rounds):
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        cert, key = root / "server.pem", root / "server.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1",
                        "-keyout", key, "-out", cert], check=True)
        tls = ssl.create_default_context(cafile=str(cert))
        for i in range(rounds):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            process = subprocess.Popen(
                [binary, "witness", "--db", root / "witness.sqlite", "--bind", "127.0.0.1",
                 "--port", str(port), "--token-env", "WITNESS_TOKEN", "--cert", cert, "--key", key],
                env={**os.environ, "WITNESS_TOKEN": "witness-local-test"})
            try:
                deadline = time.monotonic() + 10
                for request in range(10):
                    while True:
                        conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=3)
                        try:
                            conn.request("GET", "/healthz", headers={"Connection": "close"})
                            response = conn.getresponse()
                            assert response.status == 200 and response.read()
                            break
                        except ConnectionRefusedError:
                            if request or process.poll() is not None or time.monotonic() >= deadline:
                                raise
                            time.sleep(.03)
                        finally:
                            conn.close()
                process.terminate()
                code = process.wait(timeout=10)
                if code:
                    raise RuntimeError(f"witness round {i + 1} exited with {code}")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        print(f"PASS {rounds} TLS witness restarts and {10 * rounds} health checks")


if __name__ == "__main__":
    exercise(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 10)

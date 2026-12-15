"""Run the Rust paired transport harness with a native, ephemeral OpenBao in Linux."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys


@contextmanager
def local_transit(scratch, cert, key, ca, wait_until):
    from openbao_kms import Transit, KmsFixture

    config = scratch / "openbao"
    config.mkdir(mode=0o700)
    (config / "tls.crt").write_bytes(cert)
    (config / "tls.key").write_bytes(key)
    (config / "tls.key").chmod(0o600)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    settings = {
        "disable_mlock": True,
        "storage": {"inmem": {}},
        "listener": {"tcp": {
            "address": address,
            "tls_cert_file": "tls.crt",
            "tls_key_file": "tls.key",
            "tls_min_version": "tls12",
        }},
    }
    (config / "service.json").write_text(json.dumps(settings))
    with (scratch / "openbao.log").open("wb") as log:
        child = subprocess.Popen([os.environ["BAO_BINARY"], "server", "-config=service.json"],
                                 cwd=config, stdout=log, stderr=subprocess.STDOUT,
                                 env={"PATH": os.environ["PATH"], "HOME": str(config)})
        try:
            transit = Transit("https://" + address, ca)
            def ready():
                if child.poll() is not None:
                    raise RuntimeError(f"OpenBao failed to start, see {log.name}")
                return transit.request("sys/init", None, {}, method="GET")[0] == 200
            wait_until(ready)
            yield KmsFixture(transit)
        finally:
            child.terminate()
            try:
                child.wait(timeout=6)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == "__main__":
    if not __debug__ or "--openbao" not in sys.argv:
        raise SystemExit("require --openbao and enabled Python assertions")
    repo = Path(os.environ.get("RUST_REPO", Path(__file__).resolve().parents[1]))
    sys.path.insert(0, str(repo.resolve() / "tests"))
    import kstack_maas_transport as harness
    harness.openbao = local_transit
    harness.main()

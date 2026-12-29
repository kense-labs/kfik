import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
from threading import Thread


def package(binary, license_file):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        archive.add(binary, arcname="kfik")
        if license_file is not None:
            archive.add(license_file, arcname="Unicode.LICENSE")
    return buffer.getvalue()


def check_update(binary, archive, target, expected_binary, *, override_platform=True):
    version = "999.0.0"
    asset = f"kfik-{version}-{target}.tar.gz"
    checksum = f"{hashlib.sha256(archive).hexdigest()}  {asset}\n".encode()

    class ReleaseFixture(BaseHTTPRequestHandler):
        def do_GET(self):
            body = responses.get(self.path)
            if body is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), ReleaseFixture) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        release = {
            "tag_name": f"v{version}",
            "draft": False,
            "prerelease": False,
            "assets": [{"name": name, "browser_download_url": f"{url}/{name}"}
                       for name in (asset, "SHA256SUMS")],
        }
        responses = {
            "/repos/kense-labs/kfik/releases": json.dumps([release]).encode(),
            "/SHA256SUMS": checksum,
            f"/{asset}": archive,
        }
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                executable = Path(tmp) / "kfik"
                shutil.copy2(binary, executable)
                inode = executable.stat().st_ino
                env = {**os.environ, "KFIK_GITHUB_API_BASE": url}
                if override_platform:
                    env["KFIK_PLATFORM"] = target
                else:
                    env.pop("KFIK_PLATFORM", None)
                    env.pop("KGATEWAY_PLATFORM", None)
                result = subprocess.run(
                    [executable, "update"], capture_output=True, text=True, timeout=30,
                    env=env,
                )
                assert result.returncode == 0, result.stderr
                assert f"Updated kfik to v{version}" in result.stdout, result.stdout
                assert executable.stat().st_ino != inode, "Expected an atomic executable replacement"
                assert executable.read_bytes() == expected_binary, "Installed executable must match the package"
        finally:
            server.shutdown()
            worker.join()


def main():
    if not sys.platform.startswith("linux"):
        print("SKIP: self-update requires a Linux executable")
        return

    binary = Path(sys.argv[1]).resolve()
    machine = {"aarch64": "arm64", "x86_64": "x86_64"}[platform.machine()]
    target = f"linux-{machine}"
    license_file = Path(__file__).resolve().parents[1] / "native" / "kgw_gcp_unicode.LICENSE"
    fixture = Path(os.environ.get("KFIK_UPDATE_FIXTURE", binary))
    for license_entry in (None, license_file):
        check_update(binary, package(fixture, license_entry), target, fixture.read_bytes())

    if len(sys.argv) > 2:
        archive_path = Path(sys.argv[2])
        with tarfile.open(archive_path, mode="r:gz") as archive:
            member = "kfik" if "kfik" in archive.getnames() else "kgateway"
            expected_binary = archive.extractfile(member).read()
        archive_target = target + "-musl" if archive_path.name.endswith("-musl.tar.gz") else target
        check_update(binary, archive_path.read_bytes(), archive_target, expected_binary, override_platform=False)

    print("PASS: self-update verifies and installs packages with and without a Unicode license")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Verify byte ranges, validators, metadata and digest checks over HTTP."""
import hashlib
import base64
import gzip
from http.client import HTTPConnection
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import shutil

from listener_reload import free_port, wait_for


def exercise(binary, temp):
    port = free_port(socket.SOCK_STREAM)
    assets = temp / "web"
    assets.mkdir()
    manifest = temp / "manifest.json"
    config = temp / "server.json"
    blob = b"0123456789"
    kinds = {"html": "text/html", "css": "text/css", "js": "application/javascript",
             "mjs": "application/javascript", "json": "application/json", "svg": "image/svg+xml",
             "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "txt": "text/plain",
             "md": "text/plain", "wasm": "application/wasm", "bin": "application/octet-stream"}
    for extension in kinds:
        (assets / ("index." + extension)).write_bytes(blob)
    pre_body = b"precompressed static body\n" * 20
    (assets / "pre.txt").write_bytes(pre_body)
    (assets / "pre.txt.gz").write_bytes(gzip.compress(pre_body, mtime=0))
    # Brotli bytes for `precompressed static body\n` repeated twenty times.
    (assets / "pre.txt.br").write_bytes(base64.b64decode(
        "HwcCAMRj7DvL3mJz9SCPcEKbrjBN5c5IcRezZKhUfVA="
    ))
    (assets / "fallback.txt").write_bytes(pre_body)
    (assets / "fallback.txt.gz").write_bytes(gzip.compress(pre_body, mtime=0))
    manifest.write_text("{}")
    config.write_text(json.dumps({
        "entrypoints": {"web": {"address": f"127.0.0.1:{port}"}},
        "services": {"files": {"static_root": str(assets), "static_manifest": str(manifest),
                                  "static_precompressed": True}},
        "routers": {"files": {"rule": "PathPrefix(`/`)", "service": "files"}},
    }))
    checks = 0

    def fetch(path="/index.txt", status=200, body=blob, method="GET", return_body=False, **headers):
        nonlocal checks
        client = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            client.request(method, path, headers={"Connection": "close", **headers})
            response = client.getresponse()
            actual = response.read()
            assert response.status == status, (path, headers, status, response.status, actual)
            if body is not None:
                assert actual == body, (path, headers, actual, body)
            checks += 1
            return response.headers, actual if return_body else None
        finally:
            client.close()

    child = subprocess.Popen([binary, "--config", config], cwd=temp)
    try:
        wait_for(lambda: fetch("/")[0]["Content-Type"].startswith("text/html"), "index failed")
        for ext, kind in kinds.items():
            assert fetch("/index." + ext)[0]["Content-Type"].split(";")[0] == kind
        etag = fetch()[0]["ETag"]
        assert etag
        for tag in ("*", etag, "W/" + etag):
            fetch(status=304, body=b"", **{"If-None-Match": tag})
        fetch(**{"If-None-Match": '"other"'})
        fetch(method="HEAD", body=b"")
        fetch(method="POST", status=405, body=None)
        for spec, start, end in (("-3", 7, 9), ("-15", 0, 9), ("4-", 4, 9), ("3-90", 3, 9),
                                 ("0-0", 0, 0), ("9-9", 9, 9)):
            meta, _ = fetch(status=206, body=blob[start:end+1], Range="bytes=" + spec)
            assert meta["Content-Range"] == f"bytes {start}-{end}/10"
        for spec in ("10-", "99-101", "5-2"):
            assert fetch(status=416, body=None, Range="bytes=" + spec)[0]["Content-Range"] == "bytes */10"
        for spec in ("other=3-4", "bytes=0-1,3-4", "bytes=x", "bytes=0-z", "bytes=-0"):
            fetch(Range=spec)
        fetch("/absent", 404, None)
        fetch("/./index.txt")
        encoded, plain_wire = fetch("/pre.txt", body=pre_body, return_body=True)
        assert encoded.get("Content-Encoding") is None and plain_wire == pre_body
        assert "accept-encoding" in {part.strip().lower() for part in encoded.get("Vary", "").split(",")}
        encoded, plain_wire = fetch("/pre.txt", body=pre_body, return_body=True,
                                    **{"Accept-Encoding": "gzip;q=0.8"})
        assert encoded.get("Content-Encoding") is None and plain_wire == pre_body
        encoded, br_wire = fetch("/pre.txt", body=None, return_body=True, **{"Accept-Encoding": "br"})
        assert encoded["Content-Encoding"] == "br"
        if shutil.which("brotli"):
            decoded = subprocess.run(["brotli", "--decompress", "--stdout"], input=br_wire,
                                     stdout=subprocess.PIPE, check=True).stdout
            assert decoded == pre_body
        encoded, plain_wire = fetch("/pre.txt", body=pre_body, return_body=True,
                                    **{"Accept-Encoding": "br;q=0.2, gzip;q=0.9"})
        assert encoded.get("Content-Encoding") is None and plain_wire == pre_body
        encoded, plain_wire = fetch("/pre.txt", body=pre_body, return_body=True,
                                    **{"Accept-Encoding": "br;q=0.9, gzip;q=0.2"})
        assert encoded.get("Content-Encoding") is None and plain_wire == pre_body
        encoded, gz_wire = fetch("/pre.txt", body=None, return_body=True,
                                 **{"Accept-Encoding": "br;q=0, gzip;q=0.9, identity;q=0"})
        assert encoded["Content-Encoding"] == "gzip" and gzip.decompress(gz_wire) == pre_body
        encoded, br_wire = fetch("/pre.txt", body=None, return_body=True,
                                 **{"Accept-Encoding": "br;q=0.9, gzip;q=0.2, identity;q=0"})
        assert encoded["Content-Encoding"] == "br"
        encoded, plain_wire = fetch("/pre.txt", body=pre_body, return_body=True,
                                    **{"Accept-Encoding": "br", "Cache-Control": "no-transform"})
        assert encoded.get("Content-Encoding") is None and plain_wire == pre_body
        encoded, range_wire = fetch("/pre.txt", status=206, body=pre_body[:8], return_body=True,
                                    Range="bytes=0-7", **{"Accept-Encoding": "br"})
        assert encoded.get("Content-Encoding") is None
        assert encoded["Content-Range"] == "bytes 0-7/520" and range_wire == pre_body[:8]
        encoded, gz_wire = fetch("/fallback.txt", body=None, return_body=True,
                                 **{"Accept-Encoding": "br, gzip"})
        assert encoded["Content-Encoding"] == "gzip" and gzip.decompress(gz_wire) == pre_body
        (assets / "pre.txt.gz").unlink()
        encoded, selected = fetch("/pre.txt", body=None, return_body=True,
                                  **{"Accept-Encoding": "gzip, br;q=0.8, identity;q=0"})
        assert encoded["Content-Encoding"] == "br" and selected == br_wire
        fetch("/pre.txt", status=406, body=None, **{"Accept-Encoding": "gzip, identity;q=0"})
        fetch("/pre.txt", status=406, body=None, **{"Accept-Encoding": "*;q=0"})
        fetch("/pre.txt", body=pre_body, **{"Accept-Encoding": "*;q=0, identity;q=0.1"})
        encoded, selected = fetch("/pre.txt", body=None, return_body=True,
                                  **{"Accept-Encoding": "*;q=0, br;q=0.5"})
        assert encoded["Content-Encoding"] == "br" and selected == br_wire
        encoded, plain_wire = fetch("/index.txt", body=blob, return_body=True,
                                    **{"Accept-Encoding": "br"})
        assert encoded.get("Content-Encoding") is None and plain_wire == blob
        assert "accept-encoding" in {part.strip().lower() for part in encoded.get("Vary", "").split(",")}
        digest = hashlib.sha256(blob).hexdigest()
        for name in ("index.txt", "/index.txt"):
            entry = {name: {"sha256": "sha256:" + digest, "content_type": "application/x-test"}}
            for mapping in (entry, {"files": entry}):
                manifest.write_text(json.dumps(mapping))
                assert fetch()[0]["Content-Type"] == "application/x-test"
        for invalid in ('{"index.txt":{}}', '{"index.txt":{"sha256":"wrong"}}', "{"):
            manifest.write_text(invalid)
            fetch(status=502, body=None)
        manifest.unlink()
        fetch(status=502, body=None)
    finally:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise
    print(f"PASS {checks} static HTTP checks including ranges, validators and manifests")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(sys.argv[1]).resolve(), Path(tmp))

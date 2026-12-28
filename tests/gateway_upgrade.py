"""Gateway journal exchange and cold recovery of a standalone snapshot and usage cursor."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
from threading import Thread
import time
from urllib.error import URLError

from managed_snapshot_e2e import NODE_TOKEN, PREFIX, Upstream, request, verify


class Collector(Upstream):
    """Serve the proxied route and return real 503/200 responses to usage uploads."""

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        status = 200 if self.server.accept else 503
        self.server.attempts.append((self.path, status, json.loads(body)["records_jsonl"].encode()))
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


def wait_for(predicate, message):
    deadline = time.monotonic() + 12
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(message)
        time.sleep(0.05)


def ports():
    with socket.socket() as node, socket.socket() as edge:
        for listener in (node, edge):
            listener.bind(("127.0.0.1", 0))
        return node.getsockname()[1], edge.getsockname()[1]


def drill(old, new, directory, restored):
    metadata = directory / "evidence.json"
    snapshot = directory / "snapshot.json"
    config = directory / "bootstrap.acl"
    usage = directory / "usage" / "usage.jsonl"
    offset = usage.with_suffix(".offset")
    if restored:
        evidence = json.loads(metadata.read_text())
        node, edge, origin = evidence["ports"]
        for path in (config, snapshot, usage, offset):
            assert sha256(path.read_bytes()).hexdigest() == evidence["sha256"][path.name], path
    else:
        directory.mkdir(parents=True)
        origin = 0
        evidence = {"stages": []}

    def api(path="snapshot", **kwargs):
        code, raw = request(f"http://127.0.0.1:{node}{PREFIX}/{path}",
                            token=f"Bearer {NODE_TOKEN}", **kwargs)
        assert code == 200, (path, code)
        return json.loads(raw)

    def cursor():
        return int(offset.read_text()) if offset.exists() else 0

    @contextmanager
    def running(binary, name):
        server.accept = False
        server.attempts = []
        with (directory / f"{name}.log").open("wb") as log, subprocess.Popen(
            [binary, "--config", config], cwd=directory, stdout=log, stderr=subprocess.STDOUT,
            env={**os.environ, "SNAPSHOT_TEST_NODE_TOKEN": NODE_TOKEN},
        ) as process:
            def ready():
                assert process.poll() is None, (name, process.returncode)
                try:
                    return bool(api())
                except URLError:
                    return False
            try:
                wait_for(ready, f"{name} gateway startup")
                yield
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        raise
            assert process.returncode in (0, -15), (name, process.returncode)

    def check_snapshot(generation):
        status = api()
        assert status["generation"] == generation, status
        if generation:
            state = json.loads(snapshot.read_text())
            assert state["generation"] == generation and state["acl"] == acl(generation)
            assert state["checksum"] == status["checksum"] == sha256(acl(generation).encode()).hexdigest()
            assert snapshot.stat().st_mode & 0o077 == 0

    def acl(generation):
        return config.read_text() + f'''
services "origin-{generation}" {{ load_balancer {{ servers = [{{ url = "{upstream}" }}] }} }}
routers "live" {{ rule = "Path(`/rev-{generation}`)" service = "origin-{generation}" }}
'''

    def stage(binary, name, generation, update=True):
        with running(binary, name):
            check_snapshot(generation)
            served_generation = max(generation, 1)
            previous = usage.read_bytes() if usage.exists() else b""
            start = cursor()
            if generation:
                # A 503 must leave the durable cursor unchanged, including after restart.
                pending = previous[start:]
                assert len(pending.splitlines()) == 1
                wait_for(lambda: server.attempts, "missing replay")
                assert cursor() == start
                server.accept = True
                wait_for(lambda: cursor() == len(previous), "acknowledgement not persisted")
                server.accept = False
                assert [attempt for attempt in server.attempts if attempt[1] == 200] == [
                    ("/usage", 200, pending)
                ]
                assert all(path == "/usage" and batch == pending for path, _, batch in server.attempts)
                assert api("usage/flush", body={})["flushed_records"] == 0
                server.attempts = []
                # Verify the restored route before issuing any new configuration.
                assert request(f"http://127.0.0.1:{edge}/rev-{generation}") == (200, b"managed route active")
            if update:
                generation += 1
                api(method="PUT", body={"acl": acl(generation), "expected_generation": generation - 1})
                check_snapshot(generation)
                state = json.loads(snapshot.read_text())
                if binary == new:
                    assert state["schema"] == "kgateway.snapshot-state.v1"
                else:
                    assert "schema" not in state
                if generation == 1:
                    assert request(f"http://127.0.0.1:{edge}/rev-1") == (200, b"managed route active")
            wait_for(lambda: server.attempts, "usage upload did not reach failing collector")
            current = usage.read_bytes()
            assert current.startswith(previous) and cursor() == len(previous)
            record = current[len(previous):]
            assert len(record.splitlines()) == 1
            parsed = json.loads(record)
            assert parsed["requests"] == 1 and parsed["status"] == 200
            assert parsed["operation"] == f"origin-{served_generation}.GET"
            assert parsed["egress_bytes"] == len(b"managed route active")
            assert all(item == ("/usage", 503, record) for item in server.attempts)
            if restored:
                server.accept = True
                wait_for(lambda: cursor() == len(current), "cold recovery failed to drain final record")
                assert [item for item in server.attempts if item[1] == 200] == [("/usage", 200, record)]
            evidence["stages"].append(dict(stage=name, generation=generation, offset=cursor(),
                                            usage_bytes=len(current), records=len(current.splitlines())))
        print("PASS", name, "snapshot generation", generation, "usage offset", cursor(), flush=True)

    with ThreadingHTTPServer(("127.0.0.1", origin), Collector) as server:
        upstream = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            if restored:
                stage(old, "cold-rollback", 4, update=False)
                (directory / "restored.json").write_text(json.dumps(evidence["stages"][-1], indent=2) + "\n")
                return
            node, edge = ports()
            evidence["ports"] = [node, edge, server.server_port]
            config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{edge}" }}
management {{ enabled = true address = "127.0.0.1:{node}" auth_token_env = "SNAPSHOT_TEST_NODE_TOKEN" }}
managed {{
  state_file = "{snapshot}"
  usage_spool {{ directory = "{usage.parent}" cloud_ingest_endpoint = "{upstream}/usage" }}
}}
''')
            stage(old, "legacy", 0)
            stage(new, "upgrade", 1)
            saved = snapshot.read_bytes()
            for key, value in (("checksum", "0" * 64), ("schema", "kgateway.snapshot-state.v2")):
                damaged = json.dumps({**json.loads(saved), key: value}).encode()
                snapshot.write_bytes(damaged)
                with running(new, f"reject-{key}"):
                    check_snapshot(0)
                    assert request(f"http://127.0.0.1:{edge}/rev-2")[0] == 404
                assert snapshot.read_bytes() == damaged
                replacement = snapshot.with_suffix(".restore")
                replacement.write_bytes(saved)
                replacement.chmod(0o600)
                replacement.replace(snapshot)
            stage(old, "rollback", 2)
            stage(new, "reupgrade", 3)
            for writer, reader, name in ((old, new, "forward"), (new, old, "reverse")):
                managed = directory / name
                managed.mkdir()
                verify(writer, reader, managed, upstream)
            evidence["sha256"] = {path.name: sha256(path.read_bytes()).hexdigest()
                                  for path in (config, snapshot, usage, offset)}
            metadata.write_text(json.dumps(evidence, indent=2) + "\n")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions must be enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--verify-restored", action="store_true")
    args = parser.parse_args()
    for binary, version in ((args.old, "1.5.0"), (args.new, "1.5.2")):
        assert subprocess.check_output([binary, "--version"], text=True).split()[:2] == ["kfik", version]
    drill(args.old.resolve(), args.new.resolve(), args.directory.resolve(), args.verify_restored)

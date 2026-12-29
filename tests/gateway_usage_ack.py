"""Loopback legacy delivery and managed spool health during a writer transaction."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from threading import Event, Thread
from urllib.error import URLError

from managed_snapshot_e2e import NODE_TOKEN, PREFIX, Upstream, gateway, request
from gateway_upgrade import ports, wait_for
from control_transactions import serve


class Collector(Upstream):
    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.attempts.append(message)
        mode = self.server.mode
        code, body = 503, {}
        if mode == "paused":
            self.server.waiting.set()
            self.server.resume.wait(4)
        elif mode == "partial":
            code, body = 200, {"accepted": 0}
        elif mode == "wrong-id":
            code, body = 200, {"accepted": 1, "batch_id": "unrelated"}
        elif mode in ("drop", "accept"):
            code, body = self.server.control("/v1/usage", message)
            if mode == "drop":
                self.close_connection = True
                return
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def exercise(binary, root, server):
    node, edge = ports()
    config = root / "test.acl"
    spool = root / "usage" / "usage.jsonl"
    offset = spool.with_suffix(".offset")
    pending = spool.with_suffix(".pending")
    upstream = f"http://127.0.0.1:{server.server_port}"
    server.mode, server.attempts = "fail", []
    config.write_text(f'''
mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{edge}" }}
management {{ enabled = true address = "127.0.0.1:{node}" auth_token_env = "SNAPSHOT_TEST_NODE_TOKEN" }}
managed {{
  state_file = "{root / 'snapshot.json'}"
  usage_spool {{ directory = "{spool.parent}" cloud_ingest_endpoint = "{upstream}/usage" }}
}}
services "origin" {{ load_balancer {{ servers = [{{ url = "{upstream}" }}] }} }}
routers "get" {{ rule = "Path(`/test`)" service = "origin" }}
''')

    def api(route="metrics", body=None):
        code, raw = request(f"http://127.0.0.1:{node}{PREFIX}/{route}", token=f"Bearer {NODE_TOKEN}", body=body)
        return code, json.loads(raw)

    @contextmanager
    def run(*, short_write=False):
        with subprocess.Popen([binary, "--config", config], cwd=root, restore_signals=not short_write,
                              env={**os.environ, "SNAPSHOT_TEST_NODE_TOKEN": NODE_TOKEN}) as child:
            def ready():
                assert child.poll() is None
                try:
                    return api()[0] == 200
                except URLError:
                    return False
            try:
                wait_for(ready, "test gateway unavailable")
                yield child
            finally:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    raise

    def send():
        assert request(f"http://127.0.0.1:{edge}/test") == (200, b"managed route active")

    def usage():
        return server.control("/v1/usage")[1]["event_rows"]

    def next_interval():
        # Let the automatic uploader finish a failed pass first. The manual
        # action then has one interval to acquire the sender lock.
        server.mode = "fail"
        before = len(server.attempts)
        wait_for(lambda: len(server.attempts) > before, "automatic replay")
        time.sleep(.02)

    def fail(mode):
        next_interval()
        before = len(server.attempts)
        server.mode = mode
        code, body = api("usage/flush", {})
        assert len(server.attempts) > before
        assert code == 503 and body["retryable"], (mode, code, body)
        assert body["flushed_records"] == body["flushed_bytes"] == 0
        assert not offset.exists() or int(offset.read_text()) == 0

    def accept(size):
        next_interval()
        server.mode = "accept"
        code, body = api("usage/flush", {})
        assert (code, body) == (200, dict(flushed_records=1, flushed_bytes=size)), (code, body)
        server.mode = "fail"

    with run():
        send()
        wait_for(lambda: api()[1]["usage_recorded"] > 0, "missing management metric")
        first = spool.read_bytes()
        assert len(first.splitlines()) == api()[1]["usage_recorded"] == 1
        print("PASS one Connection close request created one spool row and one management count")
        for mode in ("fail", "partial", "wrong-id", "drop"):
            fail(mode)
        assert usage() == 1
        marker = json.loads(pending.read_text())
        assert all(m["batch_id"] == marker["id"] for m in server.attempts)
        assert all(m["records_jsonl"].encode() == first for m in server.attempts)
        next_interval()
        server.waiting, server.resume = Event(), Event()
        server.mode = "paused"
        with ThreadPoolExecutor(1) as pool:
            result = pool.submit(api, "usage/flush", {})
            try:
                assert server.waiting.wait(2)
                started = time.monotonic()
                send()
                assert api("health")[0] == 200
                assert not result.done() and time.monotonic() - started < 1.5
            finally:
                server.mode = "fail"
                server.resume.set()
            assert result.result(timeout=3)[0] == 503
        print("PASS GW-60 manual upload stalled without blocking new edge or management requests")
        wait_for(lambda: len(spool.read_bytes()) > len(first), "missing appended record")
        combined = spool.read_bytes()
    with run():
        accept(len(first))
        assert usage() == 1 and int(offset.read_text()) == len(first)
        accept(len(combined) - len(first))
        assert usage() == 2 and int(offset.read_text()) == len(combined)
        assert api("usage/flush", {}) == (200, dict(flushed_records=0, flushed_bytes=0))
        print("PASS 503, partial ack, wrong ID, committed response lost, append and restart. Exactly two deliveries")
    # Emulate a completed replacement followed by failure to reset the offset.
    spool.write_bytes(b"")
    offset.write_text("70000")
    with run():
        send()
        wait_for(lambda: spool.stat().st_size > 0, "append after compact")
        accept(spool.stat().st_size)
        assert usage() == 3 and int(offset.read_text()) == spool.stat().st_size
        print("PASS stale pre-rotation offset did not skip the next append")
    large = json.dumps({"requests": 1, "operation": "test", "extra": "A" * 70000}).encode() + b"\n"
    spool.write_bytes(large)
    offset.write_text("0")
    with run():
        accept(len(large))
        assert usage() == 4 and spool.read_bytes() == b"" and int(offset.read_text()) == 0
        print("PASS acknowledged large batch compacted and reset cursor")

    if sys.platform == "linux":
        import resource

        # Limit only the temporary gateway process. Keep Python's ignored
        # SIGXFSZ disposition so the writer sees EFBIG after a short write.
        spool.write_bytes(first)
        offset.write_text(str(len(first)))
        with run(short_write=True) as child:
            original = resource.prlimit(child.pid, resource.RLIMIT_FSIZE)
            resource.prlimit(child.pid, resource.RLIMIT_FSIZE, (len(first) + 10, original[1]))
            try:
                send()
                wait_for(lambda: api()[1]["proxied_requests"] == 1, "failed write did not finish")
                assert spool.read_bytes() == first and api()[1]["usage_recorded"] == 0
            finally:
                resource.prlimit(child.pid, resource.RLIMIT_FSIZE, original)
            send()
            wait_for(lambda: api()[1]["usage_recorded"] == 1, "missing record after write recovery")
            new = spool.read_bytes()[len(first):]
            assert json.loads(new)["requests"] == 1
            accept(len(new))
            assert usage() == 5
            print("PASS partial append rolled back, following record remained deliverable")


def managed_health(binary, root):
    node, edge = ports()
    config = root / "managed.acl"
    spool = root / "managed-usage"
    state = root / "managed.json"
    address = f"http://127.0.0.1:{node}"
    config.write_text(f'''
mode {{ kind = "cloud-managed" }}
entrypoints "web" {{ address = "127.0.0.1:{edge}" }}
management {{ enabled = true address = "127.0.0.1:{node}" auth_token_env = "SNAPSHOT_TEST_NODE_TOKEN" }}
managed {{
  gateway_id = "11111111-1111-4111-8111-111111111111"
  state_file = "{state}"
  usage_spool {{ directory = "{spool}" }}
}}
''')

    def status():
        code, raw = request(address + PREFIX + "/health", token=f"Bearer {NODE_TOKEN}")
        assert code == 200
        return json.loads(raw)["usage_spool"]

    with gateway(binary, config, address, root / "managed.log") as health:
        initial = health["usage_spool"]
        assert initial["writable"]
        segment = spool / f"epoch-{initial['boot_epoch']}.jsonl"
        length = segment.stat().st_size
        with closing(sqlite3.connect(f"{state}.runtime.sqlite")) as db, ThreadPoolExecutor(1) as pool:
            # Simulate the interval between a segment append and its rollback.
            # A probe must wait for the writer before treating an offset as stale.
            db.execute("BEGIN IMMEDIATE")
            try:
                with segment.open("ab") as out:
                    out.write(b"pending")
                probe = pool.submit(status)
                time.sleep(0.15)
                assert not probe.done(), "probe observed an uncommitted segment size"
            finally:
                os.truncate(segment, length)
                db.rollback()
            assert probe.result(timeout=5) == initial

        with segment.open("ab") as out:
            out.write(b"unexpected")
        assert not status()["writable"], "persistent offset mismatch was missed"
        os.truncate(segment, length)
        assert status() == initial
        print("PASS GW-36 health waited for rollback and detected a persistent offset mismatch")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    exe = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Collector) as srv:
        root = Path(tmp)
        managed_health(exe, root)
        (root / "control").mkdir()
        with serve(exe, root / "control") as (srv.control, _):
            worker = Thread(target=srv.serve_forever, daemon=True)
            worker.start()
            try:
                exercise(exe, root, srv)
            finally:
                srv.shutdown()
                worker.join()

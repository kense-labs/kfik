"""HTTP origin and live clients for the isolated Kubernetes failure drill."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import http.server
import json
from pathlib import Path
import socket
import sys
import time


FIRST = b"data: started\n\n"
LAST = b"data: drained\n\n"
RELEASE = Path("/tmp/release")


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        stream = self.path == "/stream"
        body = FIRST + LAST if stream else self.path.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not stream:
            self.wfile.write(body)
            return
        self.wfile.write(FIRST)
        self.wfile.flush()
        deadline = time.monotonic() + 35
        while not RELEASE.exists():
            if time.monotonic() > deadline:
                raise TimeoutError("stream client did not observe listener shutdown")
            time.sleep(.05)
        self.wfile.write(LAST)


def request(host):
    path = f"/unique/{time.time_ns()}"
    client = http.client.HTTPConnection(host, 8080, timeout=2)
    try:
        client.request("GET", path)
        response = client.getresponse()
        if response.status != 200 or response.read() != path.encode():
            raise AssertionError("gateway did not echo the unique request")
    finally:
        client.close()


def drain(host):
    # Connect directly to the victim. A second replica cannot finish this SSE response.
    client = http.client.HTTPConnection(host, 8080, timeout=40)
    client.request("GET", "/stream")
    response = client.getresponse()
    assert response.status == 200 and response.getheader("Content-Type").startswith("text/event-stream")
    assert response.read(len(FIRST)) == FIRST
    with socket.create_connection((host, 8080), timeout=1):
        pass
    start = time.monotonic()
    print("stream open", flush=True)
    while time.monotonic() - start < 30:
        try:
            with socket.create_connection((host, 8080), timeout=1):
                pass
        except ConnectionRefusedError:
            break
        time.sleep(.1)
    else:
        raise AssertionError("listener did not close")
    elapsed = time.monotonic() - start
    assert elapsed >= 5, "listener closed during preStop"
    RELEASE.touch()
    assert response.read() == LAST, "stream truncated"
    print(json.dumps({"victim": host, "seconds_until_refusal": elapsed, "sse_complete": True}))


def sample(host, route, seq, phase, sent):
    start = time.monotonic()
    try:
        request(host)
        result = "ok"
    except (OSError, http.client.HTTPException) as error:
        result = type(error).__name__
    return dict(seq=seq, route=route, phase=phase, sent=sent, delay=start - sent,
                latency=time.monotonic() - start, result=result)


def monitor(baseline, preferred):
    # One fresh request per route every 200 ms, even when previous calls time out.
    # All times, including phase markers, are on the probe Pod's monotonic clock.
    with ThreadPoolExecutor(max_workers=32) as pool:
        due = time.monotonic()
        seq = 0
        pending = []
        while not Path("/tmp/stop").exists():
            phase = Path("/tmp/phase").read_text().strip()
            sent = time.monotonic()
            for route, host in (("baseline", baseline), ("preferred", preferred)):
                pending.append(pool.submit(sample, host, route, seq, phase, sent))
            while pending and pending[0].done():
                print(json.dumps(pending.pop(0).result()), flush=True)
            seq += 1
            due += .2
            time.sleep(max(0, due - time.monotonic()))
        for job in pending:
            print(json.dumps(job.result()), flush=True)


def mark(phase):
    marker = Path("/tmp/phase.new")
    marker.write_text(phase)
    marker.replace("/tmp/phase")
    print(json.dumps({"event": phase, "at": time.monotonic()}))


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "serve":
        http.server.ThreadingHTTPServer(("0.0.0.0", 9000), Origin).serve_forever()
    elif mode == "check":
        for target in sys.argv[2:]:
            for _ in range(10):
                request(target)
    elif mode == "drain":
        drain(sys.argv[2])
    elif mode == "monitor":
        monitor(*sys.argv[2:])
    elif mode == "mark":
        mark(sys.argv[2])
    else:
        raise ValueError(mode)

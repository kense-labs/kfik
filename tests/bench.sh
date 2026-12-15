#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/build/kfik"
if [ ! -x "$BIN" ]; then
    echo "missing $BIN; run make build first" >&2
    exit 1
fi

TMP="$(mktemp -d /tmp/kgw_bench.XXXXXX)"
PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -rf "$TMP"
}
trap cleanup EXIT

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

UP_PORT="$(free_port)"
GW_PORT="$(free_port)"

python3 - <<PY &
import socketserver, http.server

class FastH(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    BODY = b'{"ok":true}'
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.BODY)))
        self.end_headers()
        self.wfile.write(self.BODY)
    def log_message(self, *a): pass

class ThreadedHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    request_queue_size = 128
    allow_reuse_address = True
    daemon_threads = True

ThreadedHTTP(("127.0.0.1", $UP_PORT), FastH).serve_forever()
PY
PIDS+=($!)

cat > "$TMP/bench.acl" <<EOF
entrypoints "http" { address = "127.0.0.1:$GW_PORT" }
services "fast" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$UP_PORT" }]
  }
}
routers "r-fast" {
  rule = "PathPrefix(\`/\`)"
  service = "fast"
}
EOF

"$BIN" --config "$TMP/bench.acl" &
GW_PID=$!
PIDS+=("$GW_PID")

python3 - <<PY
import http.client, time, threading

# Exercise the complete route before measuring. The gateway health endpoint
# can answer while the Python backend is still starting.
for _ in range(100):
    c = http.client.HTTPConnection("127.0.0.1", $GW_PORT, timeout=2)
    try:
        c.request("GET", "/bench")
        response = c.getresponse()
        if response.status == 200 and response.read() == b'{"ok":true}':
            break
    except (OSError, http.client.HTTPException):
        pass
    finally:
        c.close()
    time.sleep(0.05)
else:
    raise RuntimeError("gateway did not return a valid upstream response")

WORKERS = 8
REQS_PER_WORKER = 125
TOTAL = WORKERS * REQS_PER_WORKER
latencies = [[] for _ in range(WORKERS)]
errors = [0 for _ in range(WORKERS)]

def run_worker(idx):
    conn = http.client.HTTPConnection("127.0.0.1", $GW_PORT, timeout=5)
    local_lat = []
    for _ in range(REQS_PER_WORKER):
        t0 = time.perf_counter()
        conn.request("GET", "/bench", headers={"Connection": "keep-alive"})
        resp = conn.getresponse()
        body = resp.read()
        t1 = time.perf_counter()
        if resp.status != 200 or b'"ok":true' not in body:
            errors[idx] += 1
        local_lat.append((t1 - t0) * 1000.0)
    conn.close()
    latencies[idx] = local_lat

threads = [threading.Thread(target=run_worker, args=(i,)) for i in range(WORKERS)]
start = time.perf_counter()
for t in threads: t.start()
for t in threads: t.join()
elapsed = time.perf_counter() - start

assert sum(errors) == 0, f"errors detected: {errors}"
all_ms = sorted(x for sub in latencies for x in sub)
assert len(all_ms) == TOTAL, f"incomplete run: {len(all_ms)} of {TOTAL}"
p50 = all_ms[int(len(all_ms) * 0.50)]
p95 = all_ms[int(len(all_ms) * 0.95)]
p99 = all_ms[int(len(all_ms) * 0.99)]
rps = TOTAL / elapsed
print(f"BENCH HTTP/1.1 keep-alive ({TOTAL} reqs, {WORKERS} workers): {rps:.1f} req/s | p50={p50:.2f}ms p95={p95:.2f}ms p99={p99:.2f}ms")
PY

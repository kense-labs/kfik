#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${KFIK_BINARY:-${KGATEWAY_BINARY:-$ROOT/build/kfik}}"
RUST_REPO="${RUST_REPO:-$ROOT}"
if [ -n "${RUST_BIN:-}" ] && [ ! -x "$RUST_BIN" ]; then
    echo "Rust binary is not executable: $RUST_BIN" >&2
    exit 1
fi
RUST_BIN="${RUST_BIN:-}"

if [ ! -x "$BIN" ]; then
    echo "missing $BIN; run make build first" >&2
    exit 1
fi

OSSL="openssl"
if [ -x "/opt/homebrew/opt/openssl/bin/openssl" ]; then
    OSSL="/opt/homebrew/opt/openssl/bin/openssl"
fi

TMP="$(mktemp -d /tmp/kgw_e2e.XXXXXX)"
PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    chmod -R u+rwx "$TMP" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

# Keep each socket bound until the whole batch has distinct numbers.
# Probe UDP listeners with datagram sockets as well.
allocate_ports() {
    local values
    values="$(python3 - "$@" <<'PY'
from contextlib import ExitStack
import errno
import socket
import sys

with ExitStack() as stack:
    ports = []
    for name in sys.argv[1:]:
        for _ in range(128):
            tcp = stack.enter_context(socket.socket())
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            if "UDP" in name:
                udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                try:
                    udp.bind(("127.0.0.1", port))
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        continue
                    raise
            ports.append(port)
            break
        else:
            raise RuntimeError(f"No unused port for {name}")
    print(*ports)
PY
)" || return 1
    read -r "$@" <<<"$values"
}

echo "[1/21] CLI --version / --help / ACL validates / 5-artifact contract registry parity..."
# Read the complete output before matching so pipefail still checks the program's exit.
"$BIN" --version >"$TMP/version.txt"
grep -q "kfik 1.5.2" "$TMP/version.txt"
"$BIN" --help >"$TMP/help.txt"
grep -q "kfik registry" "$TMP/help.txt"
registry_mode=""
if grep -q '"title": "kgateway registered API"' "$RUST_REPO/contracts/openapi.json"; then
    registry_mode="--legacy-registry"
fi
"$BIN" validate --config "$ROOT/deploy/gateway.acl" | grep -q "OK: valid gateway configuration"
if [ -n "$registry_mode" ]; then
    "$BIN" registry "$registry_mode" --config "$RUST_REPO/deploy/kstack/control.json" --out "$TMP/reg_k"
    "$BIN" registry "$registry_mode" --config "$RUST_REPO/deploy/kstack/control.json" --output "$TMP/reg_k2"
else
    "$BIN" registry --config "$RUST_REPO/deploy/kstack/control.json" --out "$TMP/reg_k"
    "$BIN" registry --config "$RUST_REPO/deploy/kstack/control.json" --output "$TMP/reg_k2"
fi
cmp -s "$TMP/reg_k/openapi.json" "$RUST_REPO/contracts/openapi.json"
for f in openapi.json routers.acl client.rs client.go manifest.json; do
    test -s "$TMP/reg_k/$f"
    cmp -s "$TMP/reg_k/$f" "$TMP/reg_k2/$f"
done
if [ -x "$RUST_BIN" ]; then
    "$RUST_BIN" registry --config "$RUST_REPO/deploy/kstack/control.json" --output "$TMP/reg_rs"
    for f in openapi.json routers.acl client.rs client.go manifest.json; do
        cmp -s "$TMP/reg_k/$f" "$TMP/reg_rs/$f"
    done
fi
grep -q "pub fn request_maas_models_list" "$TMP/reg_k/client.rs"
grep -q "func (client \*Client) RequestMaasModelsList(ctx context.Context, body io.Reader)" "$TMP/reg_k/client.go"

echo "[2/21] Allocating ephemeral ports & validating Gateway config..."
# Keep the inactive backend bound so health probes cannot reach a nested fixture.
python3 -B "$ROOT/tests/scale_from_zero.py" "$TMP" &
s2z_pid=$!
PIDS+=("$s2z_pid")
for ((attempt=0; attempt<100; attempt++)); do
    if [ -s "$TMP/s2z.port" ]; then break; fi
    kill -0 "$s2z_pid" || exit 1
    sleep 0.05
done
S2Z_PORT="$(cat "$TMP/s2z.port")"
allocate_ports UP_PORT HA1_PORT HA2_PORT FA_PORT TCP_UP_PORT \
    GREETING_PORT UDP_UP_PORT GRPC_UP_PORT SNI_BE_A_PORT SNI_BE_B_PORT \
    DIST_PRE_PORT DIST_DEC_PORT REDIS_MOCK_PORT MCP_A2A_PORT GW_HTTP_PORT \
    GW_TLS_PORT GW_TCP_PORT GW_TCP_DENY_PORT GW_TCP_SNI_PORT GW_TCP_LIM_PORT \
    GW_UDP_PORT MGMT_TLS_PORT CTRL_TLS_PORT WIT_TLS_PORT

echo "[3/21] Generating OpenSSL 4 PKI (SAN/SNI certs + Ed25519) & starting mock backends..."
mkdir -p "$TMP/pki"
cat > "$TMP/pki/ext.cnf" <<EOF
[v3_srv]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
[v3_sni_b]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:tenant-b.local
[v3_sni_pa]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:sni-a.local
[v3_sni_pb]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:*.sni-b.local
[v3_cli]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
EOF
"$OSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/pki/ca.key" -out "$TMP/pki/ca.crt" -days 2 -subj "/CN=kgw-e2e-ca" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
"$OSSL" req -newkey rsa:2048 -nodes -keyout "$TMP/pki/srv.key" -out "$TMP/pki/srv.csr" -subj "/CN=localhost" 2>/dev/null
"$OSSL" x509 -req -in "$TMP/pki/srv.csr" -CA "$TMP/pki/ca.crt" -CAkey "$TMP/pki/ca.key" -CAcreateserial -out "$TMP/pki/srv.crt" -days 2 -extfile "$TMP/pki/ext.cnf" -extensions v3_srv 2>/dev/null
"$OSSL" req -newkey rsa:2048 -nodes -keyout "$TMP/pki/sni_b.key" -out "$TMP/pki/sni_b.csr" -subj "/CN=tenant-b.local" 2>/dev/null
"$OSSL" x509 -req -in "$TMP/pki/sni_b.csr" -CA "$TMP/pki/ca.crt" -CAkey "$TMP/pki/ca.key" -CAcreateserial -out "$TMP/pki/sni_b.crt" -days 2 -extfile "$TMP/pki/ext.cnf" -extensions v3_sni_b 2>/dev/null
"$OSSL" req -newkey rsa:2048 -nodes -keyout "$TMP/pki/sni_pa.key" -out "$TMP/pki/sni_pa.csr" -subj "/CN=sni-a.local" 2>/dev/null
"$OSSL" x509 -req -in "$TMP/pki/sni_pa.csr" -CA "$TMP/pki/ca.crt" -CAkey "$TMP/pki/ca.key" -CAcreateserial -out "$TMP/pki/sni_pa.crt" -days 2 -extfile "$TMP/pki/ext.cnf" -extensions v3_sni_pa 2>/dev/null
"$OSSL" req -newkey rsa:2048 -nodes -keyout "$TMP/pki/sni_pb.key" -out "$TMP/pki/sni_pb.csr" -subj "/CN=*.sni-b.local" 2>/dev/null
"$OSSL" x509 -req -in "$TMP/pki/sni_pb.csr" -CA "$TMP/pki/ca.crt" -CAkey "$TMP/pki/ca.key" -CAcreateserial -out "$TMP/pki/sni_pb.crt" -days 2 -extfile "$TMP/pki/ext.cnf" -extensions v3_sni_pb 2>/dev/null
"$OSSL" req -newkey rsa:2048 -nodes -keyout "$TMP/pki/cli.key" -out "$TMP/pki/cli.csr" -subj "/CN=kgw-e2e-client" 2>/dev/null
"$OSSL" x509 -req -in "$TMP/pki/cli.csr" -CA "$TMP/pki/ca.crt" -CAkey "$TMP/pki/ca.key" -CAcreateserial -out "$TMP/pki/cli.crt" -days 2 -extfile "$TMP/pki/ext.cnf" -extensions v3_cli 2>/dev/null
"$OSSL" genpkey -algorithm ED25519 -out "$TMP/pki/svc_sign.pem" 2>/dev/null
"$OSSL" pkey -in "$TMP/pki/svc_sign.pem" -pubout -out "$TMP/pki/svc_sign.pub.pem" 2>/dev/null

mkdir -p "$TMP/rust-state"
sed -e "s|/var/lib/kfik|$TMP/rust-state|g" -e "s|/var/lib/kgateway|$TMP/rust-state|g" \
    -e "s|/run/kense/tls/node.crt|$TMP/pki/srv.crt|g" \
    -e "s|/run/kense/tls/node.key|$TMP/pki/srv.key|g" \
    -e "s|/run/kense/tls/edge.crt|$TMP/pki/srv.crt|g" \
    -e "s|/run/kense/tls/edge.key|$TMP/pki/srv.key|g" \
    -e "s|/run/kense/tls/node-client-ca.pem|$TMP/pki/ca.crt|g" \
    -e "s|/run/kense/tls/platform-ca.pem|$TMP/pki/ca.crt|g" \
    -e "s|/run/kense/tls/service-signing.key|$TMP/pki/svc_sign.pem|g" \
    "$RUST_REPO/deploy/kstack/gateway.acl" > "$TMP/rust-gateway.acl"
KFIK_NODE_TOKEN=node-validation-token KFIK_USAGE_TOKEN=usage-validation-token KGATEWAY_NODE_TOKEN=node-validation-token KGATEWAY_USAGE_TOKEN=usage-validation-token \
    "$BIN" validate --config "$TMP/rust-gateway.acl" | grep -q "OK: valid gateway configuration"

python3 - <<PY &
import socketserver, http.server, json, hashlib, base64, time, threading

ha1_healthy = True

def make_handler(tag, is_ha1=False):
    lock = threading.Lock()
    counts = {"conn": 0, "req": 0, "mirror": 0, "flaky": 0}

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def setup(self):
            with lock:
                counts["conn"] += 1
            super().setup()
        def _note_shadow(self):
            if self.headers.get("X-Kense-Shadow") == "1":
                with lock:
                    counts["mirror"] += 1
        def do_POST(self):
            self._note_shadow()
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln).decode("utf-8", "replace")
            if is_ha1 and self.path == "/admin/fail":
                global ha1_healthy
                ha1_healthy = False
                b = b'{"failed":true}'
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                return
            with lock:
                counts["req"] += 1
            if self.path == "/v1/chat/completions":
                is_stream = False
                try:
                    req_obj = json.loads(raw)
                    is_stream = bool(req_obj.get("stream", False))
                except Exception:
                    pass
                if is_stream:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n'); self.wfile.flush()
                    time.sleep(0.05)
                    self.wfile.write(b'data: {"usage":{"prompt_tokens":18,"completion_tokens":27}}\n\n'); self.wfile.flush()
                    self.wfile.write(b"data: [DONE]\n\n"); self.wfile.flush()
                    return
                b = json.dumps({
                    "id": "chat-e2e",
                    "model": "qwen-e2e",
                    "backend": tag,
                    "usage": {"prompt_tokens": 12, "completion_tokens": 34},
                }, separators=(",", ":")).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
            b = json.dumps({"backend": tag, "upstream_path": self.path, "body": raw, "x_hdr": self.headers.get("X-Custom", "")}, separators=(",", ":")).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def do_GET(self):
            self._note_shadow()
            if self.path == "/healthz":
                st = 500 if (is_ha1 and not ha1_healthy) else 200
                b = b'{"ok":true}' if st == 200 else b'{"ok":false}'
                self.send_response(st); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                return
            if self.path == "/flaky":
                with lock:
                    counts["flaky"] += 1
                    hit = counts["flaky"]
                if hit == 1:
                    b = b'{"ok":false}'
                    self.send_response(503); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                else:
                    b = b'{"ok":"recovered"}'
                    self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                return
            if self.path == "/always500":
                b = b'{"err":"boom"}'
                self.send_response(500); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                return
            if self.path == "/admin/stats":
                with lock:
                    b = json.dumps(counts, separators=(",", ":")).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
            if self.path == "/bigjson":
                b = json.dumps({"data": "kgateway-compress-" * 120}, separators=(",", ":")).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
            if self.path == "/large128k":
                b = b"A" * 131072
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
            if self.path == "/http-header-limit":
                try:
                    self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                    time.sleep(0.08)
                    self.wfile.write(b"X-Origin: waiting\r\n")
                    time.sleep(0.10)
                    self.wfile.write(b"Content-Length: 2\r\n\r\nOK")
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            if self.path in ("/sse-slow", "/sse-finite", "/sse-chunked", "/sse-truncated", "/sse-idle-limit", "/sse-total-limit",
                             "/http-idle-limit", "/http-total-limit"):
                total_limit = self.path.endswith("-total-limit")
                chunked = self.path in ("/http-total-limit", "/sse-chunked")
                block_count = 6 if total_limit else 2
                delay = 0.12 if total_limit else 0.35
                blocks = [f"data: chunk{i}\n\n".encode() for i in range(1, block_count + 1)]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream" if self.path.startswith("/sse-") else "text/plain")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("X-Fixture-Connection", str(self.client_address[1]))
                if chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Trailer", "X-Fixture-Trailer")
                elif self.path != "/sse-slow":
                    missing = 16 if self.path == "/sse-truncated" else 0
                    self.send_header("Content-Length", str(sum(map(len, blocks)) + missing))
                if self.path in ("/sse-slow", "/sse-truncated"):
                    self.send_header("Connection", "close")
                self.end_headers()
                try:
                    for i, block in enumerate(blocks):
                        if i:
                            time.sleep(delay)
                        wire = f"{len(block):x}\r\n".encode() + block + b"\r\n" if chunked else block
                        self.wfile.write(wire)
                        self.wfile.flush()
                    if chunked:
                        self.wfile.write(b"0\r\nX-Fixture-Trailer: finished\r\n\r\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            if self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
                key = self.headers["Sec-WebSocket-Key"]
                acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", acc)
                self.end_headers()
                hdr = self.rfile.read(2)
                if len(hdr) == 2:
                    ln = hdr[1] & 0x7f
                    mask = self.rfile.read(4)
                    pl = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(ln)))
                    self.wfile.write(bytes([0x81, len(pl)]) + pl)
                    self.wfile.flush()
                return
            with lock:
                counts["req"] += 1
            tok = self.headers.get("X-Kense-Service-Token", "")
            dv = self.headers.get("X-Kense-Delegation-Verified", "")
            b = json.dumps({"backend": tag, "upstream_path": self.path, "jwt": tok, "del_verified": dv}, separators=(",", ":")).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def log_message(self, *a): pass
    return H

class FAHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        ok = (self.headers.get("Authorization") == "Bearer fa-ok" and self.headers.get("X-Forwarded-Uri") == "/fa/check")
        self.send_response(200 if ok else 403); self.send_header("Content-Length", "0"); self.end_headers()
    def do_POST(self):
        self.do_GET()
    def log_message(self, *a): pass

class ThreadedHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

class TCPEchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            d = self.request.recv(4096)
            if not d: break
            self.request.sendall(d)

class GreetingHandler(TCPEchoHandler):
    def handle(self):
        self.request.sendall(b"220 ready\r\n")
        super().handle()

class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

class GRPCH2CHandler(socketserver.BaseRequestHandler):
    def handle(self):
        def recv_exact(n):
            buf = bytearray()
            while len(buf) < n:
                c = self.request.recv(n - len(buf))
                if not c: return None
                buf.extend(c)
            return bytes(buf)
        def send_frame(ft, fl, sid, pay):
            ln = len(pay)
            hdr = bytes([(ln >> 16) & 0xff, (ln >> 8) & 0xff, ln & 0xff, ft, fl]) + sid.to_bytes(4, "big")
            self.request.sendall(hdr + pay)
        pre = recv_exact(24)
        if pre != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
            return
        send_frame(4, 0, 0, b"")
        req_body = bytearray()
        while True:
            fh = recv_exact(9)
            if not fh: return
            ln = (fh[0] << 16) | (fh[1] << 8) | fh[2]
            ft, fl = fh[3], fh[4]
            sid = int.from_bytes(fh[5:9], "big") & 0x7fffffff
            pay = recv_exact(ln) if ln > 0 else b""
            if pay is None: return
            if ft == 4 and (fl & 1) == 0:
                send_frame(4, 1, 0, b"")
            elif ft == 1 and sid == 1 and (fl & 1) != 0 and len(req_body) == 0:
                break
            elif ft == 0 and sid == 1:
                req_body.extend(pay)
                if (fl & 1) != 0:
                    break
        ih = b"\x88\x00\x0ccontent-type\x10application/grpc"
        send_frame(1, 4, 1, ih)
        send_frame(0, 0, 1, bytes(req_body))
        th = b"\x00\x0bgrpc-status\x010\x00\x0cgrpc-message\x02ok"
        send_frame(1, 5, 1, th)

class UDPEchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        d, sock = self.request
        sock.sendto(b"udp:" + d, self.client_address)

class ThreadedUDP(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True

s1 = ThreadedHTTP(("127.0.0.1", $UP_PORT), make_handler("main"))
s2 = ThreadedHTTP(("127.0.0.1", $HA1_PORT), make_handler("b1", is_ha1=True))
s3 = ThreadedHTTP(("127.0.0.1", $HA2_PORT), make_handler("b2"))
s4 = ThreadedHTTP(("127.0.0.1", $FA_PORT), FAHandler)
greeting = ThreadedTCP(("127.0.0.1", $GREETING_PORT), GreetingHandler)
s5 = ThreadedTCP(("127.0.0.1", $TCP_UP_PORT), TCPEchoHandler)
s6 = ThreadedTCP(("127.0.0.1", $GRPC_UP_PORT), GRPCH2CHandler)
s7 = ThreadedUDP(("127.0.0.1", $UDP_UP_PORT), UDPEchoHandler)

def make_sni_handler(tag):
    class SNIHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            b = json.dumps({"sni_backend": tag, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def log_message(self, *a): pass
    return SNIHandler

import ssl as _ssl
sni_a = ThreadedHTTP(("127.0.0.1", $SNI_BE_A_PORT), make_sni_handler("sni-a"))
ctx_a = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
ctx_a.load_cert_chain("$TMP/pki/sni_pa.crt", "$TMP/pki/sni_pa.key")
sni_a.socket = ctx_a.wrap_socket(sni_a.socket, server_side=True)

sni_b = ThreadedHTTP(("127.0.0.1", $SNI_BE_B_PORT), make_sni_handler("sni-b"))
ctx_b = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
ctx_b.load_cert_chain("$TMP/pki/sni_pb.crt", "$TMP/pki/sni_pb.key")
sni_b.socket = ctx_b.wrap_socket(sni_b.socket, server_side=True)

class DistPrefillHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(ln)
        if self.path == "/v1/distributed/prefill/execute":
            b = json.dumps({"source": {"kv_blocks": 8, "host": "127.0.0.1"}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        else:
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass

class DistDecodeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(ln)
        if self.path == "/v1/distributed/decode/prepare":
            b = json.dumps({"target": {"worker": "e2e-dec-0", "kv_port": 9901}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        elif self.path == "/v1/distributed/decode/execute":
            b = json.dumps({"id": "chatcmpl-dist-e2e", "choices": [{"message": {"content": "dist-e2e-ok"}}], "usage": {"prompt_tokens": 9, "completion_tokens": 4}}, separators=(",", ":")).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        else:
            b = b'{"aborted":true}'
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass

s_dpre = ThreadedHTTP(("127.0.0.1", $DIST_PRE_PORT), DistPrefillHandler)
s_ddec = ThreadedHTTP(("127.0.0.1", $DIST_DEC_PORT), DistDecodeHandler)

redis_eval_cnt = {"n": 0}
redis_lock = threading.Lock()
class RedisRESP2Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2.0)
        buf = b""
        while True:
            try:
                chunk = self.request.recv(4096)
            except Exception:
                break
            if not chunk:
                break
            buf += chunk
            if b"\$4\r\nAUTH\r\n" in buf and b"\$4\r\nEVAL\r\n" not in buf:
                self.request.sendall(b"+OK\r\n" if b"\$6\r\nredtok\r\n" in buf else b"-ERR invalid\r\n")
                buf = b""
            elif b"\$4\r\nEVAL\r\n" in buf:
                with redis_lock:
                    redis_eval_cnt["n"] += 1
                    n = redis_eval_cnt["n"]
                if n <= 2:
                    self.request.sendall(b":1\r\n")
                elif n == 3:
                    self.request.sendall(b":0\r\n")
                # n >= 4 closes immediately without reply -> fail-closed 503
                break

class McpA2aHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(ln)
        if self.path.startswith("/mcp"):
            in_sid = self.headers.get("Mcp-Session-Id")
            b = json.dumps({"seen_sid": in_sid or ""}, separators=(",", ":")).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", in_sid if in_sid else "up-mcp-77")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        else:
            b = b'{"echo":' + (raw if raw else b"{}") + b"}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
    def log_message(self, *a): pass

s_red = ThreadedTCP(("127.0.0.1", $REDIS_MOCK_PORT), RedisRESP2Handler)
s_ma = ThreadedHTTP(("127.0.0.1", $MCP_A2A_PORT), McpA2aHandler)

for srv in (s2, s3, s4, greeting, s5, s6, s7, sni_a, sni_b, s_dpre, s_ddec, s_red, s_ma):
    threading.Thread(target=srv.serve_forever, daemon=True).start()
s1.serve_forever()
PY
PIDS+=($!)
for p in "$UP_PORT" "$HA1_PORT" "$HA2_PORT"; do
    for _ in $(seq 1 40); do
        if curl -sf "http://127.0.0.1:$p/healthz" >/dev/null 2>&1; then break; fi
        sleep 0.1
    done
done

echo "[4/21] Starting HTTPS Witness & Witness-anchored Control Plane..."
WITNESS_TOKEN="wit-tok-e2e" "$BIN" witness --db "$TMP/witness.sqlite" --bind 127.0.0.1 --port "$WIT_TLS_PORT" --token-env WITNESS_TOKEN --cert "$TMP/pki/srv.crt" --key "$TMP/pki/srv.key" &
WIT_PID=$!
PIDS+=("$WIT_PID")
for _ in $(seq 1 40); do
    if curl -sf --cacert "$TMP/pki/ca.crt" "https://127.0.0.1:$WIT_TLS_PORT/healthz" >/dev/null 2>&1; then break; fi
    sleep 0.1
done

cat > "$TMP/ctrl.json" <<EOF
{
  "bind": "127.0.0.1",
  "port": $CTRL_TLS_PORT,
  "state_db": "$TMP/control.sqlite",
  "replica_sync_interval_ms": 600,
  "admin_token_env": "CONTROL_ADMIN_TOKEN",
  "audit_token_env": "CONTROL_AUDITOR_TOKEN",
  "maas_usage_token_env": "CONTROL_USAGE_TOKEN",
  "tls": {
    "cert": "$TMP/pki/srv.crt",
    "key": "$TMP/pki/srv.key"
  },
  "witness": {
    "url": "https://127.0.0.1:$WIT_TLS_PORT",
    "token_env": "WITNESS_TOKEN",
    "ca_file": "$TMP/pki/ca.crt"
  },
  "replicas": [
    {
      "id": "gw-1",
      "node_api": "https://127.0.0.1:$MGMT_TLS_PORT/api/gateway",
      "node_ca": "$TMP/pki/ca.crt",
      "node_client_cert": "$TMP/pki/cli.crt",
      "node_client_key": "$TMP/pki/cli.key",
      "node_token": "node-secret-token"
    }
  ],
  "routes": {
    "maas-models": {
      "method": "GET",
      "path": "/v1/models",
      "audience": "urn:plat:maas:kstack",
      "operation": "maas.models.list",
      "resource": { "kind": "model-list", "urn": "urn:plat:maas:models", "targets": {} },
      "routing": { "service": "maas-api", "entrypoints": ["http"] },
      "contract": {
        "summary": "List authorized models",
        "protocol": "openai",
        "metering_units": ["requests", "egress_bytes"],
        "quota_dimensions": ["tenant", "project", "env"],
        "slo": { "availability": 0.999, "p99_ms": 1000 }
      }
    }
  }
}
EOF

WITNESS_TOKEN="wit-tok-e2e" CONTROL_ADMIN_TOKEN="adm-tok-e2e" CONTROL_AUDITOR_TOKEN="aud-tok-e2e" CONTROL_USAGE_TOKEN="usg-tok-e2e" \
    "$BIN" control --config "$TMP/ctrl.json" &
CTRL_PID=$!
PIDS+=("$CTRL_PID")
for _ in $(seq 1 40); do
    if curl -sf --cacert "$TMP/pki/ca.crt" "https://127.0.0.1:$CTRL_TLS_PORT/healthz" >/dev/null 2>&1; then break; fi
    sleep 0.1
done

echo "[5/21] Starting Multi-entrypoint Gateway + SNI + L4 TCP/UDP + gRPC + Compression + Governance + AccessLog..."
mkdir -p "$TMP/static_dir" "$TMP/static_cached_dir"
printf '<html><body>kense-spa</body></html>' > "$TMP/static_dir/index.html"
printf '0123456789abcdef' > "$TMP/static_dir/hello.txt"
printf 'cached-kense-obj' > "$TMP/static_cached_dir/hello.txt"
printf 'tampered-kense-obj' > "$TMP/static_cached_dir/tamper.txt"
HELLO_SHA="$(python3 -c "import hashlib; print(hashlib.sha256(open('$TMP/static_cached_dir/hello.txt','rb').read()).hexdigest())")"
cat > "$TMP/static_cached_dir/manifest.json" <<MANEOF
{
  "files": {
    "hello.txt": { "sha256": "sha256:$HELLO_SHA", "content_type": "text/plain" },
    "tamper.txt": { "sha256": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "content_type": "text/plain" }
  }
}
MANEOF

cat > "$TMP/gw.acl" <<EOF
mode { kind = "standalone" }
access_log {
  enabled = true
  file = "$TMP/access.jsonl"
}
managed {
  gateway_id = "bc64802d-aeb2-4b34-80db-5f1d51921835"
  state_file = "$TMP/snapshot.json"
  usage_spool {
    directory = "$TMP/usage"
    cloud_ingest_endpoint = "https://127.0.0.1:$CTRL_TLS_PORT/v1/usage"
    cloud_ingest_token_env = "CONTROL_USAGE_TOKEN"
    cloud_ingest_server_ca_file = "$TMP/pki/ca.crt"
  }
  platform {
    signing_key_file = "$TMP/pki/svc_sign.pem"
    signing_kid = "gw-e2e-1"
    issuer = "urn:plat:identity:kense"
  }
}
management {
  enabled = true
  address = "127.0.0.1:$MGMT_TLS_PORT"
  path_prefix = "/api/gateway"
  auth_token = "node-secret-token"
  allowed_ips = ["127.0.0.1"]
  tls {
    cert_file = "$TMP/pki/srv.crt"
    key_file = "$TMP/pki/srv.key"
    client_ca_file = "$TMP/pki/ca.crt"
    require_client_cert = true
  }
}
entrypoints "http" { address = "127.0.0.1:$GW_HTTP_PORT" }
entrypoints "https" {
  address = "127.0.0.1:$GW_TLS_PORT"
  tls {
    cert_file = "$TMP/pki/srv.crt"
    key_file = "$TMP/pki/srv.key"
    sni_certs = [{ server_name = "tenant-b.local", cert_file = "$TMP/pki/sni_b.crt", key_file = "$TMP/pki/sni_b.key" }]
  }
}
entrypoints "tcp-in" {
  address = "127.0.0.1:$GW_TCP_PORT"
  protocol = "tcp"
  tcp_service = "tcp-greeting"
  allowed_ips = ["127.0.0.1/32"]
}
entrypoints "tcp-deny" {
  address = "127.0.0.1:$GW_TCP_DENY_PORT"
  protocol = "tcp"
  tcp_service = "tcp-echo"
  allowed_ips = ["10.99.99.99/32"]
}
entrypoints "tcp-sni" {
  address = "127.0.0.1:$GW_TCP_SNI_PORT"
  protocol = "tcp"
}
entrypoints "tcp-limited" {
  address = "127.0.0.1:$GW_TCP_LIM_PORT"
  protocol = "tcp"
  tcp_service = "tcp-echo"
  max_connections = 1
}
entrypoints "udp-in" {
  address = "127.0.0.1:$GW_UDP_PORT"
  protocol = "udp"
  udp_service = "udp-echo"
  udp_max_sessions = 32
  udp_session_timeout_ms = 10000
}
middlewares "strip" { kind = "strip_prefix" prefix = "/edge" }
middlewares "strip-static" { kind = "strip_prefix" prefix = "/static" }
middlewares "strip-kv" { kind = "strip_prefix" prefix = "/kv" }
middlewares "strip-comp" { kind = "strip_prefix" prefix = "/comp" }
middlewares "strip-gov" { kind = "strip_prefix" prefix = "/gov" }
middlewares "strip-pf" { kind = "strip_prefix" prefix = "/preflight" }
middlewares "strip-del" { kind = "strip_prefix" prefix = "/del" }
middlewares "strip-sc" { kind = "strip_prefix" prefix = "/static-cached" }
middlewares "strip-dist" { kind = "strip_prefix" prefix = "/dist" }
middlewares "rl-red" {
  kind = "rate_limit_redis"
  redis_url = "redis://:redtok@127.0.0.1:$REDIS_MOCK_PORT"
  rate = 2
  burst = 2
  key_prefix = "e2e:"
  redis_fail_open = false
}
middlewares "comp1" { kind = "compress" min_size = 128 level = 6 }
middlewares "ip_ok" { kind = "ip_allow" allowed_ips = ["127.0.0.1/32"] }
middlewares "ip_deny" { kind = "ip_allow" allowed_ips = ["10.99.99.99/32"] }
middlewares "cors1" { kind = "cors" allow_origin = "https://ui.kense.local" }
middlewares "ba1" { kind = "basic_auth" credentials = "op:pw" }
middlewares "fa1" { kind = "forward_auth" address = "http://127.0.0.1:$FA_PORT/auth" }
middlewares "jwt1" { kind = "jwt_auth" jwt_secret = "e2e-hs256-secret" jwt_issuer = "kense-e2e" }
middlewares "retry1" { kind = "retry" attempts = 2 backoff_ms = 30 }
middlewares "cb1" { kind = "circuit_breaker" failure_threshold = 2 recovery_ms = 500 }
services "echo" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$UP_PORT" }]
  }
}
services "sse-idle-limit" {
  load_balancer {
    stream_idle_timeout = "120ms"
    stream_total_timeout = "2s"
    servers = [{ url = "http://127.0.0.1:$UP_PORT" }]
  }
}
services "sse-total-limit" {
  load_balancer {
    stream_idle_timeout = "1s"
    stream_total_timeout = "350ms"
    servers = [{ url = "http://127.0.0.1:$UP_PORT" }]
  }
}
services "http-header-limit" {
  load_balancer {
    request_timeout = "125ms"
    servers = [{ url = "http://127.0.0.1:$UP_PORT" }]
  }
}
routers "sse-idle-limit" {
  rule = "Path(\`/sse-idle-limit\`) || Path(\`/http-idle-limit\`)"
  service = "sse-idle-limit"
}
routers "sse-total-limit" {
  rule = "Path(\`/sse-total-limit\`) || Path(\`/http-total-limit\`)"
  service = "sse-total-limit"
}
routers "http-header-limit" {
  rule = "Path(\`/http-header-limit\`)"
  service = "http-header-limit"
}
services "tcp-greeting" {
  load_balancer {
    servers = [{ url = "tcp://127.0.0.1:$GREETING_PORT" }]
  }
}
services "tcp-echo" {
  load_balancer {
    servers = [{ url = "tcp://127.0.0.1:$TCP_UP_PORT" }]
  }
}
services "udp-echo" {
  load_balancer {
    servers = [{ url = "udp://127.0.0.1:$UDP_UP_PORT" }]
  }
}
services "maas-gov" {
  allowed_models = ["qwen-e2e"]
  max_tpm = 40
  scaling {
    min_replicas = 1
    max_replicas = 8
    container_concurrency = 4
    target_utilization_pct = 70
    scale_to_zero_grace_sec = 60
  }
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$UP_PORT" }]
  }
}
services "maas-preflight" {
  max_tpm = 40
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$UP_PORT" }]
  }
}
services "dead-primary" {
  fallback_service = "echo"
  load_balancer {
    servers = [{ url = "http://127.0.0.1:1" }]
  }
}
services "grpc-up" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$GRPC_UP_PORT" }]
  }
}
services "static-site" {
  static_root = "$TMP/static_dir"
  spa_fallback = "index.html"
}
services "static-cached" {
  static_root = "$TMP/static_cached_dir"
  static_cache_max_bytes = 65536
  static_manifest = "$TMP/static_cached_dir/manifest.json"
}
services "sni-be-a" {
  load_balancer {
    servers = [{ url = "https://127.0.0.1:$SNI_BE_A_PORT" }]
  }
}
services "sni-be-b" {
  load_balancer {
    servers = [{ url = "https://127.0.0.1:$SNI_BE_B_PORT" }]
  }
}
services "dist-e2e" {
  distributed {
    prefill_url = "http://127.0.0.1:$DIST_PRE_PORT"
    decode_url = "http://127.0.0.1:$DIST_DEC_PORT"
    profile_sha256 = "sha256:e2eprof"
    fallback_to_unified = false
  }
}
services "rev-canary" {
  revisions = [
    { name = "v1", service = "echo", traffic_percent = 80 }
    { name = "v2", service = "echo-mirror", traffic_percent = 20 }
  ]
}
services "mcp-a2a-e2e" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$MCP_A2A_PORT" }]
  }
}
services "fo-primary" {
  failover { service = "echo" }
  load_balancer {
    health_check_path = "/healthz"
    health_interval_ms = 300
    servers = [{ url = "http://127.0.0.1:1" }]
  }
}
services "s2z" {
  scaling {
    buffer_enabled = true
    buffer_size = 4
    buffer_timeout_secs = 6
  }
  load_balancer {
    health_check_path = "/healthz"
    health_interval_ms = 300
    servers = [{ url = "http://127.0.0.1:$S2Z_PORT" }]
  }
}
services "echo-sticky" {
  load_balancer {
    sticky_cookie = "kgw_sticky"
    servers = [
      { url = "http://127.0.0.1:$HA1_PORT" },
      { url = "http://127.0.0.1:$HA2_PORT" }
    ]
  }
}
services "echo-mirror" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$HA2_PORT" }]
  }
}
services "echo-ha" {
  load_balancer {
    health_check_path = "/healthz"
    health_interval_ms = 300
    servers = [
      { url = "http://127.0.0.1:$HA1_PORT" },
      { url = "http://127.0.0.1:$HA2_PORT" }
    ]
  }
}
services "echo-retry" {
  load_balancer {
    servers = [
      { url = "http://127.0.0.1:1" },
      { url = "http://127.0.0.1:$HA2_PORT" }
    ]
  }
}
routers "r-echo" {
  rule = "PathPrefix(\`/edge/\`)"
  service = "echo"
  middlewares = ["strip", "cors1"]
}
routers "r-static" {
  rule = "PathPrefix(\`/static/\`)"
  service = "static-site"
  middlewares = ["strip-static"]
}
routers "r-sticky" {
  rule = "PathPrefix(\`/sticky/\`)"
  service = "echo-sticky"
}
routers "r-mirror" {
  rule = "PathPrefix(\`/mirror/\`)"
  service = "echo"
  mirror_service = "echo-mirror"
  mirror_percent = 100
}
routers "r-maas" {
  rule = "PathPrefix(\`/v1/chat/\`)"
  service = "echo"
}
routers "r-jwt" {
  rule = "PathPrefix(\`/jwt/\`)"
  service = "echo"
  middlewares = ["jwt1"]
}
routers "r-flaky" {
  rule = "Path(\`/flaky\`)"
  service = "echo"
  middlewares = ["retry1"]
}
routers "r-cb" {
  rule = "Path(\`/always500\`)"
  service = "echo"
  middlewares = ["cb1"]
}
routers "r-kv" {
  rule = "PathPrefix(\`/kv/\`)"
  service = "echo-ha"
  middlewares = ["strip-kv"]
}
routers "r-comp" {
  rule = "PathPrefix(\`/comp/\`)"
  service = "echo"
  middlewares = ["strip-comp", "comp1"]
}
routers "r-ip-ok" {
  rule = "Path(\`/ip-ok\`)"
  service = "echo"
  middlewares = ["ip_ok"]
}
routers "r-ip-deny" {
  rule = "Path(\`/ip-deny\`)"
  service = "echo"
  middlewares = ["ip_deny"]
}
routers "r-grpc" {
  rule = "PathPrefix(\`/grpc.\`)"
  service = "grpc-up"
}
routers "r-admin" {
  rule = "Path(\`/admin/ping\`)"
  service = "echo"
  middlewares = ["ba1"]
}
routers "r-fa" {
  rule = "PathPrefix(\`/fa/\`)"
  service = "echo"
  middlewares = ["fa1"]
}
routers "r-ha" {
  rule = "PathPrefix(\`/ha/\`)"
  service = "echo-ha"
}
routers "r-retry" {
  rule = "PathPrefix(\`/retry/\`)"
  service = "echo-retry"
}
routers "r-maas-gov" {
  rule = "PathPrefix(\`/gov/\`)"
  service = "maas-gov"
  middlewares = ["strip-gov"]
}
routers "r-fb" {
  rule = "PathPrefix(\`/fallback/\`)"
  service = "dead-primary"
}
routers "r-fo" {
  rule = "PathPrefix(\`/fo/\`)"
  service = "fo-primary"
}
routers "r-s2z" {
  rule = "PathPrefix(\`/s2z/\`)"
  service = "s2z"
}
routers "r-query" {
  rule = "Path(\`/qtest\`) && Query(\`v\`, \`2\`)"
  service = "echo"
  priority = 30
}
routers "r-glob" {
  rule = "PathGlob(\`/glob/*/end\`)"
  service = "echo"
  priority = 30
}
routers "r-preflight" {
  rule = "PathPrefix(\`/preflight/\`)"
  service = "maas-preflight"
  middlewares = ["strip-pf"]
}
routers "r-del-edge" {
  rule = "PathPrefix(\`/del/\`)"
  service = "echo"
  accept_delegation = true
  middlewares = ["strip-del"]
}
routers "r-static-cached" {
  rule = "PathPrefix(\`/static-cached/\`)"
  service = "static-cached"
  middlewares = ["strip-sc"]
}
routers "r-sni-a" {
  rule = "HostSNI(\`sni-a.local\`)"
  entrypoints = ["tcp-sni"]
  service = "sni-be-a"
  priority = 50
}
routers "r-sni-b" {
  rule = "HostSNI(\`*.sni-b.local\`)"
  entrypoints = ["tcp-sni"]
  service = "sni-be-b"
  priority = 40
}
routers "r-dist-e2e" {
  rule = "PathPrefix(\`/dist/\`)"
  service = "dist-e2e"
  middlewares = ["strip-dist"]
}
routers "r-rev-canary" {
  rule = "PathPrefix(\`/rev/\`)"
  service = "rev-canary"
}
routers "r-rl-red" {
  rule = "PathPrefix(\`/rl-redis/\`)"
  service = "echo"
  middlewares = ["rl-red"]
}
routers "r-mcp-a2a" {
  rule = "PathPrefix(\`/mcp/\`) || PathPrefix(\`/a2a/\`)"
  service = "mcp-a2a-e2e"
}
EOF

"$BIN" validate --config "$TMP/gw.acl" | grep -q "OK: valid gateway configuration"
"$BIN" config --config "$TMP/gw.acl" | grep -q '"https"'

CONTROL_USAGE_TOKEN="usg-tok-e2e" "$BIN" --config "$TMP/gw.acl" &
GW_PID=$!
PIDS+=("$GW_PID")
for _ in $(seq 1 40); do
    if curl -sf "http://127.0.0.1:$GW_HTTP_PORT/healthz" >/dev/null 2>&1; then break; fi
    sleep 0.1
done
curl -sf "http://127.0.0.1:$GW_HTTP_PORT/healthz" | grep -q '"status":"ok"'

# mTLS Management Node API verification (using Python ssl for macOS SecureTransport compat)
python3 - <<PY
import ssl, socket
ctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
# Use the same valid token and URL as the positive control. TLS 1.3
# can reject a missing client certificate after wrap_socket returns.
request = b"GET /api/gateway/healthz HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nConnection: close\r\n\r\n"
with socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT), timeout=5) as sock:
    try:
        with ctx.wrap_socket(sock, server_hostname="localhost") as ss:
            ss.sendall(request)
            resp = ss.recv(1024)
            assert not resp, resp
    except ssl.SSLCertVerificationError:
        raise
    except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
        pass

mctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
mctx.load_cert_chain("$TMP/pki/cli.crt", "$TMP/pki/cli.key")
with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT)), server_hostname="localhost") as ss:
    ss.sendall(b"GET /api/gateway/metrics/prometheus HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nConnection: close\r\n\r\n")
    presp = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        presp += c
    assert b"kgateway_backend_healthy" in presp and b"kgateway_requests_total" in presp, presp

with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT)), server_hostname="localhost") as ss:
    ss.sendall(request)
    resp = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        resp += c
    assert b'"status":"ok"' in resp, resp
PY

# SIGHUP live reload adding /reloaded route without restart
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/reloaded")" = "404"
cat >> "$TMP/gw.acl" <<EOF
routers "r-reloaded" {
  rule = "Path(\`/reloaded\`)"
  service = "echo"
}
EOF
kill -HUP "$GW_PID"
for _ in $(seq 1 30); do
    if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/reloaded")" = "200" ]; then break; fi
    sleep 0.1
done
curl -sf "http://127.0.0.1:$GW_HTTP_PORT/reloaded" | grep -q '"upstream_path":"/reloaded"'

echo "[6/21] Verifying live HTTP/2 (TLS ALPN h2 + cleartext h2c) via curl..."
H2_META="$(curl -sf --http2 --cacert "$TMP/pki/ca.crt" -o "$TMP/h2_get.out" -w '%{http_version}:%{http_code}' "https://localhost:$GW_TLS_PORT/edge/v1/h2-check")"
test "$H2_META" = "2:200"
grep -q '"upstream_path":"/v1/h2-check"' "$TMP/h2_get.out"

H2_POST_META="$(curl -sf --http2 --cacert "$TMP/pki/ca.crt" -X POST -H "X-Custom: h2-tls" -d '{"hello":"h2"}' -o "$TMP/h2_post.out" -w '%{http_version}:%{http_code}' "https://localhost:$GW_TLS_PORT/edge/v1/echo")"
test "$H2_POST_META" = "2:200"
grep -q '"x_hdr":"h2-tls"' "$TMP/h2_post.out"
grep -q '"body":"{\\"hello\\":\\"h2\\"}"' "$TMP/h2_post.out"

H2C_META="$(curl -sf --http2-prior-knowledge -o "$TMP/h2c.out" -w '%{http_version}:%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/edge/v1/h2c-check")"
test "$H2C_META" = "2:200"
grep -q '"upstream_path":"/v1/h2c-check"' "$TMP/h2c.out"

H2_128K_META="$(curl -sf --http2 --cacert "$TMP/pki/ca.crt" -o "$TMP/h2_128k.out" -w '%{http_version}:%{http_code}' "https://localhost:$GW_TLS_PORT/edge/large128k")"
test "$H2_128K_META" = "2:200"
test "$(wc -c < "$TMP/h2_128k.out" | tr -d ' ')" = "131072"

curl -sf --http2 --cacert "$TMP/pki/ca.crt" --no-buffer "https://localhost:$GW_TLS_PORT/edge/sse-slow" > "$TMP/h2_sse.out"
grep -q "data: chunk2" "$TMP/h2_sse.out"

H2_TRUNCATED_RC=0
curl -sS --http2 --cacert "$TMP/pki/ca.crt" --max-time 4 \
    "https://localhost:$GW_TLS_PORT/edge/sse-truncated" \
    >"$TMP/h2_sse_truncated.out" 2>"$TMP/h2_sse_truncated.err" || H2_TRUNCATED_RC=$?
test "$H2_TRUNCATED_RC" -eq 92
grep -q "INTERNAL_ERROR" "$TMP/h2_sse_truncated.err"
grep -q "data: chunk2" "$TMP/h2_sse_truncated.out"

for mode in idle total; do
    for route in sse http; do
        H2_DEADLINE_RC=0
        H2_STATUS="$(curl -sS --http2 --cacert "$TMP/pki/ca.crt" --max-time 4 \
            -w '%{http_version}:%{http_code}' -o "$TMP/h2_deadline.out" \
            "https://localhost:$GW_TLS_PORT/$route-$mode-limit" \
            2>"$TMP/h2_deadline.err")" || H2_DEADLINE_RC=$?
        test "$H2_STATUS" = "2:200"
        test "$H2_DEADLINE_RC" -eq 92
        grep -q "INTERNAL_ERROR" "$TMP/h2_deadline.err"
        grep -q "data: chunk1" "$TMP/h2_deadline.out"
        test "$(grep -c '^data:' "$TMP/h2_deadline.out")" -lt "$(if [ "$mode" = idle ]; then echo 2; else echo 6; fi)"
    done
done

GW_TLS_PORT="$GW_TLS_PORT" CA_FILE="$TMP/pki/ca.crt" python3 - <<'PY'
import os
import socket
import ssl
import struct

ctx = ssl.create_default_context(cafile=os.environ["CA_FILE"])
ctx.set_alpn_protocols(["h2"])

def send(conn, kind, flags, stream, payload=b""):
    conn.sendall(len(payload).to_bytes(3, "big") + bytes((kind, flags)) + struct.pack("!I", stream) + payload)

def recv_exact(conn, length):
    data = bytearray()
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        assert chunk, "unexpected socket EOF"
        data.extend(chunk)
    return bytes(data)

def receive(conn):
    header = recv_exact(conn, 9)
    length = int.from_bytes(header[:3], "big")
    return header[3], header[4], int.from_bytes(header[5:], "big"), recv_exact(conn, length)

def open_connection():
    tcp = socket.create_connection(("localhost", int(os.environ["GW_TLS_PORT"])), timeout=5)
    conn = ctx.wrap_socket(tcp, server_hostname="localhost")
    assert conn.selected_alpn_protocol() == "h2"
    conn.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    send(conn, 4, 0, 0, struct.pack("!HI", 4, 0))
    assert receive(conn)[:3] == (4, 0, 0)
    send(conn, 4, 1, 0)
    assert receive(conn) == (4, 1, 0, b"")
    return conn

def get(conn, stream, path):
    headers = b"\x82\x87\x04" + bytes([len(path)]) + path + b"\x01\x09localhost"
    send(conn, 1, 5, stream, headers)

def check_headers(frame, stream):
    kind, flags, sid, headers = frame
    assert (kind, flags, sid) == (1, 4, stream) and headers.startswith(b"\x88"), (kind, flags, sid, headers)

def expect_health_body(conn, stream):
    body = bytearray()
    while True:
        kind, flags, sid, payload = receive(conn)
        assert (kind, sid) == (0, stream), (kind, sid, payload)
        body.extend(payload)
        if flags & 1:
            break
    assert body == b'{"status":"ok"}', body

with open_connection() as conn:
    get(conn, 1, b"/edge/large128k")
    check_headers(receive(conn), 1)
    get(conn, 3, b"/healthz")
    send(conn, 6, 0, 0, b"zero-win")
    zero_window = [receive(conn), receive(conn)]
    assert zero_window.count((6, 1, 0, b"zero-win")) == 1, zero_window
    zero_window.remove((6, 1, 0, b"zero-win"))
    check_headers(zero_window[0], 3)

    send(conn, 4, 0, 0, struct.pack("!HI", 4, 1024))
    assert receive(conn) == (4, 1, 0, b"")
    data = {frame[2]: frame for frame in (receive(conn), receive(conn))}
    kind, flags, stream, payload = data[1]
    assert (kind, flags, stream, len(payload)) == (0, 0, 1, 1024), data
    assert data[3] == (0, 1, 3, b'{"status":"ok"}'), data
    send(conn, 6, 0, 0, b"cap-test")
    assert receive(conn) == (6, 1, 0, b"cap-test")

    send(conn, 3, 0, 1, struct.pack("!I", 8))
    get(conn, 5, b"/healthz")
    check_headers(receive(conn), 5)
    expect_health_body(conn, 5)

with open_connection() as conn:
    get(conn, 1, b"/http-total-limit")
    check_headers(receive(conn), 1)
    get(conn, 3, b"/healthz")
    after_timeout = [receive(conn), receive(conn)]
    reset = (3, 0, 1, struct.pack("!I", 2))
    assert after_timeout.count(reset) == 1, after_timeout
    after_timeout.remove(reset)
    check_headers(after_timeout[0], 3)
    send(conn, 8, 0, 3, struct.pack("!I", 32))
    expect_health_body(conn, 3)
PY

python3 - <<PY
import http.client
import ssl

ctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
for path, full_count in (("/http-idle-limit", 2), ("/http-total-limit", 6)):
    conn = http.client.HTTPSConnection("localhost", $GW_TLS_PORT, context=ctx, timeout=4)
    try:
        conn.request("GET", path)
        with conn.getresponse() as response:
            assert response.status == 200, response.status
            try:
                response.read()
            except http.client.IncompleteRead as error:
                assert 0 < error.partial.count(b"data:") < full_count, error.partial
            else:
                raise AssertionError(f"{path} completed after its deadline")
    finally:
        conn.close()

conn = http.client.HTTPSConnection("localhost", $GW_TLS_PORT, context=ctx, timeout=4)
try:
    conn.request("GET", "/http-header-limit")
    with conn.getresponse() as response:
        assert response.status == 504, response.status
        assert b"upstream_timeout" in response.read()
finally:
    conn.close()

conn = http.client.HTTPSConnection("localhost", $GW_TLS_PORT, context=ctx, timeout=5)
try:
    conn.connect()
    original_socket = conn.sock
    upstream_sockets = {}
    for path in ("/edge/sse-slow", "/edge/sse-finite", "/edge/sse-chunked"):
        upstream_sockets[path] = []
        for _ in range(2):
            conn.request("GET", path)
            with conn.getresponse() as response:
                assert response.status == 200 and b"data: chunk2" in response.read()
                upstream_sockets[path].append(response.getheader("X-Fixture-Connection"))
            assert conn.sock is original_socket
    assert len(set(upstream_sockets["/edge/sse-slow"])) == 2, upstream_sockets
    assert None not in upstream_sockets["/edge/sse-finite"], upstream_sockets
    assert len(set(upstream_sockets["/edge/sse-finite"])) == 1, upstream_sockets
    assert None not in upstream_sockets["/edge/sse-chunked"], upstream_sockets
    assert len(set(upstream_sockets["/edge/sse-chunked"])) == 1, upstream_sockets
finally:
    conn.close()
PY

echo "[7/21] High-concurrency mixed HTTP/1.1 + HTTP/2 + slow SSE + HTTPS WebSocket + Middlewares..."
curl -sf --no-buffer "http://127.0.0.1:$GW_HTTP_PORT/edge/sse-slow" > "$TMP/sse.out" &
SSE_CLIENT_PID=$!

python3 - <<PY
import ssl, socket, os, base64
ctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", $GW_TLS_PORT), timeout=5), server_hostname="localhost")
k = base64.b64encode(os.urandom(16)).decode()
req = f"GET /edge/ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
s.sendall(req)
buf = b""
while b"\r\n\r\n" not in buf:
    chunk = s.recv(4096)
    if not chunk: raise EOFError("WebSocket upgrade headers incomplete")
    buf += chunk
assert b"101 Switching Protocols" in buf, buf
msg = b"ping-klang-ws"
mask = b"\x11\x22\x33\x44"
masked = bytes(msg[i] ^ mask[i % 4] for i in range(len(msg)))
s.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + masked)
frame = b""
while len(frame) < 2 + len(msg):
    chunk = s.recv(4096)
    if not chunk: raise EOFError("WebSocket echo frame incomplete")
    frame += chunk
assert frame[0] == 0x81 and frame[2:] == msg, frame
s.close()
PY

P_PIDS=()
for i in $(seq 1 15); do
    curl -sf --max-time 8 "http://127.0.0.1:$GW_HTTP_PORT/edge/v1/p$i" > "$TMP/p_$i.out" &
    P_PIDS+=($!)
    curl -sf --http2 --cacert "$TMP/pki/ca.crt" --max-time 8 "https://localhost:$GW_TLS_PORT/edge/v1/q$i" > "$TMP/q_$i.out" &
    P_PIDS+=($!)
done
for pid in "${P_PIDS[@]}"; do
    wait "$pid"
done
for i in $(seq 1 15); do
    grep -q "\"upstream_path\":\"/v1/p$i\"" "$TMP/p_$i.out"
    grep -q "\"upstream_path\":\"/v1/q$i\"" "$TMP/q_$i.out"
done
wait "$SSE_CLIENT_PID"
grep -q "data: chunk2" "$TMP/sse.out"

curl -sf -X OPTIONS -i "http://127.0.0.1:$GW_HTTP_PORT/edge/v1/x" | grep -qi "Access-Control-Allow-Origin: https://ui.kense.local"
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/admin/ping")" = "401"
curl -sf -u "op:pw" "http://127.0.0.1:$GW_HTTP_PORT/admin/ping" | grep -q '"upstream_path":"/admin/ping"'
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/fa/check")" = "403"
curl -sf -H "Authorization: Bearer fa-ok" "http://127.0.0.1:$GW_HTTP_PORT/fa/check" | grep -q '"upstream_path":"/fa/check"'

echo "[8/21] Verifying Static Object Hosting, Sticky Cookie Sessions, Traffic Mirroring & Upstream Keep-Alive..."
# Static hosting (200 + ETag, 304, Range 206, Range 416, 400 traversal, 200 SPA fallback)
curl -sf -D "$TMP/static_hdr.txt" -o "$TMP/static_hello.out" "http://127.0.0.1:$GW_HTTP_PORT/static/hello.txt"
test "$(cat "$TMP/static_hello.out")" = "0123456789abcdef"
ETAG="$(grep -i '^etag:' "$TMP/static_hdr.txt" | head -n1 | cut -d' ' -f2- | tr -d '\r')"
test -n "$ETAG"
test "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: $ETAG" "http://127.0.0.1:$GW_HTTP_PORT/static/hello.txt")" = "304"
R206_CODE="$(curl -s -o "$TMP/static_range.out" -w '%{http_code}' -H "Range: bytes=0-3" "http://127.0.0.1:$GW_HTTP_PORT/static/hello.txt")"
test "$R206_CODE" = "206"
test "$(cat "$TMP/static_range.out")" = "0123"
test "$(curl -s -o /dev/null -w '%{http_code}' -H "Range: bytes=100-200" "http://127.0.0.1:$GW_HTTP_PORT/static/hello.txt")" = "416"
test "$(curl -s --path-as-is -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/static/../etc/passwd")" = "400"
curl -sf "http://127.0.0.1:$GW_HTTP_PORT/static/client/route" | grep -q "kense-spa"

# Cookie-based sticky sessions across HA1 + HA2
STICKY_FIRST="$(curl -sf -c "$TMP/sticky.jar" "http://127.0.0.1:$GW_HTTP_PORT/sticky/ping")"
grep -q "kgw_sticky" "$TMP/sticky.jar"
STICKY_TAG="$(echo "$STICKY_FIRST" | python3 -c 'import sys,json; print(json.load(sys.stdin)["backend"])')"
for i in $(seq 1 6); do
    CUR_TAG="$(curl -sf -b "$TMP/sticky.jar" "http://127.0.0.1:$GW_HTTP_PORT/sticky/ping?n=$i" | python3 -c 'import sys,json; print(json.load(sys.stdin)["backend"])')"
    test "$CUR_TAG" = "$STICKY_TAG"
done

# Async fire-and-forget traffic mirroring (echo -> echo-mirror on HA2)
for i in $(seq 1 3); do
    curl -sf "http://127.0.0.1:$GW_HTTP_PORT/mirror/hello?i=$i" >/dev/null
done
python3 - <<PY
import urllib.request, json, time
deadline = time.time() + 2.5
seen = 0
while time.time() < deadline:
    d = json.loads(urllib.request.urlopen("http://127.0.0.1:$HA2_PORT/admin/stats").read().decode())
    seen = d["mirror"]
    if seen >= 3:
        break
    time.sleep(0.1)
assert seen >= 3, f"expected >= 3 mirrored hits, got {seen}"
PY

# Upstream HTTP/1.1 keep-alive connection reuse on a single persistent client session
python3 - <<PY
import http.client, json, urllib.request
before = json.loads(urllib.request.urlopen("http://127.0.0.1:$UP_PORT/admin/stats").read().decode())
conn = http.client.HTTPConnection("127.0.0.1", $GW_HTTP_PORT, timeout=5)
for i in range(6):
    conn.request("GET", f"/edge/v1/ka-{i}", headers={"Connection": "keep-alive"})
    resp = conn.getresponse()
    body = resp.read()
    assert resp.status == 200, (resp.status, body)
conn.close()
after = json.loads(urllib.request.urlopen("http://127.0.0.1:$UP_PORT/admin/stats").read().decode())
assert (after["req"] - before["req"]) == 6, (before, after)
assert (after["conn"] - before["conn"]) <= 2, (before, after)
PY

echo "[9/21] Verifying TLS SNI Multi-Cert, L4 TCP Proxy, W3C Trace Context, JWT Auth, Retry, Circuit Breaker & KV-Cache Affinity..."
# Multi-Tenant TLS SNI + L4 TCP Proxy
PYTHONPATH="$ROOT/tests${PYTHONPATH:+:$PYTHONPATH}" python3 -B - <<PY
from grpc_forwarding import read_exact
import ssl, socket

def peer_cn(host_name):
    ctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", $GW_TLS_PORT)), server_hostname=host_name) as ss:
        subj = dict(x[0] for x in ss.getpeercert()["subject"])
        return subj.get("commonName")

assert peer_cn("localhost") == "localhost"
assert peer_cn("tenant-b.local") == "tenant-b.local"

with socket.create_connection(("127.0.0.1", $GW_TCP_PORT), timeout=5) as ts:
    # HostSNI rules on a separate listener must not delay server-first protocols.
    assert read_exact(ts, 11) == b"220 ready\r\n"
    ts.sendall(b"hello-l4-tcp\n")
    got = b""
    while len(got) < len(b"hello-l4-tcp\n"):
        chunk = ts.recv(1024)
        assert chunk, "unexpected EOF on L4 TCP proxy"
        got += chunk
    assert got == b"hello-l4-tcp\n", got
PY

# W3C traceparent preservation + x-request-id
TP_IN="00-0123456789abcdef0123456789abcdef-1111111111111111-01"
curl -sf -D "$TMP/tp_hdr.txt" -H "traceparent: $TP_IN" "http://127.0.0.1:$GW_HTTP_PORT/edge/v1/tp-check" >/dev/null
grep -qi '^x-request-id:' "$TMP/tp_hdr.txt"
TP_OUT="$(grep -i '^traceparent:' "$TMP/tp_hdr.txt" | head -n1 | cut -d' ' -f2- | tr -d '\r')"
echo "$TP_OUT" | grep -q '^00-0123456789abcdef0123456789abcdef-'
test "$TP_OUT" != "$TP_IN"

# Standalone jwt_auth (HS256)
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/jwt/check")" = "401"
HS_JWT="$(python3 - <<PY
import json, base64, hmac, hashlib, time
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
p = b64u(json.dumps({"iss": "kense-e2e", "exp": int(time.time()) + 300}, separators=(",", ":")).encode())
sig = b64u(hmac.new(b"e2e-hs256-secret", f"{h}.{p}".encode(), hashlib.sha256).digest())
print(f"{h}.{p}.{sig}")
PY
)"
curl -sf -H "Authorization: Bearer $HS_JWT" "http://127.0.0.1:$GW_HTTP_PORT/jwt/check" | grep -q '"upstream_path":"/jwt/check"'

# Idempotent retry middleware (GET 503 -> 200)
curl -sf "http://127.0.0.1:$GW_HTTP_PORT/flaky" | grep -q '"recovered"'

# Cross-worker SQLite WAL circuit_breaker (2x 500 -> 3rd 503 circuit_open)
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/always500")" = "500"
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/always500")" = "500"
CB_RESP_CODE="$(curl -s -o "$TMP/cb_open.out" -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/always500")"
test "$CB_RESP_CODE" = "503"
grep -q '"circuit_open"' "$TMP/cb_open.out"

# KV-Cache prompt_cache_key affinity across HA1 + HA2
KV_FIRST="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"model":"qwen-e2e","prompt_cache_key":"kv-session-42"}' "http://127.0.0.1:$GW_HTTP_PORT/kv/v1/chat/completions" | python3 -c 'import sys,json; print(json.load(sys.stdin)["backend"])')"
for i in $(seq 1 5); do
    KV_CUR="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"model":"qwen-e2e","prompt_cache_key":"kv-session-42"}' "http://127.0.0.1:$GW_HTTP_PORT/kv/v1/chat/completions" | python3 -c 'import sys,json; print(json.load(sys.stdin)["backend"])')"
    test "$KV_CUR" = "$KV_FIRST"
done

echo "[10/21] Verifying Gzip/Deflate Response Compression, Router ip_allow, gRPC Streaming and Trailers, and JSONL Access Log..."
curl -sf -D "$TMP/gz_hdr.txt" -H "Accept-Encoding: gzip" "http://127.0.0.1:$GW_HTTP_PORT/comp/bigjson" -o "$TMP/gz.bin"
grep -qi '^content-encoding: gzip' "$TMP/gz_hdr.txt"
grep -qi '^vary:.*Accept-Encoding' "$TMP/gz_hdr.txt"
curl -sf -D "$TMP/df_hdr.txt" -H "Accept-Encoding: deflate" "http://127.0.0.1:$GW_HTTP_PORT/comp/bigjson" -o "$TMP/df.bin"
grep -qi '^content-encoding: deflate' "$TMP/df_hdr.txt"

test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/ip-ok")" = "200"
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/ip-deny")" = "403"

python3 - <<PY
import gzip, zlib, json, socket

gz_raw = gzip.decompress(open("$TMP/gz.bin", "rb").read())
assert "kgateway-compress-" in json.loads(gz_raw.decode())["data"]
df_raw = zlib.decompress(open("$TMP/df.bin", "rb").read())
assert "kgateway-compress-" in json.loads(df_raw.decode())["data"]

def send_frame(sock, ft, fl, sid, pay):
    ln = len(pay)
    sock.sendall(bytes([(ln >> 16) & 0xff, (ln >> 8) & 0xff, ln & 0xff, ft, fl]) + sid.to_bytes(4, "big") + pay)

def recv_exact(sock, n):
    b = bytearray()
    while len(b) < n:
        c = sock.recv(n - len(b))
        assert c, "unexpected EOF"
        b.extend(c)
    return bytes(b)

def decode_non_huff_hpack(pay):
    pos = 0
    hdrs = []
    while pos < len(pay):
        first = pay[pos]
        if (first & 0x80) != 0:
            idx = first & 0x7f
            pos += 1
            if idx == 8: hdrs.append((":status", "200"))
        elif (first & 0x0f) == 0 and (first & 0xf0) in (0x00, 0x10):
            pos += 1
            nlen = pay[pos] & 0x7f; pos += 1
            k = pay[pos:pos + nlen].decode(); pos += nlen
            vlen = pay[pos] & 0x7f; pos += 1
            v = pay[pos:pos + vlen].decode(); pos += vlen
            hdrs.append((k, v))
        else:
            raise AssertionError(f"unexpected HPACK prefix byte {hex(first)} at {pos} in {pay.hex()}")
    return hdrs

with socket.create_connection(("127.0.0.1", $GW_HTTP_PORT), timeout=5) as s:
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    send_frame(s, 4, 0, 0, b"")
    req_hb = (
        b"\x83"  # :method POST
        b"\x04\x0f/grpc.Echo/Ping"
        b"\x86"  # :scheme http
        b"\x01\x09localhost"
        b"\x00\x0ccontent-type\x10application/grpc"
        b"\x00\x02te\x08trailers"
    )
    send_frame(s, 1, 4, 1, req_hb)
    grpc_msg = b"\x00\x00\x00\x00\x0ahello-grpc"
    send_frame(s, 0, 1, 1, grpc_msg)

    init_hdrs = None
    trailers = None
    data_buf = bytearray()
    done = False
    while not done:
        fh = recv_exact(s, 9)
        ln = (fh[0] << 16) | (fh[1] << 8) | fh[2]
        ft, fl = fh[3], fh[4]
        sid = int.from_bytes(fh[5:9], "big") & 0x7fffffff
        pay = recv_exact(s, ln) if ln > 0 else b""
        if ft == 4 and (fl & 1) == 0:
            send_frame(s, 4, 1, 0, b"")
        elif sid == 1 and ft == 3:
            raise AssertionError(f"gRPC reset before trailers, HTTP/2 error {int.from_bytes(pay, 'big')}")
        elif sid == 1 and ft == 1:
            pairs = dict(decode_non_huff_hpack(pay))
            if init_hdrs is None:
                init_hdrs = pairs
            else:
                trailers = pairs
            if (fl & 1) != 0:
                done = True
        elif sid == 1 and ft == 0:
            data_buf.extend(pay)
            if (fl & 1) != 0:
                done = True

    assert init_hdrs and init_hdrs.get(":status") == "200", init_hdrs
    assert bytes(data_buf) == grpc_msg, data_buf
    assert trailers and trailers.get("grpc-status") == "0" and trailers.get("grpc-message") == "ok", trailers

lines = open("$TMP/access.jsonl", "r").read().strip().splitlines()
assert len(lines) >= 3, len(lines)
for ln in lines[:10]:
    obj = json.loads(ln)
    for k in ("ts", "method", "path", "status", "latency_us", "traceparent", "request_id"):
        assert k in obj, obj
PY

python3 "$ROOT/tests/grpc_forwarding.py" "$BIN" "$TMP/pki/ca.crt" "$TMP/pki/srv.crt" "$TMP/pki/srv.key"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/http1_upstream_readiness.py" "$BIN"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/grpc_duplex.py" --tls "$BIN"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/h2_http_relay.py" "$BIN"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/h2_dial_relay.py" "$BIN"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/h2_route_policy.py" "$BIN"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/h2_metered_relay.py" "$BIN"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/h2_admission_queue.py" "$BIN"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/h2_distributed_relay.py" "$BIN"

echo "[11/21] Verifying L4 UDP Proxy, Zero-Downtime SIGHUP TLS Cert Rotation, Inference Governance & Knative Scaling API..."
python3 - <<PY
import socket

u1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u1.settimeout(3.0); u2.settimeout(3.0)
u1.sendto(b"pkt-one", ("127.0.0.1", $GW_UDP_PORT))
u2.sendto(b"pkt-two", ("127.0.0.1", $GW_UDP_PORT))
d1, _ = u1.recvfrom(1024)
d2, _ = u2.recvfrom(1024)
assert d1 == b"udp:pkt-one", d1
assert d2 == b"udp:pkt-two", d2
u1.close(); u2.close()
PY

# Zero-downtime SIGHUP TLS cert rotation on active gateway PID
python3 - <<PY
import ssl, socket
ctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
with ctx.wrap_socket(socket.create_connection(("127.0.0.1", $GW_TLS_PORT)), server_hostname="localhost") as ss:
    subj = dict(x[0] for x in ss.getpeercert()["subject"])
    assert subj.get("commonName") == "localhost", subj
PY
"$OSSL" req -newkey rsa:2048 -nodes -keyout "$TMP/pki/srv_rot.key" -out "$TMP/pki/srv_rot.csr" -subj "/CN=localhost-rotated" 2>/dev/null
"$OSSL" x509 -req -in "$TMP/pki/srv_rot.csr" -CA "$TMP/pki/ca.crt" -CAkey "$TMP/pki/ca.key" -CAcreateserial -out "$TMP/pki/srv_rot.crt" -days 2 -extfile "$TMP/pki/ext.cnf" -extensions v3_srv 2>/dev/null
mv -f "$TMP/pki/srv_rot.crt" "$TMP/pki/srv.crt"
mv -f "$TMP/pki/srv_rot.key" "$TMP/pki/srv.key"
kill -HUP "$GW_PID"
python3 - <<PY
import ssl, socket, time

def peer_cn(host_name):
    ctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", $GW_TLS_PORT)), server_hostname=host_name) as ss:
        subj = dict(x[0] for x in ss.getpeercert()["subject"])
        return subj.get("commonName")

deadline = time.time() + 4.0
rot_cn = None
while time.time() < deadline:
    rot_cn = peer_cn("localhost")
    if rot_cn == "localhost-rotated":
        break
    time.sleep(0.05)
assert rot_cn == "localhost-rotated", rot_cn
assert peer_cn("tenant-b.local") == "tenant-b.local"
PY

# Inference governance: allowed_models (403) + max_tpm (429) + fallback_service (X-Kense-Fallback: 1)
test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" -d '{"model":"blocked-model","messages":[{"role":"user","content":"hi"}]}' "http://127.0.0.1:$GW_HTTP_PORT/gov/v1/chat/completions")" = "403"
for attempt in 1 2; do
    # If the first pair crossed a minute, the second request may have
    # consumed the new quota. Retry both in a completely fresh window.
    if (( attempt == 2 )); then sleep "$((61 - $(date +%s) % 60))"; fi
    while (( $(date +%s) % 60 >= 52 )); do sleep 0.1; done
    started=$(( $(date +%s) / 60 ))
    curl -sf -X POST -H "Content-Type: application/json" -d '{"model":"qwen-e2e","messages":[{"role":"user","content":"hi"}]}' "http://127.0.0.1:$GW_HTTP_PORT/gov/v1/chat/completions" | grep -q '"prompt_tokens":12'
    limited="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" -d '{"model":"qwen-e2e","messages":[{"role":"user","content":"hi"}]}' "http://127.0.0.1:$GW_HTTP_PORT/gov/v1/chat/completions")"
    if (( $(date +%s) / 60 == started )); then break; fi
    if (( attempt == 2 )); then echo 'TPM test crossed a minute twice' >&2; exit 1; fi
done
test "$limited" = "429"
curl -sf -D "$TMP/fb_hdr.txt" "http://127.0.0.1:$GW_HTTP_PORT/fallback/hello" | grep -q '"upstream_path":"/fallback/hello"'
grep -qi '^X-Kense-Fallback: 1' "$TMP/fb_hdr.txt"

# Knative Scaling Node API & Prometheus scaling metrics
python3 - <<PY
import ssl, socket, json
mctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
mctx.load_cert_chain("$TMP/pki/cli.crt", "$TMP/pki/cli.key")
with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT)), server_hostname="localhost") as ss:
    ss.sendall(b"GET /api/gateway/scaling HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nConnection: close\r\n\r\n")
    raw = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        raw += c
    body = json.loads(raw.split(b"\r\n\r\n", 1)[1])
    svcs = {s["name"]: s for s in body["services"]}
    assert "maas-gov" in svcs, svcs
    assert svcs["maas-gov"]["container_concurrency"] == 4 and svcs["maas-gov"]["desired_replicas"] == 1, svcs["maas-gov"]
with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT)), server_hostname="localhost") as ss:
    ss.sendall(b"GET /api/gateway/metrics/prometheus HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nConnection: close\r\n\r\n")
    praw = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        praw += c
    ptxt = praw.decode("utf-8", "replace")
    assert "kgateway_service_in_flight" in ptxt and "kgateway_service_desired_replicas" in ptxt, ptxt
PY

echo "[12/21] Verifying File-Watcher Auto-Reload, Advanced Router Predicates, L4 TCP IP Filtering, Pre-Flight TPM & Delegation/Histograms..."
# File-watcher auto-reload (NO SIGHUP)
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/watched")" = "404"
cat >> "$TMP/gw.acl" <<EOF
routers "r-watched" {
  rule = "Path(\`/watched\`)"
  service = "echo"
}
EOF
for _ in $(seq 1 30); do
    if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/watched")" = "200" ]; then break; fi
    sleep 0.1
done
curl -sf "http://127.0.0.1:$GW_HTTP_PORT/watched" | grep -q '"upstream_path":"/watched"'

# Query & PathGlob router predicates
curl -sf "http://127.0.0.1:$GW_HTTP_PORT/qtest?v=2" | grep -q '"upstream_path":"/qtest?v=2"'
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/qtest?v=1")" = "404"
curl -sf "http://127.0.0.1:$GW_HTTP_PORT/glob/abc/end" | grep -q '"upstream_path":"/glob/abc/end"'
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/glob/a/b/end")" = "404"

# L4 TCP entrypoint allowed_ips filter (tcp-deny closes localhost immediately)
python3 - <<PY
import socket
with socket.create_connection(("127.0.0.1", $GW_TCP_DENY_PORT), timeout=3) as s:
    s.settimeout(2.0)
    try:
        s.sendall(b"should-be-dropped\n")
        d = s.recv(1024)
        assert d == b"", f"expected EOF from tcp-deny, got {d}"
    except (ConnectionResetError, BrokenPipeError):
        pass
PY

# Pre-flight token estimation rejection (max_tpm=40, max_tokens=500 -> 429 before forwarding)
test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" -d '{"model":"qwen-e2e","max_tokens":500,"messages":[{"role":"user","content":"hi"}]}' "http://127.0.0.1:$GW_HTTP_PORT/preflight/v1/chat/completions")" = "429"

# Edge Delegation Ticket verification (signed with gateway signing_key_file) & Prometheus Latency Histograms
EDGE_DEL_TICKET="$(python3 - <<PY
import json, base64, subprocess, tempfile, time
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
now = int(time.time())
pay = {
    "delegate": "edge-agent-2",
    "depth": 1,
    "exp": now + 180,
    "iat": now,
    "jti": "jti-e2e-edge-1",
    "operation": "echo.GET",
    "resource": "echo",
    "sub": "edge-agent-1",
    "tenant": "t1",
    "v": 1,
}
signing_in = ("kdel." + b64u(json.dumps(pay, separators=(",", ":"), sort_keys=True).encode())).encode()
with tempfile.NamedTemporaryFile(dir="$TMP", delete=False) as mf, tempfile.NamedTemporaryFile(dir="$TMP", delete=False) as sf:
    mf.write(signing_in)
    mname, sname = mf.name, sf.name
subprocess.run(["$OSSL", "pkeyutl", "-sign", "-inkey", "$TMP/pki/svc_sign.pem", "-rawin", "-in", mname, "-out", sname], check=True)
sig = open(sname, "rb").read()
print(signing_in.decode() + "." + b64u(sig))
PY
)"
curl -sf -H "X-Kense-Delegation-Ticket: $EDGE_DEL_TICKET" "http://127.0.0.1:$GW_HTTP_PORT/del/ping" | grep -q '"del_verified":"1"'
test "$(curl -s -o /dev/null -w '%{http_code}' -H "X-Kense-Delegation-Ticket: ${EDGE_DEL_TICKET}tamper" "http://127.0.0.1:$GW_HTTP_PORT/del/ping")" = "403"

python3 - <<PY
import ssl, socket
mctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
mctx.load_cert_chain("$TMP/pki/cli.crt", "$TMP/pki/cli.key")
with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT)), server_hostname="localhost") as ss:
    ss.sendall(b"GET /api/gateway/metrics/prometheus HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nConnection: close\r\n\r\n")
    praw = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        praw += c
    ptxt = praw.decode("utf-8", "replace")
    assert 'kgateway_responses_total{class="2xx"}' in ptxt, ptxt
    assert 'kgateway_request_duration_ms_bucket{le="10"}' in ptxt, ptxt
    assert 'kgateway_request_duration_ms_count' in ptxt, ptxt
PY

python3 "$ROOT/tests/listener_reload.py" "$BIN"
python3 "$ROOT/tests/listener_reload.py" "$BIN" --snapshot
python3 -B "$ROOT/tests/edge_config_reuse.py" "$BIN"
python3 -B "$ROOT/tests/http1_message_isolation.py" "$BIN"
python3 -B "$ROOT/tests/h2_message_isolation.py" "$BIN"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/udp_sessions.py" "$BIN"

echo "[13/21] Verifying L4 TCP HostSNI TLS-Passthrough, Static LRU Cache & SHA-256 Manifest, 3-Phase Distributed Inference & Node API Managed Services..."
# 1. L4 TCP HostSNI TLS-passthrough (exact sni-a.local and wildcard app.sni-b.local)
python3 - <<PY
import ssl, socket, json
ctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
for host, exp_cn, exp_tag in [("sni-a.local", "sni-a.local", "sni-a"), ("app.sni-b.local", "*.sni-b.local", "sni-b")]:
    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", $GW_TCP_SNI_PORT), timeout=5), server_hostname=host) as ss:
        subj = dict(x[0] for x in ss.getpeercert()["subject"])
        assert subj.get("commonName") == exp_cn, subj
        ss.sendall(b"GET /check HTTP/1.1\r\nHost: " + host.encode() + b"\r\nConnection: close\r\n\r\n")
        raw = b""
        while True:
            c = ss.recv(4096)
            if not c: break
            raw += c
        body = json.loads(raw.split(b"\r\n\r\n", 1)[1])
        assert body["sni_backend"] == exp_tag and body["path"] == "/check", body
PY

# 2. Bounded LRU static object cache (MISS -> HIT over keep-alive) & SHA-256 manifest tamper guard (502)
curl -sf -D "$TMP/sc_both.hdr" \
    "http://127.0.0.1:$GW_HTTP_PORT/static-cached/hello.txt" \
    "http://127.0.0.1:$GW_HTTP_PORT/static-cached/hello.txt" | grep -qx "cached-kense-objcached-kense-obj"
grep -qi '^x-kense-cache: MISS' "$TMP/sc_both.hdr"
grep -qi '^x-kense-cache: HIT' "$TMP/sc_both.hdr"
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/static-cached/tamper.txt")" = "502"

# 3. Disaggregated 3-phase Prefill-Decode distributed inference
curl -sf -D "$TMP/dist_hdr.txt" -X POST -H "Content-Type: application/json" -d '{"model":"qwen-e2e","messages":[{"role":"user","content":"hi"}]}' "http://127.0.0.1:$GW_HTTP_PORT/dist/v1/chat/completions" | grep -q '"id":"chatcmpl-dist-e2e"'
grep -qi '^X-Kense-Distributed: 1' "$TMP/dist_hdr.txt"
grep -qi '^X-Kense-Execution-Id:' "$TMP/dist_hdr.txt"

# 4. mTLS Node API Managed Runtime Service Bindings (POST -> 201, replay -> 200, GET, live edge route, DELETE -> 404)
python3 - <<PY
import ssl, socket, json
mctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
mctx.load_cert_chain("$TMP/pki/cli.crt", "$TMP/pki/cli.key")
def mgmt_req(method, path, payload=None):
    b = payload.encode() if payload is not None else b""
    hdr = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nContent-Type: application/json\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode()
    with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT), timeout=5), server_hostname="localhost") as ss:
        ss.sendall(hdr + b)
        raw = b""
        while True:
            c = ss.recv(4096)
            if not c: break
            raw += c
    head, body = raw.split(b"\r\n\r\n", 1)
    status = int(head.split(b" ", 2)[1])
    return status, json.loads(body)

pay = json.dumps({"id": "dyn-e2e", "path_prefix": "/dyn-e2e", "upstream": "http://127.0.0.1:$UP_PORT", "strip_prefix": True})
st1, d1 = mgmt_req("POST", "/api/gateway/services", pay)
assert st1 == 201 and d1["replayed"] is False, (st1, d1)
st2, d2 = mgmt_req("POST", "/api/gateway/services", pay)
assert st2 == 200 and d2["replayed"] is True, (st2, d2)
st3, d3 = mgmt_req("GET", "/api/gateway/services")
assert st3 == 200 and any(x["id"] == "dyn-e2e" for x in d3["bindings"]), (st3, d3)
PY
curl -sf "http://127.0.0.1:$GW_HTTP_PORT/dyn-e2e/hello" | grep -q '"upstream_path":"/hello"'
python3 - <<PY
import ssl, socket, json
mctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
mctx.load_cert_chain("$TMP/pki/cli.crt", "$TMP/pki/cli.key")
with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT), timeout=5), server_hostname="localhost") as ss:
    ss.sendall(b"DELETE /api/gateway/services/dyn-e2e HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nConnection: close\r\n\r\n")
    raw = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        raw += c
    head, body = raw.split(b"\r\n\r\n", 1)
    assert int(head.split(b" ", 2)[1]) == 200 and json.loads(body)["deleted"] is True, raw
PY
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/dyn-e2e/hello")" = "404"

echo "[14/21] Verifying Weighted Revision Splitting (PUT /revisions), Redis RESP2 Rate Limiter, MCP Signed Session & A2A Task Authority..."
# 1. Weighted Revision Traffic Splitting (80/20 over keep-alive -> live PUT /revisions/rev-canary 0/100)
python3 - <<PY
import http.client, ssl, socket, json, time

conn = http.client.HTTPConnection("127.0.0.1", $GW_HTTP_PORT, timeout=5)
counts = {"v1": 0, "v2": 0}
for i in range(10):
    conn.request("GET", f"/rev/ping?i={i}")
    resp = conn.getresponse()
    resp.read()
    assert resp.status == 200
    rv = resp.getheader("X-Kense-Revision")
    assert rv in counts, rv
    counts[rv] += 1
conn.close()
assert counts["v1"] == 8 and counts["v2"] == 2, counts

mctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
mctx.load_cert_chain("$TMP/pki/cli.crt", "$TMP/pki/cli.key")
pay = json.dumps({"revisions": [{"name": "v1", "traffic_percent": 0}, {"name": "v2", "traffic_percent": 100}]}).encode()
hdr = f"PUT /api/gateway/revisions/rev-canary HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nContent-Type: application/json\r\nContent-Length: {len(pay)}\r\nConnection: close\r\n\r\n".encode()
with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT), timeout=5), server_hostname="localhost") as ss:
    ss.sendall(hdr + pay)
    raw = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        raw += c
assert b"200 OK" in raw, raw

# Poll until worker receives updated cfg_version, then confirm 4/4 hit v2
deadline = time.time() + 4.0
while time.time() < deadline:
    c2 = http.client.HTTPConnection("127.0.0.1", $GW_HTTP_PORT, timeout=5)
    c2.request("GET", "/rev/check")
    r2 = c2.getresponse(); r2.read()
    c2.close()
    if r2.getheader("X-Kense-Revision") == "v2":
        break
    time.sleep(0.05)

conn2 = http.client.HTTPConnection("127.0.0.1", $GW_HTTP_PORT, timeout=5)
for _ in range(4):
    conn2.request("GET", "/rev/check")
    r = conn2.getresponse(); body = r.read()
    assert r.status == 200 and r.getheader("X-Kense-Revision") == "v2" and b'"backend":"b2"' in body, (r.status, r.getheaders(), body)
conn2.close()
PY

# 2. Redis RESP2 Distributed Rate Limiter (200 -> 200 -> 429 -> 503 fail-closed)
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/rl-redis/ping")" = "200"
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/rl-redis/ping")" = "200"
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/rl-redis/ping")" = "429"
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/rl-redis/ping")" = "503"

# 3. MCP Signed Session Affinity & A2A Ed25519 Task Ticket Authority
python3 - <<PY
import http.client, json, base64, subprocess, tempfile, time

c = http.client.HTTPConnection("127.0.0.1", $GW_HTTP_PORT, timeout=5)
c.request("POST", "/mcp/rpc", b'{"jsonrpc":"2.0","method":"initialize","id":1}', {"Content-Type": "application/json"})
r1 = c.getresponse(); b1 = r1.read()
assert r1.status == 200
signed_sid = r1.getheader("Mcp-Session-Id")
assert signed_sid and signed_sid != "up-mcp-77" and len(signed_sid) > 30, (signed_sid, b1)

c.request("POST", "/mcp/rpc", b'{"jsonrpc":"2.0","method":"tools/list","id":2}', {"Content-Type": "application/json", "Mcp-Session-Id": signed_sid})
r2 = c.getresponse(); b2 = json.loads(r2.read())
assert r2.status == 200 and b2["seen_sid"] == "up-mcp-77", b2

# Wrong path (/mcp/other) and forged session must be denied with 403
c.request("POST", "/mcp/other", b'{"jsonrpc":"2.0","method":"tools/list","id":3}', {"Content-Type": "application/json", "Mcp-Session-Id": signed_sid})
r3 = c.getresponse(); r3.read()
assert r3.status == 403, r3.status
c.request("POST", "/mcp/rpc", b'{"jsonrpc":"2.0","method":"tools/list","id":4}', {"Content-Type": "application/json", "Mcp-Session-Id": "forged.tok.sig"})
r4 = c.getresponse(); r4.read()
assert r4.status == 403, r4.status

b64u = lambda d: base64.urlsafe_b64encode(d).rstrip(b"=").decode()
hdr = b64u(json.dumps({"alg": "EdDSA", "typ": "kgateway-a2a-task"}, separators=(",", ":")).encode())
claims = b64u(json.dumps({
    "audience": "mcp-a2a-e2e", "tenant": "", "project": "", "env": "",
    "subject": "anonymous", "task": "task-e2e-9", "context": "ctx-e2e",
    "exp": int(time.time()) + 120
}, separators=(",", ":")).encode())
sin = f"{hdr}.{claims}".encode()
with tempfile.NamedTemporaryFile(dir="$TMP", delete=False) as mf, tempfile.NamedTemporaryFile(dir="$TMP", delete=False) as sf:
    mf.write(sin); mname, sname = mf.name, sf.name
subprocess.run(["$OSSL", "pkeyutl", "-sign", "-inkey", "$TMP/pki/svc_sign.pem", "-rawin", "-in", mname, "-out", sname], check=True)
t_tok = f"{hdr}.{claims}.{b64u(open(sname, 'rb').read())}"

c.request("POST", "/a2a/rpc", json.dumps({"jsonrpc": "2.0", "method": "GetTask", "params": {"id": t_tok}, "id": 1}).encode(), {"Content-Type": "application/json"})
ra1 = c.getresponse(); ba1 = json.loads(ra1.read())
assert ra1.status == 200 and ba1["echo"]["params"]["id"] == "task-e2e-9", ba1

c.request("POST", "/a2a/rpc", json.dumps({"jsonrpc": "2.0", "method": "SendMessage", "params": {"message": {"taskId": t_tok, "contextId": "ctx-e2e"}}}).encode(), {"Content-Type": "application/json"})
ra2 = c.getresponse(); ba2 = json.loads(ra2.read())
assert ra2.status == 200 and ba2["echo"]["params"]["message"]["taskId"] == "task-e2e-9", ba2

c.request("POST", "/a2a/rpc", json.dumps({"jsonrpc": "2.0", "method": "SendMessage", "params": {"message": {"taskId": t_tok, "contextId": "bad-ctx"}}}).encode(), {"Content-Type": "application/json"})
ra3 = c.getresponse(); ra3.read()
assert ra3.status == 403, ra3.status
c.close()
PY

echo "[15/21] Verifying TCP Entrypoint max_connections, Service Failover, Scale-From-Zero Request Buffer & B3 Trace Propagation..."
# (a) Entrypoint max_connections = 1
PYTHONPATH="$ROOT/tests${PYTHONPATH:+:$PYTHONPATH}" python3 -B - <<PY
from grpc_forwarding import read_exact
import socket, time

s1 = socket.create_connection(("127.0.0.1", $GW_TCP_LIM_PORT), timeout=3)
s1.settimeout(2.0)
s1.sendall(b"ping\n")
assert read_exact(s1, 5) == b"ping\n"

# 2nd concurrent connection must be rejected immediately while s1 is active
with socket.create_connection(("127.0.0.1", $GW_TCP_LIM_PORT), timeout=3) as s2:
    s2.settimeout(2.0)
    try:
        s2.sendall(b"blocked\n")
        d = s2.recv(64)
        assert d == b"", f"expected EOF under max_connections=1, got {d}"
    except (ConnectionResetError, BrokenPipeError):
        pass

s1.close()

# Once s1 closes and worker finishes, slot is freed and conn C succeeds
deadline = time.time() + 3.0
ok = False
while time.time() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", $GW_TCP_LIM_PORT), timeout=1) as s3:
            s3.settimeout(1.0)
            s3.sendall(b"ping2\n")
            if read_exact(s3, 6) == b"ping2\n":
                ok = True
                break
    except Exception:
        pass
    time.sleep(0.05)
assert ok, "max_connections slot was not released after close"
PY

# (b) Automatic Service Failover (fo-primary -> echo)
FO_OK=0
for _ in $(seq 1 40); do
    if curl -sf -D "$TMP/fo_hdr.txt" "http://127.0.0.1:$GW_HTTP_PORT/fo/hello" | grep -q '"upstream_path":"/fo/hello"'; then
        if grep -qi '^X-Kense-Failover: 1' "$TMP/fo_hdr.txt"; then
            FO_OK=1
            break
        fi
    fi
    sleep 0.1
done
test "$FO_OK" = "1"

# (c) Scale-From-Zero Request Buffer (hold request while backend starts on $S2Z_PORT)
python3 - <<PY
import ssl, socket, time
mctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
mctx.load_cert_chain("$TMP/pki/cli.crt", "$TMP/pki/cli.key")
deadline = time.time() + 4.0
unhealthy = False
while time.time() < deadline:
    with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT)), server_hostname="localhost") as ss:
        ss.sendall(b"GET /api/gateway/metrics/prometheus HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nConnection: close\r\n\r\n")
        praw = b""
        while True:
            c = ss.recv(4096)
            if not c: break
            praw += c
        for ln in praw.decode("utf-8", "replace").splitlines():
            if ln.startswith('kgateway_backend_healthy{service="s2z"') and ln.endswith(" 0"):
                unhealthy = True
                break
    if unhealthy:
        break
    time.sleep(0.1)
assert unhealthy, "s2z backend did not transition to unhealthy before scale-from-zero test"
PY

curl -s -D "$TMP/s2z.hdr" -o "$TMP/s2z.body" "http://127.0.0.1:$GW_HTTP_PORT/s2z/hello" &
S2Z_CURL_PID=$!
sleep 0.7
touch "$TMP/s2z.start"
wait "$S2Z_CURL_PID"
grep -q '"s2z":"up"' "$TMP/s2z.body"
grep -qi '^X-Kense-Buffered: 1' "$TMP/s2z.hdr"

# (d) Zipkin B3 single + multi-header trace propagation
curl -sf -D "$TMP/b3s.hdr" -H "b3: 80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1" "http://127.0.0.1:$GW_HTTP_PORT/edge/b3check" >/dev/null
grep -qi '^traceparent: 00-80f198ee56343ba864fe8b2a57d3eff7-' "$TMP/b3s.hdr"
curl -sf -D "$TMP/b3m.hdr" -H "x-b3-traceid: 463ac35c9f6413ad" -H "x-b3-spanid: a2fb4a1d1a96d312" -H "x-b3-sampled: 0" "http://127.0.0.1:$GW_HTTP_PORT/edge/b3check2" >/dev/null
grep -qiE '^traceparent: 00-0000000000000000463ac35c9f6413ad-[0-9a-f]{16}-00' "$TMP/b3m.hdr"

echo "[16/21] Verifying File Provider conf.d merge/hot-reload, Service Discovery & Box Scale Executor..."
allocate_ports S16_GW_PORT S16_MGMT_PORT S16_DISC_PORT S16_BOX_PORT S16_A_PORT \
    S16_B_PORT
mkdir -p "$TMP/s16/conf.d" "$TMP/s16/usage"

python3 - <<PY &
import http.server, socketserver, json, threading

state = {"disc_healthy": True, "replicas": 0, "lock": threading.Lock()}
dec_log = "$TMP/s16/decisions.log"
b_url = f"http://127.0.0.1:$S16_B_PORT"

class T(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

def make_tag_handler(tag):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            b = tag.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def log_message(self, *a): pass
    return H

class DiscH(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path == "/.well-known/a3s-service.json":
            b = json.dumps({
                "name": "disc-svc",
                "version": "1",
                "health_path": "/health",
                "weight": 1,
                "routes": [{"rule": "PathPrefix(\`/disc\`)", "priority": 10}],
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        if self.path == "/health":
            with state["lock"]:
                ok = state["disc_healthy"]
            code = 200 if ok else 503
            b = b"ok" if ok else b"unhealthy"
            self.send_response(code)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        b = b"disc-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        if ln > 0: self.rfile.read(ln)
        if self.path == "/admin/unhealthy":
            with state["lock"]:
                state["disc_healthy"] = False
            b = b'{"healthy":false}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *a): pass

class BoxH(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path == "/v1/scale/box-svc":
            with state["lock"]:
                rep = state["replicas"]
            rev = f"rev-{rep}" if rep > 0 else None
            eps = [{"instance_id": f"box-svc-{i}", "slot": i, "url": b_url} for i in range(rep)]
            b = json.dumps({"replicas": rep, "ready_replicas": rep, "revision": rev, "endpoints": eps}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(ln) if ln > 0 else b""
        if self.path == "/v1/scale/box-svc":
            req = json.loads(raw.decode())
            with open(dec_log, "a") as f:
                f.write(raw.decode() + "\n")
            with state["lock"]:
                state["replicas"] = int(req["desired_replicas"])
                rep = state["replicas"]
            rev = f"rev-{rep}" if rep > 0 else None
            b = json.dumps({"accepted": True, "actual_replicas": rep, "revision": rev, "ready_replicas": rep, "endpoints": [], "message": "ok"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *a): pass

for port, h in [($S16_A_PORT, make_tag_handler("box-a")), ($S16_B_PORT, make_tag_handler("box-b")), ($S16_DISC_PORT, DiscH), ($S16_BOX_PORT, BoxH)]:
    srv = T(("127.0.0.1", port), h)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
threading.Event().wait()
PY
S16_MOCK_PID=$!
PIDS+=("$S16_MOCK_PID")

cat > "$TMP/s16/conf.d/10-file.acl" <<EOF
services "file-svc" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$S16_A_PORT" weight = 1 }]
  }
}
routers "r-file" {
  rule = "PathPrefix(\`/file\`)"
  entrypoints = ["http"]
  service = "file-svc"
}
EOF

cat > "$TMP/s16/gw.acl" <<EOF
entrypoints "http" {
  address = "127.0.0.1:$S16_GW_PORT"
  protocol = "http"
}
management {
  enabled = true
  address = "127.0.0.1:$S16_MGMT_PORT"
  path_prefix = "/api/gateway"
  auth_token = "s16-token"
}
managed {
  state_file = "$TMP/s16/snapshot.json"
  usage_spool { directory = "$TMP/s16/usage" }
}
providers {
  file {
    directory = "$TMP/s16/conf.d"
    watch = true
  }
  discovery {
    seeds = [{ url = "http://127.0.0.1:$S16_DISC_PORT" }]
    poll_interval_secs = 1
    timeout_secs = 2
  }
}
services "box-svc" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:$S16_A_PORT" weight = 1 }]
  }
  scaling {
    min_replicas = 1
    max_replicas = 2
    executor = "box"
    executor_endpoint = "http://127.0.0.1:$S16_BOX_PORT"
  }
}
routers "r-box" {
  rule = "PathPrefix(\`/box\`)"
  entrypoints = ["http"]
  service = "box-svc"
}
EOF

cat > "$TMP/s16/missing.acl" <<EOF
entrypoints "http" { address = "127.0.0.1:$S16_GW_PORT" protocol = "http" }
providers { file { directory = "$TMP/s16/nonexistent_dir" } }
EOF

"$BIN" validate --config "$TMP/s16/gw.acl" | grep -q "OK: valid gateway configuration"
if "$BIN" validate --config "$TMP/s16/missing.acl" >/dev/null 2>&1; then
    echo "expected validate on missing conf.d directory to fail" >&2
    exit 1
fi

"$BIN" --config "$TMP/s16/gw.acl" >"$TMP/s16/gw.log" 2>&1 &
S16_GW_PID=$!
PIDS+=("$S16_GW_PID")

S16_FILE_OK=0
for _ in $(seq 1 50); do
    if curl -sf "http://127.0.0.1:$S16_GW_PORT/file" | grep -qx "box-a"; then
        S16_FILE_OK=1; break
    fi
    sleep 0.1
done
test "$S16_FILE_OK" = "1"

mkdir -p "$TMP/s16/conf.d/sub"
cat > "$TMP/s16/conf.d/sub/20-more.acl" <<EOF
routers "r-more" {
  rule = "PathPrefix(\`/more\`)"
  entrypoints = ["http"]
  service = "file-svc"
}
EOF
S16_MORE_OK=0
for _ in $(seq 1 50); do
    if curl -sf "http://127.0.0.1:$S16_GW_PORT/more" | grep -qx "box-a"; then
        S16_MORE_OK=1; break
    fi
    sleep 0.1
done
test "$S16_MORE_OK" = "1"

S16_DISC_OK=0
for _ in $(seq 1 50); do
    if curl -sf "http://127.0.0.1:$S16_GW_PORT/disc" | grep -qx "disc-ok"; then
        S16_DISC_OK=1; break
    fi
    sleep 0.1
done
test "$S16_DISC_OK" = "1"

curl -sf -X POST "http://127.0.0.1:$S16_DISC_PORT/admin/unhealthy" >/dev/null
S16_DISC_GONE=0
for _ in $(seq 1 50); do
    if code="$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$S16_GW_PORT/disc")" && [ "$code" = 404 ]; then
        S16_DISC_GONE=1; break
    fi
    sleep 0.1
done
test "$S16_DISC_GONE" = "1"

S16_DEC_OK=0
for _ in $(seq 1 60); do
    if [ -f "$TMP/s16/decisions.log" ] && grep -q "scale-v1-cac80ba0e04a40395759655ba83baee0e3ca346cb21b6583595741047e27d4b0" "$TMP/s16/decisions.log"; then
        S16_DEC_OK=1; break
    fi
    sleep 0.1
done
test "$S16_DEC_OK" = "1"

S16_BOX_OK=0
for _ in $(seq 1 60); do
    if curl -sf "http://127.0.0.1:$S16_GW_PORT/box" | grep -qx "box-b"; then
        S16_BOX_OK=1; break
    fi
    sleep 0.1
done
test "$S16_BOX_OK" = "1"

S16_SCALING_OK=0
for _ in $(seq 1 60); do
    SC_OUT="$(curl -sf -H "Authorization: Bearer s16-token" "http://127.0.0.1:$S16_MGMT_PORT/api/gateway/scaling" || true)"
    if echo "$SC_OUT" | grep -q '"executor":"box"' \
        && echo "$SC_OUT" | grep -q '"observed_replicas":1' \
        && echo "$SC_OUT" | grep -q '"last_operation_id":"scale-v1-cac80ba0e04a40395759655ba83baee0e3ca346cb21b6583595741047e27d4b0"'; then
        S16_SCALING_OK=1; break
    fi
    sleep 0.1
done
test "$S16_SCALING_OK" = "1"

kill -TERM "$S16_GW_PID" 2>/dev/null || true
wait "$S16_GW_PID" 2>/dev/null || true
kill "$S16_MOCK_PID" 2>/dev/null || true
wait "$S16_MOCK_PID" 2>/dev/null || true

echo "[17/21] Verifying Inference Worker Pool Scheduling, Pool Admission & config CLI..."
allocate_ports S17_GW_PORT S17_MGMT_PORT S17_A_PORT S17_B_PORT
mkdir -p "$TMP/s17/usage"
S17_T="11111111-1111-4111-8111-111111111111"
S17_OBS="$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
S17_EXP="$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=240)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
S17_PAST="$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
S17_PAST_OBS="$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"

python3 - <<PY &
import http.server, socketserver, threading, time, json
from pathlib import Path

class T(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

def make_unit_h(unit):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln) if ln > 0 else b""
            if b'"slow":true' in raw or b'"slow": true' in raw:
                # Keep the original minimum hold and also synchronize with the
                # full-pool probe on hosts with long scheduling delays.
                Path("$TMP/s17/occupied").touch()
                time.sleep(1.5)
                deadline = time.monotonic() + 6
                while not Path("$TMP/s17/release").exists():
                    if time.monotonic() >= deadline:
                        self.send_error(504)
                        return
                    time.sleep(0.01)
            b = json.dumps({
                "id": "x",
                "object": "chat.completion",
                "choices": [],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                "unit": unit,
            }, separators=(",", ":")).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def log_message(self, *a): pass
    return H

for p, u in [($S17_A_PORT, "unit-a"), ($S17_B_PORT, "unit-b")]:
    s = T(("127.0.0.1", p), make_unit_h(u))
    threading.Thread(target=s.serve_forever, daemon=True).start()
threading.Event().wait()
PY
S17_MOCK_PID=$!
PIDS+=("$S17_MOCK_PID")

cat > "$TMP/s17/gw.acl" <<EOF
entrypoints "http" {
  address = "127.0.0.1:$S17_GW_PORT"
  protocol = "http"
}
management {
  enabled = true
  address = "127.0.0.1:$S17_MGMT_PORT"
  path_prefix = "/api/gateway"
  auth_token = "s17-token"
}
managed {
  state_file = "$TMP/s17/snapshot.json"
  usage_spool { directory = "$TMP/s17/usage" }
}
services "llm" {
  load_balancer {
    servers = [
      { url = "http://127.0.0.1:$S17_A_PORT" target = { target_id = "$S17_T" unit_id = "unit-a" generation = 1 } }
      { url = "http://127.0.0.1:$S17_B_PORT" target = { target_id = "$S17_T" unit_id = "unit-b" generation = 1 } }
    ]
  }
  inference_scheduling {
    target_id = "$S17_T"
    phase = "aggregated"
    max_concurrent_requests = 1
    max_queued_requests = 0
    queue_timeout_ms = 1000
    prompt_cache_affinity = false
  }
}
routers "r-llm" {
  rule = "PathPrefix(\`/v1\`)"
  entrypoints = ["http"]
  service = "llm"
}
inference {
  workers "unit-a" {
    target_id = "$S17_T"
    generation = 1
    schema = "a3s.power.worker-observation.v1"
    worker_epoch = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    observation_generation = 1
    observed_at = "$S17_OBS"
    expires_at = "$S17_EXP"
    phases = ["aggregated"]
    ready_phases = ["aggregated"]
    prompt_cache_capable = false
    state_transfer_capable = false
    active_limit = 8
    active = 4
    waiting = 0
    prompt_cache_supported = false
    prompt_cache_entries = 0
    prompt_cache_capacity = 0
    prompt_cache_pressure_basis_points = 0
    transfer_health = "unsupported"
  }
  workers "unit-b" {
    target_id = "$S17_T"
    generation = 1
    schema = "a3s.power.worker-observation.v1"
    worker_epoch = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    observation_generation = 1
    observed_at = "$S17_OBS"
    expires_at = "$S17_EXP"
    phases = ["aggregated"]
    ready_phases = ["aggregated"]
    prompt_cache_capable = false
    state_transfer_capable = false
    active_limit = 8
    active = 0
    waiting = 0
    prompt_cache_supported = false
    prompt_cache_entries = 0
    prompt_cache_capacity = 0
    prompt_cache_pressure_basis_points = 0
    transfer_health = "unsupported"
  }
}
EOF

"$BIN" validate --config "$TMP/s17/gw.acl" >"$TMP/s17/validation.txt"
grep -q "OK: valid gateway configuration" "$TMP/s17/validation.txt"
S17_SUM="$("$BIN" config --config "$TMP/s17/gw.acl" summary)"
grep -q "Configuration summary" <<<"$S17_SUM"
grep -q "  Services:    1" <<<"$S17_SUM"
test "$("$BIN" config --config "$TMP/s17/gw.acl" routes)" = "$(printf 'r-llm\tservice=llm\trule=PathPrefix(`/v1`)\tentrypoints=http')"
test "$("$BIN" config --config "$TMP/s17/gw.acl" providers)" = "none"

"$BIN" --config "$TMP/s17/gw.acl" >"$TMP/s17/gw.log" 2>&1 &
S17_GW_PID=$!
PIDS+=("$S17_GW_PID")

S17_UP_OK=0
for _ in $(seq 1 50); do
    if curl -sf -H "Content-Type: application/json" -d '{"model":"m"}' "http://127.0.0.1:$S17_GW_PORT/v1/chat/completions" >/dev/null 2>&1; then
        S17_UP_OK=1; break
    fi
    sleep 0.1
done
test "$S17_UP_OK" = "1"

for _ in 1 2 3; do
    curl -sf -H "Content-Type: application/json" -d '{"model":"m"}' "http://127.0.0.1:$S17_GW_PORT/v1/chat/completions" | grep -q '"unit":"unit-b"'
done

# Race a new connection against completion accounting on the previous one.
# All upstream responses are complete, so a single worker slot must suffice.
python3 - "$S17_GW_PORT" <<'PYTHON'
import http.client
import json
import sys

for attempt in range(16):
    connection = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=5)
    try:
        connection.request("POST", "/v1/chat/completions", b'{"model":"m"}', {"Content-Type": "application/json"})
        response = connection.getresponse()
        body = json.loads(response.read())
        assert response.status == 200 and body["unit"] == "unit-b", (attempt, response.status, body)
    finally:
        connection.close()
PYTHON

cat > "$TMP/s17/put_swap.json" <<EOF
{"workers":{
  "unit-a":{"target":{"target_id":"$S17_T","unit_id":"unit-a","generation":1},"schema":"a3s.power.worker-observation.v1","worker_epoch":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","observation_generation":2,"observed_at":"$S17_OBS","expires_at":"$S17_EXP","phases":["aggregated"],"ready_phases":["aggregated"],"prompt_cache_capable":false,"state_transfer_capable":false,"active_limit":8,"active":0,"waiting":0,"prompt_cache_supported":false,"prompt_cache_entries":0,"prompt_cache_capacity":0,"prompt_cache_pressure_basis_points":0,"transfer_health":"unsupported"},
  "unit-b":{"target":{"target_id":"$S17_T","unit_id":"unit-b","generation":1},"schema":"a3s.power.worker-observation.v1","worker_epoch":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","observation_generation":2,"observed_at":"$S17_OBS","expires_at":"$S17_EXP","phases":["aggregated"],"ready_phases":["aggregated"],"prompt_cache_capable":false,"state_transfer_capable":false,"active_limit":8,"active":6,"waiting":0,"prompt_cache_supported":false,"prompt_cache_entries":0,"prompt_cache_capacity":0,"prompt_cache_pressure_basis_points":0,"transfer_health":"unsupported"}
}}
EOF
curl -sf -X PUT -H "Authorization: Bearer s17-token" -H "Content-Type: application/json" -d @"$TMP/s17/put_swap.json" "http://127.0.0.1:$S17_MGMT_PORT/api/gateway/inference/workers" | grep -q '"ok":true'

S17_SWAP_OK=0
for _ in $(seq 1 30); do
    if curl -sf -H "Content-Type: application/json" -d '{"model":"m"}' "http://127.0.0.1:$S17_GW_PORT/v1/chat/completions" | grep -q '"unit":"unit-a"'; then
        S17_SWAP_OK=1; break
    fi
    sleep 0.1
done
test "$S17_SWAP_OK" = "1"

S17_GET_W="$(curl -sf -H "Authorization: Bearer s17-token" "http://127.0.0.1:$S17_MGMT_PORT/api/gateway/inference/workers")"
grep -q '"unit_id":"unit-a"' <<<"$S17_GET_W"
grep -q '"fresh":true' <<<"$S17_GET_W"

cat > "$TMP/s17/put_exp.json" <<EOF
{"workers":{
  "unit-a":{"target":{"target_id":"$S17_T","unit_id":"unit-a","generation":1},"schema":"a3s.power.worker-observation.v1","worker_epoch":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","observation_generation":3,"observed_at":"$S17_PAST_OBS","expires_at":"$S17_PAST","phases":["aggregated"],"ready_phases":["aggregated"],"prompt_cache_capable":false,"state_transfer_capable":false,"active_limit":8,"active":0,"waiting":0,"prompt_cache_supported":false,"prompt_cache_entries":0,"prompt_cache_capacity":0,"prompt_cache_pressure_basis_points":0,"transfer_health":"unsupported"},
  "unit-b":{"target":{"target_id":"$S17_T","unit_id":"unit-b","generation":1},"schema":"a3s.power.worker-observation.v1","worker_epoch":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","observation_generation":3,"observed_at":"$S17_OBS","expires_at":"$S17_EXP","phases":["aggregated"],"ready_phases":["aggregated"],"prompt_cache_capable":false,"state_transfer_capable":false,"active_limit":8,"active":0,"waiting":0,"prompt_cache_supported":false,"prompt_cache_entries":0,"prompt_cache_capacity":0,"prompt_cache_pressure_basis_points":0,"transfer_health":"unsupported"}
}}
EOF
test "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer s17-token" -H "Content-Type: application/json" -d @"$TMP/s17/put_exp.json" "http://127.0.0.1:$S17_MGMT_PORT/api/gateway/inference/workers")" = "422"

curl -fsS --max-time 12 -o "$TMP/s17/slow.body" -H "Content-Type: application/json" -d '{"model":"m","slow":true}' "http://127.0.0.1:$S17_GW_PORT/v1/chat/completions" &
S17_SLOW_PID=$!
for _ in $(seq 1 100); do
    if test -f "$TMP/s17/occupied"; then break; fi
    kill -0 "$S17_SLOW_PID"
    sleep 0.05
done
test -f "$TMP/s17/occupied"
S17_429_CODE="$(curl -sS --max-time 5 -D "$TMP/s17/pfull.hdr" -o "$TMP/s17/pfull.body" -w '%{http_code}' -H "Content-Type: application/json" -d '{"model":"m"}' "http://127.0.0.1:$S17_GW_PORT/v1/chat/completions")"
touch "$TMP/s17/release"
wait "$S17_SLOW_PID"
grep -q '"object":"chat.completion"' "$TMP/s17/slow.body"
test "$S17_429_CODE" = "429"
grep -q "pool_queue_full" "$TMP/s17/pfull.body"
grep -qi '^retry-after: 1' "$TMP/s17/pfull.hdr"

cat > "$TMP/s17/put_unready.json" <<EOF
{"workers":{
  "unit-a":{"target":{"target_id":"$S17_T","unit_id":"unit-a","generation":1},"schema":"a3s.power.worker-observation.v1","worker_epoch":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","observation_generation":4,"observed_at":"$S17_OBS","expires_at":"$S17_EXP","phases":["aggregated"],"ready_phases":[],"prompt_cache_capable":false,"state_transfer_capable":false,"active_limit":8,"active":0,"waiting":0,"prompt_cache_supported":false,"prompt_cache_entries":0,"prompt_cache_capacity":0,"prompt_cache_pressure_basis_points":0,"transfer_health":"unsupported"},
  "unit-b":{"target":{"target_id":"$S17_T","unit_id":"unit-b","generation":1},"schema":"a3s.power.worker-observation.v1","worker_epoch":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","observation_generation":4,"observed_at":"$S17_OBS","expires_at":"$S17_EXP","phases":["aggregated"],"ready_phases":[],"prompt_cache_capable":false,"state_transfer_capable":false,"active_limit":8,"active":0,"waiting":0,"prompt_cache_supported":false,"prompt_cache_entries":0,"prompt_cache_capacity":0,"prompt_cache_pressure_basis_points":0,"transfer_health":"unsupported"}
}}
EOF
curl -sf -X PUT -H "Authorization: Bearer s17-token" -H "Content-Type: application/json" -d @"$TMP/s17/put_unready.json" "http://127.0.0.1:$S17_MGMT_PORT/api/gateway/inference/workers" | grep -q '"ok":true'

S17_503_OK=0
for _ in $(seq 1 30); do
    S17_503_CODE="$(curl -s -o "$TMP/s17/unavail.body" -w '%{http_code}' -H "Content-Type: application/json" -d '{"model":"m"}' "http://127.0.0.1:$S17_GW_PORT/v1/chat/completions")"
    if [ "$S17_503_CODE" = "503" ] && grep -q "authorization_unavailable" "$TMP/s17/unavail.body"; then
        S17_503_OK=1; break
    fi
    sleep 0.1
done
test "$S17_503_OK" = "1"

kill -TERM "$S17_GW_PID" 2>/dev/null || true
wait "$S17_GW_PID" 2>/dev/null || true
kill "$S17_MOCK_PID" 2>/dev/null || true
wait "$S17_MOCK_PID" 2>/dev/null || true

echo "[18/21] Verifying immediate connect-failure retry & active health probe failover..."
for i in $(seq 1 4); do
    R_OUT="$(curl -sf "http://127.0.0.1:$GW_HTTP_PORT/retry/check?i=$i")"
    echo "$R_OUT" | grep -q '"backend":"b2"'
done
curl -sf -X POST "http://127.0.0.1:$HA1_PORT/admin/fail" | grep -q '"failed":true'
sleep 0.9
for i in $(seq 1 8); do
    HA_OUT="$(curl -sf "http://127.0.0.1:$GW_HTTP_PORT/ha/check?i=$i")"
    echo "$HA_OUT" | grep -q '"backend":"b2"'
done

# Drain each response under pipefail. An early grep exit can SIGPIPE a writer.
echo "[19/21] Closed-loop Kense Key/JWT (HTTP/1.1 & HTTP/2) -> OpenAI MaaS (JSON & SSE) Token Metering -> UsageSpool -> Audit Witness..."
CAUTH=(-H "Authorization: Bearer adm-tok-e2e" -H "Content-Type: application/json" --cacert "$TMP/pki/ca.crt")
CAUDA=(-H "Authorization: Bearer aud-tok-e2e" --cacert "$TMP/pki/ca.crt")
CBASE="https://127.0.0.1:$CTRL_TLS_PORT"

curl -sf "${CAUTH[@]}" "$CBASE/v1/registry/openapi.json" | grep '"openapi": "3.1.0"' >/dev/null
K_RESP="$(curl -sf -X POST "${CAUTH[@]}" -d '{"id":"key-loop","tenant":"t1","project":"p1","env":"prod","org":"o1","allowed_ops":"*"}' "$CBASE/v1/keys")"
K_TOK="$(echo "$K_RESP" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')"

curl -sf -X POST "${CAUTH[@]}" -d '{}' "$CBASE/v1/replicas/sync" | grep '"synced_replicas":1' >/dev/null
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GW_HTTP_PORT/edge/v1/hello")" = "401"
test "$(curl -s --http2 --cacert "$TMP/pki/ca.crt" -o /dev/null -w '%{http_code}' "https://localhost:$GW_TLS_PORT/edge/v1/hello")" = "401"

RESP_JWT="$(curl -sf --http2 --cacert "$TMP/pki/ca.crt" -H "Authorization: Bearer $K_TOK" "https://localhost:$GW_TLS_PORT/edge/v1/hello")"
JWT_STR="$(echo "$RESP_JWT" | python3 -c 'import sys,json; print(json.load(sys.stdin)["jwt"])')"
test -n "$JWT_STR"
python3 - <<PY
import subprocess, base64, tempfile
jwt = "$JWT_STR".split(".")
assert len(jwt) == 3
signing_input = (jwt[0] + "." + jwt[1]).encode()
sig = base64.urlsafe_b64decode(jwt[2] + "=" * ((4 - len(jwt[2]) % 4) % 4))
with tempfile.NamedTemporaryFile(dir="$TMP", delete=False) as mf, tempfile.NamedTemporaryFile(dir="$TMP", delete=False) as sf:
    mf.write(signing_input); sf.write(sig)
    mname, sname = mf.name, sf.name
res = subprocess.run(["$OSSL", "pkeyutl", "-verify", "-pubin", "-inkey", "$TMP/pki/svc_sign.pub.pem", "-rawin", "-in", mname, "-sigfile", sname])
assert res.returncode == 0
PY

# OpenAI MaaS inference inspection + LLM token metering (400 on missing model, 200 JSON + SSE stream -> UsageSpool -> /v1/usage)
test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $K_TOK" -H "Content-Type: application/json" -d '{}' "http://127.0.0.1:$GW_HTTP_PORT/v1/chat/completions")" = "400"
MAAS_RESP="$(curl -sf -X POST -H "Authorization: Bearer $K_TOK" -H "Content-Type: application/json" -d '{"model":"qwen-e2e","messages":[{"role":"user","content":"hi"}]}' "http://127.0.0.1:$GW_HTTP_PORT/v1/chat/completions")"
grep -q '"prompt_tokens":12' <<<"$MAAS_RESP"
MAAS_SSE="$(curl -sf --no-buffer -X POST -H "Authorization: Bearer $K_TOK" -H "Content-Type: application/json" -d '{"model":"qwen-e2e","stream":true,"messages":[{"role":"user","content":"hi"}]}' "http://127.0.0.1:$GW_HTTP_PORT/v1/chat/completions")"
grep -q '"prompt_tokens":18' <<<"$MAAS_SSE"

# Wait for Gateway background UsageSpool auto-ingest & persistent usage.offset
sleep 1.2
test -s "$TMP/usage/usage.offset"
USG_SUM="$(curl -sf -H "Authorization: Bearer usg-tok-e2e" --cacert "$TMP/pki/ca.crt" "$CBASE/v1/usage")"
python3 - <<PY
import json
d = json.loads("""$USG_SUM""")
assert d["event_rows"] > 0 and d["total_requests"] > 0 and d["total_prompt_tokens"] >= 30 and d["total_completion_tokens"] >= 61, d
PY
python3 - <<PY
import ssl, socket, json
mctx = ssl.create_default_context(cafile="$TMP/pki/ca.crt")
mctx.load_cert_chain("$TMP/pki/cli.crt", "$TMP/pki/cli.key")
with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT)), server_hostname="localhost") as ss:
    ss.sendall(b"GET /api/gateway/metrics/prometheus HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nConnection: close\r\n\r\n")
    presp = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        presp += c
    ptxt = presp.decode("utf-8", "replace")
    assert "kgateway_llm_prompt_tokens_total" in ptxt, ptxt
    assert "kgateway_llm_completion_tokens_total" in ptxt, ptxt
    assert "kgateway_circuit_breaker_trips_total 1" in ptxt, ptxt
    assert "kgateway_upstream_pool_hits_total" in ptxt, ptxt
with mctx.wrap_socket(socket.create_connection(("127.0.0.1", $MGMT_TLS_PORT)), server_hostname="localhost") as ss:
    ss.sendall(b"POST /api/gateway/usage/flush HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    resp = b""
    while True:
        c = ss.recv(4096)
        if not c: break
        resp += c
    body = resp.split(b"\r\n\r\n", 1)[1]
    d = json.loads(body)
    assert d["flushed_records"] == 0, d
PY

# Revoke key on Control Plane WITHOUT manual /v1/replicas/sync -> periodic sync worker (600ms) converges Gateway!
curl -sf "${CAUTH[@]}" "$CBASE/v1/keys/key-loop" | grep '"id":"key-loop"' >/dev/null
key_json=$(curl -sf "${CAUTH[@]}" "$CBASE/v1/keys/key-loop")
[[ "$key_json" != *secret_hash* ]]
curl -sf -X POST "${CAUTH[@]}" "$CBASE/v1/keys/key-loop/revoke" | grep '"revoked":true' >/dev/null
for _ in $(seq 1 30); do
    if [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $K_TOK" "http://127.0.0.1:$GW_HTTP_PORT/edge/v1/hello")" = "401" ]; then break; fi
    sleep 0.1
done
test "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $K_TOK" "http://127.0.0.1:$GW_HTTP_PORT/edge/v1/hello")" = "401"

D1="sha256:0000000000000000000000000000000000000000000000000000000000000001"
curl -sf -X POST "${CAUTH[@]}" -d '{"provider_id":"vp-loop","tenant":"t1","provider_url":"https://vault.local:8200","secret_ref":"urn:plat:vault:secret:k1","kms_key_id":"transit/k1"}' "$CBASE/v1/vault/providers" >/dev/null
curl -sf -X POST "${CAUTH[@]}" -d '{"provider_id":"vp-loop","consumer":"maas-worker"}' "$CBASE/v1/api/__local/vault/redeem" | grep '"secret_ref":"urn:plat:vault:secret:k1"' >/dev/null
curl -sf -X POST "${CAUTH[@]}" -d "{\"model_alias\":\"qwen-e2e\",\"deployment_id\":1,\"digest\":\"$D1\"}" "$CBASE/v1/maas/releases" | grep '"revision":1' >/dev/null
curl -sf "${CAUTH[@]}" "$CBASE/v1/maas/releases/readiness" | grep '"ready":true' >/dev/null
curl -sf "${CAUTH[@]}" "$CBASE/v1/maas/releases/qwen-e2e" | grep '"model_alias":"qwen-e2e"' >/dev/null
DEL_T="$(curl -sf -X POST "${CAUTH[@]}" -d '{"subject":"a1","delegate":"a2","tenant":"t1","operation":"maas.chat.create","resource":"urn:plat:maas:model:qwen-e2e","ttl_sec":120,"depth":1}' "$CBASE/v1/delegations" | python3 -c 'import sys,json; print(json.load(sys.stdin)["ticket"])')"
curl -sf -X POST "${CAUTH[@]}" -d "{\"ticket\":\"$DEL_T\",\"delegate\":\"a3\",\"ttl_sec\":60}" "$CBASE/v1/delegations/exchange" | grep 'kdel\.' >/dev/null

VERIFY_JSON="$(curl -sf "${CAUDA[@]}" "$CBASE/v1/audit/verify")"
python3 - <<PY
import json
d = json.loads("""$VERIFY_JSON""")
assert d["valid"] is True and d["event_count"] >= 3 and d["witness_anchored"] > 0, d
PY
curl -sf "${CAUDA[@]}" "$CBASE/v1/audit/t1?after=0&limit=5" | grep '"events"' >/dev/null

echo "[20/21] Control Plane restart continuity check (persistent Ed25519 + releases + audit/witness)..."
kill -TERM "$CTRL_PID"
wait "$CTRL_PID"
test -s "$TMP/control.sqlite.ed25519.pem"

WITNESS_TOKEN="wit-tok-e2e" CONTROL_ADMIN_TOKEN="adm-tok-e2e" CONTROL_AUDITOR_TOKEN="aud-tok-e2e" CONTROL_USAGE_TOKEN="usg-tok-e2e" \
    "$BIN" control --config "$TMP/ctrl.json" &
CTRL_PID=$!
PIDS+=("$CTRL_PID")
for _ in $(seq 1 40); do
    if curl -sf --cacert "$TMP/pki/ca.crt" "https://127.0.0.1:$CTRL_TLS_PORT/healthz" >/dev/null 2>&1; then break; fi
    sleep 0.1
done
curl -sf "${CAUTH[@]}" "$CBASE/v1/maas/releases" | grep -q '"qwen-e2e"'
VERIFY_RESTART="$(curl -sf "${CAUDA[@]}" "$CBASE/v1/audit/verify")"
python3 - <<PY
import json
d = json.loads("""$VERIFY_RESTART""")
assert d["valid"] is True and d["witness_anchored"] > 0, d
PY

kill -TERM "$CTRL_PID"; wait "$CTRL_PID"
kill -TERM "$GW_PID"; wait "$GW_PID"
kill -TERM "$WIT_PID"; wait "$WIT_PID"

echo "[21/21] Fenced X25519 age_v1 + Ed25519 Recovery Handoff & Restore..."
"$OSSL" genpkey -algorithm X25519 -outform DER -out "$TMP/x25519_priv.der" 2>/dev/null
"$OSSL" pkey -inform DER -in "$TMP/x25519_priv.der" -pubout -outform DER -out "$TMP/x25519_pub.der" 2>/dev/null
AGE_ID="$(python3 - <<PY
CHARSET="qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def pm(v):
    G=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3]; c=1
    for x in v:
        b=c>>25; c=((c&0x1ffffff)<<5)^x
        for i in range(5): c^=G[i] if ((b>>i)&1) else 0
    return c
def enc(hrp,d):
    a=b=0; w=[]
    for x in d:
        a=(a<<8)|x; b+=8
        while b>=5: b-=5; w.append((a>>b)&31)
    if b: w.append((a<<(5-b))&31)
    p=pm([ord(c)>>5 for c in hrp]+[0]+[ord(c)&31 for c in hrp]+w+[0]*6)^1
    return hrp+'1'+''.join(CHARSET[x] for x in w+[(p>>5*(5-i))&31 for i in range(6)])
print(enc("age-secret-key-", open("$TMP/x25519_priv.der","rb").read()[-32:]).upper())
PY
)"
AGE_REC="$(python3 - <<PY
CHARSET="qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def pm(v):
    G=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3]; c=1
    for x in v:
        b=c>>25; c=((c&0x1ffffff)<<5)^x
        for i in range(5): c^=G[i] if ((b>>i)&1) else 0
    return c
def enc(hrp,d):
    a=b=0; w=[]
    for x in d:
        a=(a<<8)|x; b+=8
        while b>=5: b-=5; w.append((a>>b)&31)
    if b: w.append((a<<(5-b))&31)
    p=pm([ord(c)>>5 for c in hrp]+[0]+[ord(c)&31 for c in hrp]+w+[0]*6)^1
    return hrp+'1'+''.join(CHARSET[x] for x in w+[(p>>5*(5-i))&31 for i in range(6)])
print(enc("age", open("$TMP/x25519_pub.der","rb").read()[-32:]))
PY
)"
"$BIN" recovery handoff --db "$TMP/control.sqlite" --out "$TMP/bundle" --recipient "$AGE_REC" --signing-key "$TMP/pki/svc_sign.pem" | grep -q "OK: sealed"
"$BIN" recovery restore --bundle "$TMP/bundle" --db "$TMP/restored.sqlite" --identity "$AGE_ID" --verify-key "$TMP/pki/svc_sign.pub.pem" | grep -q "OK: restored"
sqlite3 "$TMP/restored.sqlite" "SELECT model_alias FROM maas_releases;" | grep -qx "qwen-e2e"

echo "PASS: e2e_parity"

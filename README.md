# kfik

**English** | [简体中文](README.zh-CN.md)

`kfik` is the high-performance public traffic entry point and integrated control plane for Kense OS, implemented in **K (`klang v0.6.0`)** with Domain-Driven Design (DDD) boundaries and compiled into a single native Linux binary. It supports HTTP/1.1, HTTP/2 (`h2`/`h2c`), gRPC (streaming & trailers), WebSocket, SSE, L4 TCP (including `HostSNI` TLS passthrough), and L4 UDP, alongside an integrated control plane (`control`, `registry`, `witness`, `recovery`, `update`).

> **Release status (`v1.2.0`)**: `production-candidate` ([Enterprise GA Checklist](docs/ops/enterprise-ga-checklist.md) · [Capability Matrix](docs/ops/enterprise-capability-matrix.md)). All K-side engineering, formal proof, dual-architecture, and 12/12 performance gates are green; three external operational gates remain explicitly open (`published-long-soak`, `independent-security-review`, `production-adoption`).

## Install on Linux

Supported platforms are **Linux AMD64 (`x86_64`)** and **Linux ARM64 (`aarch64`)**. Releases publish glibc and fully static musl archives with `SHA256SUMS` plus a multi-architecture OCI image on GHCR. The same `kfik` executable runs both the edge data plane and all control-plane subcommands.

- [Linux installer](https://kense-labs.github.io/kfik/install.sh) · [GitHub Releases](https://github.com/kense-labs/kfik/releases)

```sh
# Install the latest verified Linux release (defaults to static musl)
curl -fsSL https://kense-labs.github.io/kfik/install.sh | sh

# Or run the multi-architecture Alpine OCI image
docker run --rm ghcr.io/kense-labs/kfik:1.2.0 --version
```

The installer verifies SHA-256 checksums, validates archive layout and `--version` output, and supports historical release archives. An installed `kfik` binary can also self-update atomically via `kfik update`.

## Build and Run

Linux builds and CI pin [K (`klang`) v0.6.0](https://github.com/kense-labs/klang/releases/tag/v0.6.0) at commit `64a24db2dd6fc64986f5205272c460d676706bee` with OpenSSL 3.2+ (for `EVP_KDF` Argon2id; e.g., Debian Trixie or Alpine 3.24), SQLite 3, zlib, and libyaml.

```sh
# 1. Build the pinned K v0.6.0 compiler locally (or set K=/path/to/k)
git clone --depth 1 --branch v0.6.0 https://github.com/kense-labs/klang.git .tools/klang-0.6.0
test "$(git -C .tools/klang-0.6.0 rev-parse HEAD)" = 64a24db2dd6fc64986f5205272c460d676706bee
cmake -S .tools/klang-0.6.0 -B .tools/klang-0.6.0/build -DCMAKE_BUILD_TYPE=Release
cmake --build .tools/klang-0.6.0/build --parallel "$(nproc)"

# 2. Build and run kfik
make build-release             # Portable -O3 binary at build/kfik
# make build-native            # Optional host-CPU tuned binary at build/kfik-native (-O3 --lto --cpu=native)
./build/kfik --version
./build/kfik validate --config deploy/gateway.acl
./build/kfik --config deploy/gateway.acl
```

Or build reproducible containers directly with Docker:

```sh
docker build -f Dockerfile.musl -t kfik:musl .       # Static musl binary on Alpine 3.24 -> scratch
docker build -f Dockerfile.debian -t kfik:debian .   # Debian Trixie glibc image (OpenSSL 3.5+)
```

A minimal local ACL requires an entrypoint, a router, and a service:

```acl
entrypoints "web" { address = "127.0.0.1:8080" }
routers "local" {
  rule = "PathPrefix(`/`)"
  service = "local"
  entrypoints = ["web"]
}
services "local" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:9000" }]
  }
}
```

## Architecture

```mermaid
flowchart LR
    Client[Client] --> Gateway[kfik gateway]
    Gateway -->|Local ACL / Discovery / K8s routes| Upstream[Upstream service]
    Gateway -->|Signed credential over mTLS| KStack[kstack model runtime]
    Control[kfik control] -->|Policy snapshots & allowances| Gateway
    Gateway -->|Durable usage events| Control
    KStack -->|Model token usage| Control
    Control <-->|Audit receipts & age_v1 recovery| Witness[kfik witness]
```

### DDD Module Boundaries

- `domain/` — Pure-K domain kernel (zero SQLite, TLS, HTTP, or filesystem side effects): canonical JSON serialization, encoding (hex/Base64/Bech32), URN/digest/UUID validators, and typed audit events.
- `gateway/` — Sharded per-worker edge reactor with thread-local-first upstream keep-alive pools, disjoint-core primary tunnel pinning, dynamic 4-core bulk TCP migration with 64 KiB pipelined `splice`, RFC 9113 HTTP/2 + HPACK, gRPC streaming/trailers, WebSocket, L4 TCP (`HostSNI` passthrough) & UDP NAT relay, OpenSSL TLS/mTLS + SNI + ACME HTTP-01 + zero-downtime `SIGHUP`/file-watcher hot reload, Knative/Box/Kubernetes autoscaling, Redis RESP2 atomic rate limiting, OpenAI MaaS token metering, disaggregated 3-phase Prefill-Decode inference scheduling, static LRU hosting, MCP signed sessions, and A2A Ed25519 task authority.
- `control_plane/` — Multi-worker SQLite WAL control plane (`vault`, `releases`, `batch`, `identity`, `budgets`, `delegation`, hash-chained Ed25519 `audit`, live `replicas` sync), OpenAPI/ACL/Rust/Go `registry` compiler, independent `witness`, and `flock`-fenced X25519 `age_v1` `recovery`.
- `native/` — Minimal C11 bindings for Linux `epoll`/`splice`/signals, OpenSSL, SQLite, and libyaml.
- `verification/` — Z3 SMT-LIB arithmetic invariant proofs (33 proofs + 33 mutation checks).

## Performance Benchmarks (Linux ARM64)

Same-host paired Linux ARM64 comparison ([`reports/linux-20261214/tunnels/matrix105/`](reports/linux-20261214/tunnels/matrix105/paired.txt), proxy pinned to CPU 0–3, upstream CPU 4–5, load generator CPU 6–7, 3 rotated rounds × 12 profiles = 108/108 trials at 100% success; K binary SHA-256 `0e259e34d0f157bd75b8111b2fa3f49f51a3063428967a6221e4e1ceb750d4b1`):

`python3 -B scripts/compare-results.py reports/linux-20261214/tunnels/matrix105 --paired --require-lead` exits **`0`** — K-language `kfik` leads **both** the previous Rust `kfik` baseline (**1.29×–2.47×** throughput, **32/36** same-round dual wins) and Traefik 3.8.1 (**1.11×–6.05×** throughput, **32/36** same-round dual wins) across **all 12/12 profiles** on median throughput and median P99 latency:

| Profile | K `kfik` (ops/s) | Rust `kfik` (ops/s) | Traefik 3.8.1 (ops/s) | K P99 (ms) | Rust P99 (ms) | Traefik P99 (ms) | K / Rust | K / Traefik |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `tcp64` | **370,566** | 186,793 | 252,028 | **0.265** | 0.813 | 0.815 | 1.98× | 1.47× |
| `tcp256` | **530,906** | 361,264 | 359,336 | **0.734** | 2.022 | 3.233 | 1.47× | 1.48× |
| `tcp-large` | **12,630** | 8,603 | 11,336 | **1.188** | 2.283 | 1.811 | 1.47× | 1.11× |
| `websocket64` | **178,692** | 129,233 | 158,320 | **0.824** | 0.987 | 0.878 | 1.38× | 1.13× |
| `udp64` | **321,008** | 239,365 | 244,986 | **0.333** | 0.630 | 0.639 | 1.34× | 1.31× |
| `http1-small` | **274,294** | 111,015 | 68,509 | **0.400** | 1.636 | 4.334 | 2.47× | 4.00× |
| `https-http1` | **210,364** | 131,469 | 67,471 | **0.606** | 1.370 | 4.293 | 1.60× | 3.12× |
| `https-http2` | **211,801** | 128,650 | 35,006 | **0.584** | 1.008 | 6.682 | 1.65× | 6.05× |
| `sse-finite` | **262,382** | 124,232 | 62,075 | **0.455** | 1.419 | 4.676 | 2.11× | 4.23× |
| `grpc-unary` | **117,458** | 91,099 | 27,535 | **1.073** | 1.380 | 7.355 | 1.29× | 4.27× |
| `openai-json` | **242,556** | 148,130 | 72,219 | **0.470** | 1.010 | 3.967 | 1.64× | 3.36× |
| `openai-stream` | **214,498** | 130,786 | 66,347 | **0.795** | 1.138 | 4.417 | 1.64× | 3.23× |

### Extended Lab Metrics & Soak (Linux ARM64)

Recorded in [`extended-metrics-soak.json`](reports/linux-20261214/tunnels/matrix105/extended-metrics-soak.json) and [`extended-metrics-zero-err.json`](reports/linux-20261214/tunnels/matrix105/extended-metrics-zero-err.json):

- **Cold start (10 runs)**: **2.88 ms** P50 (min 2.52 ms, max 11.77 ms).
- **Zero-downtime `SIGHUP` reload (5 reloads under 16 concurrent clients)**: **0.89 ms** P50 (max 1.06 ms), **109,647 / 109,647** requests OK (**0** errors).
- **Connection capacity**: HTTP/1.1 `64 / 256 / 512 / 1,024` connections at **0.0%** error rate (`VmRSS` 14.1–21.2 MiB); TCP `256 / 512 / 1,024` connections at **100.0%** success (`VmRSS` 24.3–30.6 MiB).
- **60-second lab soak (`envelope_status = "lab-soak"`)**: **3,280,189** requests, **0 KiB** RSS drift (`31,368 == 31,368 KiB`, `VmHWM 32,140 KiB`), **0** FD leak (`post_idle_fds = 41`).

## Kense MaaS & Control Plane

`kfik` validates Kense Keys (Argon2id + revocation freshness fail-closed) against managed policy, mints short-lived Ed25519 service credentials, and coordinates with `kstack` over mTLS. The integrated control plane (`kfik control`, `kfik registry`, `kfik witness`, `kfik recovery`) manages keys, snapshots, allowances, durable usage ingestion, hash-chained audit logs, and encrypted recovery handoffs.

- [Paired deployment](deploy/kstack/README.md) · [Implementation plan](IMPLEMENTATION_PLAN.md) · [Service-token contract](contracts/service-token-v1.schema.json) · [Enterprise Capability Matrix](docs/ops/enterprise-capability-matrix.md)

## Testing & Verification

```sh
make formal                                         # 31 Z3 proofs + 31 mutation checks
python3 -B scripts/prove-wire.py                    # 2 wire Z3 proofs + 2 mutation checks
make test                                           # 16 K unit suites + Python & Enterprise GA gates
make e2e                                            # 22 live E2E suites (including 21-stage parity suite)
bash scripts/test-install.sh                        # Linux installer verification
python3 -B scripts/check-enterprise-ga-status.py    # Release & maturity gate verifier
```

See [LICENSE](LICENSE) for the MIT license and [SECURITY.md](SECURITY.md) for vulnerability reporting.

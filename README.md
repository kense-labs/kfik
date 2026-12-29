<div align="center">

# kfik

**High-performance K-language (`klang`) edge gateway, AI/MaaS proxy, and integrated control plane for Kense OS.**

[![CI](https://github.com/kense-labs/kfik/actions/workflows/ci.yml/badge.svg)](https://github.com/kense-labs/kfik/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kense-labs/kfik)](https://github.com/kense-labs/kfik/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20AMD64%20%7C%20ARM64-lightgrey.svg)](https://github.com/kense-labs/kfik/releases)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kfik` is a single-binary, pure-K (`klang v0.9.1+708db40`) edge data plane and control plane engineered with Domain-Driven Design (DDD) boundaries and triple-engine formal verification (`k verify --cross-check` + live CBMC 6.6.0 + Z3/mutation proofs). It terminates and proxies HTTP/1.1, HTTP/2 (`h2`/`h2c`), HTTP/3 (RFC 9114 over QUIC RFC 9000 + QPACK RFC 9204), gRPC (streaming & trailers), WebSocket, SSE, L4 TCP (with `HostSNI` TLS passthrough), and L4 UDP, while bundling the integrated control plane (`control`, `registry`, `witness`, `recovery`, `update`) in the same native Linux executable.

## Table of Contents

- [Key Features](#key-features)
- [Quick Start](#quick-start)
- [CLI Subcommands](#cli-subcommands)
- [Architecture](#architecture)
- [Performance Benchmarks](#performance-benchmarks)
- [Kense MaaS & Control Plane](#kense-maas--control-plane)
- [Build from Source & Containers](#build-from-source--containers)
- [Testing & Formal Verification](#testing--formal-verification)
- [Maturity & Open Gates](#maturity--open-gates)
- [Security](#security)
- [License](#license)

## Key Features

- **Full-Protocol High-Throughput Data Plane**: Sharded per-worker edge reactor with nonblocking accept batching, thread-local-first + 16-shard lock-striped upstream keep-alive pools, disjoint-core primary tunnel pinning, L1-hot fast-path tunnel forwarding, 128 KiB pipelined `splice` with dynamic 4-core bulk TCP flow migration, RFC 9113 HTTP/2 + HPACK, pure-K RFC 9114 HTTP/3 + RFC 9204 QPACK over OpenSSL 3.5+ QUIC (`SO_REUSEPORT` multi-worker, dual-stack `Alt-Svc`, SNI, `GOAWAY`), gRPC streaming & trailers, WebSocket, SSE, L4 TCP (`HostSNI` TLS passthrough), and Linux `recvmmsg`/`sendmmsg` binary-keyed L4 UDP NAT relay.
- **Zero-Downtime Operations & Resilience**: OpenSSL 3.5+ TLS/mTLS termination, multi-tenant SNI, ACME HTTP-01 certificates, zero-downtime `SIGHUP` & file-watcher hot reload (routes, balancers, and TLS `SSL_CTX`), passive ejection & active health probing, circuit breakers, retries, service failover, traffic mirroring, sticky sessions, and Redis RESP2 atomic rate limiting.
- **AI / Kense MaaS Gateway**: OpenAI-compatible request inspection (`/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/models`), JSON & SSE token metering, pre-flight TPM reservation, KV-cache `prompt_cache_key` affinity, worker-pool scheduling, disaggregated 3-phase Prefill-Decode inference orchestration, MCP signed sessions, and A2A Ed25519 task authority.
- **Integrated Control Plane**: Multi-worker SQLite control plane, Argon2id Kense Key admission with fail-closed revocation freshness, 3-tier budgets, Ed25519 hash-chained audit logs anchored to an independent `witness`, OpenAPI/ACL/Rust/Go `registry` compiler, and `flock`-fenced X25519 `age_v1` `recovery`.
- **Linux Native Delivery**: Checksum-verified glibc and fully static musl binaries for Linux AMD64 and ARM64, atomic `kfik update` self-updater, Helm chart, and multi-architecture Alpine OCI images on GHCR.

## Quick Start

### 1. Install on Linux (AMD64 / ARM64)

```sh
# Install the latest verified Linux release (defaults to static musl)
curl -fsSL https://kense-labs.github.io/kfik/install.sh | sh

# Verify installation
kfik --version
```

Or run via the multi-architecture OCI image:

```sh
docker run --rm ghcr.io/kense-labs/kfik:1.5.2 --version
```

Release archives (`linux-x86_64`, `linux-arm64`, `linux-x86_64-musl`, `linux-arm64-musl`) and `SHA256SUMS` are published on [GitHub Releases](https://github.com/kense-labs/kfik/releases).

### 2. Minimal Gateway Configuration

Save the following as `gateway.acl` to proxy loopback traffic on port `8080` to an upstream on port `9000`:

```acl
entrypoints "web" {
  address = "127.0.0.1:8080"
}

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

### 3. Validate and Run

```sh
kfik validate --config gateway.acl
kfik --config gateway.acl
```

Send `SIGHUP` to reload configuration and TLS certificates without dropping active connections.

## CLI Subcommands

| Command | Description |
| --- | --- |
| `kfik [--config <path>]` | Start the edge data plane and optional Node API |
| `kfik validate --config <path>` | Validate an `.acl` or `.json` gateway configuration |
| `kfik config --config <path> [view]` | Inspect configuration (`summary`, `entrypoints`, `routes`, `services`, `middlewares`, `providers`, `json`) |
| `kfik control --config <path>` | Run the integrated SQLite control-plane server |
| `kfik registry --config <path> --out <dir>` | Generate OpenAPI 3.1, ACL routers, Rust/Go SDKs, and manifest |
| `kfik witness --config <path>` | Run the independent Ed25519 audit witness |
| `kfik recovery handoff \| restore ...` | Create or restore `flock`-fenced X25519 `age_v1` recovery archives |
| `kfik update` | Atomically download, verify (`SHA256SUMS`), and install the latest Linux release |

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

| Module | Responsibility |
| --- | --- |
| `domain/` | Pure-K domain kernel (zero SQLite, TLS, HTTP, or filesystem side effects): canonical JSON, hex/Base64/Bech32 codecs, URN/digest/UUID validators, typed audit events |
| `gateway/` | Concurrent pure-K edge data plane: sharded reactor, HTTP/1.1, HTTP/2 + HPACK, gRPC, WebSocket, SSE, L4 TCP/UDP, TLS/SNI/ACME, middlewares, Knative/Box/K8s scaling, inference scheduling, static LRU hosting |
| `control_plane/` | Decoupled domain aggregates & SQLite repositories (`vault`, `releases`, `batch`, `identity`, `budgets`, `delegation`, `audit`, `replicas`, `registry`, `witness`, `age_v1`, `recovery`) |
| `native/` | Minimal C11 bindings for Linux `epoll`/`splice`/signals, OpenSSL 3.5+, SQLite 3, zlib, and libyaml |
| `verification/` | Z3 SMT-LIB formal arithmetic invariant proofs and mutation detectors |

## Performance Benchmarks

Same-host paired Linux ARM64 comparison ([`reports/linux-20261214/tunnels/matrix105/`](reports/linux-20261214/tunnels/matrix105/paired.txt)): proxy pinned to CPU 0–3, upstream CPU 4–5, load generator CPU 6–7; 12 profiles × 3 rotated rounds = 108/108 trials at 100% success (K binary SHA-256 `0e259e34d0f157bd75b8111b2fa3f49f51a3063428967a6221e4e1ceb750d4b1`).

Running `python3 -B scripts/compare-results.py reports/linux-20261214/tunnels/matrix105 --paired --require-lead` exits **`0`** — K-language `kfik` leads **both** the previous Rust `kfik` baseline (**1.29×–2.47×** throughput, **32/36** same-round dual wins) and Traefik 3.8.1 (**1.11×–6.05×** throughput, **32/36** same-round dual wins) on **12/12 profiles** for median throughput and median P99 latency:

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

Evidence: [`extended-metrics-soak.json`](reports/linux-20261214/tunnels/matrix105/extended-metrics-soak.json) · [`extended-metrics-zero-err.json`](reports/linux-20261214/tunnels/matrix105/extended-metrics-zero-err.json)

| Metric | Measured Result |
| --- | --- |
| Cold start (10 runs) | **2.88 ms** P50 (min 2.52 ms, max 11.77 ms) |
| Historical time to first HTTP 200 after `SIGHUP` (5 signals, 16 clients, unchanged routing) | **0.89 ms** P50 (max 1.06 ms), **109,647 / 109,647** OK (**0** errors) |
| HTTP/1.1 connection capacity (`64 / 256 / 512 / 1,024`) | **0.0%** error rate across all levels (`VmRSS` 14.1–21.2 MiB) |
| TCP connection capacity (`256 / 512 / 1,024`) | **100.0%** success across all levels (`VmRSS` 24.3–30.6 MiB) |
| 60 s lab soak (`envelope_status = "lab-soak"`) | **3,280,189** requests, **0 KiB** RSS drift (`31,368 KiB`), **0** FD leak (`post_idle_fds = 41`) |
| 600 s lab soak (post-optimization Linux ARM64, `c=64`, `envelope_status = "lab-soak"`) | **85,973,370** requests (**143,289 rps**, P99 **3.07 ms**, **0** errors), **-7,172 KiB** RSS drift, **0** FD leak (`c=1,024` scaling +30–52% throughput, -42% P99; 12/12 median throughput lead vs Traefik 3.7.19) |
| 1,200 s (20 min) lab soak (`klang v0.8.5+7befd14` `-O3 --lto`, `c=64`, `envelope_status = "lab-soak"`) | **231,874,303** requests (**193,228 rps**, P99 **2.03 ms**, **0** errors), **-1,832 KiB** RSS drift (`post_idle_rss = 9.5 MiB`), **0** FD leak (`c=1,024` **153,886 rps** / **18.59 ms** P99, +52.6% / -45.1%; **12/12 median throughput & 12/12 median P99 lead** vs Traefik 3.7.19, 32/36 dual wins) |
| 1,800 s (30 min) lab soak (`klang v0.8.5+7befd14` V21–V24, 106 formal proofs, `c=64`, `envelope_status = "lab-soak"`) | **323,428,493** requests (**179,682 rps**, P99 **1.92 ms**, **0** errors), **0.0 KiB** RSS drift (`post_idle_rss = 11.6 MiB`, 365 samples), **0** FD leak (`post_idle_fds = 607`), cold start P50 **6.14 ms**; **34/36** dual wins vs Traefik 3.7.19 (11/12 3/3 sweeps, 12/12 throughput lead 1.10×–2.38×, 0 errors) |
| 2,700 s (45 min) lab soak (`klang v0.9.0+8365a60` V24, 156 formal proofs, `c=64`, `envelope_status = "lab-soak"`) | **254,393,121** requests (**94,220 rps**, P99 **4.82 ms**, **0** errors), **-652.0 KiB** RSS drift (`post_idle_rss = 11.7 MiB`, 547 samples), **0** FD leak (`post_idle_fds = 97`), cold start P50 **6.15 ms**, `c=256/512/1024` **168.6k / 158.8k / 120.5k rps** (0 errors); **`all_lead=True`** (**12/12 median throughput 1.54×–2.62× & 12/12 median P99 lead**, 33/36 dual wins vs Traefik 3.7.19, 0 errors) |
| `v1.4.0` (`klang v0.9.1+708db40`, 204 formal proofs + 218 live CBMC 6.6.0 assertions, 34 live E2E suites) | **60 s soak**: **14,041,593** reqs (**234,025 rps**, P99 **1.81 ms**, **0** errors, **0.0 KiB** RSS drift); `c=64/256/512/1024` **191.2k / 238.9k / 222.0k / 189.7k rps** (0 errors, 14–19.4 MiB RSS); **12-protocol showdown vs Traefik 3.7.19**: **12/12 throughput wins** (1.09×–2.80×: `http1-small` **209.4k** 2.35×, `https-http2` **170.4k** 2.80×, `openai-stream` **181.6k** 2.46×, `websocket64` **678.0k** 1.25×, `tcp256` **670.7k** 1.12×, `udp64` **613.7k** 1.28×), **11/12 3/3 dual-win sweeps** (33/36 rounds, P99 **-21.6% to -43.0%**), **16.6–33.4 MiB RSS** (4×–8× lower than Traefik), 0 errors |
| `v1.5.0` (**HTTP/3 over QUIC**, 232 formal proofs + 244 live CBMC 6.6.0 assertions, 35 live E2E suites) | **HTTP/3 (QUIC) 3-round showdown vs Traefik 3.7.19** (`16T×4S=64` streams): **57,821 rps** median (peak **70,078 rps** on `8T×8S`) vs Traefik **33,713 rps** (**1.72×–1.92×** faster, **3/3 dual-win sweep**), P50 **0.836 ms** (**-44.9%**), P99 **4.51 ms** (**-34.9%**), **26.0 MiB** RSS vs **135.8 MiB** (**5.2×** lower), **0 errors** across 869,769 requests (**13/13** protocols lead Traefik) |

## Kense MaaS & Control Plane

`kfik` validates Kense Keys against managed policy, mints short-lived Ed25519 service credentials, and forwards authenticated requests to `kstack` over mTLS. The integrated control plane handles key lifecycle, snapshot publication, quota allowances, durable usage ingestion, hash-chained audit logs, and encrypted recovery handoffs.

- [Paired deployment guide](deploy/kstack/README.md)
- [Implementation plan](IMPLEMENTATION_PLAN.md)
- [Service-token contract](contracts/service-token-v1.schema.json)
- [Enterprise capability matrix](docs/ops/enterprise-capability-matrix.md)

## Build from Source & Containers

Linux builds and CI pin [K (`klang`) v0.9.1](https://github.com/kense-labs/klang) at commit `708db40924734aa23f8a1e3bc5883991fbb9a800` (S-036 symbolic modulo prover + Linux OpenSSL `SIGPIPE` fix) and require OpenSSL 3.2+ (`EVP_KDF` Argon2id; e.g., Debian Trixie or Alpine 3.24), SQLite 3, zlib, libyaml and Brotli development headers (`libbrotli-dev` on Debian). HTTP/3 requires OpenSSL 3.5+. The control plane requests WAL on SQLite 3.51.3 and later and DELETE on older releases.

```sh
# 1. Build the pinned K compiler (or pass K=/path/to/k)
git init .tools/klang-latest
git -C .tools/klang-latest fetch --depth 1 https://github.com/kense-labs/klang.git 708db40924734aa23f8a1e3bc5883991fbb9a800
git -C .tools/klang-latest checkout --detach FETCH_HEAD
cmake -S .tools/klang-latest -B .tools/klang-latest/build -DCMAKE_BUILD_TYPE=Release -DK_VERSION=v0.9.1
cmake --build .tools/klang-latest/build --parallel "$(nproc)"
export K="$PWD/.tools/klang-latest/build/k"

# 2. Build kfik
make build-release   # Portable -O3 --lto binary at build/kfik
make build-native    # Optional host-CPU tuned binary at build/kfik-native (-O3 --lto --cpu=native)
```

Reproducible container builds:

```sh
docker build -f Dockerfile.musl -t kfik:musl .       # Static musl binary on Alpine 3.24 -> scratch
docker build -f Dockerfile.debian -t kfik:debian .   # Debian Trixie glibc image (OpenSSL 3.5+)
```

## Testing & Formal Verification

```sh
make verify-native                                  # 118 native K `k verify --cross-check` contracts / 236 obligations (builtin+Z3 + freeze + offline proof-cert + claims)
make cbmc-verify                                    # Live CBMC 6.6.0 C11 bounded model checking (0 of 244 assertions failed, --unwind 17 --unwinding-assertions)
make bce-test                                       # Verify hot-path // bce:elide bounds-check elision annotations (-O3 --lto)
make regression                                     # Local control and transport checks with Python jsonschema, OpenSSL and HTTP/3 curl
make formal                                         # 116 Z3 proofs + 118 mutation checks
python3 -B scripts/prove-wire.py                    # 2 wire Z3 proofs + 2 mutation checks
make test                                           # 21 K unit suites (incl. HTTP/3 QPACK) + Python & Enterprise GA gates
make e2e                                            # 40 distinct E2E scripts (incl. real curl --http3-only QUIC, H2 CVE abuse/GOAWAY, WS framing, OpenAI SSE metering/KV, SIGHUP reload, HTTP/1 security & 21-stage parity)
bash scripts/test-install.sh                        # Linux installer verification
python3 -B scripts/check-enterprise-ga-status.py    # Release & maturity gate verifier
```

## Maturity & Open Gates

Current release `v1.5.2` carries maturity status **`production-candidate`** ([`release.json`](release.json) · [Enterprise GA Checklist](docs/ops/enterprise-ga-checklist.md)). Three external operational gates remain explicitly open before declaring Enterprise GA:

1. `published-long-soak` — External 24h+ production-like soak report.
2. `independent-security-review` — Third-party security audit sign-off.
3. `production-adoption` — External production deployment track record.

## Security

Please report security vulnerabilities following the process in [SECURITY.md](SECURITY.md).

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for full details.

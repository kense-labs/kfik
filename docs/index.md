# kfik Documentation Hub

Welcome to the official documentation for **`kfik` v1.5.0** — the pure-K (`klang v0.9.1`) edge gateway, AI/MaaS proxy, and integrated control plane for Kense OS.

![kfik Layered DDD Architecture](diagrams/svg/kfik-layered-architecture.svg)

## Start Here

| Guide | What You Will Learn |
| --- | --- |
| [5-Minute Quick Start](quickstart.md) | Install the verified Linux binary (`install.sh` or GHCR OCI), validate `gateway.acl`, and run with `SIGHUP` hot reload. |
| [Architecture & DDD Boundaries](architecture.md) | Sharded epoll reactor, compiled O(1)/RPN router, 16-shard keep-alive pool, and pure-K `domain/` isolation. |
| [Full-Protocol L4/L7 Data Plane](protocols.md) | HTTP/1.1 anti-smuggling, HTTP/2 single-write coalescing, HTTP/3 (QUIC + QPACK), 64-stream direct gRPC, WebSocket, SSE, TCP/HostSNI, and UDP64. |
| [ACL & JSON Configuration](configuration.md) | Declarative `.acl` / `.json` config, middlewares, TLS/SNI/ACME, Redis RESP2 rate limiting, and zero-downtime hot reload. |

## AI / MaaS & Integrated Control Plane

| Guide | What You Will Learn |
| --- | --- |
| [AI & Kense MaaS Gateway](ai-maas.md) | OpenAI `/v1/chat/completions` JSON & SSE token metering, pre-flight TPM grants, KV-cache affinity, PD scheduling, MCP & A2A. |
| [Control Plane, Witness & Recovery](control-plane.md) | `kfik control` SQLite WAL plane, Argon2id Kense Keys, 3-tier budgets, `registry` SDK compiler, Ed25519 `witness`, and `age_v1` DR. |
| [Paired kstack Deployment](../deploy/kstack/README.md) | End-to-end paired `kfik` + `kstack` deployment topology over mTLS. |

## Proof, Performance & Interactive Internals

| Guide | Highlights |
| --- | --- |
| [Interactive Internals Labs (6)](interactive-labs.md) | Browser-native simulators for compiled RPN routing, anti-smuggling, H2 coalescing, 4-worker spill, `k verify`, and 3-tier budgets. |
| [Architecture Diagrams (6)](diagrams.md) | Full-resolution bilingual light & dark SVG diagrams with click-to-zoom lightbox. |
| [Formal Verification (232/232 + CBMC)](formal-verification.md) | 118 native `k verify --cross-check` contracts, live CBMC 6.6.0 (244/244 PASS), 114 Z3/mutant proofs, and `--bce-test`. |
| [Benchmarks (13/13 All-Lead incl. HTTP/3)](benchmarks.md) | 13-protocol × 3-round showdown vs Traefik 3.7.19 (`1.09×–2.80×` incl. HTTP/3 `1.72×`, P99 `-21.6%` to `-43.0%`), Rust baseline, and 45-min zero-leak soak. |
| [Enterprise GA & Maturity](enterprise-ga.md) | Honest `production-candidate` status, full capability matrix, and the 3 open external gates. |

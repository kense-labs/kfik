# Architecture & DDD Boundaries

`kfik` is engineered as a **single-binary, pure-K (`klang v0.9.1`)** edge gateway and control plane with strict Domain-Driven Design (DDD) isolation so critical framing, flow-control, and budget invariants stay 100% side-effect-free and mathematically provable.

![kfik Layered Architecture](diagrams/svg/kfik-layered-architecture.svg)

## Module Dependency Hierarchy

| Directory | Role | Side Effects | Key Files |
| --- | --- | --- | --- |
| `domain/` | Pure-K domain kernel & verified math invariants | **None** (zero SQLite/TLS/HTTP/FS) | `domain/verified_kernel.k`, `domain/primitives.k`, `domain/canonical_json.k`, `domain/encoding.k` |
| `gateway/` | Multi-worker epoll edge data plane & protocol engines | Sockets, TLS, timers | `gateway/proxy.k`, `gateway/router.k`, `gateway/h2_relay.k`, `gateway/edge_tunnel.k`, `gateway/udp.k` |
| `control_plane/` | Integrated SQLite control plane, witness & DR | SQLite, crypto, `flock` | `control_plane/budgets.k`, `control_plane/delegation.k`, `control_plane/identity.k`, `control_plane/witness.k` |
| `native/` | Thin C11 OS & crypto bindings | Linux `epoll`/`splice`, OpenSSL 3.5+, SQLite 3 | `native/kgw_native.h`, `native/kgw_sys.c`, `native/kgw_tls.c`, `native/native.k` |
| `cmd/` & root | Unified CLI dispatcher | Process lifecycle, `SIGHUP` | `cmd/main.k`, `kgateway.k` |

## Sharded Edge Reactor & Hot Path

![Edge Reactor Pipeline](diagrams/svg/edge-reactor-pipeline.svg)

Every incoming HTTP/1.1 or TLS connection follows a zero-allocation hot path:

1. **Sharded Nonblocking Accept Batching** (`gateway/proxy.k`): Multiple epoll workers accept batches of connections without cross-worker contention.
2. **Proved Single-Pass Framing Guard** (`gateway/http1_input.k` + `domain/verified_kernel.k`): Validates RFC 9112 framing (`http1_framing_is_safe`) in one pass before routing, rejecting `TE+CL`, conflicting dual `Content-Length`, non-final `chunked`, and `obs-fold` fail-closed.
3. **Compiled O(1) & Flat RPN Router VM** (`gateway/router.k`): At config load (or `SIGHUP`), every rule is compiled into either an O(1) direct fast-path matcher (`Host` / `PathPrefix`) or a flat fixed-stack RPN instruction tape — eliminating per-request rule parsing and recursion.
4. **Thread-Local-First + 16-Shard Keep-Alive Pool** (`gateway/http1_upstream.k`, `gateway/balancer.k`): Upstream sockets are reused first from a worker-local slot and then from a 16-shard lock-striped pool with O(1) weighted balancing and passive error ejection.
5. **Zero-Downtime `SIGHUP` & File-Watcher Reload**: Compiled routes, upstream balancers, and OpenSSL `SSL_CTX` certificates swap atomically. The reload benchmark checks when a new HTTP routing rule takes effect. Certificate activation needs a separate TLS handshake.

## Interactive Walkthrough

<!-- KFIK_SCROLLY_TOUR -->

Next: dive into [Full-Protocol L4/L7 Data Plane](protocols.md) or run the [Interactive Internals Labs](interactive-labs.md).

# Full-Protocol L4/L7 Data Plane

`kfik` terminates, inspects, and proxies every modern edge protocol from one native executable — leading Traefik 3.7.19 on **13/13 benchmark profiles for median throughput** and winning both throughput and P99 tail latency on **12/13 profiles**.

## 1. HTTP/1.1 & TLS 1.3 (`gateway/http1_input.k`, `gateway/http1_upstream.k`)

- **Anti-Smuggling by Construction**: Single-pass RFC 9112 framing checks backed by `domain/verified_kernel.k` reject `TE+CL`, conflicting duplicate `Content-Length`, invalid `Transfer-Encoding` chains, and `obs-fold` headers immediately with HTTP 400 and connection close.
- **Keep-Alive Reuse & Hop-by-Hop Normalization**: Thread-local-first + 16-shard upstream pooling sustains **104,441 rps** (`http1-small`, **2.16×** Traefik) and **109,660 rps** (`https-http1`, **2.15×** Traefik).
- **High-Concurrency Capacity**: Tested cleanly at `c=64 / 256 / 512 / 1,024` (peaking at **168,619 rps** at `c=256` and **120,545 rps** at `c=1,024` with **0 errors**).

## 2. HTTP/2 (`h2` / `h2c`) & Direct gRPC (`gateway/h2.k`, `gateway/h2_relay.k`)

![HTTP/2 Single-Write Coalescing and 64-Stream gRPC](diagrams/svg/h2-grpc-coalesce-pipeline.svg)

- **Single-Write `HEADERS + DATA + TRAILERS` Coalescing**: Packs response headers, body frames, and `END_STREAM` / gRPC trailers into a single TLS/TCP write buffer, cutting syscalls by up to 66%.
- **Worker-Local `EdgeLocalH2` & 64-Stream `H2DirectGrpc`**: Reuses multiplexed upstream H2 connections without cross-worker locks while preserving full gRPC streaming and `grpc-status` trailers.
- **Verified Flow Control**: Connection and stream window arithmetic (`h2_window_consume`, `WINDOW_UPDATE` bounds) is formally proved in `domain/verified_kernel.k`.
- **Measured Performance**: **`https-http2` 103,228 rps (2.62× Traefik, P99 -37.0%)** and **`grpc-unary` 38,699 rps (2.14× Traefik, P99 -29.9%)**.

## 3. HTTP/3 (RFC 9114) over QUIC (RFC 9000) & QPACK (`gateway/h3.k`, `native/kgw_tls.c`)

- **Pure-K RFC 9114/9204 Protocol Engine + OpenSSL 3.5+ Built-in QUIC**: Zero new external dependencies — OpenSSL 3.5's `OSSL_QUIC_server_method()` drives RFC 9000 UDP/TLS 1.3 transport while pure-K `gateway/h3.k` implements RFC 9000 variable-length integers, RFC 9204 QPACK (all 99 static entries + RFC 7541 Appendix B Huffman decoding + zero-dynamic-table mode), and RFC 9114 control/request stream state machines.
- **Dual-Stack & Standalone Modes**: Set `http3 = true` on any TLS HTTP entrypoint to serve HTTP/1.1, HTTP/2, and HTTP/3 on the same port with automatic `Alt-Svc: h3=":<port>"; ma=86400` header advertisement, or set `protocol = "http3"` for a dedicated UDP-only QUIC listener. Supports multi-cert SNI selection over QUIC TLS 1.3, concurrent multiplexed streams, OpenAI MaaS governance (`allowed_models` / `max_tpm`), and zero-downtime `SIGHUP` live reloads.
- **Formally Verified & Live E2E Tested**: 16 native K contracts (`domain/verified_kernel.k`), 12 Z3 + mutation pairs (`verification/prove.py` `h3/*`), `tests/h3_test.k`, and live `curl --http3-only` (`nghttp3`) verification in `tests/http3_quic_e2e.py`.

## 4. L4 TCP, WebSocket, `HostSNI` Passthrough & UDP64 (`gateway/edge_tunnel.k`, `gateway/tcp_sni.k`, `gateway/udp.k`)

![L4 4-Worker Balanced Spill, 128 KiB Splice and UDP64](diagrams/svg/l4-tunnel-udp-pipeline.svg)

- **Parity Pinning + 4-Worker Balanced Spill (`primary_cap = 48`)**: Low-concurrency flows pin by parity to keep L1 caches hot (`tcp64` **432,087 ops/s**, `websocket64` **427,716 ops/s**, P99 **-65.4%** vs Traefik). Once primary cores hit 48 flows, new connections balance cleanly across all 4 workers (`tcp256` **416,097 ops/s**, **1.64×**).
- **128 KiB Zero-Copy Linux `splice(2)`**: Large TCP streams automatically promote to a 128 KiB kernel pipe, reaching **26,534 ops/s** on `tcp-large` (**2.41×** Traefik, P99 **-62.6%**).
- **Zero-Decrypt `HostSNI` TLS Passthrough** (`gateway/tcp_sni.k`): Peeks the TLS `ClientHello` SNI extension without terminating TLS and routes encrypted streams directly to tenant backends (verified by `tests/tls_sni_passthrough_e2e.py`).
- **Batch `recvmmsg` / `sendmmsg` UDP NAT Relay** (`gateway/udp.k`): Binary-keyed 5-tuple NAT sessions deliver **372,495 ops/s** on `udp64` (**2.03×** Traefik, P99 **-61.5%**).

## 5. Server-Sent Events (SSE) & Streaming AI

- Incremental chunked/SSE flushing avoids full-body buffering while parsing OpenAI usage payloads inline (`sse-finite` **106,325 rps / 2.34×**, `openai-stream` **91,904 rps / 2.05×** Traefik).

Try the [HTTP/2 Coalescing & L4 4-Worker Spill Labs](interactive-labs.md).

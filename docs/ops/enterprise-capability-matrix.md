# Enterprise Capability Evidence Matrix: K (`kfik`) vs Rust (`kfik`) vs Traefik

This matrix maps every enterprise gateway, AI gateway, and control-plane capability across the K-language (`klang v0.6.0`) implementation, the prior Rust `kfik` baseline, and upstream Traefik, with concrete source paths and executable verification suites.

> **Maturity Status**: `production-candidate` (verified by `scripts/check-enterprise-ga-status.py`).
> External gates remaining Open: `published-long-soak`, `independent-security-review`, `production-adoption`.

## 1. Protocols & Transport Data Plane

| Capability | K (`kfik` klang) | Rust (`kfik` baseline) | Traefik | Executable Behavior Evidence |
| --- | --- | --- | --- | --- |
| HTTP/1.1 & HTTPS (TLS) | `gateway/http.k`, `gateway/http1_input.k`, `gateway/http1_relay.k`, `gateway/http1_upstream.k`, `gateway/proxy.k` | `src/proxy/http_proxy.rs`, `src/entrypoint/protocol/http_handler.rs` | Built-in (`pkg/server/service`) | `tests/http1_edge_readiness.py` (plain & `--tls`), `tests/http1_active_connections.py`, `tests/edge_idle_connections.py`, `tests/e2e_parity.sh` `[6/21]-[8/21]` |
| HTTP/2 (TLS ALPN `h2` & cleartext `h2c` + Upgrade) | `gateway/h2.k`, `gateway/h2_relay.k`, `gateway/h2_admission.k`, `gateway/hpack.k` | `src/entrypoint/protocol/http_handler.rs` (hyper h2) | Built-in (`net/http` h2/h2c) | `tests/h2_test.k`, `tests/h2_idle_connections.py`, `tests/h2_active_connections.py`, `tests/h2_message_isolation.py`, `tests/e2e_parity.sh` `[6/21],[10/21]` |
| gRPC (Unary, Streaming, Trailers, Flow Control, Reuse) | `gateway/grpc.k`, `gateway/h2_relay.k` (`H2DirectGrpc`) | `src/proxy/grpc.rs` | Built-in (h2/gRPC passthrough) | `tests/grpc_bridge.py`, `tests/grpc_reuse.py`, `tests/grpc_forwarding.py`, `tests/e2e_parity.sh` `[10/21]` |
| L4 TCP & HostSNI TLS Passthrough | `gateway/edge_tcp.k`, `gateway/edge_tunnel.k`, `native/kgw_sys.c` (`splice` + epoll batch) | `src/proxy/tcp.rs`, `src/proxy/tcp/linux.rs`, `src/router/tcp.rs` | Built-in (`pkg/tcp`) | `tests/tunnel_flow.py` (16 MiB backpressure & half-close), `tests/distributed_sni_test.k`, `tests/e2e_parity.sh` `[9/21],[12/21],[13/21],[15/21]` |
| L4 UDP Session Proxy & Capacity Bounds | `gateway/udp.k` | `src/proxy/udp.rs`, `src/entrypoint/udp_listener.rs` | Built-in (`pkg/udp`) | `tests/scaling_udp_test.k`, `tests/e2e_parity.sh` `[11/21],[12/21]` (300 simultaneous sessions) |
| WebSocket (WS / WSS Upgrade & Duplex Relay) | `gateway/edge_tunnel.k`, `gateway/http1_relay.k`, `gateway/proxy.k` | `src/proxy/websocket.rs`, `src/entrypoint/protocol/ws_handler.rs` | Built-in | `tests/http1_edge_readiness.py` (plain & `--tls`), `tests/e2e_parity.sh` `[7/21]` |
| Server-Sent Events (SSE Streaming & Cancellation) | `gateway/http1_relay.k`, `gateway/h2_relay.k` | `src/entrypoint/protocol/streaming_handler.rs` | Built-in | `tests/http1_active_connections.py`, `tests/h2_active_connections.py`, `tests/e2e_parity.sh` `[7/21],[10/21]` |
| Response Compression (Gzip / Deflate / Quality / No-Transform) | `gateway/compression.k`, `native/kgw_sys.c` | `src/middleware/compress.rs` | Built-in (`pkg/middlewares/compress`) | `tests/compression_contract.py` (17 checks), `verification/prove.py` (`compression/*`), `tests/e2e_parity.sh` `[10/21]` |
| Static Object Hosting, Ranges, LRU Cache & SHA-256 Manifest | `gateway/static_files.k` | `src/service/static_files.rs` | External / Plugin | `tests/static_contract.py` (45 checks), `tests/e2e_parity.sh` `[8/21],[13/21]` |

## 2. Dynamic Configuration, Routing, Resilience & Traffic Governance

| Capability | K (`kfik` klang) | Rust (`kfik` baseline) | Traefik | Executable Behavior Evidence |
| --- | --- | --- | --- | --- |
| Dynamic Configuration (ACL, JSON, `conf.d` Merge & Validation) | `gateway/config.k`, `gateway/acl.k`, `gateway/json_config.k` | `src/config/` | Built-in (YAML/TOML/CLI) | `tests/config_validation.py` (51 checks), `tests/json_config_e2e.py`, `tests/e2e_parity.sh` `[1/21],[16/21]` |
| Lossless Hot Reload (File Watcher & SIGHUP TLS Rotation) | `gateway/proxy.k`, `gateway/tls.k` | `src/provider/file_watcher.rs`, `src/gateway.rs` | Built-in (file provider) | `tests/e2e_parity.sh` `[11/21],[12/21]` (5 reloads across keep-alives, bind conflict rollback, SIGHUP TLS cert swap) |
| Service Discovery (File, Docker Unix Socket, Kubernetes) | `gateway/providers.k`, `gateway/provider_docker.k`, `gateway/provider_k8s.k` | `src/provider/{docker,kubernetes,file}.rs` | Built-in | `tests/providers_test.k`, `tests/docker_unix_contract.py`, `tests/provider_listeners.py`, `tests/e2e_parity.sh` `[16/21]` |
| Load Balancing (RR, Weighted, Sticky Cookie, Revisions, Mirroring, Failover) | `gateway/balancer.k`, `gateway/proxy.k` | `src/service/load_balancer.rs` | Built-in (`Weighted`, `Mirroring`, `Failover`) | `tests/gateway_test.k`, `tests/platform_routing_test.k`, `tests/e2e_parity.sh` `[8/21],[14/21],[15/21]` |
| Active & Passive Health Checks | `gateway/health.k`, `gateway/balancer.k` | `src/service/health.rs` | Built-in | `tests/edge_resilience_test.k`, `tests/e2e_parity.sh` `[18/21]` |
| Middlewares (CORS, BasicAuth, Headers, StripPrefix, Redirect, IP Allow) | `gateway/middleware.k` | `src/middleware/` | Built-in | `tests/features_test.k`, `tests/e2e_parity.sh` `[7/21],[10/21],[12/21]` |
| Retries, Circuit Breaker & Fallback Service | `gateway/edge_resilience.k`, `gateway/http1_upstream.k`, `gateway/proxy.k` | `src/middleware/{retry,circuit_breaker}.rs` | Built-in (`Retry`, `CircuitBreaker`) | `tests/edge_resilience_test.k`, `tests/fault_injection_test.k`, `tests/e2e_parity.sh` `[9/21],[11/21],[18/21]` |
| Rate Limiting (Local + Distributed Redis RESP2, Fail-Closed/Open) | `gateway/rate_limit.k`, `gateway/redis.k` | `src/middleware/rate_limit.rs` | Built-in (local; Redis in Enterprise) | `tests/enterprise_test.k`, `tests/redis_shared.py`, `tests/e2e_parity.sh` `[14/21]`, `verification/prove.py` (`redis/*`) |
| TLS / mTLS, Multi-Cert SNI & ACME Certificate Lifecycle | `gateway/tls.k`, `gateway/acme.k`, `native/kgw_sys.c` | `src/tls/`, `src/acme/` | Built-in | `tests/advanced_parity_test.k`, `tests/e2e_parity.sh` `[9/21],[11/21]` |
| Graceful Shutdown & In-Flight Stream Draining | `gateway/proxy.k`, `gateway/edge_tunnel.k`, `gateway/h2.k` | `src/gateway.rs`, `tests/graceful_drain.rs` | Built-in | `tests/http1_active_connections.py`, `tests/h2_active_connections.py`, `tests/tunnel_flow.py`, `tests/witness_shutdown.py` |
| Observability (Prometheus Metrics, JSONL Access Log, W3C & B3 Tracing) | `gateway/metrics.k`, `gateway/access_log.k`, `gateway/tracing.k` | `src/observability/` | Built-in | `tests/e2e_parity.sh` `[9/21],[10/21],[11/21],[15/21]` |
| Knative / Box Scale-From-Zero & Request Buffering | `gateway/scaling.k`, `gateway/box_scale.k` | `src/scaling/` | Not built-in | `tests/scaling_udp_test.k`, `tests/e2e_parity.sh` `[11/21],[15/21],[16/21]`, `verification/prove.py` (`scaling/*`) |

## 3. Multi-Tenancy, AI Gateway, MaaS & Integrated Control Plane

| Capability | K (`kfik` klang) | Rust (`kfik` baseline) | Traefik | Executable Behavior Evidence |
| --- | --- | --- | --- | --- |
| Multi-Tenancy, AuthN/AuthZ (JWT, ForwardAuth, Kense Key, Delegation) | `gateway/auth.k`, `gateway/admission.k`, `control_plane/` | `src/middleware/{jwt,forward_auth}.rs`, `control-plane/` | Partial (ForwardAuth; JWT in Enterprise) | `tests/policy_sync.py`, `tests/control_contract.py`, `tests/e2e_parity.sh` `[9/21],[12/21],[19/21]` |
| Quotas, Budget Admission & Atomic Revocation / Snapshot CAS | `gateway/admission.k`, `control_plane/policy.k`, `control_plane/quota.k` | `control-plane/`, `src/platform/` | Not built-in | `tests/policy_sync.py`, `tests/state_contract.py`, `verification/prove.py` (`budget/*`, `revocation/*`, `snapshot/*`, `policy/*`, `grant/*`) |
| AI Gateway: OpenAI-Compatible JSON & SSE Streaming, Model Governance (`allowed_models`, `max_tpm`) | `gateway/ai_gateway.k`, `gateway/http1_relay.k`, `gateway/h2_relay.k` | `src/ai/`, `src/platform/` | Not built-in | `tests/e2e_parity.sh` `[10/21],[11/21],[12/21],[19/21]` |
| Token Metering, UsageSpool Settlement & KV-Cache / Inference Pool Scheduling | `gateway/usage_spool.k`, `gateway/inference_sched.k`, `gateway/http1_distributed.k` | `src/platform/usage.rs`, `src/scaling/` | Not built-in | `tests/inference_sched_test.k`, `tests/distributed_sni_test.k`, `tests/e2e_parity.sh` `[9/21],[13/21],[17/21],[19/21]` |
| MCP Signed Sessions & A2A Task Authority | `gateway/mcp_a2a.k` | `src/platform/{mcp,a2a}.rs` | Not built-in | `tests/e2e_parity.sh` `[14/21]` |
| Integrated `kfik control` (Keys, Providers, Batches, Quotas, Restart Continuity) | `control_plane/server.k`, `control_plane/store.k` | `control-plane/` | Not built-in | `tests/control_plane_test.k`, `tests/control_contract.py` (83 checks), `tests/state_contract.py`, `tests/e2e_parity.sh` `[4/21],[19/21],[20/21]` |
| Integrated `kfik registry` (5-Artifact Byte-Exact Compiler: OpenAPI, ACL, Rust/Go Clients, Manifest) | `control_plane/registry.k` | `control-plane/src/registry.rs` | Not built-in | `tests/control_plane_test.k`, `tests/e2e_parity.sh` `[1/21]` (byte-exact comparison vs Rust `kfik registry`) |
| Integrated `kfik witness` (Ed25519 Signed Audit Chain & Restart Continuity) | `control_plane/witness.k` | `control-plane/src/witness.rs` | Not built-in | `tests/witness_shutdown.py` (10 TLS restarts, 100 health checks), `tests/e2e_parity.sh` `[4/21],[19/21],[20/21]` |
| Integrated `kfik recovery` (Fenced X25519 `age_v1` + Ed25519 Handoff & Restore) | `control_plane/recovery.k`, `native/kgw_sys.c` | `control-plane/src/recovery.rs` | Not built-in | `tests/control_plane_test.k`, `tests/e2e_parity.sh` `[21/21]` |
| Self-Update & Checksum Verification | `cmd/main.k`, `gateway/self_update.k` | `src/self_update.rs` | Not built-in | `tests/self_update.py`, `scripts/test-install.sh` |
| Formal Verification (Z3 SMT Invariants & Mutation Detection) | `verification/prove.py` (31 proofs), `verification/mutations.py` (31 detections), `scripts/prove-wire.py` (2 proofs) | N/A | N/A | `make formal`, `python3 -B scripts/prove-wire.py` |

# AI & Kense MaaS Gateway

`kfik` provides a native, zero-overhead **OpenAI-compatible AI & Model-as-a-Service (MaaS)** gateway engineered for high-throughput inference fleets (`gateway/inference_sched.k`, `control_plane/budgets.k`, `control_plane/delegation.k`).

![AI MaaS and Integrated Control Plane](diagrams/svg/maas-control-plane.svg)

## Supported OpenAI & Agent Endpoints

| Endpoint / Protocol | Capability |
| --- | --- |
| `/v1/chat/completions` | Request model extraction, pre-flight TPM reservation, JSON & SSE streaming token metering |
| `/v1/completions` & `/v1/embeddings` | Prompt/completion token accounting and tenant usage reporting |
| `/v1/models` | Policy-filtered model catalog projection per Kense Key / delegated scope |
| **MCP** (Model Context Protocol) | Signed session proxying with per-tenant admission and audit receipts |
| **A2A** (Agent-to-Agent) | Ed25519 task-authority verification and monotonic delegation narrowing |

## Inference-Aware Routing & Scheduling (`gateway/inference_sched.k`)

1. **KV-Cache `prompt_cache_key` Affinity**: Consistently hashes `prompt_cache_key` (or system-prompt prefix) onto healthy GPU worker nodes to maximize KV-cache hit rates while falling back cleanly on overload or ejection.
2. **Worker-Pool Load-Aware Scheduling**: Tracks in-flight request depth and queue wait time per inference replica to avoid hot-spotting long-context prompts.
3. **Disaggregated 3-Phase Prefill-Decode (PD) Orchestration**: Coordinates prefill worker admission, KV transfer handoff, and decode streaming without introducing external proxy hops.

## Zero-Tax AI Proxy Performance

In the 12-protocol Linux ARM64 showdown against Traefik 3.7.19:

| AI / Streaming Profile | `kfik` Throughput | Traefik 3.7.19 | Speedup | `kfik` P99 | Traefik P99 | P99 Delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `openai-json` | **111,457 rps** | 43,407 rps | **2.57×** | **5.00 ms** | 7.54 ms | **-33.8%** |
| `sse-finite` | **106,325 rps** | 45,397 rps | **2.34×** | **5.01 ms** | 7.87 ms | **-36.4%** |
| `openai-stream` | **91,904 rps** | 44,772 rps | **2.05×** | **5.39 ms** | 7.34 ms | **-26.6%** |

## Paired `kstack` Service Credentials

When paired with `kstack`, `kfik` authenticates external clients via **Argon2id Kense Keys**, verifies revocation freshness fail-closed, reserves pre-flight TPM budgets, mints short-lived **Ed25519 service tokens** ([`contracts/service-token-v1.schema.json`](../contracts/service-token-v1.schema.json)), and forwards requests over mTLS.

See [Control Plane, Witness & Recovery](control-plane.md) and the [Paired kstack Deployment Guide](../deploy/kstack/README.md).

# AI / Kense MaaS 网关

`kfik` 内置零额外税负的 **OpenAI 兼容 AI 与模型即服务（MaaS）网关**，专为高吞吐推理集群设计（`gateway/inference_sched.k`、`control_plane/budgets.k`、`control_plane/delegation.k`）。

![AI MaaS 与集成控制面](../diagrams/svg/zh/maas-control-plane.svg)

## 支持的 OpenAI 与智能体协议

| 端点 / 协议 | 核心能力 |
| --- | --- |
| `/v1/chat/completions` | 请求模型识别、请求前 TPM 原子预留、JSON 与 SSE 流式令牌计量 |
| `/v1/completions` & `/v1/embeddings` | Prompt / Completion 令牌核算与多租户用量回传 |
| `/v1/models` | 按 Kense Key 与委托范围动态过滤可用模型目录 |
| **MCP**（Model Context Protocol） | 签名会话代理、租户准入控制与审计回执 |
| **A2A**（Agent-to-Agent） | Ed25519 任务授权校验与子令牌单调权限收窄 |

## 推理感知路由与调度（`gateway/inference_sched.k`）

1. **KV-Cache `prompt_cache_key` 亲和**：对 `prompt_cache_key`（或系统提示前缀）做一致性哈希，最大化 GPU 节点 KV-Cache 命中率，节点过载或摘除时自动回退。
2. **Worker 池负载感知**：实时跟踪各推理副本的在途并发与排队深度，防止长上下文请求引发热点倾斜。
3. **分离式三阶段 Prefill-Decode（PD）编排**：在网关层直接协同 Prefill 准入、KV 迁移交接与 Decode 流式输出，无需额外中转跳。

## 零税负 AI 代理性能实测

Linux ARM64 12 协议同机对照 Traefik 3.7.19：

| AI / 流式场景 | `kfik` 吞吐 | Traefik 3.7.19 | 领先倍率 | `kfik` P99 | Traefik P99 | P99 降幅 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `openai-json` | **111,457 rps** | 43,407 rps | **2.57×** | **5.00 ms** | 7.54 ms | **-33.8%** |
| `sse-finite` | **106,325 rps** | 45,397 rps | **2.34×** | **5.01 ms** | 7.87 ms | **-36.4%** |
| `openai-stream` | **91,904 rps** | 44,772 rps | **2.05×** | **5.39 ms** | 7.34 ms | **-26.6%** |

## 协同 `kstack` 服务凭证

与 `kstack` 联合部署时，`kfik` 使用 **Argon2id Kense Key** 鉴权、以 fail-closed 语义校验吊销列表新鲜度、原子预留 TPM 额度、签发短生命周期 **Ed25519 服务令牌**（[`contracts/service-token-v1.schema.json`](../../contracts/service-token-v1.schema.json)），并通过 mTLS 转发至模型运行时。

延伸阅读：[控制面、见证与加密灾备](control-plane.md) 与 [Paired kstack 部署指南 (EN)](../../deploy/kstack/README.md)。

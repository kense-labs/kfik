# kfik 官方文档总览

欢迎来到 **`kfik` v1.5.0** 官方文档中心 —— 基于最新 K 语言（`klang v0.9.1`）打造的纯 K 高性能边缘网关、AI/MaaS 代理与集成控制面。

![kfik 纯 K 分层架构](../diagrams/svg/zh/kfik-layered-architecture.svg)

## 从这里开始

| 文档 | 核心内容 |
| --- | --- |
| [5 分钟快速上手](quickstart.md) | 一键安装经 `SHA256SUMS` 校验的静态 Linux 二进制或 GHCR 容器，编写 `gateway.acl` 并体验 `SIGHUP` 热重载。 |
| [架构设计与 DDD 边界](architecture.md) | 多 Worker epoll 反应堆、编译期 O(1)/RPN 路由 VM、16 分片连接池与零副作用 `domain/` 内核隔离。 |
| [全协议 L4/L7 数据面](protocols.md) | HTTP/1.1 反走私、HTTP/2 单写合并、HTTP/3（QUIC + QPACK）、64 流直连 gRPC、WebSocket、SSE、L4 TCP/HostSNI 与 UDP64。 |
| [ACL / JSON 配置与热重载](configuration.md) | 声明式 `.acl`/`.json` 配置、中间件、TLS/SNI/ACME、Redis RESP2 限流与零中断热更新。 |

## AI / MaaS 与集成控制面

| 文档 | 核心内容 |
| --- | --- |
| [AI / Kense MaaS 网关](ai-maas.md) | OpenAI `/v1/chat/completions` JSON/SSE 令牌计量、预留 TPM、KV-Cache 亲和、PD 分离调度、MCP 与 A2A。 |
| [控制面、见证与加密灾备](control-plane.md) | `kfik control` SQLite WAL 控制面、Argon2id Kense Key、三层预算、`registry` 编译器、Ed25519 `witness` 与 `age_v1` 恢复。 |
| [Paired kstack 部署指南 (EN)](../../deploy/kstack/README.md) | 与 `kstack` 推理运行时通过短生命周期 Ed25519 mTLS 联合部署。 |

## 形式化验证、基准与交互实验室

| 文档 | 亮点 |
| --- | --- |
| [交互式原理实验室 (6)](interactive-labs.md) | 浏览器内零依赖模拟器：编译期 RPN 路由、反走私守卫、H2 单写合并、4-Worker 溢出、`k verify` 门禁与三层预算。 |
| [6 张架构图解](diagrams.md) | 完整双语浅色/原生深色矢量 SVG 架构图，支持点击灯箱放大查看。 |
| [232/232 三引擎形式化验证 + CBMC](formal-verification.md) | 118 项原生 `k verify --cross-check` 契约、实测 CBMC 6.6.0（244/244 通过）、114 项 Z3/变异体证明与 `--bce-test`。 |
| [13 协议性能基准实测（含 HTTP/3）](benchmarks.md) | 13 协议 × 3 轮对照 Traefik 3.7.19（含 HTTP/3 `1.72×`，全维 `1.09×–2.80×`，P99 `-21.6%` 至 `-43.0%`）、原 Rust 基线与 45 分钟零泄漏长稳压测。 |
| [企业 GA 成熟度追踪](enterprise-ga.md) | 诚实公开 `production-candidate` 状态、能力矩阵与 3 项外部开放门禁。 |

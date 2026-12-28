# 全协议 L4/L7 数据面

`kfik` 在单个原生可执行文件中完整支持现代边缘网关的全部 L4 与 L7 协议，在 **13/13 协议基准**中吞吐领先 Traefik 3.7.19，并在 **12/13 协议**上同时领先吞吐量与 P99 尾延迟。

## 1. HTTP/1.1 与 TLS 1.3（`gateway/http1_input.k`、`gateway/http1_upstream.k`）

- **结构性反走私**：由 `domain/verified_kernel.k` 数学证明的单遍 RFC 9112 帧守卫会在进入路由前直接拒绝 `TE+CL`、双不同 `Content-Length`、畸形 `Transfer-Encoding` 与 `obs-fold` 头（HTTP 400 并断连）。
- **高复用 Keep-Alive 池**：线程本地优先 + 16 分片连接池在 `http1-small` 达到 **104,441 rps（2.16× Traefik）**，在 `https-http1` 达到 **109,660 rps（2.15× Traefik）**。
- **高并发弹性**：`c=64 / 256 / 512 / 1,024` 连接梯度实测零错误（`c=256` 峰值 **168,619 rps**，`c=1,024` 稳态 **120,545 rps**）。

## 2. HTTP/2（`h2`/`h2c`）与直连 gRPC（`gateway/h2.k`、`gateway/h2_relay.k`）

![HTTP/2 单写合并与 64 流直连 gRPC](../diagrams/svg/zh/h2-grpc-coalesce-pipeline.svg)

- **单次写入 `HEADERS + DATA + TRAILERS` 合并**：将响应头、数据帧与 `END_STREAM` / gRPC Trailers 装填至单次 TLS/TCP 写缓冲，系统调用最多减少 66%。
- **Worker 本地 `EdgeLocalH2` 与 64 流 `H2DirectGrpc`**：无跨核锁复用上游多路复用 H2 连接，完整透传 gRPC 流式调用与 `grpc-status` Trailers。
- **形式化流控窗口**：连接级与流级窗口扣减和 `WINDOW_UPDATE` 上限均在 `domain/verified_kernel.k` 完成数学证明。
- **实测成绩**：**`https-http2` 103,228 rps（2.62× Traefik，P99 降 37.0%）**，**`grpc-unary` 38,699 rps（2.14× Traefik，P99 降 29.9%）**。

## 3. HTTP/3（RFC 9114）over QUIC（RFC 9000）与 QPACK（`gateway/h3.k`、`native/kgw_tls.c`）

- **纯 K RFC 9114/9204 协议引擎 + OpenSSL 3.5+ 原生 QUIC**：零新增第三方依赖——由 OpenSSL 3.5 内置 `OSSL_QUIC_server_method()` 驱动 RFC 9000 UDP/TLS 1.3 传输，纯 K `gateway/h3.k` 实现 RFC 9000 变长整数、RFC 9204 QPACK（全部 99 项静态表 + RFC 7541 附录 B 霍夫曼解码 + 零动态表模式）以及 RFC 9114 控制流/请求流状态机。
- **双栈与独立双模式**：在任意 TLS HTTP 入口设置 `http3 = true` 即可在同端口同时提供 HTTP/1.1、HTTP/2 与 HTTP/3，并自动注入 `Alt-Svc: h3=":<port>"; ma=86400`；或设置 `protocol = "http3"` 启动纯 UDP QUIC 独立监听。完整支持 QUIC TLS 1.3 多证书 SNI、单连接多路复用并发流、OpenAI MaaS 治理（`allowed_models` / `max_tpm`）及 `SIGHUP` 零停机热重载。
- **形式化证明与真实端到端测试**：新增 14 项原生 K 契约（`domain/verified_kernel.k`）、10 组 Z3 证明与变异检测（`verification/prove.py` `h3/*`）、纯 K 单元测试 `tests/h3_test.k` 以及真实 `curl --http3-only`（`nghttp3`）端到端测试 `tests/http3_quic_e2e.py`。

## 4. L4 TCP、WebSocket、`HostSNI` 透传与 UDP64（`gateway/edge_tunnel.k`、`gateway/tcp_sni.k`、`gateway/udp.k`）

![L4 4-Worker 均衡溢出、128 KiB Splice 与 UDP64](../diagrams/svg/zh/l4-tunnel-udp-pipeline.svg)

- **奇偶绑核 + 4-Worker 均衡溢出（`primary_cap = 48`）**：中小并发维持 L1 缓存热态与回复优先批处理（`tcp64` **432,087 ops/s**，`websocket64` **427,716 ops/s**，P99 较 Traefik 降 **65.4%**）；单核超 48 连接后自动均衡溢出至 4 核（`tcp256` **416,097 ops/s**，**1.64×**）。
- **128 KiB 零拷贝 Linux `splice(2)`**：大流量 TCP 自动升级至 128 KiB 内核管道直通，`tcp-large` 达 **26,534 ops/s（2.41× Traefik，P99 降 62.6%）**。
- **零解密 `HostSNI` TLS 透传**（`gateway/tcp_sni.k`）：首包嗅探 TLS `ClientHello` SNI 扩展直接路由加密流（经 `tests/tls_sni_passthrough_e2e.py` 验证）。
- **批量 `recvmmsg` / `sendmmsg` UDP NAT**（`gateway/udp.k`）：二进制五元组会话表在 `udp64` 达 **372,495 ops/s（2.03× Traefik，P99 降 61.5%）**。

## 5. SSE 与流式 AI 代理

- 增量分块刷新避免整包缓冲，同时在线解析 OpenAI SSE 令牌用量（`sse-finite` **106,325 rps / 2.34×**，`openai-stream` **91,904 rps / 2.05×** Traefik）。

前往 [交互式原理实验室](interactive-labs.md) 亲手体验 H2 单写合并与 4-Worker 溢出调度。

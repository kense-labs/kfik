# 架构设计与 DDD 边界

`kfik` 采用**纯 K 单二进制（`klang v0.9.1`）**与严格的领域驱动设计（DDD）分层，确保帧边界、HTTP/2 流控与三层预算等关键不变量完全脱离 I/O 副作用，支持编译器原生数学证明。

![kfik 纯 K 分层架构](../diagrams/svg/zh/kfik-layered-architecture.svg)

## 模块依赖分层

| 目录 | 职责 | 副作用边界 | 核心文件 |
| --- | --- | --- | --- |
| `domain/` | 纯 K 领域内核与形式化数学不变量 | **零副作用**（无 SQLite/TLS/HTTP/FS） | `domain/verified_kernel.k`、`domain/primitives.k`、`domain/canonical_json.k`、`domain/encoding.k` |
| `gateway/` | 多 Worker epoll 并发边缘数据面 | Socket、TLS、定时器 | `gateway/proxy.k`、`gateway/router.k`、`gateway/h2_relay.k`、`gateway/edge_tunnel.k`、`gateway/udp.k` |
| `control_plane/` | 内置 SQLite 控制面、审计见证与灾备 | SQLite、密码学、`flock` | `control_plane/budgets.k`、`control_plane/delegation.k`、`control_plane/identity.k`、`control_plane/witness.k` |
| `native/` | 极简 C11 平台与系统库绑定 | Linux `epoll`/`splice`、OpenSSL 3.5+、SQLite 3 | `native/kgw_native.h`、`native/kgw_sys.c`、`native/kgw_tls.c`、`native/native.k` |
| `cmd/` 与根目录 | 统一单二进制 CLI 分发 | 进程生命周期、`SIGHUP` | `cmd/main.k`、`kgateway.k` |

## 分片 Edge Reactor 与零分配热路径

![Edge Reactor 流水线](../diagrams/svg/zh/edge-reactor-pipeline.svg)

每个进入的 HTTP/1.1 或 TLS 请求都会经过严格优化的零分配热路径：

1. **分片非阻塞批量 Accept**（`gateway/proxy.k`）：多个 epoll Worker 无锁竞争批量接收连接。
2. **经形式化证明的单遍反走私守卫**（`gateway/http1_input.k` + `domain/verified_kernel.k`）：路由前由 `http1_framing_is_safe` 单遍检验 RFC 9112 帧边界，拦截 `TE+CL`、冲突双 `Content-Length`、非末尾 `chunked` 与 `obs-fold`。
3. **编译期 O(1) 快路径与扁平 RPN 路由 VM**（`gateway/router.k`）：加载或热重载时即将规则预编译为 O(1) 前缀/主机快路径或定长栈 RPN 字节码，彻底消除每请求字符串拆分与递归开销。
4. **线程本地优先 + 16 分片 Keep-Alive 连接池**（`gateway/http1_upstream.k`、`gateway/balancer.k`）：优先命中 Worker 本地空闲连接，其次访问 16 分片锁条带化连接池，配合 O(1) 加权均衡与被动错误摘除。
5. **零中断 `SIGHUP` 与文件监听热重载**：编译路由表、均衡器与 OpenSSL `SSL_CTX` 原子切换。重载基准测量新 HTTP 路由规则的生效时间。证书变更需要通过新的 TLS 握手单独验证。

## 交互式逐行架构导览

<!-- KFIK_SCROLLY_TOUR -->

下一步：深入了解 [全协议 L4/L7 数据面](protocols.md) 或打开 [6 组交互式原理实验室](interactive-labs.md)。

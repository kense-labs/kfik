# kfik

[English](README.md) | **简体中文**

`kfik` 是 Kense OS 的高性能公共流量入口与一体化控制面，采用 **K 语言（`klang v0.6.0`）** 按领域驱动设计（DDD）边界实现，并编译为单一原生 Linux 可执行文件。数据面完整支持 HTTP/1.1、HTTP/2（`h2`/`h2c`）、gRPC（流式与 Trailers）、WebSocket、SSE、L4 TCP（含 `HostSNI` TLS 透传）与 L4 UDP；同一二进制同时内置完整控制面子命令（`control`、`registry`、`witness`、`recovery`、`update`）。

> **发布状态（`v1.2.0`）**：`production-candidate`（[企业 GA 准入清单](docs/ops/enterprise-ga-checklist.md) · [企业能力矩阵](docs/ops/enterprise-capability-matrix.md)）。K 语言侧所有功能、形式化验证、双架构验收与 12/12 性能门禁已全部通过；三项外部运营门禁保持诚实开放（`published-long-soak`、`independent-security-review`、`production-adoption`）。

## Linux 安装

支持平台为 **Linux AMD64（`x86_64`）** 与 **Linux ARM64（`aarch64`）**。每个版本通过 GitHub Actions 自动发布 glibc 与全静态 musl 压缩包、`SHA256SUMS` 校验清单，以及发布至 GHCR 的多架构 OCI 镜像。

- [Linux 安装脚本](https://kense-labs.github.io/kfik/install.sh) · [GitHub Releases](https://github.com/kense-labs/kfik/releases)

```sh
# 安装最新已校验的 Linux 版本（默认静态 musl 二进制）
curl -fsSL https://kense-labs.github.io/kfik/install.sh | sh

# 或直接运行多架构 Alpine OCI 镜像
docker run --rm ghcr.io/kense-labs/kfik:1.2.0 --version
```

安装脚本会自动校验 SHA-256、压缩包结构与 `--version` 输出，并兼容历史版本归档；已安装的 `kfik` 亦可通过 `kfik update` 原子自升级。

## 构建与运行

Linux 构建与 CI 锁定 [K (`klang`) v0.6.0](https://github.com/kense-labs/klang/releases/tag/v0.6.0)（提交 `64a24db2dd6fc64986f5205272c460d676706bee`），并依赖 OpenSSL 3.2+（提供 `EVP_KDF` Argon2id，如 Debian Trixie 或 Alpine 3.24）、SQLite 3、zlib 与 libyaml。

```sh
# 1. 本地构建锁定的 K v0.6.0 编译器（或通过 K=/path/to/k 指定已有编译器）
git clone --depth 1 --branch v0.6.0 https://github.com/kense-labs/klang.git .tools/klang-0.6.0
test "$(git -C .tools/klang-0.6.0 rev-parse HEAD)" = 64a24db2dd6fc64986f5205272c460d676706bee
cmake -S .tools/klang-0.6.0 -B .tools/klang-0.6.0/build -DCMAKE_BUILD_TYPE=Release
cmake --build .tools/klang-0.6.0/build --parallel "$(nproc)"

# 2. 编译并启动 kfik
make build-release             # 生成可移植 -O3 二进制 build/kfik
# make build-native            # 可选：针对当前宿主机 CPU 调优的 build/kfik-native (-O3 --lto --cpu=native)
./build/kfik --version
./build/kfik validate --config deploy/gateway.acl
./build/kfik --config deploy/gateway.acl
```

也可以直接使用 Docker 构建可复现镜像：

```sh
docker build -f Dockerfile.musl -t kfik:musl .       # Alpine 3.24 全静态 musl 构建 -> scratch 镜像
docker build -f Dockerfile.debian -t kfik:debian .   # Debian Trixie glibc 镜像（OpenSSL 3.5+）
```

最小本地 ACL 配置示例（声明入口、路由与后端服务）：

```acl
entrypoints "web" { address = "127.0.0.1:8080" }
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

## 系统架构

```mermaid
flowchart LR
    Client[客户端] --> Gateway[kfik 网关数据面]
    Gateway -->|本地 ACL / 服务发现 / K8s 路由| Upstream[上游服务]
    Gateway -->|mTLS + 签名凭证| KStack[kstack 模型运行时]
    Control[kfik control 控制面] -->|策略快照与配额下发| Gateway
    Gateway -->|持久化用量事件| Control
    KStack -->|模型 Token 用量| Control
    Control <-->|审计回执与 age_v1 恢复点| Witness[kfik witness 见证节点]
```

### DDD 模块边界

- `domain/` — 纯 K 领域内核（零 SQLite、TLS、HTTP 或文件副作用）：规范化 JSON 序列化、编解码（hex/Base64/Bech32）、URN/摘要/UUID 校验与强类型审计事件。
- `gateway/` — 分片每线程 Edge Reactor、线程本地优先上游长连接池、主隧道双核不相交亲和性绑定、64 KiB 流水线 `splice` 与动态 4 核大流迁移、RFC 9113 HTTP/2 + HPACK、gRPC 流式与 Trailers、WebSocket、L4 TCP（`HostSNI` 透传）与 UDP NAT 中继、OpenSSL TLS/mTLS + SNI + ACME HTTP-01 + 零中断 `SIGHUP`/文件监听热重载、Knative/Box/Kubernetes 弹性伸缩、Redis RESP2 原子限流、OpenAI MaaS Token 计量、三阶段分离式 Prefill-Decode 推理调度、静态 LRU 托管、MCP 签名会话与 A2A Ed25519 任务票据。
- `control_plane/` — 多工作线程 SQLite WAL 控制面（`vault`、`releases`、`batch`、`identity`、`budgets`、`delegation`、哈希链 Ed25519 审计日志、实时副本同步）、OpenAPI/ACL/Rust/Go `registry` 契约编译器、独立 `witness` 服务以及 `flock` 围栏保护的 X25519 `age_v1` `recovery`。
- `native/` — 最小 C11 原生绑定，封装 Linux `epoll`/`splice`/信号、OpenSSL、SQLite 与 libyaml。
- `verification/` — 基于 Z3 SMT-LIB 的算术与边界不变量形式化验证（33 项证明 + 33 项变异检测）。

## 性能基准测试（Linux ARM64）

同机配对 Linux ARM64 实测（原始数据与校验见 [`reports/linux-20261214/tunnels/matrix105/`](reports/linux-20261214/tunnels/matrix105/paired.txt)，代理绑定 CPU 0–3、上游绑定 CPU 4–5、负载绑定 CPU 6–7；12 场景 × 3 轮换顺序共 108 组样本，100% 请求成功；K 版二进制 SHA-256 `0e259e34d0f157bd75b8111b2fa3f49f51a3063428967a6221e4e1ceb750d4b1`）：

执行 `python3 -B scripts/compare-results.py reports/linux-20261214/tunnels/matrix105 --paired --require-lead` **退出码 `0`（通过）**：K 语言版 `kfik` 在 **全部 12/12 个场景** 的中位吞吐与中位 P99 延迟上同时领先原 Rust 版 `kfik`（吞吐 **1.29×–2.47×**，同轮双赢 **32/36**）与 Traefik 3.8.1（吞吐 **1.11×–6.05×**，同轮双赢 **32/36**）：

| 场景 | K `kfik` (次/秒) | Rust `kfik` (次/秒) | Traefik 3.8.1 (次/秒) | K P99 (ms) | Rust P99 (ms) | Traefik P99 (ms) | 相对 Rust | 相对 Traefik |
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

### 扩展稳定性指标与实验室 Soak（Linux ARM64）

原始记录见 [`extended-metrics-soak.json`](reports/linux-20261214/tunnels/matrix105/extended-metrics-soak.json) 与 [`extended-metrics-zero-err.json`](reports/linux-20261214/tunnels/matrix105/extended-metrics-zero-err.json)：

- **冷启动时间（10 轮）**：P50 **2.88 ms**（min 2.52 ms，max 11.77 ms）。
- **`SIGHUP` 零中断热重载（16 并发持续压测下 5 次重载）**：P50 **0.89 ms**（max 1.06 ms），**109,647 / 109,647** 成功（**0** 错误）。
- **并发连接容量**：HTTP/1.1 `64 / 256 / 512 / 1,024` 并发 **0.0%** 错误率（`VmRSS` 14.1–21.2 MiB）；TCP `256 / 512 / 1,024` 并发 **100.0%** 成功（`VmRSS` 24.3–30.6 MiB）。
- **60 秒实验室 Soak（`envelope_status = "lab-soak"`）**：累计 **3,280,189** 请求，**0 KiB** RSS 漂移（`31,368 == 31,368 KiB`，`VmHWM 32,140 KiB`），**0** 文件描述符泄漏（`post_idle_fds = 41`）。

## Kense MaaS 与控制面

`kfik` 基于受管策略完成 Kense Key（Argon2id 与吊销新鲜度 fail-closed）鉴权，签发短时 Ed25519 服务凭证，并通过 mTLS 对接 `kstack` 模型运行时。一体化控制面（`kfik control`、`kfik registry`、`kfik witness`、`kfik recovery`）提供密钥生命周期管理、快照与配额发布、持久化用量采集、哈希链审计见证与加密恢复交接。

- [配对部署指南](deploy/kstack/README.md) · [实现方案](IMPLEMENTATION_PLAN.md) · [服务凭证契约](contracts/service-token-v1.schema.json) · [企业能力矩阵](docs/ops/enterprise-capability-matrix.md)

## 测试与验证

```sh
make formal                                         # 31 项 Z3 算术不变量证明 + 31 项变异检测
python3 -B scripts/prove-wire.py                    # 2 项 Wire Z3 证明 + 2 项变异检测
make test                                           # 全部 16 套 K 单元测试 + Python 与企业 GA 门禁
make e2e                                            # 全部 22 套实测端到端测试（含 21 阶段完整对等测试）
bash scripts/test-install.sh                        # Linux 安装脚本端到端测试
python3 -B scripts/check-enterprise-ga-status.py    # 版本与成熟度门禁校验
```

开源协议详见 [LICENSE](LICENSE)（MIT），安全漏洞报告流程见 [SECURITY.md](SECURITY.md)。

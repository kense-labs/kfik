<div align="center">

# kfik

**面向 Kense OS 的纯 K 语言（`klang`）高性能边缘网关、AI/MaaS 代理与一体化控制面。**

[![CI](https://github.com/kense-labs/kfik/actions/workflows/ci.yml/badge.svg)](https://github.com/kense-labs/kfik/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kense-labs/kfik)](https://github.com/kense-labs/kfik/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20AMD64%20%7C%20ARM64-lightgrey.svg)](https://github.com/kense-labs/kfik/releases)

[English](README.md) | **简体中文**

</div>

---

`kfik` 是采用纯 **K 语言（`klang v0.9.1+708db40`）** 按领域驱动设计（DDD）边界并结合三引擎形式化验证（`k verify --cross-check` + 实测 CBMC 6.6.0 + Z3/变异体证明）实现的单二进制边缘数据面与控制面。它原生支持 HTTP/1.1、HTTP/2（`h2`/`h2c`）、HTTP/3（RFC 9114 over QUIC RFC 9000 + QPACK RFC 9204）、gRPC（流式与 Trailers）、WebSocket、SSE、L4 TCP（含 `HostSNI` TLS 透传）与 L4 UDP，并在同一原生 Linux 可执行文件中内置完整控制面子命令（`control`、`registry`、`witness`、`recovery`、`update`）。

## 目录

- [核心特性](#核心特性)
- [快速开始](#快速开始)
- [命令行子命令](#命令行子命令)
- [系统架构](#系统架构)
- [性能基准测试](#性能基准测试)
- [Kense MaaS 与控制面](#kense-maas-与控制面)
- [源码编译与容器构建](#源码编译与容器构建)
- [测试与形式化验证](#测试与形式化验证)
- [成熟度与开放门禁](#成熟度与开放门禁)
- [安全反馈](#安全反馈)
- [开源协议](#开源协议)

## 核心特性

- **全协议高吞吐数据面**：支持非阻塞批量 accept 的分片每线程 Edge Reactor、线程本地优先 + 16 分片锁条带上游长连接池、主隧道双核不相交亲和性绑定、L1 缓存热路径隧道转发、128 KiB 流水线 `splice` 与动态 4 核大流迁移、RFC 9113 HTTP/2 + HPACK、纯 K RFC 9114 HTTP/3 + RFC 9204 QPACK（基于 OpenSSL 3.5+ QUIC，`SO_REUSEPORT` 多核扩展、双栈 `Alt-Svc`、SNI 与 `GOAWAY`）、gRPC 流式与 Trailers、WebSocket、SSE、L4 TCP（`HostSNI` TLS 透传）以及基于 Linux `recvmmsg`/`sendmmsg` 与二进制 peer key 的 L4 UDP NAT 中继。
- **零中断运维与边缘韧性**：OpenSSL 3.5+ TLS/mTLS 终结、多租户 SNI、ACME HTTP-01 自动证书、`SIGHUP` 与文件监听零中断热重载（路由、负载均衡器与 `SSL_CTX` 证书）、被动摘除与主动健康探测、熔断器、重试、故障转移、流量镜像、会话粘滞以及 Redis RESP2 原子限流。
- **AI / Kense MaaS 网关**：OpenAI 兼容请求解析（`/v1/chat/completions`、`/v1/completions`、`/v1/embeddings`、`/v1/models`）、JSON 与 SSE Token 计量、预扣 TPM 限流、KV-Cache `prompt_cache_key` 亲和调度、工作池调度、三阶段分离式 Prefill-Decode 推理编排、MCP 签名会话与 A2A Ed25519 任务票据。
- **一体化控制面**：多工作线程 SQLite 控制面、Argon2id Kense Key 鉴权与吊销新鲜度 fail-closed、三级预算控制、对接独立 `witness` 的 Ed25519 哈希链审计日志、OpenAPI/ACL/Rust/Go `registry` 契约编译器，以及 `flock` 围栏保护的 X25519 `age_v1` `recovery`。
- **原生 Linux 交付**：提供 Linux AMD64 / ARM64 的 glibc 与全静态 musl 校验归档、原子自升级 `kfik update`、Helm Chart 以及 GHCR 多架构 Alpine OCI 镜像。

## 快速开始

### 1. Linux 安装（AMD64 / ARM64）

```sh
# 安装最新已校验的 Linux 发布版（默认全静态 musl 二进制）
curl -fsSL https://kense-labs.github.io/kfik/install.sh | sh

# 验证安装结果
kfik --version
```

或直接运行多架构 OCI 镜像：

```sh
docker run --rm ghcr.io/kense-labs/kfik:1.5.2 --version
```

全部平台归档（`linux-x86_64`、`linux-arm64`、`linux-x86_64-musl`、`linux-arm64-musl`）与 `SHA256SUMS` 均发布于 [GitHub Releases](https://github.com/kense-labs/kfik/releases)。

### 2. 最小网关配置

将以下内容保存为 `gateway.acl`，即可将本地 `8080` 端口请求转发至 `9000` 端口上游服务：

```acl
entrypoints "web" {
  address = "127.0.0.1:8080"
}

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

### 3. 校验并启动

```sh
kfik validate --config gateway.acl
kfik --config gateway.acl
```

运行期间发送 `SIGHUP` 信号即可零中断热重载配置与 TLS 证书。

## 命令行子命令

| 子命令 | 说明 |
| --- | --- |
| `kfik [--config <path>]` | 启动边缘网关数据面及可选 Node API |
| `kfik validate --config <path>` | 校验 `.acl` 或 `.json` 网关配置 |
| `kfik config --config <path> [view]` | 以可读或 JSON 格式检查配置（`summary`、`entrypoints`、`routes`、`services`、`middlewares`、`providers`、`json`） |
| `kfik control --config <path>` | 启动内置 SQLite 控制面服务 |
| `kfik registry --config <path> --out <dir>` | 编译生成 OpenAPI 3.1、ACL 路由、Rust/Go SDK 与清单 |
| `kfik witness --config <path>` | 启动独立 Ed25519 审计见证节点 |
| `kfik recovery handoff \| restore ...` | 创建或恢复 `flock` 围栏保护的 X25519 `age_v1` 恢复归档 |
| `kfik update` | 自动校验 `SHA256SUMS` 并原子升级至最新 Linux 发布版 |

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

| 模块 | 职责说明 |
| --- | --- |
| `domain/` | 纯 K 领域内核（零 SQLite、TLS、HTTP 或文件副作用）：规范化 JSON、hex/Base64/Bech32 编解码、URN/摘要/UUID 校验、强类型审计事件 |
| `gateway/` | 并发纯 K 边缘数据面：分片 Reactor、HTTP/1.1、HTTP/2 + HPACK、gRPC、WebSocket、SSE、L4 TCP/UDP、TLS/SNI/ACME、中间件、Knative/Box/K8s 弹性伸缩、推理调度、静态 LRU 托管 |
| `control_plane/` | 解耦领域聚合与 SQLite 仓储（`vault`、`releases`、`batch`、`identity`、`budgets`、`delegation`、`audit`、`replicas`、`registry`、`witness`、`age_v1`、`recovery`） |
| `native/` | 最小 C11 原生绑定，封装 Linux `epoll`/`splice`/信号、OpenSSL 3.5+、SQLite 3、zlib 与 libyaml |
| `verification/` | 基于 Z3 SMT-LIB 的算术与边界不变量形式化证明与变异检测 |

## 性能基准测试

同机配对 Linux ARM64 实测（原始数据与校验见 [`reports/linux-20261214/tunnels/matrix105/`](reports/linux-20261214/tunnels/matrix105/paired.txt)）：代理绑定 CPU 0–3、上游绑定 CPU 4–5、负载绑定 CPU 6–7；12 场景 × 3 轮换顺序共 108 组样本，100% 请求成功（K 版二进制 SHA-256 `0e259e34d0f157bd75b8111b2fa3f49f51a3063428967a6221e4e1ceb750d4b1`）。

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

原始证据：[`extended-metrics-soak.json`](reports/linux-20261214/tunnels/matrix105/extended-metrics-soak.json) · [`extended-metrics-zero-err.json`](reports/linux-20261214/tunnels/matrix105/extended-metrics-zero-err.json)

| 指标项 | 实测结果 |
| --- | --- |
| 冷启动时间（10 轮） | P50 **2.88 ms**（min 2.52 ms，max 11.77 ms） |
| 历史实测 `SIGHUP` 后首个 HTTP 200 的耗时（16 并发、5 次信号，路由未变） | P50 **0.89 ms**（max 1.06 ms），**109,647 / 109,647** 成功（**0** 错误） |
| HTTP/1.1 并发连接容量（`64 / 256 / 512 / 1,024`） | 全档位 **0.0%** 错误率（`VmRSS` 14.1–21.2 MiB） |
| TCP 并发连接容量（`256 / 512 / 1,024`） | 全档位 **100.0%** 成功率（`VmRSS` 24.3–30.6 MiB） |
| 60 秒实验室 Soak（`envelope_status = "lab-soak"`） | 累计 **3,280,189** 请求，**0 KiB** RSS 漂移（`31,368 KiB`），**0** FD 泄漏（`post_idle_fds = 41`） |
| 600 秒实验室 Soak（深度优化后 Linux ARM64，`c=64`，`envelope_status = "lab-soak"`） | 累计 **85,973,370** 请求（**143,289 rps**，P99 **3.07 ms**，**0** 错误），**-7,172 KiB** RSS 漂移，**0** FD 泄漏（`c=1,024` 吞吐提升 30–52%、P99 降低 42%；对 Traefik 3.7.19 12/12 场景中位吞吐全领先） |
| 1,200 秒（20 分钟）实验室 Soak（`klang v0.8.5+7befd14` `-O3 --lto`，`c=64`，`envelope_status = "lab-soak"`） | 累计 **231,874,303** 请求（**193,228 rps**，P99 **2.03 ms**，**0** 错误），**-1,832 KiB** RSS 漂移（空闲回落 **9.5 MiB**），**0** FD 泄漏（`c=1,024` **153,886 rps** / P99 **18.59 ms**，+52.6% / -45.1%；对 Traefik 3.7.19 **12/12 吞吐与 12/12 P99 双维全领先**，32/36 同轮双赢） |
| 1,800 秒（30 分钟）实验室 Soak（`klang v0.8.5+7befd14` V21–V24、106 项双层形式化证明，`c=64`，`envelope_status = "lab-soak"`） | 累计 **323,428,493** 请求（**179,682 rps**，P99 **1.92 ms**，**0** 错误），**0.0 KiB** RSS 漂移（空闲 **11.6 MiB**，365 个采样点），**0** FD 泄漏（`post_idle_fds = 607`），冷启动 P50 **6.14 ms**；对 Traefik 3.7.19 达 **34/36** 同轮双赢（11/12 场景 3/3 满贯，全 12 场景吞吐 1.10×–2.38×，0 错误） |
| 2,700 秒（45 分钟）实验室 Soak（`klang v0.9.0+8365a60` V24、156 项双层形式化证明，`c=64`，`envelope_status = "lab-soak"`） | 累计 **254,393,121** 请求（**94,220 rps**，P99 **4.82 ms**，**0** 错误），**-652.0 KiB** RSS 漂移（空闲 **11.7 MiB**，547 个采样点），**0** FD 泄漏（`post_idle_fds = 97`），冷启动 P50 **6.15 ms**，`c=256/512/1024` 吞吐 **168.6k / 158.8k / 120.5k rps**（0 错误）；对 Traefik 3.7.19 实现 **`all_lead=True`**（**全 12/12 吞吐 1.54×–2.62× 与 12/12 P99 双维领先**，33/36 同轮双赢，0 错误） |
| `v1.4.0`（`klang v0.9.1+708db40`、204 项形式化证明 + 218 条实测 CBMC 6.6.0 断言、34 套端到端测试） | **60 秒 Soak**：累计 **14,041,593** 请求（**234,025 rps**，P99 **1.81 ms**，**0** 错误，**0.0 KiB** RSS 漂移）；`c=64/256/512/1024` 吞吐 **191.2k / 238.9k / 222.0k / 189.7k rps**（0 错误，RSS 14–19.4 MiB）；**12 协议 Traefik 3.7.19 实测**：**全 12/12 吞吐胜出**（1.09×–2.80×：`http1-small` **209.4k** 2.35×、`https-http2` **170.4k** 2.80×、`openai-stream` **181.6k** 2.46×、`websocket64` **678.0k** 1.25×、`tcp256` **670.7k** 1.12×、`udp64` **613.7k** 1.28×），**11/12 场景 3/3 满贯双赢**（33/36 轮，P99 降 **21.6%–43.0%**），RSS **16.6–33.4 MiB**（仅为 Traefik 的 1/4–1/8），0 错误 |
| `v1.5.0`（**HTTP/3 over QUIC**、232 项形式化证明 + 244 条实测 CBMC 6.6.0 断言、35 套端到端测试） | **HTTP/3 (QUIC) 3 轮同机对照 Traefik 3.7.19**（`16T×4S=64` 流）：中位 **57,821 rps**（`8T×8S` 峰值 **70,078 rps**）vs Traefik **33,713 rps**（**1.72×–1.92×** 吞吐，**3/3 满贯双赢**），P50 **0.836 ms**（**-44.9%**），P99 **4.51 ms**（**-34.9%**），RSS **26.0 MiB** vs **135.8 MiB**（**低 5.2×**），869,769 次请求 **0 错误**（**13/13** 全协议领先 Traefik） |

## Kense MaaS 与控制面

`kfik` 基于受管策略完成 Kense Key 鉴权，签发短时 Ed25519 服务凭证，并通过 mTLS 与 `kstack` 模型运行时协同工作。一体化控制面负责密钥生命周期、快照发布、配额下发、持久化用量采集、哈希链审计见证与加密恢复交接。

- [配对部署指南](deploy/kstack/README.md)
- [实现方案](IMPLEMENTATION_PLAN.md)
- [服务凭证契约](contracts/service-token-v1.schema.json)
- [企业能力矩阵](docs/ops/enterprise-capability-matrix.md)

## 源码编译与容器构建

Linux 编译与 CI 锁定 [K (`klang`) v0.9.1](https://github.com/kense-labs/klang)（提交 `708db40924734aa23f8a1e3bc5883991fbb9a800`，含 S-036 符号取模证明器与 Linux OpenSSL `SIGPIPE` 修复），依赖 OpenSSL 3.2+（提供 `EVP_KDF` Argon2id，如 Debian Trixie 或 Alpine 3.24）、SQLite 3、zlib、libyaml 和 Brotli 开发包（Debian 上为 `libbrotli-dev`）。HTTP/3 需要 OpenSSL 3.5+。SQLite 3.51.3 及以上请求 WAL 日志模式，更早版本请求 DELETE 模式。

```sh
# 1. 本地构建锁定的最新 K 编译器（或通过 K=/path/to/k 指定已有编译器）
git init .tools/klang-latest
git -C .tools/klang-latest fetch --depth 1 https://github.com/kense-labs/klang.git 708db40924734aa23f8a1e3bc5883991fbb9a800
git -C .tools/klang-latest checkout --detach FETCH_HEAD
cmake -S .tools/klang-latest -B .tools/klang-latest/build -DCMAKE_BUILD_TYPE=Release -DK_VERSION=v0.9.1
cmake --build .tools/klang-latest/build --parallel "$(nproc)"
export K="$PWD/.tools/klang-latest/build/k"

# 2. 编译 kfik
make build-release   # 生成可移植 -O3 --lto 二进制 build/kfik
make build-native    # 可选：针对当前宿主机 CPU 调优的 build/kfik-native (-O3 --lto --cpu=native)
```

可复现容器构建：

```sh
docker build -f Dockerfile.musl -t kfik:musl .       # Alpine 3.24 全静态 musl 构建 -> scratch 镜像
docker build -f Dockerfile.debian -t kfik:debian .   # Debian Trixie glibc 镜像（OpenSSL 3.5+）
```

## 测试与形式化验证

```sh
make verify-native                                  # 118 项 K 原生 `k verify --cross-check` 契约证明 / 236 条义务（builtin+Z3 + 冻结锁 + 离线证书 + claims）
make cbmc-verify                                    # 实测 CBMC 6.6.0 C11 有界模型检测（244/244 断言通过，0 失败，--unwind 17 --unwinding-assertions）
make bce-test                                       # 强制校验热路径 // bce:elide 边界检查消除注解（-O3 --lto）
make regression                                     # 本地控制面和传输回归，需 Python jsonschema、OpenSSL 和支持 HTTP/3 的 curl
make formal                                         # 116 项 Z3 算术不变量证明 + 118 项变异检测
python3 -B scripts/prove-wire.py                    # 2 项 Wire Z3 证明 + 2 项变异检测
make test                                           # 21 套 K 单元测试（含 HTTP/3 QPACK）+ Python 与企业 GA 门禁
make e2e                                            # 40 个端到端测试脚本（含真实 curl --http3-only QUIC、H2 CVE 防护、WebSocket 帧、OpenAI SSE 计量与 KV 亲和、SIGHUP 重载、HTTP/1 安全限额与 21 阶段对等）
bash scripts/test-install.sh                        # Linux 安装脚本端到端测试
python3 -B scripts/check-enterprise-ga-status.py    # 版本与成熟度门禁校验
```

## 成熟度与开放门禁

当前版本 `v1.5.2` 的成熟度声明为 **`production-candidate`**（[`release.json`](release.json) · [企业 GA 准入清单](docs/ops/enterprise-ga-checklist.md)）。在正式声明 Enterprise GA 前，以下三项外部运营门禁保持诚实开放：

1. `published-long-soak` — 外部 24 小时以上类生产长跑稳定性报告。
2. `independent-security-review` — 第三方独立安全审计签核。
3. `production-adoption` — 外部真实生产部署运行记录。

## 安全反馈

如发现安全漏洞，请按照 [SECURITY.md](SECURITY.md) 中的流程负责任地披露。

## 开源协议

本项目基于 **MIT License** 开源，完整条款请参见 [LICENSE](LICENSE)。

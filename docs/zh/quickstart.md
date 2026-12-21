# 5 分钟快速上手

在 5 分钟内将 `kfik` v1.4.0 部署到 Linux AMD64 或 ARM64 主机，支持经过 `SHA256SUMS` 校验的全静态 musl 二进制与多架构 OCI 容器。

## 1. 在 Linux（AMD64 / ARM64）一键安装

```sh
# 自动下载并校验 SHA256SUMS，默认安装全静态 musl 单二进制
curl -fsSL https://kense-labs.github.io/kfik/install.sh | sh

# 验证版本与提交哈希
kfik --version
```

或直接运行 GHCR 多架构镜像（支持 `linux/amd64` 与 `linux/arm64`）：

```sh
docker run --rm ghcr.io/kense-labs/kfik:1.4.0 --version
```

完整发布归档（`linux-x86_64`、`linux-arm64`、`linux-x86_64-musl`、`linux-arm64-musl`）与 `SHA256SUMS` 托管于 [GitHub Releases](https://github.com/kense-labs/kfik/releases)。

## 2. 编写最小 `gateway.acl`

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

## 3. 校验、检视并启动

```sh
# 静态配置校验（规则或上游非法时非零退出）
kfik validate --config gateway.acl

# 检视编译后的入口、路由与上游服务视图
kfik config --config gateway.acl summary

# 启动边缘数据面（冷启动 P50 仅 6.15 ms）
kfik --config gateway.acl
```

向进程发送 `SIGHUP` 即可热重载配置与 TLS 证书而不中断活跃连接（实测 16 并发下 P50 重载仅 **0.89 ms**，**0 错误**）。

## 4. 核心 CLI 子命令

| 命令 | 用途 |
| --- | --- |
| `kfik [--config <path>]` | 启动边缘数据面及可选 Node API |
| `kfik validate --config <path>` | 校验 `.acl` 或 `.json` 网关配置 |
| `kfik config --config <path> [view]` | 检视 `summary`、`entrypoints`、`routes`、`services`、`middlewares`、`providers`、`json` |
| `kfik control --config <path>` | 启动内置 SQLite WAL 控制面服务 |
| `kfik registry --config <path> --out <dir>` | 编译生成 OpenAPI 3.1、ACL 路由、Rust/Go SDK 与清单 |
| `kfik witness --config <path>` | 运行独立 Ed25519 哈希链审计见证进程 |
| `kfik recovery handoff \| restore ...` | 创建或恢复 `flock` 围栏 X25519 `age_v1` 加密灾备归档 |
| `kfik update` | 原子下载、校验 `SHA256SUMS` 并自更新至最新 Linux 版本 |

## 5. 从源码构建（`klang v0.9.1`）

```sh
# 1. 构建锁定的 K 编译器（v0.9.1, commit 708db40924734aa23f8a1e3bc5883991fbb9a800）
git init .tools/klang-latest
git -C .tools/klang-latest fetch --depth 1 https://github.com/kense-labs/klang.git 708db40924734aa23f8a1e3bc5883991fbb9a800
git -C .tools/klang-latest checkout --detach FETCH_HEAD
cmake -S .tools/klang-latest -B .tools/klang-latest/build -DCMAKE_BUILD_TYPE=Release -DK_VERSION=v0.9.1
cmake --build .tools/klang-latest/build --parallel "$(nproc)"

# 2. 构建可移植 -O3 --lto 发布二进制
make K=.tools/klang-latest/build/k build-release

# 或直接构建容器镜像
docker build -f Dockerfile.musl -t kfik:musl .
docker build -f Dockerfile.debian -t kfik:debian .
```

下一步：阅读 [架构设计与 DDD 边界](architecture.md) 或体验 [6 组交互式原理实验室](interactive-labs.md)。

# 5-Minute Quick Start

Deploy `kfik` v1.3.0 on Linux AMD64 or ARM64 in under five minutes using either the checksum-verified static binary or the multi-architecture OCI container.

## 1. Install on Linux (AMD64 / ARM64)

```sh
# Installs the latest verified static musl binary (SHA256SUMS checked)
curl -fsSL https://kense-labs.github.io/kfik/install.sh | sh

# Verify version & commit
kfik --version
```

Prefer containers? Pull the multi-arch GHCR image (`linux/amd64` + `linux/arm64`):

```sh
docker run --rm ghcr.io/kense-labs/kfik:1.3.0 --version
```

Release archives (`linux-x86_64`, `linux-arm64`, `linux-x86_64-musl`, `linux-arm64-musl`) and `SHA256SUMS` are published on [GitHub Releases](https://github.com/kense-labs/kfik/releases).

## 2. Create a Minimal `gateway.acl`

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

## 3. Validate, Inspect & Start

```sh
# Static schema & semantic check (exits non-zero on invalid rules or targets)
kfik validate --config gateway.acl

# Inspect compiled routes, services, and entrypoints
kfik config --config gateway.acl summary

# Launch the edge data plane (cold start P50: 6.15 ms)
kfik --config gateway.acl
```

Send `SIGHUP` to reload configuration and TLS certificates without dropping active connections (measured **0.89 ms** P50 reload with **0 errors** under load).

## 4. Core CLI Subcommands

| Command | Purpose |
| --- | --- |
| `kfik [--config <path>]` | Start the edge data plane and optional Node API |
| `kfik validate --config <path>` | Validate an `.acl` or `.json` gateway config |
| `kfik config --config <path> [view]` | Inspect `summary`, `entrypoints`, `routes`, `services`, `middlewares`, `providers`, or `json` |
| `kfik control --config <path>` | Run the integrated SQLite WAL control-plane server |
| `kfik registry --config <path> --out <dir>` | Emit OpenAPI 3.1, ACL routers, Rust/Go SDKs, and manifest |
| `kfik witness --config <path>` | Run the independent Ed25519 audit witness |
| `kfik recovery handoff \| restore ...` | Create or restore `flock`-fenced X25519 `age_v1` recovery archives |
| `kfik update` | Atomically download, verify (`SHA256SUMS`), and install the latest Linux release |

## 5. Build from Source (`klang v0.9.0`)

```sh
# 1. Build the pinned K compiler (v0.9.0, commit 8365a606736561cb3c177ac435d508b4cc4114f4)
git init .tools/klang-latest
git -C .tools/klang-latest fetch --depth 1 https://github.com/kense-labs/klang.git 8365a606736561cb3c177ac435d508b4cc4114f4
git -C .tools/klang-latest checkout --detach FETCH_HEAD
cmake -S .tools/klang-latest -B .tools/klang-latest/build -DCMAKE_BUILD_TYPE=Release -DK_VERSION=v0.9.0
cmake --build .tools/klang-latest/build --parallel "$(nproc)"

# 2. Build portable -O3 --lto release binary
make K=.tools/klang-latest/build/k build-release

# Or build container images directly
docker build -f Dockerfile.musl -t kfik:musl .
docker build -f Dockerfile.debian -t kfik:debian .
```

Next: explore [Architecture & DDD Boundaries](architecture.md) or try the [6 Interactive Internals Labs](interactive-labs.md).

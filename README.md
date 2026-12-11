# kfik

`kfik` is the public traffic entry point for Kense OS. The Rust data plane supports HTTP, gRPC, WebSocket, SSE, TCP, and UDP. It validates and applies managed snapshots atomically. In standalone mode it serves routes from local ACL configuration.

## Install on Linux

The supported platforms are Linux AMD64 and ARM64. Releases provide glibc and musl archives plus a multi-architecture OCI image. The same `kfik` binary runs the gateway and control-plane subcommands. [Linux installer](https://kense-labs.github.io/kfik/install.sh) · [GitHub Releases](https://github.com/kense-labs/kfik/releases)

The installer verifies historical Linux archives and installs the executable as `kfik`.

## Build and run

```sh
cargo build --locked --bin kfik
./target/debug/kfik --version
./target/debug/kfik validate --config gateway.acl
./target/debug/kfik --config gateway.acl
```

A local ACL needs an entrypoint, a router, and a service. This example binds the gateway to loopback and forwards requests to a locally running upstream on port 9000.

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

## Architecture

```mermaid
flowchart LR
    Client[Client] --> Gateway[kfik gateway]
    Gateway -->|Local ACL routes| Upstream[Upstream service]
    Gateway -->|Signed credential over mTLS| KStack[kstack model runtime]
    Control[kfik control] -->|Policy snapshots and allowances| Gateway
    Gateway -->|Usage events| Control
    KStack -->|Model token usage| Control
    Control <-->|Audit receipts and recovery checkpoints| Witness[kfik witness]
```

## Kense MaaS

`kfik` validates Kense Keys against managed policy and issues a short-lived credential for the selected service. `kstack` runs models and selects a replica within the deployment named in that credential. It verifies the credential and the gateway's mTLS identity on its private listener.

The platform control plane (built into `kfik` via `kfik control`, `kfik registry`, `kfik witness`, and `kfik recovery`) creates and revokes Keys, publishes replica snapshots and allowances, and receives idempotent gateway and MaaS usage events. The paired deployment runs the proxy, control plane, and `kstack` as separate services from the matched images. New schemas, token types, and Kubernetes metadata use the `kfik` name. The gateway and control plane accept previous identifiers when reading stored data and requests from existing integrations. [Paired deployment](deploy/kstack/README.md) · [Implementation plan](IMPLEMENTATION_PLAN.md) · [Service-token contract](contracts/service-token-v1.schema.json)

## Testing

```sh
cargo fmt --all -- --check
cargo test --locked --lib --bins --tests
```

`cargo build --locked --bin kfik` produces the unified `kfik` binary under `target/debug/kfik` used for both the data plane and control-plane subcommands. The paired suite exercises chat, text completions, embeddings, Files and Batches with a local test engine, two gateway replicas, and a `kfik control` process. It also verifies MCP 2025-11-25 and A2A JSON-RPC through the pinned Python SDKs.

```sh
(cd ../kstack && go build -o ../kfik/target/debug/kstack ./cmd/gpuworks)
(cd ../kstack && go build -o ../kfik/target/debug/fleet-host ./test/l2/cmd/fleet-host)
uv run tests/kstack_maas_transport.py \
  --kfik target/debug/kfik \
  --kstack target/debug/kstack \
  --fleet-host target/debug/fleet-host
```

The paired suite covers legacy key cutover and shutdown of the old `/v1` entry. A native Apple Silicon run also verifies inference and token settlement with actual weights. [Client migration](deploy/kstack/README.md#migrate-existing-kstack-clients) · [Real model test](benchmarks/README.md#apple-silicon-with-actual-model-weights)

With Docker running, verify shared rate limiting and recovery across two gateway processes:

```sh
cargo build --locked --bin kfik --features redis
python3 tests/redis_restart_e2e.py target/debug/kfik
```

See [LICENSE](LICENSE) for the MIT license.

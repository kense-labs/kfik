# Dedicated hardware long soak

The `Dedicated hardware long soak` workflow is a manual evidence collector. It
does not change `release.json` and it does not close the
`published-long-soak` gate automatically.

## Runner contract

The workflow is intentionally restricted to a self-hosted runner with the
fixed labels `self-hosted`, `linux` and `kfik-dedicated-soak`. The operator must
provision the following executable files on every accepted runner.

| Path | Purpose |
| --- | --- |
| `/opt/kfik-soak/kfik` | The candidate Kfik binary |
| `/opt/kfik-soak/protocol_benchmark_upstream` | The HTTP and TCP benchmark upstream |
| `/opt/kfik-soak/tcp_load` | The TCP load generator |
| `/opt/kfik-soak/oha` | The HTTP/1.1 load generator |

The repository or organization secrets below are required. The workflow checks
each digest before starting any traffic.

- `KFI_SOAK_HARDWARE_ID`
- `KFI_SOAK_KFIK_SHA256`
- `KFI_SOAK_UPSTREAM_SHA256`
- `KFI_SOAK_LOAD_SHA256`
- `KFI_SOAK_OHA_SHA256`

The selected architecture must match `RUNNER_ARCH`. The default duration is
86400 seconds. Shorter runs are rejected before any process starts.

## Evidence and review

The workflow records the runner architecture, a hash of the hardware identity,
input binary digests, system identity, RSS and file-descriptor samples, request
counts, latency, error counts and a `SHA256SUMS` file. Dedicated envelopes use
the `dedicated-hardware-long-soak` status only after the 24-hour duration,
request-error, RSS-drift and FD-drift checks pass.

The artifact still needs human review and an independent signed attestation
before the `published-long-soak` row in
[`enterprise-ga-checklist.md`](enterprise-ga-checklist.md) can be changed.
Do not copy a lab-soak artifact into the dedicated-hardware gate.

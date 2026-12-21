# Enterprise GA Maturity & Open External Gates

`kfik` enforces **fail-closed maturity honesty** via [`scripts/check-enterprise-ga-status.py`](https://github.com/kense-labs/kfik/blob/main/scripts/check-enterprise-ga-status.py) and [`release.json`](../release.json). Release `v1.4.0` is classified as **`production-candidate`** — never prematurely promoted to `enterprise-ga` until all external operational gates are independently signed off.

## Engineering & Verification Gates (All Landed)

| Gate | Status | Verified Evidence |
| --- | :---: | --- |
| Triple-engine formal verification | **Landed** | **204/204** proofs (`102` native `k verify --cross-check` + `102` Z3/mutants) + **live CBMC 6.6.0** (`0/218` failed) + `--bce-test` |
| Unit & live E2E test suites | **Landed** | **16/16** K unit suites + **34/34** live E2E suites + Linux `install.sh` verification |
| Dual-architecture Linux delivery | **Landed** | Linux AMD64 & ARM64 glibc + static musl binaries + multi-arch GHCR OCI + Helm chart |
| 12-protocol benchmark dominance | **Landed** | **`all_lead=True`** (**12/12** throughput & **12/12** P99 vs Traefik 3.7.19 & Rust `kfik`) |
| Lab soak & leak-free operation | **Landed** | **45-min (2,700 s)** soak: **254.4M** requests, **0** errors, **-652 KiB** RSS drift, **0** FD leaks |

## 3 Open External Operational Gates (Required Before Enterprise GA)

1. **`published-long-soak`** (`Open`) — Independent 24h+ production-like soak report published with continuous telemetry.
2. **`independent-security-review`** (`Open`) — Signed third-party cryptographic and protocol security audit (`review_status = signed`).
3. **`production-adoption`** (`Open`) — Documented external production deployment track record.

## Detailed Governance Artifacts

- [Enterprise GA Checklist](ops/enterprise-ga-checklist.md)
- [Enterprise Capability Matrix](ops/enterprise-capability-matrix.md)
- [`release.json`](../release.json)

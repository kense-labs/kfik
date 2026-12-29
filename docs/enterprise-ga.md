# Enterprise GA Maturity & Open External Gates

`kfik` enforces **fail-closed maturity honesty** via [`scripts/check-enterprise-ga-status.py`](https://github.com/kense-labs/kfik/blob/main/scripts/check-enterprise-ga-status.py) and [`release.json`](../release.json). Release `v1.5.2` is classified as **`production-candidate`** — never prematurely promoted to `enterprise-ga` until all external operational gates are independently signed off.

## Engineering & Verification Gates (All Landed)

| Gate | Status | Verified Evidence |
| --- | :---: | --- |
| Triple-engine formal verification | **Landed** | **236/236** proofs (`118` native `k verify --cross-check` + `118` Z3 proofs) + **live CBMC 6.6.0** (`0/244` failed) + `--bce-test` |
| Unit & live E2E test suites | **Landed** | **21** K unit suites + **3** Python test programs + **40** live E2E suites (incl. real `curl --http3-only` QUIC) + Linux `install.sh` verification |
| Dual-architecture Linux delivery | **Landed** | Linux AMD64 & ARM64 glibc + static musl binaries + multi-arch GHCR OCI + Helm chart |
| 13-protocol benchmark dominance | **Landed** | **`all_lead=True`** (**13/13** throughput & **36/39** dual-win rounds incl. HTTP/3 `1.72×` vs Traefik 3.7.19) |
| Lab soak & leak-free operation | **Landed** | **45-min (2,700 s)** soak: **254.4M** requests, **0** errors, **-652 KiB** RSS drift, **0** FD leaks |

## 3 Open External Operational Gates (Required Before Enterprise GA)

1. **`published-long-soak`** (`Open`) — Independent 24h+ production-like soak report published with continuous telemetry.
2. **`independent-security-review`** (`Open`) — Signed third-party cryptographic and protocol security audit (`review_status = signed`).
3. **`production-adoption`** (`Open`) — Documented external production deployment track record.

## Detailed Governance Artifacts

- [Enterprise GA Checklist](ops/enterprise-ga-checklist.md)
- [Enterprise Capability Matrix](ops/enterprise-capability-matrix.md)
- [`release.json`](../release.json)

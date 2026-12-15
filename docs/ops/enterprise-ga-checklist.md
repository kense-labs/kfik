# kfik (K Implementation) Enterprise GA Checklist

<!-- enterprise-ga: maturity=production-candidate -->
<!-- enterprise-ga: review_status=unsigned -->
<!-- enterprise-ga: adoption_status=template -->

Current maturity: **`production-candidate`** (NOT `enterprise-ga`).
Promotion to `enterprise-ga` is fail-closed: all gates below must be `Landed` with verifiable repository evidence and signed external attestations before `release.json` or any documentation may claim `enterprise-ga`.

| Gate | Status | Evidence |
| --- | --- | --- |
| Formal arithmetic & wire invariants | Landed | `Makefile` (`make formal`, 31/31 Z3 proofs + 31/31 mutations), `scripts/prove-wire.py` (2/2) |
| Unit & fault-injection suites | Landed | `Makefile` (`make test`: 16/16 K suites + `tests/compare_results_test.py` + `tests/enterprise_ga_status_test.py`) |
| Native E2E & Rust parity suites | Landed | `Makefile` (`make e2e-native`: 22/22 suites incl. `tests/e2e_parity.sh` 21/21) |
| Dual-architecture Linux verification (ARM64 + AMD64) | Landed | Linux ARM64 & AMD64 native builds (`build/kgateway`, `build/kgateway-native`) + functional E2E |
| Enterprise capability evidence matrix | Landed | `docs/ops/enterprise-capability-matrix.md` |
| Fail-closed Enterprise GA status verifier | Landed | `scripts/check-enterprise-ga-status.py`, `tests/enterprise_ga_status_test.py`, `release.json` |
| Dedicated-hardware published long soak (`published-long-soak`) | Open | Requires >=24h dedicated-hardware soak envelope with RSS/FD drift bounds; local lab soak does not close this gate |
| Independent security review (`independent-security-review`) | Open | Requires signed external security audit (`review_status=signed`) |
| Production adoption (`production-adoption`) | Open | Requires verified production deployment case study (`adoption_status=complete`) |

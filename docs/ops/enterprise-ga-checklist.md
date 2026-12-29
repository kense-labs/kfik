# kfik (K Implementation) Enterprise GA Checklist

<!-- enterprise-ga: maturity=production-candidate -->
<!-- enterprise-ga: review_status=unsigned -->
<!-- enterprise-ga: adoption_status=template -->

Current maturity: **`production-candidate`** (NOT `enterprise-ga`).
Promotion to `enterprise-ga` is fail-closed: all gates below must be `Landed` with verifiable repository evidence and signed external attestations before `release.json` or any documentation may claim `enterprise-ga`.

| Gate | Status | Evidence |
| --- | --- | --- |
| Formal arithmetic, native K contract & wire invariants | Landed | `Makefile` (`make verify-native`: 118/118 `k verify --cross-check --stats` builtin+Z3 proofs / 236 obligations + `--check-freeze` + `--verify-cert`; `make cbmc-verify`: live CBMC 6.6.0 `--unwind 17 --unwinding-assertions` 0/244 failed; `make formal`: 116 Z3 proofs + 118 negative controls), `scripts/prove-wire.py` (2/2), `make bce-test` |
| Unit & fault-injection suites | Landed | `Makefile` (`make test`: 21 K suites incl. `tests/h3_test.k` + `tests/compare_results_test.py` + `tests/enterprise_ga_status_test.py` + `tests/delivery_contract.py`) |
| Native E2E & Rust parity suites | Landed | `Makefile` (`make e2e` / `make e2e-native`: 40 scripts incl. `tests/http3_quic_e2e.py`, `tests/h2_protocol_abuse_and_goaway_e2e.py`, `tests/websocket_fragment_and_ping_e2e.py`, `tests/openai_sse_metering_and_kv_e2e.py`, `tests/sighup_live_multiplex_reload_e2e.py`, `tests/http1_security_limits_e2e.py`, `tests/high_concurrency_capacity.py`, `tests/multi_conn_direct_grpc.py`, `tests/compiled_router_and_smuggling.py`, `tests/tls_sni_passthrough_e2e.py`, `tests/h2_coalesced_and_flow_e2e.py`, `tests/resilience_and_ratelimit_e2e.py`, `tests/control_plane_budget_delegation_e2e.py`, and `tests/e2e_parity.sh` 21/21) |
| Dual-architecture Linux verification (ARM64 + AMD64) | Landed | Linux ARM64 & AMD64 native builds (`build/kfik`, `build/kfik-native`, static musl) + functional E2E |
| Enterprise capability evidence matrix | Landed | `docs/ops/enterprise-capability-matrix.md` |
| Fail-closed Enterprise GA status verifier | Landed | `scripts/check-enterprise-ga-status.py`, `tests/enterprise_ga_status_test.py`, `release.json` |
| Dedicated-hardware published long soak (`published-long-soak`) | Open | Requires >=24h dedicated-hardware soak envelope with RSS/FD drift bounds; local lab soak does not close this gate |
| Independent security review (`independent-security-review`) | Open | Requires signed external security audit (`review_status=signed`) |
| Production adoption (`production-adoption`) | Open | Requires verified production deployment case study (`adoption_status=complete`) |

## External attestation schema

When an external gate changes to `Landed`, `release.json` must add an
`external_attestations` object for that gate. Each entry contains a non-empty
`evidence` list of repository paths, a non-empty `signer`, and a status that
matches the gate. The long-soak entry also requires `dedicated_hardware=true`
and `duration_hours` of at least 24. The status verifier checks these fields and
the referenced files before accepting a closed external gate.

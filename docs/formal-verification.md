# Formal Verification (236/236 Proofs, Live CBMC 6.6.0 & BCE)

`kfik` enforces **triple-engine mathematical formal verification** on every CI run and release tag — proving safety, anti-smuggling framing, HTTP/2 CVE flood guards, HTTP/3 (RFC 9114) / QUIC varint / QPACK bounds, WebSocket RFC 6455 bounds, OpenAI metering, budget conservation, and monotonic delegation narrowing with **zero skipped obligations**.

![Formal Verification Matrix](diagrams/svg/formal-verification-matrix.svg)

## Verification Summary (`klang v0.9.1+708db40`)

| Engine | Scope & Command | Verified Result | Artifacts |
| --- | --- | --- | --- |
| **Engine 1 · Native K** | `k verify --cross-check --stats` (`builtin` + `Z3`) on `domain/verified_kernel.k` | **118 / 118 functions** (236 obligations), `disagreements=0`, `vacuous=0`, `weak_spec=0`, `assumed_ffi=[]` | `verification/kfik.verify.lock`, `verification/kfik.cert.json`, `verification/kfik.sarif.json`, `verification/smt2/` |
| **Engine 2 · Live CBMC 6.6.0** | `make cbmc-verify` (`cbmc --signed-overflow-check --bounds-check --pointer-check --div-by-zero-check --unwind 17 --unwinding-assertions`) | **0 of 244 assertions failed** (`VERIFICATION SUCCESSFUL`) | `verification/kfik_bmc.c` |
| **Engine 3 · Gateway Z3** | `verification/prove.py` + `verification/mutations.py` | **116 / 116** invariants proved & **118 / 118** negative controls detected | `verification/prove.py`, `verification/mutations.py` |
| **Engine 3 · Wire Z3** | `scripts/prove-wire.py` | **2 / 2** wire framing proofs & **2 / 2** mutants detected | `scripts/prove-wire.py` |
| **Compiler BCE Gate** | `k build -O3 --lto --bce-test` | **100% PASS** (`bce-test: all annotations verified`) | `Makefile` (`bce-test`) |
| **Total Formal Proofs** | Combined Triple-Engine | **236 / 236 PROVED + 244 / 244 CBMC** | Verified on Linux AMD64 & ARM64 CI |

## What Is Mathematically Proved?

1. **HTTP/1.1 Anti-Smuggling & Wire Framing (`http1_framing_is_safe`, `http1_chunk_accum_checked`)**: Simultaneous `Transfer-Encoding` + `Content-Length`, conflicting duplicate `Content-Length`, non-final `chunked`, and `obs-fold` headers are provably rejected fail-closed.
2. **HTTP/2 Flow-Control Windows & Frame Limits (`h2_window_consume`, `h2_window_replenish`, `h2_frame_payload_in_bounds`)**: No signed 64-bit overflow or negative window underflow across RFC 9113 `<= 2^31 - 1` window updates.
3. **Compiled Router & Bounds Safety**: RPN stack pointer bounds (`0 <= sp <= 32`) and fast-path prefix lengths never index out of bounds (`// bce:elide` verified by `--bce-test`).
4. **TLS SNI Parsing & L4 Worker Spill**: ClientHello SNI offset arithmetic stays strictly within packet bounds; worker spill selection always lands inside `[0, 3]`.
5. **Control-Plane Budget Conservation & Delegation Narrowing**: Tenant/project/env request-unit reservations never overflow or overdraw; child delegations strictly narrow parent TTL and model scopes.

## Reproduce Locally

```sh
make verify-native                     # 118/118 k verify --cross-check + freeze lock + offline cert + claims
make cbmc-verify                       # Live CBMC 6.6.0 (--unwind 17 --unwinding-assertions -> 0/244 failed)
make bce-test                          # Verify hot-path // bce:elide annotations under -O3 --lto
make formal                            # 116 Z3 proofs + 118 negative controls
python3 -B scripts/prove-wire.py       # 2 wire Z3 proofs + 2 mutation checks
```

Replay illustrative examples in the [Interactive Internals Labs](interactive-labs.md).

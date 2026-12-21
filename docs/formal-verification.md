# Formal Verification (156/156 Proofs, C11 BMC & BCE)

`kfik` enforces **dual-layer mathematical formal verification** on every CI run and release tag — proving safety, anti-smuggling framing, HTTP/2 flow control, budget conservation, and monotonic delegation narrowing with **zero skipped obligations**.

![Formal Verification Matrix](diagrams/svg/formal-verification-matrix.svg)

## Verification Summary (`klang v0.9.0+8365a60`)

| Layer | Engine & Scope | Verified Result | Artifacts |
| --- | --- | --- | --- |
| **Layer 1 · Native K** | `k verify --cross-check --stats` (`builtin` + `Z3`) on `domain/verified_kernel.k` | **74 / 74 functions** (148 obligations), `disagreements=0`, `vacuous=0`, `weak_spec=0`, `assumed_ffi=[]` | `verification/kfik.verify.lock`, `verification/kfik.cert.json`, `verification/kfik.sarif.json`, `verification/smt2/` |
| **C11 BMC Harness** | `k verify --emit-bmc` + `cc -std=c11 -fsyntax-only` | **68 functions** emitted & C11 syntax-verified for CBMC / ESBMC | `verification/kfik_bmc.c` |
| **Layer 2 · Gateway Z3** | `verification/prove.py` + `verification/mutations.py` | **80 / 80** invariants proved & **80 / 80** mutants detected | `verification/prove.py`, `verification/mutations.py` |
| **Layer 2 · Wire Z3** | `scripts/prove-wire.py` | **2 / 2** wire framing proofs & **2 / 2** mutants detected | `scripts/prove-wire.py` |
| **Compiler BCE Gate** | `k build -O3 --lto --bce-test` | **100% PASS** (`bce-test: all annotations verified`) | `Makefile` (`bce-test`) |
| **Total Formal Proofs** | Combined Layer 1 + Layer 2 | **156 / 156 PROVED** | Verified on Linux AMD64 & ARM64 CI |

## What Is Mathematically Proved?

1. **HTTP/1.1 Anti-Smuggling & Wire Framing (`http1_framing_is_safe`, `http1_chunk_size_valid`)**: Simultaneous `Transfer-Encoding` + `Content-Length`, conflicting duplicate `Content-Length`, non-final `chunked`, and `obs-fold` headers are provably rejected fail-closed.
2. **HTTP/2 Flow-Control Windows & Frame Limits (`h2_window_deduct`, `h2_window_add`, `h2_frame_len_valid`)**: No signed 64-bit overflow or negative window underflow across RFC 9113 `<= 2^31 - 1` window updates.
3. **Compiled Router & Bounds Safety**: RPN stack pointer bounds (`0 <= sp <= 32`) and fast-path prefix lengths never index out of bounds (`// bce:elide` verified by `--bce-test`).
4. **TLS SNI Parsing & L4 Worker Spill**: ClientHello SNI offset arithmetic stays strictly within packet bounds; worker spill selection always lands inside `[0, 3]`.
5. **Control-Plane Budget Conservation & Delegation Narrowing**: 3-tier Org/Team/Key TPM reservations never overflow or overdraw; child delegations strictly narrow parent TTL and model scopes.

## Reproduce Locally

```sh
make verify-native                     # 74/74 k verify --cross-check + freeze lock + offline cert + claims
make emit-bmc                          # Emit 68-fn verification/kfik_bmc.c & C11 syntax check
make bce-test                          # Verify hot-path // bce:elide annotations under -O3 --lto
make formal                            # 80 Z3 proofs + 80 mutation checks
python3 -B scripts/prove-wire.py       # 2 wire Z3 proofs + 2 mutation checks
```

Interact with the proof gate live in the [Interactive Internals Labs](interactive-labs.md).

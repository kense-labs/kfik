# Interactive Internals Labs (6 Live Simulators)

Explore the exact mechanics behind `kfik`'s performance, anti-smuggling guarantees, and formal verification directly in your browser — zero external dependencies, running locally in KUI.

## 1. Compiled O(1) Fast-Path & Flat RPN Router VM

Type any request path or host (or click a preset) to see when `gateway/router.k` takes the O(1) fast path versus evaluating flat RPN bytecode with zero heap allocations.

<!-- KFIK_LAB:router_vm -->

## 2. Single-Pass HTTP/1.1 Anti-Smuggling Framing Guard

Inject real RFC 9112 smuggling payloads (`TE+CL`, conflicting dual `Content-Length`, non-final `chunked`, `obs-fold`) to see how `http1_framing_is_safe` blocks every variant fail-closed.

<!-- KFIK_LAB:http1_smuggling -->

## 3. HTTP/2 Single-Write Coalescing & Flow Window

Compare `kfik`'s single-write `HEADERS + DATA + TRAILERS` coalescer (`gateway/h2_relay.k`) against naive 3-write flushing and watch automatic `WINDOW_UPDATE` replenishment.

<!-- KFIK_LAB:h2_coalesce -->

## 4. L4 4-Worker Balanced Spill & 128 KiB Splice

Add concurrent TCP/WebSocket connections to watch parity pinning up to `primary_cap = 48`, automatic balanced spill across all 4 workers, and 128 KiB zero-copy Linux `splice(2)` promotion.

<!-- KFIK_LAB:tunnel_batch -->

## 5. `k verify --cross-check` Dual-Solver 3-Phase Proof Gate

Replay four teaching examples covering a valid contract, vacuous preconditions, a weak specification and the HTTP/2 window limit. The result of `2147483647 + 1` exceeds that protocol limit and still fits in `i64`. Run `make verify-native` to check the actual contracts in `domain/verified_kernel.k`.

<!-- KFIK_LAB:k_verify_gate -->

## 6. Control-Plane 3-Tier Budget Conservation & Delegation Narrowing

Test tenant → project → env request-unit reservations in a teaching simulation, child delegation scope escalation attempts, and fail-closed revocation freshness checks (`control_plane/budgets.k`, `control_plane/delegation.k`).

<!-- KFIK_LAB:budget_delegation -->

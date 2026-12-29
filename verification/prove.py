"""Check arithmetic guards extracted from the K gateway with Z3 (SMT-LIB)."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1] / "gateway"
MAX_I64 = 2**63 - 1
MAX_U64 = 2**64 - 1


class Counterexample(RuntimeError):
    pass


def extract(file, pattern):
    path = ROOT / file if "." in Path(file).name else ROOT / (file + ".k")
    text = path.read_text()
    matches = re.findall(pattern, text)
    if len(matches) != 1:
        raise ValueError(f"{file}: expected one match for {pattern}, found {len(matches)}")
    return matches[0]


def cmp(op, x, y):
    if op == "!=":
        return f"(distinct {x} {y})"
    if op not in ("==", ">", "<", ">=", "<="):
        raise ValueError(op)
    return f"({'=' if op == '==' else op} {x} {y})"


def prove(name, variables, assumptions, claim, logic="QF_LIA"):
    decls = "\n".join(f"(declare-const {v} Int)" for v in variables.split())
    query = f"""(set-logic {logic})
{decls}
(assert {assumptions})
(check-sat)
(assert (not {claim}))
(check-sat)
"""
    result = subprocess.run(["z3", "-in"], input=query, capture_output=True,
                            text=True, timeout=15, check=True)
    if result.stdout.split() == ["sat", "sat"]:
        raise Counterexample(name, query)
    if result.stdout.split() != ["sat", "unsat"]:
        raise RuntimeError(f"{name}: expected satisfiable inputs and no counterexample\n"
                           f"{result.stdout}{result.stderr}\n{query}")
    print("PROVED", name)


def prove_router_bounds():
    # One parser step, with count equal to the number of prior accepted names.
    # An empty list starts at zero. Each successful write preserves the bound.
    capacities = extract("config",
        r"entrypoints: Span\[\.\.(\d+)\],\s*entrypoint_count: i64 = 0,\s*"
        r"middlewares: Span\[\.\.(\d+)\],\s*middleware_count: i64 = 0,")
    for source, pattern in (
        ("json", r"if !valid \|\| name.len == 0 \|\| count ([><=]+) names\.len "
                 r"\{ return false; \}\s*names\[count\] = arena_push\(cfg.buf, name\);\s*count\+\+;"),
        ("acl", r"if out_count ([><=]+) out_arr\.len \|\| val.len == 0 "
                r"\{ return next_p, false; \}\s*out_arr\[out_count\] = arena_push\(cfg.buf, val\);"
                r"\s*out_count\+\+;"),
    ):
        op = extract("config", pattern)
        constraints = []
        for size in capacities:
            allowed = f"(not {cmp(op, 'n', size)})"
            constraints.append(f"(and (= {allowed} (< n {size})) (=> {allowed} (<= (+ n 1) {size})))")
        bounds = " ".join(constraints)
        prove(f"router/{source}-list-bounds", "n", "(>= n 0)", f"(and {bounds})")


def prove_executor_timeout():
    safe = int(extract("../domain/primitives", r"let MAX_SAFE_INT: i64 = (\d+);"))
    if safe != 2**53 - 1:
        raise ValueError("unexpected safe integer bound")
    lower, upper, divisor = extract("config",
        r"let timeout_secs = cfg.services\[i\].scale_executor_timeout_secs;\s*"
        r"if timeout_secs ([<>=]+) 0 \|\| timeout_secs ([<>=]+) MAX_SAFE_INT / (\d+) \{\s*"
        r'err.append\("executor_timeout_secs [^"]+"\);\s*return false;')
    kube = extract("kubernetes_scale", r"service.scale_executor_timeout_secs \* (\d+), response")
    box = extract("box_scale",
        r"if svc.scale_executor_timeout_secs > 0 \{ svc.scale_executor_timeout_secs \} "
        r"else \{ 10 \}\) \* (\d+);")
    valid = f"(not (or {cmp(lower, 'n', 0)} {cmp(upper, 'n', safe // int(divisor))}))"
    prove("scaling/timeout-ms", "n", f"(and (>= n {-2**63}) (<= n {MAX_I64}))",
          f"(and (= {valid} (and (> n 0) (<= (* n 1000) {safe}))) "
          f"(=> {valid} (and (= (* n {kube}) (* n 1000)) (= (* n {box}) (* n 1000)))))")


def prove_compression():
    # Inputs are the maximum parsed qualities, -1 denotes an absent coding.
    missing_b, missing_g, missing_d, positive_b, vs_g, vs_d, vs_i, b_id, positive_g, g_vs_d, g_vs_i, g_id, positive_d, d_vs_i, d_id = extract(
        "middleware",
        r"if br ([<>=!]+) 0 \{ br = wildcard; \}\s*"
        r"if gzip ([<>=!]+) 0 \{ gzip = wildcard; \}\s*"
        r"if deflate ([<>=!]+) 0 \{ deflate = wildcard; \}\s*"
        r"(?:if identity [<>=!]+ 0 \{ identity = \d+; \}\s*)?"
        r"if br ([<>=!]+) 0 && br ([<>=!]+) gzip && br ([<>=!]+) deflate && br ([<>=!]+) identity "
        r"\{ return (COMPRESSION_BROTLI|\d+); \}\s*"
        r"if gzip ([<>=!]+) 0 && gzip ([<>=!]+) deflate && gzip ([<>=!]+) identity "
        r"\{ return (\d+); \}\s*if deflate ([<>=!]+) 0 && deflate ([<>=!]+) identity "
        r"\{ return (\d+); \}\s*return COMPRESSION_IDENTITY;")
    identity = extract("middleware", r"let COMPRESSION_IDENTITY: i32 = (\d+);")
    if b_id == "COMPRESSION_BROTLI":
        b_id = extract("middleware", r"let COMPRESSION_BROTLI: i32 = (\d+);")
    brotli = f"(ite {cmp(missing_b, 'b', 0)} w b)"
    G = f"(ite {cmp(missing_g, 'g', 0)} w g)"
    D = f"(ite {cmp(missing_d, 'd', 0)} w d)"
    prove("compression/explicit-over-wildcard", "b g d i w",
          "(and (<= (- 1) b 1000) (<= (- 1) g 1000) (<= (- 1) d 1000) (<= 0 i 1000) (<= 0 w 1000))",
          f"(and (= {brotli} (ite (= b (- 1)) w b)) (= {G} (ite (= g (- 1)) w g)) (= {D} (ite (= d (- 1)) w d)))")
    br = f"(and {cmp(positive_b, 'b', 0)} {cmp(vs_g, 'b', 'g')} {cmp(vs_d, 'b', 'd')} {cmp(vs_i, 'b', 'i')})"
    gzip = f"(and {cmp(positive_g, 'g', 0)} {cmp(g_vs_d, 'g', 'd')} {cmp(g_vs_i, 'g', 'i')})"
    deflate = f"(and {cmp(positive_d, 'd', 0)} {cmp(d_vs_i, 'd', 'i')})"
    choice = f"(ite {br} {b_id} (ite {gzip} {g_id} (ite {deflate} {d_id} {identity})))"
    # Independent rankings encode the priority Brotli > gzip > deflate > identity
    # for positive ties. A zero score always loses to identity.
    prove("compression/quality-and-ties", "b g d i",
          "(and (<= 0 b 1000) (<= 0 g 1000) (<= 0 d 1000) (<= 0 i 1000))",
          f"""(let ((B (ite (= b 0) (- 1) (+ (* 4 b) 3)))
                   (G (ite (= g 0) (- 2) (+ (* 4 g) 2)))
                   (D (ite (= d 0) (- 3) (+ (* 4 d) 1)))
                   (I (* 4 i)) (result {choice}))
               (or (and (= result 4) (> B G) (> B D) (> B I))
                   (and (= result 1) (> G B) (> G D) (> G I))
                   (and (= result 2) (> D B) (> D G) (> D I))
                   (and (= result 3) (> I B) (> I G) (> I D))))""")


def main():
    prove_compression()
    prove_router_bounds()
    prove_executor_timeout()
    # Arithmetic behind the Redis timestamp. A seven-digit decimal with
    # leading 1 leaves exactly six fractional places after removing that 1.
    scale, offset, modulus = map(int, extract("redis_rl",
        r"format\(now_s, now_us / (\d+)\);\s*now_s\.push\('\.'\);\s*"
        r"var fraction: u8\[>\.\.\] = \[\];\s*"
        r"format\(fraction, (\d+) \+ now_us % (\d+)\);\s*"
        r"now_s\.append\(fraction\[1\.\.\]\);"))
    if not 0 < min(scale, modulus) or max(scale, modulus, offset) > MAX_I64:
        raise ValueError("invalid Redis time constants")
    padded = f"(+ {offset} (mod us {modulus}))"
    prove("redis/timestamp-split", "us", f"(<= 0 us {MAX_I64})",
          f"(and (<= 1000000 {padded} 1999999) "
          f"(= us (+ (* 1000000 (div us {scale})) (- {padded} 1000000))))")

    # Model one validated, active lease. The persisted counter is bounded by the
    # lease, and only strictly positive request costs reach this guard.
    cost_op = extract("platform_budget", r"if !platform_object\(spent\) \|\| !spent \|\| cost ([<>=!]+) 0 \{ return 503; \}")
    low, high = extract("platform_budget", r"if !known \|\| used ([<>=!]+) 0 \|\| used ([<>=!]+) lease\.requests \|\| !platform_budget_same_lease\(prior, active\) \{ return 503; \}")
    prove("budget/validated-inputs", "used cap cost",
          f"(and (<= 0 cap {MAX_I64}) (<= {-2**63} cost {MAX_I64}) (<= {-2**63} used {MAX_I64}))",
          f"(= (not (or {cmp(cost_op,'cost','0')} {cmp(low,'used','0')} {cmp(high,'used','cap')})) "
          "(and (> cost 0) (<= 0 used cap)))")
    deny = extract("platform_budget", r"if cost ([<>=!]+) lease\.requests - lease\.used \{ return 429; \}")
    change = extract("platform_budget", r"lease\.used ([+-])= cost;")
    valid = f"(and (<= 0 used cap {MAX_I64}) (<= 1 cost {MAX_I64}))"
    rejected = cmp(deny, "cost", "(- cap used)")
    prove("budget/exact-denial", "used cap cost", valid,
          f"(= {rejected} (> (+ used cost) cap))")
    prove("budget/positive-debit-no-overflow", "used cap cost",
          f"(and {valid} (not {rejected}))", f"(< used ({change} used cost) (+ cap 1))")

    # Sequence zero is rejected during decoding. Do not model u64::MAX + 1
    # as zero: subtraction is checked for representability before comparison.
    delta, op = extract("revocation", r"if update\.sequence - (\d+) ([<>=!]+) last\.sequence \{ return 409; \}")
    advance = cmp(op, f"(- next {int(delta)})", "last")
    prove("revocation/no-gap-or-wrap", "last next",
          f"(and (<= 0 last {MAX_U64}) (<= 1 next {MAX_U64}) (distinct next last))",
          f"(and (<= 0 (- next {delta})) (= (not {advance}) (= next (+ last 1))))")
    merge = extract("revocation", r"else if revoked\[existing\].through_generation ([<>=!]+) change.through_generation \{\s*revoked\[existing\].through_generation = change.through_generation;")
    prove("revocation/monotone-generation", "old new",
          f"(and (<= 0 old {MAX_U64}) (<= 0 new {MAX_U64}))",
          f"(= (ite {cmp(merge,'old','new')} new old) (ite (> old new) old new))")

    # Equal-revision replay must bind the digest, revision presence and both times.
    replay = extract("managed_snapshot",
        r"if meta\.revision == applied\.revision \{\s*"
        r"if (!?)bytes_eq\(meta\.snapshot_digest, applied\.snapshot_digest\) \{\s*"
        r'err\.append\("[^"]+"\);\s*return 409, false;\s*\}\s*'
        r"if meta\.has_expected_revision ([!=]=) applied\.has_expected_revision \|\| "
        r"meta\.expected_revision ([!=]=) applied\.expected_revision \|\|\s*"
        r"meta\.issued_at ([!=]=) applied\.issued_at \|\| meta\.expires_at ([!=]=) applied\.expires_at \{\s*"
        r'err\.append\("[^"]+"\);\s*return 409, false;\s*\}\s*return 200, true;\s*\}')
    comparisons = [cmp(op, key, "prior_" + key) for op, key in
                   zip(replay[1:], ("present", "expected", "issued", "expires"))]
    bad_digest = "(= same 0)" if replay[0] else "(= same 1)"
    prove("snapshot/idempotent-replay",
          "same present prior_present expected prior_expected issued prior_issued expires prior_expires",
          "(and (<= 0 same 1) (<= 0 present 1) (<= 0 prior_present 1))",
          f"(= (not (or {bad_digest} {' '.join(comparisons)})) "
          "(and (= same 1) (= present prior_present) (= expected prior_expected) "
          "(= issued prior_issued) (= expires prior_expires)))")

    stale = extract("managed_snapshot", r"if meta\.revision ([<>]=?) applied\.revision \{")
    conflict = extract("managed_snapshot", r"if meta\.expected_revision ([!=]=) applied\.revision \{")
    prove("snapshot/compare-and-swap", "rev prior expected",
          f"(and (<= 0 prior {MAX_U64}) (<= 1 rev {MAX_U64}) (<= 0 expected) (< expected rev) (distinct rev prior))",
          f"(= (not (or {cmp(stale,'rev','prior')} {cmp(conflict,'expected','prior')})) (and (> rev prior) (= expected prior)))")

    # Live nonterminal DATA, including padding. Window, queued bytes and
    # unreturned credit are conserved at each successful receive/flush step.
    size = int(extract("h2", r"let H2_DEFAULT_WINDOW_SIZE: i64 = (\d+);"))
    op, div = extract("grpc", r"if pending.window ([<>=!]+) H2_DEFAULT_WINDOW_SIZE / (\d+) \{ return true; \}")
    guard = extract("grpc", r"if payload.len ([<>=!]+) pending.window \{ ok_stream = false; reset_code = H2_ERR_FLOW_CONTROL_ERROR; break; \}")
    consume = extract("grpc", r"pending.window ([+-])= payload.len;")
    accumulate = extract("grpc", r"pending.consumed ([+-])= count;")
    replenish = extract("grpc", r"pending.window ([+-])= pending.consumed;\s*pending.consumed = 0;")
    remaining = f"({consume} win frame)"
    delayed = cmp(op, remaining, str(size // int(div)))
    returned = f"({accumulate} held sent)"
    win = f"(ite {delayed} {remaining} ({replenish} {remaining} {returned}))"
    held = f"(ite {delayed} {returned} 0)"
    queue = "(- (+ queued frame) sent)"
    prove("grpc/receive-boundary", "win frame",
          f"(and (<= 0 win {size}) (<= 0 frame 16384))",
          f"(= {cmp(guard,'frame','win')} (> frame win))")
    prove("grpc/credit-conservation", "win queued held frame sent",
          f"(and (= (+ win queued held) {size}) (>= win 0) (>= held 0) (>= queued 0) "
          f"(<= 0 frame 16384) (not {cmp(guard,'frame','win')}) (<= 1 sent (+ queued frame)))",
          f"(and (<= 0 {win} {size}) (>= {queue} 0) (>= {held} 0) "
          f"(= (+ {win} {queue} {held}) {size}) (=> (not {delayed}) (<= 1 {returned} {size})))")

    # A successful replacement advances once, even when timestamps and counts coincide.
    guard, bound = extract("admission", r"if pa\.policy_revision ([!=<>]+) (\d+) \{ return false; \}")
    step = extract("admission", r"pa\.policy_revision([+-])\1;\s*return true;")
    reject = cmp(guard, "rev", bound)
    advance = f"(ite {reject} rev ({step} rev 1))"
    prove("policy/revision", "rev", f"(<= 0 rev {MAX_I64})",
          f"(and (<= 0 {advance} {MAX_I64}) (= {reject} (= rev {MAX_I64})) "
          f"(=> (not {reject}) (= {advance} (+ rev 1))))")

    # One reader step. A locked read can see a newer publication than the first
    # atomic load. Only successful decodes update the worker revision.
    skip = extract("admission", r"policy_revision\(pa\.policy_reader\) ([!=<>]+) pa\.policy_revision \{ return true; \}")
    extract("admission", r"if revision < 0 \|\| !admission_decode_policy_json\(next, encoded\) \{ return false; \}\s*"
            r"admission_commit_policy\(pa, next\);\s*pa\.policy_revision = revision;")
    extract("proxy", r"if !admission_refresh_policy\(pa\) \{\s*stats\.rejected_requests \+= 1;\s*"
            r"return respond_edge_json_metric\(client, capture_only, req\.keep_alive, 503,")
    result = f"(ite {cmp(skip, 'observed', 'cached')} cached locked)"
    prove("policy/refresh", "cached observed locked",
          f"(and (<= (- 1) cached observed locked {MAX_I64}) (>= observed 0))",
          f"(and (<= observed {result} locked) (=> (< cached observed) (= {result} locked)))")

    # Single matching budget under BEGIN IMMEDIATE, assuming successful database operations.
    deny = extract("admission", r"let eff_used = max\(b.used_requests, db_used\);\s*"
                   r"if eff_used ([!=<>]+) b.limit_requests \{")
    debit = extract("admission", r"let next_used = max\(b.used_requests, db_used\) ([+-]) 1;")
    used = "(ite (> synced ledger) synced ledger)"
    blocked = cmp(deny, used, "cap")
    amount = f"({debit} {used} 1)"
    prove("policy/quota", "synced ledger cap",
          f"(and (<= 0 synced {MAX_I64}) (<= 0 ledger {MAX_I64}) (<= 0 cap {MAX_I64}))",
          f"(and (= {blocked} (or (>= synced cap) (>= ledger cap))) "
          f"(=> (not {blocked}) (and (< ledger {amount}) (< synced {amount}) (<= {amount} cap))))")

    prove_grpc_origin_windows()
    prove_provider_transitions()
    prove_inference_credit()
    prove_phase1_to_4_invariants()


def prove_phase1_to_4_invariants():
    """Verify pool capacity, sharded cache, accept batching, UDP bounds, splice, and direct gRPC."""
    # 1. Local per-worker upstream pool bounds
    local_cap = int(extract("proxy", r"const UPSTREAM_LOCAL_CAP: i64 = (\d+);"))
    arr_len = int(extract("proxy", r"entries: UpstreamConnEntry\[(\d+)\] = \[UpstreamConnEntry \{ \.\. \}; \d+\],"))
    put_op = extract("proxy", r"if pool\.count ([<>=!]+) UPSTREAM_LOCAL_CAP \{")
    admit_local = cmp(put_op, "count", local_cap)
    prove("pool/local-capacity-bounds", "count",
          f"(and (<= 0 count {arr_len}))",
          f"(and (= {local_cap} {arr_len}) (= {admit_local} (< count {arr_len})) "
          f"(=> {admit_local} (and (<= 0 count (- {arr_len} 1)) (<= (+ count 1) {arr_len}))))")

    # 2. Sharded upstream cache capacity & eviction bounds (native/kgw_sys.c)
    shards = int(extract("../native/kgw_sys.c", r"#define KGW_UPSTREAM_CACHE_SHARDS (\d+)"))
    lo_op, hi_op, max_cap = extract("../native/kgw_sys.c",
        r"if \(capacity ([<>=!]+) 1 \|\| capacity ([<>=!]+) (\d+)\) return 0;")
    evict_op = extract("../native/kgw_sys.c", r"if \(shard->count ([<>=!]+) shard->capacity\) \{")
    valid_cap = f"(not (or {cmp(lo_op, 'cap', 1)} {cmp(hi_op, 'cap', int(max_cap))}))"
    shard_cap_expr = f"(let ((raw (div (+ cap {shards - 1}) {shards}))) (ite (< raw 4) 4 raw))"
    evict_cond = cmp(evict_op, "cnt", "scap")
    next_cnt = f"(ite {evict_cond} cnt (+ cnt 1))"
    prove("pool/shared-shard-bounds", "cap cnt scap",
          f"(and (<= (- 10) cap 8192) (= scap {shard_cap_expr}) (<= 0 cnt scap))",
          f"(and (= {valid_cap} (and (<= 1 cap {int(max_cap)}))) "
          f"(=> {valid_cap} (and (>= (* scap {shards}) cap) (= {evict_cond} (= cnt scap)) "
          f"(<= 1 {next_cnt} scap))))")

    # 3. Accept batch bound
    batch_max = int(extract("proxy", r"const ACCEPT_BATCH_MAX: i64 = (\d+);"))
    extract("proxy", r"for _ in ACCEPT_BATCH_MAX \{")
    prove("edge/accept-batch-bound", "k", "(>= k 0)",
          f"(and (<= 1 {batch_max} 256) (=> (< k {batch_max}) (<= (+ k 1) {batch_max})))")

    # 4. Connection admission cap (gateway/resilience.k)
    zero_op, cmp_op = extract("resilience",
        r"fn edge_conn_admit\(active: i64, max_conn: i64\) -> bool \{\s*return max_conn ([<>=!]+) 0 \|\| active ([<>=!]+) max_conn;")
    admitted = f"(or {cmp(zero_op, 'limit', 0)} {cmp(cmp_op, 'active', 'limit')})"
    prove("edge/conn-admit-cap", "active limit",
          f"(and (<= 0 active {MAX_I64 - 1}) (<= 0 limit {MAX_I64}))",
          f"(and (= {admitted} (or (= limit 0) (< active limit))) "
          f"(=> (and (> limit 0) {admitted}) (<= (+ active 1) limit)))")

    # 5. UDP session table capacity bound
    udp_cap_op = extract("udp", r"if \(sessions\.items\.len as u64\) ([<>=!]+) sessions\.max_sessions \{ return -1; \}")
    udp_full = cmp(udp_cap_op, "count", "cap")
    prove("udp/session-cap-bound", "count cap",
          f"(and (<= 0 count cap {MAX_I64 - 1}))",
          f"(and (= {udp_full} (>= count cap)) (=> (not {udp_full}) (<= (+ count 1) cap)))")

    # 6. UDP timeout floor & non-underflowing expiry difference
    floor_ms = int(extract("udp", r"let next_timeout = max\((\d+), ep_cfg\.udp_session_timeout_ms\);"))
    exp_op = extract("udp",
        r"if \(max\(0, now_ms - sessions\.items\[i\]\.last_reply_ms\) as u64\) ([<>=!]+) sessions\.timeout_ms \{")
    timeout_val = f"(ite (< cfg_ms {floor_ms}) {floor_ms} cfg_ms)"
    elapsed = "(ite (< (- now_ms last_ms) 0) 0 (- now_ms last_ms))"
    expired = cmp(exp_op, elapsed, timeout_val)
    prove("udp/timeout-floor-no-underflow", "cfg_ms now_ms last_ms",
          f"(and (<= 0 cfg_ms {MAX_I64}) (<= 0 now_ms {MAX_I64}) (<= 0 last_ms {MAX_I64}))",
          f"(and (>= {timeout_val} 1000) (>= {elapsed} 0) "
          f"(=> (< now_ms last_ms) (not {expired})) "
          f"(= {expired} (>= (- now_ms last_ms) {timeout_val})))")

    # 7. Splice pending byte conservation (native/kgw_sys.c)
    loop_op, sub_op, add_op = extract("../native/kgw_sys.c",
        r"while \(\*pipe_pending ([<>=!]+) 0\) \{[\s\S]*?\*pipe_pending ([+-])= s;\s*total_sent ([+-])= s;")
    active_loop = cmp(loop_op, "pending", 0)
    next_pending = f"({sub_op} pending s)"
    next_sent = f"({add_op} sent s)"
    prove("tunnel/splice-pending-conservation", "pending sent s",
          "(and (<= 1 pending 524288) (<= 0 sent 524288) (<= 1 s pending))",
          f"(and {active_loop} (<= 0 {next_pending}) (< {next_pending} pending) "
          f"(= (+ {next_pending} {next_sent}) (+ pending sent)))")

    # 8. Tunnel handoff worker index safety & balanced spill dispatch
    spill_cap = int(extract("edge_tunnel", r"let min_idx = tunnel_select_worker\(loads\[\.\.n_tunnels\], seed, (\d+)\);"))
    spill_load_op, spill_len_op, spill_base = extract("../domain/verified_kernel",
        r"return primary_load ([<>=!]+) primary_cap && total_workers ([<>=!]+) (\d+);")
    can_spill = f"(and {cmp(spill_load_op, 'mload', spill_cap)} {cmp(spill_len_op, 'n', int(spill_base))})"
    # Compose the prefix selector's verified result contract with the
    # actual two return paths, independently of the fixed 48-load policy.
    extract("../domain/verified_kernel",
        r"fn tunnel_min_load_in_prefix\([^\n]+\n[^\n]+\n\s*ensures in_bounds: 0 <= result && result < limit")
    base_op, cutoff, width = extract("../domain/verified_kernel",
        r"let base_n = if n ([<>=!]+) (\d+) \{ n \} else \{ (\d+) \};\s*"
        r"let base_start = tunnel_dispatch_start\(base_n, rr_seed\);\s*"
        r"let primary_idx = tunnel_min_load_in_prefix\(loads, base_n, base_start\);\s*"
        r"if tunnel_should_spill_all\(loads\[primary_idx\], primary_cap, n\) \{\s*"
        r"let all_start = tunnel_dispatch_start\(n, rr_seed\);\s*"
        r"return tunnel_min_load_in_prefix\(loads, n, all_start\);\s*\}\s*return primary_idx;")
    prefix = f"(ite {cmp(base_op, 'n', cutoff)} n {width})"
    selected = f"(ite {can_spill} all_idx primary_idx)"
    prove("tunnel/handoff-worker-index", "n mload primary_idx all_idx",
          "(and (<= 1 n 64) (<= 0 mload 10000))",
          f"(and (= {can_spill} (and (>= mload 48) (> n 2))) "
          f"(<= 1 {prefix} n) "
          f"(=> (and (<= 0 primary_idx) (< primary_idx {prefix}) (<= 0 all_idx) (< all_idx n)) "
          f"(and (<= 0 {selected}) (< {selected} n))))")

    # 8b. Tunnel symmetric dispatch start index bounds (domain/verified_kernel.k)
    m2, m4, m8 = extract("../domain/verified_kernel",
        r"if n == 2 \{ return rr_seed & (\d+); \}\s*"
        r"if n == 4 \{ return rr_seed & (\d+); \}\s*"
        r"if n == 8 \{ return rr_seed & (\d+); \}")
    start_expr = (f"(ite (= n 2) (mod seed {int(m2) + 1}) "
                  f"(ite (= n 4) (mod seed {int(m4) + 1}) "
                  f"(ite (= n 8) (mod seed {int(m8) + 1}) 0)))")
    prove("tunnel/balanced-spill-dispatch", "n seed",
          "(and (or (= n 1) (= n 2) (= n 4) (= n 8) (= n 6)) (<= 0 seed 1000000000))",
          f"(and (<= 0 {start_expr}) (< {start_expr} n) "
          f"(=> (= n 4) (= {start_expr} (mod seed 4))))")

    # 8c. Tunnel parity 2-core pinning safety with dynamic full-mask restore (native/kgw_sys.c)
    hi_w, parity_mask = extract("../native/kgw_sys.c",
        r"if \(worker_idx > (\d+)\) return;[\s\S]*?int parity = worker_idx & (\d+);")
    par_expr = f"(mod w {int(parity_mask) + 1})"
    prove("tunnel/parity-core-affinity", "w",
          f"(<= 0 w {int(hi_w)})",
          f"(and (= {int(hi_w)} 3) (or (= {par_expr} 0) (= {par_expr} 1)) "
          f"(=> (= w 0) (= {par_expr} 0)) (=> (= w 1) (= {par_expr} 1)) "
          f"(=> (= w 2) (= {par_expr} 0)) (=> (= w 3) (= {par_expr} 1)))")

    # 8d. Tunnel adaptive spin bounds (domain/verified_kernel.k)
    ws_spin, hi_socks, hi_spin, lo_spin = extract("../domain/verified_kernel",
        r"if ws_count > 0 \{\s*return if prev_active_ev \{ (-?\d+) \} else \{ 0 \};\s*\}\s*"
        r"if !had_batch \{ return 0; \}\s*"
        r"if active_socks > (\d+) \{ return (-?\d+); \}\s*return (-?\d+);")
    spin_val = (f"(ite (> ws 0) (ite (= pev 1) {int(ws_spin)} 0) "
                f"(ite (= hb 0) 0 (ite (> socks {int(hi_socks)}) {int(hi_spin)} {int(lo_spin)})))")
    prove("tunnel/adaptive-spin-bounds", "ws pev hb socks",
          "(and (<= 0 ws 100) (<= 0 pev 1) (<= 0 hb 1) (<= 0 socks 1000))",
          f"(and (<= (- 16) {spin_val} 16) (=> (and (= ws 0) (= hb 1) (> socks 48)) (<= 0 {spin_val} 4)))")

    # 8e. Tunnel batch fast_buf & raw_buf spill stride bounds (native/kgw_sys.c + edge_tunnel.k)
    raw_sz = int(extract("edge_tunnel", r"let fwd_buf = raw_buf_new\((\d+)\);"))
    cnt_cap = int(extract("../native/kgw_sys.c", r"if \(count > (\d+)\) count = \d+;"))
    fbuf_sz = int(extract("../native/kgw_sys.c", r"uint8_t fast_buf\[(\d+)\];"))
    stride = int(extract("../native/kgw_sys.c", r"memcpy\(base \+ \(size_t\)i \* (\d+), fast_buf \+ sent"))
    prove("tunnel/batch-fastbuf-bounds", "i n sent",
          f"(and (<= 0 i (- {cnt_cap} 1)) (<= 1 n {fbuf_sz}) (<= 0 sent (- n 1)))",
          f"(and (= {fbuf_sz} {stride}) (<= (+ (* i {stride}) (- n sent)) {raw_sz}))")

    # 8f. H2 worker-local direct FD registration cap (gateway/h2.k + domain/verified_kernel.k)
    fd_arr_cap = int(extract("h2", r"direct_fds: i64\[(\d+)\] = \[0; \d+\],"))
    fd_guard_cap = int(extract("h2", r"if dg\.fd > 0 && h2_direct_fd_can_register\(park\.direct_count, (\d+)\) \{"))
    fd_lo_op, fd_hi_op = extract("../domain/verified_kernel",
        r"fn h2_direct_fd_can_register\(count: i64, cap: i64\) -> bool[\s\S]*?return 0 ([<>=!]+) count && count ([<>=!]+) cap;")
    can_reg = f"(and {cmp(fd_lo_op, 0, 'cnt')} {cmp(fd_hi_op, 'cnt', fd_guard_cap)})"
    prove("h2/local-direct-fd-cap", "cnt",
          "(<= (- 1) cnt 32)",
          f"(and (= {fd_arr_cap} {fd_guard_cap}) "
          f"(=> {can_reg} (and (<= 0 cnt (- {fd_arr_cap} 1)) (<= (+ cnt 1) {fd_arr_cap}))))")

    # 8g. H2 worker-local slot bounds & non-double-free guard (gateway/proxy.k)
    slot_lo_op, slot_hi_op = extract("proxy",
        r"if conn\.h2_local_slot ([<>=!]+) 0 && conn\.h2_local_slot ([<>=!]+) local_h2s\.len \{")
    slot_valid = f"(and {cmp(slot_lo_op, 'slot', 0)} {cmp(slot_hi_op, 'slot', 'slen')})"
    prove("h2/local-slot-reuse-bounds", "slot slen",
          "(and (<= (- 1) slot 1024) (<= 0 slen 1024))",
          f"(= {slot_valid} (and (<= 0 slot) (< slot slen)))")

    # 8h. Multi-connection direct_grpc activation policy (gateway/h2.k)
    dg_pol = extract("h2",
        r"direct_grpc\.enabled = park_state != null && inbox_reader ([<>=!]+) 0 && \(use_local (\|\||&&) !other_conns\);")
    dg_inb_op, dg_comb = dg_pol
    dg_en = f"(and (= park 1) {cmp(dg_inb_op, 'inb', 0)} ({'or' if dg_comb == '||' else 'and'} (= uloc 1) (= other 0)))"
    prove("h2/multi-conn-direct-grpc-enabled", "park inb uloc other",
          "(and (<= 0 park 1) (<= 0 inb 10) (<= 0 uloc 1) (<= 0 other 1))",
          f"(and (=> (and (= park 1) (> inb 0) (= uloc 1) (= other 1)) {dg_en}) "
          f"(=> (or (= park 0) (= inb 0)) (not {dg_en})))")

    # 8i. Proxy epoll tag encoding disjointness for h2_direct_fds (gateway/proxy.k)
    tag_shift, tag_off = extract("proxy", r"let dtag = \(slot << (\d+)\) \| \((\d+) \+ di\);")
    ep_cap = int(extract("proxy", r"h2_direct_ep_fds: i64\[(\d+)\] = \[0; \d+\],"))
    tag_low = f"(+ {int(tag_off)} di)"
    prove("proxy/ep-h2-direct-sync-index", "di",
          f"(<= 0 di (- {ep_cap} 1))",
          f"(and (<= 2 {tag_low}) (< {tag_low} {2 ** int(tag_shift)}))")

    # 8j. UDP recvmmsg/sendmmsg batch capacity bound (native/kgw_sys.c)
    udp_bmax = int(extract("../native/kgw_sys.c", r"#define KGW_UDP_BATCH_MAX (\d+)"))
    udp_loop_op = extract("../native/kgw_sys.c", r"while \(n ([<>=!]+) KGW_UDP_BATCH_MAX\) \{")
    udp_more = cmp(udp_loop_op, "n", udp_bmax)
    prove("udp/batch-mmsg-bounds", "n",
          f"(<= 0 n {udp_bmax})",
          f"(and (<= 1 {udp_bmax} 64) (= {udp_more} (< n {udp_bmax})) (=> {udp_more} (<= (+ n 1) {udp_bmax})))")

    # 9. H2DirectGrpc monotonic odd stream ID bound
    sid_op, sid_cap, sid_sign, sid_delta = extract("h2_relay",
        r"if dg\.next_stream_id ([<>=!]+) (\d+) \{ continue; \}\s*"
        r"s\.origin_sid = dg\.next_stream_id;\s*dg\.next_stream_id ([+-])= (\d+);")
    cur_sid = "(+ 1 (* 2 k))"
    blocked_sid = cmp(sid_op, cur_sid, int(sid_cap))
    next_sid = f"({sid_sign} {cur_sid} {int(sid_delta)})"
    prove("h2/direct-grpc-stream-id-monotonic", "k",
          "(<= 0 k 600000000)",
          f"(and (= {blocked_sid} (>= {cur_sid} 1000000000)) "
          f"(=> (not {blocked_sid}) (and (> {next_sid} {cur_sid}) (= (mod {next_sid} 2) 1) "
          f"(<= {next_sid} {2**31 - 1}))))")

    # 10. H2DirectGrpc receive window credit conservation
    h2_win = int(extract("h2", r"let H2_DEFAULT_WINDOW_SIZE: i64 = (\d+);"))
    win_sub = extract("h2_relay", r"ds\.recv_window ([+-])= flen;")
    wu_op, wu_div = extract("h2_relay",
        r"if !end_st && ds\.recv_consumed > 0 && ds\.recv_window ([<>=!]+) H2_DEFAULT_WINDOW_SIZE / (\d+) \{")
    win_add = extract("h2_relay", r"ds\.recv_window ([+-])= ds\.recv_consumed;\s*ds\.recv_consumed = 0;")
    after_win = f"({win_sub} win flen)"
    after_cons = "(+ cons flen)"
    triggers = f"(and (> {after_cons} 0) {cmp(wu_op, after_win, h2_win // int(wu_div))})"
    final_win = f"(ite {triggers} ({win_add} {after_win} {after_cons}) {after_win})"
    final_cons = f"(ite {triggers} 0 {after_cons})"
    prove("h2/direct-grpc-recv-window", "win cons flen",
          f"(and (= (+ win cons) {h2_win}) (<= 0 win {h2_win}) (<= 0 cons {h2_win}) (<= 0 flen win))",
          f"(and (= (+ {final_win} {final_cons}) {h2_win}) "
          f"(<= 0 {final_win} {h2_win}) (<= 0 {final_cons} {h2_win}) "
          f"(=> {triggers} (= {final_win} {h2_win})))")

    # 11. Compiled router priority/specificity strict comparator (domain/verified_kernel.k)
    rp_op1, rp_op2, rl_op = extract("../domain/verified_kernel",
        r"fn router_is_better_match[\s\S]*?if cand_prio ([<>=!]+) best_prio \{ return true; \}\s*"
        r"return cand_prio ([<>=!]+) best_prio && cand_len ([<>=!]+) best_len;")
    better = f"(or {cmp(rp_op1, 'cp', 'bp')} (and {cmp(rp_op2, 'cp', 'bp')} {cmp(rl_op, 'cl', 'bl')}))"
    prove("router/compiled-priority-shortcircuit", "cp cl bp bl",
          "(and (<= (- 1000) cp 1000) (<= 0 cl 4096) (<= (- 1000) bp 1000) (<= 0 bl 4096))",
          f"(= {better} (or (> cp bp) (and (= cp bp) (> cl bl))))")

    # 12. Compiled router VM stack depth safety (domain/verified_kernel.k)
    vm_push_op, vm_not_op, vm_bin_op = extract("../domain/verified_kernel",
        r"fn router_vm_stack_after_op[\s\S]*?"
        r"if op_kind == 0 \{\s*if depth ([<>=!]+) max_depth \{ return depth, false; \}\s*return depth \+ 1, true;\s*\}\s*"
        r"if op_kind == 1 \{\s*if depth ([<>=!]+) 1 \{ return depth, false; \}\s*return depth, true;\s*\}\s*"
        r"if depth ([<>=!]+) 2 \{ return depth, false; \}\s*return depth - 1, true;")
    vm_ok = (f"(ite (= op 0) (not {cmp(vm_push_op, 'd', 'md')}) "
             f"(ite (= op 1) (not {cmp(vm_not_op, 'd', 1)}) (not {cmp(vm_bin_op, 'd', 2)})))")
    vm_next = "(ite (= op 0) (+ d 1) (ite (= op 1) d (- d 1)))"
    prove("router/vm-stack-depth-bound", "d op md",
          "(and (<= 2 md 128) (<= 0 d md) (<= 0 op 2))",
          f"(=> {vm_ok} (and (<= 0 {vm_next} md) "
          f"(=> (= op 1) (>= d 1)) (=> (= op 2) (>= d 2))))")

    # 13. Compiled router op-table admission bound (gateway/router.k + domain/verified_kernel.k)
    ops_cap = int(extract("router", r"const ROUTER_MAX_COMPILED_OPS: i64 = (\d+);"))
    ops_op = extract("../domain/verified_kernel",
        r"fn router_max_ops_admit[\s\S]*?return cur_ops \+ add_ops ([<>=!]+) max_ops;")
    ops_ok = cmp(ops_op, "(+ cur add)", ops_cap)
    prove("router/compiled-ops-capacity", "cur add",
          f"(and (<= 0 cur {ops_cap}) (<= 0 add 1024))",
          f"(= {ops_ok} (<= (+ cur add) {ops_cap}))")

    # 14. HTTP/1.1 single-pass anti-smuggling framing guard (domain/verified_kernel.k)
    cl_op = extract("../domain/verified_kernel",
        r"fn http1_framing_is_safe[\s\S]*?if has_cl && cl_val ([<>=!]+) 0 \{ return false; \}")
    te_comb = extract("../domain/verified_kernel",
        r"fn http1_framing_is_safe[\s\S]*?if has_te && \(has_cl (\|\||&&) !te_chunked\) \{ return false; \}")
    te_bad = f"(and (= hte 1) ({'or' if te_comb == '||' else 'and'} (= hcl 1) (= tec 0)))"
    safe_f = f"(and (= dcl 0) (= dte 0) (not (and (= hcl 1) {cmp(cl_op, 'cl', 0)})) (not {te_bad}))"
    prove("http1/single-pass-anti-smuggling", "hcl dcl cl hte dte tec",
          "(and (<= 0 hcl 1) (<= 0 dcl 1) (<= (- 1) cl 1048576) (<= 0 hte 1) (<= 0 dte 1) (<= 0 tec 1))",
          f"(and (=> (and (= hcl 1) (= hte 1)) (not {safe_f})) "
          f"(=> (or (= dcl 1) (= dte 1)) (not {safe_f})) "
          f"(=> (and (= hte 1) (= tec 0)) (not {safe_f})) "
          f"(=> (and (= hcl 1) (< cl 0)) (not {safe_f})))")

    # 15. HTTP/1.1 single-shot zero-copy body slice bounds (domain/verified_kernel.k)
    ss_op = extract("../domain/verified_kernel",
        r"fn http1_single_shot_complete[\s\S]*?return offset \+ content_length ([<>=!]+) raw_len;")
    ss_ok = f"(and (> off 0) (= chk 0) (>= cl 0) {cmp(ss_op, '(+ off cl)', 'rlen')})"
    prove("http1/single-shot-body-bounds", "off rlen chk cl",
          "(and (<= 0 off 65536) (<= 0 rlen 1048576) (<= 0 chk 1) (<= (- 1) cl 1048576))",
          f"(= {ss_ok} (and (> off 0) (= chk 0) (>= cl 0) (<= (+ off cl) rlen)))")

    # 16. Worker stats coalescing trigger exactness (domain/verified_kernel.k)
    sf_req_op, sf_el_op = extract("../domain/verified_kernel",
        r"fn http1_stats_should_flush[\s\S]*?"
        r"if pending_reqs ([<>=!]+) flush_reqs \{ return true; \}\s*"
        r"return pending_reqs > 0 && elapsed_ns ([<>=!]+) flush_ns;")
    sf_val = f"(or (= force 1) {cmp(sf_req_op, 'pend', 64)} (and (> pend 0) {cmp(sf_el_op, 'el', 5000000)}))"
    prove("http1/stats-coalesce-trigger", "pend el force",
          "(and (<= 0 pend 1000) (<= 0 el 20000000) (<= 0 force 1))",
          f"(= {sf_val} (or (= force 1) (>= pend 64) (and (> pend 0) (>= el 5000000))))")

    # 17. Balancer modulo-free round-robin cursor wrap bounds (domain/verified_kernel.k)
    rr_op = extract("../domain/verified_kernel",
        r"fn balancer_next_rr_cursor[\s\S]*?if cur \+ 1 ([<>=!]+) n \{ return cur \+ 1; \}\s*return 0;")
    rr_next = f"(ite {cmp(rr_op, '(+ cur 1)', 'n')} (+ cur 1) 0)"
    prove("balancer/rr-cursor-wrap-bounds", "cur n",
          "(and (<= 1 n 64) (<= 0 cur (- n 1)))",
          f"(and (<= 0 {rr_next} (- n 1)) "
          f"(=> (< (+ cur 1) n) (= {rr_next} (+ cur 1))) "
          f"(=> (= (+ cur 1) n) (= {rr_next} 0)))")

    # 18. Balancer passive ejection threshold (gateway/balancer.k + domain/verified_kernel.k)
    ej_thresh = int(extract("balancer", r"if balancer_should_eject\(b\.consecutive_failures, (\d+)\) \{"))
    ej_op = extract("../domain/verified_kernel",
        r"fn balancer_should_eject[\s\S]*?return failures ([<>=!]+) threshold;")
    ej_val = cmp(ej_op, "fails", ej_thresh)
    prove("balancer/passive-eject-threshold", "fails",
          "(<= 0 fails 100)",
          f"(and (= {ej_thresh} 3) (= {ej_val} (>= fails 3)))")

    # 19. H2DirectGrpc 64-stream concurrent multiplexing cap (gateway/h2_relay.k + domain/verified_kernel.k)
    zero_op, zero_limit, wire_limit, dg_cap = extract("h2_relay",
        r"dg\.peer_max_concurrent_streams = if val ([<>=!]+) 0 \{ (\d+) \} else \{ "
        r"h2_peer_max_streams_clamped\(min\(val, (\d+)\), (\d+)\) \};")
    dg_lo_op, dg_hi_op = extract("../domain/verified_kernel",
        r"fn h2_peer_max_streams_clamped[\s\S]*?"
        r"if advertised ([<>=!]+) 1 \{ return 1; \}\s*"
        r"if advertised ([<>=!]+) hard_cap \{ return hard_cap; \}")
    dg_clamped = f"(ite {cmp(dg_lo_op, 'adv', 1)} 1 (ite {cmp(dg_hi_op, 'adv', dg_cap)} {dg_cap} adv))"
    # The kernel still clamps to [1,64] over its full signed input domain.
    prove("h2/direct-grpc-64-stream-cap", "adv",
          "(<= (- 1000000) adv 2147483647)",
          f"(and (= {dg_cap} 64) (<= 1 {dg_clamped} 64) (=> (<= 1 adv 64) (= {dg_clamped} adv)) "
          f"(=> (< adv 1) (= {dg_clamped} 1)) (=> (> adv 64) (= {dg_clamped} 64)))")

    # SETTINGS_MAX_CONCURRENT_STREAMS is unsigned. Explicit zero bypasses
    # the positive clamp and prevents admission even on an idle connection.
    reject_op = extract("h2_relay", r"dg\.active_count ([<>=!]+) dg\.peer_max_concurrent_streams \{ return false; \}")
    reduced = f"(ite (> val {wire_limit}) {wire_limit} val)"
    limit = f"(ite {cmp(zero_op, 'val', 0)} {zero_limit} {dg_clamped})"
    prove("h2/direct-grpc-settings-admission", "val adv active",
          f"(and (<= 0 val 4294967295) (= adv {reduced}) (<= 0 active 64))",
          f"(and (<= 0 adv 2147483647) (= {limit} (ite (> val 64) 64 val)) "
          f"(= {cmp(reject_op, 'active', limit)} (or (>= active val) (>= active 64))))")

    # A later SETTINGS frame may omit the concurrency entry. A missing
    # value must preserve both a prior positive limit and a temporary zero.
    first, default_limit = extract("h2_relay",
        r"if (!?)dg\.received_settings \{\s*if !saw_max_streams && flen >= 12 "
        r"\{ dg\.peer_max_concurrent_streams = (\d+); \}")
    initial = "(= received 0)" if first else "(= received 1)"
    updated = f"(ite (and {initial} (>= len 12)) {default_limit} prior)"
    prove("h2/direct-grpc-omitted-limit", "prior received len",
          "(and (<= 0 prior 64) (<= 0 received 1) (<= 0 len 16384) (= (mod len 6) 0))",
          f"(= {updated} (ite (and (= received 0) (>= len 12)) 64 prior))")

    # Deadline expiry takes precedence even if a worker became free.
    deadline_op = extract("h2_admission",
        r"let expired = now ([<>=!]+) deadline;\s*return expired, !expired && h2_relay_has_capacity\(conn\);")
    available = f"(and (not {cmp(deadline_op, 'now', 'deadline')}) (= free 1))"
    prove("h2/admission-expiry", "now deadline free",
          f"(and (<= 0 now {MAX_I64}) (<= 0 deadline {MAX_I64}) (<= 0 free 1))",
          f"(= {available} (and (< now deadline) (= free 1)))")

    # 20. H2DirectGrpc zero-copy frame slice bounds (domain/verified_kernel.k)
    fb_fl_op, fb_rx_op = extract("../domain/verified_kernel",
        r"fn h2_frame_payload_in_bounds[\s\S]*?"
        r"if flen ([<>=!]+) max_frame \{ return false; \}\s*"
        r"return rx_off \+ 9 \+ flen ([<>=!]+) rx_len;")
    fb_ok = f"(and (not {cmp(fb_fl_op, 'flen', 16384)}) {cmp(fb_rx_op, '(+ rxoff 9 flen)', 'rxlen')})"
    prove("h2/direct-grpc-frame-slice-bounds", "rxoff flen rxlen",
          "(and (<= 0 rxoff 65536) (<= 0 flen 65536) (<= 0 rxlen 131072))",
          f"(= {fb_ok} (and (<= flen 16384) (<= (+ rxoff 9 flen) rxlen)))")

    # 21. Tunnel 128-slot L1-hot batch capacity alignment (gateway/edge_tunnel.k + native/kgw_sys.c)
    t_arr = int(extract("edge_tunnel", r"var b_slots: i64\[(\d+)\] = \[0; \d+\];"))
    t_lim = int(extract("edge_tunnel", r"let bcap = tunnel_batch_limit\(nev, (\d+)\);"))
    t_c_cap = int(extract("../native/kgw_sys.c", r"if \(count > (\d+)\) count = \d+;"))
    t_op = extract("../domain/verified_kernel",
        r"fn tunnel_batch_limit[\s\S]*?if nev ([<>=!]+) cap \{ return cap; \}")
    t_res = f"(ite {cmp(t_op, 'nev', t_lim)} {t_lim} nev)"
    prove("tunnel/batch-128-bounds", "nev",
          "(<= 0 nev 512)",
          f"(and (= {t_arr} 128) (= {t_lim} 128) (= {t_c_cap} 128) (<= 0 {t_res} 128) (<= {t_res} nev))")

    # 22. UDP 64-packet batch capacity alignment (gateway/udp.k + native/kgw_sys.c)
    u_lim = int(extract("udp", r"let lim = udp_batch_limit\(pkt_cnt, (\d+)\);"))
    u_c_cap = int(extract("../native/kgw_sys.c", r"#define KGW_UDP_BATCH_MAX (\d+)"))
    u_op = extract("../domain/verified_kernel",
        r"fn udp_batch_limit[\s\S]*?if count ([<>=!]+) cap \{ return cap; \}")
    u_res = f"(ite {cmp(u_op, 'cnt', u_lim)} {u_lim} cnt)"
    prove("udp/batch-64-bounds", "cnt",
          "(<= 0 cnt 256)",
          f"(and (= {u_lim} 64) (= {u_c_cap} 64) (<= 0 {u_res} 64) (<= {u_res} cnt))")

    # 23. TLS ClientHello record limit clamping (domain/verified_kernel.k)
    sni_op = extract("../domain/verified_kernel",
        r"fn sni_record_limit[\s\S]*?if 5 \+ rec_len ([<>=!]+) raw_len \{ return 5 \+ rec_len; \}")
    sni_res = f"(ite {cmp(sni_op, '(+ 5 rec)', 'raw')} (+ 5 rec) raw)"
    prove("tls-sni/record-limit-bounds", "raw rec",
          "(and (<= 43 raw 1048576) (<= 38 rec 65535))",
          f"(and (<= 0 {sni_res} raw) (<= {sni_res} (+ 5 rec)))")

    # 24. TLS ClientHello field cursor advance safety (domain/verified_kernel.k)
    sni_adv_op = extract("../domain/verified_kernel",
        r"fn sni_field_advance_safe[\s\S]*?if next ([<>=!]+) limit \{ return pos, false; \}")
    sni_adv_ok = f"(not {cmp(sni_adv_op, '(+ pos hdr flen)', 'lim')})"
    prove("tls-sni/field-advance-safe", "pos hdr flen lim",
          "(and (<= 0 pos lim) (<= lim 65535) (<= 1 hdr 4) (<= 0 flen 65535))",
          f"(= {sni_adv_ok} (<= (+ pos hdr flen) lim))")

    # 25. TLS ClientHello extension bounds (domain/verified_kernel.k)
    sni_ext_op = extract("../domain/verified_kernel",
        r"fn sni_ext_bounds_valid[\s\S]*?return pos <= exts_end && pos \+ ext_len ([<>=!]+) exts_end;")
    sni_ext_ok = f"(and (<= pos eend) {cmp(sni_ext_op, '(+ pos elen)', 'eend')})"
    prove("tls-sni/extension-bounds", "pos elen eend",
          "(and (<= 0 pos 65535) (<= 0 elen 65535) (<= 0 eend 65535))",
          f"(= {sni_ext_ok} (and (<= pos eend) (<= (+ pos elen) eend)))")

    # 26. TLS SNI server_name entry non-empty bounds (domain/verified_kernel.k)
    sni_nm_op1, sni_nm_op2 = extract("../domain/verified_kernel",
        r"fn sni_name_entry_valid[\s\S]*?return nlen ([<>=!]+) 0 && sp \+ nlen ([<>=!]+) s_end;")
    sni_nm_ok = f"(and {cmp(sni_nm_op1, 'nlen', 0)} {cmp(sni_nm_op2, '(+ sp nlen)', 'send')})"
    prove("tls-sni/name-entry-bounds", "sp nlen send",
          "(and (<= 0 sp 65535) (<= 0 nlen 65535) (<= 0 send 65535))",
          f"(= {sni_nm_ok} (and (> nlen 0) (<= (+ sp nlen) send)))")

    # 27. HostSNI priority/specificity/length comparator (domain/verified_kernel.k)
    hs_op1, hs_op2, hs_op3 = extract("../domain/verified_kernel",
        r"fn hostsni_route_is_better[\s\S]*?"
        r"if prio ([<>=!]+) best_prio \{ return true; \}\s*"
        r"if prio == best_prio && spec ([<>=!]+) best_spec \{ return true; \}\s*"
        r"return prio == best_prio && spec == best_spec && pat_len ([<>=!]+) best_len;")
    hs_res = (f"(or {cmp(hs_op1, 'p', 'bp')} "
              f"(and (= p bp) {cmp(hs_op2, 's', 'bs')}) "
              f"(and (= p bp) (= s bs) {cmp(hs_op3, 'l', 'bl')}))")
    prove("tls-sni/hostsni-route-order", "p s l bp bs bl",
          "(and (<= (- 1000) p 1000) (<= 0 s 3) (<= 0 l 256) (<= (- 1000) bp 1000) (<= 0 bs 3) (<= 0 bl 256))",
          f"(= {hs_res} (or (> p bp) (and (= p bp) (> s bs)) (and (= p bp) (= s bs) (> l bl))))")

    # 28. HTTP/2 single-write HEADERS+DATA coalescing guard (domain/verified_kernel.k)
    hc_b_op, hc_hb_op, hc_mf_op, hc_cw_op, hc_sw_op = extract("../domain/verified_kernel",
        r"fn h2_can_coalesce_response_frames[\s\S]*?"
        r"if body_len ([<>=!]+) 0 \|\| hblock_len ([<>=!]+) max_frame \|\| body_len ([<>=!]+) max_frame \{ return false; \}\s*"
        r"return body_len ([<>=!]+) conn_win && body_len ([<>=!]+) stream_win;")
    hc_ok = (f"(and (not {cmp(hc_b_op, 'blen', 0)}) (not {cmp(hc_hb_op, 'hlen', 'mf')}) "
             f"(not {cmp(hc_mf_op, 'blen', 'mf')}) {cmp(hc_cw_op, 'blen', 'cwin')} {cmp(hc_sw_op, 'blen', 'swin')})")
    prove("h2/single-write-coalesce-guard", "hlen blen mf cwin swin",
          "(and (<= 0 hlen 65536) (<= 0 blen 65536) (<= 16384 mf 65536) (<= 0 cwin 65535) (<= 0 swin 65535))",
          f"(= {hc_ok} (and (> blen 0) (<= hlen mf) (<= blen mf) (<= blen cwin) (<= blen swin)))")

    # 29. HTTP/2 padded payload length non-underflow (domain/verified_kernel.k)
    hp_op = extract("../domain/verified_kernel",
        r"fn h2_padded_payload_len[\s\S]*?if flen ([<>=!]+) 1 \+ pad_len \{ return 0, false; \}")
    hp_ok = f"(not {cmp(hp_op, 'flen', '(+ 1 pad)')})"
    prove("h2/padded-payload-nonunderflow", "flen pad",
          "(and (<= 0 flen 16384) (<= 0 pad 255))",
          f"(= {hp_ok} (>= (- flen (+ 1 pad)) 0))")

    # 30. HTTP/2 WINDOW_UPDATE coalescing threshold (domain/verified_kernel.k)
    hw_op = extract("../domain/verified_kernel",
        r"fn h2_window_update_should_send[\s\S]*?return !goaway && consumed ([<>=!]+) threshold && consumed > 0;")
    hw_ok = f"(and (= ga 0) {cmp(hw_op, 'cons', 'thr')} (> cons 0))"
    prove("h2/window-update-coalesce", "cons thr ga",
          "(and (<= 0 cons 65535) (<= 1 thr 65535) (<= 0 ga 1))",
          f"(= {hw_ok} (and (= ga 0) (>= cons thr) (> cons 0)))")

    # GOAWAY blocks new streams. Existing accepted streams continue
    # receiving connection-level credit while the origin drains.
    threshold, idle_op = extract("h2_relay",
        r"h2_window_update_should_send\(dg\.recv_consumed, (\d+), "
        r"dg\.goaway_received && dg\.active_count ([<>=!]+) 0\)")
    drained = f"(and (= ga 1) {cmp(idle_op, 'active', 0)})"
    direct_update = f"(and (not {drained}) {cmp(hw_op, 'cons', threshold)} (> cons 0))"
    prove("h2/direct-grpc-draining-credit", "cons ga active",
          "(and (<= 0 cons 65535) (<= 0 ga 1) (<= 0 active 64))",
          f"(= {direct_update} (and (>= cons 16384) (or (= ga 0) (> active 0))))")

    # 31. gRPC 5-byte length-prefixed frame bounds (domain/verified_kernel.k)
    gf_m_op, gf_b_op = extract("../domain/verified_kernel",
        r"fn grpc_frame_bounds_valid[\s\S]*?"
        r"if msg_len ([<>=!]+) max_msg \{ return false; \}\s*"
        r"return off \+ 5 \+ msg_len ([<>=!]+) buf_len;")
    gf_ok = f"(and (not {cmp(gf_m_op, 'mlen', 'mmax')}) {cmp(gf_b_op, '(+ off 5 mlen)', 'blen')})"
    prove("grpc/five-byte-frame-bounds", "off mlen blen mmax",
          "(and (<= 0 off 65536) (<= 0 mlen 65536) (<= 0 blen 131072) (<= 1 mmax 65536))",
          f"(= {gf_ok} (and (<= mlen mmax) (<= (+ off 5 mlen) blen)))")

    # 32. HPACK dynamic table entry fit check (domain/verified_kernel.k)
    hd_op = extract("../domain/verified_kernel",
        r"fn hpack_dyn_entry_fits[\s\S]*?return cur_size \+ entry_size ([<>=!]+) max_size;")
    hd_ok = cmp(hd_op, "(+ cur ent)", "mmax")
    prove("hpack/dyn-table-fit-bounds", "cur ent mmax",
          "(and (<= 0 cur 65536) (<= 0 ent 65536) (<= 0 mmax 65536))",
          f"(= {hd_ok} (<= (+ cur ent) mmax))")

    # 33. Scale-buffer timeout clamping (domain/verified_kernel.k)
    sb_lo_op, sb_hi_op = extract("../domain/verified_kernel",
        r"fn scale_buffer_timeout_ms_checked[\s\S]*?"
        r"if secs ([<>=!]+) 0 \{ return 1; \}\s*"
        r"if secs ([<>=!]+) 3600 \{ return 3600000; \}")
    sb_res = f"(ite {cmp(sb_lo_op, 's', 0)} 1 (ite {cmp(sb_hi_op, 's', 3600)} 3600000 (* s 1000)))"
    prove("resilience/scale-buffer-timeout-clamp", "s",
          "(<= (- 100) s 10000)",
          f"(and (<= 1 {sb_res} 3600000) (=> (<= 1 s 3600) (= {sb_res} (* s 1000))))")

    # 34. Circuit breaker open/trip semantics (domain/verified_kernel.k)
    cb_o_op = extract("../domain/verified_kernel",
        r"fn cb_is_open[\s\S]*?return open_until_us > 0 && now_us ([<>=!]+) open_until_us;")
    cb_t_op = extract("../domain/verified_kernel",
        r"fn cb_should_trip[\s\S]*?return threshold > 0 && failures ([<>=!]+) threshold;")
    cb_open = f"(and (> until 0) {cmp(cb_o_op, 'now', 'until')})"
    cb_trip = f"(and (> thr 0) {cmp(cb_t_op, 'fails', 'thr')})"
    prove("resilience/circuit-breaker-state", "now until fails thr",
          "(and (<= 0 now 1000000) (<= 0 until 1000000) (<= 0 fails 100) (<= 0 thr 100))",
          f"(and (= {cb_open} (and (> until 0) (< now until))) (= {cb_trip} (and (> thr 0) (>= fails thr))))")

    # 35. Fixed-window rate limiter exactness (domain/verified_kernel.k)
    rl_op = extract("../domain/verified_kernel",
        r"fn rl_fixed_window_admit[\s\S]*?if cur_count ([<>=!]+) limit \{ return cur_count, false; \}")
    rl_allow = f"(or (= same 0) (not {cmp(rl_op, 'cur', 'lim')}))"
    rl_next = f"(ite (= same 0) 1 (ite {cmp(rl_op, 'cur', 'lim')} cur (+ cur 1)))"
    prove("middleware/fixed-window-ratelimit", "cur lim same",
          "(and (<= 0 cur 10000) (<= 1 lim 10000) (<= 0 same 1))",
          f"(and (= {rl_allow} (or (= same 0) (< cur lim))) (=> {rl_allow} (<= 1 {rl_next} lim)))")

    # 36. IPv4 CIDR prefix range validity (domain/verified_kernel.k)
    cidr_lo, cidr_hi = extract("../domain/verified_kernel",
        r"fn ipv4_cidr_prefix_valid[\s\S]*?return 0 ([<>=!]+) prefix && prefix ([<>=!]+) 32;")
    cidr_ok = f"(and {cmp(cidr_lo, 0, 'p')} {cmp(cidr_hi, 'p', 32)})"
    prove("middleware/ipv4-cidr-prefix", "p",
          "(<= (- 10) p 64)",
          f"(= {cidr_ok} (and (<= 0 p) (<= p 32)))")

    # 37. Inference inflight admission & pressure clamping (domain/verified_kernel.k)
    inf_op = extract("../domain/verified_kernel",
        r"fn inference_inflight_can_admit[\s\S]*?return active_limit < 0 \|\| active ([<>=!]+) active_limit;")
    inf_p_op = extract("../domain/verified_kernel",
        r"fn inference_pressure_bp_clamped[\s\S]*?if demand ([<>=!]+) 100 \{ return 10000; \}")
    inf_ok = f"(or (< lim 0) {cmp(inf_op, 'act', 'lim')})"
    inf_bp = f"(ite {cmp(inf_p_op, 'dem', 100)} 10000 (* dem 100))"
    prove("inference/inflight-and-pressure", "act lim dem",
          "(and (<= 0 act 1000) (<= (- 1) lim 1000) (<= 0 dem 1000))",
          f"(and (= {inf_ok} (or (< lim 0) (< act lim))) (<= 0 {inf_bp} 10000))")

    # 38. Control-plane budget tier reserve & non-negative refund (domain/verified_kernel.k)
    bt_op = extract("../domain/verified_kernel",
        r"fn budget_tier_can_reserve[\s\S]*?return used \+ units ([<>=!]+) lim;")
    br_op = extract("../domain/verified_kernel",
        r"fn budget_refund_checked[\s\S]*?if refund ([<>=!]+) used \{ return 0; \}")
    bt_ok = cmp(bt_op, "(+ used units)", "lim")
    br_res = f"(ite {cmp(br_op, 'ref', 'used')} 0 (- used ref))"
    prove("control-plane/budget-reserve-refund", "used units lim ref",
          "(and (<= 0 used 100000) (<= 1 units 100000) (<= 0 lim 100000) (<= 0 ref 100000))",
          f"(and (= {bt_ok} (<= (+ used units) lim)) (<= 0 {br_res} used))")

    # 39. Control-plane delegation depth/TTL/narrowing monotonicity (domain/verified_kernel.k)
    dd_op = extract("../domain/verified_kernel",
        r"fn delegation_depth_valid[\s\S]*?return 1 <= depth && depth ([<>=!]+) max_depth;")
    dn_d_op, dn_e_op = extract("../domain/verified_kernel",
        r"fn delegation_child_narrowed[\s\S]*?return child_depth >= 1 && child_depth ([<>=!]+) parent_depth && child_exp ([<>=!]+) parent_exp;")
    dd_ok = f"(and (<= 1 d) {cmp(dd_op, 'd', 3)})"
    dn_ok = f"(and (>= cd 1) {cmp(dn_d_op, 'cd', 'pd')} {cmp(dn_e_op, 'ce', 'pe')})"
    prove("control-plane/delegation-narrowing", "d cd pd ce pe",
          "(and (<= 0 d 10) (<= 0 cd 10) (<= 1 pd 3) (<= 0 ce 10000) (<= 0 pe 10000))",
          f"(and (= {dd_ok} (and (<= 1 d) (<= d 3))) (= {dn_ok} (and (>= cd 1) (< cd pd) (<= ce pe))))")

    # 40. Edge worker O(1) healthy balancer fast-skip safety (domain/verified_kernel.k)
    eb_sc_op = extract("../domain/verified_kernel",
        r"fn edge_balancer_fast_skip_safe[\s\S]*?return server_count ([<>=!]+) 1 && !has_custom_health && !worker_dirty;")
    eb_ok = f"(and {cmp(eb_sc_op, 'sc', 1)} (= ch 0) (= wd 0))"
    prove("proxy/balancer-fast-skip-safety", "sc ch wd",
          "(and (<= 0 sc 16) (<= 0 ch 1) (<= 0 wd 1))",
          f"(= {eb_ok} (and (= sc 1) (= ch 0) (= wd 0)))")

    # --- Round 5: 20 Additional Protocol Hardening, RFC 6455, OpenAI MaaS,
    #     Health Hysteresis, Weighted Revisions & HTTP/1.1 Security Proofs ---

    # 41. HTTP/2 SETTINGS payload length multiple-of-6 & frame cap
    h2s_op, h2s_mod = extract("../domain/verified_kernel",
        r"fn h2_settings_frame_len_valid[\s\S]*?return flen ([<>=!]+) 16384 && flen % (\d+) == 0;")
    h2s_ok = f"(and {cmp(h2s_op, 'fl', 16384)} (= (mod fl {h2s_mod}) 0))"
    prove("h2/settings-frame-mod6", "fl", "(<= 0 fl 32768)",
          f"(= {h2s_ok} (and (<= fl 16384) (= (mod fl 6) 0)))")

    # 42. HTTP/2 CONTINUATION flood guard (CVE-2024-27304)
    h2c_op = extract("../domain/verified_kernel",
        r"fn h2_continuation_flood_ok[\s\S]*?return 0 <= cont_count && cont_count ([<>=!]+) max_cont;")
    h2c_ok = f"(and (<= 0 cc) {cmp(h2c_op, 'cc', 'mc')})"
    prove("h2/continuation-flood-guard", "cc mc", "(and (<= 0 cc 128) (<= 1 mc 64))",
          f"(= {h2c_ok} (< cc mc))")

    # 43. HTTP/2 Rapid Reset RST_STREAM budget guard (CVE-2023-44487)
    h2r_op = extract("../domain/verified_kernel",
        r"fn h2_rst_stream_budget_ok[\s\S]*?return 0 <= rst_count && rst_count ([<>=!]+) max_rst;")
    h2r_ok = f"(and (<= 0 rc) {cmp(h2r_op, 'rc', 'mr')})"
    prove("h2/rst-stream-rapid-reset", "rc mr", "(and (<= 0 rc 256) (<= 1 mr 200))",
          f"(= {h2r_ok} (< rc mr))")

    # 44. HTTP/2 header block size accumulation guard
    h2hl_op = extract("../domain/verified_kernel",
        r"fn h2_header_list_size_ok[\s\S]*?return cur_bytes \+ add_bytes ([<>=!]+) max_bytes;")
    prove("h2/header-list-budget", "cb ab mb",
          "(and (<= 0 cb 131072) (<= 0 ab 131072) (<= 1 mb 131072))",
          f"(= {cmp(h2hl_op, '(+ cb ab)', 'mb')} (<= (+ cb ab) mb))")

    # 45. HTTP/2 GOAWAY stream rejection invariant (RFC 9113 §6.8)
    h2g_op = extract("../domain/verified_kernel",
        r"fn h2_goaway_stream_admissible[\s\S]*?return !goaway_sent \|\| stream_id ([<>=!]+) last_stream_id;")
    h2g_ok = f"(or (= ga 0) {cmp(h2g_op, 'sid', 'lsid')})"
    prove("h2/goaway-stream-reject", "sid lsid ga",
          "(and (<= 1 sid 1000) (<= 0 lsid 1000) (<= 0 ga 1))",
          f"(= {h2g_ok} (or (= ga 0) (<= sid lsid)))")

    # 46. HPACK circular dynamic table ring slot modulo bounds
    hpr_op = extract("../domain/verified_kernel",
        r"fn hpack_ring_slot_index[\s\S]*?return \(head ([+-]) offset\) % cap;")
    hpr_idx = f"(mod ({hpr_op} head off) cap)"
    prove("hpack/ring-slot-mod-bounds", "head off cap",
          "(and (<= 1 cap 4096) (<= 0 head) (< head cap) (<= 0 off) (< off cap))",
          f"(and (<= 0 {hpr_idx}) (< {hpr_idx} cap) (= {hpr_idx} (mod (+ head off) cap)))",
          logic="QF_NIA")

    # 47. WebSocket RFC 6455 §5.5 control frame 125-byte cap
    wsc_op = extract("../domain/verified_kernel",
        r"fn ws_control_frame_len_valid[\s\S]*?return opcode < 8 \|\| payload_len ([<>=!]+) 125;")
    wsc_ok = f"(or (< op 8) {cmp(wsc_op, 'plen', 125)})"
    prove("ws/control-frame-125-cap", "op plen",
          "(and (<= 0 op 15) (<= 0 plen 1024))",
          f"(= {wsc_ok} (or (< op 8) (<= plen 125)))")

    # 48. WebSocket RFC 6455 §7.4 valid close status codes
    wscl_hi = extract("../domain/verified_kernel",
        r"fn ws_close_code_valid[\s\S]*?if 1000 <= code && code ([<>=!]+) 1003 \{ return true; \}")
    wscl_ok = (f"(or (and (<= 1000 code) {cmp(wscl_hi, 'code', 1003)}) "
               f"(and (<= 1007 code) (<= code 1011)) (and (<= 3000 code) (<= code 4999)))")
    prove("ws/close-code-rfc6455", "code", "(<= 0 code 6000)",
          f"(= {wscl_ok} (or (and (<= 1000 code) (<= code 1003)) "
          f"(and (<= 1007 code) (<= code 1011)) (and (<= 3000 code) (<= code 4999))))")

    # 49. WebSocket fragmented message reassembly cap
    wsf_op = extract("../domain/verified_kernel",
        r"fn ws_fragment_accum_ok[\s\S]*?if cur_len \+ add_len ([<>=!]+) max_msg \{ return cur_len, false; \}")
    wsf_rej = cmp(wsf_op, "(+ cl al)", "mm")
    prove("ws/fragment-accum-bound", "cl al mm",
          "(and (<= 0 cl 65536) (<= 0 al 65536) (<= 1 mm 65536))",
          f"(= (not {wsf_rej}) (<= (+ cl al) mm))")

    # 50. WebSocket RFC 6455 §5.3 masking key offset mod 4
    wsm_mod = extract("../domain/verified_kernel",
        r"fn ws_mask_key_offset[\s\S]*?return idx % (\d+);")
    prove("ws/mask-key-mod4", "idx", "(<= 0 idx 1000000)",
          f"(and (<= 0 (mod idx {wsm_mod})) (< (mod idx {wsm_mod}) 4) (= (mod idx {wsm_mod}) (mod idx 4)))")

    # 51. OpenAI total tokens exact overflow-free sum
    oai_op = extract("../domain/verified_kernel",
        r"fn openai_total_tokens_checked[\s\S]*?return prompt_toks ([+-]) comp_toks;")
    oai_sum = f"({oai_op} pt ct)"
    prove("openai/total-tokens-sum", "pt ct",
          "(and (<= 0 pt 1000000) (<= 0 ct 1000000))",
          f"(and (= {oai_sum} (+ pt ct)) (>= {oai_sum} pt) (>= {oai_sum} ct))")

    # 52. OpenAI pre-flight TPM settlement delta exactness
    oait_op = extract("../domain/verified_kernel",
        r"fn openai_tpm_settle_delta[\s\S]*?return actual ([+-]) reserved;")
    oait_d = f"({oait_op} act res)"
    prove("openai/tpm-settle-exact", "res act",
          "(and (<= 0 res 1000000) (<= 0 act 1000000))",
          f"(= {oait_d} (- act res))")

    # 53. OpenAI KV-cache consistent affinity slot bounds
    oaik_op = extract("../domain/verified_kernel",
        r"fn openai_kv_affinity_slot[\s\S]*?return key_hash (%) n_backends;")
    oaik_res = f"(mod kh nb)" if oaik_op == "%" else "(- 1)"
    oaik_guard = extract("../domain/verified_kernel",
        r"fn openai_kv_affinity_slot[\s\S]*?1 ([<>=!]+) n_backends && n_backends <= 1024")
    prove("openai/kv-affinity-mod-slot", "kh nb",
          "(and (<= 0 kh 10000000) (<= 1 nb 1024))",
          f"(and {cmp(oaik_guard, 1, 'nb')} (<= 0 {oaik_res}) (< {oaik_res} nb))",
          logic="QF_NIA")

    # 54. OpenAI SSE chunk tail accumulator bound
    oais_op = extract("../domain/verified_kernel",
        r"fn openai_sse_chunk_within_cap[\s\S]*?return cur_bytes \+ chunk_len ([<>=!]+) max_buf;")
    prove("openai/sse-chunk-cap", "cb cl mb",
          "(and (<= 0 cb 65536) (<= 0 cl 65536) (<= 1 mb 65536))",
          f"(= {cmp(oais_op, '(+ cb cl)', 'mb')} (<= (+ cb cl) mb))")

    # 55. Active health-check hysteresis rise/fall state transition
    hh_fall_op, hh_rise_op = extract("../domain/verified_kernel",
        r"fn health_hysteresis_next[\s\S]*?return !\(fall > 0 && fail_streak ([<>=!]+) fall\);\s*\}\s*return rise > 0 && ok_streak ([<>=!]+) rise;")
    hh_next = f"(ite (= h 1) (not (and (> fl 0) {cmp(hh_fall_op, 'fs', 'fl')})) (and (> rs 0) {cmp(hh_rise_op, 'os', 'rs')}))"
    prove("health/hysteresis-rise-fall", "h os fs rs fl",
          "(and (<= 0 h 1) (<= 0 os 10) (<= 0 fs 10) (<= 0 rs 10) (<= 0 fl 10))",
          f"(= {hh_next} (or (and (= h 1) (not (and (> fl 0) (>= fs fl)))) (and (= h 0) (> rs 0) (>= os rs))))")

    # 56. Zero-downtime reload generation strict monotonicity
    rg_op = extract("../domain/verified_kernel",
        r"fn reload_gen_advance[\s\S]*?return cur_gen ([+-]) 1;")
    rg_next = f"({rg_op} cg 1)"
    prove("reload/gen-monotone-step", "cg", "(<= 0 cg 1000000)",
          f"(and (> {rg_next} cg) (= {rg_next} (+ cg 1)))")

    # 57. Weighted revision binary split selection bounds
    wr_op = extract("../domain/verified_kernel",
        r"fn weighted_revision_select_two[\s\S]*?if slot ([<>=!]+) w0 \{ return 0; \}")
    wr_res = f"(ite {cmp(wr_op, 'slot', 'w0')} 0 1)"
    prove("revision/weighted-split-bounds", "slot w0 w1",
          "(and (<= 0 w0 1000) (<= 0 w1 1000) (> (+ w0 w1) 0) (<= 0 slot) (< slot (+ w0 w1)))",
          f"(= {wr_res} (ite (< slot w0) 0 1))")

    # 58. Audit hash-chain strict contiguous sequence invariant
    ac_op = extract("../domain/verified_kernel",
        r"fn audit_chain_seq_next[\s\S]*?return next_seq == cur_seq ([+-]) 1;")
    prove("audit/chain-seq-contiguous", "cs ns",
          "(and (<= 0 cs 1000000) (<= 0 ns 1000000))",
          f"(= (= ns ({ac_op} cs 1)) (= ns (+ cs 1)))")

    # 59. Fail-closed revocation freshness window check
    rf_op = extract("../domain/verified_kernel",
        r"fn revocation_freshness_ok[\s\S]*?return now_us >= last_sync_us && now_us - last_sync_us ([<>=!]+) max_age_us;")
    rf_ok = f"(or (= ma 0) (and (>= nw ls) {cmp(rf_op, '(- nw ls)', 'ma')}))"
    prove("revocation/freshness-fail-closed", "nw ls ma",
          "(and (<= 0 nw 1000000) (<= 0 ls 1000000) (<= 0 ma 1000000))",
          f"(= {rf_ok} (or (= ma 0) (and (>= nw ls) (<= (- nw ls) ma))))")

    # 60. HTTP/1.1 URI length & header section byte budget guards
    hu_op = extract("../domain/verified_kernel",
        r"fn http1_uri_len_valid[\s\S]*?return 1 <= uri_len && uri_len ([<>=!]+) max_uri;")
    hhb_op = extract("../domain/verified_kernel",
        r"fn http1_header_bytes_ok[\s\S]*?return cur_bytes \+ add_bytes ([<>=!]+) max_bytes;")
    prove("http1/uri-and-header-limits", "ul mu cb ab mb",
          "(and (<= 0 ul 32768) (<= 1 mu 16384) (<= 0 cb 65536) (<= 0 ab 65536) (<= 1 mb 65536))",
          f"(and (= (and (<= 1 ul) {cmp(hu_op, 'ul', 'mu')}) (and (<= 1 ul) (<= ul mu))) "
          f"(= {cmp(hhb_op, '(+ cb ab)', 'mb')} (<= (+ cb ab) mb)))")

    # --- HTTP/3 (RFC 9114), QUIC Varint (RFC 9000) & QPACK (RFC 9204) Proofs (61..70) ---

    # 61. QUIC RFC 9000 §16 varint encoded byte length boundaries
    qv1, qv2, qv4 = extract("../domain/verified_kernel",
        r"fn quic_varint_encoded_len[\s\S]*?if val ([<>=!]+) 63 \{ return 1; \}\s*"
        r"if val ([<>=!]+) 16383 \{ return 2; \}\s*if val ([<>=!]+) 1073741823 \{ return 4; \}")
    qv_len = f"(ite {cmp(qv1, 'v', 63)} 1 (ite {cmp(qv2, 'v', 16383)} 2 (ite {cmp(qv4, 'v', 1073741823)} 4 8)))"
    prove("h3/quic-varint-length", "v", "(<= 0 v 2000000000)",
          f"(= {qv_len} (ite (<= v 63) 1 (ite (<= v 16383) 2 (ite (<= v 1073741823) 4 8))))")

    # 62. QUIC varint prefix byte decoding length
    qp1, qp2, qp4 = extract("../domain/verified_kernel",
        r"fn quic_varint_prefix_len[\s\S]*?if first_byte ([<>=!]+) 64 \{ return 1; \}\s*"
        r"if first_byte ([<>=!]+) 128 \{ return 2; \}\s*if first_byte ([<>=!]+) 192 \{ return 4; \}")
    qp_len = f"(ite {cmp(qp1, 'b', 64)} 1 (ite {cmp(qp2, 'b', 128)} 2 (ite {cmp(qp4, 'b', 192)} 4 8)))"
    prove("h3/quic-varint-prefix", "b", "(<= 0 b 255)",
          f"(= {qp_len} (ite (< b 64) 1 (ite (< b 128) 2 (ite (< b 192) 4 8))))")

    # 63. QUIC varint & HTTP/3 frame slice buffer bounds
    qvf_op = extract("../domain/verified_kernel",
        r"fn quic_varint_fits_buf[\s\S]*?return off \+ need ([<>=!]+) buf_len;")
    h3f_op = extract("../domain/verified_kernel",
        r"fn h3_frame_payload_fits[\s\S]*?return off \+ flen ([<>=!]+) buf_len;")
    prove("h3/frame-slice-bounds", "off need flen blen mfrm",
          "(and (<= 0 off 65536) (<= 1 need 8) (<= 0 flen 65536) (<= 0 blen 65536) (<= 1 mfrm 65536))",
          f"(and (= {cmp(qvf_op, '(+ off need)', 'blen')} (<= (+ off need) blen)) "
          f"(= (and (<= flen mfrm) {cmp(h3f_op, '(+ off flen)', 'blen')}) (and (<= flen mfrm) (<= (+ off flen) blen))))")

    # 64. HTTP/3 RFC 9114 §7.2.8 reserved HTTP/2 frame type rejection
    h3r_ops = extract("../domain/verified_kernel",
        r"fn h3_frame_type_is_reserved_h2[\s\S]*?return ftype == (\d+) \|\| ftype == (\d+) \|\| ftype == (\d+) \|\| ftype == (\d+);")
    h3r_is = f"(or (= ft {h3r_ops[0]}) (= ft {h3r_ops[1]}) (= ft {h3r_ops[2]}) (= ft {h3r_ops[3]}))"
    prove("h3/reserved-h2-frames", "ft", "(<= 0 ft 32)",
          f"(= {h3r_is} (or (= ft 2) (= ft 6) (= ft 8) (= ft 9)))")

    # 65. HTTP/3 RFC 9114 §7.2.8 GREASE frame type formula (0x1f * N + 0x21)
    h3g_mul, h3g_off = extract("../domain/verified_kernel",
        r"fn h3_grease_frame_type[\s\S]*?return (\d+) \* n \+ (\d+);")
    h3g_val = f"(+ (* {h3g_mul} n) {h3g_off})"
    prove("h3/grease-frame-mod31", "n", "(and (<= 0 n) (<= n 1000000000))",
          f"(and (= {h3g_val} (+ (* 31 n) 33)) (>= {h3g_val} 33) (= (mod (- {h3g_val} 33) 31) 0))")

    # 66. HTTP/3 RFC 9114 §7.2.4.1 reserved HTTP/2 settings rejection
    h3s_ids = extract("../domain/verified_kernel",
        r"fn h3_setting_id_is_reserved_h2[\s\S]*?return sid == (\d+) \|\| sid == (\d+) \|\| sid == (\d+) \|\| sid == (\d+);")
    h3s_is = f"(or (= s {h3s_ids[0]}) (= s {h3s_ids[1]}) (= s {h3s_ids[2]}) (= s {h3s_ids[3]}))"
    prove("h3/reserved-h2-settings", "s", "(<= 0 s 16)",
          f"(= {h3s_is} (or (= s 2) (= s 3) (= s 4) (= s 5)))")

    # 67. HTTP/3 RFC 9114 §6.2.1 control stream frame ordering & restriction
    h3c_first = extract("../domain/verified_kernel",
        r"fn h3_control_frame_allowed[\s\S]*?if !got_settings \{ return ftype == (\d+); \}")
    h3c_allow = (f"(ite (= gs 0) (= ft {h3c_first}) "
                 f"(and (distinct ft 0) (distinct ft 1) (distinct ft 4) (distinct ft 5) "
                 f"(distinct ft 2) (distinct ft 6) (distinct ft 8) (distinct ft 9)))")
    prove("h3/control-stream-ordering", "ft gs", "(and (<= 0 ft 20) (<= 0 gs 1))",
          f"(= {h3c_allow} (ite (= gs 0) (= ft 4) "
          f"(and (distinct ft 0) (distinct ft 1) (distinct ft 4) (distinct ft 5) "
          f"(distinct ft 2) (distinct ft 6) (distinct ft 8) (distinct ft 9))))")

    # 68. HTTP/3 RFC 9114 §4.1 request stream forbidden control frames
    h3rq_ids = extract("../domain/verified_kernel",
        r"fn h3_request_frame_allowed[\s\S]*?if ftype == (\d+) \|\| ftype == (\d+) \|\| ftype == (\d+) \|\| ftype == (\d+) \|\| ftype == (\d+) \{ return false; \}")
    h3rq_allow = (f"(and (distinct ft {h3rq_ids[0]}) (distinct ft {h3rq_ids[1]}) (distinct ft {h3rq_ids[2]}) "
                  f"(distinct ft {h3rq_ids[3]}) (distinct ft {h3rq_ids[4]}) "
                  f"(distinct ft 2) (distinct ft 6) (distinct ft 8) (distinct ft 9))")
    prove("h3/request-stream-frames", "ft", "(<= 0 ft 20)",
          f"(= {h3rq_allow} (and (distinct ft 3) (distinct ft 4) (distinct ft 5) (distinct ft 7) (distinct ft 13) "
          f"(distinct ft 2) (distinct ft 6) (distinct ft 8) (distinct ft 9)))")

    # 69. QPACK RFC 9204 static table index bounds & zero-capacity RIC check
    qp_hi = extract("../domain/verified_kernel",
        r"fn h3_qpack_static_index_valid[\s\S]*?return 0 <= idx && idx ([<>=!]+) 98;")
    qric_op = extract("../domain/verified_kernel",
        r"fn h3_qpack_ric_valid[\s\S]*?return max_table_cap ([<>=!]+) 0 \|\| ric == 0;")
    prove("h3/qpack-static-and-ric", "idx ric cap",
          "(and (<= (- 2) idx 110) (<= 0 ric 100) (<= 0 cap 4096))",
          f"(and (= (and (<= 0 idx) {cmp(qp_hi, 'idx', 98)}) (and (<= 0 idx) (<= idx 98))) "
          f"(= (or {cmp(qric_op, 'cap', 0)} (= ric 0)) (or (> cap 0) (= ric 0))))")

    # 70. HTTP/3 active concurrent streams admission cap
    h3a_op = extract("../domain/verified_kernel",
        r"fn h3_active_streams_can_admit[\s\S]*?return 0 <= active && active ([<>=!]+) max_streams;")
    prove("h3/active-streams-cap", "act lim",
          "(and (<= 0 act 256) (<= 1 lim 128))",
          f"(= (and (<= 0 act) {cmp(h3a_op, 'act', 'lim')}) (< act lim))")

    # 71. HTTP/3 RFC 9114 §5.2 GOAWAY next client bidirectional stream ID step (+4, mod 4 == 0)
    h3go_step = extract("../domain/verified_kernel",
        r"fn h3_goaway_next_stream_id[\s\S]*?return last_bidi \+ (\d+);")
    prove("h3/goaway-stream-id-step", "k", "(and (<= (- 1) k) (<= k 1000000))",
          f"(let ((lb (* 4 k))) (let ((nxt (+ lb {h3go_step}))) "
          f"(and (= nxt (+ lb 4)) (= (mod nxt 4) 0) (>= nxt 0))))")

    # 72. HTTP/3 connection admission cap (min of hard_max and optional ep_max)
    h3c_hard, h3c_ep = extract("../domain/verified_kernel",
        r"fn h3_conn_admit_cap[\s\S]*?if active < 0 \|\| active ([<>=!]+) hard_max \{ return false; \}\s*if ep_max > 0 && active ([<>=!]+) ep_max \{ return false; \}")
    h3c_ok = f"(and (>= act 0) (not {cmp(h3c_hard, 'act', 'hmax')}) (not (and (> emax 0) {cmp(h3c_ep, 'act', 'emax')})))"
    prove("h3/conn-admit-cap", "act emax hmax",
          "(and (<= (- 1) act 1024) (<= 0 emax 1024) (<= 1 hmax 1024))",
          f"(= {h3c_ok} (and (>= act 0) (< act hmax) (or (<= emax 0) (< act emax))))")


def prove_inference_credit():
    """One grant ledger step, assuming a successfully loaded nonnegative balance."""
    file = "inference_limits"
    unit = int(extract(file, r"let INFERENCE_LIMIT_UNIT: i64 = (\d+);"))
    maximum = int(extract(file, r"let INFERENCE_MAX_CREDIT: i64 = (\d+);"))
    if unit != 60_000_000 or maximum != MAX_I64:
        raise ValueError("unexpected grant credit scale")
    guard = extract(file, r"return if value ([<>!=]+) INFERENCE_MAX_CREDIT / INFERENCE_LIMIT_UNIT "
                    r"\{ INFERENCE_MAX_CREDIT \}\s*else \{ value \* INFERENCE_LIMIT_UNIT \};")
    scaled = f"(* value {unit})"
    saturates = cmp(guard, "value", maximum // unit)
    prove("grant/scale", "value", f"(<= 0 value {maximum})",
          f"(and (= {saturates} (> {scaled} {maximum})) "
          f"(=> (not {saturates}) (<= 0 {scaled} {maximum})))")

    # credit is the result of the separately checked saturating scale.
    # Cap refunds before addition, including if refill exhausted all headroom.
    refund = extract(file,
        r"if actual >= 0 && actual < reservation \{\s*budget.tokens ([+-])= "
        r"min\(token_capacity - budget.tokens, inference_budget_scaled\(reservation - actual\)\);")
    domain = f"(and (<= 0 balance cap {maximum}) (<= 0 credit {maximum}))"
    refunded = f"({refund} balance (ite (< (- cap balance) credit) (- cap balance) credit))"
    prove("grant/refund", "balance cap credit", domain,
          f"(and (<= balance {refunded} cap) "
          f"(= {refunded} (ite (> (+ balance credit) cap) cap (+ balance credit))))")

    charge = extract(file, r"else if actual > reservation \{\s*budget.tokens = max\(0, budget.tokens "
                     r"([+-]) inference_budget_scaled\(actual - reservation\)\);")
    delta = f"({charge} balance credit)"
    debited = f"(ite (< {delta} 0) 0 {delta})"
    prove("grant/overage", "balance cap credit", domain,
          f"(and (<= (- {maximum}) {delta} {maximum}) (<= 0 {debited} balance) "
          f"(= {debited} (ite (> credit balance) 0 (- balance credit))))")

    # Model the three mutually exclusive grant decisions after request debit.
    tpm, funds, active, change = extract(file,
        r"if reservation ([<>!=]+) grant.tpm \|\| must_reserve ([<>!=]+) budget.tokens \{[^{}]*"
        r"decision = 429;\s*\} else if budget.active ([<>!=]+) grant.concurrency \{\s*"
        r"retry_after = 1;\s*decision = 430;\s*\} else \{\s*budget.tokens -= must_reserve;\s*"
        r"budget.active([+-])\4;")
    rate = f"(or {cmp(tpm, 'requested', 'limit')} {cmp(funds, 'credit', 'balance')})"
    decision = f"(ite {rate} 429 (ite {cmp(active,'active','slots')} 430 200))"
    count = f"({change} active 1)"
    prove("grant/admission", "requested limit balance credit active slots",
          f"(and (<= 0 requested {maximum}) (<= 1 limit {maximum}) (<= 0 credit {maximum}) "
          f"(<= 0 balance {maximum}) (<= 0 active {maximum}) (<= 1 slots {maximum}))",
          f"(and (= {decision} (ite (or (< limit requested) (< balance credit)) 429 "
          f"(ite (<= slots active) 430 200))) (=> (= {decision} 200) "
          f"(and (<= 0 (- balance credit) balance) (< active {count}) (<= {count} slots))))")


def prove_provider_transitions():
    """One main-loop tick, with nonnegative Unix microseconds and a live snapshot."""
    zero, compare = extract("proxy",
        r"if pending\.due_us ([!=]+) 0 \|\| now ([><=]+) pending\.due_us \{ return false; \}")
    skip = f"(or {cmp(zero,'due',0)} {cmp(compare,'now','due')})"
    prove("provider/dispatch", "now due", f"(and (<= 1 now {MAX_I64}) (<= 0 due {MAX_I64}))",
          f"(= (not {skip}) (and (> due 0) (>= now due)))")

    sign, delta = extract("proxy",
        r"if changed && !snapshot_apply_gateway_listeners\(snap, cfg, live, -1, acl, err\) \{\s*"
        r"pending\.due_us = now ([+-]) (\d+);\s*return false;\s*\}\s*"
        r"committed\.clear\(\);\s*committed\.append\(pending\.block_text\);\s*"
        r"pending\.block_text\.clear\(\);\s*pending\.due_us = 0;\s*return changed;")
    retry = f"({sign} now {delta})"
    prove("provider/retry", "now", f"(<= 1 now {MAX_I64 - 1000000})",
          f"(and (< now {retry}) (<= {retry} {MAX_I64}) (= (- {retry} now) 1000000))")

    # The staging, commit and publication calls are modeled as atomic steps.
    guards = extract("listener",
        r"if (!?)snapshot_validate_cas\(snap, cfg, expected_generation, acl, candidate, err\) \{ return false; \}\s*"
        r"var prepared: PreparedGatewayListener\[>\.\.\] = \[\];\s*defer discard_prepared_listeners\(prepared\);\s*"
        r"if (!?)stage_gateway_listeners\(live, candidate, prepared, err\) \{ return false; \}\s*"
        r"if (!?)snapshot_commit_cas\(snap, cfg, candidate, acl, err\) \{ return false; \}\s*"
        r"commit_gateway_listeners\(live, prepared, acl\);\s*return true;")
    flags = ("valid", "bound", "saved")
    steps = [f"(= {name} {int(op == '!')})" for name, op in zip(flags, guards)]
    prove("provider/publication", " ".join(flags), "(and " + " ".join(f"(<= 0 {x} 1)" for x in flags) + ")",
          "(= (and " + " ".join(steps) + ") (= (+ valid bound saved) 3))")


def prove_grpc_origin_windows():
    """One origin SETTINGS or WINDOW_UPDATE step, after decoding the frame."""
    # A successful reusable call advances to the next odd stream without
    # carrying stream-local credit into the following call.
    start = extract("grpc", r"struct GrpcOriginFlow \{\s*stream_id: u64 = (\d+),")
    op, bound = extract("grpc", r"flow.received_settings && flow.stream_id ([<>=!]+) (\d+) &&")
    step, delta = extract("grpc", r"session.can_reuse = true;\s*flow.stream_id ([+-])= (\d+);\s*"
                         r"flow.stream_window = flow.initial_window;")
    current = f"(+ {start} (* 2 n))"
    following = f"({step} {current} {delta})"
    allowed = cmp(op, current, bound)
    prove("grpc/reuse-stream-ids", "n", "(<= 0 n 255)",
          f"""(and (= {current} (+ 1 (* 2 n))) (= {allowed} (< n 255))
              (=> {allowed} (and (= {following} (+ 3 (* 2 n))) (<= 3 {following} 511))))""")
    window = extract("h2", r"let H2_DEFAULT_WINDOW_SIZE: i64 = (\d+);")
    sign = extract("grpc", r"let used = H2_DEFAULT_WINDOW_SIZE ([+-]) pending.window;\s*"
                   r"if used == 0 \|\| h2_send_window_update\(up_t, 0, used, total_deadline, true\)")
    used = f"({sign} {window} remaining)"
    prove("grpc/reuse-connection-credit", "remaining", "(<= 0 remaining 65535)",
          f"(and (<= 0 {used} 65535) (= (+ remaining {used}) 65535))")

    maximum = int(extract("h2", r"let H2_MAX_WINDOW_SIZE: i64 = (\d+);"))
    minimum = int(extract("h2", r"let H2_DEFAULT_MAX_FRAME_SIZE: i64 = (\d+);"))
    if (maximum, minimum) != (2**31 - 1, 2**14):
        raise ValueError("unexpected HTTP/2 limits")
    first, second, value_op, next_op = extract("grpc",
        r"if key == 4 \{\s*let next = flow\.stream_window ([+-]) value ([+-]) flow\.initial_window;\s*"
        r"if value ([><=]+) H2_MAX_WINDOW_SIZE \|\| next ([><=]+) H2_MAX_WINDOW_SIZE \{ return -1; \}\s*"
        r"flow\.stream_window = next;\s*flow\.initial_window = value;")
    # A peer can shrink below the credit already consumed. The new window can
    # be negative, but the balance relative to the advertised initial size is invariant.
    intermediate = f"({first} actual value)"
    new = f"({second} {intermediate} initial)"
    rejected = f"(or {cmp(value_op,'value',maximum)} {cmp(next_op,new,maximum)})"
    prove("grpc/initial-window", "initial actual value",
          f"(and (<= 0 initial {maximum}) (<= (- {maximum}) (- actual initial)) "
          f"(<= actual {maximum}) (<= 0 value {2**32-1}))",
          f"(and (<= (- {MAX_I64}) {intermediate} {MAX_I64}) (<= (- {MAX_I64}) {new} {MAX_I64}) "
          f"(= {rejected} (or (> value {maximum}) (> (+ (- actual initial) value) {maximum}))) "
          f"(=> (not {rejected}) (and (= (- {new} value) (- actual initial)) "
          f"(<= (- {maximum}) {new} {maximum}))))")

    lower, upper, high = extract("grpc",
        r"if key == 5 \{\s*if value ([><=]+) H2_DEFAULT_MAX_FRAME_SIZE \|\| value ([><=]+) (\d+) "
        r"\{ return -1; \}\s*flow\.max_frame = value;")
    prove("grpc/frame-size", "value", f"(<= 0 value {2**32-1})",
          f"(= (not (or {cmp(lower,'value',minimum)} {cmp(upper,'value',high)})) "
          f"(<= {2**14} value {2**24-1}))")

    zero = extract("grpc", r"let increment = h2_parse_window_inc\(data\);\s*if increment ([><=]+) 0 \{ return -1; \}")
    for kind in ("stream", "conn"):
        field = rf"flow\.{kind}_window"
        sign, op, update = extract("grpc",
            rf"if {field} ([+-]) increment ([><=]+) H2_MAX_WINDOW_SIZE \{{ return -1; \}}\s*"
            rf"{field} ([+-])= increment;")
        reject = f"(or {cmp(zero,'delta',0)} {cmp(op,f'({sign} current delta)',maximum)})"
        next_credit = f"({update} current delta)"
        low = f"(- {maximum})" if kind == "stream" else "0"
        prove("grpc/" + kind + "-increment", "current delta",
              f"(and (<= {low} current {maximum}) (<= (- 1) delta {maximum}))",
              f"(and (= (not {reject}) (and (> delta 0) (<= (+ current delta) {maximum}))) "
              f"(=> (not {reject}) (and (= {next_credit} (+ current delta)) "
              f"(< current {next_credit}) (<= {next_credit} {maximum}))))")


if __name__ == "__main__":
    main()

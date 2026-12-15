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
    text = (ROOT / (file + ".k")).read_text()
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


def prove(name, variables, assumptions, claim):
    decls = "\n".join(f"(declare-const {v} Int)" for v in variables.split())
    query = f"""(set-logic QF_LIA)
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
        ("json", r"if !valid \|\| name.len == 0 \|\| count ([><=]+) (\d+) "
                 r"\{ return false; \}\s*names\[count\] = arena_push\(cfg.buf, name\);\s*count\+\+;"),
        ("acl", r"if out_count ([><=]+) (\d+) \|\| val.len == 0 "
                r"\{ return next_p, false; \}\s*out_arr\[out_count\] = arena_push\(cfg.buf, val\);"
                r"\s*out_count\+\+;"),
    ):
        op, limit = extract("config", pattern)
        allowed = f"(not {cmp(op, 'n', limit)})"
        bounds = " ".join(
            f"(and (= {allowed} (< n {size})) (=> {allowed} (<= (+ n 1) {size})))"
            for size in capacities)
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
    missing_g, missing_d, positive_g, vs_d, vs_i, g_id, positive_d, d_vs_i, d_id = extract(
        "middleware",
        r"if gzip ([<>=!]+) 0 \{ gzip = wildcard; \}\s*"
        r"if deflate ([<>=!]+) 0 \{ deflate = wildcard; \}\s*"
        r"if gzip ([<>=!]+) 0 && gzip ([<>=!]+) deflate && gzip ([<>=!]+) identity "
        r"\{ return (\d+); \}\s*if deflate ([<>=!]+) 0 && deflate ([<>=!]+) identity "
        r"\{ return (\d+); \}\s*return COMPRESSION_IDENTITY;")
    identity = extract("middleware", r"let COMPRESSION_IDENTITY: i32 = (\d+);")
    domain = "(and (<= (- 1) g 1000) (<= (- 1) d 1000) (<= 0 i 1000) (<= 0 w 1000))"
    G = f"(ite {cmp(missing_g, 'g', 0)} w g)"
    D = f"(ite {cmp(missing_d, 'd', 0)} w d)"
    prove("compression/explicit-over-wildcard", "g d i w", domain,
          f"(and (= {G} (ite (= g (- 1)) w g)) (= {D} (ite (= d (- 1)) w d)))")
    gzip = f"(and {cmp(positive_g, 'g', 0)} {cmp(vs_d, 'g', 'd')} {cmp(vs_i, 'g', 'i')})"
    deflate = f"(and {cmp(positive_d, 'd', 0)} {cmp(d_vs_i, 'd', 'i')})"
    choice = f"(ite {gzip} {g_id} (ite {deflate} {d_id} {identity}))"
    # Independent rankings encode the priority gzip > deflate > identity
    # for positive ties. A zero score always loses to identity.
    prove("compression/quality-and-ties", "g d i",
          "(and (<= 0 g 1000) (<= 0 d 1000) (<= 0 i 1000))",
          f"""(let ((G (ite (= g 0) (- 1) (+ (* 3 g) 2)))
                   (D (ite (= d 0) (- 2) (+ (* 3 d) 1)))
                   (I (* 3 i)) (result {choice}))
               (or (and (= result 1) (> G D) (> G I))
                   (and (= result 2) (> D G) (> D I))
                   (and (= result 3) (> I G) (> I D))))""")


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

"""Negative controls. Each altered K source must invalidate its named proof."""
import contextlib
import io
from pathlib import Path
import tempfile
from unittest.mock import patch

import prove

CASES = [
    ("grpc", "flow.stream_id += 2;", "flow.stream_id += 1;", "grpc/reuse-stream-ids"),
    ("grpc", "let used = H2_DEFAULT_WINDOW_SIZE - pending.window;",
     "let used = H2_DEFAULT_WINDOW_SIZE + pending.window;", "grpc/reuse-connection-credit"),
    ("middleware", "if gzip < 0 { gzip", "if gzip <= 0 { gzip", "compression/explicit-over-wildcard"),
    ("middleware", "gzip >= deflate", "gzip > deflate", "compression/quality-and-ties"),
    ("inference_limits", "value > INFERENCE_MAX_CREDIT", "value >= INFERENCE_MAX_CREDIT", "grant/scale"),
    ("inference_limits", "budget.tokens += min", "budget.tokens -= min", "grant/refund"),
    ("inference_limits", "max(0, budget.tokens -", "max(0, budget.tokens +", "grant/overage"),
    ("inference_limits", "must_reserve > budget.tokens", "must_reserve >= budget.tokens", "grant/admission"),
    ("proxy", "now < pending.due_us", "now <= pending.due_us", "provider/dispatch"),
    ("proxy", "pending.due_us = now + 1000000", "pending.due_us = now - 1000000", "provider/retry"),
    ("listener", "if !stage_gateway_listeners(live, candidate, prepared, err)",
     "if stage_gateway_listeners(live, candidate, prepared, err)", "provider/publication"),
    ("grpc", "flow.stream_window + value - flow.initial_window", "flow.stream_window + value + flow.initial_window",
     "grpc/initial-window"),
    ("grpc", "value > 16777215", "value >= 16777215", "grpc/frame-size"),
    ("grpc", "flow.stream_window + increment >", "flow.stream_window + increment >=", "grpc/stream-increment"),
    ("grpc", "flow.conn_window += increment", "flow.conn_window -= increment", "grpc/conn-increment"),
    ("admission", "pa.policy_revision++;", "pa.policy_revision--;", "policy/revision"),
    ("admission", "policy_revision(pa.policy_reader) == pa.policy_revision", "policy_revision(pa.policy_reader) != pa.policy_revision", "policy/refresh"),
    ("admission", "eff_used >= b.limit_requests", "eff_used > b.limit_requests", "policy/quota"),
    ("config", "timeout_secs > MAX_SAFE_INT / 1000", "timeout_secs > MAX_SAFE_INT / 100",
     "scaling/timeout-ms"),
    ("config", "name.len == 0 || count >= 8", "name.len == 0 || count > 8", "router/json-list-bounds"),
    ("config", "if out_count >= 8", "if out_count > 8", "router/acl-list-bounds"),
    ("redis_rl", "now_us % 1000000", "now_us % 100000", "redis/timestamp-split"),
    ("platform_budget", "!spent || cost <= 0", "!spent || cost < 0", "budget/validated-inputs"),
    ("managed_snapshot", "meta.expires_at != applied.expires_at",
     "meta.expires_at == applied.expires_at", "snapshot/idempotent-replay"),
    ("platform_budget", "cost > lease.requests", "cost >= lease.requests", "budget/exact-denial"),
    ("platform_budget", "lease.used += cost;", "lease.used -= cost;", "budget/positive-debit-no-overflow"),
    ("revocation", "update.sequence - 1 !=", "update.sequence - 2 !=", "revocation/no-gap-or-wrap"),
    ("revocation", "through_generation < change.through_generation",
     "through_generation > change.through_generation", "revocation/monotone-generation"),
    ("managed_snapshot", "meta.expected_revision != applied.revision",
     "meta.expected_revision == applied.revision", "snapshot/compare-and-swap"),
    ("grpc", "payload.len > pending.window", "payload.len >= pending.window", "grpc/receive-boundary"),
    ("grpc", "pending.window -= payload.len;", "pending.window += payload.len;", "grpc/credit-conservation"),
]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "gateway"
        root.mkdir()
        domain = root.parent / "domain"
        domain.mkdir()
        primitives = prove.ROOT.parent / "domain" / "primitives.k"
        (domain / primitives.name).write_bytes(primitives.read_bytes())
        for name in {case[0] for case in CASES} | {"h2", "proxy", "box_scale", "kubernetes_scale"}:
            path = name + ".k"
            (root / path).write_bytes((prove.ROOT / path).read_bytes())
        for name, before, after, prop in CASES:
            path = root / (name + ".k")
            source = path.read_text()
            if source.count(before) != 1:
                raise ValueError(f"ambiguous mutation for {prop}")
            path.write_text(source.replace(before, after))
            try:
                with patch.object(prove, "ROOT", root), contextlib.redirect_stdout(io.StringIO()):
                    prove.main()
            except prove.Counterexample as error:
                if error.args[0] != prop:
                    raise
                print("DETECTED", prop)
            else:
                raise RuntimeError(f"undetected mutation for {prop}")
            finally:
                path.write_text(source)


if __name__ == "__main__":
    main()

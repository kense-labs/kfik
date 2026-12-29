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
    ("config", "name.len == 0 || count >= names.len", "name.len == 0 || count > names.len", "router/json-list-bounds"),
    ("config", "if out_count >= out_arr.len", "if out_count > out_arr.len", "router/acl-list-bounds"),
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
    ("proxy", "if pool.count < UPSTREAM_LOCAL_CAP {", "if pool.count <= UPSTREAM_LOCAL_CAP {", "pool/local-capacity-bounds"),
    ("../native/kgw_sys.c", "if (shard->count >= shard->capacity) {", "if (shard->count > shard->capacity) {", "pool/shared-shard-bounds"),
    ("proxy", "const ACCEPT_BATCH_MAX: i64 = 64;", "const ACCEPT_BATCH_MAX: i64 = 0;", "edge/accept-batch-bound"),
    ("resilience", "return max_conn <= 0 || active < max_conn;", "return max_conn <= 0 || active <= max_conn;", "edge/conn-admit-cap"),
    ("udp", "if (sessions.items.len as u64) >= sessions.max_sessions { return -1; }",
     "if (sessions.items.len as u64) > sessions.max_sessions { return -1; }", "udp/session-cap-bound"),
    ("udp", "let next_timeout = max(1000, ep_cfg.udp_session_timeout_ms);",
     "let next_timeout = max(0, ep_cfg.udp_session_timeout_ms);", "udp/timeout-floor-no-underflow"),
    ("../native/kgw_sys.c", "*pipe_pending -= s;", "*pipe_pending += s;", "tunnel/splice-pending-conservation"),
    ("edge_tunnel", "tunnel_select_worker(loads[..n_tunnels], seed, 48)",
     "tunnel_select_worker(loads[..n_tunnels], seed, 47)", "tunnel/handoff-worker-index"),
    ("../domain/verified_kernel.k", "return primary_load >= primary_cap && total_workers > 2;",
     "return primary_load >= primary_cap && total_workers >= 2;", "tunnel/handoff-worker-index"),
    ("../domain/verified_kernel.k", "if n == 4 { return rr_seed & 3; }",
     "if n == 4 { return rr_seed & 7; }", "tunnel/balanced-spill-dispatch"),
    ("../native/kgw_sys.c", "int parity = worker_idx & 1;",
     "int parity = worker_idx & 3;", "tunnel/parity-core-affinity"),
    ("../domain/verified_kernel.k", "if active_socks > 48 { return 2; }",
     "if active_socks > 48 { return 24; }", "tunnel/adaptive-spin-bounds"),
    ("../native/kgw_sys.c", "uint8_t fast_buf[4096];",
     "uint8_t fast_buf[8192];", "tunnel/batch-fastbuf-bounds"),
    ("../domain/verified_kernel.k", "return 0 <= count && count < cap;",
     "return 0 <= count && count <= cap;", "h2/local-direct-fd-cap"),
    ("proxy", "if conn.h2_local_slot >= 0 && conn.h2_local_slot < local_h2s.len {",
     "if conn.h2_local_slot >= 0 && conn.h2_local_slot <= local_h2s.len {", "h2/local-slot-reuse-bounds"),
    ("h2", "direct_grpc.enabled = park_state != null && inbox_reader > 0 && (use_local || !other_conns);",
     "direct_grpc.enabled = park_state != null && inbox_reader > 0 && (use_local && !other_conns);", "h2/multi-conn-direct-grpc-enabled"),
    ("proxy", "let dtag = (slot << 5) | (2 + di);",
     "let dtag = (slot << 5) | (1 + di);", "proxy/ep-h2-direct-sync-index"),
    ("../native/kgw_sys.c", "while (n < KGW_UDP_BATCH_MAX) {",
     "while (n <= KGW_UDP_BATCH_MAX) {", "udp/batch-mmsg-bounds"),
    ("h2_relay", "s.origin_sid = dg.next_stream_id;\n            dg.next_stream_id += 2;",
     "s.origin_sid = dg.next_stream_id;\n            dg.next_stream_id += 1;", "h2/direct-grpc-stream-id-monotonic"),
    ("h2_relay", "ds.recv_window += ds.recv_consumed;", "ds.recv_window -= ds.recv_consumed;", "h2/direct-grpc-recv-window"),
    ("../domain/verified_kernel.k", "if cand_prio > best_prio { return true; }",
     "if cand_prio >= best_prio { return true; }", "router/compiled-priority-shortcircuit"),
    ("../domain/verified_kernel.k", "if depth >= max_depth { return depth, false; }",
     "if depth > max_depth { return depth, false; }", "router/vm-stack-depth-bound"),
    ("../domain/verified_kernel.k", "return cur_ops + add_ops <= max_ops;",
     "return cur_ops + add_ops < max_ops;", "router/compiled-ops-capacity"),
    ("../domain/verified_kernel.k", "if has_te && (has_cl || !te_chunked) { return false; }",
     "if has_te && (has_cl && !te_chunked) { return false; }", "http1/single-pass-anti-smuggling"),
    ("../domain/verified_kernel.k", "return offset + content_length <= raw_len;",
     "return offset + content_length < raw_len;", "http1/single-shot-body-bounds"),
    ("../domain/verified_kernel.k", "if pending_reqs >= flush_reqs { return true; }",
     "if pending_reqs > flush_reqs { return true; }", "http1/stats-coalesce-trigger"),
    ("../domain/verified_kernel.k", "if cur + 1 < n { return cur + 1; }",
     "if cur + 1 <= n { return cur + 1; }", "balancer/rr-cursor-wrap-bounds"),
    ("balancer", "if balancer_should_eject(b.consecutive_failures, 3) {",
     "if balancer_should_eject(b.consecutive_failures, 4) {", "balancer/passive-eject-threshold"),
    ("h2_relay", "h2_peer_max_streams_clamped(min(val, 2147483647), 64)",
     "h2_peer_max_streams_clamped(min(val, 2147483647), 16)", "h2/direct-grpc-64-stream-cap"),
    ("h2_relay", "dg.peer_max_concurrent_streams = if val == 0 { 0 }",
     "dg.peer_max_concurrent_streams = if val == 0 { 1 }", "h2/direct-grpc-settings-admission"),
    ("h2_relay", "dg.active_count >= dg.peer_max_concurrent_streams",
     "dg.active_count > dg.peer_max_concurrent_streams", "h2/direct-grpc-settings-admission"),
    ("h2_relay", "if !dg.received_settings {\n                    if !saw_max_streams",
     "if dg.received_settings {\n                    if !saw_max_streams", "h2/direct-grpc-omitted-limit"),
    ("h2_admission", "let expired = now >= deadline;",
     "let expired = now > deadline;", "h2/admission-expiry"),
    ("h2_relay", "dg.recv_consumed, 16384, dg.goaway_received && dg.active_count == 0",
     "dg.recv_consumed, 16384, dg.goaway_received && dg.active_count >= 0", "h2/direct-grpc-draining-credit"),
    ("../domain/verified_kernel.k", "return rx_off + 9 + flen <= rx_len;",
     "return rx_off + 9 + flen < rx_len;", "h2/direct-grpc-frame-slice-bounds"),
    ("edge_tunnel", "let bcap = tunnel_batch_limit(nev, 128);",
     "let bcap = tunnel_batch_limit(nev, 256);", "tunnel/batch-128-bounds"),
    ("udp", "let lim = udp_batch_limit(pkt_cnt, 64);",
     "let lim = udp_batch_limit(pkt_cnt, 32);", "udp/batch-64-bounds"),
    ("../domain/verified_kernel.k", "if 5 + rec_len < raw_len { return 5 + rec_len; }",
     "if 5 + rec_len > raw_len { return 5 + rec_len; }", "tls-sni/record-limit-bounds"),
    ("../domain/verified_kernel.k", "if next > limit { return pos, false; }",
     "if next >= limit { return pos, false; }", "tls-sni/field-advance-safe"),
    ("../domain/verified_kernel.k", "return pos <= exts_end && pos + ext_len <= exts_end;",
     "return pos <= exts_end && pos + ext_len < exts_end;", "tls-sni/extension-bounds"),
    ("../domain/verified_kernel.k", "return nlen > 0 && sp + nlen <= s_end;",
     "return nlen >= 0 && sp + nlen <= s_end;", "tls-sni/name-entry-bounds"),
    ("../domain/verified_kernel.k", "if prio > best_prio { return true; }",
     "if prio >= best_prio { return true; }", "tls-sni/hostsni-route-order"),
    ("../domain/verified_kernel.k",
     "if body_len <= 0 || hblock_len > max_frame || body_len > max_frame { return false; }\n    return body_len <= conn_win && body_len <= stream_win;",
     "if body_len <= 0 || hblock_len > max_frame || body_len > max_frame { return false; }\n    return body_len < conn_win && body_len <= stream_win;",
     "h2/single-write-coalesce-guard"),
    ("../domain/verified_kernel.k", "if flen < 1 + pad_len { return 0, false; }",
     "if flen <= 1 + pad_len { return 0, false; }", "h2/padded-payload-nonunderflow"),
    ("../domain/verified_kernel.k", "return !goaway && consumed >= threshold && consumed > 0;",
     "return !goaway && consumed > threshold && consumed > 0;", "h2/window-update-coalesce"),
    ("../domain/verified_kernel.k", "return off + 5 + msg_len <= buf_len;",
     "return off + 5 + msg_len < buf_len;", "grpc/five-byte-frame-bounds"),
    ("../domain/verified_kernel.k", "return cur_size + entry_size <= max_size;",
     "return cur_size + entry_size < max_size;", "hpack/dyn-table-fit-bounds"),
    ("../domain/verified_kernel.k", "if secs <= 0 { return 1; }",
     "if secs < 0 { return 1; }", "resilience/scale-buffer-timeout-clamp"),
    ("../domain/verified_kernel.k", "return open_until_us > 0 && now_us < open_until_us;",
     "return open_until_us > 0 && now_us <= open_until_us;", "resilience/circuit-breaker-state"),
    ("../domain/verified_kernel.k", "if cur_count >= limit { return cur_count, false; }",
     "if cur_count > limit { return cur_count, false; }", "middleware/fixed-window-ratelimit"),
    ("../domain/verified_kernel.k", "return 0 <= prefix && prefix <= 32;",
     "return 0 <= prefix && prefix < 32;", "middleware/ipv4-cidr-prefix"),
    ("../domain/verified_kernel.k", "return active_limit < 0 || active < active_limit;",
     "return active_limit < 0 || active <= active_limit;", "inference/inflight-and-pressure"),
    ("../domain/verified_kernel.k", "return used + units <= lim;",
     "return used + units < lim;", "control-plane/budget-reserve-refund"),
    ("../domain/verified_kernel.k", "return child_depth >= 1 && child_depth < parent_depth && child_exp <= parent_exp;",
     "return child_depth >= 1 && child_depth <= parent_depth && child_exp <= parent_exp;", "control-plane/delegation-narrowing"),
    ("../domain/verified_kernel.k", "return server_count == 1 && !has_custom_health && !worker_dirty;",
     "return server_count >= 1 && !has_custom_health && !worker_dirty;", "proxy/balancer-fast-skip-safety"),
    ("../domain/verified_kernel.k", "return flen <= 16384 && flen % 6 == 0;",
     "return flen <= 16384 && flen % 8 == 0;", "h2/settings-frame-mod6"),
    ("../domain/verified_kernel.k", "return 0 <= cont_count && cont_count < max_cont;",
     "return 0 <= cont_count && cont_count <= max_cont;", "h2/continuation-flood-guard"),
    ("../domain/verified_kernel.k", "return 0 <= rst_count && rst_count < max_rst;",
     "return 0 <= rst_count && rst_count <= max_rst;", "h2/rst-stream-rapid-reset"),
    ("../domain/verified_kernel.k", "fn h2_header_list_size_ok(cur_bytes: i64, add_bytes: i64, max_bytes: i64) -> bool\n    requires 0 <= cur_bytes && cur_bytes <= 1048576 && 0 <= add_bytes && add_bytes <= 1048576 && 1 <= max_bytes && max_bytes <= 1048576\n    ensures exact: result == (cur_bytes + add_bytes <= max_bytes)\n{\n    return cur_bytes + add_bytes <= max_bytes;",
     "fn h2_header_list_size_ok(cur_bytes: i64, add_bytes: i64, max_bytes: i64) -> bool\n    requires 0 <= cur_bytes && cur_bytes <= 1048576 && 0 <= add_bytes && add_bytes <= 1048576 && 1 <= max_bytes && max_bytes <= 1048576\n    ensures exact: result == (cur_bytes + add_bytes <= max_bytes)\n{\n    return cur_bytes + add_bytes < max_bytes;",
     "h2/header-list-budget"),
    ("../domain/verified_kernel.k", "return !goaway_sent || stream_id <= last_stream_id;",
     "return !goaway_sent || stream_id < last_stream_id;", "h2/goaway-stream-reject"),
    ("../domain/verified_kernel.k", "return (head + offset) % cap;",
     "return (head - offset) % cap;", "hpack/ring-slot-mod-bounds"),
    ("../domain/verified_kernel.k", "return opcode < 8 || payload_len <= 125;",
     "return opcode < 8 || payload_len < 125;", "ws/control-frame-125-cap"),
    ("../domain/verified_kernel.k", "if 1000 <= code && code <= 1003 { return true; }",
     "if 1000 <= code && code < 1003 { return true; }", "ws/close-code-rfc6455"),
    ("../domain/verified_kernel.k", "if cur_len + add_len > max_msg { return cur_len, false; }",
     "if cur_len + add_len >= max_msg { return cur_len, false; }", "ws/fragment-accum-bound"),
    ("../domain/verified_kernel.k", "return idx % 4;",
     "return idx % 8;", "ws/mask-key-mod4"),
    ("../domain/verified_kernel.k", "return prompt_toks + comp_toks;",
     "return prompt_toks - comp_toks;", "openai/total-tokens-sum"),
    ("../domain/verified_kernel.k", "return actual - reserved;",
     "return actual + reserved;", "openai/tpm-settle-exact"),
    ("../domain/verified_kernel.k", "requires 0 <= key_hash && key_hash <= 1000000000000 && 1 <= n_backends && n_backends <= 1024",
     "requires 0 <= key_hash && key_hash <= 1000000000000 && 1 < n_backends && n_backends <= 1024", "openai/kv-affinity-mod-slot"),
    ("../domain/verified_kernel.k", "return cur_bytes + chunk_len <= max_buf;",
     "return cur_bytes + chunk_len < max_buf;", "openai/sse-chunk-cap"),
    ("../domain/verified_kernel.k", "return !(fall > 0 && fail_streak >= fall);",
     "return !(fall > 0 && fail_streak > fall);", "health/hysteresis-rise-fall"),
    ("../domain/verified_kernel.k", "fn reload_gen_advance(cur_gen: i64) -> i64\n    requires 0 <= cur_gen && cur_gen < 9007199254740991\n    ensures monotone: result == cur_gen + 1 && result > cur_gen && result <= 9007199254740991\n{\n    return cur_gen + 1;",
     "fn reload_gen_advance(cur_gen: i64) -> i64\n    requires 0 <= cur_gen && cur_gen < 9007199254740991\n    ensures monotone: result == cur_gen + 1 && result > cur_gen && result <= 9007199254740991\n{\n    return cur_gen - 1;",
     "reload/gen-monotone-step"),
    ("../domain/verified_kernel.k", "if slot < w0 { return 0; }",
     "if slot <= w0 { return 0; }", "revision/weighted-split-bounds"),
    ("../domain/verified_kernel.k", "return next_seq == cur_seq + 1;",
     "return next_seq == cur_seq - 1;", "audit/chain-seq-contiguous"),
    ("../domain/verified_kernel.k", "return now_us >= last_sync_us && now_us - last_sync_us <= max_age_us;",
     "return now_us >= last_sync_us && now_us - last_sync_us < max_age_us;", "revocation/freshness-fail-closed"),
    ("../domain/verified_kernel.k", "return 1 <= uri_len && uri_len <= max_uri;",
     "return 1 <= uri_len && uri_len < max_uri;", "http1/uri-and-header-limits"),
    ("../domain/verified_kernel.k", "if val <= 63 { return 1; }",
     "if val < 63 { return 1; }", "h3/quic-varint-length"),
    ("../domain/verified_kernel.k", "if first_byte < 64 { return 1; }",
     "if first_byte <= 64 { return 1; }", "h3/quic-varint-prefix"),
    ("../domain/verified_kernel.k", "return off + flen <= buf_len;",
     "return off + flen < buf_len;", "h3/frame-slice-bounds"),
    ("../domain/verified_kernel.k", "return ftype == 2 || ftype == 6 || ftype == 8 || ftype == 9;",
     "return ftype == 2 || ftype == 6 || ftype == 8 || ftype == 10;", "h3/reserved-h2-frames"),
    ("../domain/verified_kernel.k", "return 31 * n + 33;",
     "return 29 * n + 33;", "h3/grease-frame-mod31"),
    ("../domain/verified_kernel.k", "return sid == 2 || sid == 3 || sid == 4 || sid == 5;",
     "return sid == 2 || sid == 3 || sid == 4 || sid == 6;", "h3/reserved-h2-settings"),
    ("../domain/verified_kernel.k", "if !got_settings { return ftype == 4; }",
     "if !got_settings { return ftype == 3; }", "h3/control-stream-ordering"),
    ("../domain/verified_kernel.k", "if ftype == 3 || ftype == 4 || ftype == 5 || ftype == 7 || ftype == 13 { return false; }",
     "if ftype == 3 || ftype == 4 || ftype == 5 || ftype == 7 || ftype == 14 { return false; }", "h3/request-stream-frames"),
    ("../domain/verified_kernel.k", "return 0 <= idx && idx <= 98;",
     "return 0 <= idx && idx < 98;", "h3/qpack-static-and-ric"),
    ("../domain/verified_kernel.k", "return 0 <= active && active < max_streams;",
     "return 0 <= active && active <= max_streams;", "h3/active-streams-cap"),
    ("../domain/verified_kernel.k", "return last_bidi + 4;",
     "return last_bidi + 2;", "h3/goaway-stream-id-step"),
    ("../domain/verified_kernel.k", "if ep_max > 0 && active >= ep_max { return false; }",
     "if ep_max > 0 && active > ep_max { return false; }", "h3/conn-admit-cap"),
]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "gateway"
        root.mkdir()
        domain = root.parent / "domain"
        domain.mkdir()
        native = root.parent / "native"
        native.mkdir()
        primitives = prove.ROOT.parent / "domain" / "primitives.k"
        (domain / primitives.name).write_bytes(primitives.read_bytes())
        vkernel = prove.ROOT.parent / "domain" / "verified_kernel.k"
        (domain / vkernel.name).write_bytes(vkernel.read_bytes())
        kgw_sys = prove.ROOT.parent / "native" / "kgw_sys.c"
        (native / kgw_sys.name).write_bytes(kgw_sys.read_bytes())
        k_files = {case[0] for case in CASES if not case[0].startswith("../")}
        for name in k_files | {"h2", "proxy", "box_scale", "kubernetes_scale", "resilience", "udp", "edge_tunnel", "h2_relay", "router", "balancer"}:
            path = name + ".k"
            (root / path).write_bytes((prove.ROOT / path).read_bytes())
        for name, before, after, prop in CASES:
            path = (root / name) if "." in Path(name).name else (root / (name + ".k"))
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

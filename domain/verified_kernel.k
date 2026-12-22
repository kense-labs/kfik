namespace kgateway;

// Pure-K formally verified arithmetic, flow-control, and dispatch kernel.
// Proved directly by K's zero-dependency builtin theorem prover (`k verify`)
// and cross-checked with `--solver z3`, `--freeze`, and `--verify-cert`.

struct H2FlowWindow {
    avail: i64 = 65535,
    invariant valid: 0 <= avail && avail <= 2147483647,
}

nowrap fn h2_window_consume(w: H2FlowWindow, n: i64) -> H2FlowWindow
    requires 0 <= n && n <= w.avail
    ensures exact: result.avail == w.avail - n && result.avail <= w.avail
{
    return H2FlowWindow { avail: w.avail - n };
}

nowrap fn h2_window_replenish(w: H2FlowWindow, inc: i64) -> H2FlowWindow
    requires 0 <= inc && inc <= 2147483647 - w.avail
    ensures exact: result.avail == w.avail + inc && result.avail >= w.avail
{
    return H2FlowWindow { avail: w.avail + inc };
}

nowrap total fn h2_next_odd_stream_id(cur: i64) -> i64
    requires 1 <= cur && cur <= 2147483645
    ensures strictly_greater: result == cur + 2 && result > cur && result <= 2147483647
{
    return cur + 2;
}

// Helper: linear scan for the lowest-load worker in `loads[0..limit]` starting
// at `start`, with zero modulo arithmetic inside the loop (both faster and
// statically proved bounds-check-free and overflow-free).
nowrap total fn tunnel_min_load_in_prefix(loads: const i64[:], limit: i64, start: i64) -> i64
    requires 1 <= limit && limit <= loads.len && loads.len <= 64 && 0 <= start && start < limit
    ensures in_bounds: 0 <= result && result < limit
{
    var best_idx: i64 = start;
    var best_load: i64 = loads[start];
    var i: i64 = start + 1;
    while i < limit
        invariant start < i && i <= limit && 0 <= best_idx && best_idx < limit
        decreases limit - i
    {
        let ld = loads[i];
        if ld < best_load {
            best_load = ld;
            best_idx = i;
        }
        i += 1;
    }
    var j: i64 = 0;
    while j < start
        invariant 0 <= j && j <= start && 0 <= best_idx && best_idx < limit
        decreases start - j
    {
        let ld = loads[j];
        if ld < best_load {
            best_load = ld;
            best_idx = j;
        }
        j += 1;
    }
    return best_idx;
}

nowrap total fn tunnel_dispatch_start(n: i64, rr_seed: i64) -> i64
    requires 1 <= n && n <= 64 && 0 <= rr_seed && rr_seed <= 1000000000
    ensures in_bounds: 0 <= result && result < n
{
    if n == 2 { return rr_seed & 1; }
    if n == 4 { return rr_seed & 3; }
    if n == 8 { return rr_seed & 7; }
    return 0;
}

nowrap total fn tunnel_should_spill_all(primary_load: i64, primary_cap: i64, total_workers: i64) -> bool
    ensures exact: result == (primary_load >= primary_cap && total_workers > 2)
{
    return primary_load >= primary_cap && total_workers > 2;
}

// Balanced tunnel handoff selector composed from the verified primitives above:
// - Packs up to `primary_cap` active connections per worker onto the first 2
//   disjoint-pinned primary workers (preserving spare cores for loopback softirq).
// - Once primary workers reach `primary_cap`, selects the global minimum load
//   across ALL `loads.len` workers symmetrically (preventing worker 0/1 overload).
fn tunnel_select_worker(loads: const i64[:], rr_seed: i64, primary_cap: i64) -> i64
    requires 1 <= loads.len && loads.len <= 64 && 0 <= rr_seed && rr_seed <= 1000000000 && 1 <= primary_cap && primary_cap <= 1024
{
    let n = loads.len;
    let base_n = if n < 2 { n } else { 2 };
    let base_start = tunnel_dispatch_start(base_n, rr_seed);
    let primary_idx = tunnel_min_load_in_prefix(loads, base_n, base_start);
    if tunnel_should_spill_all(loads[primary_idx], primary_cap, n) {
        let all_start = tunnel_dispatch_start(n, rr_seed);
        return tunnel_min_load_in_prefix(loads, n, all_start);
    }
    return primary_idx;
}

nowrap total fn pool_shard_for_hash(h: i64) -> i64
    requires 0 <= h && h <= 1000000000000
    ensures in_range: 0 <= result && result < 16
{
    return h & 15;
}

nowrap total fn pool_local_can_admit(count: i64, cap: i64) -> bool
    requires 0 <= count && count <= 1000000 && 1 <= cap && cap <= 1000000
    ensures exact: result == (count < cap)
{
    return count < cap;
}

nowrap total fn edge_accept_batch_cap(requested: i64, max_batch: i64) -> i64
    requires 0 <= requested && requested <= 1000000 && 1 <= max_batch && max_batch <= 256
    ensures bounded: 0 <= result && result <= max_batch && result <= requested
{
    if requested > max_batch { return max_batch; }
    return requested;
}

nowrap total fn udp_effective_timeout_ms(cfg_ms: i64, min_ms: i64, max_ms: i64) -> i64
    requires 1 <= min_ms && min_ms <= max_ms && max_ms <= 3600000 && -1000000 <= cfg_ms && cfg_ms <= 10000000
    ensures clamped: min_ms <= result && result <= max_ms
{
    if cfg_ms < min_ms { return min_ms; }
    if cfg_ms > max_ms { return max_ms; }
    return cfg_ms;
}

nowrap total fn splice_pending_after_flush(pending: i64, flushed: i64) -> i64
    requires 0 <= pending && pending <= 1048576 && 0 <= flushed && flushed <= pending
    ensures conserved: result == pending - flushed && 0 <= result && result <= pending
{
    return pending - flushed;
}

nowrap total fn budget_debit_checked(remaining: i64, cost: i64) -> i64, bool
    requires 0 <= remaining && remaining <= 9007199254740991 && 0 <= cost && cost <= 9007199254740991
    ensures conservation: (!result_1 && cost > remaining && result_0 == remaining) || (result_1 && cost <= remaining && result_0 == remaining - cost && result_0 >= 0)
{
    if cost > remaining { return remaining, false; }
    return remaining - cost, true;
}

nowrap total fn revocation_advance_gen(cur_gen: i64) -> i64
    requires 0 <= cur_gen && cur_gen <= 9007199254740990
    ensures monotone: result == cur_gen + 1 && result > cur_gen && result <= 9007199254740991
{
    return cur_gen + 1;
}

nowrap total fn h2_direct_fd_can_register(count: i64, cap: i64) -> bool
    ensures exact: result == (0 <= count && count < cap)
{
    return 0 <= count && count < cap;
}

nowrap total fn udp_can_admit_session(active: i64, max_sessions: i64) -> bool
    requires 0 <= active && active <= 1000000 && 1 <= max_sessions && max_sessions <= 1000000
    ensures exact: result == (active < max_sessions)
{
    return active < max_sessions;
}

nowrap total fn tunnel_adaptive_spin(active_socks: i64, ws_count: i64, prev_active_ev: bool, had_batch: bool) -> i64
    ensures bounded: -16 <= result && result <= 16
{
    if ws_count > 0 {
        return if prev_active_ev { -6 } else { 0 };
    }
    if !had_batch { return 0; }
    if active_socks > 48 { return 2; }
    return 8;
}

// --- Router Compilation, Priority Ordering & Bytecode VM Safety ---

nowrap total fn router_is_better_match(cand_prio: i64, cand_len: i64, best_prio: i64, best_len: i64) -> bool
    ensures exact: result == (cand_prio > best_prio || (cand_prio == best_prio && cand_len > best_len))
{
    if cand_prio > best_prio { return true; }
    return cand_prio == best_prio && cand_len > best_len;
}

// op_kind: 0 = push atom (+1), 1 = unary NOT (needs >=1, delta 0), 2 = binary AND/OR (needs >=2, delta -1)
nowrap fn router_vm_stack_after_op(depth: i64, op_kind: i64, max_depth: i64) -> i64, bool
    requires 0 <= depth && depth <= max_depth && 2 <= max_depth && max_depth <= 128 && 0 <= op_kind && op_kind <= 2
    ensures safe: (!result_1 && result_0 == depth) || (result_1 && 0 <= result_0 && result_0 <= max_depth)
{
    if op_kind == 0 {
        if depth >= max_depth { return depth, false; }
        return depth + 1, true;
    }
    if op_kind == 1 {
        if depth < 1 { return depth, false; }
        return depth, true;
    }
    if depth < 2 { return depth, false; }
    return depth - 1, true;
}

nowrap total fn router_fast_kind_valid(kind: i64) -> bool
    ensures exact: result == (0 <= kind && kind <= 7)
{
    return 0 <= kind && kind <= 7;
}

nowrap total fn router_order_index_valid(idx: i64, count: i64) -> bool
    ensures exact: result == (0 <= idx && idx < count)
{
    return 0 <= idx && idx < count;
}

nowrap fn router_max_ops_admit(cur_ops: i64, add_ops: i64, max_ops: i64) -> bool
    requires 0 <= cur_ops && cur_ops <= 1000000 && 0 <= add_ops && add_ops <= 1000000 && 1 <= max_ops && max_ops <= 1000000
    ensures exact: result == (cur_ops + add_ops <= max_ops)
{
    return cur_ops + add_ops <= max_ops;
}

// --- Load Balancer & Passive Ejection ---

nowrap fn balancer_next_rr_cursor(cur: i64, n: i64) -> i64
    requires 1 <= n && n <= 64 && 0 <= cur && cur < n
    ensures in_bounds: 0 <= result && result < n && ((cur + 1 < n && result == cur + 1) || (cur + 1 == n && result == 0))
{
    if cur + 1 < n { return cur + 1; }
    return 0;
}

nowrap total fn balancer_should_eject(failures: i64, threshold: i64) -> bool
    ensures exact: result == (failures >= threshold)
{
    return failures >= threshold;
}

nowrap total fn balancer_can_recover(healthy: bool, ejected_until: i64, now_us: i64) -> bool
    ensures exact: result == (healthy || (ejected_until > 0 && now_us >= ejected_until))
{
    if healthy { return true; }
    return ejected_until > 0 && now_us >= ejected_until;
}

nowrap total fn balancer_strategy_code_valid(code: i64) -> bool
    ensures exact: result == (0 <= code && code <= 2)
{
    return 0 <= code && code <= 2;
}

nowrap total fn balancer_weight_effective(raw_weight: i64) -> i64
    ensures clamped: 1 <= result && result <= 1000000
{
    if raw_weight < 1 { return 1; }
    if raw_weight > 1000000 { return 1000000; }
    return raw_weight;
}

// --- HTTP/1.1 Anti-Smuggling Framing & Zero-Copy Single-Shot ---

nowrap total fn http1_framing_is_safe(
    has_cl: bool, dup_cl: bool, cl_val: i64,
    has_te: bool, dup_te: bool, te_chunked: bool,
) -> bool
    ensures anti_smuggling: result == (!dup_cl && !dup_te && (!has_cl || cl_val >= 0) && (!has_te || (!has_cl && te_chunked)))
{
    if dup_cl || dup_te { return false; }
    if has_cl && cl_val < 0 { return false; }
    if has_te && (has_cl || !te_chunked) { return false; }
    return true;
}

nowrap fn http1_chunk_accum_checked(cur: i64, digit: i64, max_body: i64) -> i64, bool
    requires 0 <= cur && cur <= 1073741824 && 0 <= digit && digit <= 15 && 0 <= max_body && max_body <= 1073741824
    ensures bounded: (!result_1 && result_0 == cur && cur * 16 + digit > max_body) || (result_1 && result_0 == cur * 16 + digit && 0 <= result_0 && result_0 <= max_body)
{
    let next = cur * 16 + digit;
    if next > max_body { return cur, false; }
    return next, true;
}

nowrap fn http1_single_shot_complete(offset: i64, raw_len: i64, is_chunked: bool, content_length: i64) -> bool
    requires 0 <= offset && offset <= 65536 && 0 <= raw_len && raw_len <= 1048576 && -1 <= content_length && content_length <= 1048576
    ensures safe_slice: result == (offset > 0 && !is_chunked && content_length >= 0 && offset + content_length <= raw_len)
{
    if offset <= 0 || is_chunked || content_length < 0 { return false; }
    return offset + content_length <= raw_len;
}

nowrap total fn http1_stats_should_flush(pending_reqs: i64, elapsed_ns: i64, flush_reqs: i64, flush_ns: i64, force: bool) -> bool
    ensures exact: result == (force || pending_reqs >= flush_reqs || (pending_reqs > 0 && elapsed_ns >= flush_ns))
{
    if force { return true; }
    if pending_reqs >= flush_reqs { return true; }
    return pending_reqs > 0 && elapsed_ns >= flush_ns;
}

// --- HTTP/2 & gRPC direct_grpc Multiplexing & Frame Safety ---

nowrap fn h2_peer_max_streams_clamped(advertised: i64, hard_cap: i64) -> i64
    requires 1 <= hard_cap && hard_cap <= 256 && -1000000 <= advertised && advertised <= 2147483647
    ensures clamped: 1 <= result && result <= hard_cap
{
    if advertised < 1 { return 1; }
    if advertised > hard_cap { return hard_cap; }
    return advertised;
}

nowrap fn h2_frame_payload_in_bounds(rx_off: i64, flen: i64, rx_len: i64, max_frame: i64) -> bool
    requires 0 <= rx_off && rx_off <= 16777216 && 0 <= flen && flen <= 16777216 && 0 <= rx_len && rx_len <= 16777216 && 16384 <= max_frame && max_frame <= 16777215
    ensures safe_frame: result == (flen <= max_frame && rx_off + 9 + flen <= rx_len)
{
    if flen > max_frame { return false; }
    return rx_off + 9 + flen <= rx_len;
}

nowrap fn h2_direct_grpc_can_fast_send(req_len: i64, body_len: i64, conn_win: i64, stream_win: i64, max_frame: i64) -> bool
    requires 0 <= req_len && req_len <= 16777216 && 0 <= body_len && body_len <= 16777216 && 0 <= conn_win && conn_win <= 2147483647 && 0 <= stream_win && stream_win <= 2147483647 && 16384 <= max_frame && max_frame <= 16777215
    ensures window_safe: result == (req_len <= max_frame && body_len <= max_frame && body_len <= conn_win && body_len <= stream_win)
{
    if req_len > max_frame || body_len > max_frame { return false; }
    return body_len <= conn_win && body_len <= stream_win;
}

nowrap total fn h2_local_slot_valid(slot: i64, cap: i64) -> bool
    ensures exact: result == (0 <= slot && slot < cap)
{
    return 0 <= slot && slot < cap;
}

// --- L4 Tunnel 256-Batch, Core Parity & UDP 64-Batch ---

nowrap fn tunnel_batch_limit(nev: i64, cap: i64) -> i64
    requires 0 <= nev && nev <= 4096 && 1 <= cap && cap <= 256
    ensures bounded: 0 <= result && result <= cap && result <= nev
{
    if nev > cap { return cap; }
    return nev;
}

nowrap fn tunnel_worker_core_parity(worker_idx: i64) -> i64
    requires 0 <= worker_idx && worker_idx <= 64
    ensures binary: 0 <= result && result <= 1
{
    return worker_idx & 1;
}

nowrap fn udp_batch_limit(count: i64, cap: i64) -> i64
    requires 0 <= count && count <= 4096 && 1 <= cap && cap <= 64
    ensures bounded: 0 <= result && result <= cap && result <= count
{
    if count > cap { return cap; }
    return count;
}

nowrap total fn tunnel_fast_buf_fits(n: i64, buf_cap: i64) -> bool
    ensures exact: result == (0 <= n && n <= buf_cap)
{
    return 0 <= n && n <= buf_cap;
}

// --- Resilience, Rate-Limit Token Bucket, Retry Backoff & Quota ---

nowrap total fn token_bucket_refill_checked(tokens: i64, added: i64, burst: i64) -> i64
    requires 0 <= tokens && tokens <= burst && 0 <= added && added <= 1000000000 && 1 <= burst && burst <= 1000000000
    ensures capped: tokens <= result && result <= burst
{
    if added >= burst - tokens { return burst; }
    return tokens + added;
}

nowrap total fn token_bucket_take_checked(tokens: i64, cost: i64) -> i64, bool
    requires 0 <= tokens && tokens <= 1000000000 && 1 <= cost && cost <= 1000000000
    ensures conservation: (!result_1 && cost > tokens && result_0 == tokens) || (result_1 && cost <= tokens && result_0 == tokens - cost && result_0 >= 0)
{
    if cost > tokens { return tokens, false; }
    return tokens - cost, true;
}

nowrap total fn retry_backoff_bounded(base_ms: i64, attempt: i64, max_ms: i64) -> i64
    requires 0 <= base_ms && base_ms <= 60000 && 1 <= attempt && attempt <= 16 && 1 <= max_ms && max_ms <= 300000
    ensures bounded: 0 <= result && result <= max_ms
{
    var acc: i64 = 0;
    var i: i64 = 0;
    while i < attempt
        invariant 0 <= i && i <= attempt && 0 <= acc && acc <= max_ms
        decreases attempt - i
    {
        if base_ms >= max_ms - acc {
            acc = max_ms;
        } else {
            acc += base_ms;
        }
        i += 1;
    }
    return acc;
}

nowrap total fn tpm_budget_can_admit(used: i64, req_tokens: i64, max_tpm: i64) -> bool
    requires 0 <= used && used <= 1000000000 && 0 <= req_tokens && req_tokens <= 1000000000 && 0 <= max_tpm && max_tpm <= 1000000000
    ensures exact: result == (max_tpm == 0 || used + req_tokens <= max_tpm)
{
    if max_tpm == 0 { return true; }
    return used + req_tokens <= max_tpm;
}

// --- TLS ClientHello & SNI Parser Bounds Kernel ---

nowrap fn sni_record_limit(raw_len: i64, rec_len: i64) -> i64
    requires 0 <= raw_len && raw_len <= 1048576 && 38 <= rec_len && rec_len <= 65535
    ensures bounded: 0 <= result && result <= raw_len && result <= 5 + rec_len
{
    if 5 + rec_len < raw_len { return 5 + rec_len; }
    return raw_len;
}

nowrap total fn sni_handshake_len_valid(hs_len: i64) -> bool
    ensures exact: result == (34 <= hs_len && hs_len <= 16777215)
{
    return 34 <= hs_len && hs_len <= 16777215;
}

nowrap fn sni_field_advance_safe(pos: i64, hdr_bytes: i64, field_len: i64, limit: i64) -> i64, bool
    requires 0 <= pos && pos <= limit && limit <= 1048576 && 1 <= hdr_bytes && hdr_bytes <= 4 && 0 <= field_len && field_len <= 65535
    ensures safe: (!result_1 && result_0 == pos && pos + hdr_bytes + field_len > limit) || (result_1 && result_0 == pos + hdr_bytes + field_len && pos < result_0 && result_0 <= limit)
{
    let next = pos + hdr_bytes + field_len;
    if next > limit { return pos, false; }
    return next, true;
}

nowrap fn sni_ext_bounds_valid(pos: i64, ext_len: i64, exts_end: i64) -> bool
    requires 0 <= pos && pos <= 1048576 && 0 <= ext_len && ext_len <= 65535 && 0 <= exts_end && exts_end <= 1048576
    ensures exact: result == (pos <= exts_end && pos + ext_len <= exts_end)
{
    return pos <= exts_end && pos + ext_len <= exts_end;
}

nowrap fn sni_name_entry_valid(sp: i64, nlen: i64, s_end: i64) -> bool
    requires 0 <= sp && sp <= 1048576 && 0 <= nlen && nlen <= 65535 && 0 <= s_end && s_end <= 1048576
    ensures exact: result == (nlen > 0 && sp + nlen <= s_end)
{
    return nlen > 0 && sp + nlen <= s_end;
}

nowrap total fn hostsni_route_is_better(prio: i64, spec: i64, pat_len: i64, best_prio: i64, best_spec: i64, best_len: i64) -> bool
    ensures exact: result == (prio > best_prio || (prio == best_prio && spec > best_spec) || (prio == best_prio && spec == best_spec && pat_len > best_len))
{
    if prio > best_prio { return true; }
    if prio == best_prio && spec > best_spec { return true; }
    return prio == best_prio && spec == best_spec && pat_len > best_len;
}

// --- HTTP/2 Single-Write Coalescing, Framing, gRPC & HPACK ---

nowrap fn h2_can_coalesce_response_frames(hblock_len: i64, body_len: i64, max_frame: i64, conn_win: i64, stream_win: i64) -> bool
    requires 0 <= hblock_len && hblock_len <= 16777216 && 0 <= body_len && body_len <= 16777216 && 16384 <= max_frame && max_frame <= 16777215 && 0 <= conn_win && conn_win <= 2147483647 && 0 <= stream_win && stream_win <= 2147483647
    ensures exact: result == (body_len > 0 && hblock_len <= max_frame && body_len <= max_frame && body_len <= conn_win && body_len <= stream_win)
{
    if body_len <= 0 || hblock_len > max_frame || body_len > max_frame { return false; }
    return body_len <= conn_win && body_len <= stream_win;
}

nowrap fn h2_coalesced_wire_len(hblock_len: i64, body_len: i64) -> i64
    requires 0 <= hblock_len && hblock_len <= 16777215 && 0 <= body_len && body_len <= 16777215
    ensures exact: result == 18 + hblock_len + body_len && result >= 18
{
    return 18 + hblock_len + body_len;
}

nowrap fn h2_padded_payload_len(flen: i64, pad_len: i64) -> i64, bool
    requires 0 <= flen && flen <= 16777215 && 0 <= pad_len && pad_len <= 255
    ensures valid: (!result_1 && result_0 == 0 && flen < 1 + pad_len) || (result_1 && result_0 == flen - 1 - pad_len && 0 <= result_0 && result_0 < flen)
{
    if flen < 1 + pad_len { return 0, false; }
    return flen - 1 - pad_len, true;
}

nowrap fn h2_stream_id_is_client_odd(sid: i64) -> bool
    requires 0 <= sid && sid <= 2147483647
    ensures exact: result == (sid >= 1 && (sid & 1) == 1)
{
    return sid >= 1 && (sid & 1) == 1;
}

nowrap total fn h2_window_update_should_send(consumed: i64, threshold: i64, goaway: bool) -> bool
    ensures exact: result == (!goaway && consumed >= threshold && consumed > 0)
{
    return !goaway && consumed >= threshold && consumed > 0;
}

nowrap fn grpc_frame_bounds_valid(off: i64, msg_len: i64, buf_len: i64, max_msg: i64) -> bool
    requires 0 <= off && off <= 67108864 && 0 <= msg_len && msg_len <= 67108864 && 0 <= buf_len && buf_len <= 67108864 && 1 <= max_msg && max_msg <= 67108864
    ensures exact: result == (msg_len <= max_msg && off + 5 + msg_len <= buf_len)
{
    if msg_len > max_msg { return false; }
    return off + 5 + msg_len <= buf_len;
}

nowrap fn hpack_dyn_entry_fits(cur_size: i64, entry_size: i64, max_size: i64) -> bool
    requires 0 <= cur_size && cur_size <= 1048576 && 0 <= entry_size && entry_size <= 1048576 && 0 <= max_size && max_size <= 1048576
    ensures exact: result == (cur_size + entry_size <= max_size)
{
    return cur_size + entry_size <= max_size;
}

// --- Resilience, Circuit Breaker, Rate-Limit & CIDR ---

nowrap total fn edge_conn_can_admit(active: i64, max_conn: i64) -> bool
    ensures exact: result == (max_conn <= 0 || active < max_conn)
{
    return max_conn <= 0 || active < max_conn;
}

nowrap fn scale_buffer_timeout_ms_checked(secs: i64) -> i64
    requires -1000000 <= secs && secs <= 10000000
    ensures bounded: 1 <= result && result <= 3600000
{
    if secs <= 0 { return 1; }
    if secs > 3600 { return 3600000; }
    return secs * 1000;
}

nowrap total fn cb_is_open(open_until_us: i64, now_us: i64) -> bool
    ensures exact: result == (open_until_us > 0 && now_us < open_until_us)
{
    return open_until_us > 0 && now_us < open_until_us;
}

nowrap total fn cb_should_trip(failures: i64, threshold: i64) -> bool
    ensures exact: result == (threshold > 0 && failures >= threshold)
{
    return threshold > 0 && failures >= threshold;
}

nowrap fn cb_open_until_checked(now_us: i64, cooldown_ms: i64) -> i64
    requires 0 <= now_us && now_us <= 9000000000000000 && 1 <= cooldown_ms && cooldown_ms <= 3600000
    ensures future: result == now_us + cooldown_ms * 1000 && result > now_us
{
    return now_us + cooldown_ms * 1000;
}

nowrap fn rl_fixed_window_admit(cur_count: i64, limit: i64, same_window: bool) -> i64, bool
    requires 0 <= cur_count && cur_count <= 1000000000 && 1 <= limit && limit <= 1000000000
    ensures exact: (!same_window && result_1 && result_0 == 1) || (same_window && cur_count >= limit && !result_1 && result_0 == cur_count) || (same_window && cur_count < limit && result_1 && result_0 == cur_count + 1 && result_0 <= limit)
{
    if !same_window { return 1, true; }
    if cur_count >= limit { return cur_count, false; }
    return cur_count + 1, true;
}

nowrap total fn ipv4_cidr_prefix_valid(prefix: i64) -> bool
    ensures exact: result == (0 <= prefix && prefix <= 32)
{
    return 0 <= prefix && prefix <= 32;
}

// --- Inference Scheduler & Control-Plane Accounting/Delegation ---

nowrap total fn inference_inflight_can_admit(active: i64, active_limit: i64) -> bool
    ensures exact: result == (active_limit < 0 || active < active_limit)
{
    return active_limit < 0 || active < active_limit;
}

nowrap fn inference_pressure_bp_clamped(demand: i64) -> i64
    requires 0 <= demand && demand <= 1000000
    ensures bounded: 0 <= result && result <= 10000
{
    if demand >= 100 { return 10000; }
    return demand * 100;
}

nowrap total fn inference_cand_score_better(p1: i64, w1: i64, c1: i64, p2: i64, w2: i64, c2: i64) -> bool
    ensures exact: result == (p1 < p2 || (p1 == p2 && w1 < w2) || (p1 == p2 && w1 == w2 && c1 < c2))
{
    if p1 != p2 { return p1 < p2; }
    if w1 != w2 { return w1 < w2; }
    return c1 < c2;
}

nowrap fn budget_tier_can_reserve(used: i64, units: i64, lim: i64) -> bool
    requires 0 <= used && used <= 9007199254740991 && 1 <= units && units <= 9007199254740991 && 0 <= lim && lim <= 9007199254740991
    ensures exact: result == (used + units <= lim)
{
    return used + units <= lim;
}

nowrap fn budget_refund_checked(used: i64, refund: i64) -> i64
    requires 0 <= used && used <= 9007199254740991 && 0 <= refund && refund <= 9007199254740991
    ensures nonneg: 0 <= result && result <= used && ((refund >= used && result == 0) || (refund < used && result == used - refund))
{
    if refund >= used { return 0; }
    return used - refund;
}

nowrap total fn delegation_depth_valid(depth: i64, max_depth: i64) -> bool
    ensures exact: result == (1 <= depth && depth <= max_depth)
{
    return 1 <= depth && depth <= max_depth;
}

nowrap total fn delegation_ttl_valid(ttl_sec: i64, max_ttl: i64) -> bool
    ensures exact: result == (1 <= ttl_sec && ttl_sec <= max_ttl)
{
    return 1 <= ttl_sec && ttl_sec <= max_ttl;
}

nowrap total fn delegation_child_narrowed(parent_depth: i64, child_depth: i64, parent_exp: i64, child_exp: i64) -> bool
    ensures exact: result == (child_depth >= 1 && child_depth < parent_depth && child_exp <= parent_exp)
{
    return child_depth >= 1 && child_depth < parent_depth && child_exp <= parent_exp;
}

// --- L4 Tunnel Affinity, Batch Policy & Edge Balancer Fast-Skip ---

nowrap total fn tunnel_should_unpin_affinity(active_socks: i64, threshold: i64) -> bool
    ensures exact: result == (active_socks > threshold)
{
    return active_socks > threshold;
}

nowrap total fn tunnel_reply_first_enabled(count: i64, threshold: i64) -> bool
    ensures exact: result == (count > threshold)
{
    return count > threshold;
}

nowrap total fn http1_header_count_valid(count: i64, max_hdrs: i64) -> bool
    ensures exact: result == (0 <= count && count < max_hdrs)
{
    return 0 <= count && count < max_hdrs;
}

nowrap total fn edge_balancer_fast_skip_safe(server_count: i64, has_custom_health: bool, worker_dirty: bool) -> bool
    ensures exact: result == (server_count == 1 && !has_custom_health && !worker_dirty)
{
    return server_count == 1 && !has_custom_health && !worker_dirty;
}

// --- Round 5: HTTP/2 Flood Guards, HPACK Prefix/Ring, WebSocket RFC 6455, OpenAI MaaS,
//     Health Hysteresis, Weighted Revisions, Audit Chain & HTTP/1.1 Security Limits ---

nowrap fn h2_settings_frame_len_valid(flen: i64) -> bool
    requires 0 <= flen && flen <= 16777215
    ensures exact: result == (flen <= 16384 && flen % 6 == 0)
{
    return flen <= 16384 && flen % 6 == 0;
}

nowrap total fn h2_continuation_flood_ok(cont_count: i64, max_cont: i64) -> bool
    ensures exact: result == (0 <= cont_count && cont_count < max_cont)
{
    return 0 <= cont_count && cont_count < max_cont;
}

nowrap total fn h2_rst_stream_budget_ok(rst_count: i64, max_rst: i64) -> bool
    ensures exact: result == (0 <= rst_count && rst_count < max_rst)
{
    return 0 <= rst_count && rst_count < max_rst;
}

nowrap fn h2_header_list_size_ok(cur_bytes: i64, add_bytes: i64, max_bytes: i64) -> bool
    requires 0 <= cur_bytes && cur_bytes <= 1048576 && 0 <= add_bytes && add_bytes <= 1048576 && 1 <= max_bytes && max_bytes <= 1048576
    ensures exact: result == (cur_bytes + add_bytes <= max_bytes)
{
    return cur_bytes + add_bytes <= max_bytes;
}

nowrap total fn h2_goaway_stream_admissible(stream_id: i64, last_stream_id: i64, goaway_sent: bool) -> bool
    ensures exact: result == (!goaway_sent || stream_id <= last_stream_id)
{
    return !goaway_sent || stream_id <= last_stream_id;
}

nowrap fn hpack_int_prefix_mask(prefix_bits: i64) -> i64
    requires 1 <= prefix_bits && prefix_bits <= 8
    ensures bounded: 1 <= result && result <= 255
{
    if prefix_bits == 1 { return 1; }
    if prefix_bits == 2 { return 3; }
    if prefix_bits == 3 { return 7; }
    if prefix_bits == 4 { return 15; }
    if prefix_bits == 5 { return 31; }
    if prefix_bits == 6 { return 63; }
    if prefix_bits == 7 { return 127; }
    return 255;
}

nowrap fn hpack_ring_slot_index(head: i64, offset: i64, cap: i64) -> i64
    requires 0 <= head && head < cap && 0 <= offset && offset < cap && 1 <= cap && cap <= 4096
    ensures in_bounds: 0 <= result && result < cap
{
    return (head + offset) % cap;
}

nowrap total fn ws_control_frame_len_valid(opcode: i64, payload_len: i64) -> bool
    ensures exact: result == (payload_len >= 0 && (opcode < 8 || payload_len <= 125))
{
    if payload_len < 0 { return false; }
    return opcode < 8 || payload_len <= 125;
}

nowrap total fn ws_close_code_valid(code: i64) -> bool
    ensures exact: result == ((1000 <= code && code <= 1003) || (1007 <= code && code <= 1011) || (3000 <= code && code <= 4999))
{
    if 1000 <= code && code <= 1003 { return true; }
    if 1007 <= code && code <= 1011 { return true; }
    return 3000 <= code && code <= 4999;
}

nowrap fn ws_frame_header_bytes(payload_len: i64, masked: bool) -> i64
    requires 0 <= payload_len && payload_len <= 1073741824
    ensures bounded: 2 <= result && result <= 14
{
    let base: i64 = if payload_len <= 125 { 2 } else if payload_len <= 65535 { 4 } else { 10 };
    return if masked { base + 4 } else { base };
}

nowrap fn ws_fragment_accum_ok(cur_len: i64, add_len: i64, max_msg: i64) -> i64, bool
    requires 0 <= cur_len && cur_len <= 67108864 && 0 <= add_len && add_len <= 67108864 && 1 <= max_msg && max_msg <= 67108864
    ensures bounded: (!result_1 && result_0 == cur_len && cur_len + add_len > max_msg) || (result_1 && result_0 == cur_len + add_len && 0 <= result_0 && result_0 <= max_msg)
{
    if cur_len + add_len > max_msg { return cur_len, false; }
    return cur_len + add_len, true;
}

nowrap fn ws_mask_key_offset(idx: i64) -> i64
    requires 0 <= idx && idx <= 1073741824
    ensures in_bounds: 0 <= result && result < 4
{
    return idx % 4;
}

nowrap fn openai_total_tokens_checked(prompt_toks: i64, comp_toks: i64) -> i64
    requires 0 <= prompt_toks && prompt_toks <= 1000000000 && 0 <= comp_toks && comp_toks <= 1000000000
    ensures exact: result == prompt_toks + comp_toks && result >= prompt_toks && result >= comp_toks
{
    return prompt_toks + comp_toks;
}

nowrap fn openai_tpm_settle_delta(reserved: i64, actual: i64) -> i64
    requires 0 <= reserved && reserved <= 1000000000 && 0 <= actual && actual <= 1000000000
    ensures exact: result == actual - reserved && -1000000000 <= result && result <= 1000000000
{
    return actual - reserved;
}

nowrap fn openai_kv_affinity_slot(key_hash: i64, n_backends: i64) -> i64
    requires 0 <= key_hash && key_hash <= 1000000000000 && 1 <= n_backends && n_backends <= 1024
    ensures in_bounds: 0 <= result && result < n_backends
{
    return key_hash % n_backends;
}

nowrap fn openai_sse_chunk_within_cap(cur_bytes: i64, chunk_len: i64, max_buf: i64) -> bool
    requires 0 <= cur_bytes && cur_bytes <= 16777216 && 0 <= chunk_len && chunk_len <= 16777216 && 1 <= max_buf && max_buf <= 16777216
    ensures exact: result == (cur_bytes + chunk_len <= max_buf)
{
    return cur_bytes + chunk_len <= max_buf;
}

nowrap fn openai_retry_after_clamped(wait_sec: i64) -> i64
    requires -1000000 <= wait_sec && wait_sec <= 10000000
    ensures bounded: 1 <= result && result <= 3600
{
    if wait_sec < 1 { return 1; }
    if wait_sec > 3600 { return 3600; }
    return wait_sec;
}

nowrap total fn health_hysteresis_next(healthy: bool, ok_streak: i64, fail_streak: i64, rise: i64, fall: i64) -> bool
    ensures exact: result == ((healthy && !(fall > 0 && fail_streak >= fall)) || (!healthy && rise > 0 && ok_streak >= rise))
{
    if healthy {
        return !(fall > 0 && fail_streak >= fall);
    }
    return rise > 0 && ok_streak >= rise;
}

nowrap fn reload_gen_advance(cur_gen: i64) -> i64
    requires 0 <= cur_gen && cur_gen < 9007199254740991
    ensures monotone: result == cur_gen + 1 && result > cur_gen && result <= 9007199254740991
{
    return cur_gen + 1;
}

nowrap fn reload_drain_deadline_checked(now_ns: i64, grace_ms: i64) -> i64
    requires 0 <= now_ns && now_ns <= 8000000000000000000 && 0 <= grace_ms && grace_ms <= 600000
    ensures future: result == now_ns + grace_ms * 1000000 && result >= now_ns
{
    return now_ns + grace_ms * 1000000;
}

nowrap fn weighted_revision_slot(ticket: i64, total_weight: i64) -> i64
    requires 0 <= ticket && ticket <= 1000000000000 && 1 <= total_weight && total_weight <= 1000000
    ensures in_bounds: 0 <= result && result < total_weight
{
    return ticket % total_weight;
}

nowrap fn weighted_revision_select_two(slot: i64, w0: i64, w1: i64) -> i64
    requires 0 <= w0 && w0 <= 1000000 && 0 <= w1 && w1 <= 1000000 && w0 + w1 > 0 && 0 <= slot && slot < w0 + w1
    ensures exact: (slot < w0 && result == 0) || (slot >= w0 && result == 1)
{
    if slot < w0 { return 0; }
    return 1;
}

nowrap fn audit_chain_seq_next(cur_seq: i64, next_seq: i64) -> bool
    requires 0 <= cur_seq && cur_seq < 9007199254740991 && 0 <= next_seq && next_seq <= 9007199254740991
    ensures exact: result == (next_seq == cur_seq + 1)
{
    return next_seq == cur_seq + 1;
}

nowrap fn revocation_freshness_ok(now_us: i64, last_sync_us: i64, max_age_us: i64) -> bool
    requires 0 <= now_us && now_us <= 9000000000000000 && 0 <= last_sync_us && last_sync_us <= 9000000000000000 && 0 <= max_age_us && max_age_us <= 86400000000
    ensures exact: result == (max_age_us == 0 || (now_us >= last_sync_us && now_us - last_sync_us <= max_age_us))
{
    if max_age_us == 0 { return true; }
    return now_us >= last_sync_us && now_us - last_sync_us <= max_age_us;
}

nowrap fn http1_header_bytes_ok(cur_bytes: i64, add_bytes: i64, max_bytes: i64) -> bool
    requires 0 <= cur_bytes && cur_bytes <= 1048576 && 0 <= add_bytes && add_bytes <= 1048576 && 1 <= max_bytes && max_bytes <= 1048576
    ensures exact: result == (cur_bytes + add_bytes <= max_bytes)
{
    return cur_bytes + add_bytes <= max_bytes;
}

nowrap total fn http1_uri_len_valid(uri_len: i64, max_uri: i64) -> bool
    ensures exact: result == (1 <= uri_len && uri_len <= max_uri)
{
    return 1 <= uri_len && uri_len <= max_uri;
}

nowrap total fn http1_body_limit_ok(body_len: i64, max_body: i64) -> bool
    ensures exact: result == (max_body <= 0 || (0 <= body_len && body_len <= max_body))
{
    if max_body <= 0 { return true; }
    return 0 <= body_len && body_len <= max_body;
}

nowrap total fn http1_keepalive_requests_ok(served: i64, max_reqs: i64) -> bool
    ensures exact: result == (max_reqs <= 0 || (0 <= served && served < max_reqs))
{
    if max_reqs <= 0 { return true; }
    return 0 <= served && served < max_reqs;
}

// --- HTTP/3 (RFC 9114), QUIC Varint (RFC 9000) & QPACK (RFC 9204) ---

nowrap fn quic_varint_encoded_len(val: i64) -> i64
    requires 0 <= val && val <= 4611686018427387903
    ensures exact: (val <= 63 && result == 1) || (63 < val && val <= 16383 && result == 2) || (16383 < val && val <= 1073741823 && result == 4) || (1073741823 < val && result == 8)
{
    if val <= 63 { return 1; }
    if val <= 16383 { return 2; }
    if val <= 1073741823 { return 4; }
    return 8;
}

nowrap fn quic_varint_prefix_len(first_byte: i64) -> i64
    requires 0 <= first_byte && first_byte <= 255
    ensures exact: (first_byte < 64 && result == 1) || (64 <= first_byte && first_byte < 128 && result == 2) || (128 <= first_byte && first_byte < 192 && result == 4) || (192 <= first_byte && result == 8)
{
    if first_byte < 64 { return 1; }
    if first_byte < 128 { return 2; }
    if first_byte < 192 { return 4; }
    return 8;
}

nowrap fn quic_varint_fits_buf(off: i64, need: i64, buf_len: i64) -> bool
    requires 0 <= off && off <= 67108864 && 1 <= need && need <= 8 && 0 <= buf_len && buf_len <= 67108864
    ensures exact: result == (off + need <= buf_len)
{
    return off + need <= buf_len;
}

nowrap fn h3_frame_payload_fits(off: i64, flen: i64, buf_len: i64, max_frame: i64) -> bool
    requires 0 <= off && off <= 67108864 && 0 <= flen && flen <= 67108864 && 0 <= buf_len && buf_len <= 67108864 && 1 <= max_frame && max_frame <= 67108864
    ensures exact: result == (flen <= max_frame && off + flen <= buf_len)
{
    if flen > max_frame { return false; }
    return off + flen <= buf_len;
}

nowrap total fn h3_frame_type_is_reserved_h2(ftype: i64) -> bool
    ensures exact: result == (ftype == 2 || ftype == 6 || ftype == 8 || ftype == 9)
{
    return ftype == 2 || ftype == 6 || ftype == 8 || ftype == 9;
}

nowrap fn h3_grease_frame_type(n: i64) -> i64
    requires 0 <= n && n <= 1000000000
    ensures exact: result == 31 * n + 33
{
    return 31 * n + 33;
}

nowrap total fn h3_setting_id_is_reserved_h2(sid: i64) -> bool
    ensures exact: result == (sid == 2 || sid == 3 || sid == 4 || sid == 5)
{
    return sid == 2 || sid == 3 || sid == 4 || sid == 5;
}

nowrap total fn h3_control_frame_allowed(ftype: i64, got_settings: bool) -> bool
    ensures exact: result == ((!got_settings && ftype == 4) || (got_settings && ftype != 0 && ftype != 1 && ftype != 4 && ftype != 5 && ftype != 2 && ftype != 6 && ftype != 8 && ftype != 9))
{
    if !got_settings { return ftype == 4; }
    if ftype == 0 || ftype == 1 || ftype == 4 || ftype == 5 { return false; }
    return ftype != 2 && ftype != 6 && ftype != 8 && ftype != 9;
}

nowrap total fn h3_request_frame_allowed(ftype: i64) -> bool
    ensures exact: result == (ftype != 3 && ftype != 4 && ftype != 5 && ftype != 7 && ftype != 13 && ftype != 2 && ftype != 6 && ftype != 8 && ftype != 9)
{
    if ftype == 3 || ftype == 4 || ftype == 5 || ftype == 7 || ftype == 13 { return false; }
    return ftype != 2 && ftype != 6 && ftype != 8 && ftype != 9;
}

nowrap total fn h3_qpack_static_index_valid(idx: i64) -> bool
    ensures exact: result == (0 <= idx && idx <= 98)
{
    return 0 <= idx && idx <= 98;
}

nowrap total fn h3_qpack_ric_valid(ric: i64, max_table_cap: i64) -> bool
    ensures exact: result == (ric >= 0 && (max_table_cap > 0 || ric == 0))
{
    if ric < 0 { return false; }
    return max_table_cap > 0 || ric == 0;
}

nowrap fn h3_stream_id_is_client_bidi(sid: i64) -> bool
    requires 0 <= sid && sid <= 4611686018427387903
    ensures exact: result == ((sid & 3) == 0)
{
    return (sid & 3) == 0;
}

nowrap fn h3_stream_id_is_client_uni(sid: i64) -> bool
    requires 0 <= sid && sid <= 4611686018427387903
    ensures exact: result == ((sid & 3) == 2)
{
    return (sid & 3) == 2;
}

nowrap total fn h3_active_streams_can_admit(active: i64, max_streams: i64) -> bool
    ensures exact: result == (0 <= active && active < max_streams)
{
    return 0 <= active && active < max_streams;
}

nowrap fn h3_goaway_next_stream_id(last_bidi: i64) -> i64
    requires -4 <= last_bidi && last_bidi <= 4611686018427387899 && (last_bidi == -4 || (last_bidi & 3) == 0)
    ensures exact: result == last_bidi + 4 && (result & 3) == 0 && result >= 0
{
    return last_bidi + 4;
}

nowrap fn h3_conn_admit_cap(active: i64, ep_max: i64, hard_max: i64) -> bool
    requires 1 <= hard_max && hard_max <= 65536
    ensures exact: result == (0 <= active && active < hard_max && (ep_max <= 0 || active < ep_max))
{
    if active < 0 || active >= hard_max { return false; }
    if ep_max > 0 && active >= ep_max { return false; }
    return true;
}

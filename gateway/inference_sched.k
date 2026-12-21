namespace kgateway;

import std;
import os;

fn sched_phase_bit(phase: const u8[:]) -> i64 {
    if bytes_eq(phase, "aggregated") { return 1; }
    if bytes_eq(phase, "prefill") { return 2; }
    if bytes_eq(phase, "decode") { return 4; }
    return 0;
}

fn sched_append_u64_be(out: u8[>..]&, v: i64) {
    let u = if v < 0 { 0 as u64 } else { v as! u64 };
    out.push(((u >> 56) & 0xff) as! u8);
    out.push(((u >> 48) & 0xff) as! u8);
    out.push(((u >> 40) & 0xff) as! u8);
    out.push(((u >> 32) & 0xff) as! u8);
    out.push(((u >> 24) & 0xff) as! u8);
    out.push(((u >> 16) & 0xff) as! u8);
    out.push(((u >> 8) & 0xff) as! u8);
    out.push((u & 0xff) as! u8);
}

fn sched_hash_part(preimage: u8[>..]&, val: const u8[:]) {
    sched_append_u64_be(preimage, val.len);
    preimage.append(val);
}

fn sched_uuid_raw16(uuid_s: const u8[:], out: u8[>..]&) {
    out.clear();
    var canon: u8[>..] = [];
    if !canonical_uuid_str(uuid_s, canon) {
        for _ in 16 { out.push(0); }
        return;
    }
    var hex32: u8[>..] = [];
    for i in canon.len {
        if canon[i] != '-' { hex32.push(canon[i]); }
    }
    if !hex_decode(hex32, out) || out.len != 16 {
        out.clear();
        for _ in 16 { out.push(0); }
    }
}

fn inference_rendezvous_rank(
    key: const u8[:],
    target_id: const u8[:],
    unit_id: const u8[:],
    generation: i64,
) -> u64 {
    var uuid_bytes: u8[>..] = [];
    sched_uuid_raw16(target_id, uuid_bytes);
    var gen_bytes: u8[>..] = [];
    sched_append_u64_be(gen_bytes, generation);

    var preimage: u8[>..] = [];
    sched_hash_part(preimage, "a3s.gateway.worker-rendezvous.v1");
    sched_hash_part(preimage, key);
    sched_hash_part(preimage, uuid_bytes);
    sched_hash_part(preimage, unit_id);
    sched_hash_part(preimage, gen_bytes);

    var digest: u8[>..] = [];
    if !sha256_raw(preimage, digest) || digest.len < 8 {
        return 0;
    }
    var r: u64 = 0;
    for i in 8 {
        r = (r << 8) | digest[i];
    }
    return r;
}

fn inference_pressure_bp(w: InferenceWorkerCfg&) -> i64 {
    let demand = w.active + w.waiting;
    if w.active_limit > 0 {
        if demand >= w.active_limit { return 10000; }
        if demand <= 900000000000000 {
            let bp = (demand * 10000) / w.active_limit;
            return if bp > 10000 { 10000 } else { bp };
        }
        let d_scaled = demand / 10000;
        let l_scaled = w.active_limit / 10000;
        if l_scaled <= 0 { return 10000; }
        let bp = (d_scaled * 10000) / l_scaled;
        return if bp > 10000 { 10000 } else { bp };
    }
    return inference_pressure_bp_clamped(clamp(demand, 0, 1000000));
}

fn inference_eval_candidate(
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    svc_idx: i64,
    bi: i64,
    phase_bit: i64,
    now_us: i64,
    target_id: const u8[:] = "",
) -> i64 {
    if phase_bit == 0 { return -1; }
    if svc_idx < 0 || svc_idx >= cfg.services.len || svc_idx >= balancer.services.len { return -1; }
    if bi < 0 || bi >= 16 || bi >= cfg.services[svc_idx].server_count { return -1; }
    if !balancer.services[svc_idx].backends[bi].healthy { return -1; }

    let srv = cfg.services[svc_idx].servers[bi];
    if !srv.has_target { return -1; }

    var st_id: u8[>..] = [];
    var srv_tid: u8[>..] = [];
    let expected = if target_id.len > 0 { target_id } else { cfg_str(cfg, cfg.services[svc_idx].sched_target_id) };
    if !canonical_uuid_str(expected, st_id)
        || !canonical_uuid_str(cfg_str(cfg, srv.target_id), srv_tid)
        || !bytes_eq(st_id, srv_tid)
    {
        return -1;
    }

    let wi = find_inference_worker_index(cfg, cfg_str(cfg, srv.unit_id));
    if wi < 0 { return -1; }
    let w .= cfg.inference_workers[wi];

    var w_tid: u8[>..] = [];
    if !canonical_uuid_str(cfg_str(cfg, w.target_id), w_tid)
        || !bytes_eq(w_tid, srv_tid)
        || w.generation != srv.target_generation
    {
        return -1;
    }
    if !bytes_eq(cfg_str(cfg, w.schema), "a3s.power.worker-observation.v1") { return -1; }
    if w.expires_at_us <= now_us { return -1; }
    if (w.ready_mask & phase_bit) == 0 { return -1; }
    if !inference_inflight_can_admit(w.active, w.active_limit) { return -1; }
    return wi;
}

struct EvaluatedWorkerCand {
    bi: i64 = 0,
    wi: i64 = 0,
    pressure_bp: i64 = 0,
    waiting: i64 = 0,
    local_conns: i64 = 0,
    cache_pressure_bp: i64 = 0,
    has_latency: bool = false,
    latency_ms: i64 = 0,
}

fn eval_cand_score_less(a: EvaluatedWorkerCand, b: EvaluatedWorkerCand) -> bool {
    if a.pressure_bp != b.pressure_bp { return a.pressure_bp < b.pressure_bp; }
    if a.waiting != b.waiting { return a.waiting < b.waiting; }
    if a.local_conns != b.local_conns { return a.local_conns < b.local_conns; }
    if a.cache_pressure_bp != b.cache_pressure_bp { return a.cache_pressure_bp < b.cache_pressure_bp; }
    if a.has_latency != b.has_latency { return a.has_latency; }
    if a.has_latency && a.latency_ms != b.latency_ms { return a.latency_ms < b.latency_ms; }
    return false;
}

fn eval_cand_score_eq(a: EvaluatedWorkerCand, b: EvaluatedWorkerCand) -> bool {
    return a.pressure_bp == b.pressure_bp
        && a.waiting == b.waiting
        && a.local_conns == b.local_conns
        && a.cache_pressure_bp == b.cache_pressure_bp
        && a.has_latency == b.has_latency
        && (!a.has_latency || a.latency_ms == b.latency_ms);
}

fn build_eval_cand(cfg: GatewayConfig&, balancer: BalancerPool&, svc_idx: i64, bi: i64, wi: i64) -> EvaluatedWorkerCand {
    let w .= cfg.inference_workers[wi];
    return EvaluatedWorkerCand {
        bi: bi,
        wi: wi,
        pressure_bp: inference_pressure_bp(w),
        waiting: w.waiting,
        local_conns: balancer.services[svc_idx].backends[bi].active_conns,
        cache_pressure_bp: w.prompt_cache_pressure_bp,
        has_latency: w.certified_latency_ms >= 0,
        latency_ms: w.certified_latency_ms,
    };
}

fn inference_choose(
    cfg: GatewayConfig&,
    cands: EvaluatedWorkerCand[>..]& ,
    routing_key: const u8[:],
    cache_key: const u8[:],
    prompt_cache_affinity: bool,
) -> i64 {
    if cands.len == 0 { return -1; }

    if prompt_cache_affinity && cache_key.len > 0 {
        var min_p = cands[0].pressure_bp;
        var min_w = cands[0].waiting;
        for i in 1..cands.len {
            if cands[i].pressure_bp < min_p { min_p = cands[i].pressure_bp; }
            if cands[i].waiting < min_w { min_w = cands[i].waiting; }
        }
        var best_bi: i64 = -1;
        var best_rank: u64 = 0;
        for i in cands.len {
            let c = cands[i];
            let w .= cfg.inference_workers[c.wi];
            if !w.prompt_cache_supported { continue; }
            if c.pressure_bp > min_p + 1000 || c.waiting > min_w + 1 { continue; }
            let rank = inference_rendezvous_rank(
                cache_key,
                cfg_str(cfg, w.target_id),
                cfg_str(cfg, w.unit_id),
                w.generation,
            );
            if best_bi < 0 || rank > best_rank {
                best_bi = c.bi;
                best_rank = rank;
            }
        }
        if best_bi >= 0 { return best_bi; }
    }

    var min_c = cands[0];
    for i in 1..cands.len {
        if eval_cand_score_less(cands[i], min_c) {
            min_c = cands[i];
        }
    }

    var best_bi: i64 = -1;
    var best_rank: u64 = 0;
    for i in cands.len {
        let c = cands[i];
        if !eval_cand_score_eq(c, min_c) { continue; }
        let w .= cfg.inference_workers[c.wi];
        let rank = inference_rendezvous_rank(
            routing_key,
            cfg_str(cfg, w.target_id),
            cfg_str(cfg, w.unit_id),
            w.generation,
        );
        if best_bi < 0 || rank > best_rank {
            best_bi = c.bi;
            best_rank = rank;
        }
    }
    return best_bi;
}

fn inference_select_worker(
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    svc_idx: i64,
    now_us: i64,
    routing_key: const u8[:],
    cache_key: const u8[:],
    managed_target: const u8[:] = "",
    managed_cache_affinity: bool = false,
    excluded_backends: i64 = 0,
) -> i64 {
    if svc_idx < 0 || svc_idx >= cfg.services.len { return -1; }
    let svc .= cfg.services[svc_idx];
    if !svc.sched_enabled && managed_target.len == 0 { return -1; }
    let pbit = if managed_target.len > 0 { 1 } else { sched_phase_bit(cfg_str(cfg, svc.sched_phase)) };
    if pbit == 0 { return -1; }

    var evals: EvaluatedWorkerCand[>..] = [];
    for bi in min(svc.server_count, 16) {
        if (excluded_backends & (1 << bi)) != 0 { continue; }
        let wi = inference_eval_candidate(cfg, balancer, svc_idx, bi, pbit, now_us, managed_target);
        if wi >= 0 {
            evals.push(build_eval_cand(cfg, balancer, svc_idx, bi, wi));
        }
    }
    return inference_choose(cfg, evals, routing_key, cache_key, if managed_target.len > 0 { managed_cache_affinity } else { svc.sched_prompt_cache_affinity });
}

fn dist_worker_transfer_ready(cfg: GatewayConfig&, wi: i64) -> bool {
    let w .= cfg.inference_workers[wi];
    if !w.state_transfer_capable || w.profile_sha256.len == 0 { return false; }
    let th = cfg_str(cfg, w.transfer_health);
    return bytes_eq(th, "ready") || bytes_eq(th, "degraded");
}

fn inference_select_worker_pair(
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    svc_idx: i64,
    now_us: i64,
    routing_key: const u8[:],
    cache_key: const u8[:],
    out_prefill_bi: i64&,
    out_decode_bi: i64&,
    managed_target: const u8[:] = "",
    managed_cache_affinity: bool = false,
    excluded_backends: i64 = 0,
) -> bool {
    out_prefill_bi = -1;
    out_decode_bi = -1;
    if svc_idx < 0 || svc_idx >= cfg.services.len { return false; }
    let svc .= cfg.services[svc_idx];
    if managed_target.len == 0 && (!svc.sched_enabled || !bytes_eq(cfg_str(cfg, svc.sched_phase), "decode")) {
        return false;
    }

    var prefills: EvaluatedWorkerCand[>..] = [];
    var raw_decodes: EvaluatedWorkerCand[>..] = [];
    for bi in min(svc.server_count, 16) {
        if (excluded_backends & (1 << bi)) != 0 { continue; }
        let pwi = inference_eval_candidate(cfg, balancer, svc_idx, bi, 2, now_us, managed_target);
        if pwi >= 0 && dist_worker_transfer_ready(cfg, pwi) {
            prefills.push(build_eval_cand(cfg, balancer, svc_idx, bi, pwi));
        }
        let dwi = inference_eval_candidate(cfg, balancer, svc_idx, bi, 4, now_us, managed_target);
        if dwi >= 0 && dist_worker_transfer_ready(cfg, dwi) {
            raw_decodes.push(build_eval_cand(cfg, balancer, svc_idx, bi, dwi));
        }
    }

    var decodes: EvaluatedWorkerCand[>..] = [];
    for di in raw_decodes.len {
        let du = cfg_str(cfg, cfg.inference_workers[raw_decodes[di].wi].unit_id);
        var has_partner = false;
        for pi in prefills.len {
            let pu = cfg_str(cfg, cfg.inference_workers[prefills[pi].wi].unit_id);
            if !bytes_eq(pu, du) {
                has_partner = true;
                break;
            }
        }
        if has_partner {
            decodes.push(raw_decodes[di]);
        }
    }

    let chosen_d = inference_choose(cfg, decodes, routing_key, "", false);
    if chosen_d < 0 { return false; }

    var d_wi: i64 = -1;
    for di in decodes.len {
        if decodes[di].bi == chosen_d {
            d_wi = decodes[di].wi;
            break;
        }
    }
    if d_wi < 0 { return false; }
    let chosen_du = cfg_str(cfg, cfg.inference_workers[d_wi].unit_id);

    var avail_prefills: EvaluatedWorkerCand[>..] = [];
    for pi in prefills.len {
        let pu = cfg_str(cfg, cfg.inference_workers[prefills[pi].wi].unit_id);
        if !bytes_eq(pu, chosen_du) {
            avail_prefills.push(prefills[pi]);
        }
    }
    let chosen_p = inference_choose(cfg, avail_prefills, routing_key, cache_key, if managed_target.len > 0 { managed_cache_affinity } else { svc.sched_prompt_cache_affinity });
    if chosen_p < 0 { return false; }

    out_prefill_bi = chosen_p;
    out_decode_bi = chosen_d;
    return true;
}

fn sched_pool_key(prefix: const u8[:], svc_name: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(prefix);
    out.append(svc_name);
}

fn inference_pool_try_active(ms: MiddlewareState&, svc_name: const u8[:], max_conc: i64) -> bool {
    if max_conc <= 0 { return true; }
    var key: u8[>..] = [];
    sched_pool_key("pool-active:", svc_name, key);
    return concurrency_try_acquire(ms, key, max_conc, now_unix_us());
}

// Returns 0 with an active lease, 1 when full, or 2 with a queue slot.
fn inference_pool_begin(ms: MiddlewareState&, svc_name: const u8[:], max_conc: i64, max_queued: i64) -> i32 {
    if inference_pool_try_active(ms, svc_name, max_conc) { return 0; }
    if max_queued <= 0 { return 1; }
    var key: u8[>..] = [];
    sched_pool_key("pool-queue:", svc_name, key);
    return if concurrency_try_acquire(ms, key, max_queued, now_unix_us()) { 2 } else { 1 };
}

fn inference_pool_release_queue(ms: MiddlewareState&, svc_name: const u8[:]) {
    var key: u8[>..] = [];
    sched_pool_key("pool-queue:", svc_name, key);
    concurrency_release(ms, key, now_unix_us());
}

fn inference_pool_admit(
    ms: MiddlewareState&,
    svc_name: const u8[:],
    max_conc: i64,
    max_queued: i64,
    queue_timeout_ms: i64,
) -> i32 {
    let initial = inference_pool_begin(ms, svc_name, max_conc, max_queued);
    if initial != 2 { return initial; }
    defer inference_pool_release_queue(ms, svc_name);
    let budget_ms = clamp(queue_timeout_ms, 1, 300000);
    var elapsed_ms: i64 = 0;
    while elapsed_ms < budget_ms {
        sleep_ms(10);
        elapsed_ms += 10;
        if inference_pool_try_active(ms, svc_name, max_conc) { return 0; }
    }
    return 2;
}

fn inference_pool_release(ms: MiddlewareState&, svc_name: const u8[:]) {
    var a_key: u8[>..] = [];
    sched_pool_key("pool-active:", svc_name, a_key);
    concurrency_release(ms, a_key, now_unix_us());
}

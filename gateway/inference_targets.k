namespace kgateway;

import std;
import json;

struct ManagedInferenceSelection {
    route: i64 = -1,
    model: i64 = -1,
    credential: i64 = -1,
    next_priority: i64 = 0,
    scheduled_target: i64 = -1,
    excluded_backends: i64 = 0,
}

struct ManagedInferenceAttempt {
    target: i64 = -1,
    service: i64 = -1,
    backend: i64 = -1,
    prefill: i64 = -1,
    decode: i64 = -1,
}

fn managed_inference_attempt_candidate(cfg: GatewayConfig&, balancer: BalancerPool&, model: ManagedInferenceModel,
    ti: i64, now: i64, routing_key: const u8[:], cache_key: const u8[:], excluded: i64,
) -> ManagedInferenceAttempt {
    let target = cfg.managed_inference_targets[ti];
    let service = find_service_index(cfg, cfg_str(cfg, target.service));
    if service < 0 { return ManagedInferenceAttempt { .. }; }
    let target_id = cfg_str(cfg, target.id);
    if model.scheduling.phase == 4 {
        var prefill: i64 = -1;
        var decode: i64 = -1;
        if !inference_select_worker_pair(cfg, balancer, service, now, routing_key, cache_key, prefill, decode,
            target_id, model.scheduling.prompt_cache_affinity, excluded) { return ManagedInferenceAttempt { .. }; }
        return ManagedInferenceAttempt { target: ti, service: service, prefill: prefill, decode: decode, .. };
    }
    if model.scheduling.phase == 1 {
        let backend = inference_select_worker(cfg, balancer, service, now, routing_key, cache_key, target_id,
            model.scheduling.prompt_cache_affinity, excluded);
        if backend < 0 { return ManagedInferenceAttempt { .. }; }
        return ManagedInferenceAttempt { target: ti, service: service, backend: backend, .. };
    }

    if service_healthy_backend_count(balancer, cfg, service) > 0 {
        return ManagedInferenceAttempt { target: ti, service: service, .. };
    }
    let failover = find_service_index(cfg, cfg_str(cfg, cfg.services[service].failover_service));
    if service_healthy_backend_count(balancer, cfg, failover) > 0 {
        return ManagedInferenceAttempt { target: ti, service: failover, .. };
    }
    return ManagedInferenceAttempt { .. };
}

fn managed_inference_target_slot(cfg: GatewayConfig&, db: u64, route: i64, model: i64, priority: i64, weight: i64) -> i64 {
    var key: u8[>..] = [];
    key.append(cfg_str(cfg, cfg.managed_inference_routes[route].id));
    key.push('/');
    key.append(cfg_str(cfg, cfg.managed_inference_models[model].id));
    key.push('/');
    format(key, priority);
    let stmt = stmt_prepare(db,
        "INSERT INTO managed_inference_target_cursor(key,sequence) VALUES(?1,0) ON CONFLICT(key) DO UPDATE SET sequence=CASE WHEN sequence>=9223372036854775806 THEN 0 ELSE sequence+1 END RETURNING sequence;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, key) || stmt_step(stmt) != 1 { return -1; }
    let sequence = stmt_col_i64(stmt, 0);
    if sequence < 0 || stmt_step(stmt) != 0 { return -1; }
    return sequence % weight;
}

fn managed_inference_exclude_workers(cfg: GatewayConfig&, selection: ManagedInferenceSelection&, attempt: ManagedInferenceAttempt) {
    if selection.scheduled_target != attempt.target { return; }
    let service = cfg.services[attempt.service];
    let serving = if attempt.backend >= 0 { attempt.backend } else { attempt.decode };
    if serving < 0 { return; }
    let unit = cfg_str(cfg, service.servers[serving].unit_id);
    let prefill = if attempt.prefill >= 0 { cfg_str(cfg, service.servers[attempt.prefill].unit_id) } else { "" };
    for bi in service.server_count {
        let candidate = cfg_str(cfg, service.servers[bi].unit_id);
        if bytes_eq(candidate, unit) || (prefill.len > 0 && bytes_eq(candidate, prefill)) {
            selection.excluded_backends |= 1 << bi;
        }
    }
}

fn managed_inference_select(cfg: GatewayConfig&, balancer: BalancerPool&, mw: MiddlewareState&,
    selection: ManagedInferenceSelection&, req: HttpMessage&, request_id: const u8[:], cache_key: const u8[:],
) -> ManagedInferenceAttempt {
    let now = now_unix_us();
    let credential = cfg.managed_inference_credentials[selection.credential];
    if cfg.managed_inference_expiry <= now || credential.revoked || credential.expires_at <= now ||
        cfg.managed_snapshot_generation != snapshot_generation_get() { return ManagedInferenceAttempt { .. }; }
    let model = cfg.managed_inference_models[selection.model];
    if selection.scheduled_target >= 0 {
        let reuse = managed_inference_attempt_candidate(cfg, balancer, model, selection.scheduled_target,
            now, request_id, cache_key, selection.excluded_backends);
        if reuse.target >= 0 {
            managed_inference_exclude_workers(cfg, selection, reuse);
            return reuse;
        }
        selection.scheduled_target = -1;
        selection.excluded_backends = 0;
    }

    var index = model.targets_start;
    while index < model.targets_end {
        let priority = cfg.managed_inference_targets[index].priority;
        var end = index + 1;
        while end < model.targets_end && cfg.managed_inference_targets[end].priority == priority { end++; }
        if priority < selection.next_priority { index = end; continue; }

        var available: ManagedInferenceAttempt[..32] = [];
        var weight: i64 = 0;
        for ti in index..end {
            let candidate = managed_inference_attempt_candidate(cfg, balancer, model, ti, now, request_id, cache_key, 0);
            if candidate.target >= 0 {
                available.push(candidate);
                weight += cfg.managed_inference_targets[ti].weight;
            }
        }
        if weight == 0 { index = end; continue; }
        var ticket = if end - index == 1 { 0 } else { managed_inference_target_slot(cfg, mw.rl_db, selection.route, selection.model, priority, weight) };
        if ticket < 0 { return ManagedInferenceAttempt { .. }; }
        for option in available {
            let count = cfg.managed_inference_targets[option.target].weight;
            if ticket >= count { ticket -= count; continue; }
            var chosen = option;
            selection.next_priority = priority + 1;
            if model.scheduling.phase != 0 {
                selection.scheduled_target = chosen.target;
                managed_inference_exclude_workers(cfg, selection, chosen);
            } else {
                let cookie, _ = msg_header(req, "Cookie");
                var sticky: u8[>..] = [];
                let preferred = forward_affinity_backend(cfg, balancer, chosen.service, cookie, "", sticky);
                chosen.backend = if preferred >= 0 { preferred } else { balancer_pick(balancer, cfg, chosen.service, false) };
                if chosen.backend < 0 { return ManagedInferenceAttempt { .. }; }
            }
            return chosen;
        }
        return ManagedInferenceAttempt { .. };
    }
    return ManagedInferenceAttempt { .. };
}

fn managed_inference_cache_key(body: const u8[:], credential: const u8[:], model: const u8[:],
    endpoint: i64, cache_key: u8[>..]&,
) -> bool {
    cache_key.clear();
    var preimage: u8[>..] = [];
    var raw_id: u8[>..] = [];
    sched_hash_part(preimage, "a3s.gateway.prompt-cache-key.v1");
    sched_uuid_raw16(credential, raw_id);
    sched_hash_part(preimage, raw_id);
    sched_uuid_raw16(model, raw_id);
    sched_hash_part(preimage, raw_id);
    sched_hash_part(preimage, if endpoint == 2 { "chat-completions" } else if endpoint == 4 { "completions" } else { "embeddings" });
    var nodes: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let document, _ = json::parse(body, nodes, decoded);
    let caller_key, present = json::as_string(json::member(document, "prompt_cache_key"));
    if !present { return true; }
    sched_hash_part(preimage, caller_key);
    var digest: u8[>..] = [];
    if !sha256_raw(preimage, digest) { return false; }
    cache_key.append("a3s-gw-pcache-v1:");
    hex_encode(digest, cache_key);
    return true;
}

namespace kgateway;

import std;
import os;

struct ScalingPolicy {
    min_replicas: i64 = 0,
    max_replicas: i64 = 10,
    container_concurrency: i64 = 10,
    target_utilization_pct: i64 = 70,
    scale_to_zero_grace_sec: i64 = 300,
    scale_down_delay_sec: i64 = 60,
}

struct ScalingDecision {
    desired_replicas: i64 = 0,
    current_replicas: i64 = 0,
    in_flight: i64 = 0,
    target_capacity: i64 = 0,
    scale_to_zero_blocked: bool = false,
    scale_down_delayed: bool = false,
}

fn autoscaler_compute_desired(
    policy: ScalingPolicy,
    in_flight: i64,
    queue_depth: i64,
    current_replicas: i64,
    last_active_us: i64,
    last_scale_up_us: i64,
    now_us: i64,
) -> ScalingDecision {
    let eff_cc = max(1, policy.container_concurrency);
    let eff_util = clamp(if policy.target_utilization_pct > 0 { policy.target_utilization_pct } else { 70 }, 1, 100);
    let target_cap = max(1, (eff_cc * eff_util) / 100);
    let load = max(0, in_flight) + max(0, queue_depth);
    let denom = eff_cc * eff_util;
    var desired: i64 = if load <= 0 { 0 } else { (load * 100 + denom - 1) / denom };

    let eff_min = max(0, policy.min_replicas);
    if policy.max_replicas > 0 {
        let eff_max = max(eff_min, policy.max_replicas);
        desired = clamp(desired, eff_min, eff_max);
    } else {
        desired = max(eff_min, desired);
    }

    var s2z_blocked = false;
    if desired == 0
        && eff_min == 0
        && current_replicas > 0
        && policy.scale_to_zero_grace_sec > 0
        && last_active_us > 0
        && (now_us - last_active_us) < policy.scale_to_zero_grace_sec * 1000000
    {
        desired = 1;
        s2z_blocked = true;
    }

    var sd_delayed = false;
    if desired < current_replicas
        && policy.scale_down_delay_sec > 0
        && last_scale_up_us > 0
        && (now_us - last_scale_up_us) < policy.scale_down_delay_sec * 1000000
    {
        desired = current_replicas;
        sd_delayed = true;
    }

    return ScalingDecision {
        desired_replicas: desired,
        current_replicas: current_replicas,
        in_flight: in_flight,
        target_capacity: target_cap,
        scale_to_zero_blocked: s2z_blocked,
        scale_down_delayed: sd_delayed,
    };
}

fn conc_db_query(db: u64, kh: i64, out_inflight: i64&, out_last_us: i64&) -> i32 {
    let stmt = stmt_prepare(db, "SELECT in_flight, last_active_us FROM service_concurrency WHERE svc_hash = ?1;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, kh) { return -1; }
    let rc = stmt_step(stmt);
    if rc < 0 { return -1; }
    if rc == 0 { return 0; }
    out_inflight = stmt_col_i64(stmt, 0);
    out_last_us = stmt_col_i64(stmt, 1);
    return 1;
}

fn conc_db_upsert(db: u64, kh: i64, inflight: i64, last_us: i64) -> bool {
    let stmt = stmt_prepare(db, "INSERT OR REPLACE INTO service_concurrency (svc_hash, in_flight, last_active_us) VALUES (?1, ?2, ?3);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, kh) || !stmt_bind_i64(stmt, 2, inflight) || !stmt_bind_i64(stmt, 3, last_us) {
        return false;
    }
    return stmt_step(stmt) == 0;
}

fn service_concurrency_capacity(ms: MiddlewareState&, cfg: GatewayConfig&, svc: ServiceCfg) -> i64 {
    let executor = cfg_str(cfg, svc.scale_executor);
    let per_replica = svc.container_concurrency;
    if per_replica <= 0 || (!bytes_eq(executor, "box") && !bytes_eq(executor, "k8s")) { return per_replica; }
    var revision: u8[>..] = []; var operation: u8[>..] = [];
    var replicas: i64 = 0; var ready: i64 = 0; var updated: i64 = 0;
    let observed = scale_obs_query(ms, cfg_str(cfg, svc.name), replicas, ready, revision, operation, updated);
    // Allow one cold-start slot before the first scale observation.
    let available = max(1, if observed { ready } else { svc.server_count });
    return min(available, 9223372036854775807 / per_replica) * per_replica;
}

fn concurrency_release_once(db: u64, kh: i64, now_us: i64) -> bool {
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var cur: i64 = 0; var last: i64 = 0;
    if conc_db_query(db, kh, cur, last) > 0 && cur > 0 &&
        conc_db_upsert(db, kh, cur - 1, max(last, now_us)) && db_exec(db, "COMMIT;") { return true; }
    let _ = db_exec(db, "ROLLBACK;");
    return false;
}

fn concurrency_retry_releases(ms: MiddlewareState&) {
    if ms.pending_releases.len == 0 { return; }
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    while ms.pending_releases.len > 0 {
        let pending = ms.pending_releases[ms.pending_releases.len - 1];
        if db == 0 || !concurrency_release_once(db, pending.key_hash as! i64, pending.last_active_us) { return; }
        ms.pending_releases.pop();
    }
}

// A literal prefix is ambiguous because service names may contain colons.
fn service_wait_hash(active_hash: u64) -> u64 {
    return active_hash ^ 0x8000000000000000;
}

// Service waiters do not hold an active slot yet. Scale-from-zero buffers
// and inference queues already hold one, so they must not be added here.
fn service_wait_enter(ms: MiddlewareState&, name: const u8[:]) -> bool {
    return concurrency_take_hash(ms, service_wait_hash(fnv1a_64(name)), 2147483647, now_unix_us(), false, 0);
}

fn service_wait_leave(ms: MiddlewareState&, name: const u8[:]) {
    concurrency_release_hash(ms, service_wait_hash(fnv1a_64(name)), now_unix_us());
}

// Move a waiter to the active counter in the same transaction. A failed
// promotion keeps the queue reservation for the next poll or cancellation.
fn concurrency_try_acquire(ms: MiddlewareState&, svc_name: const u8[:], limit: i64, now_us: i64,
    promote: bool = false, deadline: i64 = 0,
) -> bool {
    if limit <= 0 { return true; }
    return concurrency_take_hash(ms, fnv1a_64(svc_name), limit, now_us, promote, deadline);
}

fn concurrency_take_hash(ms: MiddlewareState&, kh: u64, limit: i64, now_us: i64, promote: bool, deadline: i64) -> bool {
    concurrency_retry_releases(ms);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
        let kh_i = kh as! i64;
        var cur: i64 = 0;
        var last_us: i64 = 0;
        let qrc = conc_db_query(db, kh_i, cur, last_us);
        if qrc < 0 {
            let _ = db_exec(db, "ROLLBACK;");
            return false;
        }
        if cur >= limit {
            let _ = db_exec(db, "ROLLBACK;");
            return false;
        }
        if promote {
            let waiting = service_wait_hash(kh) as! i64;
            var count: i64 = 0;
            if conc_db_query(db, waiting, count, last_us) <= 0 || count <= 0 ||
                !conc_db_upsert(db, waiting, count - 1, now_us) {
                let _ = db_exec(db, "ROLLBACK;");
                return false;
            }
        }
        if !conc_db_upsert(db, kh_i, cur + 1, now_us) || (deadline > 0 && clock_ns() >= deadline) || !db_exec(db, "COMMIT;") {
            let _ = db_exec(db, "ROLLBACK;");
            return false;
        }
        return true;
    }
    if deadline > 0 && clock_ns() >= deadline { return false; }
    if promote {
        let waiting = service_wait_hash(kh);
        for i in ms.concurrencies.len {
            if ms.concurrencies[i].key_hash != waiting || ms.concurrencies[i].in_flight <= 0 { continue; }
            if !concurrency_take_memory(ms, kh, limit, now_us) { return false; }
            ms.concurrencies[i].in_flight--;
            return true;
        }
        return false;
    }
    return concurrency_take_memory(ms, kh, limit, now_us);
}

fn concurrency_take_memory(ms: MiddlewareState&, kh: u64, limit: i64, now_us: i64) -> bool {
    for i in ms.concurrencies.len {
        if ms.concurrencies[i].key_hash == kh {
            if ms.concurrencies[i].in_flight >= limit { return false; }
            ms.concurrencies[i].in_flight += 1;
            ms.concurrencies[i].last_active_us = now_us;
            return true;
        }
    }
    if ms.concurrencies.len >= 1024 {
        for i in ms.concurrencies.len {
            if ms.concurrencies[i].in_flight != 0 { continue; }
            ms.concurrencies[i] = ConcurrencyEntry { key_hash: kh, in_flight: 1, last_active_us: now_us };
            return true;
        }
        return false;
    }
    ms.concurrencies.push(ConcurrencyEntry { key_hash: kh, in_flight: 1, last_active_us: now_us });
    return true;
}

fn concurrency_acquire_wait(
    ms: MiddlewareState&,
    svc_name: const u8[:],
    limit: i64,
    cfg: GatewayConfig&,
    svc: ServiceCfg,
    now_us: i64,
) -> bool {
    if limit <= 0 { return true; }
    if concurrency_try_acquire(ms, svc_name, limit, now_us) { return true; }
    let wait_budget = clamp(svc.max_queue_ms, 0, 10000);
    let deadline = timeout_deadline_ns(clock_ns(), wait_budget);
    if wait_budget <= 0 || !service_wait_enter(ms, svc_name) { return false; }
    loop {
        let remaining = deadline - clock_ns();
        if remaining <= 0 { break; }
        sleep_ms(min(10, (remaining + 999999) / 1000000));
        if clock_ns() >= deadline { break; }
        let capacity = service_concurrency_capacity(ms, cfg, svc);
        if concurrency_try_acquire(ms, svc_name, capacity, now_unix_us(), true, deadline) { return true; }
    }
    service_wait_leave(ms, svc_name);
    return false;
}

fn concurrency_release(ms: MiddlewareState&, svc_name: const u8[:], now_us: i64) {
    concurrency_release_hash(ms, fnv1a_64(svc_name), now_us);
}

fn concurrency_release_hash(ms: MiddlewareState&, kh: u64, now_us: i64) {
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        if !concurrency_release_once(db, kh as! i64, now_us) {
            ms.pending_releases.push(ConcurrencyEntry { key_hash: kh, in_flight: 1, last_active_us: now_us });
            write_stderr("kgateway: deferring concurrency release until database recovery\n");
        }
        return;
    }
    for i in ms.concurrencies.len {
        if ms.concurrencies[i].key_hash == kh {
            ms.concurrencies[i].in_flight = max(0, ms.concurrencies[i].in_flight - 1);
            ms.concurrencies[i].last_active_us = now_us;
            return;
        }
    }
}

fn concurrency_snapshot(
    ms: MiddlewareState&,
    svc_name: const u8[:],
    out_in_flight: i64&,
    out_last_active_us: i64&,
) {
    concurrency_retry_releases(ms);
    out_in_flight = 0;
    out_last_active_us = 0;
    let kh = fnv1a_64(svc_name);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    if db != 0 {
        let _ = conc_db_query(db, kh as! i64, out_in_flight, out_last_active_us);
        return;
    }
    for i in ms.concurrencies.len {
        if ms.concurrencies[i].key_hash == kh {
            out_in_flight = ms.concurrencies[i].in_flight;
            out_last_active_us = ms.concurrencies[i].last_active_us;
            return;
        }
    }
}

// Read both counters from one snapshot while workers may be promoting waiters.
fn service_load_snapshot(ms: MiddlewareState&, name: const u8[:], active: i64&, queued: i64&, last: i64&) -> bool {
    concurrency_retry_releases(ms);
    let db = middleware_lock_policy_db(ms);
    defer middleware_unlock_policy_db(ms);
    let active_hash = fnv1a_64(name);
    let waiting_hash = service_wait_hash(active_hash);
    active = 0;
    queued = 0;
    last = 0;
    if db == 0 {
        for entry in ms.concurrencies {
            if entry.key_hash == active_hash {
                active = entry.in_flight;
                last = entry.last_active_us;
            } else if entry.key_hash == waiting_hash { queued = entry.in_flight; }
        }
        return true;
    }
    let stmt = stmt_prepare(db, "SELECT svc_hash, in_flight, last_active_us FROM service_concurrency WHERE svc_hash IN (?1, ?2);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    let kh = active_hash as! i64;
    if !stmt_bind_i64(stmt, 1, kh) || !stmt_bind_i64(stmt, 2, waiting_hash as! i64) { return false; }
    loop {
        let rc = stmt_step(stmt);
        if rc != 1 { return rc == 0; }
        if stmt_col_i64(stmt, 0) == kh {
            active = stmt_col_i64(stmt, 1);
            last = stmt_col_i64(stmt, 2);
        } else { queued = stmt_col_i64(stmt, 1); }
    }
}

fn service_scaling_policy(svc: ServiceCfg) -> ScalingPolicy {
    return ScalingPolicy {
        min_replicas: svc.min_replicas,
        max_replicas: if svc.max_replicas > 0 { svc.max_replicas } else { max(1, svc.server_count) },
        container_concurrency: if svc.container_concurrency > 0 { svc.container_concurrency } else { 10 },
        target_utilization_pct: if svc.target_utilization_pct > 0 { svc.target_utilization_pct } else { 70 },
        scale_to_zero_grace_sec: svc.scale_to_zero_grace_sec,
        scale_down_delay_sec: svc.scale_down_delay_sec,
    };
}

fn scale_obs_upsert(
    ms: MiddlewareState&,
    svc_name: const u8[:],
    replicas: i64,
    ready_replicas: i64,
    revision: const u8[:],
    operation_id: const u8[:],
    updated_us: i64,
) -> bool {
    let kh_u = fnv1a_64(svc_name);
    if ms.rl_db != 0 {
        let stmt = stmt_prepare(ms.rl_db, "INSERT INTO scale_observations (svc_hash, replicas, ready_replicas, revision, last_operation_id, updated_us) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(svc_hash) DO UPDATE SET replicas=excluded.replicas, ready_replicas=excluded.ready_replicas, revision=excluded.revision, last_operation_id=COALESCE(NULLIF(excluded.last_operation_id,''),scale_observations.last_operation_id), updated_us=excluded.updated_us;");
        if stmt == 0 { return false; }
        defer stmt_finalize(stmt);
        let kh = kh_u as! i64;
        if !stmt_bind_i64(stmt, 1, kh)
            || !stmt_bind_i64(stmt, 2, replicas)
            || !stmt_bind_i64(stmt, 3, ready_replicas)
            || !stmt_bind_text(stmt, 4, revision)
            || !stmt_bind_text(stmt, 5, operation_id)
            || !stmt_bind_i64(stmt, 6, updated_us)
        {
            return false;
        }
        return stmt_step(stmt) == 0;
    }
    for i in ms.scale_obs.len {
        if ms.scale_obs[i].key_hash == kh_u {
            ms.scale_obs[i].replicas = replicas;
            ms.scale_obs[i].ready_replicas = ready_replicas;
            // Refreshes without a scaling action must retain the previous ID.
            // Repack live values only, including observations for other services.
            var packed: u8[>..] = [];
            for j in ms.scale_obs.len {
                let rev = if j == i { revision } else { span_slice(ms.scale_obs_buf, ms.scale_obs[j].revision) };
                let op = if j == i && operation_id.len > 0 { operation_id } else { span_slice(ms.scale_obs_buf, ms.scale_obs[j].operation_id) };
                ms.scale_obs[j].revision = arena_push(packed, rev);
                ms.scale_obs[j].operation_id = arena_push(packed, op);
            }
            ms.scale_obs_buf.clear();
            ms.scale_obs_buf.append(packed);
            ms.scale_obs[i].updated_us = updated_us;
            return true;
        }
    }
    ms.scale_obs.push(ScaleObsEntry {
        key_hash: kh_u,
        replicas: replicas,
        ready_replicas: ready_replicas,
        revision: if revision.len > 0 { arena_push(ms.scale_obs_buf, revision) } else { Span { .. } },
        operation_id: if operation_id.len > 0 { arena_push(ms.scale_obs_buf, operation_id) } else { Span { .. } },
        updated_us: updated_us,
    });
    return true;
}

fn scale_obs_query(
    ms: MiddlewareState&,
    svc_name: const u8[:],
    out_replicas: i64&,
    out_ready: i64&,
    out_rev: u8[>..]&,
    out_op_id: u8[>..]&,
    out_updated_us: i64&,
) -> bool {
    out_replicas = 0;
    out_ready = 0;
    out_rev.clear();
    out_op_id.clear();
    out_updated_us = 0;
    let kh_u = fnv1a_64(svc_name);
    if ms.rl_db != 0 {
        let stmt = stmt_prepare(ms.rl_db, "SELECT replicas, ready_replicas, revision, last_operation_id, updated_us FROM scale_observations WHERE svc_hash = ?1;");
        if stmt == 0 { return false; }
        defer stmt_finalize(stmt);
        let kh = kh_u as! i64;
        if !stmt_bind_i64(stmt, 1, kh) { return false; }
        let rc = stmt_step(stmt);
        if rc <= 0 { return false; }
        out_replicas = stmt_col_i64(stmt, 0);
        out_ready = stmt_col_i64(stmt, 1);
        let _ = stmt_col_text(stmt, 2, out_rev);
        let _ = stmt_col_text(stmt, 3, out_op_id);
        out_updated_us = stmt_col_i64(stmt, 4);
        return true;
    }
    for i in ms.scale_obs.len {
        if ms.scale_obs[i].key_hash == kh_u {
            out_replicas = ms.scale_obs[i].replicas;
            out_ready = ms.scale_obs[i].ready_replicas;
            out_rev.append(span_slice(ms.scale_obs_buf, ms.scale_obs[i].revision));
            out_op_id.append(span_slice(ms.scale_obs_buf, ms.scale_obs[i].operation_id));
            out_updated_us = ms.scale_obs[i].updated_us;
            return true;
        }
    }
    return false;
}

fn format_scaling_status_json(cfg: GatewayConfig&, ms: MiddlewareState&, now_us: i64, out: u8[>..]&) {
    out.append("{\"services\":[");
    for i in cfg.services.len {
        if i != 0 { out.push(','); }
        let svc = cfg.services[i];
        let sname = cfg_str(cfg, svc.name);
        var inflight: i64 = 0;
        var last_us: i64 = 0;
        var queued: i64 = 0;
        let _ = service_load_snapshot(ms, sname, inflight, queued, last_us);
        var obs_rep: i64 = 0;
        var obs_ready: i64 = 0;
        var obs_rev: u8[>..] = [];
        var obs_op: u8[>..] = [];
        var obs_upd: i64 = 0;
        let has_obs = scale_obs_query(ms, sname, obs_rep, obs_ready, obs_rev, obs_op, obs_upd);
        let pol = service_scaling_policy(svc);
        let cur_rep = if has_obs && svc.scale_executor.len > 0 { obs_rep } else { max(svc.min_replicas, min(1, svc.server_count)) };
        let dec = autoscaler_compute_desired(pol, inflight, queued, cur_rep, last_us, 0, now_us);

        out.append("{\"name\":");
        write_json_string(out, sname);
        out.append(",\"in_flight\":");
        format(out, inflight);
        out.append(",\"queue_depth\":");
        format(out, queued);
        out.append(",\"container_concurrency\":");
        format(out, svc.container_concurrency);
        out.append(",\"min_replicas\":");
        format(out, svc.min_replicas);
        out.append(",\"max_replicas\":");
        format(out, pol.max_replicas);
        out.append(",\"target_utilization_pct\":");
        format(out, pol.target_utilization_pct);
        out.append(",\"scale_to_zero_grace_sec\":");
        format(out, svc.scale_to_zero_grace_sec);
        out.append(",\"desired_replicas\":");
        format(out, dec.desired_replicas);
        out.append(",\"scale_to_zero_blocked\":");
        out.append(if dec.scale_to_zero_blocked { "true" } else { "false" });
        if svc.scale_executor.len > 0 {
            out.append(",\"executor\":");
            write_json_string(out, cfg_str(cfg, svc.scale_executor));
        }
        if has_obs {
            out.append(",\"observed_replicas\":");
            format(out, obs_rep);
            out.append(",\"ready_replicas\":");
            if obs_ready < 0 { out.append("null"); } else { format(out, obs_ready); }
            out.append(",\"observed_updated_us\":");
            format(out, obs_upd);
            if obs_rev.len > 0 {
                out.append(",\"observed_revision\":");
                write_json_string(out, obs_rev);
            }
            if obs_op.len > 0 {
                out.append(",\"last_operation_id\":");
                write_json_string(out, obs_op);
            }
        }
        if svc.buffer_enabled {
            var buf_key: u8[>..] = [];
            buf_key.append("buffer:");
            buf_key.append(sname);
            var bq_depth: i64 = 0;
            var bq_last: i64 = 0;
            concurrency_snapshot(ms, buf_key, bq_depth, bq_last);
            out.append(",\"buffer_enabled\":true,\"buffer_size\":");
            format(out, svc.buffer_size);
            out.append(",\"buffer_queue_depth\":");
            format(out, bq_depth);
        }
        revision_append_scaling_json(cfg, i, out);
        out.push('}');
    }
    out.append("]}");
}

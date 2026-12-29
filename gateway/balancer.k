namespace kgateway;

import std;

struct BackendRuntime {
    healthy: bool = true,
    probe_failed: bool = false,
    active_conns: i64 = 0,
    total_requests: i64 = 0,
    consecutive_failures: i64 = 0,
    ejected_until_us: i64 = 0,
    generation: i64 = 0,
}

struct ServiceBalancerState {
    rr_cursor: i64 = 0,
    weighted_cursor: i64 = 0,
    backends: BackendRuntime[16] = [BackendRuntime { .. }; 16],
}

root struct BalancerPool {
    services: ServiceBalancerState[>..] = [],
    all_single_backend: bool = false,
    worker_dirty: bool = true,
}

fn balancer_sync_with_config(pool: BalancerPool&, cfg: GatewayConfig&) {
    pool.services.clear();
    var all_single = cfg.services.len > 0 && cfg.services.len <= 64;
    for si in cfg.services.len {
        if cfg.services[si].server_count != 1 { all_single = false; }
        pool.services.push(ServiceBalancerState { .. });
    }
    pool.all_single_backend = all_single;
    pool.worker_dirty = false;
}

fn balancer_apply_probe(b: BackendRuntime&, failed: bool) {
    b.probe_failed = failed;
    b.healthy = !failed && b.ejected_until_us <= 0;
}

fn balancer_maybe_recover(b: BackendRuntime&, now_us: i64) -> bool {
    if b.probe_failed { return false; }
    if b.healthy { return true; }
    if balancer_can_recover(false, b.ejected_until_us, now_us) {
        b.healthy = true;
        b.ejected_until_us = 0;
        b.consecutive_failures = 0;
        return true;
    }
    return false;
}

fn balancer_maybe_recover_lazy(b: BackendRuntime&, cached_now_us: i64&) -> bool {
    if b.probe_failed { return false; }
    if b.healthy { return true; }
    if b.ejected_until_us <= 0 { return false; }
    if cached_now_us == 0 { cached_now_us = now_unix_us(); }
    if balancer_can_recover(false, b.ejected_until_us, cached_now_us) {
        b.healthy = true;
        b.ejected_until_us = 0;
        b.consecutive_failures = 0;
        return true;
    }
    return false;
}

fn balancer_pick(pool: BalancerPool&, cfg: GatewayConfig&, svc_idx: i64, reserve: bool = true) -> i64 {
    if svc_idx < 0 || svc_idx >= cfg.services.len || svc_idx >= pool.services.len { return -1; }
    let svc .= cfg.services[svc_idx]; // bce:elide
    let n = min(svc.server_count, 16);
    if n <= 0 { return -1; }
    let st .= pool.services[svc_idx]; // bce:elide
    // Fast path for single-backend healthy services: zero clock syscall, zero division.
    if n == 1 && st.backends[0].healthy { // bce:elide
        if reserve {
            st.backends[0].active_conns++;
            st.backends[0].total_requests++;
        }
        return 0;
    }
    var sk = svc.strategy_kind;
    if sk == 0 && svc.strategy.len > 0 {
        let strat = cfg_str(cfg, svc.strategy);
        if bytes_eq(strat, "weighted") { sk = 1; }
        else if bytes_eq(strat, "least_conn") || bytes_eq(strat, "least_connections") { sk = 2; }
        else if bytes_eq(strat, "random") { sk = 3; }
    }
    var lazy_now_us: i64 = 0;

    if sk == 3 {
        var candidates: i64[..16] = [];
        for i in n {
            if balancer_maybe_recover_lazy(st.backends[i], lazy_now_us) { candidates.push(i); }
        }
        if candidates.len == 0 { return -1; }
        var entropy: u8[>..] = [];
        if !random_bytes(2, entropy) || entropy.len != 2 { return -1; }
        let sample = (entropy[0] as i64) * 256 + entropy[1];
        let picked = candidates[sample % candidates.len];
        if reserve {
            st.backends[picked].active_conns++;
            st.backends[picked].total_requests++;
        }
        return picked;
    }
    if sk == 2 {
        var best: i64 = -1;
        for i in n {
            if !balancer_maybe_recover_lazy(st.backends[i], lazy_now_us) { continue; }
            if best < 0 || st.backends[i].active_conns < st.backends[best].active_conns {
                best = i;
            }
        }
        if best >= 0 {
            if reserve {
                st.backends[best].active_conns++;
                st.backends[best].total_requests++;
            }
            return best;
        }
        return -1;
    }

    if sk == 1 {
        var total_weight: i64 = 0;
        for i in n {
            if balancer_maybe_recover_lazy(st.backends[i], lazy_now_us) {
                total_weight += balancer_weight_effective(svc.servers[i].weight);
            }
        }
        if total_weight <= 0 { return -1; }
        let slot = st.weighted_cursor % total_weight;
        st.weighted_cursor++;
        var acc: i64 = 0;
        for i in n {
            if !st.backends[i].healthy { continue; }
            acc += balancer_weight_effective(svc.servers[i].weight);
            if slot < acc {
                if reserve {
                    st.backends[i].active_conns++;
                    st.backends[i].total_requests++;
                }
                return i;
            }
        }
        return -1;
    }

    // Default: round_robin over healthy backends (modulo-free next cursor via verified helper)
    var cur = if st.rr_cursor >= 0 && st.rr_cursor < n { st.rr_cursor } else { st.rr_cursor % n };
    if cur < 0 { cur = 0; }
    var idx = cur;
    for _ in n {
        if balancer_maybe_recover_lazy(st.backends[idx], lazy_now_us) {
            st.rr_cursor = balancer_next_rr_cursor(idx, n);
            if reserve {
                st.backends[idx].active_conns++;
                st.backends[idx].total_requests++;
            }
            return idx;
        }
        idx = balancer_next_rr_cursor(idx, n);
    }
    return -1;
}

fn balancer_release_ex(
    pool: BalancerPool&,
    svc_idx: i64,
    backend_idx: i64,
    success: bool,
    eject_ms: i64,
    now_us: i64,
) {
    if svc_idx < 0 || svc_idx >= pool.services.len { return; }
    if backend_idx < 0 || backend_idx >= 16 { return; }
    let b .= pool.services[svc_idx].backends[backend_idx];
    if b.active_conns > 0 { b.active_conns--; }
    if success {
        b.consecutive_failures = 0;
        b.healthy = !b.probe_failed;
        b.ejected_until_us = 0;
    } else {
        b.consecutive_failures++;
        if balancer_should_eject(b.consecutive_failures, 3) {
            let ts = if now_us > 0 { now_us } else { now_unix_us() };
            b.healthy = false;
            b.ejected_until_us = ts + max(100, eject_ms) * 1000;
        }
    }
}

fn balancer_release(pool: BalancerPool&, svc_idx: i64, backend_idx: i64, success: bool) {
    balancer_release_ex(pool, svc_idx, backend_idx, success, 10000, 0);
}

namespace kgateway;

import std;

struct BackendRuntime {
    healthy: bool = true,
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
}

fn balancer_sync_with_config(pool: BalancerPool&, cfg: GatewayConfig&) {
    pool.services.clear();
    for _ in cfg.services.len {
        pool.services.push(ServiceBalancerState { .. });
    }
}

fn balancer_maybe_recover(b: BackendRuntime&, now_us: i64) -> bool {
    if b.healthy { return true; }
    if b.ejected_until_us > 0 && now_us >= b.ejected_until_us {
        b.healthy = true;
        b.ejected_until_us = 0;
        b.consecutive_failures = 0;
        return true;
    }
    return false;
}

fn balancer_pick(pool: BalancerPool&, cfg: GatewayConfig&, svc_idx: i64, reserve: bool = true) -> i64 {
    if svc_idx < 0 || svc_idx >= cfg.services.len || svc_idx >= pool.services.len { return -1; }
    let svc .= cfg.services[svc_idx];
    let n = svc.server_count;
    if n <= 0 { return -1; }
    let st .= pool.services[svc_idx];
    let strat = cfg_str(cfg, svc.strategy);
    let now_us = now_unix_us();

    if bytes_eq(strat, "least_conn") {
        var best: i64 = -1;
        for i in n {
            if !balancer_maybe_recover(st.backends[i], now_us) { continue; }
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

    if bytes_eq(strat, "weighted") {
        var total_weight: i64 = 0;
        for i in n {
            if balancer_maybe_recover(st.backends[i], now_us) { total_weight += max(1, svc.servers[i].weight); }
        }
        if total_weight <= 0 { return -1; }
        let slot = st.weighted_cursor % total_weight;
        st.weighted_cursor++;
        var acc: i64 = 0;
        for i in n {
            if !st.backends[i].healthy { continue; }
            acc += max(1, svc.servers[i].weight);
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

    // Default: round_robin over healthy backends
    for offset in n {
        let idx = (st.rr_cursor + offset) % n;
        if balancer_maybe_recover(st.backends[idx], now_us) {
            st.rr_cursor = (idx + 1) % n;
            if reserve {
                st.backends[idx].active_conns++;
                st.backends[idx].total_requests++;
            }
            return idx;
        }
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
        b.healthy = true;
        b.ejected_until_us = 0;
    } else {
        b.consecutive_failures++;
        if b.consecutive_failures >= 3 {
            b.healthy = false;
            b.ejected_until_us = now_us + max(100, eject_ms) * 1000;
        }
    }
}

fn balancer_release(pool: BalancerPool&, svc_idx: i64, backend_idx: i64, success: bool) {
    balancer_release_ex(pool, svc_idx, backend_idx, success, 10000, now_unix_us());
}

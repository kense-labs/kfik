namespace kgateway;

import std;
import net;

fn edge_conn_admit(active: i64, max_conn: i64) -> bool {
    return max_conn <= 0 || active < max_conn;
}

fn service_healthy_backend_count(balancer: BalancerPool&, cfg: GatewayConfig&, svc_idx: i64) -> i64 {
    if svc_idx < 0 || svc_idx >= cfg.services.len || svc_idx >= balancer.services.len {
        return 0;
    }
    let n = min(cfg.services[svc_idx].server_count, 16);
    let now_us = now_unix_us();
    var cnt: i64 = 0;
    for bi in n {
        if balancer_maybe_recover(balancer.services[svc_idx].backends[bi], now_us) {
            cnt++;
        }
    }
    return cnt;
}

fn scale_buffer_timeout_ms(svc: ServiceCfg) -> i64 {
    return scale_buffer_timeout_ms_checked(clamp(svc.buffer_timeout_secs, -1000000, 10000000));
}

fn scale_buffer_key(cfg: GatewayConfig&, svc_idx: i64, key: u8[>..]&) {
    key.append("buffer:");
    key.append(cfg_str(cfg, cfg.services[svc_idx].name));
}

// Holds request during scale-from-zero until a backend accepts TCP or timeout/overflow/shutdown.
// Returns:
//   200  -> backend ready (healthy updated in worker balancer)
//   503  -> buffer full (Overflow)
//   504  -> scale-up timed out (Timeout)
//  -503  -> gateway shutting down (Shutdown)
fn scale_buffer_wait(
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    ms: MiddlewareState&,
    svc_idx: i64,
) -> i32 {
    if svc_idx < 0 || svc_idx >= cfg.services.len { return 504; }
    let svc .= cfg.services[svc_idx];
    var buf_key: u8[>..] = [];
    scale_buffer_key(cfg, svc_idx, buf_key);

    let cap = if svc.buffer_size > 0 { svc.buffer_size } else { 100 };
    if !concurrency_try_acquire(ms, buf_key, cap, now_unix_us()) {
        return 503;
    }

    let start_ms = now_unix_us() / 1000;
    let timeout_ms = scale_buffer_timeout_ms(svc);
    let box = box_scale_active(cfg, svc_idx);

    loop {
        if stop_requested() {
            concurrency_release(ms, buf_key, now_unix_us());
            return -503;
        }
        if box { let _ = box_refresh_backends(cfg, balancer, ms.rl_db, svc_idx); }
        for bi in min(cfg.services[svc_idx].server_count, 16) {
            let url = cfg_str(cfg, cfg.services[svc_idx].servers[bi].url);
            let _, host, port, _ = parse_url_parts(url);
            if port > 0 && host.len > 0 {
                let fd = net::connect_tcp(host, port, 200);
                if fd > 0 {
                    net::close(fd);
                    if svc_idx < balancer.services.len {
                        balancer.services[svc_idx].backends[bi].healthy = true;
                        balancer.services[svc_idx].backends[bi].ejected_until_us = 0;
                        balancer.services[svc_idx].backends[bi].consecutive_failures = 0;
                    }
                    concurrency_release(ms, buf_key, now_unix_us());
                    return 200;
                }
            }
        }
        let now_ms = now_unix_us() / 1000;
        if now_ms - start_ms >= timeout_ms {
            break;
        }
        sleep_ms(50);
    }

    concurrency_release(ms, buf_key, now_unix_us());
    return 504;
}

fn res_is_hex_char(c: u8) -> bool {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

fn res_to_lower_hex(c: u8) -> u8 {
    if c >= 'A' && c <= 'F' { return c + 32; }
    return c;
}

fn res_is_hex_nonempty(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for i in s.len {
        if !res_is_hex_char(s[i]) { return false; }
    }
    return true;
}

fn res_normalize_trace_id(raw: const u8[:], out_trace32: u8[>..]&) -> bool {
    let s = trim_ascii(raw);
    if s.len != 16 && s.len != 32 { return false; }
    var nonzero = false;
    for i in s.len {
        if !res_is_hex_char(s[i]) { return false; }
        if s[i] != '0' { nonzero = true; }
    }
    if !nonzero { return false; }
    out_trace32.clear();
    if s.len == 16 {
        for _ in 16 { out_trace32.push('0'); }
    }
    for i in s.len {
        out_trace32.push(res_to_lower_hex(s[i]));
    }
    return true;
}

// Extracts Zipkin B3 trace context (`b3` single header first, then `x-b3-*` multi-headers).
fn trace_extract_b3(req: HttpMessage&, out_trace32: u8[>..]&, out_sampled: bool&) -> bool {
    out_trace32.clear();
    out_sampled = true;

    let b3_h, has_b3 = msg_header(req, "b3");
    if has_b3 {
        let b3 = trim_ascii(b3_h);
        let d1 = find_byte(b3, '-');
        if d1 > 0 {
            let d2 = find_byte(b3, '-', d1 + 1);
            if d2 > d1 + 1 {
                let tid = b3[..d1];
                let sid = b3[d1 + 1..d2];
                let rest = b3[d2 + 1..];
                let d3 = find_byte(rest, '-');
                let sampled_part = if d3 >= 0 { rest[..d3] } else { rest };
                if res_normalize_trace_id(tid, out_trace32) && res_is_hex_nonempty(sid) {
                    out_sampled = bytes_eq(sampled_part, "1")
                        || ascii_eq_ignore_case(sampled_part, "true")
                        || bytes_eq(sampled_part, "d");
                    return true;
                }
            }
        }
    }

    let mtid, has_mtid = msg_header(req, "x-b3-traceid");
    let msid, has_msid = msg_header(req, "x-b3-spanid");
    if has_mtid && has_msid {
        let sid_clean = trim_ascii(msid);
        if res_normalize_trace_id(mtid, out_trace32) && res_is_hex_nonempty(sid_clean) {
            let msamp, has_msamp = msg_header(req, "x-b3-sampled");
            if has_msamp {
                let sc = trim_ascii(msamp);
                out_sampled = bytes_eq(sc, "1") || ascii_eq_ignore_case(sc, "true");
            } else {
                out_sampled = true;
            }
            return true;
        }
    }

    out_trace32.clear();
    return false;
}

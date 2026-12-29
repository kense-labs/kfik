namespace kgateway;

import std;
import ffi;
import channel;
import os;
import net;
import json;

fn set_json_msg(out_resp: HttpMessage&, status: i32, json_body: const u8[:]) {
    msg_reset(out_resp);
    out_resp.status_code = status;
    out_resp.h_names.push(arena_push(out_resp.buf, "content-type"));
    out_resp.h_vals.push(arena_push(out_resp.buf, "application/json"));
    out_resp.body = arena_push(out_resp.buf, json_body);
}

fn respond_edge_json(
    client: Transport,
    capture_only: bool,
    keep_alive: bool,
    status: i32,
    json_body: const u8[:],
    out_resp: HttpMessage&,
    out_status: i32&,
) -> bool {
    out_status = status;
    if capture_only {
        set_json_msg(out_resp, status, json_body);
        return true;
    }
    return http_send_json(client, status, json_body, keep_alive);
}

fn respond_edge_json_metric(
    client: Transport,
    capture_only: bool,
    keep_alive: bool,
    status: i32,
    json_body: const u8[:],
    out_resp: HttpMessage&,
    out_status: i32&,
    stats: GatewayRuntimeStats&,
    start_us: i64,
) -> bool {
    stats_record_response(stats, status, now_unix_us() - start_us);
    return respond_edge_json(client, capture_only, keep_alive, status, json_body, out_resp, out_status);
}

fn service_has_model_revisions(cfg: GatewayConfig&, svc_idx: i64) -> bool {
    if svc_idx < 0 || svc_idx >= cfg.services.len { return false; }
    let svc .= cfg.services[svc_idx];
    if svc.revision_count <= 0 { return false; }
    for ri in svc.revision_count {
        let child = find_service_index(cfg, cfg_str(cfg, svc.revisions[ri].service));
        if child >= 0 && cfg.services[child].allowed_model_count > 0 { return true; }
    }
    return false;
}

fn select_model_revision_service(cfg: GatewayConfig&, svc_idx: i64, model: const u8[:]) -> i64 {
    if svc_idx < 0 || svc_idx >= cfg.services.len || model.len == 0 { return -1; }
    let svc .= cfg.services[svc_idx];
    for ri in svc.revision_count {
        let child = find_service_index(cfg, cfg_str(cfg, svc.revisions[ri].service));
        if child >= 0 && cfg.services[child].allowed_model_count > 0 {
            if model_is_allowed(model, cfg.services[child].allowed_models, cfg.services[child].allowed_model_count, cfg.buf) {
                return child;
            }
        }
    }
    return -1;
}

fn body_has_multimodal_media(body: const u8[:]) -> bool {
    return ascii_contains_ignore_case(body, "\"image_url\"")
        || ascii_contains_ignore_case(body, "\"input_image\"")
        || ascii_contains_ignore_case(body, "\"type\":\"file\"")
        || ascii_contains_ignore_case(body, "\"type\": \"file\"");
}

fn append_openai_model_obj(out: u8[>..]&, id: const u8[:]) {
    out.append("{\"id\":");
    write_json_string(out, id);
    out.append(",\"object\":\"model\",\"created\":1735000000,\"owned_by\":\"kpower\"}");
}

fn respond_edge_json_hdrs(
    client: Transport,
    capture_only: bool,
    keep_alive: bool,
    status: i32,
    json_body: const u8[:],
    extra_hdrs: const u8[:],
    out_resp: HttpMessage&,
    out_status: i32&,
    stats: GatewayRuntimeStats&,
    start_us: i64,
) -> bool {
    out_status = status;
    set_json_msg(out_resp, status, json_body);
    stats_record_response(stats, status, now_unix_us() - start_us);
    if capture_only { return true; }
    return http_write_raw_response(client, out_resp, extra_hdrs, keep_alive);
}

struct UpstreamConnEntry {
    url_hash: u64 = 0,
    service: i64 = -1,
    fd: i64 = -1,
    ssl: u64 = 0,
    tls_ctx: u64 = 0,
    last_used_us: i64 = 0,
    ep_registered: bool = false,
}

const UPSTREAM_LOCAL_CAP: i64 = 128;
const ACCEPT_BATCH_MAX: i64 = 64;

root struct UpstreamPool {
    entries: UpstreamConnEntry[128] = [UpstreamConnEntry { .. }; 128],
    count: i64 = 0,
    shared: u64 = 0,
    http_workers: channel::Channel<H2HttpWorkerSlot> = channel::Channel<H2HttpWorkerSlot> { id: 0 },
    revision: i64 = -1,
    ep_fd: i64 = 0,
}

fn upstream_close_raw(t: Transport, tls_ctx: u64) {
    transport_close(t);
    if tls_ctx != 0 { tls_ctx_free(tls_ctx); }
}

fn upstream_pool_remove_at(pool: UpstreamPool&, idx: i64) {
    if idx < 0 || idx >= pool.count { return; }
    let last = pool.count - 1;
    if idx != last {
        pool.entries[idx] = pool.entries[last];
    }
    pool.entries[last] = UpstreamConnEntry { .. };
    pool.count--;
}

fn upstream_pool_evict_fd(pool: UpstreamPool&, fd: i64) {
    if fd <= 0 { return; }
    var i: i64 = pool.count - 1;
    while i >= 0 {
        let e = pool.entries[i];
        if e.fd == fd {
            upstream_close_raw(Transport { net_fd: e.fd, tls_ssl: e.ssl }, e.tls_ctx);
            upstream_pool_remove_at(pool, i);
            return;
        }
        i--;
    }
}

const UPSTREAM_IDLE_US: i64 = 30000000;

fn upstream_pool_expire_local(pool: UpstreamPool&, now_us: i64) {
    var i: i64 = pool.count - 1;
    while i >= 0 {
        let e = pool.entries[i];
        if now_us - e.last_used_us > UPSTREAM_IDLE_US || e.fd <= 0 {
            upstream_close_raw(Transport { net_fd: e.fd, tls_ssl: e.ssl }, e.tls_ctx);
            upstream_pool_remove_at(pool, i);
            i--;
            continue;
        }
        i--;
    }
}

fn upstream_pool_expire(pool: UpstreamPool&, now_us: i64, sweep_shared: bool = true) {
    upstream_pool_expire_local(pool, now_us);
    if sweep_shared && pool.shared != 0 {
        upstream_cache_remove_before(pool.shared, now_us - UPSTREAM_IDLE_US);
    }
}

fn upstream_pool_take(pool: UpstreamPool&, service: i64, url_hash: u64, now_us: i64, out_t: Transport&, out_ctx: u64&) -> bool {
    upstream_pool_expire_local(pool, now_us);
    var i: i64 = pool.count - 1;
    while i >= 0 {
        let e = pool.entries[i];
        if e.service == service && e.url_hash == url_hash && e.fd > 0 {
            upstream_pool_remove_at(pool, i);
            let cached = Transport { net_fd: e.fd, tls_ssl: e.ssl, ep_registered: e.ep_registered };
            if !(e.ep_registered && pool.ep_fd > 0) && socket_peer_closed(e.fd) {
                upstream_close_raw(cached, e.tls_ctx);
            } else {
                out_t = cached;
                out_ctx = e.tls_ctx;
                return true;
            }
        }
        i--;
    }
    if pool.shared != 0 {
        var fd: i64 = -1;
        var ssl: u64 = 0;
        var ctx: u64 = 0;
        while upstream_cache_take(pool.shared, pool.revision, service, url_hash, now_us, fd, ssl, ctx) {
            let cached = Transport { net_fd: fd, tls_ssl: ssl };
            if !socket_peer_closed(fd) {
                out_t = cached;
                out_ctx = ctx;
                return true;
            }
            upstream_close_raw(cached, ctx);
        }
    }
    return false;
}

// Timed HTTP exchanges leave reusable origin sockets nonblocking.
fn upstream_pool_put(pool: UpstreamPool&, service: i64, url_hash: u64, t: Transport, tls_ctx: u64, now_us: i64) {
    if t.net_fd <= 0 { return; }
    if pool.count < UPSTREAM_LOCAL_CAP {
        pool.entries[pool.count] = UpstreamConnEntry {
            url_hash: url_hash,
            service: service,
            fd: t.net_fd,
            ssl: t.tls_ssl,
            tls_ctx: tls_ctx,
            last_used_us: now_us,
            ep_registered: t.ep_registered,
        };
        pool.count++;
        return;
    }
    if pool.shared != 0 {
        if t.ep_registered && pool.ep_fd > 0 {
            let _ = epoll_ctl(pool.ep_fd, 3, t.net_fd, 0, 0);
        }
        upstream_cache_put(pool.shared, pool.revision, service, url_hash, t.net_fd, t.tls_ssl, tls_ctx, now_us);
        return;
    }
    let oldest = pool.entries[0];
    upstream_close_raw(Transport { net_fd: oldest.fd, tls_ssl: oldest.ssl }, oldest.tls_ctx);
    upstream_pool_remove_at(pool, 0);
    pool.entries[pool.count] = UpstreamConnEntry {
        url_hash: url_hash,
        service: service,
        fd: t.net_fd,
        ssl: t.tls_ssl,
        tls_ctx: tls_ctx,
        last_used_us: now_us,
        ep_registered: t.ep_registered,
    };
    pool.count++;
}

fn upstream_pool_close_local(pool: UpstreamPool&) {
    for i in pool.count {
        let e = pool.entries[i];
        if e.fd > 0 || e.tls_ctx != 0 {
            upstream_close_raw(Transport { net_fd: e.fd, tls_ssl: e.ssl }, e.tls_ctx);
        }
        pool.entries[i] = UpstreamConnEntry { .. };
    }
    pool.count = 0;
}

fn upstream_pool_close_all(pool: UpstreamPool&) {
    upstream_pool_close_local(pool);
    if pool.shared != 0 {
        upstream_cache_purge(pool.shared, pool.revision);
    }
}

fn sticky_backend_token(url: const u8[:], out: u8[>..]&) {
    out.clear();
    let h = fnv1a_64(url);
    var raw: u8[8] = [0; 8];
    for i in 8 {
        raw[i] = ((h >> ((7 - i) * 8)) & 0xFF) as! u8;
    }
    out.append("b_");
    hex_encode(raw, out);
}

fn extract_cookie_value(cookie_hdr: const u8[:], name: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if cookie_hdr.len == 0 || name.len == 0 { return false; }
    var pos: i64 = 0;
    while pos < cookie_hdr.len {
        var semi = find_byte(cookie_hdr, ';', pos);
        if semi < 0 { semi = cookie_hdr.len; }
        let part = trim_ascii(cookie_hdr[pos..semi]);
        let eq = find_byte(part, '=');
        if eq > 0 && bytes_eq(trim_ascii(part[..eq]), name) {
            out.append(trim_ascii(part[eq + 1..]));
            return true;
        }
        pos = semi + 1;
    }
    return false;
}

fn open_upstream_conn(
    cfg: GatewayConfig&, svc_idx: i64, use_tls: bool, u_host: const u8[:], u_port: i32,
    out_t: Transport&, out_ctx: u64&, first_deadline_ns: i64 = 0, h2: bool = false,
) -> bool, i32 {
    let service = cfg.services[svc_idx];
    return dial_upstream_conn(use_tls, u_host, u_port, service.connect_timeout_ms, service.request_timeout_ms,
        cfg_str(cfg, service.tls_ca_file), cfg_str(cfg, service.tls_client_cert_file),
        cfg_str(cfg, service.tls_client_key_file), out_t, out_ctx, first_deadline_ns, h2, 0);
}

fn dial_upstream_conn(use_tls: bool, u_host: const u8[:], u_port: i32, connect_ms: i64, request_ms: i64,
    ca: const u8[:], ccert: const u8[:], ckey: const u8[:], out_t: Transport&, out_ctx: u64&,
    first_deadline_ns: i64, h2: bool, cancel: u64,
) -> bool, i32 {
    let up_fd = if cancel == 0 { tcp_connect_until(u_host, u_port, connect_ms, first_deadline_ns) }
        else { tcp_connect_cancellable(u_host, u_port, connect_ms, first_deadline_ns, cancel) };
    if up_fd == -5 { return false, 504; }
    if up_fd == -4 || up_fd == -6 { return false, 503; }
    if up_fd <= 0 { return false, 502; }
    if cancel != 0 && !dial_cancel_attach(cancel, up_fd) {
        net_close(up_fd);
        return false, 502;
    }
    // Avoid Nagle + delayed-ACK stalls on upstream HTTP/1.1 and gRPC/H2 exchanges.
    let _ = net_raw_set_nodelay((up_fd - 1) as! u64, true);
    let timeout_ms = min(request_ms, 2147483647) as! i32;
    let _ = net_set_timeout(up_fd, timeout_ms, timeout_ms);
    var up_ssl: u64 = 0;
    var tls_ctx: u64 = 0;
    if use_tls {
        tls_ctx = tls_client_ctx_new(ca, ccert, ckey);
        if tls_ctx == 0 {
            if cancel != 0 { dial_cancel_detach(cancel); }
            net_close(up_fd);
            return false, 502;
        }
        up_ssl = tls_client_prepare(tls_ctx, up_fd, u_host, h2);
        let tls_deadline = if first_deadline_ns > 0 { first_deadline_ns }
            else { timeout_deadline_ns(clock_ns(), request_ms) };
        loop {
            let step = if clock_ns() >= tls_deadline { -4 } else { tls_client_handshake_step(up_ssl) };
            if step == 1 && clock_ns() < tls_deadline { break; }
            var result = step;
            if step == -2 || step == -3 {
                let events: i32 = if step == -3 { 2 } else { 1 };
                result = upstream_wait_ready(up_fd, events, tls_deadline);
                if result > 0 { continue; }
            }
            if cancel != 0 { dial_cancel_detach(cancel); }
            upstream_close_raw(Transport { net_fd: up_fd, tls_ssl: up_ssl }, tls_ctx);
            return false, if result == -4 || clock_ns() >= tls_deadline { 504 } else { 502 };
        }
        if h2 {
            var protocol: u8[>..] = [];
            if !tls_alpn_proto(up_ssl, protocol) || !bytes_eq(protocol, "h2") {
                if cancel != 0 { dial_cancel_detach(cancel); }
                upstream_close_raw(Transport { net_fd: up_fd, tls_ssl: up_ssl }, tls_ctx);
                return false, 502;
            }
        }
    }
    if first_deadline_ns <= 0 && !net_raw_set_nonblock((up_fd - 1) as! u64, false) {
        if cancel != 0 { dial_cancel_detach(cancel); }
        upstream_close_raw(Transport { net_fd: up_fd, tls_ssl: up_ssl }, tls_ctx);
        return false, 502;
    }
    out_t = Transport { net_fd: up_fd, tls_ssl: up_ssl };
    out_ctx = tls_ctx;
    return true, 0;
}

fn append_upstream_http1_target(req: HttpMessage&, rewritten_path: const u8[:], out: u8[>..]&) {
    out.append(rewritten_path);
    let query = msg_str(req, req.query);
    if query.len > 0 {
        out.push('?');
        out.append(query);
    }
}

// Parsed upstream hosts do not retain the IPv6 authority delimiters.
fn append_upstream_authority(host: const u8[:], port: i32, out: u8[>..]&) {
    if find_byte(host, ':') >= 0 { out.push('['); out.append(host); out.push(']'); }
    else { out.append(host); }
    out.push(':');
    format(out, port);
}

fn append_upstream_target(base: const u8[:], target: const u8[:], out: u8[>..]&) {
    if base.len > 1 {
        if ends_with(base, "/") && starts_with(target, "/") { out.append(base[..base.len - 1]); }
        else { out.append(base); }
    }
    out.append(target);
}

fn append_upstream_http1_head(method: const u8[:], target: const u8[:], host: const u8[:],
    port: i32, base_path: const u8[:], out: u8[>..]&,
) {
    out.append(method);
    out.push(' ');
    append_upstream_target(base_path, target, out);
    out.append(" HTTP/1.1\r\nHost: ");
    append_upstream_authority(host, port, out);
    out.append("\r\n");
}

fn append_upstream_http1_fields(req: HttpMessage&, extra_req_hdrs: const u8[:], out_req: u8[>..]&) {
    let body = msg_str(req, req.body);
    for i in req.h_names.len {
        let kn = msg_str(req, req.h_names[i]);
        if ascii_eq_ignore_case(kn, "Host") { continue; }
        if ascii_eq_ignore_case(kn, "Transfer-Encoding") { continue; }
        if ascii_eq_ignore_case(kn, "Content-Length") { continue; }
        if ascii_eq_ignore_case(kn, "Connection") && !req.is_websocket { continue; }
        if ascii_eq_ignore_case(kn, "traceparent") { continue; }
        if ascii_eq_ignore_case(kn, "tracestate") { continue; }
        if ascii_eq_ignore_case(kn, "X-Request-Id") { continue; }
        if req.managed_inference_request && (
            ascii_eq_ignore_case(kn, "Authorization") || ascii_eq_ignore_case(kn, "Proxy-Authorization") ||
            ascii_eq_ignore_case(kn, "X-A3s-Attempt-Id") || ascii_eq_ignore_case(kn, "X-Kense-Delegation-Ticket")
        ) { continue; }
        if req.managed_platform_request && (
            (kn.len >= 8 && ascii_eq_ignore_case(kn[..8], "x-kense-")) ||
            ascii_eq_ignore_case(kn, "Authorization") || ascii_eq_ignore_case(kn, "Proxy-Authorization") ||
            ascii_eq_ignore_case(kn, "X-Api-Key") || ascii_eq_ignore_case(kn, "Cookie") ||
            ascii_eq_ignore_case(kn, "X-Forwarded-User") || ascii_eq_ignore_case(kn, "X-Forwarded-Subject") ||
            ascii_eq_ignore_case(kn, "X-Forwarded-Org") || ascii_eq_ignore_case(kn, "X-Forwarded-Plane") ||
            (req.platform_mcp.enabled && ascii_eq_ignore_case(kn, "Mcp-Session-Id"))
        ) { continue; }
        out_req.append(kn);
        out_req.append(": ");
        out_req.append(msg_str(req, req.h_vals[i]));
        out_req.append("\r\n");
    }
    if !req.is_websocket {
        out_req.append("Connection: keep-alive\r\n");
    }
    if body.len > 0 {
        out_req.append("Content-Length: ");
        format(out_req, body.len);
        out_req.append("\r\n");
    }
    if extra_req_hdrs.len > 0 {
        out_req.append(extra_req_hdrs);
    }
    out_req.append("\r\n");
    out_req.append(body);
}

fn build_upstream_http1_req(
    req: HttpMessage&,
    u_host: const u8[:],
    u_port: i32,
    base_path: const u8[:],
    rewritten_path: const u8[:],
    extra_req_hdrs: const u8[:],
    out_req: u8[>..]&,
) {
    var target: u8[>..] = [];
    append_upstream_http1_target(req, rewritten_path, target);
    out_req.clear();
    append_upstream_http1_head(msg_str(req, req.method), target, u_host, u_port, base_path, out_req);
    append_upstream_http1_fields(req, extra_req_hdrs, out_req);
}

fn trace_id_valid(id: const u8[:]) -> bool {
    var nonzero = false;
    for i in id.len {
        if !is_lower_hex(id[i]) { return false; }
        if id[i] != '0' { nonzero = true; }
    }
    return nonzero;
}

fn is_valid_traceparent(tp: const u8[:]) -> bool {
    let t = trim_ascii(tp);
    if t.len != 55 { return false; }
    if t[0] != '0' || t[1] != '0' || t[2] != '-' || t[35] != '-' || t[52] != '-' { return false; }
    return trace_id_valid(t[3..35]) && trace_id_valid(t[36..52]) && is_lower_hex(t[53]) && is_lower_hex(t[54]);
}

fn is_valid_tracestate(value: const u8[:]) -> bool {
    let state = trim_ascii(value);
    if state.len == 0 || state.len > 512 || state[0] == ',' || state[state.len - 1] == ',' { return false; }
    var member = 0;
    var saw_value = false;
    for byte in state {
        if byte < 0x20 || byte > 0x7e { return false; }
        if byte == ',' {
            if !saw_value || member == 0 { return false; }
            member = 0;
            saw_value = false;
        } else if byte == '=' {
            if member == 0 { return false; }
            saw_value = true;
        } else if byte != ' ' {
            member++;
        }
    }
    return saw_value && member > 0;
}

fn trace_has_entropy(bytes: const u8[:]) -> bool {
    for i in bytes.len {
        if bytes[i] != 0 { return true; }
    }
    return false;
}

fn prepare_trace_and_req_id(
    req: HttpMessage&,
    extra_req_hdrs: u8[>..]&,
    out_extra_resp_hdrs: u8[>..]&,
) -> bool {
    let in_tp, has_tp = msg_header(req, "traceparent");
    let tp = trim_ascii(in_tp);
    let w3c = has_tp && is_valid_traceparent(tp);
    let in_ts, has_ts = msg_header(req, "tracestate");
    let ts = trim_ascii(in_ts);
    let tracestate = w3c && has_ts && is_valid_tracestate(ts);
    var b3_trace: u8[>..] = [];
    var sampled = true;
    let b3 = !w3c && trace_extract_b3(req, b3_trace, sampled);
    let in_rid, has_rid = msg_header(req, "X-Request-Id");
    let rid = trim_ascii(in_rid);
    let preserve_rid = has_rid && rid.len > 0 && rid.len <= 128;

    // Draw once per request. The span, optional trace and optional UUID have
    // disjoint ranges. Publish no partial headers on a random source failure.
    let uuid_off: i64 = if w3c || b3 { 8 } else { 24 };
    let wanted = uuid_off + (if preserve_rid { 0 } else { 16 });
    var fresh: u8[>..] = [];
    if !random_bytes(wanted, fresh) || fresh.len != wanted { return false; }
    if !trace_has_entropy(fresh[..8]) || (uuid_off == 24 && !trace_has_entropy(fresh[8..24])) { return false; }

    let start = extra_req_hdrs.len;
    extra_req_hdrs.append("traceparent: 00-");
    if w3c {
        extra_req_hdrs.append(tp[3..35]);
    } else if b3 {
        extra_req_hdrs.append(b3_trace);
    } else {
        hex_encode(fresh[8..24], extra_req_hdrs);
    }
    extra_req_hdrs.push('-');
    hex_encode(fresh[..8], extra_req_hdrs);
    extra_req_hdrs.push('-');
    if w3c {
        extra_req_hdrs.append(tp[53..55]);
    } else {
        extra_req_hdrs.append(if sampled { "01" } else { "00" });
    }
    extra_req_hdrs.append("\r\nx-request-id: ");
    if preserve_rid {
        extra_req_hdrs.append(rid);
    } else {
        fresh[uuid_off + 6] = (fresh[uuid_off + 6] & 0x0F) | 0x40;
        fresh[uuid_off + 8] = (fresh[uuid_off + 8] & 0x3F) | 0x80;
        for i in 16 {
            if i == 4 || i == 6 || i == 8 || i == 10 { extra_req_hdrs.push('-'); }
            let byte = fresh[uuid_off + i];
            extra_req_hdrs.push(HEX_LOWER[(byte >> 4) & 0x0F]);
            extra_req_hdrs.push(HEX_LOWER[byte & 0x0F]);
        }
    }
    extra_req_hdrs.append("\r\n");
    if tracestate {
        extra_req_hdrs.append("tracestate: ");
        extra_req_hdrs.append(ts);
        extra_req_hdrs.append("\r\n");
    }
    out_extra_resp_hdrs.append(extra_req_hdrs[start..]);
    return true;
}

fn pick_affinity_backend_idx(balancer: BalancerPool&, cfg: GatewayConfig&, svc_idx: i64, affinity_key: const u8[:]) -> i64 {
    if affinity_key.len == 0 || svc_idx < 0 || svc_idx >= cfg.services.len { return -1; }
    let n = min(cfg.services[svc_idx].server_count, 16);
    var healthy_idxs: i64[16] = [0; 16];
    var h_cnt: i64 = 0;
    for i in n {
        if balancer.services[svc_idx].backends[i].healthy {
            healthy_idxs[h_cnt] = i;
            h_cnt++;
        }
    }
    if h_cnt == 0 { return -1; }
    let h = fnv1a_64(affinity_key);
    let slot = (h % (h_cnt as u64)) as! i64;
    return healthy_idxs[slot];
}

fn forward_affinity_backend(cfg: GatewayConfig&, balancer: BalancerPool&, svc_idx: i64, cookie_header: const u8[:],
    affinity_key: const u8[:], client_sticky_tok: u8[>..]&,
) -> i64 {
    let srv_cnt = cfg.services[svc_idx].server_count;
    let sc_name = cfg_str(cfg, cfg.services[svc_idx].sticky_cookie);
    var preferred_b_idx: i64 = -1;
    if sc_name.len > 0 && extract_cookie_value(cookie_header, sc_name, client_sticky_tok) {
        var cand_tok: u8[>..] = [];
        for bi in srv_cnt {
            if bi < 16 && balancer.services[svc_idx].backends[bi].healthy {
                sticky_backend_token(cfg_str(cfg, cfg.services[svc_idx].servers[bi].url), cand_tok);
                if bytes_eq(cand_tok, client_sticky_tok) {
                    preferred_b_idx = bi;
                    break;
                }
            }
        }
    }
    if preferred_b_idx < 0 && starts_with(affinity_key, "url:") {
        let target_u = affinity_key[4..];
        for bi in srv_cnt {
            if bi < 16 && balancer.services[svc_idx].backends[bi].healthy
                && bytes_eq(cfg_str(cfg, cfg.services[svc_idx].servers[bi].url), target_u)
            {
                preferred_b_idx = bi;
                break;
            }
        }
    }
    if preferred_b_idx < 0 && affinity_key.len > 0 {
        preferred_b_idx = pick_affinity_backend_idx(balancer, cfg, svc_idx, affinity_key);
    }

    return preferred_b_idx;
}

fn forward_pick_backend(cfg: GatewayConfig&, balancer: BalancerPool&, svc_idx: i64, preferred: i64, pinned: bool = false) -> i64 {
    if preferred >= 0 && preferred < cfg.services[svc_idx].server_count && balancer.services[svc_idx].backends[preferred].healthy {
        balancer.services[svc_idx].backends[preferred].active_conns += 1;
        balancer.services[svc_idx].backends[preferred].total_requests += 1;
        return preferred;
    }
    return if pinned { -1 } else { balancer_pick(balancer, cfg, svc_idx) };
}

fn forward_eject_failed_backend(cfg: GatewayConfig&, balancer: BalancerPool&, svc_idx: i64, b_idx: i64) {
    if cfg.services[svc_idx].server_count <= 1 { return; }
    let backend .= balancer.services[svc_idx].backends[b_idx];
    backend.healthy = false;
    if backend.ejected_until_us == 0 {
        backend.ejected_until_us = now_unix_us() + max(100, cfg.services[svc_idx].passive_eject_ms) * 1000;
    }
}

fn forward_sticky_header(name: const u8[:], url: const u8[:], existing: const u8[:], out: u8[>..]&) {
    if name.len == 0 { return; }
    var token: u8[>..] = [];
    sticky_backend_token(url, token);
    if bytes_eq(existing, token) { return; }
    out.append("Set-Cookie: ");
    out.append(name);
    out.append("=");
    out.append(token);
    out.append("; Path=/; HttpOnly; SameSite=Lax\r\n");
}

let HTTP_EXCHANGE_NO_BACKEND: i32 = 0;
let HTTP_EXCHANGE_BAD_URL: i32 = 1;
let UPSTREAM_EXCHANGE_CONNECT: i32 = 2;
let HTTP_EXCHANGE_WRITE: i32 = 3;
let HTTP_EXCHANGE_READ: i32 = 4;

fn is_retryable_upstream_status(status: i32) -> bool {
    return status == 502 || status == 503 || status == 504;
}

fn forward_error_body(status: i32, phase: i32) -> const u8[:] {
    if status == 504 { return "{\"error\":{\"code\":\"upstream_timeout\",\"message\":\"upstream deadline exceeded\"}}"; }
    if phase == HTTP_EXCHANGE_BAD_URL { return "{\"error\":{\"code\":\"bad_gateway\",\"message\":\"invalid upstream server url\"}}"; }
    if phase == UPSTREAM_EXCHANGE_CONNECT { return "{\"error\":{\"code\":\"bad_gateway\",\"message\":\"upstream connect or tls failed\"}}"; }
    if phase == HTTP_EXCHANGE_WRITE { return "{\"error\":{\"code\":\"bad_gateway\",\"message\":\"upstream write failed\"}}"; }
    if phase == HTTP_EXCHANGE_READ { return "{\"error\":{\"code\":\"bad_gateway\",\"message\":\"upstream read failed\"}}"; }
    return "{\"error\":{\"code\":\"service_unavailable\",\"message\":\"no healthy backend available\"}}";
}

root struct ManagedHttpAttempt {
    stream: bool = false,
    received_response: bool = false,
    retryable: bool = false,
}

fn forward_request_impl_ex(
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    svc_idx: i64,
    req: HttpMessage&,
    rewritten_path: const u8[:],
    extra_req_hdrs: const u8[:],
    extra_resp_hdrs: u8[>..]&,
    client: Transport,
    capture_only: bool,
    out_resp: HttpMessage&,
    out_status: i32&,
    out_bytes: i64&,
    h2_stream_id: u64,
    out_streamed: bool&,
    up_pool: UpstreamPool&,
    affinity_key: const u8[:],
    out_sse_tail: u8[>..]&,
    out_pool_hit: bool&,
    relay_http_body: bool = false,
    h2_conn: H2Connection? = null,
    pinned_backend: i64 = -1,
    managed_http: ManagedHttpAttempt? = null,
    http1_relay: Http1Relay? = null,
) -> bool {
    out_streamed = false;
    out_sse_tail.clear();
    out_pool_hit = false;
    if svc_idx < 0 || svc_idx >= cfg.services.len || svc_idx >= balancer.services.len { return false; }
    let srv_cnt = cfg.services[svc_idx].server_count;
    let max_attempts = if pinned_backend >= 0 { 1 } else { clamp(srv_cnt, 1, 3) };
    var picked_b_idx: i64 = -1;
    var picked_u_hash: u64 = 0;
    var picked_reused = false;
    var up_t = Transport { net_fd: -1, tls_ssl: 0 };
    var up_tls_ctx: u64 = 0;
    var last_status: i32 = 503;
    var last_err_kind: i32 = 0; // 0=no_backend, 1=invalid_url, 2=connect, 3=write, 4=read
    var r_streamed = false;
    var r_streamed_bytes: i64 = 0;

    let sc_name = cfg_str(cfg, cfg.services[svc_idx].sticky_cookie);
    var client_sticky_tok: u8[>..] = [];
    let cookie, _ = msg_header(req, "Cookie");
    if managed_http && pinned_backend >= 0 && sc_name.len > 0 {
        let _ = extract_cookie_value(cookie, sc_name, client_sticky_tok);
    }
    let preferred_b_idx = if pinned_backend >= 0 { pinned_backend } else {
        forward_affinity_backend(cfg, balancer, svc_idx, cookie, affinity_key, client_sticky_tok)
    };

    for attempt in max_attempts {
        let b_idx = forward_pick_backend(cfg, balancer, svc_idx, if attempt == 0 { preferred_b_idx } else { -1 }, pinned_backend >= 0);
        if b_idx < 0 || b_idx >= cfg.services[svc_idx].servers.len || b_idx >= balancer.services[svc_idx].backends.len {
            if attempt == 0 {
                last_status = 503;
                last_err_kind = HTTP_EXCHANGE_NO_BACKEND;
            }
            break;
        }
        let url = cfg_str(cfg, cfg.services[svc_idx].servers[b_idx].url);
        let use_tls, u_host, u_port, base_path = parse_url_parts(url);
        if u_port <= 0 {
            balancer_release(balancer, svc_idx, b_idx, false);
            balancer.services[svc_idx].backends[b_idx].healthy = false;
            last_status = 502;
            last_err_kind = HTTP_EXCHANGE_BAD_URL;
            continue;
        }

        var out_req: u8[>..] = [];
        build_upstream_http1_req(req, u_host, u_port, base_path, rewritten_path, extra_req_hdrs, out_req);
        let u_hash = fnv1a_64(url);
        let allow_sse = !capture_only || h2_stream_id > 0 || (http1_relay && http1_relay.h3_stream != 0) || (managed_http && managed_http.stream);

        var ok_exchange = false;
        var fatal_stream = false;
        var stop_attempts = false;
        let max_pool_tries: i64 = 2;
        for pt in max_pool_tries {
            let started_at = clock_ns();
            let total_deadline = timeout_deadline_ns(started_at, cfg.services[svc_idx].stream_total_timeout_ms);
            let first_deadline = min(total_deadline, timeout_deadline_ns(started_at, cfg.services[svc_idx].request_timeout_ms));
            var cand_t = Transport { net_fd: -1, tls_ssl: 0 };
            var tls_ctx: u64 = 0;
            let reused = pt == 0 && !req.is_websocket &&
                upstream_pool_take(up_pool, svc_idx, u_hash, now_unix_us(), cand_t, tls_ctx);
            if !reused {
                let cok, connect_status = open_upstream_conn(cfg, svc_idx, use_tls, u_host, u_port, cand_t, tls_ctx, first_deadline);
                if !cok {
                    last_status = connect_status;
                    last_err_kind = UPSTREAM_EXCHANGE_CONNECT;
                    break;
                }
            }

            let write_result = upstream_write_until(cand_t, out_req, first_deadline);
            if write_result < 0 {
                upstream_close_raw(cand_t, tls_ctx);
                last_status = if write_result == -4 { 504 } else { 502 };
                last_err_kind = HTTP_EXCHANGE_WRITE;
                if req.managed_platform_request || !is_idempotent_http_method(msg_str(req, req.method)) { stop_attempts = true; break; }
                if reused && write_result != -4 && !managed_http { continue; }
                break;
            }

            msg_reset(out_resp);
            let r_rc, streamed = http_read_response_and_maybe_stream_ex(
                cand_t, out_resp, allow_sse, client, h2_stream_id, extra_resp_hdrs, out_sse_tail, r_streamed_bytes,
                req.managed_inference_request, req.platform_mcp, -1, req.keep_alive, UpstreamResponseTimeouts {
                    first_deadline_ns: first_deadline,
                    idle_ms: cfg.services[svc_idx].stream_idle_timeout_ms,
                    total_deadline_ns: total_deadline,
                }, bytes_eq(msg_str(req, req.method), "HEAD"), relay_http_body && sc_name.len == 0, h2_conn, true, http1_relay,
            );
            out_streamed = streamed;
            r_streamed = streamed;
            if r_rc == HTTP1_RELAY_PENDING && http1_relay {
                let backend = balancer.services[svc_idx].backends[b_idx];
                http1_relay.state.origin = HttpUpstreamLease {
                    transport: cand_t, tls_ctx: tls_ctx, service: svc_idx, backend: b_idx,
                    url_hash: u_hash, generation: backend.generation,
                };
                http1_relay.state.reused = reused;
                out_status = out_resp.status_code;
                if managed_http { managed_http.received_response = true; }
                return req.keep_alive;
            }
            if r_rc < 0 {
                upstream_close_raw(cand_t, tls_ctx);
                if streamed {
                    if h2_stream_id > 0 { h2_abort_response(client, h2_stream_id, h2_conn); }
                    fatal_stream = true;
                    break;
                }
                last_status = if r_rc == -4 { 504 } else { 502 };
                last_err_kind = HTTP_EXCHANGE_READ;
                if managed_http && out_resp.final_response_head {
                    managed_http.received_response = true;
                    stop_attempts = true;
                    break;
                }
                if req.managed_platform_request || !is_idempotent_http_method(msg_str(req, req.method)) { stop_attempts = true; break; }
                if reused && r_rc != -4 && !managed_http { continue; }
                break;
            }

            // Upgraded connections may enter the blocking WebSocket relay.
            if out_resp.status_code == 101 && !net_raw_set_nonblock((cand_t.net_fd - 1) as! u64, false) {
                upstream_close_raw(cand_t, tls_ctx);
                last_status = 502;
                last_err_kind = HTTP_EXCHANGE_READ;
                break;
            }
            up_t = cand_t;
            up_tls_ctx = tls_ctx;
            picked_b_idx = b_idx;
            picked_u_hash = u_hash;
            picked_reused = reused;
            ok_exchange = true;
            break;
        }

        if fatal_stream {
            if managed_http { managed_http.received_response = true; out_status = out_resp.status_code; }
            balancer_release_ex(balancer, svc_idx, b_idx, false, cfg.services[svc_idx].passive_eject_ms, now_unix_us());
            return false;
        }
        if ok_exchange { break; }

        balancer_release_ex(balancer, svc_idx, b_idx, false, cfg.services[svc_idx].passive_eject_ms, now_unix_us());
        if stop_attempts { break; }
        if !managed_http { forward_eject_failed_backend(cfg, balancer, svc_idx, b_idx); }
    }

    if picked_b_idx < 0 {
        if managed_http && !managed_http.received_response &&
            (last_err_kind == UPSTREAM_EXCHANGE_CONNECT || last_err_kind == HTTP_EXCHANGE_WRITE || last_err_kind == HTTP_EXCHANGE_READ) {
            managed_http.retryable = true;
            if last_status == 502 { last_status = 503; }
        }
        return respond_edge_json(client, capture_only, req.keep_alive, last_status,
            forward_error_body(last_status, last_err_kind), out_resp, out_status);
    }

    let b_idx = picked_b_idx;
    if b_idx >= cfg.services[svc_idx].servers.len { return false; }
    let tls_ctx = up_tls_ctx;
    let url_hash = picked_u_hash;
    out_status = out_resp.status_code;
    if managed_http { managed_http.received_response = true; }
    out_pool_hit = picked_reused;

    forward_sticky_header(sc_name, cfg_str(cfg, cfg.services[svc_idx].servers[b_idx].url), client_sticky_tok, extra_resp_hdrs);

    if r_streamed {
        out_bytes = r_streamed_bytes;
        let finished_at = now_unix_us();
        balancer_release_ex(balancer, svc_idx, b_idx, true, cfg.services[svc_idx].passive_eject_ms, finished_at);
        if out_resp.keep_alive {
            upstream_pool_put(up_pool, svc_idx, url_hash, up_t, tls_ctx, finished_at);
        } else {
            upstream_close_raw(up_t, tls_ctx);
        }
        return h2_stream_id > 0 || req.keep_alive;
    }

    let resp_body = msg_str(out_resp, out_resp.body);
    out_bytes = resp_body.len;
    let can_pool = !req.is_websocket
        && out_resp.status_code != 101
        && out_resp.keep_alive
        && (out_resp.content_length >= 0 || out_resp.is_chunked);
    if capture_only {
        balancer_release_ex(balancer, svc_idx, b_idx, true, cfg.services[svc_idx].passive_eject_ms, now_unix_us());
        if can_pool {
            upstream_pool_put(up_pool, svc_idx, url_hash, up_t, tls_ctx, now_unix_us());
        } else {
            upstream_close_raw(up_t, tls_ctx);
        }
        return true;
    }

    let wrote = http_write_raw_response(client, out_resp, extra_resp_hdrs, req.keep_alive && out_resp.status_code != 101);
    balancer_release_ex(balancer, svc_idx, b_idx, true, cfg.services[svc_idx].passive_eject_ms, now_unix_us());

    if req.is_websocket && out_resp.status_code == 101 && wrote {
        http_websocket_relay(client, up_t);
        upstream_close_raw(up_t, tls_ctx);
    } else if can_pool {
        upstream_pool_put(up_pool, svc_idx, url_hash, up_t, tls_ctx, now_unix_us());
    } else {
        upstream_close_raw(up_t, tls_ctx);
    }
    return wrote && req.keep_alive && out_resp.status_code != 101;
}

fn forward_request_impl(
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    svc_idx: i64,
    req: HttpMessage&,
    rewritten_path: const u8[:],
    extra_req_hdrs: const u8[:],
    extra_resp_hdrs: u8[>..]&,
    client: Transport,
    capture_only: bool,
    out_resp: HttpMessage&,
    out_status: i32&,
    out_bytes: i64&,
    h2_stream_id: u64,
    out_streamed: bool&,
    up_pool: UpstreamPool&,
) -> bool {
    var unused_tail: u8[>..] = [];
    var unused_hit = false;
    return forward_request_impl_ex(
        cfg, balancer, svc_idx, req, rewritten_path, extra_req_hdrs, extra_resp_hdrs,
        client, capture_only, out_resp, out_status, out_bytes, h2_stream_id, out_streamed,
        up_pool, "", unused_tail, unused_hit,
    );
}

fn forward_request_to_upstream(
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    svc_idx: i64,
    req: HttpMessage&,
    rewritten_path: const u8[:],
    extra_req_hdrs: const u8[:],
    extra_resp_hdrs: const u8[:],
    client: Transport,
    out_status: i32&,
    out_bytes: i64&,
) -> bool {
    var dummy_resp = HttpMessage { .. };
    var dummy_streamed = false;
    var dummy_eh: u8[>..] = [];
    dummy_eh.append(extra_resp_hdrs);
    var dummy_pool = UpstreamPool { .. };
    defer upstream_pool_close_all(dummy_pool);
    return forward_request_impl(
        cfg, balancer, svc_idx, req, rewritten_path, extra_req_hdrs, dummy_eh,
        client, false, dummy_resp, out_status, out_bytes, 0, dummy_streamed, dummy_pool,
    );
}

struct MirrorJob {
    url: u8[],
    method: u8[],
    hdrs: u8[],
    body: u8[],
    ca_file: u8[],
}

// Keep short bursts off the request path without provisioning 1024
// maximum-sized bodies. The shared byte reservation includes active jobs.
const MIRROR_PAYLOAD_LIMIT: i64 = 64 * 1024 * 1024;
const MIRROR_WORKERS: i64 = 4;
var g_mirror_bytes: u64 = 0;

fn mirror_payload_size(job: const MirrorJob&) -> i64 {
    return job.url.len + job.method.len + job.hdrs.len + job.body.len + job.ca_file.len;
}

fn mirror_enqueue(job: MirrorJob) -> bool {
    if g_mirror_bytes == 0 { return false; }
    let size = mirror_payload_size(job);
    if counter_add(g_mirror_bytes, size) <= MIRROR_PAYLOAD_LIMIT && qput(job) { return true; }
    let _ = counter_add(g_mirror_bytes, -size);
    return false;
}

thread_fn mirror_worker(cancel: u64) {
    defer tls_thread_stop();
    loop {
        // A full queue must never swallow the shutdown notification.
        let mj, received = qget<MirrorJob>(100);
        if !received {
            if dial_cancel_requested(cancel) { break; }
            continue;
        }
        let deadline = stream_drain_deadline();
        let now = clock_ns();
        if !stop_requested() && (deadline <= 0 || deadline > now) {
            let timeout_ms = if deadline > 0 { min(2000, (deadline - now) / 1000000) } else { 2000 };
            var resp = HttpMessage { .. };
            // Shadows never return data to the client. Bound both the response
            // buffer and the time a slow origin can occupy a worker.
            let _ = http_client_request_timeout(mj.method, mj.url, mj.hdrs, mj.body, mj.ca_file, "", "",
                max(100, timeout_ms), resp, "", 1024 * 1024, false, true, cancel);
        }
        let _ = counter_add(g_mirror_bytes, -mirror_payload_size(mj));
    }
}

fn extract_extra_hdr_val(extra_hdrs: const u8[:], lower_key: const u8[:]) -> const u8[:] {
    var p: i64 = 0;
    while p < extra_hdrs.len {
        var eol = find_bytes(extra_hdrs, "\r\n", p);
        if eol < 0 { eol = extra_hdrs.len; }
        let line = extra_hdrs[p..eol];
        p = eol + 2;
        let colon = find_byte(line, ':');
        if colon <= 0 { continue; }
        let kn = trim_ascii(line[..colon]);
        if ascii_eq_ignore_case(kn, lower_key) {
            return trim_ascii(line[colon + 1..]);
        }
    }
    return "";
}

// Shared by all workers of the gateway, including workers created on reload.
// Each bounded sink has one writer process and owns the .kfik.1 archive.
var g_access_log_mu: u64 = 0;

fn append_access_record(path: const u8[:], line: const u8[:], limit: i64) -> bool {
    if limit == 0 { return append_file(path, line); }
    let mu = g_access_log_mu;
    if mu == 0 || line.len > limit { return false; }
    ffi::mutex_lock(mu);
    defer ffi::mutex_unlock(mu);
    let info, exists = os::lstat(path);
    if exists {
        if info.kind != 1 || info.size < 0 { return false; }
        if info.size > limit - line.len {
            let archive = str(path, ".kfik.1");
            if !rename_file(path, archive[..]) { return false; }
        }
    }
    return append_file(path, line);
}

fn write_access_log(
    cfg: GatewayConfig&,
    method: const u8[:],
    path: const u8[:],
    status: i32,
    latency_us: i64,
    bytes_sent: i64,
    client_ip_s: const u8[:],
    router_name: const u8[:],
    service_name: const u8[:],
    extra_resp_hdrs: const u8[:],
    p_toks: i64,
    c_toks: i64,
) {
    if !cfg.access_log_enabled || !cfg.obs_access_log_enabled { return; }
    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);
    var line: u8[>..] = [];
    line.append("{\"ts\":");
    write_json_string(line, ts);
    line.append(",\"method\":");
    write_json_string(line, method);
    line.append(",\"path\":");
    write_json_string(line, path);
    line.append(",\"status\":");
    format(line, status);
    line.append(",\"latency_us\":");
    format(line, max(0, latency_us));
    line.append(",\"bytes\":");
    format(line, bytes_sent);
    line.append(",\"client_ip\":");
    write_json_string(line, client_ip_s);
    line.append(",\"router\":");
    write_json_string(line, router_name);
    line.append(",\"service\":");
    write_json_string(line, service_name);
    line.append(",\"traceparent\":");
    write_json_string(line, extract_extra_hdr_val(extra_resp_hdrs, "traceparent"));
    line.append(",\"request_id\":");
    write_json_string(line, extract_extra_hdr_val(extra_resp_hdrs, "x-request-id"));
    line.append(",\"prompt_tokens\":");
    format(line, p_toks);
    line.append(",\"completion_tokens\":");
    format(line, c_toks);
    line.append("}\n");

    let log_file = cfg_str(cfg, cfg.access_log_file);
    if log_file.len > 0 {
        if !append_access_record(log_file, line, cfg.access_log_max_bytes) {
            write_stderr("kfik: could not append bounded access record\n");
        }
    } else {
        write_stdout(line);
    }
}

fn match_edge_router(req: HttpMessage&, cfg: GatewayConfig&) -> i64 {
    let host = if req.host_hdr_idx >= 0 && req.host_hdr_idx < req.h_vals.len {
        msg_str(req, req.h_vals[req.host_hdr_idx])
    } else {
        let h, _ = msg_header(req, "Host");
        h
    };
    return match_router_ex(cfg, host, msg_str(req, req.method), msg_str(req, req.path),
        msg_str(req, req.query), resolve_client_ip(req), msg_str(req, req.ep_name),
        req.h_names, req.h_vals, req.buf);
}

fn rewrite_edge_path(cfg: GatewayConfig&, mw: MiddlewareCfg, path: u8[>..]&) -> bool {
    let kind = cfg_str(cfg, mw.kind);
    var rewritten: u8[>..] = [];
    if bytes_eq(kind, "strip_prefix") {
        apply_strip_prefix(path, cfg_str(cfg, mw.prefix), rewritten);
    } else if bytes_eq(kind, "add_prefix") {
        apply_add_prefix(path, cfg_str(cfg, mw.prefix), rewritten);
    } else {
        return false;
    }
    path.clear();
    path.append(rewritten);
    return true;
}

fn managed_http_protocol_allowed(req: HttpMessage&) -> bool {
    if is_grpc_request(req) { return false; }
    for i in req.h_names.len {
        if ascii_eq_ignore_case(msg_str(req, req.h_names[i]), "Upgrade") &&
            header_has_token(msg_str(req, req.h_vals[i]), "websocket") { return false; }
    }
    return true;
}

fn edge_can_stream_grpc_request(req: HttpMessage&, cfg: GatewayConfig&) -> bool {
    if !is_grpc_request(req) { return false; }
    let path = msg_str(req, req.path);
    let router = match_edge_router(req, cfg);
    if router < 0 { return true; }
    let rt = cfg.routers[router];
    if (cfg.managed_snapshot_generation > 0 && cfg.platform_policy_configured) ||
        find_managed_inference_route(cfg, cfg_str(cfg, rt.name)) >= 0 {
        // Managed dispatch rejects gRPC using the headers alone.
        return true;
    }
    if rpc_operation_prefix(path).len > 0 { return false; }
    var rewritten: u8[>..] = [];
    rewritten.append(path);
    for i in rt.middleware_count {
        let mw_idx = find_middleware_index(cfg, cfg_str(cfg, rt.middlewares[i]));
        if mw_idx < 0 { continue; }
        let mw = cfg.middlewares[mw_idx];
        if bytes_eq(cfg_str(cfg, mw.kind), "body_limit") && mw.body_limit_bytes > 0 { return false; }
        let _ = rewrite_edge_path(cfg, mw, rewritten);
    }
    return openai_request_body_operation(msg_str(req, req.method), rewritten).len == 0;
}

fn record_relay_outcome(cfg: GatewayConfig&, mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&,
    service_name: const u8[:], route_name: const u8[:], started: i64, concurrency_acquired: bool, status: i32, bytes: i64, ok: bool,
    method: const u8[:], path: const u8[:], client_ip: const u8[:], tenant: const u8[:], project: const u8[:],
    environment: const u8[:], operation: const u8[:], resource: const u8[:], extra_headers: const u8[:],
    prompt: i64 = 0, completion: i64 = 0,
) {
    if status >= 500 || !ok { stats.upstream_errors += 1; }
    else { stats.proxied_requests += 1; }
    let elapsed = now_unix_us() - started;
    stats_record_response(stats, status, elapsed);
    if !usage_spool_record_tokens(spool, tenant, project, environment, operation, resource, bytes, status, prompt, completion) {
        write_stderr("kgateway: failed to persist usage record\n");
    }
    write_access_log(cfg, method, path, status, elapsed, bytes, client_ip,
        route_name, service_name, extra_headers, prompt, completion);
    if concurrency_acquired { concurrency_release(mw_state, service_name, now_unix_us()); }
}

fn settle_maas_tokens(mw: MiddlewareState&, stats: GatewayRuntimeStats&, key: const u8[:],
    reserved: i64, status: i32, prompt: i64, completion: i64, reserved_at: i64,
) {
    stats.llm_prompt_tokens += prompt;
    stats.llm_completion_tokens += completion;
    if reserved <= 0 { return; }
    if status >= 500 {
        token_limit_reconcile(mw, key, -reserved, reserved_at);
    } else if prompt > 0 || completion > 0 {
        let total = prompt + min(completion, INFERENCE_MAX_CREDIT - prompt);
        token_limit_reconcile(mw, key, total - reserved, reserved_at);
    }
}

fn execute_edge_request_ex(
    downstream: Transport,
    capture_only: bool,
    req: HttpMessage&,
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    out_resp: HttpMessage&,
    out_extra_resp_hdrs: u8[>..]&,
    h2_stream_id: u64,
    out_streamed: bool&,
    up_pool: UpstreamPool&,
    h2_conn: H2Connection? = null,
    http1_relay: Http1Relay? = null,
) -> bool {
    var client = downstream;
    client.head_response = bytes_eq(msg_str(req, req.method), "HEAD");
    let start_us = now_unix_us();
    out_streamed = false;
    out_extra_resp_hdrs.clear();
    if !req.is_http3 && req.ep_name.len > 0 {
        let ep_idx = find_entrypoint_index(cfg, msg_str(req, req.ep_name));
        if ep_idx >= 0 && cfg.entrypoints[ep_idx].http3 {
            let _, ep_port, ep_ok = split_host_port(cfg_str(cfg, cfg.entrypoints[ep_idx].address), -1);
            var h3_port = if ep_ok && ep_port > 0 { ep_port } else { 0 };
            if h3_port <= 0 {
                let host_hdr = if req.host_hdr_idx >= 0 && req.host_hdr_idx < req.h_vals.len {
                    msg_str(req, req.h_vals[req.host_hdr_idx])
                } else {
                    let hh, has_hh = msg_header(req, "Host");
                    if has_hh { hh } else { "" }
                };
                let _, hp, hok = split_host_port(host_hdr, -1);
                if hok && hp > 0 { h3_port = hp; }
            }
            if h3_port > 0 {
                out_extra_resp_hdrs.append("alt-svc: h3=\":");
                format(out_extra_resp_hdrs, h3_port);
                out_extra_resp_hdrs.append("\"; ma=86400\r\n");
            }
        }
    }
    stats.total_requests += 1;
    let method = msg_str(req, req.method);
    let path = msg_str(req, req.path);
    let host = if req.host_hdr_idx >= 0 && req.host_hdr_idx < req.h_vals.len {
        msg_str(req, req.h_vals[req.host_hdr_idx])
    } else {
        let host_h, has_host = msg_header(req, "Host");
        if has_host { host_h } else { "" }
    };
    var tmp_status: i32 = 200;

    if cfg.acme_runtime > 0 && starts_with(path, ACME_CHALLENGE_PATH) {
        var authorization: u8[>..] = [];
        let challenge = acme_challenge_get(cfg.acme_runtime, path[ACME_CHALLENGE_PATH.len..], authorization);
        if challenge == 1 {
            msg_reset(out_resp);
            out_resp.status_code = 200;
            out_resp.h_names.push(arena_push(out_resp.buf, "Content-Type"));
            out_resp.h_vals.push(arena_push(out_resp.buf, "text/plain"));
            if !bytes_eq(method, "HEAD") { out_resp.body = arena_push(out_resp.buf, authorization); }
            out_resp.content_length = authorization.len;
            stats_record_response(stats, 200, now_unix_us() - start_us);
            return capture_only || http_write_raw_response(client, out_resp, "", req.keep_alive);
        }
        if challenge == 0 {
            return respond_edge_json_metric(client, capture_only, req.keep_alive, 404,
                "{\"error\":\"Not found\"}", out_resp, tmp_status, stats, start_us);
        }
    }

    if cfg.managed_snapshot_generation != snapshot_generation_get() {
        req.keep_alive = false;
        return respond_edge_json_metric(client, capture_only, false, 503,
            "{\"error\":\"Managed snapshot changed\"}", out_resp, tmp_status, stats, start_us);
    }
    if cfg.managed_snapshot_expiry > 0 && cfg.managed_snapshot_expiry <= start_us {
        return respond_edge_json_metric(client, capture_only, req.keep_alive, 503,
            "{\"error\":\"Managed snapshot expired\"}", out_resp, tmp_status, stats, start_us);
    }

    if (bytes_eq(path, "/healthz") || bytes_eq(path, "/readyz")) && bytes_eq(method, "GET") {
        if out_extra_resp_hdrs.len > 0 {
            return respond_edge_json_hdrs(client, capture_only, req.keep_alive, 200, "{\"status\":\"ok\"}", out_extra_resp_hdrs, out_resp, tmp_status, stats, start_us);
        }
        return respond_edge_json_metric(client, capture_only, req.keep_alive, 200, "{\"status\":\"ok\"}", out_resp, tmp_status, stats, start_us);
    }

    let rt_idx = match_edge_router(req, cfg);
    if rt_idx < 0 {
        if bytes_eq(method, "GET") && bytes_eq(path, "/health") {
            return respond_edge_json_metric(client, capture_only, req.keep_alive, 200, "{\"status\":\"ok\"}", out_resp, tmp_status, stats, start_us);
        }
        stats.rejected_requests += 1;
        return respond_edge_json_metric(client, capture_only, req.keep_alive, 404, "{\"error\":{\"code\":\"no_route\",\"message\":\"no matching gateway route\"}}", out_resp, tmp_status, stats, start_us);
    }

    let rt = cfg.routers[rt_idx];
    if cfg.managed_snapshot_generation > 0 && cfg.platform_policy_configured {
        return platform_dispatch(client, capture_only, req, cfg, rt, balancer, mw_state, pa, stats,
            out_resp, out_extra_resp_hdrs, h2_stream_id, out_streamed, up_pool, start_us, h2_conn, http1_relay);
    }
    let inference_route = find_managed_inference_route(cfg, cfg_str(cfg, rt.name));
    if inference_route >= 0 {
        return managed_inference_admit(client, capture_only, req, cfg, inference_route, balancer, mw_state,
            stats, out_resp, out_extra_resp_hdrs, h2_stream_id, out_streamed, up_pool, start_us, h2_conn, "", http1_relay);
    }
    let svc_name = cfg_str(cfg, rt.service);
    var svc_idx = if rt.resolved_service_idx >= 0 && rt.resolved_service_idx < cfg.services.len {
        rt.resolved_service_idx
    } else {
        find_service_index(cfg, svc_name)
    };
    if svc_idx < 0 {
        stats.upstream_errors += 1;
        return respond_edge_json_metric(client, capture_only, req.keep_alive, 502, "{\"error\":{\"code\":\"unknown_service\",\"message\":\"router targets unknown service\"}}", out_resp, tmp_status, stats, start_us);
    }

    var eff_path_buf: u8[>..] = [];
    if rt.middleware_count > 0 { eff_path_buf.append(path); }
    var extra_req_hdrs: u8[>..] = [];
    if cfg.tracing_enabled && !prepare_trace_and_req_id(req, extra_req_hdrs, out_extra_resp_hdrs) {
        return respond_edge_json_metric(client, capture_only, req.keep_alive, 503, "{\"error\":{\"code\":\"trace_id_unavailable\",\"message\":\"request identity generation failed\"}}", out_resp, tmp_status, stats, start_us);
    }
    var cors_preflight = false;
    var cb_enabled = false;
    var cb_mw_idx: i64 = -1;
    var cb_thresh: i64 = 5;
    var cb_rec_ms: i64 = 15000;
    var retry_max: i64 = 0;
    var retry_backoff_ms: i64 = 50;
    var retry_fixed_interval = false;
    var compress_enabled = false;
    var compress_min: i64 = 1024;
    var compress_lvl: i64 = 6;

    for m_i in rt.middleware_count {
        let m_name = cfg_str(cfg, rt.middlewares[m_i]);
        let mw_idx = find_middleware_index(cfg, m_name);
        if mw_idx < 0 { continue; }
        let mw = cfg.middlewares[mw_idx];
        let kind = cfg_str(cfg, mw.kind);
        if rewrite_edge_path(cfg, mw, eff_path_buf) { continue; }
        if bytes_eq(kind, "cors") {
            append_cors_headers(mw, cfg, out_extra_resp_hdrs);
            if ascii_eq_ignore_case(method, "OPTIONS") { cors_preflight = true; }
        } else if bytes_eq(kind, "basic_auth") {
            if !check_basic_auth(req, cfg_str(cfg, mw.credentials)) {
                stats.rejected_requests += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 401, "{\"error\":{\"code\":\"unauthorized\",\"message\":\"basic auth failed\"}}", out_resp, tmp_status, stats, start_us);
            }
        } else if bytes_eq(kind, "jwt_auth") {
            if !check_jwt_auth(
                req,
                cfg_str(cfg, mw.jwt_secret),
                cfg_str(cfg, mw.jwt_pubkey_file),
                cfg_str(cfg, mw.jwt_issuer),
                cfg_str(cfg, mw.jwt_audience),
                now_unix_us(),
            ) {
                stats.rejected_requests += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 401, "{\"error\":{\"code\":\"unauthorized\",\"message\":\"jwt auth failed\"}}", out_resp, tmp_status, stats, start_us);
            }
        } else if bytes_eq(kind, "forward_auth") {
            if !check_forward_auth(req, cfg_str(cfg, mw.address), cfg_str(cfg, mw.tls_ca_file)) {
                stats.rejected_requests += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 403, "{\"error\":{\"code\":\"forbidden\",\"message\":\"forward auth denied\"}}", out_resp, tmp_status, stats, start_us);
            }
        } else if bytes_eq(kind, "body_limit") {
            if mw.body_limit_bytes > 0 && msg_str(req, req.body).len > mw.body_limit_bytes {
                stats.rejected_requests += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 413, "{\"error\":{\"code\":\"payload_too_large\",\"message\":\"request body exceeds limit\"}}", out_resp, tmp_status, stats, start_us);
            }
        } else if bytes_eq(kind, "rate_limit") {
            let api_h, _ = msg_header(req, "Authorization");
            let rk = if api_h.len > 0 { api_h } else { host };
            if !rate_limit_allow(mw_state, rk, mw.rate_limit_rpm, now_unix_us()) {
                stats.rejected_requests += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 429, "{\"error\":{\"code\":\"rate_limited\",\"message\":\"rate limit exceeded\"}}", out_resp, tmp_status, stats, start_us);
            }
        } else if bytes_eq(kind, "rate_limit_redis") || bytes_eq(kind, "rate-limit-redis") {
            // Share Rust's router/IP bucket across replicas. Credentials must
            // never become Redis keys, even when a custom prefix is set.
            let rrc = redis_rate_limit_check(
                cfg_str(cfg, mw.redis_url),
                cfg_str(cfg, mw.redis_key_prefix),
                cfg_str(cfg, rt.name), resolve_client_ip(req),
                mw.redis_rate,
                mw.redis_burst,
                now_unix_us(),
                mw.redis_fail_open,
            );
            if rrc == 429 {
                stats.rejected_requests += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 429, "{\"error\":{\"code\":\"rate_limited\",\"message\":\"distributed redis rate limit exceeded\"}}", out_resp, tmp_status, stats, start_us);
            }
            if rrc == 503 {
                stats.upstream_errors += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 503, "{\"error\":{\"code\":\"rate_limit_unavailable\",\"message\":\"redis rate limiter unavailable\"}}", out_resp, tmp_status, stats, start_us);
            }
        } else if bytes_eq(kind, "circuit_breaker") {
            cb_enabled = true;
            cb_mw_idx = mw_idx;
            if mw.cb_failure_threshold > 0 { cb_thresh = mw.cb_failure_threshold; }
            if mw.cb_recovery_ms > 0 { cb_rec_ms = mw.cb_recovery_ms; }
            if !cb_allow(mw_state, m_name, now_unix_us()) {
                stats.rejected_requests += 1;
                stats.circuit_breaker_trips += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 503, "{\"error\":{\"code\":\"circuit_open\",\"message\":\"circuit breaker open\"}}", out_resp, tmp_status, stats, start_us);
            }
        } else if bytes_eq(kind, "retry") {
            retry_fixed_interval = mw.retry_fixed_interval;
            if retry_fixed_interval {
                retry_max = mw.retry_attempts;
                retry_backoff_ms = mw.retry_backoff_ms;
            } else {
                retry_max = clamp(mw.retry_attempts, 1, 5);
                if mw.retry_backoff_ms > 0 { retry_backoff_ms = clamp(mw.retry_backoff_ms, 0, 5000); }
            }
        } else if bytes_eq(kind, "ip_allow") {
            let eff_cip = resolve_client_ip(req);
            if mw.allowed_ip_count > 0 && !ip_allowed(eff_cip, mw.allowed_ips, mw.allowed_ip_count, cfg.buf) {
                stats.rejected_requests += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 403, "{\"error\":{\"code\":\"forbidden\",\"message\":\"client ip not allowed\"}}", out_resp, tmp_status, stats, start_us);
            }
        } else if bytes_eq(kind, "compress") {
            compress_enabled = true;
            if mw.compress_min_bytes > 0 { compress_min = mw.compress_min_bytes; }
            if mw.compress_level > 0 { compress_lvl = clamp(mw.compress_level, 1, 9); }
        } else if bytes_eq(kind, "anonymous_upstream") {
            // Public applications on the console origin receive no client
            // headers. The gateway adds its own upstream fields separately.
            while req.h_names.len > 0 {
                req.h_names.pop();
                req.h_vals.pop();
            }
        } else if bytes_eq(kind, "headers") {
            let hn = cfg_str(cfg, mw.header_name);
            let hv = cfg_str(cfg, mw.header_value);
            if hn.len > 0 {
                extra_req_hdrs.append(hn);
                extra_req_hdrs.append(": ");
                extra_req_hdrs.append(hv);
                extra_req_hdrs.append("\r\n");
            }
        }
    }

    if cors_preflight {
        if capture_only {
            msg_reset(out_resp);
            out_resp.status_code = 204;
            return true;
        }
        var pre: u8[>..] = [];
        pre.append("HTTP/1.1 204 No Content\r\n");
        pre.append(out_extra_resp_hdrs);
        pre.append("Content-Length: 0\r\nConnection: ");
        pre.append(if req.keep_alive { "keep-alive" } else { "close" });
        pre.append("\r\n\r\n");
        return transport_write_all(client, pre) && req.keep_alive;
    }

    let eff_path = if rt.middleware_count > 0 { eff_path_buf[..] } else { path };
    let has_model_revs = service_has_model_revisions(cfg, svc_idx);
    if has_model_revs && bytes_eq(method, "GET") {
        if bytes_eq(eff_path, "/v1/models") {
            var models_json: u8[>..] = [];
            models_json.append("{\"object\":\"list\",\"data\":[");
            var emitted: i64 = 0;
            for ri in cfg.services[svc_idx].revision_count {
                let child = find_service_index(cfg, cfg_str(cfg, cfg.services[svc_idx].revisions[ri].service));
                if child >= 0 && cfg.services[child].allowed_model_count > 0 {
                    for mi in cfg.services[child].allowed_model_count {
                        let name = cfg_str(cfg, cfg.services[child].allowed_models[mi]);
                        if select_model_revision_service(cfg, svc_idx, name) != child { continue; }
                        if emitted > 0 { models_json.push(','); }
                        append_openai_model_obj(models_json, name);
                        emitted++;
                    }
                }
            }
            models_json.append("]}");
            return respond_edge_json_hdrs(client, capture_only, req.keep_alive, 200, models_json, out_extra_resp_hdrs, out_resp, tmp_status, stats, start_us);
        }
        if starts_with(eff_path, "/v1/models/") && eff_path.len > 11 {
            let req_mid = eff_path[11..];
            var match_child = select_model_revision_service(cfg, svc_idx, req_mid);
            if match_child < 0 {
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 404, "{\"error\":{\"code\":\"model_not_found\"}}", out_resp, tmp_status, stats, start_us);
            }
            if match_child >= 0 && cfg.services[match_child].allowed_model_count > 0 {
                var model_json: u8[>..] = [];
                append_openai_model_obj(model_json, req_mid);
                return respond_edge_json_hdrs(client, capture_only, req.keep_alive, 200, model_json, out_extra_resp_hdrs, out_resp, tmp_status, stats, start_us);
            }
        }
    }

    var op: u8[>..] = [];
    var maas_model: u8[>..] = [];
    var maas_cache_key: u8[>..] = [];
    var maas_err: u8[>..] = [];
    var maas_stream = false;
    var maas_rc = openai_inspect_request_ex(method, eff_path, msg_str(req, req.body), op, maas_model, maas_stream, maas_cache_key, maas_err);
    var auto_selected = false;
    if has_model_revs && maas_rc == 400 && bytes_eq(maas_err, "OpenAI request requires bounded non-empty 'model'") {
        let req_body = msg_str(req, req.body);
        var auto_child: i64 = -1;
        if body_has_multimodal_media(req_body) {
            auto_child = select_model_revision_service(cfg, svc_idx, "Unlimited-OCR-2");
        }
        if auto_child < 0 {
            auto_child = find_service_index(cfg, cfg_str(cfg, cfg.services[svc_idx].revisions[0].service));
        }
        var sdoc: json::Node[>..] = [];
        var sdec: u8[>..] = [];
        let sroot, _ = json::parse(req_body, sdoc, sdec);
        if auto_child >= 0 && sroot && !json::member(sroot, "model") {
            auto_selected = true;
            svc_idx = auto_child;
            if cfg.services[auto_child].allowed_model_count > 0 {
                maas_model.append(cfg_str(cfg, cfg.services[auto_child].allowed_models[0]));
            }
            let st, sok = json::as_bool(json::member(sroot, "stream"));
            if sok { maas_stream = st; }
            maas_rc = 200;
        }
    }
    if maas_rc >= 400 {
        stats.rejected_requests += 1;
        var me_body: u8[>..] = [];
        me_body.append("{\"error\":{\"code\":\"invalid_openai_request\",\"message\":");
        write_json_string(me_body, maas_err);
        me_body.append("}}");
        return respond_edge_json_metric(client, capture_only, req.keep_alive, maas_rc, me_body, out_resp, tmp_status, stats, start_us);
    }
    if !auto_selected && has_model_revs && maas_rc == 200 && maas_model.len > 0 {
        let mr_idx = select_model_revision_service(cfg, svc_idx, maas_model);
        if mr_idx >= 0 {
            svc_idx = mr_idx;
        } else {
            return respond_edge_json_metric(client, capture_only, req.keep_alive, 404, "{\"error\":{\"code\":\"model_not_found\"}}", out_resp, tmp_status, stats, start_us);
        }
    }
    if maas_rc == 200 && maas_model.len > 0 && cfg.services[svc_idx].allowed_model_count > 0 {
        if !model_is_allowed(maas_model, cfg.services[svc_idx].allowed_models, cfg.services[svc_idx].allowed_model_count, cfg.buf) {
            stats.rejected_requests += 1;
            return respond_edge_json_metric(client, capture_only, req.keep_alive, 403, "{\"error\":{\"code\":\"model_not_allowed\",\"message\":\"requested model is not permitted on this service\"}}", out_resp, tmp_status, stats, start_us);
        }
    }
    let del_tick, has_del = msg_header(req, "X-Kense-Delegation-Ticket");
    let has_del_val = has_del && trim_ascii(del_tick).len > 0;
    let need_policy_meta = spool.spool_file.len > 0 || pa.keys.len > 0 || pa.policy_reader != 0 ||
        pa.max_revocation_age_us > 0 || pa.signing_priv_pem.len > 0 || rt.accept_delegation ||
        has_del_val || (req.body.len > 0 && bytes_eq(method, "POST"));
    var target_urn: u8[>..] = [];
    if maas_rc == 200 && maas_model.len > 0 {
        if need_policy_meta {
            target_urn.append("urn:plat:maas:model:");
            target_urn.append(maas_model);
        }
    } else if need_policy_meta {
        target_urn.append(svc_name);
    }
    if maas_rc == 0 && need_policy_meta {
        if !(req.body.len > 0 && inspect_rpc_operation(path, msg_str(req, req.body), op)) {
            op.append(svc_name);
            op.push('.');
            op.append(method);
        }
    }

    var del_verified = false;
    var del_tenant: u8[>..] = [];
    var del_sub: u8[>..] = [];
    if has_del_val {
        var del_claims: u8[>..] = [];
        var del_err: u8[>..] = [];
        let now_sec = now_unix_us() / 1000000;
        if pa.delegation_verify_pub_pem.len == 0
            || !delegation_verify_ticket(pa.delegation_verify_pub_pem, trim_ascii(del_tick), op, target_urn, now_sec, del_claims, del_err)
        {
            stats.rejected_requests += 1;
            var deb: u8[>..] = [];
            deb.append("{\"error\":{\"code\":\"delegation_invalid\",\"message\":");
            write_json_string(deb, if pa.delegation_verify_pub_pem.len == 0 { "gateway delegation verification key not configured" } else { del_err });
            deb.append("}}");
            return respond_edge_json_metric(client, capture_only, req.keep_alive, 403, deb, out_resp, tmp_status, stats, start_us);
        }
        del_verified = true;
        extra_req_hdrs.append("X-Kense-Delegation-Verified: 1\r\n");
        var ddoc: json::Node[>..] = [];
        var ddec: u8[>..] = [];
        let droot, _ = json::parse(del_claims, ddoc, ddec);
        if droot {
            let dsub, dsok = json::as_string(json::member(droot, "sub"));
            if dsok {
                del_sub.append(dsub);
                extra_req_hdrs.append("X-Kense-Delegator: ");
                extra_req_hdrs.append(dsub);
                extra_req_hdrs.append("\r\n");
            }
            let ddel, ddok = json::as_string(json::member(droot, "delegate"));
            if ddok {
                extra_req_hdrs.append("X-Kense-Delegate: ");
                extra_req_hdrs.append(ddel);
                extra_req_hdrs.append("\r\n");
            }
            let dten, dtok = json::as_string(json::member(droot, "tenant"));
            if dtok { del_tenant.append(dten); }
        }
    }

    var tenant_lbl: u8[>..] = [];
    var project_lbl: u8[>..] = [];
    var env_lbl: u8[>..] = [];
    var subject_lbl: u8[>..] = [];

    // Keep-alive requests and new HTTP/2 streams may never re-enter the job queue.
    if !admission_refresh_policy(pa) {
        stats.rejected_requests += 1;
        return respond_edge_json_metric(client, capture_only, req.keep_alive, 503,
            "{\"error\":\"policy unavailable\"}", out_resp, tmp_status, stats, start_us);
    }
    let has_auth_needed = (del_verified && rt.accept_delegation) || pa.keys.len > 0 || pa.max_revocation_age_us > 0;
    if has_auth_needed {
        let auth_h, has_auth = msg_header(req, "Authorization");
        let xkey_h, has_xkey = msg_header(req, "X-API-Key");
        if del_verified && rt.accept_delegation && !has_auth && !has_xkey {
            tenant_lbl.append(del_tenant);
            subject_lbl.append(if del_sub.len > 0 { del_sub } else { "delegated" });
        } else if pa.keys.len > 0 || pa.max_revocation_age_us > 0 {
            var tok: u8[>..] = [];
            if has_auth && starts_with(auth_h, "Bearer ") {
                tok.append(auth_h[7..]);
            } else if has_xkey {
                tok.append(xkey_h);
            }
            var res_id: u8[>..] = [];
            var adm_err: u8[>..] = [];
            let now_us = now_unix_us();
            let adm_st, key_idx = admission_check_and_reserve(pa, tok, op, now_us, res_id, adm_err);
            if adm_st != 200 {
                stats.rejected_requests += 1;
                var ebody: u8[>..] = [];
                ebody.append("{\"error\":{\"code\":\"admission_denied\",\"message\":");
                write_json_string(ebody, adm_err);
                ebody.append("}}");
                return respond_edge_json_metric(client, capture_only, req.keep_alive, adm_st, ebody, out_resp, tmp_status, stats, start_us);
            }
            let rec = pa.keys[key_idx];
            subject_lbl.append(span_slice(pa.buf, rec.id));
            tenant_lbl.append(span_slice(pa.buf, rec.tenant));
            project_lbl.append(span_slice(pa.buf, rec.project));
            env_lbl.append(span_slice(pa.buf, rec.env_name));

            if pa.signing_priv_pem.len > 0 {
                var req_id: u8[>..] = [];
                let _ = uuid_v4(req_id);
                var rnd16: u8[>..] = [];
                let _ = random_bytes(16, rnd16);
                var trace_id: u8[>..] = [];
                hex_encode(rnd16, trace_id);
                var jwt: u8[>..] = [];
                if mint_service_invocation_jwt(pa, key_idx, svc_name, target_urn, op, method, eff_path, req_id, trace_id, res_id, now_us, jwt) {
                    extra_req_hdrs.append("X-Kense-Service-Token: ");
                    extra_req_hdrs.append(jwt);
                    extra_req_hdrs.append("\r\n");
                }
            }
        } else if need_policy_meta {
            subject_lbl.append("anonymous");
        }
    } else if need_policy_meta {
        subject_lbl.append("anonymous");
    }

    // A2A Ed25519 Task Ticket verification and JSON-RPC body rewriting
    if starts_with(op, "a2a.") {
        var a2a_body: u8[>..] = [];
        var a2a_err: u8[>..] = [];
        let a2a_rc = a2a_authorize_and_rewrite_body(
            pa.delegation_verify_pub_pem,
            msg_str(req, req.body),
            target_urn,
            tenant_lbl,
            project_lbl,
            env_lbl,
            subject_lbl,
            now_unix_us() / 1000000,
            a2a_body,
            a2a_err,
        );
        if a2a_rc >= 400 {
            stats.rejected_requests += 1;
            var abody: u8[>..] = [];
            abody.append("{\"error\":{\"code\":");
            write_json_string(abody, if a2a_rc == 400 { "invalid_a2a_request" } else if a2a_rc == 503 { "a2a_authority_unavailable" } else { "a2a_task_scope_denied" });
            abody.append(",\"message\":");
            write_json_string(abody, a2a_err);
            abody.append("}}");
            return respond_edge_json_metric(client, capture_only, req.keep_alive, a2a_rc, abody, out_resp, tmp_status, stats, start_us);
        }
        if a2a_rc == 200 {
            req.body = arena_push(req.buf, a2a_body);
        }
    }

    // MCP Signed Session Affinity unwrapping & backend pinning (derive key lazily only on MCP traffic)
    var mcp_key32: u8[>..] = [];
    var mcp_active = false;
    var mcp_pinned_be: u8[>..] = [];
    if pa.signing_priv_pem.len > 0 {
        let mcp_sid_in, has_mcp_sid = msg_header(req, "Mcp-Session-Id");
        if starts_with(op, "mcp.") || has_mcp_sid {
            let _ = mcp_session_derive_key(pa.signing_priv_pem, mcp_key32);
            if mcp_key32.len == 32 {
                mcp_active = true;
                if has_mcp_sid && trim_ascii(mcp_sid_in).len > 0 {
                    var mcp_usid: u8[>..] = [];
                    if !mcp_session_verify(
                        mcp_key32,
                        trim_ascii(mcp_sid_in),
                        subject_lbl,
                        tenant_lbl,
                        project_lbl,
                        env_lbl,
                        target_urn,
                        eff_path,
                        now_unix_us() / 1000000,
                        mcp_pinned_be,
                        mcp_usid,
                    ) {
                        stats.rejected_requests += 1;
                        return respond_edge_json_metric(client, capture_only, req.keep_alive, 403, "{\"error\":{\"code\":\"mcp_session_invalid\",\"message\":\"invalid or cross-owner mcp-session-id\"}}", out_resp, tmp_status, stats, start_us);
                    }
                    for hi in req.h_names.len {
                        if ascii_eq_ignore_case(msg_str(req, req.h_names[hi]), "Mcp-Session-Id") {
                            req.h_vals[hi] = arena_push(req.buf, mcp_usid);
                        }
                    }
                }
            }
        }
    }

    var tpm_key: u8[>..] = [];
    var tpm_reserved: i64 = 0;
    let tpm_at = now_unix_us();
    if maas_rc == 200 && maas_model.len > 0 && cfg.services[svc_idx].max_tpm > 0 {
        tpm_key.append(svc_name);
        tpm_key.push(':');
        if tenant_lbl.len > 0 {
            tpm_key.append(tenant_lbl);
        } else {
            tpm_key.append(resolve_client_ip(req));
        }
        let est_toks = if cfg.managed_snapshot_generation > 0 {
            managed_inference_reservation(msg_str(req, req.body), op)
        } else {
            openai_estimate_request_tokens(msg_str(req, req.body))
        };
        if !token_limit_reserve(mw_state, tpm_key, est_toks, cfg.services[svc_idx].max_tpm, tpm_at) {
            stats.rejected_requests += 1;
            return respond_edge_json_metric(client, capture_only, req.keep_alive, 429, "{\"error\":{\"code\":\"token_rate_limited\",\"message\":\"token per minute limit exceeded\"}}", out_resp, tmp_status, stats, start_us);
        }
        tpm_reserved = est_toks;
    }

    var forwarding = EdgeForwarding {
        service: svc_idx, target: svc_idx, route: rt_idx, started: start_us,
        tpm_reserved: tpm_reserved, tpm_at: tpm_at, circuit_breaker: if cb_enabled { cb_mw_idx } else { -1 },
        circuit_threshold: cb_thresh, circuit_recovery_ms: cb_rec_ms,
        retry_max: retry_max, retry_backoff_ms: retry_backoff_ms, retry_fixed_interval: retry_fixed_interval,
        compress: compress_enabled, compress_min: compress_min, compress_level: compress_lvl,
        maas: maas_rc == 200, maas_stream: maas_stream,
        path: if rt.middleware_count > 0 { arena_push(req.buf, eff_path) } else { req.path }, request_headers: arena_push(req.buf, extra_req_hdrs),
        tenant: arena_push(req.buf, tenant_lbl), project: arena_push(req.buf, project_lbl),
        environment: arena_push(req.buf, env_lbl), subject: arena_push(req.buf, subject_lbl),
        operation: arena_push(req.buf, op), resource: arena_push(req.buf, target_urn), tpm_key: arena_push(req.buf, tpm_key),
        model: arena_push(req.buf, maas_model), cache_key: arena_push(req.buf, maas_cache_key),
        mcp_key: arena_push(req.buf, mcp_key32), mcp_backend: arena_push(req.buf, mcp_pinned_be),
        mcp_active: mcp_active, mcp_ttl: pa.ttl_sec, ..
    };
    return execute_edge_forward(client, capture_only, req, cfg, balancer, mw_state, spool, stats,
        out_resp, out_extra_resp_hdrs, h2_stream_id, out_streamed, up_pool, h2_conn, forwarding, http1_relay);
}

struct EdgeForwarding {
    service: i64,
    target: i64,
    route: i64,
    started: i64,
    tpm_reserved: i64,
    tpm_at: i64 = 0,
    circuit_breaker: i64,
    circuit_threshold: i64,
    circuit_recovery_ms: i64,
    retry_max: i64,
    retry_backoff_ms: i64,
    retry_fixed_interval: bool,
    compress: bool,
    compress_min: i64,
    compress_level: i64,
    maas: bool,
    maas_stream: bool,
    path: Span,
    request_headers: Span,
    tenant: Span,
    project: Span,
    environment: Span,
    subject: Span,
    operation: Span,
    resource: Span,
    tpm_key: Span,
    model: Span,
    cache_key: Span,
    mcp_key: Span,
    mcp_backend: Span,
    mcp_active: bool,
    mcp_ttl: i64,
    affinity: Span,
    phase: i32 = 0,
    admission_status: i32 = 0,
    concurrency_acquired: bool = false,
    pool_acquired: bool = false,
}

fn edge_release_admission(cfg: GatewayConfig&, mw: MiddlewareState&, request_bytes: const u8[:], request: EdgeForwarding) {
    if request.tpm_reserved > 0 {
        token_limit_reconcile(mw, span_slice(request_bytes, request.tpm_key), -request.tpm_reserved, request.tpm_at);
    }
    if request.concurrency_acquired {
        concurrency_release(mw, cfg_str(cfg, cfg.services[request.service].name), now_unix_us());
    }
    if request.pool_acquired { inference_pool_release(mw, cfg_str(cfg, cfg.services[request.target].name)); }
}

fn edge_distributed_plan(cfg: GatewayConfig&, target_service: ServiceCfg, selected_prefill: i64, selected_decode: i64,
    authorization: const u8[:],
) -> DistributedPlan {
    let prefill = cfg_str(cfg, target_service.dist_prefill_url);
    let decode = cfg_str(cfg, target_service.dist_decode_url);
    if selected_prefill >= 0 {
        let p_srv = target_service.servers[selected_prefill];
        let d_srv = target_service.servers[selected_decode];
        let p_wi = find_inference_worker_index(cfg, cfg_str(cfg, p_srv.unit_id));
        let d_wi = find_inference_worker_index(cfg, cfg_str(cfg, d_srv.unit_id));
        return DistributedPlan {
            prefill_url: h2_owned_bytes(cfg_str(cfg, p_srv.url)), decode_url: h2_owned_bytes(cfg_str(cfg, d_srv.url)),
            prefill_epoch: h2_owned_bytes(cfg_str(cfg, cfg.inference_workers[p_wi].worker_epoch)),
            decode_epoch: h2_owned_bytes(cfg_str(cfg, cfg.inference_workers[d_wi].worker_epoch)),
            prefill_profile: h2_owned_bytes(cfg_str(cfg, cfg.inference_workers[p_wi].profile_sha256)),
            decode_profile: h2_owned_bytes(cfg_str(cfg, cfg.inference_workers[d_wi].profile_sha256)),
            auth_headers: h2_owned_bytes(authorization), ca_file: h2_owned_bytes(cfg_str(cfg, target_service.tls_ca_file)),
            timeout_ms: target_service.sched_dist_timeout_ms, ..
        };
    } else if prefill.len > 0 && decode.len > 0 {
        let profile = cfg_str(cfg, target_service.dist_profile_sha256);
        return DistributedPlan { prefill_url: h2_owned_bytes(prefill), decode_url: h2_owned_bytes(decode),
            prefill_profile: h2_owned_bytes(profile), decode_profile: h2_owned_bytes(profile),
            ca_file: h2_owned_bytes(cfg_str(cfg, target_service.tls_ca_file)),
            fallback: target_service.dist_fallback_to_unified && target_service.server_count > 0, .. };
    }
    return DistributedPlan { .. };
}

fn execute_edge_forward(downstream: Transport, capture_only: bool, req: HttpMessage&, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&,
    out_resp: HttpMessage&, out_extra_resp_hdrs: u8[>..]&, h2_stream_id: u64, out_streamed: bool&,
    up_pool: UpstreamPool&, h2_conn: H2Connection?, forwarding: EdgeForwarding&, http1_relay: Http1Relay? = null,
    distributed_fallback: bool = false,
) -> bool {
    var client = downstream;
    client.head_response = bytes_eq(msg_str(req, req.method), "HEAD");
    let svc_idx = forwarding.service;
    let rt_idx = forwarding.route;
    let rt = cfg.routers[rt_idx];
    let svc_name = cfg_str(cfg, cfg.services[svc_idx].name);
    let start_us = forwarding.started;
    let method = msg_str(req, req.method);
    let path = msg_str(req, req.path);
    let eff_path = msg_str(req, forwarding.path);
    let extra_req_hdrs = msg_str(req, forwarding.request_headers);
    let tenant_lbl = msg_str(req, forwarding.tenant);
    let project_lbl = msg_str(req, forwarding.project);
    let env_lbl = msg_str(req, forwarding.environment);
    let subject_lbl = msg_str(req, forwarding.subject);
    let op = msg_str(req, forwarding.operation);
    let target_urn = msg_str(req, forwarding.resource);
    let tpm_key = msg_str(req, forwarding.tpm_key);
    let tpm_reserved = forwarding.tpm_reserved;
    let maas_model = msg_str(req, forwarding.model);
    let maas_cache_key = msg_str(req, forwarding.cache_key);
    let mcp_key32 = msg_str(req, forwarding.mcp_key);
    let mcp_pinned_be = msg_str(req, forwarding.mcp_backend);
    let mcp_active = forwarding.mcp_active;
    let maas_stream = forwarding.maas_stream;
    let metered = forwarding.maas;
    let cb_mw_idx = forwarding.circuit_breaker;
    let cb_enabled = cb_mw_idx >= 0;
    let cb_thresh = forwarding.circuit_threshold;
    let cb_rec_ms = forwarding.circuit_recovery_ms;
    let retry_max = forwarding.retry_max;
    let retry_backoff_ms = forwarding.retry_backoff_ms;
    let retry_fixed_interval = forwarding.retry_fixed_interval;
    let compress_enabled = forwarding.compress;
    let compress_min = forwarding.compress_min;
    let compress_lvl = forwarding.compress_level;
    var tmp_status: i32 = 0;
    var affinity_key: u8[>..] = [];
    var target_svc_idx = forwarding.target;
    var conc_acquired = forwarding.concurrency_acquired;

    if !distributed_fallback && forwarding.phase <= EDGE_WAIT_SERVICE {
        if cfg.services[svc_idx].container_concurrency > 0 && !conc_acquired {
            let svc = cfg.services[svc_idx];
            let capacity = service_concurrency_capacity(mw_state, cfg, svc);
            var acquired = false;
            if h2_conn {
                acquired = forwarding.phase == 0 && concurrency_try_acquire(mw_state, svc_name, capacity, now_unix_us());
                if !acquired && forwarding.phase == 0 && svc.max_queue_ms > 0 && service_wait_enter(mw_state, svc_name) {
                    if h2_park_admission(h2_conn, req, out_extra_resp_hdrs, forwarding, EDGE_WAIT_SERVICE,
                        clamp(svc.max_queue_ms, 0, 10000)) { return true; }
                    service_wait_leave(mw_state, svc_name);
                }
            } else if http1_relay && !capture_only {
                acquired = forwarding.phase == 0 && concurrency_try_acquire(mw_state, svc_name, capacity, now_unix_us());
                if !acquired && forwarding.phase == 0 && svc.max_queue_ms > 0 && service_wait_enter(mw_state, svc_name) {
                    http1_park_forward(http1_relay, req, forwarding, out_extra_resp_hdrs, EDGE_WAIT_SERVICE, svc_name,
                        capacity, clamp(svc.max_queue_ms, 0, 10000));
                    return true;
                }
            } else {
                acquired = concurrency_acquire_wait(mw_state, svc_name, capacity, cfg, svc, now_unix_us());
            }
            if !acquired {
                if tpm_reserved > 0 { token_limit_reconcile(mw_state, tpm_key, -tpm_reserved, forwarding.tpm_at); }
                stats.rejected_requests += 1;
                return respond_edge_json_metric(client, capture_only, req.keep_alive, 503, "{\"error\":{\"code\":\"concurrency_limit_exceeded\",\"message\":\"service concurrency limit reached\"}}", out_resp, tmp_status, stats, start_us);
            }
            conc_acquired = true;
            forwarding.concurrency_acquired = true;
        }

        // Static Object Service path (serves directly with bounded LRU cache & SHA-256 manifest verification)
        let static_root = cfg_str(cfg, cfg.services[svc_idx].static_root);
        if static_root.len > 0 {
            var s_status = static_serve_request_ex(
                static_root,
                cfg_str(cfg, cfg.services[svc_idx].spa_fallback),
                cfg_str(cfg, cfg.services[svc_idx].static_manifest),
                cfg.services[svc_idx].static_cache_max_bytes,
                mw_state,
                eff_path,
                req,
                out_resp,
                cfg.services[svc_idx].static_precompressed,
            );
            if compress_enabled {
                let _ = maybe_compress_response(req, out_resp, compress_min, compress_lvl, out_extra_resp_hdrs);
                s_status = out_resp.status_code;
            }
            let s_bytes = msg_str(out_resp, out_resp.body).len;
            if s_status >= 500 {
                stats.upstream_errors += 1;
            } else if s_status >= 400 {
                stats.rejected_requests += 1;
            } else {
                stats.proxied_requests += 1;
            }
            stats_record_response(stats, s_status, now_unix_us() - start_us);
            if !usage_spool_record_tokens(spool, tenant_lbl, project_lbl, env_lbl, op, target_urn, s_bytes, s_status, 0, 0) {
                write_stderr("kgateway: failed to persist usage record\n");
            }
            write_access_log(
                cfg, method, path, s_status, now_unix_us() - start_us, s_bytes,
                resolve_client_ip(req), cfg_str(cfg, rt.name), svc_name, out_extra_resp_hdrs, 0, 0,
            );
            if conc_acquired { concurrency_release(mw_state, svc_name, now_unix_us()); }
            if capture_only { return true; }
            return http_write_raw_response(client, out_resp, out_extra_resp_hdrs, req.keep_alive);
        }

        if is_grpc_request(req) {
            var g_trailers: u8[>..] = [];
            var g_status: i32 = 502;
            var g_bytes: i64 = 0;
            let ip = resolve_client_ip(req);
            var g_ok = false;
            if h2_conn && h2_relay_has_capacity(h2_conn) &&
                (h2_conn.state.relay_retry_bytes == 0 || h2_conn.state.relay_retry_bytes + req.body.len <= H2_MAX_REQUEST_BYTES) {
                let state = h2_conn.state;
                let account = h2_relay_store_account(state, svc_idx, rt_idx, start_us, conc_acquired, method, path, ip,
                    tenant_lbl, project_lbl, env_lbl, op, target_urn, out_extra_resp_hdrs);
                if h2_start_grpc_connect(up_pool.revision, up_pool.http_workers, h2_conn, cfg, balancer, account, req, eff_path, extra_req_hdrs, out_resp, g_status) {
                    return true;
                }
                h2_relay_free_account(state, account);
            } else {
                g_ok = grpc_forward_h2c_ex(cfg, balancer, svc_idx, req, eff_path, extra_req_hdrs, out_extra_resp_hdrs,
                    client, h2_stream_id, out_resp, g_trailers, g_status, g_bytes, out_streamed, h2_conn);
            }
            record_relay_outcome(cfg, mw_state, spool, stats, svc_name, cfg_str(cfg, rt.name), start_us, conc_acquired,
                g_status, g_bytes, g_ok, method, path, ip, tenant_lbl, project_lbl, env_lbl, op, target_urn, out_extra_resp_hdrs);
            if out_streamed || capture_only { return true; }
            if g_trailers.len > 0 { out_extra_resp_hdrs.append(g_trailers); }
            return http_write_raw_response(client, out_resp, out_extra_resp_hdrs, req.keep_alive);
        }

        // Async fire-and-forget traffic mirroring (<= 8MB body, percentage sampled)
        if rt.mirror_service.len > 0 && rt.mirror_percent > 0 && msg_str(req, req.body).len <= 8 * 1024 * 1024 {
            if mirror_sample(mw_state, rt.mirror_percent, rt_idx) {
                let m_svc_idx = find_service_index(cfg, cfg_str(cfg, rt.mirror_service));
                if m_svc_idx >= 0 && cfg.services[m_svc_idx].server_count > 0 {
                    let m_url_base = cfg_str(cfg, cfg.services[m_svc_idx].servers[0].url);
                    let _, _, _, mbp = parse_url_parts(m_url_base);
                    var m_url: u8[>..] = [];
                    m_url.append(m_url_base);
                    if ends_with(m_url, "/") && eff_path.len > 0 && eff_path[0] == '/' {
                        m_url.pop();
                    }
                    if mbp.len <= 1 {
                        m_url.append(eff_path);
                    } else {
                        m_url.append(eff_path);
                    }
                    let qm = msg_str(req, req.query);
                    if qm.len > 0 {
                        m_url.push('?');
                        m_url.append(qm);
                    }
                    var mhdrs: u8[>..] = [];
                    mhdrs.append("X-Kense-Shadow: 1\r\n");
                    for i in req.h_names.len {
                        let hn = msg_str(req, req.h_names[i]);
                        if ascii_eq_ignore_case(hn, "Host") || ascii_eq_ignore_case(hn, "Content-Length") || ascii_eq_ignore_case(hn, "Connection") || ascii_eq_ignore_case(hn, "Transfer-Encoding") {
                            continue;
                        }
                        mhdrs.append(hn);
                        mhdrs.append(": ");
                        mhdrs.append(msg_str(req, req.h_vals[i]));
                        mhdrs.append("\r\n");
                    }
                    if extra_req_hdrs.len > 0 { mhdrs.append(extra_req_hdrs); }
                    var mbody: u8[>..] = [];
                    mbody.append(msg_str(req, req.body));
                    var mmeth: u8[>..] = [];
                    mmeth.append(method);
                    var mca: u8[>..] = [];
                    mca.append(cfg_str(cfg, cfg.services[m_svc_idx].tls_ca_file));
                    if !mirror_enqueue(MirrorJob {
                        url: copy(m_url),
                        method: copy(mmeth),
                        hdrs: copy(mhdrs),
                        body: copy(mbody),
                        ca_file: copy(mca),
                    }) {
                        if clock_ns() >= mw_state.next_mirror_warning {
                            write_stderr("kgateway: mirror queue full, sampled request dropped\n");
                            mw_state.next_mirror_warning = clock_ns() + 1000000000;
                        }
                    }
                }
            }
        }

        if mcp_pinned_be.len > 0 {
            affinity_key.append("url:");
            affinity_key.append(mcp_pinned_be);
        } else if maas_cache_key.len > 0 {
            affinity_key.append(maas_cache_key);
        } else {
            let ak_h, has_ak = msg_header(req, "X-Kense-Affinity-Key");
            if has_ak && trim_ascii(ak_h).len > 0 {
                affinity_key.append(trim_ascii(ak_h));
            } else if maas_model.len > 0 {
                let st_str = cfg_str(cfg, cfg.services[svc_idx].strategy);
                if bytes_eq(st_str, "consistent_hash") || bytes_eq(st_str, "prefix_affinity") {
                    affinity_key.append(maas_model);
                }
            }
        }

        if cfg.services[svc_idx].revision_count > 0 {
            var rev_name: u8[>..] = [];
            let r_svc = revision_select_service(cfg, svc_idx, mw_state.revision_seq, rev_name);
            mw_state.revision_seq += 1;
            if r_svc >= 0 {
                target_svc_idx = r_svc;
                out_extra_resp_hdrs.append("X-Kense-Revision: ");
                out_extra_resp_hdrs.append(rev_name);
                out_extra_resp_hdrs.append("\r\n");
            }
        }

        forwarding.target = target_svc_idx;
    } else {
        affinity_key.append(msg_str(req, forwarding.affinity));
    }

    if !distributed_fallback && forwarding.phase <= EDGE_WAIT_SCALING {
        // Scale-from-zero request buffering (takes precedence) or automatic failover when zero healthy backends
        let box_backend = box_scale_active(cfg, target_svc_idx);
        if forwarding.phase != EDGE_WAIT_SCALING && box_backend &&
            box_refresh_backends(cfg, balancer, mw_state.rl_db, target_svc_idx) { upstream_pool_close_all(up_pool); }
        if forwarding.phase == EDGE_WAIT_SCALING || ((box_backend || cfg.services[target_svc_idx].server_count > 0) &&
            service_healthy_backend_count(balancer, cfg, target_svc_idx) == 0) {
            if cfg.services[target_svc_idx].buffer_enabled {
                var brc: i32 = forwarding.admission_status;
                if forwarding.phase != EDGE_WAIT_SCALING {
                    if h2_conn {
                        let service = cfg.services[target_svc_idx];
                        var key: u8[>..] = [];
                        scale_buffer_key(cfg, target_svc_idx, key);
                        let capacity = if service.buffer_size > 0 { service.buffer_size } else { 100 };
                        brc = 503;
                        if concurrency_try_acquire(mw_state, key, capacity, now_unix_us()) {
                            if h2_park_admission(h2_conn, req, out_extra_resp_hdrs, forwarding, EDGE_WAIT_SCALING,
                                scale_buffer_timeout_ms(service), affinity_key) { return true; }
                            concurrency_release(mw_state, key, now_unix_us());
                        }
                    } else {
                        brc = scale_buffer_wait(cfg, balancer, mw_state, target_svc_idx);
                    }
                }
                if brc != 200 {
                    if tpm_reserved > 0 { token_limit_reconcile(mw_state, tpm_key, -tpm_reserved, forwarding.tpm_at); }
                    if conc_acquired { concurrency_release(mw_state, svc_name, now_unix_us()); }
                    if brc == 504 {
                        stats.upstream_errors += 1;
                        return respond_edge_json_metric(client, capture_only, req.keep_alive, 504, "{\"error\":{\"code\":\"scale_buffer_timeout\",\"message\":\"Backend scale-up timed out\"}}", out_resp, tmp_status, stats, start_us);
                    }
                    stats.rejected_requests += 1;
                    if brc == -503 {
                        return respond_edge_json_metric(client, capture_only, req.keep_alive, 503, "{\"error\":{\"code\":\"gateway_shutting_down\",\"message\":\"Gateway shutting down\"}}", out_resp, tmp_status, stats, start_us);
                    }
                    return respond_edge_json_metric(client, capture_only, req.keep_alive, 503, "{\"error\":{\"code\":\"scale_buffer_full\",\"message\":\"Request buffer full\"}}", out_resp, tmp_status, stats, start_us);
                }
                if box_backend { upstream_pool_close_all(up_pool); }
                out_extra_resp_hdrs.append("X-Kense-Buffered: 1\r\n");
            } else if cfg.services[target_svc_idx].failover_service.len > 0 {
                let fo_idx = find_service_index(cfg, cfg_str(cfg, cfg.services[target_svc_idx].failover_service));
                if fo_idx >= 0 && fo_idx != target_svc_idx {
                    target_svc_idx = fo_idx;
                    out_extra_resp_hdrs.append("X-Kense-Failover: 1\r\n");
                }
            }
        }

        forwarding.target = target_svc_idx;
    }

    var pool_acquired = forwarding.pool_acquired;
    var sched_svc_name: u8[>..] = [];
    sched_svc_name.append(cfg_str(cfg, cfg.services[target_svc_idx].name));
    var selected_prefill: i64 = -1;
    var selected_decode: i64 = -1;
    var authorization: u8[>..] = [];

    if !distributed_fallback && cfg.services[target_svc_idx].sched_enabled && metered && maas_model.len > 0 {
        let svc = cfg.services[target_svc_idx];
        var pool_rc: i32 = forwarding.admission_status;
        if forwarding.phase != EDGE_WAIT_INFERENCE {
            if h2_conn {
                pool_rc = inference_pool_begin(mw_state, sched_svc_name, svc.sched_max_concurrent, svc.sched_max_queued);
                if pool_rc == 2 {
                    if h2_park_admission(h2_conn, req, out_extra_resp_hdrs, forwarding, EDGE_WAIT_INFERENCE,
                        clamp(svc.sched_queue_timeout_ms, 1, 300000), affinity_key) { return true; }
                    inference_pool_release_queue(mw_state, sched_svc_name);
                    pool_rc = 1;
                }
            } else if http1_relay && !capture_only {
                pool_rc = inference_pool_begin(mw_state, sched_svc_name, svc.sched_max_concurrent, svc.sched_max_queued);
                if pool_rc == 2 {
                    http1_park_forward(http1_relay, req, forwarding, out_extra_resp_hdrs, EDGE_WAIT_INFERENCE, sched_svc_name,
                        svc.sched_max_concurrent, svc.sched_queue_timeout_ms, affinity_key);
                    return true;
                }
            } else {
                pool_rc = inference_pool_admit(mw_state, sched_svc_name, svc.sched_max_concurrent,
                    svc.sched_max_queued, svc.sched_queue_timeout_ms);
            }
        }
        if pool_rc != 0 {
            if tpm_reserved > 0 { token_limit_reconcile(mw_state, tpm_key, -tpm_reserved, forwarding.tpm_at); }
            if conc_acquired { concurrency_release(mw_state, svc_name, now_unix_us()); }
            stats.rejected_requests += 1;
            let pbody: const u8[:] = if pool_rc == 1 {
                "{\"error\":{\"message\":\"Inference pool queue is full.\",\"type\":\"rate_limit_error\",\"param\":null,\"code\":\"pool_queue_full\"}}"
            } else {
                "{\"error\":{\"message\":\"Inference pool queue deadline elapsed.\",\"type\":\"rate_limit_error\",\"param\":null,\"code\":\"pool_queue_timeout\"}}"
            };
            return respond_edge_json_hdrs(
                client, capture_only, req.keep_alive, 429, pbody, "retry-after: 1\r\n",
                out_resp, tmp_status, stats, start_us,
            );
        }
        pool_acquired = true;

        var routing_key: u8[>..] = [];
        var rk_pos = find_bytes(extra_req_hdrs, "\r\nx-request-id: ");
        var rk_start: i64 = -1;
        if rk_pos >= 0 {
            rk_start = rk_pos + 16;
        } else if starts_with(extra_req_hdrs, "x-request-id: ") {
            rk_start = 14;
        }
        if rk_start >= 0 {
            var rk_end = rk_start;
            while rk_end < extra_req_hdrs.len && extra_req_hdrs[rk_end] != '\r' && extra_req_hdrs[rk_end] != '\n' {
                rk_end++;
            }
            routing_key.append(trim_ascii(extra_req_hdrs[rk_start..rk_end]));
        }
        if routing_key.len == 0 {
            let _ = uuid_v4(routing_key);
        }

        let sched_now_us = now_unix_us();
        let sched_ph = cfg_str(cfg, cfg.services[target_svc_idx].sched_phase);
        if bytes_eq(sched_ph, "decode") {
            var p_bi: i64 = -1;
            var d_bi: i64 = -1;
            var key_val: u8[>..] = [];
            let has_pair = inference_select_worker_pair(cfg, balancer, target_svc_idx, sched_now_us, routing_key, maas_cache_key, p_bi, d_bi);
            let env_name = cfg_str(cfg, cfg.services[target_svc_idx].sched_dist_api_key_env);
            let has_env = env_name.len > 0 && env(env_name, key_val) && key_val.len > 0;
            if !has_pair || !has_env {
                if pool_acquired { inference_pool_release(mw_state, sched_svc_name); }
                if tpm_reserved > 0 { token_limit_reconcile(mw_state, tpm_key, -tpm_reserved, forwarding.tpm_at); }
                if conc_acquired { concurrency_release(mw_state, svc_name, now_unix_us()); }
                stats.rejected_requests += 1;
                return respond_edge_json_metric(
                    client, capture_only, req.keep_alive, 503,
                    "{\"error\":{\"message\":\"Inference authorization is temporarily unavailable.\",\"type\":\"server_error\",\"param\":null,\"code\":\"authorization_unavailable\"}}",
                    out_resp, tmp_status, stats, start_us,
                );
            }
            selected_prefill = p_bi;
            selected_decode = d_bi;
            authorization.append("Authorization: Bearer ");
            authorization.append(key_val);
            authorization.append("\r\n");
        } else {
            let picked_bi = inference_select_worker(cfg, balancer, target_svc_idx, sched_now_us, routing_key, maas_cache_key);
            if picked_bi < 0 {
                if pool_acquired { inference_pool_release(mw_state, sched_svc_name); }
                if tpm_reserved > 0 { token_limit_reconcile(mw_state, tpm_key, -tpm_reserved, forwarding.tpm_at); }
                if conc_acquired { concurrency_release(mw_state, svc_name, now_unix_us()); }
                stats.rejected_requests += 1;
                return respond_edge_json_metric(
                    client, capture_only, req.keep_alive, 503,
                    "{\"error\":{\"message\":\"Inference authorization is temporarily unavailable.\",\"type\":\"server_error\",\"param\":null,\"code\":\"authorization_unavailable\"}}",
                    out_resp, tmp_status, stats, start_us,
                );
            }
            affinity_key.clear();
            affinity_key.append("url:");
            affinity_key.append(cfg_str(cfg, cfg.services[target_svc_idx].servers[picked_bi].url));
        }
    }

    var out_status: i32 = 200;
    var out_bytes: i64 = 0;
    var sse_tail: u8[>..] = [];
    var pool_hit = false;
    var keep = false;
    var dist_handled = false;
    // Compression appends the encoded body to the arena. Retain the source
    // span for accounting, even if the buffer moves.
    var original_body = Span { .. };
    // A health-based choice before dispatch is safe even for POST. After
    // sending any bytes, the retry/fallback path remains idempotent-only.
    if !distributed_fallback && !pool_acquired && !mcp_active && !req.is_websocket &&
        cfg.services[target_svc_idx].server_count > 0 && cfg.services[target_svc_idx].fallback_service.len > 0 &&
        !cfg.services[target_svc_idx].sched_enabled && cfg.services[target_svc_idx].dist_prefill_url.len == 0 {
        var available = false;
        var now_us: i64 = 0;
        for index in cfg.services[target_svc_idx].server_count {
            if balancer_maybe_recover_lazy(balancer.services[target_svc_idx].backends[index], now_us) {
                available = true;
                break;
            }
        }
        if !available {
            let backup = find_service_index(cfg, cfg_str(cfg, cfg.services[target_svc_idx].fallback_service));
            if backup >= 0 && backup != target_svc_idx && cfg.services[backup].server_count > 0 {
                target_svc_idx = backup;
                out_extra_resp_hdrs.append("X-Kense-Fallback: 1\r\n");
            }
        }
    }
    let target_service = cfg.services[target_svc_idx];
    let distribution = if distributed_fallback { DistributedPlan { .. } }
        else { edge_distributed_plan(cfg, target_service, selected_prefill, selected_decode, authorization) };
    let dist_deadline = timeout_deadline_ns(clock_ns(), target_service.stream_total_timeout_ms);
    let fb_svc_name = cfg_str(cfg, cfg.services[target_svc_idx].fallback_service);
    let fb_svc_idx = if fb_svc_name.len > 0 { find_service_index(cfg, fb_svc_name) } else { -1 };
    let has_fallback = is_idempotent_http_method(method) && fb_svc_idx >= 0 && fb_svc_idx != target_svc_idx && cfg.services[fb_svc_idx].server_count > 0;
    let can_retry = retry_max > 0 && is_idempotent_http_method(method);
    let need_compress_buf = compress_enabled && !req.is_websocket && !maas_stream;
    let need_fb_buf = has_fallback && !req.is_websocket && !maas_stream;
    let need_mcp_buf = mcp_active && !req.is_websocket && !maas_stream;
    let buffer_http = can_retry || need_compress_buf || need_fb_buf || need_mcp_buf;
    var mcp_backend: u8[>..] = [];
    if need_mcp_buf {
        mcp_backend.append(if mcp_pinned_be.len > 0 {
            mcp_pinned_be
        } else if cfg.services[target_svc_idx].server_count > 0 {
            cfg_str(cfg, cfg.services[target_svc_idx].servers[0].url)
        } else { svc_name });
    }
    if h2_conn && !req.is_websocket && h2_relay_has_capacity(h2_conn) {
        var account = h2_relay_store_account(h2_conn.state, svc_idx, rt_idx, start_us, conc_acquired,
            method, path, resolve_client_ip(req), tenant_lbl, project_lbl, env_lbl, op, target_urn, out_extra_resp_hdrs);
        account.circuit_breaker = if cb_enabled { cb_mw_idx } else { -1 };
        account.circuit_threshold = cb_thresh;
        account.circuit_recovery_ms = cb_rec_ms;
        if tpm_reserved > 0 {
            account.tpm_key = h2_store_request_bytes(h2_conn.state, tpm_key);
            account.tpm_reserved = tpm_reserved;
            account.tpm_at = forwarding.tpm_at;
        }
        if pool_acquired { account.inference_pool_service = target_svc_idx; }
        let options = H2HttpRouteOptions { retries: if can_retry { retry_max } else { 0 },
            backoff_ms: retry_backoff_ms, fixed_interval: retry_fixed_interval, fallback_service: if buffer_http && has_fallback { fb_svc_idx } else { -1 },
            relay_http_body: !buffer_http && !metered,
            compression: if need_compress_buf { choose_compression_encoding(req) } else { 0 },
            compression_min: compress_min, compression_level: compress_lvl, meter_tokens: metered, ..
        };
        var session = H2McpSigning { .. };
        if need_mcp_buf {
            session = h2_store_mcp_signing(h2_conn.state, mcp_key32, subject_lbl, eff_path, mcp_backend, forwarding.mcp_ttl);
        }
        if h2_start_http_exchange(h2_conn, target_svc_idx, account, req,
            eff_path, extra_req_hdrs, affinity_key, options, session, copy(distribution), dist_deadline) { return true; }
        h2_free_mcp_signing(h2_conn.state, session);
        h2_relay_free_account(h2_conn.state, account);
    }
    if distribution.prefill_url.len > 0 {
        var relay = DistributedRelay { client: client, stream: h2_stream_id, connection: h2_conn,
            tail: sse_tail, keep_alive: req.keep_alive, enabled: !capture_only, .. };
        let distributed_http1 = http1_relay && !capture_only;
        if distributed_http1 && http1_relay {
            let compression = if need_compress_buf { choose_compression_encoding(req) } else { 0 };
            if http1_start_distributed(http1_relay, client, distribution, eff_path, msg_str(req, req.body),
                out_extra_resp_hdrs, req.keep_alive, compression, compress_min, compress_lvl, dist_deadline) {
                http1_save_forward_account(http1_relay, req, forwarding, out_extra_resp_hdrs, target_svc_idx, conc_acquired, pool_acquired, sched_svc_name);
                if distribution.fallback {
                    var retry_forwarding = copy(forwarding);
                    retry_forwarding.target = target_svc_idx;
                    retry_forwarding.concurrency_acquired = conc_acquired;
                    retry_forwarding.pool_acquired = pool_acquired;
                    retry_forwarding.affinity = arena_push(req.buf, affinity_key);
                    http1_save_queued_request(req, http1_relay.wire);
                    http1_relay.state.distributed.forwarding = retry_forwarding;
                }
                return true;
            }
        }
        let dist_ok = !distributed_http1 && !h2_conn && distributed_execute_inference(distribution, eff_path, msg_str(req, req.body),
            out_resp, out_extra_resp_hdrs, dist_deadline, 0, relay);
        if relay.started {
            dist_handled = true;
            out_streamed = true;
            out_status = out_resp.status_code;
            out_bytes = relay.sent;
            keep = dist_ok && req.keep_alive;
        } else if dist_ok {
            dist_handled = true;
            out_status = out_resp.status_code;
            out_bytes = msg_str(out_resp, out_resp.body).len;
            original_body = out_resp.body;
            if need_compress_buf && maybe_compress_response(req, out_resp, compress_min, compress_lvl, out_extra_resp_hdrs) {
                out_bytes = msg_str(out_resp, out_resp.body).len;
            }
            if !capture_only {
                keep = http_write_raw_response(client, out_resp, out_extra_resp_hdrs, req.keep_alive) && req.keep_alive;
            }
        } else if !h2_conn && distribution.fallback {
            msg_reset(out_resp);
            out_extra_resp_hdrs.append(H2_HTTP_FALLBACK_HEADER);
        } else {
            dist_handled = true;
            out_status = if h2_conn { 503 } else { 502 };
            set_json_msg(out_resp, out_status, DISTRIBUTED_ERROR_JSON);
            out_bytes = msg_str(out_resp, out_resp.body).len;
            if !capture_only {
                keep = http_write_raw_response(client, out_resp, out_extra_resp_hdrs, req.keep_alive) && req.keep_alive;
            }
        }
    }
    if !dist_handled {
        // Dispatch ordinary H3 requests on the asynchronous origin path. A
        // delayed header must not hold the worker serving other QUIC streams.
        if http1_relay && (!capture_only || (http1_relay.h3_stream != 0 && !buffer_http && !req.is_websocket)) {
            let options = H2HttpRouteOptions { retries: if can_retry { retry_max } else { 0 },
                backoff_ms: retry_backoff_ms, fixed_interval: retry_fixed_interval,
                fallback_service: if buffer_http && has_fallback { fb_svc_idx } else { -1 },
                relay_http_body: (http1_relay.h3_stream != 0 || bytes_eq(msg_str(req, req.version), "HTTP/1.1")) &&
                    !req.is_websocket && !maas_stream && !metered,
                compression: if need_compress_buf { choose_compression_encoding(req) } else { 0 },
                compression_min: compress_min, compression_level: compress_lvl, meter_tokens: metered, ..
            };
            if http1_start_upstream(http1_relay, client, req, target_svc_idx,
                eff_path, extra_req_hdrs, affinity_key, options, buffer_http) {
                http1_save_forward_account(http1_relay, req, forwarding, out_extra_resp_hdrs, target_svc_idx, conc_acquired, pool_acquired, sched_svc_name);
                if need_mcp_buf {
                    var signing = H2McpSigning { subject: arena_push(http1_relay.metadata, subject_lbl),
                        path: arena_push(http1_relay.metadata, eff_path), backend: arena_push(http1_relay.metadata, mcp_backend),
                        ttl: forwarding.mcp_ttl, .. };
                    signing.key.append(mcp_key32);
                    http1_relay.state.http.signing = signing;
                }
                return true;
            }
        }
        if buffer_http {
            let total_tries = if can_retry { retry_max + 1 } else { 1 };
            for try_i in total_tries {
                keep = forward_request_impl_ex(
                    cfg, balancer, target_svc_idx, req, eff_path, extra_req_hdrs, out_extra_resp_hdrs,
                    client, true, out_resp, out_status, out_bytes, h2_stream_id, out_streamed,
                    up_pool, affinity_key, sse_tail, pool_hit, false, h2_conn,
                );
                if pool_hit { stats.upstream_pool_hits += 1; }
                let retryable = can_retry && is_retryable_upstream_status(out_status) && !out_streamed;
                if !retryable || try_i + 1 >= total_tries { break; }
                if retry_backoff_ms > 0 {
                    sleep_ms(retry_backoff_ms * (if retry_fixed_interval { 1 } else { try_i + 1 }));
                }
            }
            if has_fallback && is_retryable_upstream_status(out_status) && !out_streamed {
                var fb_hit = false;
                keep = forward_request_impl_ex(
                    cfg, balancer, fb_svc_idx, req, eff_path, extra_req_hdrs, out_extra_resp_hdrs,
                    client, true, out_resp, out_status, out_bytes, h2_stream_id, out_streamed,
                    up_pool, affinity_key, sse_tail, fb_hit, false, h2_conn,
                );
                if fb_hit { stats.upstream_pool_hits += 1; }
                out_extra_resp_hdrs.append("X-Kense-Fallback: 1\r\n");
            }
            if need_mcp_buf && !out_streamed {
                mcp_sign_response_session(out_resp, mcp_key32, subject_lbl, tenant_lbl, project_lbl, env_lbl,
                    target_urn, eff_path, mcp_backend, forwarding.mcp_ttl);
            }
            original_body = out_resp.body;
            if need_compress_buf && !out_streamed {
                if maybe_compress_response(req, out_resp, compress_min, compress_lvl, out_extra_resp_hdrs) {
                    out_bytes = msg_str(out_resp, out_resp.body).len;
                }
            }
            if !capture_only && !out_streamed {
                keep = http_write_raw_response(client, out_resp, out_extra_resp_hdrs, req.keep_alive && out_resp.status_code != 101)
                    && req.keep_alive && out_resp.status_code != 101;
            }
        } else {
            let ordinary_http = if h2_conn || (http1_relay && http1_relay.h3_stream != 0) { true }
                else { !capture_only && bytes_eq(msg_str(req, req.version), "HTTP/1.1") };
            let relay_http_body = ordinary_http && !req.is_websocket && !maas_stream && !metered;
            keep = forward_request_impl_ex(
                cfg, balancer, target_svc_idx, req, eff_path, extra_req_hdrs, out_extra_resp_hdrs,
                client, capture_only, out_resp, out_status, out_bytes, h2_stream_id, out_streamed,
                up_pool, affinity_key, sse_tail, pool_hit, relay_http_body, h2_conn, -1, null, http1_relay,
            );
            if http1_relay && http1_relay.state.active {
                http1_save_forward_account(http1_relay, req, forwarding, out_extra_resp_hdrs, target_svc_idx, conc_acquired, pool_acquired, sched_svc_name);
                return keep;
            }
            if pool_hit { stats.upstream_pool_hits += 1; }
        }
    }
    if cb_enabled && cb_mw_idx >= 0 {
        let cb_name = cfg_str(cfg, cfg.middlewares[cb_mw_idx].name);
        cb_record_outcome(mw_state, cb_name, out_status < 500, cb_thresh, cb_rec_ms, now_unix_us());
    }
    if out_status >= 500 {
        stats.upstream_errors += 1;
    } else {
        stats.proxied_requests += 1;
    }
    stats_record_response(stats, out_status, now_unix_us() - start_us);
    var p_toks: i64 = 0;
    var c_toks: i64 = 0;
    if metered {
        if out_streamed {
            let _ = openai_extract_usage_tokens(sse_tail, p_toks, c_toks);
        } else {
            let source = if original_body.len > 0 { original_body } else { out_resp.body };
            let _ = openai_extract_usage_tokens(msg_str(out_resp, source), p_toks, c_toks);
        }
        settle_maas_tokens(mw_state, stats, tpm_key, tpm_reserved, out_status, p_toks, c_toks, forwarding.tpm_at);
    }
    if !usage_spool_record_tokens(spool, tenant_lbl, project_lbl, env_lbl, op, target_urn, out_bytes, out_status, p_toks, c_toks) {
        write_stderr("kgateway: failed to persist usage record\n");
    }
    write_access_log(
        cfg, method, path, out_status, now_unix_us() - start_us, out_bytes,
        resolve_client_ip(req), cfg_str(cfg, rt.name), svc_name, out_extra_resp_hdrs, p_toks, c_toks,
    );
    if conc_acquired { concurrency_release(mw_state, svc_name, now_unix_us()); }
    if pool_acquired { inference_pool_release(mw_state, sched_svc_name); }
    return keep;
}

fn execute_edge_request(
    client: Transport,
    capture_only: bool,
    req: HttpMessage&,
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    out_resp: HttpMessage&,
    out_extra_resp_hdrs: u8[>..]&,
) -> bool {
    var dummy_streamed = false;
    var dummy_pool = UpstreamPool { .. };
    defer upstream_pool_close_all(dummy_pool);
    return execute_edge_request_ex(client, capture_only, req, cfg, balancer, mw_state, pa, spool, stats, out_resp, out_extra_resp_hdrs, 0, dummy_streamed, dummy_pool);
}

fn handle_edge_http_request_with_resp(
    client: Transport,
    req: HttpMessage&,
    resp: HttpMessage&,
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    up_pool: UpstreamPool&,
    http1_relay: Http1Relay? = null,
) -> bool {
    defer msg_reset(resp);
    var dummy_hdrs: u8[>..] = [];
    var dummy_streamed = false;
    return execute_edge_request_ex(client, false, req, cfg, balancer, mw_state, pa, spool, stats, resp, dummy_hdrs, 0, dummy_streamed, up_pool, null, http1_relay);
}

fn handle_edge_http_request_ex(
    client: Transport,
    req: HttpMessage&,
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    up_pool: UpstreamPool&,
    http1_relay: Http1Relay? = null,
) -> bool {
    var dummy_resp = HttpMessage { .. };
    return handle_edge_http_request_with_resp(client, req, dummy_resp, cfg, balancer, mw_state, pa, spool, stats, up_pool, http1_relay);
}

fn handle_edge_http_request(
    client: Transport,
    req: HttpMessage&,
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
) -> bool {
    var dummy_pool = UpstreamPool { .. };
    defer upstream_pool_close_all(dummy_pool);
    return handle_edge_http_request_ex(client, req, cfg, balancer, mw_state, pa, spool, stats, dummy_pool);
}

struct EdgeWorkerInbox {
    jobs: channel::ByteChannel,
    reader: i64,
    writer: i64,
}

struct EdgeWorkerInit {
    sweep_shared: bool,
    inbox: EdgeWorkerInbox,
    shared_stats: u64,
    tunnels: TunnelInbox[],
    policy_reader: u64,
    runtime_db_path: u8[],
    acme_runtime: u64 = 0,
    wakeup: i64,
    upstream_cache: u64,
    http_workers: channel::Channel<H2HttpWorkerSlot>,
    volatile_policy_db: u64,
    static_cache_db: u64,
}

struct EdgeJobConfig {
    cfg_version: i64,
    managed_snapshot_generation: i64 = 0,
    managed_snapshot_expiry: i64 = 0,
    cfg_text: u8[],
    signing_priv: u8[],
    signing_kid: u8[],
    issuer: u8[],
    usage_dir: u8[],
}

struct EdgeConnJob {
    refresh_only: bool = false,
    client_fd: i64,
    tls_ctx: u64,
    tls_ssl: u64 = 0,
    resumed_http1: bool = false,
    is_tcp: bool,
    tcp_svc_idx: i64,
    rr_seed: i64,
    unhealthy_mask: u64[64],
    listener_id: i64 = -1,
    cancel: u64 = 0,
    ep_name: u8[],
    config: EdgeJobConfig,
    revision_seq: i64 = 0,
    cursors: EdgeServiceCursor[] = [],
    session_image: u8[] = [],
    wait_for: u8 = 1,
    probe_prefix: u8[..3] = [],
    h2_wakeup: H2Wakeup = H2Wakeup { .. },
    active_relay: bool = false,
    close_only: bool = false,
    wake_at_ns: i64 = 0,
    relay_fd: i64 = 0,
    relay_events: u8 = 1,
    tls_deadline_ns: i64 = 0,
    client_ip: u8[..46] = [],
}

struct EdgeServiceCursor {
    round_robin: i64,
    weighted: i64,
}

struct EdgeIdleConn {
    job: EdgeConnJob,
    deadline_ns: i64,
    tunnel_up_large: bool = false,
    tunnel_down_large: bool = false,
}

struct EdgePendingConn {
    client_fd: i64,
    tls_ctx: u64,
    tls_ssl: u64,
    resumed_http1: bool,
    listener_id: i64,
    cancel: u64,
    rr_seed: i64,
    unhealthy_mask: u64[64],
    deadline_ns: i64,
    snapshot_id: i64,
    revision_seq: i64,
    cursors: Span,
    session_image: Span,
    wait_for: u8,
    probe_prefix: u8[..3],
    h2_wakeup: H2Wakeup,
    active_relay: bool,
    wake_at_ns: i64,
    relay_fd: i64,
    relay_events: u8,
    is_tcp: bool,
    tcp_svc_idx: i64,
    tls_deadline_ns: i64,
    client_ip: u8[..46],
}

struct EdgePendingSnapshot {
    current: bool = false,
    unhealthy: u64[64] = [0; 64],
    id: i64,
    references: i64,
    config: EdgeJobConfig,
    // Preserve this generation's reservations while another generation runs.
    suspended: ServiceBalancerState[] = [],
}

root struct EdgePendingQueue {
    sockets: EdgePendingConn[>..<] = [],
    snapshots: EdgePendingSnapshot[>..] = [],
    next_snapshot_id: i64 = 0,
    cursors: slice_pool<EdgeServiceCursor>&,
    session_images: slice_pool<u8>&,
}

fn edge_park_connection(queue: EdgePendingQueue&, job: const EdgeConnJob&, deadline_ns: i64) {
    var snapshot_id: i64 = -1;
    for snapshot in queue.snapshots {
        if snapshot.config.cfg_version == job.config.cfg_version {
            snapshot.references++;
            snapshot_id = snapshot.id;
            break;
        }
    }
    if snapshot_id < 0 {
        // A config and policy revision is shared by all of its waiting sockets.
        var retained: EdgePendingSnapshot[>..] = [];
        for snapshot in queue.snapshots {
            if snapshot.references > 0 { retained.push(copy(snapshot)); }
        }
        queue.snapshots.clear();
        queue.snapshots.append(retained);
        snapshot_id = queue.next_snapshot_id;
        queue.next_snapshot_id++;
        queue.snapshots.push(EdgePendingSnapshot { id: snapshot_id, references: 1, config: copy(job.config), .. });
    }
    var cursor_span = Span { .. };
    if job.cursors.len > 0 {
        let saved = alloc_slice(queue.cursors, job.cursors.len);
        copy_from(saved, job.cursors);
        cursor_span = Span { off: queue.cursors.items.range_index(saved), len: saved.len };
    }
    var h2_span = Span { .. };
    if job.session_image.len > 0 {
        let saved = alloc_copy(queue.session_images, job.session_image);
        h2_span = Span { off: queue.session_images.items.range_index(saved), len: saved.len };
    }
    queue.sockets.push(EdgePendingConn {
        client_fd: job.client_fd,
        tls_ctx: job.tls_ctx,
        tls_ssl: job.tls_ssl,
        resumed_http1: job.resumed_http1,
        listener_id: job.listener_id,
        cancel: job.cancel,
        rr_seed: job.rr_seed,
        unhealthy_mask: job.unhealthy_mask,
        deadline_ns: deadline_ns,
        snapshot_id: snapshot_id,
        revision_seq: job.revision_seq,
        cursors: cursor_span,
        session_image: h2_span,
        wait_for: job.wait_for,
        probe_prefix: job.probe_prefix,
        h2_wakeup: job.h2_wakeup,
        active_relay: job.active_relay,
        wake_at_ns: job.wake_at_ns,
        relay_fd: job.relay_fd,
        relay_events: job.relay_events,
        is_tcp: job.is_tcp,
        tcp_svc_idx: job.tcp_svc_idx,
        tls_deadline_ns: job.tls_deadline_ns,
        client_ip: job.client_ip,
    });
}

fn edge_dispatch_pending(queue: EdgePendingQueue&, pending: EdgePendingConn, live: GatewayListeners&, expired: bool) -> bool {
    let cursors = queue.cursors.items[pending.cursors.off..pending.cursors.off + pending.cursors.len];
    let session_image = queue.session_images.items[pending.session_image.off..pending.session_image.off + pending.session_image.len];
    for snapshot in queue.snapshots {
        if snapshot.id != pending.snapshot_id { continue; }
        if !expired || pending.active_relay {
            var entrypoint: u8[>..] = [];
            for listener in live.listeners {
                if listener.id == pending.listener_id {
                    entrypoint.append(listener.name);
                    break;
                }
            }
            var saved_cursors: EdgeServiceCursor[>..] = [];
            saved_cursors.append(cursors);
            var saved_h2: u8[>..] = [];
            saved_h2.append(session_image);
            if !qput(EdgeConnJob {
                    client_fd: pending.client_fd,
                    tls_ctx: pending.tls_ctx,
                    tls_ssl: pending.tls_ssl,
                    resumed_http1: pending.resumed_http1,
                    is_tcp: pending.is_tcp,
                    tcp_svc_idx: pending.tcp_svc_idx,
                    rr_seed: pending.rr_seed,
                    unhealthy_mask: pending.unhealthy_mask,
                    listener_id: pending.listener_id,
                    cancel: pending.cancel,
                    ep_name: copy(entrypoint),
                    config: copy(snapshot.config),
                    revision_seq: pending.revision_seq,
                    cursors: copy(saved_cursors),
                    session_image: copy(saved_h2),
                    wait_for: pending.wait_for,
                    probe_prefix: pending.probe_prefix,
                    h2_wakeup: pending.h2_wakeup,
                    active_relay: pending.active_relay,
                    close_only: expired,
                    wake_at_ns: pending.wake_at_ns,
                    relay_fd: pending.relay_fd,
                    relay_events: pending.relay_events,
                    tls_deadline_ns: pending.tls_deadline_ns,
                    client_ip: pending.client_ip,
                }) { return false; }
        }
        snapshot.references--;
        if cursors.len > 0 { free_slice(queue.cursors, cursors); }
        if session_image.len > 0 { free_slice(queue.session_images, session_image); }
        return true;
    }
    return false;
}

struct EdgeMetricMsg {
    listener_id: i64 = -1,
    cancel: u64 = 0,
    complete: bool = true,
    proxied: i64 = 0,
    rejected: i64 = 0,
    upstream_err: i64 = 0,
    recorded: i64 = 0,
    pool_hits: i64 = 0,
    cb_trips: i64 = 0,
    llm_prompt: i64 = 0,
    llm_completion: i64 = 0,
    status_2xx: i64 = 0,
    status_4xx: i64 = 0,
    status_5xx: i64 = 0,
    latency_count: i64 = 0,
    latency_sum_us: i64 = 0,
    lat_buckets: i64[8] = [0; 8],
}

fn edge_release_connection(live: GatewayListeners&, listener_id: i64, cancel: u64) {
    for i in live.connections.len {
        if live.connections[i].cancel != cancel { continue; }
        dial_cancel_free(cancel);
        let _ = swap_remove(live.connections, i);
        for listener in live.listeners {
            if listener.id == listener_id && listener.active > 0 {
                listener.active--;
                break;
            }
        }
        return;
    }
}

struct BgConfigUpdate {
    version: i64,
    cfg_text: u8[],
}

fn serve_http1_connection_ep(
    t: Transport,
    pre_read: const u8[:],
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    up_pool: UpstreamPool&,
    ep_name: const u8[:],
    req: HttpMessage&,
    resp: HttpMessage&,
    allow_park: bool = false,
    resumed: bool = false,
    h2_park_state: H2Park? = null,
    http1_relay: Http1Relay? = null,
    close_only: bool = false,
    cached_peer_ip: const u8[:] = "",
    sock_ready: bool = false,
    worker_now: i64 = 0,
) -> i32 {
    // Only the worker owns this scratch space. Parked requests retain their
    // own image, and no borrowed bytes may survive the current dispatch.
    defer msg_reset(req);
    defer msg_reset(resp);
    var peer_buf: u8[..64] = [];
    if cached_peer_ip.len > 0 && cached_peer_ip.len <= 64 { peer_buf.append(cached_peer_ip); }
    var raw: u8[>..] = [];
    if http1_relay && (http1_relay.state.active || http1_relay.state.input.active) { raw.append(http1_relay.unread); }
    else { raw.append(pre_read); }
    var first = !resumed;
    var try_read = sock_ready;
    var completed_reqs = 0;
    loop {
        if http1_relay && http1_relay.state.admission.mode != 0 {
            let result = http1_resume_admission(http1_relay, t, req, cfg, balancer, mw_state, spool, stats, up_pool,
                close_only || stop_requested());
            if result < 0 { break; }
            if result > 0 { continue; }
            http1_relay.unread.clear();
            http1_relay.unread.append(raw);
            return HTTP1_WATCH_DISCONNECT as i32;
        }
        if http1_relay && http1_relay.state.active {
            let result = if http1_relay.state.http.phase != 0 {
                http1_drive_upstream(http1_relay, t, cfg, balancer, mw_state, up_pool, stats, close_only, resp, worker_now)
            } else if http1_relay.state.websocket.active {
                http1_relay.send.append(raw);
                raw.clear();
                http1_drive_websocket(http1_relay, t, close_only)
            } else if http1_relay.state.distributed.active {
                http1_drive_distributed(http1_relay, t, cfg, balancer, mw_state, close_only)
            } else if close_only { -1 } else { http1_drive_relay(http1_relay, t) };
            if result == HTTP1_UPSTREAM_RESPONSE_READY { continue; }
            if result == 0 {
                http1_relay.unread.clear();
                http1_relay.unread.append(raw);
                return http1_relay.state.client_events as i32;
            }
            if result == HTTP1_DISTRIBUTED_FALLBACK {
                if !http1_resume_legacy_fallback(http1_relay, t, req, cfg, balancer, mw_state, spool, stats, up_pool) { break; }
                continue;
            }
            let keep = http1_finish_relay(http1_relay, t, result > 0, cfg, balancer, mw_state, spool, stats, up_pool);
            http1_reset_relay(http1_relay);
            if !keep { break; }
            completed_reqs++;
        }
        if close_only || (allow_park && stop_requested()) { break; }
        let reading = http1_relay && http1_relay.state.input.active;
        if allow_park && !reading && raw.len == 0 && !tls_has_pending(t.tls_ssl) &&
            (completed_reqs > 0 || (!try_read && (!first || t.tls_ssl == 0) && transport_poll_read(t, 0) == 0)) {
            return 1;
        }
        try_read = false;
        let was_first = if reading && http1_relay { http1_relay.state.input.first } else { first };
        let rc = if http1_relay { http1_read_edge_request(http1_relay, t, raw, req, was_first, worker_now) }
            else { http_read_request_buffered(t, raw, req, false, -1, true) };
        if rc == HTTP1_INPUT_PENDING && http1_relay {
            http1_relay.unread.clear();
            http1_relay.unread.append(raw);
            return http1_relay.state.client_events as i32;
        }
        first = false;
        if rc <= 0 { break; }
        if peer_buf.len == 0 && t.net_fd > 0 {
            var tmp_peer: u8[>..] = [];
            if peer_ip(t.net_fd, tmp_peer) && tmp_peer.len <= 64 { peer_buf.append(tmp_peer); }
        }
        if peer_buf.len > 0 { req.client_ip = arena_push(req.buf, peer_buf); }
        if ep_name.len > 0 { req.ep_name = arena_push(req.buf, ep_name); }
        if was_first && t.tls_ssl == 0 && req.upgrade_hdr_idx >= 0 && req.h2s_hdr_idx >= 0 {
            let upg = msg_str(req, req.h_vals[req.upgrade_hdr_idx]);
            if ascii_eq_ignore_case(trim_ascii(upg), "h2c") {
                if !transport_write_all(t, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n") {
                    break;
                }
                return serve_h2_connection_ep(t, raw, true, cfg, balancer, mw_state, pa, spool, stats, up_pool, ep_name,
                    req, "", h2_park_state);
            }
        }
        let cont = handle_edge_http_request_with_resp(t, req, resp, cfg, balancer, mw_state, pa, spool, stats, up_pool, http1_relay);
        if http1_relay && http1_relay.state.active { continue; }
        if !cont || !req.keep_alive || stop_requested() { break; }
        completed_reqs++;
    }
    return 0;
}

fn serve_http1_connection_ex(
    t: Transport,
    pre_read: const u8[:],
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    up_pool: UpstreamPool&,
) {
    var req = HttpMessage { .. };
    var resp = HttpMessage { .. };
    let _ = serve_http1_connection_ep(t, pre_read, cfg, balancer, mw_state, pa, spool, stats, up_pool, "", req, resp);
}

fn serve_http1_connection(
    t: Transport,
    pre_read: const u8[:],
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
) {
    var dummy_pool = UpstreamPool { .. };
    defer upstream_pool_close_all(dummy_pool);
    serve_http1_connection_ex(t, pre_read, cfg, balancer, mw_state, pa, spool, stats, dummy_pool);
}

fn publish_edge_metrics(wakeup: i64, metrics: EdgeMetricMsg) {
    if metrics.complete { dial_cancel_detach(metrics.cancel); }
    let _ = qput(metrics);
    edge_wakeup_notify(wakeup);
}

fn edge_close_idle(fd: i64, ssl: u64, ctx: u64, h2_wakeup: H2Wakeup = H2Wakeup { .. }, nonblocking: bool = false) {
    if ssl != 0 && (nonblocking || net_raw_set_nonblock((fd - 1) as! u64, true)) {
        tls_close(ssl);
    } else {
        tls_discard(ssl);
    }
    net_close(fd);
    tls_ctx_free(ctx);
    if h2_wakeup.reader > 0 { net_close(h2_wakeup.reader); }
    if h2_wakeup.writer > 0 { net_close(h2_wakeup.writer); }
}

fn edge_publish_idle(idle: EdgeIdleConn, tunnels: const TunnelInbox[:] = [], relay: Http1Relay? = null) -> bool {
    if relay && tunnel_handoff(tunnels, idle, relay) { return true; }
    edge_parking_lock();
    defer edge_parking_unlock();
    if stop_requested() {
        let deadline = stream_drain_deadline();
        if !idle.job.active_relay || !idle.job.resumed_http1 || (deadline > 0 && clock_ns() >= deadline) { return false; }
    }
    return qput(idle);
}

fn edge_step_tls_accept(job: const EdgeConnJob&, ssl: u64&) -> i32 {
    let now = clock_ns();
    let deadline = if job.tls_deadline_ns > 0 { job.tls_deadline_ns } else { now + HTTP1_IDLE_TIMEOUT_NS };
    if now >= deadline { return -1; }
    let fd = (job.client_fd - 1) as! u64;
    if ssl == 0 {
        if !net_raw_set_nonblock(fd, true) { return -1; }
        ssl = tls_server_prepare(job.tls_ctx, job.client_fd);
        if ssl == 0 { return -1; }
    }
    let result = tls_server_handshake_step(ssl);
    if result == 1 { return if net_raw_set_nonblock(fd, false) { 1 } else { -1 }; }
    if result != -2 && result != -3 { return -1; }

    var pending = copy(job);
    pending.tls_ssl = ssl;
    pending.tls_ctx = 0;
    pending.tls_deadline_ns = deadline;
    pending.wait_for = if result == -3 { 2 } else { 1 };
    return if edge_publish_idle(EdgeIdleConn { job: copy(pending), deadline_ns: deadline }) { 0 } else { -1 };
}

struct EdgeWorkerStop {
    stop: bool = true,
}

let EDGE_CLIENT_IO_TIMEOUT_MS: i32 = 30000;

fn edge_health_mask(balancer: const BalancerPool&) -> u64[64] {
    var umask: u64[64] = [0; 64];
    for si in min(balancer.services.len, 64) {
        var m: u64 = 0;
        for bi in 16 {
            if !balancer.services[si].backends[bi].healthy {
                m = m | ((1 as u64) << bi);
            }
        }
        umask[si] = m;
    }
    return umask;
}

fn edge_worker_send(inbox: EdgeWorkerInbox, job: const EdgeConnJob&) -> bool {
    var envelope: EdgeConnJob[>..] = [copy(job)];
    if channel::try_send(inbox.jobs, to_bytes(envelope)) <= 0 { return false; }
    edge_wakeup_notify(inbox.writer);
    return true;
}

fn edge_wake_all(inboxes: const EdgeWorkerInbox[:]) {
    for inbox in inboxes { edge_wakeup_notify(inbox.writer); }
}

fn edge_stats_publish_local(shared_stats: u64, stats: const GatewayRuntimeStats&, recorded: i64, metrics_enabled: bool) {
    if shared_stats == 0 { return; }
    let has_any = stats.proxied_requests != 0 || stats.rejected_requests != 0 || stats.upstream_errors != 0 ||
        recorded != 0 || stats.upstream_pool_hits != 0 || stats.circuit_breaker_trips != 0 ||
        stats.llm_prompt_tokens != 0 || stats.llm_completion_tokens != 0 ||
        (metrics_enabled && (stats.status_2xx != 0 || stats.status_4xx != 0 || stats.status_5xx != 0 || stats.latency_count != 0));
    if !has_any { return; }
    var deltas: i64[21] = [0; 21];
    deltas[0] = stats.proxied_requests;
    deltas[1] = stats.rejected_requests;
    deltas[2] = stats.upstream_errors;
    deltas[3] = recorded;
    deltas[4] = stats.upstream_pool_hits;
    deltas[5] = stats.circuit_breaker_trips;
    deltas[6] = stats.llm_prompt_tokens;
    deltas[7] = stats.llm_completion_tokens;
    if metrics_enabled {
        deltas[8] = stats.status_2xx;
        deltas[9] = stats.status_4xx;
        deltas[10] = stats.status_5xx;
        deltas[11] = stats.latency_count;
        deltas[12] = stats.latency_sum_us;
        for bi in 8 { deltas[13 + bi] = stats.lat_buckets[bi]; }
    }
    edge_stats_add(shared_stats, deltas);
}

fn edge_stats_reset_local(stats: GatewayRuntimeStats&) {
    stats.total_requests = 0;
    stats.proxied_requests = 0;
    stats.rejected_requests = 0;
    stats.upstream_errors = 0;
    stats.upstream_pool_hits = 0;
    stats.circuit_breaker_trips = 0;
    stats.llm_prompt_tokens = 0;
    stats.llm_completion_tokens = 0;
    stats.status_2xx = 0;
    stats.status_4xx = 0;
    stats.status_5xx = 0;
    stats.latency_count = 0;
    stats.latency_sum_us = 0;
    for bi in 8 { stats.lat_buckets[bi] = 0; }
}

fn edge_stats_apply_shared(shared_stats: u64, stats: GatewayRuntimeStats&, spool: UsageSpool&) {
    if shared_stats == 0 { return; }
    var deltas: i64[21] = [0; 21];
    edge_stats_drain(shared_stats, deltas);
    stats.total_requests += deltas[0] + deltas[1] + deltas[2];
    stats.proxied_requests += deltas[0];
    stats.rejected_requests += deltas[1];
    stats.upstream_errors += deltas[2];
    spool.recorded_count += deltas[3];
    stats.upstream_pool_hits += deltas[4];
    stats.circuit_breaker_trips += deltas[5];
    stats.llm_prompt_tokens += deltas[6];
    stats.llm_completion_tokens += deltas[7];
    stats.status_2xx += deltas[8];
    stats.status_4xx += deltas[9];
    stats.status_5xx += deltas[10];
    stats.latency_count += deltas[11];
    stats.latency_sum_us += deltas[12];
    for bi in 8 { stats.lat_buckets[bi] += deltas[13 + bi]; }
}

struct EdgeLocalRelayBufs {
    metadata: Span = Span { .. },
    wire: Span = Span { .. },
    request: Span = Span { .. },
    replay_request: Span = Span { .. },
    send: Span = Span { .. },
    output: Span = Span { .. },
    tail: Span = Span { .. },
    unread: Span = Span { .. },
}

struct EdgeEpOrigin {
    fd: i64 = 0,
    mask: u8 = 0,
    slot: i64 = -1,
}

// Empty workers only need a periodic cache sweep. The inbox fd wakes
// them on handoff, configuration changes and shutdown.
const EDGE_EMPTY_WAIT_MS: i32 = 1000;
const EDGE_EP_ORIGIN_BASE: i64 = 1000000000;

struct EdgeLocalConn {
    active: bool = false,
    client_fd: i64 = -1,
    client_nonblock: bool = false,
    client_ep_mask: u8 = 0,
    client_suppress_in: bool = false,
    relay_ep_fd: i64 = 0,
    relay_ep_mask: u8 = 0,
    relay_ep_oi: i64 = -1,
    h2_direct_ep_count: i64 = 0,
    h2_direct_ep_fds: i64[16] = [0; 16],
    h2_direct_ep_masks: u8[16] = [0; 16],
    tls_ctx: u64 = 0,
    tls_ssl: u64 = 0,
    resumed_http1: bool = false,
    is_tcp: bool = false,
    tcp_svc_idx: i64 = -1,
    rr_seed: i64 = 0,
    unhealthy_mask: u64[64] = [0; 64],
    has_custom_health: bool = false,
    listener_id: i64 = -1,
    cancel: u64 = 0,
    ep_name: Span = Span { .. },
    snapshot_id: i64 = -1,
    revision_seq: i64 = 0,
    cursors: Span = Span { .. },
    session_image: Span = Span { .. },
    wait_for: u8 = 1,
    probe_prefix: u8[..3] = [],
    h2_wakeup: H2Wakeup = H2Wakeup { .. },
    active_relay: bool = false,
    close_only: bool = false,
    wake_at_ns: i64 = 0,
    relay_fd: i64 = 0,
    relay_events: u8 = 1,
    tls_deadline_ns: i64 = 0,
    client_ip: u8[..46] = [],
    deadline_ns: i64 = 0,
    h2_direct_count: i64 = 0,
    h2_direct_fds: i64[16] = [0; 16],
    h2_direct_events: u8[16] = [0; 16],
    has_local_relay: bool = false,
    h2_local_slot: i64 = -1,
    relay_state: Http1RelayState = Http1RelayState { .. },
    relay_bufs: EdgeLocalRelayBufs = EdgeLocalRelayBufs { .. },
}

fn edge_ep_detach_relay(ep: i64, ep_origins: EdgeEpOrigin[>..<]&, conn: EdgeLocalConn&, del_pooled: bool = false) {
    if conn.relay_ep_oi >= 0 && conn.relay_ep_oi < ep_origins.len {
        let oi = conn.relay_ep_oi;
        if ep_origins[oi].slot >= 0 {
            if del_pooled && ep > 0 && ep_origins[oi].fd > 0 {
                let _ = epoll_ctl(ep, 3, ep_origins[oi].fd, 0, 0);
                ep_origins[oi] = EdgeEpOrigin { .. };
            } else {
                ep_origins[oi].slot = -1;
            }
        }
        conn.relay_ep_oi = -1;
    }
    if conn.relay_ep_fd > 0 {
        if ep > 0 && conn.relay_ep_mask != 0 {
            let _ = epoll_ctl(ep, 3, conn.relay_ep_fd, 0, 0);
        }
        conn.relay_ep_fd = 0;
        conn.relay_ep_mask = 0;
    }
}

fn edge_ep_detach_h2_direct(ep: i64, ep_origins: EdgeEpOrigin[>..<]&, conn: EdgeLocalConn&) {
    if ep > 0 {
        for di in conn.h2_direct_ep_count {
            let dfd = conn.h2_direct_ep_fds[di];
            if dfd > 0 && conn.h2_direct_ep_masks[di] != 0 {
                let _ = epoll_ctl(ep, 3, dfd, 0, 0);
                for oi in ep_origins.len {
                    if ep_origins[oi].fd == dfd {
                        ep_origins[oi] = EdgeEpOrigin { .. };
                        break;
                    }
                }
            }
            conn.h2_direct_ep_fds[di] = 0;
            conn.h2_direct_ep_masks[di] = 0;
        }
    }
    conn.h2_direct_ep_count = 0;
}

fn edge_ep_detach_conn(ep: i64, ep_origins: EdgeEpOrigin[>..<]&, conn: EdgeLocalConn&, del_pooled: bool = false) {
    if ep > 0 && conn.client_ep_mask != 0 && conn.client_fd > 0 {
        let _ = epoll_ctl(ep, 3, conn.client_fd, 0, 0);
    }
    conn.client_ep_mask = 0;
    conn.client_suppress_in = false;
    edge_ep_detach_relay(ep, ep_origins, conn, del_pooled);
    edge_ep_detach_h2_direct(ep, ep_origins, conn);
}

fn edge_ep_sync_conn(ep: i64, slot: i64, ep_origins: EdgeEpOrigin[>..<]&, conn: EdgeLocalConn&) {
    if ep <= 0 { return; }
    // 1. Sync client_fd: keep EPOLLIN | EPOLLRDHUP (5) permanently across HTTP/1.1 idle & wait-disconnect.
    if conn.wait_for != HTTP1_WATCH_DISCONNECT {
        conn.client_suppress_in = false;
    }
    let want_client: u8 = if conn.client_fd <= 0 || conn.wait_for == HTTP1_WATCH_CLEANUP ||
        (conn.wait_for == HTTP1_WATCH_DISCONNECT && conn.is_tcp) { 0 }
        else if conn.wait_for == 1 || conn.wait_for == HTTP1_WATCH_DISCONNECT {
            if conn.client_suppress_in { 4 } else { 5 }
        } else { conn.wait_for | 4 };
    if want_client != conn.client_ep_mask {
        let ctag = slot << 5;
        if conn.client_ep_mask == 0 {
            if !epoll_ctl(ep, 1, conn.client_fd, want_client, ctag) {
                let _ = epoll_ctl(ep, 2, conn.client_fd, want_client, ctag);
            }
        } else if want_client == 0 {
            let _ = epoll_ctl(ep, 3, conn.client_fd, 0, 0);
        } else {
            let _ = epoll_ctl(ep, 2, conn.client_fd, want_client, ctag);
        }
        conn.client_ep_mask = want_client;
    }

    // 2. Sync relay_fd: use persistent ep_origins for HTTP/1.1 origin sockets (0 epoll_ctl steady state).
    let rfd = conn.relay_fd;
    let rev = conn.relay_events;
    let poolable_origin = rfd > 0 && rev == 1 && conn.active_relay && conn.resumed_http1 && !conn.is_tcp &&
        conn.has_local_relay && !conn.relay_state.distributed.active && conn.relay_state.dial.worker <= 0 &&
        conn.relay_state.origin.transport.net_fd == rfd;
    if poolable_origin {
        // Clear any old non-pooled relay registration first.
        if conn.relay_ep_fd > 0 {
            if conn.relay_ep_mask != 0 { let _ = epoll_ctl(ep, 3, conn.relay_ep_fd, 0, 0); }
            conn.relay_ep_fd = 0;
            conn.relay_ep_mask = 0;
        }
        // Check if already pointing at the right ep_origins slot.
        if conn.relay_ep_oi >= 0 && conn.relay_ep_oi < ep_origins.len &&
            ep_origins[conn.relay_ep_oi].fd == rfd && conn.relay_state.origin.transport.ep_registered {
            ep_origins[conn.relay_ep_oi].slot = slot;
        } else {
            if conn.relay_ep_oi >= 0 && conn.relay_ep_oi < ep_origins.len {
                ep_origins[conn.relay_ep_oi].slot = -1;
                conn.relay_ep_oi = -1;
            }
            var found: i64 = -1;
            var free_oi: i64 = -1;
            for oi in ep_origins.len {
                if ep_origins[oi].fd == rfd {
                    found = oi;
                    break;
                }
                if free_oi < 0 && ep_origins[oi].fd == 0 { free_oi = oi; }
            }
            if found >= 0 && conn.relay_state.origin.transport.ep_registered && ep_origins[found].mask == 1 {
                ep_origins[found].slot = slot;
                conn.relay_ep_oi = found;
            } else {
                var oi = found;
                if oi < 0 {
                    if free_oi >= 0 {
                        oi = free_oi;
                    } else {
                        oi = ep_origins.len;
                        ep_origins.push(EdgeEpOrigin { .. });
                    }
                }
                let otag = EDGE_EP_ORIGIN_BASE + oi;
                if !epoll_ctl(ep, 1, rfd, 1, otag) {
                    let _ = epoll_ctl(ep, 2, rfd, 1, otag);
                }
                ep_origins[oi] = EdgeEpOrigin { fd: rfd, mask: 1, slot: slot };
                conn.relay_ep_oi = oi;
                conn.relay_state.origin.transport.ep_registered = true;
            }
        }
    } else {
        if conn.relay_ep_oi >= 0 && conn.relay_ep_oi < ep_origins.len {
            ep_origins[conn.relay_ep_oi].slot = -1;
            conn.relay_ep_oi = -1;
        }
        // If rfd happens to be in ep_origins (e.g. switched from EPOLLIN to EPOLLOUT), remove it from ep_origins first.
        if rfd > 0 {
            for oi in ep_origins.len {
                if ep_origins[oi].fd == rfd {
                    let _ = epoll_ctl(ep, 3, rfd, 0, 0);
                    ep_origins[oi] = EdgeEpOrigin { .. };
                    if conn.has_local_relay && conn.relay_state.origin.transport.net_fd == rfd {
                        conn.relay_state.origin.transport.ep_registered = false;
                    }
                    break;
                }
            }
        }
        let want_rfd = if rfd > 0 && rev != 0 { rfd } else { 0 };
        let want_rev: u8 = if want_rfd > 0 { rev } else { 0 };
        if conn.relay_ep_fd != want_rfd {
            if conn.relay_ep_fd > 0 && conn.relay_ep_mask != 0 {
                let _ = epoll_ctl(ep, 3, conn.relay_ep_fd, 0, 0);
            }
            conn.relay_ep_fd = want_rfd;
            conn.relay_ep_mask = 0;
        }
        if want_rfd > 0 {
            let rtag = (slot << 5) | 1;
            if !epoll_ctl(ep, 1, want_rfd, want_rev, rtag) {
                if want_rev != conn.relay_ep_mask {
                    let _ = epoll_ctl(ep, 2, want_rfd, want_rev, rtag);
                }
            }
            conn.relay_ep_mask = want_rev;
        }
    }

    // 3. Sync h2_direct_fds if any (parked H2 / direct-gRPC connection when other_conns > 0).
    if conn.h2_direct_count > 0 || conn.h2_direct_ep_count > 0 {
        var h2_same = conn.h2_direct_count == conn.h2_direct_ep_count;
        if h2_same {
            for di in conn.h2_direct_count {
                if conn.h2_direct_fds[di] != conn.h2_direct_ep_fds[di] ||
                    conn.h2_direct_events[di] != conn.h2_direct_ep_masks[di] {
                    h2_same = false;
                    break;
                }
            }
        }
        if !h2_same {
            edge_ep_detach_h2_direct(ep, ep_origins, conn);
            for di in conn.h2_direct_count {
                let dfd = conn.h2_direct_fds[di];
                let dev = conn.h2_direct_events[di];
                if dfd > 0 && dev != 0 {
                    for oi in ep_origins.len {
                        if ep_origins[oi].fd == dfd {
                            ep_origins[oi] = EdgeEpOrigin { .. };
                            break;
                        }
                    }
                    let dtag = (slot << 5) | (2 + di);
                    if !epoll_ctl(ep, 1, dfd, dev, dtag) {
                        let _ = epoll_ctl(ep, 2, dfd, dev, dtag);
                    }
                    conn.h2_direct_ep_fds[di] = dfd;
                    conn.h2_direct_ep_masks[di] = dev;
                }
            }
            conn.h2_direct_ep_count = conn.h2_direct_count;
        }
    }
}

fn edge_local_save_buf(pool: slice_pool<u8>&, data: const u8[:]) -> Span {
    if data.len == 0 { return Span { .. }; }
    let saved = alloc_copy(pool, data);
    return Span { off: pool.items.range_index(saved), len: saved.len };
}

fn edge_local_free_buf(pool: slice_pool<u8>&, sp: Span&) {
    if sp.len > 0 {
        free_slice(pool, pool.items[sp.off..sp.off + sp.len]);
        sp = Span { .. };
    }
}

fn edge_local_save_relay(pool: slice_pool<u8>&, relay: Http1Relay&, conn: EdgeLocalConn&) {
    conn.has_local_relay = true;
    conn.relay_state = relay.state;
    conn.relay_bufs = EdgeLocalRelayBufs {
        metadata: edge_local_save_buf(pool, relay.metadata),
        wire: edge_local_save_buf(pool, relay.wire),
        request: edge_local_save_buf(pool, relay.request),
        replay_request: edge_local_save_buf(pool, relay.replay_request),
        send: edge_local_save_buf(pool, relay.send),
        output: edge_local_save_buf(pool, relay.output),
        tail: edge_local_save_buf(pool, relay.tail),
        unread: edge_local_save_buf(pool, relay.unread),
    };
}

fn edge_local_restore_relay(pool: slice_pool<u8>&, conn: EdgeLocalConn&, relay: Http1Relay&) {
    relay.state = conn.relay_state;
    let b .= conn.relay_bufs;
    if b.metadata.len > 0 { relay.metadata.append(span_slice(pool.items, b.metadata)); edge_local_free_buf(pool, b.metadata); }
    if b.wire.len > 0 { relay.wire.append(span_slice(pool.items, b.wire)); edge_local_free_buf(pool, b.wire); }
    if b.request.len > 0 { relay.request.append(span_slice(pool.items, b.request)); edge_local_free_buf(pool, b.request); }
    if b.replay_request.len > 0 { relay.replay_request.append(span_slice(pool.items, b.replay_request)); edge_local_free_buf(pool, b.replay_request); }
    if b.send.len > 0 { relay.send.append(span_slice(pool.items, b.send)); edge_local_free_buf(pool, b.send); }
    if b.output.len > 0 { relay.output.append(span_slice(pool.items, b.output)); edge_local_free_buf(pool, b.output); }
    if b.tail.len > 0 { relay.tail.append(span_slice(pool.items, b.tail)); edge_local_free_buf(pool, b.tail); }
    if b.unread.len > 0 { relay.unread.append(span_slice(pool.items, b.unread)); edge_local_free_buf(pool, b.unread); }
    conn.has_local_relay = false;
}

fn edge_local_free_relay_bufs(pool: slice_pool<u8>&, conn: EdgeLocalConn&) {
    if !conn.has_local_relay { return; }
    let b .= conn.relay_bufs;
    edge_local_free_buf(pool, b.metadata);
    edge_local_free_buf(pool, b.wire);
    edge_local_free_buf(pool, b.request);
    edge_local_free_buf(pool, b.replay_request);
    edge_local_free_buf(pool, b.send);
    edge_local_free_buf(pool, b.output);
    edge_local_free_buf(pool, b.tail);
    edge_local_free_buf(pool, b.unread);
    conn.has_local_relay = false;
}

fn edge_local_acquire_snapshot(snapshots: EdgePendingSnapshot[>..]&, next_id: i64&, cfg: const EdgeJobConfig&) -> i64 {
    for snapshot in snapshots {
        if snapshot.config.cfg_version == cfg.cfg_version {
            snapshot.references++;
            return snapshot.id;
        }
    }
    var retained: EdgePendingSnapshot[>..] = [];
    for snapshot in snapshots {
        if snapshot.references > 0 { retained.push(copy(snapshot)); }
    }
    snapshots.clear();
    snapshots.append(retained);
    let sid = next_id;
    next_id++;
    snapshots.push(EdgePendingSnapshot { id: sid, references: 1, config: copy(cfg), .. });
    return sid;
}

fn edge_local_release_snapshot(snapshots: EdgePendingSnapshot[>..]&, sid: i64) {
    for snapshot in snapshots {
        if snapshot.id == sid {
            if snapshot.references > 0 { snapshot.references--; }
            return;
        }
    }
}

fn edge_local_free_conn(pool: slice_pool<u8>&, cursor_pool: slice_pool<EdgeServiceCursor>&,
    snapshots: EdgePendingSnapshot[>..]&, local_h2s: EdgeLocalH2[>..<]&, free_h2_slots: i64[>..<]&,
    h2_pools: EdgeLocalH2Pools&, conn: EdgeLocalConn&,
) {
    if conn.h2_local_slot >= 0 && conn.h2_local_slot < local_h2s.len {
        h2_local_close_idle(h2_pools, local_h2s[conn.h2_local_slot]);
        free_h2_slots.push(conn.h2_local_slot);
        conn.h2_local_slot = -1;
    }
    edge_local_free_relay_bufs(pool, conn);
    edge_local_free_buf(pool, conn.ep_name);
    edge_local_free_buf(pool, conn.session_image);
    if conn.cursors.len > 0 {
        free_slice(cursor_pool, cursor_pool.items[conn.cursors.off..conn.cursors.off + conn.cursors.len]);
        conn.cursors = Span { .. };
    }
    if conn.tls_ctx != 0 {
        tls_ctx_free(conn.tls_ctx);
        conn.tls_ctx = 0;
    }
    edge_local_release_snapshot(snapshots, conn.snapshot_id);
    conn.snapshot_id = -1;
}

fn edge_local_step_tls_accept(conn: EdgeLocalConn&) -> i32 {
    let now = clock_ns();
    let deadline = if conn.tls_deadline_ns > 0 { conn.tls_deadline_ns } else { now + HTTP1_IDLE_TIMEOUT_NS };
    if now >= deadline { return -1; }
    let fd = (conn.client_fd - 1) as! u64;
    if conn.tls_ssl == 0 {
        if !conn.client_nonblock {
            if !net_raw_set_nonblock(fd, true) { return -1; }
            conn.client_nonblock = true;
        }
        conn.tls_ssl = tls_server_prepare(conn.tls_ctx, conn.client_fd);
        tls_ctx_free(conn.tls_ctx);
        conn.tls_ctx = 0;
        if conn.tls_ssl == 0 { return -1; }
    }
    let result = tls_server_handshake_step(conn.tls_ssl);
    if result == 1 {
        conn.tls_deadline_ns = 0;
        return 1;
    }
    if result != -2 && result != -3 { return -1; }
    conn.tls_deadline_ns = deadline;
    conn.wait_for = if result == -3 { 2 } else { 1 };
    conn.deadline_ns = deadline;
    return 0;
}

fn edge_suspend_balancer(snapshots: EdgePendingSnapshot[>..]&, version: i64, balancer: BalancerPool&) {
    var retained: EdgePendingSnapshot[>..] = [];
    for prev in snapshots {
        if prev.config.cfg_version == version {
            retained.push(EdgePendingSnapshot {
                current: prev.current, unhealthy: prev.unhealthy, id: prev.id,
                references: prev.references, config: copy(prev.config), suspended: copy(balancer.services),
            });
        } else { retained.push(copy(prev)); }
    }
    snapshots.clear();
    snapshots.append(retained);
}

fn edge_local_step_conn(
    init: const EdgeWorkerInit&,
    ep: i64,
    ep_origins: EdgeEpOrigin[>..<]&,
    conn: EdgeLocalConn&,
    expired: bool,
    other_conns: bool,
    sock_ready: bool,
    worker_now: i64,
    worker_stats: GatewayRuntimeStats&,
    worker_recorded: i64&,
    local_bufs: slice_pool<u8>&,
    local_cursors: slice_pool<EdgeServiceCursor>&,
    snapshots: EdgePendingSnapshot[>..]&,
    local_h2s: EdgeLocalH2[>..<]&,
    free_h2_slots: i64[>..<]&,
    h2_pools: EdgeLocalH2Pools&,
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    up_pool: UpstreamPool&,
    cached_cfg_ver: i64&,
    edge_request: HttpMessage&,
    h2_decoder: HpackDynTable&,
    work_direct_grpc: H2DirectGrpc&,
    http1_response: HttpMessage&,
    http1_relay: Http1Relay&,
    peer_scratch: u8[>..]&,
    ep_scratch: u8[>..]&,
) -> bool {
    // Switch only between requests. Never reinterpret an in-flight relay's
    // service indices, buffered body or origin socket under another config.
    let can_upgrade_h2 = conn.h2_local_slot >= 0 && conn.h2_local_slot < local_h2s.len &&
        local_h2s[conn.h2_local_slot].relays.len == 0 && local_h2s[conn.h2_local_slot].slots.len == 0 &&
        local_h2s[conn.h2_local_slot].dg.active_count == 0 && local_h2s[conn.h2_local_slot].dg.dial.worker <= 0;
    if (conn.resumed_http1 || can_upgrade_h2) && !conn.active_relay && !conn.is_tcp && !expired && !conn.close_only {
        var version: i64 = -1;
        for s in snapshots {
            if s.id == conn.snapshot_id { version = s.config.cfg_version; break; }
        }
        let old = conn.snapshot_id;
        for s in snapshots {
            if !s.current || s.config.cfg_version <= version { continue; }
            if can_upgrade_h2 && local_h2s[conn.h2_local_slot].dg.fd > 0 {
                // Keep the downstream HPACK table, discard the idle old origin.
                edge_ep_detach_h2_direct(ep, ep_origins, conn);
                conn.h2_direct_count = 0;
                let local .= local_h2s[conn.h2_local_slot];
                net_close(local.dg.fd);
                h2_local_free_origin_storage(h2_pools, local);
                local.dg = EdgeLocalDirectGrpc { .. };
            }
            s.references++;
            conn.snapshot_id = s.id;
            conn.unhealthy_mask = s.unhealthy;
            var ch = false;
            for ui in 64 { if s.unhealthy[ui] != 0 { ch = true; break; } }
            conn.has_custom_health = ch;
            if conn.cursors.len > 0 {
                free_slice(local_cursors, local_cursors.items[conn.cursors.off..conn.cursors.off + conn.cursors.len]);
                conn.cursors = Span { .. };
            }
            break;
        }
        if old != conn.snapshot_id { edge_local_release_snapshot(snapshots, old); }
    }
    if cached_cfg_ver >= 0 && snapshots.len > 1 {
        var switching = false;
        for snapshot in snapshots {
            if snapshot.id == conn.snapshot_id { switching = snapshot.config.cfg_version != cached_cfg_ver; break; }
        }
        if switching { edge_suspend_balancer(snapshots, cached_cfg_ver, balancer); }
    }
    for snapshot in snapshots {
        if snapshot.id != conn.snapshot_id { continue; }
        if snapshot.current {
            conn.unhealthy_mask = snapshot.unhealthy;
            if !conn.has_custom_health {
                for i in 64 { if snapshot.unhealthy[i] != 0 { conn.has_custom_health = true; break; } }
            }
        }
        return edge_local_step_conn_cfg(init, ep, ep_origins, conn, expired, other_conns, sock_ready, worker_now,
            worker_stats, worker_recorded, snapshot, local_bufs, local_cursors,
            local_h2s, free_h2_slots, h2_pools,
            cfg, balancer, mw_state, pa, spool, up_pool, cached_cfg_ver,
            edge_request, h2_decoder, work_direct_grpc, http1_response, http1_relay, peer_scratch, ep_scratch);
    }
    edge_ep_detach_conn(ep, ep_origins, conn, false);
    edge_close_idle(conn.client_fd, conn.tls_ssl, conn.tls_ctx, conn.h2_wakeup, conn.client_nonblock);
    conn.tls_ctx = 0;
    conn.tls_ssl = 0;
    conn.h2_wakeup = H2Wakeup { .. };
    publish_edge_metrics(init.wakeup, EdgeMetricMsg { listener_id: conn.listener_id, cancel: conn.cancel, complete: true, .. });
    return false;
}

fn edge_local_step_conn_cfg(
    init: const EdgeWorkerInit&,
    ep: i64,
    ep_origins: EdgeEpOrigin[>..<]&,
    conn: EdgeLocalConn&,
    expired: bool,
    other_conns: bool,
    sock_ready: bool,
    worker_now: i64,
    worker_stats: GatewayRuntimeStats&,
    worker_recorded: i64&,
    snapshot: const EdgePendingSnapshot&,
    local_bufs: slice_pool<u8>&,
    local_cursors: slice_pool<EdgeServiceCursor>&,
    local_h2s: EdgeLocalH2[>..<]&,
    free_h2_slots: i64[>..<]&,
    h2_pools: EdgeLocalH2Pools&,
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    mw_state: MiddlewareState&,
    pa: PlatformAdmission&,
    spool: UsageSpool&,
    up_pool: UpstreamPool&,
    cached_cfg_ver: i64&,
    edge_request: HttpMessage&,
    h2_decoder: HpackDynTable&,
    work_direct_grpc: H2DirectGrpc&,
    http1_response: HttpMessage&,
    http1_relay: Http1Relay&,
    peer_scratch: u8[>..]&,
    ep_scratch: u8[>..]&,
) -> bool {
    let closing = (stop_requested() && !drain_relay_open(conn.active_relay, stream_drain_deadline(), worker_now)) || dial_cancel_requested(conn.cancel) || conn.close_only || expired;
    if closing && !conn.active_relay {
        if stop_requested() && h2_local_slot_valid(conn.h2_local_slot, local_h2s.len) &&
            local_h2s[conn.h2_local_slot].initialized && !local_h2s[conn.h2_local_slot].preface_pending &&
            !local_h2s[conn.h2_local_slot].drain_notified {
            let client = Transport { net_fd: conn.client_fd, tls_ssl: conn.tls_ssl, nonblocking: conn.client_nonblock, .. };
            h2_send_goaway(client, local_h2s[conn.h2_local_slot].last_stream, H2_ERR_NO_ERROR);
        }
        edge_ep_detach_conn(ep, ep_origins, conn, false);
        edge_close_idle(conn.client_fd, conn.tls_ssl, conn.tls_ctx, conn.h2_wakeup, conn.client_nonblock);
        conn.tls_ctx = 0;
        conn.tls_ssl = 0;
        conn.h2_wakeup = H2Wakeup { .. };
        publish_edge_metrics(init.wakeup, EdgeMetricMsg { listener_id: conn.listener_id, cancel: conn.cancel, complete: true, .. });
        return false;
    }

    let resuming = conn.resumed_http1 || conn.session_image.len > 0 || conn.has_local_relay || conn.h2_local_slot >= 0;
    if !resuming {
        if conn.tls_deadline_ns == 0 && conn.client_fd > 0 {
            let _ = net_set_timeout(conn.client_fd, EDGE_CLIENT_IO_TIMEOUT_MS, EDGE_CLIENT_IO_TIMEOUT_MS);
            if !conn.is_tcp { let _ = net_raw_set_nodelay((conn.client_fd - 1) as! u64, true); }
            if !conn.client_nonblock && net_raw_set_nonblock((conn.client_fd - 1) as! u64, true) {
                conn.client_nonblock = true;
            }
        }
        if conn.tls_ctx != 0 || conn.tls_deadline_ns > 0 {
            let result = edge_local_step_tls_accept(conn);
            if result == 0 { return true; }
            if result < 0 {
                edge_ep_detach_conn(ep, ep_origins, conn, false);
                tls_discard(conn.tls_ssl);
                conn.tls_ssl = 0;
                net_close(conn.client_fd);
                var rej = GatewayRuntimeStats { rejected_requests: 1, .. };
                edge_stats_publish_local(init.shared_stats, rej, 0, false);
                publish_edge_metrics(init.wakeup, EdgeMetricMsg { listener_id: conn.listener_id, cancel: conn.cancel, complete: true, .. });
                return false;
            }
        }
    }

    let saved .= snapshot.config;
    if saved.cfg_version != cached_cfg_ver {
        upstream_pool_close_local(up_pool);
        up_pool.revision = saved.cfg_version;
        gateway_config_reset(cfg);
        mw_state.static_cache_revision = saved.cfg_version;
        var cerr: u8[>..] = [];
        let _ = parse_and_validate_gateway_config(saved.cfg_text, cfg, cerr);
        cfg.acme_runtime = init.acme_runtime;
        cfg.managed_snapshot_generation = saved.managed_snapshot_generation;
        cfg.managed_snapshot_expiry = saved.managed_snapshot_expiry;
        balancer_sync_with_config(balancer, cfg);
        if snapshot.suspended.len == balancer.services.len {
            for i in snapshot.suspended.len { balancer.services[i] = snapshot.suspended[i]; }
            balancer.worker_dirty = true;
        }
        let _ = usage_spool_init(spool, saved.usage_dir);
        if saved.signing_priv.len > 0 {
            admission_set_signer(pa, saved.signing_priv, saved.signing_kid, saved.issuer);
        }
        cached_cfg_ver = saved.cfg_version;
    }

    let fast_bal = balancer.all_single_backend && edge_balancer_fast_skip_safe(1, conn.has_custom_health, balancer.worker_dirty);
    if !fast_bal {
        let cur_slice = local_cursors.items[conn.cursors.off..conn.cursors.off + conn.cursors.len];
        for si in balancer.services.len {
            if si < cur_slice.len {
                balancer.services[si].rr_cursor = cur_slice[si].round_robin;
                balancer.services[si].weighted_cursor = cur_slice[si].weighted;
            } else {
                balancer.services[si].rr_cursor = conn.rr_seed;
                balancer.services[si].weighted_cursor = conn.rr_seed;
            }
            let scount = min(cfg.services[si].server_count, 16);
            if si < 64 && cfg.services[si].health_path.len > 0 {
                let mask = conn.unhealthy_mask[si];
                for bi in scount {
                    balancer_apply_probe(balancer.services[si].backends[bi], ((mask >> bi) & 1) != 0);
                }
            }
            // Reservations belong to the worker, including requests parked on other sockets.
        }
    }

    let ssl = conn.tls_ssl;
    let t = Transport { net_fd: conn.client_fd, tls_ssl: ssl, io_timeout_ms: EDGE_CLIENT_IO_TIMEOUT_MS, nonblocking: conn.client_nonblock };
    mw_state.revision_seq = conn.revision_seq;
    spool.recorded_count = 0;
    var use_h2 = (conn.session_image.len > 0 || conn.h2_local_slot >= 0) && !conn.resumed_http1;
    var init_buf: u8[>..] = [];
    var probing = false;
    if !resuming && !conn.is_tcp {
        if ssl != 0 {
            var alpn: u8[>..] = [];
            use_h2 = tls_alpn_proto(ssl, alpn) && bytes_eq(alpn, "h2");
        } else {
            init_buf.append(conn.probe_prefix);
            if init_buf.len == 0 && !sock_ready && net_poll_read(t.net_fd, 0) == 0 {
                probing = true;
            } else {
                var closed = false;
                loop {
                    let read = net_read_some(t.net_fd, init_buf, 24 - init_buf.len);
                    if read == -2 {
                        probing = true;
                        break;
                    }
                    if read <= 0 {
                        closed = true;
                        break;
                    }
                    if init_buf.len >= 4 || !starts_with("PRI ", init_buf) { break; }
                }
                if closed {
                    edge_ep_detach_conn(ep, ep_origins, conn, false);
                    transport_close(t);
                    conn.tls_ssl = 0;
                    publish_edge_metrics(init.wakeup, EdgeMetricMsg { listener_id: conn.listener_id, cancel: conn.cancel, complete: true, .. });
                    return false;
                }
                use_h2 = starts_with(init_buf, "PRI ");
            }
        }
    }

    if conn.client_ip.len == 0 && !conn.is_tcp && conn.client_fd > 0 {
        peer_scratch.clear();
        if peer_ip(conn.client_fd, peer_scratch) && peer_scratch.len > 0 && peer_scratch.len <= 46 {
            conn.client_ip.append(peer_scratch);
        }
    }
    ep_scratch.clear();
    if conn.ep_name.len > 0 { ep_scratch.append(span_slice(local_bufs.items, conn.ep_name)); }

    var relay_used = false;
    defer if relay_used && (http1_relay.state.active || http1_relay.state.input.active || http1_relay.state.http.phase != 0 ||
        http1_relay.metadata.len > 0 || http1_relay.wire.len > 0 || http1_relay.output.len > 0 || http1_relay.unread.len > 0) {
        http1_reset_relay(http1_relay);
    };
    if conn.resumed_http1 && conn.active_relay {
        relay_used = true;
        if conn.has_local_relay {
            edge_local_restore_relay(local_bufs, conn, http1_relay);
        } else {
            let restored = conn.session_image.len > 0 &&
                http1_restore_relay(http1_relay, span_slice(local_bufs.items, conn.session_image));
            edge_local_free_buf(local_bufs, conn.session_image);
            if !restored {
                edge_ep_detach_conn(ep, ep_origins, conn, false);
                edge_close_idle(conn.client_fd, ssl, 0, conn.h2_wakeup, conn.client_nonblock);
                conn.tls_ssl = 0;
                conn.h2_wakeup = H2Wakeup { .. };
                publish_edge_metrics(init.wakeup, EdgeMetricMsg { listener_id: conn.listener_id, cancel: conn.cancel, complete: true, .. });
                return false;
            }
        }
    }
    var h2_resume: u8[>..] = [];
    if use_h2 && conn.session_image.len > 0 {
        h2_resume.append(span_slice(local_bufs.items, conn.session_image));
        edge_local_free_buf(local_bufs, conn.session_image);
    }

    var h2_park = H2Park { wakeup: conn.h2_wakeup, close_only: closing, .. };
    let wait_for = if conn.is_tcp {
        relay_used = true;
        edge_drive_tcp(http1_relay, t, cfg, balancer, up_pool, conn.tcp_svc_idx, ep_scratch, worker_stats, closing)
    } else if probing {
        1
    } else if use_h2 {
        if !h2_local_slot_valid(conn.h2_local_slot, local_h2s.len) {
            if free_h2_slots.len > 0 {
                conn.h2_local_slot = free_h2_slots[free_h2_slots.len - 1];
                free_h2_slots.pop();
                local_h2s[conn.h2_local_slot] = EdgeLocalH2 { .. };
            } else {
                conn.h2_local_slot = local_h2s.len;
                local_h2s.push(EdgeLocalH2 { .. });
            }
        }
        h2_serve_with_scratch(t, init_buf, true, cfg, balancer, mw_state, pa, spool, worker_stats, up_pool, ep_scratch,
            h2_decoder, work_direct_grpc, edge_request, http1_response, null, h2_resume, h2_park, conn.client_ip,
            init.inbox.reader, other_conns, conn.cancel, init.shared_stats,
            local_h2s[conn.h2_local_slot], h2_pools)
    } else {
        relay_used = true;
        serve_http1_connection_ep(t, init_buf, cfg, balancer, mw_state, pa, spool, worker_stats, up_pool, ep_scratch,
            edge_request, http1_response, true, conn.resumed_http1, h2_park, http1_relay, closing, conn.client_ip, sock_ready, worker_now)
    };

    var parked = false;
    var handed_to_tunnel = false;
    let active_http1 = http1_relay.state.active || http1_relay.state.input.active;
    let active = active_http1 || h2_park.active;
    if wait_for > 0 {
        let can_keep = !stop_requested() || drain_relay_open(active, stream_drain_deadline(), clock_ns());
        if can_keep {
            // Check fast-path handoff to dedicated plain TCP/WebSocket tunnel workers.
            let lease = http1_relay.state.origin;
            // Keep least-connection tunnels on their owner until the lease ends.
            let keep_lease = lease.service >= 0 && lease.service < cfg.services.len &&
                cfg.services[lease.service].strategy_kind == 2;
            if !keep_lease && active_http1 && ssl == 0 && lease.transport.tls_ssl == 0 &&
                (http1_relay.state.tcp.phase == EDGE_TCP_FORWARD || http1_relay.state.websocket.upgraded) &&
                init.tunnels.len > 0 && !stop_requested() {
                var cursors_out: EdgeServiceCursor[>..] = [];
                var umask = conn.unhealthy_mask;
                for si in balancer.services.len {
                    let st .= balancer.services[si];
                    cursors_out.push(EdgeServiceCursor { round_robin: st.rr_cursor, weighted: st.weighted_cursor });
                    if si < 64 {
                        var m: u64 = 0;
                        for bi in 16 { if !st.backends[bi].healthy { m = m | ((1 as u64) << bi); } }
                        umask[si] = m;
                    }
                }
                http1_save_relay(http1_relay, h2_park.image);
                let idle = EdgeIdleConn {
                    job: EdgeConnJob {
                        client_fd: conn.client_fd,
                        tls_ctx: 0,
                        tls_ssl: 0,
                        resumed_http1: true,
                        is_tcp: conn.is_tcp,
                        tcp_svc_idx: conn.tcp_svc_idx,
                        rr_seed: conn.rr_seed,
                        unhealthy_mask: umask,
                        listener_id: conn.listener_id,
                        cancel: conn.cancel,
                        ep_name: copy(ep_scratch),
                        config: copy(saved),
                        revision_seq: mw_state.revision_seq,
                        cursors: copy(cursors_out),
                        session_image: copy(h2_park.image),
                        wait_for: wait_for as! u8,
                        h2_wakeup: h2_park.wakeup,
                        active_relay: true,
                        wake_at_ns: http1_relay.state.wake_at,
                        relay_fd: if http1_relay.state.origin_events == 0 { 0 } else { http1_relay.state.origin.transport.net_fd },
                        relay_events: http1_relay.state.origin_events,
                        client_ip: conn.client_ip,
                    },
                    deadline_ns: 0,
                };
                // Detach both fds from this edge_worker epoll BEFORE handing ownership to tunnel_worker.
                edge_ep_detach_conn(ep, ep_origins, conn, true);
                if tunnel_handoff(init.tunnels, idle, http1_relay) {
                    if http_upstream_backend_current(cfg, balancer, lease) {
                        balancer_release(balancer, lease.service, lease.backend, true);
                    }
                    handed_to_tunnel = true;
                    parked = true;
                }
            }
            if !handed_to_tunnel {
                var probe_prefix: u8[..3] = [];
                if probing { probe_prefix.append(init_buf); }
                var still_clean = fast_bal;
                if still_clean {
                    for si in balancer.services.len {
                        let b0 .= balancer.services[si].backends[0];
                        if !b0.healthy || b0.active_conns != 0 {
                            still_clean = false;
                            balancer.worker_dirty = true;
                            break;
                        }
                    }
                }
                if !still_clean {
                    if conn.cursors.len != balancer.services.len {
                        if conn.cursors.len > 0 {
                            free_slice(local_cursors, local_cursors.items[conn.cursors.off..conn.cursors.off + conn.cursors.len]);
                            conn.cursors = Span { .. };
                        }
                        if balancer.services.len > 0 {
                            let s = alloc_slice(local_cursors, balancer.services.len);
                            conn.cursors = Span { off: local_cursors.items.range_index(s), len: s.len };
                        }
                    }
                    var any_unhealthy = false;
                    for si in balancer.services.len {
                        let st .= balancer.services[si];
                        local_cursors.items[conn.cursors.off + si] = EdgeServiceCursor {
                            round_robin: st.rr_cursor,
                            weighted: st.weighted_cursor,
                        };
                        if si < 64 {
                            var m: u64 = 0;
                            let scount = min(cfg.services[si].server_count, 16);
                            for bi in scount { if st.backends[bi].probe_failed { m = m | ((1 as u64) << bi); } }
                            conn.unhealthy_mask[si] = m;
                            if m != 0 { any_unhealthy = true; }
                        }
                    }
                    conn.has_custom_health = any_unhealthy;
                    if any_unhealthy { balancer.worker_dirty = true; }
                }
                conn.resumed_http1 = !probing && (active_http1 || (h2_park.image.len == 0 && conn.h2_local_slot < 0));
                conn.revision_seq = mw_state.revision_seq;
                conn.wait_for = wait_for as! u8;
                conn.probe_prefix = probe_prefix;
                conn.h2_wakeup = h2_park.wakeup;
                conn.active_relay = active;
                conn.wake_at_ns = if active_http1 { http1_relay.state.wake_at } else { h2_park.next_wake_ns };
                conn.relay_fd = if active_http1 {
                    if http1_relay.state.origin_events == 0 { 0 }
                    else if http1_relay.state.distributed.active { http1_relay.state.distributed.wakeup.reader }
                    else if http1_relay.state.dial.worker > 0 { http1_relay.state.dial.wakeup.reader }
                    else { http1_relay.state.origin.transport.net_fd }
                } else if h2_park.active { h2_park.wakeup.reader } else { 0 };
                conn.relay_events = if active_http1 { http1_relay.state.origin_events } else { 1 };
                conn.deadline_ns = if active && !h2_park.waiting_input { 0 } else { (if worker_now > 0 { worker_now } else { clock_ns() }) + 30000000000 };
                if !active_http1 && h2_park.direct_count > 0 {
                    conn.h2_direct_count = h2_park.direct_count;
                    conn.h2_direct_fds = h2_park.direct_fds;
                    conn.h2_direct_events = h2_park.direct_events;
                } else {
                    conn.h2_direct_count = 0;
                }
                if active_http1 {
                    edge_local_save_relay(local_bufs, http1_relay, conn);
                } else if h2_park.image.len > 0 {
                    conn.session_image = edge_local_save_buf(local_bufs, h2_park.image);
                }
                parked = true;
            }
        }
    }

    if !parked {
        edge_ep_detach_conn(ep, ep_origins, conn, false);
        if http1_relay.state.active {
            if conn.is_tcp { edge_finish_tcp(http1_relay, cfg, balancer, up_pool, worker_stats, closing); }
            else { let _ = http1_finish_relay(http1_relay, t, false, cfg, balancer, mw_state, spool, worker_stats, up_pool); }
        }
        if h2_park.active {
            h2_park.close_only = true;
            if conn.h2_local_slot >= 0 {
                let _ = h2_serve_with_scratch(t, "", false, cfg, balancer, mw_state, pa, spool, worker_stats, up_pool, ep_scratch,
                    h2_decoder, work_direct_grpc, edge_request, http1_response, null, "", h2_park, conn.client_ip,
                    init.inbox.reader, other_conns, conn.cancel, init.shared_stats,
                    local_h2s[conn.h2_local_slot], h2_pools);
            } else {
                var active_image: u8[>..] = [];
                active_image.append(h2_park.image);
                let _ = serve_h2_connection_ep(t, "", false, cfg, balancer, mw_state, pa, spool, worker_stats, up_pool, ep_scratch,
                    null, active_image, h2_park);
            }
        }
        transport_close(t);
        conn.tls_ssl = 0;
        if h2_park.wakeup.reader > 0 { net_close(h2_park.wakeup.reader); }
        if h2_park.wakeup.writer > 0 { net_close(h2_park.wakeup.writer); }
        conn.h2_wakeup = H2Wakeup { .. };
    }

    // Include records emitted during cleanup exactly once.
    worker_recorded += spool.recorded_count;
    if !parked {
        edge_stats_publish_local(init.shared_stats, worker_stats, worker_recorded, cfg.metrics_enabled);
        edge_stats_reset_local(worker_stats);
        worker_recorded = 0;
        publish_edge_metrics(init.wakeup, EdgeMetricMsg { listener_id: conn.listener_id, cancel: conn.cancel, complete: true, .. });
        return false;
    }
    return !handed_to_tunnel;
}

thread_fn edge_worker(init: EdgeWorkerInit) {
    defer tls_thread_stop();
    let ep = epoll_new();
    defer if ep > 0 { epoll_close(ep); };
    if ep > 0 {
        let _ = epoll_ctl(ep, 1, init.inbox.reader, 1, -1);
    }
    var mw_state = MiddlewareState { volatile_policy_db: init.volatile_policy_db, static_cache_db: init.static_cache_db, .. };
    var pa = PlatformAdmission { policy_revision: -1, policy_reader: init.policy_reader, .. };
    var up_pool = UpstreamPool { shared: init.upstream_cache, http_workers: init.http_workers, ep_fd: ep, .. };
    defer upstream_pool_close_local(up_pool);
    if init.runtime_db_path.len > 0 {
        let _ = middleware_open_rl_db(mw_state, init.runtime_db_path);
        let _ = admission_open_budget_db(pa, init.runtime_db_path);
    } else {
        pa.budget_db = init.volatile_policy_db;
        pa.shared_budget_db = true;
    }
    defer middleware_close_rl_db(mw_state);
    defer if !pa.shared_budget_db { admission_close_budget_db(pa); };

    var cfg = GatewayConfig { .. };
    var balancer = BalancerPool { .. };
    var spool = UsageSpool { .. };
    var worker_stats = GatewayRuntimeStats { .. };
    var worker_recorded: i64 = 0;
    var cached_cfg_ver: i64 = -1;
    var edge_request = HttpMessage { .. };
    var h2_decoder = HpackDynTable { .. };
    var grpc_origin_decoder = HpackDynTable { .. };
    var work_direct_grpc = H2DirectGrpc { decoder: grpc_origin_decoder, .. };
    var http1_response = HttpMessage { .. };
    var http1_relay = Http1Relay { .. };
    var peer_scratch: u8[>..] = [];
    var ep_scratch: u8[>..] = [];

    var local_bufs = slice_pool<u8> { .. };
    var local_cursors = slice_pool<EdgeServiceCursor> { .. };
    var local_h2s: EdgeLocalH2[>..<] = [];
    var free_h2_slots: i64[>..<] = [];
    var h2_pool_bytes = slice_pool<u8> { .. };
    var h2_pool_spans = slice_pool<Span> { .. };
    var h2_pool_slots = slice_pool<H2StreamSlot> { .. };
    var h2_pool_relays = slice_pool<H2RelayStream> { .. };
    var h2_pool_dg_streams = slice_pool<H2DirectGrpcStream> { .. };
    var h2_pool_headers = slice_pool<H2RequestHeader> { .. };
    var h2_pool_free_headers = slice_pool<i64> { .. };
    var h2_pool_runs = slice_pool<slice_pool_detail::node> { .. };
    var h2_pools = EdgeLocalH2Pools {
        bytes: h2_pool_bytes,
        spans: h2_pool_spans,
        slots: h2_pool_slots,
        relays: h2_pool_relays,
        dg_streams: h2_pool_dg_streams,
        headers: h2_pool_headers,
        free_headers: h2_pool_free_headers,
        runs: h2_pool_runs,
    };
    var snapshots: EdgePendingSnapshot[>..] = [];
    var next_snap_id: i64 = 0;
    var conns: EdgeLocalConn[>..<] = [];
    var free_slots: i64[>..<] = [];
    var active_count: i64 = 0;
    var ep_origins: EdgeEpOrigin[>..<] = [];
    var ev_data: i64[256] = [0; 256];
    var ev_events: u8[256] = [0; 256];
    var slot_flags: u8[>..<] = [];
    var ready_slots: i64[>..<] = [];
    var handles: i64[>..<] = [];
    var interests: u8[>..<] = [];
    var ready: u8[>..<] = [];
    var watch_start: i64[>..<] = [];
    var raw_job: u8[>..] = [];
    var inbox_closed = false;
    var inbox_ready = true;
    var prev_edge_ev = false;
    var next_sweep = clock_ns() + 50000000;
    var cached_next_timer: i64 = 0;
    var last_stats_flush_ns: i64 = clock_ns();
    var next_pool_sweep: i64 = 0;
    var idle_since: i64 = 0;

    var retry_settlements_at: i64 = 0;
    loop {
        if (mw_state.pending_releases.len > 0 || mw_state.pending_grants.len > 0) && clock_ns() >= retry_settlements_at {
            concurrency_retry_releases(mw_state);
            inference_retry_settlements(mw_state);
            retry_settlements_at = clock_ns() + 100000000;
        }
        if (inbox_ready || stop_requested()) && !inbox_closed {
            edge_wakeup_drain(init.inbox.reader);
            inbox_ready = false;
            for _ in 128 {
                raw_job.clear();
                let rc = channel::try_recv(init.inbox.jobs, raw_job);
                if rc == 0 { break; }
                if rc < 0 {
                    inbox_closed = true;
                    break;
                }
                let jobs, ok = from_bytes<EdgeConnJob[>..]>(raw_job);
                if !ok { continue; }
                for job in jobs {
                    let sid = edge_local_acquire_snapshot(snapshots, next_snap_id, job.config);
                    if job.refresh_only {
                        // Pin one snapshot for idle keep-alives, even when the
                        // worker receives no new clients after a reload.
                        for entry in snapshots {
                            if entry.current { entry.references--; }
                            entry.current = entry.id == sid;
                            if entry.current { entry.unhealthy = job.unhealthy_mask; }
                        }
                        continue;
                    }
                    var cspan = Span { .. };
                    if job.cursors.len > 0 {
                        let s = alloc_slice(local_cursors, job.cursors.len);
                        copy_from(s, job.cursors);
                        cspan = Span { off: local_cursors.items.range_index(s), len: s.len };
                    }
                    let cnb = job.client_fd > 0 && net_raw_set_nonblock((job.client_fd - 1) as! u64, true);
                    let accept_now = clock_ns();
                    var job_unhealthy = false;
                    for ui in 64 { if job.unhealthy_mask[ui] != 0 { job_unhealthy = true; break; } }
                    var conn = EdgeLocalConn {
                        active: true,
                        client_fd: job.client_fd,
                        client_nonblock: cnb,
                        tls_ctx: job.tls_ctx,
                        tls_ssl: job.tls_ssl,
                        resumed_http1: job.resumed_http1,
                        is_tcp: job.is_tcp,
                        tcp_svc_idx: job.tcp_svc_idx,
                        rr_seed: job.rr_seed,
                        unhealthy_mask: job.unhealthy_mask,
                        has_custom_health: job_unhealthy,
                        listener_id: job.listener_id,
                        cancel: job.cancel,
                        ep_name: edge_local_save_buf(local_bufs, job.ep_name),
                        snapshot_id: sid,
                        revision_seq: job.revision_seq,
                        cursors: cspan,
                        session_image: edge_local_save_buf(local_bufs, job.session_image),
                        wait_for: job.wait_for,
                        probe_prefix: job.probe_prefix,
                        h2_wakeup: job.h2_wakeup,
                        active_relay: job.active_relay,
                        close_only: job.close_only,
                        wake_at_ns: job.wake_at_ns,
                        relay_fd: job.relay_fd,
                        relay_events: job.relay_events,
                        tls_deadline_ns: job.tls_deadline_ns,
                        client_ip: job.client_ip,
                        deadline_ns: accept_now + 30000000000,
                    };
                    if edge_local_step_conn(init, ep, ep_origins, conn, false, active_count > 0 || channel::len(init.inbox.jobs) > 0, false, accept_now,
                        worker_stats, worker_recorded, local_bufs, local_cursors, snapshots,
                        local_h2s, free_h2_slots, h2_pools,
                        cfg, balancer, mw_state, pa, spool, up_pool, cached_cfg_ver,
                        edge_request, h2_decoder, work_direct_grpc, http1_response, http1_relay, peer_scratch, ep_scratch) {
                        var slot: i64 = -1;
                        if free_slots.len > 0 {
                            slot = free_slots[free_slots.len - 1];
                            free_slots.pop();
                            conns[slot] = conn;
                        } else {
                            slot = conns.len;
                            conns.push(conn);
                            slot_flags.push(0);
                        }
                        active_count++;
                        if ep > 0 { edge_ep_sync_conn(ep, slot, ep_origins, conns[slot]); }
                        if conns[slot].wake_at_ns > 0 && (cached_next_timer == 0 || conns[slot].wake_at_ns < cached_next_timer) {
                            cached_next_timer = conns[slot].wake_at_ns;
                        }
                        if conns[slot].deadline_ns > 0 && (cached_next_timer == 0 || conns[slot].deadline_ns < cached_next_timer) {
                            cached_next_timer = conns[slot].deadline_ns;
                        }
                    } else {
                        edge_local_free_conn(local_bufs, local_cursors, snapshots, local_h2s, free_h2_slots, h2_pools, conn);
                    }
                }
            }
            if !inbox_closed && channel::len(init.inbox.jobs) > 0 {
                inbox_ready = true;
            }
        }

        if stop_requested() {
            let drain = stream_drain_deadline();
            let now = clock_ns();
            let drain_expired = drain > 0 && now >= drain;
            for ci in conns.len {
                if !conns[ci].active { continue; }
                let h2_slot = conns[ci].h2_local_slot;
                let notify_h2 = h2_local_slot_valid(h2_slot, local_h2s.len) && !local_h2s[h2_slot].drain_notified;
                if drain_visit_connection(conns[ci].active_relay, drain_expired, notify_h2) {
                    let keep = edge_local_step_conn(init, ep, ep_origins, conns[ci], drain_expired, true, false, now,
                        worker_stats, worker_recorded, local_bufs, local_cursors, snapshots,
                        local_h2s, free_h2_slots, h2_pools,
                        cfg, balancer, mw_state, pa, spool, up_pool, cached_cfg_ver,
                        edge_request, h2_decoder, work_direct_grpc, http1_response, http1_relay, peer_scratch, ep_scratch);
                    if !keep {
                        edge_local_free_conn(local_bufs, local_cursors, snapshots, local_h2s, free_h2_slots, h2_pools, conns[ci]);
                        conns[ci] = EdgeLocalConn { .. };
                        free_slots.push(ci);
                        active_count--;
                    } else if ep > 0 {
                        edge_ep_sync_conn(ep, ci, ep_origins, conns[ci]);
                    }
                }
            }
            if inbox_closed && (active_count == 0 || drain_expired) { break; }
        } else if inbox_closed && active_count == 0 {
            break;
        }

        // Some cached origins have no epoll registration. Run even if no
        // more clients arrive, without adding a wakeup to the worker loop.
        if up_pool.count > 0 || init.sweep_shared {
            let now = clock_ns();
            if now >= next_pool_sweep {
                upstream_pool_expire(up_pool, now_unix_us(), init.sweep_shared);
                next_pool_sweep = now + 1000000000;
            }
        }

        // Only parked connections own spans in local_bufs. Wait for a quiet
        // worker before reclaiming free pool and K stack pages.
        if active_count != 0 || inbox_ready {
            idle_since = 0;
        } else if idle_since >= 0 && local_bufs.items.len >= 131072 {
            let now = clock_ns();
            if idle_since == 0 { idle_since = now; }
            else if now - idle_since >= 1000000000 {
                let _ = trim(local_bufs);
                http1_reset_relay(http1_relay);
                let _ = trim_memory();
                idle_since = -1;
            }
        }

        // Coalesce shared stats mutex writes across poll cycles via verified trigger.
        let pending_stats = worker_stats.proxied_requests + worker_stats.rejected_requests + worker_stats.upstream_errors + worker_recorded;
        let stats_now = clock_ns();
        let force_flush = stop_requested() || active_count == 0 || !prev_edge_ev;
        let stats_elapsed = if stats_now >= last_stats_flush_ns { min(stats_now - last_stats_flush_ns, 1000000000000) } else { 0 };
        if pending_stats > 0 && http1_stats_should_flush(min(pending_stats, 1000000), stats_elapsed, 64, 5000000, force_flush) {
            edge_stats_publish_local(init.shared_stats, worker_stats, worker_recorded, cfg.metrics_enabled);
            edge_stats_reset_local(worker_stats);
            worker_recorded = 0;
            last_stats_flush_ns = stats_now;
        }

        if ep > 0 {
            let poll_started = stats_now;
            var poll_ms: i64 = if inbox_ready { 0 } else if active_count == 0 && !stop_requested() { EDGE_EMPTY_WAIT_MS } else { 50 };
            if poll_ms > 0 && stop_requested() {
                let drain = stream_drain_deadline();
                if drain > 0 { poll_ms = min(poll_ms, max(0, drain - poll_started + 999999) / 1000000); }
            }
            var has_due_timer = false;
            if poll_ms > 0 && active_count > 0 {
                if cached_next_timer == 0 || poll_started >= cached_next_timer {
                    var min_t: i64 = 9223372036854775807;
                    for si in conns.len {
                        if !conns[si].active { continue; }
                        let w = conns[si].wake_at_ns;
                        if w > 0 && w < min_t { min_t = w; }
                        let d = conns[si].deadline_ns;
                        if d > 0 && d < min_t { min_t = d; }
                    }
                    cached_next_timer = min_t;
                }
                if cached_next_timer <= poll_started {
                    poll_ms = 0;
                    has_due_timer = true;
                } else if cached_next_timer < 9223372036854775807 {
                    let rem_ms = (cached_next_timer - poll_started + 999999) / 1000000;
                    if rem_ms < poll_ms { poll_ms = rem_ms; }
                }
            }
            let edge_spin: i32 = if prev_edge_ev && poll_ms > 0 && active_count > 0 && !stop_requested() { 20 } else { 0 };
            let nev = epoll_wait_fast(ep, ev_data, ev_events, poll_ms as! i32, edge_spin);
            prev_edge_ev = nev > 0;
            if nev < 0 { sleep_ms(1); }
            ready_slots.clear();
            if nev > 0 {
                for ei in nev {
                    let tag = ev_data[ei];
                    let ev = ev_events[ei];
                    if tag == -1 {
                        inbox_ready = true;
                        continue;
                    }
                    if tag >= EDGE_EP_ORIGIN_BASE {
                        let oi = tag - EDGE_EP_ORIGIN_BASE;
                        if oi >= 0 && oi < ep_origins.len {
                            let slot = ep_origins[oi].slot;
                            if slot >= 0 && slot < conns.len && conns[slot].active {
                                if slot_flags[slot] == 0 { ready_slots.push(slot); }
                                slot_flags[slot] = slot_flags[slot] | 2;
                            } else if ep_origins[oi].fd > 0 {
                                // Idle pooled upstream fd got FIN/RST or unsolicited bytes: remove from epoll and evict from pool.
                                let dead_fd = ep_origins[oi].fd;
                                let _ = epoll_ctl(ep, 3, dead_fd, 0, 0);
                                ep_origins[oi] = EdgeEpOrigin { .. };
                                upstream_pool_evict_fd(up_pool, dead_fd);
                            }
                        }
                        continue;
                    }
                    if tag >= 0 {
                        let slot = tag >> 5;
                        let kind = tag & 31;
                        if slot < 0 || slot >= conns.len || !conns[slot].active { continue; }
                        if kind == 0 {
                            if conns[slot].wait_for == HTTP1_WATCH_DISCONNECT {
                                if (ev & 4) != 0 {
                                    if slot_flags[slot] == 0 { ready_slots.push(slot); }
                                    slot_flags[slot] = slot_flags[slot] | 5;
                                } else if (ev & 1) != 0 {
                                    // Pipelined bytes while waiting for upstream: suppress EPOLLIN until relay finishes.
                                    conns[slot].client_suppress_in = true;
                                    edge_ep_sync_conn(ep, slot, ep_origins, conns[slot]);
                                }
                            } else {
                                if slot_flags[slot] == 0 { ready_slots.push(slot); }
                                slot_flags[slot] = slot_flags[slot] | 1;
                            }
                        } else {
                            if slot_flags[slot] == 0 { ready_slots.push(slot); }
                            slot_flags[slot] = slot_flags[slot] | 2;
                        }
                    }
                }
            }

            let now = clock_ns();
            // Response-first 2-pass dispatch: finish ready upstream responses (flags & 2)
            // before starting new incoming client requests to minimize tail latency and
            // immediately recycle pooled origin sockets.
            for pass in 2 {
                for ri in ready_slots.len {
                    let slot = ready_slots[ri];
                    let flags = slot_flags[slot];
                    if flags == 0 { continue; }
                    if pass == 0 && (flags & 2) == 0 { continue; }
                    slot_flags[slot] = 0;
                    if slot < 0 || slot >= conns.len || !conns[slot].active { continue; } // bce:elide
                    let sock_ready = (flags & 1) != 0;
                    let rdhup = (flags & 4) != 0;
                    let expired = conns[slot].wait_for != HTTP1_WATCH_CLEANUP && ( // bce:elide
                        (conns[slot].deadline_ns > 0 && now >= conns[slot].deadline_ns) || // bce:elide
                        (conns[slot].wait_for == HTTP1_WATCH_DISCONNECT && rdhup && !conns[slot].is_tcp && // bce:elide
                            socket_peer_closed(conns[slot].client_fd))); // bce:elide
                    let keep = edge_local_step_conn(init, ep, ep_origins, conns[slot], expired,
                        active_count > 1 || inbox_ready || channel::len(init.inbox.jobs) > 0, sock_ready && !rdhup, now,
                        worker_stats, worker_recorded, local_bufs, local_cursors, snapshots,
                        local_h2s, free_h2_slots, h2_pools,
                        cfg, balancer, mw_state, pa, spool, up_pool, cached_cfg_ver,
                        edge_request, h2_decoder, work_direct_grpc, http1_response, http1_relay, peer_scratch, ep_scratch);
                    if !keep {
                        edge_local_free_conn(local_bufs, local_cursors, snapshots, local_h2s, free_h2_slots, h2_pools, conns[slot]);
                        conns[slot] = EdgeLocalConn { .. };
                        free_slots.push(slot);
                        active_count--;
                    } else {
                        edge_ep_sync_conn(ep, slot, ep_origins, conns[slot]);
                        if conns[slot].wake_at_ns > 0 && conns[slot].wake_at_ns < cached_next_timer {
                            cached_next_timer = conns[slot].wake_at_ns;
                        }
                        if conns[slot].deadline_ns > 0 && conns[slot].deadline_ns < cached_next_timer {
                            cached_next_timer = conns[slot].deadline_ns;
                        }
                    }
                }
            }

            if active_count > 0 && (nev <= 0 || has_due_timer || now >= next_sweep) {
                if now >= next_sweep { next_sweep = now + 50000000; }
                for si in conns.len {
                    if !conns[si].active { continue; }
                    let wake_due = conns[si].wake_at_ns > 0 && now >= conns[si].wake_at_ns;
                    let expired = conns[si].wait_for != HTTP1_WATCH_CLEANUP && (
                        (conns[si].deadline_ns > 0 && now >= conns[si].deadline_ns) ||
                        dial_cancel_requested(conns[si].cancel));
                    if wake_due || expired {
                        let keep = edge_local_step_conn(init, ep, ep_origins, conns[si], expired,
                            active_count > 1 || inbox_ready || channel::len(init.inbox.jobs) > 0, false, now,
                            worker_stats, worker_recorded, local_bufs, local_cursors, snapshots,
                            local_h2s, free_h2_slots, h2_pools,
                            cfg, balancer, mw_state, pa, spool, up_pool, cached_cfg_ver,
                            edge_request, h2_decoder, work_direct_grpc, http1_response, http1_relay, peer_scratch, ep_scratch);
                        if !keep {
                            edge_local_free_conn(local_bufs, local_cursors, snapshots, local_h2s, free_h2_slots, h2_pools, conns[si]);
                            conns[si] = EdgeLocalConn { .. };
                            free_slots.push(si);
                            active_count--;
                        } else {
                            edge_ep_sync_conn(ep, si, ep_origins, conns[si]);
                            if conns[si].wake_at_ns > 0 && conns[si].wake_at_ns < cached_next_timer {
                                cached_next_timer = conns[si].wake_at_ns;
                            }
                            if conns[si].deadline_ns > 0 && conns[si].deadline_ns < cached_next_timer {
                                cached_next_timer = conns[si].deadline_ns;
                            }
                        }
                    }
                }
                cached_next_timer = 0;
            }
            continue;
        }

        // Non-Linux poll fallback.
        inbox_ready = true;
        handles.clear();
        interests.clear();
        watch_start.clear();
        handles.push(init.inbox.reader);
        interests.push(1);
        let poll_started = clock_ns();
        var poll_ms: i64 = if active_count == 0 && !stop_requested() { EDGE_EMPTY_WAIT_MS } else { 50 };
        if stop_requested() {
            let drain = stream_drain_deadline();
            if drain > 0 { poll_ms = min(poll_ms, max(0, drain - poll_started + 999999) / 1000000); }
        }
        for c in conns {
            watch_start.push(handles.len);
            if !c.active { continue; }
            handles.push(if c.wait_for == HTTP1_WATCH_CLEANUP || (c.wait_for == HTTP1_WATCH_DISCONNECT && c.is_tcp) { 0 } else { c.client_fd });
            interests.push(c.wait_for);
            handles.push(c.relay_fd);
            interests.push(c.relay_events);
            for di in c.h2_direct_count {
                handles.push(c.h2_direct_fds[di]);
                interests.push(c.h2_direct_events[di]);
            }
            if c.deadline_ns > 0 && c.deadline_ns <= poll_started { poll_ms = 0; }
            if c.wake_at_ns > 0 {
                poll_ms = min(poll_ms, max(0, c.wake_at_ns - poll_started + 999999) / 1000000);
            }
        }
        ready.clear();
        ready.resize(handles.len, 0);
        let polled = socket_poll_wait(handles, interests, ready, poll_ms as! i32);
        if polled < 0 { sleep_ms(1); }

        let now = clock_ns();
        // Darwin has no POLLRDHUP. Check EOF without consuming pipelined
        // bytes or spinning on a readable socket during an active transfer.
        let sweep_disconnects = now >= next_sweep;
        if sweep_disconnects { next_sweep = now + 50000000; }
        for idx in conns.len {
            if !conns[idx].active { continue; }
            let w = watch_start[idx];
            let sock_ready = ready[w] != 0;
            var wake_ready = ready[w + 1] != 0 || (conns[idx].wake_at_ns > 0 && now >= conns[idx].wake_at_ns);
            if !wake_ready {
                for di in conns[idx].h2_direct_count {
                    if ready[w + 2 + di] != 0 { wake_ready = true; break; }
                }
            }
            let expired = conns[idx].wait_for != HTTP1_WATCH_CLEANUP && (
                (conns[idx].deadline_ns > 0 && now >= conns[idx].deadline_ns) ||
                dial_cancel_requested(conns[idx].cancel) ||
                (conns[idx].wait_for == HTTP1_WATCH_DISCONNECT && (sock_ready || sweep_disconnects) && !conns[idx].is_tcp && socket_peer_closed(conns[idx].client_fd)));
            if expired || sock_ready || wake_ready {
                let keep = edge_local_step_conn(init, ep, ep_origins, conns[idx], expired, active_count > 1 || channel::len(init.inbox.jobs) > 0, sock_ready, now,
                    worker_stats, worker_recorded, local_bufs, local_cursors, snapshots,
                    local_h2s, free_h2_slots, h2_pools,
                    cfg, balancer, mw_state, pa, spool, up_pool, cached_cfg_ver,
                    edge_request, h2_decoder, work_direct_grpc, http1_response, http1_relay, peer_scratch, ep_scratch);
                if !keep {
                    edge_local_free_conn(local_bufs, local_cursors, snapshots, local_h2s, free_h2_slots, h2_pools, conns[idx]);
                    conns[idx] = EdgeLocalConn { .. };
                    free_slots.push(idx);
                    active_count--;
                }
            }
        }
    }

    for rem in conns.len {
        if !conns[rem].active { continue; }
        let _ = edge_local_step_conn(init, ep, ep_origins, conns[rem], true, true, false, 0,
            worker_stats, worker_recorded, local_bufs, local_cursors, snapshots,
            local_h2s, free_h2_slots, h2_pools,
            cfg, balancer, mw_state, pa, spool, up_pool, cached_cfg_ver,
            edge_request, h2_decoder, work_direct_grpc, http1_response, http1_relay, peer_scratch, ep_scratch);
        edge_local_free_conn(local_bufs, local_cursors, snapshots, local_h2s, free_h2_slots, h2_pools, conns[rem]);
    }
    edge_stats_publish_local(init.shared_stats, worker_stats, worker_recorded, cfg.metrics_enabled);
}

struct BgSyncArgs {
    cancel: u64,
    wakeup: i64,
    cfg_text: u8[],
    usage_dir: u8[],
}

struct BgHealthUpdate {
    version: i64,
    svc_idx: i64,
    backend_idx: i64,
    healthy: bool,
}

let HEALTH_PROBE_MIN_TIMEOUT_MS: i64 = 100;
let HEALTH_PROBE_MAX_TIMEOUT_MS: i64 = 2500;

// Bound a health probe to a fraction of the service interval. A frozen node
// must not hold the single background probe worker for the full request timeout.
fn health_probe_timeout_ms(svc: const ServiceCfg&) -> i64
    requires svc.connect_timeout_ms >= 0 && svc.health_interval_ms >= 0
    ensures exact: result >= HEALTH_PROBE_MIN_TIMEOUT_MS && result <= HEALTH_PROBE_MAX_TIMEOUT_MS
{
    let connect_budget = if svc.connect_timeout_ms < HEALTH_PROBE_MIN_TIMEOUT_MS {
        HEALTH_PROBE_MIN_TIMEOUT_MS
    } else if svc.connect_timeout_ms > HEALTH_PROBE_MAX_TIMEOUT_MS {
        HEALTH_PROBE_MAX_TIMEOUT_MS
    } else { svc.connect_timeout_ms };
    let interval_raw = svc.health_interval_ms / 2;
    let interval_budget = if interval_raw < HEALTH_PROBE_MIN_TIMEOUT_MS {
        HEALTH_PROBE_MIN_TIMEOUT_MS
    } else if interval_raw > HEALTH_PROBE_MAX_TIMEOUT_MS {
        HEALTH_PROBE_MAX_TIMEOUT_MS
    } else { interval_raw };
    let selected = if connect_budget < interval_budget { connect_budget } else { interval_budget };
    if selected < HEALTH_PROBE_MIN_TIMEOUT_MS { return HEALTH_PROBE_MIN_TIMEOUT_MS; }
    if selected > HEALTH_PROBE_MAX_TIMEOUT_MS { return HEALTH_PROBE_MAX_TIMEOUT_MS; }
    return selected;
}

thread_fn bg_health_usage_worker(args: BgSyncArgs) {
    defer tls_thread_stop();
    var cfg = GatewayConfig { .. };
    var cerr: u8[>..] = [];
    if !parse_and_validate_gateway_config(args.cfg_text, cfg, cerr) { return; }

    var spool = UsageSpool { .. };
    let _ = usage_spool_init(spool, args.usage_dir);
    var ingest_ep: u8[>..] = [];
    ingest_ep.append(cfg_str(cfg, cfg.cloud_ingest_endpoint));
    var ingest_tok: u8[>..] = [];
    let tenv = cfg_str(cfg, cfg.cloud_ingest_token_env);
    if tenv.len > 0 { let _ = env(tenv, ingest_tok); }
    var ingest_ca: u8[>..] = [];
    ingest_ca.append(cfg_str(cfg, cfg.cloud_ingest_ca_file));

    var elapsed_ms: i64 = 0;
    var health_version: i64 = 1;
    var last_probe_ms: i64[64] = [-100000; 64];
    while !stop_requested() {
        sleep_ms(100);
        elapsed_ms += 100;

        // Apply live config updates pushed by SIGHUP, file-watcher, or Node API PUT /snapshot
        var updated = false;
        loop {
            let cu, ok = qpoll<BgConfigUpdate>();
            if !ok { break; }
            var next_cfg = GatewayConfig { .. };
            var uerr: u8[>..] = [];
            if parse_and_validate_gateway_config(cu.cfg_text, next_cfg, uerr) {
                gateway_config_reset(cfg);
                var uerr2: u8[>..] = [];
                if parse_and_validate_gateway_config(cu.cfg_text, cfg, uerr2) {
                    health_version = cu.version;
                    last_probe_ms = [-100000; 64];
                    updated = true;
                }
            }
        }
        if updated {
            ingest_ep.clear();
            ingest_ep.append(cfg_str(cfg, cfg.cloud_ingest_endpoint));
            ingest_tok.clear();
            let nt = cfg_str(cfg, cfg.cloud_ingest_token_env);
            if nt.len > 0 { let _ = env(nt, ingest_tok); }
            ingest_ca.clear();
            ingest_ca.append(cfg_str(cfg, cfg.cloud_ingest_ca_file));
            for i in 64 { last_probe_ms[i] = -100000; }
        }

        // 1. Active health probes honoring each service's health_interval_ms
        for si in min(cfg.services.len, 64) {
            let hp = cfg_str(cfg, cfg.services[si].health_path);
            if hp.len == 0 { continue; }
            let iv = max(200, cfg.services[si].health_interval_ms);
            if elapsed_ms - last_probe_ms[si] < iv { continue; }
            last_probe_ms[si] = elapsed_ms;
            let probe_timeout_ms = health_probe_timeout_ms(cfg.services[si]);
            for bi in cfg.services[si].server_count {
                if stop_requested() { break; }
                let srv_url = cfg_str(cfg, cfg.services[si].servers[bi].url);
                let probe_url = str(srv_url, hp);
                var resp = HttpMessage { .. };
                let ok = http_client_request_timeout("GET", probe_url, "", "",
                    cfg_str(cfg, cfg.services[si].tls_ca_file), cfg_str(cfg, cfg.services[si].tls_client_cert_file),
                    cfg_str(cfg, cfg.services[si].tls_client_key_file), probe_timeout_ms, resp, "", -1, false, true);
                let _ = qput(BgHealthUpdate {
                    version: health_version,
                    svc_idx: si,
                    backend_idx: bi,
                    healthy: ok && resp.status_code >= 200 && resp.status_code < 500,
                });
                edge_wakeup_notify(args.wakeup);
            }
        }

        // 2. Periodic cloud usage ingest push every 500ms
        if (elapsed_ms % 500) == 0 && ingest_ep.len > 0 && spool.spool_file.len > 0 {
            var lines: i64 = 0;
            var fbytes: i64 = 0;
            let _ = usage_spool_flush_batch(spool, ingest_ep, ingest_tok, ingest_ca, lines, fbytes, args.cancel);
        }
    }
}

// Only the accept loop mutates live configuration. Readers finish the TLS
// handshake and request first, so a client waiting to send its next byte
// cannot hold up the data plane. Queued work owns a reference to its context.
struct ManagementRead {
    fd: i64,
    ctx: u64,
}

struct ManagementReady {
    client: Transport,
    ctx: u64,
    buf: u8[],
    names: Span[],
    values: Span[],
    method: Span,
    path: Span,
    query: Span,
    body: Span,
    exceeded: bool,
}

// Reserve a reply slot before applying any mutation. A slow reader or
// ingest endpoint must never block the accept loop after it commits a change.
struct ManagementSlot { occupied: bool, }

struct ManagementReply {
    client: Transport,
    wire: u8[] = [],
    flush: bool = false,
    dir: u8[] = [],
    endpoint: u8[] = [],
    token: u8[] = [],
    ca: u8[] = [],
}

thread_fn management_writer(cancel: u64) {
    defer tls_thread_stop();
    loop {
        let reply = qget<ManagementReply>();
        var client = reply.client;
        if client.net_fd <= 0 { break; }
        client.management_reply = false;
        if !stop_requested() && net_raw_set_nonblock((client.net_fd - 1) as! u64, true) {
            client.nonblocking = true;
            client.stop_on_signal = true;
            client.io_timeout_ms = 1000;
            if reply.flush {
                var spool = UsageSpool { .. };
                if usage_spool_init(spool, reply.dir) {
                    let _ = node_api_flush_usage(client, spool, reply.endpoint, reply.token, reply.ca, false, cancel);
                } else {
                    let _ = node_api_error(client, 503, "usage_flush_failed", false);
                }
            } else { let _ = transport_write_all(client, reply.wire); }
        }
        transport_close(client);
        let _, _ = qpoll<ManagementSlot>();
    }
}

struct ManagementReader {
    cancel: u64,
    wakeup: i64,
}

thread_fn management_reader(init: ManagementReader) {
    defer tls_thread_stop();
    loop {
        let job = qget<ManagementRead>();
        if job.fd <= 0 { break; }
        if !dial_cancel_attach_borrowed(init.cancel, job.fd) {
            net_close(job.fd);
            tls_ctx_free(job.ctx);
            continue;
        }
        let _ = net_set_timeout(job.fd, 15000, 1000);
        let ssl = if job.ctx != 0 { tls_accept(job.ctx, job.fd) } else { 0 };
        let client = Transport { net_fd: job.fd, tls_ssl: ssl };
        var req = HttpMessage { .. };
        let ok = (job.ctx == 0 || ssl != 0) && http_read_request_with_prefix(client, "", req, true) > 0;
        dial_cancel_detach(init.cancel);
        if !ok || stop_requested() || !qput(ManagementReady {
            client: client, ctx: job.ctx, buf: copy(req.buf),
            names: copy(req.h_names), values: copy(req.h_vals),
            method: req.method, path: req.path, query: req.query, body: req.body,
            exceeded: req.body_limit_exceeded,
        }) {
            transport_close(client);
            tls_ctx_free(job.ctx);
            continue;
        }
        edge_wakeup_notify(init.wakeup);
    }
}

fn serve_mgmt_connection_ex(
    fd: i64,
    tls_ctx: u64,
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    mgmt_token: const u8[:],
    balancer: BalancerPool&,
    pa: PlatformAdmission&,
    ms: MiddlewareState&,
    mstore: ManagedServiceStore&,
    listeners: GatewayListeners? = null,
) {
    let _ = net_set_timeout(fd, 15000, 15000);
    var peer: u8[>..] = [];
    let _ = peer_ip(fd, peer);
    var ssl: u64 = 0;
    if tls_ctx != 0 {
        ssl = tls_accept(tls_ctx, fd);
        if ssl == 0 {
            net_close(fd);
            return;
        }
    }
    let t = Transport { net_fd: fd, tls_ssl: ssl };
    var req = HttpMessage { .. };
    loop {
        let rc = http_read_request_with_prefix(t, "", req, true);
        if rc <= 0 { break; }
        // Management runs on the accept loop. Do not wait there for an idle second request.
        req.keep_alive = false;
        let cont = handle_node_api_request_full(t, req, cfg, snap, spool, stats, mgmt_token, balancer, pa, ms, mstore, peer, listeners);
        if !cont || !req.keep_alive || stop_requested() { break; }
    }
    transport_close(t);
}

fn serve_mgmt_connection(
    fd: i64,
    tls_ctx: u64,
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    stats: GatewayRuntimeStats&,
    mgmt_token: const u8[:],
    balancer: BalancerPool&,
    pa: PlatformAdmission&,
    ms: MiddlewareState&,
) {
    var empty_mstore = ManagedServiceStore { .. };
    serve_mgmt_connection_ex(fd, tls_ctx, cfg, snap, spool, stats, mgmt_token, balancer, pa, ms, empty_mstore);
}

fn edge_collect_pending(pending_edges: EdgePendingQueue&) {
    loop {
        let idle, ok = qpoll<EdgeIdleConn>();
        if !ok { break; }
        edge_park_connection(pending_edges, idle.job, idle.deadline_ns);
    }
}

fn edge_watch_pending(pending_edges: EdgePendingQueue&, read_handles: i64[>..<]&, socket_interests: u8[>..<]&) -> i32 {
    let poll_started_ns = clock_ns();
    var poll_ms: i64 = 50;
    for pending in pending_edges.sockets {
        // Pipelined input can stay readable until this response finishes.
        // A peer check on each poll turn detects disconnects while the origin waits.
        read_handles.push(if pending.wait_for >= HTTP1_WATCH_DISCONNECT { 0 } else { pending.client_fd });
        socket_interests.push(pending.wait_for);
        read_handles.push(pending.relay_fd);
        socket_interests.push(pending.relay_events);
        if pending.deadline_ns > 0 && pending.deadline_ns <= poll_started_ns { poll_ms = 0; }
        if pending.wake_at_ns > 0 {
            poll_ms = min(poll_ms, max(0, pending.wake_at_ns - poll_started_ns + 999999) / 1000000);
        }
    }
    return poll_ms as! i32;
}

fn edge_dispatch_ready(pending_edges: EdgePendingQueue&, live: GatewayListeners&, read_ready: const u8[:],
    pending_start: i64,
) -> bool {
    let dispatch_ns = clock_ns();
    var queue_full = false;
    var pending_index = pending_edges.sockets.len;
    while pending_index > 0 {
        pending_index--;
        let pending = pending_edges.sockets[pending_index];
        let watch = pending_start + 2 * pending_index;
        let socket_ready = read_ready[watch] != 0;
        let wake_ready = read_ready[watch + 1] != 0 ||
            (pending.wake_at_ns > 0 && dispatch_ns >= pending.wake_at_ns);
        let closed = pending.wait_for != HTTP1_WATCH_CLEANUP && (
            (pending.deadline_ns > 0 && dispatch_ns >= pending.deadline_ns) || dial_cancel_requested(pending.cancel) ||
            ((socket_ready || pending.wait_for == HTTP1_WATCH_DISCONNECT) && socket_peer_closed(pending.client_fd)));
        if closed || socket_ready || wake_ready {
            if !edge_dispatch_pending(pending_edges, pending, live, closed) {
                queue_full = true;
                continue;
            }
            if closed && !pending.active_relay {
                edge_close_idle(pending.client_fd, pending.tls_ssl, pending.tls_ctx, pending.h2_wakeup);
                edge_release_connection(live, pending.listener_id, pending.cancel);
            }
            let _ = swap_remove(pending_edges.sockets, pending_index);
        }
    }
    return queue_full;
}

fn edge_close_waiting(pending_edges: EdgePendingQueue&, live: GatewayListeners&, retain_http1: bool) {
    var index = pending_edges.sockets.len;
    while index > 0 {
        index--;
        let pending = pending_edges.sockets[index];
        if retain_http1 && pending.active_relay && pending.resumed_http1 && !pending.is_tcp { continue; }
        while !edge_dispatch_pending(pending_edges, pending, live, true) { sleep_ms(1); }
        if !pending.active_relay {
            edge_close_idle(pending.client_fd, pending.tls_ssl, pending.tls_ctx, pending.h2_wakeup);
            edge_release_connection(live, pending.listener_id, pending.cancel);
        }
        let _ = swap_remove(pending_edges.sockets, index);
    }
}

fn edge_drain_http1(pending_edges: EdgePendingQueue&, live: GatewayListeners&, wakeup_read: i64, drain: i64) {
    var handles: i64[>..<] = [];
    var interests: u8[>..<] = [];
    var ready: u8[>..<] = [];
    while clock_ns() < drain {
        edge_wakeup_drain(wakeup_read);
        loop {
            let metrics, ok = qpoll<EdgeMetricMsg>();
            if !ok { break; }
            if metrics.complete { edge_release_connection(live, metrics.listener_id, metrics.cancel); }
        }
        edge_collect_pending(pending_edges);
        edge_close_waiting(pending_edges, live, true);
        if live.connections.len == 0 { return; }
        handles.clear();
        interests.clear();
        handles.push(wakeup_read);
        interests.push(1);
        let poll_ms = edge_watch_pending(pending_edges, handles, interests);
        ready.clear();
        ready.resize(handles.len, 0);
        let remaining_ms = max(0, drain - clock_ns() + 999999) / 1000000;
        let polled = socket_poll_wait(handles, interests, ready, min(poll_ms as i64, remaining_ms) as! i32);
        let full = edge_dispatch_ready(pending_edges, live, ready, 1);
        if polled < 0 || full { sleep_ms(1); }
    }
}

struct PendingProviderBlock {
    due_us: i64,
    block_text: u8[>..],
}

// Keep the last committed block for file reloads while a bind is unavailable.
// Rebuild on each retry so changes from other providers are preserved.
fn apply_provider_block(
    snap: ManagedSnapshotStore&, cfg: GatewayConfig&, live: GatewayListeners&,
    pending: PendingProviderBlock&, committed: u8[>..]&, begin_mark: const u8[:], end_mark: const u8[:], now: i64,
) -> bool {
    if pending.due_us == 0 || now < pending.due_us { return false; }
    var acl: u8[>..] = [];
    acl_replace_marked_block(snap.acl_text, begin_mark, end_mark, pending.block_text, acl);
    let changed = !bytes_eq(acl, snap.acl_text);
    var err: u8[>..] = [];
    if changed && !snapshot_apply_gateway_listeners(snap, cfg, live, -1, acl, err) {
        pending.due_us = now + 1000000;
        return false;
    }
    committed.clear();
    committed.append(pending.block_text);
    pending.block_text.clear();
    pending.due_us = 0;
    return changed;
}

fn run_gateway_server_full(
    cfg_path: const u8[:],
    initial_raw_cfg: const u8[:],
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    pa: PlatformAdmission&,
    ready_port_out: i32&,
) -> i32 {
    install_signal_handlers();
    let access_mu = ffi::mutex_new();
    if access_mu == 0 { return 1; }
    g_access_log_mu = access_mu;
    defer {
        g_access_log_mu = 0;
        ffi::mutex_free(access_mu);
    };
    stream_drain_publish(0);
    var acme_plan = AcmePlan { .. };
    var acme_err: u8[>..] = [];
    if !acme_load_plan(cfg, acme_plan, acme_err) || !acme_validate_activation(acme_plan, acme_err) {
        write_stderr(str("kgateway: ", acme_err, "\n"));
        return 1;
    }
    let acme_runtime = acme_challenges_new();
    if acme_runtime == 0 { return 1; }
    defer acme_challenges_free(acme_runtime);
    var acme_cert = AcmeCertificate { .. };
    if acme_plan.email.len > 0 {
        let _ = acme_read_certificate(acme_plan.storage, acme_first_domain(acme_plan.domains), acme_cert);
    }

    let shared_stats = edge_stats_new();
    if shared_stats == 0 {
        write_stderr("kgateway: failed opening shared edge stats\n");
        return 1;
    }
    defer edge_stats_free(shared_stats);
    let shared_runtime_db = db_open_memory();
    defer db_close(shared_runtime_db);
    if shared_runtime_db == 0 || !static_cache_init_db(shared_runtime_db) ||
        !middleware_init_policy_schema(shared_runtime_db) || !admission_init_budget_schema(shared_runtime_db) {
        write_stderr("kgateway: failed opening shared in-memory gateway state\n");
        return 1;
    }

    // Spawn before listeners so every edge and QUIC producer inherits the
    // same counter handle. Stop only after all producers have been joined.
    g_mirror_bytes = counter_new();
    let mirror_cancel = dial_cancel_new();
    var mirror_ids: i64[>..] = [];
    defer {
        dial_cancel_request(mirror_cancel);
        for id in mirror_ids { let _ = thread_wait(id); }
        dial_cancel_free(mirror_cancel);
        counter_free(g_mirror_bytes);
        g_mirror_bytes = 0;
    }
    if g_mirror_bytes == 0 || mirror_cancel == 0 { return 1; }
    qlimit<MirrorJob>(1024);
    for _ in MIRROR_WORKERS {
        let id = thread_spawn_contained(mirror_worker, mirror_cancel);
        if id < 0 { break; }
        mirror_ids.push(id);
    }
    if mirror_ids.len == 0 { return 1; }

    var live = GatewayListeners { shared_stats: shared_stats, shared_runtime_db: shared_runtime_db, .. };
    defer {
        for listener in live.listeners {
            close_gateway_listener(listener);
            if listener.tls != 0 { tls_ctx_free(listener.tls); }
            if listener.quic_ctx != 0 { tls_ctx_free(listener.quic_ctx); }
        }
        for connection in live.connections { dial_cancel_free(connection.cancel); }
    }
    var initial_listeners: PreparedGatewayListener[>..] = [];
    defer discard_prepared_listeners(initial_listeners);
    var listener_err: u8[>..] = [];
    if !stage_gateway_listeners(live, cfg, initial_listeners, listener_err, acme_cert) {
        write_stderr(str("kgateway: ", listener_err, "\n"));
        return 1;
    }
    for item in initial_listeners {
        let listener .= item.listener;
        if listener.is_udp {
            if ready_port_out == 0 { ready_port_out = udp_local_port(listener.fd); }
        } else if listener.is_http3 {
            if ready_port_out == 0 { ready_port_out = quic_listener_port(listener.quic_listener); }
        } else {
            ready_port_out = net_local_port(listener.fd);
            break;
        }
    }

    var mgmt_listener: i64 = -1;
    var mgmt_tls: u64 = 0;
    var mgmt_token: u8[>..] = [];
    if cfg.management_enabled {
        let tok_lit = cfg_str(cfg, cfg.management_token);
        let env_name = cfg_str(cfg, cfg.management_token_env);
        if tok_lit.len > 0 {
            mgmt_token.append(tok_lit);
        } else if env_name.len > 0 {
            let _ = env(env_name, mgmt_token);
            if mgmt_token.len == 0 {
                write_stderr("kgateway: management token environment variable is empty or unset\n");
                return 1;
            }
        }
        let mh, mp, mok = split_host_port(cfg_str(cfg, cfg.management_address), 9444);
        if mok {
            mgmt_listener = net_listen_tcp(mh, mp);
            if mgmt_listener <= 0 {
                write_stderr("kgateway: failed to bind management listener\n");
                return 1;
            }
            let mcert = cfg_str(cfg, cfg.management_cert_file);
            let mkey = cfg_str(cfg, cfg.management_key_file);
            if mcert.len > 0 && mkey.len > 0 {
                mgmt_tls = node_api_build_tls_ctx(cfg);
                if mgmt_tls == 0 {
                    write_stderr("kgateway: failed configuring management TLS/mTLS\n");
                    net_close(mgmt_listener);
                    return 1;
                }
            }
        }
    }

    // Populate initial snapshot ACL text from file config when not already loaded from snapshot.json
    if !snapshot_finalize_recovery(snap) {
        write_stderr("kgateway: failed completing managed snapshot recovery\n");
        return 1;
    }
    if snap.acl_text.len == 0 && initial_raw_cfg.len > 0 {
        snap.acl_text.append(initial_raw_cfg);
    }

    var msvc_path: u8[>..] = [];
    let stf_ms = cfg_str(cfg, cfg.state_file);
    if stf_ms.len > 0 {
        msvc_path.append(stf_ms);
        msvc_path.append(".managed_services.json");
    } else if spool.dir_path.len > 0 {
        msvc_path.append(spool.dir_path);
        if !ends_with(spool.dir_path, "/") { msvc_path.push('/'); }
        msvc_path.append("managed_services.json");
    }
    var mstore = ManagedServiceStore { .. };
    if !snap.controller_managed && !managed_services_init(mstore, msvc_path, snap.generation) {
        write_stderr("kgateway: could not recover managed service bindings\n");
        return 1;
    }
    if mstore.items.len > 0 && snap.acl_text.len > 0 {
        var init_merged_acl: u8[>..] = [];
        managed_services_render_acl(mstore, snap.acl_text, init_merged_acl);
        var init_serr: u8[>..] = [];
        if !bytes_eq(init_merged_acl, snap.acl_text) && !snapshot_apply_cas(snap, cfg, -1, init_merged_acl, init_serr) {
            write_stderr(str("kgateway: failed recovering managed services: ", init_serr, "\n"));
            return 1;
        }
    }

    var runtime_db_path: u8[>..] = [];
    var runtime_tmp: u8[>..] = [];
    var runtime_tmp_owned = false;
    defer if runtime_tmp_owned {
        let _ = delete_file(str(runtime_db_path, "-wal"));
        let _ = delete_file(str(runtime_db_path, "-shm"));
        let _ = delete_file(runtime_db_path);
        let _ = delete_dir(runtime_tmp);
    };
    let bsf = cfg_str(cfg, cfg.budget_state_file);
    let stf = cfg_str(cfg, cfg.state_file);
    if bsf.len > 0 {
        runtime_db_path.append(bsf);
        if snap.controller_managed { runtime_db_path.append(".runtime.sqlite"); }
    } else if stf.len > 0 {
        runtime_db_path.append(stf);
        runtime_db_path.append(".runtime.sqlite");
    } else if spool.dir_path.len > 0 {
        runtime_db_path.append(spool.dir_path);
        if !ends_with(spool.dir_path, "/") { runtime_db_path.push('/'); }
        runtime_db_path.append("runtime.sqlite");
    } else if snap.controller_managed || external_scaler_active(cfg) {
        var instance: u8[>..] = [];
        if !temp_dir(runtime_tmp) || !uuid_v4(instance) {
            write_stderr("kgateway: failed allocating runtime database path\n");
            return 1;
        }
        if !ends_with(runtime_tmp, "/") { runtime_tmp.push('/'); }
        runtime_tmp.append("kgateway-runtime-");
        runtime_tmp.append(instance);
        if stat_kind(runtime_tmp, false) != 0 || !make_dir(runtime_tmp) {
            write_stderr("kgateway: failed securing managed inference runtime directory\n");
            return 1;
        }
        runtime_tmp_owned = true;
        if !chmod_private(runtime_tmp) {
            write_stderr("kgateway: failed securing managed inference runtime directory\n");
            return 1;
        }
        runtime_db_path.append(runtime_tmp);
        runtime_db_path.append("/runtime.sqlite");
    }
    var mgmt_ms = MiddlewareState { .. };
    if runtime_db_path.len > 0 {
        var init_ms = MiddlewareState { .. };
        if middleware_open_rl_db(init_ms, runtime_db_path) {
            let _ = db_exec(init_ms.rl_db, "DELETE FROM service_concurrency;");
            let _ = db_exec(init_ms.rl_db, "DELETE FROM managed_inference_grants;");
            let _ = db_exec(init_ms.rl_db, "DELETE FROM box_live_backends;");
            middleware_close_rl_db(init_ms);
        }
        var init_pa = PlatformAdmission { .. };
        let _ = admission_open_budget_db(init_pa, runtime_db_path);
        admission_close_budget_db(init_pa);
        let _ = middleware_open_rl_db(mgmt_ms, runtime_db_path);
    }
    defer middleware_close_rl_db(mgmt_ms);
    if !managed_usage_prepare_runtime(mgmt_ms.rl_db, spool) ||
        (snap.controller_managed && cfg.managed_platform_configured && !platform_recover_usage(mgmt_ms.rl_db, cfg)) {
        write_stderr("kgateway: failed initializing managed usage writer\n");
        return 1;
    }

    let n_workers = clamp(available_cpus(), 4, 16);
    var wakeup_read: i64 = 0;
    var wakeup_write: i64 = 0;
    if !edge_wakeup_open(wakeup_read, wakeup_write) {
        write_stderr("kgateway: failed opening edge readiness notification pipe\n");
        return 1;
    }
    defer net_close(wakeup_read);
    defer net_close(wakeup_write);
    let upstream_cache = upstream_cache_new(max(n_workers * 128, 1024) as! i32);
    if upstream_cache == 0 {
        write_stderr("kgateway: failed opening upstream connection cache\n");
        return 1;
    }
    defer upstream_cache_free(upstream_cache);
    let http_workers = channel::open<H2HttpWorkerSlot>(max(n_workers * 16, 64));
    defer h2_close_http_workers(http_workers);
    let volatile_policy_db = if runtime_db_path.len == 0 { shared_runtime_db } else { 0 };
    mgmt_ms.volatile_policy_db = volatile_policy_db;
    pa.policy_writer = policy_open();
    if pa.policy_writer == 0 { return 1; }
    defer {
        policy_close(pa.policy_writer);
        pa.policy_writer = 0;
    };
    var initial_policy: u8[>..] = [];
    admission_serialize_policy_json(pa, initial_policy);
    if !policy_publish(pa.policy_writer, pa.policy_revision, initial_policy) { return 1; }

    let uploader_wid = if spool.managed_boot_epoch.len > 0 && cfg.cloud_ingest_endpoint.len > 0 {
        thread_spawn_contained(managed_usage_uploader, UsageUploaderInit {
            config: copy(snap.acl_text),
            runtime_db: copy(runtime_db_path),
        })
    } else { -1 };

    var acme_epoch = max(1, clock_ns());
    var acme_seen_config: i64 = 1;
    var acme_tls_reloaded = false;
    var acme_wid: i64 = -1;
    if acme_plan.email.len > 0 {
        acme_wid = thread_spawn_contained(acme_worker, acme_runtime);
        acme_schedule(acme_plan, acme_runtime, acme_epoch);
    }
    var worker_ids: i64[>..] = [];
    var edge_inboxes: EdgeWorkerInbox[>..] = [];
    var tunnels: TunnelInbox[>..] = [];
    var tunnel_ids: i64[>..] = [];
    for ti in min(n_workers, 4) {
        var reader: i64 = 0;
        var writer: i64 = 0;
        if !edge_wakeup_open(reader, writer) { break; }
        let active_ctr = counter_new();
        let inbox = TunnelInbox { jobs: channel::open_bytes(128), reader: reader, writer: writer, notify: wakeup_write, active: active_ctr, worker_idx: ti as! i32 };
        tunnels.push(inbox);
    }
    for ti in tunnels.len {
        let tid = thread_spawn_contained(tunnel_worker, TunnelWorkerInit { inbox: tunnels[ti], tunnels: copy(tunnels) });
        if tid < 0 { break; }
        tunnel_ids.push(tid);
    }
    while tunnels.len > tunnel_ids.len {
        let last = tunnels[tunnels.len - 1];
        channel::release(last.jobs);
        net_close(last.reader);
        net_close(last.writer);
        if last.active != 0 { counter_free(last.active); }
        tunnels.pop();
    }
    for _ in n_workers {
        var wreader: i64 = 0;
        var wwriter: i64 = 0;
        if !edge_wakeup_open(wreader, wwriter) { break; }
        let winbox = EdgeWorkerInbox { jobs: channel::open_bytes(512), reader: wreader, writer: wwriter };
        let wid = thread_spawn_contained(edge_worker, EdgeWorkerInit {
            inbox: winbox,
            sweep_shared: worker_ids.len == 0,
            shared_stats: shared_stats,
            tunnels: copy(tunnels),
            policy_reader: pa.policy_writer,
            runtime_db_path: copy(runtime_db_path),
            acme_runtime: acme_runtime,
            wakeup: wakeup_write,
            upstream_cache: upstream_cache,
            http_workers: http_workers,
            volatile_policy_db: volatile_policy_db,
            static_cache_db: shared_runtime_db,
        });
        if wid < 0 {
            channel::release(winbox.jobs);
            net_close(wreader);
            net_close(wwriter);
            break;
        }
        edge_inboxes.push(winbox);
        worker_ids.push(wid);
    }
    if edge_inboxes.len == 0 {
        write_stderr("kgateway: failed starting edge workers\n");
        return 1;
    }
    commit_gateway_listeners(live, initial_listeners, snap.acl_text);
    let bg_cancel = dial_cancel_new();
    let bg_wid = thread_spawn_contained(bg_health_usage_worker, BgSyncArgs {
        cancel: bg_cancel,
        wakeup: wakeup_write,
        cfg_text: copy(snap.acl_text),
        usage_dir: copy(spool.dir_path),
    });
    let prov_wid = thread_spawn_contained(providers_worker, ProvidersWorkerArgs {
        cfg_text: copy(snap.acl_text),
        runtime_db_path: copy(runtime_db_path),
    });

    var management_writers: i64[>..] = [];
    var management_readers: i64[>..] = [];
    var management_cancels: u64[>..] = [];
    if mgmt_listener > 0 {
        qlimit<ManagementSlot>(8);
        qlimit<ManagementReply>(8);
        for _ in 2 {
            let writer = thread_spawn_contained(management_writer, bg_cancel);
            if writer < 0 { break; }
            management_writers.push(writer);
        }
        if management_writers.len == 0 { return 1; }
        qlimit<ManagementRead>(4);
        qlimit<ManagementReady>(4);
        for _ in 2 {
            let cancel = dial_cancel_new();
            if cancel == 0 { break; }
            let reader = thread_spawn_contained(management_reader, ManagementReader { cancel: cancel, wakeup: wakeup_write });
            if reader < 0 { dial_cancel_free(cancel); break; }
            management_readers.push(reader);
            management_cancels.push(cancel);
        }
        if management_readers.len == 0 {
            write_stderr("kgateway: could not start management readers\n");
            return 1;
        }
    }

    var balancer = BalancerPool { .. };
    balancer_sync_with_config(balancer, cfg);
    var stats = GatewayRuntimeStats { started_at_us: now_unix_us(), .. };
    var rr_seq: i64 = 0;
    var cfg_ver: i64 = 1;
    var published_ver: i64 = 0;
    var refresh_index: i64 = 0;
    var worker_sent_ver: i64[>..] = [];
    for _ in edge_inboxes.len { worker_sent_ver.push(0); }
    var last_cfg_sha256: u8[>..] = [];
    var rejected_cfg_sha256: u8[>..] = [];
    if cfg_path.len > 0 {
        var init_disk: u8[>..] = [];
        var init_merr: u8[>..] = [];
        if load_merged_config_text(cfg_path, init_disk, init_merr) {
            let _ = sha256_hex(init_disk, last_cfg_sha256);
        } else if initial_raw_cfg.len > 0 {
            let _ = sha256_hex(initial_raw_cfg, last_cfg_sha256);
        }
    }
    var cached_disc_block: u8[>..] = [];
    var cached_docker_block: u8[>..] = [];
    providers_restore_blocks(cfg, snap.acl_text, cached_disc_block, cached_docker_block);
    var pending_disc = PendingProviderBlock { .. };
    var pending_docker = PendingProviderBlock { .. };
    var last_watch_us = now_unix_us();
    var idle_cursors = slice_pool<EdgeServiceCursor> { .. };
    var idle_session_images = slice_pool<u8> { .. };
    var pending_edges = EdgePendingQueue { cursors: idle_cursors, session_images: idle_session_images, .. };
    var read_handles: i64[>..<] = [];
    var socket_interests: u8[>..<] = [];
    var read_ready: u8[>..<] = [];

    while !stop_requested() {
        // Handle SIGHUP live reload + config file-watcher auto-reload (routes, balancer & zero-downtime TLS certs)
        let explicit_reload = reload_requested() && cfg_path.len > 0;
        var do_reload = explicit_reload;
        let loop_now_us = now_unix_us();
        if !do_reload && cfg.file_provider_watch && cfg_path.len > 0 && (loop_now_us - last_watch_us) >= 400000 {
            last_watch_us = loop_now_us;
            var disk_raw: u8[>..] = [];
            var merr: u8[>..] = [];
            if load_merged_config_text(cfg_path, disk_raw, merr) {
                var disk_sha: u8[>..] = [];
                if sha256_hex(disk_raw, disk_sha) && !bytes_eq(disk_sha, last_cfg_sha256) &&
                    !bytes_eq(disk_sha, rejected_cfg_sha256) {
                    do_reload = true;
                }
            }
        }
        if do_reload {
            var reloaded_raw: u8[>..] = [];
            var r_merr: u8[>..] = [];
            if load_merged_config_text(cfg_path, reloaded_raw, r_merr) {
                var reload_in: u8[>..] = [];
                var any_active_ms = false;
                for mi in mstore.items.len {
                    if mstore.items[mi].active { any_active_ms = true; break; }
                }
                if any_active_ms {
                    managed_services_render_acl(mstore, reloaded_raw, reload_in);
                } else {
                    reload_in.append(reloaded_raw);
                }
                var cur_infer_body: u8[>..] = [];
                var reload_with_infer: u8[>..] = [];
                if acl_extract_marked_block(snap.acl_text, infer_begin_mark(), infer_end_mark(), cur_infer_body) && cur_infer_body.len > 0 {
                    acl_replace_marked_block(
                        reload_in,
                        infer_begin_mark(),
                        infer_end_mark(),
                        cur_infer_body,
                        reload_with_infer,
                    );
                } else {
                    reload_with_infer.append(reload_in);
                }
                var providers = GatewayConfig { .. };
                var provider_err: u8[>..] = [];
                let reload_json = starts_with(trim_ascii(reload_in), "{");
                let parsed_providers = reload_json && parse_gateway_json(trim_ascii(reload_in), providers, provider_err);
                let keep_disc = !reload_json || (parsed_providers && providers.discovery_enabled == cfg.discovery_enabled &&
                    providers.kubernetes_enabled == cfg.kubernetes_enabled && (providers.discovery_enabled || providers.kubernetes_enabled));
                let keep_docker = !reload_json || (parsed_providers && providers.docker_enabled);
                var reload_with_disc: u8[>..] = [];
                if keep_disc && cached_disc_block.len > 0 {
                    acl_replace_marked_block(
                        reload_with_infer,
                        disc_begin_mark(),
                        disc_end_mark(),
                        cached_disc_block,
                        reload_with_disc,
                    );
                } else {
                    reload_with_disc.append(reload_with_infer);
                }
                var reload_with_docker: u8[>..] = [];
                if keep_docker && cached_docker_block.len > 0 {
                    acl_replace_marked_block(
                        reload_with_disc,
                        docker_begin_mark(),
                        docker_end_mark(),
                        cached_docker_block,
                        reload_with_docker,
                    );
                } else {
                    reload_with_docker.append(reload_with_disc);
                }
                var r_err: u8[>..] = [];
                if snapshot_apply_gateway_listeners(snap, cfg, live, -1, reload_with_docker, r_err) {
                    if !keep_disc { cached_disc_block.clear(); pending_disc = PendingProviderBlock { .. }; }
                    if !keep_docker { cached_docker_block.clear(); pending_docker = PendingProviderBlock { .. }; }
                    last_cfg_sha256.clear();
                    let _ = sha256_hex(reloaded_raw, last_cfg_sha256);
                    rejected_cfg_sha256.clear();
                    balancer_sync_with_config(balancer, cfg);
                    reload_gateway_management_tls(cfg, mgmt_listener, mgmt_tls);
                    acme_tls_reloaded = true;
                    cfg_ver++;
                    edge_wake_all(edge_inboxes);
                    let _ = qput(BgConfigUpdate { version: cfg_ver, cfg_text: copy(snap.acl_text) });
                    let _ = qput(ProviderCfgUpdate { cfg_text: copy(snap.acl_text) });
                } else {
                    var rejected_sha: u8[>..] = [];
                    let _ = sha256_hex(reloaded_raw, rejected_sha);
                    if explicit_reload || !bytes_eq(rejected_cfg_sha256, rejected_sha) {
                        write_stderr(str("kgateway: configuration reload rejected: ", r_err, "\n"));
                        rejected_cfg_sha256 = copy(rejected_sha);
                    }
                }
            }
        }

        // A newer provider snapshot supersedes any pending retry.
        loop {
            let du, ok = qpoll<DiscoveryBlockUpdate>();
            if !ok { break; }
            pending_disc.block_text = copy(du.block_text);
            pending_disc.due_us = loop_now_us;
        }
        loop {
            let dku, ok = qpoll<DockerBlockUpdate>();
            if !ok { break; }
            pending_docker.block_text = copy(dku.block_text);
            pending_docker.due_us = loop_now_us;
        }
        if apply_provider_block(snap, cfg, live, pending_disc, cached_disc_block, disc_begin_mark(), disc_end_mark(), loop_now_us) {
            balancer_sync_with_config(balancer, cfg);
            cfg_ver++;
            edge_wake_all(edge_inboxes);
            let _ = qput(BgConfigUpdate { version: cfg_ver, cfg_text: copy(snap.acl_text) });
        }
        if apply_provider_block(snap, cfg, live, pending_docker, cached_docker_block, docker_begin_mark(), docker_end_mark(), loop_now_us) {
            balancer_sync_with_config(balancer, cfg);
            cfg_ver++;
            edge_wake_all(edge_inboxes);
            let _ = qput(BgConfigUpdate { version: cfg_ver, cfg_text: copy(snap.acl_text) });
        }

        // Drain autoscaler observations. Box endpoints are shared with edge workers through SQLite.
        loop {
            let su, ok = qpoll<ScaleEndpointsUpdate>();
            if !ok { break; }
            let _ = scale_obs_upsert(mgmt_ms, su.svc_name, su.replicas, su.ready_replicas, su.revision, su.operation_id, su.now_us);
            let service = find_service_index(cfg, su.svc_name);
            if service >= 0 { let _ = box_refresh_backends(cfg, balancer, mgmt_ms.rl_db, service); }
        }

        edge_wakeup_drain(wakeup_read);
        edge_stats_apply_shared(shared_stats, stats, spool);
        // Drain connection completion notifications & any returning tunnel jobs
        loop {
            let m, ok = qpoll<EdgeMetricMsg>();
            if !ok { break; }
            if m.complete { edge_release_connection(live, m.listener_id, m.cancel); }
        }
        loop {
            let idle, ok = qpoll<EdgeIdleConn>();
            if !ok { break; }
            var returned = copy(idle.job);
            returned.close_only = true;
            let target = edge_inboxes[returned.rr_seed % edge_inboxes.len];
            while !edge_worker_send(target, returned) { sleep_ms(1); }
        }

        if acme_seen_config != cfg_ver || acme_tls_reloaded {
            var previous: u8[>..] = [];
            previous.append(acme_plan.fingerprint);
            acme_err.clear();
            if acme_load_plan(cfg, acme_plan, acme_err) {
                let changed = !bytes_eq(previous, acme_plan.fingerprint);
                if changed {
                    acme_epoch++;
                    if acme_wid < 0 && acme_plan.email.len > 0 {
                        acme_wid = thread_spawn_contained(acme_worker, acme_runtime);
                    }
                    if acme_wid >= 0 { acme_schedule(acme_plan, acme_runtime, acme_epoch); }
                    if acme_plan.email.len > 0 &&
                        acme_read_certificate(acme_plan.storage, acme_first_domain(acme_plan.domains), acme_cert) > 0 {
                        let _ = install_acme_certificate(cfg, acme_plan, acme_cert, false, live);
                    }
                } else if acme_tls_reloaded && acme_plan.email.len > 0 && acme_cert.cert.len > 0 {
                    let _ = install_acme_certificate(cfg, acme_plan, acme_cert, false, live);
                }
            } else {
                acme_challenges_reset(acme_runtime, 0);
                acme_plan.fingerprint.clear();
                write_stderr(str("kgateway: ", acme_err, "\n"));
            }
            acme_tls_reloaded = false;
            acme_seen_config = cfg_ver;
        }
        loop {
            let issued, ok = qpoll<AcmeIssued>();
            if !ok { break; }
            if issued.epoch == acme_challenges_epoch(acme_runtime) {
                var received = AcmeCertificate { issued_at: issued.issued_at, expires_at: issued.expires_at, .. };
                received.cert.append(issued.cert);
                received.key.append(issued.key);
                if install_acme_certificate(cfg, acme_plan, received, true, live) {
                    acme_cert.cert.clear(); acme_cert.cert.append(issued.cert);
                    acme_cert.key.clear(); acme_cert.key.append(issued.key);
                    acme_cert.issued_at = issued.issued_at;
                    acme_cert.expires_at = issued.expires_at;
                } else {
                    write_stderr("kgateway: ACME certificate installation failed\n");
                }
            }
        }

        // Queue the committed route snapshot in order. Retry a saturated
        // worker on the next poll instead of blocking the accept loop.
        if published_ver != cfg_ver {
            update_gateway_h3(live, cfg, cfg_ver, snap.acl_text, pa, runtime_db_path, spool.dir_path);
            published_ver = cfg_ver;
            refresh_index = 0;
        }
        while refresh_index < edge_inboxes.len {
            let update = EdgeConnJob {
                refresh_only: true, client_fd: 0, tls_ctx: 0, is_tcp: false,
                tcp_svc_idx: -1, rr_seed: 0, unhealthy_mask: edge_health_mask(balancer), ep_name: [],
                config: EdgeJobConfig {
                    cfg_version: cfg_ver,
                    managed_snapshot_generation: cfg.managed_snapshot_generation,
                    managed_snapshot_expiry: cfg.managed_snapshot_expiry,
                    cfg_text: copy(snap.acl_text),
                    signing_priv: copy(pa.signing_priv_pem),
                    signing_kid: copy(pa.signing_kid),
                    issuer: copy(pa.issuer),
                    usage_dir: copy(spool.dir_path),
                }, ..
            };
            if !edge_worker_send(edge_inboxes[refresh_index], update) { break; }
            worker_sent_ver[refresh_index] = cfg_ver;
            refresh_index++;
        }
        read_handles.clear();
        for listener in live.listeners {
            if !listener.is_udp && !listener.is_http3 && listener.fd > 0 { let _ = set_listener_nonblock(listener.fd); }
            read_handles.push(if listener.is_udp || listener.is_http3 { 0 } else { listener.fd });
        }
        let mgmt_index = read_handles.len;
        read_handles.push(max(0, mgmt_listener));
        read_handles.push(wakeup_read);
        socket_interests.clear();
        socket_interests.resize(read_handles.len, 1);
        read_ready.clear();
        read_ready.resize(read_handles.len, 0);
        let poll_rc = socket_poll_wait(read_handles, socket_interests, read_ready, 50);
        if stop_requested() { break; }
        if poll_rc < 0 { sleep_ms(5); }

        // A probe can complete while the listener is blocked. Apply its
        // result before copying the health mask into newly accepted jobs.
        loop {
            let hu, ok = qpoll<BgHealthUpdate>();
            if !ok { break; }
            if hu.version == cfg_ver && hu.svc_idx >= 0 && hu.svc_idx < balancer.services.len &&
                hu.backend_idx >= 0 && hu.backend_idx < cfg.services[hu.svc_idx].server_count {
                if balancer.services[hu.svc_idx].backends[hu.backend_idx].healthy != hu.healthy { refresh_index = 0; }
                balancer.services[hu.svc_idx].backends[hu.backend_idx].healthy = hu.healthy;
            }
        }

        var listener_index: i64 = -1;
        for listener in live.listeners {
            listener_index++;
            if stop_requested() { break; }
            if read_ready[listener_index] == 0 { continue; }
            let ename = listener.name;
            let match_ei = find_entrypoint_index(cfg, ename);
            let umask = edge_health_mask(balancer);
            let tcp_svc_idx = if listener.is_tcp && match_ei >= 0 {
                l4_entrypoint_service(cfg, cfg.entrypoints[match_ei], false)
            } else { -1 };
            var ename_bld: u8[>..] = [];
            ename_bld.append(ename);
            for _ in ACCEPT_BATCH_MAX {
                if stop_requested() { break; }
                let cfd = accept_nonblock(listener.fd);
                if cfd <= 0 { break; }
                if match_ei >= 0 && cfg.entrypoints[match_ei].allowed_ip_count > 0 {
                    var cpip: u8[>..] = [];
                    let _ = peer_ip(cfd, cpip);
                    if !ip_allowed(cpip, cfg.entrypoints[match_ei].allowed_ips, cfg.entrypoints[match_ei].allowed_ip_count, cfg.buf) {
                        net_close(cfd);
                        stats.rejected_requests += 1;
                        continue;
                    }
                }
                if match_ei >= 0 && !edge_conn_admit(listener.active, cfg.entrypoints[match_ei].max_connections) {
                    net_close(cfd);
                    stats.rejected_requests += 1;
                    continue;
                }
                // Keep a separate descriptor so retiring a listener can interrupt
                // its accepted sockets without touching a descriptor reused by the OS.
                let cancel = dial_cancel_new();
                if !dial_cancel_attach(cancel, cfd) || !tls_ctx_retain(listener.tls) {
                    dial_cancel_free(cancel);
                    net_close(cfd);
                    stats.rejected_requests++;
                    continue;
                }
                let w_idx = rr_seq % edge_inboxes.len;
                let need_full_cfg = worker_sent_ver[w_idx] != cfg_ver;
                let job = EdgeConnJob {
                    client_fd: cfd,
                    tls_ctx: listener.tls,
                    is_tcp: listener.is_tcp,
                    tcp_svc_idx: tcp_svc_idx,
                    rr_seed: rr_seq,
                    unhealthy_mask: umask,
                    listener_id: listener.id,
                    cancel: cancel,
                    ep_name: copy(ename_bld),
                    config: if need_full_cfg {
                        EdgeJobConfig {
                            cfg_version: cfg_ver,
                            managed_snapshot_generation: cfg.managed_snapshot_generation,
                            managed_snapshot_expiry: cfg.managed_snapshot_expiry,
                            cfg_text: copy(snap.acl_text),
                            signing_priv: copy(pa.signing_priv_pem),
                            signing_kid: copy(pa.signing_kid),
                            issuer: copy(pa.issuer),
                            usage_dir: copy(spool.dir_path),
                        }
                    } else {
                        EdgeJobConfig {
                            cfg_version: cfg_ver,
                            managed_snapshot_generation: cfg.managed_snapshot_generation,
                            managed_snapshot_expiry: cfg.managed_snapshot_expiry,
                            cfg_text: [],
                            signing_priv: [],
                            signing_kid: [],
                            issuer: [],
                            usage_dir: [],
                        }
                    },
                    revision_seq: rr_seq,
                };
                let target_inbox = edge_inboxes[w_idx];
                rr_seq++;
                if !edge_worker_send(target_inbox, job) {
                    dial_cancel_free(cancel);
                    net_close(cfd);
                    tls_ctx_free(listener.tls);
                    stats.rejected_requests += 1;
                    continue;
                }
                if need_full_cfg { worker_sent_ver[w_idx] = cfg_ver; }
                live.connections.push(GatewayConnection { listener_id: listener.id, cancel: cancel });
                listener.active++;
            }
        }
        if mgmt_listener > 0 && read_ready[mgmt_index] != 0 && !stop_requested() {
            let mfd = net_accept(mgmt_listener, 0);
            if mfd > 0 {
                if !tls_ctx_retain(mgmt_tls) {
                    net_close(mfd);
                } else if !qput(ManagementRead { fd: mfd, ctx: mgmt_tls }) {
                    tls_ctx_free(mgmt_tls);
                    net_close(mfd);
                }
            }
        }
        if mgmt_listener > 0 {
            for _ in 4 {
                let ready, available = qpoll<ManagementReady>();
                if !available { break; }
                tls_ctx_free(ready.ctx);
                if ready.ctx != mgmt_tls || stop_requested() || !qput(ManagementSlot { occupied: true }) {
                    transport_close(ready.client);
                    continue;
                }
                var req = HttpMessage {
                    method: ready.method, path: ready.path, query: ready.query, body: ready.body,
                    body_limit_exceeded: ready.exceeded, keep_alive: false, ..
                };
                req.buf.append(ready.buf);
                req.h_names.append(ready.names);
                req.h_vals.append(ready.values);
                var peer: u8[>..] = [];
                let _ = peer_ip(ready.client.net_fd, peer);
                edge_stats_apply_shared(shared_stats, stats, spool);
                stats.active_connections = 0;
                for listener in live.listeners { stats.active_connections += listener.active; }
                let prev_gen = snap.generation;
                var client = ready.client;
                client.management_reply = true;
                client.head_response = bytes_eq(msg_str(req, req.method), "HEAD");
                if !handle_node_api_request_full(client, req, cfg, snap, spool, stats,
                    mgmt_token, balancer, pa, mgmt_ms, mstore, peer, live) {
                    let _, _ = qpoll<ManagementSlot>();
                    transport_close(ready.client);
                }
                if snap.generation != prev_gen {
                    if !snap.controller_managed {
                        reload_gateway_management_tls(cfg, mgmt_listener, mgmt_tls);
                        update_gateway_udp(live, snap.acl_text);
                        acme_tls_reloaded = true;
                    }
                    cfg_ver++;
                    edge_wake_all(edge_inboxes);
                    let _ = qput(BgConfigUpdate { version: cfg_ver, cfg_text: copy(snap.acl_text) });
                    let _ = qput(ProviderCfgUpdate { cfg_text: copy(snap.acl_text) });
                }
            }
        }
    }

    let drain = clock_ns() + cfg.shutdown_timeout_secs * 1000000000;
    stream_drain_publish(drain);
    dial_cancel_request(bg_cancel);
    if mgmt_listener > 0 {
        net_close(mgmt_listener);
        for cancel in management_cancels { dial_cancel_request(cancel); }
        for _ in management_readers.len {
            while !qput(ManagementRead { fd: 0, ctx: 0 }) { sleep_ms(1); }
        }
        for reader in management_readers { let _ = thread_wait(reader); }
        for cancel in management_cancels { dial_cancel_free(cancel); }
        for _ in management_writers.len {
            while !qput(ManagementReply { client: Transport { .. }, .. }) { sleep_ms(1); }
        }
        for writer in management_writers { let _ = thread_wait(writer); }
        loop {
            let pending, ok = qpoll<ManagementReady>();
            if !ok { break; }
            transport_close(pending.client);
            tls_ctx_free(pending.ctx);
        }
    }
    // Stop TCP admission before waiting for any UDP or QUIC workers.
    for listener in live.listeners {
        if !listener.is_udp && !listener.is_http3 && listener.fd > 0 {
            net_close(listener.fd);
            listener.fd = 0;
        }
    }
    for listener in live.listeners { close_gateway_listener(listener); }
    for inbox in tunnels {
        channel::close(inbox.jobs);
        edge_wakeup_notify(inbox.writer);
    }
    for tid in tunnel_ids { let _ = thread_wait(tid); }
    loop {
        let idle, ok = qpoll<EdgeIdleConn>();
        if !ok { break; }
        var returned = copy(idle.job);
        returned.close_only = true;
        let target = edge_inboxes[returned.rr_seed % edge_inboxes.len];
        while !edge_worker_send(target, returned) { sleep_ms(1); }
    }
    for winbox in edge_inboxes {
        channel::close(winbox.jobs);
        edge_wakeup_notify(winbox.writer);
    }
    for wid in worker_ids {
        let _ = thread_wait(wid);
    }
    loop {
        let m, ok = qpoll<EdgeMetricMsg>();
        if !ok { break; }
        if m.complete { edge_release_connection(live, m.listener_id, m.cancel); }
    }
    edge_stats_apply_shared(shared_stats, stats, spool);
    for winbox in edge_inboxes {
        channel::release(winbox.jobs);
        net_close(winbox.reader);
        net_close(winbox.writer);
    }
    for inbox in tunnels {
        channel::release(inbox.jobs);
        net_close(inbox.reader);
        net_close(inbox.writer);
        if inbox.active != 0 { counter_free(inbox.active); }
    }
    acme_challenges_reset(acme_runtime, 0);
    if acme_wid >= 0 { let _ = thread_wait(acme_wid); }
    let _ = thread_wait(bg_wid);
    dial_cancel_free(bg_cancel);
    if uploader_wid >= 0 { let _ = thread_wait(uploader_wid); }
    let _ = thread_wait(prov_wid);

    if mgmt_tls != 0 { tls_ctx_free(mgmt_tls); }
    return 0;
}

fn run_gateway_server(
    cfg: GatewayConfig&,
    snap: ManagedSnapshotStore&,
    spool: UsageSpool&,
    pa: PlatformAdmission&,
) -> i32 {
    var unused_port: i32 = 0;
    return run_gateway_server_full("", "", cfg, snap, spool, pa, unused_port);
}

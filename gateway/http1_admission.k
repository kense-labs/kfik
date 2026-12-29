namespace kgateway;

import std;

struct Http1Admission {
    mode: i32 = 0,
    pool: Span,
    route: i64,
    started: i64,
    concurrency: i64,
    deadline: i64,
    forwarding: EdgeForwarding,
}

struct Http1QueuedRequest {
    bytes: u8[],
    names: Span[],
    values: Span[],
    method: Span,
    target: Span,
    path: Span,
    query: Span,
    version: Span,
    client_ip: Span,
    ep_name: Span,
    body: Span,
    content_length: i64,
    chunked: bool,
    keep_alive: bool,
    websocket: bool,
}

fn http1_park_admission(relay: Http1Relay&, req: HttpMessage&, key: const u8[:], mode: i32,
    concurrency: i64, wait_ms: i64, started: i64, route: i64 = -1,
) {
    let now = clock_ns();
    let deadline = timeout_deadline_ns(now, clamp(wait_ms, 1, 300000));
    http1_save_queued_request(req, relay.wire);
    relay.state.admission = Http1Admission {
        mode: mode, pool: arena_push(relay.metadata, key), route: route, started: started,
        concurrency: concurrency, deadline: deadline, ..
    };
    relay.state.active = true;
    relay.state.wake_at = min(deadline, now + 10000000);
}

fn http1_park_forward(relay: Http1Relay&, req: HttpMessage&, forwarding: EdgeForwarding&, response_headers: const u8[:],
    mode: i32, key: const u8[:], concurrency: i64, wait_ms: i64, affinity: const u8[:] = "",
) {
    forwarding.phase = mode;
    forwarding.affinity = arena_push(req.buf, affinity);
    http1_park_admission(relay, req, key, mode, concurrency, wait_ms, forwarding.started);
    relay.state.admission.forwarding = forwarding;
    http1_save_forward_account(relay, req, forwarding, response_headers, forwarding.target,
        forwarding.concurrency_acquired, forwarding.pool_acquired);
}

fn http1_save_queued_request(req: HttpMessage&, out: u8[>..]&) {
    var names: Span[>..] = [];
    var values: Span[>..] = [];
    names.append(req.h_names);
    values.append(req.h_vals);
    var image: Http1QueuedRequest[>..] = [Http1QueuedRequest {
        bytes: h2_owned_bytes(req.buf), names: copy(names), values: copy(values),
        method: req.method, target: req.target, path: req.path, query: req.query, version: req.version,
        client_ip: req.client_ip, ep_name: req.ep_name, body: req.body,
        content_length: req.content_length, chunked: req.is_chunked, keep_alive: req.keep_alive, websocket: req.is_websocket,
    }];
    out.append(to_bytes(image));
}

fn http1_restore_queued_request(image: const u8[:], req: HttpMessage&) -> bool {
    let saved, ok = from_bytes<Http1QueuedRequest[>..]>(image);
    if !ok || saved.len != 1 { return false; }
    for item in saved {
        msg_reset(req);
        req.buf.append(item.bytes);
        req.h_names.append(item.names);
        req.h_vals.append(item.values);
        req.method = item.method;
        req.target = item.target;
        req.path = item.path;
        req.query = item.query;
        req.version = item.version;
        req.client_ip = item.client_ip;
        req.ep_name = item.ep_name;
        req.body = item.body;
        req.content_length = item.content_length;
        req.is_chunked = item.chunked;
        req.keep_alive = item.keep_alive;
        req.is_websocket = item.websocket;
    }
    return true;
}

fn http1_cancel_admission(relay: Http1Relay&, cfg: GatewayConfig&, mw: MiddlewareState&, promoted: bool = false) {
    let admission = relay.state.admission;
    if admission.mode == EDGE_WAIT_SERVICE {
        if !promoted { service_wait_leave(mw, span_slice(relay.metadata, admission.pool)); }
    } else {
        inference_pool_release_queue(mw, span_slice(relay.metadata, admission.pool));
    }
    if admission.mode != EDGE_WAIT_MANAGED_INFERENCE {
        edge_release_admission(cfg, mw, relay.metadata, relay.state.account.forwarding);
    }
}

fn http1_resume_admission(relay: Http1Relay&, client: Transport, req: HttpMessage&, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&,
    pool: UpstreamPool&, closing: bool,
) -> i32 {
    let admission = relay.state.admission;
    let key = span_slice(relay.metadata, admission.pool);
    if closing || socket_peer_closed(client.net_fd) {
        http1_cancel_admission(relay, cfg, mw);
        http1_reset_relay(relay);
        return -1;
    }
    let now = clock_ns();
    if now < relay.state.wake_at { return 0; }
    let expired = now >= admission.deadline;
    let service = admission.mode == EDGE_WAIT_SERVICE;
    let admitted = !expired && (if service {
        let svc = cfg.services[admission.forwarding.service];
        concurrency_try_acquire(mw, key, service_concurrency_capacity(mw, cfg, svc), now_unix_us(), true, admission.deadline)
    } else { inference_pool_try_active(mw, key, admission.concurrency) });
    if !admitted && !expired {
        relay.state.wake_at = min(admission.deadline, now + 10000000);
        return 0;
    }

    if !http1_restore_queued_request(relay.wire, req) {
        if admitted && service { concurrency_release(mw, key, now_unix_us()); }
        if admitted && !service { inference_pool_release(mw, key); }
        http1_cancel_admission(relay, cfg, mw, admitted && service);
        http1_reset_relay(relay);
        return -1;
    }
    if !service { inference_pool_release_queue(mw, key); }
    else if !admitted { service_wait_leave(mw, key); }
    var pool_key: u8[>..] = [];
    pool_key.append(key);
    var headers: u8[>..] = [];
    headers.append(span_slice(relay.metadata, relay.state.account.extra_headers));
    http1_reset_relay(relay);
    var response = HttpMessage { .. };
    var streamed = false;
    var keep = false;
    if admission.mode == EDGE_WAIT_MANAGED_INFERENCE {
        keep = if admitted {
            managed_inference_admit(client, false, req, cfg, admission.route, balancer, mw, stats,
                response, headers, 0, streamed, pool, admission.started, null, pool_key, relay)
        } else {
            managed_pool_error(client, false, req, response, false, headers, stats, admission.started)
        };
    } else {
        var forwarding = admission.forwarding;
        if service { forwarding.concurrency_acquired = admitted; }
        else {
            forwarding.pool_acquired = admitted;
            forwarding.admission_status = if admitted { 0 } else { 2 };
        }
        keep = execute_edge_forward(client, false, req, cfg, balancer, mw, spool, stats, response, headers,
            0, streamed, pool, null, forwarding, relay);
    }
    return if relay.state.active || (keep && req.keep_alive) { 1 } else { -1 };
}

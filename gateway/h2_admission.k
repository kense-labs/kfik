namespace kgateway;

import std;
import net;
import channel;
import slot_pool;

const EDGE_WAIT_SERVICE: i32 = 1;
const EDGE_WAIT_SCALING: i32 = 2;
const EDGE_WAIT_INFERENCE: i32 = 3;
const EDGE_WAIT_MANAGED_INFERENCE: i32 = 4;
const H2_MAX_PENDING_ADMISSIONS: i64 = 128;
const H2_MAX_SCALE_PROBES: i64 = 4;

struct H2ScaleTarget {
    host: u8[..512] = [],
    port: i32 = 0,
    backend: i64 = -1,
    generation: i64 = 0,
}

struct H2ScaleProbe {
    targets: H2ScaleTarget[..16] = [],
    result: channel::Channel<H2ScaleTarget>,
    cancel: u64,
    deadline: i64,
    wakeup: i64,
}

thread_fn h2_scale_probe(init: H2ScaleProbe) {
    defer tls_thread_stop();
    defer edge_wakeup_notify(init.wakeup);
    defer channel::close(init.result);
    for target in init.targets {
        let started = clock_ns();
        if started >= init.deadline { break; }
        let deadline = min(init.deadline, timeout_deadline_ns(started, 200));
        let fd = tcp_connect_cancellable(target.host, target.port, 200, deadline, init.cancel);
        if fd > 0 {
            net_close(fd);
            let _ = channel::try_send(init.result, target);
            break;
        }
    }
}

struct H2Admission {
    forwarding: EdgeForwarding,
    bytes: Span,
    method: Span,
    target: Span,
    path: Span,
    query: Span,
    version: Span,
    client_ip: Span,
    body: Span,
    entrypoint: Span,
    response_headers: Span,
    affinity: Span,
    first_header: i64 = -1,
    content_length: i64 = -1,
    is_chunked: bool = false,
    is_websocket: bool = false,
    keep_alive: bool = true,
    streaming: bool = false,
    deadline: i64 = 0,
    next_poll: i64 = 0,
    probe: i64 = 0,
    probe_cancel: u64 = 0,
    managed_route: i64 = -1,
    managed_concurrency: i64 = 0,
    probe_result: channel::Channel<H2ScaleTarget> = channel::Channel<H2ScaleTarget> { id: 0 },
}

// Save the prepared request so resuming cannot repeat policy evaluation or reservation.
fn h2_park_admission(conn: H2Connection&, req: HttpMessage&, headers: const u8[:], forwarding: EdgeForwarding,
    phase: i32, timeout_ms: i64, affinity: const u8[:] = "", managed_route: i64 = -1, managed_concurrency: i64 = 0,
) -> bool {
    let state = conn.state;
    if conn.admission_count >= H2_MAX_PENDING_ADMISSIONS ||
        state.relay_retry_bytes + req.buf.len + headers.len + affinity.len + conn.request_trailers.len > H2_MAX_REQUEST_BYTES {
        return false;
    }
    var first: i64 = -1;
    var i = req.h_names.len;
    while i > 0 {
        i--;
        first = alloc_index(state.request_headers, H2RequestHeader {
            name: req.h_names[i], value: req.h_vals[i], next: first,
        });
    }
    let now = clock_ns();
    var admission = H2Admission { forwarding: forwarding, bytes: h2_store_retry_bytes(state, req.buf),
        method: req.method, target: req.target, path: req.path, query: req.query, version: req.version,
        client_ip: req.client_ip, body: req.body, entrypoint: req.ep_name,
        response_headers: h2_store_retry_bytes(state, headers), affinity: h2_store_retry_bytes(state, affinity),
        first_header: first, content_length: req.content_length, is_chunked: req.is_chunked,
        is_websocket: req.is_websocket, keep_alive: req.keep_alive, streaming: conn.request_streaming,
        deadline: timeout_deadline_ns(now, timeout_ms),
        next_poll: if phase == EDGE_WAIT_SCALING { now } else { now + 10000000 },
        managed_route: managed_route, managed_concurrency: managed_concurrency, .. };
    admission.forwarding.phase = phase;
    let stream = H2RelayStream { id: conn.response_stream, admission: admission,
        request_trailers: h2_store_request_bytes(state, conn.request_trailers), request_window: conn.request_window,
        request_ended: !conn.request_streaming || conn.request_ended, request_has_trailers: conn.request_has_trailers,
        response_window: conn.response_window, wakeup: relay_wakeup(conn), .. };
    h2_register_relay(conn, stream);
    conn.admission_count++;
    return true;
}

fn h2_free_admission(conn: H2Connection&, index: i64) {
    let stream .= conn.relay_streams[index];
    let admission = stream.admission;
    for bytes in [admission.bytes, admission.response_headers, admission.affinity] { h2_free_retry_bytes(conn.state, bytes); }
    h2_free_request_bytes(conn.state, stream.request.bytes);
    h2_free_request_bytes(conn.state, stream.request_trailers);
    var header = admission.first_header;
    while header >= 0 {
        let next = conn.state.request_headers.items[header].next;
        free(conn.state.request_headers, header);
        header = next;
    }
    stream = H2RelayStream { .. };
    conn.relay_count--;
    conn.admission_count--;
}

fn h2_take_scale_probe(conn: H2Connection&, admission: H2Admission&, cancel: bool) -> H2ScaleTarget {
    if admission.probe <= 0 { return H2ScaleTarget { .. }; }
    if cancel { dial_cancel_request(admission.probe_cancel); }
    let _ = thread_wait(admission.probe);
    let target, result = channel::try_recv(admission.probe_result);
    channel::release(admission.probe_result);
    dial_cancel_free(admission.probe_cancel);
    admission.probe = 0;
    admission.probe_cancel = 0;
    conn.admission_probes--;
    return if result > 0 { target } else { H2ScaleTarget { .. } };
}

fn h2_poll_scale_probe(conn: H2Connection&, index: i64, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw: MiddlewareState&, pool: UpstreamPool&, now: i64,
) -> bool {
    let admission .= conn.relay_streams[index].admission;
    let service = admission.forwarding.target;
    if admission.probe > 0 {
        if !channel::is_closed(admission.probe_result) { return false; }
        let target = h2_take_scale_probe(conn, admission, false);
        if target.backend >= 0 && target.backend < cfg.services[service].server_count &&
            balancer.services[service].backends[target.backend].generation == target.generation {
            let backend .= balancer.services[service].backends[target.backend];
            backend.healthy = true;
            backend.ejected_until_us = 0;
            backend.consecutive_failures = 0;
            return true;
        }
        admission.next_poll = now + 50000000;
        return false;
    }
    if now < admission.next_poll || now >= admission.deadline || conn.admission_probes >= H2_MAX_SCALE_PROBES { return false; }
    admission.next_poll = now + 50000000;
    if box_scale_active(cfg, service) && box_refresh_backends(cfg, balancer, mw.rl_db, service) {
        upstream_pool_close_all(pool);
    }
    var targets: H2ScaleTarget[..16] = [];
    for bi in min(cfg.services[service].server_count, 16) {
        let address = cfg_str(cfg, cfg.services[service].servers[bi].url);
        let _, host, port, _ = parse_url_parts(address);
        if port <= 0 || host.len == 0 || host.len > 512 { continue; }
        var target = H2ScaleTarget { port: port, backend: bi, generation: balancer.services[service].backends[bi].generation, .. };
        target.host.append(host);
        targets.push(target);
    }
    if targets.len == 0 { return false; }
    let cancel = dial_cancel_new();
    if cancel == 0 { return false; }
    let result = channel::open<H2ScaleTarget>(1);
    if result.id == 0 {
        dial_cancel_free(cancel);
        return false;
    }
    let probe = thread_spawn_contained(h2_scale_probe, H2ScaleProbe {
        targets: targets, result: result, cancel: cancel, deadline: admission.deadline, wakeup: conn.wakeup.writer,
    });
    if probe <= 0 {
        dial_cancel_free(cancel);
        channel::release(result);
        return false;
    }
    admission.probe = probe;
    admission.probe_cancel = cancel;
    admission.probe_result = result;
    conn.admission_probes++;
    return false;
}

fn h2_release_wait_slot(state: H2ConnState&, cfg: GatewayConfig&, mw: MiddlewareState&, admission: H2Admission) {
    let forwarding = admission.forwarding;
    if forwarding.phase == EDGE_WAIT_SERVICE && !forwarding.concurrency_acquired {
        service_wait_leave(mw, cfg_str(cfg, cfg.services[forwarding.service].name));
    } else if forwarding.phase == EDGE_WAIT_SCALING {
        var key: u8[>..] = [];
        scale_buffer_key(cfg, forwarding.target, key);
        concurrency_release(mw, key, now_unix_us());
    } else if forwarding.phase == EDGE_WAIT_INFERENCE {
        inference_pool_release_queue(mw, cfg_str(cfg, cfg.services[forwarding.target].name));
    } else if forwarding.phase == EDGE_WAIT_MANAGED_INFERENCE {
        inference_pool_release_queue(mw, span_slice(state.request_bytes.items, admission.affinity));
    }
}

fn h2_discard_admission(conn: H2Connection&, index: i64, cfg: GatewayConfig&, mw: MiddlewareState&) {
    let admission .= conn.relay_streams[index].admission;
    h2_release_wait_slot(conn.state, cfg, mw, admission);
    let bytes = span_slice(conn.state.request_bytes.items, admission.bytes);
    edge_release_admission(cfg, mw, bytes, admission.forwarding);
    let _ = h2_take_scale_probe(conn, admission, true);
    h2_free_admission(conn, index);
}

fn h2_admission_close(conn: H2Connection&, cfg: GatewayConfig&, mw: MiddlewareState&) {
    for i in conn.relay_streams.len {
        let admission .= conn.relay_streams[i].admission;
        if admission.probe > 0 { dial_cancel_request(admission.probe_cancel); }
    }
    for i in conn.relay_streams.len {
        if conn.relay_streams[i].admission.forwarding.phase != 0 { h2_discard_admission(conn, i, cfg, mw); }
    }
}

fn h2_resume_admission(t: Transport, conn: H2Connection&, index: i64, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, pool: UpstreamPool&,
) -> bool {
    let stream = conn.relay_streams[index];
    let admission = stream.admission;
    var forwarding = admission.forwarding;
    h2_release_wait_slot(conn.state, cfg, mw, admission);
    var req = HttpMessage { method: admission.method, target: admission.target, path: admission.path,
        query: admission.query, version: admission.version, client_ip: admission.client_ip, body: admission.body,
        content_length: admission.content_length, is_chunked: admission.is_chunked, keep_alive: admission.keep_alive,
        is_websocket: admission.is_websocket, ep_name: admission.entrypoint, .. };
    let items = conn.state.request_bytes.items;
    req.buf.append(span_slice(items, admission.bytes));
    forwarding.affinity = arena_push(req.buf, span_slice(items, admission.affinity));
    var header = admission.first_header;
    while header >= 0 {
        let field = conn.state.request_headers.items[header];
        req.h_names.push(field.name);
        req.h_vals.push(field.value);
        header = field.next;
    }
    var headers: u8[>..] = [];
    headers.append(span_slice(items, admission.response_headers));
    conn.response_stream = stream.id;
    conn.response_window = stream.response_window;
    conn.response_cancelled = false;
    conn.relay_started = false;
    conn.request_streaming = admission.streaming;
    conn.request_ended = stream.request_ended;
    conn.request_window = stream.request_window;
    conn.request_offset = 0;
    conn.request_has_trailers = stream.request_has_trailers;
    conn.request_trailers.append(span_slice(items, stream.request_trailers));
    if stream.request.end > stream.request.start {
        let offset = stream.request.bytes.off;
        conn.request_data.append(items[offset + stream.request.start..offset + stream.request.end]);
    }
    h2_free_admission(conn, index);
    defer {
        conn.response_stream = 0;
        conn.request_streaming = false;
        conn.request_data.clear();
        conn.request_trailers.clear();
    }
    var resp = HttpMessage { .. };
    var streamed = false;
    if forwarding.phase == EDGE_WAIT_MANAGED_INFERENCE {
        if forwarding.pool_acquired {
            var admitted_pool: u8[>..] = [];
            admitted_pool.append(msg_str(req, forwarding.affinity));
            let _ = managed_inference_admit(t, true, req, cfg, admission.managed_route, balancer, mw, stats,
                resp, headers, stream.id, streamed, pool, forwarding.started, conn, admitted_pool);
        } else {
            let _ = managed_pool_error(t, true, req, resp, false, headers, stats, forwarding.started);
        }
    } else {
        let _ = execute_edge_forward(t, true, req, cfg, balancer, mw, spool, stats, resp, headers,
            stream.id, streamed, pool, conn, forwarding);
    }
    return h2_complete_dispatch(t, conn, req, resp, headers, streamed);
}

// A late wakeup may observe a free worker after the wait has expired.
fn h2_admission_capacity(conn: H2Connection&, now: i64, deadline: i64) -> bool, bool {
    let expired = now >= deadline;
    return expired, !expired && h2_relay_has_capacity(conn);
}

fn h2_admission_poll(t: Transport, conn: H2Connection&, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, pool: UpstreamPool&,
) -> bool {
    for i in conn.relay_streams.len {
        let stream .= conn.relay_streams[i];
        let phase = stream.admission.forwarding.phase;
        if phase == 0 { continue; }
        if stream.cancelled {
            h2_discard_admission(conn, i, cfg, mw);
            continue;
        }
        let admission .= stream.admission;
        let forwarding .= admission.forwarding;
        let now = clock_ns();
        let expired, capacity = h2_admission_capacity(conn, now, admission.deadline);
        if !expired && !capacity { continue; }
        if phase == EDGE_WAIT_SCALING {
            let ready = capacity && h2_poll_scale_probe(conn, i, cfg, balancer, mw, pool, now);
            if !ready && !expired { continue; }
            let _ = h2_take_scale_probe(conn, admission, true);
            forwarding.admission_status = if ready { 200 } else { 504 };
        } else {
            if !expired && now < admission.next_poll { continue; }
            admission.next_poll = now + 10000000;
            if phase == EDGE_WAIT_SERVICE {
                let service = cfg.services[forwarding.service];
                forwarding.concurrency_acquired = capacity && concurrency_try_acquire(mw, cfg_str(cfg, service.name),
                    service_concurrency_capacity(mw, cfg, service), now_unix_us(), true, admission.deadline);
                if !forwarding.concurrency_acquired && !expired { continue; }
            } else if phase == EDGE_WAIT_MANAGED_INFERENCE {
                let key = span_slice(conn.state.request_bytes.items, admission.affinity);
                forwarding.pool_acquired = !expired && capacity && inference_pool_try_active(mw, key, admission.managed_concurrency);
                if !forwarding.pool_acquired && !expired { continue; }
            } else {
                let service = cfg.services[forwarding.target];
                let acquired = capacity && inference_pool_try_active(mw, cfg_str(cfg, service.name), service.sched_max_concurrent);
                if !acquired && !expired { continue; }
                forwarding.pool_acquired = acquired;
                forwarding.admission_status = if acquired { 0 } else { 2 };
            }
        }
        if !h2_resume_admission(t, conn, i, cfg, balancer, mw, spool, stats, pool) { return false; }
    }
    return true;
}

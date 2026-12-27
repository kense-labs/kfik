namespace kgateway;

import std;
import net;
import os;
import channel;

const HTTP1_UPSTREAM_ROUTE: i32 = 1;
const HTTP1_UPSTREAM_BACKEND: i32 = 2;
const HTTP1_UPSTREAM_DIAL: i32 = 3;
const HTTP1_UPSTREAM_WRITE: i32 = 4;
const HTTP1_UPSTREAM_HEADERS: i32 = 5;
const HTTP1_UPSTREAM_BODY: i32 = 6;
const HTTP1_UPSTREAM_RESPONSE_READY: i32 = 4;

struct EdgeOriginDialJob {
    endpoint: H2UpstreamDial,
    deadline: i64,
    cancel: u64,
    wakeup: i64,
    result: channel::Channel<H2RelayResult>,
}

struct EdgeOriginDial {
    worker: i64 = 0,
    cancel: u64 = 0,
    wakeup: H2Wakeup,
    result: channel::Channel<H2RelayResult>,
    cancelled: bool = false,
}

struct Http1InferenceReplay {
    active: bool = false,
    selection: ManagedInferenceSelection,
    request_id: Span,
    cache_key: Span,
    path: Span,
}

struct Http1UpstreamRequest {
    phase: i32 = 0,
    service: i64 = -1,
    options: H2HttpRouteOptions,
    signing: H2McpSigning,
    buffer_body: bool = false,
    method: Span,
    target: Span,
    cookie: Span,
    affinity: Span,
    sticky: Span,
    client_sticky: Span,
    head_only: bool = false,
    websocket: bool = false,
    platform_request: bool = false,
    platform_mcp: Span,
    received_head: bool = false,
    preferred: i64 = -1,
    attempts: i64 = 0,
    retries: i64 = 0,
    restart_at: i64 = 0,
    fallback: bool = false,
    status: i32 = 503,
    failed_phase: i32 = 0,
    written: i64 = 0,
    timings: UpstreamResponseTimeouts,
    origin_head: Span,
    buffered: bool = false,
    tokens_found: bool = false,
    tokens_in: i64 = 0,
    tokens_out: i64 = 0,
}

thread_fn edge_origin_dial_worker(init: EdgeOriginDialJob) {
    defer tls_thread_stop();
    defer edge_wakeup_notify(init.wakeup);
    defer channel::close(init.result);
    var transport = Transport { .. };
    var ctx: u64 = 0;
    let ok, status = h2_dial_upstream(copy(init.endpoint), init.deadline, false, init.cancel, transport, ctx);
    dial_cancel_detach(init.cancel);
    if channel::try_send(init.result, H2RelayResult { status: status, ok: ok, transport: transport, tls_ctx: ctx, .. }) <= 0 {
        upstream_close_raw(transport, ctx);
    }
}

// Store the optional session with the relay's other variable-length metadata.
// Its key and receipt survive parking and retries only for protected requests.
fn http1_store_platform_mcp(metadata: u8[>..]&, session: const PlatformMcpSession&) -> Span {
    if !session.enabled { return Span { .. }; }
    let envelope: PlatformMcpSession[>..] = [copy(session)];
    return arena_push(metadata, to_bytes(envelope));
}

fn http1_protect_platform_response(metadata: const u8[:], saved: Span, resp: HttpMessage&) -> bool {
    if saved.len == 0 { return true; }
    let sessions, ok = from_bytes<PlatformMcpSession[>..]>(span_slice(metadata, saved));
    if !ok || sessions.len != 1 || !sessions[0].enabled { return false; }
    var session = sessions[0];
    return platform_mcp_protect_response(session, resp);
}

fn http1_start_upstream(relay: Http1Relay&, client: Transport, req: HttpMessage&, service: i64,
    path: const u8[:], request_headers: const u8[:], affinity: const u8[:], options: H2HttpRouteOptions, buffered: bool,
) -> bool {
    if !client.nonblocking && !net_raw_set_nonblock((client.net_fd - 1) as! u64, true) { return false; }
    tls_resume_writes(client.tls_ssl);
    relay.state.active = true;
    relay.state.keep_alive = req.keep_alive;
    let target_sp = if path.len == 0 {
        let raw_t = msg_str(req, req.target);
        arena_push(relay.metadata, if raw_t.len > 0 { raw_t } else { "/" })
    } else {
        let t_off = relay.metadata.len;
        append_upstream_http1_target(req, path, relay.metadata);
        Span { off: t_off, len: relay.metadata.len - t_off }
    };
    let method = msg_str(req, req.method);
    let cookie = if req.cookie_hdr_idx >= 0 && req.cookie_hdr_idx < req.h_vals.len {
        msg_str(req, req.h_vals[req.cookie_hdr_idx])
    } else { "" };
    relay.state.http = Http1UpstreamRequest {
        phase: HTTP1_UPSTREAM_ROUTE, service: service, options: options, buffer_body: buffered,
        method: arena_push(relay.metadata, method), target: target_sp,
        cookie: arena_push(relay.metadata, cookie), affinity: arena_push(relay.metadata, affinity),
        head_only: bytes_eq(method, "HEAD"), websocket: req.is_websocket, platform_request: req.managed_platform_request,
        platform_mcp: http1_store_platform_mcp(relay.metadata, req.platform_mcp), ..
    };
    relay.request.clear();
    append_upstream_http1_fields(req, request_headers, relay.request);
    return true;
}

fn edge_start_origin_dial(dial: EdgeOriginDial&, endpoint: const H2UpstreamDial&, deadline: i64) -> bool {
    var wakeup = H2Wakeup { .. };
    if !edge_wakeup_open(wakeup.reader, wakeup.writer) { return false; }
    let cancel = dial_cancel_new();
    let result = channel::open<H2RelayResult>(1);
    var worker: i64 = 0;
    if cancel != 0 && result.id != 0 {
        worker = thread_spawn_contained(edge_origin_dial_worker, EdgeOriginDialJob {
            endpoint: copy(endpoint), deadline: deadline,
            cancel: cancel, wakeup: wakeup.writer, result: result,
        });
    }
    if worker <= 0 {
        channel::release(result);
        dial_cancel_free(cancel);
        net_close(wakeup.reader);
        net_close(wakeup.writer);
        return false;
    }
    dial = EdgeOriginDial { worker: worker, cancel: cancel, wakeup: wakeup, result: result, .. };
    return true;
}

fn edge_take_origin_dial(dial: EdgeOriginDial&) -> H2RelayResult {
    let _ = thread_wait(dial.worker);
    let result, ready = channel::try_recv(dial.result);
    channel::release(dial.result);
    dial_cancel_free(dial.cancel);
    net_close(dial.wakeup.reader);
    net_close(dial.wakeup.writer);
    dial = EdgeOriginDial { .. };
    return if ready > 0 { result } else { H2RelayResult { .. } };
}

fn edge_wait_origin_dial(relay: Http1Relay&, cancel: bool = false) -> bool {
    let dial .= relay.state.dial;
    if dial.worker <= 0 { return false; }
    if cancel && !dial.cancelled {
        dial_cancel_request(dial.cancel);
        dial.cancelled = true;
    }
    edge_wakeup_drain(dial.wakeup.reader);
    if channel::is_closed(dial.result) { return false; }
    relay.state.origin_events = 1;
    relay.state.wake_at = 0;
    if cancel { relay.state.client_events = HTTP1_WATCH_CLEANUP; }
    return true;
}

fn edge_cancel_origin_dial(dial: EdgeOriginDial&) {
    if dial.worker <= 0 { return; }
    dial_cancel_request(dial.cancel);
    let result = edge_take_origin_dial(dial);
    upstream_close_raw(result.transport, result.tls_ctx);
}

fn http1_release_origin(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&,
    success: bool, reuse: bool, cancelled: bool = false,
) {
    let origin = relay.state.origin;
    if relay.h3_retired {
        upstream_close_raw(origin.transport, origin.tls_ctx);
    } else {
        // QUIC streams share one live balancer. Restoring a stream's snapshot
        // would erase concurrent leases acquired after this one.
        if relay.h3_stream == 0 && http_upstream_backend_current(cfg, balancer, origin) {
            balancer.services[origin.service].backends[origin.backend] = relay.state.backend_state;
        }
        finish_http_upstream(cfg, balancer, pool, origin, success, reuse, cancelled);
    }
    relay.state.origin = HttpUpstreamLease { .. };
    relay.state.reused = false;
}

fn http1_cancel_upstream(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&) {
    edge_cancel_origin_dial(relay.state.dial);
    http1_release_origin(relay, cfg, balancer, pool, false, false, true);
}

fn http1_prepare_backend(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&,
    backend: i64, reuse: bool, cached_now: i64 = 0,
) -> bool {
    let http .= relay.state.http;
    let service = http.service;
    let use_tls, host, port, base_path, uhash = server_resolved_parts(cfg, service, backend);
    let runtime = balancer.services[service].backends[backend];
    relay.state.origin = HttpUpstreamLease { service: service, backend: backend, url_hash: uhash,
        generation: runtime.generation, .. };
    relay.state.backend_state = runtime;
    http.status = 502;
    if port <= 0 {
        http.failed_phase = HTTP_EXCHANGE_BAD_URL;
        return false;
    }
    let now = if cached_now > 0 { cached_now } else { clock_ns() };
    let total = timeout_deadline_ns(now, cfg.services[service].stream_total_timeout_ms);
    http.timings = UpstreamResponseTimeouts {
        first_deadline_ns: min(total, timeout_deadline_ns(now, cfg.services[service].request_timeout_ms)),
        idle_ms: cfg.services[service].stream_idle_timeout_ms, total_deadline_ns: total,
    };
    relay.wire.clear();
    relay.send.clear();
    append_upstream_http1_head(span_slice(relay.metadata, http.method), span_slice(relay.metadata, http.target),
        host, port, base_path, relay.send);
    relay.send.append(relay.request);
    http.written = 0;
    let origin .= relay.state.origin;
    relay.state.reused = reuse && !http.websocket &&
        upstream_pool_take(pool, service, origin.url_hash, now_unix_us(), origin.transport, origin.tls_ctx);
    if relay.state.reused {
        tls_resume_writes(origin.transport.tls_ssl);
        http.phase = HTTP1_UPSTREAM_WRITE;
        return true;
    }
    http.failed_phase = UPSTREAM_EXCHANGE_CONNECT;
    if !use_tls {
        let fast_fd = net_connect_loopback_fast(host, port, 50);
        if fast_fd > 0 {
            origin.transport = Transport { net_fd: fast_fd, nonblocking: true, .. };
            origin.tls_ctx = 0;
            http.phase = HTTP1_UPSTREAM_WRITE;
            return true;
        }
        // A transient loopback refusal can race listener readiness. Fall through to
        // the cancellable dial path so the configured timeout and retry policy apply.
    }
    if !edge_start_origin_dial(relay.state.dial, h2_upstream_dial(cfg, service, use_tls, host, port),
        http.timings.first_deadline_ns) { return false; }
    http.phase = HTTP1_UPSTREAM_DIAL;
    return true;
}

fn http1_backend_failed(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&) {
    let http .= relay.state.http;
    let backend = relay.state.origin.backend;
    let current = !relay.h3_retired && http_upstream_backend_current(cfg, balancer, relay.state.origin);
    http1_release_origin(relay, cfg, balancer, pool, false, false);
    if current {
        if http.failed_phase == HTTP_EXCHANGE_BAD_URL { balancer.services[http.service].backends[backend].healthy = false; }
        else if !http.options.managed_inference { forward_eject_failed_backend(cfg, balancer, http.service, backend); }
    }
    http.phase = HTTP1_UPSTREAM_BACKEND;
}

fn http1_origin_io_failed(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&,
    status: i32, phase: i32,
) {
    let http .= relay.state.http;
    http.status = status;
    http.failed_phase = phase;
    if relay.h3_retired || http.platform_request || http.options.managed_inference {
        http1_release_origin(relay, cfg, balancer, pool, false, false);
        http.attempts = 0;
        http.phase = HTTP1_UPSTREAM_BACKEND;
        return;
    }
    if status != 504 && relay.state.reused && http_upstream_backend_current(cfg, balancer, relay.state.origin) {
        let origin .= relay.state.origin;
        upstream_close_raw(origin.transport, origin.tls_ctx);
        origin.transport = Transport { .. };
        origin.tls_ctx = 0;
        let backend = origin.backend;
        if relay.h3_stream == 0 { balancer.services[http.service].backends[backend] = relay.state.backend_state; }
        if http1_prepare_backend(relay, cfg, balancer, pool, backend, false) { return; }
    }
    http1_backend_failed(relay, cfg, balancer, pool);
}

fn http1_queue_retry(relay: Http1Relay&) -> bool {
    let http .= relay.state.http;
    if !is_retryable_upstream_status(http.status) { return false; }
    if http.retries < http.options.retries {
        http.retries++;
        let delay = http.options.backoff_ms * (if http.options.fixed_interval { 1 } else { http.retries });
        http.restart_at = timeout_deadline_ns(clock_ns(), delay);
    } else if !http.fallback && http.options.fallback_service >= 0 {
        http.fallback = true;
        http.service = http.options.fallback_service;
    } else { return false; }
    http.phase = HTTP1_UPSTREAM_ROUTE;
    return true;
}

fn http1_format_client_response(relay: Http1Relay&, resp: HttpMessage&, headers: const u8[:]) {
    if relay.h3_stream != 0 {
        h3_format_response(resp, headers, relay.state.http.head_only, relay.send, relay.output);
    } else {
        format_http_response(resp, headers, relay.state.keep_alive, relay.output);
    }
}

fn http1_format_upstream_response(relay: Http1Relay&, resp: HttpMessage&, cached_now: i64 = 0) {
    let http .= relay.state.http;
    let signing = http.signing;
    if signing.key.len == 32 {
        let account = relay.state.account.forwarding;
        mcp_sign_response_session(resp, signing.key, span_slice(relay.metadata, signing.subject),
            span_slice(relay.metadata, account.tenant), span_slice(relay.metadata, account.project),
            span_slice(relay.metadata, account.environment), span_slice(relay.metadata, account.resource),
            span_slice(relay.metadata, signing.path), span_slice(relay.metadata, signing.backend), signing.ttl);
    }
    if http.options.meter_tokens {
        http.tokens_found = openai_extract_usage_tokens(msg_str(resp, resp.body), http.tokens_in, http.tokens_out);
    }
    let need_hdr_buf = http.sticky.len > 0 || http.fallback || http.options.compression > 0;
    http.buffered = true;
    http.phase = 0;
    relay.state.status = resp.status_code;
    relay.state.transmitted = msg_str(resp, resp.body).len;
    relay.state.finishing = true;
    relay.state.keep_alive = relay.state.keep_alive && resp.status_code != 101;
    relay.state.write_deadline = (if cached_now > 0 { cached_now } else { clock_ns() }) + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    relay.state.total_deadline = relay.state.write_deadline;
    if need_hdr_buf {
        var headers: u8[>..] = [];
        headers.append(span_slice(relay.metadata, relay.state.account.extra_headers));
        headers.append(span_slice(relay.metadata, http.sticky));
        if http.fallback { headers.append(H2_HTTP_FALLBACK_HEADER); }
        if http.options.compression > 0 {
            let _ = compress_response_with_encoding(resp, http.options.compression, http.options.compression_min,
                http.options.compression_level, headers);
        }
        http1_format_client_response(relay, resp, headers);
    } else {
        http1_format_client_response(relay, resp, span_slice(relay.metadata, relay.state.account.extra_headers));
    }
    relay.request.clear();
    relay.replay_request.clear();
    relay.send.clear();
    relay.wire.clear();
}

fn http1_complete_origin(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&,
    mw: MiddlewareState&, stats: GatewayRuntimeStats&, resp: HttpMessage&, cached_now: i64 = 0,
) -> bool {
    let http .= relay.state.http;
    http.status = resp.status_code;
    if http.websocket && resp.status_code == 101 {
        http1_format_upstream_response(relay, resp, cached_now);
        relay.state.websocket.active = true;
        return true;
    }
    if relay.state.reused { stats.upstream_pool_hits++; }
    let can_pool = !http.websocket && resp.status_code != 101 && stream_body_reusable(resp);
    http1_release_origin(relay, cfg, balancer, pool, true, can_pool);
    if http1_queue_retry(relay) { return false; }
    // A fully buffered terminal response has finished using the inference
    // worker. Release its slot before the client can observe completion.
    // Retries keep the lease and live streams release it during settlement.
    let account .= relay.state.account;
    if account.forwarding.pool_acquired && account.pool_name.len > 0 {
        inference_pool_release(mw, span_slice(relay.metadata, account.pool_name));
        account.forwarding.pool_acquired = false;
    }
    http1_format_upstream_response(relay, resp, cached_now);
    return true;
}

fn http1_upstream_read(relay: Http1Relay&, deadline: i64, cached_now: i64 = 0) -> i64 {
    let now = if cached_now > 0 { cached_now } else { clock_ns() };
    if now >= deadline { return -4; }
    let origin = relay.state.origin.transport;
    let n = if origin.tls_ssl != 0 { tls_read(origin.tls_ssl, relay.wire, 16384) }
        else { net_read_some(origin.net_fd, relay.wire, 65536) };
    if n == -2 || n == -3 {
        if n == -2 { tcp_quick_ack(origin.net_fd); }
        relay.state.origin_events = if n == -3 { 2 } else { 1 };
        relay.state.wake_at = deadline;
    }
    return n;
}

fn http1_stream_origin(relay: Http1Relay&, client: Transport, resp: HttpMessage&, offset: i64) -> bool {
    let http .= relay.state.http;
    // Decode the first payload in the existing receive buffer, which also
    // contains the parsed HTTP head. Compact only when more input is needed.
    let extra = span_slice(relay.metadata, relay.state.account.extra_headers);
    var headers: u8[>..] = [];
    if http.fallback {
        headers.append(extra);
        headers.append(H2_HTTP_FALLBACK_HEADER);
    }
    let rc = http1_begin_relay(relay, relay.state.origin.transport, client, resp,
        if http.fallback { headers } else { extra }, "", http.options.managed_inference,
        relay.state.keep_alive && resp.status_code != 101, http.timings, offset);
    if rc < 0 { return false; }
    http.phase = 0;
    relay.request.clear();
    relay.replay_request.clear();
    relay.send.clear();
    return true;
}

fn http1_retry_inference_origin(relay: Http1Relay&, client: Transport, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw: MiddlewareState&,
) -> bool {
    let replay .= relay.state.inference_replay;
    if !replay.active { return false; }
    var req = HttpMessage { .. };
    if !http1_restore_queued_request(relay.replay_request, req) { return false; }
    req.managed_inference_request = true;
    let request_id = span_slice(relay.metadata, replay.request_id);
    let cache_key = span_slice(relay.metadata, replay.cache_key);
    let next = managed_inference_select(cfg, balancer, mw, replay.selection, req, request_id, cache_key);
    if next.target < 0 { return false; }
    let target = cfg.managed_inference_targets[next.target];
    let target_id = cfg_str(cfg, target.id);
    var attempt_id: u8[>..] = [];
    var routed: u8[>..] = [];
    if !uuid_v4(attempt_id) ||
        !managed_inference_routed_body(msg_str(req, req.body), cfg_str(cfg, target.upstream_model), cache_key, routed) { return false; }

    let account .= relay.state.account.inference;
    let boundary = now_unix_us();
    if !managed_inference_usage_next(mw.rl_db, span_slice(relay.metadata, account.gateway_id),
        span_slice(relay.metadata, account.evidence), span_slice(relay.metadata, account.target_id),
        span_slice(relay.metadata, account.attempt_id), max(0, (boundary - account.attempt_started) / 1000), target_id, attempt_id) {
        return false;
    }
    var headers: u8[>..] = [];
    managed_inference_attempt_headers(request_id, attempt_id, headers);
    account.target_id = arena_push(relay.metadata, target_id);
    account.attempt_id = arena_push(relay.metadata, attempt_id);
    account.attempt_started = boundary;
    req.body = arena_push(req.buf, routed);
    return http1_start_upstream(relay, client, req, next.service, span_slice(relay.metadata, replay.path), headers, "",
        H2HttpRouteOptions { relay_http_body: false, meter_tokens: true,
            pinned_backend: next.backend, managed_inference: true, .. }, false);
}

fn http1_drive_upstream(relay: Http1Relay&, client: Transport, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw: MiddlewareState&, pool: UpstreamPool&, stats: GatewayRuntimeStats&, closing: bool, resp: HttpMessage&,
    worker_now: i64 = 0,
) -> i32 {
    let http .= relay.state.http;
    relay.state.client_events = HTTP1_WATCH_DISCONNECT;
    relay.state.origin_events = 0;
    let drain = stream_drain_deadline();
    let current = if worker_now > 0 { worker_now } else { clock_ns() };
    if closing || relay.state.dial.cancelled || (drain > 0 && current >= drain) {
        relay.state.status = 502;
        return if edge_wait_origin_dial(relay, true) { 0 } else { -1 };
    }

    for _ in 24 {
        if http.phase == HTTP1_UPSTREAM_ROUTE {
            if relay.h3_retired { return -1; }
            if http.restart_at > 0 && current < http.restart_at {
                relay.state.wake_at = http.restart_at;
                return 0;
            }
            if cfg.services[http.service].sticky_cookie.len > 0 || http.affinity.len > 0 {
                var sticky: u8[>..] = [];
                http.preferred = forward_affinity_backend(cfg, balancer, http.service, span_slice(relay.metadata, http.cookie),
                    span_slice(relay.metadata, http.affinity), sticky);
                http.client_sticky = arena_push(relay.metadata, sticky);
            } else {
                http.preferred = -1;
                http.client_sticky = Span { .. };
            }
            if http.options.pinned_backend >= 0 { http.preferred = http.options.pinned_backend; }
            http.sticky = Span { .. };
            http.attempts = if http.options.pinned_backend >= 0 { 1 } else { clamp(cfg.services[http.service].server_count, 1, 3) };
            http.status = 503;
            http.failed_phase = HTTP_EXCHANGE_NO_BACKEND;
            http.phase = HTTP1_UPSTREAM_BACKEND;
        }
        if http.phase == HTTP1_UPSTREAM_BACKEND {
            let backend = if !relay.h3_retired && http.attempts > 0 {
                forward_pick_backend(cfg, balancer, http.service, http.preferred, http.options.pinned_backend >= 0)
            } else { -1 };
            http.preferred = -1;
            if backend < 0 {
                if http1_queue_retry(relay) { continue; }
                if !relay.h3_retired && http.options.managed_inference && !http.received_head &&
                    (http.failed_phase == UPSTREAM_EXCHANGE_CONNECT || http.failed_phase == HTTP_EXCHANGE_WRITE || http.failed_phase == HTTP_EXCHANGE_READ) {
                    if http.status == 502 { http.status = 503; }
                    if http1_retry_inference_origin(relay, client, cfg, balancer, mw) { continue; }
                }
                msg_reset(resp);
                set_json_msg(resp, http.status, forward_error_body(http.status, http.failed_phase));
                http1_format_upstream_response(relay, resp, current);
                return HTTP1_UPSTREAM_RESPONSE_READY;
            }
            http.attempts--;
            if !http1_prepare_backend(relay, cfg, balancer, pool, backend, true, current) {
                http1_backend_failed(relay, cfg, balancer, pool);
                continue;
            }
        }
        if http.phase == HTTP1_UPSTREAM_DIAL {
            if edge_wait_origin_dial(relay) { return 0; }
            let result = edge_take_origin_dial(relay.state.dial);
            if !result.ok {
                http.status = result.status;
                http1_backend_failed(relay, cfg, balancer, pool);
                continue;
            }
            relay.state.origin.transport = result.transport;
            relay.state.origin.tls_ctx = result.tls_ctx;
            tls_resume_writes(result.transport.tls_ssl);
            http.phase = HTTP1_UPSTREAM_WRITE;
        }
        let first = if drain > 0 { min(drain, http.timings.first_deadline_ns) } else { http.timings.first_deadline_ns };
        var just_sent = false;
        if http.phase == HTTP1_UPSTREAM_WRITE {
            if current >= first {
                http1_origin_io_failed(relay, cfg, balancer, pool, 504, HTTP_EXCHANGE_WRITE);
                continue;
            }
            let origin = relay.state.origin.transport;
            let bytes = relay.send[http.written..];
            let n = if origin.tls_ssl != 0 { tls_write_some(origin.tls_ssl, bytes) } else { net_write_some(origin.net_fd, bytes) };
            if n > 0 {
                http.written += n;
                if http.written < relay.send.len { continue; }
                relay.send.clear();
                http.phase = HTTP1_UPSTREAM_HEADERS;
                just_sent = true;
            } else if n == -2 || n == -3 || (n == 0 && origin.tls_ssl == 0) {
                relay.state.origin_events = if n == -2 && origin.tls_ssl != 0 { 1 } else { 2 };
                relay.state.wake_at = first;
                return 0;
            } else {
                http1_origin_io_failed(relay, cfg, balancer, pool, 502, HTTP_EXCHANGE_WRITE);
                continue;
            }
        }
        if http.phase == HTTP1_UPSTREAM_HEADERS {
            if just_sent && relay.wire.len == 0 && relay.state.origin.transport.tls_ssl == 0 {
                relay.state.origin_events = 1;
                relay.state.wake_at = first;
                return 0;
            }
            msg_reset(resp);
            let offset = if current >= first { -4 } else { take_http_response_head(relay.wire, resp) };
            if offset < 0 {
                http1_origin_io_failed(relay, cfg, balancer, pool, if offset == -4 { 504 } else { 502 }, HTTP_EXCHANGE_READ);
                continue;
            }
            if offset == 0 {
                let n = http1_upstream_read(relay, first, current);
                if n > 0 { continue; }
                if n == -2 || n == -3 { return 0; }
                http1_origin_io_failed(relay, cfg, balancer, pool, if n == -4 { 504 } else { 502 }, HTTP_EXCHANGE_READ);
                continue;
            }

            if !http1_protect_platform_response(relay.metadata, http.platform_mcp, resp) {
                http1_origin_io_failed(relay, cfg, balancer, pool, 502, HTTP_EXCHANGE_READ);
                continue;
            }
            http.received_head = true;
            let origin = relay.state.origin;
            let no_body = http.head_only || resp.status_code == 204 || resp.status_code == 304;
            let initial = relay.wire.len - offset;
            let sticky_name = if relay.h3_retired { "" } else { cfg_str(cfg, cfg.services[http.service].sticky_cookie) };
            if !no_body && resp.status_code != 101 && !http.buffer_body &&
                (resp.is_sse || (http.options.relay_http_body && sticky_name.len == 0 && can_relay_http_body(resp, initial))) {
                if http1_stream_origin(relay, client, resp, offset) { return HTTP1_UPSTREAM_RESPONSE_READY; }
                http1_origin_io_failed(relay, cfg, balancer, pool, 504, HTTP_EXCHANGE_READ);
                continue;
            }
            if sticky_name.len > 0 && http_upstream_backend_current(cfg, balancer, origin) {
                var sticky: u8[>..] = [];
                forward_sticky_header(sticky_name, cfg_str(cfg, cfg.services[http.service].servers[origin.backend].url),
                    span_slice(relay.metadata, http.client_sticky), sticky);
                http.sticky = arena_push(relay.metadata, sticky);
            } else {
                http.sticky = Span { .. };
            }
            if no_body || resp.status_code == 101 || (!resp.is_chunked && resp.content_length >= 0 && initial >= resp.content_length) {
                if no_body {
                    if initial > 0 { resp.keep_alive = false; }
                } else if resp.status_code == 101 {
                    resp.body = arena_push(resp.buf, relay.wire[offset..]);
                } else {
                    if initial > resp.content_length { resp.keep_alive = false; }
                    if resp.content_length > 0 { resp.body = arena_push(resp.buf, relay.wire[offset..offset + resp.content_length]); }
                }
                if http1_complete_origin(relay, cfg, balancer, pool, mw, stats, resp, current) { return HTTP1_UPSTREAM_RESPONSE_READY; }
                continue;
            }
            http.origin_head = arena_push(relay.metadata, relay.wire[..offset]);
            relay.state.body = StreamBodyDecoder { offset: offset, remaining: if resp.is_chunked { 0 } else { resp.content_length },
                chunked: resp.is_chunked, buffered: true, .. };
            relay.state.eof = false;
            relay.state.idle_deadline = timeout_deadline_ns(clock_ns(), http.timings.idle_ms);
            http.phase = HTTP1_UPSTREAM_BODY;
        }
        if http.phase == HTTP1_UPSTREAM_BODY {
            let total = if drain > 0 { min(drain, http.timings.total_deadline_ns) } else { http.timings.total_deadline_ns };
            if clock_ns() >= total {
                http1_origin_io_failed(relay, cfg, balancer, pool, 504, HTTP_EXCHANGE_READ);
                continue;
            }
            var decoded = Span { .. };
            let step = stream_body_next(relay.state.body, relay.wire, relay.state.eof, decoded);
            if step == STREAM_BODY_DATA {
                relay.send.append(span_slice(relay.wire, decoded));
                if relay.state.body.remaining < 0 && relay.send.len > 64 * 1024 * 1024 {
                    // The buffered close-delimited response has reached the existing read limit.
                    relay.state.eof = true;
                }
                continue;
            }
            if step == STREAM_BODY_END {
                msg_reset(resp);
                var head: u8[>..] = [];
                head.append(span_slice(relay.metadata, http.origin_head));
                if take_http_response_head(head, resp) <= 0 { return -1; }
                if !http1_protect_platform_response(relay.metadata, http.platform_mcp, resp) {
                    http1_origin_io_failed(relay, cfg, balancer, pool, 502, HTTP_EXCHANGE_READ);
                    continue;
                }
                if relay.state.body.offset != relay.wire.len || !stream_body_reusable(resp) { resp.keep_alive = false; }
                resp.body = arena_push(resp.buf, relay.send);
                if http1_complete_origin(relay, cfg, balancer, pool, mw, stats, resp) { return HTTP1_UPSTREAM_RESPONSE_READY; }
                continue;
            }
            if step < 0 {
                http1_origin_io_failed(relay, cfg, balancer, pool, 502, HTTP_EXCHANGE_READ);
                continue;
            }
            stream_body_compact(relay.state.body, relay.wire);
            let n = http1_upstream_read(relay, min(total, relay.state.idle_deadline));
            if n > 0 {
                relay.state.idle_deadline = timeout_deadline_ns(clock_ns(), http.timings.idle_ms);
                continue;
            }
            if n == 0 { relay.state.eof = true; continue; }
            if n == -2 || n == -3 { return 0; }
            http1_origin_io_failed(relay, cfg, balancer, pool, if n == -4 { 504 } else { 502 }, HTTP_EXCHANGE_READ);
        }
    }
    relay.state.wake_at = clock_ns();
    return 0;
}

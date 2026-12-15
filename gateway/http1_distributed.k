namespace kgateway;

import std;
import net;
import os;
import channel;

const HTTP1_WORKER_CHUNK: i64 = 32768;
const HTTP1_DISTRIBUTED_FALLBACK: i32 = 3;

struct Http1DistributedResult {
    status: i32 = 502,
    terminal_status: i32 = 502,
    streamed: bool = false,
    wrote_response: bool = false,
    usage_found: bool = false,
    prompt: i64 = 0,
    completion: i64 = 0,
    fallback: bool = false,
    bytes: i64 = 0,
}

struct Http1DistributedWorker {
    plan: DistributedPlan,
    client: Transport,
    cancel: u64,
    result: channel::Channel<Http1DistributedResult>,
    deadline: i64,
    path: u8[],
    body: u8[],
    extras: u8[],
    keep_alive: bool,
    compression: i32,
    compression_min: i64,
    compression_level: i64,
}

struct Http1DistributedExchange {
    active: bool = false,
    managed_power: bool = false,
    worker: i64 = 0,
    cancel: u64 = 0,
    wakeup: H2Wakeup,
    output: channel::ByteChannel,
    result: channel::Channel<Http1DistributedResult>,
    terminal: Http1DistributedResult,
    cancelled: bool = false,
    disconnected: bool = false,
    output_drained: bool = false,
    selection: ManagedInferenceSelection,
    attempt: ManagedInferenceAttempt,
    requested_stream: bool = false,
    request_id: Span,
    cache_key: Span,
    power_key: Span,
    path: Span,
    extras: Span,
    forwarding: EdgeForwarding,
}

// Only the worker calls this function. The byte queue bounds output when a
// slow client stops reading, and closing it interrupts a blocked producer.
fn http1_worker_write(t: Transport, data: const u8[:]) -> bool {
    let deadline = clock_ns() + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    var offset = 0;
    while offset < data.len {
        let end = min(data.len, offset + HTTP1_WORKER_CHUNK);
        let sent = channel::try_send(t.http1_relay_out, data[offset..end]);
        if sent < 0 { return false; }
        if sent == 0 {
            if clock_ns() >= deadline { return false; }
            sleep_ms(1);
            continue;
        }
        offset = end;
        edge_wakeup_notify(t.relay_wakeup);
    }
    return true;
}

thread_fn http1_distributed_worker(init: Http1DistributedWorker) {
    defer tls_thread_stop();
    defer edge_wakeup_notify(init.client.relay_wakeup);
    defer channel::close(init.result);
    defer channel::close(init.client.http1_relay_out);
    var result = Http1DistributedResult { .. };
    defer { let _ = channel::try_send(init.result, result); }

    var tail: u8[>..] = [];
    var relay = DistributedRelay { client: init.client, stream: 0, tail: tail, keep_alive: init.keep_alive, .. };
    var response = HttpMessage { .. };
    if !init.plan.power {
        var additions: u8[>..] = [];
        additions.append(init.extras);
        let ok = distributed_execute_inference(init.plan, init.path, init.body, response, additions,
            init.deadline, init.cancel, relay);
        result.streamed = relay.started;
        if !ok && !relay.started {
            if dial_cancel_requested(init.cancel) { return; }
            if init.plan.fallback { result.fallback = true; return; }
            set_json_msg(response, 502, DISTRIBUTED_ERROR_JSON);
        }
        result.status = response.status_code;
        result.terminal_status = response.status_code;
        result.usage_found = openai_extract_usage_tokens(if relay.started { tail } else { msg_str(response, response.body) },
            result.prompt, result.completion);
        if relay.started {
            result.bytes = relay.sent;
            result.wrote_response = ok;
        } else {
            if ok && init.compression > 0 {
                let _ = compress_response_with_encoding(response, init.compression, init.compression_min,
                    init.compression_level, additions);
            }
            result.bytes = msg_str(response, response.body).len;
            result.wrote_response = http_write_raw_response(init.client, response, additions, init.keep_alive);
        }
        return;
    }
    result.status = power_execute(init.plan, init.path, init.body, response, init.extras, init.deadline, init.cancel, relay);
    result.streamed = relay.started;
    result.terminal_status = if relay.started { response.status_code } else { result.status };
    if result.status >= 200 && result.status < 300 {
        result.usage_found = openai_extract_usage_tokens(if relay.started { tail } else { msg_str(response, response.body) },
            result.prompt, result.completion);
    }
    if relay.started {
        result.wrote_response = response.sse_complete;
    } else if result.status != 503 && !dial_cancel_requested(init.cancel) {
        if result.status != 200 { power_error_response(response, result.status); }
        result.wrote_response = http_write_raw_response(init.client, response, init.extras, init.keep_alive);
    }
}

fn http1_start_distributed_worker(power: Http1DistributedExchange&, plan: const DistributedPlan&, path: const u8[:],
    body: const u8[:], extras: const u8[:], keep_alive: bool, compression: i32 = 0, compression_min: i64 = 0,
    compression_level: i64 = 0, deadline: i64 = 0,
) -> bool {
    var wakeup = H2Wakeup { .. };
    if !edge_wakeup_open(wakeup.reader, wakeup.writer) { return false; }
    let cancel = dial_cancel_new();
    let output = channel::open_bytes(8, HTTP1_WORKER_CHUNK);
    let result = channel::open<Http1DistributedResult>(1);
    var worker: i64 = 0;
    if cancel != 0 && output.id != 0 && result.id != 0 {
        worker = thread_spawn_contained(http1_distributed_worker, Http1DistributedWorker {
            plan: copy(plan), client: Transport { http1_relay_out: output, relay_wakeup: wakeup.writer, .. }, cancel: cancel,
            result: result, deadline: if deadline > 0 { deadline } else { timeout_deadline_ns(clock_ns(), plan.timeout_ms) },
            path: h2_owned_bytes(path), body: h2_owned_bytes(body), extras: h2_owned_bytes(extras), keep_alive: keep_alive,
            compression: compression, compression_min: compression_min, compression_level: compression_level,
        });
    }
    if worker <= 0 {
        channel::release(output);
        channel::release(result);
        dial_cancel_free(cancel);
        net::close(wakeup.reader);
        net::close(wakeup.writer);
        return false;
    }
    power.active = true;
    power.managed_power = plan.power;
    power.worker = worker;
    power.cancel = cancel;
    power.wakeup = wakeup;
    power.output = output;
    power.result = result;
    power.terminal = Http1DistributedResult { .. };
    return true;
}

fn http1_start_distributed(relay: Http1Relay&, client: Transport, plan: const DistributedPlan&, path: const u8[:],
    body: const u8[:], extras: const u8[:], keep_alive: bool, compression: i32 = 0, compression_min: i64 = 0,
    compression_level: i64 = 0, deadline: i64 = 0,
) -> bool {
    let fd = (client.net_fd - 1) as! u64;
    if !client.nonblocking && !net::raw_set_nonblock(fd, true) { return false; }
    if !http1_start_distributed_worker(relay.state.distributed, plan, path, body, extras, keep_alive,
        compression, compression_min, compression_level, deadline) {
        if !client.nonblocking { let _ = net::raw_set_nonblock(fd, false); }
        return false;
    }
    tls_resume_writes(client.tls_ssl);
    relay.state.active = true;
    relay.state.keep_alive = keep_alive;
    return true;
}

fn http1_cancel_distributed(relay: Http1Relay&, disconnected: bool) {
    let power .= relay.state.distributed;
    if power.cancelled { return; }
    power.cancelled = true;
    power.disconnected = disconnected;
    if power.worker > 0 {
        // Prevent new chunks from being queued before inspecting the backlog.
        channel::close(power.output);
        power.output_drained = relay.output.len == 0 && channel::len(power.output) == 0;
        dial_cancel_request(power.cancel);
    }
    relay.output.clear();
    relay.state.write_offset = 0;
}

fn http1_take_distributed_result(power: Http1DistributedExchange&) {
    if power.worker <= 0 { return; }
    let _ = thread_wait(power.worker);
    let result, ready = channel::try_recv(power.result);
    if ready > 0 { power.terminal = result; }
    channel::release(power.output);
    channel::release(power.result);
    dial_cancel_free(power.cancel);
    net::close(power.wakeup.reader);
    net::close(power.wakeup.writer);
    power.worker = 0;
    power.wakeup = H2Wakeup { .. };
}

fn http1_retry_power(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, mw: MiddlewareState&) -> bool {
    let power .= relay.state.distributed;
    let account .= relay.state.account.inference;
    let request_id = span_slice(relay.metadata, power.request_id);
    let cache_key = span_slice(relay.metadata, power.cache_key);
    var req = HttpMessage { .. };
    let next = managed_inference_select(cfg, balancer, mw, power.selection, req, request_id, cache_key);
    if next.target < 0 { return false; }
    let target = cfg.managed_inference_targets[next.target];
    let target_id = cfg_str(cfg, target.id);
    var attempt_id: u8[>..] = [];
    var routed: u8[>..] = [];
    if !uuid_v4(attempt_id) ||
        !managed_inference_routed_body(relay.wire, cfg_str(cfg, target.upstream_model), cache_key, routed) ||
        !managed_inference_take_pair(cfg, balancer, next) { return false; }

    let boundary = now_unix_us();
    if !managed_inference_usage_next(mw.rl_db, span_slice(relay.metadata, account.gateway_id),
        span_slice(relay.metadata, account.evidence), span_slice(relay.metadata, account.target_id),
        span_slice(relay.metadata, account.attempt_id), max(0, (boundary - account.attempt_started) / 1000), target_id, attempt_id) {
        managed_inference_release_pair(balancer, next);
        return false;
    }

    let model = cfg.managed_inference_models[power.selection.model];
    let plan = managed_power_plan(cfg, next.service, next.prefill, next.decode, model, attempt_id,
        power.requested_stream, span_slice(relay.metadata, power.power_key));
    power.attempt = next;
    account.target_id = arena_push(relay.metadata, target_id);
    account.attempt_id = arena_push(relay.metadata, attempt_id);
    account.attempt_started = boundary;
    return http1_start_distributed_worker(power, plan, span_slice(relay.metadata, power.path), routed,
        span_slice(relay.metadata, power.extras), relay.state.keep_alive);
}

fn http1_drive_distributed(relay: Http1Relay&, client: Transport, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw: MiddlewareState&, close_only: bool,
) -> i32 {
    let power .= relay.state.distributed;
    relay.state.client_events = HTTP1_WATCH_DISCONNECT;
    relay.state.origin_events = 0;
    let peer_closed = !power.cancelled && socket_peer_closed(client.net_fd);
    let drain = stream_drain_deadline();
    if close_only || peer_closed || (drain > 0 && clock_ns() >= drain) { http1_cancel_distributed(relay, peer_closed); }
    if power.wakeup.reader > 0 { edge_wakeup_drain(power.wakeup.reader); }

    for _ in 24 {
        if relay.output.len > 0 {
            let wrote = http1_flush_output(relay, client, drain);
            if wrote == 0 { return 0; }
            if wrote < 0 {
                http1_cancel_distributed(relay, socket_peer_closed(client.net_fd));
            } else if wrote == 2 {
                continue;
            } else if relay.state.finishing {
                return 1;
            }
        }
        if power.worker > 0 && !power.cancelled {
            if channel::try_recv(power.output, relay.output) > 0 {
                relay.state.write_deadline = clock_ns() + HTTP1_RELAY_WRITE_TIMEOUT_NS;
                continue;
            }
        }
        if power.worker > 0 && !channel::is_closed(power.result) {
            relay.state.origin_events = 1;
            relay.state.wake_at = drain;
            if power.cancelled { relay.state.client_events = HTTP1_WATCH_CLEANUP; }
            return 0;
        }
        if power.worker > 0 && !power.cancelled && channel::len(power.output) > 0 { continue; }
        http1_take_distributed_result(power);
        managed_inference_release_pair(balancer, power.attempt);
        power.attempt = ManagedInferenceAttempt { .. };
        if power.cancelled { return -1; }
        if !power.managed_power {
            if power.terminal.fallback { return HTTP1_DISTRIBUTED_FALLBACK; }
            return if power.terminal.wrote_response { 1 } else { -1 };
        }
        if power.terminal.status != 503 || power.terminal.streamed {
            return if power.terminal.wrote_response { 1 } else { -1 };
        }
        if http1_retry_power(relay, cfg, balancer, mw) { continue; }

        var response = HttpMessage { .. };
        power_error_response(response, 503);
        format_http_response(response, span_slice(relay.metadata, power.extras), relay.state.keep_alive, relay.output);
        relay.state.finishing = true;
        relay.state.write_deadline = clock_ns() + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    }
    relay.state.wake_at = clock_ns();
    return 0;
}

fn http1_resume_legacy_fallback(relay: Http1Relay&, client: Transport, req: HttpMessage&, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, pool: UpstreamPool&,
) -> bool {
    let account = relay.state.account;
    if !http1_restore_queued_request(relay.wire, req) ||
        (!client.nonblocking && !net::raw_set_nonblock((client.net_fd - 1) as! u64, false)) {
        edge_release_admission(cfg, mw, relay.metadata, account.forwarding);
        http1_reset_relay(relay);
        return false;
    }
    var forwarding = relay.state.distributed.forwarding;
    var extras: u8[>..] = [];
    extras.append(span_slice(relay.metadata, account.extra_headers));
    extras.append(H2_HTTP_FALLBACK_HEADER);
    http1_reset_relay(relay);
    var response = HttpMessage { .. };
    var streamed = false;
    let keep = execute_edge_forward(client, false, req, cfg, balancer, mw, spool, stats, response,
        extras, 0, streamed, pool, null, forwarding, relay, true);
    return relay.state.active || (keep && req.keep_alive);
}

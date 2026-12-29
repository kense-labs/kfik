namespace kgateway;

import std;
import net;

const HTTP1_WATCH_DISCONNECT: u8 = 4;
const HTTP1_WATCH_CLEANUP: u8 = 5;
const HTTP1_RELAY_PENDING: i32 = 2;
const HTTP1_RELAY_WRITE_TIMEOUT_NS: i64 = 30000000000;

struct Http1RelayAccounting {
    forwarding: EdgeForwarding,
    pool_name: Span,
    method: Span,
    path: Span,
    client_ip: Span,
    extra_headers: Span,
    platform: PlatformRelayAccounting,
    inference: ManagedInferenceRelayAccounting,
    started: i64,
}

struct Http1RelayState {
    origin: HttpUpstreamLease,
    dial: EdgeOriginDial,
    http: Http1UpstreamRequest,
    inference_replay: Http1InferenceReplay,
    distributed: Http1DistributedExchange,
    admission: Http1Admission,
    input: Http1Input,
    websocket: Http1WebSocket,
    duplex: EdgeDuplexRelay,
    tcp: EdgeTcpRelay,
    backend_state: BackendRuntime,
    reused: bool = false,
    status: i32,
    active: bool = false,
    keep_alive: bool = false,
    origin_reusable: bool = false,
    fixed_length: bool = false,
    sse: bool = false,
    stop_at_done: bool = false,
    eof: bool = false,
    finishing: bool = false,
    account: Http1RelayAccounting,
    body: StreamBodyDecoder,
    write_offset: i64 = 0,
    payload_size: i64 = 0,
    transmitted: i64 = 0,
    idle_ms: i64,
    idle_deadline: i64,
    total_deadline: i64,
    write_deadline: i64,
    wake_at: i64,
    client_events: u8 = HTTP1_WATCH_DISCONNECT,
    origin_events: u8 = 0,
}

root struct Http1Relay {
    // Borrowed only while driving a stream on its owning QUIC worker.
    h3_stream: u64 = 0,
    h3_retired: bool = false,
    state: Http1RelayState,
    metadata: u8[>..] = [],
    wire: u8[>..] = [],
    request: u8[>..] = [],
    replay_request: u8[>..] = [],
    send: u8[>..] = [],
    output: u8[>..] = [],
    tail: u8[>..] = [],
    response_trailers: u8[>..] = [],
    unread: u8[>..] = [],
}

struct Http1RelayImage {
    state: Http1RelayState,
    metadata: u8[],
    wire: u8[],
    request: u8[],
    replay_request: u8[],
    send: u8[],
    output: u8[],
    tail: u8[],
    response_trailers: u8[],
    unread: u8[],
}

fn http1_save_relay(relay: Http1Relay&, image: u8[>..]&) {
    var saved: Http1RelayImage[>..] = [Http1RelayImage {
        state: relay.state,
        metadata: h2_owned_bytes(relay.metadata),
        wire: h2_owned_bytes(relay.wire),
        request: h2_owned_bytes(relay.request),
        replay_request: h2_owned_bytes(relay.replay_request),
        send: h2_owned_bytes(relay.send),
        output: h2_owned_bytes(relay.output),
        tail: h2_owned_bytes(relay.tail),
        response_trailers: h2_owned_bytes(relay.response_trailers),
        unread: h2_owned_bytes(relay.unread),
    }];
    image.append(to_bytes(saved));
}

fn http1_restore_relay(relay: Http1Relay&, image: const u8[:]) -> bool {
    let saved, ok = from_bytes<Http1RelayImage[>..]>(image);
    if !ok || saved.len != 1 { return false; }
    for item in saved {
        relay.state = item.state;
        relay.metadata.append(item.metadata);
        relay.wire.append(item.wire);
        relay.request.append(item.request);
        relay.replay_request.append(item.replay_request);
        relay.send.append(item.send);
        relay.output.append(item.output);
        relay.tail.append(item.tail);
        relay.response_trailers.append(item.response_trailers);
        relay.unread.append(item.unread);
    }
    return true;
}

fn http1_reset_relay(relay: Http1Relay&) {
    relay.h3_stream = 0;
    relay.h3_retired = false;
    let s .= relay.state;
    s.origin = HttpUpstreamLease { .. };
    if s.dial.worker != 0 || s.dial.cancel != 0 || s.dial.cancelled { s.dial = EdgeOriginDial { .. }; }
    s.http = Http1UpstreamRequest { .. };
    if s.inference_replay.active { s.inference_replay = Http1InferenceReplay { .. }; }
    if s.distributed.active { s.distributed = Http1DistributedExchange { .. }; }
    if s.admission.mode != 0 { s.admission = Http1Admission { .. }; }
    s.input = Http1Input { .. };
    if s.websocket.active || s.websocket.upgraded { s.websocket = Http1WebSocket { .. }; }
    s.duplex = EdgeDuplexRelay { .. };
    if s.tcp.phase != 0 { s.tcp = EdgeTcpRelay { .. }; }
    s.backend_state = BackendRuntime { .. };
    s.reused = false;
    s.status = 0;
    s.active = false;
    s.keep_alive = false;
    s.origin_reusable = false;
    s.fixed_length = false;
    s.sse = false;
    s.stop_at_done = false;
    s.eof = false;
    s.finishing = false;
    s.account.forwarding = EdgeForwarding { .. };
    s.account.pool_name = Span { .. };
    s.account.method = Span { .. };
    s.account.path = Span { .. };
    s.account.client_ip = Span { .. };
    s.account.extra_headers = Span { .. };
    s.account.platform = PlatformRelayAccounting { .. };
    if s.account.inference.active { s.account.inference = ManagedInferenceRelayAccounting { .. }; }
    s.account.started = 0;
    s.body = StreamBodyDecoder { .. };
    s.write_offset = 0;
    s.payload_size = 0;
    s.transmitted = 0;
    s.idle_ms = 0;
    s.idle_deadline = 0;
    s.total_deadline = 0;
    s.write_deadline = 0;
    s.wake_at = 0;
    s.client_events = HTTP1_WATCH_DISCONNECT;
    s.origin_events = 0;
    if relay.metadata.len > 0 { relay.metadata.clear(); }
    if relay.wire.len > 0 { relay.wire.clear(); }
    if relay.request.len > 0 { relay.request.clear(); }
    if relay.replay_request.len > 0 { relay.replay_request.clear(); }
    if relay.send.len > 0 { relay.send.clear(); }
    if relay.output.len > 0 { relay.output.clear(); }
    if relay.tail.len > 0 { relay.tail.clear(); }
    if relay.response_trailers.len > 0 { relay.response_trailers.clear(); }
    if relay.unread.len > 0 { relay.unread.clear(); }
}

fn http1_begin_relay(relay: Http1Relay&, upstream: Transport, client: Transport,
    response: HttpMessage&, extra_headers: const u8[:], initial: const u8[:],
    stop_at_done: bool, keep_alive: bool, timeouts: UpstreamResponseTimeouts, body_offset: i64 = 0,
) -> i32 {
    if body_offset < 0 || body_offset > relay.wire.len { return -1; }
    let now = clock_ns();
    let total = if timeouts.total_deadline_ns > 0 { timeouts.total_deadline_ns } else { 9223372036854775807 };
    if now >= total { return -4; }
    if relay.h3_stream != 0 && !net_raw_set_nonblock((upstream.net_fd - 1) as! u64, true) { return -1; }
    if !client.nonblocking && !net_raw_set_nonblock((client.net_fd - 1) as! u64, true) { return -1; }
    tls_resume_writes(client.tls_ssl);
    relay.state.active = true;
    relay.state.status = response.status_code;
    relay.state.origin.transport = upstream;
    relay.state.sse = response.is_sse;
    relay.state.origin_reusable = stream_body_reusable(response);
    relay.state.fixed_length = !response.is_sse && response.content_length >= 0 && !response.is_chunked;
    relay.state.keep_alive = keep_alive;
    relay.state.stop_at_done = stop_at_done;
    relay.state.idle_ms = timeouts.idle_ms;
    relay.state.total_deadline = total;
    relay.state.idle_deadline = timeout_deadline_ns(now, relay.state.idle_ms);
    relay.state.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    relay.state.body = StreamBodyDecoder { offset: body_offset,
        remaining: if response.is_chunked { 0 } else { response.content_length }, chunked: response.is_chunked, .. };
    relay.wire.append(initial);
    if relay.h3_stream != 0 {
        relay.send.clear();
        h3_qpack_encode_response(response, extra_headers, relay.send, false,
            if relay.state.fixed_length { response.content_length } else { -1 });
        if !h3_append_frame(relay.output, H3_FRAME_HEADERS, relay.send) {
            relay.state.active = false;
            return -1;
        }
        relay.send.clear();
    } else {
        format_stream_response_head(response, relay.output, extra_headers, keep_alive, relay.state.fixed_length);
    }
    return HTTP1_RELAY_PENDING;
}

fn http1_flush_output(relay: Http1Relay&, client: Transport, deadline: i64, now_ns: i64 = 0) -> i32 {
    let until = if deadline > 0 { min(deadline, relay.state.write_deadline) } else { relay.state.write_deadline };
    let now = if now_ns > 0 { now_ns } else { clock_ns() };
    if now >= until { return -1; }
    let remaining = relay.output[relay.state.write_offset..];
    let sent = if relay.h3_stream != 0 { quic_stream_write(relay.h3_stream, remaining) }
        else if client.tls_ssl != 0 { tls_write_some(client.tls_ssl, remaining) }
        else { net_write_some(client.net_fd, remaining) };
    if sent <= 0 {
        if sent == -1 || (sent == 0 && client.tls_ssl != 0) { return -1; }
        relay.state.client_events = if sent == -2 { 1 } else { 2 };
        relay.state.wake_at = until;
        return 0;
    }
    relay.state.write_offset += sent;
    relay.state.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    if relay.state.write_offset < relay.output.len { return 2; }
    relay.output.clear();
    relay.state.write_offset = 0;
    return 1;
}

// A turn performs bounded work. A pending turn owns both sockets and is resumed
// by the edge poll loop when one of its requested events becomes ready.
fn http1_drive_relay(relay: Http1Relay&, client: Transport) -> i32 {
    relay.state.client_events = HTTP1_WATCH_DISCONNECT;
    relay.state.origin_events = 0;
    let origin = relay.state.origin.transport;
    let drain = stream_drain_deadline();
    let total = if drain > 0 { min(relay.state.total_deadline, drain) } else { relay.state.total_deadline };
    for _ in 24 {
        let now = clock_ns();
        if now >= total { return -1; }
        var hit_cap = false;
        // Never append to a QUIC write that is waiting for flow-control credit.
        if !relay.state.finishing && (relay.h3_stream == 0 || relay.output.len == 0) {
            while relay.output.len < 65536 {
                var data = Span { .. };
                let early = relay.state.stop_at_done && managed_sse_done(relay.tail);
                let step = if early { STREAM_BODY_END } else if relay.h3_stream != 0 {
                    stream_body_next_capture(relay.state.body, relay.wire, relay.state.eof, data, relay.response_trailers)
                } else { stream_body_next(relay.state.body, relay.wire, relay.state.eof, data) };
                if step < 0 { return -1; }
                if step == STREAM_BODY_END {
                    relay.state.origin_reusable = relay.state.origin_reusable && relay.state.body.offset == relay.wire.len &&
                        (!early || (!relay.state.body.chunked && relay.state.body.remaining == 0));
                    relay.state.finishing = true;
                    if relay.h3_stream == 0 && !relay.state.fixed_length {
                        relay.output.append("0\r\n\r\n");
                        relay.state.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
                    } else if relay.h3_stream != 0 && relay.response_trailers.len > 0 {
                        var trailer_block: u8[>..] = [];
                        h3_qpack_encode_trailers(relay.response_trailers, trailer_block);
                        if !h3_append_frame(relay.output, H3_FRAME_HEADERS, trailer_block) { return -1; }
                        relay.response_trailers.clear();
                    }
                    break;
                }
                if step == STREAM_BODY_DATA {
                    let bytes = span_slice(relay.wire, data);
                    if relay.state.sse { sse_tail_push(relay.tail, bytes); }
                    if relay.h3_stream != 0 {
                        if !h3_append_frame(relay.output, H3_FRAME_DATA, bytes) { return -1; }
                    } else if relay.state.fixed_length { relay.output.append(bytes); }
                    else { append_http1_chunk(relay.output, bytes); }
                    relay.state.payload_size += bytes.len;
                    relay.state.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
                    if relay.output.len >= 65536 {
                        hit_cap = true;
                        break;
                    }
                    continue;
                }
                break;
            }
        }
        if relay.output.len > 0 {
            let wrote = http1_flush_output(relay, client, total, now);
            if wrote <= 0 { return wrote; }
            if wrote == 2 { continue; }
            if relay.state.payload_size > 0 {
                relay.state.transmitted += relay.state.payload_size;
                relay.state.payload_size = 0;
                relay.state.idle_deadline = timeout_deadline_ns(now, relay.state.idle_ms);
            }
            if relay.state.finishing { return 1; }
            if relay.h3_stream != 0 { return 0; }
            if hit_cap { continue; }
        } else if relay.state.finishing {
            return 1;
        }
        relay.state.wake_at = min(relay.state.idle_deadline, total);
        if now >= relay.state.wake_at { return -1; }
        stream_body_compact(relay.state.body, relay.wire);
        let received = if origin.tls_ssl != 0 { tls_read(origin.tls_ssl, relay.wire, 16384) }
            else { net_read_some(origin.net_fd, relay.wire, 65536) };
        if received == -1 { return -1; }
        if received == -2 || received == -3 {
            if received == -2 { tcp_quick_ack(origin.net_fd); }
            relay.state.origin_events = if received == -3 { 2 } else { 1 };
            return 0;
        }
        relay.state.eof = received == 0;
    }
    relay.state.wake_at = clock_ns();
    return 0;
}

fn http1_save_forward_account(relay: Http1Relay&, request: HttpMessage&, forwarding: EdgeForwarding&,
    headers: const u8[:], target: i64, concurrency_acquired: bool, pool_acquired: bool, pool_name: const u8[:] = "",
) {
    var account = Http1RelayAccounting { forwarding: copy(forwarding), .. };
    account.forwarding.target = target;
    account.forwarding.concurrency_acquired = concurrency_acquired;
    account.forwarding.pool_acquired = pool_acquired;
    if pool_acquired { account.pool_name = arena_push(relay.metadata, pool_name); }
    account.forwarding.tenant = arena_push(relay.metadata, msg_str(request, forwarding.tenant));
    account.forwarding.project = arena_push(relay.metadata, msg_str(request, forwarding.project));
    account.forwarding.environment = arena_push(relay.metadata, msg_str(request, forwarding.environment));
    account.forwarding.operation = arena_push(relay.metadata, msg_str(request, forwarding.operation));
    account.forwarding.resource = arena_push(relay.metadata, msg_str(request, forwarding.resource));
    account.forwarding.tpm_key = arena_push(relay.metadata, msg_str(request, forwarding.tpm_key));
    account.method = arena_push(relay.metadata, msg_str(request, request.method));
    account.path = arena_push(relay.metadata, msg_str(request, request.path));
    account.client_ip = arena_push(relay.metadata, resolve_client_ip(request));
    account.extra_headers = arena_push(relay.metadata, headers);
    relay.state.account = account;
}

fn http1_save_inference_account(relay: Http1Relay&, grant: ManagedInferenceGrant&, reservation: i64, started: i64,
    key: const u8[:], pool: const u8[:], gateway: const u8[:], evidence: const u8[:], target: const u8[:],
    attempt: const u8[:], attempt_started: i64,
) {
    relay.state.account.started = started;
    relay.state.account.inference = ManagedInferenceRelayAccounting {
        active: true, grant: copy(grant), reservation: reservation,
        budget_key: arena_push(relay.metadata, key), pool_key: arena_push(relay.metadata, pool),
        gateway_id: arena_push(relay.metadata, gateway), evidence: arena_push(relay.metadata, evidence),
        target_id: arena_push(relay.metadata, target), attempt_id: arena_push(relay.metadata, attempt),
        attempt_started: attempt_started, ..
    };
}

fn http1_finish_relay(relay: Http1Relay&, client: Transport, complete: bool, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, pool: UpstreamPool&,
) -> bool {
    if relay.state.admission.mode != 0 {
        http1_cancel_admission(relay, cfg, mw);
        return false;
    }
    let upgraded = relay.state.websocket.upgraded;
    if relay.state.distributed.active {
        if relay.state.distributed.worker > 0 {
            http1_cancel_distributed(relay, socket_peer_closed(client.net_fd));
            http1_take_distributed_result(relay.state.distributed);
        }
        managed_inference_release_pair(balancer, relay.state.distributed.attempt);
    } else if relay.state.http.phase != 0 {
        http1_cancel_upstream(relay, cfg, balancer, pool);
    } else {
        if complete && relay.state.reused { stats.upstream_pool_hits++; }
        http1_release_origin(relay, cfg, balancer, pool, complete || upgraded, relay.state.origin_reusable);
    }

    let distributed = relay.state.distributed;
    let delivered = complete || upgraded || (distributed.output_drained && distributed.terminal.wrote_response);
    http1_settle_relay(relay, client, delivered, cfg, mw, spool, stats);
    return complete && relay.state.keep_alive && (client.nonblocking || net_raw_set_nonblock((client.net_fd - 1) as! u64, false));
}

// A QUIC connection can outlive multiple configuration generations. Offsets
// in this snapshot refer to the stream's own metadata, never the live config.
struct RelayLabels {
    captured: bool = false,
    service: Span,
    route: Span,
    circuit: Span,
}

fn http1_settle_relay(relay: Http1Relay&, client: Transport, complete: bool, cfg: GatewayConfig&,
    mw: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, labels: RelayLabels = RelayLabels { .. },
    quic_cancelled: bool = false,
) {
    let account = relay.state.account;
    let forwarding = account.forwarding;
    let bytes = relay.metadata;
    let distributed = relay.state.distributed;
    let result = distributed.terminal;
    let status = if distributed.active { result.status } else { relay.state.status };
    let sent = if distributed.active { result.bytes } else { relay.state.transmitted };
    let platform = account.platform;
    let inference = account.inference;
    if platform.gateway_id.len > 0 {
        let outcome = platform_completion_outcome(!complete, status);
        if !platform_commit_usage(mw.rl_db, span_slice(bytes, platform.gateway_id),
            span_slice(bytes, platform.request_id), span_slice(bytes, platform.request_fields),
            span_slice(bytes, platform.debit_fields), 0, outcome, status, relay.state.transmitted) {
            write_stderr("kgateway: failed committing platform usage terminal\n");
        }
        stats.proxied_requests++;
        stats_record_response(stats, status, now_unix_us() - account.started);
        return;
    }
    if inference.active {
        var prompt = 0;
        var completion = 0;
        let found = status >= 200 && status < 300 && (if relay.state.http.buffered {
            prompt = relay.state.http.tokens_in;
            completion = relay.state.http.tokens_out;
            relay.state.http.tokens_found
        } else { openai_extract_usage_tokens(relay.tail, prompt, completion) });
        let actual = managed_inference_record_completion(mw, stats, span_slice(bytes, inference.gateway_id),
            span_slice(bytes, inference.evidence), span_slice(bytes, inference.target_id), span_slice(bytes, inference.attempt_id),
            account.started, status,
            if distributed.active { result.terminal_status } else { status },
            !complete && (if distributed.active { distributed.disconnected } else if labels.captured { quic_cancelled }
                else { socket_peer_closed(client.net_fd) }),
            if distributed.active { result.usage_found } else { found },
            if distributed.active { result.prompt } else { prompt }, if distributed.active { result.completion } else { completion },
            if distributed.active { result.streamed && !complete } else { !complete }, inference.attempt_started);
        var unused = 0;
        let _ = inference_grant_budget(mw.rl_db, span_slice(bytes, inference.budget_key), inference.grant,
            inference.reservation, actual, true, unused);
        if inference.pool_key.len > 0 { inference_pool_release(mw, span_slice(bytes, inference.pool_key)); }
        return;
    }
    if forwarding.circuit_breaker >= 0 {
        let name = if labels.captured { span_slice(bytes, labels.circuit) }
            else { cfg_str(cfg, cfg.middlewares[forwarding.circuit_breaker].name) };
        cb_record_outcome(mw, name, status < 500, forwarding.circuit_threshold,
            forwarding.circuit_recovery_ms, now_unix_us());
    }
    var prompt = 0;
    var completion = 0;
    if forwarding.maas {
        if distributed.active {
            prompt = result.prompt;
            completion = result.completion;
        } else if relay.state.http.buffered {
            prompt = relay.state.http.tokens_in;
            completion = relay.state.http.tokens_out;
        } else {
            let _ = openai_extract_usage_tokens(relay.tail, prompt, completion);
        }
        settle_maas_tokens(mw, stats, span_slice(bytes, forwarding.tpm_key), forwarding.tpm_reserved, status, prompt, completion);
    }
    let service_name = if labels.captured { span_slice(bytes, labels.service) }
        else { cfg_str(cfg, cfg.services[forwarding.service].name) };
    let route_name = if labels.captured { span_slice(bytes, labels.route) }
        else { cfg_str(cfg, cfg.routers[forwarding.route].name) };
    record_relay_outcome(cfg, mw, spool, stats, service_name, route_name, forwarding.started,
        forwarding.concurrency_acquired, status, sent, complete, span_slice(bytes, account.method),
        span_slice(bytes, account.path), span_slice(bytes, account.client_ip), span_slice(bytes, forwarding.tenant),
        span_slice(bytes, forwarding.project), span_slice(bytes, forwarding.environment), span_slice(bytes, forwarding.operation),
        span_slice(bytes, forwarding.resource), span_slice(bytes, account.extra_headers), prompt, completion);
    if forwarding.pool_acquired {
        let target = if account.pool_name.len > 0 { span_slice(bytes, account.pool_name) }
            else { cfg_str(cfg, cfg.services[forwarding.target].name) };
        inference_pool_release(mw, target);
    }
}

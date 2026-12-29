namespace kgateway;

import std;
import os;
import net;
import channel;
import slice_pool;
import slot_pool;

let H2_MAX_RELAY_WORKERS = 64;
// Internal marker on the worker channel. It never appears on the client wire.
let H2_RELAY_UPSTREAM_READY: u8 = 0xff;

struct H2ManagedInferenceReplay {
    active: bool = false,
    selection: ManagedInferenceSelection,
    request_id: Span,
    cache_key: Span,
    power_key: Span,
    requested_stream: bool = false,
    request: H2Admission,
}

fn h2_save_managed_inference(state: H2ConnState&, req: HttpMessage&, selection: ManagedInferenceSelection,
    request_id: const u8[:], cache_key: const u8[:], power_key: const u8[:], requested_stream: bool,
    replay: H2ManagedInferenceReplay&,
) -> bool {
    if state.relay_retry_bytes + req.buf.len + request_id.len + cache_key.len + power_key.len > H2_MAX_REQUEST_BYTES {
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
    replay = H2ManagedInferenceReplay { selection: selection, request_id: h2_store_retry_bytes(state, request_id),
        cache_key: h2_store_retry_bytes(state, cache_key), power_key: h2_store_retry_bytes(state, power_key),
        requested_stream: requested_stream,
        request: H2Admission { bytes: h2_store_retry_bytes(state, req.buf), method: req.method, target: req.target,
            path: req.path, query: req.query, version: req.version, client_ip: req.client_ip, body: req.body,
            first_header: first, content_length: req.content_length, is_chunked: req.is_chunked, keep_alive: req.keep_alive, .. },
        ..
    };
    return true;
}

fn h2_free_managed_inference(state: H2ConnState&, replay: H2ManagedInferenceReplay) {
    for span in [replay.request.bytes, replay.request_id, replay.cache_key, replay.power_key] {
        h2_free_retry_bytes(state, span);
    }
    var header = replay.request.first_header;
    while header >= 0 {
        let next = state.request_headers.items[header].next;
        free(state.request_headers, header);
        header = next;
    }
}

fn h2_restore_managed_inference(state: H2ConnState&, replay: H2ManagedInferenceReplay, req: HttpMessage&) {
    let source = replay.request;
    req.buf.append(span_slice(state.request_bytes.items, source.bytes));
    req.method = source.method;
    req.target = source.target;
    req.path = source.path;
    req.query = source.query;
    req.version = source.version;
    req.client_ip = source.client_ip;
    req.body = source.body;
    req.content_length = source.content_length;
    req.is_chunked = source.is_chunked;
    req.keep_alive = source.keep_alive;
    req.managed_inference_request = true;
    var header = source.first_header;
    while header >= 0 {
        let item = state.request_headers.items[header];
        req.h_names.push(item.name);
        req.h_vals.push(item.value);
        header = item.next;
    }
}

struct ManagedInferenceRelayAccounting {
    active: bool = false,
    grant: ManagedInferenceGrant,
    reservation: i64 = 0,
    budget_key: Span,
    pool_key: Span,
    gateway_id: Span,
    evidence: Span,
    target_id: Span,
    attempt_id: Span,
    prefill: i64 = -1,
    decode: i64 = -1,
    attempt_started: i64 = 0,
    replay: H2ManagedInferenceReplay,
}

struct PlatformRelayAccounting {
    gateway_id: Span,
    request_id: Span,
    request_fields: Span,
    debit_fields: Span,
}

struct H2RequestAccounting {
    service: i64,
    route: i64,
    start_us: i64,
    concurrency_acquired: bool,
    circuit_breaker: i64 = -1,
    circuit_threshold: i64 = 0,
    circuit_recovery_ms: i64 = 0,
    method: Span,
    path: Span,
    client_ip: Span,
    tenant: Span,
    project: Span,
    environment: Span,
    operation: Span,
    resource: Span,
    extra_headers: Span,
    tpm_key: Span,
    tpm_reserved: i64 = 0,
    tpm_at: i64 = 0,
    inference_pool_service: i64 = -1,
    managed_inference: ManagedInferenceRelayAccounting,
    platform: PlatformRelayAccounting,
}

struct H2RelayResult {
    status: i32 = 502,
    ok: bool = false,
    keep_alive: bool = false,
    failed_phase: i32 = 0,
    retry_response: bool = false,
    distributed_fallback: bool = false,
    failed_power_stream: bool = false,
    managed_retryable: bool = false,
    power: bool = false,
    streamed: bool = false,
    usage_found: bool = false,
    prompt_tokens: i64 = 0,
    completion_tokens: i64 = 0,
    transport: Transport = Transport { .. },
    tls_ctx: u64 = 0,
}

struct H2UpstreamDial {
    use_tls: bool,
    host: u8[],
    port: i32,
    connect_ms: i64,
    request_ms: i64,
    ca: u8[],
    cert: u8[],
    key: u8[],
}

fn h2_upstream_dial(cfg: GatewayConfig&, service: i64, use_tls: bool, host: const u8[:], port: i32) -> H2UpstreamDial {
    let svc = cfg.services[service];
    var hostname: u8[>..] = [];
    var ca: u8[>..] = [];
    var cert: u8[>..] = [];
    var key: u8[>..] = [];
    hostname.append(host);
    if use_tls {
        ca.append(cfg_str(cfg, svc.tls_ca_file));
        cert.append(cfg_str(cfg, svc.tls_client_cert_file));
        key.append(cfg_str(cfg, svc.tls_client_key_file));
    }
    return H2UpstreamDial { use_tls: use_tls, host: copy(hostname), port: port,
        connect_ms: svc.connect_timeout_ms, request_ms: svc.request_timeout_ms,
        ca: copy(ca), cert: copy(cert), key: copy(key) };
}

fn h2_dial_upstream(dial: H2UpstreamDial, first: i64, grpc: bool, cancel: u64,
    transport: Transport&, tls_ctx: u64&,
) -> bool, i32 {
    return dial_upstream_conn(dial.use_tls, dial.host, dial.port, dial.connect_ms, dial.request_ms,
        dial.ca, dial.cert, dial.key, transport, tls_ctx, first, grpc, cancel);
}

struct HttpUpstreamLease {
    transport: Transport,
    tls_ctx: u64 = 0,
    service: i64 = -1,
    backend: i64 = -1,
    url_hash: u64 = 0,
    generation: i64 = 0,
}

struct H2HttpRouteOptions {
    retries: i64 = 0,
    backoff_ms: i64 = 0,
    fixed_interval: bool = false,
    fallback_service: i64 = -1,
    relay_http_body: bool = true,
    compression: i32 = 0,
    compression_min: i64 = 0,
    compression_level: i64 = 0,
    meter_tokens: bool = false,
    pinned_backend: i64 = -1,
    managed_inference: bool = false,
}

struct H2McpSigning {
    key: u8[..32] = [],
    subject: Span,
    path: Span,
    backend: Span,
    ttl: i64 = 0,
}

struct H2McpWorkerSigning {
    key: u8[..32] = [],
    subject: u8[] = [],
    tenant: u8[] = [],
    project: u8[] = [],
    environment: u8[] = [],
    audience: u8[] = [],
    path: u8[] = [],
    backend: u8[] = [],
    ttl: i64 = 0,
}

let H2_HTTP_FALLBACK_HEADER = "X-Kense-Fallback: 1\r\n";

struct H2HttpRequest {
    service: i64 = -1,
    method: Span,
    target: Span,
    fields: Span,
    sticky_token: Span,
    preferred_backend: i64 = -1,
    attempts_left: i64 = 0,
    last_status: i32 = 503,
    failed_phase: i32 = 0,
    stop_at_openai_done: bool = false,
    managed_platform_request: bool = false,
    cookie: Span,
    affinity: Span,
    response_additions: Span,
    options: H2HttpRouteOptions,
    retries_started: i64 = 0,
    using_fallback: bool = false,
    restart_at: i64 = 0,
    legacy_mcp: H2McpSigning,
    platform_mcp: Span,
}

struct H2HttpWorker {
    dial: H2UpstreamDial,
    cancel: u64,
    upstream: Transport,
    tls_ctx: u64,
    downstream: Transport,
    result: channel::Channel<H2RelayResult>,
    timeouts: UpstreamResponseTimeouts,
    request: u8[],
    extra_headers: u8[],
    sticky_header: u8[],
    response_to_head: bool,
    relay_http_body: bool,
    stop_at_openai_done: bool,
    may_retry_status: bool,
    using_fallback: bool,
    compression: i32,
    compression_min: i64,
    compression_level: i64,
    meter_tokens: bool,
    managed_inference: bool,
    legacy_mcp: H2McpWorkerSigning,
    platform_mcp: u8[],
}

let H2_WORKER_OUTPUT: u32 = 1;
let H2_WORKER_COMPLETING: u32 = 2;
let H2_WORKER_COMPLETE: u32 = 4;
let H2_WORKER_INPUT_CLOSED: u32 = 8;

struct H2HttpWorkerSlot {
    id: i64 = 0,
    inbox: u64 = 0,
}

struct H2GrpcRequest {
    revision: i64 = -1,
    method: Span,
    target: Span,
    headers: Span,
    body: Span,
    trailers: Span,
    attempts_left: i64 = 0,
    first_deadline: i64 = 0,
    idle_ms: i64 = 0,
    initially_ended: bool = false,
}

struct H2GrpcWorker {
    input_ready: i64,
    revision: i64,
    service: i64,
    dial: H2UpstreamDial,
    cancel: u64,
    timeouts: UpstreamResponseTimeouts,
    transport: Transport,
    result: channel::Channel<H2RelayResult>,
    request_ended: bool,
    request_head: u8[],
    request_body: u8[],
    request_trailers: u8[],
    extra_headers: u8[],
}

struct H2RelayBuffer {
    bytes: Span,
    start: i64 = 0,
    end: i64 = 0,
}

const H2_DIRECT_IDLE: i32 = 0;
const H2_DIRECT_WRITE: i32 = 1;
const H2_DIRECT_HEADERS: i32 = 2;
const H2_DIRECT_BODY: i32 = 3;
const H2_DIRECT_DONE: i32 = 4;

struct H2DirectHttp {
    phase: i32 = 0,
    events: u8 = 0,
    head_only: bool = false,
    streamed: bool = false,
    eof: bool = false,
    send: Span = Span { .. },
    written: i64 = 0,
    wire: Span = Span { .. },
    extra_hdrs: Span = Span { .. },
    body: StreamBodyDecoder = StreamBodyDecoder { .. },
    timeouts: UpstreamResponseTimeouts = UpstreamResponseTimeouts { .. },
    idle_deadline: i64 = 0,
    result_status: i32 = 502,
    result_ok: bool = false,
    result_keep_alive: bool = false,
    result_failed_phase: i32 = 0,
    result_done: bool = false,
}

struct H2DirectGrpcStream {
    active: bool = false,
    streaming: bool = false,
    origin_sid: u64 = 0,
    client_sid: u64 = 0,
    headers_sent: bool = false,
    body_sent: bool = false,
    send_head: Span = Span { .. },
    send_body: Span = Span { .. },
    send_off: i64 = 0,
    stream_send_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    recv_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    recv_consumed: i64 = 0,
    got_headers: bool = false,
    first_deadline: i64 = 0,
    idle_ms: i64 = 0,
    idle_deadline: i64 = 0,
    status: i32 = 200,
    ok: bool = false,
    failed_phase: i32 = 0,
    done: bool = false,
    reset_code: u32 = 0,
}

root struct H2DirectGrpc {
    enabled: bool = false,
    fd: i64 = 0,
    revision: i64 = -1,
    service: i64 = -1,
    backend: i64 = -1,
    backend_generation: i64 = 0,
    host: u8[>..] = [],
    port: i32 = 0,
    dial: EdgeOriginDial = EdgeOriginDial { .. },
    dial_revision: i64 = -1,
    dial_service: i64 = -1,
    dial_backend: i64 = -1,
    dial_generation: i64 = 0,
    dial_host: u8[>..] = [],
    dial_port: i32 = 0,
    received_settings: bool = false,
    goaway_received: bool = false,
    no_reuse: bool = false,
    goaway_last_stream: u64 = 0,
    next_stream_id: u64 = 1,
    conn_send_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    peer_init_stream_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    peer_max_frame_size: i64 = H2_DEFAULT_MAX_FRAME_SIZE,
    peer_max_concurrent_streams: i64 = 1,
    recv_consumed: i64 = 0,
    rx: u8[>..] = [],
    rx_off: i64 = 0,
    tx: u8[>..] = [],
    tx_off: i64 = 0,
    hblock_acc: u8[>..] = [],
    hblock_sid: u64 = 0,
    hblock_end_stream: bool = false,
    decoder: HpackDynTable&,
    streams: H2DirectGrpcStream[>..] = [],
    active_count: i64 = 0,
    scratch_target: u8[>..] = [],
    scratch_authority: u8[>..] = [],
    scratch_req_hblock: u8[>..] = [],
    scratch_d_names: Span[>..] = [],
    scratch_d_vals: Span[>..] = [],
    scratch_d_buf: u8[>..] = [],
}

struct H2RelayStream {
    id: u64 = 0,
    worker: i64 = 0,
    http_inbox: u64 = 0,
    grpc_ready: H2Wakeup = H2Wakeup { .. },
    output_pending: bool = false,
    output_closed: bool = false,
    cancel: u64 = 0,
    input: channel::ByteChannel = channel::ByteChannel { id: 0 },
    output: channel::ByteChannel = channel::ByteChannel { id: 0 },
    result: channel::Channel<H2RelayResult> = channel::Channel<H2RelayResult> { id: 0 },
    backend: i64 = -1,
    backend_generation: i64 = 0,
    http_upstream: HttpUpstreamLease,
    http_request: H2HttpRequest,
    http_reused: bool = false,
    direct: H2DirectHttp = H2DirectHttp { .. },
    direct_grpc_slot: i64 = -1,
    direct_grpc_pending: bool = false,
    distributed_bytes: i64 = 0,
    http_attempt_cookie: Span,
    grpc_request: H2GrpcRequest,
    admission: H2Admission,
    upstream_ready: bool = true,
    terminal_status: i32 = 0,
    terminal_body_usage: bool = false,
    account: H2RequestAccounting,
    request: H2RelayBuffer,
    request_trailers: Span,
    request_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    request_ended: bool = false,
    request_end_sent: bool = false,
    request_has_trailers: bool = false,
    response: H2RelayBuffer,
    response_trailers: Span,
    response_window: i64 = 0,
    response_connection_credit: i64 = 0,
    response_stream_credit: i64 = 0,
    response_ending: bool = false,
    upstream_reset: bool = false,
    response_has_trailers: bool = false,
    response_headers_sent: bool = false,
    response_end_sent: bool = false,
    response_bytes: i64 = 0,
    cancelled: bool = false,
    deadline: i64 = 0,
    wakeup: i64 = 0,
}

thread_fn h2_grpc_worker(init: H2GrpcWorker) {
    defer tls_thread_stop();
    var origin_decoder = HpackDynTable { .. };
    var writer_decoder = HpackDynTable { .. };
    var session = GrpcOriginSession { .. };
    var response = HttpMessage { .. };
    h2_run_grpc_worker(copy(init), 0, session, origin_decoder, writer_decoder, response);
}

fn h2_publish_grpc_result(init: const H2GrpcWorker&, result: H2RelayResult) {
    let inbox = init.transport.h2_worker_inbox;
    if inbox != 0 {
        let envelope: H2RelayResult[>..] = [result];
        let _ = worker_inbox_send_result(inbox, to_bytes(envelope));
    } else { let _ = channel::try_send(init.result, result); }
}

fn h2_run_grpc_worker(init: H2GrpcWorker, inbox: u64, session: GrpcOriginSession&, origin_decoder: HpackDynTable&, writer_decoder: HpackDynTable&, response: HttpMessage&) {
    defer msg_reset(response);
    defer {
        if inbox != 0 { worker_inbox_notify_completion(inbox, init.transport.relay_wakeup); }
        else { edge_wakeup_notify(init.transport.relay_wakeup); }
    }
    defer {
        if init.transport.h2_worker_inbox == 0 {
            channel::close(init.transport.h2_relay_out);
            channel::close(init.result);
        }
    }
    var upstream = GrpcUpstream { input_ready: init.input_ready, first_deadline: init.timeouts.first_deadline_ns,
        total_deadline: init.timeouts.total_deadline_ns, idle_ms: init.timeouts.idle_ms, .. };
    let cacheable = inbox != 0 && !init.dial.use_tls && init.revision >= 0;
    let reuse = cacheable && session.fd > 0 && session.revision == init.revision &&
        session.service == init.service && session.port == init.dial.port && bytes_eq(session.host, init.dial.host) &&
        clock_ns() < session.expires && net_poll_read(session.fd, 0) == 0 && dial_cancel_attach(init.cancel, session.fd);
    if reuse {
        upstream.transport = Transport { net_fd: session.fd, .. };
        session.fd = 0;
    } else {
        grpc_discard_session(session, origin_decoder);
        let opened, connect_status = h2_dial_upstream(copy(init.dial), upstream.first_deadline, true, init.cancel,
            upstream.transport, upstream.tls_ctx);
        if !opened {
            h2_publish_grpc_result(init, H2RelayResult { status: connect_status, failed_phase: UPSTREAM_EXCHANGE_CONNECT, .. });
            return;
        }
    }
    var retain = false;
    defer {
        dial_cancel_detach(init.cancel);
        if retain && !dial_cancel_requested(init.cancel) && !stop_requested() {
            session.host.clear();
            session.host.append(init.dial.host);
            session.port = init.dial.port;
            session.revision = init.revision;
            session.service = init.service;
            session.fd = upstream.transport.net_fd;
            session.expires = clock_ns() + 15000000000;
        } else {
            upstream_close_raw(upstream.transport, upstream.tls_ctx);
            grpc_discard_session(session, origin_decoder);
        }
    }
    if !h2_write_frame(init.transport, H2_RELAY_UPSTREAM_READY, 0, 0, "") { return; }
    var bytes = slice_pool<u8> { .. };
    var headers = slot_pool<H2RequestHeader> { .. };
    var state = H2ConnState { request_bytes: bytes, request_headers: headers, .. };
    h2_conn_init(state, writer_decoder);
    var conn = H2Connection { state: state, decoder: writer_decoder, response_stream: 1, last_stream: 1,
        response_window: H2_DEFAULT_WINDOW_SIZE, preface_pending: false, request_streaming: true,
        request_ended: init.request_ended, request_has_trailers: init.request_trailers.len > 0, .. };
    conn.request_trailers.append(init.request_trailers);
    var trailers: u8[>..] = [];
    var status: i32 = 502;
    var bytes_sent: i64 = 0;
    var streamed = false;
    let ok = grpc_relay_upstream(session, origin_decoder, upstream, init.request_head, init.request_body, init.extra_headers,
        init.transport, 1, response, trailers, status, bytes_sent, streamed, conn);
    retain = cacheable && ok && session.can_reuse && !conn.closed && !conn.response_cancelled;
    if !streamed && !conn.closed && !conn.response_cancelled {
        let _ = h2_send_response_fc(init.transport, conn, response, init.extra_headers, false);
    }
    h2_publish_grpc_result(init, H2RelayResult { status: status, ok: ok });
}

fn h2_run_http_worker(init: const H2HttpWorker&, inbox: u64, writer_decoder: HpackDynTable&, response: HttpMessage&) {
    defer msg_reset(response);
    var downstream = init.downstream;
    downstream.h2_worker_inbox = inbox;
    defer {
        if inbox != 0 {
            worker_inbox_notify_completion(inbox, downstream.relay_wakeup);
        } else {
            channel::close(downstream.h2_relay_out);
            channel::close(init.result);
            edge_wakeup_notify(downstream.relay_wakeup);
        }
    }
    var upstream = init.upstream;
    let reused_origin = upstream.net_fd > 0;
    var tls_ctx = init.tls_ctx;
    var result = H2RelayResult { .. };
    defer {
        // A cached socket remains owned by this job until the result is published.
        if reused_origin { dial_cancel_detach(init.cancel); }
        result.transport = upstream;
        result.tls_ctx = tls_ctx;
        let sent = if inbox != 0 {
            let envelope: H2RelayResult[>..] = [result];
            worker_inbox_send_result(inbox, to_bytes(envelope))
        } else {
            channel::try_send(init.result, result) > 0
        };
        if !sent { upstream_close_raw(upstream, tls_ctx); }
    }
    var sessions: PlatformMcpSession[>..] = [];
    if init.platform_mcp.len > 0 {
        let loaded, valid = from_bytes<PlatformMcpSession[>..]>(init.platform_mcp);
        if !valid || loaded.len != 1 {
            result.failed_phase = HTTP_EXCHANGE_READ;
            return;
        }
        sessions.append(loaded);
    }
    let session: PlatformMcpSession? = if sessions.len > 0 { sessions[0] } else { null };
    if reused_origin {
        if !dial_cancel_attach_borrowed(init.cancel, upstream.net_fd) {
            result.failed_phase = UPSTREAM_EXCHANGE_CONNECT;
            result.managed_retryable = init.managed_inference;
            return;
        }
    } else {
        let ok, status = h2_dial_upstream(copy(init.dial), init.timeouts.first_deadline_ns, false, init.cancel, upstream, tls_ctx);
        if !ok {
            result.status = status;
            result.failed_phase = UPSTREAM_EXCHANGE_CONNECT;
            result.managed_retryable = init.managed_inference;
            return;
        }
    }
    let written = upstream_write_until(upstream, init.request, init.timeouts.first_deadline_ns);
    if written < 0 {
        result.status = if written == -4 { 504 } else { 502 };
        result.failed_phase = HTTP_EXCHANGE_WRITE;
        result.managed_retryable = init.managed_inference;
        return;
    }
    var bytes = slice_pool<u8> { .. };
    var headers = slot_pool<H2RequestHeader> { .. };
    var state = H2ConnState { request_bytes: bytes, request_headers: headers, .. };
    h2_conn_init(state, writer_decoder);
    var conn = H2Connection { state: state, decoder: writer_decoder, response_stream: 1, last_stream: 1,
        response_window: H2_DEFAULT_WINDOW_SIZE, preface_pending: false, request_ended: true, .. };
    var tail: u8[>..] = [];
    var transmitted: i64 = 0;
    let code, streamed = http_read_response_and_maybe_stream_ex(upstream, response, true, downstream, 1,
        h2_owned_bytes(init.extra_headers), tail, transmitted, init.stop_at_openai_done, session, -1, true, init.timeouts,
        init.response_to_head, init.relay_http_body, conn);
    result.streamed = streamed;
    if code < 0 && !streamed {
        result.status = if code == -4 { 504 } else { 502 };
        result.failed_phase = HTTP_EXCHANGE_READ;
        result.managed_retryable = init.managed_inference && !response.final_response_head;
        return;
    }
    result.keep_alive = response.status_code != 101 && response.keep_alive &&
        (streamed || response.content_length >= 0 || response.is_chunked);
    result.status = response.status_code;
    if !streamed && init.may_retry_status && is_retryable_upstream_status(result.status) {
        result.ok = true;
        result.retry_response = true;
        return;
    }

    var delivered = code > 0;
    if !streamed {
        let session = init.legacy_mcp;
        if session.key.len == 32 {
            mcp_sign_response_session(response, session.key, session.subject, session.tenant, session.project,
                session.environment, session.audience, session.path, session.backend, session.ttl);
        }
        var response_headers: u8[>..] = [];
        response_headers.append(init.extra_headers);
        response_headers.append(init.sticky_header);
        if init.using_fallback { response_headers.append(H2_HTTP_FALLBACK_HEADER); }
        if init.meter_tokens {
            result.usage_found = openai_extract_usage_tokens(msg_str(response, response.body),
                result.prompt_tokens, result.completion_tokens);
        }
        if init.compression > 0 {
            let _ = compress_response_with_encoding(response, init.compression, init.compression_min,
                init.compression_level, response_headers);
        }
        delivered = h2_send_response_fc(downstream, conn, response, response_headers,
            init.response_to_head, init.timeouts.total_deadline_ns);
    } else if init.meter_tokens {
        result.usage_found = openai_extract_usage_tokens(tail, result.prompt_tokens, result.completion_tokens);
    }
    if !delivered { h2_abort_response(downstream, 1, conn); }
    result.ok = delivered;
}

thread_fn h2_http_worker(init: H2HttpWorker) {
    defer tls_thread_stop();
    var writer_decoder = HpackDynTable { .. };
    var response = HttpMessage { .. };
    h2_run_http_worker(init, 0, writer_decoder, response);
}

thread_fn h2_pooled_http_worker(inbox: u64) {
    defer tls_thread_stop();
    var origin_decoder = HpackDynTable { .. };
    var writer_decoder = HpackDynTable { .. };
    var session = GrpcOriginSession { .. };
    defer grpc_discard_session(session, origin_decoder);
    var response = HttpMessage { .. };
    loop {
        var raw: u8[>..] = [];
        if !worker_inbox_recv(inbox, raw) { return; }
        if raw.len < 2 { return; }
        if raw[0] == 1 {
            let calls, ok = from_bytes<H2GrpcWorker[>..]>(raw[1..]);
            if !ok || calls.len != 1 { return; }
            for call in calls { h2_run_grpc_worker(copy(call), inbox, session, origin_decoder, writer_decoder, response); }
            continue;
        }
        if session.fd > 0 { grpc_discard_session(session, origin_decoder); }
        let jobs, decoded = from_bytes<H2HttpWorker[>..]>(raw[1..]);
        if !decoded || jobs.len != 1 { return; }
        for job in jobs { h2_run_http_worker(job, inbox, writer_decoder, response); }
    }
}

fn h2_join_http_worker(slot: H2HttpWorkerSlot) {
    worker_inbox_close(slot.inbox);
    let _ = thread_wait(slot.id);
}

fn h2_stop_http_worker(slot: H2HttpWorkerSlot) {
    h2_join_http_worker(slot);
    worker_inbox_free(slot.inbox);
}

fn h2_close_http_workers(idle: channel::Channel<H2HttpWorkerSlot>) {
    channel::close(idle);
    loop {
        let slot, received = channel::try_recv(idle);
        if received <= 0 { break; }
        h2_stop_http_worker(slot);
    }
    channel::release(idle);
}

fn h2_acquire_http_worker(idle: channel::Channel<H2HttpWorkerSlot>) -> H2HttpWorkerSlot {
    if idle.id == 0 { return H2HttpWorkerSlot { .. }; }
    let previous, received = channel::try_recv(idle);
    if received > 0 { return previous; }
    let inbox = worker_inbox_open();
    if inbox != 0 {
        let id = thread_spawn_contained(h2_pooled_http_worker, inbox);
        if id > 0 { return H2HttpWorkerSlot { id: id, inbox: inbox }; }
        worker_inbox_free(inbox);
    }
    return H2HttpWorkerSlot { .. };
}

fn h2_return_http_worker(idle: channel::Channel<H2HttpWorkerSlot>, worker: H2HttpWorkerSlot) {
    if worker.inbox != 0 && channel::try_send(idle, worker) <= 0 { h2_stop_http_worker(worker); }
}

struct H2DistributedWorker {
    plan: DistributedPlan,
    cancel: u64,
    transport: Transport,
    result: channel::Channel<H2RelayResult>,
    options: H2HttpRouteOptions,
    deadline: i64,
    path: u8[],
    body: u8[],
    headers: u8[],
    head: bool,
}

thread_fn h2_distributed_worker(init: H2DistributedWorker) {
    defer tls_thread_stop();
    defer edge_wakeup_notify(init.transport.relay_wakeup);
    defer channel::close(init.result);
    defer channel::close(init.transport.h2_relay_out);
    var result = H2RelayResult { power: init.plan.power, .. };
    defer { let _ = channel::try_send(init.result, result); }

    var bytes = slice_pool<u8> { .. };
    var headers = slot_pool<H2RequestHeader> { .. };
    var state = H2ConnState { request_bytes: bytes, request_headers: headers, .. };
    var decoder = HpackDynTable { .. };
    h2_conn_init(state, decoder);
    var conn = H2Connection { state: state, decoder: decoder, response_stream: 1, last_stream: 1,
        response_window: H2_DEFAULT_WINDOW_SIZE, preface_pending: false, request_ended: true, .. };
    var additions: u8[>..] = [];
    additions.append(init.headers);
    var tail: u8[>..] = [];
    var relay = DistributedRelay { client: init.transport, stream: 1, connection: conn, tail: tail, enabled: !init.head, .. };
    var response = HttpMessage { .. };
    var failure: i32 = 502;
    var ok = false;
    if init.plan.power {
        failure = power_execute(init.plan, init.path, init.body, response, init.headers, init.deadline, init.cancel, relay);
        ok = failure == 200;
    } else {
        ok = distributed_execute_inference(init.plan, init.path, init.body, response, additions,
            init.deadline, init.cancel, relay);
    }
    result.streamed = relay.started;
    if !ok && relay.started {
        result.failed_power_stream = init.plan.power;
        result.status = response.status_code;
        if init.options.meter_tokens {
            result.usage_found = openai_extract_usage_tokens(tail, result.prompt_tokens, result.completion_tokens);
        }
        h2_abort_response(init.transport, 1, conn);
        return;
    }
    if dial_cancel_requested(init.cancel) && !(ok && relay.started) { return; }
    if !ok && init.plan.power && init.options.managed_inference && failure == 503 {
        result.status = failure;
        result.managed_retryable = true;
        return;
    }
    if !ok && init.plan.fallback {
        result.distributed_fallback = true;
        return;
    }
    if !ok {
        if init.plan.power { power_error_response(response, failure); }
        else { set_json_msg(response, 502, DISTRIBUTED_ERROR_JSON); }
    }
    result.status = response.status_code;
    if init.options.meter_tokens {
        result.usage_found = openai_extract_usage_tokens(if relay.started { tail } else { msg_str(response, response.body) },
            result.prompt_tokens, result.completion_tokens);
    }
    if relay.started { result.ok = true; return; }
    if ok && init.options.compression > 0 {
        let _ = compress_response_with_encoding(response, init.options.compression, init.options.compression_min,
            init.options.compression_level, additions);
    }
    let write_deadline = if ok { init.deadline } else { timeout_deadline_ns(clock_ns(), 5000) };
    result.ok = h2_send_response_fc(init.transport, conn, response, additions, init.head, write_deadline);
    if !result.ok { h2_abort_response(init.transport, 1, conn); }
}

fn h2_open_distributed_worker(state: H2ConnState&, stream: H2RelayStream&, plan: const DistributedPlan&,
    req: HttpMessage&, path: const u8[:], options: H2HttpRouteOptions, deadline: i64,
) -> bool {
    if !h2_prepare_relay(stream) { return false; }
    let body = msg_str(req, req.body);
    let headers = span_slice(state.request_bytes.items, stream.account.extra_headers);
    stream.worker = thread_spawn_contained(h2_distributed_worker, H2DistributedWorker {
        plan: copy(plan), cancel: stream.cancel,
        transport: Transport { h2_relay_in: stream.input, h2_relay_out: stream.output, relay_wakeup: stream.wakeup, .. },
        result: stream.result, options: options, deadline: deadline, path: h2_owned_bytes(path),
        body: h2_owned_bytes(body), headers: h2_owned_bytes(headers), head: bytes_eq(msg_str(req, req.method), "HEAD"),
    });
    if stream.worker <= 0 {
        h2_relay_release_handles(stream);
        return false;
    }
    stream.deadline = deadline;
    stream.distributed_bytes = body.len;
    state.relay_retry_bytes += body.len;
    return true;
}

fn h2_release_distributed_bytes(state: H2ConnState&, stream: H2RelayStream&) {
    state.relay_retry_bytes -= stream.distributed_bytes;
    stream.distributed_bytes = 0;
}

fn h2_find_relay_stream(conn: H2Connection&, sid: u64) -> i64 {
    for i in conn.relay_streams.len {
        if conn.relay_streams[i].id == sid && sid != 0 { return i; }
    }
    return -1;
}

fn h2_open_relay_channels(stream: H2RelayStream&) -> bool {
    let input = channel::open_bytes(32, 1024 * 1024);
    let output = channel::open_bytes(32, 1024 * 1024);
    let result = channel::open<H2RelayResult>(1);
    if input.id == 0 || output.id == 0 || result.id == 0 {
        channel::release(input);
        channel::release(output);
        channel::release(result);
        return false;
    }
    stream.input = input;
    stream.output = output;
    stream.result = result;
    return true;
}

fn h2_prepare_relay(stream: H2RelayStream&, pooled: bool = false) -> bool {
    let cancel = dial_cancel_new();
    if cancel == 0 { return false; }
    if !pooled && !h2_open_relay_channels(stream) {
        dial_cancel_free(cancel);
        return false;
    }
    stream.cancel = cancel;
    stream.output_pending = false;
    stream.output_closed = false;
    return true;
}

fn h2_relay_release_handles(stream: H2RelayStream&) {
    if stream.grpc_ready.reader > 0 {
        net_close(stream.grpc_ready.reader);
        net_close(stream.grpc_ready.writer);
        stream.grpc_ready = H2Wakeup { .. };
    }
    dial_cancel_free(stream.cancel);
    channel::release(stream.input);
    channel::release(stream.output);
    channel::release(stream.result);
    stream.cancel = 0;
    stream.input.id = 0;
    stream.output.id = 0;
    stream.result.id = 0;
}

fn h2_relay_has_capacity(conn: H2Connection&) -> bool {
    // Waiting requests receive frames through relay slots before they have a worker.
    return conn.relay_count - conn.admission_count < H2_MAX_RELAY_WORKERS;
}

fn h2_register_relay(conn: H2Connection&, stream: H2RelayStream) {
    var free_index: i64 = -1;
    for i in conn.relay_streams.len {
        if conn.relay_streams[i].id == 0 { free_index = i; break; }
    }
    if free_index < 0 { conn.relay_streams.push(stream); }
    else { conn.relay_streams[free_index] = stream; }
    conn.relay_count++;
    conn.relay_started = true;
}

fn h2_grpc_backend_current(cfg: GatewayConfig&, balancer: BalancerPool&, stream: const H2RelayStream&) -> bool {
    let service = stream.account.service;
    return stream.backend >= 0 && stream.backend < cfg.services[service].server_count &&
        balancer.services[service].backends[stream.backend].generation == stream.backend_generation;
}

fn h2_grpc_fail_backend(cfg: GatewayConfig&, balancer: BalancerPool&, service: i64, backend: i64) {
    balancer_release_ex(balancer, service, backend, false, cfg.services[service].passive_eject_ms, now_unix_us());
    forward_eject_failed_backend(cfg, balancer, service, backend);
}

fn h2_free_grpc_request(state: H2ConnState&, req: H2GrpcRequest&) {
    for span in [req.method, req.target, req.headers, req.trailers] { h2_free_request_bytes(state, span); }
    h2_free_retry_bytes(state, req.body);
    req = H2GrpcRequest { .. };
}

fn h2_continue_grpc_connect(idle: channel::Channel<H2HttpWorkerSlot>, state: H2ConnState&, stream: H2RelayStream&, cfg: GatewayConfig&,
    balancer: BalancerPool&, response: HttpMessage&, status: i32&,
) -> bool {
    let service = stream.account.service;
    let plan: H2GrpcRequest& = stream.grpc_request;
    while plan.attempts_left > 0 {
        plan.attempts_left--;
        let backend = balancer_pick(balancer, cfg, service);
        if backend < 0 { break; }
        let use_tls, host, port, base_path = parse_url_parts(cfg_str(cfg, cfg.services[service].servers[backend].url));
        if port <= 0 || host.len == 0 {
            h2_grpc_fail_backend(cfg, balancer, service, backend);
            continue;
        }
        if h2_open_grpc_attempt(idle, state, stream, h2_upstream_dial(cfg, service, use_tls, host, port), base_path) {
            stream.backend = backend;
            stream.backend_generation = balancer.services[service].backends[backend].generation;
            return true;
        }
        balancer_release(balancer, service, backend, false);
        status = 503;
        set_json_msg(response, status, "{\"error\":{\"code\":\"service_unavailable\",\"message\":\"grpc worker unavailable\"}}");
        return false;
    }
    grpc_upstream_unavailable(response, status);
    return false;
}

fn h2_open_grpc_attempt(idle: channel::Channel<H2HttpWorkerSlot>, state: H2ConnState&, stream: H2RelayStream&, dial: H2UpstreamDial, base_path: const u8[:]) -> bool {
    let plan = stream.grpc_request;
    let worker = h2_acquire_http_worker(idle);
    let pooled = worker.inbox != 0;
    if !h2_prepare_relay(stream, pooled) {
        h2_return_http_worker(idle, worker);
        return false;
    }
    let bytes = state.request_bytes.items;
    var authority: u8[>..] = [];
    append_upstream_authority(dial.host, dial.port, authority);
    var target: u8[>..] = [];
    append_upstream_target(base_path, span_slice(bytes, plan.target), target);
    var request_head: u8[>..] = [];
    grpc_append_request_pseudo(span_slice(bytes, plan.method), target, authority, dial.use_tls, request_head);
    request_head.append(span_slice(bytes, plan.headers));
    var body: u8[>..] = [];
    body.append(span_slice(bytes, plan.body));
    var trailers: u8[>..] = [];
    trailers.append(span_slice(bytes, plan.trailers));
    var extra: u8[>..] = [];
    extra.append(span_slice(bytes, stream.account.extra_headers));
    if !plan.initially_ended {
        var reader: i64 = 0;
        var writer: i64 = 0;
        if edge_wakeup_open(reader, writer) { stream.grpc_ready = H2Wakeup { reader: reader, writer: writer }; }
    }
    var job = H2GrpcWorker {
        input_ready: stream.grpc_ready.reader,
        revision: plan.revision, service: stream.account.service,
        dial: copy(dial), cancel: stream.cancel,
        timeouts: UpstreamResponseTimeouts { first_deadline_ns: plan.first_deadline, idle_ms: plan.idle_ms,
            total_deadline_ns: stream.deadline },
        transport: Transport { h2_relay_in: stream.input, h2_relay_out: stream.output, relay_wakeup: stream.wakeup, .. },
        result: stream.result, request_ended: plan.initially_ended, request_head: copy(request_head),
        request_body: copy(body), request_trailers: copy(trailers), extra_headers: copy(extra),
    };
    if pooled { job.transport.h2_worker_inbox = worker.inbox; }
    if worker.inbox != 0 {
        var envelope: H2GrpcWorker[>..] = [copy(job)];
        var message: u8[>..] = [1];
        message.append(to_bytes(envelope));
        if worker_inbox_send(worker.inbox, message) {
            stream.worker = worker.id;
            stream.http_inbox = worker.inbox;
        } else {
            h2_stop_http_worker(worker);
            if pooled {
                if !h2_open_relay_channels(stream) {
                    h2_relay_release_handles(stream);
                    return false;
                }
                job.transport.h2_worker_inbox = 0;
                job.transport.h2_relay_in = stream.input;
                job.transport.h2_relay_out = stream.output;
                job.result = stream.result;
            }
        }
    }
    if stream.http_inbox == 0 { stream.worker = thread_spawn_contained(h2_grpc_worker, copy(job)); }
    if stream.worker <= 0 {
        h2_relay_release_handles(stream);
        return false;
    }
    return true;
}

fn h2_direct_grpc_reset_scratch(dg: H2DirectGrpc&) {
    dg.enabled = false;
    dg.fd = 0;
    dg.revision = -1;
    dg.service = -1;
    dg.backend = -1;
    dg.backend_generation = 0;
    dg.host.clear();
    dg.port = 0;
    dg.dial = EdgeOriginDial { .. };
    dg.dial_revision = -1;
    dg.dial_service = -1;
    dg.dial_backend = -1;
    dg.dial_generation = 0;
    dg.dial_host.clear();
    dg.dial_port = 0;
    dg.received_settings = false;
    dg.goaway_received = false;
    dg.no_reuse = false;
    dg.goaway_last_stream = 0;
    dg.next_stream_id = 1;
    dg.conn_send_window = H2_DEFAULT_WINDOW_SIZE;
    dg.peer_init_stream_window = H2_DEFAULT_WINDOW_SIZE;
    dg.peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE;
    dg.peer_max_concurrent_streams = 1;
    dg.recv_consumed = 0;
    dg.rx.clear();
    dg.rx_off = 0;
    dg.tx.clear();
    dg.tx_off = 0;
    dg.hblock_acc.clear();
    dg.hblock_sid = 0;
    dg.hblock_end_stream = false;
    hpack_init(dg.decoder);
    dg.streams.clear();
    dg.active_count = 0;
    dg.scratch_target.clear();
    dg.scratch_authority.clear();
    dg.scratch_req_hblock.clear();
    dg.scratch_d_names.clear();
    dg.scratch_d_vals.clear();
    dg.scratch_d_buf.clear();
}

fn h2_direct_grpc_append_wu(tx: u8[>..]&, sid: u64, inc: i64) {
    if inc <= 0 { return; }
    let v = inc as u64;
    let payload: u8[4] = [
        ((v >> 24) & 0x7F) as! u8,
        ((v >> 16) & 0xFF) as! u8,
        ((v >> 8) & 0xFF) as! u8,
        (v & 0xFF) as! u8,
    ];
    h2_append_wire_frame(tx, H2_FRAME_WINDOW_UPDATE, 0, sid, payload);
}

fn h2_direct_grpc_append_rst(tx: u8[>..]&, sid: u64, code: u32) {
    let payload: u8[4] = [
        ((code >> 24) & 0xFF) as! u8,
        ((code >> 16) & 0xFF) as! u8,
        ((code >> 8) & 0xFF) as! u8,
        (code & 0xFF) as! u8,
    ];
    h2_append_wire_frame(tx, H2_FRAME_RST_STREAM, 0, sid, payload);
}

fn h2_direct_grpc_append_headers(tx: u8[>..]&, sid: u64, hblock: const u8[:], end_stream: bool, max_frame: i64) {
    let limit = max(1, max_frame);
    var pos: i64 = 0;
    loop {
        let take = min(hblock.len - pos, limit);
        let kind = if pos == 0 { H2_FRAME_HEADERS } else { H2_FRAME_CONTINUATION };
        var flags: u8 = if pos == 0 && end_stream { H2_FLAG_END_STREAM } else { 0 };
        if pos + take == hblock.len { flags = flags | H2_FLAG_END_HEADERS; }
        h2_append_wire_frame(tx, kind, flags, sid, hblock[pos..pos + take]);
        pos += take;
        if pos == hblock.len { return; }
    }
}

fn h2_direct_grpc_flush_tx(dg: H2DirectGrpc&) -> bool {
    if dg.fd <= 0 { return false; }
    while dg.tx_off < dg.tx.len {
        let n = net_write_some(dg.fd, dg.tx[dg.tx_off..]);
        if n > 0 {
            dg.tx_off += n;
            if dg.tx_off == dg.tx.len {
                dg.tx.clear();
                dg.tx_off = 0;
                return true;
            }
            continue;
        }
        if n == -2 || n == -3 || n == 0 {
            if dg.tx_off > 65536 {
                var rem: u8[>..] = [];
                rem.append(dg.tx[dg.tx_off..]);
                dg.tx.clear();
                dg.tx.append(rem);
                dg.tx_off = 0;
            }
            return true;
        }
        return false;
    }
    return true;
}

fn h2_direct_grpc_fail_all(state: H2ConnState&, dg: H2DirectGrpc&, status: i32, phase: i32) {
    for i in dg.streams.len {
        let s: H2DirectGrpcStream& = dg.streams[i];
        if !s.active || s.done { continue; }
        h2_free_request_bytes(state, s.send_head);
        s.send_head = Span { .. };
        h2_free_retry_bytes(state, s.send_body);
        s.send_body = Span { .. };
        s.send_off = 0;
        s.done = true;
        s.ok = false;
        s.status = status;
        s.failed_phase = phase;
    }
}

fn h2_direct_grpc_close(state: H2ConnState&, dg: H2DirectGrpc&) {
    edge_cancel_origin_dial(dg.dial);
    if dg.fd > 0 {
        net_close(dg.fd);
        dg.fd = 0;
    }
    dg.revision = -1;
    dg.service = -1;
    dg.backend = -1;
    dg.backend_generation = 0;
    dg.host.clear();
    dg.port = 0;
    dg.dial_revision = -1;
    dg.dial_service = -1;
    dg.dial_backend = -1;
    dg.dial_generation = 0;
    dg.dial_host.clear();
    dg.dial_port = 0;
    dg.received_settings = false;
    dg.goaway_received = false;
    dg.no_reuse = false;
    dg.goaway_last_stream = 0;
    dg.next_stream_id = 1;
    dg.conn_send_window = H2_DEFAULT_WINDOW_SIZE;
    dg.peer_init_stream_window = H2_DEFAULT_WINDOW_SIZE;
    dg.peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE;
    dg.peer_max_concurrent_streams = 1;
    dg.recv_consumed = 0;
    dg.rx.clear();
    dg.rx_off = 0;
    dg.tx.clear();
    dg.tx_off = 0;
    dg.hblock_acc.clear();
    dg.hblock_sid = 0;
    dg.hblock_end_stream = false;
    hpack_init(dg.decoder);
    h2_direct_grpc_fail_all(state, dg, 502, HTTP_EXCHANGE_READ);
}

fn h2_direct_grpc_return_credit(dg: H2DirectGrpc&) {
    // GOAWAY still permits flow control for accepted streams.
    if h2_window_update_should_send(dg.recv_consumed, 16384, dg.goaway_received && dg.active_count == 0) {
        h2_direct_grpc_append_wu(dg.tx, 0, dg.recv_consumed);
        dg.recv_consumed = 0;
    }
}

fn h2_direct_grpc_flush_streams(t: Transport, conn: H2Connection&, dg: H2DirectGrpc&) -> bool {
    if dg.fd <= 0 { return true; }
    for i in dg.streams.len {
        let s: H2DirectGrpcStream& = dg.streams[i];
        if !s.active { continue; }
        let ridx = h2_find_relay_stream(conn, s.client_sid);
        if ridx >= 0 {
            let rs: H2RelayStream& = conn.relay_streams[ridx];
            if rs.response_connection_credit > 0 {
                dg.recv_consumed += rs.response_connection_credit;
                rs.response_connection_credit = 0;
            }
            if rs.response_stream_credit > 0 {
                s.recv_consumed += rs.response_stream_credit;
                rs.response_stream_credit = 0;
                if s.headers_sent && !s.done && s.recv_window <= H2_DEFAULT_WINDOW_SIZE / 2 {
                    h2_direct_grpc_append_wu(dg.tx, s.origin_sid, s.recv_consumed);
                    s.recv_window += s.recv_consumed;
                    s.recv_consumed = 0;
                }
            }
        }
        if s.done || (dg.goaway_received && (!s.headers_sent || s.origin_sid > dg.goaway_last_stream)) { continue; }
        if !s.headers_sent {
            if dg.next_stream_id >= 1000000000 { continue; }
            s.origin_sid = dg.next_stream_id;
            dg.next_stream_id += 2;
            s.stream_send_window = dg.peer_init_stream_window;
            let empty = !s.streaming && s.send_body.len == 0 && (ridx < 0 || !conn.relay_streams[ridx].request_has_trailers);
            h2_direct_grpc_append_headers(dg.tx, s.origin_sid, span_slice(conn.state.request_bytes.items, s.send_head),
                empty, dg.peer_max_frame_size);
            h2_free_request_bytes(conn.state, s.send_head);
            s.send_head = Span { .. };
            s.headers_sent = true;
            if empty { s.body_sent = true; }
        }
        if s.headers_sent && !s.body_sent && dg.received_settings {
            while s.send_off < s.send_body.len {
                let credit = min(dg.conn_send_window, s.stream_send_window);
                if credit <= 0 { break; }
                let take = min(min(credit, dg.peer_max_frame_size), s.send_body.len - s.send_off);
                let has_more_req = ridx >= 0 && (conn.relay_streams[ridx].request.end > conn.relay_streams[ridx].request.start ||
                    !conn.relay_streams[ridx].request_ended || conn.relay_streams[ridx].request_has_trailers);
                let last = s.send_off + take == s.send_body.len && (!s.streaming || !has_more_req) &&
                    (ridx < 0 || !conn.relay_streams[ridx].request_has_trailers);
                let flags: u8 = if last { H2_FLAG_END_STREAM } else { 0 };
                let body_slice = span_slice(conn.state.request_bytes.items, s.send_body)[s.send_off..s.send_off + take];
                h2_append_wire_frame(dg.tx, H2_FRAME_DATA, flags, s.origin_sid, body_slice);
                s.send_off += take;
                dg.conn_send_window -= take;
                s.stream_send_window -= take;
                if s.send_off == s.send_body.len {
                    h2_free_retry_bytes(conn.state, s.send_body);
                    s.send_body = Span { .. };
                    s.send_off = 0;
                    if last {
                        s.body_sent = true;
                        if ridx >= 0 { conn.relay_streams[ridx].request_end_sent = true; }
                    }
                    break;
                }
            }
            if !s.body_sent && s.send_body.len == 0 && ridx >= 0 {
                let rs: H2RelayStream& = conn.relay_streams[ridx];
                while rs.request.end > rs.request.start {
                    let credit = min(dg.conn_send_window, s.stream_send_window);
                    if credit <= 0 { break; }
                    let avail = rs.request.end - rs.request.start;
                    let take = min(min(credit, dg.peer_max_frame_size), avail);
                    let last = take == avail && rs.request_ended && !rs.request_has_trailers;
                    let flags: u8 = if last { H2_FLAG_END_STREAM } else { 0 };
                    let start = rs.request.bytes.off + rs.request.start;
                    h2_append_wire_frame(dg.tx, H2_FRAME_DATA, flags, s.origin_sid,
                        conn.state.request_bytes.items[start..start + take]);
                    h2_relay_buffer_pop(rs.request, take);
                    dg.conn_send_window -= take;
                    s.stream_send_window -= take;
                    if !rs.request_ended && !rs.cancelled {
                        if !h2_send_window_update(t, rs.id, take, rs.deadline) { return false; }
                        rs.request_window += take;
                    }
                    if last {
                        s.body_sent = true;
                        rs.request_end_sent = true;
                        break;
                    }
                }
                if !s.body_sent && rs.request.end == rs.request.start && rs.request_ended && !rs.request_end_sent {
                    if rs.request_has_trailers {
                        h2_direct_grpc_append_headers(dg.tx, s.origin_sid,
                            span_slice(conn.state.request_bytes.items, rs.request_trailers), true, dg.peer_max_frame_size);
                    } else {
                        h2_append_wire_frame(dg.tx, H2_FRAME_DATA, H2_FLAG_END_STREAM, s.origin_sid, "");
                    }
                    s.body_sent = true;
                    rs.request_end_sent = true;
                }
            }
        }
    }
    h2_direct_grpc_return_credit(dg);
    return true;
}

fn h2_direct_grpc_find_origin(dg: H2DirectGrpc&, origin_sid: u64) -> i64 {
    if origin_sid == 0 { return -1; }
    for i in dg.streams.len {
        if dg.streams[i].active && dg.streams[i].origin_sid == origin_sid { return i; }
    }
    return -1;
}

fn h2_direct_grpc_start_one(conn: H2Connection&, dg: H2DirectGrpc&, stream: H2RelayStream&,
    cfg: GatewayConfig&, balancer: BalancerPool&,
) -> bool {
    let plan = stream.grpc_request;
    if !dg.enabled || plan.revision < 0 || dg.active_count >= dg.peer_max_concurrent_streams { return false; }
    let svc_idx = stream.account.service;
    let service = cfg.services[svc_idx];
    if service.server_count <= 0 { return false; }
    if service.servers[0].parsed_ok {
        if !service.all_plain_http { return false; }
    } else {
        for bi in service.server_count {
            if starts_with(cfg_str(cfg, service.servers[bi].url), "https://") { return false; }
        }
    }
    let backend = balancer_pick(balancer, cfg, svc_idx);
    if backend < 0 { return false; }
    let use_tls, host, port, base_path, _ = server_resolved_parts(cfg, svc_idx, backend);
    if use_tls || port <= 0 || host.len == 0 {
        h2_abandon_backend_lease(balancer, svc_idx, backend);
        return false;
    }

    if dg.fd > 0 && dg.active_count == 0 && (dg.goaway_received || dg.no_reuse || dg.next_stream_id >= 1000000000 ||
        dg.revision != plan.revision || dg.service != svc_idx || dg.port != port || !bytes_eq(dg.host, host) ||
        socket_peer_closed(dg.fd)) {
        h2_direct_grpc_close(conn.state, dg);
    }

    let match_live = dg.fd > 0 && !dg.goaway_received && dg.next_stream_id < 1000000000 &&
        dg.revision == plan.revision && dg.service == svc_idx && dg.port == port && bytes_eq(dg.host, host);
    let match_dial = dg.dial.worker > 0 &&
        dg.dial_revision == plan.revision && dg.dial_service == svc_idx && dg.dial_port == port && bytes_eq(dg.dial_host, host);

    if !match_live && !match_dial {
        if dg.active_count > 0 {
            h2_abandon_backend_lease(balancer, svc_idx, backend);
            return false;
        }
        h2_direct_grpc_close(conn.state, dg);
        if !edge_start_origin_dial(dg.dial, h2_upstream_dial(cfg, svc_idx, false, host, port), plan.first_deadline) {
            h2_abandon_backend_lease(balancer, svc_idx, backend);
            return false;
        }
        dg.dial_revision = plan.revision;
        dg.dial_service = svc_idx;
        dg.dial_backend = backend;
        dg.dial_generation = balancer.services[svc_idx].backends[backend].generation;
        dg.dial_host.clear();
        dg.dial_host.append(host);
        dg.dial_port = port;
    }

    let bytes = conn.state.request_bytes.items;
    dg.scratch_target.clear();
    append_upstream_target(base_path, span_slice(bytes, plan.target), dg.scratch_target);
    let srv_cfg = cfg.services[svc_idx].servers[backend];
    dg.scratch_req_hblock.clear();
    if srv_cfg.parsed_ok && srv_cfg.authority.len > 0 {
        grpc_append_request_pseudo(span_slice(bytes, plan.method), dg.scratch_target, cfg_str(cfg, srv_cfg.authority), false, dg.scratch_req_hblock);
    } else {
        dg.scratch_authority.clear();
        append_upstream_authority(host, port, dg.scratch_authority);
        grpc_append_request_pseudo(span_slice(bytes, plan.method), dg.scratch_target, dg.scratch_authority, false, dg.scratch_req_hblock);
    }
    dg.scratch_req_hblock.append(span_slice(bytes, plan.headers));
    let body = span_slice(bytes, plan.body);

    var dslot: i64 = -1;
    for i in dg.streams.len {
        if !dg.streams[i].active { dslot = i; break; }
    }
    if dslot < 0 {
        dslot = dg.streams.len;
        dg.streams.push(H2DirectGrpcStream { .. });
    }

    var dstream = H2DirectGrpcStream {
        active: true,
        streaming: !plan.initially_ended || stream.request_has_trailers,
        client_sid: stream.id,
        stream_send_window: dg.peer_init_stream_window,
        first_deadline: plan.first_deadline,
        idle_ms: plan.idle_ms,
        idle_deadline: stream.deadline,
        ..
    };

    let fast_send = match_live && dg.received_settings && !dstream.streaming &&
        dg.conn_send_window >= 0 && dg.peer_init_stream_window >= 0 &&
        dg.peer_max_frame_size >= H2_DEFAULT_MAX_FRAME_SIZE && dg.peer_max_frame_size <= 16777215 &&
        dg.scratch_req_hblock.len <= 16777216 && body.len <= 16777216 &&
        h2_direct_grpc_can_fast_send(dg.scratch_req_hblock.len, body.len, dg.conn_send_window, dg.peer_init_stream_window, dg.peer_max_frame_size);

    if fast_send {
        let osid = dg.next_stream_id;
        dg.next_stream_id += 2;
        dstream.origin_sid = osid;
        let hflags: u8 = if body.len == 0 { H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM } else { H2_FLAG_END_HEADERS };
        h2_append_wire_frame(dg.tx, H2_FRAME_HEADERS, hflags, osid, dg.scratch_req_hblock);
        if body.len > 0 {
            h2_append_wire_frame(dg.tx, H2_FRAME_DATA, H2_FLAG_END_STREAM, osid, body);
            dg.conn_send_window -= body.len;
        }
        dstream.headers_sent = true;
        dstream.body_sent = true;
        h2_free_grpc_request(conn.state, stream.grpc_request);
    } else {
        dstream.send_head = h2_store_request_bytes(conn.state, dg.scratch_req_hblock);
        dstream.send_body = h2_store_retry_bytes(conn.state, body);
        if match_live {
            h2_free_grpc_request(conn.state, stream.grpc_request);
        } else {
            stream.grpc_request.attempts_left = max(0, stream.grpc_request.attempts_left - 1);
        }
    }

    dg.streams[dslot] = dstream;
    dg.active_count++;
    stream.direct_grpc_slot = dslot;
    stream.backend = backend;
    stream.backend_generation = balancer.services[svc_idx].backends[backend].generation;
    stream.upstream_ready = match_live;
    return true;
}

// The first stream dials and waits for the origin's SETTINGS. Leave siblings
// parked on the same connection until its advertised limit is known. A cold
// connection's provisional limit of one must not fan out a burst into one
// worker and socket per RPC.
fn h2_grpc_wait_settings(dg: H2DirectGrpc&, stream: const H2RelayStream&) -> bool {
    if !dg.enabled || dg.received_settings || dg.goaway_received || dg.active_count <= 0 || stream.cancelled {
        return false;
    }
    let plan = stream.grpc_request;
    let matching = if dg.dial.worker > 0 {
        dg.dial_revision == plan.revision && dg.dial_service == stream.account.service
    } else {
        dg.fd > 0 && dg.revision == plan.revision && dg.service == stream.account.service
    };
    return matching && clock_ns() < plan.first_deadline;
}

fn h2_direct_grpc_start_pending(t: Transport, conn: H2Connection&, dg: H2DirectGrpc&, cfg: GatewayConfig&,
    balancer: BalancerPool&, idle: channel::Channel<H2HttpWorkerSlot>,
) -> bool {
    var started_any = false;
    for i in conn.relay_streams.len {
        let stream: H2RelayStream& = conn.relay_streams[i];
        if stream.id == 0 || !stream.direct_grpc_pending { continue; }
        if h2_grpc_wait_settings(dg, stream) { continue; }
        stream.direct_grpc_pending = false;
        if stream.cancelled { continue; }
        if h2_direct_grpc_start_one(conn, dg, stream, cfg, balancer) {
            started_any = true;
            continue;
        }
        var err_resp = HttpMessage { .. };
        var err_status: i32 = 503;
        if !h2_continue_grpc_connect(idle, conn.state, stream, cfg, balancer, err_resp, err_status) {
            h2_free_grpc_request(conn.state, stream.grpc_request);
            if !h2_queue_exchange_error(t, conn.state, stream, err_resp, cfg.services[stream.account.service].request_timeout_ms) {
                return false;
            }
        }
    }
    if started_any && dg.fd > 0 {
        if !h2_direct_grpc_flush_streams(t, conn, dg) { return false; }
        if !h2_direct_grpc_flush_tx(dg) {
            h2_direct_grpc_close(conn.state, dg);
        }
    }
    return true;
}

fn h2_direct_grpc_drive(t: Transport, conn: H2Connection&, dg: H2DirectGrpc&, wire: u8[>..]&, wire_deadline: i64&,
    dg_read_ready: bool = true,
) -> bool {
    if !dg.enabled && dg.active_count == 0 && dg.dial.worker <= 0 && dg.fd <= 0 { return true; }

    if dg.dial.worker > 0 {
        edge_wakeup_drain(dg.dial.wakeup.reader);
        if channel::is_closed(dg.dial.result) {
            let res = edge_take_origin_dial(dg.dial);
            if !res.ok {
                h2_direct_grpc_fail_all(conn.state, dg, res.status, UPSTREAM_EXCHANGE_CONNECT);
                return true;
            }
            dg.fd = res.transport.net_fd;
            if dg.fd > 0 { let _ = net_raw_set_nodelay((dg.fd - 1) as! u64, true); }
            dg.revision = dg.dial_revision;
            dg.service = dg.dial_service;
            dg.backend = dg.dial_backend;
            dg.backend_generation = dg.dial_generation;
            dg.host.clear();
            dg.host.append(dg.dial_host);
            dg.port = dg.dial_port;
            dg.received_settings = false;
            dg.goaway_received = false;
            dg.goaway_last_stream = 0;
            dg.next_stream_id = 1;
            dg.conn_send_window = H2_DEFAULT_WINDOW_SIZE;
            dg.peer_init_stream_window = H2_DEFAULT_WINDOW_SIZE;
            dg.peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE;
            dg.peer_max_concurrent_streams = 1;
            dg.recv_consumed = 0;
            dg.rx.clear();
            dg.rx_off = 0;
            dg.tx.clear();
            dg.tx_off = 0;
            dg.hblock_acc.clear();
            dg.hblock_sid = 0;
            hpack_init(dg.decoder);
            dg.tx.append(H2_PREFACE);
            h2_append_wire_frame(dg.tx, H2_FRAME_SETTINGS, 0, 0, "\0\x02\0\0\0\0");
            for i in conn.relay_streams.len {
                if conn.relay_streams[i].id != 0 && conn.relay_streams[i].direct_grpc_slot >= 0 {
                    conn.relay_streams[i].upstream_ready = true;
                    h2_free_grpc_request(conn.state, conn.relay_streams[i].grpc_request);
                }
            }
        }
    }

    if dg.fd > 0 {
        if !h2_direct_grpc_flush_streams(t, conn, dg) { return false; }
        if !h2_direct_grpc_flush_tx(dg) {
            h2_direct_grpc_close(conn.state, dg);
            return true;
        }
        var closed_origin = false;
        if dg_read_ready {
            for _ in 4 {
                let n = net_read_some(dg.fd, dg.rx, 65536);
                if n > 0 {
                    if n < 65536 { break; }
                    continue;
                }
                if n == -2 || n == -3 {
                    if n == -2 { tcp_quick_ack(dg.fd); }
                    break;
                }
                closed_origin = true;
                break;
            }
        }

        var any_ended = false;
        var proto_err = false;
        var frame_now: i64 = 0;
        let d_names .= dg.scratch_d_names;
        let d_vals .= dg.scratch_d_vals;
        let d_buf .= dg.scratch_d_buf;
        var c_hblock: u8[>..] = [];
        while dg.rx.len - dg.rx_off >= 9 {
            let off = dg.rx_off;
            let flen = ((dg.rx[off] as i64) << 16) | ((dg.rx[off + 1] as i64) << 8) | dg.rx[off + 2];
            if flen > H2_DEFAULT_MAX_FRAME_SIZE { proto_err = true; break; }
            if off > 16777216 || dg.rx.len > 16777216 || !h2_frame_payload_in_bounds(off, flen, dg.rx.len, H2_DEFAULT_MAX_FRAME_SIZE) { break; }
            let kind = dg.rx[off + 3];
            let flags = dg.rx[off + 4];
            let sid = (((dg.rx[off + 5] & 0x7F) as u64) << 24) |
                      ((dg.rx[off + 6] as u64) << 16) |
                      ((dg.rx[off + 7] as u64) << 8) |
                      dg.rx[off + 8];
            let pay_start = off + 9;
            let pay_end = pay_start + flen;
            dg.rx_off = pay_end;

            if dg.hblock_sid != 0 {
                if kind != H2_FRAME_CONTINUATION || sid != dg.hblock_sid || dg.hblock_acc.len + flen > 65536 {
                    proto_err = true;
                    break;
                }
                dg.hblock_acc.append(dg.rx[pay_start..pay_end]);
                if (flags & H2_FLAG_END_HEADERS) == 0 { continue; }
                let hsid = dg.hblock_sid;
                let hend = dg.hblock_end_stream;
                dg.hblock_sid = 0;
                dg.hblock_end_stream = false;
                var d_status: i32 = 200;
                d_names.clear();
                d_vals.clear();
                d_buf.clear();
                let dec_ok = grpc_decode_hblock_pairs(dg.decoder, dg.hblock_acc, d_status, d_names, d_vals, d_buf);
                dg.hblock_acc.clear();
                if !dec_ok {
                    proto_err = true;
                    break;
                }
                let dslot = h2_direct_grpc_find_origin(dg, hsid);
                if dslot >= 0 {
                    let ds: H2DirectGrpcStream& = dg.streams[dslot];
                    let ridx = h2_find_relay_stream(conn, ds.client_sid);
                    if ridx >= 0 && !conn.relay_streams[ridx].cancelled {
                        let rs: H2RelayStream& = conn.relay_streams[ridx];
                        if !ds.got_headers {
                            ds.got_headers = true;
                            if ds.idle_ms > 0 { if frame_now == 0 { frame_now = clock_ns(); } ds.idle_deadline = timeout_deadline_ns(frame_now, ds.idle_ms); }
                            ds.status = d_status;
                            c_hblock.clear();
                            grpc_encode_raw_headers_hblock(d_status, true, d_names, d_vals, d_buf,
                                span_slice(conn.state.request_bytes.items, rs.account.extra_headers), c_hblock);
                            if c_hblock.len <= conn.state.peer_max_frame_size {
                                let cflags = H2_FLAG_END_HEADERS | (if hend { H2_FLAG_END_STREAM } else { 0 });
                                h2_append_wire_frame(wire, H2_FRAME_HEADERS, cflags, rs.id, c_hblock);
                                wire_deadline = max(wire_deadline, rs.deadline);
                            } else {
                                let wd = max(rs.deadline, clock_ns() + 50000000);
                                if !h2_relay_write_pending(t, rs, wire) ||
                                    !h2_write_header_block(t, rs.id, conn.state.peer_max_frame_size, c_hblock, hend, wd) {
                                    return false;
                                }
                            }
                            rs.response_headers_sent = true;
                            if hend { rs.response_end_sent = true; ds.done = true; ds.ok = true; any_ended = true; }
                        } else {
                            c_hblock.clear();
                            grpc_encode_raw_headers_hblock(200, false, d_names, d_vals, d_buf, "", c_hblock);
                            if rs.response.end == rs.response.start && c_hblock.len <= conn.state.peer_max_frame_size {
                                h2_append_wire_frame(wire, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, rs.id, c_hblock);
                                wire_deadline = max(wire_deadline, rs.deadline);
                                rs.response_end_sent = true;
                            } else {
                                rs.response_trailers = h2_store_request_bytes(conn.state, c_hblock);
                                rs.response_has_trailers = true;
                                rs.response_ending = true;
                            }
                            ds.done = true;
                            ds.ok = true;
                            any_ended = true;
                        }
                    }
                }
                continue;
            }

            let payload: const u8[:] = dg.rx[pay_start..pay_end];
            if kind == H2_FRAME_SETTINGS {
                if sid != 0 { proto_err = true; break; }
                if (flags & H2_FLAG_ACK) != 0 { continue; }
                if flen % 6 != 0 { proto_err = true; break; }
                var p: i64 = 0;
                var saw_max_streams = false;
                while p < flen {
                    let key = ((payload[p] as i64) << 8) | payload[p + 1];
                    let val = ((payload[p + 2] as i64) << 24) | ((payload[p + 3] as i64) << 16) |
                              ((payload[p + 4] as i64) << 8) | payload[p + 5];
                    if key == 3 {
                        saw_max_streams = true;
                        dg.peer_max_concurrent_streams = if val == 0 { 0 } else { h2_peer_max_streams_clamped(min(val, 2147483647), 64) };
                    } else if key == 4 {
                        if val > H2_MAX_WINDOW_SIZE { proto_err = true; break; }
                        let delta = val - dg.peer_init_stream_window;
                        dg.peer_init_stream_window = val;
                        for si in dg.streams.len {
                            if dg.streams[si].active { dg.streams[si].stream_send_window += delta; }
                        }
                    } else if key == 5 {
                        if val < H2_DEFAULT_MAX_FRAME_SIZE || val > 16777215 { proto_err = true; break; }
                        dg.peer_max_frame_size = val;
                    }
                    p += 6;
                }
                if !dg.received_settings {
                    if !saw_max_streams && flen >= 12 { dg.peer_max_concurrent_streams = 64; }
                    if flen == 0 { dg.no_reuse = true; }
                }
                if proto_err { break; }
                dg.received_settings = true;
                h2_append_wire_frame(dg.tx, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, "");
                continue;
            }
            if !dg.received_settings { proto_err = true; break; }
            if kind == H2_FRAME_WINDOW_UPDATE {
                let inc = h2_parse_window_inc(payload);
                if inc <= 0 { proto_err = true; break; }
                if sid == 0 {
                    if dg.conn_send_window + inc > H2_MAX_WINDOW_SIZE { proto_err = true; break; }
                    dg.conn_send_window += inc;
                } else {
                    let dslot = h2_direct_grpc_find_origin(dg, sid);
                    if dslot >= 0 { dg.streams[dslot].stream_send_window += inc; }
                }
                continue;
            }
            if kind == H2_FRAME_PING {
                if sid != 0 || flen != 8 { proto_err = true; break; }
                if (flags & H2_FLAG_ACK) == 0 { h2_append_wire_frame(dg.tx, H2_FRAME_PING, H2_FLAG_ACK, 0, payload); }
                continue;
            }
            if kind == H2_FRAME_GOAWAY {
                dg.goaway_received = true;
                let last_sid = if flen >= 4 {
                    (((payload[0] & 0x7F) as u64) << 24) | ((payload[1] as u64) << 16) |
                    ((payload[2] as u64) << 8) | payload[3]
                } else { 0 };
                dg.goaway_last_stream = last_sid;
                for si in dg.streams.len {
                    let ds: H2DirectGrpcStream& = dg.streams[si];
                    if ds.active && !ds.done && (!ds.headers_sent || ds.origin_sid > last_sid) {
                        ds.done = true;
                        ds.ok = false;
                        ds.status = 502;
                        ds.failed_phase = HTTP_EXCHANGE_READ;
                    }
                }
                continue;
            }
            if kind == H2_FRAME_RST_STREAM {
                let dslot = h2_direct_grpc_find_origin(dg, sid);
                if dslot >= 0 {
                    let ds: H2DirectGrpcStream& = dg.streams[dslot];
                    if !ds.done {
                        ds.done = true;
                        ds.ok = false;
                        ds.status = 502;
                        ds.reset_code = if flen == 4 {
                            ((payload[0] as u32) << 24) | ((payload[1] as u32) << 16) | ((payload[2] as u32) << 8) | payload[3]
                        } else { H2_ERR_INTERNAL_ERROR };
                        ds.failed_phase = HTTP_EXCHANGE_READ;
                    }
                }
                continue;
            }
            if kind == H2_FRAME_HEADERS {
                let frag, fok = grpc_extract_frame_slice(kind, flags, payload);
                if !fok { proto_err = true; break; }
                let end_hdrs = (flags & H2_FLAG_END_HEADERS) != 0;
                let end_st = (flags & H2_FLAG_END_STREAM) != 0;
                if !end_hdrs {
                    dg.hblock_acc.clear();
                    dg.hblock_acc.append(frag);
                    dg.hblock_sid = sid;
                    dg.hblock_end_stream = end_st;
                    continue;
                }
                var d_status: i32 = 200;
                d_names.clear();
                d_vals.clear();
                d_buf.clear();
                if !grpc_decode_hblock_pairs(dg.decoder, frag, d_status, d_names, d_vals, d_buf) {
                    proto_err = true;
                    break;
                }
                let dslot = h2_direct_grpc_find_origin(dg, sid);
                if dslot >= 0 {
                    let ds: H2DirectGrpcStream& = dg.streams[dslot];
                    let ridx = h2_find_relay_stream(conn, ds.client_sid);
                    if ridx >= 0 && !conn.relay_streams[ridx].cancelled {
                        let rs: H2RelayStream& = conn.relay_streams[ridx];
                        if !ds.got_headers {
                            ds.got_headers = true;
                            if ds.idle_ms > 0 { if frame_now == 0 { frame_now = clock_ns(); } ds.idle_deadline = timeout_deadline_ns(frame_now, ds.idle_ms); }
                            ds.status = d_status;
                            c_hblock.clear();
                            grpc_encode_raw_headers_hblock(d_status, true, d_names, d_vals, d_buf,
                                span_slice(conn.state.request_bytes.items, rs.account.extra_headers), c_hblock);
                            if c_hblock.len <= conn.state.peer_max_frame_size {
                                let cflags = H2_FLAG_END_HEADERS | (if end_st { H2_FLAG_END_STREAM } else { 0 });
                                h2_append_wire_frame(wire, H2_FRAME_HEADERS, cflags, rs.id, c_hblock);
                                wire_deadline = max(wire_deadline, rs.deadline);
                            } else {
                                let wd = max(rs.deadline, clock_ns() + 50000000);
                                if !h2_relay_write_pending(t, rs, wire) ||
                                    !h2_write_header_block(t, rs.id, conn.state.peer_max_frame_size, c_hblock, end_st, wd) {
                                    return false;
                                }
                            }
                            rs.response_headers_sent = true;
                            if end_st { rs.response_end_sent = true; ds.done = true; ds.ok = true; any_ended = true; }
                        } else {
                            c_hblock.clear();
                            grpc_encode_raw_headers_hblock(200, false, d_names, d_vals, d_buf, "", c_hblock);
                            if rs.response.end == rs.response.start && c_hblock.len <= conn.state.peer_max_frame_size {
                                h2_append_wire_frame(wire, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, rs.id, c_hblock);
                                wire_deadline = max(wire_deadline, rs.deadline);
                                rs.response_end_sent = true;
                            } else {
                                rs.response_trailers = h2_store_request_bytes(conn.state, c_hblock);
                                rs.response_has_trailers = true;
                                rs.response_ending = true;
                            }
                            ds.done = true;
                            ds.ok = true;
                            any_ended = true;
                        }
                    }
                }
                continue;
            }
            if kind == H2_FRAME_DATA {
                let chunk, dok = grpc_extract_frame_slice(kind, flags, payload);
                if !dok { proto_err = true; break; }
                let end_st = (flags & H2_FLAG_END_STREAM) != 0;
                let pad_bytes = flen - chunk.len;
                let dslot = h2_direct_grpc_find_origin(dg, sid);
                if dslot >= 0 {
                    let ds: H2DirectGrpcStream& = dg.streams[dslot];
                    if ds.idle_ms > 0 { if frame_now == 0 { frame_now = clock_ns(); } ds.idle_deadline = timeout_deadline_ns(frame_now, ds.idle_ms); }
                    ds.recv_window -= flen;
                    if pad_bytes > 0 {
                        dg.recv_consumed += pad_bytes;
                        ds.recv_consumed += pad_bytes;
                    }
                    let ridx = h2_find_relay_stream(conn, ds.client_sid);
                    if ridx >= 0 && !conn.relay_streams[ridx].cancelled {
                        let rs: H2RelayStream& = conn.relay_streams[ridx];
                        let credit = min(rs.response_window, conn.state.conn_send_window);
                        if rs.response.end == rs.response.start && chunk.len <= credit && chunk.len <= conn.state.peer_max_frame_size {
                            let dflags: u8 = if end_st { H2_FLAG_END_STREAM } else { 0 };
                            h2_append_wire_frame(wire, H2_FRAME_DATA, dflags, rs.id, chunk);
                            wire_deadline = max(wire_deadline, rs.deadline);
                            conn.state.conn_send_window -= chunk.len;
                            rs.response_window -= chunk.len;
                            rs.response_bytes += chunk.len;
                            dg.recv_consumed += chunk.len;
                            ds.recv_consumed += chunk.len;
                            if end_st { rs.response_end_sent = true; ds.done = true; ds.ok = true; any_ended = true; }
                        } else {
                            if !h2_relay_buffer_append(conn.state, rs.response, chunk) { return false; }
                            if end_st { rs.response_ending = true; ds.done = true; ds.ok = true; any_ended = true; }
                        }
                    } else {
                        dg.recv_consumed += chunk.len;
                    }
                    if !end_st && ds.recv_consumed > 0 && ds.recv_window <= H2_DEFAULT_WINDOW_SIZE / 2 {
                        h2_direct_grpc_append_wu(dg.tx, sid, ds.recv_consumed);
                        ds.recv_window += ds.recv_consumed;
                        ds.recv_consumed = 0;
                    }
                } else {
                    dg.recv_consumed += flen;
                }
                h2_direct_grpc_return_credit(dg);
                continue;
            }
        }
        h2_compact_rx(dg.rx, dg.rx_off);
        if proto_err || closed_origin || (dg.goaway_received && dg.active_count == 0) {
            h2_direct_grpc_close(conn.state, dg);
            return true;
        }
        if any_ended { h2_direct_grpc_return_credit(dg); }
        if !h2_direct_grpc_flush_streams(t, conn, dg) { return false; }
        if !h2_direct_grpc_flush_tx(dg) {
            h2_direct_grpc_close(conn.state, dg);
            return true;
        }
    }

    if dg.active_count <= 0 { return true; }
    let now = clock_ns();
    for i in dg.streams.len {
        let ds: H2DirectGrpcStream& = dg.streams[i];
        if !ds.active || ds.done { continue; }
        let ridx = h2_find_relay_stream(conn, ds.client_sid);
        let eff_deadline = if ridx >= 0 {
            if !ds.got_headers && ds.first_deadline > 0 {
                min(conn.relay_streams[ridx].deadline, ds.first_deadline)
            } else if ds.got_headers && ds.idle_ms > 0 && ds.idle_deadline > 0 {
                min(conn.relay_streams[ridx].deadline, ds.idle_deadline)
            } else {
                conn.relay_streams[ridx].deadline
            }
        } else { 0 };
        if ridx >= 0 && eff_deadline > 0 && now >= eff_deadline {
            if dg.fd > 0 && ds.headers_sent {
                h2_direct_grpc_append_rst(dg.tx, ds.origin_sid, 0x8);
                let _ = h2_direct_grpc_flush_tx(dg);
            }
            h2_free_request_bytes(conn.state, ds.send_head);
            ds.send_head = Span { .. };
            h2_free_retry_bytes(conn.state, ds.send_body);
            ds.send_body = Span { .. };
            ds.done = true;
            ds.ok = false;
            ds.status = 504;
            ds.failed_phase = HTTP_EXCHANGE_READ;
            if ds.got_headers { ds.reset_code = H2_ERR_INTERNAL_ERROR; }
        }
    }
    return true;
}

fn h2_direct_grpc_take_result(conn: H2Connection&, dg: H2DirectGrpc&, stream: H2RelayStream&) -> H2RelayResult {
    let dslot = stream.direct_grpc_slot;
    stream.direct_grpc_slot = -1;
    if dslot < 0 || dslot >= dg.streams.len || !dg.streams[dslot].active {
        return H2RelayResult { status: 502, .. };
    }
    // The last buffered bytes can drain after the origin has sent trailers.
    // On cancellation any discarded bytes also free connection window.
    if dg.fd > 0 {
        dg.recv_consumed += stream.response_connection_credit + (stream.response.end - stream.response.start);
        stream.response_connection_credit = 0;
        stream.response_stream_credit = 0;
        h2_direct_grpc_return_credit(dg);
        if dg.tx_off < dg.tx.len && !h2_direct_grpc_flush_tx(dg) { h2_direct_grpc_close(conn.state, dg); }
    }
    let ds = dg.streams[dslot];
    if stream.cancelled && !ds.done && ds.headers_sent && dg.fd > 0 {
        h2_direct_grpc_append_rst(dg.tx, ds.origin_sid, 0x8);
        let _ = h2_direct_grpc_flush_tx(dg);
    }
    h2_free_request_bytes(conn.state, ds.send_head);
    h2_free_retry_bytes(conn.state, ds.send_body);
    dg.streams[dslot] = H2DirectGrpcStream { .. };
    if dg.active_count > 0 { dg.active_count--; }
    if dg.active_count == 0 && (dg.goaway_received || dg.no_reuse) {
        h2_direct_grpc_close(conn.state, dg);
    }
    return H2RelayResult {
        status: if ds.done { ds.status } else { 502 },
        ok: ds.done && ds.ok && !stream.cancelled,
        failed_phase: ds.failed_phase,
        ..
    };
}

fn h2_direct_grpc_close_streams(conn: H2Connection&, dg: H2DirectGrpc&, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, pool: UpstreamPool&,
) {
    for i in conn.relay_streams.len {
        let stream .= conn.relay_streams[i];
        if stream.id != 0 && (stream.direct_grpc_slot >= 0 || stream.direct_grpc_pending) {
            if !stream.response_end_sent { h2_cancel_relay_stream(stream); }
            stream.direct_grpc_pending = false;
            let result = if stream.direct_grpc_slot >= 0 {
                h2_direct_grpc_take_result(conn, dg, stream)
            } else {
                H2RelayResult { status: 502, .. }
            };
            h2_relay_finish(conn, i, cfg, balancer, mw_state, spool, stats, pool, result);
        }
    }
    h2_direct_grpc_close(conn.state, dg);
}

fn h2_start_grpc_connect(revision: i64, idle: channel::Channel<H2HttpWorkerSlot>, conn: H2Connection&, cfg: GatewayConfig&, balancer: BalancerPool&,
    account: H2RequestAccounting, req: HttpMessage&, path: const u8[:], headers: const u8[:],
    response: HttpMessage&, status: i32&,
) -> bool {
    let service = cfg.services[account.service];
    let started = clock_ns();
    let total = timeout_deadline_ns(started, service.stream_total_timeout_ms);
    let first = min(total, timeout_deadline_ns(started, service.request_timeout_ms));
    var target: u8[>..] = [];
    append_upstream_http1_target(req, path, target);
    var fields: u8[>..] = [];
    grpc_append_request_headers(req, headers, fields);
    let plan = H2GrpcRequest { revision: revision, method: h2_store_request_bytes(conn.state, msg_str(req, req.method)),
        target: h2_store_request_bytes(conn.state, target), headers: h2_store_request_bytes(conn.state, fields),
        body: h2_store_retry_bytes(conn.state, msg_str(req, req.body)),
        trailers: h2_store_request_bytes(conn.state, if conn.request_streaming { "" } else { conn.request_trailers }),
        attempts_left: clamp(service.server_count, 1, 3), first_deadline: first,
        idle_ms: service.stream_idle_timeout_ms, initially_ended: !conn.request_streaming };
    if conn.direct_grpc_enabled && revision >= 0 {
        var stream = H2RelayStream { id: conn.response_stream, direct_grpc_pending: true, grpc_request: plan,
            upstream_ready: false, account: account, request_window: conn.request_window,
            request_ended: !conn.request_streaming || conn.request_ended,
            request_end_sent: !conn.request_streaming && !conn.request_has_trailers,
            response_window: conn.response_window, deadline: total, wakeup: relay_wakeup(conn), .. };
        if !h2_relay_buffer_append(conn.state, stream.request, conn.request_data[conn.request_offset..]) {
            h2_free_grpc_request(conn.state, stream.grpc_request);
            status = 503;
            set_json_msg(response, status, "{\"error\":{\"code\":\"request_buffer_full\"}}");
            return false;
        }
        if conn.request_has_trailers {
            stream.request_has_trailers = true;
            stream.request_trailers = h2_store_request_bytes(conn.state, conn.request_trailers);
        }
        h2_register_relay(conn, stream);
        return true;
    }
    var stream = H2RelayStream { id: conn.response_stream, grpc_request: plan, upstream_ready: false, account: account,
        request_window: conn.request_window, request_ended: !conn.request_streaming || conn.request_ended,
        request_end_sent: !conn.request_streaming, response_window: conn.response_window, deadline: total,
        wakeup: relay_wakeup(conn), .. };
    if !h2_relay_buffer_append(conn.state, stream.request, conn.request_data[conn.request_offset..]) {
        h2_free_grpc_request(conn.state, stream.grpc_request);
        status = 503;
        set_json_msg(response, status, "{\"error\":{\"code\":\"request_buffer_full\"}}");
        return false;
    }
    if conn.request_streaming && conn.request_has_trailers {
        stream.request_has_trailers = true;
        stream.request_trailers = h2_store_request_bytes(conn.state, conn.request_trailers);
    }
    if h2_continue_grpc_connect(idle, conn.state, stream, cfg, balancer, response, status) {
        h2_register_relay(conn, stream);
        return true;
    }
    h2_free_grpc_request(conn.state, stream.grpc_request);
    h2_free_request_bytes(conn.state, stream.request.bytes);
    h2_free_request_bytes(conn.state, stream.request_trailers);
    return false;
}

fn h2_store_mcp_signing(state: H2ConnState&, key: const u8[:], subject: const u8[:], path: const u8[:],
    backend: const u8[:], ttl: i64,
) -> H2McpSigning {
    var session = H2McpSigning { subject: h2_store_request_bytes(state, subject), path: h2_store_request_bytes(state, path),
        backend: h2_store_request_bytes(state, backend), ttl: ttl, .. };
    session.key.append(key);
    return session;
}

fn h2_free_mcp_signing(state: H2ConnState&, session: H2McpSigning) {
    for span in [session.subject, session.path, session.backend] { h2_free_request_bytes(state, span); }
}

fn h2_owned_bytes(bytes: const u8[:]) -> u8[] {
    var owned: u8[>..] = [];
    owned.append(bytes);
    return copy(owned);
}

fn h2_copy_mcp_signing(state: H2ConnState&, account: H2RequestAccounting, session: H2McpSigning) -> H2McpWorkerSigning {
    if session.key.len != 32 { return H2McpWorkerSigning { .. }; }
    let bytes = state.request_bytes.items;
    return H2McpWorkerSigning { key: session.key,
        subject: h2_owned_bytes(span_slice(bytes, session.subject)), tenant: h2_owned_bytes(span_slice(bytes, account.tenant)),
        project: h2_owned_bytes(span_slice(bytes, account.project)), environment: h2_owned_bytes(span_slice(bytes, account.environment)),
        audience: h2_owned_bytes(span_slice(bytes, account.resource)), path: h2_owned_bytes(span_slice(bytes, session.path)),
        backend: h2_owned_bytes(span_slice(bytes, session.backend)), ttl: session.ttl,
    };
}

fn h2_direct_free_bufs(state: H2ConnState&, direct: H2DirectHttp&) {
    h2_free_request_bytes(state, direct.send);
    h2_free_request_bytes(state, direct.wire);
    h2_free_request_bytes(state, direct.extra_hdrs);
    direct.send = Span { .. };
    direct.wire = Span { .. };
    direct.extra_hdrs = Span { .. };
}

fn h2_direct_set_wire(state: H2ConnState&, direct: H2DirectHttp&, data: const u8[:]) {
    h2_free_request_bytes(state, direct.wire);
    direct.wire = h2_store_request_bytes(state, data);
}

fn h2_direct_fail(state: H2ConnState&, direct: H2DirectHttp&, status: i32, phase: i32) {
    h2_direct_free_bufs(state, direct);
    direct.phase = H2_DIRECT_DONE;
    direct.events = 0;
    direct.result_status = status;
    direct.result_ok = false;
    direct.result_keep_alive = false;
    direct.result_failed_phase = phase;
    direct.result_done = true;
}

fn h2_open_http_attempt(state: H2ConnState&, stream: H2RelayStream&, upstream: HttpUpstreamLease,
    timeouts: UpstreamResponseTimeouts, reused: bool, name: const u8[:], url: const u8[:],
    dial: H2UpstreamDial, base_path: const u8[:], idle: channel::Channel<H2HttpWorkerSlot>,
) -> bool {
    let plan: const H2HttpRequest& = stream.http_request;
    let bytes = state.request_bytes.items;
    let method = span_slice(bytes, plan.method);
    var request: u8[>..] = [];
    append_upstream_http1_head(method, span_slice(bytes, plan.target), dial.host, dial.port, base_path, request);
    request.append(span_slice(bytes, plan.fields));
    var response_headers: u8[>..] = [];
    response_headers.append(span_slice(bytes, stream.account.extra_headers));
    response_headers.append(span_slice(bytes, plan.response_additions));
    var sticky_header: u8[>..] = [];
    forward_sticky_header(name, url, span_slice(bytes, plan.sticky_token), sticky_header);
    let may_retry_status = h2_has_next_http_route(plan);

    // Direct inline non-blocking HTTP/1 relay for warm reused plaintext upstreams.
    let can_direct = reused && !dial.use_tls && upstream.transport.tls_ssl == 0 && upstream.transport.net_fd > 0 &&
        stream.request_ended && stream.request_end_sent &&
        !plan.options.managed_inference &&
        plan.platform_mcp.len == 0 &&
        plan.legacy_mcp.key.len == 0 &&
        !plan.options.meter_tokens &&
        plan.options.compression == 0 &&
        !may_retry_status;
    if can_direct {
        let fd = upstream.transport.net_fd;
        var sent: i64 = 0;
        let wn = net_write_some(fd, request);
        if wn > 0 {
            sent = wn;
        } else if wn != -2 && wn != -3 && wn != 0 {
            return false;
        }
        var extra: u8[>..] = [];
        extra.append(response_headers);
        extra.append(sticky_header);
        if plan.using_fallback { extra.append(H2_HTTP_FALLBACK_HEADER); }
        let send_span = if sent < request.len { h2_store_request_bytes(state, request[sent..]) } else { Span { .. } };
        let extra_span = h2_store_request_bytes(state, extra);
        stream.worker = 0;
        stream.http_inbox = 0;
        stream.http_upstream = upstream;
        stream.http_reused = true;
        stream.deadline = timeouts.total_deadline_ns;
        stream.direct = H2DirectHttp {
            phase: if sent < request.len { H2_DIRECT_WRITE } else { H2_DIRECT_HEADERS },
            events: if sent < request.len { 2 } else { 1 },
            head_only: bytes_eq(method, "HEAD"),
            send: send_span,
            extra_hdrs: extra_span,
            timeouts: timeouts,
            ..
        };
        if plan.managed_platform_request {
            h2_free_http_request_body(state, stream.http_request);
        }
        return true;
    }

    // The pooled HTTP job already carries the entire request to its HTTP/1 origin.
    var worker = if stream.request_ended && stream.request_end_sent {
        h2_acquire_http_worker(idle)
    } else { H2HttpWorkerSlot { .. } };
    if !h2_prepare_relay(stream, worker.inbox != 0) {
        h2_return_http_worker(idle, worker);
        return false;
    }
    var job = H2HttpWorker {
        dial: copy(dial), cancel: stream.cancel, upstream: upstream.transport, tls_ctx: upstream.tls_ctx,
        downstream: Transport { h2_relay_in: stream.input, h2_relay_out: stream.output, relay_wakeup: stream.wakeup, .. },
        result: stream.result, timeouts: timeouts, request: copy(request),
        extra_headers: copy(response_headers), sticky_header: copy(sticky_header),
        response_to_head: bytes_eq(method, "HEAD"), relay_http_body: plan.options.relay_http_body && name.len == 0,
        stop_at_openai_done: plan.stop_at_openai_done, may_retry_status: may_retry_status,
        using_fallback: plan.using_fallback, compression: plan.options.compression,
        compression_min: plan.options.compression_min, compression_level: plan.options.compression_level,
        meter_tokens: plan.options.meter_tokens, managed_inference: plan.options.managed_inference, legacy_mcp: h2_copy_mcp_signing(state, stream.account, plan.legacy_mcp),
        platform_mcp: h2_owned_bytes(span_slice(bytes, plan.platform_mcp)),
    };
    if worker.inbox != 0 {
        let envelope: H2HttpWorker[>..] = [copy(job)];
        var message: u8[>..] = [0];
        message.append(to_bytes(envelope));
        if !worker_inbox_send(worker.inbox, message) {
            h2_stop_http_worker(worker);
            worker = H2HttpWorkerSlot { .. };
            if h2_open_relay_channels(stream) {
                job.downstream.h2_relay_in = stream.input;
                job.downstream.h2_relay_out = stream.output;
                job.result = stream.result;
            }
        }
    }
    if worker.inbox == 0 && stream.output.id != 0 { worker.id = thread_spawn_contained(h2_http_worker, copy(job)); }
    stream.worker = worker.id;
    stream.http_inbox = worker.inbox;
    if stream.worker <= 0 {
        h2_relay_release_handles(stream);
        return false;
    }
    stream.http_upstream = upstream;
    stream.http_reused = reused;
    stream.deadline = timeouts.total_deadline_ns;
    if may_retry_status { stream.http_attempt_cookie = h2_store_request_bytes(state, sticky_header); }
    // Keep response additions until the outcome is known, including an error before headers.
    if !may_retry_status && ((!reused && plan.attempts_left == 0) || (reused && plan.managed_platform_request)) {
        h2_free_http_request_body(state, stream.http_request);
    }
    return true;
}

fn h2_free_http_request_body(state: H2ConnState&, plan: H2HttpRequest&) {
    h2_free_mcp_signing(state, plan.legacy_mcp);
    plan.legacy_mcp = H2McpSigning { .. };
    let session = plan.platform_mcp;
    if session.len > 0 {
        let stored = state.request_bytes.items[session.off..session.off + session.len];
        for i in stored.len { stored[i] = 0; }
        free_slice(state.request_bytes, stored);
        plan.platform_mcp = Span { .. };
    }
    h2_free_retry_bytes(state, plan.fields);
    plan.fields = Span { .. };
    for span in [plan.method, plan.target, plan.sticky_token, plan.cookie, plan.affinity] {
        h2_free_request_bytes(state, span);
    }
    plan.method = Span { .. };
    plan.target = Span { .. };
    plan.sticky_token = Span { .. };
    plan.cookie = Span { .. };
    plan.affinity = Span { .. };
}

fn h2_free_http_request(state: H2ConnState&, plan: H2HttpRequest&) {
    h2_free_http_request_body(state, plan);
    h2_free_request_bytes(state, plan.response_additions);
    plan.response_additions = Span { .. };
}

fn h2_store_retry_bytes(state: H2ConnState&, fields: const u8[:]) -> Span {
    if fields.len == 0 { return Span { .. }; }
    let stored = alloc_slice(state.request_bytes, fields.len);
    copy_from(stored, fields);
    state.relay_retry_bytes += fields.len;
    return Span { off: state.request_bytes.items.range_index(stored), len: fields.len };
}

fn h2_free_retry_bytes(state: H2ConnState&, span: Span) {
    if span.len == 0 { return; }
    free_slice(state.request_bytes, state.request_bytes.items[span.off..span.off + span.len]);
    state.relay_retry_bytes -= span.len;
}

fn h2_continue_http_exchange(state: H2ConnState&, stream: H2RelayStream&, cfg: GatewayConfig&,
    balancer: BalancerPool&, pool: UpstreamPool&, retry_backend: i64 = -1,
) -> bool {
    let plan: H2HttpRequest& = stream.http_request;
    let service = plan.service;
    var fresh_backend = retry_backend;
    while fresh_backend >= 0 || plan.attempts_left > 0 {
        let fresh_only = fresh_backend >= 0;
        var backend = fresh_backend;
        fresh_backend = -1;
        if !fresh_only {
            plan.attempts_left--;
            backend = forward_pick_backend(cfg, balancer, service, plan.preferred_backend, plan.options.pinned_backend >= 0);
            plan.preferred_backend = -1;
        }
        if backend < 0 { break; }
        let url = cfg_str(cfg, cfg.services[service].servers[backend].url);
        let use_tls, host, port, base_path = parse_url_parts(url);
        if port <= 0 {
            balancer_release(balancer, service, backend, false);
            balancer.services[service].backends[backend].healthy = false;
            plan.last_status = 502;
            plan.failed_phase = HTTP_EXCHANGE_BAD_URL;
            continue;
        }
        let url_hash = fnv1a_64(url);
        let started = clock_ns();
        let total = timeout_deadline_ns(started, cfg.services[service].stream_total_timeout_ms);
        let first = min(total, timeout_deadline_ns(started, cfg.services[service].request_timeout_ms));
        var upstream = HttpUpstreamLease { service: service, backend: backend, url_hash: url_hash,
            generation: balancer.services[service].backends[backend].generation, .. };
        let reused = !fresh_only && upstream_pool_take(pool, service, url_hash, now_unix_us(), upstream.transport, upstream.tls_ctx);
        let timeouts = UpstreamResponseTimeouts {
            first_deadline_ns: first, idle_ms: cfg.services[service].stream_idle_timeout_ms, total_deadline_ns: total,
        };
        let dial = h2_upstream_dial(cfg, service, use_tls, host, port);
        if h2_open_http_attempt(state, stream, upstream, timeouts, reused,
            cfg_str(cfg, cfg.services[service].sticky_cookie), url, copy(dial), base_path, pool.http_workers) {
            return true;
        }
        if reused { upstream_close_raw(upstream.transport, upstream.tls_ctx); }
        plan.last_status = 502;
        plan.failed_phase = HTTP_EXCHANGE_WRITE;
        if reused && !plan.managed_platform_request {
            fresh_backend = backend;
            continue;
        }
        balancer_release_ex(balancer, service, backend, false, cfg.services[service].passive_eject_ms, now_unix_us());
        if plan.managed_platform_request { break; }
        forward_eject_failed_backend(cfg, balancer, service, backend);
    }
    return false;
}

fn h2_has_next_http_route(plan: const H2HttpRequest&) -> bool {
    return !plan.using_fallback &&
        (plan.retries_started < plan.options.retries || plan.options.fallback_service >= 0);
}

fn h2_schedule_http_route(stream: H2RelayStream&, status: i32) -> bool {
    let plan: H2HttpRequest& = stream.http_request;
    if !is_retryable_upstream_status(status) || !h2_has_next_http_route(plan) { return false; }
    let now = clock_ns();
    if plan.retries_started < plan.options.retries {
        plan.retries_started++;
        let multiplier = if plan.options.fixed_interval { 1 } else { plan.retries_started };
        plan.restart_at = now + plan.options.backoff_ms * multiplier * 1000000;
    } else {
        plan.using_fallback = true;
        plan.service = plan.options.fallback_service;
        plan.restart_at = now;
    }
    return true;
}

fn h2_begin_http_route(state: H2ConnState&, stream: H2RelayStream&, cfg: GatewayConfig&,
    balancer: BalancerPool&, pool: UpstreamPool&,
) -> bool {
    let plan: H2HttpRequest& = stream.http_request;
    let service = plan.service;
    let bytes = state.request_bytes.items;
    var sticky_token: u8[>..] = [];
    if plan.options.managed_inference && plan.options.pinned_backend >= 0 {
        let cookie_name = cfg_str(cfg, cfg.services[service].sticky_cookie);
        if cookie_name.len > 0 {
            let _ = extract_cookie_value(span_slice(bytes, plan.cookie), cookie_name, sticky_token);
        }
    }
    plan.preferred_backend = if plan.options.pinned_backend >= 0 { plan.options.pinned_backend } else {
        forward_affinity_backend(cfg, balancer, service, span_slice(bytes, plan.cookie),
            span_slice(bytes, plan.affinity), sticky_token)
    };
    h2_free_request_bytes(state, plan.sticky_token);
    plan.sticky_token = h2_store_request_bytes(state, sticky_token);
    plan.attempts_left = if plan.options.pinned_backend >= 0 { 1 } else { clamp(cfg.services[service].server_count, 1, 3) };
    plan.last_status = 503;
    plan.failed_phase = HTTP_EXCHANGE_NO_BACKEND;
    plan.restart_at = 0;
    return h2_continue_http_exchange(state, stream, cfg, balancer, pool);
}

fn h2_start_http_exchange(conn: H2Connection&, service: i64, account: H2RequestAccounting, req: HttpMessage&,
    path: const u8[:], extra_req_headers: const u8[:], affinity_key: const u8[:], options: H2HttpRouteOptions,
    legacy_mcp: H2McpSigning = H2McpSigning { .. }, distributed: DistributedPlan = DistributedPlan { .. },
    deadline: i64 = 0,
) -> bool {
    var stream = H2RelayStream { id: conn.response_stream, account: account,
        request_ended: true, request_end_sent: true, response_window: conn.response_window, .. };
    if !h2_prepare_http_exchange(conn, stream, service, req, path, extra_req_headers, affinity_key,
        options, legacy_mcp, distributed, deadline) { return false; }
    h2_register_relay(conn, stream);
    return true;
}

fn h2_prepare_http_exchange(conn: H2Connection&, stream: H2RelayStream&, service: i64, req: HttpMessage&,
    path: const u8[:], extra_req_headers: const u8[:], affinity_key: const u8[:], options: H2HttpRouteOptions,
    legacy_mcp: H2McpSigning, distributed: const DistributedPlan&, deadline: i64,
) -> bool {
    stream.wakeup = relay_wakeup(conn);
    let distributed_active = distributed.prefill_url.len > 0;
    let worker_payload = if distributed_active { req.body.len } else { 0 };
    if conn.state.relay_retry_bytes + worker_payload > H2_MAX_REQUEST_BYTES { return false; }
    if !distributed_active || distributed.fallback {
        let cookie, _ = msg_header(req, "Cookie");
        var target: u8[>..] = [];
        append_upstream_http1_target(req, path, target);
        var fields: u8[>..] = [];
        append_upstream_http1_fields(req, extra_req_headers, fields);
        let retained = conn.state.relay_retry_bytes + worker_payload;
        if retained > 0 && retained + fields.len > H2_MAX_REQUEST_BYTES { return false; }
        var session = Span { .. };
        if req.platform_mcp.enabled {
            let envelope: PlatformMcpSession[>..] = [copy(req.platform_mcp)];
            let data = to_bytes(envelope);
            // Session metadata already had its own storage outside the request byte budgets.
            let stored = alloc_slice(conn.state.request_bytes, data.len);
            copy_from(stored, data);
            session = Span { off: conn.state.request_bytes.items.range_index(stored), len: data.len };
        }
        stream.http_request = H2HttpRequest { service: service,
            method: h2_store_request_bytes(conn.state, msg_str(req, req.method)),
            target: h2_store_request_bytes(conn.state, target),
            fields: h2_store_retry_bytes(conn.state, fields),
            stop_at_openai_done: req.managed_inference_request, managed_platform_request: req.managed_platform_request,
            cookie: h2_store_request_bytes(conn.state, cookie), affinity: h2_store_request_bytes(conn.state, affinity_key),
            options: options, restart_at: if distributed_active { 0 } else { clock_ns() },
            legacy_mcp: legacy_mcp, platform_mcp: session, ..
        };
    }
    if distributed_active && !h2_open_distributed_worker(conn.state, stream, distributed, req, path, options, deadline) {
        // The caller still owns the signing state when the stream could not be registered.
        stream.http_request.legacy_mcp = H2McpSigning { .. };
        h2_free_http_request(conn.state, stream.http_request);
        return false;
    }
    if distributed_active && !distributed.fallback { h2_free_mcp_signing(conn.state, legacy_mcp); }
    return true;
}

fn h2_relay_buffer_append(cs: H2ConnState&, buffer: H2RelayBuffer&, payload: const u8[:]) -> bool {
    if payload.len == 0 { return true; }
    let retained = buffer.end - buffer.start;
    let required = retained + payload.len;
    if required > H2_DEFAULT_WINDOW_SIZE { return false; }
    if buffer.start > 0 && buffer.end + payload.len > buffer.bytes.len {
        let start = buffer.bytes.off;
        let items = cs.request_bytes.items;
        items[start..start + retained].move_from(items[start + buffer.start..start + buffer.end]);
        buffer.start = 0;
        buffer.end = retained;
    }
    if required > buffer.bytes.len {
        let previous = buffer.bytes;
        let budget = H2_MAX_REQUEST_BYTES - cs.buffered_bytes + previous.len;
        if required > budget { return false; }
        let capacity = min(min(budget, H2_DEFAULT_WINDOW_SIZE), max(required, max(256, previous.len * 2)));
        let memory = if previous.len == 0 { alloc_slice(cs.request_bytes, capacity) }
            else { realloc_slice(cs.request_bytes, cs.request_bytes.items[previous.off..previous.off + previous.len], capacity) };
        buffer.bytes = Span { off: cs.request_bytes.items.range_index(memory), len: capacity };
        cs.buffered_bytes += capacity - previous.len;
    }
    let start = buffer.bytes.off;
    copy_from(cs.request_bytes.items[start + buffer.end..start + buffer.end + payload.len], payload);
    buffer.end += payload.len;
    return true;
}

fn h2_relay_buffer_pop(buffer: H2RelayBuffer&, bytes: i64) {
    buffer.start += bytes;
    if buffer.start == buffer.end {
        buffer.start = 0;
        buffer.end = 0;
    }
}

fn h2_relay_enqueue(input: channel::ByteChannel, kind: u8, flags: u8, sid: u64, body: const u8[:]) -> i32 {
    var frame: u8[>..] = [];
    frame.append(h2_frame_header(kind, flags, sid, body.len));
    frame.append(body);
    return channel::try_send(input, frame);
}

fn h2_relay_grant(input: channel::ByteChannel, sid: u64, credit: i64&) {
    if credit <= 0 { return; }
    let payload: u8[4] = [
        ((credit >> 24) & 0x7F) as! u8, ((credit >> 16) & 255) as! u8,
        ((credit >> 8) & 255) as! u8, (credit & 255) as! u8,
    ];
    if h2_relay_enqueue(input, H2_FRAME_WINDOW_UPDATE, 0, sid, payload) > 0 { credit = 0; }
}

fn h2_enqueue_upload(stream: const H2RelayStream&, kind: u8, flags: u8, sid: u64, body: const u8[:]) -> i32 {
    if stream.http_inbox == 0 { return h2_relay_enqueue(stream.input, kind, flags, sid, body); }
    var frame: u8[>..] = [];
    h2_append_wire_frame(frame, kind, flags, sid, body);
    return worker_upload_send(stream.http_inbox, frame);
}

fn h2_relay_flush_request(state: H2ConnState&, stream: H2RelayStream&) {
    h2_relay_grant(stream.input, 0, stream.response_connection_credit);
    h2_relay_grant(stream.input, 1, stream.response_stream_credit);
    let available = stream.request.end - stream.request.start;
    if available > 0 {
        let size = min(available, H2_DEFAULT_MAX_FRAME_SIZE);
        let start = stream.request.bytes.off + stream.request.start;
        let last = size == available && stream.request_ended && !stream.request_has_trailers;
        let flags: u8 = if last { H2_FLAG_END_STREAM } else { 0 };
        if h2_enqueue_upload(stream, H2_FRAME_DATA, flags, 1, state.request_bytes.items[start..start + size]) > 0 {
            h2_relay_buffer_pop(stream.request, size);
            if last { stream.request_end_sent = true; }
            if stream.grpc_ready.writer > 0 { edge_wakeup_notify(stream.grpc_ready.writer); }
        }
    } else if stream.request_ended && !stream.request_end_sent {
        let sent = if stream.request_has_trailers {
            h2_enqueue_upload(stream, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1,
                span_slice(state.request_bytes.items, stream.request_trailers))
        } else { h2_enqueue_upload(stream, H2_FRAME_DATA, H2_FLAG_END_STREAM, 1, "") };
        if sent > 0 {
            stream.request_end_sent = true;
            if stream.grpc_ready.writer > 0 { edge_wakeup_notify(stream.grpc_ready.writer); }
        }
    }
}

fn h2_relay_receive_output(t: Transport, state: H2ConnState&, stream: H2RelayStream&, wire: u8[>..]&) -> bool {
    var frame: u8[>..] = [];
    for _ in 8 {
        frame.clear();
        let received = if stream.http_inbox != 0 { worker_inbox_recv_output(stream.http_inbox, frame) }
            else { channel::try_recv(stream.output, frame) };
        if received <= 0 {
            stream.output_pending = false;
            stream.output_closed = received < 0;
            return true;
        }
        if frame.len < 9 { return false; }
        let kind = frame[3];
        let ends = (frame[4] & H2_FLAG_END_STREAM) != 0;
        let payload = frame[9..];
        if kind == H2_RELAY_UPSTREAM_READY {
            stream.upstream_ready = true;
            h2_free_grpc_request(state, stream.grpc_request);
        } else if kind == H2_FRAME_WINDOW_UPDATE {
            if frame[8] == 0 || stream.request_ended || clock_ns() >= stream.deadline { continue; }
            let inc = h2_parse_window_inc(payload);
            if inc <= 0 || !h2_relay_write_pending(t, stream, wire) ||
                !h2_send_window_update(t, stream.id, inc, stream.deadline) { return false; }
            stream.request_window += inc;
        } else if kind == H2_FRAME_HEADERS {
            if !stream.response_headers_sent {
                // Combine the header with DATA already available in this drain.
                if payload.len <= state.peer_max_frame_size {
                    let flags = H2_FLAG_END_HEADERS | (if ends { H2_FLAG_END_STREAM } else { 0 });
                    h2_append_wire_frame(wire, H2_FRAME_HEADERS, flags, stream.id, payload);
                } else {
                    // A worker can generate a gateway error after its upstream deadline.
                    let write_deadline = max(stream.deadline, clock_ns() + 50000000);
                    if !h2_write_header_block(t, stream.id, state.peer_max_frame_size, payload, ends, write_deadline) { return false; }
                }
                stream.response_headers_sent = true;
                stream.response_end_sent = ends;
                h2_free_http_request(state, stream.http_request);
                h2_free_request_bytes(state, stream.http_attempt_cookie);
                stream.http_attempt_cookie = Span { .. };
            } else {
                if state.buffered_bytes + payload.len > H2_MAX_REQUEST_BYTES { return false; }
                stream.response_trailers = h2_store_request_bytes(state, payload);
                stream.response_ending = ends;
                stream.response_has_trailers = true;
            }
        } else if kind == H2_FRAME_DATA {
            if !h2_relay_buffer_append(state, stream.response, payload) { return false; }
            stream.response_ending = ends;
        } else if kind == H2_FRAME_RST_STREAM {
            while stream.response.end > stream.response.start && min(stream.response_window, state.conn_send_window) > 0 {
                if !h2_relay_flush_response(t, state, stream, wire) { return false; }
            }
            if !h2_relay_write_pending(t, stream, wire) || !h2_write_frame(t, kind, 0, stream.id, payload) { return false; }
            stream.upstream_reset = true;
            h2_cancel_relay_stream(stream);
            return true;
        }
    }
    stream.output_pending = true;
    return true;
}

fn h2_relay_write_pending(t: Transport, stream: const H2RelayStream&, wire: u8[>..]&) -> bool {
    if wire.len == 0 { return true; }
    let write_deadline = max(stream.deadline, clock_ns() + 50000000);
    let written = h2_write_wire(t, wire, write_deadline);
    wire.clear();
    return written;
}

fn h2_relay_flush_response(t: Transport, state: H2ConnState&, stream: H2RelayStream&, wire: u8[>..]&) -> bool {
    let available = stream.response.end - stream.response.start;
    let credit = min(stream.response_window, state.conn_send_window);
    if available > 0 && credit > 0 {
        let size = min(min(available, credit), state.peer_max_frame_size);
        let end = size == available && stream.response_ending && !stream.response_has_trailers;
        let flags = if end { H2_FLAG_END_STREAM } else { 0 };
        let start = stream.response.bytes.off + stream.response.start;
        h2_append_wire_frame(wire, H2_FRAME_DATA, flags, stream.id, state.request_bytes.items[start..start + size]);
        h2_relay_buffer_pop(stream.response, size);
        state.conn_send_window -= size;
        stream.response_window -= size;
        if stream.http_inbox != 0 {
            worker_inbox_grant_credit(stream.http_inbox, size);
        } else {
            stream.response_connection_credit += size;
            stream.response_stream_credit += size;
        }
        stream.response_bytes += size;
        stream.response_end_sent = end;
        if stream.response.end == stream.response.start && stream.response_ending && !stream.response_end_sent {
            if stream.response_has_trailers {
                let tslice = span_slice(state.request_bytes.items, stream.response_trailers);
                if tslice.len <= state.peer_max_frame_size {
                    h2_append_wire_frame(wire, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, stream.id, tslice);
                    stream.response_end_sent = true;
                } else {
                    let write_deadline = max(stream.deadline, clock_ns() + 50000000);
                    if !h2_relay_write_pending(t, stream, wire) ||
                        !h2_write_header_block(t, stream.id, state.peer_max_frame_size, tslice, true, write_deadline) { return false; }
                    stream.response_end_sent = true;
                }
            } else {
                h2_append_wire_frame(wire, H2_FRAME_DATA, H2_FLAG_END_STREAM, stream.id, "");
                stream.response_end_sent = true;
            }
        }
        if !h2_relay_write_pending(t, stream, wire) { return false; }
    } else if available == 0 && stream.response_ending && !stream.response_end_sent {
        let write_deadline = max(stream.deadline, clock_ns() + 50000000);
        if !h2_relay_write_pending(t, stream, wire) { return false; }
        let sent = if stream.response_has_trailers {
            h2_write_header_block(t, stream.id, state.peer_max_frame_size,
                span_slice(state.request_bytes.items, stream.response_trailers), true, write_deadline)
        } else { h2_write_frame(t, H2_FRAME_DATA, H2_FLAG_END_STREAM, stream.id, "", write_deadline) };
        if !sent { return false; }
        stream.response_end_sent = true;
    } else {
        return h2_relay_write_pending(t, stream, wire);
    }
    return true;
}

fn h2_relay_close_input(stream: const H2RelayStream&) {
    if stream.http_inbox != 0 { worker_inbox_close_input(stream.http_inbox); }
    else { channel::close(stream.input); }
}

fn h2_cancel_relay_stream(stream: H2RelayStream&) {
    if stream.cancelled { return; }
    stream.cancelled = true;
    if stream.direct.phase != 0 {
        stream.direct.events = 0;
    }
    if stream.worker > 0 {
        h2_relay_close_input(stream);
        dial_cancel_request(stream.cancel);
    }
}

fn h2_relay_accept_data(t: Transport, state: H2ConnState&, stream: H2RelayStream&, flags: u8,
    payload: const u8[:], begin: i64, end: i64, deadline: i64,
) -> i32 {
    if stream.cancelled || stream.response_end_sent { return 1; }
    if stream.request_ended || payload.len > stream.request_window ||
        !h2_relay_buffer_append(state, stream.request, payload[begin..end]) {
        let code = if stream.request_ended { H2_ERR_STREAM_CLOSED } else { H2_ERR_FLOW_CONTROL_ERROR };
        h2_cancel_relay_stream(stream);
        return if h2_reset_stream(t, stream.id, code, deadline) { 1 } else { -1 };
    }
    stream.request_window -= payload.len;
    stream.request_ended = (flags & H2_FLAG_END_STREAM) != 0;
    let discarded = payload.len - (end - begin);
    if discarded > 0 && !stream.request_ended {
        if !h2_send_window_update(t, stream.id, discarded, deadline) { return -1; }
        stream.request_window += discarded;
    }
    return 1;
}

fn h2_relay_free_account(state: H2ConnState&, account: const H2RequestAccounting&) {
    for span in [account.method, account.path, account.client_ip, account.tenant, account.project,
        account.environment, account.operation, account.resource, account.extra_headers, account.tpm_key] {
        h2_free_request_bytes(state, span);
    }
    let inference = account.managed_inference;
    for span in [inference.budget_key, inference.pool_key, inference.gateway_id, inference.evidence, inference.target_id, inference.attempt_id] {
        h2_free_request_bytes(state, span);
    }
    h2_free_managed_inference(state, inference.replay);
    let platform = account.platform;
    for span in [platform.gateway_id, platform.request_id, platform.request_fields, platform.debit_fields] {
        h2_free_request_bytes(state, span);
    }
}

fn h2_relay_store_account(state: H2ConnState&, service: i64, route: i64, started: i64, acquired: bool,
    method: const u8[:], path: const u8[:], ip: const u8[:], tenant: const u8[:], project: const u8[:],
    environment: const u8[:], operation: const u8[:], resource: const u8[:], extra_headers: const u8[:],
) -> H2RequestAccounting {
    return H2RequestAccounting { service: service, route: route, start_us: started, concurrency_acquired: acquired,
        method: h2_store_request_bytes(state, method), path: h2_store_request_bytes(state, path),
        client_ip: h2_store_request_bytes(state, ip), tenant: h2_store_request_bytes(state, tenant),
        project: h2_store_request_bytes(state, project), environment: h2_store_request_bytes(state, environment),
        operation: h2_store_request_bytes(state, operation), resource: h2_store_request_bytes(state, resource),
        extra_headers: h2_store_request_bytes(state, extra_headers), ..
    };
}

fn http_upstream_backend_current(cfg: GatewayConfig&, balancer: BalancerPool&, upstream: HttpUpstreamLease) -> bool {
    let service = upstream.service;
    let backend = upstream.backend;
    if !(service >= 0 && service < cfg.services.len && service < balancer.services.len &&
        backend >= 0 && backend < cfg.services[service].server_count &&
        balancer.services[service].backends[backend].generation == upstream.generation) {
        return false;
    }
    let srv = cfg.services[service].servers[backend];
    let h = if srv.parsed_ok { srv.url_hash } else { fnv1a_64(cfg_str(cfg, srv.url)) };
    return h == upstream.url_hash;
}

fn finish_http_upstream(cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&,
    upstream: HttpUpstreamLease, ok: bool, keep_alive: bool, cancelled_dial: bool = false,
) {
    let service = upstream.service;
    let backend = upstream.backend;
    let current = http_upstream_backend_current(cfg, balancer, upstream);
    if current {
        if cancelled_dial { h2_abandon_backend_lease(balancer, service, backend); }
        else { balancer_release_ex(balancer, service, backend, ok, cfg.services[service].passive_eject_ms, 0); }
    }
    if current && ok && keep_alive && upstream.transport.net_fd > 0 {
        upstream.transport.ep_registered = false;
        upstream_pool_put(pool, service, upstream.url_hash, upstream.transport, upstream.tls_ctx, now_unix_us());
    } else { upstream_close_raw(upstream.transport, upstream.tls_ctx); }
}

fn h2_abandon_backend_lease(balancer: BalancerPool&, service: i64, backend: i64) {
    let state .= balancer.services[service].backends[backend];
    if state.active_conns > 0 { state.active_conns--; }
}

fn h2_relay_take_result(state: H2ConnState&, stream: H2RelayStream&, pool: UpstreamPool&) -> H2RelayResult {
    if stream.direct.phase != 0 {
        let d = stream.direct;
        h2_direct_free_bufs(state, stream.direct);
        stream.direct = H2DirectHttp { .. };
        return H2RelayResult {
            status: if d.result_done { d.result_status } else { 502 },
            ok: d.result_done && d.result_ok && !stream.cancelled,
            keep_alive: d.result_done && d.result_keep_alive && !stream.cancelled,
            failed_phase: d.result_failed_phase,
            streamed: d.streamed,
            ..
        };
    }
    if stream.worker <= 0 {
        let status = if stream.terminal_status != 0 { stream.terminal_status }
            else if stream.cancelled { 502 } else { stream.http_request.last_status };
        return H2RelayResult { status: status, .. };
    }
    h2_relay_close_input(stream);
    let slot = H2HttpWorkerSlot { id: stream.worker, inbox: stream.http_inbox };
    var result = H2RelayResult { .. };
    if slot.inbox == 0 {
        let _ = thread_wait(stream.worker);
        let completed, _ = channel::try_recv(stream.result);
        result = completed;
    } else {
        let finished = (worker_inbox_events(slot.inbox) & H2_WORKER_COMPLETE) != 0;
        // A closing session can still own an in-flight job. Join it before taking the result.
        if !finished { h2_join_http_worker(slot); }
        var raw: u8[>..] = [];
        if worker_inbox_take_result(slot.inbox, raw) {
            let envelope, decoded = from_bytes<H2RelayResult[>..]>(raw);
            if decoded && envelope.len == 1 { result = envelope[0]; }
        }
        if finished { h2_return_http_worker(pool.http_workers, slot); }
        else { worker_inbox_free(slot.inbox); }
    }
    stream.http_inbox = 0;
    if stream.http_request.service >= 0 {
        stream.http_upstream.transport = result.transport;
        stream.http_upstream.tls_ctx = result.tls_ctx;
    }
    h2_relay_release_handles(stream);
    stream.worker = 0;
    return result;
}

fn h2_http_attempt_cookie(state: H2ConnState&, stream: H2RelayStream&, retain: bool) {
    let cookie = stream.http_attempt_cookie;
    if cookie.len > 0 && retain {
        let plan: H2HttpRequest& = stream.http_request;
        let bytes = state.request_bytes.items;
        var additions: u8[>..] = [];
        additions.append(span_slice(bytes, plan.response_additions));
        additions.append(span_slice(bytes, cookie));
        h2_free_request_bytes(state, plan.response_additions);
        plan.response_additions = h2_store_request_bytes(state, additions);
    }
    h2_free_request_bytes(state, cookie);
    stream.http_attempt_cookie = Span { .. };
}

fn h2_complete_http_route(t: Transport, state: H2ConnState&, stream: H2RelayStream&, cfg: GatewayConfig&) -> bool {
    let plan: H2HttpRequest& = stream.http_request;
    if h2_schedule_http_route(stream, plan.last_status) { return true; }

    var response = HttpMessage { .. };
    set_json_msg(response, plan.last_status, forward_error_body(plan.last_status, plan.failed_phase));
    var extra_headers: u8[>..] = [];
    extra_headers.append(span_slice(state.request_bytes.items, plan.response_additions));
    if plan.using_fallback { extra_headers.append(H2_HTTP_FALLBACK_HEADER); }
    if plan.options.compression > 0 {
        stream.terminal_body_usage = compress_response_with_encoding(response, plan.options.compression,
            plan.options.compression_min, plan.options.compression_level, extra_headers);
    }
    h2_free_http_request(state, plan);
    return h2_queue_exchange_error(t, state, stream, response, cfg.services[plan.service].request_timeout_ms, extra_headers);
}

fn h2_finish_http_retry_response(t: Transport, state: H2ConnState&, stream: H2RelayStream&, cfg: GatewayConfig&,
    balancer: BalancerPool&, pool: UpstreamPool&, stats: GatewayRuntimeStats&, result: H2RelayResult,
) -> bool {
    h2_http_attempt_cookie(state, stream, true);
    if stream.http_reused { stats.upstream_pool_hits += 1; }
    finish_http_upstream(cfg, balancer, pool, stream.http_upstream, true, result.keep_alive);
    stream.http_upstream = HttpUpstreamLease { .. };
    stream.http_request.last_status = result.status;
    // A worker withholds a response only when another route attempt is available.
    return h2_complete_http_route(t, state, stream, cfg);
}

fn h2_retry_http_exchange(t: Transport, state: H2ConnState&, stream: H2RelayStream&, cfg: GatewayConfig&,
    balancer: BalancerPool&, pool: UpstreamPool&, result: H2RelayResult,
) -> bool {
    h2_http_attempt_cookie(state, stream, false);
    let upstream = stream.http_upstream;
    let plan: H2HttpRequest& = stream.http_request;
    let current = http_upstream_backend_current(cfg, balancer, upstream);
    let before_write = result.failed_phase == UPSTREAM_EXCHANGE_CONNECT;
    let replay_safe = before_write || is_idempotent_http_method(span_slice(state.request_bytes.items, plan.method));
    let can_retry = replay_safe && !plan.options.managed_inference &&
        (!plan.managed_platform_request || (!stream.http_reused && before_write));
    let same_backend = current && can_retry && stream.http_reused && result.status != 504;
    if same_backend {
        // A stale idle socket does not release or penalize the backend lease.
        upstream_close_raw(upstream.transport, upstream.tls_ctx);
    } else {
        finish_http_upstream(cfg, balancer, pool, upstream, false, false);
        if current && can_retry {
            forward_eject_failed_backend(cfg, balancer, upstream.service, upstream.backend);
        }
    }
    stream.http_upstream = HttpUpstreamLease { .. };
    plan.last_status = result.status;
    plan.failed_phase = result.failed_phase;
    if can_retry &&
        h2_continue_http_exchange(state, stream, cfg, balancer, pool, if same_backend { upstream.backend } else { -1 }) {
        return true;
    }

    return h2_complete_http_route(t, state, stream, cfg);
}

fn h2_retry_grpc_connect(idle: channel::Channel<H2HttpWorkerSlot>, t: Transport, state: H2ConnState&, stream: H2RelayStream&,
    cfg: GatewayConfig&, balancer: BalancerPool&, result: H2RelayResult,
) -> bool {
    let service = stream.account.service;
    if h2_grpc_backend_current(cfg, balancer, stream) {
        h2_grpc_fail_backend(cfg, balancer, service, stream.backend);
    }
    stream.backend = -1;
    var response = HttpMessage { .. };
    var status: i32 = 503;
    if result.status == 504 {
        grpc_upstream_timeout(response, status);
    } else if h2_continue_grpc_connect(idle, state, stream, cfg, balancer, response, status) {
        return true;
    }
    h2_free_grpc_request(state, stream.grpc_request);
    return h2_queue_exchange_error(t, state, stream, response, cfg.services[service].request_timeout_ms);
}

fn h2_queue_exchange_error(t: Transport, state: H2ConnState&, stream: H2RelayStream&, response: HttpMessage&,
    timeout_ms: i64, additions: const u8[:] = "",
) -> bool {
    stream.terminal_status = response.status_code;
    var extra_headers: u8[>..] = [];
    extra_headers.append(span_slice(state.request_bytes.items, stream.account.extra_headers));
    extra_headers.append(additions);
    var headers: u8[>..] = [];
    let head = bytes_eq(span_slice(state.request_bytes.items, stream.account.method), "HEAD");
    hpack_encode_response(response, extra_headers, headers, !head);
    if !head && !h2_relay_buffer_append(state, stream.response, msg_str(response, response.body)) { return false; }
    stream.deadline = timeout_deadline_ns(clock_ns(), timeout_ms);
    if !h2_write_header_block(t, stream.id, state.peer_max_frame_size, headers, head, stream.deadline) { return false; }
    stream.response_headers_sent = true;
    stream.response_end_sent = head;
    stream.response_ending = true;
    return true;
}

fn h2_relay_finish(conn: H2Connection&, slot: i64, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&,
    pool: UpstreamPool&, result: H2RelayResult,
) {
    let stream: H2RelayStream& = conn.relay_streams[slot];
    let account: const H2RequestAccounting& = stream.account;
    let bytes = conn.state.request_bytes.items;
    let ok = result.ok && !stream.cancelled;
    // Downstream cancellation frees a lease. Treat only an origin reset as
    // an upstream failure, even when a client cancels after receiving headers.
    let abandoned = stream.cancelled && !stream.upstream_reset;
    let is_http = stream.http_request.service >= 0;
    if is_http {
        if stream.http_upstream.service >= 0 {
            if stream.http_reused && (result.ok || stream.response_headers_sent) { stats.upstream_pool_hits += 1; }
            finish_http_upstream(cfg, balancer, pool, stream.http_upstream, ok, result.keep_alive, abandoned);
        }
    } else if h2_grpc_backend_current(cfg, balancer, stream) {
        if abandoned { h2_abandon_backend_lease(balancer, account.service, stream.backend); }
        else { balancer_release(balancer, account.service, stream.backend, ok); }
    }
    if !abandoned && account.circuit_breaker >= 0 {
        let name = cfg_str(cfg, cfg.middlewares[account.circuit_breaker].name);
        cb_record_outcome(mw_state, name, result.status < 500, account.circuit_threshold,
            account.circuit_recovery_ms, now_unix_us());
    }
    let bytes_sent = if stream.terminal_status != 0 && !stream.terminal_body_usage { 0 } else { stream.response_bytes };
    let disconnected = stream.cancelled || (result.streamed && !result.ok);
    if account.platform.gateway_id.len > 0 {
        let platform = account.platform;
        let outcome = platform_completion_outcome(disconnected, result.status);
        if !platform_commit_usage(mw_state.rl_db, span_slice(bytes, platform.gateway_id),
            span_slice(bytes, platform.request_id), span_slice(bytes, platform.request_fields),
            span_slice(bytes, platform.debit_fields), 0, outcome, result.status, bytes_sent) {
            write_stderr("kgateway: failed committing platform usage terminal\n");
        }
        stats.proxied_requests++;
        stats_record_response(stats, result.status, now_unix_us() - account.start_us);
    } else if account.managed_inference.active {
        let inference = account.managed_inference;
        let managed_disconnected = if result.failed_power_stream { stream.cancelled && !stream.upstream_reset } else { disconnected };
        let actual = managed_inference_record_completion(mw_state, stats,
            span_slice(bytes, inference.gateway_id), span_slice(bytes, inference.evidence),
            span_slice(bytes, inference.target_id), span_slice(bytes, inference.attempt_id),
            account.start_us, result.status, result.status, managed_disconnected,
            result.usage_found, result.prompt_tokens, result.completion_tokens, result.failed_power_stream, inference.attempt_started);
        inference_settle(mw_state, span_slice(bytes, inference.budget_key), inference.grant, inference.reservation, actual);
        if inference.pool_key.len > 0 { inference_pool_release(mw_state, span_slice(bytes, inference.pool_key)); }
        if inference.prefill >= 0 { h2_abandon_backend_lease(balancer, account.service, inference.prefill); }
        if inference.decode >= 0 { h2_abandon_backend_lease(balancer, account.service, inference.decode); }
    } else {
        settle_maas_tokens(mw_state, stats, span_slice(bytes, account.tpm_key), account.tpm_reserved, result.status,
            result.prompt_tokens, result.completion_tokens, account.tpm_at);
        record_relay_outcome(cfg, mw_state, spool, stats, cfg_str(cfg, cfg.services[account.service].name),
            cfg_str(cfg, cfg.routers[account.route].name), account.start_us,
            account.concurrency_acquired, result.status, bytes_sent, ok, span_slice(bytes, account.method),
            span_slice(bytes, account.path), span_slice(bytes, account.client_ip), span_slice(bytes, account.tenant),
            span_slice(bytes, account.project), span_slice(bytes, account.environment), span_slice(bytes, account.operation),
            span_slice(bytes, account.resource), span_slice(bytes, account.extra_headers), result.prompt_tokens, result.completion_tokens);
        if account.inference_pool_service >= 0 {
            inference_pool_release(mw_state, cfg_str(cfg, cfg.services[account.inference_pool_service].name));
        }
    }
    h2_relay_free_account(conn.state, account);
    h2_release_distributed_bytes(conn.state, conn.relay_streams[slot]);
    h2_direct_free_bufs(conn.state, conn.relay_streams[slot].direct);
    h2_free_http_request(conn.state, conn.relay_streams[slot].http_request);
    h2_free_request_bytes(conn.state, stream.http_attempt_cookie);
    h2_free_grpc_request(conn.state, conn.relay_streams[slot].grpc_request);
    h2_free_request_bytes(conn.state, stream.request.bytes);
    h2_free_request_bytes(conn.state, stream.request_trailers);
    h2_free_request_bytes(conn.state, stream.response.bytes);
    h2_free_request_bytes(conn.state, stream.response_trailers);
    conn.relay_streams[slot] = H2RelayStream { .. };
    conn.relay_count--;
}

fn h2_direct_http_drive(t: Transport, state: H2ConnState&, stream: H2RelayStream&,
    wire: u8[>..]&, wire_deadline: i64&, resp: HttpMessage&,
) -> bool {
    let direct: H2DirectHttp& = stream.direct;
    let fd = stream.http_upstream.transport.net_fd;
    let drain = stream_drain_deadline();
    let first = if drain > 0 { min(drain, direct.timeouts.first_deadline_ns) } else { direct.timeouts.first_deadline_ns };

    if direct.phase == H2_DIRECT_WRITE {
        if clock_ns() >= first {
            h2_direct_fail(state, direct, 504, HTTP_EXCHANGE_WRITE);
            return true;
        }
        let send_slice = span_slice(state.request_bytes.items, direct.send);
        let n = net_write_some(fd, send_slice[direct.written..]);
        if n > 0 {
            direct.written += n;
            if direct.written < direct.send.len {
                direct.events = 2;
                return true;
            }
            h2_free_request_bytes(state, direct.send);
            direct.send = Span { .. };
            direct.written = 0;
            direct.phase = H2_DIRECT_HEADERS;
            direct.events = 1;
            return true;
        } else if n == -2 || n == -3 || n == 0 {
            direct.events = 2;
            return true;
        } else {
            h2_direct_fail(state, direct, 502, HTTP_EXCHANGE_WRITE);
            return true;
        }
    }

    var tmp: u8[>..] = [];
    var loaded_wire = false;
    if direct.phase == H2_DIRECT_HEADERS {
        if clock_ns() >= first {
            h2_direct_fail(state, direct, 504, HTTP_EXCHANGE_READ);
            return true;
        }
        if direct.wire.len > 0 {
            tmp.append(span_slice(state.request_bytes.items, direct.wire));
            loaded_wire = true;
        }
        let n = net_read_some(fd, tmp, 16384);
        if n == -2 || n == -3 {
            if n == -2 { tcp_quick_ack(fd); }
            direct.events = 1;
            return true;
        }
        if n <= 0 {
            h2_direct_fail(state, direct, 502, HTTP_EXCHANGE_READ);
            return true;
        }
        msg_reset(resp);
        let offset = take_http_response_head(tmp, resp);
        if offset < 0 {
            h2_direct_fail(state, direct, 502, HTTP_EXCHANGE_READ);
            return true;
        }
        if offset == 0 {
            h2_direct_set_wire(state, direct, tmp);
            direct.events = 1;
            return true;
        }
        let no_body = direct.head_only || resp.status_code == 204 || resp.status_code == 304;
        let initial = tmp.len - offset;
        let complete = no_body ||
            (!resp.is_chunked && resp.content_length >= 0 && initial >= resp.content_length && resp.content_length <= H2_DEFAULT_WINDOW_SIZE);
        var hblock: u8[>..] = [];
        let extra_hdrs = span_slice(state.request_bytes.items, direct.extra_hdrs);
        if complete {
            let body_len = if no_body { 0 } else { resp.content_length };
            let keep_alive = resp.status_code != 101 && resp.keep_alive &&
                (if no_body { initial == 0 } else { initial == resp.content_length });
            hpack_encode_response(resp, extra_hdrs, hblock, !no_body,
                if resp.status_code == 204 { -1 } else { resp.content_length });
            let empty_body = body_len == 0;
            if hblock.len <= state.peer_max_frame_size {
                let hflags = H2_FLAG_END_HEADERS | (if empty_body { H2_FLAG_END_STREAM } else { 0 });
                h2_append_wire_frame(wire, H2_FRAME_HEADERS, hflags, stream.id, hblock);
                wire_deadline = max(wire_deadline, stream.deadline);
            } else {
                let write_deadline = max(stream.deadline, clock_ns() + 50000000);
                if !h2_relay_write_pending(t, stream, wire) ||
                    !h2_write_header_block(t, stream.id, state.peer_max_frame_size, hblock, empty_body, write_deadline) {
                    return false;
                }
            }
            stream.response_headers_sent = true;
            if empty_body {
                stream.response_end_sent = true;
            } else {
                let body_slice = tmp[offset..offset + body_len];
                let credit = min(stream.response_window, state.conn_send_window);
                if body_len <= credit && body_len <= state.peer_max_frame_size {
                    h2_append_wire_frame(wire, H2_FRAME_DATA, H2_FLAG_END_STREAM, stream.id, body_slice);
                    wire_deadline = max(wire_deadline, stream.deadline);
                    state.conn_send_window -= body_len;
                    stream.response_window -= body_len;
                    stream.response_bytes += body_len;
                    stream.response_end_sent = true;
                } else {
                    if !h2_relay_buffer_append(state, stream.response, body_slice) { return false; }
                    stream.response_ending = true;
                }
            }
            h2_free_http_request(state, stream.http_request);
            h2_free_request_bytes(state, stream.http_attempt_cookie);
            stream.http_attempt_cookie = Span { .. };
            h2_direct_free_bufs(state, direct);
            direct.phase = H2_DIRECT_DONE;
            direct.events = 0;
            direct.result_status = resp.status_code;
            direct.result_ok = true;
            direct.result_keep_alive = keep_alive;
            direct.result_done = true;
            return true;
        }
        let has_cl = !resp.is_chunked && resp.content_length >= 0;
        hpack_encode_response(resp, extra_hdrs, hblock, has_cl, if has_cl { resp.content_length } else { -1 });
        if hblock.len <= state.peer_max_frame_size {
            h2_append_wire_frame(wire, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, stream.id, hblock);
            wire_deadline = max(wire_deadline, stream.deadline);
        } else {
            let write_deadline = max(stream.deadline, clock_ns() + 50000000);
            if !h2_relay_write_pending(t, stream, wire) ||
                !h2_write_header_block(t, stream.id, state.peer_max_frame_size, hblock, false, write_deadline) {
                return false;
            }
        }
        stream.response_headers_sent = true;
        h2_free_http_request(state, stream.http_request);
        h2_free_request_bytes(state, stream.http_attempt_cookie);
        stream.http_attempt_cookie = Span { .. };
        h2_free_request_bytes(state, direct.extra_hdrs);
        direct.extra_hdrs = Span { .. };
        h2_free_request_bytes(state, direct.wire);
        direct.wire = Span { .. };
        direct.body = StreamBodyDecoder {
            offset: offset,
            remaining: if resp.is_chunked { 0 } else { resp.content_length },
            chunked: resp.is_chunked,
            buffered: false,
            ..
        };
        direct.streamed = true;
        direct.result_status = resp.status_code;
        direct.result_keep_alive = resp.status_code != 101 && stream_body_reusable(resp);
        direct.idle_deadline = timeout_deadline_ns(clock_ns(), direct.timeouts.idle_ms);
        direct.phase = H2_DIRECT_BODY;
        loaded_wire = true;
    }

    if direct.phase == H2_DIRECT_BODY {
        if !loaded_wire && direct.wire.len > 0 {
            tmp.append(span_slice(state.request_bytes.items, direct.wire));
            h2_free_request_bytes(state, direct.wire);
            direct.wire = Span { .. };
        }
        let total = if drain > 0 { min(drain, direct.timeouts.total_deadline_ns) } else { direct.timeouts.total_deadline_ns };
        for _ in 8 {
            if clock_ns() >= total {
                h2_direct_fail(state, direct, 504, HTTP_EXCHANGE_READ);
                return true;
            }
            var decoded = Span { .. };
            let step = stream_body_next(direct.body, tmp, direct.eof, decoded);
            if step == STREAM_BODY_DATA {
                if !h2_relay_buffer_append(state, stream.response, span_slice(tmp, decoded)) {
                    h2_direct_fail(state, direct, 502, HTTP_EXCHANGE_READ);
                    return true;
                }
                continue;
            }
            if step == STREAM_BODY_END {
                if direct.body.offset != tmp.len { direct.result_keep_alive = false; }
                stream.response_ending = true;
                direct.phase = H2_DIRECT_DONE;
                direct.events = 0;
                direct.result_ok = true;
                direct.result_done = true;
                return true;
            }
            if step < 0 {
                h2_direct_fail(state, direct, 502, HTTP_EXCHANGE_READ);
                return true;
            }
            stream_body_compact(direct.body, tmp);
            let free_resp = H2_DEFAULT_WINDOW_SIZE - (stream.response.end - stream.response.start);
            let read_cap = min(16384, free_resp - tmp.len);
            if read_cap <= 0 {
                if tmp.len > 0 { h2_direct_set_wire(state, direct, tmp); }
                direct.events = 0;
                return true;
            }
            if clock_ns() >= min(total, direct.idle_deadline) {
                h2_direct_fail(state, direct, 504, HTTP_EXCHANGE_READ);
                return true;
            }
            let n = net_read_some(fd, tmp, read_cap);
            if n > 0 {
                direct.idle_deadline = timeout_deadline_ns(clock_ns(), direct.timeouts.idle_ms);
                continue;
            }
            if n == 0 {
                direct.eof = true;
                continue;
            }
            if n == -2 || n == -3 {
                if n == -2 { tcp_quick_ack(fd); }
                if tmp.len > 0 { h2_direct_set_wire(state, direct, tmp); }
                direct.events = 1;
                return true;
            }
            h2_direct_fail(state, direct, 502, HTTP_EXCHANGE_READ);
            return true;
        }
        stream_body_compact(direct.body, tmp);
        if tmp.len > 0 { h2_direct_set_wire(state, direct, tmp); }
        direct.events = 1;
    }
    return true;
}

fn h2_relay_drive_with_resp(t: Transport, conn: H2Connection&, resp: HttpMessage&, direct_ready_mask: u64 = 0xffffffffffffffff,
    dg: H2DirectGrpc? = null, dg_read_ready: bool = true,
) -> bool {
    var wire: u8[>..] = [];
    var wire_deadline: i64 = 0;
    if dg && (dg.active_count > 0 || dg.dial.worker > 0 || (dg.fd > 0 && dg_read_ready)) {
        if !h2_direct_grpc_drive(t, conn, dg, wire, wire_deadline, dg_read_ready) { return false; }
    }
    for i in conn.relay_streams.len {
        let stream: H2RelayStream& = conn.relay_streams[i];
        if stream.id == 0 || stream.cancelled || stream.response_end_sent { continue; }
        if stream.direct_grpc_slot >= 0 || stream.direct_grpc_pending {
            // Driven via dg above; flush any buffered DATA/trailers below.
        } else if stream.direct.phase != 0 {
            let ready_bit = i >= 64 || ((direct_ready_mask >> (i as u64)) & 1) != 0 || stream.direct.events == 0;
            if ready_bit && !stream.direct.result_done && !h2_direct_http_drive(t, conn.state, stream, wire, wire_deadline, resp) {
                return false;
            }
        } else if stream.worker > 0 {
            if stream.upstream_ready && (stream.http_inbox == 0 || !stream.request_end_sent) { h2_relay_flush_request(conn.state, stream); }
            if (stream.http_inbox == 0 || worker_inbox_take_output(stream.http_inbox) || stream.output_pending) &&
                !h2_relay_receive_output(t, conn.state, stream, wire) { return false; }
        }
        if !stream.cancelled && stream.response.end > stream.response.start &&
            min(stream.response_window, conn.state.conn_send_window) <= 0 && clock_ns() >= stream.deadline {
            if !h2_relay_write_pending(t, stream, wire) || !h2_reset_stream(t, stream.id, H2_ERR_INTERNAL_ERROR) { return false; }
            h2_cancel_relay_stream(stream);
        }
        if !stream.cancelled && !stream.response_end_sent &&
            !h2_relay_flush_response(t, conn.state, stream, wire) { return false; }
        if wire.len >= 4096 {
            let d = max(wire_deadline, clock_ns() + 50000000);
            if !h2_write_wire(t, wire, d) { return false; }
            wire.clear();
            wire_deadline = 0;
        }
    }
    if wire.len > 0 {
        let d = max(wire_deadline, clock_ns() + 50000000);
        if !h2_write_wire(t, wire, d) { return false; }
        wire.clear();
    }
    return true;
}

fn h2_relay_drive(t: Transport, conn: H2Connection&) -> bool {
    var resp = HttpMessage { .. };
    return h2_relay_drive_with_resp(t, conn, resp);
}

fn h2_relay_output_lost(stream: const H2RelayStream&, dg: H2DirectGrpc? = null) -> bool {
    if stream.direct_grpc_slot >= 0 {
        if !dg { return true; }
        let dslot = stream.direct_grpc_slot;
        if dslot >= dg.streams.len || !dg.streams[dslot].active { return true; }
        let ds = dg.streams[dslot];
        return ds.done && !ds.ok;
    }
    if stream.direct.phase != 0 { return stream.direct.result_done && !stream.direct.result_ok; }
    if stream.worker <= 0 || stream.response_ending { return false; }
    return if stream.http_inbox != 0 { stream.output_closed }
        else { channel::is_closed(stream.output) && channel::len(stream.output) == 0 };
}

fn h2_relay_runnable(conn: H2Connection&, dg: H2DirectGrpc? = null) -> bool {
    if dg && dg.dial.worker > 0 && channel::is_closed(dg.dial.result) { return true; }
    for stream in conn.relay_streams {
        if stream.id == 0 { continue; }
        if stream.direct_grpc_pending {
            if dg && h2_grpc_wait_settings(dg, stream) { continue; }
            return true;
        }
        if !stream.cancelled && stream.http_request.restart_at > 0 && clock_ns() >= stream.http_request.restart_at { return true; }
        if stream.direct_grpc_slot >= 0 {
            if stream.cancelled || !dg { return true; }
            let dslot = stream.direct_grpc_slot;
            if dslot >= dg.streams.len || !dg.streams[dslot].active { return true; }
            let ds = dg.streams[dslot];
            if ds.done && (stream.response_end_sent || !ds.ok) { return true; }
            if !stream.response_end_sent {
                let has_data = stream.response.end > stream.response.start;
                if (has_data && min(conn.state.conn_send_window, stream.response_window) > 0) ||
                    (!has_data && stream.response_ending) { return true; }
                if stream.response_connection_credit > 0 || stream.response_stream_credit > 0 { return true; }
            }
            if !ds.done && dg.fd > 0 && dg.received_settings && !ds.body_sent {
                let pending_data = ds.send_off < ds.send_body.len || stream.request.end > stream.request.start;
                if (pending_data && min(dg.conn_send_window, ds.stream_send_window) > 0) ||
                    (!pending_data && stream.request_ended && !stream.request_end_sent) { return true; }
            }
            continue;
        }
        if stream.direct.phase != 0 {
            if stream.cancelled { return true; }
            if stream.direct.result_done && (stream.response_end_sent || !stream.direct.result_ok) { return true; }
            if !stream.response_end_sent {
                let has_data = stream.response.end > stream.response.start;
                if (has_data && min(conn.state.conn_send_window, stream.response_window) > 0) ||
                    (!has_data && stream.response_ending) { return true; }
                if stream.direct.phase == H2_DIRECT_BODY && stream.direct.events == 0 &&
                    (H2_DEFAULT_WINDOW_SIZE - (stream.response.end - stream.response.start) - stream.direct.wire.len > 0) {
                    return true;
                }
            }
            continue;
        }
        let events = if stream.http_inbox != 0 { worker_inbox_events(stream.http_inbox) } else { 0 };
        // Revisit completion even if the wakeup was drained before completion was published.
        if (events & H2_WORKER_COMPLETING) != 0 &&
            (stream.cancelled || stream.response_end_sent || h2_relay_output_lost(stream, dg)) { return true; }
        if stream.cancelled || stream.response_end_sent { continue; }
        if stream.http_inbox != 0 {
            if stream.output_pending || (events & H2_WORKER_OUTPUT) != 0 { return true; }
        } else if stream.worker > 0 && channel::len(stream.output) > 0 { return true; }
        let has_data = stream.response.end > stream.response.start;
        if (has_data && min(conn.state.conn_send_window, stream.response_window) > 0) ||
            (!has_data && stream.response_ending) { return true; }
        if stream.worker <= 0 || !stream.upstream_ready { continue; }
        let pending_input = stream.request.end > stream.request.start ||
            (stream.request_ended && !stream.request_end_sent) ||
            stream.response_connection_credit > 0 || stream.response_stream_credit > 0;
        if stream.http_inbox != 0 {
            if pending_input && worker_upload_writable(stream.http_inbox) { return true; }
            continue;
        }
        if pending_input && !channel::is_closed(stream.input) &&
            channel::len(stream.input) < channel::capacity(stream.input) { return true; }
    }
    return false;
}

fn h2_relay_next_wake(conn: H2Connection&, dg: H2DirectGrpc? = null) -> i64 {
    let now = clock_ns();
    var next: i64 = 9223372036854775807;
    for stream in conn.relay_streams {
        if stream.id == 0 || stream.cancelled { continue; }
        if stream.admission.forwarding.phase != 0 {
            let admission = stream.admission;
            let poll_at = if admission.next_poll > now { admission.next_poll } else { now + 2000000 };
            next = min(next, min(poll_at, admission.deadline));
        } else if stream.http_request.restart_at > 0 {
            next = min(next, stream.http_request.restart_at);
        } else if stream.direct_grpc_pending {
            next = min(next, stream.grpc_request.first_deadline);
        } else if stream.direct_grpc_slot >= 0 {
            var d = stream.deadline;
            if dg && stream.direct_grpc_slot < dg.streams.len && dg.streams[stream.direct_grpc_slot].active {
                let ds = dg.streams[stream.direct_grpc_slot];
                if !ds.got_headers && ds.first_deadline > 0 { d = min(d, ds.first_deadline); }
                else if ds.got_headers && ds.idle_ms > 0 && ds.idle_deadline > 0 { d = min(d, ds.idle_deadline); }
            }
            next = min(next, d);
        } else if stream.direct.phase != 0 && !stream.direct.result_done {
            if stream.direct.phase == H2_DIRECT_BODY {
                next = min(next, min(stream.direct.timeouts.total_deadline_ns, stream.direct.idle_deadline));
            } else {
                next = min(next, stream.direct.timeouts.first_deadline_ns);
            }
        } else if stream.response.end > stream.response.start &&
            min(conn.state.conn_send_window, stream.response_window) <= 0 {
            next = min(next, stream.deadline);
        }
    }
    return if next == 9223372036854775807 { 0 } else { next };
}

fn h2_resume_managed_inference(t: Transport, conn: H2Connection&, stream: H2RelayStream&, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw: MiddlewareState&, pool: UpstreamPool&, result: H2RelayResult,
) -> bool {
    if stream.http_upstream.service >= 0 {
        finish_http_upstream(cfg, balancer, pool, stream.http_upstream, false, false);
        stream.http_upstream = HttpUpstreamLease { .. };
    }
    let state = conn.state;
    let inference: ManagedInferenceRelayAccounting& = stream.account.managed_inference;
    managed_inference_release_pair(balancer, ManagedInferenceAttempt { service: stream.account.service,
        prefill: inference.prefill, decode: inference.decode, .. });
    inference.prefill = -1;
    inference.decode = -1;
    if inference.replay.active && h2_try_next_managed_inference(conn, stream, cfg, balancer, mw) { return true; }
    var response = HttpMessage { .. };
    let status = if stream.terminal_status != 0 || result.status == 502 { 503 } else { result.status };
    if result.power { power_error_response(response, status); }
    else { set_json_msg(response, status, forward_error_body(status, result.failed_phase)); }
    return h2_queue_exchange_error(t, state, stream, response, cfg.services[stream.account.service].request_timeout_ms);
}

fn h2_try_next_managed_inference(conn: H2Connection&, stream: H2RelayStream&, cfg: GatewayConfig&,
    balancer: BalancerPool&, mw: MiddlewareState&,
) -> bool {
    let state = conn.state;
    let inference: ManagedInferenceRelayAccounting& = stream.account.managed_inference;
    let replay = inference.replay;
    let bytes = state.request_bytes.items;
    let request_id = span_slice(bytes, replay.request_id);
    let cache_key = span_slice(bytes, replay.cache_key);
    var req = HttpMessage { .. };
    h2_restore_managed_inference(state, replay, req);
    var selection = replay.selection;
    let next = managed_inference_select(cfg, balancer, mw, selection, req, request_id, cache_key);
    var attempt_id: u8[>..] = [];
    if next.target < 0 || !uuid_v4(attempt_id) { return false; }
    let target = cfg.managed_inference_targets[next.target];
    let target_id = cfg_str(cfg, target.id);
    var routed: u8[>..] = [];
    if !managed_inference_routed_body(msg_str(req, req.body), cfg_str(cfg, target.upstream_model), cache_key, routed) ||
        !managed_inference_take_pair(cfg, balancer, next) { return false; }
    let boundary = now_unix_us();
    if !managed_inference_usage_next(mw.rl_db, span_slice(bytes, inference.gateway_id), span_slice(bytes, inference.evidence),
        span_slice(bytes, inference.target_id), span_slice(bytes, inference.attempt_id),
        max(0, (boundary - inference.attempt_started) / 1000), target_id, attempt_id) {
        managed_inference_release_pair(balancer, next);
        return false;
    }

    let model = cfg.managed_inference_models[selection.model];
    let distribution = managed_power_plan(cfg, next.service, next.prefill, next.decode, model, attempt_id,
        replay.requested_stream, span_slice(bytes, replay.power_key));
    var headers: u8[>..] = [];
    managed_inference_attempt_headers(request_id, attempt_id, headers);
    var path: u8[>..] = [];
    path.append(msg_str(req, req.path));
    req.body = arena_push(req.buf, routed);
    h2_free_http_request(state, stream.http_request);
    h2_free_request_bytes(state, stream.http_attempt_cookie);
    h2_free_request_bytes(state, inference.target_id);
    h2_free_request_bytes(state, inference.attempt_id);
    var account = stream.account;
    account.service = next.service;
    account.managed_inference.target_id = h2_store_request_bytes(state, target_id);
    account.managed_inference.attempt_id = h2_store_request_bytes(state, attempt_id);
    account.managed_inference.attempt_started = boundary;
    account.managed_inference.prefill = next.prefill;
    account.managed_inference.decode = next.decode;
    account.managed_inference.replay.selection = selection;
    stream = H2RelayStream { id: stream.id, account: account, request_ended: true, request_end_sent: true,
        response_window: stream.response_window, .. };
    if !h2_prepare_http_exchange(conn, stream, next.service, req, path, headers, "",
        H2HttpRouteOptions { relay_http_body: false, meter_tokens: true, pinned_backend: next.backend, managed_inference: true, .. },
        H2McpSigning { .. }, distribution, timeout_deadline_ns(clock_ns(), distribution.timeout_ms)) {
        stream.terminal_status = 503;
        return false;
    }
    return true;
}

fn h2_relay_reap(t: Transport, conn: H2Connection&, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, pool: UpstreamPool&,
    dg: H2DirectGrpc? = null,
) -> bool {
    for i in conn.relay_streams.len {
        let stream: H2RelayStream& = conn.relay_streams[i];
        if stream.id == 0 || stream.admission.forwarding.phase != 0 || stream.direct_grpc_pending { continue; }
        if !stream.cancelled && stream.http_request.restart_at > 0 {
            if clock_ns() < stream.http_request.restart_at { continue; }
            if box_refresh_backends(cfg, balancer, mw_state.rl_db, stream.http_request.service) { upstream_pool_close_all(pool); }
            if !h2_begin_http_route(conn.state, stream, cfg, balancer, pool) &&
                !h2_complete_http_route(t, conn.state, stream, cfg) { return false; }
            continue;
        }
        let output_lost = h2_relay_output_lost(stream, dg);
        if !stream.cancelled && !stream.response_end_sent && !output_lost { continue; }
        // The downstream stream can end while a worker still has upstream cleanup to finish.
        if stream.direct_grpc_slot >= 0 {
            let dslot = stream.direct_grpc_slot;
            if !stream.cancelled && dg && dslot < dg.streams.len && dg.streams[dslot].active &&
                !dg.streams[dslot].done { continue; }
        } else if stream.direct.phase != 0 {
            if !stream.cancelled && !stream.direct.result_done { continue; }
        } else if stream.http_inbox != 0 {
            if (worker_inbox_events(stream.http_inbox) & H2_WORKER_COMPLETE) == 0 { continue; }
        } else if stream.worker > 0 && !channel::is_closed(stream.result) { continue; }
        let was_direct_grpc = stream.direct_grpc_slot >= 0;
        let reset_code = if was_direct_grpc && dg && stream.direct_grpc_slot < dg.streams.len {
            dg.streams[stream.direct_grpc_slot].reset_code
        } else { 0 };
        let result = if was_direct_grpc && dg { h2_direct_grpc_take_result(conn, dg, stream) }
            else { h2_relay_take_result(conn.state, stream, pool) };
        h2_release_distributed_bytes(conn.state, stream);
        if output_lost && !stream.cancelled && !stream.response_headers_sent {
            if result.managed_retryable {
                if !h2_resume_managed_inference(t, conn, stream, cfg, balancer, mw_state, pool, result) { return false; }
                continue;
            }
            if result.distributed_fallback {
                stream.http_request.response_additions = h2_store_request_bytes(conn.state, H2_HTTP_FALLBACK_HEADER);
                if !h2_begin_http_route(conn.state, stream, cfg, balancer, pool) &&
                    !h2_complete_http_route(t, conn.state, stream, cfg) { return false; }
                continue;
            }
            if stream.http_upstream.service >= 0 && result.retry_response {
                if !h2_finish_http_retry_response(t, conn.state, stream, cfg, balancer, pool, stats, result) { return false; }
                continue;
            }
            if stream.http_upstream.service >= 0 && result.failed_phase != HTTP_EXCHANGE_NO_BACKEND {
                if box_refresh_backends(cfg, balancer, mw_state.rl_db, stream.http_request.service) { upstream_pool_close_all(pool); }
                if !h2_retry_http_exchange(t, conn.state, stream, cfg, balancer, pool, result) { return false; }
                continue;
            }
            if stream.backend >= 0 && !stream.upstream_ready && result.failed_phase == UPSTREAM_EXCHANGE_CONNECT {
                if !h2_retry_grpc_connect(pool.http_workers, t, conn.state, stream, cfg, balancer, result) { return false; }
                continue;
            }
            if was_direct_grpc && reset_code == 0 {
                var err_resp = HttpMessage { .. };
                var err_status: i32 = result.status;
                if err_status == 504 {
                    grpc_upstream_timeout(err_resp, err_status);
                } else {
                    err_status = 502;
                    set_json_msg(err_resp, 502, "{\"error\":{\"code\":\"bad_gateway\",\"message\":\"grpc upstream stream failed\"}}");
                }
                if !h2_queue_exchange_error(t, conn.state, stream, err_resp, cfg.services[stream.account.service].request_timeout_ms) { return false; }
                continue;
            }
        }
        if !stream.cancelled && (!stream.response_end_sent || !stream.request_ended) {
            let code = if stream.response_end_sent { H2_ERR_NO_ERROR }
                else if reset_code != 0 { reset_code }
                else { H2_ERR_INTERNAL_ERROR };
            if !h2_reset_stream(t, stream.id, code) { return false; }
        }
        h2_relay_finish(conn, i, cfg, balancer, mw_state, spool, stats, pool, result);
    }
    return true;
}

fn h2_relay_close(conn: H2Connection&, cfg: GatewayConfig&, balancer: BalancerPool&,
    mw_state: MiddlewareState&, spool: UsageSpool&, stats: GatewayRuntimeStats&, pool: UpstreamPool&,
) {
    for i in conn.relay_streams.len {
        let stream .= conn.relay_streams[i];
        if stream.id != 0 && !stream.response_end_sent { h2_cancel_relay_stream(stream); }
    }
    for i in conn.relay_streams.len {
        if conn.relay_streams[i].id != 0 {
            let result = h2_relay_take_result(conn.state, conn.relay_streams[i], pool);
            h2_relay_finish(conn, i, cfg, balancer, mw_state, spool, stats, pool, result);
        }
    }
}

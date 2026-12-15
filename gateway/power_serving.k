namespace kgateway;

import std;
import json;

const POWER_PHASE_LIMIT: i64 = 256 * 1024;
const POWER_REQUEST_LIMIT: i64 = 8 * 1024 * 1024;
let POWER_PREPARE_PATH = "/internal/v1/distributed-serving/decode/prepare";
let POWER_PREFILL_PATH = "/internal/v1/distributed-serving/prefill/execute";
let POWER_EXECUTE_PATH = "/internal/v1/distributed-serving/decode/execute";
let POWER_ABORT_PATH = "/internal/v1/distributed-serving/abort";

fn power_content_type(response: HttpMessage&, media: const u8[:]) -> bool {
    let field, present, unique = msg_unique_header(response, "Content-Type");
    let separator = find_byte(field, ';');
    let kind = if separator < 0 { field } else { field[..separator] };
    return present && unique && ascii_eq_ignore_case(trim_ascii(kind), media);
}

fn power_decision(status: i32, body: const u8[:], plan: const DistributedPlan&, epoch: const u8[:],
    profile: const u8[:], member: const u8[:], result: u8[>..]&,
) -> i32 {
    var nodes: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(body, nodes, decoded);
    if !power_shape(root, ["schema", "execution_id", "worker_epoch", "execution_profile_sha256", "outcome"]) {
        if power_shape(root, ["schema", "code", "message"]) && power_string_is(root, "schema", POWER_PHASE_SCHEMA) {
            let code, has_code = json::as_string(json::member(root, "code"));
            let _, has_message = json::as_string(json::member(root, "message"));
            if has_code && has_message {
                if (status == 400 && bytes_eq(code, "unsupported-schema")) ||
                    (status == 409 && (bytes_eq(code, "stale-worker") || bytes_eq(code, "profile-mismatch"))) ||
                    ((status == 408 || status == 503) && bytes_eq(code, "unavailable")) { return 503; }
                return 502;
            }
        }
        return if status == 503 { 503 } else { 502 };
    }
    if !power_binding(root, POWER_PHASE_SCHEMA, plan.execution_id, epoch, profile) { return 502; }
    let outcome = json::member(root, "outcome");
    if status == 200 && member.len > 0 && power_shape(outcome, ["decision", "result"]) &&
        power_string_is(outcome, "decision", "ready") {
        let value = json::member(outcome, "result");
        if !power_shape(value, [member]) { return 502; }
        let payload = json::member(value, member);
        if !payload { return 502; }
        write_json_node(result, payload, JsonStyle.Compact, 0);
        return 200;
    }
    let reason, has_reason = json::as_string(json::member(outcome, "reason"));
    if status == 409 && has_reason && power_shape(outcome, ["decision", "reason"]) &&
        power_string_is(outcome, "decision", "recompute") &&
        (bytes_eq(reason, "state-missing") || bytes_eq(reason, "state-stale") ||
        bytes_eq(reason, "state-corrupt") || bytes_eq(reason, "state-incompatible")) { return 503; }
    if status == 503 && has_reason && power_shape(outcome, ["decision", "reason", "retry_after_ms"]) &&
        power_string_is(outcome, "decision", "retryable-unavailable") {
        let retry = json::member(outcome, "retry_after_ms");
        if (power_optional(retry) || power_uint(retry, 9223372036854775807)) &&
            (bytes_eq(reason, "admission-pressure") || bytes_eq(reason, "executor-unavailable") ||
            bytes_eq(reason, "transfer-unavailable") || bytes_eq(reason, "peer-unavailable") ||
            bytes_eq(reason, "resource-pressure")) { return 503; }
    }
    return 502;
}

fn power_phase(plan: const DistributedPlan&, suffix: const u8[:], phase: const u8[:], expiration: const u8[:],
    request: const u8[:], transfer_target: const u8[:], headers: const u8[:], deadline: i64,
    cancel: u64, result: u8[>..]&,
) -> i32 {
    let is_prefill = bytes_eq(phase, "source");
    let url: const u8[:] = if is_prefill { plan.prefill_url[..] } else { plan.decode_url[..] };
    let epoch: const u8[:] = if is_prefill { plan.prefill_epoch[..] } else { plan.decode_epoch[..] };
    let profile: const u8[:] = if is_prefill { plan.prefill_profile[..] } else { plan.decode_profile[..] };
    var payload: u8[>..] = [];
    dist_binding_json(payload, plan.execution_id, epoch, profile);
    payload.append(",\"expires_at\":");
    write_json_string(payload, expiration);
    payload.append(",\"request\":");
    payload.append(request);
    if is_prefill {
        payload.append(",\"target\":");
        payload.append(transfer_target);
    }
    payload.push('}');
    if payload.len > POWER_REQUEST_LIMIT { return 502; }
    var response = HttpMessage { .. };
    let sent, _ = dist_post(url, suffix, headers, payload, plan.ca_file, plan.timeout_ms, deadline, cancel, response,
        null, "", POWER_PHASE_LIMIT, true);
    if !sent { return if clock_ns() >= deadline { 504 } else { 503 }; }
    if !power_content_type(response, "application/json") { return 502; }
    return power_decision(response.status_code, msg_str(response, response.body), plan, epoch, profile, phase, result);
}

struct PowerCleanupWorker {
    url: u8[],
    ca_file: u8[],
    headers: u8[],
    payload: u8[],
    deadline: i64,
}

thread_fn power_cleanup_worker(init: PowerCleanupWorker) {
    defer tls_thread_stop();
    var ignored = HttpMessage { .. };
    let _sent, _attempt = dist_post(init.url, POWER_ABORT_PATH, init.headers, init.payload, init.ca_file,
        2000, init.deadline, 0, ignored, null, "", POWER_PHASE_LIMIT, true);
}

fn power_cleanup(plan: const DistributedPlan&, headers: const u8[:]) {
    let deadline = timeout_deadline_ns(clock_ns(), 2000);
    var workers: i64[..2] = [];
    for i in 2 {
        let prefill = i == 0;
        let url: const u8[:] = if prefill { plan.prefill_url[..] } else { plan.decode_url[..] };
        let epoch: const u8[:] = if prefill { plan.prefill_epoch[..] } else { plan.decode_epoch[..] };
        let profile: const u8[:] = if prefill { plan.prefill_profile[..] } else { plan.decode_profile[..] };
        var payload: u8[>..] = [];
        dist_binding_json(payload, plan.execution_id, epoch, profile);
        payload.push('}');
        let worker = thread_spawn_contained(power_cleanup_worker, PowerCleanupWorker { url: h2_owned_bytes(url),
            ca_file: h2_owned_bytes(plan.ca_file), headers: h2_owned_bytes(headers), payload: copy(payload), deadline: deadline });
        if worker > 0 { workers.push(worker); }
        else {
            var ignored = HttpMessage { .. };
            let _sent, _attempt = dist_post(url, POWER_ABORT_PATH, headers, payload, plan.ca_file,
                2000, deadline, 0, ignored, null, "", POWER_PHASE_LIMIT, true);
        }
    }
    for worker in workers { let _ = thread_wait(worker); }
}

fn power_open_decode(plan: const DistributedPlan&, source: const u8[:], headers: const u8[:], deadline: i64,
    cancel: u64, chat: bool, response: HttpMessage&, extras: const u8[:], relay: DistributedRelay?,
) -> i32 {
    let use_tls, host, port, _ = parse_url_parts(plan.decode_url);
    if host.len == 0 || port <= 0 { return 502; }
    var upstream = Transport { .. };
    var tls_ctx: u64 = 0;
    defer if cancel != 0 { dial_cancel_detach(cancel); };
    let opened, failure = dial_upstream_conn(use_tls, host, port, min(plan.timeout_ms, 5000), plan.timeout_ms,
        plan.ca_file, "", "", upstream, tls_ctx, deadline, false, cancel);
    if !opened { return if failure == 504 || clock_ns() >= deadline { 504 } else { 503 }; }
    defer upstream_close_raw(upstream, tls_ctx);
    var body: u8[>..] = [];
    dist_binding_json(body, plan.execution_id, plan.decode_epoch, plan.decode_profile);
    body.append(",\"source\":");
    body.append(source);
    body.push('}');
    if body.len > POWER_REQUEST_LIMIT { return 502; }
    var request: u8[>..] = [];
    http_client_request_bytes("POST", host, port, POWER_EXECUTE_PATH, headers, body, request);
    let written = upstream_write_until(upstream, request, deadline);
    if written < 0 { return if written == -4 { 504 } else { 503 }; }

    var raw: u8[>..] = [];
    var origin = HttpMessage { .. };
    let body_start = read_http_response_head(upstream, raw, origin, deadline);
    if body_start < 0 { return if body_start == -4 { 504 } else { 503 }; }
    let _, content_length, unique_length = msg_unique_header(origin, "Content-Length");
    let transfer, transfer_present, unique_transfer = msg_unique_header(origin, "Transfer-Encoding");
    if !unique_transfer || !unique_length || (transfer_present && (content_length ||
        !ascii_eq_ignore_case(trim_ascii(transfer), "chunked"))) || (content_length && origin.content_length < 0) { return 502; }
    var reader = PowerBody { remaining: origin.content_length, chunked: origin.is_chunked, .. };
    reader.wire.append(raw[body_start..]);
    if origin.status_code != 200 {
        if !power_content_type(origin, "application/json") { return 502; }
        var error_body: u8[>..] = [];
        loop {
            let count = power_http_piece(upstream, reader, error_body, deadline, relay);
            if count < 0 { return if count == -4 { 504 } else { 503 }; }
            if error_body.len > POWER_PHASE_LIMIT { return 502; }
            if count == 0 { break; }
        }
        var ignored: u8[>..] = [];
        return power_decision(origin.status_code, error_body, plan, plan.decode_epoch, plan.decode_profile, "", ignored);
    }
    if !power_content_type(origin, "application/x-ndjson") { return 502; }
    return power_translate_decode(upstream, reader, plan, chat, response, extras, deadline, relay);
}

fn power_error_response(response: HttpMessage&, status: i32) {
    let body: const u8[:] = if status == 503 {
        "{\"error\":{\"message\":\"Distributed inference is temporarily unavailable.\",\"type\":\"server_error\",\"param\":null,\"code\":\"distributed_inference_unavailable\"}}"
    } else if status == 504 {
        "{\"error\":{\"message\":\"Distributed inference timed out.\",\"type\":\"server_error\",\"param\":null,\"code\":\"distributed_inference_timeout\"}}"
    } else {
        "{\"error\":{\"message\":\"Distributed inference failed.\",\"type\":\"server_error\",\"param\":null,\"code\":\"distributed_inference_failed\"}}"
    };
    set_json_msg(response, status, body);
}

fn power_execute(plan: const DistributedPlan&, path: const u8[:], body: const u8[:], response: HttpMessage&,
    extras: const u8[:], deadline: i64, cancel: u64 = 0, relay: DistributedRelay? = null,
) -> i32 {
    var headers: u8[>..] = [];
    headers.append(plan.auth_headers);
    headers.append("Content-Type: application/json\r\nAccept: application/json\r\n");
    var cleaned = false;
    defer if !cleaned { power_cleanup(plan, headers); };
    var expiration: u8[>..] = [];
    let remaining_us = max(0, (deadline - clock_ns()) / 1000);
    format_rfc3339(now_unix_us() + remaining_us, expiration);
    var request: u8[>..] = [];
    let chat = bytes_eq(path, "/v1/chat/completions");
    request.append("{\"endpoint\":");
    write_json_string(request, if chat { "chat-completions" } else { "completions" });
    request.append(",\"body\":");
    request.append(body);
    request.push('}');

    var target: u8[>..] = [];
    let prepared = power_phase(plan, POWER_PREPARE_PATH, "target", expiration, request, "", headers, deadline, cancel, target);
    if prepared != 200 { return prepared; }
    var source: u8[>..] = [];
    let prefilled = power_phase(plan, POWER_PREFILL_PATH, "source", expiration, request, target, headers, deadline, cancel, source);
    if prefilled != 200 { return prefilled; }
    var decode_headers: u8[>..] = [];
    decode_headers.append(plan.auth_headers);
    decode_headers.append("Content-Type: application/json\r\nAccept: application/x-ndjson, application/json\r\n");
    let status = power_open_decode(plan, source, decode_headers, deadline, cancel, chat, response, extras, relay);
    if status != 200 || !relay || !relay.started { return status; }

    // End the downstream body after worker cleanup, as the managed streaming contract does.
    power_cleanup(plan, headers);
    cleaned = true;
    let conn = relay.connection;
    let close_deadline = max(deadline, timeout_deadline_ns(clock_ns(), 100));
    response.sse_complete = if conn { h2_send_data_fc(relay.client, conn, "", true, close_deadline) }
        else { transport_write_all(relay.client, "0\r\n\r\n") };
    return if response.sse_complete { 200 } else { 502 };
}

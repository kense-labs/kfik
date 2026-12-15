namespace kgateway;

import std;

fn dist_skip_ws(s: const u8[:], pos: i64) -> i64 {
    var p = pos;
    while p < s.len && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n') {
        p++;
    }
    return p;
}

fn dist_scan_json_string_end(s: const u8[:], quote_pos: i64) -> i64 {
    if quote_pos >= s.len || s[quote_pos] != '"' { return -1; }
    var p = quote_pos + 1;
    while p < s.len {
        if s[p] == '\\' { p += 2; continue; }
        if s[p] == '"' { return p + 1; }
        p++;
    }
    return -1;
}

fn dist_scan_json_value_end(s: const u8[:], start: i64) -> i64 {
    if start >= s.len { return -1; }
    let c = s[start];
    if c == '"' { return dist_scan_json_string_end(s, start); }
    if c == '{' || c == '[' {
        var depth: i64 = 0;
        var p = start;
        var in_str = false;
        while p < s.len {
            let ch = s[p];
            if in_str {
                if ch == '\\' { p += 2; continue; }
                if ch == '"' { in_str = false; }
                p++;
            } else {
                if ch == '"' { in_str = true; p++; }
                else if ch == '{' || ch == '[' { depth++; p++; }
                else if ch == '}' || ch == ']' {
                    depth--;
                    p++;
                    if depth == 0 { return p; }
                } else {
                    p++;
                }
            }
        }
        return -1;
    }
    var p = start;
    while p < s.len && s[p] != ',' && s[p] != '}' && s[p] != ']' && s[p] != ' ' && s[p] != '\t' && s[p] != '\r' && s[p] != '\n' {
        p++;
    }
    return if p > start { p } else { -1 };
}

// Extracts top-level JSON member raw serialized text without altering opaque values.
fn extract_json_member_raw(json_text: const u8[:], member_name: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var p = dist_skip_ws(json_text, 0);
    if p >= json_text.len || json_text[p] != '{' { return false; }
    p++;
    loop {
        p = dist_skip_ws(json_text, p);
        if p >= json_text.len || json_text[p] == '}' { return false; }
        if json_text[p] == ',' { p++; continue; }
        if json_text[p] != '"' { return false; }
        let k_end = dist_scan_json_string_end(json_text, p);
        if k_end < 0 { return false; }
        let key_slice = json_text[p + 1..k_end - 1];
        p = dist_skip_ws(json_text, k_end);
        if p >= json_text.len || json_text[p] != ':' { return false; }
        p = dist_skip_ws(json_text, p + 1);
        let v_end = dist_scan_json_value_end(json_text, p);
        if v_end < 0 { return false; }
        if bytes_eq(key_slice, member_name) {
            out.append(json_text[p..v_end]);
            return true;
        }
        p = v_end;
    }
}

fn dist_build_endpoint_url(base_url: const u8[:], suffix: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(base_url);
    while out.len > 0 && out[out.len - 1] == '/' {
        out.pop();
    }
    out.append(suffix);
}

struct DistributedPlan {
    prefill_url: u8[] = [],
    decode_url: u8[] = [],
    prefill_epoch: u8[] = [],
    decode_epoch: u8[] = [],
    prefill_profile: u8[] = [],
    decode_profile: u8[] = [],
    auth_headers: u8[] = [],
    ca_file: u8[] = [],
    timeout_ms: i64 = 10000,
    fallback: bool = false,
    power: bool = false,
    execution_id: u8[] = [],
    external_model: u8[] = [],
    openai_stream: bool = false,
}

root struct DistributedRelay {
    client: Transport,
    stream: u64,
    connection: H2Connection?,
    tail: u8[>..]&,
    keep_alive: bool = false,
    enabled: bool = true,
    sent: i64 = 0,
    started: bool = false,
}

fn dist_post(base: const u8[:], suffix: const u8[:], headers: const u8[:], payload: const u8[:],
    ca_file: const u8[:], timeout_ms: i64, deadline: i64, cancel: u64, response: HttpMessage&,
    relay: DistributedRelay? = null, response_headers: const u8[:] = "",
    body_limit: i64 = -1, origin_only: bool = false,
) -> bool, bool {
    var url: u8[>..] = [];
    if origin_only { url.append(base); } else { dist_build_endpoint_url(base, suffix, url); }
    let use_tls, host, port, path = parse_url_parts(url);
    if port <= 0 || host.len == 0 { return false, false; }
    let first = min(deadline, timeout_deadline_ns(clock_ns(), timeout_ms));
    var upstream = Transport { .. };
    var tls_ctx: u64 = 0;
    defer if cancel != 0 { dial_cancel_detach(cancel); };
    let opened, _ = dial_upstream_conn(use_tls, host, port, min(timeout_ms, 5000), timeout_ms, ca_file,
        "", "", upstream, tls_ctx, first, false, cancel);
    if !opened { return false, false; }
    defer upstream_close_raw(upstream, tls_ctx);

    var request: u8[>..] = [];
    http_client_request_bytes("POST", host, port, if origin_only { suffix } else { path }, headers, payload, request);
    if upstream_write_until(upstream, request, first) < 0 { return false, true; }
    let timings = UpstreamResponseTimeouts { first_deadline_ns: first, idle_ms: timeout_ms, total_deadline_ns: first };
    if relay && relay.enabled {
        let code, streamed = http_read_response_and_maybe_stream_ex(upstream, response, true, relay.client,
            relay.stream, response_headers, relay.tail, relay.sent, false, null, body_limit, relay.keep_alive,
            timings, false, false, relay.connection, false);
        relay.started = streamed;
        return code > 0, true;
    }
    let code, _ = http_read_response_and_maybe_stream(upstream, response, false, Transport { .. },
        0, "", body_limit, false, timings);
    return code > 0, true;
}

fn dist_binding_json(out: u8[>..]&, exec_id: const u8[:], epoch: const u8[:], profile: const u8[:]) {
    out.append("{\"schema\":\"a3s.power.distributed-serving.v1\",\"execution_id\":");
    write_json_string(out, exec_id);
    out.append(",\"worker_epoch\":");
    write_json_string(out, epoch);
    out.append(",\"execution_profile_sha256\":");
    write_json_string(out, profile);
}

fn dist_send_abort(decode_url: const u8[:], ca_file: const u8[:], exec_id: const u8[:], epoch: const u8[:], profile: const u8[:],
    headers: const u8[:], timeout_ms: i64,
) {
    var body: u8[>..] = [];
    dist_binding_json(body, exec_id, epoch, profile);
    body.push('}');
    var ignored = HttpMessage { .. };
    let _ok, _attempted = dist_post(decode_url, "/v1/distributed/abort", headers, body,
        ca_file, timeout_ms, timeout_deadline_ns(clock_ns(), timeout_ms), 0, ignored);
}

fn distributed_execute_inference(plan: const DistributedPlan&, req_path: const u8[:], req_body: const u8[:],
    out_resp: HttpMessage&, response_headers: u8[>..]&, deadline: i64, cancel: u64 = 0, relay: DistributedRelay? = null,
) -> bool {
    var exec_id: u8[>..] = [];
    if !uuid_v4(exec_id) { return false; }
    var epoch: u8[>..] = [];
    if plan.prefill_epoch.len == 0 && !uuid_v4(epoch) { return false; }
    let prefill_epoch: const u8[:] = if plan.prefill_epoch.len > 0 { plan.prefill_epoch[..] } else { epoch[..] };
    let decode_epoch: const u8[:] = if plan.decode_epoch.len > 0 { plan.decode_epoch[..] } else { epoch[..] };
    let timeout_ms = clamp(plan.timeout_ms, 100, 300000);
    var expires: u8[>..] = [];
    format_rfc3339(now_unix_us() + max(timeout_ms * 1000, 60000000), expires);
    let zero_profile = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let prefill_profile: const u8[:] = if plan.prefill_profile.len > 0 { plan.prefill_profile[..] } else { zero_profile[..] };
    let decode_profile: const u8[:] = if plan.decode_profile.len > 0 { plan.decode_profile[..] } else { zero_profile[..] };

    var request: u8[>..] = [];
    request.append("{\"endpoint\":");
    write_json_string(request, if find_bytes(req_path, "/chat/") >= 0 { "chat-completions" } else { "completions" });
    request.append(",\"body\":");
    let trimmed = trim_ascii(req_body);
    request.append(if trimmed.len > 0 { trimmed } else { "{}" });
    request.push('}');

    var headers: u8[>..] = [];
    headers.append("Content-Type: application/json\r\n");
    headers.append(plan.auth_headers);
    var abort = false;
    defer if abort {
        // The decode worker may have reserved state even when its response was lost.
        let cleanup_ms = if cancel != 0 { min(timeout_ms, 500) } else { timeout_ms };
        dist_send_abort(plan.decode_url, plan.ca_file, exec_id, decode_epoch, decode_profile, headers, cleanup_ms);
    };

    var body: u8[>..] = [];
    dist_binding_json(body, exec_id, decode_epoch, decode_profile);
    body.append(",\"expires_at\":");
    write_json_string(body, expires);
    body.append(",\"request\":");
    body.append(request);
    body.push('}');
    var phase = HttpMessage { .. };
    let prepared, attempted = dist_post(plan.decode_url, "/v1/distributed/decode/prepare", headers,
        body, plan.ca_file, timeout_ms, deadline, cancel, phase);
    abort = attempted;
    if !prepared || phase.status_code < 200 || phase.status_code >= 300 { return false; }
    var target: u8[>..] = [];
    if !extract_json_member_raw(msg_str(phase, phase.body), "target", target) { return false; }

    body.clear();
    dist_binding_json(body, exec_id, prefill_epoch, prefill_profile);
    body.append(",\"expires_at\":");
    write_json_string(body, expires);
    body.append(",\"request\":");
    body.append(request);
    body.append(",\"target\":");
    body.append(target);
    body.push('}');
    let prefilled, _ = dist_post(plan.prefill_url, "/v1/distributed/prefill/execute", headers,
        body, plan.ca_file, timeout_ms, deadline, cancel, phase);
    if !prefilled || phase.status_code < 200 || phase.status_code >= 300 { return false; }
    var source: u8[>..] = [];
    if !extract_json_member_raw(msg_str(phase, phase.body), "source", source) { return false; }

    body.clear();
    dist_binding_json(body, exec_id, decode_epoch, decode_profile);
    body.append(",\"source\":");
    body.append(source);
    body.push('}');
    var markers: u8[>..] = [];
    markers.append("X-Kense-Distributed: 1\r\nX-Kense-Execution-Id: ");
    markers.append(exec_id);
    markers.append("\r\n");
    var combined: u8[>..] = [];
    if relay && relay.enabled {
        combined.append(response_headers);
        combined.append(markers);
    }
    let decoded, _ = dist_post(plan.decode_url, "/v1/distributed/decode/execute", headers,
        body, plan.ca_file, timeout_ms, deadline, cancel, out_resp, relay, combined);
    let success = decoded && out_resp.status_code >= 200 && out_resp.status_code < 500;
    if success || (relay && relay.started) { response_headers.append(markers); }
    if !success { return false; }
    abort = false;
    return true;
}

let DISTRIBUTED_ERROR_JSON = "{\"error\":{\"code\":\"distributed_serving_failed\",\"message\":\"prefill-decode distributed execution failed\"}}";

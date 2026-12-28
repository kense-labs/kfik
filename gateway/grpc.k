namespace kgateway;

import std;
import net;

fn is_grpc_request(req: HttpMessage&) -> bool {
    let ct, ok = msg_header(req, "Content-Type");
    return ok && grpc_media_type(ct);
}

fn grpc_media_type(ct: const u8[:]) -> bool {
    let semi = find_byte(ct, ';');
    let t = trim_ascii(if semi >= 0 { ct[..semi] } else { ct });
    let base = "application/grpc";
    if t.len < base.len || !ascii_eq_ignore_case(t[..base.len], base) { return false; }
    let suffix = t[base.len..];
    return suffix.len == 0 || (suffix.len > 1 && suffix[0] == '+');
}

fn grpc_append_request_pseudo(method: const u8[:], path: const u8[:], authority: const u8[:],
    use_tls: bool, out_block: u8[>..]&,
) {
    out_block.push(0x02); // :method without indexing
    hpack_encode_raw_str(out_block, method);
    out_block.push(0x04); // :path without indexing
    hpack_encode_raw_str(out_block, if path.len > 0 { path } else { "/" });
    if use_tls {
        out_block.push(0x87); // indexed :scheme https
    } else {
        out_block.push(0x86); // indexed :scheme http
    }
    out_block.push(0x01); // :authority without indexing
    hpack_encode_raw_str(out_block, authority);

}

fn grpc_append_request_headers(req: HttpMessage&, extra_req_hdrs: const u8[:], out_block: u8[>..]&) {
    out_block.push(0x00);
    hpack_encode_raw_str(out_block, "te");
    hpack_encode_raw_str(out_block, "trailers");

    var lname: u8[>..] = [];
    for i in req.h_names.len {
        let kn = msg_str(req, req.h_names[i]);
        let kv = msg_str(req, req.h_vals[i]);
        if hpack_is_hop_by_hop(kn) || ascii_eq_ignore_case(kn, "host") || ascii_eq_ignore_case(kn, "content-length") { continue; }
        lname.clear();
        append_ascii_lower(lname, kn);
        out_block.push(0x00);
        hpack_encode_raw_str(out_block, lname);
        hpack_encode_raw_str(out_block, kv);
    }

    var p: i64 = 0;
    while p < extra_req_hdrs.len {
        var eol = find_bytes(extra_req_hdrs, "\r\n", p);
        if eol < 0 { eol = extra_req_hdrs.len; }
        let line = extra_req_hdrs[p..eol];
        p = eol + 2;
        if line.len == 0 { continue; }
        let colon = find_byte(line, ':');
        if colon <= 0 { continue; }
        let kn = trim_ascii(line[..colon]);
        let kv = trim_ascii(line[colon + 1..]);
        if hpack_is_hop_by_hop(kn) || ascii_eq_ignore_case(kn, "host") || ascii_eq_ignore_case(kn, "content-length") { continue; }
        lname.clear();
        append_ascii_lower(lname, kn);
        out_block.push(0x00);
        hpack_encode_raw_str(out_block, lname);
        hpack_encode_raw_str(out_block, kv);
    }
}

fn grpc_encode_request_hblock(method: const u8[:], path: const u8[:], authority: const u8[:], scheme: const u8[:],
    req: HttpMessage&, extra_req_hdrs: const u8[:], out_block: u8[>..]&,
) {
    out_block.clear();
    grpc_append_request_pseudo(method, path, authority, bytes_eq(scheme, "https"), out_block);
    grpc_append_request_headers(req, extra_req_hdrs, out_block);
}

fn grpc_upstream_unavailable(out_resp: HttpMessage&, status: i32&) {
    status = 503;
    set_json_msg(out_resp, status, "{\"error\":{\"code\":\"service_unavailable\",\"message\":\"no healthy grpc backend available\"}}");
}

fn grpc_decode_hblock_pairs(
    dt: HpackDynTable&,
    hblock: const u8[:],
    out_status: i32&,
    out_names: Span[>..]&,
    out_vals: Span[>..]&,
    out_buf: u8[>..]&,
) -> bool {
    out_status = 200;
    out_names.clear();
    out_vals.clear();
    out_buf.clear();
    var pos: i64 = 0;
    var name_buf: u8[>..] = [];
    var val_buf: u8[>..] = [];
    var allow_dyn_resize = true;

    while pos < hblock.len {
        let first = hblock[pos];
        if (first & 0x80) != 0 {
            allow_dyn_resize = false;
            let idx, ok = hpack_decode_int(hblock, pos, 7);
            if !ok || idx == 0 { return false; }
            if !hpack_lookup(dt, idx, name_buf, val_buf) { return false; }
        } else if (first & 0x40) != 0 {
            allow_dyn_resize = false;
            let idx, ok = hpack_decode_int(hblock, pos, 6);
            if !ok { return false; }
            name_buf.clear();
            val_buf.clear();
            if idx == 0 {
                if !hpack_decode_str(dt, hblock, pos, name_buf) { return false; }
            } else {
                var unused: u8[>..] = [];
                if !hpack_lookup(dt, idx, name_buf, unused) { return false; }
            }
            if !hpack_decode_str(dt, hblock, pos, val_buf) { return false; }
            hpack_dyn_add(dt, name_buf, val_buf);
        } else if (first & 0x20) != 0 {
            if !allow_dyn_resize { return false; }
            let new_sz, ok = hpack_decode_int(hblock, pos, 5);
            if !ok || new_sz > dt.max_allowed_size { return false; }
            dt.max_size = new_sz;
            hpack_evict_to_fit(dt, 0);
            continue;
        } else {
            allow_dyn_resize = false;
            let idx, ok = hpack_decode_int(hblock, pos, 4);
            if !ok { return false; }
            name_buf.clear();
            val_buf.clear();
            if idx == 0 {
                if !hpack_decode_str(dt, hblock, pos, name_buf) { return false; }
            } else {
                var unused: u8[>..] = [];
                if !hpack_lookup(dt, idx, name_buf, unused) { return false; }
            }
            if !hpack_decode_str(dt, hblock, pos, val_buf) { return false; }
        }

        if bytes_eq(name_buf, ":status") {
            let sv, sok = parse_i64_slice(val_buf);
            if sok { out_status = sv as! i32; }
        } else if !starts_with(name_buf, ":") {
            out_names.push(arena_push(out_buf, name_buf));
            out_vals.push(arena_push(out_buf, val_buf));
        }
    }
    return true;
}

fn grpc_encode_raw_headers_hblock(
    status_code: i32,
    include_status: bool,
    names: Span[:],
    vals: Span[:],
    buf: const u8[:],
    extra_hdrs: const u8[:],
    out_block: u8[>..]&,
) {
    out_block.clear();
    if include_status {
        if status_code == 200 { out_block.push(0x88); }
        else if status_code == 204 { out_block.push(0x89); }
        else if status_code == 400 { out_block.push(0x8c); }
        else if status_code == 404 { out_block.push(0x8d); }
        else if status_code == 500 { out_block.push(0x8e); }
        else {
            out_block.push(0x08);
            var sb: u8[>..] = [];
            format(sb, status_code);
            hpack_encode_raw_str(out_block, sb);
        }
    }

    var lname: u8[>..] = [];
    for i in names.len {
        let kn = span_slice(buf, names[i]);
        let kv = span_slice(buf, vals[i]);
        if hpack_is_hop_by_hop(kn) || ascii_eq_ignore_case(kn, "content-length") { continue; }
        lname.clear();
        append_ascii_lower(lname, kn);
        out_block.push(0x00);
        hpack_encode_raw_str(out_block, lname);
        hpack_encode_raw_str(out_block, kv);
    }

    var p: i64 = 0;
    while p < extra_hdrs.len {
        var eol = find_bytes(extra_hdrs, "\r\n", p);
        if eol < 0 { eol = extra_hdrs.len; }
        let line = extra_hdrs[p..eol];
        p = eol + 2;
        if line.len == 0 { continue; }
        let colon = find_byte(line, ':');
        if colon <= 0 { continue; }
        let kn = trim_ascii(line[..colon]);
        let kv = trim_ascii(line[colon + 1..]);
        if hpack_is_hop_by_hop(kn) || ascii_eq_ignore_case(kn, "content-length") { continue; }
        lname.clear();
        append_ascii_lower(lname, kn);
        out_block.push(0x00);
        hpack_encode_raw_str(out_block, lname);
        hpack_encode_raw_str(out_block, kv);
    }
}

fn grpc_extract_frame_slice(ftype: u8, flags: u8, payload: const u8[:]) -> const u8[:], bool {
    var start: i64 = 0;
    var end = payload.len;
    if (flags & 0x08) != 0 {
        if start >= end { return "", false; }
        let pad_len = payload[start] as i64;
        start += 1;
        end -= pad_len;
    }
    if ftype == H2_FRAME_HEADERS && (flags & 0x20) != 0 {
        start += 5;
    }
    if start > end || start < 0 || end > payload.len { return "", false; }
    return payload[start..end], true;
}

struct GrpcOriginFlow {
    stream_id: u64 = 1,
    allow_next: bool = true,
    conn_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    stream_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    initial_window: i64 = H2_DEFAULT_WINDOW_SIZE,
    max_frame: i64 = H2_DEFAULT_MAX_FRAME_SIZE,
    received_settings: bool = false,
}

fn grpc_origin_control(t: Transport, flow: GrpcOriginFlow&, kind: u8, flags: u8, sid: u64, data: const u8[:], deadline: i64) -> i32 {
    if kind == H2_FRAME_SETTINGS {
        if sid != 0 || data.len % 6 != 0 { return -1; }
        if (flags & H2_FLAG_ACK) != 0 { return if data.len == 0 && flow.received_settings { 1 } else { -1 }; }
        var p = 0;
        while p < data.len {
            let key = ((data[p] as i64) << 8) | data[p + 1];
            let value = ((data[p + 2] as i64) << 24) | ((data[p + 3] as i64) << 16) |
                ((data[p + 4] as i64) << 8) | data[p + 5];
            if key == 3 { flow.allow_next = value != 0; }
            if key == 4 {
                let next = flow.stream_window + value - flow.initial_window;
                if value > H2_MAX_WINDOW_SIZE || next > H2_MAX_WINDOW_SIZE { return -1; }
                flow.stream_window = next;
                flow.initial_window = value;
            } else if key == 5 {
                if value < H2_DEFAULT_MAX_FRAME_SIZE || value > 16777215 { return -1; }
                flow.max_frame = value;
            }
            p += 6;
        }
        flow.received_settings = true;
        return if h2_write_frame(t, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, "", deadline, true) { 1 } else { -1 };
    }
    if !flow.received_settings { return -1; }
    if kind == H2_FRAME_WINDOW_UPDATE {
        let increment = h2_parse_window_inc(data);
        if increment <= 0 { return -1; }
        if sid == 0 {
            if flow.conn_window + increment > H2_MAX_WINDOW_SIZE { return -1; }
            flow.conn_window += increment;
        } else if sid == flow.stream_id {
            if flow.stream_window + increment > H2_MAX_WINDOW_SIZE { return -1; }
            flow.stream_window += increment;
        }
        return 1;
    }
    if kind == H2_FRAME_PING {
        if sid != 0 || data.len != 8 { return -1; }
        if (flags & H2_FLAG_ACK) != 0 { return 1; }
        return if h2_write_frame(t, H2_FRAME_PING, H2_FLAG_ACK, 0, data, deadline, true) { 1 } else { -1 };
    }
    if kind == H2_FRAME_GOAWAY || (kind == H2_FRAME_RST_STREAM && sid == flow.stream_id) { return -1; }
    return 0;
}

fn grpc_read_origin_frame(
    upstream: Transport, client: Transport, h2_conn: H2Connection?, rx: u8[>..]&, offset: i64&,
    kind: u8&, flags: u8&, sid: u64&, payload: u8[>..]&, deadline_ns: i64,
) -> i32 {
    loop {
        let now = clock_ns();
        let drain = stream_drain_deadline();
        let deadline = if drain > 0 { min(drain, deadline_ns) } else { deadline_ns };
        if now >= deadline { return -4; }
        if h2_conn {
            if !h2_service_controls(client, h2_conn, deadline) { return -1; }
        } else if socket_peer_closed(client.net_fd) {
            return -1;
        }
        let result = h2_read_frame_until(upstream, rx, offset, kind, flags, sid, payload, min(deadline, now + 40000000));
        if result != -4 { return result; }
    }
}

fn grpc_write_origin_headers(t: Transport, headers: const u8[:], end_stream: bool, deadline: i64, stream_id: u64 = 1) -> bool {
    var offset = 0;
    loop {
        let count = min(headers.len - offset, H2_DEFAULT_MAX_FRAME_SIZE);
        let kind = if offset == 0 { H2_FRAME_HEADERS } else { H2_FRAME_CONTINUATION };
        var flags: u8 = if offset == 0 && end_stream { H2_FLAG_END_STREAM } else { 0 };
        if offset + count == headers.len { flags = flags | H2_FLAG_END_HEADERS; }
        if !h2_write_frame(t, kind, flags, stream_id, headers[offset..offset + count], deadline, true) { return false; }
        offset += count;
        if offset == headers.len { return true; }
    }
}

fn grpc_write_request_head(t: Transport, headers: const u8[:], empty_body: bool, deadline: i64) -> bool {
    // The connection preface, SETTINGS and first HEADERS fit one write for
    // common requests. Large blocks still use bounded CONTINUATION frames.
    var wire: u8[>..] = [];
    wire.append(H2_PREFACE);
    h2_append_wire_frame(wire, H2_FRAME_SETTINGS, 0, 0, "\0\x02\0\0\0\0");
    if headers.len > H2_DEFAULT_MAX_FRAME_SIZE {
        return upstream_write_until(t, wire, deadline) > 0 && grpc_write_origin_headers(t, headers, empty_body, deadline);
    }
    let flags: u8 = if empty_body { H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM } else { H2_FLAG_END_HEADERS };
    h2_append_wire_frame(wire, H2_FRAME_HEADERS, flags, 1, headers);
    return upstream_write_until(t, wire, deadline) > 0;
}

// One bounded receive window in each direction. Returning credit only after
// forwarding DATA keeps a stalled peer from growing the relay's buffers.
root struct GrpcResponseQueue {
    stream_id: u64 = 1,
    data: u8[>..] = [],
    offset: i64 = 0,
    ended: bool = false,
    has_trailers: bool = false,
    trailers: u8[>..] = [],
    consumed: i64 = 0,
    window: i64 = H2_DEFAULT_WINDOW_SIZE,
}

fn grpc_ack_response_bytes(upstream: Transport, pending: GrpcResponseQueue&, count: i64, deadline: i64) -> bool {
    if count <= 0 || pending.ended { return true; }
    // Batch credit for short messages. A unary origin can close immediately
    // after its trailers, while the relay is still forwarding the last DATA.
    pending.consumed += count;
    if pending.window > H2_DEFAULT_WINDOW_SIZE / 2 { return true; }
    if !h2_send_window_update(upstream, 0, pending.consumed, deadline, true) ||
        !h2_send_window_update(upstream, pending.stream_id, pending.consumed, deadline, true) { return false; }
    pending.window += pending.consumed;
    pending.consumed = 0;
    return true;
}

// -1 indicates failure, 0 no available credit, 1 a DATA frame, and 2 END_STREAM.
fn grpc_flush_response(
    upstream: Transport, client: Transport, downstream: H2Connection&, queue: GrpcResponseQueue&,
    bytes_sent: i64&, deadline: i64,
) -> i32 {
    let remaining = queue.data.len - queue.offset;
    if remaining == 0 {
        if !queue.ended { return 0; }
        let sent = if queue.has_trailers { h2_send_header_block_fc(client, downstream, queue.trailers, true, deadline) }
            else { h2_write_frame(client, H2_FRAME_DATA, H2_FLAG_END_STREAM, downstream.response_stream, "", deadline) };
        return if sent { 2 } else { -1 };
    }
    let credit = min(downstream.state.conn_send_window, downstream.response_window);
    if credit <= 0 { return 0; }
    let count = min(min(credit, remaining), downstream.state.peer_max_frame_size);
    let end_stream = count == remaining && queue.ended && !queue.has_trailers;
    let flags = if end_stream { H2_FLAG_END_STREAM } else { 0 };
    if !h2_write_frame(client, H2_FRAME_DATA, flags, downstream.response_stream,
        queue.data[queue.offset..queue.offset + count], deadline) {
        downstream.closed = true;
        return -1;
    }
    downstream.state.conn_send_window -= count;
    downstream.response_window -= count;
    bytes_sent += count;
    queue.offset += count;
    h2_compact_rx(queue.data, queue.offset);
    if !grpc_ack_response_bytes(upstream, queue, count, deadline) { return -1; }
    return if end_stream { 2 } else { 1 };
}

fn grpc_flush_request(
    upstream: Transport, client: Transport, downstream: H2Connection&, flow: GrpcOriginFlow&,
    prefix: const u8[:], prefix_sent: i64&, request_sent: bool&, deadline: i64,
) -> i32 {
    if !flow.received_settings || request_sent { return 0; }
    let has_prefix = prefix_sent < prefix.len;
    let queued = if has_prefix { prefix[prefix_sent..] } else { downstream.request_data[downstream.request_offset..] };
    if queued.len == 0 {
        if !downstream.request_ended { return 0; }
        let ended = if downstream.request_has_trailers { grpc_write_origin_headers(upstream, downstream.request_trailers, true, deadline, flow.stream_id) }
            else { h2_write_frame(upstream, H2_FRAME_DATA, H2_FLAG_END_STREAM, flow.stream_id, "", deadline, true) };
        if !ended { return -1; }
        request_sent = true;
        return 1;
    }
    let credit = min(flow.conn_window, flow.stream_window);
    if credit <= 0 { return 0; }
    let count = min(min(credit, flow.max_frame), queued.len);
    let last = downstream.request_ended && !downstream.request_has_trailers && count == queued.len &&
        (!has_prefix || downstream.request_offset == downstream.request_data.len);
    let flags: u8 = if last { H2_FLAG_END_STREAM } else { 0 };
    if !h2_write_frame(upstream, H2_FRAME_DATA, flags, flow.stream_id, queued[..count], deadline, true) { return -1; }
    request_sent = last;
    flow.conn_window -= count;
    flow.stream_window -= count;
    if has_prefix {
        prefix_sent += count;
    } else {
        downstream.request_offset += count;
        h2_compact_rx(downstream.request_data, downstream.request_offset);
        if !h2_ack_request_bytes(client, downstream, count, deadline) { return -1; }
    }
    return 1;
}

fn grpc_upstream_timeout(out_resp: HttpMessage&, status: i32&) {
    status = 504;
    set_json_msg(out_resp, status, "{\"error\":{\"code\":\"upstream_timeout\",\"message\":\"grpc upstream timed out\"}}");
}

// One sequential HTTP/2 session per idle worker. The HPACK decoder, peer
// settings and connection window belong to the socket, never to the RPC.
root struct GrpcOriginSession {
    flow: GrpcOriginFlow = GrpcOriginFlow { .. },
    host: u8[>..] = [],
    port: i32 = 0,
    service: i64 = -1,
    revision: i64 = -1,
    fd: i64 = 0,
    expires: i64 = 0,
    can_reuse: bool = false,
}

fn grpc_discard_session(session: GrpcOriginSession&, origin_decoder: HpackDynTable&) {
    if session.fd > 0 { net_close(session.fd); }
    session.fd = 0;
    session.can_reuse = false;
    session.flow = GrpcOriginFlow { .. };
    session.host.clear();
    hpack_init(origin_decoder);
}

struct GrpcUpstream {
    input_ready: i64 = 0,
    transport: Transport,
    tls_ctx: u64 = 0,
    backend: i64 = -1,
    backend_generation: i64 = 0,
    first_deadline: i64 = 0,
    total_deadline: i64 = 0,
    idle_ms: i64 = 0,
}

fn grpc_open_upstream(
    cfg: GatewayConfig&, balancer: BalancerPool&, svc_idx: i64,
    req: HttpMessage&, rewritten_path: const u8[:], extra_req_hdrs: const u8[:],
    out_resp: HttpMessage&, out_status: i32&, upstream: GrpcUpstream&, req_hblock: u8[>..]&,
) -> bool {
    let started = clock_ns();
    let total_deadline = timeout_deadline_ns(started, cfg.services[svc_idx].stream_total_timeout_ms);
    var first_deadline = min(total_deadline, timeout_deadline_ns(started, cfg.services[svc_idx].request_timeout_ms));
    let idle_ms = cfg.services[svc_idx].stream_idle_timeout_ms;

    let srv_cnt = cfg.services[svc_idx].server_count;
    let max_attempts = clamp(srv_cnt, 1, 3);
    var up_t = Transport { net_fd: -1, tls_ssl: 0 };
    var up_ctx: u64 = 0;
    var picked_b: i64 = -1;
    var scheme_s: u8[>..] = [];
    var host_s: u8[>..] = [];
    var port_i: i32 = 0;
    var bp_s: u8[>..] = [];

    for _ in max_attempts {
        // Each backend gets its own connect/request window while the overall
        // stream deadline remains shared across attempts.
        first_deadline = min(total_deadline, timeout_deadline_ns(clock_ns(), cfg.services[svc_idx].request_timeout_ms));
        let b_idx = balancer_pick(balancer, cfg, svc_idx);
        if b_idx < 0 { break; }
        let url = cfg_str(cfg, cfg.services[svc_idx].servers[b_idx].url);
        let use_tls, u_host, u_port, base_path = parse_url_parts(url);
        if u_port <= 0 || u_host.len == 0 {
            balancer_release(balancer, svc_idx, b_idx, false);
            balancer.services[svc_idx].backends[b_idx].healthy = false;
            continue;
        }
        let cok, connect_status = open_upstream_conn(cfg, svc_idx, use_tls, u_host, u_port, up_t, up_ctx, first_deadline, true);
        if !cok {
            balancer_release(balancer, svc_idx, b_idx, false);
            balancer.services[svc_idx].backends[b_idx].healthy = false;
            // A connect deadline applies to this backend. Continue with the
            // remaining healthy backends before returning service unavailable.
            continue;
        }
        scheme_s.clear();
        scheme_s.append(if use_tls { "https" } else { "http" });
        host_s.clear();
        host_s.append(u_host);
        host_s.push(':'); // authority includes host:port
        port_i = u_port;
        bp_s.clear();
        bp_s.append(base_path);
        picked_b = b_idx;
        break;
    }

    if picked_b < 0 {
        grpc_upstream_unavailable(out_resp, out_status);
        return false;
    }
    var auth_buf: u8[>..] = [];
    auth_buf.append(host_s);
    // host_s currently ends with ':' -> append port
    var tmp_p: u8[>..] = [];
    format(tmp_p, port_i);
    auth_buf.append(tmp_p);

    var target_path: u8[>..] = [];
    if bp_s.len > 1 && !ends_with(bp_s, "/") {
        target_path.append(bp_s);
    }
    target_path.append(rewritten_path);
    let q = msg_str(req, req.query);
    if q.len > 0 {
        target_path.push('?');
        target_path.append(q);
    }

    grpc_encode_request_hblock(
        msg_str(req, req.method),
        target_path,
        auth_buf,
        scheme_s,
        req,
        extra_req_hdrs,
        req_hblock,
    );
    upstream.transport = up_t;
    upstream.tls_ctx = up_ctx;
    upstream.backend = picked_b;
    upstream.backend_generation = balancer.services[svc_idx].backends[picked_b].generation;
    upstream.first_deadline = first_deadline;
    upstream.total_deadline = total_deadline;
    upstream.idle_ms = idle_ms;
    return true;
}

fn grpc_forward_h2c_ex(
    cfg: GatewayConfig&,
    balancer: BalancerPool&,
    svc_idx: i64,
    req: HttpMessage&,
    rewritten_path: const u8[:],
    extra_req_hdrs: const u8[:],
    extra_resp_hdrs: const u8[:],
    client: Transport,
    h2_stream_id: u64,
    out_resp: HttpMessage&,
    out_trailers_hdrs: u8[>..]&,
    out_status: i32&,
    out_bytes: i64&,
    out_streamed: bool&,
    h2_conn: H2Connection? = null,
) -> bool {
    msg_reset(out_resp);
    out_trailers_hdrs.clear();
    out_status = 502;
    out_bytes = 0;
    out_streamed = false;

    var upstream = GrpcUpstream { .. };
    var req_hblock: u8[>..] = [];
    if !grpc_open_upstream(cfg, balancer, svc_idx, req, rewritten_path, extra_req_hdrs,
        out_resp, out_status, upstream, req_hblock) { return false; }
    defer upstream_close_raw(upstream.transport, upstream.tls_ctx);
    var origin_decoder = HpackDynTable { .. };
    var session = GrpcOriginSession { .. };
    let ok = grpc_relay_upstream(session, origin_decoder, upstream, req_hblock, msg_str(req, req.body), extra_resp_hdrs, client, h2_stream_id,
        out_resp, out_trailers_hdrs, out_status, out_bytes, out_streamed, h2_conn);
    balancer_release(balancer, svc_idx, upstream.backend, ok);
    return ok;
}

fn grpc_relay_upstream(
    session: GrpcOriginSession&, origin_decoder: HpackDynTable&, upstream: GrpcUpstream, req_hblock: const u8[:], req_body: const u8[:], extra_resp_hdrs: const u8[:],
    client: Transport, h2_stream_id: u64, out_resp: HttpMessage&, out_trailers_hdrs: u8[>..]&, out_status: i32&,
    out_bytes: i64&, out_streamed: bool&, h2_conn: H2Connection?,
) -> bool {
    let up_t = upstream.transport;
    let first_deadline = upstream.first_deadline;
    let idle_ms = upstream.idle_ms;
    let total_deadline = upstream.total_deadline;
    let live_request = h2_conn && h2_conn.request_streaming;
    let queued_trailers = h2_conn && !live_request && h2_conn.request_has_trailers;
    let empty = req_body.len == 0 && !live_request && !queued_trailers;
    let flow .= session.flow;
    session.can_reuse = false;
    var sent_body = 0;
    var request_sent = false;
    let unary_complete = (!live_request && !queued_trailers) ||
        (h2_conn && h2_conn.request_ended && !h2_conn.request_has_trailers && h2_conn.request_offset == h2_conn.request_data.len);
    let can_coalesce_unary = flow.stream_id > 1 && flow.received_settings && unary_complete &&
        req_body.len > 0 && req_hblock.len <= H2_DEFAULT_MAX_FRAME_SIZE &&
        req_body.len <= min(min(flow.conn_window, flow.stream_window), flow.max_frame);
    let started = if can_coalesce_unary {
        var wire: u8[>..] = [];
        h2_append_wire_frame(wire, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, flow.stream_id, req_hblock);
        h2_append_wire_frame(wire, H2_FRAME_DATA, H2_FLAG_END_STREAM, flow.stream_id, req_body);
        if upstream_write_until(up_t, wire, first_deadline) > 0 {
            sent_body = req_body.len;
            request_sent = true;
            flow.conn_window -= req_body.len;
            flow.stream_window -= req_body.len;
            true
        } else { false }
    } else if flow.stream_id == 1 {
        grpc_write_request_head(up_t, req_hblock, empty, first_deadline)
    } else {
        grpc_write_origin_headers(up_t, req_hblock, empty, first_deadline, flow.stream_id)
    };
    if !started {
        if clock_ns() >= first_deadline {
            grpc_upstream_timeout(out_resp, out_status);
            return false;
        }
        set_json_msg(out_resp, 502, "{\"error\":{\"code\":\"bad_gateway\",\"message\":\"grpc upstream write failed\"}}");
        out_status = 502;
        return false;
    }

    var rx: u8[>..] = [];
    var rx_off: i64 = 0;
    var ftype: u8 = 0;
    var flags: u8 = 0;
    var sid: u64 = 0;
    var payload: u8[>..] = [];
    if flow.stream_id == 1 { hpack_init(origin_decoder); }
    var got_initial_hdrs = false;
    var stream_ended = false;
    var body_acc: u8[>..] = [];
    var ok_stream = true;
    var timed_out = false;
    var reset_code = H2_ERR_INTERNAL_ERROR;
    var idle_deadline = total_deadline;
    var pending = GrpcResponseQueue { stream_id: flow.stream_id, .. };

    while !stream_ended && (!stop_requested() || drain_relay_open(true, stream_drain_deadline(), clock_ns())) {
        let drain = stream_drain_deadline();
        let grpc_deadline = if got_initial_hdrs { min(total_deadline, idle_deadline) } else { first_deadline };
        let deadline = if drain > 0 { min(grpc_deadline, drain) } else { grpc_deadline };
        let credit = min(flow.conn_window, flow.stream_window);
        if live_request && h2_conn {
            if clock_ns() >= deadline { timed_out = true; ok_stream = false; break; }
            if !h2_service_controls(client, h2_conn, deadline) { ok_stream = false; break; }
            let flushed = grpc_flush_response(up_t, client, h2_conn, pending, out_bytes, deadline);
            if flushed < 0 { ok_stream = false; break; }
            if flushed == 2 { stream_ended = true; break; }
            if pending.ended {
                if flushed == 0 {
                    let result = h2_receive(client, h2_conn, min(deadline, clock_ns() + 10000000), deadline);
                    if (result < 0 && result != -4) || h2_conn.response_cancelled { ok_stream = false; break; }
                }
                continue;
            }
            let upload = grpc_flush_request(up_t, client, h2_conn, flow, req_body, sent_body, request_sent, deadline);
            if upload < 0 { timed_out = clock_ns() >= deadline; ok_stream = false; break; }
            if (upload > 0 || flushed > 0) && !h2_frame_ready(up_t, rx[rx_off..]) { continue; }
        } else if flow.received_settings && sent_body < req_body.len && credit > 0 && !h2_frame_ready(up_t, rx[rx_off..]) {
            if h2_conn && !h2_service_controls(client, h2_conn, deadline) { ok_stream = false; break; }
            let send_count = min(min(flow.max_frame, credit), req_body.len - sent_body);
            let end = sent_body + send_count;
            let send_flags: u8 = if end == req_body.len && !queued_trailers { H2_FLAG_END_STREAM } else { 0 };
            if !h2_write_frame(up_t, H2_FRAME_DATA, send_flags, flow.stream_id, req_body[sent_body..end], deadline, true) {
                timed_out = clock_ns() >= deadline;
                ok_stream = false;
                break;
            }
            sent_body = end;
            flow.conn_window -= send_count;
            flow.stream_window -= send_count;
            continue;
        } else if queued_trailers && h2_conn && !request_sent && flow.received_settings && sent_body == req_body.len {
            if !grpc_write_origin_headers(up_t, h2_conn.request_trailers, true, deadline, flow.stream_id) {
                timed_out = clock_ns() >= deadline;
                ok_stream = false;
                break;
            }
            request_sent = true;
        }
        // An upload can arrive while the origin is waiting for that very
        // upload. Wake on either descriptor, including for a reused session
        // where no initial SETTINGS are forthcoming.
        if live_request && !request_sent && upstream.input_ready > 0 && !h2_frame_ready(up_t, rx[rx_off..]) {
            let handles: i64[2] = [up_t.net_fd, upstream.input_ready];
            var events: u8[2] = [0, 0];
            let timeout = clamp((deadline - clock_ns()) / 1000000, 0, 10) as! i32;
            let polled = socket_poll_read_ready(handles, events, timeout);
            if polled < 0 { ok_stream = false; break; }
            if events[1] != 0 { edge_wakeup_drain(upstream.input_ready); }
            if events[0] == 0 { continue; }
        }
        let read = if live_request {
            h2_read_frame_until(up_t, rx, rx_off, ftype, flags, sid, payload, min(deadline, clock_ns() + 10000000))
        } else {
            grpc_read_origin_frame(up_t, client, h2_conn, rx, rx_off, ftype, flags, sid, payload, deadline)
        };
        if live_request && read == -4 && clock_ns() < deadline { continue; }
        if read <= 0 {
            timed_out = read == -4;
            ok_stream = false;
            break;
        }
        if ftype == H2_FRAME_RST_STREAM && sid == flow.stream_id && payload.len == 4 {
            reset_code = ((payload[0] as u32) << 24) | ((payload[1] as u32) << 16) |
                ((payload[2] as u32) << 8) | payload[3];
        }
        let control = grpc_origin_control(up_t, flow, ftype, flags, sid, payload, deadline);
        if control < 0 { timed_out = clock_ns() >= deadline; ok_stream = false; break; }
        if control > 0 { continue; }
        if sid != flow.stream_id { continue; }

        if ftype == H2_FRAME_HEADERS {
            let frag, fok = grpc_extract_frame_slice(ftype, flags, payload);
            if !fok { ok_stream = false; break; }
            var hfrag: u8[>..] = [];
            hfrag.append(frag);
            var end_hdrs = (flags & H2_FLAG_END_HEADERS) != 0;
            let end_st = (flags & H2_FLAG_END_STREAM) != 0;
            while !end_hdrs {
                var ctype: u8 = 0;
                var cflags: u8 = 0;
                var csid: u64 = 0;
                var cpay: u8[>..] = [];
                let read_fragment = grpc_read_origin_frame(up_t, client, h2_conn, rx, rx_off, ctype, cflags, csid, cpay, deadline);
                if read_fragment <= 0 {
                    timed_out = read_fragment == -4;
                    ok_stream = false;
                    break;
                }
                if ctype != H2_FRAME_CONTINUATION || csid != flow.stream_id || hfrag.len + cpay.len > 65536 {
                    ok_stream = false;
                    break;
                }
                hfrag.append(cpay);
                end_hdrs = (cflags & H2_FLAG_END_HEADERS) != 0;
            }
            if !ok_stream { break; }

            var d_status: i32 = 200;
            var d_names: Span[>..] = [];
            var d_vals: Span[>..] = [];
            var d_buf: u8[>..] = [];
            if !grpc_decode_hblock_pairs(origin_decoder, hfrag, d_status, d_names, d_vals, d_buf) {
                ok_stream = false;
                break;
            }

            if !got_initial_hdrs {
                got_initial_hdrs = true;
                out_status = d_status;
                out_resp.status_code = d_status;
                for i in d_names.len {
                    let kn = span_slice(d_buf, d_names[i]);
                    let kv = span_slice(d_buf, d_vals[i]);
                    out_resp.h_names.push(arena_push(out_resp.buf, kn));
                    out_resp.h_vals.push(arena_push(out_resp.buf, kv));
                }
                if h2_stream_id > 0 {
                    var c_hblock: u8[>..] = [];
                    grpc_encode_raw_headers_hblock(
                        d_status, true, d_names, d_vals, d_buf, extra_resp_hdrs, c_hblock,
                    );
                    let c_flags: u8 = if end_st {
                        H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM
                    } else {
                        H2_FLAG_END_HEADERS
                    };
                    let sent = if h2_conn { h2_send_header_block_fc(client, h2_conn, c_hblock, end_st, total_deadline) }
                        else { h2_write_frame(client, H2_FRAME_HEADERS, c_flags, h2_stream_id, c_hblock) };
                    if !sent {
                        ok_stream = false;
                        break;
                    }
                    out_streamed = true;
                }
            } else {
                if !end_st { ok_stream = false; break; }
                if live_request {
                    grpc_encode_raw_headers_hblock(200, false, d_names, d_vals, d_buf, "", pending.trailers);
                    pending.ended = true;
                    pending.has_trailers = true;
                    idle_deadline = total_deadline;
                    continue;
                }
                for i in d_names.len {
                    let kn = span_slice(d_buf, d_names[i]);
                    let kv = span_slice(d_buf, d_vals[i]);
                    out_trailers_hdrs.append(kn);
                    out_trailers_hdrs.append(": ");
                    out_trailers_hdrs.append(kv);
                    out_trailers_hdrs.append("\r\n");
                }
                if h2_stream_id > 0 {
                    var t_hblock: u8[>..] = [];
                    grpc_encode_raw_headers_hblock(
                        200, false, d_names, d_vals, d_buf, "", t_hblock,
                    );
                    let sent = if h2_conn { h2_send_header_block_fc(client, h2_conn, t_hblock, end_st, total_deadline) }
                        else { h2_write_frame(client, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, h2_stream_id, t_hblock) };
                    if !sent {
                        ok_stream = false;
                        break;
                    }
                }
            }
            if end_st { stream_ended = true; }
            idle_deadline = timeout_deadline_ns(clock_ns(), idle_ms);
            continue;
        }

        if ftype == H2_FRAME_DATA {
            let chunk, dok = grpc_extract_frame_slice(ftype, flags, payload);
            if !dok || !got_initial_hdrs { ok_stream = false; break; }
            let end_st = (flags & H2_FLAG_END_STREAM) != 0;
            if payload.len > pending.window { ok_stream = false; reset_code = H2_ERR_FLOW_CONTROL_ERROR; break; }
            pending.window -= payload.len;
            if live_request {
                pending.data.append(chunk);
                pending.ended = end_st;
                idle_deadline = if end_st { total_deadline } else { timeout_deadline_ns(clock_ns(), idle_ms) };
                if !grpc_ack_response_bytes(up_t, pending, payload.len - chunk.len, deadline) { ok_stream = false; break; }
                continue;
            }
            if h2_stream_id > 0 {
                let sent = if h2_conn { h2_send_data_fc(client, h2_conn, chunk, end_st, total_deadline) }
                    else { h2_write_data_chunks(client, h2_stream_id, chunk, end_st) };
                if !sent {
                    ok_stream = false;
                    break;
                }
            } else if chunk.len > 0 {
                body_acc.append(chunk);
            }
            out_bytes += chunk.len;
            if end_st { stream_ended = true; }
            idle_deadline = timeout_deadline_ns(clock_ns(), idle_ms);
            if !end_st && !grpc_ack_response_bytes(up_t, pending, payload.len, total_deadline) {
                ok_stream = false;
                break;
            }
        }
    }

    ok_stream = ok_stream && stream_ended;
    if !got_initial_hdrs || !ok_stream {
        if out_streamed && h2_stream_id > 0 {
            h2_abort_response(client, h2_stream_id, h2_conn, reset_code);
        } else if timed_out {
            grpc_upstream_timeout(out_resp, out_status);
        } else if !out_streamed {
            set_json_msg(out_resp, 502, "{\"error\":{\"code\":\"bad_gateway\",\"message\":\"grpc upstream stream failed\"}}");
            out_status = 502;
        }
        return false;
    }
    // Do not retain early responses, unparsed control frames or exhausted
    // sessions. Reclaim only the credit actually consumed on this connection.
    if live_request && request_sent && flow.allow_next && flow.received_settings && flow.stream_id < 511 &&
        rx.len == rx_off && flow.conn_window > 0 && pending.window >= 0 && pending.window <= H2_DEFAULT_WINDOW_SIZE {
        let used = H2_DEFAULT_WINDOW_SIZE - pending.window;
        if used == 0 || h2_send_window_update(up_t, 0, used, total_deadline, true) {
            session.can_reuse = true;
            flow.stream_id += 2;
            flow.stream_window = flow.initial_window;
        }
    }
    if h2_stream_id == 0 && body_acc.len > 0 {
        out_resp.body = arena_push(out_resp.buf, body_acc);
    }
    return true;
}

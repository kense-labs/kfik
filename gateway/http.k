namespace kgateway;

import std;
import net;
import os;
import channel;

const HTTP_BUFFERED_BODY_LIMIT: i64 = 64 * 1024 * 1024;

struct Transport {
    management_reply: bool = false,
    head_response: bool = false,
    net_fd: i64 = -1,
    tls_ssl: u64 = 0,
    stop_on_signal: bool = false,
    io_timeout_ms: i64 = 0,
    h2_relay_in: channel::ByteChannel = channel::ByteChannel { id: 0 },
    h2_relay_out: channel::ByteChannel = channel::ByteChannel { id: 0 },
    relay_wakeup: i64 = 0,
    h2_worker_inbox: u64 = 0,
    h2_tls_nonblocking: bool = false,
    nonblocking: bool = false,
    ep_registered: bool = false,
    http1_relay_out: channel::ByteChannel = channel::ByteChannel { id: 0 },
}

fn h2_has_output_relay(t: Transport) -> bool {
    return t.h2_worker_inbox != 0 || t.h2_relay_out.id != 0;
}

fn transport_read(t: Transport, out: u8[>..]&, max_bytes: i64) -> i64 {
    if t.stop_on_signal || t.nonblocking { return upstream_read_until(t, out, max_bytes, 0); }
    return transport_read_blocking(t, out, max_bytes);
}

fn transport_read_blocking(t: Transport, out: u8[>..]&, max_bytes: i64) -> i64 {
    if t.tls_ssl != 0 {
        return tls_read(t.tls_ssl, out, max_bytes);
    }
    if t.net_fd <= 0 { return -1; }
    return net_read(t.net_fd, out, max_bytes);
}

fn transport_write_all(t: Transport, data: const u8[:]) -> bool {
    if t.http1_relay_out.id != 0 { return http1_worker_write(t, data); }
    if t.stop_on_signal || t.nonblocking {
        let deadline = if t.io_timeout_ms > 0 { timeout_deadline_ns(clock_ns(), t.io_timeout_ms) } else { 0 };
        return upstream_write_until(t, data, deadline) > 0;
    }
    var off: i64 = 0;
    while off < data.len {
        let n = if t.tls_ssl != 0 {
            tls_write(t.tls_ssl, data[off..])
        } else {
            net_write(t.net_fd, data[off..])
        };
        if n <= 0 { return false; }
        off += n;
    }
    return true;
}

// The native TLS try operations return -2 for WANT_READ and -3 for WANT_WRITE.
// An upstream operation uses -4 for its elapsed monotonic deadline.
fn upstream_wait_ready(fd: i64, events: i32, deadline_ns: i64, stop_on_signal: bool = false) -> i32 {
    if fd <= 0 { return -1; }
    let socket_fd = (fd - 1) as! u64;
    loop {
        if stop_on_signal && stop_requested() { return -1; }
        let remaining = if deadline_ns > 0 { deadline_ns - clock_ns() } else { 2147483647000000 };
        if remaining <= 0 { return -4; }
        let max_wait_ns = if stop_on_signal { 80000000 } else { 2147483647000000 };
        let wait_ms = ((min(remaining, max_wait_ns) + 999999) / 1000000) as! i32;
        var interrupted: i32 = 0;
        let ready = net_raw_poll(socket_fd, events, wait_ms, interrupted);
        if ready > 0 { return 1; }
        if ready < 0 && interrupted == 0 { return -1; }
    }
}

fn upstream_write_until(t: Transport, data: const u8[:], deadline_ns: i64) -> i32 {
    var offset = 0;
    while offset < data.len {
        if t.stop_on_signal && stop_requested() { return -1; }
        if deadline_ns > 0 && clock_ns() >= deadline_ns { return -4; }
        let n = if t.tls_ssl != 0 { tls_write_some(t.tls_ssl, data[offset..]) }
            else { net_write_some(t.net_fd, data[offset..]) };
        if n > 0 {
            offset += n;
        } else {
            if n == -1 || (n == 0 && t.tls_ssl != 0) { return -1; }
            let events: i32 = if n == -2 { 1 } else { 2 };
            let ready = upstream_wait_ready(t.net_fd, events, deadline_ns, t.stop_on_signal);
            if ready < 0 { return ready; }
        }
    }
    return if deadline_ns == 0 || clock_ns() < deadline_ns { 1 } else { -4 };
}

fn upstream_read_until(upstream: Transport, out: u8[>..]&, max_bytes: i64, expires: i64, client_fd: i64 = -1) -> i64 {
    if expires <= 0 && !upstream.stop_on_signal && !upstream.h2_tls_nonblocking && !upstream.nonblocking { return transport_read_blocking(upstream, out, max_bytes); }
    let read_deadline = if expires > 0 || upstream.io_timeout_ms <= 0 { expires }
        else { timeout_deadline_ns(clock_ns(), upstream.io_timeout_ms) };
    loop {
        if upstream.stop_on_signal && stop_requested() { return -1; }
        let now = clock_ns();
        let drain = if client_fd > 0 { stream_drain_deadline() } else { 0 };
        let deadline = if drain > 0 && (read_deadline <= 0 || drain < read_deadline) { drain } else { read_deadline };
        if deadline > 0 && now >= deadline { return -4; }
        if client_fd > 0 && socket_peer_closed(client_fd) { return -1; }
        let n = if upstream.tls_ssl != 0 { tls_read(upstream.tls_ssl, out, max_bytes) }
            else { net_read_some(upstream.net_fd, out, max_bytes) };
        if n != -2 && n != -3 { return if deadline <= 0 || clock_ns() < deadline { n } else { -4 }; }
        // A small upstream write can be waiting for the ACK of a previous
        // fragment. Ask Linux to acknowledge it before waiting for more bytes.
        if n == -2 { tcp_quick_ack(upstream.net_fd); }
        let events: i32 = if n == -3 { 2 } else { 1 };
        let poll_deadline = if client_fd > 0 && (deadline <= 0 || now + 40000000 < deadline) { now + 40000000 } else { deadline };
        let ready = upstream_wait_ready(upstream.net_fd, events, poll_deadline, upstream.stop_on_signal);
        if ready == -1 { return -1; }
    }
}

fn relay_upstream_read(
    upstream: Transport, client: Transport, out: u8[>..]&, max_bytes: i64, expires: i64, h2_conn: H2Connection?,
) -> i64 {
    if !h2_conn { return upstream_read_until(upstream, out, max_bytes, expires, client.net_fd); }
    loop {
        let now = clock_ns();
        let drain = stream_drain_deadline();
        let deadline = if drain > 0 { min(expires, drain) } else { expires };
        if now >= deadline { return -4; }
        if !h2_service_controls(client, h2_conn, deadline) { return -1; }
        let start = out.len;
        let n = upstream_read_until(upstream, out, max_bytes, min(deadline, now + 40000000));
        if n != -4 { return n; }
        if clock_ns() >= deadline { return -4; }
        // Keep bytes read as the polling interval elapsed.
        if out.len > start { return out.len - start; }
    }
}

struct BodyReadDeadline {
    total_ns: i64 = 0,
    idle_ms: i64 = 0,
    idle_ns: i64 = 0,
}

fn response_body_read(t: Transport, raw: u8[>..]&, max_bytes: i64, deadline: BodyReadDeadline&) -> i64 {
    let n = upstream_read_until(t, raw, max_bytes, deadline.idle_ns);
    if n > 0 && deadline.total_ns > 0 {
        deadline.idle_ns = min(deadline.total_ns, timeout_deadline_ns(clock_ns(), deadline.idle_ms));
    }
    return n;
}

fn transport_poll_read(t: Transport, timeout_ms: i32) -> i32 {
    if t.net_fd <= 0 { return -1; }
    return net_poll_read(t.net_fd, timeout_ms);
}

fn transport_close(t: Transport) {
    if t.tls_ssl != 0 {
        tls_close(t.tls_ssl);
    }
    if t.net_fd > 0 {
        net_close(t.net_fd);
    }
}

// Pure-K RFC 3174 SHA-1 used exclusively for RFC 6455 Sec-WebSocket-Accept derivation.
fn sha1_raw(data: const u8[:], out: u8[>..]&) {
    var msg: u8[>..] = [];
    msg.append(data);
    msg.push(0x80);
    while (msg.len % 64) != 56 { msg.push(0); }
    let bit_len = (data.len as u64) * 8;
    for i in 8 {
        msg.push(((bit_len >> (56 - i * 8)) & 0xFF) as! u8);
    }

    var h0: u32 = 0x67452301;
    var h1: u32 = 0xEFCDAB89;
    var h2: u32 = 0x98BADCFE;
    var h3: u32 = 0x10325476;
    var h4: u32 = 0xC3D2E1F0;

    var w: u32[80] = [0; 80];
    var off: i64 = 0;
    while off < msg.len {
        for i in 16 {
            let p = off + i * 4;
            w[i] = ((msg[p] as u32) << 24) | ((msg[p + 1] as u32) << 16) | ((msg[p + 2] as u32) << 8) | msg[p + 3];
        }
        for i in 16..80 {
            w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        var a = h0;
        var b = h1;
        var c = h2;
        var d = h3;
        var e = h4;
        for i in 80 {
            var f: u32 = 0;
            var k: u32 = 0;
            if i < 20 {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999;
            } else if i < 40 {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1;
            } else if i < 60 {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDC;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6;
            }
            let temp = rotl(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl(b, 30);
            b = a;
            a = temp;
        }
        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
        h4 += e;
        off += 64;
    }

    let hs: u32[5] = [h0, h1, h2, h3, h4];
    for hi in 5 {
        let v = hs[hi];
        out.push(((v >> 24) & 0xFF) as! u8);
        out.push(((v >> 16) & 0xFF) as! u8);
        out.push(((v >> 8) & 0xFF) as! u8);
        out.push((v & 0xFF) as! u8);
    }
}

fn websocket_accept_value(sec_key: const u8[:], out: u8[>..]&) {
    var combined: u8[>..] = [];
    combined.append(trim_ascii(sec_key));
    combined.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    var digest: u8[>..] = [];
    sha1_raw(combined, digest);
    b64_encode(digest, out);
}

fn http_status_reason(code: i32) -> const u8[:] {
    if code == 101 { return "Switching Protocols"; }
    if code == 200 { return "OK"; }
    if code == 201 { return "Created"; }
    if code == 204 { return "No Content"; }
    if code == 400 { return "Bad Request"; }
    if code == 401 { return "Unauthorized"; }
    if code == 403 { return "Forbidden"; }
    if code == 404 { return "Not Found"; }
    if code == 405 { return "Method Not Allowed"; }
    if code == 409 { return "Conflict"; }
    if code == 413 { return "Payload Too Large"; }
    if code == 422 { return "Unprocessable Entity"; }
    if code == 429 { return "Too Many Requests"; }
    if code == 500 { return "Internal Server Error"; }
    if code == 502 { return "Bad Gateway"; }
    if code == 503 { return "Service Unavailable"; }
    return "OK";
}

root struct HttpMessage {
    buf: u8[>..] = [],
    method: Span,
    target: Span,
    path: Span,
    query: Span,
    version: Span,
    client_ip: Span,
    status_code: i32 = 200,
    final_response_head: bool = false,
    reason: Span,
    h_names: Span[>..] = [],
    h_vals: Span[>..] = [],
    body: Span,
    content_length: i64 = -1,
    has_cl: bool = false,
    dup_cl: bool = false,
    has_te: bool = false,
    dup_te: bool = false,
    te_chunked_exact: bool = false,
    has_expect_100: bool = false,
    host_hdr_idx: i32 = -1,
    cookie_hdr_idx: i32 = -1,
    upgrade_hdr_idx: i32 = -1,
    h2s_hdr_idx: i32 = -1,
    is_chunked: bool = false,
    keep_alive: bool = true,
    is_sse: bool = false,
    sse_complete: bool = false,
    is_websocket: bool = false,
    body_limit_exceeded: bool = false,
    managed_inference_request: bool = false,
    managed_platform_request: bool = false,
    platform_mcp: PlatformMcpSession = PlatformMcpSession { .. },
    ep_name: Span = Span { .. },
    is_http3: bool = false,
}

fn msg_reset(m: HttpMessage&) {
    m.buf.clear();
    m.method = Span { .. };
    m.target = Span { .. };
    m.path = Span { .. };
    m.query = Span { .. };
    m.version = Span { .. };
    m.client_ip = Span { .. };
    m.status_code = 200;
    m.final_response_head = false;
    m.reason = Span { .. };
    m.h_names.clear();
    m.h_vals.clear();
    m.body = Span { .. };
    m.content_length = -1;
    m.has_cl = false;
    m.dup_cl = false;
    m.has_te = false;
    m.dup_te = false;
    m.te_chunked_exact = false;
    m.has_expect_100 = false;
    m.host_hdr_idx = -1;
    m.cookie_hdr_idx = -1;
    m.upgrade_hdr_idx = -1;
    m.h2s_hdr_idx = -1;
    m.is_chunked = false;
    m.keep_alive = true;
    m.is_sse = false;
    m.sse_complete = false;
    m.is_websocket = false;
    m.body_limit_exceeded = false;
    m.managed_inference_request = false;
    m.managed_platform_request = false;
    if m.platform_mcp.enabled { m.platform_mcp = PlatformMcpSession { .. }; }
    m.ep_name = Span { .. };
    m.is_http3 = false;
}

fn msg_str(m: HttpMessage&, sp: Span) -> const u8[:] {
    span_slice(m.buf, sp)
}

fn msg_header(m: HttpMessage&, name: const u8[:]) -> const u8[:], bool {
    for i in m.h_names.len {
        if ascii_eq_ignore_case(span_slice(m.buf, m.h_names[i]), name) {
            return span_slice(m.buf, m.h_vals[i]), true;
        }
    }
    return "", false;
}

fn msg_single_bearer(m: HttpMessage&) -> const u8[:] {
    var count = 0;
    for i in m.h_names.len {
        if ascii_eq_ignore_case(msg_str(m, m.h_names[i]), "Authorization") { count++; }
    }
    if count != 1 { return ""; }
    let authorization, _ = msg_header(m, "Authorization");
    if authorization.len <= 7 || !ascii_eq_ignore_case(authorization[..7], "Bearer ") { return ""; }
    return authorization[7..];
}

fn msg_unique_header(m: HttpMessage&, name: const u8[:]) -> const u8[:], bool, bool {
    var found = -1;
    for i in m.h_names.len {
        if ascii_eq_ignore_case(msg_str(m, m.h_names[i]), name) {
            if found >= 0 { return "", true, false; }
            found = i;
        }
    }
    if found < 0 { return "", false, true; }
    return msg_str(m, m.h_vals[found]), true, true;
}

fn msg_remove_header(m: HttpMessage&, name: const u8[:]) {
    var kept = 0;
    for i in m.h_names.len {
        if !ascii_eq_ignore_case(msg_str(m, m.h_names[i]), name) { // bce:elide
            m.h_names[kept] = m.h_names[i];
            m.h_vals[kept] = m.h_vals[i];
            kept++;
        }
    }
    while m.h_names.len > kept {
        m.h_names.pop();
        m.h_vals.pop();
    }
}

// 1 = complete, -1 = invalid or interrupted, -2 = body limit, -4 = timeout.
fn read_chunked_body(
    t: Transport, raw: u8[>..]&, off_in: i64, out_body: u8[>..]&, body_limit: i64, deadline: BodyReadDeadline&,
    consumed: i64&,
) -> i32 {
    var pos = off_in;
    loop {
        var crlf = find_bytes(raw, "\r\n", pos);
        while crlf < 0 {
            let before = raw.len;
            let n = response_body_read(t, raw, 8192, deadline);
            if n <= 0 { return if n == -4 { -4 } else { -1 }; }
            if body_limit >= 0 && raw.len - pos > 65536 { return -2; }
            crlf = find_bytes(raw, "\r\n", max(pos, before - 1));
        }
        var raw_line = raw[pos..crlf];
        let semi = find_byte(raw_line, ';');
        let line_no_ext = if semi >= 0 { raw_line[..semi] } else { raw_line };
        let size_line = trim_ascii(line_no_ext);
        if size_line.len == 0 { return -1; }
        var chunk_sz: i64 = 0;
        for i in size_line.len {
            let v = hex_nibble(size_line[i]);
            if v < 0 { return -1; }
            chunk_sz = (chunk_sz << 4) | v;
            if body_limit >= 0 && chunk_sz > body_limit - out_body.len { return -2; }
            if chunk_sz > 64 * 1024 * 1024 { return -1; }
        }
        pos = crlf + 2;
        if chunk_sz == 0 {
            let trailers_at = pos;
            loop {
                let end = find_bytes(raw, "\r\n", pos);
                if end == pos { consumed = end + 2; return 1; }
                if end >= 0 {
                    pos = end + 2;
                } else {
                    if raw.len - trailers_at >= 65536 { return -1; }
                    let n = response_body_read(t, raw, 8192, deadline);
                    if n <= 0 { return if n == -4 { -4 } else { -1 }; }
                }
            }
        }
        while raw.len < pos + chunk_sz + 2 {
            let n = response_body_read(t, raw, 8192, deadline);
            if n <= 0 { return if n == -4 { -4 } else { -1 }; }
        }
        if !bytes_eq(raw[pos + chunk_sz..pos + chunk_sz + 2], "\r\n") { return -1; }
        out_body.append(raw[pos..pos + chunk_sz]);
        pos += chunk_sz + 2;
        if body_limit >= 0 && pos > 65536 && pos > raw.len / 2 {
            var remaining: u8[>..] = [];
            remaining.append(raw[pos..]);
            raw.clear();
            raw.append(remaining);
            pos = 0;
        }
    }
}

fn header_has_token(value: const u8[:], token: const u8[:]) -> bool {
    var pos = 0;
    while pos < value.len {
        let comma = find_byte(value, ',', pos);
        let end = if comma < 0 { value.len } else { comma };
        if ascii_eq_ignore_case(trim_ascii(value[pos..end]), token) { return true; }
        pos = end + 1;
    }
    return false;
}

fn parse_headers_common(head: const u8[:], start: i64, m: HttpMessage&) -> bool {
    var p = start;
    var forbid_keep_alive = false;
    while p < head.len {
        var eol = find_bytes(head, "\r\n", p);
        if eol < 0 { eol = head.len; }
        let line = head[p..eol];
        p = eol + 2;
        if line.len == 0 { continue; }
        let colon = find_byte(line, ':');
        if colon <= 0 { return false; }
        let k = trim_ascii(line[..colon]);
        let v = trim_ascii(line[colon + 1..]);
        let ks = arena_push(m.buf, k);
        let vs = arena_push(m.buf, v);
        let hidx = m.h_names.len as! i32;
        m.h_names.push(ks);
        m.h_vals.push(vs);
        let klen = k.len;
        if klen == 4 {
            if m.host_hdr_idx < 0 && ascii_eq_ignore_case(k, "Host") { m.host_hdr_idx = hidx; }
        } else if klen == 6 {
            if m.cookie_hdr_idx < 0 && ascii_eq_ignore_case(k, "Cookie") { m.cookie_hdr_idx = hidx; }
            else if ascii_eq_ignore_case(k, "Expect") {
                if ascii_eq_ignore_case(v, "100-continue") { m.has_expect_100 = true; }
            }
        } else if klen == 7 {
            if ascii_eq_ignore_case(k, "Upgrade") {
                if m.upgrade_hdr_idx < 0 { m.upgrade_hdr_idx = hidx; }
                if ascii_eq_ignore_case(v, "websocket") { m.is_websocket = true; }
            }
        } else if klen == 10 {
            if ascii_eq_ignore_case(k, "Connection") {
                forbid_keep_alive = forbid_keep_alive || header_has_token(v, "close") || header_has_token(v, "upgrade");
                if forbid_keep_alive { m.keep_alive = false; }
                else if header_has_token(v, "keep-alive") { m.keep_alive = true; }
            }
        } else if klen == 12 {
            if ascii_eq_ignore_case(k, "Content-Type") {
                if find_bytes(v, "text/event-stream") >= 0 { m.is_sse = true; }
            }
        } else if klen == 14 {
            if ascii_eq_ignore_case(k, "Content-Length") {
                if m.has_cl { m.dup_cl = true; }
                m.has_cl = true;
                let cl, ok = parse_i64_slice(v);
                if !ok || cl < 0 || cl > 64 * 1024 * 1024 { return false; }
                m.content_length = cl;
            } else if m.h2s_hdr_idx < 0 && ascii_eq_ignore_case(k, "HTTP2-Settings") {
                m.h2s_hdr_idx = hidx;
            }
        } else if klen == 17 {
            if ascii_eq_ignore_case(k, "Transfer-Encoding") {
                if m.has_te { m.dup_te = true; }
                m.has_te = true;
                if ascii_eq_ignore_case(v, "chunked") {
                    m.te_chunked_exact = true;
                    m.is_chunked = true;
                } else if find_bytes(v, "chunked") >= 0 {
                    m.is_chunked = true;
                }
            }
        }
    }
    return true;
}

// Returns 1 on valid request, 0 on clean EOF before bytes, -1 on error.
fn http_read_request_with_prefix(
    t: Transport, initial_bytes: const u8[:], req: HttpMessage&, restrict_node_body: bool = false,
) -> i32 {
    var raw: u8[>..] = [];
    raw.append(initial_bytes);
    return http_read_request_buffered(t, raw, req, restrict_node_body, -1, false);
}

// Returns the body offset, zero for an incomplete head, or -1 for an invalid one.
fn take_http_request_head(raw: const u8[:], req: HttpMessage&) -> i64 {
    let hdr_end = find_bytes(raw, "\r\n\r\n");
    if hdr_end < 0 { return if raw.len >= 65536 { -1 } else { 0 }; }
    if hdr_end > 1048576 || !http1_header_bytes_ok(hdr_end, 4, 65536) { return -1; }
    msg_reset(req);
    let head = raw[..hdr_end];
    let first_eol = find_bytes(head, "\r\n");
    let req_line = if first_eol >= 0 { head[..first_eol] } else { head };
    let sp1 = find_byte(req_line, ' ');
    if sp1 <= 0 { return -1; }
    let sp2 = find_byte(req_line, ' ', sp1 + 1);
    if sp2 <= sp1 + 1 { return -1; }

    let method = req_line[..sp1];
    let target = req_line[sp1 + 1..sp2];
    let version = req_line[sp2 + 1..];
    if !http1_uri_len_valid(target.len, 16384) { return -1; }
    req.method = arena_push(req.buf, method);
    req.target = arena_push(req.buf, target);
    req.version = arena_push(req.buf, version);
    if bytes_eq(version, "HTTP/1.0") { req.keep_alive = false; }

    let qm = find_byte(target, '?');
    if qm >= 0 {
        req.path = arena_push(req.buf, target[..qm]);
        req.query = arena_push(req.buf, target[qm + 1..]);
    } else {
        req.path = arena_push(req.buf, target);
    }

    if first_eol >= 0 {
        if !parse_headers_common(head, first_eol + 2, req) { return -1; }
    }
    return hdr_end + 4;
}

fn validate_http_request_framing(req: HttpMessage&) -> bool {
    let cl_val = if req.has_cl { req.content_length } else { 0 };
    if !http1_framing_is_safe(req.has_cl, req.dup_cl, cl_val, req.has_te, req.dup_te, req.te_chunked_exact) {
        return false;
    }
    if req.has_te { req.is_chunked = true; }
    return true;
}

fn http_request_expects_continue(req: HttpMessage&, available: i64) -> bool {
    if !req.has_expect_100 { return false; }
    return req.is_chunked || req.content_length > available;
}

fn http_read_request_buffered(
    t: Transport, raw: u8[>..]&, req: HttpMessage&, restrict_node_body: bool, request_limit: i64, retain_tail: bool,
) -> i32 {
    var body_off = take_http_request_head(raw, req);
    while body_off == 0 {
        let n = transport_read(t, raw, 8192);
        if n <= 0 { return if n == 0 && raw.len == 0 { 0 } else { -1 }; }
        body_off = take_http_request_head(raw, req);
    }
    if body_off < 0 { return -1; }
    var body_limit = request_limit;
    if restrict_node_body && bytes_eq(msg_str(req, req.method), "POST") {
        let path = msg_str(req, req.path);
        if ends_with(path, "/snapshots/apply") || ends_with(path, "/snapshots/apply/") {
            body_limit = SNAPSHOT_BODY_LIMIT;
        } else if ends_with(path, "/platform/revocations") || ends_with(path, "/platform/revocations/") {
            body_limit = REVOCATION_BODY_LIMIT;
        }
    }
    if body_limit >= 0 && req.content_length > body_limit {
        req.body_limit_exceeded = true;
        req.keep_alive = false;
        return 1;
    }
    if retain_tail || request_limit >= 0 {
        if !validate_http_request_framing(req) { return -1; }
        if http_request_expects_continue(req, raw.len - body_off) &&
            !transport_write_all(t, "HTTP/1.1 100 Continue\r\n\r\n") { return -1; }
    }
    var consumed = body_off;
    if req.is_chunked {
        var body_buf: u8[>..] = [];
        var unbounded = BodyReadDeadline { .. };
        let rc = read_chunked_body(t, raw, body_off, body_buf, body_limit, unbounded, consumed);
        if rc == -2 {
            req.body_limit_exceeded = true;
            req.keep_alive = false;
            return 1;
        }
        if rc < 0 { return -1; }
        req.body = arena_push(req.buf, body_buf);
    } else if req.content_length > 0 {
        while raw.len - body_off < req.content_length {
            let need = req.content_length - (raw.len - body_off);
            let n = transport_read(t, raw, max(need, 8192));
            if n <= 0 { return -1; }
        }
        req.body = arena_push(req.buf, raw[body_off..body_off + req.content_length]);
        consumed = body_off + req.content_length;
    }
    if retain_tail {
        if consumed == raw.len {
            raw.clear();
        } else {
            var remaining: u8[>..] = [];
            remaining.append(raw[consumed..]);
            raw.clear();
            raw.append(remaining);
        }
    }
    return 1;
}

fn http_read_request(t: Transport, req: HttpMessage&) -> i32 {
    return http_read_request_with_prefix(t, "", req);
}

fn format_stream_response_head(
    resp: HttpMessage&, out: u8[>..]&, extra_headers: const u8[:], keep_alive: bool, fixed_length: bool,
) {
    out.append("HTTP/1.1 ");
    format(out, resp.status_code);
    out.push(' ');
    let reason = msg_str(resp, resp.reason);
    out.append(if reason.len > 0 { reason } else { http_status_reason(resp.status_code) });
    out.append("\r\n");
    for i in resp.h_names.len {
        let kn = msg_str(resp, resp.h_names[i]);
        if ascii_eq_ignore_case(kn, "Transfer-Encoding") || ascii_eq_ignore_case(kn, "Content-Length") ||
            ascii_eq_ignore_case(kn, "Connection") || ascii_eq_ignore_case(kn, "Keep-Alive") { continue; }
        out.append(kn);
        out.append(": ");
        out.append(msg_str(resp, resp.h_vals[i]));
        out.append("\r\n");
    }
    out.append(if keep_alive { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
    if fixed_length {
        out.append("Content-Length: ");
        format(out, resp.content_length);
        out.append("\r\n");
    } else {
        out.append("Transfer-Encoding: chunked\r\n");
    }
    out.append(extra_headers);
    out.append("\r\n");
}

fn sse_tail_push(tail: u8[>..]&, chunk: const u8[:]) {
    if chunk.len == 0 { return; }
    if tail.len + chunk.len > 16384 {
        let keep_off = if tail.len > 8192 { tail.len - 8192 } else { 0 };
        var kept: u8[>..] = [];
        kept.append(tail[keep_off..]);
        tail.clear();
        tail.append(kept);
    }
    if chunk.len > 16384 {
        tail.clear();
        tail.append(chunk[chunk.len - 16384..]);
        return;
    }
    tail.append(chunk);
}

struct UpstreamResponseTimeouts {
    first_deadline_ns: i64 = 0,
    idle_ms: i64 = 300000,
    total_deadline_ns: i64 = 0,
}

fn timeout_deadline_ns(started_at: i64, timeout_ms: i64) -> i64 {
    let max_ms = (9223372036854775807 - started_at) / 1000000;
    return started_at + min(max_ms, timeout_ms) * 1000000;
}

fn managed_sse_done(tail: const u8[:]) -> bool {
    var start = 0;
    while start < tail.len {
        let end = find_byte(tail, '\n', start);
        if end < 0 { return false; }
        let line = trim_ascii(tail[start..end]);
        if starts_with(line, "data:") && bytes_eq(trim_ascii(line[5..]), "[DONE]") {
            let next = find_byte(tail, '\n', end + 1);
            if next >= 0 && trim_ascii(tail[end + 1..next]).len == 0 { return true; }
        }
        start = end + 1;
    }
    return false;
}

fn stream_body_emit(
    client: Transport, stream: u64, bytes: const u8[:], fixed_length: bool,
    h2_conn: H2Connection?, deadline_ns: i64,
) -> bool {
    if bytes.len == 0 { return true; }
    if h2_conn { return h2_send_data_fc(client, h2_conn, bytes, false, deadline_ns); }
    if stream > 0 { return h2_write_data_chunks(client, stream, bytes, false); }
    if fixed_length { return transport_write_all(client, bytes); }
    var framed: u8[>..] = [];
    append_http1_chunk(framed, bytes);
    return transport_write_all(client, framed);
}

fn append_http1_chunk(framed: u8[>..]&, bytes: const u8[:]) {
    var size: u8[>..] = [];
    var remaining = bytes.len;
    let hex = "0123456789abcdef";
    while remaining > 0 {
        size.push(hex[remaining & 15]);
        remaining >>= 4;
    }
    for i in size.len { framed.push(size[size.len - i - 1]); }
    framed.append("\r\n");
    framed.append(bytes);
    framed.append("\r\n");
}

fn managed_sse_chunk_size(line: const u8[:], buffered: bool = false) -> i64 {
    let extensions = find_byte(line, ';');
    let digits = trim_ascii(if extensions >= 0 { line[..extensions] } else { line });
    if digits.len == 0 || (!buffered && digits.len > 8) { return -1; }
    var size = 0;
    for byte in digits {
        let digit = hex_nibble(byte);
        if digit < 0 { return -1; }
        size = (size << 4) | digit;
        if buffered && size > 64 * 1024 * 1024 { return -1; }
    }
    return size;
}

const STREAM_BODY_MORE: i32 = 0;
const STREAM_BODY_DATA: i32 = 1;
const STREAM_BODY_END: i32 = 2;

struct StreamBodyDecoder {
    offset: i64 = 0,
    remaining: i64 = -1,
    chunked: bool = false,
    chunk_terminator: bool = false,
    trailers: bool = false,
    trailer_bytes: i64 = 0,
    buffered: bool = false,
}

// Returns one decoded span at a time. The caller owns transport reads and deadlines.
fn stream_body_next_capture(
    body: StreamBodyDecoder&, wire: const u8[:], eof: bool, data: Span&, trailers: u8[>..]&
) -> i32 requires body.offset >= 0 && body.offset <= wire.len && body.trailer_bytes <= 65536
  ensures result >= -1 && result <= STREAM_BODY_END {
    if body.chunked && body.remaining == 0 && !body.trailers {
        if body.chunk_terminator {
            if wire.len - body.offset < 2 { return if eof { -1 } else { STREAM_BODY_MORE }; }
            if !bytes_eq(wire[body.offset..body.offset + 2], "\r\n") { return -1; }
            body.offset += 2;
            body.chunk_terminator = false;
        }
        let end = find_bytes(wire, "\r\n", body.offset);
        if end < 0 {
            return if eof || (!body.buffered && wire.len - body.offset > 8192) { -1 } else { STREAM_BODY_MORE };
        }
        body.remaining = managed_sse_chunk_size(wire[body.offset..end], body.buffered);
        if body.remaining < 0 { return -1; }
        body.offset = end + 2;
        body.trailers = body.remaining == 0;
    }
    if body.trailers {
        loop {
            let end = find_bytes(wire, "\r\n", body.offset);
            if end < 0 {
                return if eof || body.trailer_bytes + wire.len - body.offset >= 65536 { -1 } else { STREAM_BODY_MORE };
            }
            body.trailer_bytes += end + 2 - body.offset;
            if body.trailer_bytes > 65536 { return -1; }
            let finished = end == body.offset;
            if !finished && !body.buffered && find_byte(wire[body.offset..end], ':') <= 0 { return -1; }
            if !finished {
                trailers.append(wire[body.offset..end]);
                trailers.append("\r\n");
            }
            body.offset = end + 2;
            if finished { return STREAM_BODY_END; }
        }
    }
    if body.remaining == 0 { return STREAM_BODY_END; }
    var size = wire.len - body.offset;
    if size == 0 {
        if !eof { return STREAM_BODY_MORE; }
        return if body.remaining < 0 { STREAM_BODY_END } else { -1 };
    }
    if body.remaining >= 0 {
        size = min(size, body.remaining);
        body.remaining -= size;
        body.chunk_terminator = body.chunked && body.remaining == 0;
    }
    data = Span { off: body.offset, len: size };
    body.offset += size;
    return STREAM_BODY_DATA;
}

fn stream_body_next(body: StreamBodyDecoder&, wire: const u8[:], eof: bool, data: Span&) -> i32 {
    var ignored: u8[>..] = [];
    return stream_body_next_capture(body, wire, eof, data, ignored);
}

fn stream_body_compact(body: StreamBodyDecoder&, wire: u8[>..]&) {
    if body.offset == 0 { return; }
    let unread = wire.len - body.offset;
    if unread > 0 { wire[..unread].move_from(wire[body.offset..]); }
    wire.resize(unread, 0);
    body.offset = 0;
}

fn drain_stream_trailers(
    upstream: Transport, client: Transport, wire: u8[>..]&, start: i64, deadline_ns: i64, h2_conn: H2Connection?,
) -> i64 {
    var decoder = StreamBodyDecoder { offset: start, trailers: true, .. };
    var unused = Span { .. };
    loop {
        let step = stream_body_next(decoder, wire, false, unused);
        if step != STREAM_BODY_MORE { return if step == STREAM_BODY_END { decoder.offset } else { -1 }; }
        if relay_upstream_read(upstream, client, wire, 8192, deadline_ns, h2_conn) <= 0 { return -1; }
    }
}

fn stream_body_reusable(response: HttpMessage&) -> bool {
    let _, length_present, unique_length = msg_unique_header(response, "Content-Length");
    let encoding, transfer_encoded, unique_encoding = msg_unique_header(response, "Transfer-Encoding");
    return response.keep_alive && ((response.content_length >= 0 && length_present && unique_length && !transfer_encoded) ||
        (response.is_chunked && !length_present && unique_encoding && ascii_eq_ignore_case(encoding, "chunked")));
}

fn relay_upstream_stream(
    upstream: Transport, client: Transport, stream: u64, response: HttpMessage&,
    extra_headers: const u8[:], initial: const u8[:], tail: u8[>..]&, transmitted: i64&,
    stop_at_openai_done: bool, client_keep_alive: bool, timeouts: UpstreamResponseTimeouts, h2_conn: H2Connection?,
) -> i32, bool {
    let started_at = clock_ns();
    let total = if timeouts.total_deadline_ns > 0 { timeouts.total_deadline_ns } else { 9223372036854775807 };
    if started_at >= total { return -4, false; }
    let socket_fd = (upstream.net_fd - 1) as! u64;
    var restore_tls = upstream.tls_ssl != 0 && timeouts.first_deadline_ns <= 0;
    if restore_tls && !net_raw_set_nonblock(socket_fd, true) { return -1, false; }
    defer if restore_tls { let _ = net_raw_set_nonblock(socket_fd, false); };
    var idle = timeout_deadline_ns(started_at, timeouts.idle_ms);
    let preserve_length = !response.is_sse && response.content_length >= 0 && !response.is_chunked;
    if h2_conn {
        var block_bytes: u8[>..] = [];
        hpack_encode_response(response, extra_headers, block_bytes, false,
            if preserve_length { response.content_length } else { -1 });
        if !h2_send_header_block_fc(client, h2_conn, block_bytes, false, total) { return -1, true; }
    } else if stream > 0 {
        if !h2_send_sse_headers(client, stream, response, extra_headers) { return -1, false; }
    } else {
        var head: u8[>..] = [];
        format_stream_response_head(response, head, extra_headers, client_keep_alive, preserve_length);
        if !transport_write_all(client, head) { return -1, false; }
    }
    var wire: u8[>..] = [];
    wire.append(initial);
    var body = StreamBodyDecoder { chunked: response.is_chunked,
        remaining: if response.is_chunked { 0 } else { response.content_length }, .. };
    var eof = false;
    var fully_read = false;
    loop {
        if clock_ns() >= total { return -1, true; }
        if stop_at_openai_done && managed_sse_done(tail) {
            fully_read = !body.chunked && body.remaining == 0;
            break;
        }
        var data = Span { .. };
        let step = stream_body_next(body, wire, eof, data);
        if step == STREAM_BODY_END { fully_read = true; break; }
        if step < 0 { return -1, true; }
        if step == STREAM_BODY_MORE {
            stream_body_compact(body, wire);
            let read = relay_upstream_read(upstream, client, wire, 8192, min(idle, total), h2_conn);
            if read < 0 { return -1, true; }
            eof = read == 0;
            continue;
        }
        let bytes = span_slice(wire, data);
        if response.is_sse { sse_tail_push(tail, bytes); }
        if !stream_body_emit(client, stream, bytes, preserve_length, h2_conn, total) { return -1, true; }
        idle = timeout_deadline_ns(clock_ns(), timeouts.idle_ms);
        transmitted += bytes.len;
    }
    if clock_ns() >= total { return -1, true; }
    let complete = if h2_conn { h2_send_data_fc(client, h2_conn, "", true, total) }
        else if stream > 0 { h2_write_data_chunks(client, stream, "", true) }
        else { preserve_length || transport_write_all(client, "0\r\n\r\n") };
    response.sse_complete = complete;
    // An early [DONE] may leave unread origin bytes. Reuse only a fully framed message.
    if restore_tls && net_raw_set_nonblock(socket_fd, false) { restore_tls = false; }
    response.keep_alive = complete && !restore_tls && fully_read && body.offset == wire.len && stream_body_reusable(response);
    return if complete { 1 } else { -1 }, true;
}

fn can_relay_http_body(resp: HttpMessage&, initial_size: i64) -> bool {
    let te, has_transfer_encoding, unique_te = msg_unique_header(resp, "Transfer-Encoding");
    if has_transfer_encoding {
        return unique_te && resp.is_chunked && ascii_eq_ignore_case(te, "chunked") && resp.content_length < 0;
    }
    if resp.content_length < 0 { return true; }
    let _, _, unique_length = msg_unique_header(resp, "Content-Length");
    return unique_length && initial_size < resp.content_length;
}

// A complete informational head is consumed here. Only the final head populates resp.
fn take_http_response_head(raw: u8[>..]&, resp: HttpMessage&) -> i64 {
    loop {
        let hdr_end = find_bytes(raw, "\r\n\r\n");
        if hdr_end < 0 { return if raw.len >= 65536 { -1 } else { 0 }; }
        if hdr_end > 65536 { return -1; }
        let body_off = hdr_end + 4;
        block {
            let head = raw[..hdr_end];
            let first_eol = find_bytes(head, "\r\n");
            let st_line = if first_eol >= 0 { head[..first_eol] } else { head };
            let sp1 = find_byte(st_line, ' ');
            if sp1 <= 0 { return -1; }
            let sp2 = find_byte(st_line, ' ', sp1 + 1);
            let status_end = if sp2 < 0 { st_line.len } else { sp2 };
            let code, valid = parse_i64_slice(st_line[sp1 + 1..status_end]);
            if !valid || code < 100 || code > 599 { return -1; }
            if code >= 200 || code == 101 {
                resp.keep_alive = bytes_eq(st_line[..sp1], "HTTP/1.1");
                resp.status_code = code as! i32;
                if sp2 >= 0 && sp2 + 1 < st_line.len { resp.reason = arena_push(resp.buf, st_line[sp2 + 1..]); }
                if first_eol >= 0 && !parse_headers_common(head, first_eol + 2, resp) { return -1; }
                resp.final_response_head = true;
                return body_off;
            }
        }
        var rest: u8[>..] = [];
        rest.append(raw[body_off..]);
        raw.clear();
        raw.append(rest);
    }
}

fn read_http_response_head(upstream: Transport, raw: u8[>..]&, resp: HttpMessage&, deadline_ns: i64,
    client: Transport = Transport { .. }, h2_conn: H2Connection? = null,
) -> i64 {
    loop {
        if deadline_ns > 0 && clock_ns() >= deadline_ns { return -4; }
        let head = take_http_response_head(raw, resp);
        if head != 0 { return head; }
        let chunk: i64 = if raw.len == 0 { 32768 } else { 8192 };
        let n = if h2_conn && deadline_ns > 0 { relay_upstream_read(upstream, client, raw, chunk, deadline_ns, h2_conn) }
            else { upstream_read_until(upstream, raw, chunk, deadline_ns) };
        if n <= 0 { return if n == -4 { -4 } else { -1 }; }
    }
}

// Reads HTTP response from `upstream`. When `stream_sse && resp.is_sse`, writes headers to `client`
// immediately and forwards incoming SSE chunks/frames unbuffered (HTTP/1.1 or HTTP/2 DATA frames when h2_stream_id > 0),
// while retaining up to 16KB of trailing SSE payload in `out_sse_tail` for post-stream token accounting.
fn http_read_response_and_maybe_stream_ex(
    upstream: Transport,
    resp: HttpMessage&,
    stream_sse: bool,
    client: Transport,
    h2_stream_id: u64,
    h2_extra_hdrs: const u8[:],
    out_sse_tail: u8[>..]&,
    out_streamed_bytes: i64&,
    stop_at_openai_done: bool,
    platform_session: PlatformMcpSession?,
    body_limit: i64 = -1,
    client_keep_alive: bool = false,
    timeouts: UpstreamResponseTimeouts = UpstreamResponseTimeouts { .. },
    response_to_head: bool = false,
    relay_http_body: bool = false,
    h2_conn: H2Connection? = null,
    stream_error_responses: bool = true,
    http1_relay: Http1Relay? = null,
) -> i32, bool {
    out_sse_tail.clear();
    out_streamed_bytes = 0;
    msg_reset(resp);
    var raw: u8[>..] = [];
    let body_off = read_http_response_head(upstream, raw, resp, timeouts.first_deadline_ns, client, h2_conn);
    if body_off < 0 { return body_off as! i32, false; }
    if platform_session && !platform_mcp_protect_response(platform_session, resp) { return -1, false; }

    if resp.status_code == 101 {
        if raw.len > body_off {
            resp.body = arena_push(resp.buf, raw[body_off..]);
        }
        return 1, false;
    }
    if response_to_head || resp.status_code == 204 || resp.status_code == 304 {
        if raw.len > body_off { resp.keep_alive = false; }
        return 1, false;
    }
    if (client.net_fd > 0 || h2_has_output_relay(client) || client.http1_relay_out.id != 0 ||
        (http1_relay && http1_relay.h3_stream != 0)) && (stream_error_responses || resp.status_code < 500) &&
        ((stream_sse && resp.is_sse) ||
        (relay_http_body && can_relay_http_body(resp, raw.len - body_off))) {
        if http1_relay {
            let rc = http1_begin_relay(http1_relay, upstream, client, resp, h2_extra_hdrs, raw[body_off..],
                stop_at_openai_done, client_keep_alive, timeouts);
            return rc, rc == HTTP1_RELAY_PENDING;
        }
        return relay_upstream_stream(upstream, client, h2_stream_id, resp, h2_extra_hdrs,
            raw[body_off..], out_sse_tail, out_streamed_bytes, stop_at_openai_done, client_keep_alive, timeouts, h2_conn);
    }

    var body_deadline = BodyReadDeadline {
        total_ns: timeouts.total_deadline_ns,
        idle_ms: timeouts.idle_ms,
        idle_ns: min(timeouts.total_deadline_ns, timeout_deadline_ns(clock_ns(), timeouts.idle_ms)),
    };
    let limit = if body_limit < 0 { HTTP_BUFFERED_BODY_LIMIT } else { min(body_limit, HTTP_BUFFERED_BODY_LIMIT) };
    if resp.is_chunked {
        var body_buf: u8[>..] = [];
        var consumed: i64 = 0;
        let rc = read_chunked_body(upstream, raw, body_off, body_buf, limit, body_deadline, consumed);
        if rc != 1 { return if rc == -4 { -4 } else { -1 }, false; }
        resp.body = arena_push(resp.buf, body_buf);
    } else if resp.content_length >= 0 {
        if resp.content_length > limit { return -1, false; }
        while raw.len - body_off < resp.content_length {
            let n = response_body_read(upstream, raw, 8192, body_deadline);
            if n <= 0 { return if n == -4 { -4 } else { -1 }, false; }
        }
        if raw.len - body_off > resp.content_length { resp.keep_alive = false; }
        if resp.content_length > 0 {
            resp.body = arena_push(resp.buf, raw[body_off..body_off + resp.content_length]);
        }
    } else {
        loop {
            if raw.len - body_off > limit { return -1, false; }
            let n = response_body_read(upstream, raw, 8192, body_deadline);
            if n == 0 { break; }
            if n < 0 {
                return if n == -4 { -4 } else { -1 }, false;
            }
        }
        if raw.len > body_off {
            resp.body = arena_push(resp.buf, raw[body_off..]);
        }
    }
    if body_deadline.total_ns > 0 && clock_ns() >= body_deadline.total_ns { return -4, false; }
    return 1, false;
}

fn http_read_response_and_maybe_stream(
    upstream: Transport,
    resp: HttpMessage&,
    stream_sse: bool,
    client: Transport,
    h2_stream_id: u64 = 0,
    h2_extra_hdrs: const u8[:] = "",
    body_limit: i64 = -1,
    response_to_head: bool = false,
    timeouts: UpstreamResponseTimeouts = UpstreamResponseTimeouts { .. },
) -> i32, bool {
    var unused_tail: u8[>..] = [];
    var unused_bytes: i64 = 0;
    return http_read_response_and_maybe_stream_ex(upstream, resp, stream_sse, client, h2_stream_id, h2_extra_hdrs,
        unused_tail, unused_bytes, false, null, body_limit, false, timeouts, response_to_head);
}

fn http_send_response(
    t: Transport, status: i32, content_type: const u8[:], body: const u8[:],
    keep_alive: bool = true, extra_headers: const u8[:] = "",
) -> bool {
    var out: u8[>..] = [];
    out.append("HTTP/1.1 ");
    format(out, status);
    out.push(' ');
    out.append(http_status_reason(status));
    out.append("\r\nContent-Type: ");
    out.append(content_type);
    if status != 204 && status != 304 {
        out.append("\r\nContent-Length: ");
        format(out, body.len);
    }
    out.append("\r\nConnection: ");
    out.append(if keep_alive { "keep-alive" } else { "close" });
    out.append("\r\n");
    out.append(extra_headers);
    out.append("\r\n");
    if !t.head_response && status != 204 && status != 304 { out.append(body); }
    if t.management_reply { return qput(ManagementReply { client: t, wire: copy(out), .. }); }
    return transport_write_all(t, out);
}

fn http_send_json(t: Transport, status: i32, body: const u8[:], keep_alive: bool = true) -> bool {
    return http_send_response(t, status, "application/json", body, keep_alive);
}

fn http_write_raw_response(t: Transport, resp: HttpMessage&, extra_hdrs: const u8[:], keep_alive: bool) -> bool {
    var out: u8[>..] = [];
    format_http_response(resp, extra_hdrs, keep_alive, out, t.head_response);
    return transport_write_all(t, out);
}

fn format_http_response(resp: HttpMessage&, extra_hdrs: const u8[:], keep_alive: bool, out: u8[>..]&, head: bool = false) {
    out.append("HTTP/1.1 ");
    format(out, resp.status_code);
    out.push(' ');
    let reason = msg_str(resp, resp.reason);
    out.append(if reason.len > 0 { reason } else { http_status_reason(resp.status_code) });
    out.append("\r\n");
    let body = msg_str(resp, resp.body);
    let metadata_only = head || resp.status_code == 304;
    let length = if metadata_only { resp.content_length } else { body.len };
    var saw_cl = false;
    var saw_conn = false;
    for i in resp.h_names.len {
        let kn = msg_str(resp, resp.h_names[i]);
        if ascii_eq_ignore_case(kn, "Transfer-Encoding") { continue; }
        if ascii_eq_ignore_case(kn, "Content-Length") {
            if saw_cl || length < 0 || resp.status_code == 204 { continue; }
            saw_cl = true;
            out.append("Content-Length: ");
            format(out, length);
            out.append("\r\n");
            continue;
        }
        if ascii_eq_ignore_case(kn, "Connection") {
            saw_conn = true;
            if resp.status_code == 101 {
                out.append("Connection: ");
                out.append(msg_str(resp, resp.h_vals[i]));
                out.append("\r\n");
            } else {
                out.append("Connection: ");
                out.append(if keep_alive { "keep-alive" } else { "close" });
                out.append("\r\n");
            }
            continue;
        }
        out.append(kn);
        out.append(": ");
        out.append(msg_str(resp, resp.h_vals[i]));
        out.append("\r\n");
    }
    if !saw_cl && resp.status_code != 101 && resp.status_code != 204 && length >= 0 {
        out.append("Content-Length: ");
        format(out, length);
        out.append("\r\n");
    }
    if !saw_conn && resp.status_code != 101 {
        out.append("Connection: ");
        out.append(if keep_alive { "keep-alive" } else { "close" });
        out.append("\r\n");
    }
    if extra_hdrs.len > 0 {
        out.append(extra_hdrs);
    }
    out.append("\r\n");
    if !metadata_only && resp.status_code != 204 { out.append(body); }
}

fn http_websocket_relay(client: Transport, upstream: Transport) {
    var empty_ticks: i64 = 0;
    loop {
        if stop_requested() { break; }
        let pr_c = transport_poll_read(client, 50);
        if pr_c < 0 { break; }
        if pr_c > 0 {
            var buf: u8[>..] = [];
            let n = transport_read(client, buf, 16384);
            if n <= 0 { break; }
            if !transport_write_all(upstream, buf) { break; }
            empty_ticks = 0;
        }
        let pr_u = transport_poll_read(upstream, 50);
        if pr_u < 0 { break; }
        if pr_u > 0 {
            var buf: u8[>..] = [];
            let n = transport_read(upstream, buf, 16384);
            if n <= 0 { break; }
            if !transport_write_all(client, buf) { break; }
            empty_ticks = 0;
        }
        if pr_c == 0 && pr_u == 0 {
            empty_ticks++;
            if empty_ticks > 6000 { break; }
        }
    }
}

fn http_client_tls_until(ctx: u64, fd: i64, host: const u8[:], deadline: i64, stop_on_signal: bool) -> u64 {
    let ssl = tls_client_prepare(ctx, fd, host, false);
    if ssl == 0 { return 0; }
    while (deadline == 0 || clock_ns() < deadline) && !(stop_on_signal && stop_requested()) {
        let step = tls_client_handshake_step(ssl);
        if step == 1 && (deadline == 0 || clock_ns() < deadline) { return ssl; }
        if step != -2 && step != -3 { break; }
        let events: i32 = if step == -3 { 2 } else { 1 };
        if upstream_wait_ready(fd, events, deadline, stop_on_signal) < 0 { break; }
    }
    tls_close(ssl);
    return 0;
}

fn http_client_request_bytes(method: const u8[:], host: const u8[:], port: i32, path: const u8[:],
    extra_hdr_lines: const u8[:], body: const u8[:], req: u8[>..]&,
) {
    req.append(method);
    req.push(' ');
    req.append(if path.len > 0 { path } else { "/" });
    req.append(" HTTP/1.1\r\nHost: ");
    append_upstream_authority(host, port, req);
    req.append("\r\nConnection: close\r\n");
    if body.len > 0 {
        req.append("Content-Length: ");
        format(req, body.len);
        req.append("\r\n");
    }
    if extra_hdr_lines.len > 0 {
        req.append(extra_hdr_lines);
    }
    req.append("\r\n");
    req.append(body);
}

fn http_client_request_timeout(
    method: const u8[:],
    url: const u8[:],
    extra_hdr_lines: const u8[:],
    body: const u8[:],
    ca_file: const u8[:],
    client_cert: const u8[:],
    client_key: const u8[:],
    timeout_ms: i64,
    out_resp: HttpMessage&,
    server_name: const u8[:] = "",
    body_limit: i64 = -1,
    tls_unverified: bool = false,
    absolute_deadline: bool = false,
    cancel_on_shutdown: u64 = 0,
) -> bool {
    let use_tls, host, port, path = parse_url_parts(url);
    if port <= 0 || host.len == 0 { return false; }

    // A zero absolute timeout leaves the provider operation open until completion or process shutdown.
    let unbounded = absolute_deadline && timeout_ms == 0;
    let stop_on_signal = unbounded || cancel_on_shutdown != 0;
    let t = if unbounded { 0 } else { clamp(timeout_ms, 100, 300000) };
    let deadline = if absolute_deadline && !unbounded { timeout_deadline_ns(clock_ns(), t) } else { 0 };
    let fd = if unbounded { tcp_connect_interruptible(host, port) }
        else if cancel_on_shutdown != 0 { tcp_connect_cancellable(host, port, min(t, 5000), deadline, cancel_on_shutdown) }
        else { tcp_connect_until(host, port, min(t, 5000), deadline) };
    if fd <= 0 { return false; }
    if !absolute_deadline && !net_raw_set_nonblock((fd - 1) as! u64, false) {
        net_close(fd);
        return false;
    }
    if t > 0 { let _ = net_set_timeout(fd, t as! i32, t as! i32); }

    var ssl: u64 = 0;
    var ctx: u64 = 0;
    if use_tls {
        ctx = if tls_unverified { tls_client_ctx_for_kube(ca_file, client_cert, client_key, true) }
            else { tls_client_ctx_new(ca_file, client_cert, client_key) };
        if ctx == 0 {
            net_close(fd);
            return false;
        }
        let hostname = if server_name.len > 0 { server_name } else { host };
        ssl = if absolute_deadline { http_client_tls_until(ctx, fd, hostname, deadline, stop_on_signal) }
            else { tls_connect(ctx, fd, hostname) };
        if ssl == 0 {
            tls_ctx_free(ctx);
            net_close(fd);
            return false;
        }
    }
    let tr = Transport { net_fd: fd, tls_ssl: ssl, stop_on_signal: stop_on_signal };

    var req: u8[>..] = [];
    http_client_request_bytes(method, host, port, path, extra_hdr_lines, body, req);

    let ok_w = if absolute_deadline { upstream_write_until(tr, req, deadline) > 0 } else { transport_write_all(tr, req) };
    var ok_r = false;
    if ok_w {
        let dummy_client = Transport { net_fd: -1, tls_ssl: 0 };
        let r_rc, _ = http_read_response_and_maybe_stream(tr, out_resp, false, dummy_client, 0, "", body_limit,
            bytes_eq(method, "HEAD"), UpstreamResponseTimeouts { first_deadline_ns: deadline, idle_ms: t, total_deadline_ns: deadline });
        ok_r = r_rc > 0;
    }
    transport_close(tr);
    if ctx != 0 { tls_ctx_free(ctx); }
    return ok_w && ok_r;
}

fn http_client_request(
    method: const u8[:],
    url: const u8[:],
    extra_hdr_lines: const u8[:],
    body: const u8[:],
    ca_file: const u8[:],
    client_cert: const u8[:],
    client_key: const u8[:],
    out_resp: HttpMessage&,
) -> bool {
    return http_client_request_timeout(method, url, extra_hdr_lines, body, ca_file, client_cert, client_key, 10000, out_resp);
}

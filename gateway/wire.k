namespace kgateway;

import std;
import os;
import net;

let WIRE_MAX_BODY: i64 = 8 * 1024 * 1024;

struct WireWorker {
    gate: u64,
    upstream: u8[],
}

struct WireConnection {
    fd: i64,
}

fn wire_route(target: const u8[:]) -> const u8[:], const u8[:] {
    if !starts_with(target, "/wire/") { return "", ""; }
    let tail = target[6..];
    var split = 0;
    while split < tail.len && tail[split] != '/' && tail[split] != '?' { split++; }
    if split == 0 { return "", ""; }
    let rest = if split == tail.len { "/" } else { tail[split..] };
    return tail[..split], rest;
}

fn wire_http_token(token: const u8[:]) -> bool {
    if token.len == 0 { return false; }
    for byte in token {
        if !is_ascii_alnum(byte) && find_byte("!#$%&'*+-.^_`|~", byte) < 0 { return false; }
    }
    return true;
}

fn wire_skip_header(req: HttpMessage&, name: const u8[:]) -> bool {
    if ascii_eq_ignore_case(name, "host") || ascii_eq_ignore_case(name, "content-length") ||
        ascii_eq_ignore_case(name, "accept-encoding") || ascii_eq_ignore_case(name, "expect") ||
        hpack_is_hop_by_hop(name) || ascii_eq_ignore_case(name, "proxy-authenticate") ||
        ascii_eq_ignore_case(name, "proxy-authorization") || ascii_eq_ignore_case(name, "trailer") ||
        ascii_eq_ignore_case(name, "trailers") { return true; }
    for i in req.h_names.len {
        let key = msg_str(req, req.h_names[i]);
        if ascii_eq_ignore_case(key, "connection") && header_has_token(msg_str(req, req.h_vals[i]), name) { return true; }
    }
    return false;
}

fn wire_header_lines(req: HttpMessage&, out: u8[>..]&) -> bool {
    for i in req.h_names.len {
        let name = msg_str(req, req.h_names[i]);
        let value = msg_str(req, req.h_vals[i]);
        if !wire_http_token(name) { return false; }
        for byte in value { if (byte < 32 && byte != '\t') || byte == 127 { return false; } }
        if !wire_skip_header(req, name) {
            out.append(name);
            out.append(": ");
            out.append(value);
            out.append("\r\n");
        }
    }
    return true;
}

fn wire_block(t: Transport, reason: const u8[:], keep_alive: bool) -> bool {
    var json_body: u8[>..] = [];
    json_body.append("{\"error\":\"blocked by a3s wire firewall\",\"reason\":");
    write_json_string(json_body, reason);
    json_body.push('}');
    return http_send_json(t, 403, json_body, keep_alive);
}

fn wire_forward(t: Transport, req: HttpMessage&, gate: u64, origin: const u8[:], agent: const u8[:], rest: const u8[:]) -> bool {
    let keep_alive = req.keep_alive;
    let method = msg_str(req, req.method);
    var headers: u8[>..] = [];
    if !wire_http_token(method) || !wire_header_lines(req, headers) {
        return http_send_json(t, 400, "{\"error\":\"invalid wire request\"}", keep_alive);
    }
    for byte in rest {
        if byte <= 32 || byte >= 127 || byte == '#' {
            return http_send_json(t, 400, "{\"error\":\"invalid wire target\"}", keep_alive);
        }
    }
    var masked: u8[>..] = [];
    var reason: u8[>..] = [];
    var trace: u8[>..] = [];
    var blocked = false;
    let inspected = wire_inspect(gate, 0, agent, rest, msg_str(req, req.body), masked, reason, trace, blocked);
    if inspected == 0 { return http_send_json(t, 502, "{\"error\":\"wire inspection failed\"}", keep_alive); }
    defer wire_result_free(inspected);
    if trace.len > 0 { write_stdout(str(trace, "\n")); }
    if stop_requested() { return false; }
    if blocked { return wire_block(t, reason, keep_alive); }

    var url: u8[>..] = [];
    url.append(origin);
    let scheme = find_bytes(origin, "://");
    if starts_with(rest, "?") && find_byte(origin, '/', scheme + 3) < 0 { url.push('/'); }
    url.append(rest);
    var upstream = HttpMessage { .. };
    if !http_client_request_timeout(method, url, headers, masked, "", "", "", 0, upstream, "", -1, false, true) {
        if stop_requested() { return false; }
        return http_send_json(t, 502, "{\"error\":\"upstream unreachable\"}", keep_alive);
    }
    if stop_requested() { return false; }

    var reply: u8[>..] = [];
    reason.clear();
    trace.clear();
    let evaluated = wire_inspect(gate, inspected, agent, rest, msg_str(upstream, upstream.body), reply, reason, trace, blocked);
    if evaluated == 0 { return http_send_json(t, 502, "{\"error\":\"wire inspection failed\"}", keep_alive); }
    defer wire_result_free(evaluated);
    if trace.len > 0 { write_stdout(str(trace, "\n")); }
    if blocked { return wire_block(t, reason, keep_alive); }

    var forwarded = HttpMessage { .. };
    forwarded.status_code = upstream.status_code;
    let content_type, present = msg_header(upstream, "Content-Type");
    if present {
        forwarded.h_names.push(arena_push(forwarded.buf, "Content-Type"));
        forwarded.h_vals.push(arena_push(forwarded.buf, content_type));
    }
    if !bytes_eq(method, "HEAD") { forwarded.body = arena_push(forwarded.buf, reply); }
    return http_write_raw_response(t, forwarded, "", keep_alive);
}

fn wire_serve_connection(fd: i64, gate: u64, origin: const u8[:]) {
    let t = Transport { net_fd: fd, stop_on_signal: true, io_timeout_ms: 30000 };
    defer transport_close(t);
    var buf: u8[>..] = [];
    var req = HttpMessage { .. };
    while !stop_requested() {
        let read = http_read_request_buffered(t, buf, req, false, WIRE_MAX_BODY, true);
        if read == 0 || stop_requested() { return; }
        let agent, rest = wire_route(msg_str(req, req.target));
        if read < 0 || req.body_limit_exceeded {
            if agent.len > 0 {
                let _ = http_send_json(t, 413, "{\"error\":\"request body too large or unreadable\"}", false);
            } else if req.target.len > 0 {
                let _ = http_send_json(t, 400, "{\"error\":\"invalid wire request\"}", false);
            }
            return;
        }
        let sent = if agent.len == 0 {
            http_send_json(t, 404, "{\"error\":\"not a /wire/<agent>/... route\"}", req.keep_alive)
        } else {
            wire_forward(t, req, gate, origin, agent, rest)
        };
        if !sent || !req.keep_alive { return; }
    }
}

thread_fn wire_worker(worker: WireWorker) {
    defer tls_thread_stop();
    while !stop_requested() {
        let conn, ready = qget<WireConnection>(80);
        if ready { wire_serve_connection(conn.fd, worker.gate, worker.upstream); }
    }
}

fn serve_wire(listen: const u8[:], upstream: const u8[:], policy: const u8[:], error: u8[>..]&) -> bool {
    if !wire_available() {
        error.append("the wire command is unavailable in this build and requires a wire-enabled binary");
        return false;
    }
    var origin: u8[>..] = [];
    if !wire_upstream(upstream, origin) {
        error.append("wire upstream must be an absolute HTTP(S) URL without credentials, query or fragment");
        return false;
    }
    let host, port, valid = split_host_port(listen, -1);
    if !valid { error.append("invalid --listen address"); return false; }
    let gate = wire_open(policy, error);
    if gate == 0 { return false; }
    defer wire_close(gate);
    let listener = net_listen_tcp(host, port);
    if listener <= 0 { error.append("failed to bind wire listener"); return false; }
    install_signal_handlers();
    qlimit<WireConnection>(256);
    var workers: i64[>..] = [];
    for _ in clamp(hardware_threads(), 4, 16) {
        let worker = thread_spawn_contained(wire_worker, WireWorker { gate: gate, upstream: copy(origin) });
        if worker >= 0 { workers.push(worker); }
    }
    if workers.len == 0 {
        net_close(listener);
        error.append("failed to start wire workers");
        return false;
    }
    while !stop_requested() {
        let fd = net_accept(listener, 80);
        if fd > 0 && !qput(WireConnection { fd: fd }) { net_close(fd); }
    }
    net_close(listener);
    loop {
        let conn, ready = qpoll<WireConnection>();
        if !ready { break; }
        net_close(conn.fd);
    }
    for worker in workers { let _ = thread_wait(worker); }
    return true;
}

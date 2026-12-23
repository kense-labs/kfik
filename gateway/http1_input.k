namespace kgateway;

import std;
import net;

const HTTP1_IDLE_TIMEOUT_NS: i64 = 30000000000;
const HTTP1_INPUT_PENDING: i32 = 2;

struct Http1Input {
    active: bool = false,
    first: bool = false,
    deadline: i64 = 0,
    body: StreamBodyDecoder,
}

// Only a complete request reaches admission. Preserve incremental chunk
// parsing, the interim reply, and any following pipelined bytes across turns.
fn http1_read_edge_request(relay: Http1Relay&, client: Transport, raw: u8[>..]&, req: HttpMessage&, first: bool,
    worker_now: i64 = 0,
) -> i32 {
    let input .= relay.state.input;
    let fd = (client.net_fd - 1) as! u64;
    var now = if worker_now > 0 { worker_now } else { clock_ns() };
    if !input.active {
        if !client.nonblocking && client.tls_ssl != 0 && !net::raw_set_nonblock(fd, true) { return -1; }
        tls_resume_writes(client.tls_ssl);
        input.active = true;
        input.first = first;
        input.deadline = now + HTTP1_IDLE_TIMEOUT_NS;
    }
    var parsed = false;
    for iter in 24 {
        if iter > 0 && worker_now == 0 { now = clock_ns(); }
        if now >= input.deadline { return -1; }
        if relay.request.len == 0 {
            let offset = take_http_request_head(raw, req);
            if offset < 0 { return -1; }
            if offset > 0 {
                if !validate_http_request_framing(req) { return -1; }
                parsed = true;
                let cl = if req.has_cl { req.content_length } else { 0 };
                if !req.has_expect_100 && raw.len <= 1048576 && cl <= 1048576 &&
                    http1_single_shot_complete(offset, raw.len, req.is_chunked, cl) {
                    if cl > 0 { req.body = arena_push(req.buf, raw[offset..offset + cl]); }
                    let consumed = offset + cl;
                    if consumed == raw.len {
                        raw.clear();
                    } else {
                        var rem: u8[>..] = [];
                        rem.append(raw[consumed..]);
                        raw.clear();
                        raw.append(rem);
                    }
                    if !client.nonblocking && client.tls_ssl != 0 && !net::raw_set_nonblock(fd, false) { return -1; }
                    input.active = false;
                    relay.unread.clear();
                    relay.state.client_events = HTTP1_WATCH_DISCONNECT;
                    relay.state.wake_at = 0;
                    return 1;
                }
                if http_request_expects_continue(req, raw.len - offset) {
                    relay.output.append("HTTP/1.1 100 Continue\r\n\r\n");
                    relay.state.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
                }
                input.body = StreamBodyDecoder { offset: offset, remaining: if req.is_chunked { 0 } else { max(0, req.content_length) },
                    chunked: req.is_chunked, buffered: true, .. };
                relay.request.append(raw[..offset]);
            }
        }
        if relay.output.len > 0 {
            let wrote = http1_flush_output(relay, client, input.deadline);
            if wrote < 0 { return -1; }
            if wrote == 0 { return HTTP1_INPUT_PENDING; }
            if wrote == 2 { continue; }
        }
        if relay.request.len > 0 {
            var data = Span { .. };
            let next = stream_body_next(input.body, raw, false, data);
            if next < 0 { return -1; }
            if next == STREAM_BODY_DATA {
                relay.send.append(span_slice(raw, data));
                continue;
            }
            if next == STREAM_BODY_END {
                if !parsed && (take_http_request_head(relay.request, req) <= 0 || !validate_http_request_framing(req)) { return -1; }
                req.body = arena_push(req.buf, relay.send);
                stream_body_compact(input.body, raw);
                if !client.nonblocking && client.tls_ssl != 0 && !net::raw_set_nonblock(fd, false) { return -1; }
                input.active = false;
                relay.request.clear();
                relay.send.clear();
                relay.unread.clear();
                relay.state.client_events = HTTP1_WATCH_DISCONNECT;
                relay.state.wake_at = 0;
                return 1;
            }
            stream_body_compact(input.body, raw);
        }
        let count = if client.tls_ssl != 0 { tls_read(client.tls_ssl, raw, 8192) } else { net::read_some(client.net_fd, raw, 8192) };
        if count == -2 || count == -3 {
            relay.state.client_events = if count == -3 { 2 } else { 1 };
            relay.state.wake_at = input.deadline;
            return HTTP1_INPUT_PENDING;
        }
        if count <= 0 { return -1; }
        if worker_now == 0 { now = clock_ns(); }
        input.deadline = now + HTTP1_IDLE_TIMEOUT_NS;
    }
    relay.state.client_events = 1;
    relay.state.wake_at = clock_ns();
    return HTTP1_INPUT_PENDING;
}

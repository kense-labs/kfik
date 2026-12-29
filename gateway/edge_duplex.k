namespace kgateway;

import std;
import net;

const EDGE_DUPLEX_IDLE_NS: i64 = 600000000000;

struct EdgeDuplexFlow {
    offset: i64 = 0,
    eof: bool = false,
    write_closed: bool = false,
    read_events: u8 = 0,
    write_events: u8 = 0,
    write_deadline: i64 = 0,
}

struct Http1WebSocket {
    active: bool = false,
    upgraded: bool = false,
}

struct EdgeDuplexRelay {
    idle_deadline: i64 = 0,
    to_origin: EdgeDuplexFlow,
    to_client: EdgeDuplexFlow,
}

fn edge_duplex_read(src: Transport, flow: EdgeDuplexFlow&, bytes: u8[>..]&, now: i64) -> i32 {
    let count = if src.tls_ssl != 0 { tls_read(src.tls_ssl, bytes, 16384) } else { net_read_some(src.net_fd, bytes, 16384) };
    if count == -2 || count == -3 {
        flow.read_events = if count == -3 { 2 } else { 1 };
        return 0;
    }
    flow.read_events = 0;
    if count < 0 { return -1; }
    if count == 0 { flow.eof = true; return 0; }
    flow.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    return 1;
}

fn edge_duplex_write(dst: Transport, flow: EdgeDuplexFlow&, bytes: u8[>..]&, now: i64) -> i32 {
    if now >= flow.write_deadline { return -1; }
    let data = bytes[flow.offset..];
    let count = if dst.tls_ssl != 0 { tls_write_some(dst.tls_ssl, data) } else { net_write_some(dst.net_fd, data) };
    if count == -2 || count == -3 || (count == 0 && dst.tls_ssl == 0) {
        flow.write_events = if count == -2 { 1 } else { 2 };
        return 0;
    }
    if count <= 0 { return -1; }
    flow.write_events = 0;
    flow.offset += count;
    flow.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    if flow.offset == bytes.len {
        bytes.clear();
        flow.offset = 0;
        flow.write_deadline = 0;
    }
    return 1;
}

// Propagate FIN only after the buffered writes have drained. A TLS
// close_notify closes one direction; the peer can still send a response.
fn edge_duplex_finish_write(dst: Transport, flow: EdgeDuplexFlow&, now: i64) -> bool {
    if flow.write_closed { return true; }
    let status = if dst.tls_ssl != 0 { tls_shutdown_write(dst.tls_ssl) }
        else if net_shutdown_write(dst.net_fd) { 1 } else { -1 };
    if status == -2 || status == -3 {
        if flow.write_deadline == 0 { flow.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS; }
        flow.write_events = if status == -2 { 1 } else { 2 };
        return true;
    }
    if status != 1 { return false; }
    flow.write_events = 0;
    flow.write_deadline = 0;
    flow.write_closed = true;
    return true;
}

fn http1_drive_websocket(relay: Http1Relay&, client: Transport, close_only: bool) -> i32 {
    let ws .= relay.state.websocket;
    relay.state.origin_events = 0;
    if close_only || (stop_requested() && !ws.upgraded) { return -1; }
    if !ws.upgraded {
        relay.state.client_events = HTTP1_WATCH_DISCONNECT;
        for _ in 24 {
            let result = http1_flush_output(relay, client, relay.state.total_deadline);
            if result <= 0 { return result; }
            if result == 2 { continue; }
            ws.upgraded = true;
            edge_begin_duplex(relay);
            break;
        }
        if !ws.upgraded {
            relay.state.wake_at = clock_ns();
            return 0;
        }
    }
    return edge_drive_duplex(relay, client);
}

fn edge_begin_duplex(relay: Http1Relay&) {
    let now = clock_ns();
    relay.state.duplex.idle_deadline = now + EDGE_DUPLEX_IDLE_NS;
    if relay.send.len > 0 { relay.state.duplex.to_origin.write_deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS; }
}

// Keep one buffered read in each direction. When TLS needs the opposite
// event, finish that operation before performing another on the same SSL.
fn edge_drive_duplex(relay: Http1Relay&, client: Transport) -> i32 {
    let duplex .= relay.state.duplex;
    let origin = relay.state.origin.transport;
    let up .= duplex.to_origin;
    let down .= duplex.to_client;
    let now = clock_ns();
    if now >= duplex.idle_deadline { return 1; }
    if (up.write_deadline > 0 && now >= up.write_deadline) ||
        (down.write_deadline > 0 && now >= down.write_deadline) { return -1; }
    for _ in 24 {
        let wrote_client = if relay.output.len > 0 && up.read_events != 2 {
            edge_duplex_write(client, down, relay.output, now)
        } else { 0 };
        let wrote_origin = if relay.send.len > 0 && down.read_events != 2 {
            edge_duplex_write(origin, up, relay.send, now)
        } else { 0 };
        if wrote_client < 0 || wrote_origin < 0 { return -1; }

        let read_client = if !up.eof && relay.send.len == 0 && down.write_events != 1 {
            edge_duplex_read(client, up, relay.send, now)
        } else { 0 };
        let read_origin = if !down.eof && relay.output.len == 0 && up.write_events != 1 {
            edge_duplex_read(origin, down, relay.output, now)
        } else { 0 };
        if read_client < 0 || read_origin < 0 { return -1; }

        let flush_origin = if read_client > 0 && relay.send.len > 0 && down.read_events != 2 {
            edge_duplex_write(origin, up, relay.send, now)
        } else { 0 };
        let flush_client = if read_origin > 0 && relay.output.len > 0 && up.read_events != 2 {
            edge_duplex_write(client, down, relay.output, now)
        } else { 0 };
        if flush_origin < 0 || flush_client < 0 { return -1; }

        if up.eof || down.eof {
            if relay.state.tcp.phase != EDGE_TCP_FORWARD { return 1; }
            if up.eof && relay.send.len == 0 && down.read_events != 2 &&
                !edge_duplex_finish_write(origin, up, now) { return -1; }
            if down.eof && relay.output.len == 0 && up.read_events != 2 &&
                !edge_duplex_finish_write(client, down, now) { return -1; }
            if up.write_closed && down.write_closed { return 1; }
        }
        if wrote_client + wrote_origin + read_client + read_origin + flush_origin + flush_client > 0 {
            duplex.idle_deadline = now + EDGE_DUPLEX_IDLE_NS;
            continue;
        }
        let client_events = down.write_events | up.read_events;
        relay.state.client_events = if client_events > 0 { client_events } else { HTTP1_WATCH_DISCONNECT };
        relay.state.origin_events = up.write_events | down.read_events;
        relay.state.wake_at = duplex.idle_deadline;
        if up.write_deadline > 0 { relay.state.wake_at = min(relay.state.wake_at, up.write_deadline); }
        if down.write_deadline > 0 { relay.state.wake_at = min(relay.state.wake_at, down.write_deadline); }
        return 0;
    }
    relay.state.client_events = HTTP1_WATCH_DISCONNECT;
    relay.state.wake_at = now;
    return 0;
}

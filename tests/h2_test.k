import kgateway from "..";
import std;
import net;
import slice_pool;
import slot_pool;

fn test_grpc_worker_upload_queue() {
    let worker = kgateway::worker_inbox_open();
    assert(worker != 0);
    defer kgateway::worker_inbox_free(worker);
    var frame: u8[>..] = [];
    let large: u8[512] = [42; 512];
    for _ in 3 {
        assert(kgateway::worker_inbox_send(worker, "rpc"));
        assert(kgateway::worker_inbox_recv(worker, frame));
        frame.clear();
        assert(kgateway::worker_upload_recv(worker, frame) == 0);
        for i in 8 {
            let small: u8[1] = [i as! u8];
            assert(kgateway::worker_upload_writable(worker));
            assert(kgateway::worker_upload_send(worker, small) == 1);
        }
        assert(!kgateway::worker_upload_writable(worker));
        assert(kgateway::worker_upload_send(worker, large) == 0);
        for i in 8 {
            frame.clear();
            assert(kgateway::worker_upload_recv(worker, frame) == 1);
            assert(frame.len == 1 && frame[0] == i as! u8);
            assert(kgateway::worker_upload_send(worker, large) == 1);
        }
        frame.clear();
        assert(kgateway::worker_upload_recv(worker, frame) == 1);
        assert(kgateway::bytes_eq(frame, large));
        // Reassignment after cancellation must not expose the seven stale frames.
        kgateway::worker_inbox_close_input(worker);
        kgateway::worker_inbox_notify_completion(worker, 0);
    }
}

fn test_http_worker_output_queue() {
    let worker = kgateway::worker_inbox_open();
    assert(worker != 0);
    defer kgateway::worker_inbox_free(worker);
    var frame: u8[>..] = [];
    let large: u8[512] = [42; 512];

    assert(kgateway::worker_inbox_send(worker, "job"));
    assert(kgateway::worker_inbox_recv(worker, frame));
    frame.clear();
    assert(kgateway::worker_inbox_recv_output(worker, frame) == 0);
    for i in 32 {
        let small: u8[1] = [i as! u8];
        assert(kgateway::worker_inbox_send_output(worker, small, 0) == 1);
    }
    assert(kgateway::worker_inbox_send_output(worker, large, 0) == 0);
    assert(kgateway::worker_inbox_take_output(worker));
    for i in 16 {
        frame.clear();
        assert(kgateway::worker_inbox_recv_output(worker, frame) == 1);
        assert(frame.len == 1 && frame[0] == i as! u8);
        assert(kgateway::worker_inbox_send_output(worker, large, 0) == 1);
    }
    kgateway::worker_inbox_notify_completion(worker, 0);
    for i in 16 {
        frame.clear();
        assert(kgateway::worker_inbox_recv_output(worker, frame) == 1);
        assert(frame.len == 1 && frame[0] == (i + 16) as! u8);
    }
    for _ in 16 {
        frame.clear();
        assert(kgateway::worker_inbox_recv_output(worker, frame) == 1);
        assert(kgateway::bytes_eq(frame, large));
    }
    assert(kgateway::worker_inbox_recv_output(worker, frame) == -1);

    assert(kgateway::worker_inbox_send(worker, "next job"));
    frame.clear();
    assert(kgateway::worker_inbox_recv(worker, frame));
    assert(kgateway::worker_inbox_send_output(worker, large, 0) == 1);
    kgateway::worker_inbox_notify_completion(worker, 0);
    // A cancelled stream can return a completed worker with unread output.
    assert(kgateway::worker_inbox_send(worker, "after cancellation"));
    frame.clear();
    assert(kgateway::worker_inbox_recv(worker, frame));
    assert(kgateway::worker_inbox_recv_output(worker, frame) == 0);
}

fn test_http_worker_credit_and_result() {
    let worker = kgateway::worker_inbox_open();
    assert(worker != 0);
    defer kgateway::worker_inbox_free(worker);
    let response: u8[512] = [77; 512];
    var data: u8[>..] = [];

    assert(kgateway::worker_inbox_send(worker, "job"));
    assert(kgateway::worker_inbox_recv(worker, data));
    assert(kgateway::worker_inbox_take_credit(worker) == 0);
    kgateway::worker_inbox_grant_credit(worker, 16384);
    kgateway::worker_inbox_grant_credit(worker, 8192);
    assert(kgateway::worker_inbox_take_credit(worker) == 24576);
    assert(kgateway::worker_inbox_take_credit(worker) == 0);

    data.clear();
    assert(kgateway::worker_inbox_send_result(worker, response));
    assert(!kgateway::worker_inbox_send_result(worker, "duplicate"));
    assert(!kgateway::worker_inbox_take_result(worker, data));
    kgateway::worker_inbox_grant_credit(worker, 8192);
    kgateway::worker_inbox_close_input(worker);
    assert(kgateway::worker_inbox_take_credit(worker) == -1);
    kgateway::worker_inbox_notify_completion(worker, 0);
    assert(kgateway::worker_inbox_take_result(worker, data));
    assert(kgateway::bytes_eq(data, response));
    assert(!kgateway::worker_inbox_take_result(worker, data));

    assert(kgateway::worker_inbox_send(worker, "next job"));
    data.clear();
    assert(kgateway::worker_inbox_recv(worker, data));
    assert(kgateway::bytes_eq(data, "next job"));
    assert(kgateway::worker_inbox_take_credit(worker) == 0);
    assert(!kgateway::worker_inbox_take_result(worker, data));
}

fn test_borrowed_origin_cancellation() {
    let listener = net::listen_tcp("127.0.0.1", 0);
    assert(listener > 0);
    defer net::close(listener);
    let client = net::connect_tcp("127.0.0.1", net::local_port(listener), 1000);
    assert(client > 0);
    defer net::close(client);
    let peer = net::accept(listener, 1000);
    assert(peer > 0);
    defer net::close(peer);
    assert(net::set_timeout(peer, 1000, 1000));

    let finished = kgateway::dial_cancel_new();
    assert(finished != 0);
    defer kgateway::dial_cancel_free(finished);
    assert(kgateway::dial_cancel_attach_borrowed(finished, client));
    kgateway::dial_cancel_detach(finished);
    kgateway::dial_cancel_request(finished);
    assert(!kgateway::dial_cancel_attach_borrowed(finished, client));

    var payload: u8[>..] = [];
    assert(net::write(client, "x") == 1);
    assert(net::read(peer, payload, 1) == 1 && kgateway::bytes_eq(payload, "x"));

    let active = kgateway::dial_cancel_new();
    assert(active != 0);
    defer kgateway::dial_cancel_free(active);
    assert(kgateway::dial_cancel_attach_borrowed(active, client));
    kgateway::dial_cancel_request(active);
    assert(net::read(peer, payload, 1) == 0);
    kgateway::dial_cancel_detach(active);
}

struct H2TestServerArgs {
    listener_fd: i64,
}

thread_fn h2_test_server(args: H2TestServerArgs) {
    let cfd = net::accept(args.listener_fd, 5000);
    if cfd <= 0 { return; }
    let t = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    var cfg = kgateway::GatewayConfig { .. };
    var cerr: u8[>..] = [];
    let _ = kgateway::parse_and_validate_gateway_config(
        "services \"svc1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:1\" }] } }\nrouters \"r1\" { rule = \"PathPrefix(`/`)\" service = \"svc1\" middlewares = [\"lim\"] }\nmiddlewares \"lim\" { kind = \"body_limit\" body_limit_bytes = 64 }",
        cfg,
        cerr,
    );
    var balancer = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(balancer, cfg);
    var mw_state = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    kgateway::serve_h2_connection(t, "", cfg, balancer, mw_state, pa, spool, stats);
    kgateway::transport_close(t);
}

struct H2ServerCfgArgs {
    listener_fd: i64,
    upstream_port: i32,
}

thread_fn h2_128k_upstream(args: H2TestServerArgs) {
    let cfd = net::accept(args.listener_fd, 5000);
    if cfd <= 0 { return; }
    let t = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    var req = kgateway::HttpMessage { .. };
    if kgateway::http_read_request(t, req) > 0 {
        var hdr: u8[>..] = [];
        hdr.append("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 131072\r\nConnection: close\r\n\r\n");
        let _ = kgateway::transport_write_all(t, hdr);
        var chunk: u8[>..] = [];
        for _ in 16384 { chunk.push('B'); }
        for _ in 8 {
            let _ = kgateway::transport_write_all(t, chunk);
        }
    }
    kgateway::transport_close(t);
}

thread_fn h2_fc_server(args: H2ServerCfgArgs) {
    let cfd = net::accept(args.listener_fd, 5000);
    if cfd <= 0 { return; }
    let t = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    var acl: u8[>..] = [];
    acl.append("services \"svc1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, args.upstream_port);
    acl.append("\" }] } }\nrouters \"r1\" { rule = \"PathPrefix(`/`)\" service = \"svc1\" }\n");
    var cfg = kgateway::GatewayConfig { .. };
    var cerr: u8[>..] = [];
    let _ = kgateway::parse_and_validate_gateway_config(acl, cfg, cerr);
    var balancer = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(balancer, cfg);
    var mw_state = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    kgateway::serve_h2_connection(t, "", cfg, balancer, mw_state, pa, spool, stats);
    kgateway::transport_close(t);
}

thread_fn h2c_upgrade_server(args: H2TestServerArgs) {
    let cfd = net::accept(args.listener_fd, 5000);
    if cfd <= 0 { return; }
    let t = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    var cfg = kgateway::GatewayConfig { .. };
    var cerr: u8[>..] = [];
    let _ = kgateway::parse_and_validate_gateway_config(
        "services \"svc1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:1\" }] } }\nrouters \"r1\" { rule = \"PathPrefix(`/`)\" service = \"svc1\" }",
        cfg,
        cerr,
    );
    var balancer = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(balancer, cfg);
    var mw_state = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    kgateway::serve_http1_connection(t, "", cfg, balancer, mw_state, pa, spool, stats);
    kgateway::transport_close(t);
}

fn test_h2_outbound_flow_control() {
    let u_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(u_lfd > 0);
    let u_port = net::local_port(u_lfd);
    let utid = thread_spawn_contained(h2_128k_upstream, H2TestServerArgs { listener_fd: u_lfd });

    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    let stid = thread_spawn_contained(h2_fc_server, H2ServerCfgArgs { listener_fd: lfd, upstream_port: u_port });

    let cfd = net::connect_tcp("127.0.0.1", port, 3000);
    assert(cfd > 0);
    let ct = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    assert(kgateway::transport_write_all(ct, kgateway::H2_PREFACE));
    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_SETTINGS, 0, 0, ""));

    var rx: u8[>..] = [];
    var roff: i64 = 0;
    var ft: u8 = 0;
    var ff: u8 = 0;
    var fs: u64 = 0;
    var fp: u8[>..] = [];
    for _ in 2 {
        assert(kgateway::h2_read_next_frame(ct, rx, roff, ft, ff, fs, fp));
    }

    var hdr: u8[>..] = [];
    hdr.push(0x82);
    hdr.push(0x86);
    hdr.push(0x04);
    kgateway::hpack_encode_raw_str(hdr, "/large128k");
    hdr.push(0x01);
    kgateway::hpack_encode_raw_str(hdr, "localhost");
    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_HEADERS, kgateway::H2_FLAG_END_HEADERS | kgateway::H2_FLAG_END_STREAM, 1, hdr));

    assert(kgateway::h2_read_next_frame(ct, rx, roff, ft, ff, fs, fp));
    assert(ft == kgateway::H2_FRAME_HEADERS && fs == 1 && fp[0] == 0x88);

    // Server can send at most initial 65535 bytes before pausing on flow control
    var total_body: i64 = 0;
    var got_end = false;
    while total_body < 65535 {
        assert(kgateway::h2_read_next_frame(ct, rx, roff, ft, ff, fs, fp));
        if ft == kgateway::H2_FRAME_DATA && fs == 1 {
            total_body += fp.len;
            if (ff & kgateway::H2_FLAG_END_STREAM) != 0 { got_end = true; }
        }
    }
    assert(total_body == 65535 && !got_end);

    // Replenish connection & stream windows so server delivers the remaining 65537 bytes
    assert(kgateway::h2_send_window_update(ct, 0, 131072));
    assert(kgateway::h2_send_window_update(ct, 1, 131072));
    while !got_end {
        assert(kgateway::h2_read_next_frame(ct, rx, roff, ft, ff, fs, fp));
        if ft == kgateway::H2_FRAME_DATA && fs == 1 {
            total_body += fp.len;
            if (ff & kgateway::H2_FLAG_END_STREAM) != 0 { got_end = true; }
        }
    }
    assert(total_body == 131072);

    kgateway::h2_send_goaway(ct, 1, kgateway::H2_ERR_NO_ERROR);
    net::close(cfd);
    let _ = thread_wait(stid);
    let _ = thread_wait(utid);
    net::close(lfd);
    net::close(u_lfd);
}

fn test_h2c_http1_upgrade() {
    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    let stid = thread_spawn_contained(h2c_upgrade_server, H2TestServerArgs { listener_fd: lfd });

    let cfd = net::connect_tcp("127.0.0.1", port, 3000);
    assert(cfd > 0);
    let ct = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    assert(kgateway::transport_write_all(
        ct,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n",
    ));

    var rx: u8[>..] = [];
    var hdr_end: i64 = -1;
    while hdr_end < 0 {
        let n = kgateway::transport_read(ct, rx, 4096);
        assert(n > 0);
        hdr_end = kgateway::find_bytes(rx, "\r\n\r\n");
    }
    assert(kgateway::starts_with(rx[..hdr_end], "HTTP/1.1 101 Switching Protocols"));

    var tail: u8[>..] = [];
    tail.append(rx[hdr_end + 4..]);
    var roff: i64 = 0;
    var ft: u8 = 0;
    var ff: u8 = 0;
    var fs: u64 = 0;
    var fp: u8[>..] = [];

    // Expect server SETTINGS, Stream 1 HEADERS, Stream 1 DATA
    assert(kgateway::h2_read_next_frame(ct, tail, roff, ft, ff, fs, fp) && ft == kgateway::H2_FRAME_SETTINGS && fs == 0);
    assert(kgateway::h2_read_next_frame(ct, tail, roff, ft, ff, fs, fp) && ft == kgateway::H2_FRAME_HEADERS && fs == 1 && fp[0] == 0x88);
    assert(kgateway::h2_read_next_frame(ct, tail, roff, ft, ff, fs, fp) && ft == kgateway::H2_FRAME_DATA && fs == 1 && kgateway::bytes_eq(fp, "{\"status\":\"ok\"}"));

    // Client completes HTTP/2 preface + SETTINGS + Stream 3 request
    assert(kgateway::transport_write_all(ct, kgateway::H2_PREFACE));
    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_SETTINGS, 0, 0, ""));
    assert(kgateway::h2_read_next_frame(ct, tail, roff, ft, ff, fs, fp) && ft == kgateway::H2_FRAME_SETTINGS && (ff & kgateway::H2_FLAG_ACK) != 0);

    var hdr3: u8[>..] = [];
    hdr3.push(0x82);
    hdr3.push(0x86);
    hdr3.push(0x04);
    kgateway::hpack_encode_raw_str(hdr3, "/healthz");
    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_HEADERS, kgateway::H2_FLAG_END_HEADERS | kgateway::H2_FLAG_END_STREAM, 3, hdr3));
    assert(kgateway::h2_read_next_frame(ct, tail, roff, ft, ff, fs, fp) && ft == kgateway::H2_FRAME_HEADERS && fs == 3 && fp[0] == 0x88);
    assert(kgateway::h2_read_next_frame(ct, tail, roff, ft, ff, fs, fp) && ft == kgateway::H2_FRAME_DATA && fs == 3 && kgateway::bytes_eq(fp, "{\"status\":\"ok\"}"));

    kgateway::h2_send_goaway(ct, 3, kgateway::H2_ERR_NO_ERROR);
    net::close(cfd);
    let _ = thread_wait(stid);
    net::close(lfd);
}

fn test_reuse_pending_request_storage() {
    var bytes = slice_pool<u8> { .. };
    var headers = slot_pool<kgateway::H2RequestHeader> { .. };
    var state = kgateway::H2ConnState { request_bytes: bytes, request_headers: headers, .. };
    var decoder = kgateway::HpackDynTable { .. };
    kgateway::h2_conn_init(state, decoder);

    let first = kgateway::h2_find_or_alloc_slot(state, 1);
    assert(kgateway::h2_slot_add_hdr(state, first, ":method", "POST"));
    assert(kgateway::h2_slot_add_hdr(state, first, ":path", "/first"));
    assert(kgateway::h2_slot_add_hdr(state, first, "x-stream", "first"));
    assert(kgateway::h2_slot_add_data(state, first, "open"));
    let first_usage = state.buffered_bytes;
    var high_water: i64 = 0;
    var message = kgateway::HttpMessage { .. };

    for i in 200 {
        let pending = kgateway::h2_find_or_alloc_slot(state, (3 + i * 2) as u64);
        assert(kgateway::h2_slot_add_hdr(state, pending, ":method", "POST"));
        assert(kgateway::h2_slot_add_hdr(state, pending, ":path", "/second"));
        assert(kgateway::h2_slot_add_hdr(state, pending, "x-stream", "second"));
        assert(kgateway::h2_slot_add_data(state, pending, "first fragment"));
        assert(kgateway::h2_slot_add_data(state, pending, " and second fragment"));
        assert(kgateway::h2_slot_to_http_msg(state, pending, message));
        assert(kgateway::bytes_eq(kgateway::msg_str(message, message.body), "first fragment and second fragment"));
        kgateway::h2_release_slot(state, pending);
        assert(state.buffered_bytes == first_usage);
        if i == 0 { high_water = bytes.items.len; }
        assert(bytes.items.len == high_water && headers.items.len == 2);
    }

    let next = kgateway::h2_find_or_alloc_slot(state, 403);
    assert(kgateway::h2_slot_add_hdr(state, next, ":method", "POST"));
    assert(kgateway::h2_slot_add_hdr(state, next, ":path", "/next"));
    assert(kgateway::h2_slot_add_data(state, next, "waiting"));
    assert(kgateway::h2_slot_add_data(state, first, " again"));
    assert(kgateway::h2_slot_to_http_msg(state, next, message));
    assert(kgateway::bytes_eq(kgateway::msg_str(message, message.body), "waiting"));
    kgateway::h2_release_slot(state, next);
    assert(kgateway::h2_slot_to_http_msg(state, first, message));
    assert(kgateway::bytes_eq(kgateway::msg_str(message, message.body), "open again"));
    let header, found = kgateway::msg_header(message, "x-stream");
    assert(found && kgateway::bytes_eq(header, "first"));
    kgateway::h2_release_slot(state, first);
    assert(state.buffered_bytes == 0);
}

fn test_rust_body_limit_config() {
    let configs: const u8[:][2] = [
        "entrypoints \"web\" { address = \"127.0.0.1:8080\" } middlewares \"limit\" { type = \"body-limit\" max_body_bytes = 64 }",
        "{\"entrypoints\":{\"web\":{\"address\":\"127.0.0.1:8080\"}},\"middlewares\":{\"limit\":{\"type\":\"body-limit\",\"max_body_bytes\":64}}}",
    ];
    for text in configs {
        var cfg = kgateway::GatewayConfig { .. };
        var err: u8[>..] = [];
        assert(kgateway::parse_and_validate_gateway_config(text, cfg, err));
        assert(cfg.middlewares.len == 1);
        assert(kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.middlewares[0].kind), "body_limit"));
        assert(cfg.middlewares[0].body_limit_bytes == 64);
    }
}

fn test_buffered_final_data() {
    var wire: u8[>..] = [];
    kgateway::h2_append_wire_frame(wire, kgateway::H2_FRAME_DATA, kgateway::H2_FLAG_END_STREAM, 257, "body");
    for end in wire.len { assert(!kgateway::h2_buffered_final_data(wire[..end], 257)); }
    assert(!kgateway::h2_buffered_final_data(wire, 1));
    assert(kgateway::h2_buffered_final_data(wire, 257));
    wire[5] = 128;
    assert(kgateway::h2_buffered_final_data(wire, 257));
    wire[4] = 0;
    assert(!kgateway::h2_buffered_final_data(wire, 257));
    wire.clear();
    kgateway::h2_append_wire_frame(wire, kgateway::H2_FRAME_HEADERS, kgateway::H2_FLAG_END_STREAM, 3, "");
    assert(!kgateway::h2_buffered_final_data(wire, 3));
    wire[3] = kgateway::H2_FRAME_DATA;
    assert(kgateway::h2_buffered_final_data(wire, 3));
    wire[1] = 64;
    wire[2] = 1;
    for _ in 16385 { wire.push(0); }
    assert(!kgateway::h2_buffered_final_data(wire, 3));
}

// Our encoder sends non-static status values as literals with name index 8.
fn has_413_status(encoded: const u8[:]) -> bool {
    if encoded.len == 0 || encoded[0] != 0x08 { return false; }
    var pos: i64 = 1;
    var table = kgateway::HpackDynTable { .. };
    var value: u8[>..] = [];
    return kgateway::hpack_decode_str(table, encoded, pos, value) && kgateway::bytes_eq(value, "413");
}

fn main() {
    assert(!has_413_status("\x8c")); // indexed 400
    assert(!has_413_status("\x08\x03400"));
    assert(has_413_status("\x08\x03413"));
    test_buffered_final_data();
    // 1. HPACK Integer Encode/Decode (prefix 4, 5, 6, 7)
    var int_enc: u8[>..] = [];
    kgateway::hpack_encode_int(int_enc, 5, 0x20, 10);
    var ipos: i64 = 0;
    let v1, ok1 = kgateway::hpack_decode_int(int_enc, ipos, 5);
    assert(ok1 && v1 == 10 && ipos == int_enc.len);

    int_enc.clear();
    kgateway::hpack_encode_int(int_enc, 5, 0x00, 1337);
    ipos = 0;
    let v2, ok2 = kgateway::hpack_decode_int(int_enc, ipos, 5);
    assert(ok2 && v2 == 1337 && ipos == int_enc.len);

    int_enc.clear();
    kgateway::hpack_encode_int(int_enc, 7, 0x80, 62);
    ipos = 0;
    let v3, ok3 = kgateway::hpack_decode_int(int_enc, ipos, 7);
    assert(ok3 && v3 == 62 && ipos == 1);

    // 2. RFC 7541 Appendix C.4 Huffman Decode Vectors + Invalid Padding Rejection
    var dt = kgateway::HpackDynTable { .. };
    kgateway::hpack_init(dt);

    var dec: u8[>..] = [];
    var raw_h1: u8[>..] = [];
    let _ = kgateway::hex_decode("f1e3c2e5f23a6ba0ab90f4ff", raw_h1);
    var encoded: u8[>..] = [];
    kgateway::hpack_encode_int(encoded, 7, 0x80, raw_h1.len);
    encoded.append(raw_h1);
    var hpos = 0;
    assert(dt.huff_tree.len == 0);
    assert(kgateway::hpack_decode_str(dt, encoded, hpos, dec) && kgateway::bytes_eq(dec, "www.example.com"));
    assert(hpos == encoded.len && dt.huff_tree.len > 0);

    var raw_h2: u8[>..] = [];
    let _ = kgateway::hex_decode("a8eb10649cbf", raw_h2);
    assert(kgateway::hpack_huffman_decode(dt.huff_tree, raw_h2, dec) && kgateway::bytes_eq(dec, "no-cache"));

    var raw_h3: u8[>..] = [];
    let _ = kgateway::hex_decode("25a849e95ba97d7f", raw_h3);
    assert(kgateway::hpack_huffman_decode(dt.huff_tree, raw_h3, dec) && kgateway::bytes_eq(dec, "custom-key"));

    var raw_h4: u8[>..] = [];
    let _ = kgateway::hex_decode("25a849e95bb8e8b4bf", raw_h4);
    assert(kgateway::hpack_huffman_decode(dt.huff_tree, raw_h4, dec) && kgateway::bytes_eq(dec, "custom-value"));

    // Invalid Huffman padding: 0xff (>7 trailing 1-bits without symbol completion) and non-1 incomplete padding
    let bad_pad_eos: u8[1] = [0xff];
    assert(!kgateway::hpack_huffman_decode(dt.huff_tree, bad_pad_eos, dec));
    let bad_pad_zero: u8[2] = [0x01, 0xf8];
    assert(!kgateway::hpack_huffman_decode(dt.huff_tree, bad_pad_zero, dec));

    // 3. Static & Dynamic Table FIFO eviction / reverse lookup
    var lu_n: u8[>..] = [];
    var lu_v: u8[>..] = [];
    assert(kgateway::hpack_lookup(dt, 2, lu_n, lu_v) && kgateway::bytes_eq(lu_n, ":method") && kgateway::bytes_eq(lu_v, "GET"));
    assert(kgateway::hpack_lookup(dt, 61, lu_n, lu_v) && kgateway::bytes_eq(lu_n, "www-authenticate"));
    assert(!kgateway::hpack_lookup(dt, 62, lu_n, lu_v));

    dt.max_size = 100;
    kgateway::hpack_dyn_add(dt, "x-first", "val1");
    kgateway::hpack_dyn_add(dt, "x-second", "val2");
    assert(kgateway::hpack_lookup(dt, 62, lu_n, lu_v) && kgateway::bytes_eq(lu_n, "x-second") && kgateway::bytes_eq(lu_v, "val2"));
    assert(kgateway::hpack_lookup(dt, 63, lu_n, lu_v) && kgateway::bytes_eq(lu_n, "x-first") && kgateway::bytes_eq(lu_v, "val1"));
    kgateway::hpack_dyn_add(dt, "x-third", "val3");
    assert(!kgateway::hpack_lookup(dt, 64, lu_n, lu_v));
    assert(kgateway::hpack_lookup(dt, 63, lu_n, lu_v) && kgateway::bytes_eq(lu_n, "x-second"));
    assert(kgateway::hpack_lookup(dt, 62, lu_n, lu_v) && kgateway::bytes_eq(lu_n, "x-third"));

    var big_v: u8[>..] = [];
    for _ in 128 { big_v.push('a'); }
    kgateway::hpack_dyn_add(dt, "big", big_v);
    assert(!kgateway::hpack_lookup(dt, 62, lu_n, lu_v));

    // 4. HPACK Response Encoder (lowercase + hop-by-hop stripping + extra headers)
    var resp_m = kgateway::HttpMessage { .. };
    resp_m.status_code = 200;
    resp_m.h_names.push(kgateway::arena_push(resp_m.buf, "X-Custom-Hdr"));
    resp_m.h_vals.push(kgateway::arena_push(resp_m.buf, "hello"));
    resp_m.h_names.push(kgateway::arena_push(resp_m.buf, "Connection"));
    resp_m.h_vals.push(kgateway::arena_push(resp_m.buf, "keep-alive"));
    resp_m.h_names.push(kgateway::arena_push(resp_m.buf, "Transfer-Encoding"));
    resp_m.h_vals.push(kgateway::arena_push(resp_m.buf, "chunked"));
    resp_m.body = kgateway::arena_push(resp_m.buf, "ok");

    var resp_blk: u8[>..] = [];
    kgateway::hpack_encode_response(resp_m, "Access-Control-Allow-Origin: *\r\n", resp_blk);

    var dec_bytes = slice_pool<u8> { .. };
    var dec_headers = slot_pool<kgateway::H2RequestHeader> { .. };
    var dec_cs = kgateway::H2ConnState { request_bytes: dec_bytes, request_headers: dec_headers, .. };
    var dec_dt = kgateway::HpackDynTable { .. };
    kgateway::h2_conn_init(dec_cs, dec_dt);
    let ds = kgateway::h2_find_or_alloc_slot(dec_cs, 1);
    assert(ds >= 0 && kgateway::h2_decode_header_block(dec_cs, dec_dt, ds, resp_blk));
    var saw_custom = false;
    var saw_cors = false;
    var saw_conn = false;
    var saw_cl = false;
    var hi = dec_cs.slots[ds].first_hdr;
    while hi >= 0 {
        let field = dec_headers.items[hi];
        let kn = kgateway::span_slice(dec_bytes.items, field.name);
        let kv = kgateway::span_slice(dec_bytes.items, field.value);
        if kgateway::bytes_eq(kn, "x-custom-hdr") && kgateway::bytes_eq(kv, "hello") { saw_custom = true; }
        if kgateway::bytes_eq(kn, "access-control-allow-origin") && kgateway::bytes_eq(kv, "*") { saw_cors = true; }
        if kgateway::bytes_eq(kn, "connection") || kgateway::bytes_eq(kn, "transfer-encoding") { saw_conn = true; }
        if kgateway::bytes_eq(kn, "content-length") && kgateway::bytes_eq(kv, "2") { saw_cl = true; }
        hi = field.next;
    }
    assert(saw_custom && saw_cors && saw_cl && !saw_conn);

    // 5. Loopback h2c Server Round-Trip (Preface, SETTINGS, PING, HEADERS Huffman, POST DATA 413, GOAWAY)
    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    let tid = thread_spawn_contained(h2_test_server, H2TestServerArgs { listener_fd: lfd });

    let cfd = net::connect_tcp("127.0.0.1", port, 3000);
    assert(cfd > 0);
    let ct = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };

    assert(kgateway::transport_write_all(ct, kgateway::H2_PREFACE));
    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_SETTINGS, 0, 0, ""));

    var c_rx: u8[>..] = [];
    var c_off: i64 = 0;
    var ft: u8 = 0;
    var ff: u8 = 0;
    var fs: u64 = 0;
    var fp: u8[>..] = [];
    var got_srv_settings = false;
    var got_settings_ack = false;
    for _ in 2 {
        assert(kgateway::h2_read_next_frame(ct, c_rx, c_off, ft, ff, fs, fp));
        assert(ft == kgateway::H2_FRAME_SETTINGS && fs == 0);
        if (ff & kgateway::H2_FLAG_ACK) != 0 { got_settings_ack = true; }
        else { got_srv_settings = true; }
    }
    assert(got_srv_settings && got_settings_ack);

    // PING -> PING ACK
    let ping_p: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_PING, 0, 0, ping_p));
    assert(kgateway::h2_read_next_frame(ct, c_rx, c_off, ft, ff, fs, fp));
    assert(ft == kgateway::H2_FRAME_PING && (ff & kgateway::H2_FLAG_ACK) != 0 && kgateway::bytes_eq(fp, ping_p));

    // Stream 1: GET /healthz with Literal + static ":authority" ("www.example.com" via Huffman)
    var s1_hdr: u8[>..] = [];
    s1_hdr.push(0x82); // :method = GET
    s1_hdr.push(0x86); // :scheme = http
    s1_hdr.push(0x04); // :path without indexing
    kgateway::hpack_encode_raw_str(s1_hdr, "/healthz");
    s1_hdr.push(0x01); // :authority without indexing + Huffman literal "www.example.com"
    s1_hdr.push((0x80 | raw_h1.len) as! u8);
    s1_hdr.append(raw_h1);

    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_HEADERS, kgateway::H2_FLAG_END_HEADERS | kgateway::H2_FLAG_END_STREAM, 1, s1_hdr));
    assert(kgateway::h2_read_next_frame(ct, c_rx, c_off, ft, ff, fs, fp));
    assert(ft == kgateway::H2_FRAME_HEADERS && fs == 1 && (ff & kgateway::H2_FLAG_END_HEADERS) != 0 && fp[0] == 0x88);
    assert(kgateway::h2_read_next_frame(ct, c_rx, c_off, ft, ff, fs, fp));
    assert(ft == kgateway::H2_FRAME_DATA && fs == 1 && (ff & kgateway::H2_FLAG_END_STREAM) != 0 && kgateway::bytes_eq(fp, "{\"status\":\"ok\"}"));

    // Stream 3: POST /big with 80 bytes > body_limit_bytes(64) -> expect 413
    var s3_hdr: u8[>..] = [];
    s3_hdr.push(0x83); // :method = POST
    s3_hdr.push(0x86); // :scheme = http
    s3_hdr.push(0x04);
    kgateway::hpack_encode_raw_str(s3_hdr, "/big");
    s3_hdr.push(0x01);
    kgateway::hpack_encode_raw_str(s3_hdr, "localhost");
    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_HEADERS, kgateway::H2_FLAG_END_HEADERS, 3, s3_hdr));
    var big80: u8[>..] = [];
    for _ in 80 { big80.push('x'); }
    assert(kgateway::h2_write_frame(ct, kgateway::H2_FRAME_DATA, kgateway::H2_FLAG_END_STREAM, 3, big80));

    var saw_413_hdr = false;
    var saw_413_end = false;
    var error_payload: u8[>..] = [];
    for _ in 6 {
        if !kgateway::h2_read_next_frame(ct, c_rx, c_off, ft, ff, fs, fp) { break; }
        if ft == kgateway::H2_FRAME_WINDOW_UPDATE { continue; }
        if ft == kgateway::H2_FRAME_HEADERS && fs == 3 {
            assert(!saw_413_hdr && (ff & kgateway::H2_FLAG_END_HEADERS) != 0);
            assert(has_413_status(fp));
            saw_413_hdr = true;
        }
        if ft == kgateway::H2_FRAME_DATA && fs == 3 {
            assert(saw_413_hdr);
            error_payload.append(fp);
            if (ff & kgateway::H2_FLAG_END_STREAM) != 0 { saw_413_end = true; break; }
        }
    }
    assert(saw_413_hdr && saw_413_end && kgateway::find_bytes(error_payload, "payload_too_large") >= 0);

    kgateway::h2_send_goaway(ct, 3, kgateway::H2_ERR_NO_ERROR);
    net::close(cfd);
    let _ = thread_wait(tid);
    net::close(lfd);

    test_grpc_worker_upload_queue();
    test_http_worker_output_queue();
    test_http_worker_credit_and_result();
    test_borrowed_origin_cancellation();
    test_h2_outbound_flow_control();
    test_h2c_http1_upgrade();
    test_reuse_pending_request_storage();
    test_rust_body_limit_config();

    print("PASS: h2_test\n");
}

import kgateway from "..";
import std;
import os;
import net;

struct GrpcMockArgs {
    listener_fd: i64,
}

fn h2_read_bytes_exact(t: kgateway::Transport, buf: u8[>..]&, off: i64, need: i64) -> bool {
    while buf.len - off < need {
        let n = kgateway::transport_read(t, buf, max(need - (buf.len - off), 1024));
        if n <= 0 { return false; }
    }
    return true;
}

fn h2_read_one_frame(
    t: kgateway::Transport,
    buf: u8[>..]&,
    off: i64&,
    out_type: u8&,
    out_flags: u8&,
    out_sid: u64&,
    out_pay: u8[>..]&,
) -> bool {
    out_pay.clear();
    if !h2_read_bytes_exact(t, buf, off, 9) { return false; }
    let flen = ((buf[off] as i64) << 16) | ((buf[off + 1] as i64) << 8) | buf[off + 2];
    out_type = buf[off + 3];
    out_flags = buf[off + 4];
    out_sid = (((buf[off + 5] & 0x7F) as u64) << 24) |
              ((buf[off + 6] as u64) << 16) |
              ((buf[off + 7] as u64) << 8) |
              buf[off + 8];
    off += 9;
    if flen > 0 {
        if !h2_read_bytes_exact(t, buf, off, flen) { return false; }
        out_pay.append(buf[off..off + flen]);
        off += flen;
    }
    return true;
}

thread_fn grpc_mock_h2c_server(args: GrpcMockArgs) {
    let fd = net::accept(args.listener_fd, 4000);
    if fd > 0 {
        let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
        var rx: u8[>..] = [];
        var off: i64 = 0;
        if h2_read_bytes_exact(t, rx, off, 24) {
            off += 24;
            let _ = kgateway::h2_send_server_settings(t);
            var dt = kgateway::HpackDynTable { .. };
            kgateway::hpack_init(dt);
            var req_done = false;
            var got_data = false;
            while !req_done {
                var ft: u8 = 0;
                var fl: u8 = 0;
                var sid: u64 = 0;
                var pay: u8[>..] = [];
                if !h2_read_one_frame(t, rx, off, ft, fl, sid, pay) { break; }
                if ft == kgateway::H2_FRAME_SETTINGS && (fl & kgateway::H2_FLAG_ACK) == 0 {
                    let _ = kgateway::h2_write_frame(t, kgateway::H2_FRAME_SETTINGS, kgateway::H2_FLAG_ACK, 0, "");
                } else if ft == kgateway::H2_FRAME_DATA && sid == 1 {
                    if kgateway::find_bytes(pay, "hello") >= 0 { got_data = true; }
                    if (fl & kgateway::H2_FLAG_END_STREAM) != 0 { req_done = true; }
                } else if ft == kgateway::H2_FRAME_HEADERS && sid == 1 {
                    if (fl & kgateway::H2_FLAG_END_STREAM) != 0 { req_done = true; }
                }
            }
            if got_data {
                var ih_names: kgateway::Span[>..] = [];
                var ih_vals: kgateway::Span[>..] = [];
                var ih_buf: u8[>..] = [];
                ih_names.push(kgateway::arena_push(ih_buf, "content-type"));
                ih_vals.push(kgateway::arena_push(ih_buf, "application/grpc"));
                var hblock: u8[>..] = [];
                kgateway::grpc_encode_raw_headers_hblock(200, true, ih_names, ih_vals, ih_buf, "", hblock);
                let _ = kgateway::h2_write_frame(t, kgateway::H2_FRAME_HEADERS, kgateway::H2_FLAG_END_HEADERS, 1, hblock);

                let frame_data: u8[10] = [0, 0, 0, 0, 5, 'w', 'o', 'r', 'l', 'd'];
                let _ = kgateway::h2_write_frame(t, kgateway::H2_FRAME_DATA, 0, 1, frame_data);

                var th_names: kgateway::Span[>..] = [];
                var th_vals: kgateway::Span[>..] = [];
                var th_buf: u8[>..] = [];
                th_names.push(kgateway::arena_push(th_buf, "grpc-status"));
                th_vals.push(kgateway::arena_push(th_buf, "0"));
                th_names.push(kgateway::arena_push(th_buf, "grpc-message"));
                th_vals.push(kgateway::arena_push(th_buf, "ok"));
                var tblock: u8[>..] = [];
                kgateway::grpc_encode_raw_headers_hblock(200, false, th_names, th_vals, th_buf, "", tblock);
                let _ = kgateway::h2_write_frame(t, kgateway::H2_FRAME_HEADERS, kgateway::H2_FLAG_END_HEADERS | kgateway::H2_FLAG_END_STREAM, 1, tblock);
            }
        }
        kgateway::transport_close(t);
    }
    net::close(args.listener_fd);
}

fn make_proto_req(method: const u8[:], path: const u8[:], hdr1: const u8[:], val1: const u8[:], body: const u8[:], m: kgateway::HttpMessage&) {
    kgateway::msg_reset(m);
    m.method = kgateway::arena_push(m.buf, method);
    m.target = kgateway::arena_push(m.buf, path);
    m.path = kgateway::arena_push(m.buf, path);
    m.version = kgateway::arena_push(m.buf, "HTTP/1.1");
    m.h_names.push(kgateway::arena_push(m.buf, "Host"));
    m.h_vals.push(kgateway::arena_push(m.buf, "localhost"));
    if hdr1.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, hdr1));
        m.h_vals.push(kgateway::arena_push(m.buf, val1));
    }
    if body.len > 0 {
        m.body = kgateway::arena_push(m.buf, body);
    }
}

fn test_zlib_compression_and_ip_allow() {
    var payload: u8[>..] = [];
    for _ in 64 { payload.append("kgateway-compress-payload-"); }
    var gz: u8[>..] = [];
    assert(kgateway::zlib_compress(payload, true, 6, gz));
    assert(gz.len >= 2 && gz[0] == 0x1f && gz[1] == 0x8b && gz.len < payload.len);
    var ungz: u8[>..] = [];
    assert(kgateway::zlib_decompress(gz, true, ungz) && kgateway::bytes_eq(ungz, payload));

    var df: u8[>..] = [];
    assert(kgateway::zlib_compress(payload, false, 6, df));
    var undf: u8[>..] = [];
    assert(kgateway::zlib_decompress(df, false, undf) && kgateway::bytes_eq(undf, payload));

    // Middleware maybe_compress_response
    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };
    var extra: u8[>..] = [];
    make_proto_req("GET", "/a", "Accept-Encoding", "gzip, deflate", "", req);
    resp.status_code = 200;
    resp.h_names.push(kgateway::arena_push(resp.buf, "Content-Type"));
    resp.h_vals.push(kgateway::arena_push(resp.buf, "text/plain"));
    resp.body = kgateway::arena_push(resp.buf, payload);
    assert(kgateway::maybe_compress_response(req, resp, 64, 6, extra));
    assert(kgateway::find_bytes(extra, "content-encoding: gzip") >= 0);
    assert(kgateway::find_bytes(extra, "vary: Accept-Encoding") >= 0);

    // min_size skip
    extra.clear();
    kgateway::msg_reset(resp);
    resp.status_code = 200;
    resp.body = kgateway::arena_push(resp.buf, "small");
    assert(!kgateway::maybe_compress_response(req, resp, 1024, 6, extra));

    // q=0 disabled + deflate selection
    extra.clear();
    make_proto_req("GET", "/a", "Accept-Encoding", "gzip;q=0, deflate", "", req);
    kgateway::msg_reset(resp);
    resp.status_code = 200;
    resp.h_names.push(kgateway::arena_push(resp.buf, "Content-Type"));
    resp.h_vals.push(kgateway::arena_push(resp.buf, "text/plain"));
    resp.body = kgateway::arena_push(resp.buf, payload);
    assert(kgateway::maybe_compress_response(req, resp, 64, 6, extra));
    assert(kgateway::find_bytes(extra, "content-encoding: deflate") >= 0);

    // Router ip_allow middleware (ACL + JSON config + CIDR evaluation)
    var dir: u8[>..] = [];
    dir.append("/tmp/kgw_proto_dir_");
    format(dir, kgateway::now_unix_us());
    assert(make_dir(dir));
    assert(write_file_atomic(str(dir, "/hello.txt"), "hi-ip-allow"));

    var acl: u8[>..] = [];
    acl.append("middlewares \"allow1\" { kind = \"ip_allow\" allowed_ips = [\"127.0.0.1\", \"10.20.0.0/16\"] }\n");
    acl.append("services \"st\" { static_root = \"");
    acl.append(dir);
    acl.append("\" }\nrouters \"r-ip\" { rule = \"PathPrefix(`/`)\" service = \"st\" middlewares = [\"allow1\"] }\n");
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var sp = kgateway::UsageSpool { .. };
    var st = kgateway::GatewayRuntimeStats { .. };
    var gres = kgateway::HttpMessage { .. };
    var geh: u8[>..] = [];

    make_proto_req("GET", "/hello.txt", "X-Forwarded-For", "10.20.30.40", "", req);
    assert(kgateway::execute_edge_request(kgateway::Transport { net_fd: -1, tls_ssl: 0 }, true, req, cfg, bal, ms, pa, sp, st, gres, geh));
    assert(gres.status_code == 200);

    make_proto_req("GET", "/hello.txt", "X-Forwarded-For", "192.168.1.9", "", req);
    assert(kgateway::execute_edge_request(kgateway::Transport { net_fd: -1, tls_ssl: 0 }, true, req, cfg, bal, ms, pa, sp, st, gres, geh));
    assert(gres.status_code == 403);

    let _ = delete_file(str(dir, "/hello.txt"));
    let _ = delete_dir(dir);
}

fn test_grpc_over_h2c_with_trailers_and_access_log() {
    let up_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(up_lfd > 0);
    let up_port = net::local_port(up_lfd);
    let up_tid = thread_spawn_contained(grpc_mock_h2c_server, GrpcMockArgs { listener_fd: up_lfd });

    let cli_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(cli_lfd > 0);
    let cli_port = net::local_port(cli_lfd);
    let peer_fd = net::connect_tcp("127.0.0.1", cli_port, 2000);
    assert(peer_fd > 0);
    let srv_fd = net::accept(cli_lfd, 2000);
    assert(srv_fd > 0);
    net::close(cli_lfd);

    var log_path: u8[>..] = [];
    log_path.append("/tmp/kgw_proto_access_");
    format(log_path, kgateway::now_unix_us());
    log_path.append(".jsonl");

    var acl: u8[>..] = [];
    acl.append("access_log { enabled = true file = \"");
    acl.append(log_path);
    acl.append("\" }\nservices \"grpc\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, up_port);
    acl.append("\" }] } }\nrouters \"r-grpc\" { rule = \"PathPrefix(`/grpc.`)\" service = \"grpc\" }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var sp = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var up_pool = kgateway::UpstreamPool { .. };

    let gpayload: u8[10] = [0, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'];
    var req = kgateway::HttpMessage { .. };
    make_proto_req("POST", "/grpc.Echo/Ping", "Content-Type", "application/grpc", gpayload, req);
    var resp = kgateway::HttpMessage { .. };
    var extra_resp: u8[>..] = [];
    var streamed = false;
    let client_t = kgateway::Transport { net_fd: srv_fd, tls_ssl: 0 };
    assert(kgateway::execute_edge_request_ex(
        client_t, true, req, cfg, bal, ms, pa, sp, stats, resp, extra_resp, 7, streamed, up_pool,
    ));
    kgateway::transport_close(client_t);
    kgateway::upstream_pool_close_all(up_pool);
    let _ = thread_wait(up_tid);
    assert(streamed);

    // Read H2 frames on peer_t (Stream 7: HEADERS -> DATA -> HEADERS trailers END_STREAM)
    let peer_t = kgateway::Transport { net_fd: peer_fd, tls_ssl: 0 };
    var rx: u8[>..] = [];
    var off: i64 = 0;
    var dt = kgateway::HpackDynTable { .. };
    kgateway::hpack_init(dt);
    var saw_data = false;
    var saw_trailer = false;
    var i: i64 = 0;
    while i < 8 {
        var ft: u8 = 0;
        var fl: u8 = 0;
        var sid: u64 = 0;
        var pay: u8[>..] = [];
        if !h2_read_one_frame(peer_t, rx, off, ft, fl, sid, pay) { break; }
        assert(sid == 7);
        if ft == kgateway::H2_FRAME_DATA {
            assert(kgateway::find_bytes(pay, "world") >= 0);
            saw_data = true;
        } else if ft == kgateway::H2_FRAME_HEADERS && saw_data {
            var st_c: i32 = 0;
            var tn: kgateway::Span[>..] = [];
            var tv: kgateway::Span[>..] = [];
            var tb: u8[>..] = [];
            assert(kgateway::grpc_decode_hblock_pairs(dt, pay, st_c, tn, tv, tb));
            var found_gs = false;
            var found_gm = false;
            for ti in tn.len {
                let k = kgateway::span_slice(tb, tn[ti]);
                let v = kgateway::span_slice(tb, tv[ti]);
                if kgateway::bytes_eq(k, "grpc-status") && kgateway::bytes_eq(v, "0") { found_gs = true; }
                if kgateway::bytes_eq(k, "grpc-message") && kgateway::bytes_eq(v, "ok") { found_gm = true; }
            }
            assert(found_gs && found_gm);
            assert((fl & kgateway::H2_FLAG_END_STREAM) != 0);
            saw_trailer = true;
            break;
        }
        i++;
    }
    kgateway::transport_close(peer_t);
    assert(saw_data && saw_trailer);

    // Verify structured JSONL access log file contents
    var alog: u8[>..] = [];
    assert(read_file(log_path, alog));
    assert(kgateway::find_bytes(alog, "\"method\":\"POST\"") >= 0);
    assert(kgateway::find_bytes(alog, "\"path\":\"/grpc.Echo/Ping\"") >= 0);
    assert(kgateway::find_bytes(alog, "\"status\":200") >= 0);
    assert(kgateway::find_bytes(alog, "\"latency_us\":") >= 0);
    assert(kgateway::find_bytes(alog, "\"traceparent\":\"00-") >= 0);
    let _ = delete_file(log_path);
}

fn call_cp_http(cp: kgateway::ControlPlaneRuntime&, method: const u8[:], path: const u8[:], out_resp: u8[>..]&) {
    out_resp.clear();
    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    let cfd = net::connect_tcp("127.0.0.1", port, 2000);
    assert(cfd > 0);
    let sfd = net::accept(lfd, 2000);
    assert(sfd > 0);
    net::close(lfd);
    let st = kgateway::Transport { net_fd: sfd, tls_ssl: 0 };
    var req = kgateway::HttpMessage { .. };
    make_proto_req(method, path, "Authorization", "Bearer adm-p", "", req);
    let _ = kgateway::handle_control_http_request(st, req, cp);
    kgateway::transport_close(st);
    let ct = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    loop {
        let n = kgateway::transport_read(ct, out_resp, 4096);
        if n <= 0 { break; }
    }
    kgateway::transport_close(ct);
}

fn test_control_plane_read_apis() {
    var dir: u8[>..] = [];
    dir.append("/tmp/kgw_proto_cp_");
    format(dir, kgateway::now_unix_us());
    assert(make_dir(dir));
    let db_path = str(dir, "/cp.sqlite");
    let db = kgateway::db_open(db_path);
    assert(db != 0 && kgateway::control_init_schemas(db));

    var cp = kgateway::ControlPlaneRuntime { db: db, .. };
    cp.admin_token.append("adm-p");
    assert(kgateway::ed25519_keygen(cp.priv_pem, cp.pub_pem));

    var err: u8[>..] = [];
    var kid: u8[>..] = [];
    var tok: u8[>..] = [];
    assert(kgateway::identity_issue_key(db, "k-read", "t1", "p1", "prod", "o1", "tenant", "*", 0, kid, tok, err));

    var ra = kgateway::MaasReleaseAggregate { .. };
    assert(kgateway::maas_publish(ra, "qwen-read", 3, "sha256:0000000000000000000000000000000000000000000000000000000000000003", "adm", "2026-12-06T00:00:00Z", err));
    assert(kgateway::releases_save_aggregate(db, cp.priv_pem, ra));

    var ba = kgateway::BatchReportAggregate { .. };
    assert(kgateway::batch_submit(ba, "batch_abcdef0123456789abcdef01", "t1", 50, "adm", "2026-12-06T00:00:00Z", err));
    assert(kgateway::batch_save_aggregate(db, cp.priv_pem, ba));

    var raw: u8[>..] = [];
    call_cp_http(cp, "GET", "/v1/keys/k-read", raw);
    assert(kgateway::find_bytes(raw, "200 OK") >= 0 && kgateway::find_bytes(raw, "\"id\":\"k-read\"") >= 0);
    assert(kgateway::find_bytes(raw, "secret_hash") < 0);

    call_cp_http(cp, "GET", "/v1/keys/missing", raw);
    assert(kgateway::find_bytes(raw, "404 Not Found") >= 0);

    call_cp_http(cp, "GET", "/v1/maas/releases/readiness", raw);
    assert(kgateway::find_bytes(raw, "200 OK") >= 0 && kgateway::find_bytes(raw, "\"ready\":true") >= 0);

    call_cp_http(cp, "GET", "/v1/maas/releases/qwen-read", raw);
    assert(kgateway::find_bytes(raw, "200 OK") >= 0 && kgateway::find_bytes(raw, "\"model_alias\":\"qwen-read\"") >= 0);

    call_cp_http(cp, "GET", "/v1/maas/releases/missing", raw);
    assert(kgateway::find_bytes(raw, "404 Not Found") >= 0);

    call_cp_http(cp, "GET", "/v1/batches/reports/batch_abcdef0123456789abcdef01", raw);
    assert(kgateway::find_bytes(raw, "200 OK") >= 0 && kgateway::find_bytes(raw, "\"batch_id\":\"batch_abcdef0123456789abcdef01\"") >= 0);

    kgateway::db_close(db);
    let _ = delete_file(db_path);
    let _ = delete_file(str(db_path, "-wal"));
    let _ = delete_file(str(db_path, "-shm"));
    let _ = delete_dir(dir);
}

fn main() {
    test_zlib_compression_and_ip_allow();
    test_grpc_over_h2c_with_trailers_and_access_log();
    test_control_plane_read_apis();
    print("PASS: protocol_perf_test\n");
}

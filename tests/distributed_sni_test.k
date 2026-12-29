import kgateway from "..";
import std;
import os;
import net;

fn push_u16_be(b: u8[>..]&, v: i64) {
    b.push(((v >> 8) & 0xFF) as! u8);
    b.push((v & 0xFF) as! u8);
}

fn push_u24_be(b: u8[>..]&, v: i64) {
    b.push(((v >> 16) & 0xFF) as! u8);
    b.push(((v >> 8) & 0xFF) as! u8);
    b.push((v & 0xFF) as! u8);
}

fn build_test_client_hello(sni: const u8[:], out: u8[>..]&) {
    out.clear();
    var ch: u8[>..] = [];
    // legacy_version TLS 1.2 + 32-byte random + session_id(0) + cipher_suites(2B) + compression(1B)
    ch.push(0x03);
    ch.push(0x03);
    for _ in 32 { ch.push(0xAA); }
    ch.push(0x00);
    ch.push(0x00);
    ch.push(0x02);
    ch.push(0x13);
    ch.push(0x01);
    ch.push(0x01);
    ch.push(0x00);

    var sni_ext: u8[>..] = [];
    push_u16_be(sni_ext, sni.len + 3);
    sni_ext.push(0x00);
    push_u16_be(sni_ext, sni.len);
    sni_ext.append(sni);

    push_u16_be(ch, 4 + sni_ext.len);
    push_u16_be(ch, 0x0000);
    push_u16_be(ch, sni_ext.len);
    ch.append(sni_ext);

    var hs: u8[>..] = [];
    hs.push(0x01);
    push_u24_be(hs, ch.len);
    hs.append(ch);

    out.push(0x16);
    out.push(0x03);
    out.push(0x01);
    push_u16_be(out, hs.len);
    out.append(hs);
}

fn make_test_req(method: const u8[:], path: const u8[:], body: const u8[:], hdr_k: const u8[:], hdr_v: const u8[:], m: kgateway::HttpMessage&) {
    kgateway::msg_reset(m);
    m.method = kgateway::arena_push(m.buf, method);
    m.target = kgateway::arena_push(m.buf, path);
    m.path = kgateway::arena_push(m.buf, path);
    m.version = kgateway::arena_push(m.buf, "HTTP/1.1");
    m.client_ip = kgateway::arena_push(m.buf, "127.0.0.1");
    m.keep_alive = false;
    m.h_names.push(kgateway::arena_push(m.buf, "Host"));
    m.h_vals.push(kgateway::arena_push(m.buf, "localhost"));
    if hdr_k.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, hdr_k));
        m.h_vals.push(kgateway::arena_push(m.buf, hdr_v));
    }
    if body.len > 0 {
        m.body = kgateway::arena_push(m.buf, body);
    }
}

fn test_tls_sni_parser_and_router() {
    var hello1: u8[>..] = [];
    build_test_client_hello("alpha.example.com", hello1);
    var parsed: u8[>..] = [];
    assert(kgateway::tls_parse_client_hello_sni(hello1, parsed) >= 0);
    assert(kgateway::bytes_eq(parsed, "alpha.example.com"));

    // Truncated and non-TLS records must be rejected cleanly
    var bad_sni: u8[>..] = [];
    assert(kgateway::tls_parse_client_hello_sni(hello1[..12], bad_sni) < 0);
    assert(kgateway::tls_parse_client_hello_sni("GET / HTTP/1.1\r\n", bad_sni) < 0);

    var acl: u8[>..] = [];
    acl.append("entrypoints \"tcp_sni\" {\n  address = \"127.0.0.1:0\"\n  protocol = \"tcp\"\n}\n");
    acl.append("services \"svc_a\" { load_balancer { servers = [{ url = \"https://127.0.0.1:9401\" }] } }\n");
    acl.append("services \"svc_b\" { load_balancer { servers = [{ url = \"https://127.0.0.1:9402\" }] } }\n");
    acl.append("services \"svc_any\" { load_balancer { servers = [{ url = \"tcp://127.0.0.1:9403\" }] } }\n");
    acl.append("routers \"r_a\" { rule = \"HostSNI(`alpha.example.com`)\" entrypoints = [\"tcp_sni\"] service = \"svc_a\" priority = 30 }\n");
    acl.append("routers \"r_b\" { rule = \"HostSNI(`*.beta.example.com`)\" entrypoints = [\"tcp_sni\"] service = \"svc_b\" priority = 20 }\n");
    acl.append("routers \"r_any\" { rule = \"HostSNI(`*`)\" entrypoints = [\"tcp_sni\"] service = \"svc_any\" priority = 1 }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    assert(kgateway::cfg_has_hostsni_routers(cfg));
    assert(kgateway::cfg_has_hostsni_routers(cfg, "tcp_sni"));
    assert(!kgateway::cfg_has_hostsni_routers(cfg, "plain_tcp"));

    var hello_b: u8[>..] = [];
    build_test_client_hello("sub.beta.example.com", hello_b);
    var sni_b: u8[>..] = [];
    assert(kgateway::tls_parse_client_hello_sni(hello_b, sni_b) >= 0);
    assert(kgateway::bytes_eq(sni_b, "sub.beta.example.com"));

    assert(kgateway::match_tcp_sni_router(cfg, parsed, "tcp_sni") == 0);
    assert(kgateway::match_tcp_sni_router(cfg, sni_b, "tcp_sni") == 1);
    assert(kgateway::match_tcp_sni_router(cfg, "unknown.other.org", "tcp_sni") == 2);
    assert(kgateway::match_tcp_sni_router(cfg, "alpha.example.com", "wrong_ep") == -1);
}

fn test_static_cache_lru_and_manifest_integrity() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let dir = str(scratch, "/kgw_distsni_static");
    let app_p = str(dir, "/app.js");
    let big_p = str(dir, "/big.bin");
    let man_p = str(dir, "/manifest.json");
    let _ = delete_file(app_p);
    let _ = delete_file(big_p);
    let _ = delete_file(man_p);
    assert(make_dir(dir));

    let app_body = "console.log('kense');";
    let big_body = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    assert(write_file_atomic(app_p, app_body));
    assert(write_file_atomic(big_p, big_body));

    var h_app: u8[>..] = [];
    var h_big: u8[>..] = [];
    assert(kgateway::sha256_hex(app_body, h_app));
    assert(kgateway::sha256_hex(big_body, h_big));

    var man: u8[>..] = [];
    man.append("{\"files\":{\"app.js\":{\"sha256\":\"sha256:");
    man.append(h_app);
    man.append("\",\"content_type\":\"application/javascript\"},\"big.bin\":{\"sha256\":\"sha256:");
    man.append(h_big);
    man.append("\"}}}");
    assert(write_file_atomic(man_p, man));

    var ms = kgateway::MiddlewareState { .. };
    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };

    make_test_req("GET", "/app.js", "", "", "", req);
    assert(kgateway::static_serve_request_ex(dir, "", man_p, 40, ms, "/app.js", req, resp) == 200);
    let c1, has_c1 = kgateway::msg_header(resp, "x-kense-cache");
    assert(has_c1 && kgateway::bytes_eq(c1, "MISS"));
    assert(ms.static_misses == 1);

    make_test_req("GET", "/app.js", "", "", "", req);
    assert(kgateway::static_serve_request_ex(dir, "", man_p, 40, ms, "/app.js", req, resp) == 200);
    let c2, has_c2 = kgateway::msg_header(resp, "x-kense-cache");
    assert(has_c2 && kgateway::bytes_eq(c2, "HIT"));
    assert(ms.static_hits == 1);

    // Cache limit is 40 bytes: inserting big.bin (32B) alongside app.js (21B) must evict app.js
    make_test_req("GET", "/big.bin", "", "", "", req);
    assert(kgateway::static_serve_request_ex(dir, "", man_p, 40, ms, "/big.bin", req, resp) == 200);
    assert(ms.static_evictions >= 1);

    // Clear cache and tamper with app.js -> must return 502 static_integrity_error
    kgateway::static_cache_clear(ms);
    assert(write_file_atomic(app_p, "TAMPERED_PAYLOAD!"));
    make_test_req("GET", "/app.js", "", "", "", req);
    assert(kgateway::static_serve_request_ex(dir, "", man_p, 40, ms, "/app.js", req, resp) == 502);
    assert(kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "static_integrity_error") >= 0);

    let _ = delete_file(app_p);
    let _ = delete_file(big_p);
    let _ = delete_file(man_p);
}

struct MockServerArgs {
    listener_fd: i64,
    mode: i64,
}

thread_fn dist_mock_server(args: MockServerArgs) {
    loop {
        let fd = net::accept(args.listener_fd, 4000);
        if fd <= 0 { break; }
        let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
        var req = kgateway::HttpMessage { .. };
        if kgateway::http_read_request(t, req) > 0 {
            let path = kgateway::msg_str(req, req.path);
            if kgateway::bytes_eq(path, "/__stop") {
                let _ = kgateway::http_send_response(t, 200, "text/plain", "ok", false);
                kgateway::transport_close(t);
                break;
            }
            if args.mode == 0 {
                // Decode worker mock: prepare, execute, abort
                if kgateway::bytes_eq(path, "/v1/distributed/decode/prepare") {
                    let _ = kgateway::http_send_json(t, 200, "{\"target\":{\"worker\":\"dec-0\",\"kv_port\":9901}}", false);
                } else if kgateway::bytes_eq(path, "/v1/distributed/decode/execute") {
                    let _ = kgateway::http_send_json(t, 200, "{\"id\":\"chatcmpl-dist\",\"choices\":[{\"message\":{\"content\":\"dist-ok\"}}],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}", false);
                } else if kgateway::bytes_eq(path, "/v1/distributed/abort") {
                    let _ = qput(101);
                    let _ = kgateway::http_send_json(t, 200, "{\"aborted\":true}", false);
                } else {
                    let _ = kgateway::http_send_json(t, 404, "{\"error\":\"not_found\"}", false);
                }
            } else if args.mode == 1 {
                // Prefill worker: first request succeeds, second+ fail to trigger abort/fallback
                let sig, has_sig = qpoll<i64>();
                let fail_it = has_sig && sig == 202;
                if fail_it {
                    let _ = kgateway::http_send_json(t, 500, "{\"error\":\"prefill_oom\"}", false);
                } else {
                    let _ = kgateway::http_send_json(t, 200, "{\"source\":{\"kv_blocks\":4,\"host\":\"127.0.0.1\"}}", false);
                }
            } else {
                // Unified fallback backend mock
                let _ = kgateway::http_send_json(t, 200, "{\"id\":\"chatcmpl-uni\",\"choices\":[{\"message\":{\"content\":\"uni-fallback\"}}],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2}}", false);
            }
        }
        kgateway::transport_close(t);
    }
    net::close(args.listener_fd);
}

fn stop_mock_server(port: i32) {
    var dummy = kgateway::HttpMessage { .. };
    var url: u8[>..] = [];
    format(url, "http://127.0.0.1:", port, "/__stop");
    let _ = kgateway::http_client_request("GET", url, "", "", "", "", "", dummy);
}

fn test_distributed_prefill_decode_orchestrator() {
    let dec_l = net::listen_tcp("127.0.0.1", 0);
    let pre_l = net::listen_tcp("127.0.0.1", 0);
    let uni_l = net::listen_tcp("127.0.0.1", 0);
    assert(dec_l > 0 && pre_l > 0 && uni_l > 0);
    let dec_p = net::local_port(dec_l);
    let pre_p = net::local_port(pre_l);
    let uni_p = net::local_port(uni_l);

    let w_dec = thread_spawn_contained(dist_mock_server, MockServerArgs { listener_fd: dec_l, mode: 0 });
    let w_pre = thread_spawn_contained(dist_mock_server, MockServerArgs { listener_fd: pre_l, mode: 1 });
    let w_uni = thread_spawn_contained(dist_mock_server, MockServerArgs { listener_fd: uni_l, mode: 2 });

    // 1. Happy 3-phase distributed inference + no fallback configured
    var acl1: u8[>..] = [];
    acl1.append("services \"dist-no-fb\" {\n  distributed {\n    prefill_url = \"http://127.0.0.1:");
    format(acl1, pre_p);
    acl1.append("\"\n    decode_url = \"http://127.0.0.1:");
    format(acl1, dec_p);
    acl1.append("\"\n    profile_sha256 = \"sha256:abc123\"\n    fallback_to_unified = false\n  }\n}\n");
    acl1.append("routers \"r_dist\" { rule = \"PathPrefix(`/v1`)\" service = \"dist-no-fb\" priority = 50 }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl1, cfg, err));

    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var req = kgateway::HttpMessage { .. };
    var out_resp = kgateway::HttpMessage { .. };
    var out_hdrs: u8[>..] = [];

    let fake_t = kgateway::Transport { net_fd: -1, tls_ssl: 0 };
    make_test_req("POST", "/v1/chat/completions", "{\"model\":\"qwen\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, out_resp, out_hdrs);
    assert(out_resp.status_code == 200);
    assert(kgateway::find_bytes(out_hdrs, "X-Kense-Distributed: 1") >= 0);
    assert(kgateway::find_bytes(out_hdrs, "X-Kense-Execution-Id:") >= 0);
    assert(kgateway::find_bytes(kgateway::msg_str(out_resp, out_resp.body), "chatcmpl-dist") >= 0);

    // 2. Prefill fails with fallback_to_unified = false -> abort decode + 502
    let _ = qput(202);
    out_hdrs.clear();
    make_test_req("POST", "/v1/chat/completions", "{\"model\":\"qwen\"}", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, out_resp, out_hdrs);
    assert(out_resp.status_code == 502);
    assert(kgateway::find_bytes(kgateway::msg_str(out_resp, out_resp.body), "distributed_serving_failed") >= 0);
    let ab1, ok_ab1 = qpoll<i64>();
    assert(ok_ab1 && ab1 == 101);

    // 3. Prefill fails with fallback_to_unified = true -> abort decode + unified 200 + X-Kense-Fallback: 1
    var acl2: u8[>..] = [];
    acl2.append("services \"dist-fb\" {\n  distributed {\n    prefill_url = \"http://127.0.0.1:");
    format(acl2, pre_p);
    acl2.append("\"\n    decode_url = \"http://127.0.0.1:");
    format(acl2, dec_p);
    acl2.append("\"\n    fallback_to_unified = true\n  }\n  load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl2, uni_p);
    acl2.append("\" }] }\n}\n");
    acl2.append("routers \"r_dist\" { rule = \"PathPrefix(`/v1`)\" service = \"dist-fb\" priority = 50 }\n");

    kgateway::gateway_config_reset(cfg);
    assert(kgateway::parse_and_validate_gateway_config(acl2, cfg, err));
    kgateway::balancer_sync_with_config(bal, cfg);

    let _ = qput(202);
    out_hdrs.clear();
    make_test_req("POST", "/v1/chat/completions", "{\"model\":\"qwen\"}", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, out_resp, out_hdrs);
    assert(out_resp.status_code == 200);
    assert(kgateway::find_bytes(out_hdrs, "X-Kense-Fallback: 1") >= 0);
    assert(kgateway::find_bytes(kgateway::msg_str(out_resp, out_resp.body), "uni-fallback") >= 0);
    let ab2, ok_ab2 = qpoll<i64>();
    assert(ok_ab2 && ab2 == 101);

    stop_mock_server(dec_p);
    stop_mock_server(pre_p);
    stop_mock_server(uni_p);
    let _ = thread_wait(w_dec);
    let _ = thread_wait(w_pre);
    let _ = thread_wait(w_uni);
}

fn node_api_roundtrip(
    req: kgateway::HttpMessage&,
    cfg: kgateway::GatewayConfig&,
    snap: kgateway::ManagedSnapshotStore&,
    spool: kgateway::UsageSpool&,
    stats: kgateway::GatewayRuntimeStats&,
    bal: kgateway::BalancerPool&,
    pa: kgateway::PlatformAdmission&,
    ms: kgateway::MiddlewareState&,
    mstore: kgateway::ManagedServiceStore&,
    out_raw: u8[>..]&,
) {
    let srv = net::listen_tcp("127.0.0.1", 0);
    assert(srv > 0);
    let port = net::local_port(srv);
    let cli = net::connect_tcp("127.0.0.1", port, 2000);
    assert(cli > 0);
    let acc = net::accept(srv, 2000);
    assert(acc > 0);
    let acc_t = kgateway::Transport { net_fd: acc, tls_ssl: 0 };
    let cli_t = kgateway::Transport { net_fd: cli, tls_ssl: 0 };
    let _ = kgateway::handle_node_api_request_full(acc_t, req, cfg, snap, spool, stats, "tok-sec", bal, pa, ms, mstore, "127.0.0.1");
    kgateway::transport_close(acc_t);
    net::close(srv);
    let _ = net::set_timeout(cli, 500, 500);
    out_raw.clear();
    let _ = kgateway::transport_read(cli_t, out_raw, 8192);
    kgateway::transport_close(cli_t);
}

fn test_managed_services_crud_and_persistence() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let state_p = str(scratch, "/kgw_distsni_msvc.json");
    let _ = delete_file(state_p);

    var base_acl: u8[>..] = [];
    base_acl.append("management { path_prefix = \"/api/gateway\" }\n");
    base_acl.append("services \"core\" { load_balancer { servers = [{ url = \"http://127.0.0.1:8081\" }] } }\n");
    base_acl.append("routers \"r_core\" { rule = \"PathPrefix(`/core`)\" service = \"core\" priority = 10 }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var snap = kgateway::ManagedSnapshotStore { .. };
    var serr: u8[>..] = [];
    assert(kgateway::snapshot_apply_cas(snap, cfg, -1, base_acl, serr));

    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var ms = kgateway::MiddlewareState { .. };
    var mstore = kgateway::ManagedServiceStore { .. };
    assert(kgateway::managed_services_init(mstore, state_p));

    var req = kgateway::HttpMessage { .. };
    var resp_raw: u8[>..] = [];
    let body1 = "{\"id\":\"svc-dyn\",\"path_prefix\":\"/dyn\",\"upstream\":\"http://127.0.0.1:9501\",\"strip_prefix\":true}";

    // 1. POST /api/gateway/services -> 201 + creates router + merges managed block
    make_test_req("POST", "/api/gateway/services", body1, "Authorization", "Bearer tok-sec", req);
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, resp_raw);
    assert(kgateway::find_bytes(resp_raw, "HTTP/1.1 201 ") >= 0);
    assert(kgateway::find_bytes(resp_raw, "\"replayed\":false") >= 0);
    assert(kgateway::find_bytes(snap.acl_text, "# BEGIN MANAGED SERVICES") >= 0);
    assert(kgateway::find_bytes(snap.acl_text, "managed-svc-dyn") >= 0);

    // 2. Idempotent POST replay -> 200 + replayed:true
    make_test_req("POST", "/api/gateway/services", body1, "Authorization", "Bearer tok-sec", req);
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, resp_raw);
    assert(kgateway::find_bytes(resp_raw, "HTTP/1.1 200 ") >= 0);
    assert(kgateway::find_bytes(resp_raw, "\"replayed\":true") >= 0);

    // 3. GET /api/gateway/services lists svc-dyn & persistence file reloads cleanly
    make_test_req("GET", "/api/gateway/services", "", "Authorization", "Bearer tok-sec", req);
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, resp_raw);
    assert(kgateway::find_bytes(resp_raw, "HTTP/1.1 200 ") >= 0);
    assert(kgateway::find_bytes(resp_raw, "\"id\":\"svc-dyn\"") >= 0);

    var reloaded = kgateway::ManagedServiceStore { .. };
    assert(kgateway::managed_services_init(reloaded, state_p));
    var list_json: u8[>..] = [];
    kgateway::managed_services_list_json(reloaded, list_json);
    assert(kgateway::find_bytes(list_json, "\"id\":\"svc-dyn\"") >= 0);

    // Verify rendered ACL matches new route for /dyn/hello
    var en: kgateway::Span[>..] = [];
    var ev: kgateway::Span[>..] = [];
    let r_idx = kgateway::match_router_ex(cfg, "localhost", "GET", "/dyn/hello", "", "127.0.0.1", "http", en, ev, "");
    assert(r_idx >= 0);
    assert(kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.routers[r_idx].service), "managed-svc-dyn"));

    // 3b. Update svc-dyn with 25% canary split -> weighted strategy in ACL, then rollback to 0%
    let body_canary = "{\"id\":\"svc-dyn\",\"path_prefix\":\"/dyn\",\"upstream\":\"http://127.0.0.1:9501\",\"canary_upstream\":\"http://127.0.0.1:9502\",\"canary_weight\":25,\"strip_prefix\":true}";
    make_test_req("POST", "/api/gateway/services", body_canary, "Authorization", "Bearer tok-sec", req);
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, resp_raw);
    assert(kgateway::find_bytes(resp_raw, "HTTP/1.1 201 ") >= 0);
    assert(kgateway::find_bytes(snap.acl_text, "strategy = \"weighted\"") >= 0);
    assert(kgateway::find_bytes(snap.acl_text, "weight = 3") >= 0);
    assert(kgateway::find_bytes(snap.acl_text, "weight = 1") >= 0);

    // Invalid canary weight > 100 -> 422
    let body_bad_canary = "{\"id\":\"svc-dyn\",\"path_prefix\":\"/dyn\",\"upstream\":\"http://127.0.0.1:9501\",\"canary_upstream\":\"http://127.0.0.1:9502\",\"canary_weight\":120}";
    make_test_req("POST", "/api/gateway/services", body_bad_canary, "Authorization", "Bearer tok-sec", req);
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, resp_raw);
    assert(kgateway::find_bytes(resp_raw, "HTTP/1.1 422 ") >= 0);

    // Rollback to 0% canary restores single upstream
    make_test_req("POST", "/api/gateway/services", body1, "Authorization", "Bearer tok-sec", req);
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, resp_raw);
    assert(kgateway::find_bytes(resp_raw, "HTTP/1.1 201 ") >= 0);
    assert(kgateway::find_bytes(snap.acl_text, "strategy = \"weighted\"") < 0);

    // 4. DELETE /api/gateway/services/svc-dyn -> 200, second DELETE -> 404
    make_test_req("DELETE", "/api/gateway/services/svc-dyn", "", "Authorization", "Bearer tok-sec", req);
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, resp_raw);
    assert(kgateway::find_bytes(resp_raw, "HTTP/1.1 200 ") >= 0);
    assert(kgateway::find_bytes(snap.acl_text, "managed-svc-dyn") < 0);

    make_test_req("DELETE", "/api/gateway/services/svc-dyn", "", "Authorization", "Bearer tok-sec", req);
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, resp_raw);
    assert(kgateway::find_bytes(resp_raw, "HTTP/1.1 404 ") >= 0);

    let _ = delete_file(state_p);
}

fn main() {
    test_tls_sni_parser_and_router();
    test_static_cache_lru_and_manifest_integrity();
    test_distributed_prefill_decode_orchestrator();
    test_managed_services_crud_and_persistence();
    write_stdout("distributed_sni_test: ALL PASSED\n");
}

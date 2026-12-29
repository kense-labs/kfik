import kgateway from "..";
import std;
import os;
import net;

struct EntMockArgs {
    listener_fd: i64,
    mode: i32, // 0=sse_usage, 1=retry_seq (503 then 200), 2=always_503, 3=tcp_echo
}

thread_fn ent_mock_worker(args: EntMockArgs) {
    if args.mode == 0 {
        let fd = net::accept(args.listener_fd, 4000);
        if fd > 0 {
            let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
            var req = kgateway::HttpMessage { .. };
            let rc = kgateway::http_read_request(t, req);
            if rc > 0 {
                let _ = kgateway::transport_write_all(
                    t,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"usage\":{\"prompt_tokens\":23,\"completion_tokens\":41}}\n\ndata: [DONE]\n\n",
                );
            }
            kgateway::transport_close(t);
        }
    } else if args.mode == 1 {
        for i in 2 {
            let fd = net::accept(args.listener_fd, 4000);
            if fd <= 0 { break; }
            let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
            var req = kgateway::HttpMessage { .. };
            let rc = kgateway::http_read_request(t, req);
            if rc > 0 {
                if i == 0 {
                    let _ = kgateway::transport_write_all(
                        t,
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                    );
                } else {
                    let _ = kgateway::transport_write_all(
                        t,
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
            }
            kgateway::transport_close(t);
        }
    } else if args.mode == 2 {
        let fd = net::accept(args.listener_fd, 4000);
        if fd > 0 {
            let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
            var req = kgateway::HttpMessage { .. };
            let _ = kgateway::http_read_request(t, req);
            let _ = kgateway::transport_write_all(
                t,
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
            );
            kgateway::transport_close(t);
        }
    } else if args.mode == 3 {
        let fd = net::accept(args.listener_fd, 4000);
        if fd > 0 {
            let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
            var buf: u8[>..] = [];
            let n = kgateway::transport_read(t, buf, 1024);
            if n > 0 && kgateway::bytes_eq(buf, "PING") {
                let _ = kgateway::transport_write_all(t, "PONG");
            }
            kgateway::transport_close(t);
        }
    }
    net::close(args.listener_fd);
}

fn make_ent_req(
    method: const u8[:],
    path: const u8[:],
    body: const u8[:],
    hdr_name: const u8[:],
    hdr_val: const u8[:],
    m: kgateway::HttpMessage&,
) {
    kgateway::msg_reset(m);
    m.method = kgateway::arena_push(m.buf, method);
    m.target = kgateway::arena_push(m.buf, path);
    m.path = kgateway::arena_push(m.buf, path);
    m.version = kgateway::arena_push(m.buf, "HTTP/1.1");
    m.h_names.push(kgateway::arena_push(m.buf, "Host"));
    m.h_vals.push(kgateway::arena_push(m.buf, "localhost"));
    if hdr_name.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, hdr_name));
        m.h_vals.push(kgateway::arena_push(m.buf, hdr_val));
    }
    if body.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, "Content-Type"));
        m.h_vals.push(kgateway::arena_push(m.buf, "application/json"));
        m.body = kgateway::arena_push(m.buf, body);
    }
}

fn sign_hs256_jwt(hdr_json: const u8[:], pay_json: const u8[:], secret: const u8[:], out: u8[>..]&) {
    out.clear();
    kgateway::b64url_encode(hdr_json, out);
    out.push('.');
    kgateway::b64url_encode(pay_json, out);
    var mac: u8[>..] = [];
    assert(kgateway::hmac_sha256(secret, out, mac));
    out.push('.');
    kgateway::b64url_encode(mac, out);
}

fn test_sse_streaming_tokens_and_kv_affinity_and_trace() {
    let up_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(up_lfd > 0);
    let up_port = net::local_port(up_lfd);
    let up_tid = thread_spawn_contained(ent_mock_worker, EntMockArgs { listener_fd: up_lfd, mode: 0 });

    let cli_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(cli_lfd > 0);
    let cli_port = net::local_port(cli_lfd);
    let peer_fd = net::connect_tcp("127.0.0.1", cli_port, 2000);
    assert(peer_fd > 0);
    let srv_fd = net::accept(cli_lfd, 2000);
    assert(srv_fd > 0);
    net::close(cli_lfd);
    let client_t = kgateway::Transport { net_fd: srv_fd, tls_ssl: 0 };
    let peer_t = kgateway::Transport { net_fd: peer_fd, tls_ssl: 0 };

    var acl: u8[>..] = [];
    acl.append("services \"llm\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, up_port);
    acl.append("\" }] } }\nrouters \"r-llm\" { rule = \"PathPrefix(`/v1/`)\" service = \"llm\" }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var balancer = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(balancer, cfg);
    var mw_state = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var up_pool = kgateway::UpstreamPool { .. };

    var udir: u8[>..] = [];
    udir.append("/tmp/kgw_ent_sse_");
    format(udir, kgateway::now_unix_us());
    var spool = kgateway::UsageSpool { .. };
    assert(kgateway::usage_spool_init(spool, udir));

    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };
    var extra_resp: u8[>..] = [];
    var streamed = false;
    make_ent_req(
        "POST",
        "/v1/chat/completions",
        "{\"model\":\"qwen-stream\",\"stream\":true,\"prompt_cache_key\":\"kv-prefix-99\"}",
        "traceparent",
        "00-abcdef0123456789abcdef0123456789-0011223344556677-01",
        req,
    );
    let _ = kgateway::execute_edge_request_ex(
        client_t, false, req, cfg, balancer, mw_state, pa, spool, stats, resp, extra_resp, 0, streamed, up_pool,
    );
    kgateway::transport_close(client_t);
    kgateway::upstream_pool_close_all(up_pool);
    let _ = thread_wait(up_tid);

    var recv_buf: u8[>..] = [];
    loop {
        let n = kgateway::transport_read(peer_t, recv_buf, 4096);
        if n <= 0 { break; }
    }
    kgateway::transport_close(peer_t);

    assert(streamed);
    assert(kgateway::find_bytes(recv_buf, "traceparent: 00-abcdef0123456789abcdef0123456789-") >= 0);
    assert(kgateway::find_bytes(recv_buf, "-0011223344556677-01") < 0);
    assert(kgateway::find_bytes(recv_buf, "prompt_tokens") >= 0);
    assert(stats.llm_prompt_tokens == 23 && stats.llm_completion_tokens == 41);

    var jsonl: u8[>..] = [];
    assert(read_file(spool.spool_file, jsonl));
    assert(kgateway::find_bytes(jsonl, "\"prompt_tokens\":23") >= 0);
    assert(kgateway::find_bytes(jsonl, "\"completion_tokens\":41") >= 0);
    let _ = delete_file(spool.spool_file);
    let _ = delete_file(spool.offset_file);
    let _ = delete_file(spool.lock_file);
    let _ = delete_dir(udir);

    // KV-Cache prompt_cache_key inspection + deterministic affinity + failover
    var op: u8[>..] = [];
    var model: u8[>..] = [];
    var ckey: u8[>..] = [];
    var is_st = false;
    assert(kgateway::openai_inspect_request_ex(
        "POST", "/v1/chat/completions", "{\"model\":\"qwen\",\"prompt_cache_key\":\"sess-alpha\"}",
        op, model, is_st, ckey, err,
    ) == 200);
    assert(kgateway::bytes_eq(ckey, "sess-alpha"));

    let kv_acl = "services \"kv\" { load_balancer { strategy = \"consistent_hash\" servers = [{ url = \"http://127.0.0.1:9001\" }, { url = \"http://127.0.0.1:9002\" }] } }\nrouters \"r\" { rule = \"PathPrefix(`/`)\" service = \"kv\" }\n";
    var kv_cfg = kgateway::GatewayConfig { .. };
    assert(kgateway::parse_and_validate_gateway_config(kv_acl, kv_cfg, err));
    var kv_bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(kv_bal, kv_cfg);
    let p1 = kgateway::pick_affinity_backend_idx(kv_bal, kv_cfg, 0, "sess-alpha");
    let p2 = kgateway::pick_affinity_backend_idx(kv_bal, kv_cfg, 0, "sess-alpha");
    assert(p1 >= 0 && p1 == p2);
    kv_bal.services[0].backends[p1].healthy = false;
    let p3 = kgateway::pick_affinity_backend_idx(kv_bal, kv_cfg, 0, "sess-alpha");
    assert(p3 >= 0 && p3 != p1);

    // W3C traceparent minting when absent
    var treq = kgateway::HttpMessage { .. };
    make_ent_req("GET", "/hello", "", "", "", treq);
    var ex_req: u8[>..] = [];
    var ex_resp: u8[>..] = [];
    assert(kgateway::prepare_trace_and_req_id(treq, ex_req, ex_resp));
    let tp_idx = kgateway::find_bytes(ex_resp, "traceparent: 00-");
    assert(tp_idx >= 0);
    assert(kgateway::bytes_eq(ex_req, ex_resp));
    assert(kgateway::is_valid_traceparent(ex_resp[13..68]));
    let rid_start = kgateway::find_bytes(ex_resp, "x-request-id: ") + 14;
    let generated = ex_resp[rid_start..ex_resp.len - 2];
    assert(generated.len == 36 && generated[14] == '4');
    assert(generated[19] == '8' || generated[19] == '9' || generated[19] == 'a' || generated[19] == 'b');
    for i in generated.len {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            assert(generated[i] == '-');
        } else {
            assert(kgateway::is_lower_hex(generated[i]));
        }
    }
    assert(!kgateway::is_valid_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"));
    assert(!kgateway::is_valid_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"));
    assert(!kgateway::is_valid_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-XX"));
    assert(!kgateway::is_valid_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-010"));
    assert(!kgateway::trace_has_entropy([0, 0, 0]));
    assert(kgateway::find_bytes(ex_resp, "x-request-id: ") >= 0);
}

fn test_circuit_breaker_retry_jwt_and_tcp() {
    // 1. In-memory Circuit Breaker (Open -> 503 block -> Half-Open -> Closed)
    var ms_mem = kgateway::MiddlewareState { .. };
    let t0 = kgateway::now_unix_us();
    assert(kgateway::cb_allow(ms_mem, "cb1", t0));
    kgateway::cb_record_outcome(ms_mem, "cb1", false, 2, 120, t0);
    assert(kgateway::cb_allow(ms_mem, "cb1", t0));
    kgateway::cb_record_outcome(ms_mem, "cb1", false, 2, 120, t0);
    assert(!kgateway::cb_allow(ms_mem, "cb1", t0 + 10000));
    assert(kgateway::cb_allow(ms_mem, "cb1", t0 + 150000));
    kgateway::cb_record_outcome(ms_mem, "cb1", true, 2, 120, t0 + 150000);
    assert(kgateway::cb_allow(ms_mem, "cb1", t0 + 150000));

    // 2. Shared SQLite WAL Circuit Breaker across 2 worker MiddlewareState handles
    var cb_dir: u8[>..] = [];
    cb_dir.append("/tmp/kgw_ent_cb_");
    format(cb_dir, kgateway::now_unix_us());
    assert(make_dir(cb_dir));
    let db_path = str(cb_dir, "/runtime.sqlite");
    var w1 = kgateway::MiddlewareState { .. };
    var w2 = kgateway::MiddlewareState { .. };
    assert(kgateway::middleware_open_rl_db(w1, db_path));
    assert(kgateway::middleware_open_rl_db(w2, db_path));
    kgateway::cb_record_outcome(w1, "cb_shared", false, 2, 5000, t0);
    kgateway::cb_record_outcome(w1, "cb_shared", false, 2, 5000, t0);
    assert(!kgateway::cb_allow(w2, "cb_shared", t0 + 50000));
    kgateway::middleware_close_rl_db(w1);
    kgateway::middleware_close_rl_db(w2);
    let _ = delete_file(db_path);
    let _ = delete_file(str(db_path, "-wal"));
    let _ = delete_file(str(db_path, "-shm"));
    let _ = delete_dir(cb_dir);

    // 3. Idempotent Retry: GET retries 503->200; POST does NOT retry and returns 503
    let r_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(r_lfd > 0);
    let r_port = net::local_port(r_lfd);
    let r_tid = thread_spawn_contained(ent_mock_worker, EntMockArgs { listener_fd: r_lfd, mode: 1 });
    var racl: u8[>..] = [];
    racl.append("middlewares \"ret\" { kind = \"retry\" attempts = 2 backoff_ms = 15 }\n");
    racl.append("services \"up\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(racl, r_port);
    racl.append("\" }] } }\nrouters \"r\" { rule = \"PathPrefix(`/`)\" service = \"up\" middlewares = [\"ret\"] }\n");
    var rcfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(racl, rcfg, err));
    var rbal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(rbal, rcfg);
    var rms = kgateway::MiddlewareState { .. };
    var rpa = kgateway::PlatformAdmission { .. };
    var rspool = kgateway::UsageSpool { .. };
    var rstats = kgateway::GatewayRuntimeStats { .. };
    var rpool = kgateway::UpstreamPool { .. };
    var greq = kgateway::HttpMessage { .. };
    var gresp = kgateway::HttpMessage { .. };
    var geh: u8[>..] = [];
    make_ent_req("GET", "/flaky", "", "", "", greq);
    assert(kgateway::execute_edge_request(
        kgateway::Transport { net_fd: -1, tls_ssl: 0 }, true, greq, rcfg, rbal, rms, rpa, rspool, rstats, gresp, geh,
    ));
    assert(gresp.status_code == 200 && kgateway::bytes_eq(kgateway::msg_str(gresp, gresp.body), "ok"));
    kgateway::upstream_pool_close_all(rpool);
    let _ = thread_wait(r_tid);

    let p_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(p_lfd > 0);
    let p_port = net::local_port(p_lfd);
    let p_tid = thread_spawn_contained(ent_mock_worker, EntMockArgs { listener_fd: p_lfd, mode: 2 });
    var pacl: u8[>..] = [];
    pacl.append("middlewares \"ret\" { kind = \"retry\" attempts = 2 backoff_ms = 10 }\n");
    pacl.append("services \"up\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(pacl, p_port);
    pacl.append("\" }] } }\nrouters \"r\" { rule = \"PathPrefix(`/`)\" service = \"up\" middlewares = [\"ret\"] }\n");
    var pcfg = kgateway::GatewayConfig { .. };
    assert(kgateway::parse_and_validate_gateway_config(pacl, pcfg, err));
    var pbal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(pbal, pcfg);
    var preq = kgateway::HttpMessage { .. };
    var presp = kgateway::HttpMessage { .. };
    var peh: u8[>..] = [];
    make_ent_req("POST", "/flaky", "{\"x\":1}", "", "", preq);
    assert(kgateway::execute_edge_request(
        kgateway::Transport { net_fd: -1, tls_ssl: 0 }, true, preq, pcfg, pbal, rms, rpa, rspool, rstats, presp, peh,
    ));
    assert(presp.status_code == 503);
    let _ = thread_wait(p_tid);

    // 4. Standalone jwt_auth (HS256 + EdDSA + exp/iss/aud)
    let now_us = kgateway::now_unix_us();
    let future_exp = (now_us / 1000000) + 300;
    let past_exp = (now_us / 1000000) - 30;
    var pay_ok: u8[>..] = [];
    pay_ok.append("{\"iss\":\"kense-iss\",\"aud\":[\"a\",\"kense-aud\"],\"exp\":");
    format(pay_ok, future_exp);
    pay_ok.push('}');
    var jwt_ok: u8[>..] = [];
    sign_hs256_jwt("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", pay_ok, "sec-123", jwt_ok);

    var jreq = kgateway::HttpMessage { .. };
    make_ent_req("GET", "/x", "", "Authorization", str("Bearer ", jwt_ok), jreq);
    assert(kgateway::check_jwt_auth(jreq, "sec-123", "", "kense-iss", "kense-aud", now_us));
    assert(!kgateway::check_jwt_auth(jreq, "wrong-sec", "", "kense-iss", "kense-aud", now_us));
    assert(!kgateway::check_jwt_auth(jreq, "sec-123", "", "other-iss", "kense-aud", now_us));
    assert(!kgateway::check_jwt_auth(jreq, "sec-123", "", "kense-iss", "other-aud", now_us));

    var pay_exp: u8[>..] = [];
    pay_exp.append("{\"iss\":\"kense-iss\",\"exp\":");
    format(pay_exp, past_exp);
    pay_exp.push('}');
    var jwt_exp: u8[>..] = [];
    sign_hs256_jwt("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", pay_exp, "sec-123", jwt_exp);
    make_ent_req("GET", "/x", "", "Authorization", str("Bearer ", jwt_exp), jreq);
    assert(!kgateway::check_jwt_auth(jreq, "sec-123", "", "kense-iss", "", now_us));

    // EdDSA JWT test
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv_pem, pub_pem));
    var pk_path: u8[>..] = [];
    pk_path.append("/tmp/kgw_ent_edpub_");
    format(pk_path, now_us);
    pk_path.append(".pem");
    assert(write_file_atomic(pk_path, pub_pem));
    var ed_hdr: u8[>..] = [];
    kgateway::b64url_encode("{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}", ed_hdr);
    ed_hdr.push('.');
    kgateway::b64url_encode(pay_ok, ed_hdr);
    var ed_sig: u8[>..] = [];
    assert(kgateway::ed25519_sign_pem(priv_pem, ed_hdr, ed_sig));
    ed_hdr.push('.');
    kgateway::b64url_encode(ed_sig, ed_hdr);
    make_ent_req("GET", "/x", "", "Authorization", str("Bearer ", ed_hdr), jreq);
    assert(kgateway::check_jwt_auth(jreq, "", pk_path, "kense-iss", "kense-aud", now_us));
    let _ = delete_file(pk_path);

    // 5. L4 TCP proxy round-trip through the readiness-driven relay.
    let tcp_up_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(tcp_up_lfd > 0);
    let tcp_up_port = net::local_port(tcp_up_lfd);
    let tcp_up_tid = thread_spawn_contained(ent_mock_worker, EntMockArgs { listener_fd: tcp_up_lfd, mode: 3 });

    let tcp_cli_lfd = net::listen_tcp("127.0.0.1", 0);
    assert(tcp_cli_lfd > 0);
    let tcp_cli_port = net::local_port(tcp_cli_lfd);
    let tcp_peer_fd = net::connect_tcp("127.0.0.1", tcp_cli_port, 2000);
    assert(tcp_peer_fd > 0);
    let tcp_srv_fd = net::accept(tcp_cli_lfd, 2000);
    assert(tcp_srv_fd > 0);
    net::close(tcp_cli_lfd);

    var tacl: u8[>..] = [];
    tacl.append("services \"techo\" { load_balancer { servers = [{ url = \"tcp://127.0.0.1:");
    format(tacl, tcp_up_port);
    tacl.append("\" }] } }\nentrypoints \"tin\" { address = \"127.0.0.1:0\" protocol = \"tcp\" tcp_service = \"techo\" }\n");
    var tcfg = kgateway::GatewayConfig { .. };
    assert(kgateway::parse_and_validate_gateway_config(tacl, tcfg, err));
    var tbal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(tbal, tcfg);
    var tstats = kgateway::GatewayRuntimeStats { .. };

    let tpeer = kgateway::Transport { net_fd: tcp_peer_fd, tls_ssl: 0 };
    assert(kgateway::transport_write_all(tpeer, "PING"));
    // Signal request EOF. The reverse half must stay open for the echo.
    assert(kgateway::net_shutdown_write(tcp_peer_fd));
    let tsrv = kgateway::Transport { net_fd: tcp_srv_fd, tls_ssl: 0 };
    var relay = kgateway::Http1Relay { .. };
    var pool = kgateway::UpstreamPool { .. };
    let deadline = clock_ns() + 5000000000;
    loop {
        let events = kgateway::edge_drive_tcp(relay, tsrv, tcfg, tbal, pool, 0, "tin", tstats, false);
        if events == 0 { break; }
        let origin = if relay.state.dial.worker > 0 { relay.state.dial.wakeup.reader }
            else { relay.state.origin.transport.net_fd };
        let handles: i64[2] = [if events < kgateway::HTTP1_WATCH_DISCONNECT { tcp_srv_fd } else { 0 },
            if relay.state.origin_events > 0 { origin } else { 0 }];
        let interests: u8[2] = [events as! u8, relay.state.origin_events];
        var ready: u8[2] = [0; 2];
        let _ = kgateway::socket_poll_wait(handles, interests, ready, 50);
        assert(clock_ns() < deadline);
    }
    kgateway::edge_finish_tcp(relay, tcfg, tbal, pool, tstats, false);
    kgateway::transport_close(tsrv);
    let _ = thread_wait(tcp_up_tid);

    var echo_out: u8[>..] = [];
    loop {
        let n = kgateway::transport_read(tpeer, echo_out, 64);
        if n <= 0 { break; }
    }
    kgateway::transport_close(tpeer);
    assert(kgateway::bytes_eq(echo_out, "PONG") && tstats.proxied_requests == 1);
}

fn main() {
    test_sse_streaming_tokens_and_kv_affinity_and_trace();
    test_circuit_breaker_retry_jwt_and_tcp();
    print("PASS: enterprise_test\n");
}

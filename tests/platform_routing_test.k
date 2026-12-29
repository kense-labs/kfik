import kgateway from "..";
import std;
import os;
import net;

fn make_req(
    method: const u8[:],
    path: const u8[:],
    body: const u8[:],
    h1_k: const u8[:],
    h1_v: const u8[:],
    m: kgateway::HttpMessage&,
) {
    kgateway::msg_reset(m);
    m.method = kgateway::arena_push(m.buf, method);
    m.target = kgateway::arena_push(m.buf, path);
    m.path = kgateway::arena_push(m.buf, path);
    m.version = kgateway::arena_push(m.buf, "HTTP/1.1");
    m.client_ip = kgateway::arena_push(m.buf, "127.0.0.1");
    m.keep_alive = false;
    m.h_names.push(kgateway::arena_push(m.buf, "Host"));
    m.h_vals.push(kgateway::arena_push(m.buf, "localhost"));
    if h1_k.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, h1_k));
        m.h_vals.push(kgateway::arena_push(m.buf, h1_v));
    }
    if body.len > 0 {
        m.body = kgateway::arena_push(m.buf, body);
    }
}

struct BackendMockArgs {
    listener_fd: i64,
    mode: i64,
}

thread_fn mock_http_backend(args: BackendMockArgs) {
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
            if args.mode == 1 {
                let _ = kgateway::http_send_json(t, 200, "{\"rev\":\"v1\"}", false);
            } else if args.mode == 2 {
                let _ = kgateway::http_send_json(t, 200, "{\"rev\":\"v2\"}", false);
            } else if args.mode == 3 {
                // MCP backend: echoes incoming Mcp-Session-Id or issues raw-up-42
                let sid, has_sid = kgateway::msg_header(req, "Mcp-Session-Id");
                var resp_body: u8[>..] = [];
                resp_body.append("{\"seen_sid\":");
                kgateway::write_json_string(resp_body, if has_sid { sid } else { "" });
                resp_body.push('}');
                var raw: u8[>..] = [];
                raw.append("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n");
                if !has_sid {
                    raw.append("Mcp-Session-Id: raw-up-42\r\n");
                } else {
                    raw.append("Mcp-Session-Id: ");
                    raw.append(sid);
                    raw.append("\r\n");
                }
                raw.append("Content-Length: ");
                format(raw, resp_body.len);
                raw.append("\r\nConnection: close\r\n\r\n");
                raw.append(resp_body);
                let _ = kgateway::transport_write_all(t, raw);
            } else if args.mode == 4 {
                // A2A / echo backend: echoes received request body
                let b = kgateway::msg_str(req, req.body);
                var resp_body: u8[>..] = [];
                resp_body.append("{\"echo_body\":");
                resp_body.append(if b.len > 0 { b } else { "{}" });
                resp_body.push('}');
                let _ = kgateway::http_send_json(t, 200, resp_body, false);
            }
        }
        kgateway::transport_close(t);
    }
    net::close(args.listener_fd);
}

fn stop_http_mock(port: i32) {
    var dummy = kgateway::HttpMessage { .. };
    var url: u8[>..] = [];
    format(url, "http://127.0.0.1:", port, "/__stop");
    let _ = kgateway::http_client_request("GET", url, "", "", "", "", "", dummy);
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

fn test_weighted_revisions_and_node_api() {
    let l1 = net::listen_tcp("127.0.0.1", 0);
    let l2 = net::listen_tcp("127.0.0.1", 0);
    assert(l1 > 0 && l2 > 0);
    let p1 = net::local_port(l1);
    let p2 = net::local_port(l2);
    let w1 = thread_spawn_contained(mock_http_backend, BackendMockArgs { listener_fd: l1, mode: 1 });
    let w2 = thread_spawn_contained(mock_http_backend, BackendMockArgs { listener_fd: l2, mode: 2 });

    var acl: u8[>..] = [];
    acl.append("management { path_prefix = \"/api/gateway\" }\n");
    acl.append("services \"svc-v1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, p1);
    acl.append("\" }] } }\n");
    acl.append("services \"svc-v2\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, p2);
    acl.append("\" }] } }\n");
    acl.append("services \"svc-main\" {\n");
    acl.append("  revisions = [\n");
    acl.append("    { name = \"v1\", service = \"svc-v1\", traffic_percent = 80 },\n");
    acl.append("    { name = \"v2\", service = \"svc-v2\", traffic_percent = 20 }\n");
    acl.append("  ]\n");
    acl.append("}\n");
    acl.append("routers \"r-rev\" { rule = \"PathPrefix(`/rev`)\" service = \"svc-main\" priority = 20 }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var snap = kgateway::ManagedSnapshotStore { .. };
    var serr: u8[>..] = [];
    assert(kgateway::snapshot_apply_cas(snap, cfg, -1, acl, serr));

    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var mstore = kgateway::ManagedServiceStore { .. };
    let fake_t = kgateway::Transport { net_fd: -1, tls_ssl: 0 };

    // Scaling JSON includes revisions
    var sjson: u8[>..] = [];
    kgateway::format_scaling_status_json(cfg, ms, kgateway::now_unix_us(), sjson);
    assert(kgateway::find_bytes(sjson, "\"revisions\":[") >= 0);
    assert(kgateway::find_bytes(sjson, "\"traffic_percent\":80") >= 0);

    var req = kgateway::HttpMessage { .. };
    var out_resp = kgateway::HttpMessage { .. };
    var out_hdrs: u8[>..] = [];
    var c_v1: i64 = 0;
    var c_v2: i64 = 0;
    for _ in 10 {
        out_hdrs.clear();
        make_req("GET", "/rev/ping", "", "", "", req);
        let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, out_resp, out_hdrs);
        assert(out_resp.status_code == 200);
        if kgateway::find_bytes(out_hdrs, "X-Kense-Revision: v1") >= 0 { c_v1++; }
        else if kgateway::find_bytes(out_hdrs, "X-Kense-Revision: v2") >= 0 { c_v2++; }
    }
    assert(c_v1 == 8 && c_v2 == 2);

    // Live shift 0/100 via PUT /api/gateway/revisions/svc-main
    var node_raw: u8[>..] = [];
    make_req(
        "PUT",
        "/api/gateway/revisions/svc-main",
        "{\"revisions\":[{\"name\":\"v1\",\"traffic_percent\":0},{\"name\":\"v2\",\"traffic_percent\":100}]}",
        "Authorization",
        "Bearer tok-sec",
        req,
    );
    node_api_roundtrip(req, cfg, snap, spool, stats, bal, pa, ms, mstore, node_raw);
    assert(kgateway::find_bytes(node_raw, "HTTP/1.1 200 ") >= 0);

    for _ in 4 {
        out_hdrs.clear();
        make_req("GET", "/rev/ping", "", "", "", req);
        let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, out_resp, out_hdrs);
        assert(out_resp.status_code == 200);
        assert(kgateway::find_bytes(out_hdrs, "X-Kense-Revision: v2") >= 0);
        assert(kgateway::find_bytes(kgateway::msg_str(out_resp, out_resp.body), "\"rev\":\"v2\"") >= 0);
    }

    stop_http_mock(p1);
    stop_http_mock(p2);
    let _ = thread_wait(w1);
    let _ = thread_wait(w2);
}

struct RedisMockArgs {
    listener_fd: i64,
    allow_limit: i64,
}

thread_fn mock_redis_resp2(args: RedisMockArgs) {
    var eval_cnt: i64 = 0;
    for _ in 8 {
        let fd = net::accept(args.listener_fd, 2500);
        if fd <= 0 { break; }
        let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
        let _ = net::set_timeout(fd, 1500, 1500);
        var buf: u8[>..] = [];
        loop {
            let n = kgateway::transport_read(t, buf, 4096);
            if n <= 0 { break; }
            if kgateway::find_bytes(buf, "$4\r\nAUTH\r\n") >= 0 && kgateway::find_bytes(buf, "$4\r\nEVAL\r\n") < 0 {
                assert(kgateway::find_bytes(buf, "*3\r\n$4\r\nAUTH\r\n$6\r\nsample\r\n") >= 0);
                assert(kgateway::find_bytes(buf, "$7\r\nsecpass\r\n") >= 0);
                let _ = kgateway::transport_write_all(t, "+OK\r\n");
                buf.clear();
                continue;
            }
            if kgateway::find_bytes(buf, "$6\r\nSELECT\r\n") >= 0 && kgateway::find_bytes(buf, "$4\r\nEVAL\r\n") < 0 {
                let _ = kgateway::transport_write_all(t, "+OK\r\n");
                buf.clear();
                continue;
            }
            if kgateway::find_bytes(buf, "$4\r\nEVAL\r\n") >= 0 {
                eval_cnt++;
                let rep = if eval_cnt <= args.allow_limit { ":1\r\n" } else { ":0\r\n" };
                let _ = kgateway::transport_write_all(t, rep);
                break;
            }
        }
        kgateway::transport_close(t);
        if eval_cnt >= args.allow_limit + 1 { break; }
    }
    net::close(args.listener_fd);
}

fn test_redis_resp2_rate_limiter() {
    var host: u8[>..] = [];
    var pass: u8[>..] = [];
    var port: i32 = 0;
    var db_num: i64 = 0;
    assert(!kgateway::parse_redis_url("rediss://127.0.0.1:6379", host, port, pass, db_num));
    assert(kgateway::parse_redis_url("redis://default:secpass@127.0.0.1:6379/2", host, port, pass, db_num));
    assert(kgateway::bytes_eq(host, "127.0.0.1") && port == 6379 && kgateway::bytes_eq(pass, "secpass") && db_num == 2);

    var named: u8[>..] = [];
    assert(kgateway::parse_redis_endpoint("redis://sample:fixture@localhost/1", host, port, named, pass, db_num));
    assert(kgateway::bytes_eq(named, "sample"));
    assert(kgateway::parse_redis_endpoint("redis://:fixture@localhost/1", host, port, named, pass, db_num));
    assert(named.len == 0);
    let rl_l = net::listen_tcp("127.0.0.1", 0);
    let be_l = net::listen_tcp("127.0.0.1", 0);
    assert(rl_l > 0 && be_l > 0);
    let rport = net::local_port(rl_l);
    let bport = net::local_port(be_l);

    let w_red = thread_spawn_contained(mock_redis_resp2, RedisMockArgs { listener_fd: rl_l, allow_limit: 2 });
    let w_be = thread_spawn_contained(mock_http_backend, BackendMockArgs { listener_fd: be_l, mode: 4 });

    var acl: u8[>..] = [];
    acl.append("middlewares \"rl-red\" {\n");
    acl.append("  kind = \"rate_limit_redis\"\n");
    acl.append("  redis_url = \"redis://sample:secpass@127.0.0.1:");
    format(acl, rport);
    acl.append("/1\"\n");
    acl.append("  rate = 2\n  burst = 2\n  key_prefix = \"e2e:\"\n  redis_fail_open = false\n");
    acl.append("}\n");
    acl.append("services \"s1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, bport);
    acl.append("\" }] } }\n");
    acl.append("routers \"r1\" { rule = \"PathPrefix(`/api`)\" service = \"s1\" middlewares = [\"rl-red\"] }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };
    var hdrs: u8[>..] = [];
    let fake_t = kgateway::Transport { net_fd: -1, tls_ssl: 0 };

    make_req("GET", "/api/ping", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);

    make_req("GET", "/api/ping", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);

    make_req("GET", "/api/ping", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 429);

    let _ = thread_wait(w_red);

    // Closed Redis -> fail-closed 503
    make_req("GET", "/api/ping", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 503);

    // With fail-open -> 200
    cfg.middlewares[0].redis_fail_open = true;
    make_req("GET", "/api/ping", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);

    stop_http_mock(bport);
    let _ = thread_wait(w_be);
}

fn build_a2a_ticket(
    priv_pem: const u8[:],
    audience: const u8[:],
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    subject: const u8[:],
    task: const u8[:],
    ctx: const u8[:],
    exp: i64,
    out_jwt: u8[>..]&,
) {
    out_jwt.clear();
    let hdr = "{\"alg\":\"EdDSA\",\"typ\":\"kgateway-a2a-task\"}";
    var claims: u8[>..] = [];
    claims.append("{\"audience\":");
    kgateway::write_json_string(claims, audience);
    claims.append(",\"tenant\":");
    kgateway::write_json_string(claims, tenant);
    claims.append(",\"project\":");
    kgateway::write_json_string(claims, project);
    claims.append(",\"env\":");
    kgateway::write_json_string(claims, env_name);
    claims.append(",\"subject\":");
    kgateway::write_json_string(claims, subject);
    claims.append(",\"task\":");
    kgateway::write_json_string(claims, task);
    if ctx.len > 0 {
        claims.append(",\"context\":");
        kgateway::write_json_string(claims, ctx);
    }
    claims.append(",\"exp\":");
    format(claims, exp);
    claims.push('}');

    var sin: u8[>..] = [];
    kgateway::b64url_encode(hdr, sin);
    sin.push('.');
    kgateway::b64url_encode(claims, sin);
    var sig: u8[>..] = [];
    assert(kgateway::ed25519_sign_pem(priv_pem, sin, sig));
    out_jwt.append(sin);
    out_jwt.push('.');
    kgateway::b64url_encode(sig, out_jwt);
}

fn test_mcp_session_and_a2a_task_authority() {
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv_pem, pub_pem));

    // 1. Unit MCP sign / verify checks
    var k32: u8[>..] = [];
    assert(kgateway::mcp_session_derive_key(priv_pem, k32));
    var s_tok: u8[>..] = [];
    let now_s = kgateway::now_unix_us() / 1000000;
    assert(kgateway::mcp_session_sign(k32, "anonymous", "", "", "", "mcp-svc", "/mcp/rpc", "http://127.0.0.1:1", "up-99", now_s, 120, s_tok));
    var v_be: u8[>..] = [];
    var v_sid: u8[>..] = [];
    assert(kgateway::mcp_session_verify(k32, s_tok, "anonymous", "", "", "", "mcp-svc", "/mcp/rpc", now_s + 5, v_be, v_sid));
    assert(kgateway::bytes_eq(v_sid, "up-99"));
    assert(!kgateway::mcp_session_verify(k32, s_tok, "other-sub", "", "", "", "mcp-svc", "/mcp/rpc", now_s + 5, v_be, v_sid));
    assert(!kgateway::mcp_session_verify(k32, s_tok, "anonymous", "", "", "", "mcp-svc", "/mcp/rpc", now_s + 200, v_be, v_sid));

    // 2. End-to-end proxy MCP & A2A tests
    let mcp_l = net::listen_tcp("127.0.0.1", 0);
    let a2a_l = net::listen_tcp("127.0.0.1", 0);
    assert(mcp_l > 0 && a2a_l > 0);
    let mcp_p = net::local_port(mcp_l);
    let a2a_p = net::local_port(a2a_l);
    let w_mcp = thread_spawn_contained(mock_http_backend, BackendMockArgs { listener_fd: mcp_l, mode: 3 });
    let w_a2a = thread_spawn_contained(mock_http_backend, BackendMockArgs { listener_fd: a2a_l, mode: 4 });

    var acl: u8[>..] = [];
    acl.append("services \"mcp-svc\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, mcp_p);
    acl.append("\" }] } }\n");
    acl.append("services \"a2a-svc\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, a2a_p);
    acl.append("\" }] } }\n");
    acl.append("routers \"r-mcp\" { rule = \"PathPrefix(`/mcp`)\" service = \"mcp-svc\" }\n");
    acl.append("routers \"r-a2a\" { rule = \"PathPrefix(`/a2a`)\" service = \"a2a-svc\" }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    kgateway::admission_set_signer(pa, priv_pem, "k-mcp", "urn:plat:kense");
    kgateway::admission_set_delegation_pubkey(pa, pub_pem);
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };
    var hdrs: u8[>..] = [];
    let fake_t = kgateway::Transport { net_fd: -1, tls_ssl: 0 };

    // MCP step 1: response sets signed JWT Mcp-Session-Id
    make_req("POST", "/mcp/rpc", "{\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"id\":1}", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);
    let signed_sid, has_s = kgateway::msg_header(resp, "Mcp-Session-Id");
    assert(has_s && signed_sid.len > 30 && !kgateway::bytes_eq(signed_sid, "raw-up-42"));

    // MCP step 2: send signed token back -> upstream receives raw-up-42
    var sid_copy: u8[>..] = [];
    sid_copy.append(signed_sid);
    make_req("POST", "/mcp/rpc", "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"id\":2}", "Mcp-Session-Id", sid_copy, req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);
    assert(kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "\"seen_sid\":\"raw-up-42\"") >= 0);

    // MCP step 3: forged token -> 403
    make_req("POST", "/mcp/rpc", "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"id\":3}", "Mcp-Session-Id", "bad.token.sig", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 403);

    // A2A GetTask with valid Ed25519 ticket -> upstream sees unwrapped "id":"task-real-7"
    var t_tok: u8[>..] = [];
    build_a2a_ticket(priv_pem, "a2a-svc", "", "", "", "anonymous", "task-real-7", "ctx-1", now_s + 120, t_tok);
    var get_body: u8[>..] = [];
    get_body.append("{\"jsonrpc\":\"2.0\",\"method\":\"GetTask\",\"params\":{\"id\":");
    kgateway::write_json_string(get_body, t_tok);
    get_body.append("},\"id\":1}");
    make_req("POST", "/a2a/rpc", get_body, "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);
    assert(kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "\"id\":\"task-real-7\"") >= 0);

    // A2A SendMessage with matching contextId -> unwrapped taskId, wrong contextId -> 403
    var send_ok: u8[>..] = [];
    send_ok.append("{\"jsonrpc\":\"2.0\",\"method\":\"SendMessage\",\"params\":{\"message\":{\"taskId\":");
    kgateway::write_json_string(send_ok, t_tok);
    send_ok.append(",\"contextId\":\"ctx-1\"}}}");
    make_req("POST", "/a2a/rpc", send_ok, "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);
    assert(kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "\"taskId\":\"task-real-7\"") >= 0);

    var send_bad_ctx: u8[>..] = [];
    send_bad_ctx.append("{\"jsonrpc\":\"2.0\",\"method\":\"SendMessage\",\"params\":{\"message\":{\"taskId\":");
    kgateway::write_json_string(send_bad_ctx, t_tok);
    send_bad_ctx.append(",\"contextId\":\"wrong-ctx\"}}}");
    make_req("POST", "/a2a/rpc", send_bad_ctx, "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 403);

    stop_http_mock(mcp_p);
    stop_http_mock(a2a_p);
    let _ = thread_wait(w_mcp);
    let _ = thread_wait(w_a2a);
}

fn test_mcp_parked_http1_response() {
    var req = kgateway::HttpMessage { .. };
    assert(!req.platform_mcp.enabled && req.platform_mcp.receipt.len == 0);
    req.platform_mcp.enabled = true;
    req.platform_mcp.key.append("01234567890123456789012345678901");
    req.platform_mcp.receipt.append("private-ticket");
    req.platform_mcp.upstream.append("private-upstream");
    kgateway::msg_reset(req);
    assert(!req.platform_mcp.enabled && req.platform_mcp.receipt.len == 0);
    assert(req.platform_mcp.key.len == 0 && req.platform_mcp.upstream.len == 0);

    var relay = kgateway::Http1Relay { .. };
    var session = kgateway::PlatformMcpSession { .. };
    let none = kgateway::http1_store_platform_mcp(relay.metadata, session);
    assert(none.len == 0 && relay.metadata.len == 0);
    session.enabled = true;
    session.key.append("01234567890123456789012345678901");
    session.upstream.append("upstream-123");
    session.receipt.append("protected-receipt");
    relay.metadata.append("unrelated-prefix");
    relay.state.http.platform_mcp = kgateway::http1_store_platform_mcp(relay.metadata, session);
    relay.metadata.append("suffix");
    var image: u8[>..] = [];
    kgateway::http1_save_relay(relay, image);
    kgateway::http1_reset_relay(relay);
    assert(kgateway::http1_restore_relay(relay, image));
    let saved = relay.state.http.platform_mcp;
    assert(saved.len > 0);
    var response = kgateway::HttpMessage { status_code: 200, .. };
    response.h_names.push(kgateway::arena_push(response.buf, "Mcp-Session-Id"));
    response.h_vals.push(kgateway::arena_push(response.buf, "upstream-123"));
    assert(kgateway::http1_protect_platform_response(relay.metadata, saved, response));
    let id, present = kgateway::msg_header(response, "Mcp-Session-Id");
    assert(present && kgateway::bytes_eq(id, "protected-receipt"));
    // A different origin session must not inherit the saved receipt.
    assert(!kgateway::http1_protect_platform_response(relay.metadata, saved, response));
    assert(!kgateway::http1_protect_platform_response(relay.metadata, kgateway::Span { off: 0, len: 2 }, response));
    response.status_code = 503;
    assert(kgateway::http1_protect_platform_response(relay.metadata, saved, response));
    let _, leaked = kgateway::msg_header(response, "Mcp-Session-Id");
    assert(!leaked);
    kgateway::http1_reset_relay(relay);
    assert(relay.metadata.len == 0 && relay.state.http.platform_mcp.len == 0);
}

fn main() {
    test_mcp_parked_http1_response();
    test_weighted_revisions_and_node_api();
    test_redis_resp2_rate_limiter();
    test_mcp_session_and_a2a_task_authority();
    write_stdout("platform_routing_test: ALL PASSED\n");
}

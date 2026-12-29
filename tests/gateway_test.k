import kgateway from "..";
import std;
import os;
import net;

struct MockUpstreamArgs {
    listener_fd: i64,
}

thread_fn mock_upstream_worker(args: MockUpstreamArgs) {
    for _ in 2 {
        let fd = net::accept(args.listener_fd, 5000);
        if fd <= 0 { break; }
        let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
        var req = kgateway::HttpMessage { .. };
        let rc = kgateway::http_read_request(t, req);
        if rc > 0 {
            let p = kgateway::msg_str(req, req.path);
            if kgateway::bytes_eq(p, "/sse") {
                let _ = kgateway::transport_write_all(
                    t,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\ndata: event1\n\ndata: [DONE]\n\n",
                );
            } else {
                let tok, has_tok = kgateway::msg_header(req, "X-Kense-Service-Token");
                var body: u8[>..] = [];
                body.append("{\"path\":");
                kgateway::write_json_string(body, p);
                body.append(",\"has_jwt\":");
                body.append(if has_tok && tok.len > 20 { "true" } else { "false" });
                body.push('}');
                let _ = kgateway::http_send_json(t, 200, body, false);
            }
        }
        kgateway::transport_close(t);
    }
    net::close(args.listener_fd);
}

fn test_acl_router_balancer_mw() {
    let acl = str(
        "mode { kind = \"cloud-managed\" }\n",
        "entrypoints \"public\" { address = \"127.0.0.1:18080\" }\n",
        "middlewares \"strip\" { kind = \"strip_prefix\" prefix = \"/api\" }\n",
        "services \"maas\" {\n",
        "  load_balancer {\n",
        "    strategy = \"weighted\"\n",
        "    servers = [{ url = \"http://127.0.0.1:9001\", weight = 2 }, { url = \"http://127.0.0.1:9002\", weight = 1 }]\n",
        "  }\n",
        "}\n",
        "routers \"r-chat\" {\n",
        "  rule = \"PathPrefix(`/api/`) && Method(`POST`)\"\n",
        "  service = \"maas\"\n",
        "  middlewares = [\"strip\"]\n",
        "  priority = 10\n",
        "}\n",
        "routers \"r-item\" {\n",
        "  rule = \"PathTemplate(`/v1/batches/{id}`) && Method(`GET`)\"\n",
        "  service = \"maas\"\n",
        "}\n",
    );

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    assert(cfg.entrypoints.len == 1 && cfg.services.len == 1 && cfg.routers.len == 2);

    var empty_names: kgateway::Span[>..] = [];
    var empty_vals: kgateway::Span[>..] = [];
    assert(kgateway::match_router(cfg, "example.com", "POST", "/api/chat", empty_names, empty_vals, "") == 0);
    assert(kgateway::match_router(cfg, "example.com", "GET", "/v1/batches/b123", empty_names, empty_vals, "") == 1);
    assert(kgateway::match_router(cfg, "example.com", "GET", "/unknown", empty_names, empty_vals, "") == -1);

    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    assert(kgateway::balancer_pick(bal, cfg, 0) == 0);
    assert(kgateway::balancer_pick(bal, cfg, 0) == 0);
    assert(kgateway::balancer_pick(bal, cfg, 0) == 1);
    kgateway::balancer_release(bal, 0, 0, true);
    kgateway::balancer_release(bal, 0, 0, true);
    kgateway::balancer_release(bal, 0, 1, true);

    var stripped: u8[>..] = [];
    kgateway::apply_strip_prefix("/api/v1/models", "/api", stripped);
    assert(kgateway::bytes_eq(stripped, "/v1/models"));

    var mws = kgateway::MiddlewareState { .. };
    assert(kgateway::rate_limit_allow(mws, "client1", 2, 100000000));
    assert(kgateway::rate_limit_allow(mws, "client1", 2, 100000000));
    assert(!kgateway::rate_limit_allow(mws, "client1", 2, 100000000));
}

fn test_snapshot_usage_admission() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let dir = str(scratch, "/kgw_test_m4");
    let _ = make_dir(dir);
    let snap_file = str(scratch, "/kgw_test_m4/snapshot.json");
    let _ = delete_file(snap_file);

    var snap = kgateway::ManagedSnapshotStore { .. };
    snap.state_file.append(snap_file);
    var cfg = kgateway::GatewayConfig { .. };
    var serr: u8[>..] = [];
    let acl1 = "entrypoints \"pub\" { address = \"127.0.0.1:0\" }\nservices \"s1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:8081\" }] } }\nrouters \"r1\" { rule = \"Path(`/ok`)\" service = \"s1\" }\n";
    assert(kgateway::snapshot_apply_cas(snap, cfg, 0, acl1, serr));
    assert(snap.generation == 1);

    // CAS mismatch -> rejected cleanly
    var conflict_err: u8[>..] = [];
    assert(!kgateway::snapshot_apply_cas(snap, cfg, 0, acl1, conflict_err));
    assert(snap.generation == 1);

    // Invalid ACL -> rolled back cleanly
    var bad_err: u8[>..] = [];
    assert(!kgateway::snapshot_apply_cas(snap, cfg, 1, "routers \"broken\" { rule = \"\" service = \"missing\" }", bad_err));
    assert(snap.generation == 1 && cfg.routers.len == 1);

    // Reload from persisted snapshot
    var persisted: u8[>..] = [];
    assert(read_file(snap_file, persisted));
    assert(kgateway::find_bytes(persisted, "kgateway.snapshot-state.v1") >= 0);
    var snap2 = kgateway::ManagedSnapshotStore { .. };
    var cfg2 = kgateway::GatewayConfig { .. };
    assert(kgateway::snapshot_load(snap2, snap_file, cfg2));
    assert(snap2.generation == 1 && cfg2.routers.len == 1);

    // Unknown persisted state schemas fail closed.
    assert(write_file_atomic(snap_file, "{\"schema\":\"kgateway.snapshot-state.v2\"}"));
    var rejected_snap = kgateway::ManagedSnapshotStore { .. };
    var rejected_cfg = kgateway::GatewayConfig { .. };
    assert(!kgateway::snapshot_load(rejected_snap, snap_file, rejected_cfg));

    // A present schema with the wrong JSON type also fails closed.
    assert(write_file_atomic(snap_file, "{\"schema\":null}"));
    var malformed_schema_snap = kgateway::ManagedSnapshotStore { .. };
    var malformed_schema_cfg = kgateway::GatewayConfig { .. };
    assert(!kgateway::snapshot_load(malformed_schema_snap, snap_file, malformed_schema_cfg));

    // UsageSpool
    var spool = kgateway::UsageSpool { .. };
    let _ = delete_file(str(scratch, "/kgw_test_m4/usage.jsonl"));
    let _ = delete_file(str(scratch, "/kgw_test_m4/usage.offset"));
    let _ = delete_file(str(scratch, "/kgw_test_m4/usage.lock"));
    assert(kgateway::usage_spool_init(spool, dir));
    assert(kgateway::usage_spool_record(spool, "t1", "p1", "prod", "maas.chat.create", "urn:plat:maas:model:m1", 512, 200));
    var pending: u8[>..] = [];
    assert(kgateway::usage_spool_read_pending(spool, pending) == 1);
    assert(kgateway::usage_spool_mark_flushed(spool, pending.len));

    // PlatformAdmission + Ed25519 JWT
    var pa = kgateway::PlatformAdmission { .. };
    var priv: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv, pub_pem));
    kgateway::admission_set_signer(pa, priv, "gw-kid-1", "urn:plat:identity:kense");
    let now = kgateway::now_unix_us();
    pa.revocation_synced_at_us = now;
    pa.max_revocation_age_us = 60000000;
    assert(kgateway::admission_add_key(pa, "k1", "s3cr3t", "t1", "p1", "prod", "o1", "tenant", "maas.chat.create,mcp.tools/call"));
    kgateway::admission_set_budget(pa, "tenant", "t1", "maas.chat.create", 1);

    var res_id: u8[>..] = [];
    var aerr: u8[>..] = [];
    let st, kidx = kgateway::admission_check_and_reserve(pa, "kk_k1_s3cr3t", "maas.chat.create", now, res_id, aerr);
    assert(st == 200 && kidx == 0 && res_id.len == 36);

    var jwt: u8[>..] = [];
    var r_id: u8[>..] = [];
    let _ = kgateway::uuid_v4(r_id);
    assert(kgateway::mint_service_invocation_jwt(pa, kidx, "urn:plat:maas:kstack", "urn:plat:maas:model:m1", "maas.chat.create", "POST", "/v1/chat/completions", r_id, "0123456789abcdef0123456789abcdef", res_id, now, jwt));
    var verified_claims: u8[>..] = [];
    assert(kgateway::verify_service_invocation_jwt(pub_pem, jwt, now / 1000000, verified_claims));
    assert(kgateway::find_bytes(verified_claims, "\"tenant\":\"t1\"") >= 0);

    // Budget exhausted on 2nd call -> 429
    var res2: u8[>..] = [];
    var err2: u8[>..] = [];
    let st2, _ = kgateway::admission_check_and_reserve(pa, "kk_k1_s3cr3t", "maas.chat.create", now, res2, err2);
    assert(st2 == 429);

    // MCP JSON-RPC inspection
    var rpc_op: u8[>..] = [];
    assert(kgateway::inspect_rpc_operation("/v1/mcp", "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\"}", rpc_op));
    assert(kgateway::bytes_eq(rpc_op, "mcp.tools/call"));
}

fn test_live_http_and_sse_proxy() {
    let up_listener = net::listen_tcp("127.0.0.1", 0);
    assert(up_listener > 0);
    let up_port = net::local_port(up_listener);
    let tid = thread_spawn(mock_upstream_worker, MockUpstreamArgs { listener_fd: up_listener });

    var acl: u8[>..] = [];
    acl.append("entrypoints \"pub\" { address = \"127.0.0.1:0\" }\n");
    acl.append("middlewares \"strip\" { kind = \"strip_prefix\" prefix = \"/api\" }\n");
    acl.append("services \"mock\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, up_port);
    acl.append("\" }] } }\n");
    acl.append("routers \"r_api\" { rule = \"PathPrefix(`/api`)\" service = \"mock\" middlewares = [\"strip\"] }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var mws = kgateway::MiddlewareState { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var priv: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv, pub_pem));
    kgateway::admission_set_signer(pa, priv, "kid-live", "urn:plat:identity:kense");
    assert(kgateway::admission_add_key(pa, "live1", "pw1", "t1", "p1", "dev", "o1", "tenant", "*"));

    // Drive HTTP/1.1 + SSE requests through an in-process proxy listener
    let gw_listener = net::listen_tcp("127.0.0.1", 0);
    assert(gw_listener > 0);
    let gw_port = net::local_port(gw_listener);

    // 1. JSON request over HTTP/1.1
    let c1 = net::connect_tcp("127.0.0.1", gw_port, 3000);
    assert(c1 > 0);
    let s1 = net::accept(gw_listener, 3000);
    assert(s1 > 0);
    assert(net::write_all(c1, "GET /api/hello HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer kk_live1_pw1\r\nConnection: close\r\n\r\n"));
    var req = kgateway::HttpMessage { .. };
    let st = kgateway::Transport { net_fd: s1, tls_ssl: 0 };
    assert(kgateway::http_read_request(st, req) == 1);
    let _ = kgateway::handle_edge_http_request(st, req, cfg, bal, mws, pa, spool, stats);
    kgateway::transport_close(st);

    var c1_raw: u8[>..] = [];
    loop {
        let n = net::read(c1, c1_raw, 4096);
        if n <= 0 { break; }
    }
    net::close(c1);
    assert(kgateway::find_bytes(c1_raw, "\"path\":\"/hello\"") >= 0);
    assert(kgateway::find_bytes(c1_raw, "\"has_jwt\":true") >= 0);

    // 2. Streaming SSE passthrough
    let c2 = net::connect_tcp("127.0.0.1", gw_port, 3000);
    assert(c2 > 0);
    let s2 = net::accept(gw_listener, 3000);
    assert(s2 > 0);
    assert(net::write_all(c2, "GET /api/sse HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer kk_live1_pw1\r\nConnection: close\r\n\r\n"));
    let st2 = kgateway::Transport { net_fd: s2, tls_ssl: 0 };
    assert(kgateway::http_read_request(st2, req) == 1);
    let _ = kgateway::handle_edge_http_request(st2, req, cfg, bal, mws, pa, spool, stats);
    kgateway::transport_close(st2);

    var c2_raw: u8[>..] = [];
    loop {
        let n = net::read(c2, c2_raw, 4096);
        if n <= 0 { break; }
    }
    net::close(c2);
    net::close(gw_listener);
    let _ = thread_wait(tid);
    assert(kgateway::find_bytes(c2_raw, "text/event-stream") >= 0);
    assert(kgateway::find_bytes(c2_raw, "data: event1\n\n") >= 0);
}

fn test_cidr_cors_basicauth_and_policy_sync() {
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    let acl = str(
        "management {\n",
        "  enabled = true\n",
        "  address = \"127.0.0.1:0\"\n",
        "  allowed_ips = [\"10.20.0.0/16\", \"127.0.0.1\"]\n",
        "}\n",
        "middlewares \"cors1\" { kind = \"cors\" allow_origin = \"https://app.kense.dev\" }\n",
        "middlewares \"ba1\" { kind = \"basic_auth\" credentials = \"admin:pass123\" }\n",
        "entrypoints \"p1\" { address = \"127.0.0.1:0\" }\n",
        "services \"s1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:8081\" }] } }\n",
        "routers \"r1\" { rule = \"PathPrefix(`/`)\" service = \"s1\" middlewares = [\"cors1\", \"ba1\"] }\n",
    );
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    assert(kgateway::ip_allowed("127.0.0.1", cfg.management_allowed_ips, cfg.management_allowed_ip_count, cfg.buf));
    assert(kgateway::ip_allowed("10.20.99.42", cfg.management_allowed_ips, cfg.management_allowed_ip_count, cfg.buf));
    assert(!kgateway::ip_allowed("192.168.1.5", cfg.management_allowed_ips, cfg.management_allowed_ip_count, cfg.buf));

    // Policy JSON serialization & reload roundtrip
    var pa1 = kgateway::PlatformAdmission { .. };
    let now = kgateway::now_unix_us();
    pa1.revocation_synced_at_us = now;
    pa1.max_revocation_age_us = 120000000;
    assert(kgateway::admission_add_key(pa1, "sync1", "sec1", "t1", "p1", "prod", "o1", "tenant", "*"));
    kgateway::admission_set_budget(pa1, "tenant", "t1", "*", 50);

    var pol_json: u8[>..] = [];
    kgateway::admission_serialize_policy_json(pa1, pol_json);
    var pa2 = kgateway::PlatformAdmission { .. };
    assert(kgateway::admission_load_policy_json(pa2, pol_json));
    var res_id: u8[>..] = [];
    var aerr: u8[>..] = [];
    let st, kidx = kgateway::admission_check_and_reserve(pa2, "kk_sync1_sec1", "maas.chat.create", now, res_id, aerr);
    assert(st == 200 && kidx == 0);
}

fn main() {
    test_acl_router_balancer_mw();
    test_snapshot_usage_admission();
    test_live_http_and_sse_proxy();
    test_cidr_cors_basicauth_and_policy_sync();
    print("PASS: gateway_test");
}

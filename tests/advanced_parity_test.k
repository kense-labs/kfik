import kgateway from "..";
import std;
import os;
import net;

struct DelMockArgs {
    listener_fd: i64,
}

thread_fn mock_delegation_upstream(args: DelMockArgs) {
    let fd = net::accept(args.listener_fd, 4000);
    if fd > 0 {
        let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
        var req = kgateway::HttpMessage { .. };
        if kgateway::http_read_request(t, req) > 0 {
            let dv, has_dv = kgateway::msg_header(req, "X-Kense-Delegation-Verified");
            let dd, has_dd = kgateway::msg_header(req, "X-Kense-Delegate");
            var body: u8[>..] = [];
            body.append("{\"id\":\"del-1\",\"dv\":");
            kgateway::write_json_string(body, if has_dv { dv } else { "" });
            body.append(",\"dd\":");
            kgateway::write_json_string(body, if has_dd { dd } else { "" });
            body.append(",\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":5}}");
            let _ = kgateway::http_send_response(t, 200, "application/json", body, false);
        }
        kgateway::transport_close(t);
    }
    net::close(args.listener_fd);
}

fn make_adv_req(method: const u8[:], path: const u8[:], query: const u8[:], hdr_k: const u8[:], hdr_v: const u8[:], body: const u8[:], m: kgateway::HttpMessage&) {
    kgateway::msg_reset(m);
    m.method = kgateway::arena_push(m.buf, method);
    m.target = kgateway::arena_push(m.buf, path);
    m.path = kgateway::arena_push(m.buf, path);
    if query.len > 0 { m.query = kgateway::arena_push(m.buf, query); }
    m.version = kgateway::arena_push(m.buf, "HTTP/1.1");
    m.client_ip = kgateway::arena_push(m.buf, "127.0.0.1");
    m.h_names.push(kgateway::arena_push(m.buf, "Host"));
    m.h_vals.push(kgateway::arena_push(m.buf, "localhost"));
    if hdr_k.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, hdr_k));
        m.h_vals.push(kgateway::arena_push(m.buf, hdr_v));
    }
    if body.len > 0 { m.body = kgateway::arena_push(m.buf, body); }
}

fn test_advanced_router_predicates() {
    var acl: u8[>..] = [];
    acl.append("entrypoints \"http\" { address = \"127.0.0.1:8080\" }\n");
    acl.append("entrypoints \"https\" { address = \"127.0.0.1:8443\" }\n");
    acl.append("services \"s1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:8081\" }] } }\n");
    acl.append("routers \"r-q\" { rule = \"Path(`/q`) && Query(`v`, `2`)\" service = \"s1\" priority = 20 }\n");
    acl.append("routers \"r-qkey\" { rule = \"Path(`/qk`) && Query(`debug`)\" service = \"s1\" priority = 20 }\n");
    acl.append("routers \"r-ip\" { rule = \"Path(`/ip`) && ClientIP(`10.20.0.0/16`)\" service = \"s1\" priority = 20 }\n");
    acl.append("routers \"r-host\" { rule = \"Host(`*.kense.io`) && PathGlob(`/v1/*/items`)\" service = \"s1\" priority = 20 }\n");
    acl.append("routers \"r-ep\" { rule = \"Path(`/ep`)\" entrypoints = [\"https\"] service = \"s1\" priority = 20 }\n");
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));

    var en: kgateway::Span[>..] = [];
    var ev: kgateway::Span[>..] = [];
    assert(kgateway::match_router_ex(cfg, "localhost", "GET", "/q", "a=1&v=2", "127.0.0.1", "http", en, ev, "") == 0);
    assert(kgateway::match_router_ex(cfg, "localhost", "GET", "/q", "a=1&v=9", "127.0.0.1", "http", en, ev, "") == -1);
    assert(kgateway::match_router_ex(cfg, "localhost", "GET", "/qk", "debug=true", "127.0.0.1", "http", en, ev, "") == 1);
    assert(kgateway::match_router_ex(cfg, "localhost", "GET", "/ip", "", "10.20.30.40", "http", en, ev, "") == 2);
    assert(kgateway::match_router_ex(cfg, "localhost", "GET", "/ip", "", "192.168.1.5", "http", en, ev, "") == -1);
    assert(kgateway::match_router_ex(cfg, "api.kense.io:8443", "GET", "/v1/u1/items", "", "127.0.0.1", "http", en, ev, "") == 3);
    assert(kgateway::match_router_ex(cfg, "kense.io", "GET", "/v1/u1/items", "", "127.0.0.1", "http", en, ev, "") == -1);
    assert(kgateway::match_router_ex(cfg, "api.kense.io", "GET", "/v1/u1/extra/items", "", "127.0.0.1", "http", en, ev, "") == -1);
    assert(kgateway::match_router_ex(cfg, "localhost", "GET", "/ep", "", "127.0.0.1", "https", en, ev, "") == 4);
    assert(kgateway::match_router_ex(cfg, "localhost", "GET", "/ep", "", "127.0.0.1", "http", en, ev, "") == -1);
}

fn test_passive_health_ejection_recovery() {
    var acl: u8[>..] = [];
    acl.append("services \"s\" {\n  load_balancer {\n    strategy = \"round_robin\"\n    passive_eject_ms = 120\n");
    acl.append("    servers = [\n      { url = \"http://127.0.0.1:9001\" },\n      { url = \"http://127.0.0.1:9002\" }\n    ]\n  }\n}\n");
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);

    let now_us = kgateway::now_unix_us();
    for _ in 3 {
        kgateway::balancer_release_ex(bal, 0, 0, false, 120, now_us);
    }
    assert(!bal.services[0].backends[0].healthy);
    for _ in 4 {
        let bi = kgateway::balancer_pick(bal, cfg, 0);
        assert(bi == 1);
        kgateway::balancer_release_ex(bal, 0, bi, true, 120, now_us);
    }

    sleep_ms(140);
    var saw_zero = false;
    for _ in 4 {
        let bi = kgateway::balancer_pick(bal, cfg, 0);
        if bi == 0 { saw_zero = true; }
        kgateway::balancer_release_ex(bal, 0, bi, true, 120, kgateway::now_unix_us());
    }
    assert(saw_zero);
}

fn test_token_reservation_reconciliation() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let dbp = str(scratch, "/kgw_adv_tpm.sqlite");
    let _ = delete_file(dbp);
    let _ = delete_file(str(scratch, "/kgw_adv_tpm.sqlite-wal"));
    let _ = delete_file(str(scratch, "/kgw_adv_tpm.sqlite-shm"));

    let est = kgateway::openai_estimate_request_tokens("{\"model\":\"qwen\",\"max_tokens\":60}");
    assert(kgateway::inference_text_tokens("hello world") == 4);
    assert(kgateway::inference_text_tokens("hi\xe2\x80\x83你好") == 3);
    assert(kgateway::inference_text_tokens("a😀b") == 2);
    assert(kgateway::managed_inference_reservation(
        "{\"messages\":[{\"role\":\"user\",\"content\":[{\"text\":\"你好\"},\"hi\"]}],\"max_completion_tokens\":7}",
        "maas.chat.create",
    ) == 11);
    assert(kgateway::managed_inference_reservation(
        "{\"input\":[\"你好\",\"hi\"],\"max_tokens\":500}", "maas.embeddings.create",
    ) == 3);
    assert(est >= 68);

    var ms = kgateway::MiddlewareState { .. };
    assert(kgateway::middleware_open_rl_db(ms, dbp));
    let now_us = kgateway::now_unix_us();
    assert(kgateway::token_limit_reserve(ms, "svc:t1", 70, 100, now_us));
    assert(!kgateway::token_limit_reserve(ms, "svc:t1", 70, 100, now_us));
    // Reconcile down from 70 reserved -> 20 actual (delta = -50)
    kgateway::token_limit_reconcile(ms, "svc:t1", -50, now_us);
    assert(kgateway::token_limit_reserve(ms, "svc:t1", 70, 100, now_us));
    // Refund failure
    kgateway::token_limit_reconcile(ms, "svc:t1", -70, now_us);
    assert(kgateway::token_limit_allow(ms, "svc:t1", 100, now_us));
    assert(kgateway::token_limit_reserve(ms, "svc:t1", 100, 100, now_us + 60000000));

    kgateway::middleware_close_rl_db(ms);
    let _ = delete_file(dbp);
    let _ = delete_file(str(scratch, "/kgw_adv_tpm.sqlite-wal"));
    let _ = delete_file(str(scratch, "/kgw_adv_tpm.sqlite-shm"));
}

fn test_edge_delegation_verification_and_histograms() {
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv_pem, pub_pem));

    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let uport = net::local_port(lfd);
    let up_tid = thread_spawn_contained(mock_delegation_upstream, DelMockArgs { listener_fd: lfd });

    var acl: u8[>..] = [];
    acl.append("services \"maas\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, uport);
    acl.append("\" }] } }\n");
    acl.append("routers \"r-del\" { rule = \"PathPrefix(`/v1/`)\" service = \"maas\" accept_delegation = true }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var cerr: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, cerr));

    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var snap = kgateway::ManagedSnapshotStore { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var sp = kgateway::UsageSpool { .. };
    var st = kgateway::GatewayRuntimeStats { started_at_us: kgateway::now_unix_us(), .. };

    // Add a policy key so plain unauthenticated requests fail 401 while valid accept_delegation succeeds
    let pol_json = "{\"keys\":[{\"id\":\"k1\",\"phc_hash\":\"$argon2id$v=19$m=16,t=1,p=1$AA$AA\",\"tenant\":\"t1\",\"project\":\"p1\",\"env\":\"prod\",\"org\":\"o1\",\"plane\":\"edge\",\"allowed_ops\":\"*\",\"revoked\":false,\"expires_at_us\":0}]}";
    assert(kgateway::admission_load_policy_json(pa, pol_json));
    assert(pa.keys.len == 1);
    kgateway::admission_set_delegation_pubkey(pa, pub_pem);

    var ticket: u8[>..] = [];
    var derr: u8[>..] = [];
    let dreq = kgateway::DelegationRequest {
        subject: "agent-a",
        delegate: "agent-b",
        tenant: "t1",
        operation: "maas.chat.create",
        resource: "urn:plat:maas:model:qwen-ok",
        ttl_sec: 120,
        depth: 1,
    };
    assert(kgateway::delegation_issue_ticket(priv_pem, dreq, kgateway::now_unix_us() / 1000000, ticket, derr));

    let dummy = kgateway::Transport { net_fd: -1, tls_ssl: 0 };

    // 1. Tampered delegation ticket -> 403 delegation_invalid
    var bad_t: u8[>..] = [];
    bad_t.append(ticket);
    bad_t[bad_t.len - 1] = if bad_t[bad_t.len - 1] == 'A' { 'B' } else { 'A' };
    var req_bad = kgateway::HttpMessage { .. };
    var resp_bad = kgateway::HttpMessage { .. };
    var eh_bad: u8[>..] = [];
    make_adv_req("POST", "/v1/chat/completions", "", "X-Kense-Delegation-Ticket", bad_t, "{\"model\":\"qwen-ok\"}", req_bad);
    assert(kgateway::execute_edge_request(dummy, true, req_bad, cfg, bal, ms, pa, sp, st, resp_bad, eh_bad));
    assert(resp_bad.status_code == 403);
    assert(kgateway::find_bytes(kgateway::msg_str(resp_bad, resp_bad.body), "delegation_invalid") >= 0);

    // 2. Valid delegation ticket -> 200 with verified headers forwarded upstream
    var req_ok = kgateway::HttpMessage { .. };
    var resp_ok = kgateway::HttpMessage { .. };
    var eh_ok: u8[>..] = [];
    make_adv_req("POST", "/v1/chat/completions", "", "X-Kense-Delegation-Ticket", ticket, "{\"model\":\"qwen-ok\"}", req_ok);
    assert(kgateway::execute_edge_request(dummy, true, req_ok, cfg, bal, ms, pa, sp, st, resp_ok, eh_ok));
    assert(resp_ok.status_code == 200);
    let rbody = kgateway::msg_str(resp_ok, resp_ok.body);
    assert(kgateway::find_bytes(rbody, "\"dv\":\"1\"") >= 0);
    assert(kgateway::find_bytes(rbody, "\"dd\":\"agent-b\"") >= 0);

    let _ = thread_wait(up_tid);

    // 3. Record synthetic latencies and verify Prometheus histogram output
    kgateway::stats_record_response(st, 200, 500);
    kgateway::stats_record_response(st, 200, 4000);
    kgateway::stats_record_response(st, 200, 40000);
    var prom: u8[>..] = [];
    kgateway::format_prometheus_metrics_ex(cfg, snap, sp, st, bal, pa, ms, prom);
    assert(kgateway::find_bytes(prom, "kgateway_responses_total{class=\"2xx\"} ") >= 0);
    assert(kgateway::find_bytes(prom, "kgateway_request_duration_ms_bucket{le=\"1\"} ") >= 0);
    assert(kgateway::find_bytes(prom, "kgateway_request_duration_ms_bucket{le=\"50\"} ") >= 0);
    assert(kgateway::find_bytes(prom, "kgateway_request_duration_ms_count ") >= 0);

    // Prometheus labels use text-format escaping, rather than JSON escaping.
    let label_input: u8[6] = ['s', 'v', 'c', '"', '\\', '\n'];
    var label: u8[>..] = [];
    kgateway::write_prometheus_label(label, label_input);
    assert(kgateway::bytes_eq(label, "\"svc\\\"\\\\\\n\""));
}

fn main() {
    test_advanced_router_predicates();
    test_passive_health_ejection_recovery();
    test_token_reservation_reconciliation();
    test_edge_delegation_verification_and_histograms();
    write_stdout("PASS: advanced_parity_test\n");
}

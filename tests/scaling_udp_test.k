import kgateway from "..";
import std;
import os;
import net;
import channel;

struct UdpEchoServerArgs {
    fd: i64,
}

thread_fn udp_echo_backend(args: UdpEchoServerArgs) {
    loop {
        if kgateway::stop_requested() { break; }
        let pr = kgateway::udp_poll_read(args.fd, 50);
        if pr < 0 { break; }
        if pr == 0 { continue; }
        var data: u8[>..] = [];
        var pip: u8[>..] = [];
        var pport: i32 = 0;
        let n = kgateway::udp_recvfrom(args.fd, data, 4096, pip, pport);
        if n <= 0 { continue; }
        if kgateway::bytes_eq(data, "__STOP__") { break; }
        var reply: u8[>..] = [];
        reply.append("echo:");
        reply.append(data);
        let _ = kgateway::udp_sendto(args.fd, pip, pport, reply);
    }
    kgateway::udp_close(args.fd);
}

struct MockHttpArgs {
    listener_fd: i64,
    reqs: i64,
}

thread_fn mock_maas_fb_backend(args: MockHttpArgs) {
    for _ in args.reqs {
        let fd = net::accept(args.listener_fd, 5000);
        if fd <= 0 { continue; }
        let t = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
        var req = kgateway::HttpMessage { .. };
        if kgateway::http_read_request(t, req) > 0 {
            let p = kgateway::msg_str(req, req.path);
            if kgateway::find_bytes(p, "/v1/chat/completions") >= 0 {
                let body = "{\"id\":\"cmpl-1\",\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":20}}";
                let _ = kgateway::http_send_response(t, 200, "application/json", body, false);
            } else {
                let body = "{\"service\":\"backup-ok\"}";
                let _ = kgateway::http_send_response(t, 200, "application/json", body, false);
                kgateway::transport_close(t);
                break;
            }
        }
        kgateway::transport_close(t);
    }
    net::close(args.listener_fd);
}

fn make_edge_req(method: const u8[:], path: const u8[:], body: const u8[:], m: kgateway::HttpMessage&) {
    kgateway::msg_reset(m);
    m.method = kgateway::arena_push(m.buf, method);
    m.target = kgateway::arena_push(m.buf, path);
    m.path = kgateway::arena_push(m.buf, path);
    m.version = kgateway::arena_push(m.buf, "HTTP/1.1");
    m.h_names.push(kgateway::arena_push(m.buf, "Host"));
    m.h_vals.push(kgateway::arena_push(m.buf, "localhost"));
    if body.len > 0 {
        m.body = kgateway::arena_push(m.buf, body);
    }
}

fn test_knative_autoscaler_math() {
    let pol = kgateway::ScalingPolicy {
        min_replicas: 0,
        max_replicas: 5,
        container_concurrency: 10,
        target_utilization_pct: 70,
        scale_to_zero_grace_sec: 300,
        scale_down_delay_sec: 60,
    };
    let now_us: i64 = 1000 * 1000000;

    // 15 in-flight / (10 * 0.7 = 7) => ceil(15/7) = 3
    let d1 = kgateway::autoscaler_compute_desired(pol, 15, 0, 1, now_us - 10 * 1000000, 0, now_us);
    assert(d1.desired_replicas == 3);
    assert(!d1.scale_to_zero_blocked);

    // 100 in-flight => clamped to max_replicas=5
    let d_max = kgateway::autoscaler_compute_desired(pol, 100, 0, 1, now_us, 0, now_us);
    assert(d_max.desired_replicas == 5);

    // 0 load within scale-to-zero grace window => held at 1
    let d_grace = kgateway::autoscaler_compute_desired(pol, 0, 0, 1, now_us - 60 * 1000000, 0, now_us);
    assert(d_grace.desired_replicas == 1);
    assert(d_grace.scale_to_zero_blocked);

    // 0 load after grace expires => scales to 0
    let d_zero = kgateway::autoscaler_compute_desired(pol, 0, 0, 1, now_us - 400 * 1000000, 0, now_us);
    assert(d_zero.desired_replicas == 0);
    assert(!d_zero.scale_to_zero_blocked);

    // Scale-down stabilization window holds current_replicas=3
    let d_sd = kgateway::autoscaler_compute_desired(pol, 7, 0, 3, now_us, now_us - 20 * 1000000, now_us);
    assert(d_sd.desired_replicas == 3);
    assert(d_sd.scale_down_delayed);
}

fn test_concurrency_limiter_inmem_and_sqlite() {
    var ms = kgateway::MiddlewareState { .. };
    let now_us = kgateway::now_unix_us();
    assert(kgateway::concurrency_try_acquire(ms, "svc-a", 2, now_us));
    assert(kgateway::concurrency_try_acquire(ms, "svc-a", 2, now_us));
    assert(!kgateway::concurrency_try_acquire(ms, "svc-a", 2, now_us));
    kgateway::concurrency_release(ms, "svc-a", now_us);
    assert(kgateway::concurrency_try_acquire(ms, "svc-a", 2, now_us));
    var inf: i64 = 0;
    var lus: i64 = 0;
    kgateway::concurrency_snapshot(ms, "svc-a", inf, lus);
    assert(inf == 2);

    // Cross-worker SQLite WAL test
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let db_path = str(scratch, "/kgw_scaling_udp_test.sqlite");
    let db_wal = str(scratch, "/kgw_scaling_udp_test.sqlite-wal");
    let db_shm = str(scratch, "/kgw_scaling_udp_test.sqlite-shm");
    let _ = delete_file(db_path);
    let _ = delete_file(db_wal);
    let _ = delete_file(db_shm);

    var w1 = kgateway::MiddlewareState { .. };
    var w2 = kgateway::MiddlewareState { .. };
    assert(kgateway::middleware_open_rl_db(w1, db_path));
    assert(kgateway::middleware_open_rl_db(w2, db_path));
    assert(kgateway::concurrency_try_acquire(w1, "shared-svc", 2, now_us));
    assert(kgateway::concurrency_try_acquire(w2, "shared-svc", 2, now_us));
    assert(!kgateway::concurrency_try_acquire(w1, "shared-svc", 2, now_us));
    kgateway::concurrency_release(w2, "shared-svc", now_us);
    assert(kgateway::concurrency_try_acquire(w1, "shared-svc", 2, now_us));
    // A failed INSERT can neither grant a slot nor lose an existing lease.
    assert(kgateway::db_exec(w1.rl_db, "CREATE TRIGGER stop_concurrency BEFORE INSERT ON service_concurrency BEGIN SELECT RAISE(FAIL,'busy'); END;"));
    assert(!kgateway::concurrency_try_acquire(w1, "other", 2, now_us));
    kgateway::concurrency_release(w1, "shared-svc", now_us);
    assert(w1.pending_releases.len == 1);
    assert(kgateway::db_exec(w1.rl_db, "DROP TRIGGER stop_concurrency;"));
    kgateway::concurrency_retry_releases(w1);
    kgateway::concurrency_retry_releases(w1);
    assert(w1.pending_releases.len == 0);
    assert(kgateway::concurrency_try_acquire(w2, "shared-svc", 2, now_us));
    assert(!kgateway::concurrency_try_acquire(w2, "shared-svc", 2, now_us));
    var grant = kgateway::ManagedInferenceGrant { credential_id: kgateway::Span { .. }, rpm: 100, burst: 10, tpm: 1000, concurrency: 1, .. };
    var retry: i64 = 0;
    assert(kgateway::inference_grant_budget(w1.rl_db, "credit", grant, 100, -1, false, retry) == 200);
    assert(kgateway::db_exec(w1.rl_db, "CREATE TRIGGER stop_settlement BEFORE UPDATE ON managed_inference_grants BEGIN SELECT RAISE(FAIL,'busy'); END;"));
    kgateway::inference_settle(w1, "credit", grant, 100, 50);
    assert(w1.pending_grants.len == 1);
    assert(kgateway::db_exec(w1.rl_db, "DROP TRIGGER stop_settlement;"));
    kgateway::inference_retry_settlements(w1);
    kgateway::inference_retry_settlements(w1);
    assert(w1.pending_grants.len == 0 && w1.pending_keys.len == 0);
    assert(kgateway::inference_grant_budget(w2.rl_db, "credit", grant, 50, -1, false, retry) == 200);
    assert(kgateway::inference_grant_budget(w1.rl_db, "credit", grant, 50, -1, false, retry) == 430);
    assert(kgateway::db_exec(w1.rl_db, "CREATE TRIGGER stop_reset BEFORE INSERT ON circuit_breakers BEGIN SELECT RAISE(FAIL,'busy'); END;"));
    kgateway::cb_record_outcome(w1, "svc", true, 1, 1000, now_us);
    assert(kgateway::db_exec(w1.rl_db, "BEGIN IMMEDIATE;"));
    assert(kgateway::db_exec(w1.rl_db, "ROLLBACK;"));
    assert(kgateway::db_exec(w1.rl_db, "DROP TRIGGER stop_reset;"));
    test_service_waits(w1, w2);
    test_service_waits(ms, ms);
    test_window_refund(ms);
    test_window_refund(w1);
    kgateway::middleware_close_rl_db(w1);
    kgateway::middleware_close_rl_db(w2);
    let _ = delete_file(db_path);
    let _ = delete_file(db_wal);
    let _ = delete_file(db_shm);
}

fn test_udp_bidirectional_proxy() {
    let be_fd = kgateway::udp_bind("127.0.0.1", 0);
    assert(be_fd > 0);
    let be_port = kgateway::udp_local_port(be_fd);
    assert(be_port > 0);
    let be_tid = thread_spawn_contained(udp_echo_backend, UdpEchoServerArgs { fd: be_fd });

    let gw_fd = kgateway::udp_bind("127.0.0.1", 0);
    assert(gw_fd > 0);
    let gw_port = kgateway::udp_local_port(gw_fd);
    assert(gw_port > 0);

    var cfg_s: u8[>..] = [];
    cfg_s.append("entrypoints \"u\" { address = \"127.0.0.1:");
    format(cfg_s, gw_port);
    cfg_s.append("\" protocol = \"udp\" udp_service = \"udp-echo\" }\n");
    cfg_s.append("services \"udp-echo\" { load_balancer { servers = [{ url = \"udp://127.0.0.1:");
    format(cfg_s, be_port);
    cfg_s.append("\" }] } }\n");

    let updates = channel::open_bytes(1, 0);
    let gw_tid = thread_spawn_contained(kgateway::udp_proxy_worker, kgateway::UdpProxyArgs {
        listener_fd: gw_fd,
        entrypoint: "u",
        updates: updates,
    });
    assert(channel::try_send(updates, cfg_s) > 0);

    sleep_ms(30);
    let c1 = kgateway::udp_open(false);
    let c2 = kgateway::udp_open(false);
    assert(c1 > 0 && c2 > 0);

    assert(kgateway::udp_sendto(c1, "127.0.0.1", gw_port, "alpha-pkt") == 9);
    assert(kgateway::udp_sendto(c2, "127.0.0.1", gw_port, "beta-pkt") == 8);

    assert(kgateway::udp_poll_read(c1, 2000) == 1);
    var r1: u8[>..] = [];
    var ip1: u8[>..] = [];
    var p1: i32 = 0;
    assert(kgateway::udp_recvfrom(c1, r1, 1024, ip1, p1) > 0);
    assert(kgateway::bytes_eq(r1, "echo:alpha-pkt"));

    assert(kgateway::udp_poll_read(c2, 2000) == 1);
    var r2: u8[>..] = [];
    var ip2: u8[>..] = [];
    var p2: i32 = 0;
    assert(kgateway::udp_recvfrom(c2, r2, 1024, ip2, p2) > 0);
    assert(kgateway::bytes_eq(r2, "echo:beta-pkt"));

    let _ = kgateway::udp_sendto(c1, "127.0.0.1", be_port, "__STOP__");
    kgateway::udp_close(c1);
    kgateway::udp_close(c2);
    channel::close(updates);
    assert(thread_wait(gw_tid));
    channel::release(updates);
    let _ = thread_wait(be_tid);
}

fn test_inference_governance_and_fallback() {
    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let up_port = net::local_port(lfd);
    let be_tid = thread_spawn_contained(mock_maas_fb_backend, MockHttpArgs { listener_fd: lfd, reqs: 7 });

    var acl: u8[>..] = [];
    acl.append("services \"backup\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, up_port);
    acl.append("\" }] } }\n");
    acl.append("services \"maas-gov\" {\n");
    acl.append("  allowed_models = [\"qwen-ok\", \"llama-*\"]\n");
    acl.append("  max_tpm = 25\n");
    acl.append("  scaling { min_replicas = 1 max_replicas = 4 container_concurrency = 1 target_utilization_pct = 70 scale_to_zero_grace_sec = 60 }\n");
    acl.append("  load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, up_port);
    acl.append("\" }] }\n}\n");
    acl.append("services \"dead-primary\" {\n");
    acl.append("  fallback_service = \"backup\"\n");
    acl.append("  load_balancer { servers = [{ url = \"http://127.0.0.1:1\" }] }\n}\n");
    acl.append("routers \"r-maas\" { rule = \"PathPrefix(`/v1/`)\" service = \"maas-gov\" }\n");
    acl.append("routers \"r-fb\" { rule = \"PathPrefix(`/fb/`)\" service = \"dead-primary\" }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var cerr: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, cerr));

    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var sp = kgateway::UsageSpool { .. };
    var st = kgateway::GatewayRuntimeStats { .. };
    let dummy_client = kgateway::Transport { net_fd: -1, tls_ssl: 0 };

    // 1. Concurrency guard returns 503 when capacity=1 is already held
    assert(kgateway::concurrency_try_acquire(ms, "maas-gov", 1, kgateway::now_unix_us()));
    var r_conc = kgateway::HttpMessage { .. };
    var eh_conc: u8[>..] = [];
    var req1 = kgateway::HttpMessage { .. };
    make_edge_req("POST", "/v1/chat/completions", "{\"model\":\"qwen-ok\"}", req1);
    assert(kgateway::execute_edge_request(dummy_client, true, req1, cfg, bal, ms, pa, sp, st, r_conc, eh_conc));
    assert(r_conc.status_code == 503);
    assert(kgateway::find_bytes(kgateway::msg_str(r_conc, r_conc.body), "concurrency_limit_exceeded") >= 0);
    kgateway::concurrency_release(ms, "maas-gov", kgateway::now_unix_us());

    // 2. Disallowed model => 403 model_not_allowed
    var r_403 = kgateway::HttpMessage { .. };
    var eh_403: u8[>..] = [];
    var req2 = kgateway::HttpMessage { .. };
    make_edge_req("POST", "/v1/chat/completions", "{\"model\":\"blocked-model\"}", req2);
    assert(kgateway::execute_edge_request(dummy_client, true, req2, cfg, bal, ms, pa, sp, st, r_403, eh_403));
    assert(r_403.status_code == 403);
    assert(kgateway::find_bytes(kgateway::msg_str(r_403, r_403.body), "model_not_allowed") >= 0);

    // Only compare two requests that actually ran in the same fixed window.
    var checked = false;
    for _ in 3 {
        var limits = kgateway::MiddlewareState { .. };
        var sample = kgateway::GatewayRuntimeStats { .. };
        let minute = kgateway::now_unix_us() / 60000000;
        // 3. Prefix wildcard allowed model ("llama-3.3") => 200 & consumes 32 > 25 tokens
        var r_ok = kgateway::HttpMessage { .. };
        var eh_ok: u8[>..] = [];
        var req3 = kgateway::HttpMessage { .. };
        make_edge_req("POST", "/v1/chat/completions", "{\"model\":\"llama-3.3\"}", req3);
        assert(kgateway::execute_edge_request(dummy_client, true, req3, cfg, bal, limits, pa, sp, sample, r_ok, eh_ok));
        assert(r_ok.status_code == 200);
        assert(sample.llm_prompt_tokens == 12 && sample.llm_completion_tokens == 20);

        // 4. Subsequent request exceeds max_tpm=25 => 429 token_rate_limited
        var r_429 = kgateway::HttpMessage { .. };
        var eh_429: u8[>..] = [];
        var req4 = kgateway::HttpMessage { .. };
        make_edge_req("POST", "/v1/chat/completions", "{\"model\":\"qwen-ok\"}", req4);
        assert(kgateway::execute_edge_request(dummy_client, true, req4, cfg, bal, limits, pa, sp, sample, r_429, eh_429));
        if kgateway::now_unix_us() / 60000000 != minute { continue; }
        assert(r_429.status_code == 429);
        assert(kgateway::find_bytes(kgateway::msg_str(r_429, r_429.body), "token_rate_limited") >= 0);
        checked = true;
        break;
    }
    assert(checked);

    // 5. Fallback service automatically rescues dead primary => 200 + X-Kense-Fallback: 1
    var r_fb = kgateway::HttpMessage { .. };
    var eh_fb: u8[>..] = [];
    var req5 = kgateway::HttpMessage { .. };
    make_edge_req("GET", "/fb/hello", "", req5);
    assert(kgateway::execute_edge_request(dummy_client, true, req5, cfg, bal, ms, pa, sp, st, r_fb, eh_fb));
    assert(r_fb.status_code == 200);
    assert(kgateway::find_bytes(eh_fb, "X-Kense-Fallback: 1") >= 0);
    assert(kgateway::find_bytes(kgateway::msg_str(r_fb, r_fb.body), "backup-ok") >= 0);

    // 6. Scaling JSON output
    var scl_json: u8[>..] = [];
    kgateway::format_scaling_status_json(cfg, ms, kgateway::now_unix_us(), scl_json);
    assert(kgateway::find_bytes(scl_json, "\"maas-gov\"") >= 0);
    assert(kgateway::find_bytes(scl_json, "\"desired_replicas\":1") >= 0);

    let _ = thread_wait(be_tid);
}

fn test_tunnel_reservation_rollback() {
    let active = kgateway::counter_new();
    assert(active != 0);
    let inbox = kgateway::TunnelInbox { jobs: channel::open_bytes(1), active: active, .. };
    assert(kgateway::tunnel_enqueue(inbox, "first"));
    assert(kgateway::counter_get(active) == 1);
    assert(!kgateway::tunnel_enqueue(inbox, "full"));
    assert(kgateway::counter_get(active) == 1);
    var payload: u8[>..] = [];
    assert(channel::try_recv(inbox.jobs, payload) > 0);
    assert(kgateway::bytes_eq(payload, "first"));
    let _ = kgateway::counter_add(active, -1);
    channel::close(inbox.jobs);
    assert(!kgateway::tunnel_enqueue(inbox, "closed"));
    assert(kgateway::counter_get(active) == 0);
    channel::release(inbox.jobs);
    kgateway::counter_free(active);
}

fn test_window_refund(state: kgateway::MiddlewareState&) {
    assert(kgateway::token_limit_reserve(state, "window", 100, 100, 59999999));
    assert(kgateway::token_limit_reserve(state, "window", 80, 100, 60000001));
    kgateway::token_limit_reconcile(state, "window", -100, 59999999);
    assert(!kgateway::token_limit_reserve(state, "window", 21, 100, 60000002));
    kgateway::token_limit_reconcile(state, "window", 60, 59999999);
    assert(kgateway::token_limit_reserve(state, "window", 20, 100, 60000003));
}

fn test_service_waits(state: kgateway::MiddlewareState&, observer: kgateway::MiddlewareState&) {
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config("services \"workers\" { scaling { executor = \"k8s\" container_concurrency = 10 target_utilization_pct = 100 max_replicas = 10 } load_balancer { servers = [\"http://a:80\"] } }", cfg, err));
    let svc = cfg.services[0];
    let name = "workers";
    var active: i64 = 0;
    var queued: i64 = 0;
    var last: i64 = 0;
    for _ in 10 { assert(kgateway::concurrency_try_acquire(state, name, 10, 1)); }
    assert(kgateway::concurrency_try_acquire(state, "service-wait:workers", 1, 1));
    for _ in 90 { assert(kgateway::service_wait_enter(state, name)); }
    assert(!kgateway::concurrency_try_acquire(state, name, 11, 2, true, clock_ns()));
    assert(!kgateway::concurrency_try_acquire(state, name, 10, 2, true));
    assert(kgateway::service_load_snapshot(observer, name, active, queued, last));
    assert(active == 10 && queued == 90);
    var status: u8[>..] = [];
    kgateway::format_scaling_status_json(cfg, observer, 3, status);
    assert(kgateway::find_bytes(status, "\"queue_depth\":90") >= 0);
    assert(kgateway::find_bytes(status, "\"desired_replicas\":10") >= 0);
    for ready in [2, 5] {
        assert(kgateway::scale_obs_upsert(observer, name, ready, ready, "v2", "", 4));
        let capacity = kgateway::service_concurrency_capacity(state, cfg, svc);
        for _ in (capacity - active) { assert(kgateway::concurrency_try_acquire(state, name, capacity, 5, true)); }
        assert(kgateway::service_load_snapshot(observer, name, active, queued, last));
        assert(active == 10 * ready && active + queued == 100);
    }
    for _ in queued { kgateway::service_wait_leave(state, name); }
    for _ in active { kgateway::concurrency_release(state, name, 6); }
    assert(kgateway::service_load_snapshot(observer, name, active, queued, last));
    assert(active == 0 && queued == 0);
    assert(!kgateway::concurrency_try_acquire(state, name, 10, 7, true));
    assert(!kgateway::concurrency_try_acquire(state, "service-wait:workers", 1, 7));
    kgateway::concurrency_release(state, "service-wait:workers", 7);
    var short = svc;
    short.max_queue_ms = 1;
    assert(kgateway::concurrency_try_acquire(state, name, 1, 8));
    assert(!kgateway::concurrency_acquire_wait(state, name, 1, cfg, short, 8));
    assert(kgateway::service_load_snapshot(observer, name, active, queued, last));
    assert(active == 1 && queued == 0);
    kgateway::concurrency_release(state, name, 9);
}

fn test_replica_capacity_and_sampling() {
    var state = kgateway::MiddlewareState { .. };
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config("services \"pool\" { load_balancer { servers = [\"http://a:80\"] } }", cfg, err));
    cfg.services[0].scale_executor = kgateway::arena_push(cfg.buf, "k8s");
    cfg.services[0].container_concurrency = 10;
    assert(kgateway::scale_obs_upsert(state, "pool", 8, 6, "v1", "op", 1));
    assert(kgateway::service_concurrency_capacity(state, cfg, cfg.services[0]) == 60);
    for ready in [1, 2, 5] {
        assert(kgateway::scale_obs_upsert(state, "pool", 8, ready, "v1", "", 2));
        let capacity = kgateway::service_concurrency_capacity(state, cfg, cfg.services[0]);
        assert(capacity == 10 * ready);
        let decision = kgateway::autoscaler_compute_desired(kgateway::ScalingPolicy { .. }, capacity, 0, ready, 0, 0, 1);
        assert(decision.desired_replicas == (capacity + 6) / 7);
    }
    for percent in [1, 50, 100] {
        var count = 0;
        for _ in 1000 { if kgateway::mirror_sample(state, percent) { count++; } }
        assert(count == 10 * percent);
    }
    for i in 1024 {
        var key: u8[>..] = []; format(key, i);
        assert(kgateway::concurrency_try_acquire(state, key, 1, 1));
    }
    assert(!kgateway::concurrency_try_acquire(state, "extra", 1, 1));
    assert(!kgateway::concurrency_try_acquire(state, "0", 1, 1));
    kgateway::concurrency_release(state, "1", 1);
    assert(kgateway::concurrency_try_acquire(state, "extra", 1, 2));
}

fn main() {
    test_replica_capacity_and_sampling();
    test_tunnel_reservation_rollback();
    test_knative_autoscaler_math();
    test_concurrency_limiter_inmem_and_sqlite();
    test_udp_bidirectional_proxy();
    test_inference_governance_and_fallback();
    write_stdout("PASS: scaling_udp_test\n");
}

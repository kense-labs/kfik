import kgateway from "..";
import std;
import os;
import net;

fn make_res_req(
    method: const u8[:],
    path: const u8[:],
    h1_k: const u8[:],
    h1_v: const u8[:],
    h2_k: const u8[:],
    h2_v: const u8[:],
    h3_k: const u8[:],
    h3_v: const u8[:],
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
    if h2_k.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, h2_k));
        m.h_vals.push(kgateway::arena_push(m.buf, h2_v));
    }
    if h3_k.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, h3_k));
        m.h_vals.push(kgateway::arena_push(m.buf, h3_v));
    }
}

struct ResMockArgs {
    port: i32,
    listener_fd: i64,
    delay_ms: i32,
    tag: u8[],
}

thread_fn mock_resilience_backend(args: ResMockArgs) {
    if args.delay_ms > 0 {
        sleep_ms(args.delay_ms);
    }
    let lfd = if args.listener_fd > 0 {
        args.listener_fd
    } else {
        net::listen_tcp("127.0.0.1", args.port)
    };
    if lfd <= 0 { return; }

    loop {
        let fd = net::accept(lfd, 5000);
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
            var body: u8[>..] = [];
            body.append("{\"backend\":");
            kgateway::write_json_string(body, args.tag);
            body.append(",\"path\":");
            kgateway::write_json_string(body, path);
            body.push('}');
            let _ = kgateway::http_send_json(t, 200, body, false);
        }
        kgateway::transport_close(t);
    }
    net::close(lfd);
}

fn stop_res_backend(port: i32) {
    var dummy = kgateway::HttpMessage { .. };
    var url: u8[>..] = [];
    format(url, "http://127.0.0.1:", port, "/__stop");
    let _ = kgateway::http_client_request("GET", url, "", "", "", "", "", dummy);
}

fn reserve_free_port() -> i32 {
    let l = net::listen_tcp("127.0.0.1", 0);
    assert(l > 0);
    let p = net::local_port(l);
    net::close(l);
    return p;
}

fn test_config_and_validation() {
    var acl: u8[>..] = [];
    acl.append("observability {\n  metrics_enabled = false\n  access_log_enabled = false\n  tracing_enabled = false\n}\n");
    acl.append("entrypoints \"tcp-in\" {\n  address = \"127.0.0.1:0\"\n  protocol = \"tcp\"\n  tcp_service = \"backup\"\n  max_connections = 2\n  tcp_allowed_ips = [\"127.0.0.1/32\"]\n}\n");
    acl.append("services \"backup\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\n");
    acl.append("services \"primary\" {\n  failover { service = \"backup\" }\n  scaling { buffer_enabled = true\n buffer_size = 1\n buffer_timeout_secs = 1 }\n  load_balancer { servers = [{ url = \"http://127.0.0.1:9002\" }] }\n}\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    assert(!cfg.metrics_enabled && !cfg.obs_access_log_enabled && !cfg.tracing_enabled);
    assert(cfg.entrypoints[0].max_connections == 2);
    assert(cfg.entrypoints[0].allowed_ip_count == 1);
    assert(kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.services[1].failover_service), "backup"));
    assert(cfg.services[1].buffer_enabled && cfg.services[1].buffer_size == 1 && cfg.services[1].buffer_timeout_secs == 1);
    assert(kgateway::health_probe_timeout_ms(cfg.services[0]) == 2500);
    var short_probe = kgateway::ServiceCfg { connect_timeout_ms: 8000, health_interval_ms: 200, .. };
    assert(kgateway::health_probe_timeout_ms(short_probe) == 100);
    var connect_bound_probe = kgateway::ServiceCfg { connect_timeout_ms: 400, health_interval_ms: 5000, .. };
    assert(kgateway::health_probe_timeout_ms(connect_bound_probe) == 400);
    var cap_probe = kgateway::ServiceCfg { connect_timeout_ms: 10000, health_interval_ms: 10000, .. };
    assert(kgateway::health_probe_timeout_ms(cap_probe) == 2500);

    // Unknown failover service -> validation failure
    var bad1: u8[>..] = [];
    bad1.append("services \"p\" { failover { service = \"nope\" } load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\n");
    kgateway::gateway_config_reset(cfg);
    err.clear();
    assert(!kgateway::parse_and_validate_gateway_config(bad1, cfg, err));
    assert(kgateway::find_bytes(err, "unknown") >= 0);

    // Self failover -> validation failure
    var bad2: u8[>..] = [];
    bad2.append("services \"p\" { failover { service = \"p\" } load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\n");
    kgateway::gateway_config_reset(cfg);
    err.clear();
    assert(!kgateway::parse_and_validate_gateway_config(bad2, cfg, err));
    assert(kgateway::find_bytes(err, "different") >= 0);

    // buffer_enabled with timeout 0 -> validation failure
    var bad3: u8[>..] = [];
    bad3.append("services \"p\" { scaling { buffer_enabled = true\n buffer_timeout_secs = 0 } load_balancer { servers = [{ url = \"http://127.0.0.1:9001\" }] } }\n");
    kgateway::gateway_config_reset(cfg);
    err.clear();
    assert(!kgateway::parse_and_validate_gateway_config(bad3, cfg, err));
    assert(kgateway::find_bytes(err, "positive") >= 0);

    // edge_conn_admit truth table
    assert(kgateway::edge_conn_admit(0, 0));
    assert(kgateway::edge_conn_admit(100, 0));
    assert(kgateway::edge_conn_admit(0, 2));
    assert(kgateway::edge_conn_admit(1, 2));
    assert(!kgateway::edge_conn_admit(2, 2));
    assert(!kgateway::edge_conn_admit(3, 2));
}

fn test_failover_and_buffer_states() {
    // 1. Service Failover when primary has zero healthy backends
    let l_bak = net::listen_tcp("127.0.0.1", 0);
    assert(l_bak > 0);
    let p_bak = net::local_port(l_bak);
    var tag_bak: u8[>..] = [];
    tag_bak.append("backup-pool");
    let w_bak = thread_spawn_contained(mock_resilience_backend, ResMockArgs {
        port: p_bak, listener_fd: l_bak, delay_ms: 0, tag: copy(tag_bak),
    });

    var acl: u8[>..] = [];
    acl.append("services \"backup\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, p_bak);
    acl.append("\" }] } }\n");
    acl.append("services \"primary\" {\n  failover { service = \"backup\" }\n  load_balancer { servers = [{ url = \"http://127.0.0.1:1\" }] }\n}\n");
    acl.append("routers \"r-fo\" { rule = \"PathPrefix(`/fo`)\" service = \"primary\" }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    bal.services[1].backends[0].healthy = false;

    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };
    var hdrs: u8[>..] = [];
    let fake_t = kgateway::Transport { net_fd: -1, tls_ssl: 0 };

    make_res_req("GET", "/fo/check", "", "", "", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);
    assert(kgateway::find_bytes(hdrs, "X-Kense-Failover: 1") >= 0);
    assert(kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "\"backend\":\"backup-pool\"") >= 0);

    stop_res_backend(p_bak);
    let _ = thread_wait(w_bak);

    // 2. Buffer Timeout (504) & Overflow (503) & Scaling Status JSON
    let closed_p = reserve_free_port();
    var b_acl: u8[>..] = [];
    b_acl.append("services \"s2z-svc\" {\n  scaling { buffer_enabled = true\n buffer_size = 1\n buffer_timeout_secs = 1 }\n");
    b_acl.append("  load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(b_acl, closed_p);
    b_acl.append("\" }] }\n}\n");
    b_acl.append("routers \"r-s2z\" { rule = \"PathPrefix(`/s2z`)\" service = \"s2z-svc\" }\n");

    kgateway::gateway_config_reset(cfg);
    assert(kgateway::parse_and_validate_gateway_config(b_acl, cfg, err));
    kgateway::balancer_sync_with_config(bal, cfg);
    bal.services[0].backends[0].healthy = false;

    var sc_json: u8[>..] = [];
    kgateway::format_scaling_status_json(cfg, ms, kgateway::now_unix_us(), sc_json);
    assert(kgateway::find_bytes(sc_json, "\"buffer_enabled\":true") >= 0);
    assert(kgateway::find_bytes(sc_json, "\"buffer_size\":1") >= 0);

    hdrs.clear();
    make_res_req("GET", "/s2z/timeout", "", "", "", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 504);
    assert(kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "scale_buffer_timeout") >= 0);

    // Overflow: pre-acquire slot
    assert(kgateway::concurrency_try_acquire(ms, "buffer:s2z-svc", 1, kgateway::now_unix_us()));
    hdrs.clear();
    make_res_req("GET", "/s2z/full", "", "", "", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 503);
    assert(kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "scale_buffer_full") >= 0);
    kgateway::concurrency_release(ms, "buffer:s2z-svc", kgateway::now_unix_us());

    // 3. Buffer Ready (200 + X-Kense-Buffered: 1): backend binds after 300ms
    let ready_p = reserve_free_port();
    var r_acl: u8[>..] = [];
    r_acl.append("services \"s2z-ready\" {\n  scaling { buffer_enabled = true\n buffer_size = 2\n buffer_timeout_secs = 3 }\n");
    r_acl.append("  load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(r_acl, ready_p);
    r_acl.append("\" }] }\n}\n");
    r_acl.append("routers \"r-s2z\" { rule = \"PathPrefix(`/s2z`)\" service = \"s2z-ready\" }\n");

    kgateway::gateway_config_reset(cfg);
    assert(kgateway::parse_and_validate_gateway_config(r_acl, cfg, err));
    kgateway::balancer_sync_with_config(bal, cfg);
    bal.services[0].backends[0].healthy = false;

    var tag_rdy: u8[>..] = [];
    tag_rdy.append("woken-up");
    let w_rdy = thread_spawn_contained(mock_resilience_backend, ResMockArgs {
        port: ready_p, listener_fd: -1, delay_ms: 300, tag: copy(tag_rdy),
    });

    hdrs.clear();
    make_res_req("GET", "/s2z/wake", "", "", "", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, hdrs);
    assert(resp.status_code == 200);
    assert(kgateway::find_bytes(hdrs, "X-Kense-Buffered: 1") >= 0);
    assert(kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "\"backend\":\"woken-up\"") >= 0);

    stop_res_backend(ready_p);
    let _ = thread_wait(w_rdy);
}

fn test_b3_tracing_and_observability_toggle() {
    var req = kgateway::HttpMessage { .. };
    var req_hdrs: u8[>..] = [];
    var resp_hdrs: u8[>..] = [];

    // 1. B3 single header
    make_res_req("GET", "/", "b3", "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1", "", "", "", "", req);
    assert(kgateway::prepare_trace_and_req_id(req, req_hdrs, resp_hdrs));
    assert(kgateway::find_bytes(resp_hdrs, "traceparent: 00-80f198ee56343ba864fe8b2a57d3eff7-") >= 0);
    assert(kgateway::find_bytes(resp_hdrs, "-01\r\nx-request-id:") >= 0);

    // 2. B3 multi-header 64-bit trace ID left-padded + unsampled (0 -> -00)
    req_hdrs.clear();
    resp_hdrs.clear();
    make_res_req("GET", "/", "x-b3-traceid", "463ac35c9f6413ad", "x-b3-spanid", "a2fb4a1d1a96d312", "x-b3-sampled", "0", req);
    assert(kgateway::prepare_trace_and_req_id(req, req_hdrs, resp_hdrs));
    assert(kgateway::find_bytes(resp_hdrs, "traceparent: 00-0000000000000000463ac35c9f6413ad-") >= 0);
    assert(kgateway::find_bytes(resp_hdrs, "-00\r\nx-request-id:") >= 0);

    // 3. Incoming traceparent preserves sampled flags (-00)
    req_hdrs.clear();
    resp_hdrs.clear();
    make_res_req("GET", "/", "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00", "", "", "", "", req);
    req.h_names.push(kgateway::arena_push(req.buf, "tracestate"));
    req.h_vals.push(kgateway::arena_push(req.buf, "vendor1=value1,vendor2=value2"));
    assert(kgateway::prepare_trace_and_req_id(req, req_hdrs, resp_hdrs));
    assert(kgateway::find_bytes(resp_hdrs, "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-") >= 0);
    assert(kgateway::find_bytes(resp_hdrs, "-00\r\nx-request-id:") >= 0);
    assert(kgateway::find_bytes(resp_hdrs, "tracestate: vendor1=value1,vendor2=value2\r\n") >= 0);

    // 4. observability { tracing_enabled = false } skips traceparent injection in execute_edge_request
    let l_srv = net::listen_tcp("127.0.0.1", 0);
    assert(l_srv > 0);
    let p_srv = net::local_port(l_srv);
    var tag_srv: u8[>..] = [];
    tag_srv.append("obs-ok");
    let w_srv = thread_spawn_contained(mock_resilience_backend, ResMockArgs {
        port: p_srv, listener_fd: l_srv, delay_ms: 0, tag: copy(tag_srv),
    });

    var acl: u8[>..] = [];
    acl.append("observability { tracing_enabled = false\n access_log_enabled = false\n metrics_enabled = false }\n");
    acl.append("services \"s1\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, p_srv);
    acl.append("\" }] } }\n");
    acl.append("routers \"r1\" { rule = \"PathPrefix(`/`)\" service = \"s1\" }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var ms = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    var resp = kgateway::HttpMessage { .. };
    var out_h: u8[>..] = [];
    let fake_t = kgateway::Transport { net_fd: -1, tls_ssl: 0 };

    make_res_req("GET", "/hello", "b3", "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1", "", "", "", "", req);
    let _ = kgateway::execute_edge_request(fake_t, true, req, cfg, bal, ms, pa, spool, stats, resp, out_h);
    assert(resp.status_code == 200);
    assert(kgateway::find_bytes(out_h, "traceparent:") < 0);

    stop_res_backend(p_srv);
    let _ = thread_wait(w_srv);
}

fn main() {
    test_config_and_validation();
    test_failover_and_buffer_states();
    test_b3_tracing_and_observability_toggle();
    write_stdout("edge_resilience_test: ALL PASSED\n");
}

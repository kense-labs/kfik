import kgateway from "..";
import std;
import slice_pool;
import slot_pool;

fn test_tunnel_migration() {
    let token = kgateway::dial_cancel_new();
    assert(token != 0);
    defer kgateway::dial_cancel_free(token);
    var initial: kgateway::EdgeIdleConn[>..] = [kgateway::EdgeIdleConn {
        job: kgateway::EdgeConnJob {
            client_fd: 7, tls_ctx: 0, is_tcp: true, tcp_svc_idx: 0, rr_seed: 0,
            unhealthy_mask: [0; 64], cancel: token, ep_name: [],
            config: kgateway::EdgeJobConfig {
                cfg_version: 1, cfg_text: [], signing_priv: [], signing_kid: [], issuer: [], usage_dir: [],
            }, wake_at_ns: 100, ..
        }, deadline_ns: 2, ..
    }];
    var current = kgateway::TunnelSocket { active: true, cancel: token, expires: 900, .. };
    current.up.large = true;
    let next = kgateway::tunnel_migration_image(to_bytes(initial), current);
    let received, valid = from_bytes<kgateway::EdgeIdleConn[>..]>(to_bytes(next));
    assert(valid && received.len == 1);
    for conn in received {
        assert(conn.job.client_fd == 7 && conn.job.cancel == token);
        assert(conn.job.wake_at_ns == 900 && conn.tunnel_up_large && !conn.tunnel_down_large);
    }
    for conn in initial { assert(conn.job.wake_at_ns == 100); }
    assert(!kgateway::tunnel_expired(current, 200));
    assert(kgateway::tunnel_expired(current, 900));
    kgateway::dial_cancel_request(token);
    assert(kgateway::tunnel_expired(current, 200));
    print("PASS GW-22 GW-23 migrated deadline, directional state and cancellation\n");
}

fn test_listener_rollback() {
    var item = kgateway::PreparedGatewayListener {
        listener: kgateway::GatewayListener { http3_enabled: true, .. }, ..
    };
    for _ in 3 {
        item.listener.tls = kgateway::tls_client_ctx_new("", "", "");
        assert(item.listener.tls != 0);
        item.new_tls = true;
        assert(!kgateway::stage_listener_quic(item, 0));
        assert(item.listener.tls == 0 && !item.new_tls && !item.new_quic);
    }
    item.listener.http3_enabled = false;
    assert(kgateway::stage_listener_quic(item, 0));
    print("PASS GW-19 unreleased staged TLS context retired on absent QUIC context\n");
}

fn test_ipv6() {
    let host = "[2001:db8::1]:8080";
    assert(kgateway::match_host_rule("[2001:db8::1]", host));
    assert(kgateway::match_host_rule("[2001:db8::1]", "[2001:db8::1]"));
    assert(!kgateway::match_host_rule("[2001:db8::2]", host));
    assert(kgateway::match_host_rule("server", "server:80"));
    var header: u8[>..] = [];
    let _, addr, port, path = kgateway::parse_url_parts("http://[2001:db8::1]:8080/api/");
    kgateway::append_upstream_http1_head("GET", "/item", addr, port, path, header);
    assert(kgateway::bytes_eq(header, "GET /api/item HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n"));
    print("PASS GW-26 IPv6 route and parsed upstream Host header\n");
}

fn test_h2_expiry() {
    var bytes = slice_pool<u8> { .. };
    var headers = slot_pool<kgateway::H2RequestHeader> { .. };
    var state = kgateway::H2ConnState { request_bytes: bytes, request_headers: headers, .. };
    var decoder = kgateway::HpackDynTable { .. };
    kgateway::h2_conn_init(state, decoder);
    var conn = kgateway::H2Connection { state: state, decoder: decoder, .. };
    let waiting, ready = kgateway::h2_admission_capacity(conn, 9, 10);
    assert(!waiting && ready);
    let expired, ready_at = kgateway::h2_admission_capacity(conn, 10, 10);
    assert(expired && !ready_at);
    let late, ready_late = kgateway::h2_admission_capacity(conn, 11, 10);
    assert(late && !ready_late);
    print("PASS GW-09 free worker unavailable on and beyond deadline\n");
}

fn test_separate_mirrors() {
    var mw = kgateway::MiddlewareState { .. };
    var a = 0; var b = 0;
    for _ in 1000 {
        if kgateway::mirror_sample(mw, 1, 0) { a++; }
        if kgateway::mirror_sample(mw, 1, 1) { b++; }
    }
    assert(a == 10 && b == 10);
    print("PASS GW-58 alternating mirrored routes each sample 1% independently\n");
}

fn test_lease_completion() {
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    var acl: u8[>..] = [];
    acl.append("entrypoints \"web\" { address = \"127.0.0.1:8080\" }\n");
    acl.append("services \"pool\" { load_balancer { strategy = \"least_conn\" servers = [\"http://127.0.0.1:8081\",\"http://127.0.0.1:8082\"] } }\n");
    acl.append("routers \"web\" { rule = \"PathPrefix(`/`)\" service = \"pool\" }\n");
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var bal = kgateway::BalancerPool { .. };
    var pool = kgateway::UpstreamPool { .. };
    for reverse in 2 {
        kgateway::balancer_sync_with_config(bal, cfg);
        var first = kgateway::Http1Relay { .. };
        var last = kgateway::Http1Relay { .. };
        let idx = kgateway::balancer_pick(bal, cfg, 0);
        assert(idx == 0);
        let lease = kgateway::HttpUpstreamLease { service: 0, backend: 0, url_hash: kgateway::fnv1a_64("http://127.0.0.1:8081"), .. };
        first.state.origin = lease;
        assert(kgateway::balancer_pick(bal, cfg, 0) == 1);
        assert(kgateway::balancer_pick(bal, cfg, 0) == 0);
        last.state.origin = lease;
        if reverse == 0 { kgateway::http1_release_origin(first, cfg, bal, pool, true, false); }
        else { kgateway::http1_release_origin(last, cfg, bal, pool, true, false); }
        assert(bal.services[0].backends[0].active_conns == 1);
        kgateway::balancer_release(bal, 0, 1, true);
        assert(kgateway::balancer_pick(bal, cfg, 0, false) == 1);
        if reverse == 0 { kgateway::http1_release_origin(last, cfg, bal, pool, false, false, true); }
        else { kgateway::http1_release_origin(first, cfg, bal, pool, false, false, true); }
        assert(bal.services[0].backends[0].active_conns == 0);
        assert(bal.services[0].backends[0].total_requests == 2);
    }
    let b .= bal.services[0].backends[0];
    b.ejected_until_us = kgateway::now_unix_us() + 5000000;
    kgateway::balancer_apply_probe(b, false);
    assert(kgateway::balancer_pick(bal, cfg, 0, false) == 1);
    b.ejected_until_us = 1;
    kgateway::balancer_apply_probe(b, true);
    assert(kgateway::balancer_pick(bal, cfg, 0, false) == 1);
    kgateway::balancer_apply_probe(b, false);
    assert(kgateway::balancer_pick(bal, cfg, 0, false) == 0);
    print("PASS GW-62 active probes and passive ejection recover independently\n");
    print("PASS GW-64 live reservations released in either order including cancellation\n");
}

fn main() {
    test_lease_completion();
    test_separate_mirrors();
    test_tunnel_migration();
    test_listener_rollback();
    test_ipv6();
    test_h2_expiry();
}

import kgateway from "..";
import std;
import os;
import net;

fn send_and_read_http_req(raw_bytes: const u8[:], out_req: kgateway::HttpMessage&) -> i32 {
    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    let cfd = net::connect_tcp("127.0.0.1", port, 2000);
    assert(cfd > 0);
    let ct = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    assert(kgateway::transport_write_all(ct, raw_bytes));
    net::close(cfd);
    let sfd = net::accept(lfd, 2000);
    assert(sfd > 0);
    let st = kgateway::Transport { net_fd: sfd, tls_ssl: 0 };
    let rc = kgateway::http_read_request(st, out_req);
    kgateway::transport_close(st);
    net::close(lfd);
    return rc;
}

fn make_req(method: const u8[:], path: const u8[:], host: const u8[:], auth: const u8[:], body: const u8[:], m: kgateway::HttpMessage&) {
    kgateway::msg_reset(m);
    m.method = kgateway::arena_push(m.buf, method);
    m.target = kgateway::arena_push(m.buf, path);
    m.path = kgateway::arena_push(m.buf, path);
    m.version = kgateway::arena_push(m.buf, "HTTP/1.1");
    if host.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, "Host"));
        m.h_vals.push(kgateway::arena_push(m.buf, host));
    }
    if auth.len > 0 {
        m.h_names.push(kgateway::arena_push(m.buf, "Authorization"));
        m.h_vals.push(kgateway::arena_push(m.buf, auth));
    }
    m.body = kgateway::arena_push(m.buf, body);
}

fn test_http_parser_faults() {
    var req = kgateway::HttpMessage { .. };
    // 1. Missing HTTP version / malformed request line
    assert(send_and_read_http_req("BADREQUESTLINE\r\nHost: x\r\n\r\n", req) < 0);
    // 2. Non-numeric Content-Length
    assert(send_and_read_http_req("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n", req) < 0);
    // 3. Invalid chunked transfer-encoding length hex
    assert(send_and_read_http_req("POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nhello\r\n0\r\n\r\n", req) < 0);
    // 4. Malformed header without colon
    assert(send_and_read_http_req("GET /a HTTP/1.1\r\nBadHeaderNoColon\r\n\r\n", req) < 0);
}

fn test_edge_middleware_and_stale_revocation_faults() {
    let acl = str(
        "services \"up\" { load_balancer { servers = [{ url = \"http://127.0.0.1:1\" }] } }\n",
        "middlewares \"lim\" { kind = \"body_limit\" body_limit_bytes = 8 }\n",
        "middlewares \"rl\" { kind = \"rate_limit\" rate_limit_rpm = 1 }\n",
        "middlewares \"ba\" { kind = \"basic_auth\" credentials = \"op:secret\" }\n",
        "routers \"r-lim\" { rule = \"PathPrefix(`/lim`)\" service = \"up\" middlewares = [\"lim\"] }\n",
        "routers \"r-rl\" { rule = \"PathPrefix(`/rl`)\" service = \"up\" middlewares = [\"rl\"] }\n",
        "routers \"r-ba\" { rule = \"PathPrefix(`/ba`)\" service = \"up\" middlewares = [\"ba\"] }\n",
    );
    var cfg = kgateway::GatewayConfig { .. };
    var cerr: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, cerr));

    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var mw_state = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var spool = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    let dummy_client = kgateway::Transport { net_fd: -1, tls_ssl: 0 };

    // 413 Body Limit
    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };
    var eh: u8[>..] = [];
    make_req("POST", "/lim", "localhost", "", "0123456789", req);
    let _ = kgateway::execute_edge_request(dummy_client, true, req, cfg, bal, mw_state, pa, spool, stats, resp, eh);
    assert(resp.status_code == 413);

    // 401 Basic Auth wrong credentials ("op:wrong" base64 = "b3A6d3Jvbmc=")
    make_req("GET", "/ba", "localhost", "Basic b3A6d3Jvbmc=", "", req);
    let _ = kgateway::execute_edge_request(dummy_client, true, req, cfg, bal, mw_state, pa, spool, stats, resp, eh);
    assert(resp.status_code == 401);

    // A real clock boundary invalidates the pair. Retry with a new counter
    // and backend state, so the first failed dial is independent too.
    var checked = false;
    for _ in 3 {
        var limits = kgateway::MiddlewareState { .. };
        var pool = kgateway::BalancerPool { .. };
        kgateway::balancer_sync_with_config(pool, cfg);
        let minute = kgateway::now_unix_us() / 60000000;
        make_req("GET", "/rl", "localhost", "", "", req);
        let _ = kgateway::execute_edge_request(dummy_client, true, req, cfg, pool, limits, pa, spool, stats, resp, eh);
        assert(resp.status_code == 502);
        make_req("GET", "/rl", "localhost", "", "", req);
        let _ = kgateway::execute_edge_request(dummy_client, true, req, cfg, pool, limits, pa, spool, stats, resp, eh);
        if kgateway::now_unix_us() / 60000000 != minute { continue; }
        assert(resp.status_code == 429);
        checked = true;
        break;
    }
    assert(checked);

    // Stale revocation snapshot fail-closed -> 503
    assert(kgateway::admission_add_key(pa, "k-stale", "sec-stale", "t1", "p1", "prod", "o1", "data", "*"));
    pa.max_revocation_age_us = 1000000;
    pa.revocation_synced_at_us = 1000;
    var res_id: u8[>..] = [];
    var adm_err: u8[>..] = [];
    let st, _ = kgateway::admission_check_and_reserve(pa, "k-stale.sec-stale", "maas.chat.create", 9000000000, res_id, adm_err);
    assert(st == 503);
}

fn test_jwt_and_delegation_faults() {
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv_pem, pub_pem));

    var pa = kgateway::PlatformAdmission { .. };
    kgateway::admission_set_signer(pa, priv_pem, "kid-fi", "urn:plat:identity:kense");
    assert(kgateway::admission_add_key(pa, "k1", "s1", "t1", "p1", "prod", "o1", "data", "*"));

    var jwt: u8[>..] = [];
    let t_us: i64 = 1700000000000000;
    assert(kgateway::mint_service_invocation_jwt(pa, 0, "svc", "urn:svc", "op.read", "GET", "/v1", "req1", "tr1", "res1", t_us, jwt));

    var claims: u8[>..] = [];
    assert(kgateway::verify_service_invocation_jwt(pub_pem, jwt, 1700000005, claims));
    // Expired JWT rejected
    assert(!kgateway::verify_service_invocation_jwt(pub_pem, jwt, 1700009000, claims));

    // Tamper 1 byte in JWT payload
    var bad_jwt: u8[>..] = [];
    bad_jwt.append(jwt);
    let mid = bad_jwt.len / 2;
    bad_jwt[mid] = if bad_jwt[mid] == 'A' { 'B' } else { 'A' };
    assert(!kgateway::verify_service_invocation_jwt(pub_pem, bad_jwt, 1700000005, claims));

    // Delegation tamper, wrong op/resource, expiry, and depth 3 over-attenuation
    var tick: u8[>..] = [];
    var derr: u8[>..] = [];
    assert(kgateway::delegation_issue_ticket(priv_pem, kgateway::DelegationRequest {
        subject: "a1", delegate: "a2", tenant: "t1", operation: "maas.chat.create",
        resource: "urn:plat:maas:model:qwen", ttl_sec: 60, depth: 3,
    }, 1700000000, tick, derr));

    var dclaims: u8[>..] = [];
    assert(!kgateway::delegation_verify_ticket(pub_pem, tick, "maas.other.op", "urn:plat:maas:model:qwen", 1700000010, dclaims, derr));
    derr.clear();
    assert(!kgateway::delegation_verify_ticket(pub_pem, tick, "maas.chat.create", "urn:wrong:res", 1700000010, dclaims, derr));
    derr.clear();
    assert(!kgateway::delegation_verify_ticket(pub_pem, tick, "maas.chat.create", "urn:plat:maas:model:qwen", 1700000120, dclaims, derr));
    var bad_tick: u8[>..] = [];
    bad_tick.append(tick);
    bad_tick[10] = if bad_tick[10] == 'x' { 'y' } else { 'x' };
    assert(!kgateway::delegation_verify_ticket(pub_pem, bad_tick, "", "", 1700000010, dclaims, derr));

    // Depth 0 cannot attenuate further
    var child_tick: u8[>..] = [];
    derr.clear();
    assert(!kgateway::delegation_attenuate(priv_pem, pub_pem, tick, "a3", 30, 1700000010, child_tick, derr));
}

fn cleanup_fault_files(dir: const u8[:]) {
    let _ = delete_file(str(dir, "/state.sqlite"));
    let _ = delete_file(str(dir, "/state.sqlite-wal"));
    let _ = delete_file(str(dir, "/state.sqlite-shm"));
    let _ = delete_file(str(dir, "/state.sqlite.recovery.lock"));
    let _ = delete_file(str(dir, "/bundle/state.age"));
    let _ = delete_file(str(dir, "/bundle/manifest.json"));
    let _ = delete_file(str(dir, "/restored.sqlite"));
}

fn test_audit_and_recovery_tamper_detection() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let dir = str(scratch, "/kgw_fault_test");
    cleanup_fault_files(dir);
    let _ = make_dir(dir);

    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv_pem, pub_pem));

    let db_path = str(dir, "/state.sqlite");
    let db = kgateway::db_open(db_path);
    assert(db != 0);
    assert(kgateway::audit_init_schema(db));
    assert(kgateway::releases_init_schema(db));
    assert(kgateway::audit_append_event(db, priv_pem, "t1", kgateway::DomainEvent {
        kind: kgateway::DomainEventKind.KenseKeyCreated,
        aggregate_type: "kense_key",
        aggregate_id: "k1",
        actor: "admin",
        occurred_at: "2026-12-05T00:00:00Z",
        detail_json: "{\"ok\":true}",
    }));
    var cnt: i64 = 0;
    assert(kgateway::audit_verify_chain(db, pub_pem, cnt) && cnt == 1);

    // Seal clean recovery bundle first
    var sec32: u8[>..] = [];
    var pub32: u8[>..] = [];
    assert(kgateway::x25519_keygen(sec32, pub32));
    var age_id: u8[>..] = [];
    var age_rec: u8[>..] = [];
    assert(kgateway::bech32_encode("age-secret-key-", sec32, true, age_id));
    assert(kgateway::bech32_encode("age", pub32, false, age_rec));

    // Test age_decrypt tampering
    var age_ct: u8[>..] = [];
    var aerr: u8[>..] = [];
    assert(kgateway::age_encrypt(age_rec, "sensitive-state-payload", age_ct, aerr));
    var tampered_age: u8[>..] = [];
    tampered_age.append(age_ct);
    tampered_age[tampered_age.len - 1] = tampered_age[tampered_age.len - 1] ^ 0xFF;
    var pt_out: u8[>..] = [];
    aerr.clear();
    assert(!kgateway::age_decrypt(age_id, tampered_age, pt_out, aerr));

    // Test SQLite audit_events tamper detection
    assert(kgateway::db_exec(db, "UPDATE audit_events SET event_json = '{\"tampered\":true}' WHERE seq = 1;"));
    assert(!kgateway::audit_verify_chain(db, pub_pem, cnt));
    kgateway::db_close(db);

    // Test recovery bundle manifest tampering rejection
    let bdir = str(dir, "/bundle");
    var rerr: u8[>..] = [];
    assert(kgateway::recovery_handoff(db_path, bdir, age_rec, priv_pem, rerr));
    let man_path = str(bdir, "/manifest.json");
    assert(write_file_atomic(man_path, "{\"schema\":\"kgateway.recovery-bundle.v1\",\"signature\":\"AAAA\",\"ciphertext_sha256\":\"0\",\"state_sha256\":\"0\",\"created_at\":\"2026-01-01T00:00:00Z\"}"));
    let rdb = str(dir, "/restored.sqlite");
    rerr.clear();
    assert(!kgateway::recovery_restore(bdir, rdb, age_id, pub_pem, rerr));

    cleanup_fault_files(dir);
}

struct RetryMockArgs {
    listener_fd: i64,
}

thread_fn retry_mock_upstream(args: RetryMockArgs) {
    let cfd = net::accept(args.listener_fd, 3000);
    if cfd <= 0 { return; }
    let t = kgateway::Transport { net_fd: cfd, tls_ssl: 0 };
    var req = kgateway::HttpMessage { .. };
    if kgateway::http_read_request(t, req) > 0 {
        let _ = kgateway::http_send_json(t, 200, "{\"ok\":true}", false);
    }
    kgateway::transport_close(t);
}

fn test_shared_sqlite_budgets_ratelimit_usage_and_retry() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let dir = str(scratch, "/kgw_fault_shared");
    let rt_db = str(scratch, "/kgw_fault_shared/runtime.sqlite");
    let _ = make_dir(dir);
    let _ = delete_file(rt_db);
    let _ = delete_file(str(scratch, "/kgw_fault_shared/runtime.sqlite-wal"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/runtime.sqlite-shm"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.jsonl"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.offset"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.lock"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.send.lock"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.pending"));

    // 1. Cross-worker SQLite 3-tier budgets (2 independent PlatformAdmission instances)
    var pa1 = kgateway::PlatformAdmission { .. };
    var pa2 = kgateway::PlatformAdmission { .. };
    assert(kgateway::admission_open_budget_db(pa1, rt_db));
    assert(kgateway::admission_open_budget_db(pa2, rt_db));
    assert(kgateway::admission_add_key(pa1, "kb1", "sb1", "tb", "pb", "prod", "ob", "data", "*"));
    assert(kgateway::admission_add_key(pa2, "kb1", "sb1", "tb", "pb", "prod", "ob", "data", "*"));
    kgateway::admission_set_budget(pa1, "tenant", "tb", "op.x", 2);
    kgateway::admission_set_budget(pa2, "tenant", "tb", "op.x", 2);
    let now_us = kgateway::now_unix_us();
    var r1: u8[>..] = [];
    var e1: u8[>..] = [];
    let s1, _ = kgateway::admission_check_and_reserve(pa1, "kk_kb1_sb1", "op.x", now_us, r1, e1);
    let s2, _ = kgateway::admission_check_and_reserve(pa2, "kk_kb1_sb1", "op.x", now_us, r1, e1);
    let s3, _ = kgateway::admission_check_and_reserve(pa1, "kk_kb1_sb1", "op.x", now_us, r1, e1);
    assert(s1 == 200 && s2 == 200 && s3 == 429);
    kgateway::admission_close_budget_db(pa1);
    kgateway::admission_close_budget_db(pa2);

    // 2. Cross-worker SQLite global rate limit
    var ms1 = kgateway::MiddlewareState { .. };
    var ms2 = kgateway::MiddlewareState { .. };
    assert(kgateway::middleware_open_rl_db(ms1, rt_db));
    assert(kgateway::middleware_open_rl_db(ms2, rt_db));
    assert(kgateway::rate_limit_allow(ms1, "client-shared", 2, now_us));
    assert(kgateway::rate_limit_allow(ms2, "client-shared", 2, now_us));
    assert(!kgateway::rate_limit_allow(ms1, "client-shared", 2, now_us));
    assert(kgateway::rate_limit_allow(ms1, "client-shared", 2, now_us + 60000000));
    kgateway::middleware_close_rl_db(ms1);
    kgateway::middleware_close_rl_db(ms2);

    // 3. Persistent UsageSpool offset + >64KB compaction
    var sp1 = kgateway::UsageSpool { .. };
    var sp2 = kgateway::UsageSpool { .. };
    assert(kgateway::usage_spool_init(sp1, dir));
    assert(kgateway::usage_spool_init(sp2, dir));
    var big_op: u8[>..] = [];
    for _ in 256 { big_op.push('a'); }
    // Append ~70KB (approx 200 records * 380B)
    for _ in 200 {
        assert(kgateway::usage_spool_record(sp1, "t1", "p1", "prod", big_op, "urn:m", 128, 200));
    }
    var dummy_lines: i64 = 0;
    var dummy_bytes: i64 = 0;
    assert(!kgateway::usage_spool_flush_batch(sp2, "", "", "", dummy_lines, dummy_bytes));
    assert(dummy_lines == 0 && dummy_bytes == 0);
    var to_ack: u8[>..] = [];
    assert(kgateway::usage_spool_read_pending(sp2, to_ack) == 200 && to_ack.len > 65536);
    assert(kgateway::usage_spool_mark_flushed(sp2, to_ack.len));
    print("PASS missing collector preserves all rows, explicit acknowledgement compacts them");
    var pend_after: u8[>..] = [];
    assert(kgateway::usage_spool_read_pending(sp1, pend_after) == 0);
    var compacted: u8[>..] = [];
    assert(read_file(sp1.spool_file, compacted) && compacted.len == 0);

    // A large backlog must be split on complete line boundaries. A retry
    // keeps the original marker even when there are more records to send.
    var backlog: u8[>..] = [];
    for _ in 100 { backlog.append(to_ack); }
    assert(backlog.len > 8 * 1024 * 1024 && write_file(sp1.spool_file, backlog));
    var part: u8[>..] = [];
    var batch: u8[>..] = [];
    let records = kgateway::usage_spool_prepare(sp1, batch, part);
    assert(records > 0 && records < 20000 && part.len <= 8 * 1024 * 1024 && part[part.len - 1] == '\n');
    var retry: u8[>..] = [];
    var same: u8[>..] = [];
    assert(kgateway::usage_spool_prepare(sp2, same, retry) == records);
    assert(kgateway::bytes_eq(batch, same) && kgateway::bytes_eq(part, retry));
    assert(kgateway::usage_spool_mark_flushed(sp2, part.len));
    var tail: u8[>..] = [];
    var next: u8[>..] = [];
    assert(kgateway::usage_spool_prepare(sp1, next, tail) == 20000 - records);
    assert(!kgateway::bytes_eq(batch, next) && kgateway::bytes_eq(tail, backlog[part.len..]));
    assert(kgateway::usage_spool_mark_flushed(sp1, tail.len));
    assert(kgateway::usage_spool_read_pending(sp2, pend_after) == 0 && sp2.flushed_offset == 0);
    print("PASS backlog split at a line boundary, stable batch retry and exact suffix delivery");

    // The spool path fits NAME_MAX but the temporary suffix for an atomic
    // replacement cannot fit. The offset file remains writable throughout.
    sp2.spool_file.clear();
    sp2.spool_file.append(dir);
    sp2.spool_file.push('/');
    for _ in 245 { sp2.spool_file.push('x'); }
    assert(write_file(sp2.spool_file, to_ack));
    assert(!kgateway::usage_spool_mark_flushed(sp2, to_ack.len));
    var unchanged: u8[>..] = [];
    assert(read_file(sp2.spool_file, unchanged) && kgateway::bytes_eq(unchanged, to_ack));
    var remaining: u8[>..] = [];
    assert(kgateway::usage_spool_read_pending(sp2, remaining) == 0);
    assert(kgateway::usage_spool_record(sp2, "t1", "p1", "prod", "new", "urn:m", 16, 200));
    assert(kgateway::usage_spool_read_pending(sp2, remaining) == 1 && remaining.len < 65536);
    assert(delete_file(sp2.spool_file));
    sp2.spool_file.clear();
    sp2.spool_file.append(dir);
    assert(!kgateway::usage_spool_record(sp2, "t1", "p1", "prod", "bad", "urn:m", 16, 200));
    assert(sp2.recorded_count == 1);
    print("PASS failed spool replacement retains cursor, next append visible, failed writes excluded from count");

    // 4. Immediate upstream failover retry on dead backend 0 -> live backend 1
    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    let rtid = thread_spawn_contained(retry_mock_upstream, RetryMockArgs { listener_fd: lfd });

    var acl: u8[>..] = [];
    acl.append("services \"ha\" { load_balancer { servers = [{ url = \"http://127.0.0.1:1\" }, { url = \"http://127.0.0.1:");
    format(acl, port);
    acl.append("\" }] } }\nrouters \"r-ha\" { rule = \"PathPrefix(`/`)\" service = \"ha\" }\n");
    var cfg = kgateway::GatewayConfig { .. };
    var cerr: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, cerr));
    var bal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal, cfg);
    var mw_state = kgateway::MiddlewareState { .. };
    var pa = kgateway::PlatformAdmission { .. };
    var sp = kgateway::UsageSpool { .. };
    var stats = kgateway::GatewayRuntimeStats { .. };
    let dummy_client = kgateway::Transport { net_fd: -1, tls_ssl: 0 };
    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };
    var eh: u8[>..] = [];
    make_req("GET", "/ok", "localhost", "", "", req);
    let _ = kgateway::execute_edge_request(dummy_client, true, req, cfg, bal, mw_state, pa, sp, stats, resp, eh);
    assert(resp.status_code == 200 && kgateway::find_bytes(kgateway::msg_str(resp, resp.body), "\"ok\":true") >= 0);

    let _ = thread_wait(rtid);
    net::close(lfd);
    let _ = delete_file(rt_db);
    let _ = delete_file(str(scratch, "/kgw_fault_shared/runtime.sqlite-wal"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/runtime.sqlite-shm"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.jsonl"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.offset"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.lock"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.send.lock"));
    let _ = delete_file(str(scratch, "/kgw_fault_shared/usage.pending"));
}

fn main() {
    test_http_parser_faults();
    test_edge_middleware_and_stale_revocation_faults();
    test_jwt_and_delegation_faults();
    test_audit_and_recovery_tamper_detection();
    test_shared_sqlite_budgets_ratelimit_usage_and_retry();
    print("PASS: fault_injection_test\n");
}

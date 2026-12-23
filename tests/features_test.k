import kgateway from "..";
import std;
import os;
import net;

fn make_feat_req(method: const u8[:], path: const u8[:], hdr_name: const u8[:], hdr_val: const u8[:], m: kgateway::HttpMessage&) {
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
}

fn find_header_ci(m: kgateway::HttpMessage&, target_lower: const u8[:], out_val: u8[>..]&) -> bool {
    out_val.clear();
    for i in m.h_names.len {
        let kn = kgateway::msg_str(m, m.h_names[i]);
        if kgateway::ascii_eq_ignore_case(kn, target_lower) {
            out_val.append(kgateway::msg_str(m, m.h_vals[i]));
            return true;
        }
    }
    return false;
}

struct KeepAliveSrvArgs {
    listener_fd: i64,
}

thread_fn keepalive_mock_server(args: KeepAliveSrvArgs) {
    var accept_count: i64 = 0;
    var req_count: i64 = 0;
    while req_count < 2 {
        let fd = net::accept(args.listener_fd, 2000);
        if fd <= 0 { break; }
        accept_count += 1;
        let st = kgateway::Transport { net_fd: fd, tls_ssl: 0 };
        loop {
            var req = kgateway::HttpMessage { .. };
            let rc = kgateway::http_read_request(st, req);
            if rc <= 0 { break; }
            req_count += 1;
            assert(kgateway::transport_write_all(
                st,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
            ));
        }
        kgateway::transport_close(st);
    }
    net::close(args.listener_fd);
    let _ = qput(accept_count);
}

fn test_static_hosting() {
    var norm: u8[>..] = [];
    assert(kgateway::static_normalize_path("assets/app.js", norm) && kgateway::bytes_eq(norm, "assets/app.js"));
    assert(kgateway::static_normalize_path("a/./b.txt", norm) && kgateway::bytes_eq(norm, "a/b.txt"));
    assert(kgateway::static_normalize_path("dir/hello%20world.txt", norm) && kgateway::bytes_eq(norm, "dir/hello world.txt"));
    assert(!kgateway::static_normalize_path("", norm));
    assert(!kgateway::static_normalize_path("/abs", norm));
    assert(!kgateway::static_normalize_path("../secret", norm));
    assert(!kgateway::static_normalize_path("a/../b", norm));
    assert(!kgateway::static_normalize_path("%2e%2e/etc/passwd", norm));
    assert(!kgateway::static_normalize_path("a\\b", norm));
    assert(!kgateway::static_normalize_path("http://evil", norm));
    assert(!kgateway::static_normalize_path("a//b", norm));
    assert(!kgateway::static_normalize_path("a%252e%252e", norm));

    var rs: i64 = 0;
    var re: i64 = 0;
    assert(kgateway::static_parse_byte_range("bytes=0-4", 10, rs, re) == 1 && rs == 0 && re == 4);
    assert(kgateway::static_parse_byte_range("bytes=5-", 10, rs, re) == 1 && rs == 5 && re == 9);
    assert(kgateway::static_parse_byte_range("bytes=-3", 10, rs, re) == 1 && rs == 7 && re == 9);
    assert(kgateway::static_parse_byte_range("bytes=20-30", 10, rs, re) == -1);
    assert(kgateway::static_parse_byte_range("bytes=0-1,3-4", 10, rs, re) == 0);
    assert(kgateway::static_parse_byte_range("items=0-1", 10, rs, re) == 0);

    var root_dir: u8[>..] = [];
    root_dir.append("/tmp/kgw_feat_static_");
    format(root_dir, kgateway::now_unix_us());
    assert(make_dir(root_dir));
    let idx_path = str(root_dir, "/index.html");
    let hello_path = str(root_dir, "/hello.txt");
    assert(write_file_atomic(idx_path, "<html>SPA</html>"));
    assert(write_file_atomic(hello_path, "0123456789"));

    var req = kgateway::HttpMessage { .. };
    var resp = kgateway::HttpMessage { .. };
    var hval: u8[>..] = [];

    // 200 OK + ETag + Content-Type + Accept-Ranges
    make_feat_req("GET", "/hello.txt", "", "", req);
    assert(kgateway::static_serve_request(root_dir, "index.html", "/hello.txt", req, resp) == 200);
    assert(kgateway::bytes_eq(kgateway::msg_str(resp, resp.body), "0123456789"));
    assert(find_header_ci(resp, "content-type", hval) && kgateway::bytes_eq(hval, "text/plain; charset=utf-8"));
    assert(find_header_ci(resp, "accept-ranges", hval) && kgateway::bytes_eq(hval, "bytes"));
    var etag: u8[>..] = [];
    assert(find_header_ci(resp, "etag", etag) && etag.len > 4);

    // HEAD 200 with empty body + ETag
    make_feat_req("HEAD", "/hello.txt", "", "", req);
    assert(kgateway::static_serve_request(root_dir, "index.html", "/hello.txt", req, resp) == 200);
    assert(kgateway::msg_str(resp, resp.body).len == 0);
    assert(find_header_ci(resp, "etag", hval) && kgateway::bytes_eq(hval, etag));

    // 304 Not Modified on If-None-Match
    make_feat_req("GET", "/hello.txt", "If-None-Match", etag, req);
    assert(kgateway::static_serve_request(root_dir, "index.html", "/hello.txt", req, resp) == 304);
    assert(kgateway::msg_str(resp, resp.body).len == 0);

    // 206 Partial Content
    make_feat_req("GET", "/hello.txt", "Range", "bytes=2-5", req);
    assert(kgateway::static_serve_request(root_dir, "index.html", "/hello.txt", req, resp) == 206);
    assert(kgateway::bytes_eq(kgateway::msg_str(resp, resp.body), "2345"));
    assert(find_header_ci(resp, "content-range", hval) && kgateway::bytes_eq(hval, "bytes 2-5/10"));

    // 416 Range Not Satisfiable
    make_feat_req("GET", "/hello.txt", "Range", "bytes=50-60", req);
    assert(kgateway::static_serve_request(root_dir, "index.html", "/hello.txt", req, resp) == 416);
    assert(find_header_ci(resp, "content-range", hval) && kgateway::bytes_eq(hval, "bytes */10"));

    // 400 Traversal
    make_feat_req("GET", "/../etc/passwd", "", "", req);
    assert(kgateway::static_serve_request(root_dir, "index.html", "/../etc/passwd", req, resp) == 400);

    // 405 Method Not Allowed
    make_feat_req("POST", "/hello.txt", "", "", req);
    assert(kgateway::static_serve_request(root_dir, "index.html", "/hello.txt", req, resp) == 405);

    // 200 SPA Fallback vs 404 without fallback
    make_feat_req("GET", "/app/dashboard", "", "", req);
    assert(kgateway::static_serve_request(root_dir, "index.html", "/app/dashboard", req, resp) == 200);
    assert(kgateway::bytes_eq(kgateway::msg_str(resp, resp.body), "<html>SPA</html>"));
    assert(kgateway::static_serve_request(root_dir, "", "/app/dashboard", req, resp) == 404);

    let _ = delete_file(hello_path);
    let _ = delete_file(idx_path);
    let _ = delete_dir(root_dir);
}

fn test_openai_inference_and_token_ingest() {
    var op: u8[>..] = [];
    var model: u8[>..] = [];
    var err: u8[>..] = [];
    var is_stream = false;

    assert(kgateway::openai_inspect_request("GET", "/v1/models", "", op, model, is_stream, err) == 200);
    assert(kgateway::bytes_eq(op, "maas.models.list"));

    assert(kgateway::openai_inspect_request("POST", "/v1/chat/completions", "{\"model\":\"qwen-72b\",\"stream\":true}", op, model, is_stream, err) == 200);
    assert(kgateway::bytes_eq(op, "maas.chat.create"));
    assert(kgateway::bytes_eq(model, "qwen-72b"));
    assert(is_stream);

    assert(kgateway::openai_inspect_request("POST", "/v1/embeddings", "{\"model\":\"bge-m3\"}", op, model, is_stream, err) == 200);
    assert(kgateway::bytes_eq(op, "maas.embeddings.create") && kgateway::bytes_eq(model, "bge-m3"));

    assert(kgateway::openai_inspect_request("POST", "/v1/chat/completions", "{\"messages\":[]}", op, model, is_stream, err) == 400);
    assert(kgateway::openai_inspect_request("POST", "/v1/chat/completions", "[]", op, model, is_stream, err) == 400);

    var long_key: u8[>..] = [];
    for _ in 260 { long_key.push('k'); }
    let long_body = str("{\"model\":\"qwen\",\"prompt_cache_key\":\"", long_key, "\"}");
    assert(kgateway::openai_inspect_request("POST", "/v1/chat/completions", long_body, op, model, is_stream, err) == 400);

    assert(kgateway::openai_inspect_request("GET", "/edge/v1/hello", "", op, model, is_stream, err) == 0);

    var p_toks: i64 = 0;
    var c_toks: i64 = 0;
    assert(kgateway::openai_extract_usage_tokens("{\"id\":\"c1\",\"usage\":{\"prompt_tokens\":15,\"completion_tokens\":42}}", p_toks, c_toks));
    assert(p_toks == 15 && c_toks == 42);

    assert(kgateway::openai_extract_usage_tokens("data: {\"choices\":[]}\n\ndata: {\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":19}}\n\ndata: [DONE]\n\n", p_toks, c_toks));
    assert(p_toks == 7 && c_toks == 19);

    var udir: u8[>..] = [];
    udir.append("/tmp/kgw_feat_usage_");
    format(udir, kgateway::now_unix_us());
    var sp = kgateway::UsageSpool { .. };
    assert(kgateway::usage_spool_init(sp, udir));
    assert(kgateway::usage_spool_record_tokens(sp, "t1", "p1", "prod", "maas.chat.create", "urn:plat:maas:model:qwen-72b", 128, 200, 15, 42));

    var jsonl: u8[>..] = [];
    assert(read_file(sp.spool_file, jsonl));
    var batch: u8[>..] = [];
    batch.append("{\"records_jsonl\":");
    kgateway::write_json_string(batch, jsonl);
    batch.push('}');

    let db_path = str(udir, "/usage.sqlite");
    let db = kgateway::db_open(db_path);
    assert(db != 0);
    assert(kgateway::usage_ingest_init_schema(db));
    var accepted: i64 = 0;
    assert(kgateway::usage_ingest_batch(db, "gw-feat", batch, accepted) && accepted == 1);
    var sum_json: u8[>..] = [];
    assert(kgateway::usage_ingest_summary_json(db, sum_json));
    assert(kgateway::find_bytes(sum_json, "\"total_prompt_tokens\":15") >= 0);
    assert(kgateway::find_bytes(sum_json, "\"total_completion_tokens\":42") >= 0);
    kgateway::db_close(db);

    let _ = delete_file(db_path);
    let _ = delete_file(str(db_path, "-wal"));
    let _ = delete_file(str(db_path, "-shm"));
    let _ = delete_file(sp.spool_file);
    let _ = delete_file(sp.offset_file);
    let _ = delete_file(sp.lock_file);
    let _ = delete_dir(udir);
}

fn test_sticky_cookie_and_upstream_keepalive() {
    var tok1: u8[>..] = [];
    var tok2: u8[>..] = [];
    kgateway::sticky_backend_token("http://127.0.0.1:9001", tok1);
    kgateway::sticky_backend_token("http://127.0.0.1:9001", tok2);
    assert(tok1.len >= 16 && kgateway::bytes_eq(tok1, tok2));

    var cval: u8[>..] = [];
    let chdr = str("a=1; kgw_sticky=", tok1, "; b=2");
    assert(kgateway::extract_cookie_value(chdr, "kgw_sticky", cval) && kgateway::bytes_eq(cval, tok1));
    assert(!kgateway::extract_cookie_value(chdr, "missing", cval));

    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    let srv_tid = thread_spawn_contained(keepalive_mock_server, KeepAliveSrvArgs { listener_fd: lfd });

    var acl: u8[>..] = [];
    acl.append("services \"ka\" { load_balancer { servers = [{ url = \"http://127.0.0.1:");
    format(acl, port);
    acl.append("\" }] } }\nrouters \"r-ka\" { rule = \"PathPrefix(`/`)\" service = \"ka\" }\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var balancer = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(balancer, cfg);
    var pool = kgateway::UpstreamPool { .. };

    let dummy_client = kgateway::Transport { net_fd: -1, tls_ssl: 0 };
    for _ in 2 {
        var req = kgateway::HttpMessage { .. };
        var resp = kgateway::HttpMessage { .. };
        var extra_resp: u8[>..] = [];
        var st: i32 = 0;
        var out_b: i64 = 0;
        var streamed = false;
        make_feat_req("GET", "/ping", "", "", req);
        assert(kgateway::forward_request_impl(
            cfg, balancer, 0, req, "/ping", "", extra_resp,
            dummy_client, true, resp, st, out_b, 0, streamed, pool,
        ));
        assert(st == 200 && kgateway::bytes_eq(kgateway::msg_str(resp, resp.body), "ok"));
    }

    assert(pool.count == 1);
    kgateway::upstream_pool_close_all(pool);
    let _ = thread_wait(srv_tid);
    let accept_cnt = qget<i64>();
    assert(accept_cnt == 1);
}

fn test_idle_origin_expiry() {
    let listener = net::listen_tcp("127.0.0.1", 0);
    assert(listener > 0);
    defer net::close(listener);
    let cache = kgateway::upstream_cache_new(4);
    assert(cache != 0);
    defer kgateway::upstream_cache_free(cache);
    var pool = kgateway::UpstreamPool { shared: cache, revision: 1, .. };
    defer kgateway::upstream_pool_close_local(pool);
    let total = kgateway::UPSTREAM_LOCAL_CAP + 2;
    var peers: i64[>..<] = [];
    for i in total { peers.push(0); }
    // Fill all local slots, then put two more sockets in the shared cache.
    for i in total {
        let fd = net::connect_tcp("127.0.0.1", net::local_port(listener), 2000);
        assert(fd > 0);
        peers[i] = net::accept(listener, 2000);
        assert(peers[i] > 0);
        let used: i64 = if i % 2 == 0 { 1000 } else { 1001 };
        kgateway::upstream_pool_put(pool, 0, 1, kgateway::Transport { net_fd: fd, .. }, 0, used);
    }
    kgateway::upstream_pool_expire(pool, 30001001);
    assert(pool.count == kgateway::UPSTREAM_LOCAL_CAP / 2);
    for i in total {
        if i % 2 == 0 { assert(net::poll_read(peers[i], 1000) != 0); }
        assert(kgateway::socket_peer_closed(peers[i]) == (i % 2 == 0));
    }
    kgateway::upstream_pool_expire(pool, 30001002);
    assert(pool.count == 0);
    for i in total {
        assert(net::poll_read(peers[i], 1000) != 0);
        assert(kgateway::socket_peer_closed(peers[i]));
        net::close(peers[i]);
    }
}

fn main() {
    test_idle_origin_expiry();
    test_static_hosting();
    test_openai_inference_and_token_ingest();
    test_sticky_cookie_and_upstream_keepalive();
    print("PASS: features_test\n");
}

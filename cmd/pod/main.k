import kgateway;
import std;
import os;
import kboot;
import kboot_http;
import src.application.gateway;

const WORKERS: i32 = 4;

thread_fn serve(listener: i32, pool: u64, index: i32, shared: u64) {
    var ns: u8[>..] = [];
    if !env("KFIK_NAMESPACE", ns) || ns.len == 0 { request_cancel(); return; }
    var app = kboot::configure("kfik", "1.2.0");
    app.host = "0.0.0.0";
    app.port = 18080;
    app.workers = WORKERS;
    var cfg = kgateway::GatewayConfig { .. };
    var state = gateway::State { .. };
    let rc = kboot::serve_worker_loop(app, listener, pool, index, 0) { tick, req, resp, now =>
        if !tick { gateway::dispatch(shared, cfg, state, ns[..], req, resp); }
    };
    if rc != 0 { gateway::fail(shared); request_cancel(); }
}

fn main() {
    var ns: u8[>..] = [];
    if !env("KFIK_NAMESPACE", ns) || ns.len == 0 { exit(1); }
    install_cancel_handlers();
    let shared = gateway::open();
    if shared == 0 { exit(1); }
    defer gateway::close(shared);
    let listener = kboot_http::listen_open_raw("0.0.0.0", 18080, 0);
    if listener < 0 { exit(1); }
    defer kboot_http::listen_close_raw(listener);
    let pool = kboot_http::pool_create_raw(WORKERS);
    if pool == 0 { exit(1); }
    defer kboot_http::pool_free_raw(pool);
    var threads: i64[>..] = [];
    for i in WORKERS {
        let id = thread_spawn(serve, listener, pool, i, shared);
        if id < 0 { request_cancel(); break; }
        threads.push(id);
    }
    for id in threads { thread_wait(id); }
    if threads.len != WORKERS || gateway::failed(shared) { exit(1); }
}

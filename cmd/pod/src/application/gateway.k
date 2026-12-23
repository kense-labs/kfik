namespace gateway;
import std;
import os;
import ffi;
import kgateway;
import kboot_http;
import src.domain.routes;
import kboot_mesh;
import src.infrastructure.http;

// A reactor owns its parsed routing table. Only validated ACL bytes and
// the round-robin cursor cross threads. Never hold the lock over HTTP.
root struct State {
    last: u8[>..] = [],
    sequence: i64 = 0,
}

const MUTEX: u64 = 0;
const SNAPSHOT: u64 = 8;
const SIZE: u64 = 16;
const CURSOR: u64 = 24;
const FAILED: u64 = 32;

fn fail(shared: u64) { ffi::atomic_store_i64(shared + FAILED, 1); }
fn failed(shared: u64) -> bool { return ffi::atomic_load_i64(shared + FAILED) != 0; }

fn close(shared: u64) {
    let data = ffi::load_u64(shared + SNAPSHOT);
    if data != 0 { ffi::free(data); }
    ffi::mutex_free(ffi::load_u64(shared + MUTEX));
    ffi::free(shared);
}

fn open() -> u64 {
    let shared = ffi::alloc(40);
    if shared == 0 { return 0; }
    let mu = ffi::mutex_new();
    if mu == 0 { ffi::free(shared); return 0; }
    ffi::store_u64(shared + MUTEX, mu);
    ffi::store_u64(shared + SNAPSHOT, 0);
    ffi::store_i64(shared + SIZE, 0);
    ffi::store_i64(shared + CURSOR, 0);
    ffi::atomic_store_i64(shared + FAILED, 0);
    var cfg = kgateway::GatewayConfig { .. };
    var initial = State { .. };
    if !refresh(shared, cfg, initial) { close(shared); return 0; }
    return shared;
}

fn parse(cfg: kgateway::GatewayConfig&, state: State&, raw: const u8[:]) -> bool {
    state.last.clear();
    kgateway::gateway_config_reset(cfg);
    if !routes::load(raw, cfg) { return false; }
    state.last.append(raw);
    return true;
}

fn refresh(shared: u64, cfg: kgateway::GatewayConfig&, state: State&) -> bool {
    let mu = ffi::load_u64(shared + MUTEX);
    ffi::mutex_lock(mu);
    defer ffi::mutex_unlock(mu);
    let old = ffi::load_u64(shared + SNAPSHOT);
    let size = ffi::load_i64(shared + SIZE);
    state.sequence = (ffi::load_i64(shared + CURSOR) + 1) % 2147483647;
    ffi::store_i64(shared + CURSOR, state.sequence);
    var raw: u8[>..] = [];
    if read_file("/data/gateway.acl", raw) && raw.len > 0 &&
       (old == 0 || size != raw.len || ffi::bytes(old, size)[..] != raw[..]) {
        if parse(cfg, state, raw[..]) {
            let data = ffi::alloc(raw.len);
            if data == 0 { return false; }
            if !ffi::write_bytes(data, raw[..]) { ffi::free(data); return false; }
            ffi::store_u64(shared + SNAPSHOT, data);
            ffi::store_i64(shared + SIZE, raw.len);
            if old != 0 { ffi::free(old); }
            return true;
        }
        write_stderr("kfik: rejected candidate ACL\n");
    }
    if old == 0 { return false; }
    // This worker may have missed the last good version before an invalid update.
    let accepted = ffi::bytes(old, size);
    return state.last[..] == accepted[..] || parse(cfg, state, accepted[..]);
}

fn dispatch(shared: u64, cfg: kgateway::GatewayConfig&, state: State&, ns: const u8[:], req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&) {
    if !refresh(shared, cfg, state) { kboot_http::resp_empty(resp, 503); return; }
    handle(cfg, state.sequence, ns, req, resp);
}

fn handle(cfg:kgateway::GatewayConfig&,sequence:i64,ns:const u8[:],req:kboot_http::RequestSync&,resp:kboot_http::ResponseSync&) {
    var empty:kgateway::Span[>..]=[];
    let i=kgateway::match_router_ex(cfg,kboot_http::req_header(req,"Host"),req.method[..],
        req.path[..],req.query[..],req.remote_ip[..],"kense",empty[..],empty[..],"");
    if i<0 {kboot_http::resp_empty(resp,404);return;}
    var route=routes::Route {};
    var host:u8[>..]=[];
    if !routes::resolve(cfg,i,route) || !kboot_mesh::select_endpoint(route.service[..],route.port,ns,sequence,host) {
        kboot_http::resp_empty(resp,503);
        return;
    }
    upstream::forward(route,host[..],req,resp);
}

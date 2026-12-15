namespace gateway;
import std;
import os;
import kgateway;
import kboot_http;
import src.domain.routes;
import src.infrastructure.discovery;
import src.infrastructure.http;

root struct State {
    last:u8[>..]=[],
    sequence:i64=0,
    alternate:bool=false,
}

fn refresh(cfg:kgateway::GatewayConfig&,state:State&) -> bool {
    var raw:u8[>..]=[];
    if !read_file("/data/gateway.acl",raw) {return false;}
    if raw[..]==state.last[..] {return false;}
    state.last.clear();
    state.last.append(raw[..]);
    kgateway::gateway_config_reset(cfg);
    if !routes::load(raw[..],cfg) {write_stderr("kfik: rejected candidate ACL\n");return false;}
    return true;
}

fn handle(cfg:kgateway::GatewayConfig&,state:State&,ns:const u8[:],req:kboot_http::Request&,resp:kboot_http::Response&) {
    var empty:kgateway::Span[>..]=[];
    let i=kgateway::match_router_ex(cfg,kboot_http::req_header(req,"Host"),req.method[..],
        req.path[..],req.query[..],req.remote_ip[..],"kense",empty[..],empty[..],"");
    if i<0 {kboot_http::resp_empty(resp,404);return;}
    var route=routes::Route {};
    var host:u8[>..]=[];
    state.sequence=(state.sequence+1)%2147483647;
    if !routes::resolve(cfg,i,route) || !discovery::select(route.service[..],route.port,ns,state.sequence,host) {
        kboot_http::resp_empty(resp,503);
        return;
    }
    upstream::forward(route,host[..],req,resp);
}

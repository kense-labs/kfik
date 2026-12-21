namespace routes;
import std;
import kgateway;

struct Route {
    service: u8[..63] = "",
    port: i32 = 0,
    prefix: u8[..255] = "",
    header: u8[..63] = "",
    value: u8[..511] = "",
}

// The in-cluster HTTP listener executes the same ACL matcher as the edge.
// Resolve and validate every reference before the candidate becomes visible.
fn resolve(cfg:kgateway::GatewayConfig&, i:i64, out:Route&) -> bool {
    let rule .= cfg.routers[i];
    let name=kgateway::cfg_str(cfg,rule.service);
    let n=kgateway::find_service_index(cfg,name);
    if n<0 || cfg.services[n].server_count!=1 {return false;}
    let url=kgateway::cfg_str(cfg,cfg.services[n].servers[0].url);
    let tls,host,port,path=kgateway::parse_url_parts(url);
    if tls || !starts_with(url,"http://") || port<=0 || path!="/" || host.len==0 || host.len>63 {return false;}
    for c in host {
        if !(c>='a' && c<='z' || c>='0' && c<='9' || c=='-') {return false;}
    }
    out.service=host;
    out.port=port;
    for j in rule.middleware_count {
        let index=kgateway::find_middleware_index(cfg,kgateway::cfg_str(cfg,rule.middlewares[j]));
        if index<0 {return false;}
        let mw .= cfg.middlewares[index];
        let kind=kgateway::cfg_str(cfg,mw.kind);
        if kind=="strip_prefix" {
            let prefix=kgateway::cfg_str(cfg,mw.prefix);
            if out.prefix.len!=0 || prefix.len==0 || prefix.len>255 || prefix[0]!='/' {return false;}
            out.prefix=prefix;
        } else if kind=="headers" {
            let key=kgateway::cfg_str(cfg,mw.header_name);
            let value=kgateway::cfg_str(cfg,mw.header_value);
            if out.header.len!=0 || key!="X-Kense-Gateway" || value.len<32 || value.len>511 {return false;}
            for c in value {if c<33 || c>126 {return false;}}
            out.header=key;
            out.value=value;
        } else {return false;}
    }
    return out.header.len>0;
}

fn load(text:const u8[:], cfg:kgateway::GatewayConfig&) -> bool {
    var err:u8[>..]=[];
    if !kgateway::parse_acl_config(text,cfg,err) || !kgateway::validate_gateway_config(cfg,err) {return false;}
    if cfg.entrypoints.len!=1 || cfg.routers.len==0 {return false;}
    let ep .= cfg.entrypoints[0];
    if kgateway::cfg_str(cfg,ep.name)!="kense" || kgateway::cfg_str(cfg,ep.address)!="0.0.0.0:18080" {return false;}
    for i in cfg.routers.len {
        var route=Route {};
        if !resolve(cfg,i,route) {return false;}
    }
    return true;
}

// Native Git negotiates Basic authentication only with the repository service.
fn git_transport(route:const Route&,method:const u8[:],path:const u8[:]) -> bool {
    if route.service[..]!="khub" || route.prefix[..]!="/khub" || !starts_with(path,"/git/") {return false;}
    let org=find(path[5..],"/");
    if org<=0 {return false;}
    let rest=path[6+org..];
    let repo=find(rest,"/");
    if repo<=4 || !ends_with(rest[..repo],".git") {return false;}
    let endpoint=rest[repo..];
    return (method=="GET" && endpoint=="/info/refs") ||
           (method=="POST" && (endpoint=="/git-upload-pack" || endpoint=="/git-receive-pack"));
}

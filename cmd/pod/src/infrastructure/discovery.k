namespace discovery;
import std;
import os;
import json;
import kgateway;

// The controller publishes the namespaced K3s Endpoints object atomically.
// Re-read for each request so a removed endpoint is never cached by the edge.
fn select(service:const u8[:],port:i32,ns:const u8[:],sequence:i64,host:u8[>..]&) -> bool {
    var text:u8[>..]=[];
    if !read_file("/data/endpoints.json",text) || text.len>1048576 {return false;}
    var nodes:json::Node[>..]=[]; var arena:u8[>..]=[];
    let root,err=json::parse(text[..],nodes,arena);
    if err.len!=0 || !root {return false;}
    let expires,valid_until=json::as_i64(json::member(root,"expiresMs"));
    let now=time_ns()/1000000;
    if !valid_until || expires<=now || expires>now+15000 {return false;}
    let list=json::member(root,"endpoints");
    let items=json::member(list,"items");
    guard items else {return false;}
    var item .= items.first;
    while item {
        let meta=json::member(item,"metadata");
        let name,_=json::as_string(json::member(meta,"name"));
        if name==service {break;}
        item .= item.next;
    }
    if !item {return false;}
    let kind,_=json::as_string(json::member(item,"kind"));
    let meta=json::member(item,"metadata");
    let name,_=json::as_string(json::member(meta,"name"));
    let scope,_=json::as_string(json::member(meta,"namespace"));
    if kind!="Endpoints" || name!=service || ns!=scope {return false;}
    let sets=json::member(item,"subsets");
    guard sets else {return false;}
    let set=sets.first;
    guard set else {return false;}
    let ports=json::member(set,"ports");
    let addrs=json::member(set,"addresses");
    guard ports else {return false;}
    guard addrs else {return false;}
    let p=ports.first;
    guard p else {return false;}
    let number,ok=json::as_i64(json::member(p,"port"));
    let proto,_=json::as_string(json::member(p,"protocol"));
    if !ok || number!=port || proto!="TCP" {return false;}
    var cur .= addrs.first;
    var count:i64=0;
    while cur {count++;cur .= cur.next;}
    if count==0 {return false;}
    cur .= addrs.first;
    for _ in (sequence%count) {if !cur {return false;} cur .= cur.next;}
    if !cur {return false;}
    let ip,_=json::as_string(json::member(cur,"ip"));
    let uid,_=json::as_string(json::member(cur,"uid"));
    let _,valid=kgateway::parse_ipv4_u32(ip);
    if !valid || uid.len==0 {return false;}
    host.append(ip);
    return true;
}

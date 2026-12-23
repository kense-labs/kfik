namespace upstream;
import std;
import kboot_http;
import kgateway;
import src.domain.routes;

fn reply(resp:kboot_http::ResponseSync&,status:i32,headers:const u8[:],body:const u8[:],git:bool=false) {
    var mime:u8[..127]="application/octet-stream";
    var pos:i64=0;
    while pos<headers.len {
        let nl=find(headers[pos..],"\r\n");
        let end=if nl<0 {headers.len} else {pos+nl};
        let row=headers[pos..end];
        pos=end+2;
        let sep=find(row,":");
        if sep<1 {continue;}
        let key=row[..sep];
        let value=trim(row[sep+1..]);
        if kboot_http::eq_fold(key,"content-type") {mime=value;continue;}
        if git && status==401 && kboot_http::eq_fold(key,"WWW-Authenticate") && starts_with(value,"Basic ") {
            kboot_http::resp_set_header(resp,"WWW-Authenticate",value);
        }
        for name in ["Set-Cookie","Location","Cache-Control","Referrer-Policy","X-Content-Type-Options","Content-Security-Policy","ETag","Retry-After","Vary","Content-Language","Docker-Content-Digest","X-KAuth-Mode"] {
            if kboot_http::eq_fold(key,name) {kboot_http::resp_set_header(resp,name,value);}
        }
    }
    kboot_http::resp_bytes(resp,status,mime[..],body);
}

fn forward(route:const routes::Route&,host:const u8[:],req:const kboot_http::RequestSync&,resp:kboot_http::ResponseSync&) {
    var target:u8[>..]=[];
    kgateway::apply_strip_prefix(req.path[..],route.prefix[..],target);
    let git=routes::git_transport(route,req.method[..],target[..]);
    if req.query.len>0 {format(target,"?",req.query[..]);}
    var extra:u8[>..]=[];
    format(extra,route.header[..],": ",route.value[..],"\r\n");
    if git {
        let auth=kboot_http::req_header(req,"Authorization");
        if auth.len>6 && kboot_http::eq_fold(auth[..6],"Basic ") {
            format(extra,"Authorization: ",auth,"\r\n");
        }
    }
    for name in ["Cookie","Origin","Accept","Accept-Language","If-None-Match","Referer","User-Agent","X-KHub-Request"] {
        let value=kboot_http::req_header(req,name);
        if value.len>0 {format(extra,name,": ",value,"\r\n");}
    }
    var headers:u8[>..]=[]; var body:u8[>..]=[];
    let status=kboot_http::client_request(host,route.port,req.method[..],target[..],
        kboot_http::req_header(req,"Content-Type"),extra[..],req.body[..],5000,headers,body);
    if status<100 || status>599 {kboot_http::resp_empty(resp,502);return;}
    reply(resp,status,headers[..],body[..],git);
}

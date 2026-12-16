import std;
import kboot_http;
import src.infrastructure.http;

fn main() {
    var resp=kboot_http::Response { .. };
    let id="sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    upstream::reply(resp,201,str("docker-content-digest: ",id,"\r\nLocation: ./v1\r\nX-Internal: hidden\r\n"),"");
    assert(resp.status==201 && resp.headers.len==2);
    assert(resp.headers[0].name[..]=="Docker-Content-Digest" && resp.headers[0].value[..]==id);
    assert(resp.headers[1].name[..]=="Location" && resp.headers[1].value[..]=="./v1");
}

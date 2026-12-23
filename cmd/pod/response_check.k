import std;
import kboot_http;
import src.infrastructure.http;
import src.domain.routes;

fn main() {
    var resp=kboot_http::ResponseSync { .. };
    let id="sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    upstream::reply(resp,201,str("docker-content-digest: ",id,"\r\nLocation: ./v1\r\nX-Internal: hidden\r\n"),"");
    assert(resp.status==201 && resp.headers.len==2);
    assert(resp.headers[0].name[..]=="Docker-Content-Digest" && resp.headers[0].value[..]==id);
    assert(resp.headers[1].name[..]=="Location" && resp.headers[1].value[..]=="./v1");
    var route=routes::Route {service:"khub",prefix:"/khub",..};
    assert(routes::git_transport(route,"GET","/git/lab/history.git/info/refs"));
    assert(routes::git_transport(route,"POST","/git/lab/history.git/git-receive-pack"));
    assert(routes::git_transport(route,"POST","/git/lab/history.git/git-upload-pack"));
    assert(!routes::git_transport(route,"GET","/git/lab/history.git/git-upload-pack"));
    assert(!routes::git_transport(route,"GET","/v1/auth/me"));
    route.service="khub-login";
    assert(!routes::git_transport(route,"GET","/git/lab/history.git/info/refs"));
    var challenge=kboot_http::ResponseSync { .. };
    let basic="WWW-Authenticate: Basic realm=\"KHub Git\"\r\n";
    upstream::reply(challenge,401,basic,"");
    assert(challenge.headers.len==0);
    upstream::reply(challenge,401,basic,"",true);
    assert(challenge.headers.len==1 && challenge.headers[0].name[..]=="WWW-Authenticate");
}

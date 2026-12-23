import std;
import routes;
import kgateway;

fn test_repository_transport() {
    var route = routes::Route { service: "khub", prefix: "/khub" };
    assert(routes::git_transport(route,"GET","/git/team/app.git/info/refs"));
    assert(routes::git_transport(route,"POST","/git/team/app.git/git-upload-pack"));
    assert(routes::git_transport(route,"POST","/git/team/app.git/git-receive-pack"));
    assert(!routes::git_transport(route,"GET","/git/team/app.git/git-upload-pack"));
    assert(!routes::git_transport(route,"POST","/git/team/app.git/info/refs"));
    assert(!routes::git_transport(route,"GET","/git//app.git/info/refs"));
    assert(!routes::git_transport(route,"GET","/git/team/.git/info/refs"));
    assert(!routes::git_transport(route,"GET","/git/team/app.git/info/refs/extra"));
    route.prefix="/";
    assert(!routes::git_transport(route,"GET","/git/team/app.git/info/refs"));
    route.prefix="/khub";
    route.service="kstack";
    assert(!routes::git_transport(route,"GET","/git/team/app.git/info/refs"));
}

fn test_invalid_config() {
    var cfg = kgateway::GatewayConfig { .. };
    assert(!routes::load("",cfg));
    assert(!routes::load("invalid",cfg));
}

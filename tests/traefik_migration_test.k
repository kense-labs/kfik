import kgateway from "..";
import std;

fn main() {
    var acl: u8[>..] = [];
    var report: u8[>..] = [];
    let yaml = "http:\n  routers:\n    api:\n      rule: Host(`api.example.test`) && PathPrefix(`/v1`)\n      service: api_service\n      middlewares: auth\n      tls: true\n  services:\n    api_service:\n      loadBalancer:\n        servers:\n          - url: http://backend:8080\n  middlewares:\n    auth:\n      basicAuth:\n        users: admin:secret\n";
    assert(kgateway::migration_traefik_import(yaml, acl, report));
    assert(kgateway::find_bytes(acl, "routers") >= 0);
    assert(kgateway::find_bytes(acl, "api.example.test") >= 0);
    assert(kgateway::find_bytes(acl, "http://backend:8080") >= 0);
    assert(kgateway::find_bytes(acl, "basic_auth") >= 0);
    var toml_acl: u8[>..] = [];
    var toml_report: u8[>..] = [];
    let toml = "[http.routers.chat]\nrule = \"Host(`chat.example.test`)\"\nservice = \"chat\"\n[http.services.chat.loadBalancer]\nurl = \"https://chat:8443\"\n";
    assert(kgateway::migration_traefik_import(toml, toml_acl, toml_report));
    assert(kgateway::find_bytes(toml_acl, "https://chat:8443") >= 0);
    var bad_acl: u8[>..] = [];
    var bad_report: u8[>..] = [];
    assert(!kgateway::migration_traefik_import("[http.routers.api]\nentrypointz = \"web\"\n", bad_acl, bad_report));
    assert(kgateway::find_bytes(bad_report, "blocking traefik") >= 0);
    var docker_acl: u8[>..] = [];
    var docker_report: u8[>..] = [];
    let labels = "traefik.http.routers.api.rule=Host(`api.example.test`)\ntraefik.http.routers.api.service=api\ntraefik.http.routers.api.middlewares=strip\ntraefik.http.routers.api.entrypoints=web\ntraefik.http.services.api.loadbalancer.server.port=8080\ntraefik.http.middlewares.strip.stripprefix.prefixes=/v1\ntraefik.entrypoints.web.address=:80\n";
    assert(kgateway::migration_traefik_docker_labels(labels, docker_acl, docker_report));
    assert(kgateway::find_bytes(docker_acl, "http://api:8080") >= 0);
    assert(kgateway::find_bytes(docker_acl, "strip_prefix") >= 0);
    assert(kgateway::find_bytes(docker_acl, "entrypoints") >= 0);
    assert(kgateway::find_bytes(docker_acl, ":80") >= 0);
    var bad_docker_acl: u8[>..] = [];
    var bad_docker_report: u8[>..] = [];
    assert(!kgateway::migration_traefik_docker_labels("traefik.http.routers.api.unknown=x\n", bad_docker_acl, bad_docker_report));
    assert(kgateway::find_bytes(bad_docker_report, "blocking traefik docker") >= 0);
    write_stdout("traefik_migration_test: ALL PASSED\n");
}

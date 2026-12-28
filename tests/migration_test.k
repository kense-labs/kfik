import kgateway from "..";
import std;

fn main() {
    var acl: u8[>..] = [];
    var report: u8[>..] = [];
    let nginx = "http {\n  server {\n    listen 443 ssl;\n    server_name api.example.test;\n    location /v1/ {\n      proxy_pass http://backend:8080;\n      proxy_read_timeout 30s;\n    }\n  }\n}\n";
    assert(kgateway::migration_nginx_import(nginx, acl, report));
    assert(kgateway::find_bytes(acl, "nginx-api.example.test") >= 0);
    assert(kgateway::find_bytes(acl, "http://backend:8080") >= 0);
    assert(kgateway::find_bytes(acl, "request_timeout") >= 0);
    assert(kgateway::find_bytes(report, "mapped nginx server") >= 0);
    var bad_acl: u8[>..] = [];
    var bad_report: u8[>..] = [];
    assert(!kgateway::migration_nginx_import("http {\n server {\n server_name x.example;\n location / {\n proxy_cache foo;\n }\n }\n}\n", bad_acl, bad_report));
    assert(kgateway::find_bytes(bad_report, "unsupported directive") >= 0);
    write_stdout("migration_test: ALL PASSED\n");
}

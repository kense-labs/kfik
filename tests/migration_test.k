import kgateway from "..";
import std;

fn main() {
    var acl: u8[>..] = [];
    var report: u8[>..] = [];
    let nginx = "http {\n  server {\n    listen 443 ssl;\n    ssl_certificate /etc/kfik/tls.crt;\n    ssl_certificate_key /etc/kfik/tls.key;\n    server_name api.example.test;\n    location /v1/ {\n      proxy_pass http://backend:8080;\n      proxy_read_timeout 30s;\n    }\n  }\n}\n";
    assert(kgateway::migration_nginx_import(nginx, acl, report));
    assert(kgateway::find_bytes(acl, "nginx-api.example.test") >= 0);
    assert(kgateway::find_bytes(acl, "http://backend:8080") >= 0);
    assert(kgateway::find_bytes(acl, "request_timeout") >= 0);
    assert(kgateway::find_bytes(acl, "entrypoints") >= 0);
    assert(kgateway::find_bytes(acl, "tls.crt") >= 0);
    assert(kgateway::find_bytes(report, "mapped nginx server") >= 0);
    var bad_acl: u8[>..] = [];
    var bad_report: u8[>..] = [];
    assert(!kgateway::migration_nginx_import("http {\n server {\n server_name x.example;\n location / {\n proxy_cache foo;\n }\n }\n}\n", bad_acl, bad_report));
    assert(kgateway::find_bytes(bad_report, "unsupported directive") >= 0);
    var multi_acl: u8[>..] = [];
    var multi_report: u8[>..] = [];
    let multi = "http {\n  upstream inference_pool {\n    server 10.0.0.11:8080;\n    server 10.0.0.12:8080;\n  }\n  server {\n    server_name ai.example.test;\n    location /v1/ {\n      proxy_pass http://inference_pool;\n    }\n  }\n}\n";
    assert(kgateway::migration_nginx_import(multi, multi_acl, multi_report));
    assert(kgateway::find_bytes(multi_acl, "http://10.0.0.11:8080") >= 0);
    assert(kgateway::find_bytes(multi_acl, "http://10.0.0.12:8080") >= 0);
    assert(kgateway::find_bytes(multi_report, "http://inference_pool") >= 0);
    var unresolved_acl: u8[>..] = [];
    var unresolved_report: u8[>..] = [];
    assert(!kgateway::migration_nginx_import("http {\n server {\n server_name x.example;\n location / {\n proxy_pass missing_pool;\n }\n }\n}\n", unresolved_acl, unresolved_report));
    assert(kgateway::find_bytes(unresolved_report, "resolve") >= 0);
    var tls_acl: u8[>..] = [];
    var tls_report: u8[>..] = [];
    assert(!kgateway::migration_nginx_import("http {\n server {\n listen 443 ssl;\n ssl_certificate /etc/kfik/tls.crt;\n server_name x.example;\n location / {\n proxy_pass http://backend:8080;\n }\n }\n}\n", tls_acl, tls_report));
    write_stdout("migration_test: ALL PASSED\n");
}

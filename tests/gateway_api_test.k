import kgateway from "..";
import std;
import json;

fn route(ns: const u8[:], name: const u8[:], kind: const u8[:], parent: const u8[:], host: const u8[:], path: const u8[:], service: const u8[:], port: i64, weight: i64, generation: i64, snapshot: kgateway::GatewayApiSnapshot&) -> kgateway::GatewayApiRoute {
    return kgateway::GatewayApiRoute {
        namespace_name: kgateway::arena_push(snapshot.buf, ns), name: kgateway::arena_push(snapshot.buf, name),
        kind: kgateway::arena_push(snapshot.buf, kind), parent: kgateway::arena_push(snapshot.buf, parent),
        host: kgateway::arena_push(snapshot.buf, host), path: kgateway::arena_push(snapshot.buf, path),
        method: kgateway::arena_push(snapshot.buf, "GET"), service: kgateway::arena_push(snapshot.buf, service), port: port, weight: weight, generation: generation,
    };
}

fn add_route(text: const u8[:], kind: const u8[:], snapshot: kgateway::GatewayApiSnapshot&) {
    var nodes: json::Node[>..] = [];
    var strings: u8[>..] = [];
    var err: u8[>..] = [];
    let item, _ = json::parse(text, nodes, strings);
    assert(kgateway::gateway_api_route_from_json(item, kind, snapshot, err));
}

fn test_ingress_name_collisions() {
    // Suffix-like Kubernetes service names must not alias generated names.
    var cfg = kgateway::GatewayConfig { .. };
    var overlay = kgateway::KubernetesOverlay { .. };
    var doc: json::Node[>..] = []; var strings: u8[>..] = [];
    let item, _ = json::parse("{\"metadata\":{\"name\":\"alias\"},\"spec\":{\"rules\":[{\"host\":\"ing.test\",\"http\":{\"paths\":[{\"path\":\"/a\",\"pathType\":\"Exact\",\"backend\":{\"service\":{\"name\":\"app-path-1\",\"port\":{\"number\":81}}}},{\"path\":\"/b\",\"pathType\":\"Exact\",\"backend\":{\"service\":{\"name\":\"app\",\"port\":{\"number\":82}}}}]}}]}}", doc, strings);
    assert(kgateway::kube_ingress(cfg, item, overlay));
    assert(overlay.routes.len == 2);
    var routes: json::Node[>..] = []; var values: u8[>..] = [];
    let resource, _ = json::parse("{\"name\":\"alias\",\"spec\":{\"routes\":[{\"match\":\"Path(`/c`)\",\"services\":[{\"name\":\"route-1\",\"port\":83}]},{\"match\":\"Path(`/d`)\",\"services\":[{\"name\":\"app\",\"port\":84}]}]}}", routes, values);
    assert(kgateway::kube_ingress_route(cfg, resource, overlay));
    assert(overlay.routes.len == 4);
    assert(kgateway::kube_ingress(cfg, item, overlay));
    assert(overlay.routes.len == 4);
    assert(!kgateway::kube_overlay_put(overlay, "default-alias-app-path-1", "different route"));
    var acl: u8[>..] = []; var err: u8[>..] = [];
    for entry in overlay.routes { acl.append(kgateway::span_slice(overlay.bytes, entry.acl)); }
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    var none: kgateway::Span[>..] = [];
    for i in 4 {
        let path = ["/a", "/b", "/c", "/d"][i];
        let index = kgateway::match_router(cfg, "ing.test", "GET", path, none, none, "");
        assert(index >= 0);
        let service = kgateway::find_service_index(cfg, kgateway::cfg_str(cfg, cfg.routers[index].service));
        assert(service >= 0);
        var port: u8[>..] = [':']; format(port, 81 + i);
        assert(kgateway::ends_with(kgateway::cfg_str(cfg, cfg.services[service].servers[0].url), port));
    }
}

fn main() {
    test_ingress_name_collisions();
    var cfg = kgateway::GatewayConfig { .. };
    var cfg_err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config("providers { kubernetes { namespace = \"default\" gateway_api = true } }\n", cfg, cfg_err));
    assert(cfg.kubernetes_gateway_api);
    var snapshot = kgateway::GatewayApiSnapshot { .. };
    assert(kgateway::gateway_api_snapshot_set_resource_version(snapshot, "42"));
    assert(kgateway::gateway_api_snapshot_observe_resource_version(snapshot, "42"));
    assert(!kgateway::gateway_api_snapshot_observe_resource_version(snapshot, "41"));
    assert(kgateway::gateway_api_snapshot_observe_resource_version(snapshot, "43"));
    var err: u8[>..] = [];
    let b = route("default", "backend", "HTTPRoute", "public", "*.example.test", "/v1/", "backend", 8080, 3, 1, snapshot);
    let a = route("default", "api", "GRPCRoute", "public", "api.example.test", "/echo.Echo/", "grpc", 9090, 1, 2, snapshot);
    assert(kgateway::gateway_api_snapshot_add(snapshot, b, err));
    assert(kgateway::gateway_api_snapshot_add(snapshot, a, err));
    assert(!kgateway::gateway_api_snapshot_add(snapshot, a, err));
    var out: u8[>..] = [];
    assert(kgateway::gateway_api_snapshot_render(snapshot, out));
    assert(kgateway::find_bytes(out, "gateway-api-default-api") >= 0);
    assert(kgateway::find_bytes(out, "gateway-api-default-backend") >= 0);
    assert(kgateway::find_bytes(out, "grpc.default.svc.cluster.local:9090") >= 0);
    assert(kgateway::find_bytes(out, "Host(`*.example.test`)") >= 0);
    assert(kgateway::find_bytes(out, "Method(`GET`)") >= 0);
    var bad = route("default", "bad", "HTTPRoute", "public", "", "no-slash", "backend", 8080, 1, 1, snapshot);
    assert(!kgateway::gateway_api_snapshot_add(snapshot, bad, err));
    var json_snapshot = kgateway::GatewayApiSnapshot { .. };
    var document: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let resource, _ = json::parse("{\"apiVersion\":\"gateway.networking.k8s.io/v1\",\"kind\":\"HTTPRoute\",\"metadata\":{\"name\":\"json-route\",\"namespace\":\"default\",\"generation\":3},\"spec\":{\"parentRefs\":[{\"name\":\"public\"}],\"hostnames\":[\"api.example.test\"],\"rules\":[{\"matches\":[{\"path\":{\"type\":\"PathPrefix\",\"value\":\"/json\"},\"method\":\"POST\"}],\"backendRefs\":[{\"name\":\"backend\",\"port\":8080,\"weight\":2}]}]}}", document, strings);
    assert(kgateway::gateway_api_route_from_json(resource, "HTTPRoute", json_snapshot, err));
    assert(kgateway::gateway_api_snapshot_validate_backend_refs(json_snapshot, err));
    var json_out: u8[>..] = [];
    assert(kgateway::gateway_api_snapshot_render(json_snapshot, json_out));
    assert(kgateway::find_bytes(json_out, "PathPrefix(`/json/`)") >= 0);
    assert(kgateway::find_bytes(json_out, "Method(`POST`)") >= 0);
    assert(kgateway::find_bytes(json_out, "weight = 2") >= 0);
    var roundtrip = kgateway::GatewayConfig { .. };
    assert(kgateway::parse_and_validate_gateway_config(json_out, roundtrip, cfg_err));
    var none: kgateway::Span[>..] = [];
    assert(kgateway::match_router(roundtrip, "api.example.test", "POST", "/json", none, none, "") >= 0);
    assert(kgateway::match_router(roundtrip, "api.example.test", "POST", "/json/child", none, none, "") >= 0);
    assert(kgateway::match_router(roundtrip, "api.example.test", "POST", "/jsonish", none, none, "") < 0);
    assert(kgateway::match_router(roundtrip, "api.example.test", "GET", "/json", none, none, "") < 0);
    var multi = kgateway::GatewayApiSnapshot { .. };
    add_route("{\"metadata\":{\"name\":\"multi\",\"generation\":1},\"spec\":{\"parentRefs\":[{\"name\":\"public\"}],\"rules\":[{\"backendRefs\":[{\"name\":\"web\",\"port\":8080}],\"matches\":[{\"path\":{\"type\":\"Exact\",\"value\":\"/api\"}},{\"path\":{\"type\":\"Exact\",\"value\":\"/b\"}}]},{\"matches\":[{\"path\":{\"value\":\"/c\"}}],\"backendRefs\":[{\"name\":\"aux\",\"port\":81}]}],\"hostnames\":[\"x.test\",\"y.test\"]}}", "HTTPRoute", multi);
    add_route("{\"metadata\":{\"name\":\"multi\",\"generation\":1},\"spec\":{\"parentRefs\":[{\"name\":\"public\"}],\"rules\":[{\"backendRefs\":[{\"name\":\"web\",\"port\":8080}],\"matches\":[{\"method\":{\"service\":\"echo.Test\",\"method\":\"Hello\"}}]}],\"hostnames\":[\"grpc.test\"]}}", "GRPCRoute", multi);
    add_route("{\"metadata\":{\"name\":\"multi\",\"generation\":1},\"spec\":{\"parentRefs\":[{\"name\":\"public\"}],\"rules\":[{\"backendRefs\":[{\"name\":\"web\",\"port\":8080}]}]}}", "TCPRoute", multi);
    add_route("{\"metadata\":{\"name\":\"multi\",\"generation\":1},\"spec\":{\"parentRefs\":[{\"name\":\"public\"}],\"rules\":[{\"backendRefs\":[{\"name\":\"web\",\"port\":8080}]}],\"hostnames\":[\"s.test\"]}}", "TLSRoute", multi);
    assert(multi.routes.len == 9);
    // A real resource can have the name previously synthesized for match 1.
    add_route("{\"metadata\":{\"name\":\"multi-match-1\",\"generation\":1},\"spec\":{\"parentRefs\":[{\"name\":\"public\"}],\"rules\":[{\"matches\":[{\"path\":{\"type\":\"PathPrefix\",\"value\":\"/dir/\"}}],\"backendRefs\":[{\"name\":\"web\",\"port\":8080}]}],\"hostnames\":[\"x.test\"]}}", "HTTPRoute", multi);
    var routes_acl: u8[>..] = [];
    assert(kgateway::gateway_api_snapshot_render(multi, routes_acl));
    var all_cfg = kgateway::GatewayConfig { .. };
    assert(kgateway::parse_and_validate_gateway_config(routes_acl, all_cfg, cfg_err));
    assert(kgateway::match_router(all_cfg, "y.test", "GET", "/api", none, none, "") >= 0);
    assert(kgateway::match_router(all_cfg, "x.test", "GET", "/api/child", none, none, "") < 0);
    assert(kgateway::match_router(all_cfg, "x.test", "GET", "/b", none, none, "") >= 0);
    assert(kgateway::match_router(all_cfg, "y.test", "GET", "/c/doc", none, none, "") >= 0);
    assert(kgateway::match_router(all_cfg, "grpc.test", "POST", "/echo.Test/Hello", none, none, "") >= 0);
    assert(kgateway::match_router(all_cfg, "grpc.test", "POST", "/echo.Test/Other", none, none, "") < 0);
    assert(kgateway::match_router(all_cfg, "grpc.test", "POST", "/echo.Else/Hello", none, none, "") < 0);
    assert(kgateway::match_router(all_cfg, "x.test", "GET", "/dir", none, none, "") >= 0);
    assert(kgateway::match_router(all_cfg, "x.test", "GET", "/dir/item", none, none, "") >= 0);
    assert(kgateway::match_router(all_cfg, "x.test", "GET", "/directory", none, none, "") < 0);
    let tcp = kgateway::match_tcp_sni_router(all_cfg, "", "");
    let tls = kgateway::match_tcp_sni_router(all_cfg, "s.test", "");
    assert(tcp >= 0 && tls >= 0 && tcp != tls);
    var overlay = kgateway::KubernetesOverlay { .. };
    var input_doc: json::Node[>..] = []; var input_text: u8[>..] = [];
    let ing, _ = json::parse("{\"metadata\":{\"name\":\"example\"},\"spec\":{\"rules\":[{\"host\":\"x.test\",\"http\":{\"paths\":[{\"path\":\"/\",\"pathType\":\"Exact\",\"backend\":{\"service\":{\"name\":\"app\",\"port\":{\"number\":80}}}},{\"path\":\"/b\",\"pathType\":\"Exact\",\"backend\":{\"service\":{\"name\":\"app\",\"port\":{\"number\":80}}}}]}}]}}", input_doc, input_text);
    assert(kgateway::kube_ingress(cfg, ing, overlay));
    assert(overlay.routes.len == 2);
    var ing_cfg = kgateway::GatewayConfig { .. };
    var ing_text: u8[>..] = [];
    for entry in overlay.routes { ing_text.append(kgateway::span_slice(overlay.bytes, entry.acl)); }
    assert(kgateway::parse_and_validate_gateway_config(ing_text, ing_cfg, cfg_err));
    assert(kgateway::match_router(ing_cfg, "x.test", "GET", "/", none, none, "") >= 0);
    assert(kgateway::match_router(ing_cfg, "x.test", "GET", "/b", none, none, "") >= 0);
    assert(kgateway::match_router(ing_cfg, "x.test", "GET", "/other", none, none, "") < 0);
    var prefix: u8[>..] = [];
    assert(kgateway::kube_ingress_rule("y.test", "/api/", false, prefix, true));
    assert(kgateway::eval_router_rule(prefix, "y.test", "GET", "/api", none, none, ""));
    assert(kgateway::eval_router_rule(prefix, "y.test", "GET", "/api/v2", none, none, ""));
    assert(!kgateway::eval_router_rule(prefix, "y.test", "GET", "/apix", none, none, ""));
    var cross_snapshot = kgateway::GatewayApiSnapshot { .. };
    var cross_doc: json::Node[>..] = [];
    var cross_strings: u8[>..] = [];
    let cross_resource, _ = json::parse("{\"apiVersion\":\"gateway.networking.k8s.io/v1\",\"kind\":\"HTTPRoute\",\"metadata\":{\"name\":\"cross-route\",\"namespace\":\"default\",\"generation\":1},\"spec\":{\"parentRefs\":[{\"name\":\"public\"}],\"rules\":[{\"backendRefs\":[{\"name\":\"backend\",\"namespace\":\"payments\",\"port\":8080}]}]}}", cross_doc, cross_strings);
    assert(kgateway::gateway_api_route_from_json(cross_resource, "HTTPRoute", cross_snapshot, err));
    assert(!kgateway::gateway_api_snapshot_validate_backend_refs(cross_snapshot, err));
    assert(kgateway::find_bytes(err, "ReferenceGrant") >= 0);
    var wrong_grant_doc: json::Node[>..] = [];
    var wrong_grant_strings: u8[>..] = [];
    let wrong_grant, _ = json::parse("{\"apiVersion\":\"gateway.networking.k8s.io/v1beta1\",\"kind\":\"ReferenceGrant\",\"metadata\":{\"name\":\"wrong\",\"namespace\":\"payments\"},\"spec\":{\"from\":[{\"group\":\"gateway.networking.k8s.io\",\"kind\":\"HTTPRoute\",\"namespace\":\"default\"}],\"to\":[{\"group\":\"\",\"kind\":\"Service\",\"name\":\"other\"}]}}", wrong_grant_doc, wrong_grant_strings);
    assert(kgateway::gateway_api_reference_grant_from_json(wrong_grant, cross_snapshot, err));
    assert(!kgateway::gateway_api_snapshot_validate_backend_refs(cross_snapshot, err));
    var grant_doc: json::Node[>..] = [];
    var grant_strings: u8[>..] = [];
    let grant, _ = json::parse("{\"apiVersion\":\"gateway.networking.k8s.io/v1beta1\",\"kind\":\"ReferenceGrant\",\"metadata\":{\"name\":\"allow-backend\",\"namespace\":\"payments\"},\"spec\":{\"from\":[{\"group\":\"gateway.networking.k8s.io\",\"kind\":\"HTTPRoute\",\"namespace\":\"default\"}],\"to\":[{\"group\":\"\",\"kind\":\"Service\",\"name\":\"backend\"}]}}", grant_doc, grant_strings);
    assert(kgateway::gateway_api_reference_grant_from_json(grant, cross_snapshot, err));
    assert(kgateway::gateway_api_snapshot_validate_backend_refs(cross_snapshot, err));
    var cross_out: u8[>..] = [];
    assert(kgateway::gateway_api_snapshot_render(cross_snapshot, cross_out));
    assert(kgateway::find_bytes(cross_out, "backend.payments.svc.cluster.local:8080") >= 0);
    var bad_cross_snapshot = kgateway::GatewayApiSnapshot { .. };
    var bad_cross_doc: json::Node[>..] = [];
    var bad_cross_strings: u8[>..] = [];
    let bad_cross_resource, _ = json::parse("{\"apiVersion\":\"gateway.networking.k8s.io/v1\",\"kind\":\"HTTPRoute\",\"metadata\":{\"name\":\"bad-cross\",\"namespace\":\"default\",\"generation\":1},\"spec\":{\"parentRefs\":[{\"name\":\"public\"}],\"rules\":[{\"backendRefs\":[{\"group\":\"apps\",\"kind\":\"Deployment\",\"name\":\"backend\",\"namespace\":\"payments\",\"port\":8080}]}]}}", bad_cross_doc, bad_cross_strings);
    assert(!kgateway::gateway_api_route_from_json(bad_cross_resource, "HTTPRoute", bad_cross_snapshot, err));
    write_stdout("gateway_api_test: ALL PASSED\n");
}

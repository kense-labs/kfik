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

fn main() {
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
    assert(kgateway::find_bytes(out, "Host(\"*.example.test\")") >= 0);
    assert(kgateway::find_bytes(out, "Method(\"GET\")") >= 0);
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
    assert(kgateway::find_bytes(json_out, "PathPrefix(\"/json\")") >= 0);
    assert(kgateway::find_bytes(json_out, "Method(\"POST\")") >= 0);
    assert(kgateway::find_bytes(json_out, "weight = 2") >= 0);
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

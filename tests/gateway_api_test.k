import kgateway from "..";
import std;

fn route(ns: const u8[:], name: const u8[:], kind: const u8[:], parent: const u8[:], host: const u8[:], path: const u8[:], service: const u8[:], port: i64, weight: i64, generation: i64, snapshot: kgateway::GatewayApiSnapshot&) -> kgateway::GatewayApiRoute {
    return kgateway::GatewayApiRoute {
        namespace_name: kgateway::arena_push(snapshot.buf, ns), name: kgateway::arena_push(snapshot.buf, name),
        kind: kgateway::arena_push(snapshot.buf, kind), parent: kgateway::arena_push(snapshot.buf, parent),
        host: kgateway::arena_push(snapshot.buf, host), path: kgateway::arena_push(snapshot.buf, path),
        method: kgateway::arena_push(snapshot.buf, "GET"), service: kgateway::arena_push(snapshot.buf, service), port: port, weight: weight, generation: generation,
    };
}

fn main() {
    var snapshot = kgateway::GatewayApiSnapshot { .. };
    assert(kgateway::gateway_api_snapshot_set_resource_version(snapshot, "42"));
    var err: u8[>..] = [];
    let b = route("default", "backend", "HTTPRoute", "public", "api.example.test", "/v1/", "backend", 8080, 3, 1, snapshot);
    let a = route("default", "api", "GRPCRoute", "public", "api.example.test", "/echo.Echo/", "grpc", 9090, 1, 2, snapshot);
    assert(kgateway::gateway_api_snapshot_add(snapshot, b, err));
    assert(kgateway::gateway_api_snapshot_add(snapshot, a, err));
    assert(!kgateway::gateway_api_snapshot_add(snapshot, a, err));
    var out: u8[>..] = [];
    assert(kgateway::gateway_api_snapshot_render(snapshot, out));
    assert(kgateway::find_bytes(out, "gateway-api-default-api") >= 0);
    assert(kgateway::find_bytes(out, "gateway-api-default-backend") >= 0);
    assert(kgateway::find_bytes(out, "grpc.default.svc.cluster.local:9090") >= 0);
    assert(kgateway::find_bytes(out, "Host(\"api.example.test\")") >= 0);
    assert(kgateway::find_bytes(out, "Method(\"GET\")") >= 0);
    var bad = route("default", "bad", "HTTPRoute", "public", "", "no-slash", "backend", 8080, 1, 1, snapshot);
    assert(!kgateway::gateway_api_snapshot_add(snapshot, bad, err));
    write_stdout("gateway_api_test: ALL PASSED\n");
}

namespace kgateway;

import std;
import json;

struct GatewayApiBackend {
    service: Span,
    port: i64 = 80,
    weight: i64 = 1,
}

struct GatewayApiRoute {
    namespace_name: Span,
    name: Span,
    kind: Span,
    parent: Span,
    host: Span,
    path: Span,
    method: Span = Span { .. },
    service: Span,
    port: i64 = 80,
    weight: i64 = 1,
    priority: i64 = 0,
    generation: i64 = 0,
    backends: GatewayApiBackend[..16] = [GatewayApiBackend { .. }; 16],
    backend_count: i64 = 0,
}

root struct GatewayApiSnapshot {
    buf: u8[>..] = [],
    routes: GatewayApiRoute[>..] = [],
    resource_version: Span,
}

fn gateway_api_kind_valid(kind: const u8[:]) -> bool {
    return bytes_eq(kind, "HTTPRoute") || bytes_eq(kind, "GRPCRoute") ||
        bytes_eq(kind, "TCPRoute") || bytes_eq(kind, "TLSRoute");
}

fn gateway_api_hostname_valid(host: const u8[:]) -> bool {
    if starts_with(host, "*.") { return kube_dns_name(host[2..], true); }
    return kube_dns_name(host, true);
}

fn gateway_api_path_valid(path: const u8[:]) -> bool {
    return path.len > 0 && path[0] == '/' && find_byte(path, '\n') < 0 && find_byte(path, '\r') < 0;
}

fn gateway_api_route_valid(route: GatewayApiRoute&, buf: const u8[:]) -> bool {
    let ns = span_slice(buf, route.namespace_name);
    let name = span_slice(buf, route.name);
    let kind = span_slice(buf, route.kind);
    let parent = span_slice(buf, route.parent);
    let host = span_slice(buf, route.host);
    let path = span_slice(buf, route.path);
    let service = span_slice(buf, route.service);
    if route.backend_count > 16 { return false; }
    for i in route.backend_count {
        let backend = route.backends[i];
        if !valid_identifier(span_slice(buf, backend.service)) || backend.port <= 0 || backend.port > 65535 ||
            backend.weight <= 0 || backend.weight > 1000000 { return false; }
    }
    return kube_dns_name(ns, false) && kube_dns_name(name, true) &&
        gateway_api_kind_valid(kind) && valid_identifier(parent) &&
        (host.len == 0 || gateway_api_hostname_valid(host)) && gateway_api_path_valid(path) &&
        valid_identifier(service) && route.port > 0 && route.port <= 65535 &&
        route.weight > 0 && route.weight <= 1000000 &&
        route.priority >= -2147483648 && route.priority <= 2147483647 && route.generation > 0;
}

fn gateway_api_route_compare(left: GatewayApiRoute&, right: GatewayApiRoute&, buf: const u8[:]) -> i64 {
    var c = compare_bytes_lex(span_slice(buf, left.namespace_name), span_slice(buf, right.namespace_name));
    if c != 0 { return c; }
    c = compare_bytes_lex(span_slice(buf, left.parent), span_slice(buf, right.parent));
    if c != 0 { return c; }
    c = compare_bytes_lex(span_slice(buf, left.kind), span_slice(buf, right.kind));
    if c != 0 { return c; }
    return compare_bytes_lex(span_slice(buf, left.name), span_slice(buf, right.name));
}

fn gateway_api_snapshot_add(snapshot: GatewayApiSnapshot&, route: GatewayApiRoute&, err: u8[>..]&) -> bool
    requires snapshot.routes.len <= 256 && route.port >= 0 && route.port <= 65535 && route.weight >= 0
{
    if route.backend_count == 0 {
        route.backends[0] = GatewayApiBackend { service: route.service, port: route.port, weight: route.weight };
        route.backend_count = 1;
    }
    if snapshot.routes.len >= 256 || !gateway_api_route_valid(route, snapshot.buf) {
        err.append("invalid or excessive Gateway API route");
        return false;
    }
    for existing in snapshot.routes {
        if gateway_api_route_compare(existing, route, snapshot.buf) == 0 {
            err.append("duplicate Gateway API route identity");
            return false;
        }
    }
    snapshot.routes.push(route);
    return true;
}

fn gateway_api_snapshot_sort(snapshot: GatewayApiSnapshot&) {
    for i in snapshot.routes.len {
        var j = i;
        while j > 0 && gateway_api_route_compare(snapshot.routes[j], snapshot.routes[j - 1], snapshot.buf) < 0 {
            let tmp = snapshot.routes[j - 1];
            snapshot.routes[j - 1] = snapshot.routes[j];
            snapshot.routes[j] = tmp;
            j--;
        }
    }
}

fn gateway_api_snapshot_observe_resource_version(snapshot: GatewayApiSnapshot&, value: const u8[:]) -> bool
    requires value.len <= 128
{
    let incoming, ok = parse_uint(value);
    if !ok || incoming == 0 { return false; }
    if snapshot.resource_version.len > 0 {
        let current, current_ok = parse_uint(span_slice(snapshot.buf, snapshot.resource_version));
        if !current_ok || incoming < current { return false; }
        if incoming == current { return true; }
    }
    snapshot.resource_version = arena_push(snapshot.buf, value);
    return true;
}

fn gateway_api_snapshot_set_resource_version(snapshot: GatewayApiSnapshot&, value: const u8[:]) -> bool {
    snapshot.resource_version = Span { .. };
    return gateway_api_snapshot_observe_resource_version(snapshot, value);
}


fn gateway_api_route_from_json(resource: json::Node?, kind: const u8[:], snapshot: GatewayApiSnapshot&, err: u8[>..]&) -> bool {
    if !resource || !platform_object(resource) { err.append("Gateway API item is not an object"); return false; }
    let metadata = json::member(resource, "metadata");
    let spec = json::member(resource, "spec");
    let name = managed_control_string(metadata, "name");
    let ns_raw = managed_control_string(metadata, "namespace");
    let ns = if ns_raw.len > 0 { ns_raw } else { "default" };
    let generation, generation_ok = json::as_i64(json::member(metadata, "generation"));
    let parents = json::member(spec, "parentRefs");
    if !platform_object(metadata) || !platform_object(spec) || name.len == 0 ||
        !generation_ok || generation <= 0 || !parents || !platform_array(parents) || !parents.first {
        err.append("Gateway API item has invalid metadata, spec, or parentRefs");
        return false;
    }
    let parent = managed_control_string(parents.first, "name");
    let hostnames = json::member(spec, "hostnames");
    var host: u8[>..] = [];
    if hostnames {
        if !platform_array(hostnames) { err.append("Gateway API hostnames must be an array"); return false; }
        if hostnames.first { let h, ok = json::as_string(hostnames.first); if !ok { return false; } host.append(h); }
    }
    let rules = json::member(spec, "rules");
    if !rules || !platform_array(rules) || !rules.first { err.append("Gateway API route requires rules"); return false; }
    let rule = rules.first;
    let matches = json::member(rule, "matches");
    var path: u8[>..] = ['/'];
    var method: u8[>..] = [];
    if matches {
        if !platform_array(matches) || !matches.first { return false; }
        let route_match = matches.first;
        let path_obj = json::member(route_match, "path");
        let path_value, path_ok = json::as_string(json::member(path_obj, "value"));
        if path_obj && (!path_ok || path_value.len == 0) { return false; }
        if path_ok { path.clear(); path.append(path_value); }
        let method_value, method_ok = json::as_string(json::member(route_match, "method"));
        if method_ok { method.append(method_value); }
    }
    let backends = json::member(rule, "backendRefs");
    if !backends || !platform_array(backends) || !backends.first { err.append("Gateway API route requires backendRefs"); return false; }
    var route = GatewayApiRoute {
        namespace_name: arena_push(snapshot.buf, ns), name: arena_push(snapshot.buf, name),
        kind: arena_push(snapshot.buf, kind), parent: arena_push(snapshot.buf, parent),
        host: arena_push(snapshot.buf, host), path: arena_push(snapshot.buf, path),
        method: arena_push(snapshot.buf, method), service: Span { .. }, generation: generation,
    };
    var backend = backends.first;
    while backend {
        if route.backend_count >= 16 { err.append("Gateway API route exceeds 16 backendRefs"); return false; }
        let service = managed_control_string(backend, "name");
        let port, port_ok = json::as_i64(json::member(backend, "port"));
        let weight, weight_ok = json::as_i64(json::member(backend, "weight"));
        if !port_ok || port <= 0 || port > 65535 || (weight_ok && weight <= 0) { return false; }
        let resolved_weight = if weight_ok { weight } else { 1 };
        let service_span = arena_push(snapshot.buf, service);
        route.backends[route.backend_count] = GatewayApiBackend { service: service_span, port: port, weight: resolved_weight };
        if route.backend_count == 0 { route.service = service_span; route.port = port; route.weight = resolved_weight; }
        route.backend_count++;
        backend .= backend.next;
    }
    return gateway_api_snapshot_add(snapshot, route, err);
}
fn gateway_api_snapshot_render(snapshot: GatewayApiSnapshot&, out: u8[>..]&) -> bool {
    gateway_api_snapshot_sort(snapshot);
    for route in snapshot.routes {
        let kind = span_slice(snapshot.buf, route.kind);
        let tcp = bytes_eq(kind, "TCPRoute") || bytes_eq(kind, "TLSRoute");
        let service_name = str("gateway-api-", span_slice(snapshot.buf, route.namespace_name), "-", span_slice(snapshot.buf, route.name));
        out.append("services "); write_acl_quoted_str(out, service_name);
        out.append(" { load_balancer { strategy = "); write_acl_quoted_str(out, "weighted"); out.append(" servers = [");
        for i in route.backend_count {
            let backend = route.backends[i];
            if i > 0 { out.append(", "); }
            var url: u8[>..] = [];
            url.append(if tcp { "tcp://" } else { "http://" });
            url.append(span_slice(snapshot.buf, backend.service)); url.append(".");
            url.append(span_slice(snapshot.buf, route.namespace_name)); url.append(".svc.cluster.local:");
            format(url, backend.port);
            out.append("{ url = "); write_acl_quoted_str(out, url);
            out.append(" weight = "); format(out, backend.weight); out.append(" }");
        }
        out.append("] } }\nrouters "); write_acl_quoted_str(out, service_name);
        out.append(" { rule = ");
        if tcp {
            out.append("HostSNI("); write_acl_quoted_str(out, if span_slice(snapshot.buf, route.host).len > 0 {
                span_slice(snapshot.buf, route.host)
            } else { "*" }); out.append(")");
        } else {
            if span_slice(snapshot.buf, route.host).len > 0 {
                out.append("Host("); write_acl_quoted_str(out, span_slice(snapshot.buf, route.host)); out.append(") && ");
            }
            if span_slice(snapshot.buf, route.method).len > 0 {
                out.append("Method("); write_acl_quoted_str(out, span_slice(snapshot.buf, route.method)); out.append(") && ");
            }
            out.append("PathPrefix("); write_acl_quoted_str(out, span_slice(snapshot.buf, route.path)); out.append(")");
        }
        out.append(" service = "); write_acl_quoted_str(out, service_name);
        out.append(" priority = "); format(out, route.priority); out.append(" }\n");
    }
    return true;
}

namespace kgateway;

import std;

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
    return kube_dns_name(ns, false) && kube_dns_name(name, true) &&
        gateway_api_kind_valid(kind) && valid_identifier(parent) &&
        (host.len == 0 || kube_dns_name(host, true)) && gateway_api_path_valid(path) &&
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
    ensures snapshot.routes.len <= 256
{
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

fn gateway_api_snapshot_set_resource_version(snapshot: GatewayApiSnapshot&, value: const u8[:]) -> bool {
    let parsed, ok = parse_uint(value);
    if !ok || parsed == 0 { return false; }
    snapshot.resource_version = arena_push(snapshot.buf, value);
    return true;
}

fn gateway_api_snapshot_render(snapshot: GatewayApiSnapshot&, out: u8[>..]&) -> bool {
    gateway_api_snapshot_sort(snapshot);
    for route in snapshot.routes {
        let kind = span_slice(snapshot.buf, route.kind);
        let tcp = bytes_eq(kind, "TCPRoute") || bytes_eq(kind, "TLSRoute");
        let service_name = str("gateway-api-", span_slice(snapshot.buf, route.namespace_name), "-", span_slice(snapshot.buf, route.name));
        out.append("services "); write_acl_quoted_str(out, service_name);
        out.append(" { load_balancer { strategy = \"weighted\" servers = [{ url = \"");
        out.append(if tcp { "tcp://" } else { "http://" });
        out.append(span_slice(snapshot.buf, route.service)); out.append(".");
        out.append(span_slice(snapshot.buf, route.namespace_name)); out.append(".svc.cluster.local:");
        format(out, route.port); out.append("\" weight = "); format(out, route.weight);
        out.append(" }] } }\nrouters "); write_acl_quoted_str(out, service_name);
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

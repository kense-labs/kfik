namespace kgateway;

import std;
import json;

struct GatewayApiBackend {
    namespace_name: Span,
    service: Span,
    port: i64 = 80,
    weight: i64 = 1,
}

struct GatewayApiReferenceGrant {
    namespace_name: Span,
    from_namespace: Span,
    from_group: Span,
    from_kind: Span,
    to_group: Span,
    to_kind: Span,
    to_name: Span,
}

struct GatewayApiRoute {
    namespace_name: Span,
    name: Span,
    kind: Span,
    parent: Span,
    host: Span,
    path: Span,
    exact: bool = false,
    match_index: i64 = 0,
    section: Span = Span { .. },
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
    grants: GatewayApiReferenceGrant[>..] = [],
    reference_resource_version: Span,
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
        if !kube_dns_name(span_slice(buf, backend.namespace_name), false) ||
            !valid_identifier(span_slice(buf, backend.service)) || backend.port <= 0 || backend.port > 65535 ||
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
    c = compare_bytes_lex(span_slice(buf, left.name), span_slice(buf, right.name));
    if c != 0 { return c; }
    return left.match_index - right.match_index;
}

fn gateway_api_snapshot_add(snapshot: GatewayApiSnapshot&, route: GatewayApiRoute&, err: u8[>..]&) -> bool
    requires snapshot.routes.len <= 256 && route.port >= 0 && route.port <= 65535 && route.weight >= 0
{
    if route.backend_count == 0 {
        route.backends[0] = GatewayApiBackend {
            namespace_name: route.namespace_name, service: route.service, port: route.port, weight: route.weight,
        };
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

fn gateway_api_snapshot_add_reference_grant(
    snapshot: GatewayApiSnapshot&, grant: GatewayApiReferenceGrant, err: u8[>..]&,
) -> bool requires snapshot.grants.len <= 512 {
    if snapshot.grants.len >= 512 {
        err.append("too many Gateway API ReferenceGrant entries");
        return false;
    }
    snapshot.grants.push(grant);
    return true;
}

fn gateway_api_reference_grant_allows(
    snapshot: GatewayApiSnapshot&, route: GatewayApiRoute&, backend: GatewayApiBackend,
) -> bool requires snapshot.grants.len <= 512 && route.backend_count <= 16 {
    let route_namespace = span_slice(snapshot.buf, route.namespace_name);
    let backend_namespace = span_slice(snapshot.buf, backend.namespace_name);
    if bytes_eq(route_namespace, backend_namespace) { return true; }
    let service = span_slice(snapshot.buf, backend.service);
    for grant in snapshot.grants {
        if !bytes_eq(span_slice(snapshot.buf, grant.namespace_name), backend_namespace) ||
            !bytes_eq(span_slice(snapshot.buf, grant.from_namespace), route_namespace) ||
            !bytes_eq(span_slice(snapshot.buf, grant.from_group), "gateway.networking.k8s.io") ||
            !bytes_eq(span_slice(snapshot.buf, grant.from_kind), span_slice(snapshot.buf, route.kind)) ||
            span_slice(snapshot.buf, grant.to_group).len > 0 ||
            !bytes_eq(span_slice(snapshot.buf, grant.to_kind), "Service") { continue; }
        let to_name = span_slice(snapshot.buf, grant.to_name);
        if to_name.len == 0 || bytes_eq(to_name, service) { return true; }
    }
    return false;
}

fn gateway_api_snapshot_validate_backend_refs(snapshot: GatewayApiSnapshot&, err: u8[>..]&) -> bool
    requires snapshot.routes.len <= 256 && snapshot.grants.len <= 512
{
    for route in snapshot.routes {
        if route.backend_count <= 0 || route.backend_count > 16 { return false; }
        for i in route.backend_count {
            if !gateway_api_reference_grant_allows(snapshot, route, route.backends[i]) {
                err.append("cross-namespace Gateway API backendRef requires a matching ReferenceGrant");
                return false;
            }
        }
    }
    return true;
}

fn gateway_api_snapshot_has_cross_namespace_backend_refs(snapshot: GatewayApiSnapshot&) -> bool
    requires snapshot.routes.len <= 256
{
    for route in snapshot.routes {
        for i in route.backend_count {
            if !bytes_eq(span_slice(snapshot.buf, route.namespace_name), span_slice(snapshot.buf, route.backends[i].namespace_name)) {
                return true;
            }
        }
    }
    return false;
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

fn gateway_api_snapshot_observe_reference_resource_version(snapshot: GatewayApiSnapshot&, value: const u8[:]) -> bool
    requires value.len <= 128
{
    let incoming, ok = parse_uint(value);
    if !ok || incoming == 0 { return false; }
    if snapshot.reference_resource_version.len > 0 {
        let current, current_ok = parse_uint(span_slice(snapshot.buf, snapshot.reference_resource_version));
        if !current_ok || incoming < current { return false; }
        if incoming == current { return true; }
    }
    snapshot.reference_resource_version = arena_push(snapshot.buf, value);
    return true;
}

fn gateway_api_reference_grant_from_json(
    resource: json::Node?, snapshot: GatewayApiSnapshot&, err: u8[>..]&,
) -> bool requires snapshot.grants.len <= 512 {
    if !resource || !platform_object(resource) { err.append("ReferenceGrant is not an object"); return false; }
    let metadata = json::member(resource, "metadata");
    let spec = json::member(resource, "spec");
    let target_namespace = managed_control_string(metadata, "namespace");
    let from = json::member(spec, "from");
    let to = json::member(spec, "to");
    if !platform_object(metadata) || !platform_object(spec) || !kube_dns_name(target_namespace, false) ||
        !from || !platform_array(from) || !from.first || !to || !platform_array(to) || !to.first {
        err.append("ReferenceGrant requires a namespace and non-empty from/to arrays");
        return false;
    }
    var source = from.first;
    while source {
        let from_group = managed_control_string(source, "group");
        let from_kind = managed_control_string(source, "kind");
        let from_namespace = managed_control_string(source, "namespace");
        if from_group.len == 0 || !valid_identifier(from_kind) || !kube_dns_name(from_namespace, false) { return false; }
        var target = to.first;
        while target {
            let to_group = managed_control_string(target, "group");
            let to_kind = managed_control_string(target, "kind");
            let to_name = managed_control_string(target, "name");
            if !valid_identifier(to_kind) || (to_name.len > 0 && !kube_dns_name(to_name, true)) { return false; }
            let grant = GatewayApiReferenceGrant {
                namespace_name: arena_push(snapshot.buf, target_namespace),
                from_namespace: arena_push(snapshot.buf, from_namespace),
                from_group: arena_push(snapshot.buf, from_group),
                from_kind: arena_push(snapshot.buf, from_kind),
                to_group: arena_push(snapshot.buf, to_group),
                to_kind: arena_push(snapshot.buf, to_kind),
                to_name: arena_push(snapshot.buf, to_name),
            };
            if !gateway_api_snapshot_add_reference_grant(snapshot, grant, err) { return false; }
            target .= target.next;
        }
        source .= source.next;
    }
    return true;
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
    let ref = parents.first;
    if !ref || ref.next || json::member(parents.first, "port") {
        err.append("Gateway API requires a single parent without port selection"); return false;
    }
    let parent = managed_control_string(parents.first, "name");
    let section = managed_control_string(parents.first, "sectionName");
    let parent_kind = managed_control_string(parents.first, "kind");
    let parent_group = managed_control_string(parents.first, "group");
    let parent_ns = managed_control_string(parents.first, "namespace");
    if (parent_ns.len > 0 && !bytes_eq(parent_ns, ns)) || (section.len > 0 && !valid_identifier(section)) ||
        (parent_kind.len > 0 && !bytes_eq(parent_kind, "Gateway")) ||
        (parent_group.len > 0 && !bytes_eq(parent_group, "gateway.networking.k8s.io")) {
        err.append("unsupported Gateway API parent"); return false;
    }
    let hostnames = json::member(spec, "hostnames");
    if hostnames && (!platform_array(hostnames) || !hostnames.first || bytes_eq(kind, "TCPRoute")) {
        err.append("invalid Gateway API hostnames"); return false;
    }
    let rules = json::member(spec, "rules");
    if !rules || !platform_array(rules) || !rules.first { err.append("Gateway API route requires rules"); return false; }
    var rule = rules.first;
    var index: i64 = 0;
    while rule {
        let matches = json::member(rule, "matches");
        if json::member(rule, "filters") || (matches && (!platform_array(matches) || !matches.first ||
            bytes_eq(kind, "TLSRoute") || bytes_eq(kind, "TCPRoute"))) {
            err.append("unsupported Gateway API rule or match type"); return false;
        }
        var route_match = if matches { matches.first } else { matches };
        while true {
            var hostname = if hostnames { hostnames.first } else { hostnames };
            while true {
                var host: u8[>..] = [];
                if hostname {
                    let h, ok = json::as_string(hostname);
                    if !ok || h.len == 0 { err.append("invalid Gateway API hostname"); return false; }
                    host.append(h);
                }
                if !gateway_api_add_match(rule, route_match, kind, ns, name, parent, section, host, generation, index, snapshot, err) {
                    err.append(" invalid or unsupported Gateway API match or backend"); return false;
                }
                index++;
                if !hostname || !hostname.next { break; }
                hostname .= hostname.next;
            }
            if !route_match || !route_match.next { break; }
            route_match .= route_match.next;
        }
        rule .= rule.next;
    }
    return true;
}

fn gateway_api_add_match(
    rule: json::Node?, route_match: json::Node?, kind: const u8[:], ns: const u8[:], name: const u8[:],
    parent: const u8[:], section: const u8[:], host: const u8[:], generation: i64, index: i64,
    snapshot: GatewayApiSnapshot&, err: u8[>..]&,
) -> bool {
    var path: u8[>..] = ['/'];
    var method: u8[>..] = [];
    var exact = false;
    if route_match && (!platform_object(route_match) || json::member(route_match, "headers") ||
        json::member(route_match, "queryParams")) { return false; }
    let path_obj = json::member(route_match, "path");
    let verb = json::member(route_match, "method");
    if bytes_eq(kind, "GRPCRoute") {
        if path_obj { return false; }
        method.append("POST");
        if verb {
            let mode = managed_control_string(verb, "type");
            let svc = managed_control_string(verb, "service");
            let rpc = managed_control_string(verb, "method");
            if (mode.len > 0 && !bytes_eq(mode, "Exact")) || !migration_safe_grpc_name(svc, true) ||
                (rpc.len > 0 && !migration_safe_grpc_name(rpc, false)) { return false; }
            path.append(svc); path.push('/'); path.append(rpc); exact = rpc.len > 0;
        }
    } else {
        if path_obj {
            let mode = managed_control_string(path_obj, "type");
            exact = bytes_eq(mode, "Exact");
            let value = managed_control_string(path_obj, "value");
            if (!exact && mode.len > 0 && !bytes_eq(mode, "PathPrefix")) || !gateway_api_path_valid(value) ||
                find_byte(value, '`') >= 0 { return false; }
            path.clear(); path.append(value);
        }
        if verb {
            let value, ok = json::as_string(verb);
            if !ok || !valid_identifier(value) { return false; }
            method.append(value);
        }
    }
    let backends = json::member(rule, "backendRefs");
    if !backends || !platform_array(backends) || !backends.first { err.append("Gateway API route requires backendRefs"); return false; }
    var route = GatewayApiRoute {
        namespace_name: arena_push(snapshot.buf, ns), name: arena_push(snapshot.buf, name),
        kind: arena_push(snapshot.buf, kind), parent: arena_push(snapshot.buf, parent),
        host: arena_push(snapshot.buf, host), path: arena_push(snapshot.buf, path),
        exact: exact, match_index: index, section: arena_push(snapshot.buf, section),
        method: arena_push(snapshot.buf, method), service: Span { .. }, generation: generation,
    };
    var backend = backends.first;
    while backend {
        if json::member(backend, "filters") { return false; }
        if route.backend_count >= 16 { err.append("Gateway API route exceeds 16 backendRefs"); return false; }
        let service = managed_control_string(backend, "name");
        let backend_namespace_raw = managed_control_string(backend, "namespace");
        let backend_namespace = if backend_namespace_raw.len > 0 { backend_namespace_raw } else { ns };
        let backend_group = managed_control_string(backend, "group");
        let backend_kind = managed_control_string(backend, "kind");
        let port, port_ok = json::as_i64(json::member(backend, "port"));
        let weight, weight_ok = json::as_i64(json::member(backend, "weight"));
        if !kube_dns_name(backend_namespace, false) ||
            (backend_group.len > 0) || (backend_kind.len > 0 && !bytes_eq(backend_kind, "Service")) ||
            !port_ok || port <= 0 || port > 65535 || (weight_ok && weight <= 0) { return false; }
        let resolved_weight = if weight_ok { weight } else { 1 };
        let namespace_span = arena_push(snapshot.buf, backend_namespace);
        let service_span = arena_push(snapshot.buf, service);
        route.backends[route.backend_count] = GatewayApiBackend {
            namespace_name: namespace_span, service: service_span, port: port, weight: resolved_weight,
        };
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
        var service_name: u8[>..] = [];
        service_name.append(str("gateway-api-", span_slice(snapshot.buf, route.namespace_name), "-", span_slice(snapshot.buf, route.name), "-", kind));
        if route.match_index > 0 { service_name.push('-'); format(service_name, route.match_index); }
        out.append("services "); write_acl_quoted_str(out, service_name);
        out.append(" { load_balancer { strategy = "); write_acl_quoted_str(out, "weighted"); out.append(" servers = [");
        for i in route.backend_count {
            let backend = route.backends[i];
            if i > 0 { out.append(", "); }
            var url: u8[>..] = [];
            url.append(if tcp { "tcp://" } else if bytes_eq(kind, "GRPCRoute") { "h2c://" } else { "http://" });
            url.append(span_slice(snapshot.buf, backend.service)); url.append(".");
            url.append(span_slice(snapshot.buf, backend.namespace_name)); url.append(".svc.cluster.local:");
            format(url, backend.port);
            out.append("{ url = "); write_acl_quoted_str(out, url);
            out.append(" weight = "); format(out, backend.weight); out.append(" }");
        }
        out.append("] } }\nrouters "); write_acl_quoted_str(out, service_name);
        out.append(" { rule = ");
        var rule: u8[>..] = [];
        let host = span_slice(snapshot.buf, route.host);
        if tcp {
            rule.append(str("HostSNI(`", if host.len > 0 { host } else { "*" }, "`)"));
        } else {
            if host.len > 0 { rule.append(str("Host(`", host, "`) && ")); }
            if route.method.len > 0 { rule.append(str("Method(`", span_slice(snapshot.buf, route.method), "`) && ")); }
            let path = span_slice(snapshot.buf, route.path);
            if route.exact { rule.append(str("Path(`", path, "`)")); }
            else if bytes_eq(kind, "GRPCRoute") { rule.append(str("PathPrefix(`", path, "`)")); }
            else { kube_path_prefix(path, rule); }
        }
        write_acl_quoted_str(out, rule);
        if route.section.len > 0 {
            out.append(" entrypoints = ["); write_acl_quoted_str(out, span_slice(snapshot.buf, route.section)); out.append("]");
        }
        out.append(" service = "); write_acl_quoted_str(out, service_name);
        out.append(" priority = "); format(out, if route.exact { route.priority + 1 } else { route.priority }); out.append(" }\n");
    }
    return true;
}

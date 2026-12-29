namespace kgateway;

import std;
import json;

struct KubernetesRouteBlock {
    name: Span,
    acl: Span,
}

root struct KubernetesOverlay {
    bytes: u8[>..] = [],
    routes: KubernetesRouteBlock[>..] = [],
    config_maps: Span[>..] = [],
}

fn kube_annotation(annotations: json::Node?, name: const u8[:]) -> json::Node? {
    let named = json::member(annotations, str("kgateway.io/", name));
    return if named { named } else { json::member(annotations, str("a3s-gateway.io/", name)) };
}

fn kube_overlay_put(overlay: KubernetesOverlay&, name: const u8[:], body: const u8[:]) -> bool {
    for i in overlay.routes.len {
        if bytes_eq(span_slice(overlay.bytes, overlay.routes[i].name), name) {
            // Duplicate list entries are harmless. Conflicting resources must
            // reject the candidate instead of silently replacing a live route.
            return bytes_eq(span_slice(overlay.bytes, overlay.routes[i].acl), body);
        }
    }
    let name_span = arena_push(overlay.bytes, name);
    let body_span = arena_push(overlay.bytes, body);
    overlay.routes.push(KubernetesRouteBlock { name: name_span, acl: body_span });
    return true;
}

fn kube_acl_list(items: json::Node?, objects: bool, out: u8[>..]&) -> bool {
    out.push('[');
    if items {
        if !platform_array(items) { return false; }
        var item = items.first;
        var first = true;
        while item {
            let node = if objects { json::member(item, "name") } else { item };
            let name, valid = json::as_string(node);
            if !valid || name.len == 0 { return false; }
            if !first { out.push(' '); }
            first = false;
            write_acl_quoted_str(out, name);
            item .= item.next;
        }
    }
    out.push(']');
    return true;
}

fn kube_backend(ns: const u8[:], service: const u8[:], port: i64, weight: i64, out: u8[>..]&) -> bool {
    if !kube_dns_name(service, false) || port < 1 || port > 65535 || weight < 0 || weight > 4294967295 {
        return false;
    }
    var url: u8[>..] = [];
    url.append(str("http://", service, ".", ns, ".svc.cluster.local:"));
    format(url, port);
    out.append("{ url = ");
    write_acl_quoted_str(out, url);
    out.append(" weight = ");
    format(out, weight);
    out.append(" }");
    return true;
}

fn kube_render_service(
    name: const u8[:], strategy: const u8[:], targets: const u8[:], timeout: const u8[:], out: u8[>..]&,
) {
    out.append("services ");
    write_acl_quoted_str(out, name);
    out.append(" { load_balancer { strategy = ");
    write_acl_quoted_str(out, strategy);
    if timeout.len > 0 {
        out.append(" request_timeout = ");
        write_acl_quoted_str(out, timeout);
    }
    out.append(" servers = [");
    out.append(targets);
    out.append("] } }\n");
}

fn kube_render_http_route(
    name: const u8[:], rule: const u8[:], priority: i64, entrypoints: const u8[:], middlewares: const u8[:], out: u8[>..]&,
) {
    out.append("routers ");
    write_acl_quoted_str(out, name);
    out.append(" { rule = ");
    write_acl_quoted_str(out, rule);
    out.append(" service = ");
    write_acl_quoted_str(out, name);
    out.append(" priority = ");
    format(out, priority);
    out.append(" entrypoints = ");
    out.append(entrypoints);
    out.append(" middlewares = ");
    out.append(middlewares);
    out.append(" }\n");
}

// Both HTTPRoute PathPrefix and Ingress Prefix match whole path elements.
// A trailing slash on the configured prefix does not require one on requests.
fn kube_path_prefix(path: const u8[:], out: u8[>..]&) {
    if path.len <= 1 { out.append("PathPrefix(`/`)"); return; }
    let base = if ends_with(path, "/") { path[..path.len - 1] } else { path };
    out.append(str("(Path(`", base, "`) || PathPrefix(`", base, "/`))"));
}

fn kube_ingress_rule(host: const u8[:], path: const u8[:], exact: bool, out: u8[>..]&, prefix: bool = false) -> bool {
    if find_byte(host, '`') >= 0 || find_byte(path, '`') >= 0 { return false; }
    if host.len > 0 {
        out.append(str("Host(`", host, "`)"));
    }
    if path.len > 0 && (exact || !bytes_eq(path, "/")) {
        if !starts_with(path, "/") { return false; }
        if out.len > 0 { out.append(" && "); }
        if prefix { kube_path_prefix(path, out); }
        else { out.append(str(if exact { "Path(`" } else { "PathPrefix(`" }, path, "`)")); }
    }
    if out.len == 0 { out.append("PathPrefix(`/`)"); }
    return true;
}

fn kube_ingress_path(
    cfg: GatewayConfig&, ns: const u8[:], ingress: const u8[:], host: const u8[:], annotations: json::Node?,
    path: json::Node?, overlay: KubernetesOverlay&, index: i64,
) -> bool {
    let backend = json::member(json::member(path, "backend"), "service");
    let service = managed_control_string(backend, "name");
    let port, numbered = json::as_i64(json::member(json::member(backend, "port"), "number"));
    if !numbered { return false; }
    let protocol, specified = json::as_string(kube_annotation(annotations, "protocol"));
    if specified && !bytes_eq(protocol, "http") && !bytes_eq(protocol, "tcp") && !bytes_eq(protocol, "udp") { return false; }
    var name: u8[>..] = [];
    name.append(if bytes_eq(ingress, service) { str(ns, "-", ingress) } else { str(ns, "-", ingress, "-", service) });
    // Underscores cannot occur in Kubernetes DNS names. Preserve the first
    // service name for existing static overrides and isolate generated IDs.
    if index > 0 { name.append("_path_"); format(name, index); }
    var servers: u8[>..] = [];
    if !kube_backend(ns, service, port, 1, servers) { return false; }
    var strategy: u8[>..] = [];
    var error: u8[>..] = [];
    let strategy_value, strat = json::as_string(kube_annotation(annotations, "strategy"));
    if !docker_parse_strategy(strategy_value, strat, strategy, error) { return false; }
    let timeout_field = kube_annotation(annotations, "request-timeout");
    let timeout, timeout_set = json::as_string(timeout_field);
    var validated_timeout: i64 = 0;
    if timeout_field && (!timeout_set || !service_timeout_value(timeout, validated_timeout)) { return false; }
    var body: u8[>..] = [];
    if find_service_index(cfg, name) < 0 { kube_render_service(name, strategy, servers, timeout, body); }
    if bytes_eq(protocol, "tcp") || bytes_eq(protocol, "udp") {
        let listen, found = json::as_string(kube_annotation(annotations, "listen"));
        if !found || listen.len == 0 { return false; }
        render_provider_listener(cfg, name, protocol, listen, body);
    } else if find_router_index(cfg, name) < 0 {
        var priority: i64 = 0;
        let requested, priority_set = json::as_string(kube_annotation(annotations, "priority"));
        if !docker_parse_priority(requested, priority_set, priority, error) { return false; }
        let kind = managed_control_string(path, "pathType");
        var rule: u8[>..] = [];
        let exact = bytes_eq(kind, "Exact");
        let prefix = bytes_eq(kind, "Prefix");
        let value = managed_control_string(path, "path");
        if (exact || prefix) && value.len == 0 { return false; }
        if !kube_ingress_rule(host, value, exact, rule, prefix) { return false; }
        if exact && !priority_set { priority++; }
        var entrypoints: u8[>..] = [];
        var middlewares: u8[>..] = [];
        let eps, _ = json::as_string(kube_annotation(annotations, "entrypoints"));
        let mws, _ = json::as_string(kube_annotation(annotations, "middlewares"));
        docker_emit_csv_acl_list(eps, entrypoints);
        docker_emit_csv_acl_list(mws, middlewares);
        kube_render_http_route(name, rule, priority, entrypoints, middlewares, body);
    }
    return kube_overlay_put(overlay, name, body);
}

fn kube_ingress(
    cfg: GatewayConfig&, ingress: json::Node?, overlay: KubernetesOverlay&,
) -> bool {
    let metadata = json::member(ingress, "metadata");
    let name = managed_control_string(metadata, "name");
    let scope = managed_control_string(metadata, "namespace");
    let ns = if scope.len == 0 { "default" } else { scope };
    let annotations = json::member(metadata, "annotations");
    let rules = json::member(json::member(ingress, "spec"), "rules");
    if !kube_dns_name(ns, false) || !kube_dns_name(name, true) { return false; }
    if !rules { return true; }
    if !platform_array(rules) { return false; }
    var index: i64 = 0;
    var rule = rules.first;
    while rule {
        let host = managed_control_string(rule, "host");
        let paths = json::member(json::member(rule, "http"), "paths");
        if paths {
            if !platform_array(paths) { return false; }
            var path = paths.first;
            while path {
                if !kube_ingress_path(cfg, ns, name, host, annotations, path, overlay, index) { return false; }
                index++;
                path .= path.next;
            }
        }
        rule .= rule.next;
    }
    return true;
}

fn kube_ingress_route(
    cfg: GatewayConfig&, resource: json::Node?, overlay: KubernetesOverlay&,
) -> bool {
    let name = managed_control_string(resource, "name");
    let scope = managed_control_string(resource, "namespace");
    let ns = if scope.len == 0 { "default" } else { scope };
    let spec = json::member(resource, "spec");
    let routes = json::member(spec, "routes");
    if !kube_dns_name(ns, false) || !kube_dns_name(name, true) || !platform_object(spec) { return false; }
    if !routes { return true; }
    if !platform_array(routes) { return false; }
    var entrypoints: u8[>..] = [];
    if !kube_acl_list(json::member(spec, "entrypoints"), false, entrypoints) { return false; }
    var route = routes.first;
    var index = 0;
    while route {
        let services = json::member(route, "services");
        let rule = managed_control_string(route, "match");
        if !services || !platform_array(services) || !services.first || rule.len == 0 { return false; }
        var service = services.first;
        let first_name = managed_control_string(service, "name");
        var service_name: u8[>..] = [];
        service_name.append(str(ns, "-", name, "-"));
        if service && !service.next && index == 0 { service_name.append(first_name); }
        else { service_name.append("_route_"); format(service_name, index); }
        let strategy_value, strat = json::as_string(json::member(service, "strategy"));
        var strategy: u8[>..] = [];
        var problem: u8[>..] = [];
        if !docker_parse_strategy(strategy_value, strat, strategy, problem) { return false; }
        var targets: u8[>..] = [];
        var count = 0;
        while service {
            if count >= 16 { return false; }
            if count > 0 { targets.append(", "); }
            let port, numbered = json::as_i64(json::member(service, "port"));
            let weight, weighted = json::as_i64(json::member(service, "weight"));
            if !kube_backend(ns, managed_control_string(service, "name"), if numbered && port != 0 { port } else { 80 },
                if weighted { weight } else { 1 }, targets) { return false; }
            service .= service.next;
            count++;
        }
        let priority, _ = json::as_i64(json::member(route, "priority"));
        var middlewares: u8[>..] = [];
        if priority < -2147483648 || priority > 2147483647 ||
            !kube_acl_list(json::member(route, "middlewares"), true, middlewares) { return false; }
        var body: u8[>..] = [];
        if find_service_index(cfg, service_name) < 0 { kube_render_service(service_name, strategy, targets, "", body); }
        if find_router_index(cfg, service_name) < 0 {
            kube_render_http_route(service_name, rule, priority, entrypoints, middlewares, body);
        }
        if !kube_overlay_put(overlay, service_name, body) { return false; }
        route .= route.next;
        index++;
    }
    return true;
}

fn kube_ingress_configmap(cfg: GatewayConfig&, item: json::Node?, overlay: KubernetesOverlay&) -> bool {
    let meta = json::member(item, "metadata");
    let name = managed_control_string(meta, "name");
    let ns = managed_control_string(meta, "namespace");
    if !kube_dns_name(name, true) || !kube_dns_name(ns, false) { return false; }
    let identity = str(ns, "/", name);
    for known in overlay.config_maps {
        if bytes_eq(span_slice(overlay.bytes, known), identity) { return true; }
    }
    let document = managed_control_string(json::member(item, "data"), "spec");
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let resource, _ = json::parse(document, doc, strings);
    if !resource || !kube_ingress_route(cfg, resource, overlay) { return false; }
    overlay.config_maps.push(arena_push(overlay.bytes, identity));
    return true;
}

fn kube_query_encode(input: const u8[:], out: u8[>..]&) {
    let hex = "0123456789ABCDEF";
    for c in input {
        if is_ascii_alnum(c) || c == '-' || c == '_' || c == '.' || c == '~' { out.push(c); }
        else { out.push('%'); out.push(hex[c >> 4]); out.push(hex[c & 15]); }
    }
}

fn kube_ingress_page(
    cfg: GatewayConfig&, client: KubernetesClient&, path: const u8[:], maps: bool,
    next: u8[>..]&, overlay: KubernetesOverlay&,
) -> bool {
    var response = HttpMessage { .. };
    if !kube_request(client, "GET", path, "", 10000, response) || response.status_code != 200 ||
        response.body.len > 8 * 1024 * 1024 { return false; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let listing, _ = json::parse(msg_str(response, response.body), doc, strings);
    let items = json::member(listing, "items");
    if !items || !platform_array(items) { return false; }
    var item = items.first;
    while item {
        let valid = if maps { kube_ingress_configmap(cfg, item, overlay) } else { kube_ingress(cfg, item, overlay) };
        if !valid { return false; }
        item .= item.next;
    }
    next.append(managed_control_string(json::member(listing, "metadata"), "continue"));
    return next.len <= 4096;
}

fn kube_ingress_list(
    cfg: GatewayConfig&, client: KubernetesClient&, maps: bool, selector: const u8[:], overlay: KubernetesOverlay&,
) -> bool {
    let ns = cfg_str(cfg, cfg.kubernetes_namespace);
    var url: u8[>..] = [];
    url.append(if maps { "/api/v1" } else { "/apis/networking.k8s.io/v1" });
    if ns.len > 0 { url.append(str("/namespaces/", ns)); }
    url.append(if maps { "/configmaps?limit=128" } else { "/ingresses?limit=128" });
    if selector.len > 0 {
        url.append("&labelSelector=");
        kube_query_encode(selector, url);
    }
    var page_token: u8[>..] = [];
    for _ in 256 {
        var path: u8[>..] = [];
        path.append(url);
        if page_token.len > 0 {
            path.append("&continue=");
            kube_query_encode(page_token, path);
        }
        var next: u8[>..] = [];
        if !kube_ingress_page(cfg, client, path, maps, next, overlay) ||
            overlay.bytes.len > 8 * 1024 * 1024 || overlay.routes.len > 32768 { return false; }
        if next.len == 0 { return true; }
        if bytes_eq(page_token, next) { return false; }
        page_token.clear();
        page_token.append(next);
    }
    return false;
}


fn kube_gateway_api_page(
    cfg: GatewayConfig&, client: KubernetesClient&, path: const u8[:], kind: const u8[:],
    next: u8[>..]&, snapshot: GatewayApiSnapshot&, err: u8[>..]&, initial: bool,
) -> bool {
    var response = HttpMessage { .. };
    if !kube_request(client, "GET", path, "", 10000, response) { return false; }
    if initial && response.status_code == 404 && !bytes_eq(kind, "HTTPRoute") { return true; }
    if response.status_code != 200 ||
        response.body.len > 8 * 1024 * 1024 { return false; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let listing, _ = json::parse(msg_str(response, response.body), doc, strings);
    let list_meta = json::member(listing, "metadata");
    let resource_version = managed_control_string(list_meta, "resourceVersion");
    if resource_version.len == 0 || !gateway_api_snapshot_observe_resource_version(snapshot, resource_version) {
        err.append("Gateway API list has missing or stale resourceVersion");
        return false;
    }
    let items = json::member(listing, "items");
    if !items || !platform_array(items) { return false; }
    var item = items.first;
    while item {
        if !gateway_api_route_from_json(item, kind, snapshot, err) { return false; }
        item .= item.next;
    }
    next.append(managed_control_string(json::member(listing, "metadata"), "continue"));
    return next.len <= 4096;
}

fn kube_gateway_api_list(
    cfg: GatewayConfig&, client: KubernetesClient&, kind: const u8[:], plural: const u8[:],
    snapshot: GatewayApiSnapshot&, err: u8[>..]&,
) -> bool {
    let ns = cfg_str(cfg, cfg.kubernetes_namespace);
    var url: u8[>..] = [];
    // A resource version only orders pages within this resource kind.
    snapshot.resource_version = Span { .. };
    url.append("/apis/gateway.networking.k8s.io/v1");
    if bytes_eq(kind, "TCPRoute") || bytes_eq(kind, "TLSRoute") { url.append("alpha2"); }
    if ns.len > 0 { url.append(str("/namespaces/", ns)); }
    url.append(str("/", plural, "?limit=128"));
    var page_token: u8[>..] = [];
    for _ in 256 {
        var path: u8[>..] = []; path.append(url);
        if page_token.len > 0 { path.append("&continue="); kube_query_encode(page_token, path); }
        var next: u8[>..] = [];
        if !kube_gateway_api_page(cfg, client, path, kind, next, snapshot, err, page_token.len == 0) { return false; }
        if next.len == 0 { return true; }
        if bytes_eq(page_token, next) { return false; }
        page_token.clear(); page_token.append(next);
    }
    return false;
}

fn kube_gateway_api_reference_grant_page(
    client: KubernetesClient&, path: const u8[:], next: u8[>..]&, snapshot: GatewayApiSnapshot&, err: u8[>..]&,
) -> bool requires path.len <= 4096 {
    var response = HttpMessage { .. };
    if !kube_request(client, "GET", path, "", 10000, response) || response.status_code != 200 ||
        response.body.len > 8 * 1024 * 1024 { return false; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let listing, _ = json::parse(msg_str(response, response.body), doc, strings);
    let list_meta = json::member(listing, "metadata");
    let resource_version = managed_control_string(list_meta, "resourceVersion");
    if resource_version.len == 0 ||
        !gateway_api_snapshot_observe_reference_resource_version(snapshot, resource_version) {
        err.append("ReferenceGrant list has missing or stale resourceVersion");
        return false;
    }
    let items = json::member(listing, "items");
    if !items || !platform_array(items) { return false; }
    var item = items.first;
    while item {
        if !gateway_api_reference_grant_from_json(item, snapshot, err) { return false; }
        item .= item.next;
    }
    next.append(managed_control_string(list_meta, "continue"));
    return next.len <= 4096;
}

fn kube_gateway_api_reference_grant_list(
    client: KubernetesClient&, snapshot: GatewayApiSnapshot&, err: u8[>..]&,
) -> bool {
    // ReferenceGrant is namespaced. A cluster-scoped list is required so a
    // route can safely reference a Service in another namespace.
    let url = "/apis/gateway.networking.k8s.io/v1beta1/referencegrants?limit=128";
    var page_token: u8[>..] = [];
    for _ in 256 {
        var path: u8[>..] = [];
        path.append(url);
        if page_token.len > 0 { path.append("&continue="); kube_query_encode(page_token, path); }
        var next: u8[>..] = [];
        if !kube_gateway_api_reference_grant_page(client, path, next, snapshot, err) { return false; }
        if next.len == 0 { return true; }
        if bytes_eq(page_token, next) { return false; }
        page_token.clear();
        page_token.append(next);
    }
    return false;
}

fn kube_ingress_poll(cfg: GatewayConfig&, client: KubernetesClient&, out: u8[>..]&) -> bool {
    var overlay = KubernetesOverlay { .. };
    if !kube_ingress_list(cfg, client, false, cfg_str(cfg, cfg.kubernetes_label_selector), overlay) { return false; }
    if cfg.kubernetes_ingress_route_crd &&
        (!kube_ingress_list(cfg, client, true, "kgateway.io/type=ingressroute", overlay) ||
         !kube_ingress_list(cfg, client, true, "a3s-gateway.io/type=ingressroute", overlay)) { return false; }
    var gateway_api = GatewayApiSnapshot { .. };
    var gateway_err: u8[>..] = [];
    if cfg.kubernetes_gateway_api {
        if !kube_gateway_api_list(cfg, client, "HTTPRoute", "httproutes", gateway_api, gateway_err) ||
            !kube_gateway_api_list(cfg, client, "GRPCRoute", "grpcroutes", gateway_api, gateway_err) ||
            !kube_gateway_api_list(cfg, client, "TCPRoute", "tcproutes", gateway_api, gateway_err) ||
            !kube_gateway_api_list(cfg, client, "TLSRoute", "tlsroutes", gateway_api, gateway_err) ||
            (gateway_api_snapshot_has_cross_namespace_backend_refs(gateway_api) &&
                !kube_gateway_api_reference_grant_list(client, gateway_api, gateway_err)) ||
            !gateway_api_snapshot_validate_backend_refs(gateway_api, gateway_err) {
            return false;
        }
    }
    for route in overlay.routes { out.append(span_slice(overlay.bytes, route.acl)); }
    if cfg.kubernetes_gateway_api && !gateway_api_snapshot_render(gateway_api, out) { return false; }
    return true;
}

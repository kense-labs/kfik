namespace kgateway;

import std;

// This importer intentionally accepts a bounded static Traefik subset. Dynamic
// providers and fields outside this subset fail closed so an operator cannot
// mistake a partial migration for an equivalent configuration.
fn traefik_trim_value(value: const u8[:], out: u8[>..]&) {
    out.clear();
    let v = trim_ascii(value);
    if v.len >= 2 && ((v[0] == '"' && v[v.len - 1] == '"') ||
        (v[0] == '\'' && v[v.len - 1] == '\'') ||
        (v[0] == '`' && v[v.len - 1] == '`')) {
        out.append(v[1..v.len - 1]);
    } else {
        var end = v.len;
        while end > 0 && (v[end - 1] == ',' || v[end - 1] == ';') { end--; }
        out.append(v[..end]);
    }
}

fn traefik_indent(line: const u8[:]) -> i64 {
    var n: i64 = 0;
    while n < line.len && (line[n] == ' ' || line[n] == '\t') { n++; }
    return n;
}

fn traefik_assignment(line: const u8[:], key: u8[>..]&, value: u8[>..]&) -> bool {
    let body = trim_ascii(line);
    if body.len == 0 || body[0] == '#' || body[0] == '[' || body[0] == '-' { return false; }
    var delimiter: i64 = find_byte(body, ':', 0);
    let equal = find_byte(body, '=', 0);
    if delimiter < 0 || (equal >= 0 && equal < delimiter) { delimiter = equal; }
    if delimiter <= 0 { return false; }
    key.clear(); value.clear();
    key.append(trim_ascii(body[..delimiter]));
    traefik_trim_value(body[delimiter + 1..], value);
    return key.len > 0;
}

fn traefik_section(line: const u8[:], section: u8[>..]&) -> bool {
    let body = trim_ascii(line);
    if body.len < 3 || body[0] != '[' || body[body.len - 1] != ']' { return false; }
    section.clear(); section.append(body[1..body.len - 1]);
    return true;
}

fn traefik_section_part(section: const u8[:], index: i64, out: u8[>..]&) -> bool {
    var start: i64 = 0;
    var part: i64 = 0;
    var p: i64 = 0;
    while p <= section.len {
        if p == section.len || section[p] == '.' {
            if part == index { out.clear(); out.append(section[start..p]); return out.len > 0; }
            part++; start = p + 1;
        }
        p++;
    }
    return false;
}

fn traefik_emit_router(
    name: const u8[:], rule: const u8[:], service: const u8[:], middleware: const u8[:],
    tls: bool, priority: const u8[:], out: u8[>..]&, report: u8[>..]&,
) -> bool requires name.len <= 63 && rule.len <= 4096 && service.len <= 63 {
    if !valid_identifier(name) || rule.len == 0 || !valid_identifier(service) {
        report.append("blocking traefik mapping: router requires safe name, rule, and service\n");
        return false;
    }
    out.append("routers "); write_acl_quoted_str(out, name); out.append(" { rule = ");
    write_acl_quoted_str(out, rule); out.append(" service = "); write_acl_quoted_str(out, service);
    if middleware.len > 0 {
        out.append(" middlewares = ["); write_acl_quoted_str(out, middleware); out.append("]");
    }
    if tls { out.append(" tls = true"); }
    if priority.len > 0 { out.append(" priority = "); write_acl_quoted_str(out, priority); }
    out.append(" }\n");
    report.append("mapped traefik router "); report.append(name); report.push('\n');
    return true;
}

fn traefik_emit_docker_router(
    name: const u8[:], rule: const u8[:], service: const u8[:], middleware: const u8[:],
    entrypoint: const u8[:], out: u8[>..]&, report: u8[>..]&,
) -> bool requires name.len <= 63 && rule.len <= 4096 && service.len <= 63 {
    if !valid_identifier(name) || rule.len == 0 || !valid_identifier(service) ||
        (entrypoint.len > 0 && !valid_identifier(entrypoint)) {
        report.append("blocking traefik docker mapping: router requires safe name, rule, service, and entrypoint\n");
        return false;
    }
    out.append("routers "); write_acl_quoted_str(out, name); out.append(" { rule = "); write_acl_quoted_str(out, rule);
    out.append(" service = "); write_acl_quoted_str(out, service);
    if middleware.len > 0 { out.append(" middlewares = ["); write_acl_quoted_str(out, middleware); out.append("]"); }
    if entrypoint.len > 0 { out.append(" entrypoints = ["); write_acl_quoted_str(out, entrypoint); out.append("]"); }
    out.append(" }\n"); report.append("mapped traefik docker router "); report.append(name); report.push('\n');
    return true;
}

fn traefik_emit_service(
    name: const u8[:], url: const u8[:], out: u8[>..]&, report: u8[>..]&,
) -> bool requires name.len <= 63 && url.len <= 2048 {
    if !valid_identifier(name) || (!starts_with(url, "http://") && !starts_with(url, "https://")) {
        report.append("blocking traefik mapping: service requires safe name and http(s) url\n");
        return false;
    }
    out.append("services "); write_acl_quoted_str(out, name);
    out.append(" { load_balancer { servers = ["); write_acl_quoted_str(out, url);
    out.append("] } }\n");
    report.append("mapped traefik service "); report.append(name); report.push('\n');
    return true;
}

fn traefik_emit_middleware(
    name: const u8[:], kind: const u8[:], value: const u8[:], out: u8[>..]&, report: u8[>..]&,
) -> bool requires name.len <= 63 && value.len <= 2048 {
    if !valid_identifier(name) || (kind.len == 0 && value.len == 0) {
        report.append("blocking traefik mapping: middleware requires safe name and type\n");
        return false;
    }
    out.append("middlewares "); write_acl_quoted_str(out, name); out.append(" { kind = ");
    write_acl_quoted_str(out, kind);
    if value.len > 0 {
        if bytes_eq(kind, "strip_prefix") { out.append(" prefix = "); }
        else if bytes_eq(kind, "basic_auth") { out.append(" credentials = "); }
        else if bytes_eq(kind, "headers") { out.append(" header_value = "); }
        else { report.append("blocking traefik mapping: unsupported middleware value\n"); return false; }
        write_acl_quoted_str(out, value);
    }
    out.append(" }\n"); report.append("mapped traefik middleware "); report.append(name); report.push('\n');
    return true;
}

fn traefik_flush_current(
    mode: i64, name: const u8[:], rule: const u8[:], service: const u8[:], middleware: const u8[:],
    tls: bool, priority: const u8[:], url: const u8[:], middleware_kind: const u8[:], middleware_value: const u8[:],
    out: u8[>..]&, report: u8[>..]&,
) -> bool {
    if name.len == 0 { return true; }
    if mode == 1 { return traefik_emit_router(name, rule, service, middleware, tls, priority, out, report); }
    if mode == 2 { return traefik_emit_service(name, url, out, report); }
    if mode == 3 { return traefik_emit_middleware(name, middleware_kind, middleware_value, out, report); }
    return true;
}

// Each router, service, and middleware must start with an independent state
// envelope. This prevents omitted fields from inheriting the previous object.
fn traefik_reset_current_state(
    rule: u8[>..]&, service: u8[>..]&, middleware: u8[>..]&, tls: bool&,
    priority: u8[>..]&, url: u8[>..]&, middleware_kind: u8[>..]&, middleware_value: u8[>..]&,
) requires true {
    rule.clear();
    service.clear();
    middleware.clear();
    tls = false;
    priority.clear();
    url.clear();
    middleware_kind.clear();
    middleware_value.clear();
}

fn migration_traefik_import(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires text.len <= 1048576
{
    out.clear(); report.clear();
    var mode: i64 = 0; // 1 routers, 2 services, 3 middlewares, 4 tls
    var submode: i64 = 0;
    var current_name: u8[>..] = [];
    var rule: u8[>..] = [];
    var service: u8[>..] = [];
    var middleware: u8[>..] = [];
    var tls = false;
    var priority: u8[>..] = [];
    var url: u8[>..] = [];
    var middleware_kind: u8[>..] = [];
    var middleware_value: u8[>..] = [];
    var produced = false;

    var pos: i64 = 0;
    while pos <= text.len {
        let end0 = find_byte(text, '\n', pos);
        let end = if end0 < 0 { text.len } else { end0 };
        let raw = text[pos..end];
        let body = trim_ascii(raw);
        if body.len > 0 && body[0] != '#' {
            var section: u8[>..] = [];
            if traefik_section(body, section) {
                if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
                var p0: u8[>..] = []; var p1: u8[>..] = []; var p2: u8[>..] = []; var p3: u8[>..] = [];
                if traefik_section_part(section, 0, p0) && bytes_eq(p0, "http") {
                    if !traefik_section_part(section, 2, p2) {
                        report.append("blocking traefik mapping: object section requires a name\n");
                        return false;
                    }
                    if traefik_section_part(section, 1, p1) && bytes_eq(p1, "routers") {
                        mode = 1;
                    } else if traefik_section_part(section, 1, p1) && bytes_eq(p1, "services") {
                        mode = 2;
                    } else if traefik_section_part(section, 1, p1) && bytes_eq(p1, "middlewares") {
                        mode = 3;
                    } else { report.append("blocking traefik mapping: unsupported TOML section\n"); return false; }
                    traefik_reset_current_state(rule, service, middleware, tls, priority, url, middleware_kind, middleware_value);
                    current_name.clear();
                    current_name.append(p2);
                    if traefik_section_part(section, 3, p3) && !bytes_eq(p3, "loadBalancer") && !bytes_eq(p3, "servers") &&
                        !bytes_eq(p3, "stripPrefix") && !bytes_eq(p3, "basicAuth") && !bytes_eq(p3, "headers") { return false; }
                    if mode == 3 && traefik_section_part(section, 3, p3) {
                        if bytes_eq(p3, "stripPrefix") { middleware_kind.clear(); middleware_kind.append("strip_prefix"); }
                        else if bytes_eq(p3, "basicAuth") { middleware_kind.clear(); middleware_kind.append("basic_auth"); }
                        else if bytes_eq(p3, "headers") { middleware_kind.clear(); middleware_kind.append("headers"); }
                    }
                } else if traefik_section_part(section, 0, p0) && bytes_eq(p0, "tls") { mode = 4; }
                else { report.append("blocking traefik mapping: unsupported TOML section\n"); return false; }
            } else {
                var key: u8[>..] = []; var value: u8[>..] = [];
                if body[0] == '-' {
                    let item = trim_ascii(body[1..]);
                    if starts_with(item, "url:") {
                        if url.len > 0 { report.append("blocking traefik mapping: multiple service URLs are unsupported\n"); return false; }
                        traefik_trim_value(item[4..], url);
                    }
                    else if mode == 1 { traefik_trim_value(item, middleware); }
                    else if mode == 3 && bytes_eq(middleware_kind, "basic_auth") { traefik_trim_value(item, middleware_value); }
                    else if item.len > 0 { report.append("blocking traefik mapping: unsupported list item\n"); return false; }
                } else if !traefik_assignment(body, key, value) {
                    report.append("blocking traefik mapping: malformed directive\n"); return false;
                } else if bytes_eq(key, "http") { mode = 0; }
                else if bytes_eq(key, "routers") && value.len == 0 { if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; } current_name.clear(); traefik_reset_current_state(rule, service, middleware, tls, priority, url, middleware_kind, middleware_value); mode = 1; submode = 0; }
                else if bytes_eq(key, "services") && value.len == 0 { if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; } current_name.clear(); traefik_reset_current_state(rule, service, middleware, tls, priority, url, middleware_kind, middleware_value); mode = 2; submode = 0; }
                else if bytes_eq(key, "middlewares") && value.len == 0 { if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; } current_name.clear(); traefik_reset_current_state(rule, service, middleware, tls, priority, url, middleware_kind, middleware_value); mode = 3; submode = 0; }
                else if mode == 1 && bytes_eq(key, "tls") && value.len > 0 { if !bytes_eq(value, "true") && !bytes_eq(value, "false") { return false; } tls = bytes_eq(value, "true"); }
                else if bytes_eq(key, "tls") && value.len == 0 {
                    if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
                    current_name.clear();
                    traefik_reset_current_state(rule, service, middleware, tls, priority, url, middleware_kind, middleware_value);
                    mode = 4;
                    tls = true;
                }
                else if mode == 1 && value.len == 0 && valid_identifier(key) {
                    if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
                    current_name.clear(); current_name.append(key);
                    traefik_reset_current_state(rule, service, middleware, tls, priority, url, middleware_kind, middleware_value);
                } else if mode == 2 && (bytes_eq(key, "loadBalancer") || bytes_eq(key, "servers")) {
                    submode = if bytes_eq(key, "loadBalancer") { 1 } else { 2 };
                } else if mode == 2 && value.len == 0 && valid_identifier(key) {
                    if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
                    current_name.clear(); current_name.append(key);
                    traefik_reset_current_state(rule, service, middleware, tls, priority, url, middleware_kind, middleware_value);
                } else if mode == 3 && (bytes_eq(key, "stripPrefix") || bytes_eq(key, "basicAuth") || bytes_eq(key, "headers")) {
                    if bytes_eq(key, "stripPrefix") { middleware_kind.clear(); middleware_kind.append("strip_prefix"); }
                    else if bytes_eq(key, "basicAuth") { middleware_kind.clear(); middleware_kind.append("basic_auth"); }
                    else { middleware_kind.clear(); middleware_kind.append("headers"); }
                } else if mode == 3 && value.len == 0 && valid_identifier(key) &&
                    !bytes_eq(key, "stripPrefix") && !bytes_eq(key, "basicAuth") && !bytes_eq(key, "headers") &&
                    !bytes_eq(key, "customRequestHeaders") && !bytes_eq(key, "customResponseHeaders") {
                    if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
                    current_name.clear(); current_name.append(key);
                    traefik_reset_current_state(rule, service, middleware, tls, priority, url, middleware_kind, middleware_value);
                } else if mode == 1 && bytes_eq(key, "rule") { rule.clear(); rule.append(value); }
                else if mode == 1 && bytes_eq(key, "service") { service.clear(); service.append(value); }
                else if mode == 1 && bytes_eq(key, "middlewares") { middleware.clear(); middleware.append(value); }
                else if mode == 1 && bytes_eq(key, "priority") { priority.clear(); priority.append(value); }
                else if mode == 2 && bytes_eq(key, "url") {
                        if url.len > 0 { report.append("blocking traefik mapping: multiple service URLs are unsupported\n"); return false; }
                        url.append(value);
                    }
                else if mode == 3 && bytes_eq(key, "stripPrefix") { middleware_kind.clear(); middleware_kind.append("strip_prefix"); }
                else if mode == 3 && bytes_eq(key, "prefixes") { middleware_value.clear(); middleware_value.append(value); }
                else if mode == 3 && bytes_eq(key, "basicAuth") { middleware_kind.clear(); middleware_kind.append("basic_auth"); }
                else if mode == 3 && bytes_eq(key, "users") { middleware_value.clear(); middleware_value.append(value); }
                else if mode == 3 && bytes_eq(key, "headers") { middleware_kind.clear(); middleware_kind.append("headers"); }
                else if mode == 3 && (bytes_eq(key, "customRequestHeaders") || bytes_eq(key, "customResponseHeaders")) { middleware_value.clear(); middleware_value.append(value); }
                else if mode == 4 && (bytes_eq(key, "options") || bytes_eq(key, "certificates") || bytes_eq(key, "stores") || bytes_eq(key, "defaultCertificate")) { tls = true; }
                else { report.append("blocking traefik mapping: unsupported directive "); report.append(key); report.push('\n'); return false; }
            }
        }
        if end == text.len { break; }
        pos = end + 1;
    }
    if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
    produced = out.len > 0;
    if !produced { report.append("blocking traefik mapping: no supported routers, services, or middlewares\n"); return false; }
    return true;
}

// Import one bounded Docker-label graph. A container may define one router,
// one service, one strip-prefix middleware and one entrypoint in this subset.
// Ambiguous or unknown labels fail closed instead of silently dropping them.
fn migration_traefik_docker_labels(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires text.len <= 1048576
{
    out.clear(); report.clear();
    var router_name: u8[>..] = [];
    var router_rule: u8[>..] = [];
    var router_service: u8[>..] = [];
    var router_middleware: u8[>..] = [];
    var router_entrypoint: u8[>..] = [];
    var service_name: u8[>..] = [];
    var service_port: u8[>..] = [];
    var middleware_name: u8[>..] = [];
    var strip_prefix: u8[>..] = [];
    var entrypoint_name: u8[>..] = [];
    var entrypoint_address: u8[>..] = [];
    var pos: i64 = 0;
    while pos <= text.len {
        let end0 = find_byte(text, '\n', pos);
        let end = if end0 < 0 { text.len } else { end0 };
        let line = trim_ascii(text[pos..end]);
        if line.len > 0 {
            let eq = find_byte(line, '=', 0);
            if eq <= 0 { report.append("blocking traefik docker mapping: expected key=value label\n"); return false; }
            let key = trim_ascii(line[..eq]);
            let value = trim_ascii(line[eq + 1..]);
            var p0: u8[>..] = []; var p1: u8[>..] = []; var p2: u8[>..] = [];
            var p3: u8[>..] = []; var p4: u8[>..] = []; var p5: u8[>..] = [];
            var p6: u8[>..] = [];
            if !traefik_section_part(key, 0, p0) || !bytes_eq(p0, "traefik") {
                report.append("blocking traefik docker mapping: unsupported label namespace\n"); return false;
            }
            if traefik_section_part(key, 1, p1) && bytes_eq(p1, "http") &&
                traefik_section_part(key, 2, p2) && traefik_section_part(key, 3, p3) &&
                traefik_section_part(key, 4, p4) &&
                (bytes_eq(p2, "routers") || bytes_eq(p2, "middlewares")) {
                if bytes_eq(p2, "routers") {
                    if !valid_identifier(p3) { report.append("blocking traefik docker mapping: unsafe router name\n"); return false; }
                    if router_name.len > 0 && !bytes_eq(router_name, p3) { report.append("blocking traefik docker mapping: multiple routers are unsupported\n"); return false; }
                    if router_name.len == 0 { router_name.append(p3); }
                    if bytes_eq(p4, "rule") { router_rule.clear(); router_rule.append(value); }
                    else if bytes_eq(p4, "service") { router_service.clear(); router_service.append(value); }
                    else if bytes_eq(p4, "middlewares") { router_middleware.clear(); router_middleware.append(value); }
                    else if bytes_eq(p4, "entrypoints") { router_entrypoint.clear(); router_entrypoint.append(value); }
                    else { report.append("blocking traefik docker mapping: unsupported router label\n"); return false; }
                } else if bytes_eq(p2, "services") && bytes_eq(p4, "port") &&
                    traefik_section_part(key, 5, p5) && bytes_eq(p3, "loadbalancer") {
                    // This branch is intentionally rejected because the service
                    // name is p3 in the canonical key and loadbalancer is p4.
                    report.append("blocking traefik docker mapping: malformed service label\n"); return false;
                } else if bytes_eq(p2, "middlewares") && bytes_eq(p4, "stripprefix") &&
                    traefik_section_part(key, 5, p5) && bytes_eq(p5, "prefixes") {
                    if middleware_name.len == 0 { middleware_name.append(p3); }
                    strip_prefix.clear(); strip_prefix.append(value);
                } else {
                    // Service and middleware keys are handled below with their
                    // complete segment counts to avoid accepting near misses.
                    report.append("blocking traefik docker mapping: unsupported http label\n"); return false;
                }
            } else if traefik_section_part(key, 1, p1) && bytes_eq(p1, "http") &&
                traefik_section_part(key, 2, p2) && bytes_eq(p2, "services") &&
                traefik_section_part(key, 3, p3) && traefik_section_part(key, 4, p4) &&
                traefik_section_part(key, 5, p5) && traefik_section_part(key, 6, p6) &&
                bytes_eq(p4, "loadbalancer") && bytes_eq(p5, "server") && bytes_eq(p6, "port") {
                if !valid_identifier(p3) { report.append("blocking traefik docker mapping: unsafe service name\n"); return false; }
                if service_name.len > 0 && !bytes_eq(service_name, p3) { report.append("blocking traefik docker mapping: multiple services are unsupported\n"); return false; }
                if service_name.len == 0 { service_name.append(p3); }
                service_port.clear(); service_port.append(value);
            } else if traefik_section_part(key, 1, p1) && bytes_eq(p1, "entrypoints") &&
                traefik_section_part(key, 2, p2) && traefik_section_part(key, 3, p3) {
                if bytes_eq(p3, "address") { entrypoint_name.clear(); entrypoint_name.append(p2); entrypoint_address.clear(); entrypoint_address.append(value); }
                else { report.append("blocking traefik docker mapping: unsupported entrypoint label\n"); return false; }
            } else {
                report.append("blocking traefik docker mapping: unsupported label\n"); return false;
            }
        }
        if end == text.len { break; }
        pos = end + 1;
    }
    if router_name.len == 0 || router_rule.len == 0 || router_service.len == 0 || service_name.len == 0 || service_port.len == 0 {
        report.append("blocking traefik docker mapping: router, service, rule, and port are required\n"); return false;
    }
    let parsed_port, port_ok = parse_uint(service_port);
    if !bytes_eq(router_service, service_name) || !port_ok || parsed_port <= 0 || parsed_port > 65535 {
        report.append("blocking traefik docker mapping: router service or port is invalid\n"); return false;
    }
    if router_middleware.len > 0 && !bytes_eq(router_middleware, middleware_name) {
        report.append("blocking traefik mapping: unresolved middleware reference\n"); return false;
    }
    if router_middleware.len > 0 {
        out.append("middlewares "); write_acl_quoted_str(out, middleware_name); out.append(" { kind = \"strip_prefix\" prefix = ");
        write_acl_quoted_str(out, strip_prefix); out.append(" }\n");
    }
    if entrypoint_name.len > 0 {
        if entrypoint_address.len == 0 || entrypoint_address.len > 128 || entrypoint_address[0] != ':' {
            report.append("blocking traefik docker mapping: entrypoint address is invalid\n"); return false;
        }
        for byte in entrypoint_address {
            if byte == ' ' || byte == '\t' || byte == '"' || byte == '\'' || byte == '\n' || byte == '\r' {
                report.append("blocking traefik docker mapping: entrypoint address is invalid\n"); return false;
            }
        }
        out.append("entrypoints "); write_acl_quoted_str(out, entrypoint_name); out.append(" { address = ");
        write_acl_quoted_str(out, entrypoint_address); out.append(" }\n");
    }
    let service_url = str("http://", service_name, ":", service_port);
    if !traefik_emit_service(service_name, service_url, out, report) { return false; }
    if !traefik_emit_docker_router(router_name, router_rule, router_service, router_middleware, router_entrypoint, out, report) { return false; }
    report.append("mapped traefik docker labels\n");
    return true;
}

// Extract one quoted scalar from the bounded ACL representation emitted by
// the importer above. The converter deliberately consumes only this stable
// representation so unsupported provider features fail closed.
fn traefik_acl_extract_quoted(line: const u8[:], marker: const u8[:], out: u8[>..]&) -> bool
    requires line.len <= 8192 && marker.len > 0
{
    let marker_pos = find_bytes(line, marker);
    if marker_pos < 0 { return false; }
    var start = marker_pos + marker.len;
    if start >= line.len || line[start] != '"' { return false; }
    start++;
    var end = start;
    while end < line.len {
        if line[end] == '"' && (end == start || line[end - 1] != '\\') { break; }
        end++;
    }
    if end >= line.len { return false; }
    out.clear(); out.append(line[start..end]);
    return true;
}

fn traefik_acl_extract_single_server_url(line: const u8[:], out: u8[>..]&) -> bool
    requires line.len <= 8192
{
    let marker = "servers = [";
    let marker_pos = find_bytes(line, marker);
    if marker_pos < 0 { return false; }
    var quote_count: i64 = 0;
    for i in marker_pos + marker.len..line.len {
        if line[i] == '"' { quote_count++; }
    }
    return quote_count == 2 && traefik_acl_extract_quoted(line, marker, out);
}

fn traefik_gateway_rule_parts(
    rule: const u8[:], host: u8[>..]&, path: u8[>..]&,
) -> bool
    requires rule.len <= 4096
{
    let trimmed = trim_ascii(rule);
    let host_prefix = "Host(`";
    let host_pos = find_bytes(trimmed, host_prefix);
    if host_pos != 0 { return false; }
    let host_start = host_prefix.len;
    let host_end = find_byte(trimmed, '`', host_start);
    if host_end < 0 { return false; }
    host.clear(); host.append(trimmed[host_start..host_end]);
    if !gateway_api_hostname_valid(host) { return false; }

    let host_suffix = host_end + 2;
    path.clear(); path.append("/");
    if host_suffix == trimmed.len { return true; }
    let path_prefix = " && PathPrefix(`";
    if host_suffix + path_prefix.len >= trimmed.len || !bytes_eq(trimmed[host_suffix..host_suffix + path_prefix.len], path_prefix) {
        return false;
    }
    let path_start = host_suffix + path_prefix.len;
    let path_end = find_byte(trimmed, '`', path_start);
    if path_end < 0 || path_end + 2 != trimmed.len || trimmed[path_end + 1] != ')' { return false; }
    path.clear(); path.append(trimmed[path_start..path_end]);
    return gateway_api_path_valid(path);
}

fn traefik_emit_gateway_yaml_route(
    router_name: const u8[:], rule: const u8[:], service_name: const u8[:], service_url: const u8[:],
    out: u8[>..]&, report: u8[>..]&,
) -> bool
    requires router_name.len <= 63 && rule.len <= 4096 && service_name.len <= 253 && service_url.len <= 2048
{
    var backend_name: u8[>..] = []; var backend_namespace: u8[>..] = [];
    if !kube_dns_name(router_name, true) || !gateway_api_backend_parts(service_name, backend_name, backend_namespace) {
        report.append("blocking traefik Gateway API mapping: unsafe router or service name\n"); return false;
    }
    var host: u8[>..] = []; var path: u8[>..] = [];
    if !traefik_gateway_rule_parts(rule, host, path) {
        report.append("blocking traefik Gateway API mapping: rule must be Host with optional PathPrefix\n"); return false;
    }
    var backend: u8[>..] = []; var port: i64 = 80;
    if !migration_parse_backend_url(service_url, backend, port) || !bytes_eq(backend, service_name) {
        report.append("blocking traefik Gateway API mapping: service URL does not match backend name\n"); return false;
    }
    out.append("apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: traefik-");
    out.append(router_name); out.append("\n  namespace: default\nspec:\n  parentRefs:\n    - name: public-gateway\n  hostnames:\n    - ");
    write_acl_quoted_str(out, host);
    out.append("\n  rules:\n    - matches:\n        - path:\n            type: PathPrefix\n            value: ");
    write_acl_quoted_str(out, path);
    out.append("\n      backendRefs:\n        - name: "); write_acl_quoted_str(out, backend_name);
    if backend_namespace.len > 0 { out.append("\n          namespace: "); write_acl_quoted_str(out, backend_namespace); }
    out.append("\n          port: "); format(out, port); out.append("\n---\n");
    report.append("mapped traefik Gateway API HTTPRoute "); report.append(router_name); report.push('\n');
    return true;
}

struct TraefikGatewayAclRouter {
    name: Span,
    rule: Span,
    service: Span,
}

struct TraefikGatewayAclService {
    name: Span,
    url: Span,
}

root struct TraefikGatewayAclEntities {
    buf: u8[>..] = [],
    routers: TraefikGatewayAclRouter[>..] = [],
    services: TraefikGatewayAclService[>..] = [],
}

fn migration_traefik_acl_to_gateway_yaml_multi(acl: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires acl.len <= 1048576
{
    out.clear(); report.clear();
    var entities = TraefikGatewayAclEntities { .. };
    var rendered: u8[>..] = [];
    var pos: i64 = 0;
    while pos <= acl.len {
        let end0 = find_byte(acl, '\n', pos); let end = if end0 < 0 { acl.len } else { end0 };
        let line = trim_ascii(acl[pos..end]);
        if line.len > 0 {
            if starts_with(line, "routers ") {
                var router_name: u8[>..] = []; var router_rule: u8[>..] = []; var router_service: u8[>..] = [];
                if !traefik_acl_extract_quoted(line, "routers ", router_name) ||
                    !traefik_acl_extract_quoted(line, "rule = ", router_rule) ||
                    !traefik_acl_extract_quoted(line, "service = ", router_service) {
                    report.append("blocking traefik Gateway API mapping: router requires name, rule, and service\n"); return false;
                }
                if find_bytes(line, "middlewares = ") >= 0 || find_bytes(line, "entrypoints = ") >= 0 {
                    report.append("blocking traefik Gateway API mapping: middleware and entrypoint fields are unsupported\n"); return false;
                }
                if entities.routers.len >= 64 { report.append("blocking traefik Gateway API mapping: too many routers\n"); return false; }
                for existing in entities.routers {
                    if bytes_eq(span_slice(entities.buf, existing.name), router_name) { report.append("blocking traefik Gateway API mapping: duplicate router\n"); return false; }
                }
                entities.routers.push(TraefikGatewayAclRouter {
                    name: arena_push(entities.buf, router_name), rule: arena_push(entities.buf, router_rule),
                    service: arena_push(entities.buf, router_service),
                });
            } else if starts_with(line, "services ") {
                var service_name: u8[>..] = []; var service_url: u8[>..] = [];
                if !traefik_acl_extract_quoted(line, "services ", service_name) ||
                    !traefik_acl_extract_single_server_url(line, service_url) {
                    report.append("blocking traefik Gateway API mapping: service requires name and one server URL\n"); return false;
                }
                if entities.services.len >= 64 { report.append("blocking traefik Gateway API mapping: too many services\n"); return false; }
                for existing in entities.services {
                    if bytes_eq(span_slice(entities.buf, existing.name), service_name) { report.append("blocking traefik Gateway API mapping: duplicate service\n"); return false; }
                }
                entities.services.push(TraefikGatewayAclService {
                    name: arena_push(entities.buf, service_name), url: arena_push(entities.buf, service_url),
                });
            } else if starts_with(line, "middlewares ") || starts_with(line, "entrypoints ") {
                report.append("blocking traefik Gateway API mapping: middleware and entrypoint blocks are unsupported\n"); return false;
            } else {
                report.append("blocking traefik Gateway API mapping: unknown ACL block\n"); return false;
            }
        }
        if end == acl.len { break; }
        pos = end + 1;
    }
    if entities.routers.len == 0 || entities.services.len == 0 { report.append("blocking traefik Gateway API mapping: at least one router and service are required\n"); return false; }
    var order: i64[>..] = [];
    for i in entities.routers.len { order.push(i); }
    for i in order.len {
        var j = i;
        while j > 0 && compare_bytes_lex(
            span_slice(entities.buf, entities.routers[order[j - 1]].name),
            span_slice(entities.buf, entities.routers[order[j]].name),
        ) > 0 {
            let tmp = order[j - 1]; order[j - 1] = order[j]; order[j] = tmp; j--;
        }
    }
    for index in order {
        let router = entities.routers[index];
        let router_service = span_slice(entities.buf, router.service);
        var matched = false;
        for service in entities.services {
            if bytes_eq(router_service, span_slice(entities.buf, service.name)) {
                if matched { report.append("blocking traefik Gateway API mapping: ambiguous service linkage\n"); return false; }
                matched = true;
                if !traefik_emit_gateway_yaml_route(
                    span_slice(entities.buf, router.name), span_slice(entities.buf, router.rule),
                    span_slice(entities.buf, service.name), span_slice(entities.buf, service.url), rendered, report,
                ) { return false; }
            }
        }
        if !matched { report.append("blocking traefik Gateway API mapping: router service linkage is incomplete\n"); return false; }
    }
    out.append(rendered);
    return true;
}

fn migration_traefik_acl_to_gateway_yaml(acl: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires acl.len <= 1048576
{
    return migration_traefik_acl_to_gateway_yaml_multi(acl, out, report);
}

fn migration_traefik_docker_labels_gateway_yaml(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires text.len <= 1048576
{
    var acl: u8[>..] = []; var acl_report: u8[>..] = [];
    if !migration_traefik_docker_labels(text, acl, acl_report) {
        report.clear(); report.append(acl_report); out.clear(); return false;
    }
    return migration_traefik_acl_to_gateway_yaml(acl, out, report);
}

fn traefik_tcp_rule_host(rule: const u8[:], host: u8[>..]&) -> bool
    requires rule.len <= 4096
{
    let prefix = "HostSNI(`";
    if !starts_with(rule, prefix) { return false; }
    let end = find_byte(rule, '`', prefix.len);
    if end < 0 || end + 2 != rule.len || rule[end + 1] != ')' { return false; }
    host.clear(); host.append(rule[prefix.len..end]);
    if bytes_eq(host, "*") { return true; }
    return gateway_api_hostname_valid(host);
}

fn traefik_emit_tcp_gateway_yaml_route(
    router_name: const u8[:], host: const u8[:], service_name: const u8[:], port: i64, tls: bool,
    out: u8[>..]&, report: u8[>..]&,
) -> bool
    requires router_name.len <= 63 && host.len <= 253 && service_name.len <= 63 && port > 0 && port <= 65535
{
    if !kube_dns_name(router_name, true) || !valid_identifier(service_name) ||
        (!bytes_eq(host, "*") && !gateway_api_hostname_valid(host)) {
        report.append("blocking traefik Gateway API TCP mapping: unsafe router, host, or service\n"); return false;
    }
    let kind = if tls { "TLSRoute" } else { "TCPRoute" };
    if !tls && !bytes_eq(host, "*") {
        report.append("blocking traefik Gateway API TCP mapping: non-wildcard HostSNI requires TLSRoute\n"); return false;
    }
    out.append("apiVersion: gateway.networking.k8s.io/v1alpha2\nkind: "); out.append(kind);
    out.append("\nmetadata:\n  name: traefik-"); out.append(router_name);
    out.append("\n  namespace: default\nspec:\n  parentRefs:\n    - name: public-gateway\n      sectionName: ");
    out.append(if tls { "tls" } else { "tcp" });
    if !bytes_eq(host, "*") {
        out.append("\n  hostnames:\n    - "); write_acl_quoted_str(out, host);
    }
    var backend_name: u8[>..] = []; var backend_namespace: u8[>..] = [];
    if !gateway_api_backend_parts(service_name, backend_name, backend_namespace) {
        report.append("blocking traefik Gateway API TCP mapping: backend must be a Service name or <service>.<namespace>.svc.cluster.local\n"); return false;
    }
    out.append("\n  rules:\n    - backendRefs:\n        - name: "); write_acl_quoted_str(out, backend_name);
    if backend_namespace.len > 0 { out.append("\n          namespace: "); write_acl_quoted_str(out, backend_namespace); }
    out.append("\n          port: "); format(out, port); out.append("\n---\n");
    report.append("mapped traefik Gateway API "); report.append(kind); report.append(" ");
    report.append(router_name); report.push('\n');
    return true;
}

fn migration_traefik_tcp_labels_gateway_yaml(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires text.len <= 1048576
{
    out.clear(); report.clear();
    var router_name: u8[>..] = []; var router_rule: u8[>..] = [];
    var router_service: u8[>..] = []; var service_name: u8[>..] = [];
    var service_port: u8[>..] = []; var host: u8[>..] = [];
    var seen_rule = false; var seen_router_service = false; var seen_tls = false; var seen_service_port = false;
    var tls = false; var pos: i64 = 0;
    while pos <= text.len {
        let end0 = find_byte(text, '\n', pos); let end = if end0 < 0 { text.len } else { end0 };
        let line = trim_ascii(text[pos..end]);
        if line.len > 0 {
            let eq = find_byte(line, '=', 0);
            if eq <= 0 { report.append("blocking traefik Gateway API TCP mapping: expected key=value label\n"); return false; }
            let key = trim_ascii(line[..eq]); let value = trim_ascii(line[eq + 1..]);
            var p0: u8[>..] = []; var p1: u8[>..] = []; var p2: u8[>..] = [];
            var p3: u8[>..] = []; var p4: u8[>..] = []; var p5: u8[>..] = [];
            var p6: u8[>..] = [];
            if !traefik_section_part(key, 0, p0) || !bytes_eq(p0, "traefik") ||
                !traefik_section_part(key, 1, p1) || !bytes_eq(p1, "tcp") {
                report.append("blocking traefik Gateway API TCP mapping: unsupported label namespace\n"); return false;
            }
            if traefik_section_part(key, 2, p2) && bytes_eq(p2, "routers") &&
                traefik_section_part(key, 3, p3) && traefik_section_part(key, 4, p4) &&
                !traefik_section_part(key, 5, p5) {
                if !valid_identifier(p3) { report.append("blocking traefik Gateway API TCP mapping: unsafe router name\n"); return false; }
                if router_name.len > 0 && !bytes_eq(router_name, p3) {
                    report.append("blocking traefik Gateway API TCP mapping: multiple routers are unsupported\n"); return false;
                }
                if router_name.len == 0 { router_name.append(p3); }
                if bytes_eq(p4, "rule") {
                    if seen_rule { report.append("blocking traefik Gateway API TCP mapping: duplicate router rule\n"); return false; }
                    router_rule.clear(); router_rule.append(value); seen_rule = true;
                }
                else if bytes_eq(p4, "service") {
                    if seen_router_service { report.append("blocking traefik Gateway API TCP mapping: duplicate router service\n"); return false; }
                    router_service.clear(); router_service.append(value); seen_router_service = true;
                }
                else if bytes_eq(p4, "tls") {
                    if seen_tls { report.append("blocking traefik Gateway API TCP mapping: duplicate tls setting\n"); return false; }
                    if !bytes_eq(value, "true") && !bytes_eq(value, "false") { report.append("blocking traefik Gateway API TCP mapping: tls must be boolean\n"); return false; }
                    tls = bytes_eq(value, "true"); seen_tls = true;
                } else { report.append("blocking traefik Gateway API TCP mapping: unsupported router label\n"); return false; }
            } else if traefik_section_part(key, 2, p2) && bytes_eq(p2, "services") &&
                traefik_section_part(key, 3, p3) && traefik_section_part(key, 4, p4) &&
                traefik_section_part(key, 5, p5) && traefik_section_part(key, 6, p6) &&
                bytes_eq(p4, "loadbalancer") && bytes_eq(p5, "server") && bytes_eq(p6, "port") {
                if !valid_identifier(p3) { report.append("blocking traefik Gateway API TCP mapping: unsafe service name\n"); return false; }
                if service_name.len > 0 && !bytes_eq(service_name, p3) {
                    report.append("blocking traefik Gateway API TCP mapping: multiple services are unsupported\n"); return false;
                }
                if service_name.len == 0 { service_name.append(p3); }
                if seen_service_port { report.append("blocking traefik Gateway API TCP mapping: duplicate service port\n"); return false; }
                service_port.clear(); service_port.append(value);
                seen_service_port = true;
            } else {
                report.append("blocking traefik Gateway API TCP mapping: unsupported label\n"); return false;
            }
        }
        if end == text.len { break; }
        pos = end + 1;
    }
    if router_name.len == 0 || router_rule.len == 0 || router_service.len == 0 || service_name.len == 0 || service_port.len == 0 ||
        !bytes_eq(router_service, service_name) || !traefik_tcp_rule_host(router_rule, host) {
        report.append("blocking traefik Gateway API TCP mapping: router, HostSNI rule, service, and port are required\n"); return false;
    }
    let port, ok = parse_uint(service_port);
    if !ok || port <= 0 || port > 65535 { report.append("blocking traefik Gateway API TCP mapping: port is invalid\n"); return false; }
    return traefik_emit_tcp_gateway_yaml_route(router_name, host, service_name, port as i64, tls, out, report);
}

fn traefik_grpc_identifier_valid(value: const u8[:]) -> bool
    requires value.len <= 253
{
    if value.len == 0 { return false; }
    var start: i64 = 0;
    var end = find_byte(value, '.', start);
    while true {
        let stop = if end < 0 { value.len } else { end };
        if stop <= start { return false; }
        for i in start..stop {
            let byte = value[i];
            let first = i == start;
            let digit = byte >= '0' && byte <= '9';
            if (!is_ascii_alnum(byte) && byte != '_') || (first && digit) {
                return false;
            }
        }
        if end < 0 { break; }
        start = end + 1;
        end = find_byte(value, '.', start);
    }
    return true;
}

fn traefik_grpc_path_parts(path: const u8[:], service: u8[>..]&, method: u8[>..]&) -> bool
    requires path.len <= 2048
{
    if path.len < 2 || path[0] != '/' { return false; }
    let body = path[1..];
    let slash = find_byte(body, '/', 0);
    if slash <= 0 { return false; }
    service.clear(); service.append(body[..slash]);
    if slash + 1 == body.len {
        method.clear();
        return traefik_grpc_identifier_valid(service);
    }
    let method_raw = body[slash + 1..];
    if find_byte(method_raw, '/', 0) >= 0 || !traefik_grpc_identifier_valid(service) ||
        !traefik_grpc_identifier_valid(method_raw) { return false; }
    method.clear(); method.append(method_raw);
    return true;
}

fn traefik_emit_grpc_gateway_yaml_route(
    router_name: const u8[:], host: const u8[:], grpc_service: const u8[:], grpc_method: const u8[:],
    backend_service: const u8[:], port: i64, out: u8[>..]&, report: u8[>..]&,
) -> bool
    requires router_name.len <= 63 && host.len <= 253 && grpc_service.len <= 253 && grpc_method.len <= 253 &&
        backend_service.len <= 253 && port > 0 && port <= 65535
{
    if !kube_dns_name(router_name, true) ||
        (host.len > 0 && !gateway_api_hostname_valid(host)) ||
        (grpc_service.len > 0 && !traefik_grpc_identifier_valid(grpc_service)) ||
        (grpc_method.len > 0 && !traefik_grpc_identifier_valid(grpc_method)) ||
        !migration_safe_backend_host(backend_service) {
        report.append("blocking traefik Gateway API gRPC mapping: unsafe router, host, method, or service\n"); return false;
    }
    out.append("apiVersion: gateway.networking.k8s.io/v1\nkind: GRPCRoute\nmetadata:\n  name: traefik-grpc-");
    out.append(router_name); out.append("\n  namespace: default\nspec:\n  parentRefs:\n    - name: public-gateway\n      sectionName: grpc");
    if host.len > 0 {
        out.append("\n  hostnames:\n    - "); write_acl_quoted_str(out, host);
    }
    out.append("\n  rules:\n    -");
    if grpc_service.len > 0 {
        out.append(" matches:\n        - method:\n            type: Exact\n            service: "); write_acl_quoted_str(out, grpc_service);
        if grpc_method.len > 0 { out.append("\n            method: "); write_acl_quoted_str(out, grpc_method); }
    }
    var backend_name: u8[>..] = []; var backend_namespace: u8[>..] = [];
    if !gateway_api_backend_parts(backend_service, backend_name, backend_namespace) {
        report.append("blocking traefik Gateway API gRPC mapping: backend must be a Service name or <service>.<namespace>.svc.cluster.local\n"); return false;
    }
    out.append("\n      backendRefs:\n        - name: "); write_acl_quoted_str(out, backend_name);
    if backend_namespace.len > 0 { out.append("\n          namespace: "); write_acl_quoted_str(out, backend_namespace); }
    out.append("\n          port: "); format(out, port); out.append("\n---\n");
    report.append("mapped traefik Gateway API GRPCRoute "); report.append(router_name); report.push('\n');
    return true;
}

fn migration_traefik_grpc_labels_gateway_yaml(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires text.len <= 1048576
{
    out.clear(); report.clear();
    var router_name: u8[>..] = []; var router_rule: u8[>..] = []; var router_service: u8[>..] = [];
    var backend_service: u8[>..] = []; var service_port: u8[>..] = []; var scheme: u8[>..] = [];
    var protocol: u8[>..] = []; var host: u8[>..] = []; var path: u8[>..] = [];
    var seen_rule = false; var seen_router_service = false; var seen_port = false; var seen_scheme = false; var seen_protocol = false;
    var pos: i64 = 0;
    while pos <= text.len {
        let end0 = find_byte(text, '\n', pos); let end = if end0 < 0 { text.len } else { end0 };
        let line = trim_ascii(text[pos..end]);
        if line.len > 0 {
            let eq = find_byte(line, '=', 0);
            if eq <= 0 { report.append("blocking traefik Gateway API gRPC mapping: expected key=value label\n"); return false; }
            let key = trim_ascii(line[..eq]); let value = trim_ascii(line[eq + 1..]);
            var p0: u8[>..] = []; var p1: u8[>..] = []; var p2: u8[>..] = [];
            var p3: u8[>..] = []; var p4: u8[>..] = []; var p5: u8[>..] = [];
            var p6: u8[>..] = []; var p7: u8[>..] = [];
            if !traefik_section_part(key, 0, p0) || !bytes_eq(p0, "traefik") ||
                !traefik_section_part(key, 1, p1) || !bytes_eq(p1, "http") {
                report.append("blocking traefik Gateway API gRPC mapping: unsupported label namespace\n"); return false;
            }
            if traefik_section_part(key, 2, p2) && bytes_eq(p2, "routers") &&
                traefik_section_part(key, 3, p3) && traefik_section_part(key, 4, p4) {
                if !valid_identifier(p3) { report.append("blocking traefik Gateway API gRPC mapping: unsafe router name\n"); return false; }
                if router_name.len > 0 && !bytes_eq(router_name, p3) {
                    report.append("blocking traefik Gateway API gRPC mapping: multiple routers are unsupported\n"); return false;
                }
                if router_name.len == 0 { router_name.append(p3); }
                if bytes_eq(p4, "rule") {
                    if seen_rule { report.append("blocking traefik Gateway API gRPC mapping: duplicate router rule\n"); return false; }
                    router_rule.clear(); router_rule.append(value); seen_rule = true;
                } else if bytes_eq(p4, "service") {
                    if seen_router_service { report.append("blocking traefik Gateway API gRPC mapping: duplicate router service\n"); return false; }
                    router_service.clear(); router_service.append(value); seen_router_service = true;
                } else {
                    report.append("blocking traefik Gateway API gRPC mapping: middleware, entrypoint, or TLS router fields are unsupported\n"); return false;
                }
            } else if traefik_section_part(key, 2, p2) && bytes_eq(p2, "services") &&
                traefik_section_part(key, 3, p3) && traefik_section_part(key, 4, p4) {
                if !valid_identifier(p3) { report.append("blocking traefik Gateway API gRPC mapping: unsafe service name\n"); return false; }
                if backend_service.len > 0 && !bytes_eq(backend_service, p3) {
                    report.append("blocking traefik Gateway API gRPC mapping: multiple services are unsupported\n"); return false;
                }
                if backend_service.len == 0 { backend_service.append(p3); }
                if bytes_eq(p4, "protocol") && !traefik_section_part(key, 5, p5) {
                    if seen_protocol { report.append("blocking traefik Gateway API gRPC mapping: duplicate protocol\n"); return false; }
                    protocol.clear(); protocol.append(value); seen_protocol = true;
                } else if bytes_eq(p4, "loadbalancer") && traefik_section_part(key, 5, p5) &&
                    bytes_eq(p5, "server") && traefik_section_part(key, 6, p6) &&
                    !traefik_section_part(key, 7, p7) {
                    if bytes_eq(p6, "port") {
                        if seen_port { report.append("blocking traefik Gateway API gRPC mapping: duplicate service port\n"); return false; }
                        service_port.clear(); service_port.append(value); seen_port = true;
                    } else if bytes_eq(p6, "scheme") {
                        if seen_scheme { report.append("blocking traefik Gateway API gRPC mapping: duplicate scheme\n"); return false; }
                        scheme.clear(); scheme.append(value); seen_scheme = true;
                    } else if bytes_eq(p6, "protocol") {
                        if seen_protocol { report.append("blocking traefik Gateway API gRPC mapping: duplicate protocol\n"); return false; }
                        protocol.clear(); protocol.append(value); seen_protocol = true;
                    } else {
                        report.append("blocking traefik Gateway API gRPC mapping: unsupported service field\n"); return false;
                    }
                } else {
                    report.append("blocking traefik Gateway API gRPC mapping: unsupported service field\n"); return false;
                }
            } else {
                report.append("blocking traefik Gateway API gRPC mapping: unsupported label\n"); return false;
            }
        }
        if end == text.len { break; }
        pos = end + 1;
    }
    if router_name.len == 0 || router_rule.len == 0 || router_service.len == 0 || backend_service.len == 0 ||
        service_port.len == 0 || !bytes_eq(router_service, backend_service) {
        report.append("blocking traefik Gateway API gRPC mapping: router, Host, service, and port are required\n"); return false;
    }
    if (scheme.len == 0 && protocol.len == 0) || (scheme.len > 0 && protocol.len > 0) {
        report.append("blocking traefik Gateway API gRPC mapping: exactly one explicit scheme or protocol is required\n"); return false;
    }
    if scheme.len > 0 && !bytes_eq(scheme, "h2c") { report.append("blocking traefik Gateway API gRPC mapping: only h2c scheme is accepted\n"); return false; }
    if protocol.len > 0 && !bytes_eq(protocol, "grpc") {
        report.append("blocking traefik Gateway API gRPC mapping: protocol must be grpc\n"); return false;
    }
    let port, ok = parse_uint(service_port);
    if !ok || port <= 0 || port > 65535 { report.append("blocking traefik Gateway API gRPC mapping: port is invalid\n"); return false; }
    if !traefik_gateway_rule_parts(router_rule, host, path) {
        report.append("blocking traefik Gateway API gRPC mapping: rule must be Host with optional PathPrefix\n"); return false;
    }
    var grpc_service: u8[>..] = []; var grpc_method: u8[>..] = [];
    if path.len > 1 && !traefik_grpc_path_parts(path, grpc_service, grpc_method) {
        report.append("blocking traefik Gateway API gRPC mapping: PathPrefix must identify a gRPC service and method\n"); return false;
    }
    return traefik_emit_grpc_gateway_yaml_route(router_name, host, grpc_service, grpc_method, backend_service, port as i64, out, report);
}

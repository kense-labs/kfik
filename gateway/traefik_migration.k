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
                    if traefik_section_part(section, 1, p1) && bytes_eq(p1, "routers") {
                        mode = 1; if traefik_section_part(section, 2, p2) { current_name.clear(); current_name.append(p2); }
                    } else if traefik_section_part(section, 1, p1) && bytes_eq(p1, "services") {
                        mode = 2; if traefik_section_part(section, 2, p2) { current_name.clear(); current_name.append(p2); }
                    } else if traefik_section_part(section, 1, p1) && bytes_eq(p1, "middlewares") {
                        mode = 3; if traefik_section_part(section, 2, p2) { current_name.clear(); current_name.append(p2); }
                    } else { report.append("blocking traefik mapping: unsupported TOML section\n"); return false; }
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
                    if starts_with(item, "url:") { traefik_trim_value(item[4..], url); }
                    else if mode == 1 { traefik_trim_value(item, middleware); }
                    else if mode == 3 && bytes_eq(middleware_kind, "basic_auth") { traefik_trim_value(item, middleware_value); }
                    else if item.len > 0 { report.append("blocking traefik mapping: unsupported list item\n"); return false; }
                } else if !traefik_assignment(body, key, value) {
                    report.append("blocking traefik mapping: malformed directive\n"); return false;
                } else if bytes_eq(key, "http") { mode = 0; }
                else if bytes_eq(key, "routers") { if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; } current_name.clear(); mode = 1; submode = 0; }
                else if bytes_eq(key, "services") { if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; } current_name.clear(); mode = 2; submode = 0; }
                else if bytes_eq(key, "middlewares") { if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; } current_name.clear(); mode = 3; submode = 0; }
                else if bytes_eq(key, "tls") { mode = 4; tls = true; }
                else if mode == 1 && value.len == 0 && valid_identifier(key) {
                    if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
                    current_name.clear(); current_name.append(key); rule.clear(); service.clear(); middleware.clear(); priority.clear(); tls = false;
                } else if mode == 2 && (bytes_eq(key, "loadBalancer") || bytes_eq(key, "servers")) {
                    submode = if bytes_eq(key, "loadBalancer") { 1 } else { 2 };
                } else if mode == 2 && value.len == 0 && valid_identifier(key) {
                    if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
                    current_name.clear(); current_name.append(key); url.clear();
                } else if mode == 3 && (bytes_eq(key, "stripPrefix") || bytes_eq(key, "basicAuth") || bytes_eq(key, "headers")) {
                    if bytes_eq(key, "stripPrefix") { middleware_kind.clear(); middleware_kind.append("strip_prefix"); }
                    else if bytes_eq(key, "basicAuth") { middleware_kind.clear(); middleware_kind.append("basic_auth"); }
                    else { middleware_kind.clear(); middleware_kind.append("headers"); }
                } else if mode == 3 && value.len == 0 && valid_identifier(key) &&
                    !bytes_eq(key, "stripPrefix") && !bytes_eq(key, "basicAuth") && !bytes_eq(key, "headers") &&
                    !bytes_eq(key, "customRequestHeaders") && !bytes_eq(key, "customResponseHeaders") {
                    if !traefik_flush_current(mode, current_name, rule, service, middleware, tls, priority, url, middleware_kind, middleware_value, out, report) { return false; }
                    current_name.clear(); current_name.append(key); middleware_kind.clear(); middleware_value.clear();
                } else if mode == 1 && bytes_eq(key, "rule") { rule.clear(); rule.append(value); }
                else if mode == 1 && bytes_eq(key, "service") { service.clear(); service.append(value); }
                else if mode == 1 && bytes_eq(key, "middlewares") { middleware.clear(); middleware.append(value); }
                else if mode == 1 && bytes_eq(key, "tls") { if !bytes_eq(value, "true") && !bytes_eq(value, "false") { return false; } tls = bytes_eq(value, "true"); }
                else if mode == 1 && bytes_eq(key, "priority") { priority.clear(); priority.append(value); }
                else if mode == 2 && bytes_eq(key, "url") { url.clear(); url.append(value); }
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

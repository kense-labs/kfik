namespace kgateway;

import std;

fn migration_next_token(line: const u8[:], pos: i64, out: u8[>..]&) -> i64, bool {
    var p = pos;
    while p < line.len && (line[p] == ' ' || line[p] == '\t') { p++; }
    if p >= line.len { return p, false; }
    out.clear();
    let quoted = line[p] == '"' || line[p] == '\'';
    if quoted { p++; }
    let start = p;
    while p < line.len {
        if quoted && (line[p] == '"' || line[p] == '\'') { break; }
        if !quoted && (line[p] == ' ' || line[p] == '\t' || line[p] == ';') { break; }
        p++;
    }
    if p == start { return p, false; }
    out.append(line[start..p]);
    if quoted && p < line.len { p++; }
    while p < line.len && (line[p] == ' ' || line[p] == '\t') { p++; }
    if p < line.len && line[p] == ';' { p++; }
    return p, true;
}

fn migration_directive(line: const u8[:], name: u8[>..]&, value: u8[>..]&) -> bool {
    var p: i64 = 0;
    let next, ok = migration_next_token(line, p, name);
    if !ok { return false; }
    p = next;
    let _, value_ok = migration_next_token(line, p, value);
    return value_ok;
}

fn migration_safe_name(value: const u8[:]) -> bool {
    return value.len > 0 && value.len <= 63 && valid_identifier(value);
}

fn migration_safe_upstream(value: const u8[:]) -> bool
    requires true
{
    if value.len == 0 || value.len > 1024 { return false; }
    for byte in value {
        if byte == ' ' || byte == '\t' || byte == ';' || byte == '"' || byte == '\'' || byte == '\n' || byte == '\r' {
            return false;
        }
    }
    return true;
}

fn migration_safe_tls_path(value: const u8[:]) -> bool
    requires value.len <= 4096
{
    if value.len == 0 || value.len > 4096 { return false; }
    for byte in value {
        if byte == '\n' || byte == '\r' || byte == '"' || byte == '\'' { return false; }
    }
    return true;
}

fn migration_contains_word(line: const u8[:], word: const u8[:]) -> bool
    requires word.len > 0
{
    if line.len < word.len { return false; }
    var pos: i64 = 0;
    while pos + word.len <= line.len {
        var same = true;
        for i in word.len { if line[pos + i] != word[i] { same = false; } }
        if same {
            let left_ok = pos == 0 || line[pos - 1] == ' ' || line[pos - 1] == '\t';
            let right = pos + word.len;
            let right_ok = right == line.len || line[right] == ' ' || line[right] == '\t' || line[right] == ';';
            if left_ok && right_ok { return true; }
        }
        pos++;
    }
    return false;
}

fn migration_parse_rewrite(
    line: const u8[:], strip_prefix: u8[>..]&, add_prefix: u8[>..]&, report: u8[>..]&,
) -> bool
    requires line.len <= 4096
{
    var name: u8[>..] = [];
    var pattern: u8[>..] = [];
    var replacement: u8[>..] = [];
    var flag: u8[>..] = [];
    var pos: i64 = 0;
    let p1, ok1 = migration_next_token(line, pos, name); if !ok1 || !bytes_eq(name, "rewrite") { return false; }
    let p2, ok2 = migration_next_token(line, p1, pattern);
    let p3, ok3 = migration_next_token(line, p2, replacement);
    let _, ok4 = migration_next_token(line, p3, flag);
    if !ok2 || !ok3 || !ok4 || (!bytes_eq(flag, "last") && !bytes_eq(flag, "break")) ||
        !starts_with(pattern, "^/") || !ends_with(pattern, "(.*)$") || !starts_with(replacement, "/") ||
        !ends_with(replacement, "$1") {
        report.append("blocking nginx mapping: rewrite requires a prefix-only last/break rule\n"); return false;
    }
    let old_prefix = pattern[1..pattern.len - 5];
    let new_prefix = replacement[..replacement.len - 2];
    if old_prefix.len == 0 || new_prefix.len == 0 || find_byte(old_prefix, '$') >= 0 || find_byte(new_prefix, '$') >= 0 {
        report.append("blocking nginx mapping: rewrite prefix is unsafe\n"); return false;
    }
    strip_prefix.clear(); strip_prefix.append(old_prefix);
    add_prefix.clear(); add_prefix.append(new_prefix);
    return true;
}

fn migration_parse_map_header(line: const u8[:], source: u8[>..]&, target: u8[>..]&) -> bool
    requires line.len <= 4096
{
    var name: u8[>..] = [];
    var first: u8[>..] = [];
    var second: u8[>..] = [];
    let p1, ok1 = migration_next_token(line, 0, name);
    let p2, ok2 = migration_next_token(line, p1, first);
    let _, ok3 = migration_next_token(line, p2, second);
    if !ok1 || !ok2 || !ok3 || !bytes_eq(name, "map") || !bytes_eq(first, "$http_host") ||
        second.len < 2 || second[0] != '$' || !valid_identifier(second[1..]) || find_byte(line, '{', 0) < 0 {
        return false;
    }
    source.clear(); source.append(first); target.clear(); target.append(second);
    return true;
}

fn migration_safe_map_value(value: const u8[:]) -> bool
    requires value.len <= 2048
{
    return (starts_with(value, "http://") || starts_with(value, "https://")) &&
        migration_safe_upstream(value);
}

fn migration_map_add_entry(key: const u8[:], value: const u8[:], entries: u8[>..]&) -> bool
    requires key.len <= 255 && value.len <= 2048
{
    if key.len == 0 || find_byte(key, '=', 0) >= 0 || find_byte(key, '\n', 0) >= 0 ||
        !migration_safe_map_value(value) { return false; }
    if entries.len > 0 { entries.push('\n'); }
    entries.append(key); entries.push('='); entries.append(value);
    return true;
}

fn migration_map_lookup(host: const u8[:], entries: const u8[:], default_value: const u8[:], out: u8[>..]&) -> bool
    requires host.len <= 255
{
    var pos: i64 = 0;
    while pos <= entries.len {
        var end = find_byte(entries, '\n', pos);
        if end < 0 { end = entries.len; }
        let row = entries[pos..end];
        let split = find_byte(row, '=', 0);
        if split > 0 && bytes_eq(row[..split], host) { out.clear(); out.append(row[split + 1..]); return true; }
        if end == entries.len { break; }
        pos = end + 1;
    }
    if default_value.len > 0 { out.clear(); out.append(default_value); return true; }
    return false;
}

fn migration_append_upstream_server(value: const u8[:], servers: u8[>..]&, report: u8[>..]&) -> bool
    requires true
{
    if !migration_safe_upstream(value) || starts_with(value, "http://") || starts_with(value, "https://") {
        report.append("blocking nginx mapping: invalid upstream server\n");
        return false;
    }
    if servers.len > 0 { servers.push('\n'); }
    servers.append(value);
    return true;
}

fn migration_emit_upstream_servers(servers: const u8[:], https: bool, out: u8[>..]&) -> bool
    requires true
{
    var pos: i64 = 0;
    var count: i64 = 0;
    while pos <= servers.len {
        var end = find_byte(servers, '\n', pos);
        if end < 0 { end = servers.len; }
        let value = trim_ascii(servers[pos..end]);
        if value.len == 0 { return false; }
        if count > 0 { out.append(", "); }
        let url = if starts_with(value, "http://") || starts_with(value, "https://") { str(value) }
            else { str(if https { "https://" } else { "http://" }, value) };
        out.append("{ url = "); write_acl_quoted_str(out, url); out.append(" }");
        count++;
        if end == servers.len { break; }
        pos = end + 1;
    }
    return count > 0;
}

fn migration_emit_nginx_route(
    host: const u8[:], path: const u8[:], upstream: const u8[:], upstream_name: const u8[:],
    upstream_servers: const u8[:], timeout: const u8[:], listen_port: const u8[:],
    tls_enabled: bool, cert_file: const u8[:], key_file: const u8[:],
    rewrite_strip: const u8[:], rewrite_add: const u8[:], service: const u8[:], first: bool,
    out: u8[>..]&, report: u8[>..]&,
) -> bool {
    var resolved_servers: u8[>..] = [];
    if starts_with(upstream, "http://") && upstream_name.len > 0 &&
        bytes_eq(upstream[7..], upstream_name) && upstream_servers.len > 0 {
        resolved_servers.append(upstream_servers);
    } else if starts_with(upstream, "https://") && upstream_name.len > 0 &&
        bytes_eq(upstream[8..], upstream_name) && upstream_servers.len > 0 {
        resolved_servers.append(upstream_servers);
    } else if starts_with(upstream, "http://") || starts_with(upstream, "https://") {
        resolved_servers.append(upstream);
    } else if upstream_name.len > 0 && bytes_eq(upstream, upstream_name) && upstream_servers.len > 0 {
        resolved_servers.append(upstream_servers);
    } else {
        report.append("blocking nginx mapping: proxy_pass must resolve to an HTTP upstream\n");
        return false;
    }
    if !migration_safe_name(host) || path.len == 0 || path[0] != '/' || resolved_servers.len == 0 ||
        (tls_enabled && (cert_file.len == 0 || key_file.len == 0 || !migration_safe_tls_path(cert_file) || !migration_safe_tls_path(key_file))) {
        report.append("blocking nginx mapping: server_name, location, and proxy_pass are required\n");
        return false;
    }
    let entrypoint = str("nginx-", host, "-entry");
    if first && listen_port.len > 0 {
        out.append("entrypoints "); write_acl_quoted_str(out, entrypoint); out.append(" { address = ");
        var address: u8[>..] = [':']; address.append(listen_port); write_acl_quoted_str(out, address);
        if tls_enabled {
            out.append(" tls { cert_file = "); write_acl_quoted_str(out, cert_file);
            out.append(" key_file = "); write_acl_quoted_str(out, key_file); out.append(" }");
        }
        out.append(" }\n");
    }
    out.append("services "); write_acl_quoted_str(out, service);
    out.append(" { load_balancer { servers = [");
    if !migration_emit_upstream_servers(resolved_servers, starts_with(upstream, "https://"), out) {
        report.append("blocking nginx mapping: upstream has no servers\n");
        return false;
    }
    if timeout.len > 0 { out.append("] request_timeout = "); write_acl_quoted_str(out, timeout); }
    else { out.append("]"); }
    out.append(" } }\nrouters "); write_acl_quoted_str(out, service);
    if find_byte(path, '`') >= 0 { report.append("unsupported location delimiter"); return false; }
    out.append(" { rule = "); write_acl_quoted_str(out, str("Host(`", host, "`) && PathPrefix(`", path, "`)"));
    out.append(" service = "); write_acl_quoted_str(out, service);
    if rewrite_strip.len > 0 {
        let strip_name = str(service, "-strip"); let add_name = str(service, "-add");
        out.append(" middlewares = ["); write_acl_quoted_str(out, strip_name); out.append(", "); write_acl_quoted_str(out, add_name); out.append("]");
    }
    if listen_port.len > 0 { out.append(" entrypoints = ["); write_acl_quoted_str(out, entrypoint); out.append("]"); }
    if tls_enabled { out.append(" tls = true"); }
    out.append(" }\n");
    report.append("mapped nginx server "); report.append(host); report.append(" "); report.append(path); report.append(" -> "); report.append(upstream); report.push('\n');
    return true;
}

fn migration_nginx_import(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires true
{
    out.clear(); report.clear();
    var host: u8[>..] = [];
    var path: u8[>..] = [];
    var upstream: u8[>..] = [];
    var upstream_name: u8[>..] = [];
    var upstream_servers: u8[>..] = [];
    var timeout: u8[>..] = [];
    var listen_port: u8[>..] = [];
    var cert_file: u8[>..] = [];
    var key_file: u8[>..] = [];
    var tls_enabled = false;
    var rewrite_strip: u8[>..] = [];
    var rewrite_add: u8[>..] = [];
    var map_source: u8[>..] = [];
    var map_target: u8[>..] = [];
    var map_entries: u8[>..] = [];
    var map_default: u8[>..] = [];
    var location_index: i64 = 0;
    var in_server = false;
    var in_location = false;
    var in_upstream = false;
    var outer_blocks: i64 = 0;
    var pos: i64 = 0;
    while pos <= text.len {
        var end = find_byte(text, '\n', pos);
        if end < 0 { end = text.len; }
        let line = trim_ascii(text[pos..end]);
        if line.len > 0 && line[0] != '#' {
            if starts_with(line, "http {") || starts_with(line, "events {") || starts_with(line, "stream {") {
                outer_blocks++;
            } else if starts_with(line, "upstream ") {
                if in_server || in_location || in_upstream {
                    report.append("blocking nginx mapping: nested upstream block\n"); return false;
                }
                var block_name: u8[>..] = []; var block_value: u8[>..] = [];
                if !migration_directive(line, block_name, block_value) || !bytes_eq(block_name, "upstream") ||
                    !migration_safe_name(block_value) || upstream_name.len > 0 {
                    report.append("blocking nginx mapping: invalid or duplicate upstream block\n"); return false;
                }
                upstream_name.append(block_value); upstream_servers.clear(); in_upstream = true;
            } else if starts_with(line, "map ") {
                if in_server || in_location || in_upstream || map_target.len > 0 {
                    report.append("blocking nginx mapping: nested or duplicate map block\n"); return false;
                }
                if !migration_parse_map_header(line, map_source, map_target) {
                    report.append("blocking nginx mapping: map only supports $http_host and a safe target variable\n"); return false;
                }
                map_entries.clear(); map_default.clear(); in_upstream = true;
            } else if starts_with(line, "server {") {
                if in_server || in_upstream { report.append("blocking nginx mapping: nested server block\n"); return false; }
                location_index = 0;
                in_server = true; host.clear(); path.clear(); upstream.clear(); timeout.clear(); listen_port.clear();
                cert_file.clear(); key_file.clear(); tls_enabled = false;
                rewrite_strip.clear(); rewrite_add.clear();
            } else if starts_with(line, "location ") {
                if !in_server || in_location { report.append("blocking nginx mapping: nested or out-of-server location\n"); return false; }
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) || !bytes_eq(name, "location") { return false; }
                path.clear(); path.append(value); in_location = true;
            } else if line[0] == '}' {
                if in_upstream && map_target.len > 0 {
                    if map_default.len == 0 || map_entries.len == 0 {
                        report.append("blocking nginx mapping: map requires a default and exact entries\n"); return false;
                    }
                    in_upstream = false;
                } else if in_upstream {
                    if upstream_servers.len == 0 {
                        report.append("blocking nginx mapping: upstream has no server entries\n"); return false;
                    }
                    in_upstream = false;
                } else if in_location {
                    if starts_with(upstream, "$") {
                        if !bytes_eq(upstream, map_target) || !migration_map_lookup(host, map_entries, map_default, upstream) {
                            report.append("blocking nginx mapping: proxy_pass map variable has no safe exact match\n"); return false;
                        }
                    }
                    var service: u8[>..] = []; service.append(str("nginx-", host, "-")); format(service, location_index);
                    if rewrite_strip.len > 0 {
                        let strip_name = str(service, "-strip"); let add_name = str(service, "-add");
                        out.append("middlewares "); write_acl_quoted_str(out, strip_name); out.append(" { kind = \"strip_prefix\" prefix = "); write_acl_quoted_str(out, rewrite_strip); out.append(" }\n");
                        out.append("middlewares "); write_acl_quoted_str(out, add_name); out.append(" { kind = \"add_prefix\" prefix = "); write_acl_quoted_str(out, rewrite_add); out.append(" }\n");
                    }
                    if !migration_emit_nginx_route(host, path, upstream, upstream_name, upstream_servers, timeout, listen_port, tls_enabled, cert_file, key_file, rewrite_strip, rewrite_add, service, location_index == 0, out, report) { return false; }
                    location_index++;
                    in_location = false; path.clear(); upstream.clear(); timeout.clear(); rewrite_strip.clear(); rewrite_add.clear();
                } else if in_server { in_server = false; host.clear(); }
                else if outer_blocks > 0 { outer_blocks--; }
                else { report.append("blocking nginx mapping: unmatched closing brace\n"); return false; }
            } else {
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) { report.append("blocking nginx mapping: malformed directive\n"); return false; }
                if in_upstream && map_target.len > 0 {
                    if bytes_eq(name, "default") {
                        if !migration_safe_map_value(value) || map_default.len > 0 { report.append("blocking nginx mapping: invalid map default\n"); return false; }
                        map_default.append(value);
                    } else if starts_with(name, "~") || !migration_map_add_entry(name, value, map_entries) {
                        report.append("blocking nginx mapping: map accepts exact host entries only\n"); return false;
                    }
                }
                else if in_upstream && bytes_eq(name, "server") {
                    if !migration_append_upstream_server(value, upstream_servers, report) { return false; }
                }
                else if bytes_eq(name, "server_name") && in_server && !in_location { host.clear(); host.append(value); }
                else if bytes_eq(name, "proxy_pass") && in_location { upstream.clear(); upstream.append(value); }
                else if bytes_eq(name, "proxy_read_timeout") && in_location { timeout.clear(); timeout.append(value); }
                else if bytes_eq(name, "listen") && in_server && !in_location {
                    listen_port.clear(); listen_port.append(value); tls_enabled = migration_contains_word(line, "ssl");
                }
                else if bytes_eq(name, "ssl_certificate") && in_server && !in_location { cert_file.clear(); cert_file.append(value); }
                else if bytes_eq(name, "ssl_certificate_key") && in_server && !in_location { key_file.clear(); key_file.append(value); }
                else if bytes_eq(name, "rewrite") && in_location {
                    if !migration_parse_rewrite(line, rewrite_strip, rewrite_add, report) { return false; }
                }
                else if bytes_eq(name, "include") || bytes_eq(name, "default_type") ||
                    bytes_eq(name, "sendfile") || bytes_eq(name, "keepalive_timeout") || bytes_eq(name, "access_log") ||
                    bytes_eq(name, "error_log") || bytes_eq(name, "worker_processes") { }
                else {
                    report.append("blocking nginx mapping: unsupported directive "); report.append(name); report.push('\n'); return false;
                }
            }
        }
        if end == text.len { break; }
        pos = end + 1;
    }
    if in_server || in_location || in_upstream || outer_blocks != 0 { report.append("blocking nginx mapping: unterminated block\n"); return false; }
    if out.len == 0 { report.append("blocking nginx mapping: no server route was produced\n"); return false; }
    return true;
}

fn migration_parse_backend_url(url: const u8[:], host: u8[>..]&, port: i64&) -> bool
    requires url.len <= 2048
{
    // A Service backendRef alone cannot express TLS origination or a base path.
    if !starts_with(url, "http://") { return false; }
    let rest = url[7..];
    if rest.len == 0 || find_byte(rest, '/') >= 0 { return false; }
    let colon = find_byte(rest, ':', 0);
    let host_end = if colon >= 0 { colon } else { rest.len };
    let backend_host = rest[..host_end];
    if !migration_safe_backend_host(backend_host) { return false; }
    host.clear(); host.append(rest[..host_end]); port = 80;
    if colon >= 0 {
        let parsed, ok = parse_uint(rest[colon + 1..]);
        if !ok || parsed <= 0 || parsed > 65535 { return false; }
        port = parsed as i64;
    }
    return true;
}

// Convert only Kubernetes Service FQDNs to Gateway API cross-namespace refs.
// Other dotted names are rejected because backendRefs.name is a DNS label.
fn gateway_api_backend_parts(value: const u8[:], name: u8[>..]&, namespace_name: u8[>..]&) -> bool
    requires value.len <= 253
{
    name.clear(); namespace_name.clear();
    let suffix = ".svc.cluster.local";
    if ends_with(value, suffix) {
        let stem = value[..value.len - suffix.len];
        let dot = find_byte(stem, '.');
        if dot <= 0 || dot + 1 >= stem.len || find_byte(stem[dot + 1..], '.') >= 0 { return false; }
        let service = stem[..dot]; let ns = stem[dot + 1..];
        if !migration_safe_backend_host(service) || !migration_safe_backend_host(ns) ||
            find_byte(service, '.') >= 0 || find_byte(ns, '.') >= 0 { return false; }
        name.append(service); namespace_name.append(ns); return true;
    }
    if !migration_safe_backend_host(value) || find_byte(value, '.') >= 0 { return false; }
    name.append(value); return true;
}

fn migration_safe_backend_host(value: const u8[:]) -> bool
    requires value.len <= 255
{
    if value.len == 0 || value.len > 253 { return false; }
    var label_len: i64 = 0;
    for byte in value {
        if byte == '.' {
            if label_len == 0 { return false; }
            label_len = 0;
        } else {
            if !is_ascii_alnum(byte) && byte != '-' { return false; }
            if label_len == 0 && byte == '-' { return false; }
            label_len++;
            if label_len > 63 { return false; }
        }
    }
    if label_len == 0 { return false; }
    return value[value.len - 1] != '-';
}

fn migration_emit_gateway_yaml_route(
    host: const u8[:], path: const u8[:], upstream: const u8[:], route_index: i64,
    out: u8[>..]&, report: u8[>..]&,
) -> bool
    requires host.len <= 255 && path.len <= 2048 && upstream.len <= 2048 && route_index > 0
{
    if !migration_safe_name(host) || path.len == 0 || path[0] != '/' { report.append("blocking nginx Gateway API mapping: invalid host or path\n"); return false; }
    var backend: u8[>..] = [];
    var port: i64 = 80;
    if !migration_parse_backend_url(upstream, backend, port) { report.append("blocking nginx Gateway API mapping: proxy_pass must be a direct HTTP service URL\n"); return false; }
    out.append("apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: nginx-"); out.append(host); out.append("-"); format(out, route_index);
    out.append("\n  namespace: default\nspec:\n  parentRefs:\n    - name: public-gateway\n  hostnames:\n    - "); write_acl_quoted_str(out, host);
    out.append("\n  rules:\n    - matches:\n        - path:\n            type: PathPrefix\n            value: "); write_acl_quoted_str(out, path);
    var backend_name: u8[>..] = []; var backend_namespace: u8[>..] = [];
    if !gateway_api_backend_parts(backend, backend_name, backend_namespace) {
        report.append("blocking nginx Gateway API mapping: backend must be a Service name or <service>.<namespace>.svc.cluster.local\n"); return false;
    }
    out.append("\n      backendRefs:\n        - name: "); write_acl_quoted_str(out, backend_name);
    if backend_namespace.len > 0 { out.append("\n          namespace: "); write_acl_quoted_str(out, backend_namespace); }
    out.append("\n          port: "); format(out, port); out.append("\n---\n");
    report.append("mapped nginx Gateway API HTTPRoute "); report.append(host); report.append(" "); report.append(path); report.push('\n');
    return true;
}

fn migration_nginx_import_gateway_yaml(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires text.len <= 1048576
{
    out.clear(); report.clear();
    var host: u8[>..] = []; var path: u8[>..] = []; var upstream: u8[>..] = [];
    var in_server = false; var in_location = false; var in_http = false; var outer_blocks: i64 = 0; var route_index: i64 = 0;
    var pos: i64 = 0;
    while pos <= text.len {
        var end = find_byte(text, '\n', pos); if end < 0 { end = text.len; }
        let line = trim_ascii(text[pos..end]);
        if line.len > 0 && line[0] != '#' {
            if starts_with(line, "http {") { outer_blocks++; in_http = true; }
            else if starts_with(line, "stream {") { report.append("blocking nginx Gateway API mapping: stream blocks cannot become HTTPRoute\n"); return false; }
            else if starts_with(line, "events {") { outer_blocks++; }
            else if starts_with(line, "server {") {
                if !in_http || in_server { report.append("blocking nginx Gateway API mapping: server must be inside http\n"); return false; }
                in_server = true; host.clear(); path.clear(); upstream.clear();
            } else if starts_with(line, "location ") {
                if !in_server || in_location { report.append("blocking nginx Gateway API mapping: invalid location nesting\n"); return false; }
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) || !bytes_eq(name, "location") { return false; }
                path.clear(); path.append(value); in_location = true;
            } else if line[0] == '}' {
                if in_location {
                    route_index++;
                    if !migration_emit_gateway_yaml_route(host, path, upstream, route_index, out, report) { return false; }
                    in_location = false; path.clear(); upstream.clear();
                } else if in_server { in_server = false; host.clear(); }
                else if outer_blocks > 0 { outer_blocks--; in_http = false; }
                else { report.append("blocking nginx Gateway API mapping: unmatched closing brace\n"); return false; }
            } else {
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) { report.append("blocking nginx Gateway API mapping: malformed directive\n"); return false; }
                if bytes_eq(name, "server_name") && in_server && !in_location { host.clear(); host.append(value); }
                else if bytes_eq(name, "proxy_pass") && in_location { upstream.clear(); upstream.append(value); }
                else if bytes_eq(name, "listen") || bytes_eq(name, "ssl_certificate") || bytes_eq(name, "ssl_certificate_key") ||
                    bytes_eq(name, "proxy_read_timeout") || bytes_eq(name, "proxy_connect_timeout") || bytes_eq(name, "proxy_send_timeout") ||
                    bytes_eq(name, "include") || bytes_eq(name, "default_type") ||
                    bytes_eq(name, "sendfile") || bytes_eq(name, "keepalive_timeout") || bytes_eq(name, "access_log") ||
                    bytes_eq(name, "error_log") || bytes_eq(name, "worker_processes") { }
                else { report.append("blocking nginx Gateway API mapping: unsupported directive "); report.append(name); report.push('\n'); return false; }
            }
        }
        if end == text.len { break; }
        pos = end + 1;
    }
    if in_server || in_location || in_http || outer_blocks != 0 { report.append("blocking nginx Gateway API mapping: unterminated block\n"); return false; }
    if route_index == 0 { report.append("blocking nginx Gateway API mapping: no HTTPRoute was produced\n"); return false; }
    return true;
}

fn migration_parse_stream_listen(value: const u8[:], port: i64&, tls_termination: bool&) -> bool
    requires value.len <= 4096
{
    var endpoint: u8[>..] = [];
    let _, ok = migration_next_token(value, 0, endpoint);
    if !ok || endpoint.len == 0 || find_byte(endpoint, '/', 0) >= 0 || find_byte(endpoint, '[', 0) >= 0 ||
        find_byte(endpoint, ']', 0) >= 0 {
        return false;
    }
    let colon = find_byte(endpoint, ':', 0);
    var port_text: u8[>..] = [];
    if colon >= 0 {
        if colon == 0 || colon + 1 >= endpoint.len { return false; }
        port_text.append(endpoint[colon + 1..]);
    } else {
        port_text.append(endpoint);
    }
    let parsed, parsed_ok = parse_uint(port_text);
    if !parsed_ok || parsed <= 0 || parsed > 65535 { return false; }
    port = parsed as i64;
    tls_termination = migration_contains_word(value, "ssl");
    return true;
}

fn migration_stream_listen_options_valid(line: const u8[:], tls_termination: bool&) -> bool
    requires line.len <= 4096
{
    var name: u8[>..] = []; var endpoint: u8[>..] = []; var option: u8[>..] = []; var extra: u8[>..] = [];
    let p1, ok1 = migration_next_token(line, 0, name);
    let p2, ok2 = migration_next_token(line, p1, endpoint);
    if !ok1 || !ok2 || !bytes_eq(name, "listen") { return false; }
    let p3, has_option = migration_next_token(line, p2, option);
    if !has_option { return true; }
    if !bytes_eq(option, "ssl") { return false; }
    tls_termination = true;
    let _, has_extra = migration_next_token(line, p3, extra);
    return !has_extra;
}

fn migration_parse_stream_backend(url: const u8[:], host: u8[>..]&, port: i64&) -> bool
    requires url.len <= 2048
{
    let value = trim_ascii(url);
    if value.len == 0 || find_byte(value, '$', 0) >= 0 { return false; }
    var rest = value;
    var has_http_scheme = false;
    if starts_with(value, "tcp://") { rest = value[6..]; }
    else if starts_with(value, "http://") { rest = value[7..]; has_http_scheme = true; }
    else if starts_with(value, "https://") || starts_with(value, "unix:") { return false; }
    if rest.len == 0 || find_byte(rest, '/', 0) >= 0 || find_byte(rest, '?', 0) >= 0 || find_byte(rest, '#', 0) >= 0 {
        return false;
    }
    let colon = find_byte(rest, ':', 0);
    var host_end = if colon >= 0 { colon } else { rest.len };
    if host_end <= 0 { return false; }
    var host_value: u8[>..] = [];
    for i in host_end { host_value.push(rest[i]); }
    if !migration_safe_backend_host(host_value) { return false; }
    if colon < 0 {
        if !has_http_scheme { return false; }
        port = 80;
        host.clear(); host.append(host_value);
        return true;
    }
    if colon + 1 >= rest.len { return false; }
    let parsed, parsed_ok = parse_uint(rest[colon + 1..]);
    if !parsed_ok || parsed <= 0 || parsed > 65535 { return false; }
    port = parsed as i64;
    host.clear(); host.append(host_value);
    return true;
}

fn migration_emit_stream_gateway_yaml_route(
    route_index: i64, listen_port: i64, backend: const u8[:], backend_port: i64,
    tls_passthrough: bool, server_host: const u8[:], out: u8[>..]&, report: u8[>..]&,
) -> bool
    requires route_index > 0 && route_index <= 256 && listen_port > 0 && listen_port <= 65535 &&
        backend.len <= 253 && backend_port > 0 && backend_port <= 65535 && server_host.len <= 253
{
    if !migration_safe_backend_host(backend) || (server_host.len > 0 && !gateway_api_hostname_valid(server_host)) {
        report.append("blocking nginx stream Gateway API mapping: invalid backend or server_name\n"); return false;
    }
    if !tls_passthrough && server_host.len > 0 {
        report.append("blocking nginx stream Gateway API mapping: server_name requires ssl_preread TLSRoute\n"); return false;
    }
    let kind = if tls_passthrough { "TLSRoute" } else { "TCPRoute" };
    out.append("apiVersion: gateway.networking.k8s.io/v1alpha2\nkind: "); out.append(kind);
    out.append("\nmetadata:\n  name: nginx-stream-"); format(out, route_index);
    out.append("\n  namespace: default\n  annotations:\n    kfik.kense.io/source-listen-port: "); format(out, listen_port);
    out.append("\nspec:\n  parentRefs:\n    - name: public-gateway\n      sectionName: "); out.append(if tls_passthrough { "tls" } else { "tcp" });
    if tls_passthrough && server_host.len > 0 {
        out.append("\n  hostnames:\n    - "); write_acl_quoted_str(out, server_host);
    }
    var backend_name: u8[>..] = []; var backend_namespace: u8[>..] = [];
    if !gateway_api_backend_parts(backend, backend_name, backend_namespace) {
        report.append("blocking nginx stream Gateway API mapping: backend must be a Service name or <service>.<namespace>.svc.cluster.local\n"); return false;
    }
    out.append("\n  rules:\n    - backendRefs:\n        - name: "); write_acl_quoted_str(out, backend_name);
    if backend_namespace.len > 0 { out.append("\n          namespace: "); write_acl_quoted_str(out, backend_namespace); }
    out.append("\n          port: "); format(out, backend_port); out.append("\n---\n");
    report.append("mapped nginx stream Gateway API "); report.append(kind); report.append(" listen="); format(report, listen_port); report.push('\n');
    return true;
}

fn migration_nginx_import_stream_gateway_yaml(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires text.len <= 1048576
{
    out.clear(); report.clear();
    var in_stream = false; var stream_closed = false; var in_server = false;
    var listen_port: i64 = 0; var listen_tls_termination = false; var tls_passthrough = false;
    var server_host: u8[>..] = []; var upstream: u8[>..] = [];
    var route_index: i64 = 0; var pos: i64 = 0;
    while pos <= text.len {
        var end = find_byte(text, '\n', pos); if end < 0 { end = text.len; }
        let line = trim_ascii(text[pos..end]);
        if line.len > 0 && line[0] != '#' {
            if starts_with(line, "stream {") {
                if in_stream || stream_closed { report.append("blocking nginx stream Gateway API mapping: one stream block is required\n"); return false; }
                in_stream = true;
            } else if starts_with(line, "server {") {
                if !in_stream || in_server { report.append("blocking nginx stream Gateway API mapping: server must be inside stream\n"); return false; }
                in_server = true; listen_port = 0; listen_tls_termination = false; tls_passthrough = false;
                server_host.clear(); upstream.clear();
            } else if line[0] == '}' {
                if in_server {
                    if listen_port == 0 || upstream.len == 0 { report.append("blocking nginx stream Gateway API mapping: server requires listen and proxy_pass\n"); return false; }
                    if listen_tls_termination { report.append("blocking nginx stream Gateway API mapping: TLS termination needs explicit Gateway certificate configuration\n"); return false; }
                    var backend: u8[>..] = []; var backend_port: i64 = 0;
                    if !migration_parse_stream_backend(upstream, backend, backend_port) { report.append("blocking nginx stream Gateway API mapping: proxy_pass must be a direct tcp/http backend\n"); return false; }
                    route_index++; if !migration_emit_stream_gateway_yaml_route(route_index, listen_port, backend, backend_port, tls_passthrough, server_host, out, report) { return false; }
                    in_server = false;
                } else if in_stream {
                    in_stream = false; stream_closed = true;
                } else { report.append("blocking nginx stream Gateway API mapping: unmatched closing brace\n"); return false; }
            } else if !in_server {
                report.append("blocking nginx stream Gateway API mapping: unsupported directive outside stream server\n"); return false;
            } else {
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) { report.append("blocking nginx stream Gateway API mapping: malformed directive\n"); return false; }
                if bytes_eq(name, "listen") {
                    if listen_port != 0 || !migration_parse_stream_listen(value, listen_port, listen_tls_termination) { report.append("blocking nginx stream Gateway API mapping: invalid listen\n"); return false; }
                    if !migration_stream_listen_options_valid(line, listen_tls_termination) {
                        report.append("blocking nginx stream Gateway API mapping: unsupported listen option\n"); return false;
                    }
                } else if bytes_eq(name, "proxy_pass") {
                    if upstream.len > 0 { report.append("blocking nginx stream Gateway API mapping: duplicate proxy_pass\n"); return false; }
                    upstream.append(value);
                } else if bytes_eq(name, "server_name") {
                    if server_host.len > 0 { report.append("blocking nginx stream Gateway API mapping: duplicate server_name\n"); return false; }
                    server_host.append(value);
                } else if bytes_eq(name, "ssl_preread") {
                    if !bytes_eq(value, "on") { report.append("blocking nginx stream Gateway API mapping: ssl_preread must be on\n"); return false; }
                    tls_passthrough = true;
                } else {
                    report.append("blocking nginx stream Gateway API mapping: unsupported directive "); report.append(name); report.push('\n'); return false;
                }
            }
        }
        if end == text.len { break; }
        pos = end + 1;
    }
    if in_stream || in_server || !stream_closed || route_index == 0 { report.append("blocking nginx stream Gateway API mapping: no complete stream route was produced\n"); return false; }
    return true;
}

fn migration_safe_grpc_name(value: const u8[:], allow_dot: bool) -> bool
    requires value.len <= 256
{
    if value.len == 0 || value.len > 256 { return false; }
    for i in value.len {
        let byte = value[i];
        if !is_ascii_alnum(byte) && byte != '_' && (!allow_dot || byte != '.') { return false; }
        if i == 0 && (byte == '.' || byte == '_') { return false; }
        if i + 1 == value.len && (byte == '.' || byte == '_') { return false; }
    }
    return true;
}

fn migration_parse_grpc_location(path: const u8[:], service: u8[>..]&, method: u8[>..]&) -> bool
    requires path.len <= 2048
{
    if path.len == 0 || path[0] != '/' || find_byte(path, '?', 0) >= 0 || find_byte(path, '#', 0) >= 0 {
        return false;
    }
    var service_value: u8[>..] = []; var method_value: u8[>..] = [];
    if path.len > 1 {
        let rest = path[1..];
        let slash = find_byte(rest, '/', 0);
        if slash < 0 {
            for byte in rest { service_value.push(byte); }
        } else {
            if slash == 0 || slash + 1 < rest.len && find_byte(rest[slash + 1..], '/', 0) >= 0 { return false; }
            for byte in rest[..slash] { service_value.push(byte); }
            if slash + 1 < rest.len { for byte in rest[slash + 1..] { method_value.push(byte); } }
        }
    }
    if service_value.len > 0 && !migration_safe_grpc_name(service_value, true) { return false; }
    if method_value.len > 0 && !migration_safe_grpc_name(method_value, false) { return false; }
    service.clear(); service.append(service_value);
    method.clear(); method.append(method_value);
    return true;
}

fn migration_parse_grpc_backend_url(url: const u8[:], host: u8[>..]&, port: i64&) -> bool
    requires url.len <= 2048
{
    let value = trim_ascii(url);
    if value.len == 0 || find_byte(value, '$', 0) >= 0 { return false; }
    var rest = value; var grpc_scheme = false;
    if starts_with(value, "grpc://") { rest = value[7..]; grpc_scheme = true; }
    else if starts_with(value, "h2c://") { rest = value[6..]; grpc_scheme = true; }
    else { return false; }
    if !grpc_scheme || rest.len == 0 || find_byte(rest, '/', 0) >= 0 || find_byte(rest, '?', 0) >= 0 || find_byte(rest, '#', 0) >= 0 {
        return false;
    }
    let colon = find_byte(rest, ':', 0);
    var host_end = if colon >= 0 { colon } else { rest.len };
    if host_end <= 0 { return false; }
    var host_value: u8[>..] = [];
    for i in host_end { host_value.push(rest[i]); }
    if !migration_safe_backend_host(host_value) { return false; }
    var resolved_port: i64 = 80;
    if colon >= 0 {
        if colon + 1 >= rest.len { return false; }
        let parsed, parsed_ok = parse_uint(rest[colon + 1..]);
        if !parsed_ok || parsed <= 0 || parsed > 65535 { return false; }
        resolved_port = parsed as i64;
    }
    host.clear(); host.append(host_value); port = resolved_port;
    return true;
}

fn migration_grpc_listen_options_valid(line: const u8[:], tls_termination: bool&, http2: bool&) -> bool
    requires line.len <= 4096
{
    var name: u8[>..] = []; var endpoint: u8[>..] = []; var option: u8[>..] = [];
    let p1, ok1 = migration_next_token(line, 0, name);
    let p2, ok2 = migration_next_token(line, p1, endpoint);
    if !ok1 || !ok2 || !bytes_eq(name, "listen") { return false; }
    var pos = p2;
    while true {
        let next, has_option = migration_next_token(line, pos, option);
        if !has_option { return true; }
        if bytes_eq(option, "ssl") {
            if tls_termination { return false; }
            tls_termination = true;
        } else if bytes_eq(option, "http2") {
            if http2 { return false; }
            http2 = true;
        } else { return false; }
        pos = next;
    }
    return false;
}

fn migration_emit_grpc_gateway_yaml_route(
    host: const u8[:], path: const u8[:], backend_url: const u8[:], route_index: i64,
    out: u8[>..]&, report: u8[>..]&,
) -> bool
    requires host.len <= 253 && path.len <= 2048 && backend_url.len <= 2048 && route_index > 0 && route_index <= 256
{
    if !gateway_api_hostname_valid(host) { report.append("blocking nginx gRPC Gateway API mapping: invalid server_name\n"); return false; }
    var service: u8[>..] = []; var method: u8[>..] = [];
    if !migration_parse_grpc_location(path, service, method) { report.append("blocking nginx gRPC Gateway API mapping: location must be / or a gRPC service/method path\n"); return false; }
    var backend: u8[>..] = []; var port: i64 = 0;
    if !migration_parse_grpc_backend_url(backend_url, backend, port) { report.append("blocking nginx gRPC Gateway API mapping: grpc_pass must use grpc:// or h2c:// direct backend\n"); return false; }
    out.append("apiVersion: gateway.networking.k8s.io/v1\nkind: GRPCRoute\nmetadata:\n  name: nginx-grpc-"); format(out, route_index);
    out.append("\n  namespace: default\nspec:\n  parentRefs:\n    - name: public-gateway\n  hostnames:\n    - "); write_acl_quoted_str(out, host);
    out.append("\n  rules:\n    - ");
    if service.len > 0 {
        out.append("matches:\n        - method:\n            service: "); write_acl_quoted_str(out, service);
        if method.len > 0 { out.append("\n            method: "); write_acl_quoted_str(out, method); }
        out.append("\n      ");
    }
    var backend_name: u8[>..] = []; var backend_namespace: u8[>..] = [];
    if !gateway_api_backend_parts(backend, backend_name, backend_namespace) {
        report.append("blocking nginx gRPC Gateway API mapping: backend must be a Service name or <service>.<namespace>.svc.cluster.local\n"); return false;
    }
    out.append("backendRefs:\n        - name: "); write_acl_quoted_str(out, backend_name);
    if backend_namespace.len > 0 { out.append("\n          namespace: "); write_acl_quoted_str(out, backend_namespace); }
    out.append("\n          port: "); format(out, port); out.append("\n---\n");
    report.append("mapped nginx gRPC Gateway API GRPCRoute "); report.append(host); report.append(" "); report.append(path); report.push('\n');
    return true;
}

fn migration_nginx_import_grpc_gateway_yaml(text: const u8[:], out: u8[>..]&, report: u8[>..]&) -> bool
    requires text.len <= 1048576
{
    out.clear(); report.clear();
    var in_http = false; var in_server = false; var in_location = false; var outer_blocks: i64 = 0;
    var server_host: u8[>..] = []; var location_path: u8[>..] = []; var grpc_backend: u8[>..] = [];
    var listen_port: i64 = 0; var listen_tls = false; var listen_http2 = false; var route_index: i64 = 0; var pos: i64 = 0;
    while pos <= text.len {
        var end = find_byte(text, '\n', pos); if end < 0 { end = text.len; }
        let line = trim_ascii(text[pos..end]);
        if line.len > 0 && line[0] != '#' {
            if starts_with(line, "http {") { if in_http { report.append("blocking nginx gRPC Gateway API mapping: nested http block\n"); return false; } in_http = true; outer_blocks++; }
            else if starts_with(line, "stream {") { report.append("blocking nginx gRPC Gateway API mapping: stream is not an HTTP/2 gRPC route\n"); return false; }
            else if starts_with(line, "server {") {
                if !in_http || in_server { report.append("blocking nginx gRPC Gateway API mapping: server must be inside http\n"); return false; }
                in_server = true; listen_port = 0; listen_tls = false; listen_http2 = false; server_host.clear();
            } else if starts_with(line, "location ") {
                if !in_server || in_location { report.append("blocking nginx gRPC Gateway API mapping: invalid location nesting\n"); return false; }
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) || !bytes_eq(name, "location") { report.append("blocking nginx gRPC Gateway API mapping: malformed location\n"); return false; }
                location_path.clear(); location_path.append(value); grpc_backend.clear(); in_location = true;
            } else if line[0] == '}' {
                if in_location {
                    if listen_port == 0 || !listen_http2 || grpc_backend.len == 0 { report.append("blocking nginx gRPC Gateway API mapping: gRPC server requires listen http2 and grpc_pass\n"); return false; }
                    route_index++; if !migration_emit_grpc_gateway_yaml_route(server_host, location_path, grpc_backend, route_index, out, report) { return false; }
                    in_location = false; location_path.clear(); grpc_backend.clear();
                } else if in_server { in_server = false; server_host.clear(); }
                else if outer_blocks > 0 { outer_blocks--; in_http = false; }
                else { report.append("blocking nginx gRPC Gateway API mapping: unmatched closing brace\n"); return false; }
            } else if !in_server {
                report.append("blocking nginx gRPC Gateway API mapping: unsupported directive outside server\n"); return false;
            } else {
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) { report.append("blocking nginx gRPC Gateway API mapping: malformed directive\n"); return false; }
                if bytes_eq(name, "server_name") && !in_location {
                    if server_host.len > 0 { report.append("blocking nginx gRPC Gateway API mapping: duplicate server_name\n"); return false; }
                    server_host.append(value);
                } else if bytes_eq(name, "listen") && !in_location {
                    if listen_port != 0 || !migration_parse_stream_listen(value, listen_port, listen_tls) || !migration_grpc_listen_options_valid(line, listen_tls, listen_http2) { report.append("blocking nginx gRPC Gateway API mapping: invalid or unsupported listen\n"); return false; }
                    if listen_tls { report.append("blocking nginx gRPC Gateway API mapping: TLS termination is not expressed by GRPCRoute\n"); return false; }
                } else if bytes_eq(name, "ssl_certificate") || bytes_eq(name, "ssl_certificate_key") {
                    report.append("blocking nginx gRPC Gateway API mapping: TLS termination is not expressed by GRPCRoute\n"); return false;
                } else if bytes_eq(name, "grpc_pass") && in_location {
                    if grpc_backend.len > 0 { report.append("blocking nginx gRPC Gateway API mapping: duplicate grpc_pass\n"); return false; }
                    grpc_backend.append(value);
                } else if bytes_eq(name, "proxy_pass") && in_location {
                    report.append("blocking nginx gRPC Gateway API mapping: proxy_pass cannot become GRPCRoute\n"); return false;
                } else {
                    report.append("blocking nginx gRPC Gateway API mapping: unsupported directive "); report.append(name); report.push('\n'); return false;
                }
            }
        }
        if end == text.len { break; }
        pos = end + 1;
    }
    if in_http || in_server || in_location || outer_blocks != 0 || route_index == 0 { report.append("blocking nginx gRPC Gateway API mapping: no complete GRPCRoute was produced\n"); return false; }
    return true;
}

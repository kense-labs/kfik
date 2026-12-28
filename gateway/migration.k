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

fn migration_append_upstream_server(value: const u8[:], servers: u8[>..]&, report: u8[>..]&) -> bool
    requires true
{
    if !migration_safe_upstream(value) || starts_with(value, "http://") || starts_with(value, "https://") {
        report.append("blocking nginx mapping: invalid upstream server\n");
        return false;
    }
    if servers.len > 0 { servers.push('\n'); }
    servers.append("http://"); servers.append(value);
    return true;
}

fn migration_emit_upstream_servers(servers: const u8[:], out: u8[>..]&) -> bool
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
        out.append("{ url = "); write_acl_quoted_str(out, value); out.append(" }");
        count++;
        if end == servers.len { break; }
        pos = end + 1;
    }
    return count > 0;
}

fn migration_emit_nginx_route(
    host: const u8[:], path: const u8[:], upstream: const u8[:], upstream_name: const u8[:],
    upstream_servers: const u8[:], timeout: const u8[:],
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
    if !migration_safe_name(host) || path.len == 0 || path[0] != '/' || resolved_servers.len == 0 {
        report.append("blocking nginx mapping: server_name, location, and proxy_pass are required\n");
        return false;
    }
    let service = str("nginx-", host);
    out.append("services "); write_acl_quoted_str(out, service);
    out.append(" { load_balancer { servers = [");
    if !migration_emit_upstream_servers(resolved_servers, out) {
        report.append("blocking nginx mapping: upstream has no servers\n");
        return false;
    }
    if timeout.len > 0 { out.append("] request_timeout = "); write_acl_quoted_str(out, timeout); }
    else { out.append("]"); }
    out.append(" } }\nrouters "); write_acl_quoted_str(out, service);
    out.append(" { rule = Host("); write_acl_quoted_str(out, host);
    out.append(") && PathPrefix("); write_acl_quoted_str(out, path);
    out.append(") service = "); write_acl_quoted_str(out, service); out.append(" }\n");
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
            } else if starts_with(line, "server {") {
                if in_server || in_upstream { report.append("blocking nginx mapping: nested server block\n"); return false; }
                in_server = true; host.clear(); path.clear(); upstream.clear(); timeout.clear();
            } else if starts_with(line, "location ") {
                if !in_server || in_location { report.append("blocking nginx mapping: nested or out-of-server location\n"); return false; }
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) || !bytes_eq(name, "location") { return false; }
                path.clear(); path.append(value); in_location = true;
            } else if line[0] == '}' {
                if in_upstream {
                    if upstream_servers.len == 0 {
                        report.append("blocking nginx mapping: upstream has no server entries\n"); return false;
                    }
                    in_upstream = false;
                } else if in_location {
                    if !migration_emit_nginx_route(host, path, upstream, upstream_name, upstream_servers, timeout, out, report) { return false; }
                    in_location = false; path.clear(); upstream.clear(); timeout.clear();
                } else if in_server { in_server = false; host.clear(); }
                else if outer_blocks > 0 { outer_blocks--; }
                else { report.append("blocking nginx mapping: unmatched closing brace\n"); return false; }
            } else {
                var name: u8[>..] = []; var value: u8[>..] = [];
                if !migration_directive(line, name, value) { report.append("blocking nginx mapping: malformed directive\n"); return false; }
                if in_upstream && bytes_eq(name, "server") {
                    if !migration_append_upstream_server(value, upstream_servers, report) { return false; }
                }
                else if bytes_eq(name, "server_name") && in_server && !in_location { host.clear(); host.append(value); }
                else if bytes_eq(name, "proxy_pass") && in_location { upstream.clear(); upstream.append(value); }
                else if bytes_eq(name, "proxy_read_timeout") && in_location { timeout.clear(); timeout.append(value); }
                else if bytes_eq(name, "listen") || bytes_eq(name, "include") || bytes_eq(name, "default_type") ||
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

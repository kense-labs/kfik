namespace kgateway;

import std;

fn match_path_template(tmpl: const u8[:], path: const u8[:]) -> bool {
    if bytes_eq(tmpl, "/") { return bytes_eq(path, "/"); }
    if tmpl.len == 0 || path.len == 0 { return false; }
    var ti: i64 = 1;
    var pi: i64 = 1;
    if tmpl[0] != '/' || path[0] != '/' { return bytes_eq(tmpl, path); }
    while ti <= tmpl.len && pi <= path.len {
        if ti == tmpl.len && pi == path.len { return true; }
        if ti >= tmpl.len || pi >= path.len { return false; }
        var t_next = find_byte(tmpl, '/', ti);
        if t_next < 0 { t_next = tmpl.len; }
        var p_next = find_byte(path, '/', pi);
        if p_next < 0 { p_next = path.len; }
        let t_seg = tmpl[ti..t_next];
        let p_seg = path[pi..p_next];
        if bytes_eq(t_seg, "{id}") {
            if p_seg.len == 0 { return false; }
        } else {
            if !bytes_eq(t_seg, p_seg) { return false; }
        }
        if t_next == tmpl.len && p_next == path.len { return true; }
        if t_next == tmpl.len || p_next == path.len { return false; }
        ti = t_next + 1;
        pi = p_next + 1;
    }
    return false;
}

fn read_rule_quoted(s: const u8[:], pos: i64) -> const u8[:], i64, bool {
    if pos >= s.len { return "", pos, false; }
    let q = s[pos];
    if q != '`' && q != '"' && q != '\'' { return "", pos, false; }
    var p = pos + 1;
    while p < s.len {
        if s[p] == q { return s[pos + 1..p], p + 1, true; }
        p++;
    }
    return "", p, false;
}

fn skip_rule_ws(s: const u8[:], pos: i64) -> i64 {
    var p = pos;
    while p < s.len && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n') {
        p++;
    }
    return p;
}

fn strip_port_from_host(host: const u8[:]) -> const u8[:] {
    let colon = find_byte(host, ':');
    if colon >= 0 { return host[..colon]; }
    return host;
}

fn find_header_value(names: Span[:], vals: Span[:], buf: const u8[:], target_name: const u8[:]) -> const u8[:], bool {
    for i in names.len {
        if ascii_eq_ignore_case(span_slice(buf, names[i]), target_name) {
            return span_slice(buf, vals[i]), true;
        }
    }
    return "", false;
}

fn match_host_rule(pattern: const u8[:], host_with_port: const u8[:]) -> bool {
    let host = strip_port_from_host(host_with_port);
    if starts_with(pattern, "*.") {
        let suf = pattern[1..]; // ".example.com"
        if host.len <= suf.len { return false; }
        let tail = host[host.len - suf.len..];
        return ascii_eq_ignore_case(tail, suf);
    }
    return ascii_eq_ignore_case(host, pattern);
}

fn match_host_suffix(suffix: const u8[:], host_with_port: const u8[:]) -> bool {
    let host = strip_port_from_host(host_with_port);
    if host.len < suffix.len || suffix.len == 0 { return false; }
    return ascii_eq_ignore_case(host[host.len - suffix.len..], suffix);
}

recursive fn match_path_glob_at(pat: const u8[:], pi: i64, path: const u8[:], si: i64) -> bool {
    if pi == pat.len && si == path.len { return true; }
    if pi < pat.len && pat[pi] == '*' {
        if pi + 1 < pat.len && pat[pi + 1] == '*' {
            var k = si;
            while k <= path.len {
                if match_path_glob_at(pat, pi + 2, path, k) { return true; }
                k++;
            }
            return false;
        }
        var k = si;
        while k <= path.len {
            if match_path_glob_at(pat, pi + 1, path, k) { return true; }
            if k == path.len || path[k] == '/' { break; }
            k++;
        }
        return false;
    }
    if pi == pat.len || si == path.len { return false; }
    if pat[pi] != path[si] { return false; }
    return match_path_glob_at(pat, pi + 1, path, si + 1);
}

fn match_path_glob(pattern: const u8[:], path: const u8[:]) -> bool {
    return match_path_glob_at(pattern, 0, path, 0);
}

fn query_param_matches(query: const u8[:], key: const u8[:], val: const u8[:], check_val: bool) -> bool {
    if query.len == 0 { return false; }
    var pos: i64 = 0;
    while pos <= query.len {
        var amp = find_byte(query, '&', pos);
        let at_end = amp < 0;
        if at_end { amp = query.len; }
        let part = query[pos..amp];
        if part.len > 0 {
            let eq = find_byte(part, '=');
            let raw_k = if eq >= 0 { part[..eq] } else { part };
            var dec_k: u8[>..] = [];
            if url_decode(raw_k, true, dec_k) && bytes_eq(dec_k, key) {
                if !check_val { return true; }
                let raw_v = if eq >= 0 { part[eq + 1..] } else { "" };
                var dec_v: u8[>..] = [];
                if url_decode(raw_v, true, dec_v) && bytes_eq(dec_v, val) {
                    return true;
                }
            }
        }
        if at_end { break; }
        pos = amp + 1;
    }
    return false;
}

fn eval_rule_atom_ex(
    rule: const u8[:],
    pos: i64&,
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    query: const u8[:],
    client_ip: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> bool, bool {
    var p = skip_rule_ws(rule, pos);
    if p >= rule.len { return false, false; }
    let start = p;
    while p < rule.len && (is_ascii_alnum(rule[p]) || rule[p] == '_') { p++; }
    let fn_name = rule[start..p];
    p = skip_rule_ws(rule, p);
    if p >= rule.len || rule[p] != '(' { return false, false; }
    p++;
    p = skip_rule_ws(rule, p);
    let arg1, np1, ok1 = read_rule_quoted(rule, p);
    if !ok1 { return false, false; }
    p = skip_rule_ws(rule, np1);
    if p < rule.len && rule[p] == ',' {
        p = skip_rule_ws(rule, p + 1);
        let arg2, np2, ok2 = read_rule_quoted(rule, p);
        if !ok2 { return false, false; }
        p = skip_rule_ws(rule, np2);
        if p >= rule.len || rule[p] != ')' { return false, false; }
        pos = p + 1;
        if bytes_eq(fn_name, "Headers") {
            let hv, found = find_header_value(h_names, h_vals, h_buf, arg1);
            return found && bytes_eq(hv, arg2), true;
        }
        if bytes_eq(fn_name, "HeadersContains") {
            let hv, found = find_header_value(h_names, h_vals, h_buf, arg1);
            return found && find_bytes(hv, arg2) >= 0, true;
        }
        if bytes_eq(fn_name, "Query") {
            return query_param_matches(query, arg1, arg2, true), true;
        }
        return false, true;
    }
    if p >= rule.len || rule[p] != ')' { return false, false; }
    pos = p + 1;

    if bytes_eq(fn_name, "Path") {
        return bytes_eq(path, arg1), true;
    }
    if bytes_eq(fn_name, "PathPrefix") {
        return starts_with(path, arg1), true;
    }
    if bytes_eq(fn_name, "PathTemplate") {
        return match_path_template(arg1, path), true;
    }
    if bytes_eq(fn_name, "PathGlob") {
        return match_path_glob(arg1, path), true;
    }
    if bytes_eq(fn_name, "Method") {
        return ascii_eq_ignore_case(method, arg1), true;
    }
    if bytes_eq(fn_name, "Host") {
        return match_host_rule(arg1, host), true;
    }
    if bytes_eq(fn_name, "HostSuffix") {
        return match_host_suffix(arg1, host), true;
    }
    if bytes_eq(fn_name, "Query") {
        return query_param_matches(query, arg1, "", false), true;
    }
    if bytes_eq(fn_name, "ClientIP") {
        return client_ip.len > 0 && ip_matches_rule(client_ip, arg1), true;
    }
    return false, true;
}

recursive fn eval_rule_or_ex(
    rule: const u8[:],
    pos: i64&,
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    query: const u8[:],
    client_ip: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> bool, bool {
    var lhs, ok = eval_rule_and_ex(rule, pos, host, method, path, query, client_ip, h_names, h_vals, h_buf);
    if !ok { return false, false; }
    loop {
        let p = skip_rule_ws(rule, pos);
        if p + 1 < rule.len && rule[p] == '|' && rule[p + 1] == '|' {
            pos = p + 2;
            let rhs, ok2 = eval_rule_and_ex(rule, pos, host, method, path, query, client_ip, h_names, h_vals, h_buf);
            if !ok2 { return false, false; }
            lhs = lhs || rhs;
        } else {
            return lhs, true;
        }
    }
}

recursive fn eval_rule_and_ex(
    rule: const u8[:],
    pos: i64&,
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    query: const u8[:],
    client_ip: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> bool, bool {
    var lhs, ok = eval_rule_unary_ex(rule, pos, host, method, path, query, client_ip, h_names, h_vals, h_buf);
    if !ok { return false, false; }
    loop {
        let p = skip_rule_ws(rule, pos);
        if p + 1 < rule.len && rule[p] == '&' && rule[p + 1] == '&' {
            pos = p + 2;
            let rhs, ok2 = eval_rule_unary_ex(rule, pos, host, method, path, query, client_ip, h_names, h_vals, h_buf);
            if !ok2 { return false, false; }
            lhs = lhs && rhs;
        } else {
            return lhs, true;
        }
    }
}

recursive fn eval_rule_unary_ex(
    rule: const u8[:],
    pos: i64&,
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    query: const u8[:],
    client_ip: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> bool, bool {
    let p = skip_rule_ws(rule, pos);
    if p < rule.len && rule[p] == '!' {
        pos = p + 1;
        let v, ok = eval_rule_unary_ex(rule, pos, host, method, path, query, client_ip, h_names, h_vals, h_buf);
        return !v, ok;
    }
    if p < rule.len && rule[p] == '(' {
        pos = p + 1;
        let v, ok = eval_rule_or_ex(rule, pos, host, method, path, query, client_ip, h_names, h_vals, h_buf);
        if !ok { return false, false; }
        let p2 = skip_rule_ws(rule, pos);
        if p2 >= rule.len || rule[p2] != ')' { return false, false; }
        pos = p2 + 1;
        return v, true;
    }
    pos = p;
    return eval_rule_atom_ex(rule, pos, host, method, path, query, client_ip, h_names, h_vals, h_buf);
}

fn eval_router_rule_ex(
    rule: const u8[:],
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    query: const u8[:],
    client_ip: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> bool {
    var pos: i64 = 0;
    let res, ok = eval_rule_or_ex(rule, pos, host, method, path, query, client_ip, h_names, h_vals, h_buf);
    if !ok { return false; }
    pos = skip_rule_ws(rule, pos);
    return pos == rule.len && res;
}

fn eval_router_rule(
    rule: const u8[:],
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> bool {
    return eval_router_rule_ex(rule, host, method, path, "", "", h_names, h_vals, h_buf);
}

fn router_allows_entrypoint(cfg: GatewayConfig&, rt_idx: i64, ep_name: const u8[:]) -> bool {
    let rt .= cfg.routers[rt_idx];
    if ep_name.len == 0 || rt.entrypoint_count <= 0 { return true; }
    for ei in rt.entrypoint_count {
        if bytes_eq(cfg_str(cfg, rt.entrypoints[ei]), ep_name) { return true; }
    }
    return false;
}

fn match_router_ex(
    cfg: GatewayConfig&,
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    query: const u8[:],
    client_ip: const u8[:],
    ep_name: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> i64 {
    var best_idx: i64 = -1;
    var best_prio: i64 = -9223372036854775807;
    var best_len: i64 = -1;
    for i in cfg.routers.len {
        if !router_allows_entrypoint(cfg, i, ep_name) { continue; }
        let rule = cfg_str(cfg, cfg.routers[i].rule);
        if eval_router_rule_ex(rule, host, method, path, query, client_ip, h_names, h_vals, h_buf) {
            let prio = cfg.routers[i].priority;
            if best_idx < 0 || prio > best_prio || (prio == best_prio && rule.len > best_len) {
                best_idx = i;
                best_prio = prio;
                best_len = rule.len;
            }
        }
    }
    return best_idx;
}

fn match_router(
    cfg: GatewayConfig&,
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> i64 {
    return match_router_ex(cfg, host, method, path, "", "", "", h_names, h_vals, h_buf);
}

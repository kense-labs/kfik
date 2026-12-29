namespace kgateway;

import std;

fn match_path_template(tmpl: const u8[:], path: const u8[:]) -> bool {
    if bytes_eq(tmpl, "/") { return bytes_eq(path, "/"); }
    if tmpl.len == 0 || path.len == 0 { return false; }
    var ti: i64 = 1;
    var pi: i64 = 1;
    if tmpl[0] != '/' || path[0] != '/' { return bytes_eq(tmpl, path); } // bce:elide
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
    if starts_with(host, "[") {
        let end = find_byte(host, ']');
        if end > 0 && end + 1 < host.len && host[end + 1] == ':' { return host[..end + 1]; }
        return host;
    }
    let colon = find_byte(host, ':');
    if colon >= 0 { return host[..colon]; }
    return host;
}

fn find_header_value(names: Span[:], vals: Span[:], buf: const u8[:], target_name: const u8[:]) -> const u8[:], bool {
    for i in names.len {
        if ascii_eq_ignore_case(span_slice(buf, names[i]), target_name) { // bce:elide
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

const ROUTER_OP_PATH: u8 = 1;
const ROUTER_OP_PATH_PREFIX: u8 = 2;
const ROUTER_OP_PATH_TEMPLATE: u8 = 3;
const ROUTER_OP_PATH_GLOB: u8 = 4;
const ROUTER_OP_METHOD: u8 = 5;
const ROUTER_OP_HOST: u8 = 6;
const ROUTER_OP_HOST_SUFFIX: u8 = 7;
const ROUTER_OP_QUERY_KEY: u8 = 8;
const ROUTER_OP_QUERY_KV: u8 = 9;
const ROUTER_OP_CLIENT_IP: u8 = 10;
const ROUTER_OP_HEADERS: u8 = 11;
const ROUTER_OP_HEADERS_CONTAINS: u8 = 12;
const ROUTER_OP_FALSE: u8 = 13;
const ROUTER_OP_NOT: u8 = 20;
const ROUTER_OP_AND: u8 = 21;
const ROUTER_OP_OR: u8 = 22;

const ROUTER_VM_MAX_STACK: i64 = 64;
const ROUTER_MAX_COMPILED_OPS: i64 = 65536;

fn compile_rule_atom(rule: const u8[:], base_off: i64, pos: i64&, out: RouterRuleOp[>..]&) -> bool {
    var p = skip_rule_ws(rule, pos);
    if p >= rule.len { return false; }
    let start = p;
    while p < rule.len && (is_ascii_alnum(rule[p]) || rule[p] == '_') { p++; }
    let fn_name = rule[start..p];
    p = skip_rule_ws(rule, p);
    if p >= rule.len || rule[p] != '(' { return false; }
    p++;
    p = skip_rule_ws(rule, p);
    if p >= rule.len { return false; }
    let q1 = rule[p];
    if q1 != '`' && q1 != '"' && q1 != '\'' { return false; }
    var p1 = p + 1;
    while p1 < rule.len && rule[p1] != q1 { p1++; }
    if p1 >= rule.len { return false; }
    let sp1 = Span { off: base_off + p + 1, len: p1 - (p + 1) };
    p = skip_rule_ws(rule, p1 + 1);
    if p < rule.len && rule[p] == ',' {
        p = skip_rule_ws(rule, p + 1);
        if p >= rule.len { return false; }
        let q2 = rule[p];
        if q2 != '`' && q2 != '"' && q2 != '\'' { return false; }
        var p2 = p + 1;
        while p2 < rule.len && rule[p2] != q2 { p2++; }
        if p2 >= rule.len { return false; }
        let sp2 = Span { off: base_off + p + 1, len: p2 - (p + 1) };
        p = skip_rule_ws(rule, p2 + 1);
        if p >= rule.len || rule[p] != ')' { return false; }
        pos = p + 1;
        var kind: u8 = ROUTER_OP_FALSE;
        if bytes_eq(fn_name, "Headers") { kind = ROUTER_OP_HEADERS; }
        else if bytes_eq(fn_name, "HeadersContains") { kind = ROUTER_OP_HEADERS_CONTAINS; }
        else if bytes_eq(fn_name, "Query") { kind = ROUTER_OP_QUERY_KV; }
        out.push(RouterRuleOp { kind: kind, arg1: sp1, arg2: sp2 });
        return true;
    }
    if p >= rule.len || rule[p] != ')' { return false; }
    pos = p + 1;
    var kind: u8 = ROUTER_OP_FALSE;
    if bytes_eq(fn_name, "Path") { kind = ROUTER_OP_PATH; }
    else if bytes_eq(fn_name, "PathPrefix") { kind = ROUTER_OP_PATH_PREFIX; }
    else if bytes_eq(fn_name, "PathTemplate") { kind = ROUTER_OP_PATH_TEMPLATE; }
    else if bytes_eq(fn_name, "PathGlob") { kind = ROUTER_OP_PATH_GLOB; }
    else if bytes_eq(fn_name, "Method") { kind = ROUTER_OP_METHOD; }
    else if bytes_eq(fn_name, "Host") { kind = ROUTER_OP_HOST; }
    else if bytes_eq(fn_name, "HostSuffix") { kind = ROUTER_OP_HOST_SUFFIX; }
    else if bytes_eq(fn_name, "Query") { kind = ROUTER_OP_QUERY_KEY; }
    else if bytes_eq(fn_name, "ClientIP") { kind = ROUTER_OP_CLIENT_IP; }
    out.push(RouterRuleOp { kind: kind, arg1: sp1, .. });
    return true;
}

recursive fn compile_rule_or(rule: const u8[:], base_off: i64, pos: i64&, out: RouterRuleOp[>..]&) -> bool {
    if !compile_rule_and(rule, base_off, pos, out) { return false; }
    loop {
        let p = skip_rule_ws(rule, pos);
        if p + 1 < rule.len && rule[p] == '|' && rule[p + 1] == '|' {
            pos = p + 2;
            if !compile_rule_and(rule, base_off, pos, out) { return false; }
            out.push(RouterRuleOp { kind: ROUTER_OP_OR, .. });
        } else {
            return true;
        }
    }
}

recursive fn compile_rule_and(rule: const u8[:], base_off: i64, pos: i64&, out: RouterRuleOp[>..]&) -> bool {
    if !compile_rule_unary(rule, base_off, pos, out) { return false; }
    loop {
        let p = skip_rule_ws(rule, pos);
        if p + 1 < rule.len && rule[p] == '&' && rule[p + 1] == '&' {
            pos = p + 2;
            if !compile_rule_unary(rule, base_off, pos, out) { return false; }
            out.push(RouterRuleOp { kind: ROUTER_OP_AND, .. });
        } else {
            return true;
        }
    }
}

recursive fn compile_rule_unary(rule: const u8[:], base_off: i64, pos: i64&, out: RouterRuleOp[>..]&) -> bool {
    let p = skip_rule_ws(rule, pos);
    if p < rule.len && rule[p] == '!' {
        pos = p + 1;
        if !compile_rule_unary(rule, base_off, pos, out) { return false; }
        out.push(RouterRuleOp { kind: ROUTER_OP_NOT, .. });
        return true;
    }
    if p < rule.len && rule[p] == '(' {
        pos = p + 1;
        if !compile_rule_or(rule, base_off, pos, out) { return false; }
        let p2 = skip_rule_ws(rule, pos);
        if p2 >= rule.len || rule[p2] != ')' { return false; }
        pos = p2 + 1;
        return true;
    }
    pos = p;
    return compile_rule_atom(rule, base_off, pos, out);
}

fn eval_compiled_router_vm(
    cfg: GatewayConfig&,
    ops_off: i64,
    ops_len: i64,
    host: const u8[:],
    method: const u8[:],
    path: const u8[:],
    query: const u8[:],
    client_ip: const u8[:],
    h_names: Span[:],
    h_vals: Span[:],
    h_buf: const u8[:],
) -> bool {
    if ops_len <= 0 || ops_off < 0 || ops_off + ops_len > cfg.compiled_ops.len { return false; }
    var stack: bool[64] = [false; 64];
    var sp: i64 = 0;
    for oi in ops_len {
        let op = cfg.compiled_ops[ops_off + oi];
        let k = op.kind;
        if k == ROUTER_OP_NOT {
            let next_sp, ok = router_vm_stack_after_op(sp, 1, ROUTER_VM_MAX_STACK);
            if !ok { return false; }
            stack[next_sp - 1] = !stack[next_sp - 1];
            sp = next_sp;
            continue;
        }
        if k == ROUTER_OP_AND || k == ROUTER_OP_OR {
            let next_sp, ok = router_vm_stack_after_op(sp, 2, ROUTER_VM_MAX_STACK);
            if !ok { return false; }
            let rhs = stack[next_sp];
            let lhs = stack[next_sp - 1];
            stack[next_sp - 1] = if k == ROUTER_OP_AND { lhs && rhs } else { lhs || rhs };
            sp = next_sp;
            continue;
        }
        let next_sp, ok = router_vm_stack_after_op(sp, 0, ROUTER_VM_MAX_STACK);
        if !ok { return false; }
        let a1 = cfg_str(cfg, op.arg1);
        var val = false;
        if k == ROUTER_OP_PATH_PREFIX { val = starts_with(path, a1); }
        else if k == ROUTER_OP_PATH { val = bytes_eq(path, a1); }
        else if k == ROUTER_OP_HOST { val = match_host_rule(a1, host); }
        else if k == ROUTER_OP_METHOD { val = ascii_eq_ignore_case(method, a1); }
        else if k == ROUTER_OP_PATH_TEMPLATE { val = match_path_template(a1, path); }
        else if k == ROUTER_OP_PATH_GLOB { val = match_path_glob(a1, path); }
        else if k == ROUTER_OP_HOST_SUFFIX { val = match_host_suffix(a1, host); }
        else if k == ROUTER_OP_QUERY_KEY { val = query_param_matches(query, a1, "", false); }
        else if k == ROUTER_OP_QUERY_KV { val = query_param_matches(query, a1, cfg_str(cfg, op.arg2), true); }
        else if k == ROUTER_OP_CLIENT_IP { val = client_ip.len > 0 && ip_matches_rule(client_ip, a1); }
        else if k == ROUTER_OP_HEADERS {
            let hv, found = find_header_value(h_names, h_vals, h_buf, a1);
            val = found && bytes_eq(hv, cfg_str(cfg, op.arg2));
        } else if k == ROUTER_OP_HEADERS_CONTAINS {
            let hv, found = find_header_value(h_names, h_vals, h_buf, a1);
            val = found && find_bytes(hv, cfg_str(cfg, op.arg2)) >= 0;
        }
        stack[sp] = val;
        sp = next_sp;
    }
    return sp == 1 && stack[0];
}

fn server_resolved_parts(cfg: GatewayConfig&, svc_idx: i64, backend: i64) -> bool, const u8[:], i32, const u8[:], u64 {
    let srv = cfg.services[svc_idx].servers[backend];
    if srv.parsed_ok {
        return srv.use_tls, cfg_str(cfg, srv.host), srv.port, cfg_str(cfg, srv.base_path), srv.url_hash;
    }
    let url = cfg_str(cfg, srv.url);
    let use_tls, host, port, base_path = parse_url_parts(url);
    return use_tls, host, port, base_path, fnv1a_64(url);
}

fn compile_gateway_hot_tables_append(cfg: GatewayConfig&) {
    // 1. Pre-parse service strategies and backend server URLs once at config load.
    for si in cfg.services.len {
        let strat = cfg_str(cfg, cfg.services[si].strategy);
        var sk: u8 = 0;
        if bytes_eq(strat, "weighted") { sk = 1; }
        else if bytes_eq(strat, "least_conn") || bytes_eq(strat, "least_connections") { sk = 2; }
        else if bytes_eq(strat, "random") { sk = 3; }
        cfg.services[si].strategy_kind = sk;
        var all_plain = cfg.services[si].server_count > 0;
        var url_copy: u8[>..] = [];
        var auth_tmp: u8[>..] = [];
        let sc = min(cfg.services[si].server_count, 16);
        for bi in sc {
            let url_sp = cfg.services[si].servers[bi].url;
            url_copy.clear();
            url_copy.append(cfg_str(cfg, url_sp));
            let use_tls, host, port, base_path = parse_url_parts(url_copy);
            if use_tls || starts_with(url_copy, "https://") { all_plain = false; }
            auth_tmp.clear();
            if host.len > 0 && port > 0 {
                append_upstream_authority(host, port, auth_tmp);
            }
            let host_sp = arena_push(cfg.buf, host);
            let bp_sp = arena_push(cfg.buf, base_path);
            let auth_sp = arena_push(cfg.buf, auth_tmp);
            let uhash = fnv1a_64(url_copy);
            cfg.services[si].servers[bi].parsed_ok = true;
            cfg.services[si].servers[bi].use_tls = use_tls;
            cfg.services[si].servers[bi].port = port;
            cfg.services[si].servers[bi].host = host_sp;
            cfg.services[si].servers[bi].base_path = bp_sp;
            cfg.services[si].servers[bi].authority = auth_sp;
            cfg.services[si].servers[bi].url_hash = uhash;
        }
        cfg.services[si].all_plain_http = all_plain;
    }

    // 2. Compile router rules into O(1) fast matchers or flat RPN VM ops.
    var tmp_ops: RouterRuleOp[>..] = [];
    for ri in cfg.routers.len {
        cfg.routers[ri].resolved_service_idx = find_service_index(cfg, cfg_str(cfg, cfg.routers[ri].service));
        let rule_sp = cfg.routers[ri].rule;
        let rule = cfg_str(cfg, rule_sp);
        tmp_ops.clear();
        var pos: i64 = 0;
        let ok = compile_rule_or(rule, rule_sp.off, pos, tmp_ops) && skip_rule_ws(rule, pos) == rule.len;
        cfg.routers[ri].fast_kind = 0;
        cfg.routers[ri].fast_arg1 = Span { .. };
        cfg.routers[ri].fast_arg2 = Span { .. };
        cfg.routers[ri].rule_ops_off = 0;
        cfg.routers[ri].rule_ops_len = 0;
        cfg.routers[ri].compiled = ok;
        if !ok || tmp_ops.len == 0 { continue; }
        // Recognize the most common 1-atom and 2-atom AND patterns as zero-overhead fast paths.
        if tmp_ops.len == 1 {
            let o0 = tmp_ops[0];
            if o0.kind == ROUTER_OP_PATH_PREFIX {
                cfg.routers[ri].fast_kind = 1;
                cfg.routers[ri].fast_arg1 = o0.arg1;
                continue;
            }
            if o0.kind == ROUTER_OP_PATH {
                cfg.routers[ri].fast_kind = 2;
                cfg.routers[ri].fast_arg1 = o0.arg1;
                continue;
            }
            if o0.kind == ROUTER_OP_HOST {
                cfg.routers[ri].fast_kind = 3;
                cfg.routers[ri].fast_arg1 = o0.arg1;
                continue;
            }
            if o0.kind == ROUTER_OP_PATH_TEMPLATE {
                cfg.routers[ri].fast_kind = 6;
                cfg.routers[ri].fast_arg1 = o0.arg1;
                continue;
            }
            if o0.kind == ROUTER_OP_PATH_GLOB {
                cfg.routers[ri].fast_kind = 7;
                cfg.routers[ri].fast_arg1 = o0.arg1;
                continue;
            }
        } else if tmp_ops.len == 3 && tmp_ops[2].kind == ROUTER_OP_AND {
            let o0 = tmp_ops[0];
            let o1 = tmp_ops[1];
            if o0.kind == ROUTER_OP_HOST && o1.kind == ROUTER_OP_PATH_PREFIX {
                cfg.routers[ri].fast_kind = 4;
                cfg.routers[ri].fast_arg1 = o0.arg1;
                cfg.routers[ri].fast_arg2 = o1.arg1;
                continue;
            }
            if o0.kind == ROUTER_OP_PATH_PREFIX && o1.kind == ROUTER_OP_HOST {
                cfg.routers[ri].fast_kind = 4;
                cfg.routers[ri].fast_arg1 = o1.arg1;
                cfg.routers[ri].fast_arg2 = o0.arg1;
                continue;
            }
            if o0.kind == ROUTER_OP_METHOD && o1.kind == ROUTER_OP_PATH_PREFIX {
                cfg.routers[ri].fast_kind = 5;
                cfg.routers[ri].fast_arg1 = o0.arg1;
                cfg.routers[ri].fast_arg2 = o1.arg1;
                continue;
            }
            if o0.kind == ROUTER_OP_PATH_PREFIX && o1.kind == ROUTER_OP_METHOD {
                cfg.routers[ri].fast_kind = 5;
                cfg.routers[ri].fast_arg1 = o1.arg1;
                cfg.routers[ri].fast_arg2 = o0.arg1;
                continue;
            }
        }
        if router_max_ops_admit(cfg.compiled_ops.len, tmp_ops.len, ROUTER_MAX_COMPILED_OPS) {
            cfg.routers[ri].rule_ops_off = cfg.compiled_ops.len;
            cfg.routers[ri].rule_ops_len = tmp_ops.len;
            for op in tmp_ops { cfg.compiled_ops.push(op); }
        } else {
            cfg.routers[ri].compiled = false;
        }
    }

    // 3. Build descending (priority, rule.len, -idx) dispatch order so match_router_ex short-circuits on first match.
    for ri in cfg.routers.len {
        let cand_prio = cfg.routers[ri].priority;
        let cand_len = cfg.routers[ri].rule.len;
        cfg.router_order.push(ri);
        var j = cfg.router_order.len - 1;
        while j > 0 {
            let prev = cfg.router_order[j - 1];
            if router_is_better_match(cand_prio, cand_len, cfg.routers[prev].priority, cfg.routers[prev].rule.len) {
                cfg.router_order[j] = prev;
                cfg.router_order[j - 1] = ri;
                j--;
            } else {
                break;
            }
        }
    }
}

fn compile_gateway_hot_tables(cfg: GatewayConfig&) {
    cfg.compiled_ops.clear();
    cfg.router_order.clear();
    compile_gateway_hot_tables_append(cfg);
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
    if cfg.router_order.len != cfg.routers.len {
        compile_gateway_hot_tables(cfg);
    }
    let n_order = cfg.router_order.len;
    let n_routers = cfg.routers.len;
    for oi in n_order {
        let i = cfg.router_order[oi];
        if !router_order_index_valid(i, n_routers) { continue; }
        if !router_allows_entrypoint(cfg, i, ep_name) { continue; }
        let rt .= cfg.routers[i];
        let fk = rt.fast_kind;
        if fk == 1 {
            if starts_with(path, cfg_str(cfg, rt.fast_arg1)) { return i; }
            continue;
        }
        if fk == 2 {
            if bytes_eq(path, cfg_str(cfg, rt.fast_arg1)) { return i; }
            continue;
        }
        if fk == 3 {
            if match_host_rule(cfg_str(cfg, rt.fast_arg1), host) { return i; }
            continue;
        }
        if fk == 4 {
            if starts_with(path, cfg_str(cfg, rt.fast_arg2)) && match_host_rule(cfg_str(cfg, rt.fast_arg1), host) { return i; }
            continue;
        }
        if fk == 5 {
            if starts_with(path, cfg_str(cfg, rt.fast_arg2)) && ascii_eq_ignore_case(method, cfg_str(cfg, rt.fast_arg1)) { return i; }
            continue;
        }
        if fk == 6 {
            if match_path_template(cfg_str(cfg, rt.fast_arg1), path) { return i; }
            continue;
        }
        if fk == 7 {
            if match_path_glob(cfg_str(cfg, rt.fast_arg1), path) { return i; }
            continue;
        }
        if rt.compiled && rt.rule_ops_len > 0 {
            if eval_compiled_router_vm(cfg, rt.rule_ops_off, rt.rule_ops_len, host, method, path, query, client_ip, h_names, h_vals, h_buf) {
                return i;
            }
            continue;
        }
        if eval_router_rule_ex(cfg_str(cfg, rt.rule), host, method, path, query, client_ip, h_names, h_vals, h_buf) {
            return i;
        }
    }
    return -1;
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

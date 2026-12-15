namespace kgateway;

import std;
import os;
import net;
import json;

fn docker_begin_mark() -> const u8[:] { "# BEGIN DOCKER PROVIDERS" }
fn docker_end_mark() -> const u8[:] { "# END DOCKER PROVIDERS" }

fn docker_api_get(
    host: const u8[:],
    api_path: const u8[:],
    timeout_ms: i64,
    out_body: u8[>..]&,
    err: u8[>..]&,
) -> bool {
    out_body.clear();
    err.clear();
    let max_bytes: i64 = 16777216;
    let eff_t = clamp(timeout_ms, 100, 300000);

    var full_path: u8[>..] = [];
    full_path.append("/v1.41");
    full_path.append(api_path);

    if starts_with(host, "tcp://") || starts_with(host, "http://") {
        let rest = if starts_with(host, "tcp://") { host[6..] } else { host[7..] };
        var url: u8[>..] = [];
        url.append("http://");
        url.append(discovery_strip_trailing_slashes(rest));
        url.append(full_path);

        var resp = HttpMessage { .. };
        if !http_client_request_timeout("GET", url, "", "", "", "", "", eff_t, resp) {
            err.append("Docker TCP GET '");
            err.append(url);
            err.append("' failed");
            return false;
        }
        if resp.status_code < 200 || resp.status_code >= 300 {
            err.append("Docker TCP GET '");
            err.append(url);
            err.append("' returned status ");
            format(err, resp.status_code);
            return false;
        }
        let b = msg_str(resp, resp.body);
        if b.len > max_bytes {
            err.append("Docker response exceeds 16777216 byte limit");
            return false;
        }
        out_body.append(b);
        return true;
    }

    let fd = net::connect_unix(host);
    if fd <= 0 {
        err.append("cannot connect to '");
        err.append(host);
        err.push('\'');
        return false;
    }
    let _ = net::set_timeout(fd, eff_t as! i32, eff_t as! i32);
    let tr = Transport { net_fd: fd, tls_ssl: 0 };

    var req: u8[>..] = [];
    req.append("GET ");
    req.append(full_path);
    req.append(" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");

    let ok_w = transport_write_all(tr, req);
    var resp = HttpMessage { .. };
    var r_rc: i64 = 0;
    if ok_w {
        let dummy_client = Transport { net_fd: -1, tls_ssl: 0 };
        let rc_val, _ = http_read_response_and_maybe_stream(tr, resp, false, dummy_client);
        r_rc = rc_val;
    }
    transport_close(tr);

    if !ok_w || r_rc <= 0 {
        err.append("Docker Unix request failed on '");
        err.append(host);
        err.push('\'');
        return false;
    }
    if resp.status_code < 200 || resp.status_code >= 300 {
        err.append("Docker Unix API GET '");
        err.append(full_path);
        err.append("' returned status ");
        format(err, resp.status_code);
        return false;
    }
    let b = msg_str(resp, resp.body);
    if b.len > max_bytes {
        err.append("Docker response exceeds 16777216 byte limit");
        return false;
    }
    out_body.append(b);
    return true;
}

fn docker_probe_activation(cfg: GatewayConfig&, err: u8[>..]&) -> bool {
    err.clear();
    let h = docker_host_eff(cfg);
    var body: u8[>..] = [];
    var inner: u8[>..] = [];
    if !docker_api_get(h, "/_ping", 5000, body, inner) {
        err.append("providers.docker cannot activate: Docker daemon unreachable at '");
        err.append(h);
        err.append("': ");
        err.append(inner);
        return false;
    }
    return true;
}

fn docker_sanitize_name(name: const u8[:], out: u8[>..]&) {
    out.clear();
    var start: i64 = 0;
    while start < name.len && name[start] == '/' {
        start++;
    }
    for i in start..name.len {
        let c = name[i];
        if c >= 'A' && c <= 'Z' {
            out.push(c + 32);
        } else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
            out.push(c);
        } else {
            out.push('-');
        }
    }
}

fn docker_valid_ip(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    let _, ok4 = parse_ipv4_u32(s);
    if ok4 { return true; }
    if s.len < 2 || s.len > 45 || find_byte(s, ':') < 0 { return false; }
    for i in s.len {
        let c = s[i];
        let is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if !is_hex && c != ':' && c != '.' { return false; }
    }
    let dc = find_bytes(s, "::");
    if dc >= 0 && find_bytes(s[dc + 1..], "::") >= 0 {
        return false;
    }
    return true;
}

fn docker_parse_strategy(
    raw: const u8[:],
    has_val: bool,
    out_strat: u8[>..]&,
    err: u8[>..]&,
) -> bool {
    out_strat.clear();
    if !has_val {
        out_strat.append("round_robin");
        return true;
    }
    let t = trim_ascii(raw);
    if bytes_eq(t, "round-robin") {
        out_strat.append("round_robin");
        return true;
    }
    if bytes_eq(t, "weighted") {
        out_strat.append("weighted");
        return true;
    }
    if bytes_eq(t, "least-connections") {
        out_strat.append("least_conn");
        return true;
    }
    if bytes_eq(t, "random") {
        out_strat.append("random");
        return true;
    }
    err.append("unknown strategy: ");
    err.append(t);
    return false;
}

fn docker_parse_priority(raw: const u8[:], has_val: bool, out_prio: i64&, err: u8[>..]&) -> bool {
    if !has_val {
        out_prio = 0;
        return true;
    }
    let t = trim_ascii(raw);
    if t.len == 0 {
        err.append("empty priority");
        return false;
    }
    let pv, ok = parse_i64_slice(t);
    if !ok || pv < -2147483648 || pv > 2147483647 {
        err.append("invalid priority: '");
        err.append(t);
        err.push('\'');
        return false;
    }
    out_prio = pv;
    return true;
}

struct DockerCont {
    id: Span = Span { .. },
    first_name: Span = Span { .. },
    names_joined: Span = Span { .. },
    ip: Span = Span { .. },
    has_enable: bool = false,
    lbl_enable: Span = Span { .. },
    has_port: bool = false,
    lbl_port: Span = Span { .. },
    has_strategy: bool = false,
    lbl_strategy: Span = Span { .. },
    has_weight: bool = false,
    lbl_weight: Span = Span { .. },
    has_protocol: bool = false,
    lbl_protocol: Span = Span { .. },
    has_ep_addr: bool = false,
    lbl_ep_addr: Span = Span { .. },
    has_rule: bool = false,
    lbl_rule: Span = Span { .. },
    has_router_eps: bool = false,
    lbl_router_eps: Span = Span { .. },
    has_router_mws: bool = false,
    lbl_router_mws: Span = Span { .. },
    has_router_prio: bool = false,
    lbl_router_prio: Span = Span { .. },
}

root struct DockerArena {
    items: DockerCont[>..] = [],
    buf: u8[>..] = [],
}

fn docker_make_label_key(prefix: const u8[:], suffix: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(prefix);
    out.push('.');
    out.append(suffix);
}

fn docker_emit_csv_acl_list(csv: const u8[:], out: u8[>..]&) {
    out.push('[');
    var start: i64 = 0;
    var first = true;
    while start <= csv.len {
        var end = start;
        while end < csv.len && csv[end] != ',' { end++; }
        let part = trim_ascii(csv[start..end]);
        start = end + 1;
        if part.len == 0 { continue; }
        if !first { out.push(' '); }
        first = false;
        write_acl_quoted_str(out, part);
    }
    out.push(']');
}

fn render_provider_listener(
    cfg: GatewayConfig&, name: const u8[:], protocol: const u8[:], listen: const u8[:], body: u8[>..]&,
) {
    let listener = str(name, "-", protocol);
    if find_entrypoint_index(cfg, listener) < 0 {
        body.append("entrypoints ");
        write_acl_quoted_str(body, listener);
        body.append(" { address = ");
        write_acl_quoted_str(body, listen);
        body.append(" protocol = ");
        write_acl_quoted_str(body, protocol);
        body.append(" service = ");
        write_acl_quoted_str(body, name);
        body.append(" }\n");
    }
}

fn docker_render_block(
    containers_json: const u8[:],
    prefix: const u8[:],
    static_cfg: GatewayConfig&,
    out: u8[>..]&,
    err: u8[>..]&,
) -> bool {
    out.clear();
    err.clear();

    var arena = DockerArena { .. };
    var k_en: u8[>..] = [];
    var k_port: u8[>..] = [];
    var k_strat: u8[>..] = [];
    var k_wt: u8[>..] = [];
    var k_proto: u8[>..] = [];
    var k_ep_addr: u8[>..] = [];
    var k_rule: u8[>..] = [];
    var k_r_eps: u8[>..] = [];
    var k_r_mws: u8[>..] = [];
    var k_r_prio: u8[>..] = [];
    docker_make_label_key(prefix, "enable", k_en);
    docker_make_label_key(prefix, "service.port", k_port);
    docker_make_label_key(prefix, "service.strategy", k_strat);
    docker_make_label_key(prefix, "service.weight", k_wt);
    docker_make_label_key(prefix, "protocol", k_proto);
    docker_make_label_key(prefix, "entrypoint.address", k_ep_addr);
    docker_make_label_key(prefix, "router.rule", k_rule);
    docker_make_label_key(prefix, "router.entrypoints", k_r_eps);
    docker_make_label_key(prefix, "router.middlewares", k_r_mws);
    docker_make_label_key(prefix, "router.priority", k_r_prio);

    {
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let root, _ = json::parse(containers_json, doc, decoded);
        if !root {
            err.append("Docker API parse error");
            return false;
        }
        var is_arr = false;
        match root.val {
            Arr => { is_arr = true; },
            _ => {},
        }
        if !is_arr {
            err.append("Docker API parse error");
            return false;
        }

        var c = root.first;
        while c {
            var rec = DockerCont { .. };
            let id_s, id_ok = json::as_string(json::member(c, "Id"));
            if id_ok { rec.id = arena_push(arena.buf, id_s); }

            let names_n = json::member(c, "Names");
            if names_n {
                var joined: u8[>..] = [];
                var first_set = false;
                var nc = names_n.first;
                while nc {
                    let ns, nok = json::as_string(nc);
                    if nok {
                        if !first_set {
                            rec.first_name = arena_push(arena.buf, ns);
                            first_set = true;
                        }
                        if joined.len > 0 { joined.push('\n'); }
                        joined.append(ns);
                    }
                    nc .= nc.next;
                }
                rec.names_joined = arena_push(arena.buf, joined);
            }

            let labels_n = json::member(c, "Labels");
            if labels_n {
                var lc = labels_n.first;
                while lc {
                    let lk = lc.key;
                    let lv, lok = json::as_string(lc);
                    if lok {
                        if bytes_eq(lk, k_en) { rec.has_enable = true; rec.lbl_enable = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_port) { rec.has_port = true; rec.lbl_port = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_strat) { rec.has_strategy = true; rec.lbl_strategy = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_wt) { rec.has_weight = true; rec.lbl_weight = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_proto) { rec.has_protocol = true; rec.lbl_protocol = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_ep_addr) { rec.has_ep_addr = true; rec.lbl_ep_addr = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_rule) { rec.has_rule = true; rec.lbl_rule = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_r_eps) { rec.has_router_eps = true; rec.lbl_router_eps = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_r_mws) { rec.has_router_mws = true; rec.lbl_router_mws = arena_push(arena.buf, lv); }
                        else if bytes_eq(lk, k_r_prio) { rec.has_router_prio = true; rec.lbl_router_prio = arena_push(arena.buf, lv); }
                    }
                    lc .= lc.next;
                }
            }

            let ns_n = json::member(c, "NetworkSettings");
            if ns_n {
                let nets_n = json::member(ns_n, "Networks");
                if nets_n {
                    var nbuf: u8[>..] = [];
                    var nnames: Span[>..] = [];
                    var nip4: Span[>..] = [];
                    var nip6: Span[>..] = [];
                    var nc = nets_n.first;
                    while nc {
                        nnames.push(arena_push(nbuf, nc.key));
                        let ip4, ip4_ok = json::as_string(json::member(nc, "IPAddress"));
                        nip4.push(if ip4_ok { arena_push(nbuf, ip4) } else { Span { .. } });
                        let ip6, ip6_ok = json::as_string(json::member(nc, "GlobalIPv6Address"));
                        nip6.push(if ip6_ok { arena_push(nbuf, ip6) } else { Span { .. } });
                        nc .= nc.next;
                    }
                    var ord: i64[>..] = [];
                    for ni in nnames.len { ord.push(ni); }
                    for i in ord.len {
                        var j = i;
                        while j > 0 {
                            let na = span_slice(nbuf, nnames[ord[j - 1]]);
                            let nb = span_slice(nbuf, nnames[ord[j]]);
                            if compare_bytes_lex(na, nb) <= 0 { break; }
                            let tmp = ord[j - 1];
                            ord[j - 1] = ord[j];
                            ord[j] = tmp;
                            j--;
                        }
                    }
                    for oi in ord {
                        let ip4s = span_slice(nbuf, nip4[oi]);
                        if ip4s.len > 0 {
                            rec.ip = arena_push(arena.buf, ip4s);
                            break;
                        }
                        let ip6s = span_slice(nbuf, nip6[oi]);
                        if ip6s.len > 0 {
                            rec.ip = arena_push(arena.buf, ip6s);
                            break;
                        }
                    }
                }
            }

            arena.items.push(rec);
            c .= c.next;
        }
    }

    // Insertion sort containers deterministically by Id, then Names
    var order: i64[>..] = [];
    for i in arena.items.len { order.push(i); }
    for i in order.len {
        var j = i;
        while j > 0 {
            let ra .= arena.items[order[j - 1]];
            let rb .= arena.items[order[j]];
            let c_id = compare_bytes_lex(span_slice(arena.buf, ra.id), span_slice(arena.buf, rb.id));
            var swap = false;
            if c_id > 0 {
                swap = true;
            } else if c_id == 0 {
                let c_nm = compare_bytes_lex(span_slice(arena.buf, ra.names_joined), span_slice(arena.buf, rb.names_joined));
                if c_nm > 0 { swap = true; }
            }
            if !swap { break; }
            let tmp = order[j - 1];
            order[j - 1] = order[j];
            order[j] = tmp;
            j--;
        }
    }

    var rendered_buf: u8[>..] = [];
    var rendered_names: Span[>..] = [];

    for idx in order {
        let rec .= arena.items[idx];
        if !rec.has_enable || !bytes_eq(span_slice(arena.buf, rec.lbl_enable), "true") {
            continue;
        }

        var svc_name: u8[>..] = [];
        let fname = span_slice(arena.buf, rec.first_name);
        if fname.len > 0 {
            docker_sanitize_name(fname, svc_name);
        }
        if svc_name.len == 0 {
            let cid = span_slice(arena.buf, rec.id);
            let sub = cid[..min(12, cid.len)];
            docker_sanitize_name(sub, svc_name);
        }
        if svc_name.len == 0 { continue; }

        let ip_s = span_slice(arena.buf, rec.ip);
        if ip_s.len == 0 || !docker_valid_ip(ip_s) {
            err.append("Docker container '");
            err.append(svc_name);
            err.append("' has no valid IP address; enable=true requires a reachable network address");
            return false;
        }

        if !rec.has_port {
            err.append("Docker container '");
            err.append(svc_name);
            err.append("' label '");
            err.append(k_port);
            err.append("' is missing");
            return false;
        }
        let port_raw = span_slice(arena.buf, rec.lbl_port);
        let port_v, port_ok = parse_i64_slice(trim_ascii(port_raw));
        if !port_ok {
            err.append("Docker container '");
            err.append(svc_name);
            err.append("' label '");
            err.append(k_port);
            err.append("' is invalid: '");
            err.append(port_raw);
            err.push('\'');
            return false;
        }
        if port_v < 1 || port_v > 65535 {
            err.append("Docker container '");
            err.append(svc_name);
            err.append("' label '");
            err.append(k_port);
            err.append("' must be between 1 and 65535");
            return false;
        }

        var strat: u8[>..] = [];
        var strat_err: u8[>..] = [];
        if !docker_parse_strategy(span_slice(arena.buf, rec.lbl_strategy), rec.has_strategy, strat, strat_err) {
            err.append("Docker container '");
            err.append(svc_name);
            err.append("' label '");
            err.append(k_strat);
            err.append("': ");
            err.append(strat_err);
            return false;
        }

        var weight_v: i64 = 1;
        if rec.has_weight {
            let wt_raw = span_slice(arena.buf, rec.lbl_weight);
            let wv, wok = parse_i64_slice(trim_ascii(wt_raw));
            if !wok || wv <= 0 || wv > 4294967295 {
                err.append("Docker container '");
                err.append(svc_name);
                err.append("' label '");
                err.append(k_wt);
                err.append("' must be a positive integer (got '");
                err.append(wt_raw);
                err.append("')");
                return false;
            }
            weight_v = wv;
        }

        // Static or earlier discovered service wins
        if find_service_index(static_cfg, svc_name) >= 0 { continue; }
        var dup = false;
        for ri in rendered_names.len {
            if bytes_eq(span_slice(rendered_buf, rendered_names[ri]), svc_name) {
                dup = true;
                break;
            }
        }
        if dup { continue; }

        rendered_names.push(arena_push(rendered_buf, svc_name));

        var srv_url: u8[>..] = [];
        srv_url.append("http://");
        if find_byte(ip_s, ':') >= 0 {
            srv_url.push('[');
            srv_url.append(ip_s);
            srv_url.push(']');
        } else {
            srv_url.append(ip_s);
        }
        srv_url.push(':');
        format(srv_url, port_v);

        out.append("services ");
        write_acl_quoted_str(out, svc_name);
        out.append(" {\n    load_balancer {\n        strategy = ");
        write_acl_quoted_str(out, strat);
        out.append("\n        servers = [{ url = ");
        write_acl_quoted_str(out, srv_url);
        out.append(" weight = ");
        format(out, weight_v);
        out.append(" }]\n    }\n}\n");

        let proto_s = if rec.has_protocol { span_slice(arena.buf, rec.lbl_protocol) } else { "http" };
        if bytes_eq(proto_s, "tcp") || bytes_eq(proto_s, "udp") {
            let ep_addr = if rec.has_ep_addr { trim_ascii(span_slice(arena.buf, rec.lbl_ep_addr)) } else { "" };
            if ep_addr.len == 0 {
                err.append("Docker container '");
                err.append(svc_name);
                err.append("' protocol=");
                err.append(proto_s);
                err.append(" requires label '");
                err.append(k_ep_addr);
                err.push('\'');
                return false;
            }
            render_provider_listener(static_cfg, svc_name, proto_s, ep_addr, out);
        } else if bytes_eq(proto_s, "http") {
            if rec.has_rule && find_router_index(static_cfg, svc_name) < 0 {
                var prio: i64 = 0;
                var perr: u8[>..] = [];
                if !docker_parse_priority(span_slice(arena.buf, rec.lbl_router_prio), rec.has_router_prio, prio, perr) {
                    err.append("Docker container '");
                    err.append(svc_name);
                    err.append("' label '");
                    err.append(k_r_prio);
                    err.append("': ");
                    err.append(perr);
                    return false;
                }
                out.append("routers ");
                write_acl_quoted_str(out, svc_name);
                out.append(" {\n    rule = ");
                write_acl_quoted_str(out, span_slice(arena.buf, rec.lbl_rule));
                out.append("\n    service = ");
                write_acl_quoted_str(out, svc_name);
                out.append("\n    priority = ");
                format(out, prio);
                out.push('\n');
                if rec.has_router_eps {
                    out.append("    entrypoints = ");
                    docker_emit_csv_acl_list(span_slice(arena.buf, rec.lbl_router_eps), out);
                    out.push('\n');
                }
                if rec.has_router_mws {
                    out.append("    middlewares = ");
                    docker_emit_csv_acl_list(span_slice(arena.buf, rec.lbl_router_mws), out);
                    out.push('\n');
                }
                out.append("}\n");
            }
        } else {
            err.append("Docker container '");
            err.append(svc_name);
            err.append("' label '");
            err.append(k_proto);
            err.append("' has unknown protocol '");
            err.append(proto_s);
            err.append("' (expected http, tcp, or udp)");
            return false;
        }
    }

    return true;
}

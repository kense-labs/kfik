namespace kgateway;

import std;
import os;
import json;

// Bounded inter-thread messages for background providers & box scaling
struct ProviderCfgUpdate {
    cfg_text: u8[],
}

struct DiscoveryBlockUpdate {
    block_text: u8[],
}

struct DockerBlockUpdate {
    block_text: u8[],
}

struct ScaleEndpointsUpdate {
    svc_name: u8[],
    replicas: i64 = 0,
    ready_replicas: i64 = 0,
    revision: u8[],
    operation_id: u8[],
    now_us: i64 = 0,
}

fn disc_begin_mark() -> const u8[:] { "# BEGIN DISCOVERY PROVIDERS" }
fn disc_end_mark() -> const u8[:] { "# END DISCOVERY PROVIDERS" }
fn infer_begin_mark() -> const u8[:] { "# BEGIN INFERENCE WORKERS" }
fn infer_end_mark() -> const u8[:] { "# END INFERENCE WORKERS" }

fn write_acl_quoted_str(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    for i in s.len {
        let c = s[i];
        if c == '"' {
            out.append("\\\"");
        } else if c == '\\' {
            out.append("\\\\");
        } else if c == '\n' {
            out.append("\\n");
        } else if c == '\r' {
            out.append("\\r");
        } else if c == '\t' {
            out.append("\\t");
        } else {
            out.push(c);
        }
    }
    out.push('"');
}

fn acl_replace_marked_block(
    base_text: const u8[:],
    begin_mark: const u8[:],
    end_mark: const u8[:],
    block_body: const u8[:],
    out: u8[>..]&,
) {
    out.clear();
    let bpos = find_bytes(base_text, begin_mark);
    if bpos >= 0 {
        out.append(base_text[..bpos]);
        let rel_end = find_bytes(base_text[bpos..], end_mark);
        if rel_end >= 0 {
            var after = bpos + rel_end + end_mark.len;
            while after < base_text.len && (base_text[after] == '\r' || base_text[after] == '\n') {
                after++;
            }
            out.append(base_text[after..]);
        }
    } else {
        out.append(base_text);
    }

    if block_body.len == 0 {
        return;
    }
    if out.len > 0 && out[out.len - 1] != '\n' {
        out.push('\n');
    }
    out.append(begin_mark);
    out.push('\n');
    out.append(block_body);
    if block_body[block_body.len - 1] != '\n' {
        out.push('\n');
    }
    out.append(end_mark);
    out.push('\n');
}

fn acl_extract_marked_block(
    text: const u8[:],
    begin_mark: const u8[:],
    end_mark: const u8[:],
    out_body: u8[>..]&,
) -> bool {
    out_body.clear();
    let bpos = find_bytes(text, begin_mark);
    if bpos < 0 { return false; }
    var start = bpos + begin_mark.len;
    if start < text.len && text[start] == '\r' { start++; }
    if start < text.len && text[start] == '\n' { start++; }
    let rel_end = find_bytes(text[start..], end_mark);
    if rel_end < 0 { return false; }
    out_body.append(text[start..start + rel_end]);
    return true;
}

fn compare_bytes_lex(a: const u8[:], b: const u8[:]) -> i64 {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] < b[i] { return -1; }
        if a[i] > b[i] { return 1; }
    }
    if a.len < b.len { return -1; }
    if a.len > b.len { return 1; }
    return 0;
}

fn collect_acl_files(
    root_dir: const u8[:],
    root_real: const u8[:],
    path_buf: u8[>..]&,
    spans: Span[>..]&,
    err: u8[>..]&,
) -> bool {
    var dir_buf: u8[>..] = [];
    var dir_spans: Span[>..] = [];
    var dir_depths: i64[>..] = [];
    dir_spans.push(arena_push(dir_buf, root_dir));
    dir_depths.push(0);

    while dir_spans.len > 0 {
        let idx = dir_spans.len - 1;
        let depth = dir_depths[idx];
        var cur_dir: u8[>..] = [];
        cur_dir.append(span_slice(dir_buf, dir_spans[idx]));
        dir_spans.pop();
        dir_depths.pop();

        if depth > 16 {
            err.append("file provider directory nesting too deep");
            return false;
        }
        var listing: u8[>..] = [];
        if !list_dir(cur_dir, listing) {
            err.append("failed to read file provider directory");
            return false;
        }
        var start: i64 = 0;
        while start < listing.len {
            var end = start;
            while end < listing.len && listing[end] != '\n' {
                end++;
            }
            let entry = listing[start..end];
            start = end + 1;
            if entry.len == 0 { continue; }
            var child: u8[>..] = [];
            child.append(cur_dir);
            if child.len > 0 && child[child.len - 1] != '/' {
                child.push('/');
            }
            child.append(entry);
            if is_dir(child) {
                dir_spans.push(arena_push(dir_buf, child));
                dir_depths.push(depth + 1);
            } else if ends_with(entry, ".acl") {
                var child_real: u8[>..] = [];
                let has_real = realpath(child, child_real);
                let cmp_path: const u8[:] = if has_real { child_real } else { child };
                if root_real.len > 0 && bytes_eq(cmp_path, root_real) {
                    continue;
                }
                spans.push(arena_push(path_buf, child));
            }
        }
    }
    return true;
}

fn load_merged_config_text(root_path: const u8[:], out_text: u8[>..]&, err: u8[>..]&) -> bool {
    out_text.clear();
    var root_raw: u8[>..] = [];
    if !read_file(root_path, root_raw) {
        err.append("cannot read config file ");
        err.append(root_path);
        return false;
    }
    let trimmed = trim_ascii(root_raw);
    if trimmed.len == 0 {
        err.append("empty gateway configuration");
        return false;
    }
    var tmp_cfg = GatewayConfig { .. };
    var perr: u8[>..] = [];
    let parsed = if trimmed[0] == '{' {
        parse_gateway_json(trimmed, tmp_cfg, perr)
    } else {
        parse_acl_config(trimmed, tmp_cfg, perr)
    };
    if !parsed {
        err.append(perr);
        return false;
    }

    let fdir = cfg_str(tmp_cfg, tmp_cfg.file_provider_dir);
    if fdir.len == 0 {
        out_text.append(root_raw);
        return true;
    }
    if !is_dir(fdir) {
        err.append("file provider directory does not exist: ");
        err.append(fdir);
        return false;
    }

    var root_real: u8[>..] = [];
    if !realpath(root_path, root_real) {
        root_real.clear();
        root_real.append(root_path);
    }

    var path_buf: u8[>..] = [];
    var spans: Span[>..] = [];
    if !collect_acl_files(fdir, root_real, path_buf, spans, err) {
        return false;
    }

    // Insertion sort spans lexicographically by path bytes
    for i in spans.len {
        var j = i;
        while j > 0 {
            let prev_s = span_slice(path_buf, spans[j - 1]);
            let cur_s = span_slice(path_buf, spans[j]);
            if compare_bytes_lex(prev_s, cur_s) <= 0 {
                break;
            }
            let tmp = spans[j - 1];
            spans[j - 1] = spans[j];
            spans[j] = tmp;
            j--;
        }
    }

    out_text.append(root_raw);
    for i in spans.len {
        let p = span_slice(path_buf, spans[i]);
        var part: u8[>..] = [];
        if !read_file(p, part) {
            err.append("cannot read file provider config: ");
            err.append(p);
            return false;
        }
        if out_text.len > 0 && out_text[out_text.len - 1] != '\n' {
            out_text.push('\n');
        }
        out_text.append("# --- file provider: ");
        out_text.append(p);
        out_text.append(" ---\n");
        out_text.append(part);
    }
    return true;
}

struct DiscRouteRec {
    rule: Span = Span { .. },
    priority: i64 = 0,
    middlewares_nl: Span = Span { .. },
}

struct DiscSeedSlot {
    active: bool = false,
    healthy: bool = false,
    seed_url: Span = Span { .. },
    name: Span = Span { .. },
    version: Span = Span { .. },
    health_path: Span = Span { .. },
    weight: i64 = 1,
    route_count: i64 = 0,
    routes: DiscRouteRec[16] = [DiscRouteRec { .. }; 16],
    last_ok_us: i64 = 0,
}

root struct DiscoveryState {
    slots: DiscSeedSlot[16] = [DiscSeedSlot { .. }; 16],
    slot_count: i64 = 0,
    buf: u8[>..] = [],
}

fn has_ctrl_byte(s: const u8[:]) -> bool {
    for i in s.len {
        let c = s[i];
        if c < 32 || c == 127 { return true; }
    }
    return false;
}

fn has_ws_byte(s: const u8[:]) -> bool {
    for i in s.len {
        let c = s[i];
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' { return true; }
    }
    return false;
}

fn discovery_validate_slot(buf: const u8[:], slot: DiscSeedSlot&) -> bool {
    let name = span_slice(buf, slot.name);
    if name.len == 0 || name.len > 128 || has_ctrl_byte(name) { return false; }
    let ver = span_slice(buf, slot.version);
    if ver.len == 0 || ver.len > 128 || has_ctrl_byte(ver) { return false; }
    if slot.weight <= 0 { return false; }
    let hp = span_slice(buf, slot.health_path);
    if hp.len == 0 || hp.len > 256 || hp[0] != '/' || starts_with(hp, "//") { return false; }
    if find_byte(hp, '#') >= 0 || has_ctrl_byte(hp) || has_ws_byte(hp) { return false; }
    for ri in slot.route_count {
        let rule = span_slice(buf, slot.routes[ri].rule);
        if rule.len == 0 || rule.len > 1024 || has_ctrl_byte(rule) { return false; }
        let mws = span_slice(buf, slot.routes[ri].middlewares_nl);
        var start: i64 = 0;
        while start < mws.len {
            var end = start;
            while end < mws.len && mws[end] != '\n' { end++; }
            let mw = mws[start..end];
            start = end + 1;
            if mw.len == 0 || mw.len > 128 || has_ctrl_byte(mw) || has_ws_byte(mw) {
                return false;
            }
        }
    }
    return true;
}

fn discovery_parse_metadata_json(
    seed_url: const u8[:],
    body: const u8[:],
    out_buf: u8[>..]&,
    out_slot: DiscSeedSlot&,
) -> bool {
    if body.len == 0 || body.len > 65536 { return false; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(body, doc, decoded);
    if !root { return false; }

    let name, nok = json::as_string(json::member(root, "name"));
    let ver, vok = json::as_string(json::member(root, "version"));
    if !nok || !vok { return false; }

    var hp: u8[>..] = [];
    let hp_node = json::member(root, "health_path");
    if hp_node {
        let hp_s, hp_ok = json::as_string(hp_node);
        if !hp_ok { return false; }
        hp.append(hp_s);
    } else {
        hp.append("/health");
    }

    var wt: i64 = 1;
    let w_node = json::member(root, "weight");
    if w_node {
        let w_v, w_ok = json::as_i64(w_node);
        if !w_ok { return false; }
        wt = w_v;
    }

    out_slot.active = true;
    out_slot.healthy = false;
    out_slot.seed_url = arena_push(out_buf, seed_url);
    out_slot.name = arena_push(out_buf, name);
    out_slot.version = arena_push(out_buf, ver);
    out_slot.health_path = arena_push(out_buf, hp);
    out_slot.weight = wt;
    out_slot.route_count = 0;

    let r_node = json::member(root, "routes");
    if r_node {
        var rc = r_node.first;
        while rc && out_slot.route_count < 16 {
            let rule, rok = json::as_string(json::member(rc, "rule"));
            if !rok { return false; }
            let prio_n = json::member(rc, "priority");
            var prio: i64 = 0;
            if prio_n {
                let pv, pok = json::as_i64(prio_n);
                if pok { prio = pv; }
            }
            var mws_joined: u8[>..] = [];
            let mws_n = json::member(rc, "middlewares");
            if mws_n {
                var mc = mws_n.first;
                while mc {
                    let ms, mok = json::as_string(mc);
                    if !mok || ms.len == 0 { return false; }
                    if mws_joined.len > 0 { mws_joined.push('\n'); }
                    mws_joined.append(ms);
                    mc .= mc.next;
                }
            }
            out_slot.routes[out_slot.route_count] = DiscRouteRec {
                rule: arena_push(out_buf, rule),
                priority: prio,
                middlewares_nl: arena_push(out_buf, mws_joined),
            };
            out_slot.route_count++;
            rc .= rc.next;
        }
    }

    return discovery_validate_slot(out_buf, out_slot);
}

fn discovery_strip_trailing_slashes(s: const u8[:]) -> const u8[:] {
    var end = s.len;
    while end > 0 && s[end - 1] == '/' {
        end--;
    }
    return s[..end];
}

fn discovery_probe_seed(
    seed_url: const u8[:],
    timeout_ms: i64,
    out_buf: u8[>..]&,
    out_slot: DiscSeedSlot&,
) -> bool {
    let base = discovery_strip_trailing_slashes(seed_url);
    var meta_url: u8[>..] = [];
    meta_url.append(base);
    meta_url.append("/.well-known/a3s-service.json");

    var meta_resp = HttpMessage { .. };
    if !http_client_request_timeout("GET", meta_url, "", "", "", "", "", timeout_ms, meta_resp) {
        return false;
    }
    if meta_resp.status_code < 200 || meta_resp.status_code >= 300 {
        return false;
    }
    let body = msg_str(meta_resp, meta_resp.body);
    if !discovery_parse_metadata_json(seed_url, body, out_buf, out_slot) {
        return false;
    }

    var health_url: u8[>..] = [];
    health_url.append(base);
    health_url.append(span_slice(out_buf, out_slot.health_path));
    var health_resp = HttpMessage { .. };
    if http_client_request_timeout("GET", health_url, "", "", "", "", "", timeout_ms, health_resp) {
        out_slot.healthy = health_resp.status_code >= 200 && health_resp.status_code < 300;
    } else {
        out_slot.healthy = false;
    }
    return true;
}

fn discovery_copy_slot(
    src_buf: const u8[:],
    src: DiscSeedSlot&,
    dst_buf: u8[>..]&,
    dst: DiscSeedSlot&,
) {
    dst.active = src.active;
    dst.healthy = src.healthy;
    dst.seed_url = arena_push(dst_buf, span_slice(src_buf, src.seed_url));
    dst.name = arena_push(dst_buf, span_slice(src_buf, src.name));
    dst.version = arena_push(dst_buf, span_slice(src_buf, src.version));
    dst.health_path = arena_push(dst_buf, span_slice(src_buf, src.health_path));
    dst.weight = src.weight;
    dst.route_count = src.route_count;
    dst.last_ok_us = src.last_ok_us;
    for ri in src.route_count {
        dst.routes[ri] = DiscRouteRec {
            rule: arena_push(dst_buf, span_slice(src_buf, src.routes[ri].rule)),
            priority: src.routes[ri].priority,
            middlewares_nl: arena_push(dst_buf, span_slice(src_buf, src.routes[ri].middlewares_nl)),
        };
    }
}

fn discovery_find_slot_by_seed(state: DiscoveryState&, seed_url: const u8[:]) -> i64 {
    for i in state.slot_count {
        if state.slots[i].active && bytes_eq(span_slice(state.buf, state.slots[i].seed_url), seed_url) {
            return i;
        }
    }
    return -1;
}

fn discovery_poll(state: DiscoveryState&, cfg: GatewayConfig&, now_us: i64) {
    let poll_s = if cfg.discovery_poll_interval_secs > 0 { cfg.discovery_poll_interval_secs } else { 30 };
    let grace_s = if poll_s * 3 > 30 { poll_s * 3 } else { 30 };
    let grace_us = grace_s * 1000000;

    var next_buf: u8[>..] = [];
    var next_slots: DiscSeedSlot[16] = [DiscSeedSlot { .. }; 16];
    let n_seeds = if cfg.discovery_seed_count < 16 { cfg.discovery_seed_count } else { 16 };

    let timeout_ms = (if cfg.discovery_timeout_secs > 0 { cfg.discovery_timeout_secs } else { 5 }) * 1000;
    for i in n_seeds {
        let su = cfg_str(cfg, cfg.discovery_seeds[i]);
        if discovery_probe_seed(su, timeout_ms, next_buf, next_slots[i]) {
            next_slots[i].last_ok_us = now_us;
        } else {
            let prev_idx = discovery_find_slot_by_seed(state, su);
            if prev_idx >= 0 && state.slots[prev_idx].active && (now_us - state.slots[prev_idx].last_ok_us) <= grace_us {
                discovery_copy_slot(state.buf, state.slots[prev_idx], next_buf, next_slots[i]);
            } else {
                next_slots[i].active = false;
            }
        }
    }

    state.buf.clear();
    state.buf.append(next_buf);
    state.slot_count = n_seeds;
    for i in 16 {
        if i < n_seeds {
            state.slots[i] = next_slots[i];
        } else {
            state.slots[i].active = false;
            state.slots[i].route_count = 0;
        }
    }
}

fn discovery_routes_equal(state: DiscoveryState&, si: i64, sj: i64) -> bool {
    if state.slots[si].route_count != state.slots[sj].route_count { return false; }
    for ri in state.slots[si].route_count {
        let ra .= state.slots[si].routes[ri];
        let rb .= state.slots[sj].routes[ri];
        if ra.priority != rb.priority { return false; }
        if !bytes_eq(span_slice(state.buf, ra.rule), span_slice(state.buf, rb.rule)) { return false; }
        if !bytes_eq(span_slice(state.buf, ra.middlewares_nl), span_slice(state.buf, rb.middlewares_nl)) { return false; }
    }
    return true;
}

fn find_router_index(cfg: GatewayConfig&, name: const u8[:]) -> i64 {
    for i in cfg.routers.len {
        if bytes_eq(cfg_str(cfg, cfg.routers[i].name), name) {
            return i as i64;
        }
    }
    return -1;
}

fn discovery_render_block(state: DiscoveryState&, static_cfg: GatewayConfig&, out: u8[>..]&) {
    out.clear();

    // Collect unique healthy service names in slot order
    var uniq_slots: i64[16] = [-1; 16];
    var uniq_count: i64 = 0;
    for i in state.slot_count {
        if !state.slots[i].active || !state.slots[i].healthy { continue; }
        let sname = span_slice(state.buf, state.slots[i].name);
        var seen = false;
        for ui in uniq_count {
            let prev_name = span_slice(state.buf, state.slots[uniq_slots[ui]].name);
            if bytes_eq(prev_name, sname) {
                seen = true;
                break;
            }
        }
        if !seen && uniq_count < 16 {
            uniq_slots[uniq_count] = i;
            uniq_count++;
        }
    }

    if uniq_count == 0 { return; }

    // Determine HTTP entrypoints for discovered routers
    var ep_idx: i64[16] = [0; 16];
    var ep_cnt: i64 = 0;
    for ei in static_cfg.entrypoints.len {
        if ep_cnt >= 16 { break; }
        let proto = cfg_str(static_cfg, static_cfg.entrypoints[ei].protocol);
        if !bytes_eq(proto, "tcp") && !bytes_eq(proto, "udp") {
            ep_idx[ep_cnt] = ei;
            ep_cnt++;
        }
    }
    if ep_cnt == 0 {
        for ei in static_cfg.entrypoints.len {
            if ep_cnt >= 16 { break; }
            ep_idx[ep_cnt] = ei;
            ep_cnt++;
        }
    }

    for ui in uniq_count {
        let first_idx = uniq_slots[ui];
        let sname = span_slice(state.buf, state.slots[first_idx].name);

        // Emit service unless statically defined (static wins on collision)
        if find_service_index(static_cfg, sname) < 0 {
            out.append("services ");
            write_acl_quoted_str(out, sname);
            out.append(" {\n    load_balancer {\n        strategy = \"round_robin\"\n        servers = [\n");
            for i in state.slot_count {
                if !state.slots[i].active || !state.slots[i].healthy { continue; }
                let iname = span_slice(state.buf, state.slots[i].name);
                if !bytes_eq(iname, sname) { continue; }
                out.append("            { url = ");
                write_acl_quoted_str(out, span_slice(state.buf, state.slots[i].seed_url));
                out.append(" weight = ");
                format(out, state.slots[i].weight);
                out.append(" }\n");
            }
            out.append("        ]\n    }\n}\n");
        }

        // Check route agreement across all healthy instances of this service
        var route_conflict = false;
        for i in state.slot_count {
            if i == first_idx || !state.slots[i].active || !state.slots[i].healthy { continue; }
            let iname = span_slice(state.buf, state.slots[i].name);
            if bytes_eq(iname, sname) && !discovery_routes_equal(state, first_idx, i) {
                route_conflict = true;
                break;
            }
        }
        if route_conflict { continue; }

        let rcnt = state.slots[first_idx].route_count;
        for ri in rcnt {
            var rname: u8[>..] = [];
            rname.append("discovered-");
            rname.append(sname);
            if rcnt > 1 {
                rname.push('-');
                format(rname, ri);
            }
            // Static wins on router name collision
            if find_router_index(static_cfg, rname) >= 0 { continue; }

            let rec .= state.slots[first_idx].routes[ri];
            out.append("routers ");
            write_acl_quoted_str(out, rname);
            out.append(" {\n    rule = ");
            write_acl_quoted_str(out, span_slice(state.buf, rec.rule));
            out.append("\n    service = ");
            write_acl_quoted_str(out, sname);
            out.append("\n    priority = ");
            format(out, rec.priority);
            out.push('\n');
            if ep_cnt > 0 {
                out.append("    entrypoints = [");
                for ei in ep_cnt {
                    if ei > 0 { out.push(' '); }
                    write_acl_quoted_str(out, cfg_str(static_cfg, static_cfg.entrypoints[ep_idx[ei]].name));
                }
                out.append("]\n");
            }
            let mws = span_slice(state.buf, rec.middlewares_nl);
            if mws.len > 0 {
                out.append("    middlewares = [");
                var start: i64 = 0;
                var first_mw = true;
                while start < mws.len {
                    var end = start;
                    while end < mws.len && mws[end] != '\n' { end++; }
                    let mw = mws[start..end];
                    start = end + 1;
                    if mw.len == 0 { continue; }
                    if !first_mw { out.push(' '); }
                    first_mw = false;
                    write_acl_quoted_str(out, mw);
                }
                out.append("]\n");
            }
            out.append("}\n");
        }
    }
}

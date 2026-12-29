namespace kgateway;

import std;
import os;
import json;

struct ProvidersWorkerArgs {
    cfg_text: u8[],
    runtime_db_path: u8[],
}

root struct BoxReplicaState {
    replicas: i64 = 0,
    ready_replicas: i64 = 0,
    revision: Span = Span { .. },
    has_revision: bool = false,
    endpoints_nl: Span = Span { .. },
    endpoint_slots: i64[..16] = [],
    buf: u8[>..] = [],
}

fn push_u32_be(out: u8[>..]&, v: i64) {
    let u = if v < 0 { 0 } else { v };
    out.push(((u >> 24) & 0xff) as! u8);
    out.push(((u >> 16) & 0xff) as! u8);
    out.push(((u >> 8) & 0xff) as! u8);
    out.push((u & 0xff) as! u8);
}

fn scale_operation_id(
    service: const u8[:],
    expected_revision: const u8[:],
    has_revision: bool,
    current_replicas: i64,
    desired_replicas: i64,
    out: u8[>..]&,
) {
    var preimage: u8[>..] = [];
    preimage.append("a3s-gateway-scale-v1");
    preimage.push(0);
    preimage.append(service);
    preimage.push(0);
    if has_revision {
        preimage.append(expected_revision);
    } else {
        preimage.append("unversioned");
    }
    preimage.push(0);
    push_u32_be(preimage, current_replicas);
    push_u32_be(preimage, desired_replicas);

    var hex: u8[>..] = [];
    let _ = sha256_hex(preimage, hex);
    out.clear();
    out.append("scale-v1-");
    out.append(hex);
}

fn box_service_path_ok(service: const u8[:]) -> bool {
    if service.len == 0 || service.len > 256 { return false; }
    for i in service.len {
        let c = service[i];
        if c < 32 || c == 127 || c == '/' || c == '?' || c == '#' {
            return false;
        }
    }
    return true;
}

fn box_backend_url_valid(url: const u8[:]) -> bool {
    if url.len == 0 || url.len > 2048 || (!starts_with(url, "http://") && !starts_with(url, "https://")) { return false; }
    for c in url {
        if c <= ' ' || c >= 127 || c == '@' || c == '#' { return false; }
    }
    let _, host, port, _ = parse_url_parts(url);
    return host.len > 0 && port > 0;
}

fn external_scaler_active(cfg: GatewayConfig&) -> bool {
    for i in cfg.services.len {
        let service = cfg.services[i];
        if box_scale_active(cfg, i) ||
            (service.container_concurrency > 0 && bytes_eq(cfg_str(cfg, service.scale_executor), "k8s")) { return true; }
    }
    return false;
}

fn box_scale_active(cfg: GatewayConfig&, idx: i64) -> bool {
    return bytes_eq(cfg_str(cfg, cfg.services[idx].scale_executor), "box");
}

fn box_publish_endpoints(db: u64, service: const u8[:], authority: const u8[:], endpoints: const u8[:]) -> bool {
    if db == 0 { return false; }
    let stmt = stmt_prepare(db, "INSERT INTO box_live_backends VALUES (?1, ?2, ?3) ON CONFLICT(service) DO UPDATE SET authority=excluded.authority, endpoints=excluded.endpoints WHERE authority<>excluded.authority OR endpoints<>excluded.endpoints;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    return stmt_bind_text(stmt, 1, service) && stmt_bind_text(stmt, 2, authority) &&
        stmt_bind_text(stmt, 3, endpoints) && stmt_step(stmt) == 0;
}

fn box_read_endpoints(db: u64, service: const u8[:], authority: const u8[:], out: u8[>..]&) -> bool {
    if db == 0 { return false; }
    let stmt = stmt_prepare(db, "SELECT endpoints FROM box_live_backends WHERE service = ?1 AND authority = ?2;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, service) || !stmt_bind_text(stmt, 2, authority) { return false; }
    let row = stmt_step(stmt);
    return row == 0 || (row == 1 && stmt_col_text(stmt, 0, out) && stmt_step(stmt) == 0);
}

fn box_refresh_backends(cfg: GatewayConfig&, pool: BalancerPool&, db: u64, idx: i64) -> bool {
    if idx < 0 || idx >= cfg.services.len || !box_scale_active(cfg, idx) { return false; }
    var endpoints: u8[>..] = [];
    if !box_read_endpoints(db, cfg_str(cfg, cfg.services[idx].name),
        cfg_str(cfg, cfg.services[idx].scale_executor_endpoint), endpoints) { endpoints.clear(); }
    return box_set_backends(cfg, pool, idx, endpoints);
}

fn box_set_backends(cfg: GatewayConfig&, pool: BalancerPool&, idx: i64, endpoints: const u8[:]) -> bool {
    if bytes_eq(endpoints, cfg_str(cfg, cfg.services[idx].box_endpoints)) { return false; }
    // One bounded, reusable region per dynamic service. Server URLs refer
    // directly to subspans of this region instead of growing the config arena.
    if endpoints.len > 65536 { return false; }
    if !cfg.services[idx].box_storage_allocated {
        cfg.services[idx].box_endpoints.off = cfg.buf.len;
        var space: u8[>..] = []; space.resize(65536, 0); cfg.buf.append(space);
        cfg.services[idx].box_storage_allocated = true;
    }
    let base = cfg.services[idx].box_endpoints.off;
    let configured = cfg.services[idx].box_static_server_count;
    let previous_count = cfg.services[idx].server_count;
    var count = configured;
    var pos = 0;
    while pos < endpoints.len && count < 16 {
        let newline = find_byte(endpoints, '\n', pos);
        let end = if newline < 0 { endpoints.len } else { newline };
        let candidate = endpoints[pos..end];
        pos = end + 1;
        var duplicate = false;
        for i in configured {
            if bytes_eq(candidate, cfg_str(cfg, cfg.services[idx].servers[i].url)) { duplicate = true; break; }
        }
        if duplicate { continue; }
        if count >= previous_count || !bytes_eq(candidate, cfg_str(cfg, cfg.services[idx].servers[count].url)) {
            box_reset_backend(pool, idx, count);
        }
        cfg.services[idx].servers[count] = ServerCfg { url: Span { off: base + end - candidate.len, len: candidate.len }, weight: 1 };
        count++;
    }
    cfg.services[idx].server_count = count;
    pool.all_single_backend = false;
    pool.worker_dirty = true;
    copy_from(cfg.buf[base..base + endpoints.len], endpoints);
    cfg.services[idx].box_endpoints.len = endpoints.len;
    for i in count..previous_count {
        box_reset_backend(pool, idx, i);
    }
    return true;
}

fn box_reset_backend(pool: BalancerPool&, service: i64, backend: i64) {
    if service >= pool.services.len { return; }
    let generation = pool.services[service].backends[backend].generation + 1;
    pool.services[service].backends[backend] = BackendRuntime { generation: generation, .. };
}

fn box_parse_replica_state(body: const u8[:], out: BoxReplicaState&) -> bool {
    out.buf.clear();
    out.replicas = 0;
    out.ready_replicas = 0;
    out.revision = Span { .. };
    out.has_revision = false;
    out.endpoints_nl = Span { .. };
    out.endpoint_slots.clear();

    if body.len == 0 || body.len > 65536 { return false; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(body, doc, decoded);
    if !root { return false; }

    let rep, rep_ok = json::as_i64(json::member(root, "replicas"));
    if !rep_ok || rep < 0 { return false; }
    out.replicas = rep;

    let rrep_n = json::member(root, "ready_replicas");
    if rrep_n {
        let rrep, rrep_ok = json::as_i64(rrep_n);
        if !rrep_ok || rrep < 0 || rrep > rep { return false; }
        out.ready_replicas = rrep;
    }

    let rev_n = json::member(root, "revision");
    if rev_n {
        let rev_s, rev_ok = json::as_string(rev_n);
        if rev_ok {
            out.has_revision = true;
            out.revision = arena_push(out.buf, rev_s);
        }
    }

    let eps_n = json::member(root, "endpoints");
    if eps_n {
        var slots_num: i64[16] = [0; 16];
        var urls_sp: Span[16] = [Span { .. }; 16];
        var u_buf: u8[>..] = [];
        var ep_cnt: i64 = 0;
        var ec = eps_n.first;
        while ec && ep_cnt < 16 {
            let u, uok = json::as_string(json::member(ec, "url"));
            if !uok || !box_backend_url_valid(u) { return false; }
            let slot_field = json::member(ec, "slot");
            let slot, numbered = json::as_i64(slot_field);
            if slot_field && !numbered { return false; }
            let slot_number = if numbered { slot } else { ep_cnt };
            if slot_number < 0 || slot_number >= rep { return false; }
            for i in ep_cnt {
                if slots_num[i] == slot_number || bytes_eq(span_slice(u_buf, urls_sp[i]), u) { return false; }
            }
            slots_num[ep_cnt] = slot_number;
            urls_sp[ep_cnt] = arena_push(u_buf, u);
            ep_cnt++;
            ec .= ec.next;
        }
        if ec { return false; }
        // Sort endpoints deterministically by slot ascending
        for i in ep_cnt {
            var j = i;
            while j > 0 && slots_num[j - 1] > slots_num[j] {
                let ts = slots_num[j - 1];
                slots_num[j - 1] = slots_num[j];
                slots_num[j] = ts;
                let tsp = urls_sp[j - 1];
                urls_sp[j - 1] = urls_sp[j];
                urls_sp[j] = tsp;
                j--;
            }
        }
        var joined: u8[>..] = [];
        for i in ep_cnt {
            if i > 0 { joined.push('\n'); }
            joined.append(span_slice(u_buf, urls_sp[i]));
            out.endpoint_slots.push(slots_num[i]);
        }
        out.endpoints_nl = arena_push(out.buf, joined);
    }
    return true;
}

fn box_retained_endpoints(observed: BoxReplicaState&, desired_replicas: i64) -> const u8[:] {
    let endpoints = span_slice(observed.buf, observed.endpoints_nl);
    var end = 0;
    for slot in observed.endpoint_slots {
        if slot >= desired_replicas { break; }
        let newline = find_byte(endpoints, '\n', if end == 0 { 0 } else { end + 1 });
        end = if newline < 0 { endpoints.len } else { newline };
    }
    return endpoints[..end];
}

fn box_scale_get(base_url: const u8[:], service: const u8[:], timeout_ms: i64, out: BoxReplicaState&) -> bool {
    if !box_service_path_ok(service) { return false; }
    let base = discovery_strip_trailing_slashes(base_url);
    var url: u8[>..] = [];
    url.append(base);
    url.append("/v1/scale/");
    url.append(service);

    var resp = HttpMessage { .. };
    if !http_client_request_timeout("GET", url, "", "", "", "", "", timeout_ms, resp) {
        return false;
    }
    if resp.status_code < 200 || resp.status_code >= 300 {
        return false;
    }
    return box_parse_replica_state(msg_str(resp, resp.body), out);
}

fn box_build_decision_json(
    service: const u8[:],
    op_id: const u8[:],
    expected_rev: const u8[:],
    has_rev: bool,
    cur_rep: i64,
    des_rep: i64,
    reason: const u8[:],
    out: u8[>..]&,
) {
    out.clear();
    out.append("{\"schema_version\":1,\"operation_id\":");
    write_json_string(out, op_id);
    out.append(",\"service\":");
    write_json_string(out, service);
    out.append(",\"expected_revision\":");
    if has_rev {
        write_json_string(out, expected_rev);
    } else {
        out.append("null");
    }
    out.append(",\"direction\":");
    out.append(if des_rep >= cur_rep { "\"Up\"" } else { "\"Down\"" });
    out.append(",\"current_replicas\":");
    format(out, cur_rep);
    out.append(",\"desired_replicas\":");
    format(out, des_rep);
    out.append(",\"reason\":");
    write_json_string(out, reason);
    out.push('}');
}

fn box_scale_post(
    base_url: const u8[:],
    service: const u8[:],
    decision_json: const u8[:],
    des_replicas: i64,
    timeout_ms: i64,
    out_observed: BoxReplicaState&,
    rejected: bool&,
) -> bool {
    rejected = false;
    if !box_service_path_ok(service) { return false; }
    let base = discovery_strip_trailing_slashes(base_url);
    var url: u8[>..] = [];
    url.append(base);
    url.append("/v1/scale/");
    url.append(service);

    var resp = HttpMessage { .. };
    if !http_client_request_timeout("POST", url, "Content-Type: application/json\r\n", decision_json, "", "", "", timeout_ms, resp) {
        return false;
    }
    if resp.status_code < 200 || resp.status_code >= 300 {
        return false;
    }
    let body = msg_str(resp, resp.body);
    if body.len == 0 || body.len > 65536 { return false; }

    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(body, doc, decoded);
    if !root { return false; }

    let acc, acc_ok = json::as_bool(json::member(root, "accepted"));
    if !acc_ok || !acc {
        rejected = acc_ok;
        return false;
    }

    var post_rev: u8[>..] = [];
    var has_post_rev = false;
    let rev_n = json::member(root, "revision");
    if rev_n {
        let rs, rok = json::as_string(rev_n);
        if rok {
            has_post_rev = true;
            post_rev.append(rs);
        }
    }

    if !box_scale_get(base_url, service, timeout_ms, out_observed) {
        return false;
    }
    if out_observed.replicas != des_replicas {
        return false;
    }
    if out_observed.has_revision != has_post_rev {
        return false;
    }
    if has_post_rev && !bytes_eq(span_slice(out_observed.buf, out_observed.revision), post_rev) {
        return false;
    }
    return true;
}

fn box_copy_state(src: BoxReplicaState&, dst: BoxReplicaState&) {
    dst.buf.clear();
    dst.buf.append(src.buf);
    dst.replicas = src.replicas;
    dst.ready_replicas = src.ready_replicas;
    dst.revision = src.revision;
    dst.has_revision = src.has_revision;
    dst.endpoints_nl = src.endpoints_nl;
    dst.endpoint_slots = src.endpoint_slots;
}

fn scale_reconcile_service(
    cfg: GatewayConfig&,
    svc_idx: i64,
    ms: MiddlewareState&,
    kube: KubernetesClient&,
    last_scale_up_us: i64&,
    now_us: i64,
    last_op_id_out: u8[>..]&,
    out_obs: BoxReplicaState&,
    out_scaled: bool&,
) -> bool {
    out_scaled = false;
    last_op_id_out.clear();
    if svc_idx < 0 || svc_idx >= cfg.services.len { return false; }
    let svc = cfg.services[svc_idx];
    let k8s = bytes_eq(cfg_str(cfg, svc.scale_executor), "k8s");
    let endpoint = cfg_str(cfg, svc.scale_executor_endpoint);
    let sname = cfg_str(cfg, svc.name);
    let ns = kube_namespace(cfg);

    let timeout_ms = (if svc.scale_executor_timeout_secs > 0 { svc.scale_executor_timeout_secs } else { 10 }) * 1000;

    var cur_obs = BoxReplicaState { .. };
    let observed = if k8s { kube_scale_get(kube, ns, sname, timeout_ms, cur_obs) }
        else { box_scale_get(endpoint, sname, timeout_ms, cur_obs) };
    if !observed {
        return false;
    }

    var inflight: i64 = 0;
    var last_active_us: i64 = 0;
    var queued: i64 = 0;
    if !service_load_snapshot(ms, sname, inflight, queued, last_active_us) { return false; }
    let pol = service_scaling_policy(svc);
    let cooldown_from = if k8s { last_scale_up_us } else { max(last_scale_up_us, last_active_us) };
    let dec = autoscaler_compute_desired(pol, inflight, queued, cur_obs.replicas, last_active_us, cooldown_from, now_us);

    if dec.desired_replicas == cur_obs.replicas {
        box_copy_state(cur_obs, out_obs);
        return true;
    }

    let exp_rev = if cur_obs.has_revision { span_slice(cur_obs.buf, cur_obs.revision) } else { "" };
    scale_operation_id(sname, exp_rev, cur_obs.has_revision, cur_obs.replicas, dec.desired_replicas, last_op_id_out);
    let reason: const u8[:] = if dec.desired_replicas > cur_obs.replicas {
        "autoscaler scale up"
    } else {
        "autoscaler scale down"
    };
    var djson: u8[>..] = [];
    var post_obs = BoxReplicaState { .. };
    if k8s {
        // A lost PATCH reply is ambiguous. Reobserve the authoritative Scale before making another decision.
        if !kube_scale_patch(kube, ns, sname, timeout_ms, cur_obs, dec.desired_replicas, post_obs) &&
            (!kube_scale_get(kube, ns, sname, timeout_ms, post_obs) || post_obs.replicas != dec.desired_replicas) {
            return false;
        }
    } else {
        let down = dec.desired_replicas < cur_obs.replicas;
        if down && !box_publish_endpoints(ms.rl_db, sname, endpoint, box_retained_endpoints(cur_obs, dec.desired_replicas)) {
            return false;
        }
        box_build_decision_json(sname, last_op_id_out, exp_rev, cur_obs.has_revision,
            cur_obs.replicas, dec.desired_replicas, reason, djson);
        var rejected = false;
        if !box_scale_post(endpoint, sname, djson, dec.desired_replicas, timeout_ms, post_obs, rejected) {
            // A missing reply may mean Box already removed the replicas.
            if down && rejected {
                let _ = box_publish_endpoints(ms.rl_db, sname, endpoint, span_slice(cur_obs.buf, cur_obs.endpoints_nl));
            }
            return false;
        }
    }
    if dec.desired_replicas > cur_obs.replicas {
        last_scale_up_us = now_us;
    }
    box_copy_state(post_obs, out_obs);
    out_scaled = true;
    return true;
}

fn format_acl_servers_array(servers_nl: const u8[:], out: u8[>..]&) {
    out.append("[\n");
    var start: i64 = 0;
    while start < servers_nl.len {
        var end = start;
        while end < servers_nl.len && servers_nl[end] != '\n' { end++; }
        let line = trim_ascii(servers_nl[start..end]);
        start = end + 1;
        if line.len == 0 { continue; }
        out.append("            { url = ");
        write_acl_quoted_str(out, line);
        out.append(" weight = 1 }\n");
    }
    out.append("        ]");
}

fn acl_rewrite_service_servers(
    acl_text: const u8[:],
    svc_name: const u8[:],
    servers_nl: const u8[:],
    out: u8[>..]&,
) -> bool {
    out.clear();
    let trimmed_svrs = trim_ascii(servers_nl);
    if trimmed_svrs.len == 0 {
        out.append(acl_text);
        return false;
    }
    let trimmed = trim_ascii(acl_text);
    if trimmed.len > 0 && trimmed[0] == '{' {
        out.append(acl_text);
        return false;
    }

    var p: i64 = 0;
    while p < acl_text.len {
        p = skip_ws_and_comments(acl_text, p);
        if p >= acl_text.len { break; }
        let kind, knp = read_acl_ident(acl_text, p);
        if kind.len == 0 { break; }
        p = skip_ws_and_comments(acl_text, knp);
        var label: u8[>..] = [];
        if p < acl_text.len && acl_text[p] == '"' {
            let lnp, lok = read_acl_string(acl_text, p, label);
            if !lok { break; }
            p = skip_ws_and_comments(acl_text, lnp);
        } else if p < acl_text.len && acl_text[p] != '{' {
            let lbl, lnp = read_acl_ident(acl_text, p);
            label.append(lbl);
            p = skip_ws_and_comments(acl_text, lnp);
        }
        if p >= acl_text.len || acl_text[p] != '{' { break; }
        let b_end = find_matching_brace(acl_text, p);
        if b_end < 0 { break; }

        if (bytes_eq(kind, "services") || bytes_eq(kind, "service")) && bytes_eq(label, svc_name) {
            var sp = p + 1;
            while sp < b_end {
                sp = skip_ws_and_comments(acl_text, sp);
                if sp >= b_end { break; }
                let sk, sknp = read_acl_ident(acl_text, sp);
                if sk.len == 0 { break; }
                sp = skip_ws_and_comments(acl_text, sknp);
                if bytes_eq(sk, "load_balancer") && sp < b_end && acl_text[sp] == '{' {
                    let lb_end = find_matching_brace(acl_text, sp);
                    if lb_end < 0 || lb_end > b_end { break; }
                    var lp = sp + 1;
                    while lp < lb_end {
                        lp = skip_ws_and_comments(acl_text, lp);
                        if lp >= lb_end { break; }
                        let lk, lknp = read_acl_ident(acl_text, lp);
                        if lk.len == 0 { break; }
                        lp = skip_ws_and_comments(acl_text, lknp);
                        if lp >= lb_end || acl_text[lp] != '=' { break; }
                        lp++;
                        lp = skip_ws_and_comments(acl_text, lp);
                        let val_start = lp;
                        let val_end, ok = skip_acl_value(acl_text, lp);
                        if !ok { break; }
                        if bytes_eq(lk, "servers") && val_start < lb_end && acl_text[val_start] == '[' {
                            out.append(acl_text[..val_start]);
                            format_acl_servers_array(servers_nl, out);
                            out.append(acl_text[val_end..]);
                            return true;
                        }
                        lp = val_end;
                    }
                    out.append(acl_text[..lb_end]);
                    out.append("\n        servers = ");
                    format_acl_servers_array(servers_nl, out);
                    out.push('\n');
                    out.append(acl_text[lb_end..]);
                    return true;
                } else if sp < b_end && acl_text[sp] == '{' {
                    let nb_end = find_matching_brace(acl_text, sp);
                    if nb_end < 0 || nb_end > b_end { break; }
                    sp = nb_end + 1;
                } else if sp < b_end && acl_text[sp] == '=' {
                    sp++;
                    let nsp, ok = skip_acl_value(acl_text, sp);
                    if !ok { break; }
                    sp = nsp;
                } else {
                    break;
                }
            }
            out.append(acl_text[..b_end]);
            out.append("\n    load_balancer {\n        servers = ");
            format_acl_servers_array(servers_nl, out);
            out.append("\n    }\n");
            out.append(acl_text[b_end..]);
            return true;
        }
        p = b_end + 1;
    }

    out.append(acl_text);
    return false;
}

fn providers_sync_db(cfg: GatewayConfig&, fixed_db_path: const u8[:], worker_ms: MiddlewareState&, last_db_path: u8[>..]&) {
    var target: u8[>..] = [];
    if fixed_db_path.len > 0 {
        target.append(fixed_db_path);
    } else {
        let sf = cfg_str(cfg, cfg.state_file);
        if sf.len > 0 {
            target.append(sf);
            target.append(".runtime.sqlite");
        }
    }
    if !bytes_eq(target, last_db_path) {
        middleware_close_rl_db(worker_ms);
        last_db_path.clear();
        if target.len > 0 && middleware_open_rl_db(worker_ms, target) {
            last_db_path.append(target);
        }
    }
}

fn providers_emit_disc_update(block_txt: const u8[:]) {
    if block_txt.len == 0 {
        let _ = qput(DiscoveryBlockUpdate { block_text: [] });
    } else {
        var cp: u8[>..] = [];
        cp.append(block_txt);
        let _ = qput(DiscoveryBlockUpdate { block_text: copy(cp) });
    }
}

fn providers_emit_docker_update(block_txt: const u8[:]) {
    if block_txt.len == 0 {
        let _ = qput(DockerBlockUpdate { block_text: [] });
    } else {
        var cp: u8[>..] = [];
        cp.append(block_txt);
        let _ = qput(DockerBlockUpdate { block_text: copy(cp) });
    }
}

fn providers_strip_dynamic_blocks(raw_cfg: const u8[:], out: u8[>..]&) {
    var tmp: u8[>..] = [];
    acl_replace_marked_block(raw_cfg, disc_begin_mark(), disc_end_mark(), "", tmp);
    acl_replace_marked_block(tmp, docker_begin_mark(), docker_end_mark(), "", out);
}

// On restart compare polls with the last published blocks, including the
// case where the first successful result is empty and withdraws a route.
fn providers_restore_blocks(cfg: GatewayConfig&, raw: const u8[:], discovery: u8[>..]&, docker: u8[>..]&) {
    discovery.clear();
    docker.clear();
    if cfg.discovery_enabled || cfg.kubernetes_enabled {
        let _ = acl_extract_marked_block(raw, disc_begin_mark(), disc_end_mark(), discovery);
    }
    if cfg.docker_enabled {
        let _ = acl_extract_marked_block(raw, docker_begin_mark(), docker_end_mark(), docker);
    }
}

fn scale_replace_text(buf: u8[>..]&, spans: Span[16]&, slot: i64, text: const u8[:]) {
    var next: u8[>..] = [];
    for i in 16 {
        let value = if i == slot { text } else { span_slice(buf, spans[i]) };
        spans[i] = arena_push(next, value);
    }
    buf.clear();
    buf.append(next);
}

fn providers_emit_scale_update(
    svc_name: const u8[:],
    replicas: i64,
    ready_replicas: i64,
    revision: const u8[:],
    operation_id: const u8[:],
    now_us: i64,
) {
    var sn_cp: u8[>..] = [];
    sn_cp.append(svc_name);
    var rev_cp: u8[>..] = [];
    rev_cp.append(revision);
    var op_cp: u8[>..] = [];
    op_cp.append(operation_id);
    let _ = qput(ScaleEndpointsUpdate {
        svc_name: if sn_cp.len > 0 { copy(sn_cp) } else { [] },
        replicas: replicas,
        ready_replicas: ready_replicas,
        revision: if rev_cp.len > 0 { copy(rev_cp) } else { [] },
        operation_id: if op_cp.len > 0 { copy(op_cp) } else { [] },
        now_us: now_us,
    });
}

thread_fn providers_worker(args: ProvidersWorkerArgs) {
    defer tls_thread_stop();
    var cfg = GatewayConfig { .. };
    var perr: u8[>..] = [];
    if args.cfg_text.len > 0 {
        var init_stripped: u8[>..] = [];
        providers_strip_dynamic_blocks(args.cfg_text, init_stripped);
        let _ = parse_and_validate_gateway_config(init_stripped, cfg, perr);
    }

    var worker_ms = MiddlewareState { .. };
    var last_db_path: u8[>..] = [];
    providers_sync_db(cfg, args.runtime_db_path, worker_ms, last_db_path);

    var disc_state = DiscoveryState { .. };
    var last_disc_block: u8[>..] = [];
    var last_disc_us: i64 = 0;
    var last_kube_block: u8[>..] = [];
    var last_kube_us: i64 = 0;
    var last_docker_block: u8[>..] = [];
    var last_docker_us: i64 = 0;
    if cfg.kubernetes_enabled {
        providers_restore_blocks(cfg, args.cfg_text, last_kube_block, last_docker_block);
    } else {
        providers_restore_blocks(cfg, args.cfg_text, last_disc_block, last_docker_block);
    }

    // Track per-service Box state across ticks (name hashes map up to 16 services)
    var box_hashes: u64[16] = [0; 16];
    var box_scale_up_us: i64[16] = [0; 16];
    var box_op_buf: u8[>..] = [];
    var box_op_spans: Span[16] = [Span { .. }; 16];
    var box_last_eps_buf: u8[>..] = [];
    var box_last_eps_spans: Span[16] = [Span { .. }; 16];
    var box_last_rep: i64[16] = [-1; 16];
    var box_last_ready: i64[16] = [-1; 16];
    var box_count: i64 = 0;
    var last_box_us: i64 = 0;
    var kube = KubernetesClient { .. };
    defer kube_client_close(kube);

    while !stop_requested() {
        // Apply any config updates (keep latest)
        var got_cfg_upd = false;
        var discovery_changed = false;
        var latest_cfg: u8[>..] = [];
        loop {
            let cu, ok = qpoll<ProviderCfgUpdate>();
            if !ok { break; }
            latest_cfg.clear();
            latest_cfg.append(cu.cfg_text);
            got_cfg_upd = true;
        }
        if got_cfg_upd && latest_cfg.len > 0 {
            var stripped_cfg: u8[>..] = [];
            providers_strip_dynamic_blocks(latest_cfg, stripped_cfg);
            var next_cfg = GatewayConfig { .. };
            var nerr: u8[>..] = [];
            if parse_and_validate_gateway_config(stripped_cfg, next_cfg, nerr) {
                // A provider toggle discards the combined discovery overlay
                // during reload. Republish even when the remaining list is unchanged.
                discovery_changed = cfg.discovery_enabled != next_cfg.discovery_enabled ||
                    cfg.kubernetes_enabled != next_cfg.kubernetes_enabled;
                last_disc_us = 0;
                last_docker_us = 0;
                gateway_config_reset(cfg);
                var rerr: u8[>..] = [];
                let _ = parse_and_validate_gateway_config(stripped_cfg, cfg, rerr);
                providers_sync_db(cfg, args.runtime_db_path, worker_ms, last_db_path);
                box_count = 0;
                box_op_buf.clear(); box_last_eps_buf.clear();
                box_op_spans = [Span { .. }; 16];
                box_last_eps_spans = [Span { .. }; 16];
                last_kube_us = 0;
            }
        }

        let now_us = now_unix_us();

        // Discovery poll
        if cfg.discovery_seed_count > 0 {
            let poll_s = if cfg.discovery_poll_interval_secs > 0 { cfg.discovery_poll_interval_secs } else { 30 };
            if last_disc_us == 0 || (now_us - last_disc_us) >= poll_s * 1000000 {
                last_disc_us = now_us;
                discovery_poll(disc_state, cfg, now_us);
                var rendered: u8[>..] = [];
                discovery_render_block(disc_state, cfg, rendered);
                if !bytes_eq(rendered, last_disc_block) {
                    last_disc_block.clear();
                    last_disc_block.append(rendered);
                    discovery_changed = true;
                }
            }
        } else if last_disc_block.len > 0 {
            last_disc_block.clear();
            discovery_changed = true;
        }
        if cfg.kubernetes_enabled {
            if last_kube_us == 0 || now_us - last_kube_us >= cfg.kubernetes_watch_interval_secs * 1000000 {
                last_kube_us = now_us;
                var rendered: u8[>..] = [];
                if kube_client_prepare(kube) && kube_ingress_poll(cfg, kube, rendered) &&
                    !bytes_eq(rendered, last_kube_block) {
                    last_kube_block.clear();
                    last_kube_block.append(rendered);
                    discovery_changed = true;
                }
            }
        } else if last_kube_block.len > 0 {
            last_kube_block.clear();
            discovery_changed = true;
        }
        if discovery_changed {
            providers_emit_disc_update(str(last_disc_block, last_kube_block));
        }

        // Docker poll
        if cfg.docker_enabled {
            let dpoll_us = (if cfg.docker_poll_interval_secs > 0 { cfg.docker_poll_interval_secs } else { 10 }) * 1000000;
            if last_docker_us == 0 || (now_us - last_docker_us) >= dpoll_us {
                last_docker_us = now_us;
                var dbody: u8[>..] = [];
                var derr: u8[>..] = [];
                if docker_api_get(docker_host_eff(cfg), "/containers/json", 30000, dbody, derr) {
                    var drendered: u8[>..] = [];
                    var drerr: u8[>..] = [];
                    if docker_render_block(dbody, docker_prefix_eff(cfg), cfg, drendered, drerr) {
                        if !bytes_eq(drendered, last_docker_block) {
                            last_docker_block.clear();
                            last_docker_block.append(drendered);
                            providers_emit_docker_update(last_docker_block);
                        }
                    }
                }
            }
        } else if last_docker_block.len > 0 {
            last_docker_block.clear();
            providers_emit_docker_update("");
        }

        // Scale reconciliation (2s tick, immediate first run).
        if last_box_us == 0 || (now_us - last_box_us) >= 2000000 {
            last_box_us = now_us;
            for si in cfg.services.len {
                if stop_requested() { break; }
                let ex = cfg_str(cfg, cfg.services[si].scale_executor);
                let k8s = bytes_eq(ex, "k8s");
                if (!k8s && !bytes_eq(ex, "box")) || (k8s && cfg.services[si].container_concurrency <= 0) {
                    continue;
                }
                if k8s && !kube_client_prepare(kube) { continue; }
                let sname = cfg_str(cfg, cfg.services[si].name);
                let kh = fnv1a_64(sname);
                var bslot: i64 = -1;
                for bi in box_count {
                    if box_hashes[bi] == kh { bslot = bi; break; }
                }
                if bslot < 0 && box_count < 16 {
                    bslot = box_count;
                    box_hashes[bslot] = kh;
                    box_scale_up_us[bslot] = if k8s { 0 } else { now_us };
                    box_last_rep[bslot] = -1;
                    box_last_ready[bslot] = -1;
                    box_count++;
                }
                if bslot < 0 { continue; }

                var scale_up_us = box_scale_up_us[bslot];
                var new_op: u8[>..] = [];
                var obs = BoxReplicaState { .. };
                var scaled = false;
                if scale_reconcile_service(cfg, si, worker_ms, kube, scale_up_us, now_us, new_op, obs, scaled) {
                    box_scale_up_us[bslot] = scale_up_us;
                    if new_op.len > 0 {
                        scale_replace_text(box_op_buf, box_op_spans, bslot, new_op);
                    }
                    let op_s = span_slice(box_op_buf, box_op_spans[bslot]);
                    let eps_s = span_slice(obs.buf, obs.endpoints_nl);
                    let rev_s = if obs.has_revision { span_slice(obs.buf, obs.revision) } else { "" };
                    if !k8s && !box_publish_endpoints(worker_ms.rl_db, sname,
                        cfg_str(cfg, cfg.services[si].scale_executor_endpoint), eps_s) { continue; }
                    let prev_eps = span_slice(box_last_eps_buf, box_last_eps_spans[bslot]);
                    if scaled || obs.replicas != box_last_rep[bslot] || obs.ready_replicas != box_last_ready[bslot] || !bytes_eq(eps_s, prev_eps) {
                        box_last_rep[bslot] = obs.replicas;
                        box_last_ready[bslot] = obs.ready_replicas;
                        scale_replace_text(box_last_eps_buf, box_last_eps_spans, bslot, eps_s);
                        providers_emit_scale_update(sname, obs.replicas, obs.ready_replicas, rev_s, op_s, now_us);
                    }
                }
            }
        }

        sleep_ms(100);
    }

    middleware_close_rl_db(worker_ms);
}

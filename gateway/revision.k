namespace kgateway;

import std;

fn rev_gcd(a_in: i64, b_in: i64) -> i64 {
    var a = if a_in < 0 { -a_in } else { a_in };
    var b = if b_in < 0 { -b_in } else { b_in };
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    return if a > 0 { a } else { 1 };
}

// Selects target service index and revision label for weighted traffic splitting.
fn revision_select_service(
    cfg: GatewayConfig&,
    svc_idx: i64,
    seq: i64,
    out_rev_name: u8[>..]&,
) -> i64 {
    out_rev_name.clear();
    if svc_idx < 0 || svc_idx >= cfg.services.len { return -1; }
    let svc .= cfg.services[svc_idx];
    if svc.revision_count <= 0 { return -1; }

    var g: i64 = 0;
    var total_w: i64 = 0;
    for ri in svc.revision_count {
        let w = svc.revisions[ri].traffic_percent;
        if w > 0 {
            g = if g == 0 { w } else { rev_gcd(g, w) };
            total_w += w;
        }
    }
    if total_w <= 0 { return -1; }
    if g <= 0 { g = 1; }

    let red_total = total_w / g;
    let norm_seq = if seq < 0 { -seq } else { seq };
    let slot = norm_seq % red_total;
    var acc: i64 = 0;
    for ri in svc.revision_count {
        let w = svc.revisions[ri].traffic_percent;
        if w <= 0 { continue; }
        acc += w / g;
        if slot < acc {
            out_rev_name.append(cfg_str(cfg, svc.revisions[ri].name));
            return find_service_index(cfg, cfg_str(cfg, svc.revisions[ri].service));
        }
    }
    return -1;
}

fn revision_append_scaling_json(cfg: GatewayConfig&, svc_idx: i64, out: u8[>..]&) {
    if svc_idx < 0 || svc_idx >= cfg.services.len { return; }
    let svc .= cfg.services[svc_idx];
    if svc.revision_count <= 0 { return; }
    out.append(",\"revisions\":[");
    for ri in svc.revision_count {
        if ri != 0 { out.push(','); }
        let r .= svc.revisions[ri];
        out.append("{\"name\":");
        write_json_string(out, cfg_str(cfg, r.name));
        out.append(",\"service\":");
        write_json_string(out, cfg_str(cfg, r.service));
        out.append(",\"traffic_percent\":");
        format(out, r.traffic_percent);
        out.push('}');
    }
    out.push(']');
}

// Rewrites `revisions = [...]` inside `services "<svc_name>"` in an ACL snapshot.
fn revision_update_acl_weights(
    cfg: GatewayConfig&,
    base_acl: const u8[:],
    svc_name: const u8[:],
    rev_names: const Span[:],
    rev_pcts: const i64[:],
    rev_buf: const u8[:],
    rev_count: i64,
    out_acl: u8[>..]&,
    out_err: u8[>..]&,
) -> bool {
    out_acl.clear();
    out_err.clear();
    let svc_idx = find_service_index(cfg, svc_name);
    if svc_idx < 0 || cfg.services[svc_idx].revision_count <= 0 {
        out_err.append("service has no configured revisions");
        return false;
    }

    if rev_count < 1 || rev_count > 8 { out_err.append("expected 1 to 8 revision weights"); return false; }
    for i in rev_count {
        for j in i {
            if bytes_eq(span_slice(rev_buf, rev_names[i]), span_slice(rev_buf, rev_names[j])) {
                out_err.append("duplicate revision weight"); return false;
            }
        }
    }
    let svc .= cfg.services[svc_idx];
    var next_pcts: i64[8] = [0; 8];
    var total_w: i64 = 0;
    for ri in svc.revision_count {
        let rname = cfg_str(cfg, svc.revisions[ri].name);
        var w = svc.revisions[ri].traffic_percent;
        for ui in rev_count {
            if bytes_eq(rname, span_slice(rev_buf, rev_names[ui])) {
                w = rev_pcts[ui];
                break;
            }
        }
        if w < 0 || w > 100 {
            out_err.append("traffic_percent must be in [0,100]");
            return false;
        }
        next_pcts[ri] = w;
        total_w += w;
    }
    if total_w <= 0 {
        out_err.append("total revision traffic_percent must be positive");
        return false;
    }

    // Check that every requested revision name exists on the service.
    for ui in rev_count {
        let req_name = span_slice(rev_buf, rev_names[ui]);
        var found = false;
        for ri in svc.revision_count {
            if bytes_eq(cfg_str(cfg, svc.revisions[ri].name), req_name) {
                found = true;
                break;
            }
        }
        if !found {
            out_err.append("unknown revision name in update");
            return false;
        }
    }

    // Locate `services "<svc_name>" { ... }` and its `revisions = [ ... ]` field.
    var p: i64 = 0;
    while p < base_acl.len {
        p = skip_ws_and_comments(base_acl, p);
        if p >= base_acl.len { break; }
        let kw, knp = read_acl_ident(base_acl, p);
        p = skip_ws_and_comments(base_acl, knp);
        if kw.len == 0 { p++; continue; }
        if p < base_acl.len && base_acl[p] == '"' {
            var name_buf: u8[>..] = [];
            let lnp, lok = read_acl_string(base_acl, p, name_buf);
            if !lok { break; }
            p = skip_ws_and_comments(base_acl, lnp);
            if p < base_acl.len && base_acl[p] == '{' {
                let blk_end = find_matching_brace(base_acl, p);
                if blk_end < 0 { break; }
                if bytes_eq(kw, "services") && bytes_eq(name_buf, svc_name) {
                    var sp = p + 1;
                    while sp < blk_end {
                        sp = skip_ws_and_comments(base_acl, sp);
                        if sp >= blk_end { break; }
                        let sk, sknp = read_acl_ident(base_acl, sp);
                        sp = skip_ws_and_comments(base_acl, sknp);
                        if sp < blk_end && base_acl[sp] == '{' {
                            let sb_end = find_matching_brace(base_acl, sp);
                            if sb_end < 0 { break; }
                            sp = sb_end + 1;
                        } else if sp < blk_end && base_acl[sp] == '=' {
                            sp++;
                            sp = skip_ws_and_comments(base_acl, sp);
                            let val_start = sp;
                            let val_end, vok = skip_acl_value(base_acl, sp);
                            if !vok { break; }
                            if bytes_eq(sk, "revisions") {
                                out_acl.append(base_acl[..val_start]);
                                out_acl.append("[\n");
                                for ri in svc.revision_count {
                                    out_acl.append("    { name = ");
                                    write_json_string(out_acl, cfg_str(cfg, svc.revisions[ri].name));
                                    out_acl.append(", service = ");
                                    write_json_string(out_acl, cfg_str(cfg, svc.revisions[ri].service));
                                    out_acl.append(", traffic_percent = ");
                                    format(out_acl, next_pcts[ri]);
                                    out_acl.append(" }\n");
                                }
                                out_acl.append("  ]");
                                out_acl.append(base_acl[val_end..]);
                                return true;
                            }
                            sp = val_end;
                        } else {
                            break;
                        }
                    }
                }
                p = blk_end + 1;
                continue;
            }
        } else if p < base_acl.len && base_acl[p] == '{' {
            let blk_end = find_matching_brace(base_acl, p);
            if blk_end < 0 { break; }
            p = blk_end + 1;
            continue;
        }
        p++;
    }
    out_err.append("could not locate ACL revisions block for service");
    return false;
}

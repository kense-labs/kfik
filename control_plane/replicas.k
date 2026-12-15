namespace kgateway;

import std;
import os;
import json;

struct ReplicaSpec {
    id: Span,
    node_api: Span,
    node_ca: Span,
    node_client_cert: Span,
    node_client_key: Span,
    node_token_env: Span,
    node_token_lit: Span,
}

root struct ReplicaPool {
    buf: u8[>..] = [],
    items: ReplicaSpec[>..] = [],
}

fn replicas_load_from_control_json(pool: ReplicaPool&, config_json: const u8[:]) {
    pool.buf.clear();
    pool.items.clear();
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(config_json, doc, dec);
    if !root { return; }
    let reps = json::member(root, "replicas");
    if !reps { return; }
    var rc = reps.first;
    while rc {
        let id, _ = json::as_string(json::member(rc, "id"));
        let napi, _ = json::as_string(json::member(rc, "node_api"));
        let nca, _ = json::as_string(json::member(rc, "node_ca"));
        let ncc, _ = json::as_string(json::member(rc, "node_client_cert"));
        let nck, _ = json::as_string(json::member(rc, "node_client_key"));
        let nte, _ = json::as_string(json::member(rc, "node_token_env"));
        let ntl, _ = json::as_string(json::member(rc, "node_token"));
        if napi.len > 0 {
            pool.items.push(ReplicaSpec {
                id: arena_push(pool.buf, id),
                node_api: arena_push(pool.buf, napi),
                node_ca: arena_push(pool.buf, nca),
                node_client_cert: arena_push(pool.buf, ncc),
                node_client_key: arena_push(pool.buf, nck),
                node_token_env: arena_push(pool.buf, nte),
                node_token_lit: arena_push(pool.buf, ntl),
            });
        }
        rc .= rc.next;
    }
}

fn replicas_build_policy_json(db: u64, out: u8[>..]&) -> bool {
    let now_us = now_unix_us();
    var keys_arr: u8[>..] = [];
    let kstmt = stmt_prepare(db, "SELECT id, phc_hash, tenant, project, env, org, plane, allowed_ops, revoked, expires_at_us FROM kense_keys ORDER BY created_at ASC;");
    if kstmt == 0 { return false; }
    var kidx: i64 = 0;
    loop {
        let rc = stmt_step(kstmt);
        if rc < 0 { stmt_finalize(kstmt); return false; }
        if rc == 0 { break; }
        var id: u8[>..] = [];
        var phc: u8[>..] = [];
        var ten: u8[>..] = [];
        var proj: u8[>..] = [];
        var env_s: u8[>..] = [];
        var org_s: u8[>..] = [];
        var pl: u8[>..] = [];
        var ops: u8[>..] = [];
        let _ = stmt_col_text(kstmt, 0, id);
        let _ = stmt_col_text(kstmt, 1, phc);
        let _ = stmt_col_text(kstmt, 2, ten);
        let _ = stmt_col_text(kstmt, 3, proj);
        let _ = stmt_col_text(kstmt, 4, env_s);
        let _ = stmt_col_text(kstmt, 5, org_s);
        let _ = stmt_col_text(kstmt, 6, pl);
        let _ = stmt_col_text(kstmt, 7, ops);
        let rev = stmt_col_i64(kstmt, 8) != 0;
        let exp = stmt_col_i64(kstmt, 9);
        if kidx != 0 { keys_arr.push(','); }
        keys_arr.append("{\"id\":");
        write_json_string(keys_arr, id);
        keys_arr.append(",\"phc_hash\":");
        write_json_string(keys_arr, phc);
        keys_arr.append(",\"tenant\":");
        write_json_string(keys_arr, ten);
        keys_arr.append(",\"project\":");
        write_json_string(keys_arr, proj);
        keys_arr.append(",\"env\":");
        write_json_string(keys_arr, env_s);
        keys_arr.append(",\"org\":");
        write_json_string(keys_arr, org_s);
        keys_arr.append(",\"plane\":");
        write_json_string(keys_arr, pl);
        keys_arr.append(",\"allowed_ops\":");
        write_json_string(keys_arr, ops);
        keys_arr.append(",\"revoked\":");
        keys_arr.append(if rev { "true" } else { "false" });
        keys_arr.append(",\"expires_at_us\":");
        format(keys_arr, exp);
        keys_arr.push('}');
        kidx++;
    }
    stmt_finalize(kstmt);

    out.append("{\"revocation_synced_at_us\":");
    format(out, now_us);
    out.append(",\"max_revocation_age_us\":");
    out.append(if kidx > 0 { "300000000" } else { "0" });
    out.append(",\"ttl_sec\":300,\"keys\":[");
    out.append(keys_arr);

    out.append("],\"budgets\":[");
    let bstmt = stmt_prepare(db, "SELECT tier, scope, operation, limit_requests, used_requests FROM budgets ORDER BY tier, scope, operation;");
    if bstmt == 0 { return false; }
    var bidx: i64 = 0;
    loop {
        let rc = stmt_step(bstmt);
        if rc < 0 { stmt_finalize(bstmt); return false; }
        if rc == 0 { break; }
        var tier: u8[>..] = [];
        var scope: u8[>..] = [];
        var op: u8[>..] = [];
        let _ = stmt_col_text(bstmt, 0, tier);
        let _ = stmt_col_text(bstmt, 1, scope);
        let _ = stmt_col_text(bstmt, 2, op);
        let lim = stmt_col_i64(bstmt, 3);
        let used = stmt_col_i64(bstmt, 4);
        if bidx != 0 { out.push(','); }
        out.append("{\"tier\":");
        write_json_string(out, tier);
        out.append(",\"scope\":");
        write_json_string(out, scope);
        out.append(",\"operation\":");
        write_json_string(out, op);
        out.append(",\"limit_requests\":");
        format(out, lim);
        out.append(",\"used_requests\":");
        format(out, used);
        out.push('}');
        bidx++;
    }
    stmt_finalize(bstmt);
    out.append("]}");
    return true;
}

fn replicas_push_endpoint(rep: ReplicaSpec, buf: const u8[:], sub_path: const u8[:], method: const u8[:], body: const u8[:]) -> bool {
    var base = span_slice(buf, rep.node_api);
    while base.len > 1 && base[base.len - 1] == '/' {
        base = base[..base.len - 1];
    }
    let url = str(base, sub_path);
    var tok: u8[>..] = [];
    let lit = span_slice(buf, rep.node_token_lit);
    if lit.len > 0 {
        tok.append(lit);
    } else {
        let en = span_slice(buf, rep.node_token_env);
        if en.len > 0 { let _ = env(en, tok); }
    }
    var hdrs: u8[>..] = [];
    hdrs.append("Content-Type: application/json\r\n");
    if tok.len > 0 {
        hdrs.append("Authorization: Bearer ");
        hdrs.append(tok);
        hdrs.append("\r\n");
    }
    var resp = HttpMessage { .. };
    let ok = http_client_request(
        method, url, hdrs, body,
        span_slice(buf, rep.node_ca),
        span_slice(buf, rep.node_client_cert),
        span_slice(buf, rep.node_client_key),
        resp,
    );
    return ok && resp.status_code >= 200 && resp.status_code < 300;
}

fn replicas_sync_all(pool: ReplicaPool&, db: u64, acl_optional: const u8[:], out_pushed: i64&) -> bool {
    var policy_json: u8[>..] = [];
    if !replicas_build_policy_json(db, policy_json) { return false; }

    var pushed: i64 = 0;
    var all_ok = true;
    for r in pool.items {
        let pok = replicas_push_endpoint(r, pool.buf, "/policy/sync", "POST", policy_json);
        var sok = true;
        if acl_optional.len > 0 {
            var snap_body: u8[>..] = [];
            snap_body.append("{\"acl\":");
            write_json_string(snap_body, acl_optional);
            snap_body.push('}');
            sok = replicas_push_endpoint(r, pool.buf, "/snapshot", "PUT", snap_body);
        }
        if pok && sok { pushed++; } else { all_ok = false; }
    }
    out_pushed = pushed;
    return all_ok;
}

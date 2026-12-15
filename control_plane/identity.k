namespace kgateway;

import std;

fn identity_init_schema(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS kense_keys (",
        "id TEXT PRIMARY KEY,",
        "phc_hash TEXT NOT NULL,",
        "tenant TEXT NOT NULL,",
        "project TEXT NOT NULL,",
        "env TEXT NOT NULL,",
        "org TEXT NOT NULL,",
        "plane TEXT NOT NULL,",
        "allowed_ops TEXT NOT NULL,",
        "revoked INTEGER NOT NULL DEFAULT 0,",
        "revoked_at TEXT,",
        "expires_at_us INTEGER NOT NULL DEFAULT 0,",
        "created_at TEXT NOT NULL",
        ");",
        "CREATE INDEX IF NOT EXISTS idx_keys_tenant ON kense_keys(tenant, revoked);",
    ));
}

fn identity_issue_key(
    db: u64,
    id_in: const u8[:],
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    org: const u8[:],
    plane: const u8[:],
    allowed_ops: const u8[:],
    expires_at_us: i64,
    out_id: u8[>..]&,
    out_token: u8[>..]&,
    out_err: u8[>..]&,
) -> bool {
    if !valid_tenant(tenant) || !valid_scope_segment(project) || !valid_scope_segment(env_name) || !valid_id(org) {
        out_err.append("invalid key identity scope fields");
        return false;
    }
    var kid: u8[>..] = [];
    if id_in.len > 0 {
        if !valid_id(id_in) || find_byte(id_in, '_') >= 0 {
            out_err.append("invalid key id");
            return false;
        }
        kid.append(id_in);
    } else {
        if !uuid_v4(kid) { out_err.append("uuid generation failed"); return false; }
    }

    var rnd: u8[>..] = [];
    if !random_bytes(24, rnd) { out_err.append("rng failed"); return false; }
    var secret: u8[>..] = [];
    b64url_encode(rnd, secret);

    var phc: u8[>..] = [];
    if !argon2id_hash(secret, phc) { out_err.append("argon2id hash failed"); return false; }

    var now_ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), now_ts);

    let stmt = stmt_prepare(db, "INSERT INTO kense_keys (id, phc_hash, tenant, project, env, org, plane, allowed_ops, revoked, expires_at_us, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10);");
    if stmt == 0 { out_err.append("db prepare failed"); return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, kid) || !stmt_bind_text(stmt, 2, phc)
        || !stmt_bind_text(stmt, 3, tenant) || !stmt_bind_text(stmt, 4, project)
        || !stmt_bind_text(stmt, 5, env_name) || !stmt_bind_text(stmt, 6, org)
        || !stmt_bind_text(stmt, 7, if plane.len > 0 { plane } else { "tenant" })
        || !stmt_bind_text(stmt, 8, if allowed_ops.len > 0 { allowed_ops } else { "*" })
        || !stmt_bind_i64(stmt, 9, expires_at_us)
        || !stmt_bind_text(stmt, 10, now_ts)
    {
        out_err.append("db bind failed");
        return false;
    }
    if stmt_step(stmt) != 0 {
        out_err.append("kense key id already exists or insert failed");
        return false;
    }

    out_id.append(kid);
    out_token.append("kk_");
    out_token.append(kid);
    out_token.push('_');
    out_token.append(secret);
    return true;
}

fn identity_revoke_key(db: u64, key_id: const u8[:]) -> bool {
    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);
    let stmt = stmt_prepare(db, "UPDATE kense_keys SET revoked = 1, revoked_at = ?2 WHERE id = ?1 AND revoked = 0;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, key_id) || !stmt_bind_text(stmt, 2, ts) { return false; }
    if stmt_step(stmt) != 0 { return false; }
    return db_changes(db) > 0;
}

fn identity_list_json(db: u64, out: u8[>..]&) -> bool {
    let stmt = stmt_prepare(db, "SELECT id, tenant, project, env, org, plane, allowed_ops, revoked, created_at FROM kense_keys ORDER BY created_at ASC;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);

    out.append("{\"keys\":[");
    var idx: i64 = 0;
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        var id: u8[>..] = [];
        var ten: u8[>..] = [];
        var proj: u8[>..] = [];
        var env_s: u8[>..] = [];
        var org_s: u8[>..] = [];
        var pl: u8[>..] = [];
        var ops: u8[>..] = [];
        var cat: u8[>..] = [];
        let _ = stmt_col_text(stmt, 0, id);
        let _ = stmt_col_text(stmt, 1, ten);
        let _ = stmt_col_text(stmt, 2, proj);
        let _ = stmt_col_text(stmt, 3, env_s);
        let _ = stmt_col_text(stmt, 4, org_s);
        let _ = stmt_col_text(stmt, 5, pl);
        let _ = stmt_col_text(stmt, 6, ops);
        let rev = stmt_col_i64(stmt, 7) != 0;
        let _ = stmt_col_text(stmt, 8, cat);
        if idx != 0 { out.push(','); }
        out.append("{\"id\":");
        write_json_string(out, id);
        out.append(",\"tenant\":");
        write_json_string(out, ten);
        out.append(",\"project\":");
        write_json_string(out, proj);
        out.append(",\"env\":");
        write_json_string(out, env_s);
        out.append(",\"org\":");
        write_json_string(out, org_s);
        out.append(",\"plane\":");
        write_json_string(out, pl);
        out.append(",\"allowed_ops\":");
        write_json_string(out, ops);
        out.append(",\"revoked\":");
        out.append(if rev { "true" } else { "false" });
        out.append(",\"created_at\":");
        write_json_string(out, cat);
        out.push('}');
        idx++;
    }
    out.append("]}");
    return true;
}

fn identity_revocations_json(db: u64, out: u8[>..]&) -> bool {
    var now_ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), now_ts);
    let stmt = stmt_prepare(db, "SELECT id, revoked_at FROM kense_keys WHERE revoked = 1 ORDER BY id ASC;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);

    out.append("{\"generated_at\":");
    write_json_string(out, now_ts);
    out.append(",\"revoked_keys\":[");
    var idx: i64 = 0;
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        var id: u8[>..] = [];
        var rat: u8[>..] = [];
        let _ = stmt_col_text(stmt, 0, id);
        let _ = stmt_col_text(stmt, 1, rat);
        if idx != 0 { out.push(','); }
        out.append("{\"id\":");
        write_json_string(out, id);
        out.append(",\"revoked_at\":");
        write_json_string(out, rat);
        out.push('}');
        idx++;
    }
    out.append("]}");
    return true;
}

fn identity_get_key_json(db: u64, key_id: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let stmt = stmt_prepare(db, "SELECT id, tenant, project, env, org, plane, allowed_ops, revoked, created_at FROM kense_keys WHERE id = ?1;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, key_id) { return -1; }
    let rc = stmt_step(stmt);
    if rc < 0 { return -1; }
    if rc == 0 { return 0; }

    var id: u8[>..] = [];
    var ten: u8[>..] = [];
    var proj: u8[>..] = [];
    var env_s: u8[>..] = [];
    var org_s: u8[>..] = [];
    var pl: u8[>..] = [];
    var ops: u8[>..] = [];
    var cat: u8[>..] = [];
    let _ = stmt_col_text(stmt, 0, id);
    let _ = stmt_col_text(stmt, 1, ten);
    let _ = stmt_col_text(stmt, 2, proj);
    let _ = stmt_col_text(stmt, 3, env_s);
    let _ = stmt_col_text(stmt, 4, org_s);
    let _ = stmt_col_text(stmt, 5, pl);
    let _ = stmt_col_text(stmt, 6, ops);
    let rev = stmt_col_i64(stmt, 7) != 0;
    let _ = stmt_col_text(stmt, 8, cat);

    out.append("{\"id\":");
    write_json_string(out, id);
    out.append(",\"tenant\":");
    write_json_string(out, ten);
    out.append(",\"project\":");
    write_json_string(out, proj);
    out.append(",\"env\":");
    write_json_string(out, env_s);
    out.append(",\"org\":");
    write_json_string(out, org_s);
    out.append(",\"plane\":");
    write_json_string(out, pl);
    out.append(",\"allowed_ops\":");
    write_json_string(out, ops);
    out.append(",\"revoked\":");
    out.append(if rev { "true" } else { "false" });
    out.append(",\"created_at\":");
    write_json_string(out, cat);
    out.push('}');
    return 1;
}

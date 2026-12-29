namespace kgateway;

import std;

fn vault_init_schema(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS vault_providers (",
        "provider_id TEXT PRIMARY KEY,",
        "tenant TEXT NOT NULL,",
        "provider_url TEXT NOT NULL,",
        "secret_ref TEXT NOT NULL,",
        "kms_key_id TEXT NOT NULL,",
        "status TEXT NOT NULL,",
        "version INTEGER NOT NULL,",
        "created_at TEXT NOT NULL,",
        "updated_at TEXT NOT NULL",
        ");",
        "CREATE INDEX IF NOT EXISTS idx_vault_tenant ON vault_providers(tenant);",
    ));
}

fn vault_save_aggregate(db: u64, priv_pem: const u8[:], agg: VaultProviderAggregate&) -> bool {
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    committed = vault_write_in_tx(db, priv_pem, agg) && db_exec(db, "COMMIT;");
    if committed { agg.pending_events.clear(); }
    return committed;
}

fn vault_write_in_tx(db: u64, priv_pem: const u8[:], agg: VaultProviderAggregate&) -> bool {
    let stmt = stmt_prepare(db, str(
        "INSERT INTO vault_providers (provider_id, tenant, provider_url, secret_ref, kms_key_id, status, version, created_at, updated_at) ",
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ",
        "ON CONFLICT(provider_id) DO UPDATE SET ",
        "provider_url = excluded.provider_url, secret_ref = excluded.secret_ref, kms_key_id = excluded.kms_key_id, ",
        "status = excluded.status, version = excluded.version, updated_at = excluded.updated_at;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);

    let tenant = vault_agg_str(agg, agg.tenant);
    if !stmt_bind_text(stmt, 1, vault_agg_str(agg, agg.provider_id))
        || !stmt_bind_text(stmt, 2, tenant)
        || !stmt_bind_text(stmt, 3, vault_agg_str(agg, agg.provider_url))
        || !stmt_bind_text(stmt, 4, vault_agg_str(agg, agg.secret_ref))
        || !stmt_bind_text(stmt, 5, vault_agg_str(agg, agg.kms_key_id))
        || !stmt_bind_text(stmt, 6, vault_status_str(agg.status))
        || !stmt_bind_i64(stmt, 7, agg.version)
        || !stmt_bind_text(stmt, 8, vault_agg_str(agg, agg.created_at))
        || !stmt_bind_text(stmt, 9, vault_agg_str(agg, agg.updated_at))
    {
        return false;
    }
    if stmt_step(stmt) != 0 || db_changes(db) != 1 { return false; }

    for ev in agg.pending_events {
        if !audit_append_in_tx(db, priv_pem, tenant, ev) { return false; }
    }
    return true;
}

fn vault_load_aggregate(db: u64, provider_id: const u8[:], agg: VaultProviderAggregate&) -> bool, bool {
    let stmt = stmt_prepare(db, "SELECT provider_id, tenant, provider_url, secret_ref, kms_key_id, status, version, created_at, updated_at FROM vault_providers WHERE provider_id = ?1;");
    if stmt == 0 { return false, false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, provider_id) { return false, false; }
    let rc = stmt_step(stmt);
    if rc < 0 { return false, false; }
    if rc == 0 { return false, true; }

    var p_id: u8[>..] = [];
    var ten: u8[>..] = [];
    var url: u8[>..] = [];
    var sref: u8[>..] = [];
    var kms: u8[>..] = [];
    var st_s: u8[>..] = [];
    var cat: u8[>..] = [];
    var uat: u8[>..] = [];
    let _ = stmt_col_text(stmt, 0, p_id);
    let _ = stmt_col_text(stmt, 1, ten);
    let _ = stmt_col_text(stmt, 2, url);
    let _ = stmt_col_text(stmt, 3, sref);
    let _ = stmt_col_text(stmt, 4, kms);
    let _ = stmt_col_text(stmt, 5, st_s);
    let ver = stmt_col_i64(stmt, 6);
    let _ = stmt_col_text(stmt, 7, cat);
    let _ = stmt_col_text(stmt, 8, uat);

    agg.provider_id = arena_push(agg.buf, p_id);
    agg.tenant = arena_push(agg.buf, ten);
    agg.provider_url = arena_push(agg.buf, url);
    agg.secret_ref = arena_push(agg.buf, sref);
    agg.kms_key_id = arena_push(agg.buf, kms);
    let st, _ = parse_vault_status(st_s);
    agg.status = st;
    agg.version = ver;
    agg.created_at = arena_push(agg.buf, cat);
    agg.updated_at = arena_push(agg.buf, uat);
    return true, true;
}

fn vault_list_json(db: u64, out: u8[>..]&) -> bool {
    let stmt = stmt_prepare(db, "SELECT provider_id, tenant, provider_url, secret_ref, kms_key_id, status, version, created_at, updated_at FROM vault_providers ORDER BY provider_id ASC;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    out.append("{\"providers\":[");
    var idx: i64 = 0;
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        var p_id: u8[>..] = [];
        var ten: u8[>..] = [];
        var url: u8[>..] = [];
        var sref: u8[>..] = [];
        var kms: u8[>..] = [];
        var st_s: u8[>..] = [];
        var cat: u8[>..] = [];
        var uat: u8[>..] = [];
        let _ = stmt_col_text(stmt, 0, p_id);
        let _ = stmt_col_text(stmt, 1, ten);
        let _ = stmt_col_text(stmt, 2, url);
        let _ = stmt_col_text(stmt, 3, sref);
        let _ = stmt_col_text(stmt, 4, kms);
        let _ = stmt_col_text(stmt, 5, st_s);
        let ver = stmt_col_i64(stmt, 6);
        let _ = stmt_col_text(stmt, 7, cat);
        let _ = stmt_col_text(stmt, 8, uat);
        if idx != 0 { out.push(','); }
        out.append("{\"provider_id\":");
        write_json_string(out, p_id);
        out.append(",\"tenant\":");
        write_json_string(out, ten);
        out.append(",\"provider_url\":");
        write_json_string(out, url);
        out.append(",\"secret_ref\":");
        write_json_string(out, sref);
        out.append(",\"kms_key_id\":");
        write_json_string(out, kms);
        out.append(",\"status\":");
        write_json_string(out, st_s);
        out.append(",\"version\":");
        format(out, ver);
        out.append(",\"created_at\":");
        write_json_string(out, cat);
        out.append(",\"updated_at\":");
        write_json_string(out, uat);
        out.push('}');
        idx++;
    }
    out.append("]}");
    return true;
}

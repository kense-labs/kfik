namespace kgateway;

import std;

fn releases_init_schema(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS maas_releases (",
        "model_alias TEXT PRIMARY KEY,",
        "deployment_id INTEGER NOT NULL,",
        "digest TEXT NOT NULL,",
        "previous_digest TEXT NOT NULL,",
        "revision INTEGER NOT NULL,",
        "status TEXT NOT NULL,",
        "updated_at TEXT NOT NULL",
        ");",
        "CREATE TABLE IF NOT EXISTS maas_tenant_overrides (",
        "model_alias TEXT NOT NULL,",
        "tenant TEXT NOT NULL,",
        "digest TEXT NOT NULL,",
        "PRIMARY KEY (model_alias, tenant)",
        ");",
    ));
}

fn releases_save_aggregate(db: u64, priv_pem: const u8[:], agg: MaasReleaseAggregate&) -> bool {
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    committed = releases_write_in_tx(db, priv_pem, agg) && db_exec(db, "COMMIT;");
    if committed { agg.pending_events.clear(); }
    return committed;
}

fn releases_write_in_tx(db: u64, priv_pem: const u8[:], agg: MaasReleaseAggregate&) -> bool {
    let stmt = stmt_prepare(db, str(
        "INSERT INTO maas_releases (model_alias, deployment_id, digest, previous_digest, revision, status, updated_at) ",
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ",
        "ON CONFLICT(model_alias) DO UPDATE SET ",
        "deployment_id = excluded.deployment_id, digest = excluded.digest, previous_digest = excluded.previous_digest, ",
        "revision = excluded.revision, status = excluded.status, updated_at = excluded.updated_at;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);

    let alias = rel_str(agg, agg.model_alias);
    if !stmt_bind_text(stmt, 1, alias)
        || !stmt_bind_i64(stmt, 2, agg.deployment_id)
        || !stmt_bind_text(stmt, 3, rel_str(agg, agg.digest))
        || !stmt_bind_text(stmt, 4, rel_str(agg, agg.previous_digest))
        || !stmt_bind_i64(stmt, 5, agg.revision)
        || !stmt_bind_text(stmt, 6, maas_status_str(agg.status))
        || !stmt_bind_text(stmt, 7, rel_str(agg, agg.updated_at))
    {
        return false;
    }
    if stmt_step(stmt) != 0 || db_changes(db) != 1 { return false; }

    for ov in agg.overrides {
        let ostmt = stmt_prepare(db, str(
            "INSERT INTO maas_tenant_overrides (model_alias, tenant, digest) VALUES (?1, ?2, ?3) ",
            "ON CONFLICT(model_alias, tenant) DO UPDATE SET digest = excluded.digest;",
        ));
        if ostmt == 0 { return false; }
        let ok = stmt_bind_text(ostmt, 1, alias)
            && stmt_bind_text(ostmt, 2, rel_str(agg, ov.tenant))
            && stmt_bind_text(ostmt, 3, rel_str(agg, ov.digest))
            && stmt_step(ostmt) == 0 && db_changes(db) == 1;
        stmt_finalize(ostmt);
        if !ok { return false; }
    }

    for ev in agg.pending_events {
        if !audit_append_in_tx(db, priv_pem, "platform", ev) { return false; }
    }
    return true;
}

fn releases_load_aggregate(db: u64, model_alias: const u8[:], agg: MaasReleaseAggregate&) -> bool, bool {
    let stmt = stmt_prepare(db, "SELECT model_alias, deployment_id, digest, previous_digest, revision, status, updated_at FROM maas_releases WHERE model_alias = ?1;");
    if stmt == 0 { return false, false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, model_alias) { return false, false; }
    let rc = stmt_step(stmt);
    if rc < 0 { return false, false; }
    if rc == 0 { return false, true; }

    var alias_b: u8[>..] = [];
    var dig_b: u8[>..] = [];
    var prev_b: u8[>..] = [];
    var st_b: u8[>..] = [];
    var uat_b: u8[>..] = [];
    let _ = stmt_col_text(stmt, 0, alias_b);
    let dep_id = stmt_col_i64(stmt, 1);
    let _ = stmt_col_text(stmt, 2, dig_b);
    let _ = stmt_col_text(stmt, 3, prev_b);
    let rev = stmt_col_i64(stmt, 4);
    let _ = stmt_col_text(stmt, 5, st_b);
    let _ = stmt_col_text(stmt, 6, uat_b);

    agg.model_alias = arena_push(agg.buf, alias_b);
    agg.deployment_id = dep_id;
    agg.digest = arena_push(agg.buf, dig_b);
    agg.previous_digest = arena_push(agg.buf, prev_b);
    agg.revision = rev;
    agg.status = parse_maas_status(st_b);
    agg.updated_at = arena_push(agg.buf, uat_b);

    let ostmt = stmt_prepare(db, "SELECT tenant, digest FROM maas_tenant_overrides WHERE model_alias = ?1 ORDER BY tenant ASC;");
    if ostmt == 0 { return false, false; }
    defer stmt_finalize(ostmt);
    if !stmt_bind_text(ostmt, 1, model_alias) { return false, false; }
    loop {
        let orc = stmt_step(ostmt);
        if orc < 0 { return false, false; }
        if orc == 0 { break; }
        var tb: u8[>..] = [];
        var db_s: u8[>..] = [];
        let _ = stmt_col_text(ostmt, 0, tb);
        let _ = stmt_col_text(ostmt, 1, db_s);
        agg.overrides.push(MaasTenantOverride {
            tenant: arena_push(agg.buf, tb),
            digest: arena_push(agg.buf, db_s),
        });
    }
    return true, true;
}

fn releases_list_json(db: u64, out: u8[>..]&) -> bool {
    let stmt = stmt_prepare(db, "SELECT model_alias, deployment_id, digest, revision, status, updated_at FROM maas_releases ORDER BY model_alias ASC;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    out.append("{\"releases\":[");
    var idx: i64 = 0;
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        var alias: u8[>..] = [];
        var dig: u8[>..] = [];
        var st_s: u8[>..] = [];
        var uat: u8[>..] = [];
        let _ = stmt_col_text(stmt, 0, alias);
        let dep = stmt_col_i64(stmt, 1);
        let _ = stmt_col_text(stmt, 2, dig);
        let rev = stmt_col_i64(stmt, 3);
        let _ = stmt_col_text(stmt, 4, st_s);
        let _ = stmt_col_text(stmt, 5, uat);
        if idx != 0 { out.push(','); }
        out.append("{\"model_alias\":");
        write_json_string(out, alias);
        out.append(",\"deployment_id\":");
        format(out, dep);
        out.append(",\"digest\":");
        write_json_string(out, dig);
        out.append(",\"revision\":");
        format(out, rev);
        out.append(",\"status\":");
        write_json_string(out, st_s);
        out.append(",\"updated_at\":");
        write_json_string(out, uat);
        out.push('}');
        idx++;
    }
    out.append("]}");
    return true;
}

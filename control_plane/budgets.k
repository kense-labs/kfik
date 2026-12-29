namespace kgateway;

import std;

fn budgets_init_schema(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS budgets (",
        "tier TEXT NOT NULL,",
        "scope TEXT NOT NULL,",
        "operation TEXT NOT NULL,",
        "limit_requests INTEGER NOT NULL,",
        "used_requests INTEGER NOT NULL DEFAULT 0,",
        "updated_at TEXT NOT NULL,",
        "PRIMARY KEY (tier, scope, operation)",
        ");",
        "CREATE TABLE IF NOT EXISTS budget_leases (",
        "lease_id TEXT PRIMARY KEY,",
        "tenant TEXT NOT NULL,",
        "project TEXT NOT NULL,",
        "env TEXT NOT NULL,",
        "operation TEXT NOT NULL,",
        "units INTEGER NOT NULL,",
        "status TEXT NOT NULL,",
        "created_at TEXT NOT NULL",
        ");",
    ));
}

fn valid_budget_tier(t: const u8[:]) -> bool {
    bytes_eq(t, "tenant") || bytes_eq(t, "project") || bytes_eq(t, "env")
}

fn budgets_set(db: u64, tier: const u8[:], scope: const u8[:], operation: const u8[:], limit_requests: i64) -> bool {
    if !valid_budget_tier(tier) || !valid_id(scope) || operation.len == 0 || limit_requests < 0 {
        return false;
    }
    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);
    let stmt = stmt_prepare(db, str(
        "INSERT INTO budgets (tier, scope, operation, limit_requests, used_requests, updated_at) ",
        "VALUES (?1, ?2, ?3, ?4, 0, ?5) ",
        "ON CONFLICT(tier, scope, operation) DO UPDATE SET limit_requests = excluded.limit_requests, updated_at = excluded.updated_at;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, tier) || !stmt_bind_text(stmt, 2, scope)
        || !stmt_bind_text(stmt, 3, operation) || !stmt_bind_i64(stmt, 4, limit_requests)
        || !stmt_bind_text(stmt, 5, ts)
    {
        return false;
    }
    return stmt_step(stmt) == 0;
}

fn budgets_check_tier(
    db: u64, tier: const u8[:], scope: const u8[:], operation: const u8[:], units: i64,
    matching: i64&,
) -> bool, bool {
    matching = 0;
    // Both the wildcard cap and the operation cap are charged by budgets_bump_tier.
    // The second result distinguishes an exhausted cap from a failed database read.
    let stmt = stmt_prepare(db, "SELECT limit_requests, used_requests FROM budgets WHERE tier = ?1 AND scope = ?2 AND (operation = ?3 OR operation = '*');");
    if stmt == 0 { return false, false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, tier) || !stmt_bind_text(stmt, 2, scope) || !stmt_bind_text(stmt, 3, operation) {
        return false, false;
    }
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false, false; }
        if rc == 0 { return true, true; }
        matching++;
        let lim = stmt_col_i64(stmt, 0);
        let used = stmt_col_i64(stmt, 1);
        if used < 0 || lim < 0 || units < 1 { return false, false; }
        if used <= MAX_SAFE_INT && units <= MAX_SAFE_INT && lim <= MAX_SAFE_INT {
            if !budget_tier_can_reserve(used, units, lim) { return false, true; }
        } else if used > lim || units > lim - used { return false, true; }
    }
}

fn budgets_bump_tier(
    db: u64, tier: const u8[:], scope: const u8[:], operation: const u8[:], delta: i64, matching: i64,
) -> bool {
    let stmt = stmt_prepare(db, "UPDATE budgets SET used_requests = MAX(0, used_requests + ?4) WHERE tier = ?1 AND scope = ?2 AND (operation = ?3 OR operation = '*');");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, tier) || !stmt_bind_text(stmt, 2, scope) || !stmt_bind_text(stmt, 3, operation) || !stmt_bind_i64(stmt, 4, delta) {
        return false;
    }
    // SQLITE_DONE alone also covers an update skipped by a trigger.
    return stmt_step(stmt) == 0 && db_changes(db) == matching;
}

fn budgets_reserve_lease(
    db: u64,
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    operation: const u8[:],
    units: i64,
    out_lease_id: u8[>..]&,
) -> i32 {
    if units <= 0 { return 400; }
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 500; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    var tenant_caps: i64 = 0;
    var project_caps: i64 = 0;
    var env_caps: i64 = 0;
    let ok_t, read_t = budgets_check_tier(db, "tenant", tenant, operation, units, tenant_caps);
    let ok_p, read_p = budgets_check_tier(db, "project", project, operation, units, project_caps);
    let ok_e, read_e = budgets_check_tier(db, "env", env_name, operation, units, env_caps);
    if !read_t || !read_p || !read_e { return 500; }
    if !ok_t || !ok_p || !ok_e { return 429; }

    var lid: u8[>..] = [];
    if !uuid_v4(lid) { return 500; }
    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);

    if !budgets_bump_tier(db, "tenant", tenant, operation, units, tenant_caps)
        || !budgets_bump_tier(db, "project", project, operation, units, project_caps)
        || !budgets_bump_tier(db, "env", env_name, operation, units, env_caps)
    {
        return 500;
    }
    let stmt = stmt_prepare(db, "INSERT INTO budget_leases (lease_id, tenant, project, env, operation, units, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'reserved', ?7);");
    if stmt == 0 { return 500; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, lid) || !stmt_bind_text(stmt, 2, tenant)
        || !stmt_bind_text(stmt, 3, project) || !stmt_bind_text(stmt, 4, env_name)
        || !stmt_bind_text(stmt, 5, operation) || !stmt_bind_i64(stmt, 6, units)
        || !stmt_bind_text(stmt, 7, ts)
    {
        return 500;
    }
    if stmt_step(stmt) != 0 || db_changes(db) != 1 || !db_exec(db, "COMMIT;") { return 500; }
    committed = true;
    out_lease_id.append(lid);
    return 200;
}

fn budgets_list_json(db: u64, out: u8[>..]&) -> bool {
    let stmt = stmt_prepare(db, "SELECT tier, scope, operation, limit_requests, used_requests, updated_at FROM budgets ORDER BY tier, scope, operation;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    out.append("{\"budgets\":[");
    var idx: i64 = 0;
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        var tier: u8[>..] = [];
        var scope: u8[>..] = [];
        var op: u8[>..] = [];
        var ts: u8[>..] = [];
        let _ = stmt_col_text(stmt, 0, tier);
        let _ = stmt_col_text(stmt, 1, scope);
        let _ = stmt_col_text(stmt, 2, op);
        let lim = stmt_col_i64(stmt, 3);
        let used = stmt_col_i64(stmt, 4);
        let _ = stmt_col_text(stmt, 5, ts);
        if idx != 0 { out.push(','); }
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
        out.append(",\"updated_at\":");
        write_json_string(out, ts);
        out.push('}');
        idx++;
    }
    out.append("]}");
    return true;
}

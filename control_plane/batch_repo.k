namespace kgateway;

import std;

fn batch_init_schema(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS batch_reports (",
        "batch_id TEXT PRIMARY KEY,",
        "tenant TEXT NOT NULL,",
        "total_requests INTEGER NOT NULL,",
        "completed_requests INTEGER NOT NULL,",
        "failed_requests INTEGER NOT NULL,",
        "status TEXT NOT NULL,",
        "updated_at TEXT NOT NULL",
        ");",
    ));
}

fn batch_save_aggregate(db: u64, priv_pem: const u8[:], agg: BatchReportAggregate&) -> bool {
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    committed = batch_write_in_tx(db, priv_pem, agg) && db_exec(db, "COMMIT;");
    if committed { agg.pending_events.clear(); }
    return committed;
}

fn batch_write_in_tx(db: u64, priv_pem: const u8[:], agg: BatchReportAggregate&) -> bool {
    let creating = agg.pending_events.len > 0 && agg.pending_events[0].kind == DomainEventKind.BatchReportSubmitted;
    let stmt = if creating {
        stmt_prepare(db, "INSERT INTO batch_reports (batch_id, tenant, total_requests, completed_requests, failed_requests, status, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);")
    } else {
        stmt_prepare(db, str(
            "UPDATE batch_reports SET completed_requests = ?4, failed_requests = ?5, status = ?6, updated_at = ?7 ",
            "WHERE batch_id = ?1 AND tenant = ?2 AND total_requests = ?3 ",
            "AND status NOT IN ('completed','failed') AND completed_requests <= ?4 AND failed_requests <= ?5;",
        ))
    };
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);

    let tenant = batch_str(agg, agg.tenant);
    if !stmt_bind_text(stmt, 1, batch_str(agg, agg.batch_id))
        || !stmt_bind_text(stmt, 2, tenant)
        || !stmt_bind_i64(stmt, 3, agg.total_requests)
        || !stmt_bind_i64(stmt, 4, agg.completed_requests)
        || !stmt_bind_i64(stmt, 5, agg.failed_requests)
        || !stmt_bind_text(stmt, 6, batch_status_str(agg.status))
        || !stmt_bind_text(stmt, 7, batch_str(agg, agg.updated_at))
    {
        return false;
    }
    if stmt_step(stmt) != 0 || db_changes(db) != 1 { return false; }

    for ev in agg.pending_events {
        if !audit_append_in_tx(db, priv_pem, tenant, ev) { return false; }
    }
    return true;
}

fn batch_load_aggregate(db: u64, batch_id: const u8[:], agg: BatchReportAggregate&) -> bool, bool {
    let stmt = stmt_prepare(db, "SELECT batch_id, tenant, total_requests, completed_requests, failed_requests, status, updated_at FROM batch_reports WHERE batch_id = ?1;");
    if stmt == 0 { return false, false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, batch_id) { return false, false; }
    let rc = stmt_step(stmt);
    if rc < 0 { return false, false; }
    if rc == 0 { return false, true; }

    var bid_b: u8[>..] = [];
    var ten_b: u8[>..] = [];
    var st_b: u8[>..] = [];
    var uat_b: u8[>..] = [];
    let _ = stmt_col_text(stmt, 0, bid_b);
    let _ = stmt_col_text(stmt, 1, ten_b);
    let tot = stmt_col_i64(stmt, 2);
    let comp = stmt_col_i64(stmt, 3);
    let fail = stmt_col_i64(stmt, 4);
    let _ = stmt_col_text(stmt, 5, st_b);
    let _ = stmt_col_text(stmt, 6, uat_b);

    agg.batch_id = arena_push(agg.buf, bid_b);
    agg.tenant = arena_push(agg.buf, ten_b);
    agg.total_requests = tot;
    agg.completed_requests = comp;
    agg.failed_requests = fail;
    let st, _ = parse_batch_status(st_b);
    agg.status = st;
    agg.updated_at = arena_push(agg.buf, uat_b);
    return true, true;
}

fn batch_list_json(db: u64, out: u8[>..]&) -> bool {
    let stmt = stmt_prepare(db, "SELECT batch_id, tenant, total_requests, completed_requests, failed_requests, status, updated_at FROM batch_reports ORDER BY batch_id ASC;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    out.append("{\"reports\":[");
    var idx: i64 = 0;
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        var bid: u8[>..] = [];
        var ten: u8[>..] = [];
        var st_s: u8[>..] = [];
        var uat: u8[>..] = [];
        let _ = stmt_col_text(stmt, 0, bid);
        let _ = stmt_col_text(stmt, 1, ten);
        let tot = stmt_col_i64(stmt, 2);
        let comp = stmt_col_i64(stmt, 3);
        let fail = stmt_col_i64(stmt, 4);
        let _ = stmt_col_text(stmt, 5, st_s);
        let _ = stmt_col_text(stmt, 6, uat);
        if idx != 0 { out.push(','); }
        out.append("{\"batch_id\":");
        write_json_string(out, bid);
        out.append(",\"tenant\":");
        write_json_string(out, ten);
        out.append(",\"total_requests\":");
        format(out, tot);
        out.append(",\"completed_requests\":");
        format(out, comp);
        out.append(",\"failed_requests\":");
        format(out, fail);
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

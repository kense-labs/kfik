namespace kgateway;

import std;
import json;

fn usage_ingest_init_schema(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS usage_events (",
        "id INTEGER PRIMARY KEY AUTOINCREMENT,",
        "source TEXT NOT NULL,",
        "tenant TEXT NOT NULL,",
        "operation TEXT NOT NULL,",
        "requests INTEGER NOT NULL,",
        "egress_bytes INTEGER NOT NULL,",
        "prompt_tokens INTEGER NOT NULL DEFAULT 0,",
        "completion_tokens INTEGER NOT NULL DEFAULT 0,",
        "payload_json TEXT NOT NULL,",
        "created_at TEXT NOT NULL",
        ");",
        "CREATE TABLE IF NOT EXISTS usage_batch_receipts (",
        "source TEXT NOT NULL, batch_id TEXT NOT NULL, digest TEXT NOT NULL, accepted INTEGER NOT NULL,",
        "PRIMARY KEY (source,batch_id));",
    ));
}

fn usage_ingest_insert_one(
    db: u64,
    source: const u8[:],
    line_json: const u8[:],
    ts: const u8[:],
) -> i32 {
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(line_json, doc, dec);
    if !root { return 422; }
    match root.val { Obj => {}, _ => { return 422; }, }

    let ten, _ = json::as_string(json::member(root, "tenant"));
    let op, _ = json::as_string(json::member(root, "operation"));
    let reqs, rok = json::as_i64(json::member(root, "requests"));
    let eb, _ = json::as_i64(json::member(root, "egress_bytes"));
    let pt, _ = json::as_i64(json::member(root, "prompt_tokens"));
    let ct, _ = json::as_i64(json::member(root, "completion_tokens"));

    let stmt = stmt_prepare(db, "INSERT INTO usage_events (source, tenant, operation, requests, egress_bytes, prompt_tokens, completion_tokens, payload_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);");
    if stmt == 0 { return 500; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, source)
        || !stmt_bind_text(stmt, 2, if ten.len > 0 { ten } else { "default" })
        || !stmt_bind_text(stmt, 3, if op.len > 0 { op } else { "unknown" })
        || !stmt_bind_i64(stmt, 4, if rok { reqs } else { 1 })
        || !stmt_bind_i64(stmt, 5, eb)
        || !stmt_bind_i64(stmt, 6, pt)
        || !stmt_bind_i64(stmt, 7, ct)
        || !stmt_bind_text(stmt, 8, line_json)
        || !stmt_bind_text(stmt, 9, ts)
    {
        return 500;
    }
    return if stmt_step(stmt) == 0 && db_changes(db) == 1 { 200 } else { 500 };
}

fn usage_ingest_batch(db: u64, source: const u8[:], body_json: const u8[:], out_accepted: i64&) -> bool {
    var batch_id: u8[>..] = [];
    return usage_ingest_status(db, source, body_json, batch_id, out_accepted) == 200;
}

// batch_id is optional for old producers. New gateways persist it before sending,
// so a lost HTTP response can be replayed without charging the same bytes twice.
fn usage_ingest_status(
    db: u64, source: const u8[:], body_json: const u8[:], batch_id: u8[>..]&, out_accepted: i64&,
) -> i32 {
    out_accepted = 0;
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(body_json, doc, dec);
    if !root { return 422; }
    let records = json::member(root, "records_jsonl");
    let jsonl, batch = json::as_string(records);
    if records && !batch { return 422; }
    var digest: u8[>..] = [];
    if batch && json::member(root, "batch_id") {
        let id, valid = json::as_string(json::member(root, "batch_id"));
        if !valid || !valid_identifier(id) { return 422; }
        batch_id.append(id);
        if !sha256_hex(jsonl, digest) { return 500; }
    }
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 500; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    if batch_id.len > 0 {
        let read = stmt_prepare(db, "SELECT digest,accepted FROM usage_batch_receipts WHERE source=?1 AND batch_id=?2;");
        if read == 0 { return 500; }
        defer stmt_finalize(read);
        if !stmt_bind_text(read, 1, source) || !stmt_bind_text(read, 2, batch_id) { return 500; }
        let row = stmt_step(read);
        if row < 0 { return 500; }
        if row == 1 {
            var prior: u8[>..] = [];
            if !stmt_col_text(read, 0, prior) { return 500; }
            if !bytes_eq(prior, digest) { return 409; }
            let accepted = stmt_col_i64(read, 1);
            if !db_exec(db, "COMMIT;") { return 500; }
            committed = true;
            out_accepted = accepted;
            return 200;
        }
    }

    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);
    var count: i64 = 0;
    if batch {
        var pos: i64 = 0;
        while pos < jsonl.len {
            var nl = find_byte(jsonl, '\n', pos);
            if nl < 0 { nl = jsonl.len; }
            let line = trim_ascii(jsonl[pos..nl]);
            if line.len > 0 {
                let status = usage_ingest_insert_one(db, source, line, ts);
                if status != 200 { return status; }
                count++;
            }
            pos = nl + 1;
        }
    } else {
        let status = usage_ingest_insert_one(db, source, body_json, ts);
        if status != 200 { return status; }
        count = 1;
    }
    if batch_id.len > 0 {
        let save = stmt_prepare(db, "INSERT INTO usage_batch_receipts VALUES (?1,?2,?3,?4);");
        if save == 0 { return 500; }
        defer stmt_finalize(save);
        if !stmt_bind_text(save, 1, source) || !stmt_bind_text(save, 2, batch_id) ||
            !stmt_bind_text(save, 3, digest) || !stmt_bind_i64(save, 4, count) ||
            stmt_step(save) != 0 || db_changes(db) != 1 { return 500; }
    }
    if !db_exec(db, "COMMIT;") { return 500; }
    committed = true;
    out_accepted = count;
    return 200;
}

fn usage_ingest_summary_json(db: u64, out: u8[>..]&) -> bool {
    let stmt = stmt_prepare(db, "SELECT COUNT(*), COALESCE(SUM(requests), 0), COALESCE(SUM(egress_bytes), 0), COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0) FROM usage_events;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if stmt_step(stmt) != 1 { return false; }
    out.append("{\"event_rows\":");
    format(out, stmt_col_i64(stmt, 0));
    out.append(",\"total_requests\":");
    format(out, stmt_col_i64(stmt, 1));
    out.append(",\"total_egress_bytes\":");
    format(out, stmt_col_i64(stmt, 2));
    out.append(",\"total_prompt_tokens\":");
    format(out, stmt_col_i64(stmt, 3));
    out.append(",\"total_completion_tokens\":");
    format(out, stmt_col_i64(stmt, 4));
    out.push('}');
    return true;
}

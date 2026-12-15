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
    ));
}

fn usage_ingest_insert_one(
    db: u64,
    source: const u8[:],
    line_json: const u8[:],
    ts: const u8[:],
) -> bool {
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(line_json, doc, dec);
    if !root { return false; }

    let ten, _ = json::as_string(json::member(root, "tenant"));
    let op, _ = json::as_string(json::member(root, "operation"));
    let reqs, rok = json::as_i64(json::member(root, "requests"));
    let eb, _ = json::as_i64(json::member(root, "egress_bytes"));
    let pt, _ = json::as_i64(json::member(root, "prompt_tokens"));
    let ct, _ = json::as_i64(json::member(root, "completion_tokens"));

    let stmt = stmt_prepare(db, "INSERT INTO usage_events (source, tenant, operation, requests, egress_bytes, prompt_tokens, completion_tokens, payload_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);");
    if stmt == 0 { return false; }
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
        return false;
    }
    return stmt_step(stmt) == 0;
}

fn usage_ingest_batch(db: u64, source: const u8[:], body_json: const u8[:], out_accepted: i64&) -> bool {
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(body_json, doc, dec);
    if !root { return false; }
    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);

    let jsonl, jok = json::as_string(json::member(root, "records_jsonl"));
    if jok {
        var pos: i64 = 0;
        var cnt: i64 = 0;
        while pos < jsonl.len {
            var nl = find_byte(jsonl, '\n', pos);
            if nl < 0 { nl = jsonl.len; }
            let line = trim_ascii(jsonl[pos..nl]);
            if line.len > 0 {
                if usage_ingest_insert_one(db, source, line, ts) { cnt++; }
            }
            pos = nl + 1;
        }
        out_accepted = cnt;
        return true;
    }

    if usage_ingest_insert_one(db, source, body_json, ts) {
        out_accepted = 1;
        return true;
    }
    return false;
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

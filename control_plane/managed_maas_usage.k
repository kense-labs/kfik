namespace kgateway;

import std;
import json;

let MAAS_USAGE_CONTEXT: const u8[:][8] = ["request_id", "reservation_id", "trace_id", "tenant", "project", "env", "operation", "urn"];

fn managed_usage_parent(db: u64, request_id: const u8[:], out: u8[>..]&) -> i32 {
    let stmt = stmt_prepare(db, "SELECT payload FROM usage_events WHERE id = ?1 AND kind = 'request-started';");
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, request_id) { return 503; }
    let row = stmt_step(stmt);
    if row != 1 { return if row == 0 { 409 } else { 503 }; }
    return if stmt_col_blob(stmt, 0, out) { 200 } else { 503 };
}

fn managed_control_maas_tokens(tokens: json::Node?) -> bool {
    if !tokens { return false; }
    match tokens.val {
        Null => { return true; },
        Obj => {},
        _ => { return false; },
    }
    let fields = if json::member(tokens, "cached") {
        json_exact_object_fields(tokens, ["prompt", "completion", "cached"])
    } else { json_exact_object_fields(tokens, ["prompt", "completion"]) };
    if !fields { return false; }
    var token = tokens.first;
    while token {
        let amount, valid = json::as_i64(token);
        if !valid || amount < 0 || amount == 9223372036854775807 { return false; }
        token .= token.next;
    }
    return true;
}

fn managed_maas_match_batch(event: json::Node?, start: json::Node?, parent: json::Node?) -> bool {
    let reserved, _ = json::as_i64(json::member(start, "reserved_requests"));
    let line, _ = json::as_i64(json::member(parent, "line"));
    if !bytes_eq(managed_control_string(start, "operation"), PLATFORM_BATCH_CREATE) ||
        !bytes_eq(managed_control_string(start, "urn"), "urn:plat:maas:batches") || line > reserved ||
        !bytes_eq(managed_control_string(start, "reservation_id"), managed_control_string(parent, "reservation_id")) {
        return false;
    }
    for key in ["trace_id", "tenant", "project", "env"] {
        if !bytes_eq(managed_control_string(start, key), managed_control_string(event, key)) { return false; }
    }
    let urn = managed_control_string(event, "urn");
    let prefix = "urn:plat:maas:model:";
    let models = json::member(start, "batch_models");
    if !models || !platform_array(models) || !starts_with(urn, prefix) { return false; }
    var item = models.first;
    while item {
        let alias, valid = json::as_string(item);
        if valid && bytes_eq(urn[prefix.len..], alias) { return true; }
        item .= item.next;
    }
    return false;
}

fn managed_maas_usage_audit(db: u64, event: json::Node?, parent: json::Node?) -> bool {
    var payload: u8[>..] = [];
    payload.append("{\"action\":\"maas.usage\",\"actor\":\"kstack\",\"at\":");
    snapshot_write_time(payload, now_unix_us());
    if parent {
        payload.append(",\"batch_line\":");
        write_json_node(payload, parent, JsonStyle.Compact, 0);
    }
    for key in ["operation", "outcome", "request_id", "reservation_id", "schema", "trace_id", "urn"] {
        payload.push(',');
        write_json_string(payload, key);
        payload.push(':');
        if bytes_eq(key, "schema") { write_json_string(payload, "kfik.audit.v1"); }
        else { write_json_string(payload, managed_control_string(event, key)); }
    }
    payload.push('}');
    var sequence: i64 = 0;
    var digest: u8[>..] = [];
    return managed_control_audit_append(db, managed_control_string(event, "tenant"), payload, sequence, digest);
}

fn managed_maas_usage_ingest(db: u64, event: json::Node?, out: u8[>..]&) -> i32 {
    let schema = json::member(event, "schema");
    let value, valid_schema = json::as_string(schema);
    let current = bytes_eq(value, "kfik.maas-usage.v1");
    if !schema || !valid_schema || (!current && !bytes_eq(value, "kgateway.maas-usage.v1")) { return 400; }
    // Preserve the on-disk representation so mixed-version retries compare equally.
    schema.val = json::Value.Str { s: "kgateway.maas-usage.v1" };
    var fields: const u8[:][>..] = [];
    fields.append(MAAS_USAGE_CONTEXT);
    fields.append(["schema", "status", "outcome", "tokens"]);
    let parent = json::member(event, "batch_line");
    if parent { fields.push("batch_line"); }
    let operation = managed_control_string(event, "operation");
    let kind = managed_control_string(event, "outcome");
    let status, valid_status = json::as_i64(json::member(event, "status"));
    let request = managed_control_string(event, "request_id");
    let reservation = managed_control_string(event, "reservation_id");
    var request_id: u8[>..] = [];
    var reservation_id: u8[>..] = [];
    if !json_exact_object_fields(event, fields) ||
        !starts_with(managed_control_string(event, "urn"), "urn:plat:maas:model:") ||
        !(bytes_eq(operation, "maas.chat.create") || bytes_eq(operation, "maas.completions.create") ||
            bytes_eq(operation, "maas.embeddings.create")) ||
        !valid_status || (status != 0 && (status < 100 || status > 599)) ||
        !(bytes_eq(kind, "ok") || bytes_eq(kind, "upstream_error") || bytes_eq(kind, "client_closed") ||
            bytes_eq(kind, "truncated") || bytes_eq(kind, "unknown") || bytes_eq(kind, "not-dispatched")) ||
        !managed_control_maas_tokens(json::member(event, "tokens")) ||
        !canonical_uuid_str(request, request_id) || !bytes_eq(request, request_id) ||
        !canonical_uuid_str(reservation, reservation_id) || !bytes_eq(reservation, reservation_id) { return 400; }

    var source: u8[>..] = [];
    if parent {
        let original = managed_control_string(parent, "request_id");
        let original_reservation = managed_control_string(parent, "reservation_id");
        let line, line_valid = json::as_i64(json::member(parent, "line"));
        var child: u8[>..] = [];
        var child_reservation: u8[>..] = [];
        if !json_exact_object_fields(parent, ["request_id", "reservation_id", "line"]) ||
            !line_valid || line < 1 || line > 50000 ||
            !uuid_v5(original, str(line), child) || !bytes_eq(child, request) ||
            !uuid_v5(original_reservation, str(line), child_reservation) ||
            !bytes_eq(child_reservation, reservation) { return 400; }
        source.append(original);
    } else {
        source.append(request);
    }
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    var raw: u8[>..] = [];
    let loaded = managed_usage_parent(db, source, raw);
    if loaded != 200 { return loaded; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let start, _ = json::parse(raw, doc, decoded);
    if !start { return 503; }
    if parent {
        if !managed_maas_match_batch(event, start, parent) { return 409; }
    } else {
        for key in MAAS_USAGE_CONTEXT {
            if !bytes_eq(managed_control_string(event, key), managed_control_string(start, key)) { return 409; }
        }
    }
    let prior = stmt_prepare(db, "SELECT payload FROM maas_usage_events WHERE request_id = ?1 OR reservation_id = ?2;");
    if prior == 0 { return 503; }
    defer stmt_finalize(prior);
    if !stmt_bind_text(prior, 1, request) || !stmt_bind_text(prior, 2, reservation) { return 503; }
    let replay = stmt_step(prior);
    if replay < 0 { return 503; }
    var canonical: u8[>..] = [];
    if !event { return 400; }
    write_json_node(canonical, event, JsonStyle.Default, 0);
    if replay == 1 {
        var saved: u8[>..] = [];
        var comparable: u8[>..] = [];
        if !stmt_col_text(prior, 0, saved) || !default_sorted_json(saved, comparable) { return 503; }
        if !bytes_eq(canonical, comparable) { return 409; }
    } else {
        let insert = stmt_prepare(db, "INSERT INTO maas_usage_events VALUES (?1, ?2, ?3);");
        if insert == 0 { return 503; }
        defer stmt_finalize(insert);
        if !stmt_bind_text(insert, 1, request) || !stmt_bind_text(insert, 2, reservation) ||
            !stmt_bind_text(insert, 3, canonical) || stmt_step(insert) != 0 || db_changes(db) != 1 ||
            !managed_maas_usage_audit(db, event, parent) { return 503; }
    }
    if !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    out.append("{\"request_id\":");
    write_json_string(out, request);
    out.append(",\"schema\":");
    write_json_string(out, if current { "kfik.maas-usage-receipt.v1" } else { "kgateway.maas-usage-receipt.v1" });
    out.push('}');
    return 200;
}

fn managed_maas_batch_rank(status: const u8[:]) -> i64 {
    if bytes_eq(status, "validating") { return 0; }
    if bytes_eq(status, "in_progress") { return 1; }
    if bytes_eq(status, "cancelling") { return 2; }
    if bytes_eq(status, "finalizing") { return 3; }
    if bytes_eq(status, "completed") || bytes_eq(status, "failed") || bytes_eq(status, "expired") ||
        bytes_eq(status, "cancelled") { return 4; }
    return -1;
}

fn managed_maas_batch_audit(db: u64, report: json::Node&, unused: i64) -> bool {
    var event: u8[>..] = [];
    event.append("{\"action\":\"maas.batch-checkpoint\",\"actor\":\"kstack\",\"at\":");
    snapshot_write_time(event, now_unix_us());
    event.append(",\"schema\":\"kfik.audit.v1\"");
    var item = report.first;
    while item {
        if !bytes_eq(item.key, "schema") {
            event.push(',');
            write_json_string(event, item.key);
            event.push(':');
            write_json_node(event, item, JsonStyle.Compact, 0);
        }
        item .= item.next;
    }
    if unused >= 0 {
        event.append(",\"unused_requests\":");
        format(event, unused);
    }
    event.push('}');
    var canonical: u8[>..] = [];
    var sequence: i64 = 0;
    var digest: u8[>..] = [];
    return canonicalize_json(event, canonical) &&
        managed_control_audit_append(db, managed_control_string(report, "tenant"), canonical, sequence, digest);
}

fn managed_maas_batch_ingest(db: u64, event: json::Node&, out: u8[>..]&) -> i32 {
    let schema = json::member(event, "schema");
    let value, valid_schema = json::as_string(schema);
    let current = bytes_eq(value, "kfik.maas-batch-report.v1");
    if !schema || !valid_schema || (!current && !bytes_eq(value, "kgateway.maas-batch-report.v1")) { return 400; }
    // Preserve the on-disk representation so mixed-version retries compare equally.
    schema.val = json::Value.Str { s: "kgateway.maas-batch-report.v1" };
    let status = managed_control_string(event, "status");
    let rank = managed_maas_batch_rank(status);
    if rank < 0 { return 400; }
    let terminal = rank == 4;
    var fields: const u8[:][>..] = [];
    fields.append(["schema", "report_id", "batch_id", "revision", "observed_at", "request_id",
        "reservation_id", "trace_id", "tenant", "project", "env", "status", "total", "completed", "failed"]);
    if terminal { fields.push("attempts"); }
    let report = managed_control_string(event, "report_id");
    let request = managed_control_string(event, "request_id");
    let reservation = managed_control_string(event, "reservation_id");
    let batch = managed_control_string(event, "batch_id");
    let revision, revision_ok = json::as_i64(json::member(event, "revision"));
    let total, total_ok = json::as_i64(json::member(event, "total"));
    let complete, complete_ok = json::as_i64(json::member(event, "completed"));
    let failed, failed_ok = json::as_i64(json::member(event, "failed"));
    let attempts, attempts_ok = json::as_i64(json::member(event, "attempts"));
    var normalized_req: u8[>..] = [];
    var normalized_reservation: u8[>..] = [];
    var report_id: u8[>..] = [];
    var timestamp: i64 = 0;
    if !json_exact_object_fields(event, fields) || !valid_batch_id(batch) || !revision_ok ||
        revision <= 0 || revision > MAX_SAFE_INT ||
        !canonical_uuid_str(request, normalized_req) || !bytes_eq(normalized_req, request) ||
        !canonical_uuid_str(reservation, normalized_reservation) || !bytes_eq(normalized_reservation, reservation) ||
        !uuid_v5(request, str("batch-status:", revision), report_id) || !bytes_eq(report_id, report) ||
        !witness_lower_hex(managed_control_string(event, "trace_id"), 32) ||
        !platform_json_timestamp(json::member(event, "observed_at"), timestamp) ||
        !total_ok || !complete_ok || !failed_ok || total <= 0 || total > 50000 ||
        complete < 0 || complete > total || failed < 0 || failed > total - complete ||
        (terminal && (!attempts_ok || attempts < complete || attempts > total)) { return 400; }
    for key in ["tenant", "project", "env"] {
        if !valid_identifier(managed_control_string(event, key)) { return 400; }
    }
    var canonical: u8[>..] = [];
    write_json_node(canonical, event, JsonStyle.Compact, 0);
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let check_report = stmt_prepare(db, "SELECT payload FROM maas_batch_reports WHERE report_id = ?1;");
    if check_report == 0 { return 503; }
    defer stmt_finalize(check_report);
    if !stmt_bind_text(check_report, 1, report) { return 503; }
    let replay = stmt_step(check_report);
    if replay < 0 { return 503; }
    if replay == 1 {
        var prior: u8[>..] = [];
        if !stmt_col_text(check_report, 0, prior) { return 503; }
        if !bytes_eq(prior, canonical) { return 409; }
    } else {
        var admitted: u8[>..] = [];
        let loaded = managed_usage_parent(db, request, admitted);
        if loaded != 200 { return loaded; }
        var doc: json::Node[>..] = [];
        var strings: u8[>..] = [];
        let start, _ = json::parse(admitted, doc, strings);
        let reserved, valid = json::as_i64(json::member(start, "reserved_requests"));
        if !valid || reserved < total || !bytes_eq(managed_control_string(start, "operation"), PLATFORM_BATCH_CREATE) ||
            !bytes_eq(managed_control_string(start, "urn"), "urn:plat:maas:batches") { return 409; }
        for key in ["reservation_id", "trace_id", "tenant", "project", "env"] {
            if !bytes_eq(managed_control_string(start, key), managed_control_string(event, key)) { return 409; }
        }
        let previous = stmt_prepare(db, str(
            "SELECT batch_id, request_id, revision, status, completed, failed, total",
            " FROM maas_batches WHERE batch_id = ?1 OR request_id = ?2;",
        ));
        if previous == 0 { return 503; }
        defer stmt_finalize(previous);
        if !stmt_bind_text(previous, 1, batch) || !stmt_bind_text(previous, 2, request) { return 503; }
        let stored = stmt_step(previous);
        if stored < 0 { return 503; }
        if stored == 1 {
            var saved_batch: u8[>..] = [];
            var saved_request: u8[>..] = [];
            var saved_status: u8[>..] = [];
            if !stmt_col_text(previous, 0, saved_batch) || !stmt_col_text(previous, 1, saved_request) ||
                !stmt_col_text(previous, 3, saved_status) { return 503; }
            let prior_rank = managed_maas_batch_rank(saved_status);
            if !bytes_eq(saved_batch, batch) || !bytes_eq(saved_request, request) ||
                stmt_col_i64(previous, 2) >= revision || prior_rank < 0 || prior_rank == 4 || prior_rank > rank ||
                stmt_col_i64(previous, 4) > complete || stmt_col_i64(previous, 5) > failed ||
                stmt_col_i64(previous, 6) != total || stmt_step(previous) != 0 { return 409; }
        }
        let save_report = stmt_prepare(db, "INSERT INTO maas_batch_reports VALUES (?1, ?2);");
        if save_report == 0 { return 503; }
        defer stmt_finalize(save_report);
        if !stmt_bind_text(save_report, 1, report) || !stmt_bind_text(save_report, 2, canonical) ||
            stmt_step(save_report) != 0 || db_changes(db) != 1 { return 503; }
        let save = stmt_prepare(db, str(
            "INSERT INTO maas_batches VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            " ON CONFLICT (batch_id) DO UPDATE SET revision = excluded.revision, status = excluded.status,",
            " completed = excluded.completed, failed = excluded.failed, attempts = excluded.attempts,",
            " unused_requests = excluded.unused_requests;",
        ));
        if save == 0 { return 503; }
        defer stmt_finalize(save);
        let unused = if terminal { reserved - attempts } else { -1 };
        if !stmt_bind_text(save, 1, batch) || !stmt_bind_text(save, 2, request) ||
            !stmt_bind_i64(save, 3, revision) || !stmt_bind_text(save, 4, status) ||
            !stmt_bind_i64(save, 5, complete) || !stmt_bind_i64(save, 6, failed) ||
            !stmt_bind_i64(save, 7, total) || !stmt_bind_i64(save, 8, reserved) ||
            !(if terminal { stmt_bind_i64(save, 9, attempts) && stmt_bind_i64(save, 10, unused) }
                else { stmt_bind_null(save, 9) && stmt_bind_null(save, 10) }) ||
            stmt_step(save) != 0 || db_changes(db) != 1 || !managed_maas_batch_audit(db, event, unused) { return 503; }
    }
    if !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    out.append("{\"report_id\":");
    write_json_string(out, report);
    out.append(",\"schema\":");
    write_json_string(out, if current { "kfik.maas-batch-report-receipt.v1" } else { "kgateway.maas-batch-report-receipt.v1" });
    out.push('}');
    return 200;
}

fn managed_maas_usage_http(t: Transport, req: HttpMessage&, cp: ControlPlaneRuntime&) -> bool {
    if cp.usage_token.len == 0 { return managed_control_reply(t, req, 404, "{\"error\":\"unknown route\"}"); }
    if !managed_control_bearer(req, cp.usage_token) {
        return managed_control_reply(t, req, 401, "{\"error\":\"MaaS producer credential required\"}");
    }
    if !managed_control_json_request(req) { return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID); }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let event, _ = json::parse(msg_str(req, req.body), doc, strings);
    if !event { return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID); }
    var out: u8[>..] = [];
    let status = if bytes_eq(managed_control_string(event, "schema"), "kgateway.maas-batch-report.v1") ||
        bytes_eq(managed_control_string(event, "schema"), "kfik.maas-batch-report.v1") {
        managed_maas_batch_ingest(cp.db, event, out)
    } else {
        managed_maas_usage_ingest(cp.db, event, out)
    };
    return managed_control_reply(t, req, status, if status == 200 { out[..] }
        else if status == 400 { MANAGED_CONTROL_INVALID }
        else if status == 409 { "{\"error\":\"MaaS metering conflicts with durable state\"}" }
        else { MANAGED_CONTROL_UNAVAILABLE });
}

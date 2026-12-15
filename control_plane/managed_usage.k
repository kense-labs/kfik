namespace kgateway;

import std;
import json;

let CONTROL_USAGE_FIELDS: const u8[:][14] = ["schema", "kind", "event_id", "request_id", "reservation_id",
    "lease_id", "trace_id", "tenant", "project", "env", "subject", "operation", "urn", "at"];

fn managed_control_producer(config: const u8[:], req: HttpMessage&, replica: u8[>..]&) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(config, doc, decoded);
    let replicas = json::member(root, "replicas");
    if !replicas || !platform_array(replicas) { return false; }
    var item = replicas.first;
    while item {
        let env_name, _ = json::as_string(json::member(item, "usage_token_env"));
        var token: u8[>..] = [];
        if env_name.len > 0 && env(env_name, token) && managed_control_token_valid(token) &&
            managed_control_bearer(req, token) {
            let id, _ = json::as_string(json::member(item, "id"));
            return canonical_uuid_str(id, replica) && bytes_eq(id, replica);
        }
        item .= item.next;
    }
    return false;
}

fn managed_control_usage_cursor(node: json::Node?, cursor: ManagedUsageCursor&) -> bool {
    if !json_exact_object_fields(node, ["boot_epoch", "sequence"]) { return false; }
    let epoch, _ = json::as_string(json::member(node, "boot_epoch"));
    let sequence, valid = json::as_i64(json::member(node, "sequence"));
    var id: u8[>..] = [];
    if !valid || sequence < 0 || sequence == 9223372036854775807 ||
        !canonical_uuid_str(epoch, id) || !bytes_eq(epoch, id) { return false; }
    cursor.boot_epoch.append(id);
    cursor.sequence = sequence as! u64;
    return true;
}

fn managed_control_usage_continues(previous: ManagedUsageCursor&, current: ManagedUsageCursor&) -> bool {
    if bytes_eq(previous.boot_epoch, current.boot_epoch) {
        return current.sequence == previous.sequence + 1;
    }
    return current.sequence == 1;
}

fn managed_control_usage_position(
    db: u64, replica: const u8[:], cursor: ManagedUsageCursor&, event_id: u8[>..]&,
) -> i32 {
    let stmt = stmt_prepare(db,
        "SELECT event_id FROM usage_positions WHERE replica = ?1 AND epoch = ?2 AND seq = ?3;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, replica) || !stmt_bind_text(stmt, 2, cursor.boot_epoch) ||
        !stmt_bind_i64(stmt, 3, cursor.sequence as! i64) { return -1; }
    let result = stmt_step(stmt);
    if result == 1 && !stmt_col_text(stmt, 0, event_id) { return -1; }
    return result;
}

fn managed_control_usage_tip(db: u64, replica: const u8[:], tip: ManagedUsageCursor&) -> bool {
    let stmt = stmt_prepare(db, "SELECT epoch, seq FROM usage_tips WHERE replica = ?1;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, replica) { return false; }
    let result = stmt_step(stmt);
    if result == 0 { return true; }
    var epoch: u8[>..] = [];
    var canonical: u8[>..] = [];
    if result != 1 || !stmt_col_text(stmt, 0, epoch) || !canonical_uuid_str(epoch, canonical) { return false; }
    tip.boot_epoch.append(canonical);
    let sequence = stmt_col_i64(stmt, 1);
    if sequence <= 0 || sequence == 9223372036854775807 { return false; }
    tip.sequence = sequence as! u64;
    return true;
}

fn managed_control_usage_lease(
    db: u64, replica: const u8[:], event: json::Node?, at: i64, minimum_scopes: i64 = 0,
) -> i32 {
    let id, _ = json::as_string(json::member(event, "lease_id"));
    let tenant, _ = json::as_string(json::member(event, "tenant"));
    let operation, _ = json::as_string(json::member(event, "operation"));
    let project, _ = json::as_string(json::member(event, "project"));
    let environment, _ = json::as_string(json::member(event, "env"));
    let reserved, has_cost = json::as_i64(json::member(event, "reserved_requests"));
    let cost = if has_cost { reserved } else { 1 };
    let scopes = json::member(event, "scope_lease_ids");
    var scoped: Span[..2] = [];
    var ids: u8[>..] = [];
    if scopes {
        if !platform_array(scopes) || !scopes.first { return 409; }
        var item = scopes.first;
        while item {
            let scope, valid = json::as_string(item);
            if !valid || scoped.len == 2 || bytes_eq(scope, id) { return 409; }
            if scoped.len == 1 && bytes_eq(span_slice(ids, scoped[0]), scope) { return 409; }
            scoped.push(arena_push(ids, scope));
            item .= item.next;
        }
    }
    if scoped.len < minimum_scopes { return 409; }
    let lease = stmt_prepare(db, str(
        "SELECT leases.window, settings.value, prepared_leases.id IS NOT NULL, leases.requests",
        " FROM leases LEFT JOIN prepared_leases ON prepared_leases.id = leases.id",
        " JOIN settings ON settings.key = 'budget_window_seconds'",
        " WHERE leases.id = ?1 AND replica = ?2 AND tenant = ?3 AND operation = ?4;",
    ));
    if lease == 0 { return 503; }
    defer stmt_finalize(lease);
    if !stmt_bind_text(lease, 1, id) || !stmt_bind_text(lease, 2, replica) ||
        !stmt_bind_text(lease, 3, tenant) || !stmt_bind_text(lease, 4, operation) { return 503; }
    let result = stmt_step(lease);
    if result != 1 { return if result == 0 { 409 } else { 503 }; }
    let window = stmt_col_i64(lease, 0);
    let duration = stmt_col_i64(lease, 1);
    let prepared = stmt_col_i64(lease, 2) != 0;
    let allowance = stmt_col_i64(lease, 3);
    let at_seconds = at / 1000000;
    if duration <= 0 || window > 9223372036854775807 - duration || cost <= 0 || allowance < cost ||
        ((prepared || scoped.len > 0) && (at_seconds < window || at_seconds >= window + duration)) { return 409; }
    for i in scoped.len {
        let scope = stmt_prepare(db, str(
            "SELECT 1 FROM scoped_leases WHERE id = ?1 AND replica = ?2 AND tenant = ?3",
            " AND operation = ?4 AND window = ?5 AND project = ?6 AND env = ?7 AND requests >= ?8;",
        ));
        if scope == 0 { return 503; }
        defer stmt_finalize(scope);
        if !stmt_bind_text(scope, 1, span_slice(ids, scoped[i])) || !stmt_bind_text(scope, 2, replica) ||
            !stmt_bind_text(scope, 3, tenant) || !stmt_bind_text(scope, 4, operation) ||
            !stmt_bind_i64(scope, 5, window) || !stmt_bind_text(scope, 6, project) ||
            !stmt_bind_text(scope, 7, if i == 0 { "" } else { environment }) || !stmt_bind_i64(scope, 8, cost) { return 503; }
        let row = stmt_step(scope);
        if row != 1 { return if row == 0 { 409 } else { 503 }; }
    }
    return 200;
}

fn managed_control_event_fields(
    event: json::Node?, terminal: bool, fields: const u8[:][>..]&,
) -> bool {
    fields.append(CONTROL_USAGE_FIELDS);
    let action = json::member(event, "action");
    if action {
        let value, valid = json::as_string(action);
        if !valid || value.len == 0 || value.len > 64 { return false; }
        fields.push("action");
    }
    if json::member(event, "scope_lease_ids") { fields.push("scope_lease_ids"); }
    let operation, _ = json::as_string(json::member(event, "operation"));
    if bytes_eq(operation, PLATFORM_BATCH_CREATE) {
        let urn, _ = json::as_string(json::member(event, "urn"));
        let cost, valid = json::as_i64(json::member(event, "reserved_requests"));
        let models = json::member(event, "batch_models");
        if !bytes_eq(urn, "urn:plat:maas:batches") || !valid || cost < 1 || cost > 50000 ||
            !models || !platform_array(models) || !models.first { return false; }
        var count = 0;
        var model = models.first;
        while model {
            let alias, _ = json::as_string(model);
            if count == 32 || !valid_identifier(alias) { return false; }
            var previous = models.first;
            for _ in count {
                if !previous { return false; }
                let known, _ = json::as_string(previous);
                if bytes_eq(known, alias) { return false; }
                previous .= previous.next;
            }
            count++;
            model .= model.next;
        }
        fields.push("reserved_requests");
        fields.push("batch_models");
    }
    if terminal { fields.append(["billing_parent", "status", "outcome", "egress_bytes"]); }
    return json_exact_object_fields(event, fields);
}

fn managed_control_usage_terminal(
    db: u64, replica: const u8[:], parent: const u8[:], event: json::Node?, fields: const u8[:][:],
) -> i32 {
    let select_start = stmt_prepare(db, str(
        "SELECT payload, EXISTS(SELECT 1 FROM usage_events WHERE parent = ?1) FROM usage_events",
        " WHERE id = ?1 AND replica = ?2 AND kind = 'request-started';",
    ));
    if select_start == 0 { return 503; }
    defer stmt_finalize(select_start);
    if !stmt_bind_text(select_start, 1, parent) || !stmt_bind_text(select_start, 2, replica) { return 503; }
    let prior = stmt_step(select_start);
    if prior <= 0 { return if prior == 0 { 409 } else { 503 }; }
    if stmt_col_i64(select_start, 1) != 0 { return 409; }
    var stored: u8[>..] = [];
    if !stmt_col_blob(select_start, 0, stored) { return 503; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let start, _ = json::parse(stored, doc, decoded);
    var compared: const u8[:][>..] = [];
    if !managed_control_event_fields(start, false, compared) || compared.len != fields.len - 4 {
        return 409;
    }
    for key in compared {
        if bytes_eq(key, "event_id") || bytes_eq(key, "kind") || bytes_eq(key, "at") { continue; }
        let original = json::member(start, key);
        let next = json::member(event, key);
        if !original || !next { return 409; }
        var before: u8[>..] = [];
        var after: u8[>..] = [];
        write_json_node(before, original, JsonStyle.Compact, 0);
        write_json_node(after, next, JsonStyle.Compact, 0);
        if !bytes_eq(before, after) { return 409; }
    }
    return 200;
}

fn managed_control_usage_audit(db: u64, replica: const u8[:], event: json::Node?, action: const u8[:]) -> bool {
    let tenant, _ = json::as_string(json::member(event, "tenant"));
    if !valid_identifier(tenant) { return false; }
    var payload: u8[>..] = [];
    payload.append("{\"action\":");
    write_json_string(payload, action);
    payload.append(",\"actor\":");
    write_json_string(payload, replica);
    for key in ["at", "operation", "request_id", "reservation_id", "schema", "subject", "trace_id", "urn"] {
        payload.push(',');
        write_json_string(payload, key);
        payload.push(':');
        if bytes_eq(key, "schema") {
            write_json_string(payload, "kfik.audit.v1");
        } else {
            let value = json::member(event, key);
            if !value { return false; }
            write_json_node(payload, value, JsonStyle.Compact, 0);
        }
    }
    payload.push('}');
    var sequence: i64 = 0;
    var digest: u8[>..] = [];
    return managed_control_audit_append(db, tenant, payload, sequence, digest);
}

fn managed_control_store_usage(db: u64, replica: const u8[:], event_id: const u8[:], record: json::Node?) -> i32 {
    if !json_exact_object_fields(record, ["cursor", "event_id", "payload_base64", "payload_sha256"]) { return 400; }
    let encoded, encoded_valid = json::as_string(json::member(record, "payload_base64"));
    let expected, _ = json::as_string(json::member(record, "payload_sha256"));
    var payload: u8[>..] = [];
    var encoding: u8[>..] = [];
    var digest: u8[>..] = [];
    if !encoded_valid || !b64_decode(encoded, payload) || !sha256_hex(payload, digest) ||
        !bytes_eq(expected, digest) { return 400; }
    b64_encode(payload, encoding);
    if !bytes_eq(encoding, encoded) { return 400; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let event, _ = json::parse(payload, doc, decoded);
    let given, _ = json::as_string(json::member(event, "event_id"));
    let schema, _ = json::as_string(json::member(event, "schema"));
    if (!bytes_eq(schema, PLATFORM_USAGE_SCHEMA) && !bytes_eq(schema, "kfik.platform-usage.v1")) || !bytes_eq(event_id, given) { return 400; }
    let lookup = stmt_prepare(db, "SELECT replica, digest FROM usage_events WHERE id = ?1;");
    if lookup == 0 { return 503; }
    defer stmt_finalize(lookup);
    if !stmt_bind_text(lookup, 1, event_id) { return 503; }
    let replay = stmt_step(lookup);
    if replay < 0 { return 503; }
    if replay == 1 {
        var prior_replica: u8[>..] = [];
        var prior_digest: u8[>..] = [];
        if !stmt_col_text(lookup, 0, prior_replica) || !stmt_col_text(lookup, 1, prior_digest) { return 503; }
        return if bytes_eq(prior_replica, replica) && bytes_eq(prior_digest, digest) { 200 } else { 409 };
    }
    let kind, _ = json::as_string(json::member(event, "kind"));
    let terminal = bytes_eq(kind, "request-terminal");
    var fields: const u8[:][>..] = [];
    if (!terminal && !bytes_eq(kind, "request-started")) ||
        !managed_control_event_fields(event, terminal, fields) { return 400; }
    for key in ["request_id", "reservation_id", "lease_id", "subject"] {
        let value, _ = json::as_string(json::member(event, key));
        var normalized: u8[>..] = [];
        if !canonical_uuid_str(value, normalized) || !bytes_eq(value, normalized) { return 400; }
    }
    let request, _ = json::as_string(json::member(event, "request_id"));
    if terminal {
        let parent, _ = json::as_string(json::member(event, "billing_parent"));
        let outcome, _ = json::as_string(json::member(event, "outcome"));
        let bytes, valid = json::as_i64(json::member(event, "egress_bytes"));
        if !bytes_eq(parent, request) || !valid || bytes < 0 || bytes == 9223372036854775807 ||
            !(bytes_eq(outcome, "succeeded") || bytes_eq(outcome, "failed") || bytes_eq(outcome, "disconnected")) { return 400; }
        let status = managed_control_usage_terminal(db, replica, parent, event, fields);
        if status != 200 { return status; }
    } else {
        var at: i64 = 0;
        if !bytes_eq(request, event_id) || !platform_json_timestamp(json::member(event, "at"), at) { return 400; }
        let status = managed_control_usage_lease(db, replica, event, at);
        if status != 200 { return status; }
    }
    let insert = stmt_prepare(db, "INSERT INTO usage_events VALUES (?1, ?2, ?3, ?4, ?5, ?6);");
    if insert == 0 { return 503; }
    defer stmt_finalize(insert);
    if !stmt_bind_text(insert, 1, event_id) || !stmt_bind_text(insert, 2, kind) ||
        !(if terminal { stmt_bind_text(insert, 3, request) } else { stmt_bind_null(insert, 3) }) ||
        !stmt_bind_text(insert, 4, replica) || !stmt_bind_blob(insert, 5, payload) ||
        !stmt_bind_text(insert, 6, digest) || stmt_step(insert) != 0 ||
        !managed_control_usage_audit(db, replica, event, kind) { return 503; }
    return 200;
}

fn managed_control_usage_push_position(
    db: u64, replica: const u8[:], position: ManagedUsageCursor&, event_id: const u8[:],
) -> i32 {
    if position.sequence == 1 {
        let epoch = stmt_prepare(db, "SELECT 1 FROM usage_positions WHERE replica = ?1 AND epoch = ?2 LIMIT 1;");
        if epoch == 0 { return 503; }
        defer stmt_finalize(epoch);
        if !stmt_bind_text(epoch, 1, replica) || !stmt_bind_text(epoch, 2, position.boot_epoch) { return 503; }
        let exists = stmt_step(epoch);
        if exists != 0 { return if exists == 1 { 409 } else { 503 }; }
    }
    let insert = stmt_prepare(db, "INSERT INTO usage_positions VALUES (?1, ?2, ?3, ?4);");
    if insert == 0 { return 503; }
    defer stmt_finalize(insert);
    return if stmt_bind_text(insert, 1, replica) && stmt_bind_text(insert, 2, position.boot_epoch) &&
        stmt_bind_i64(insert, 3, position.sequence as! i64) && stmt_bind_text(insert, 4, event_id) &&
        stmt_step(insert) == 0 { 200 } else { 503 };
}

fn managed_control_usage_replay(
    db: u64, replica: const u8[:], id: const u8[:], digest: const u8[:], out: u8[>..]&,
) -> i32 {
    let lookup = stmt_prepare(db, "SELECT digest, receipt FROM usage_receipts WHERE replica = ?1 AND id = ?2;");
    if lookup == 0 { return 503; }
    defer stmt_finalize(lookup);
    if !stmt_bind_text(lookup, 1, replica) || !stmt_bind_text(lookup, 2, id) { return 503; }
    let row = stmt_step(lookup);
    if row == 0 { return 0; }
    var stored: u8[>..] = [];
    if row != 1 || !stmt_col_text(lookup, 0, stored) { return 503; }
    if !bytes_eq(stored, digest) { return 409; }
    return if stmt_col_text(lookup, 1, out) { 200 } else { 503 };
}

fn managed_control_usage_commit(
    db: u64, replica: const u8[:], tip: ManagedUsageCursor&, id: const u8[:],
    digest: const u8[:], receipt: const u8[:],
) -> bool {
    let progress = stmt_prepare(db, "INSERT OR REPLACE INTO usage_tips VALUES (?1, ?2, ?3);");
    if progress == 0 { return false; }
    defer stmt_finalize(progress);
    if !stmt_bind_text(progress, 1, replica) || !stmt_bind_text(progress, 2, tip.boot_epoch) ||
        !stmt_bind_i64(progress, 3, tip.sequence as! i64) || stmt_step(progress) != 0 { return false; }
    let write = stmt_prepare(db, "INSERT INTO usage_receipts VALUES (?1, ?2, ?3, ?4);");
    if write == 0 { return false; }
    defer stmt_finalize(write);
    return stmt_bind_text(write, 1, replica) && stmt_bind_text(write, 2, id) &&
        stmt_bind_text(write, 3, digest) && stmt_bind_text(write, 4, receipt) && stmt_step(write) == 0 &&
        db_exec(db, "COMMIT;");
}

fn managed_control_ingest_usage(
    db: u64, replica: const u8[:], body: const u8[:], out: u8[>..]&,
) -> i32 {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let batch, _ = json::parse(body, doc, decoded);
    let preceding = json::member(batch, "after");
    let exact = if preceding {
        json_exact_object_fields(batch, ["schema", "gateway_id", "batch_id", "records", "after"])
    } else {
        json_exact_object_fields(batch, ["schema", "gateway_id", "batch_id", "records"])
    };
    let schema, _ = json::as_string(json::member(batch, "schema"));
    let gateway, _ = json::as_string(json::member(batch, "gateway_id"));
    let batch_id, _ = json::as_string(json::member(batch, "batch_id"));
    let records = json::member(batch, "records");
    var id: u8[>..] = [];
    if !exact || !bytes_eq(gateway, replica) || !canonical_uuid_str(batch_id, id) || !bytes_eq(id, batch_id) ||
        !records || !platform_array(records) || !records.first { return 400; }
    match records.val {
        Arr shape => { if shape.count > 1024 { return 400; } },
        _ => { return 400; },
    }
    let current = bytes_eq(schema, "kfik.usage-batch.v1");
    let platform = current || bytes_eq(schema, "kgateway.usage-batch.v1");
    if !platform && !bytes_eq(schema, "a3s.gateway.usage-batch.v1") { return 400; }
    var previous = ManagedUsageCursor { .. };
    if preceding {
        match preceding.val {
            Null => {},
            _ => { if !managed_control_usage_cursor(preceding, previous) { return 400; } },
        }
    }
    var canonical: u8[>..] = [];
    if !batch { return 400; }
    write_json_node(canonical, batch, JsonStyle.Default, 0);
    var digest: u8[>..] = [];
    if !sha256_hex(canonical, digest) || !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let replay = managed_control_usage_replay(db, replica, id, digest, out);
    if replay != 0 { return replay; }
    if previous.boot_epoch.len > 0 {
        var existing: u8[>..] = [];
        let found = managed_control_usage_position(db, replica, previous, existing);
        if found != 1 { return if found == 0 { 409 } else { 503 }; }
    }
    var tip = ManagedUsageCursor { .. };
    if !managed_control_usage_tip(db, replica, tip) { return 503; }
    var record = records.first;
    while record {
        var position = ManagedUsageCursor { .. };
        if !managed_control_usage_cursor(json::member(record, "cursor"), position) { return 400; }
        if !managed_control_usage_continues(previous, position) { return 409; }
        var existing: u8[>..] = [];
        let present = managed_control_usage_position(db, replica, position, existing);
        if present < 0 { return 503; }
        let event, _ = json::as_string(json::member(record, "event_id"));
        var event_id: u8[>..] = [];
        if !canonical_uuid_str(event, event_id) || !bytes_eq(event, event_id) { return 400; }
        if present == 1 {
            if !bytes_eq(existing, event_id) { return 409; }
        } else if !usage_cursor_equal(previous, tip) || !managed_control_usage_continues(tip, position) {
            return 409;
        }
        let status = managed_control_store_usage(db, replica, event_id, record);
        if status != 200 { return status; }
        if present == 0 {
            let saved = managed_control_usage_push_position(db, replica, position, event_id);
            if saved != 200 { return saved; }
            tip = position;
        }
        previous = position;
        record .= record.next;
    }
    if tip.boot_epoch.len == 0 || previous.boot_epoch.len == 0 { return 409; }
    var receipt: u8[>..] = [];
    receipt.append("{\"acknowledged_through\":");
    usage_write_cursor(receipt, previous);
    receipt.append(",\"batch_id\":");
    write_json_string(receipt, id);
    receipt.append(",\"gateway_id\":");
    write_json_string(receipt, replica);
    receipt.append(",\"schema\":");
    write_json_string(receipt, if current { "kfik.usage-batch-receipt.v1" }
        else if platform { "kgateway.usage-batch-receipt.v1" } else { "a3s.gateway.usage-batch-receipt.v1" });
    receipt.push('}');
    if !managed_control_usage_commit(db, replica, tip, id, digest, receipt) { return 503; }
    committed = true;
    out.append(receipt);
    return 200;
}

namespace kgateway;

import std;
import json;

fn managed_revocation_initialize(db: u64, replica: const u8[:]) -> bool {
    let insert = stmt_prepare(db, "INSERT OR IGNORE INTO revocation_delivery VALUES (?1, 0, 0, NULL, NULL);");
    if insert == 0 { return false; }
    defer stmt_finalize(insert);
    return stmt_bind_text(insert, 1, replica) && stmt_step(insert) == 0;
}

fn managed_revocations_prepare(
    db: u64, replica: const u8[:], remote: i64, now: i64, out: u8[>..]&,
) -> bool {
    if remote < 0 || remote == 9223372036854775807 || !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    if !managed_revocation_initialize(db, replica) { return false; }
    let read = stmt_prepare(db, "SELECT sequence, through, pending, pending_through FROM revocation_delivery WHERE replica = ?1;");
    if read == 0 { return false; }
    defer stmt_finalize(read);
    if !stmt_bind_text(read, 1, replica) || stmt_step(read) != 1 { return false; }
    var sequence = stmt_col_i64(read, 0);
    var through = stmt_col_i64(read, 1);
    var pending: u8[>..] = [];
    let has_pending = stmt_col_text(read, 2, pending);
    let pending_through = stmt_col_i64(read, 3);
    if sequence < 0 || sequence >= 9223372036854775806 || through < 0 || stmt_step(read) != 0 { return false; }
    if remote == sequence && has_pending {
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let prior, _ = json::parse(pending, doc, decoded);
        var valid_until: i64 = 0;
        if !platform_json_timestamp(json::member(prior, "valid_until"), valid_until) { return false; }
        if valid_until > now + 5000000 {
            // Preserve a pending delivery across upgrades, including its
            // sequence and timestamps. Only its wire schema needs migration.
            let schema = json::member(prior, "schema");
            let name, valid = json::as_string(schema);
            if !prior || !schema || !valid ||
                (!bytes_eq(name, "kfik.platform-revocations.v1") && !bytes_eq(name, REVOCATION_SCHEMA)) {
                return false;
            }
            if !db_exec(db, "COMMIT;") { return false; }
            if bytes_eq(name, REVOCATION_SCHEMA) {
                schema.val = json::Value.Str { s: "kfik.platform-revocations.v1" };
                write_json_node(out, prior, JsonStyle.Compact, 0);
            } else {
                out.append(pending);
            }
            committed = true;
            return true;
        }
    } else if has_pending && remote == sequence + 1 {
        if pending_through < through { return false; }
        sequence = remote;
        through = pending_through;
    } else if remote != sequence {
        return false;
    }

    let read_changes = stmt_prepare(db, "SELECT id, subject, generation FROM revocations WHERE id > ?1 ORDER BY id LIMIT 1025;");
    if read_changes == 0 { return false; }
    defer stmt_finalize(read_changes);
    if !stmt_bind_i64(read_changes, 1, through) { return false; }
    var changes: u8[>..] = [];
    var count = 0;
    var last = through;
    var more = false;
    loop {
        let row = stmt_step(read_changes);
        if row == 0 { break; }
        if row < 0 { return false; }
        if count == 1024 { more = true; break; }
        let id = stmt_col_i64(read_changes, 0);
        let generation = stmt_col_i64(read_changes, 2);
        var subject: u8[>..] = [];
        if id <= last || generation <= 0 || !stmt_col_text(read_changes, 1, subject) || !valid_identifier(subject) {
            return false;
        }
        if count > 0 { changes.push(','); }
        changes.append("{\"subject\":");
        write_json_string(changes, subject);
        changes.append(",\"through_generation\":");
        format(changes, generation);
        changes.push('}');
        last = id;
        count++;
    }

    var update: u8[>..] = [];
    update.append("{\"changes\":[");
    update.append(changes);
    update.append("],\"gateway_id\":");
    write_json_string(update, replica);
    update.append(",\"issued_at\":");
    snapshot_write_time(update, now);
    update.append(",\"more\":");
    update.append(if more { "true" } else { "false" });
    update.append(",\"schema\":\"kfik.platform-revocations.v1\",\"sequence\":");
    format(update, sequence + 1);
    update.append(",\"valid_until\":");
    snapshot_write_time(update, now + 75000000);
    update.push('}');
    let save = stmt_prepare(db, str(
        "UPDATE revocation_delivery SET sequence = ?1, through = ?2, pending = ?3, pending_through = ?4",
        " WHERE replica = ?5;",
    ));
    if save == 0 { return false; }
    defer stmt_finalize(save);
    if !stmt_bind_i64(save, 1, sequence) || !stmt_bind_i64(save, 2, through) || !stmt_bind_text(save, 3, update) ||
        !stmt_bind_i64(save, 4, last) || !stmt_bind_text(save, 5, replica) || stmt_step(save) != 0 ||
        db_changes(db) != 1 || !db_exec(db, "COMMIT;") { return false; }
    committed = true;
    out.append(update);
    return true;
}

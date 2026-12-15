namespace kgateway;

import std;
import json;

let WITNESS_CHECKPOINT_PATH = "/v1/recovery/checkpoints";
let WITNESS_CLAIM_PATH = "/v1/recovery/claim";
let WITNESS_CHECKPOINT_SCHEMA = "kgateway.control-checkpoint.v1";
let WITNESS_CHECKPOINT_STATUS_SCHEMA = "kgateway.control-checkpoint-status.v1";
let WITNESS_CLAIM_SCHEMA = "kgateway.control-checkpoint-claim.v1";

fn witness_checkpoint_heads(db: u64, out: u8[>..]&) -> bool {
    return audit_checkpoint_heads(db, "SELECT tenant, MAX(sequence), digest FROM anchors GROUP BY tenant ORDER BY tenant;", out);
}

fn audit_checkpoint_heads(db: u64, sql: const u8[:], out: u8[>..]&) -> bool {
    let list = stmt_prepare(db, sql);
    if list == 0 { return false; }
    defer stmt_finalize(list);
    var canonical: u8[>..] = [];
    canonical.push('[');
    var first = true;
    loop {
        let row = stmt_step(list);
        if row < 0 { return false; }
        if row == 0 { break; }
        var tenant: u8[>..] = [];
        var digest: u8[>..] = [];
        if !stmt_col_text(list, 0, tenant) || !stmt_col_text(list, 2, digest) { return false; }
        if !first { canonical.push(','); }
        first = false;
        canonical.push('[');
        write_json_string(canonical, tenant);
        canonical.push(',');
        format(canonical, stmt_col_i64(list, 1));
        canonical.push(',');
        write_json_string(canonical, digest);
        canonical.push(']');
    }
    canonical.push(']');
    return sha256_hex(canonical, out);
}

fn witness_latest_checkpoint(db: u64, record: u8[>..]&) -> i64 {
    let stmt = stmt_prepare(db, "SELECT revision, record FROM recovery_checkpoints ORDER BY revision DESC LIMIT 1;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    let row = stmt_step(stmt);
    if row < 0 { return -1; }
    if row == 0 { return 0; }
    if !stmt_col_blob(stmt, 1, record) { return -1; }
    return stmt_col_i64(stmt, 0);
}

fn witness_make_evidence(draft: json::Node&, revision: i64, now: const u8[:], out: u8[>..]&) -> bool {
    var body: u8[>..] = [];
    write_json_node(body, draft, JsonStyle.Compact, 0);
    body.pop();
    body.append(",\"revision\":");
    format(body, revision);
    body.append(",\"at\":");
    write_json_string(body, now);
    body.push('}');
    return format_json_sorted(body, JsonStyle.Compact, out);
}

fn witness_seal_checkpoint(
    db: u64, private_key: const u8[:], raw: const u8[:], out: u8[>..]&,
) -> i32 {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let draft, _ = json::parse(raw, doc, decoded);
    let fields: const u8[:][4] = ["schema", "archive_sha256", "policy_sha256", "audit_heads_sha256"];
    if !draft || !json_exact_object_fields(draft, fields) { return 400; }
    let schema, _ = json::as_string(json::member(draft, "schema"));
    let archive, _ = json::as_string(json::member(draft, "archive_sha256"));
    let policy, _ = json::as_string(json::member(draft, "policy_sha256"));
    let heads, _ = json::as_string(json::member(draft, "audit_heads_sha256"));
    if !witness_checkpoint_schema(schema) || !witness_lower_hex(archive, 64) ||
        !witness_lower_hex(policy, 64) || !witness_lower_hex(heads, 64) { return 400; }

    var actual_heads: u8[>..] = [];
    if !witness_checkpoint_heads(db, actual_heads) { return 503; }
    if !bytes_eq(actual_heads, heads) { return 409; }
    var latest: u8[>..] = [];
    let latest_revision = witness_latest_checkpoint(db, latest);
    if latest_revision < 0 || latest_revision == 9223372036854775807 { return 503; }
    block {
        let lookup = stmt_prepare(db, "SELECT revision, record FROM recovery_checkpoints WHERE archive_sha256 = ?1;");
        if lookup == 0 { return 503; }
        defer stmt_finalize(lookup);
        if !stmt_bind_text(lookup, 1, archive) { return 503; }
        let row = stmt_step(lookup);
        if row < 0 { return 503; }
        if row == 1 {
            if stmt_col_i64(lookup, 0) != latest_revision { return 409; }
            var stored: u8[>..] = [];
            if !stmt_col_blob(lookup, 1, stored) { return 503; }
            var nodes: json::Node[>..] = [];
            var strings: u8[>..] = [];
            let record, _ = json::parse(stored, nodes, strings);
            let saved_policy, _ = json::as_string(json::member(record, "policy_sha256"));
            let saved_heads, _ = json::as_string(json::member(record, "audit_heads_sha256"));
            if !bytes_eq(stored, latest) || !bytes_eq(saved_policy, policy) ||
                !bytes_eq(saved_heads, heads) { return 409; }
            return if witness_sign(private_key, stored, out) { 200 } else { 503 };
        }
    }

    let revision = latest_revision + 1;
    var now: u8[>..] = [];
    format_rfc3339(now_unix_us(), now);
    var record: u8[>..] = [];
    if !witness_make_evidence(draft, revision, now, record) { return 503; }
    let insert = stmt_prepare(db, "INSERT INTO recovery_checkpoints VALUES (?1, ?2, ?3);");
    if insert == 0 { return 503; }
    defer stmt_finalize(insert);
    return if stmt_bind_i64(insert, 1, revision) && stmt_bind_text(insert, 2, archive) &&
        stmt_bind_blob(insert, 3, record) && stmt_step(insert) == 0 &&
        witness_sign(private_key, record, out) { 200 } else { 503 };
}

fn witness_checkpoint_status(
    db: u64, private_key: const u8[:], challenge: const u8[:], out: u8[>..]&,
) -> i32 {
    if !witness_lower_hex(challenge, 32) { return 400; }
    var latest: u8[>..] = [];
    let revision = witness_latest_checkpoint(db, latest);
    if revision < 0 { return 503; }
    if revision == 0 { return 409; }
    var heads: u8[>..] = [];
    if !witness_checkpoint_heads(db, heads) { return 503; }
    var now: u8[>..] = [];
    format_rfc3339(now_unix_us(), now);
    if witness_record_read(db, "@recovery", revision, now, 1) <= 0 { return 503; }
    var record: u8[>..] = [];
    record.append("{\"schema\":");
    write_json_string(record, WITNESS_CHECKPOINT_STATUS_SCHEMA);
    record.append(",\"challenge\":");
    write_json_string(record, challenge);
    record.append(",\"at\":");
    write_json_string(record, now);
    record.append(",\"audit_heads_sha256\":");
    write_json_string(record, heads);
    record.append(",\"checkpoint\":");
    record.append(latest);
    record.push('}');
    return if witness_sign(private_key, record, out) { 200 } else { 503 };
}

fn witness_claim_checkpoint(
    db: u64, private_key: const u8[:], raw: const u8[:], out: u8[>..]&,
) -> i32 {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let draft, _ = json::parse(raw, doc, decoded);
    let fields: const u8[:][3] = ["schema", "archive_sha256", "destination"];
    if !draft || !json_exact_object_fields(draft, fields) { return 400; }
    let schema, _ = json::as_string(json::member(draft, "schema"));
    let archive, _ = json::as_string(json::member(draft, "archive_sha256"));
    let destination, _ = json::as_string(json::member(draft, "destination"));
    if !witness_claim_schema(schema) || !witness_lower_hex(archive, 64) ||
        !witness_lower_hex(destination, 32) { return 400; }

    var latest: u8[>..] = [];
    let revision = witness_latest_checkpoint(db, latest);
    if revision < 0 { return 503; }
    if revision == 0 { return 409; }
    var heads: u8[>..] = [];
    if !witness_checkpoint_heads(db, heads) { return 503; }
    block {
        var nodes: json::Node[>..] = [];
        var strings: u8[>..] = [];
        let record, _ = json::parse(latest, nodes, strings);
        let expected_archive, _ = json::as_string(json::member(record, "archive_sha256"));
        let expected_heads, _ = json::as_string(json::member(record, "audit_heads_sha256"));
        if !bytes_eq(expected_archive, archive) || !bytes_eq(expected_heads, heads) { return 409; }
    }
    block {
        let lookup = stmt_prepare(db, "SELECT destination, record FROM recovery_claims WHERE revision = ?1;");
        if lookup == 0 { return 503; }
        defer stmt_finalize(lookup);
        if !stmt_bind_i64(lookup, 1, revision) { return 503; }
        let row = stmt_step(lookup);
        if row < 0 { return 503; }
        if row == 1 {
            var previous: u8[>..] = [];
            var record: u8[>..] = [];
            if !stmt_col_text(lookup, 0, previous) || !stmt_col_blob(lookup, 1, record) { return 503; }
            if !bytes_eq(previous, destination) { return 409; }
            return if witness_sign(private_key, record, out) { 200 } else { 503 };
        }
    }

    var now: u8[>..] = [];
    format_rfc3339(now_unix_us(), now);
    var record: u8[>..] = [];
    if !witness_make_evidence(draft, revision, now, record) { return 503; }
    let insert = stmt_prepare(db, "INSERT INTO recovery_claims VALUES (?1, ?2, ?3);");
    if insert == 0 { return 503; }
    defer stmt_finalize(insert);
    return if stmt_bind_i64(insert, 1, revision) && stmt_bind_text(insert, 2, destination) &&
        stmt_bind_blob(insert, 3, record) && stmt_step(insert) == 0 &&
        witness_sign(private_key, record, out) { 200 } else { 503 };
}

fn witness_checkpoint_schema(schema: const u8[:]) -> bool {
    return bytes_eq(schema, WITNESS_CHECKPOINT_SCHEMA) || bytes_eq(schema, "kfik.control-checkpoint.v1");
}

fn witness_claim_schema(schema: const u8[:]) -> bool {
    return bytes_eq(schema, WITNESS_CLAIM_SCHEMA) || bytes_eq(schema, "kfik.control-checkpoint-claim.v1");
}

fn witness_checkpoint_status_schema(schema: const u8[:]) -> bool {
    return bytes_eq(schema, WITNESS_CHECKPOINT_STATUS_SCHEMA) || bytes_eq(schema, "kfik.control-checkpoint-status.v1");
}

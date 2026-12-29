namespace kgateway;

import std;
import json;
import os;

let WITNESS_ANCHOR_SCHEMA = "kgateway.audit-anchor.v1";
let WITNESS_RECEIPT_SCHEMA = "kgateway.audit-anchor-receipt.v1";
let WITNESS_READ_SCHEMA = "kgateway.audit-anchor-read.v1";

fn witness_archive_init(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS anchors (tenant TEXT NOT NULL, sequence INTEGER NOT NULL, ",
        "digest TEXT NOT NULL, previous TEXT NOT NULL, record BLOB NOT NULL, receipt BLOB NOT NULL, ",
        "PRIMARY KEY (tenant, sequence)); ",
        "CREATE TABLE IF NOT EXISTS audit_reads (id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, ",
        "cursor INTEGER NOT NULL, read_at TEXT NOT NULL, returned INTEGER NOT NULL); ",
        "CREATE TABLE IF NOT EXISTS recovery_checkpoints (revision INTEGER PRIMARY KEY, ",
        "archive_sha256 TEXT UNIQUE NOT NULL, record BLOB NOT NULL); ",
        "CREATE TABLE IF NOT EXISTS recovery_claims (revision INTEGER PRIMARY KEY, ",
        "destination TEXT NOT NULL, record BLOB NOT NULL);",
    ));
}

fn witness_lower_hex(value: const u8[:], length: i64) -> bool {
    if value.len != length { return false; }
    for c in value {
        if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) { return false; }
    }
    return true;
}

fn witness_sign(private_key: const u8[:], json_body: const u8[:], out: u8[>..]&) -> bool {
    var canonical: u8[>..] = [];
    if !format_json_sorted(json_body, JsonStyle.Compact, canonical) { return false; }
    if canonical.len < 2 || canonical[0] != '{' { return false; }
    var signature: u8[>..] = [];
    var base64: u8[>..] = [];
    if !ed25519_sign_pem(private_key, canonical, signature) { return false; }
    b64_encode(signature, base64);
    var signed: u8[>..] = [];
    signed.append(canonical[..canonical.len - 1]);
    signed.append(",\"signature\":");
    write_json_string(signed, base64);
    signed.push('}');
    return format_json_sorted(signed, JsonStyle.Compact, out);
}

fn witness_anchor_neighbors(
    db: u64,
    tenant: const u8[:],
    sequence: i64,
    digest: const u8[:],
    previous: const u8[:],
) -> i32 {
    let stmt = stmt_prepare(db,
        "SELECT sequence, digest, previous FROM anchors WHERE tenant = ?1 AND sequence IN (?2, ?3);");
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, tenant) || !stmt_bind_i64(stmt, 2, sequence - 1) ||
        !stmt_bind_i64(stmt, 3, sequence + 1) { return 503; }
    loop {
        let row = stmt_step(stmt);
        if row == 0 { return 200; }
        if row < 0 { return 503; }
        let prior = stmt_col_i64(stmt, 0) < sequence;
        var adjacent: u8[>..] = [];
        if !stmt_col_text(stmt, if prior { 1 } else { 2 }, adjacent) { return 503; }
        if !bytes_eq(adjacent, if prior { previous } else { digest }) { return 409; }
    }
}

fn witness_append_record(
    db: u64, private_key: const u8[:], raw: const u8[:], out: u8[>..]&,
) -> i32 {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let record, _ = json::parse(raw, doc, decoded);
    let fields: const u8[:][6] = ["schema", "tenant", "sequence", "digest", "previous", "event"];
    if !json_exact_object_fields(record, fields) { return 400; }
    let schema, _ = json::as_string(json::member(record, "schema"));
    let tenant, _ = json::as_string(json::member(record, "tenant"));
    let sequence, seq_ok = json::as_i64(json::member(record, "sequence"));
    let digest, _ = json::as_string(json::member(record, "digest"));
    let previous, _ = json::as_string(json::member(record, "previous"));
    let event = json::member(record, "event");
    if !record || !event { return 400; }
    let event_schema, _ = json::as_string(json::member(event, "schema"));
    if (!bytes_eq(schema, WITNESS_ANCHOR_SCHEMA) && !bytes_eq(schema, "kfik.audit-anchor.v1")) || !valid_identifier(tenant) || !seq_ok ||
        sequence < 1 || sequence >= 9223372036854775807 || !witness_lower_hex(digest, 64) ||
        !witness_lower_hex(previous, 64) || (!bytes_eq(event_schema, "kgateway.audit.v1") && !bytes_eq(event_schema, "kfik.audit.v1")) ||
        (sequence == 1 && !bytes_eq(previous, AUDIT_GENESIS_HASH)) { return 400; }

    var material: u8[>..] = [];
    material.append(event_schema);
    material.push(0);
    material.append(tenant);
    material.push(0);
    format(material, sequence);
    material.push(0);
    material.append(previous);
    material.push(0);
    write_json_node(material, event, JsonStyle.Compact, 0);
    var computed: u8[>..] = [];
    if !sha256_hex(material, computed) || !bytes_eq(computed, digest) { return 400; }

    var canonical: u8[>..] = [];
    write_json_node(canonical, record, JsonStyle.Compact, 0);
    block {
        let read = stmt_prepare(db, "SELECT record, receipt FROM anchors WHERE tenant = ?1 AND sequence = ?2;");
        if read == 0 { return 503; }
        defer stmt_finalize(read);
        if !stmt_bind_text(read, 1, tenant) || !stmt_bind_i64(read, 2, sequence) { return 503; }
        let step = stmt_step(read);
        if step < 0 { return 503; }
        if step == 1 {
            var stored: u8[>..] = [];
            if !stmt_col_blob(read, 0, stored) { return 503; }
            if !bytes_eq(stored, canonical) { return 409; }
            return if stmt_col_blob(read, 1, out) { 200 } else { 503 };
        }
    }
    let adjacent = witness_anchor_neighbors(db, tenant, sequence, digest, previous);
    if adjacent != 200 { return adjacent; }

    var receipt: u8[>..] = [];
    receipt.append("{\"schema\":");
    write_json_string(receipt, if bytes_eq(schema, WITNESS_ANCHOR_SCHEMA) { WITNESS_RECEIPT_SCHEMA } else { "kfik.audit-anchor-receipt.v1" });
    receipt.append(",\"tenant\":");
    write_json_string(receipt, tenant);
    receipt.append(",\"sequence\":");
    format(receipt, sequence);
    receipt.append(",\"digest\":");
    write_json_string(receipt, digest);
    receipt.push('}');
    if !witness_sign(private_key, receipt, out) { return 503; }
    let insert = stmt_prepare(db, "INSERT INTO anchors VALUES (?1, ?2, ?3, ?4, ?5, ?6);");
    if insert == 0 { return 503; }
    defer stmt_finalize(insert);
    return if stmt_bind_text(insert, 1, tenant) && stmt_bind_i64(insert, 2, sequence) &&
        stmt_bind_text(insert, 3, digest) && stmt_bind_text(insert, 4, previous) &&
        stmt_bind_blob(insert, 5, canonical) && stmt_bind_blob(insert, 6, out) &&
        stmt_step(insert) == 0 { 200 } else { 503 };
}

fn witness_record_read(db: u64, tenant: const u8[:], after: i64, now: const u8[:], count: i64) -> i64 {
    let entry = stmt_prepare(db,
        "INSERT INTO audit_reads (tenant, cursor, read_at, returned) VALUES (?1, ?2, ?3, ?4) RETURNING id;");
    if entry == 0 { return -1; }
    defer stmt_finalize(entry);
    if !stmt_bind_text(entry, 1, tenant) || !stmt_bind_i64(entry, 2, after) ||
        !stmt_bind_text(entry, 3, now) || !stmt_bind_i64(entry, 4, count) ||
        stmt_step(entry) != 1 { return -1; }
    let id = stmt_col_i64(entry, 0);
    return if stmt_step(entry) == 0 { id } else { -1 };
}

fn witness_read_records(
    db: u64, private_key: const u8[:], tenant: const u8[:], after: i64, out: u8[>..]&,
) -> i32 {
    var count: i64 = 0;
    out.append("{\"anchors\":[");
    block {
        let list = stmt_prepare(db,
            "SELECT record, receipt FROM anchors WHERE tenant = ?1 AND sequence > ?2 ORDER BY sequence LIMIT 64;");
        if list == 0 { return 503; }
        defer stmt_finalize(list);
        if !stmt_bind_text(list, 1, tenant) || !stmt_bind_i64(list, 2, after) { return 503; }
        loop {
            let row = stmt_step(list);
            if row < 0 { return 503; }
            if row == 0 { break; }
            if count > 0 { out.push(','); }
            out.append("{\"record\":");
            if !stmt_col_blob(list, 0, out) { return 503; }
            out.append(",\"receipt\":");
            if !stmt_col_blob(list, 1, out) { return 503; }
            out.push('}');
            count++;
        }
    }
    var now: u8[>..] = [];
    format_rfc3339(now_unix_us(), now);
    let id = witness_record_read(db, tenant, after, now, count);
    if id <= 0 { return 503; }
    var receipt: u8[>..] = [];
    receipt.append("{\"schema\":");
    write_json_string(receipt, WITNESS_READ_SCHEMA);
    receipt.append(",\"tenant\":");
    write_json_string(receipt, tenant);
    receipt.append(",\"after\":");
    format(receipt, after);
    receipt.append(",\"id\":");
    format(receipt, id);
    receipt.append(",\"at\":");
    write_json_string(receipt, now);
    receipt.append(",\"returned\":");
    format(receipt, count);
    receipt.push('}');
    out.append("],\"read_receipt\":");
    if !witness_sign(private_key, receipt, out) { return 503; }
    out.push('}');
    return 200;
}

fn witness_resolve_path(config_path: const u8[:], path: const u8[:], out: u8[>..]&) {
    if path.len == 0 { return; }
    if !starts_with(path, "/") {
        var parent = config_path.len;
        while parent > 0 && config_path[parent - 1] != '/' { parent--; }
        out.append(config_path[..parent]);
    }
    out.append(path);
}

fn witness_load_token(config: json::Node?, field: const u8[:], token: u8[>..]&) -> bool {
    let name, defined = json::as_string(json::member(config, field));
    if !defined || name.len == 0 || !env(name, token) || token.len < 32 { return false; }
    for byte in token {
        if byte < ' ' || byte > '~' { return false; }
    }
    return true;
}

fn witness_run_config(path: const u8[:]) -> i32 {
    var raw: u8[>..] = [];
    if !read_file(path, raw) { return 1; }
    var nodes: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let config, _ = json::parse(raw, nodes, decoded);
    let host, _ = json::as_string(json::member(config, "bind"));
    let port, ok = json::as_i64(json::member(config, "port"));
    let state_path, _ = json::as_string(json::member(config, "state_file"));
    let signing_path, _ = json::as_string(json::member(config, "signing_key_file"));
    let tls = json::member(config, "tls");
    let cert_path, _ = json::as_string(json::member(tls, "cert"));
    let key_path, _ = json::as_string(json::member(tls, "key"));
    var writer: u8[>..] = [];
    var reader: u8[>..] = [];
    if host.len == 0 || !ok || port <= 0 || port > 65535 || state_path.len == 0 ||
        signing_path.len == 0 || cert_path.len == 0 || key_path.len == 0 ||
        !witness_load_token(config, "append_token_env", writer) ||
        !witness_load_token(config, "audit_token_env", reader) || ct_eq(writer, reader) {
        write_stderr("kgateway witness: HTTPS and distinct reader and writer credentials are required\n");
        return 1;
    }
    var state: u8[>..] = [];
    var signing: u8[>..] = [];
    var cert: u8[>..] = [];
    var key: u8[>..] = [];
    witness_resolve_path(path, state_path, state);
    witness_resolve_path(path, signing_path, signing);
    witness_resolve_path(path, cert_path, cert);
    witness_resolve_path(path, key_path, key);
    var private_key: u8[>..] = [];
    var public_key: u8[>..] = [];
    if !read_file(signing, private_key) || !ed25519_pubkey_from_priv_pem(private_key, public_key) ||
        !ed25519_validate_public_pem(public_key) {
        write_stderr("kgateway witness: signing key must be Ed25519\n");
        return 1;
    }
    return run_witness_server_tls(host, port as! i32, state, private_key, writer, cert, key, "", reader);
}

fn witness_archive_reply(t: Transport, status: i32, body: const u8[:], keep_alive: bool) -> bool {
    return http_send_response(t, status, "application/json", body, keep_alive, "Cache-Control: no-store\r\n");
}

fn witness_handle_archive(
    t: Transport, req: HttpMessage&, db: u64, private_key: const u8[:],
    writer: const u8[:], reader: const u8[:],
) -> bool {
    let method = msg_str(req, req.method);
    let path = msg_str(req, req.path);
    let query = msg_str(req, req.query);
    let post = bytes_eq(method, "POST");
    let get = bytes_eq(method, "GET");
    if get && bytes_eq(path, "/healthz") && query.len == 0 {
        return witness_archive_reply(t, 200, "{\"ok\":true}", req.keep_alive);
    }
    let anchor_prefix = "/v1/anchors/";
    let checkpoint = bytes_eq(path, WITNESS_CHECKPOINT_PATH);
    let claim = bytes_eq(path, WITNESS_CLAIM_PATH);
    if !((post && query.len == 0 && (bytes_eq(path, "/v1/anchors") || checkpoint || claim)) ||
        (get && (starts_with(path, anchor_prefix) || checkpoint))) {
        return witness_archive_reply(t, 404, "{\"error\":\"unknown route\"}", req.keep_alive);
    }
    if !node_api_authorize(req, if post { writer } else { reader }) {
        return witness_archive_reply(t, 401,
            if post { "{\"error\":\"witness writer credential required\"}" }
            else { "{\"error\":\"witness reader credential required\"}" }, req.keep_alive);
    }
    let body = msg_str(req, req.body);
    if post && (req.is_chunked || req.content_length <= 0 ||
        req.content_length != body.len || body.len > 65536) {
        return witness_archive_reply(t, 400, "{\"error\":\"invalid audit anchor\"}", req.keep_alive);
    }
    if !db_exec(db, "BEGIN IMMEDIATE;") {
        return witness_archive_reply(t, 503, "{\"error\":\"witness state is unavailable\"}", req.keep_alive);
    }
    var response: u8[>..] = [];
    var status: i32 = 400;
    if post {
        status = if checkpoint { witness_seal_checkpoint(db, private_key, body, response) }
            else if claim { witness_claim_checkpoint(db, private_key, body, response) }
            else { witness_append_record(db, private_key, body, response) };
    } else if checkpoint {
        if starts_with(query, "challenge=") {
            status = witness_checkpoint_status(db, private_key, query[10..], response);
        }
    } else {
        let tenant = path[anchor_prefix.len..];
        let has_after = starts_with(query, "after=");
        let after, parsed = parse_i64_slice(if has_after { query[6..] } else { "0" });
        if valid_identifier(tenant) && (query.len == 0 || has_after) &&
            parsed && after >= 0 && after < 9223372036854775807 {
            status = witness_read_records(db, private_key, tenant, after, response);
        }
    }
    if status == 200 && !db_exec(db, "COMMIT;") { status = 503; }
    if status != 200 {
        let _ = db_exec(db, "ROLLBACK;");
        response.clear();
        response.append(if status == 409 && post { "{\"error\":\"record conflicts with durable evidence\"}" }
            else if status == 409 { "{\"error\":\"recovery checkpoint unavailable\"}" }
            else if status == 503 { "{\"error\":\"witness state is unavailable\"}" }
            else if post { "{\"error\":\"invalid audit anchor\"}" }
            else { "{\"error\":\"invalid anchor query\"}" });
    }
    return witness_archive_reply(t, status, response, req.keep_alive);
}

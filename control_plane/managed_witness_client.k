namespace kgateway;

import std;
import os;
import json;

root struct ManagedWitnessClient {
    endpoint: u8[>..] = [],
    headers: u8[>..] = [],
    ca: u8[>..] = [],
    verification_key: u8[>..] = [],
    interval: i64 = 60,
}

fn managed_witness_client_load(
    config: json::Node?, config_path: const u8[:], witness: ManagedWitnessClient&,
    override_token_env: const u8[:] = "",
) -> bool {
    let anchor = json::member(config, "audit_witness");
    if !anchor { return true; }
    let endpoint, _ = json::as_string(json::member(anchor, "endpoint"));
    let ca, _ = json::as_string(json::member(anchor, "ca_file"));
    let key, _ = json::as_string(json::member(anchor, "verification_key"));
    let writer_env, _ = json::as_string(json::member(anchor, "token_env"));
    let name = if override_token_env.len == 0 { writer_env } else { override_token_env };
    let interval_field = json::member(anchor, "interval_seconds");
    let interval, valid = json::as_i64(interval_field);
    let tls, host, port, path = parse_url_parts(endpoint);
    if !tls || !starts_with(endpoint, "https://") || host.len == 0 || port <= 0 || !bytes_eq(path, "/v1/anchors") ||
        find_byte(endpoint, '@') >= 0 || find_byte(endpoint, '\r') >= 0 || find_byte(endpoint, '\n') >= 0 ||
        ca.len == 0 || key.len == 0 || (interval_field && (!valid || interval < 1 || interval > 3600)) { return false; }
    var token: u8[>..] = [];
    if name.len == 0 || !env(name, token) || !managed_control_token_valid(token) { return false; }
    witness.endpoint.append(endpoint);
    witness.headers.append("Content-Type: application/json\r\nAuthorization: Bearer ");
    witness.headers.append(token);
    witness.headers.append("\r\n");
    witness_resolve_path(config_path, ca, witness.ca);
    var key_file: u8[>..] = [];
    witness_resolve_path(config_path, key, key_file);
    let key_size = stat_size(key_file, false);
    if key_size <= 0 || key_size > 4096 || !read_file(key_file, witness.verification_key) ||
        !ed25519_validate_public_pem(witness.verification_key) { return false; }
    let context = tls_client_ctx_new(witness.ca, "", "");
    if context == 0 { return false; }
    tls_ctx_free(context);
    if interval_field { witness.interval = interval; }
    return true;
}

fn managed_witness_delivery(
    witness: ManagedWitnessClient&, tenant: const u8[:], sequence: i64, previous: const u8[:],
    digest: const u8[:], event: const u8[:], proof: u8[>..]&,
) -> bool {
    var body: u8[>..] = [];
    body.append("{\"digest\":");
    write_json_string(body, digest);
    body.append(",\"event\":");
    body.append(event);
    body.append(",\"previous\":");
    write_json_string(body, previous);
    body.append(",\"schema\":\"kgateway.audit-anchor.v1\",\"sequence\":");
    format(body, sequence);
    body.append(",\"tenant\":");
    write_json_string(body, tenant);
    body.push('}');
    var response = HttpMessage { .. };
    if !http_client_request_timeout("POST", witness.endpoint, witness.headers, body,
        witness.ca, "", "", 900, response) || response.status_code != 200 || response.body.len > 4096 { return false; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let receipt, _ = json::parse(msg_str(response, response.body), doc, decoded);
    if !receipt || !json_exact_object_fields(receipt, ["digest", "schema", "sequence", "tenant", "signature"]) {
        return false;
    }
    let result_digest, _ = json::as_string(json::member(receipt, "digest"));
    let schema, _ = json::as_string(json::member(receipt, "schema"));
    let result_tenant, _ = json::as_string(json::member(receipt, "tenant"));
    let result_sequence, ok = json::as_i64(json::member(receipt, "sequence"));
    let signature, _ = json::as_string(json::member(receipt, "signature"));
    var decoded_signature: u8[>..] = [];
    if !bytes_eq(result_digest, digest) || !bytes_eq(result_tenant, tenant) || !ok || result_sequence != sequence ||
        !bytes_eq(schema, WITNESS_RECEIPT_SCHEMA) || !b64_decode(signature, decoded_signature) ||
        decoded_signature.len != 64 { return false; }
    var signed: u8[>..] = [];
    signed.append("{\"digest\":");
    write_json_string(signed, digest);
    signed.append(",\"schema\":\"kgateway.audit-anchor-receipt.v1\",\"sequence\":");
    format(signed, sequence);
    signed.append(",\"tenant\":");
    write_json_string(signed, tenant);
    signed.push('}');
    if !ed25519_verify_pem(witness.verification_key, signed, decoded_signature) { return false; }
    write_json_node(proof, receipt, JsonStyle.Compact, 0);
    return true;
}

fn managed_witness_confirm(
    db: u64, witness: ManagedWitnessClient&, tenant: const u8[:], sequence: i64,
    expected_digest: const u8[:], request_id: const u8[:],
) -> bool {
    if witness.endpoint.len == 0 { return true; }
    var previous: u8[>..] = [];
    var digest: u8[>..] = [];
    var event: u8[>..] = [];
    block {
        let stmt = stmt_prepare(db, "SELECT previous, digest, event FROM tenant_audit WHERE tenant = ?1 AND sequence = ?2;");
        if stmt == 0 { return false; }
        defer stmt_finalize(stmt);
        if !stmt_bind_text(stmt, 1, tenant) || !stmt_bind_i64(stmt, 2, sequence) || stmt_step(stmt) != 1 ||
            !stmt_col_text(stmt, 0, previous) || !stmt_col_text(stmt, 1, digest) ||
            !stmt_col_text(stmt, 2, event) || (expected_digest.len > 0 && !bytes_eq(digest, expected_digest)) { return false; }
    }
    var proof: u8[>..] = [];
    if !managed_witness_delivery(witness, tenant, sequence, previous, digest, event, proof) ||
        !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    if request_id.len > 0 {
        let write = stmt_prepare(db, "INSERT OR IGNORE INTO audit_witness_receipts VALUES (?1, ?2, ?3, ?4);");
        if write == 0 { return false; }
        defer stmt_finalize(write);
        if !stmt_bind_text(write, 1, request_id) || !stmt_bind_text(write, 2, tenant) ||
            !stmt_bind_i64(write, 3, sequence) || !stmt_bind_text(write, 4, proof) || stmt_step(write) != 0 { return false; }
    }
    let mark = stmt_prepare(db, "UPDATE tenant_audit_heads SET witnessed = MAX(witnessed, ?1) WHERE tenant = ?2;");
    if mark == 0 { return false; }
    defer stmt_finalize(mark);
    if !stmt_bind_i64(mark, 1, sequence) || !stmt_bind_text(mark, 2, tenant) || stmt_step(mark) != 0 ||
        !db_exec(db, "COMMIT;") { return false; }
    committed = true;
    return true;
}

struct ManagedWitnessWorkerArgs {
    config: u8[],
    config_path: u8[],
    db_path: u8[],
}

fn managed_witness_pending(db: u64, names: u8[>..]&, tenants: Span[>..]&, sequences: i64[>..]&, after: const u8[:] = "") -> bool {
    let stmt = stmt_prepare(db, str(
        "SELECT tenant, sequence FROM tenant_audit_heads WHERE sequence > witnessed",
        " ORDER BY tenant <= ?1, tenant LIMIT 32;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, after) { return false; }
    loop {
        let row = stmt_step(stmt);
        if row == 0 { return true; }
        if row < 0 { return false; }
        var tenant: u8[>..] = [];
        if !stmt_col_text(stmt, 0, tenant) { return false; }
        tenants.push(arena_push(names, tenant));
        sequences.push(stmt_col_i64(stmt, 1));
    }
    return false;
}

thread_fn managed_witness_worker(args: ManagedWitnessWorkerArgs) {
    defer tls_thread_stop();
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let config, _ = json::parse(args.config, doc, decoded);
    var witness = ManagedWitnessClient { .. };
    if !managed_witness_client_load(config, args.config_path, witness) || witness.endpoint.len == 0 { return; }
    let db = db_open(args.db_path);
    if db == 0 { return; }
    defer db_close(db);
    // Rotate through all tenants even when the first 32 remain unavailable.
    // Retry a failed tenant no sooner than the next configured interval.
    var cursor: u8[>..] = [];
    while !stop_requested() {
        for _ in witness.interval * 10 {
            if stop_requested() { return; }
            sleep_ms(100);
        }
        var tenants: Span[>..] = [];
        var names: u8[>..] = [];
        var sequences: i64[>..] = [];
        if !managed_witness_pending(db, names, tenants, sequences, cursor) { continue; }
        for i in tenants.len {
            if stop_requested() { return; }
            cursor.clear();
            cursor.append(span_slice(names, tenants[i]));
            let _ = managed_witness_confirm(db, witness, cursor, sequences[i], "", "");
        }
    }
}

namespace kgateway;

import std;
import os;
import json;

let AUDIT_GENESIS_HASH: const u8[:] = "0000000000000000000000000000000000000000000000000000000000000000";

fn audit_init_schema(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS audit_events (",
        "seq INTEGER PRIMARY KEY AUTOINCREMENT,",
        "prev_hash TEXT NOT NULL,",
        "event_json TEXT NOT NULL,",
        "event_hash TEXT NOT NULL,",
        "signature_b64 TEXT NOT NULL,",
        "tenant TEXT NOT NULL,",
        "created_at TEXT NOT NULL",
        ");",
        "CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_events(tenant, seq);",
        "CREATE TABLE IF NOT EXISTS audit_witness_receipts (",
        "audit_seq INTEGER PRIMARY KEY,",
        "event_hash TEXT NOT NULL,",
        "witness_seq INTEGER NOT NULL,",
        "anchor_hash TEXT NOT NULL,",
        "witness_signature TEXT NOT NULL,",
        "created_at TEXT NOT NULL",
        ");",
    ));
}

fn audit_head_hash(db: u64, out_hash: u8[>..]&, out_seq: i64&) -> bool {
    let stmt = stmt_prepare(db, "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    let rc = stmt_step(stmt);
    if rc < 0 { return false; }
    if rc == 0 {
        out_seq = 0;
        out_hash.append(AUDIT_GENESIS_HASH);
        return true;
    }
    out_seq = stmt_col_i64(stmt, 0);
    let _ = stmt_col_text(stmt, 1, out_hash);
    return true;
}

fn compute_audit_link_hash(prev_hash: const u8[:], event_json: const u8[:], out_hex: u8[>..]&) -> bool {
    var material: u8[>..] = [];
    material.append(prev_hash);
    material.push('\n');
    material.append(event_json);
    return sha256_hex(material, out_hex);
}

fn audit_append_event(db: u64, priv_pem: const u8[:], tenant: const u8[:], ev: DomainEvent) -> bool {
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    committed = audit_append_in_tx(db, priv_pem, tenant, ev) && db_exec(db, "COMMIT;");
    return committed;
}

// Call only after acquiring the write transaction, including for standalone events.
fn audit_append_in_tx(db: u64, priv_pem: const u8[:], tenant: const u8[:], ev: DomainEvent) -> bool {
    var ev_json: u8[>..] = [];
    if !domain_event_to_audit_json(ev, ev_json) { return false; }

    var prev_hash: u8[>..] = [];
    var head_seq: i64 = 0;
    if !audit_head_hash(db, prev_hash, head_seq) { return false; }

    var ev_hash: u8[>..] = [];
    if !compute_audit_link_hash(prev_hash, ev_json, ev_hash) { return false; }

    var sig_b64: u8[>..] = [];
    if priv_pem.len > 0 {
        var sig_raw: u8[>..] = [];
        if !ed25519_sign_pem(priv_pem, ev_hash, sig_raw) { return false; }
        b64_encode(sig_raw, sig_b64);
    }

    let stmt = stmt_prepare(db, "INSERT INTO audit_events (prev_hash, event_json, event_hash, signature_b64, tenant, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, prev_hash) { return false; }
    if !stmt_bind_text(stmt, 2, ev_json) { return false; }
    if !stmt_bind_text(stmt, 3, ev_hash) { return false; }
    if !stmt_bind_text(stmt, 4, sig_b64) { return false; }
    if !stmt_bind_text(stmt, 5, tenant) { return false; }
    if !stmt_bind_text(stmt, 6, ev.occurred_at) { return false; }
    return stmt_step(stmt) == 0 && db_changes(db) == 1;
}

fn audit_verify_chain(db: u64, pub_pem: const u8[:], out_count: i64&) -> bool {
    let stmt = stmt_prepare(db, "SELECT seq, prev_hash, event_json, event_hash, signature_b64 FROM audit_events ORDER BY seq ASC;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);

    var expected_prev: u8[>..] = [];
    expected_prev.append(AUDIT_GENESIS_HASH);
    var count: i64 = 0;

    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        var prev_h: u8[>..] = [];
        var ev_json: u8[>..] = [];
        var ev_hash: u8[>..] = [];
        var sig_b64: u8[>..] = [];
        let _ = stmt_col_text(stmt, 1, prev_h);
        let _ = stmt_col_text(stmt, 2, ev_json);
        let _ = stmt_col_text(stmt, 3, ev_hash);
        let _ = stmt_col_text(stmt, 4, sig_b64);

        if !bytes_eq(prev_h, expected_prev) { return false; }
        var calc_hash: u8[>..] = [];
        if !compute_audit_link_hash(prev_h, ev_json, calc_hash) { return false; }
        if !bytes_eq(calc_hash, ev_hash) { return false; }

        if pub_pem.len > 0 {
            var sig_raw: u8[>..] = [];
            if !b64_decode(sig_b64, sig_raw) { return false; }
            if !ed25519_verify_pem(pub_pem, ev_hash, sig_raw) { return false; }
        }

        expected_prev.clear();
        expected_prev.append(ev_hash);
        count++;
    }
    out_count = count;
    return true;
}

fn audit_list_page_json(db: u64, tenant_filter: const u8[:], after_seq: i64, limit: i64, out: u8[>..]&) -> bool {
    let eff_lim = if limit <= 0 { 10000 } else { clamp(limit, 1, 256) };
    let stmt = if tenant_filter.len > 0 {
        stmt_prepare(db, "SELECT seq, prev_hash, event_hash, tenant, created_at, event_json FROM audit_events WHERE tenant = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT ?3;")
    } else {
        stmt_prepare(db, "SELECT seq, prev_hash, event_hash, tenant, created_at, event_json FROM audit_events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2;")
    };
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if tenant_filter.len > 0 {
        if !stmt_bind_text(stmt, 1, tenant_filter) || !stmt_bind_i64(stmt, 2, after_seq) || !stmt_bind_i64(stmt, 3, eff_lim) {
            return false;
        }
    } else {
        if !stmt_bind_i64(stmt, 1, after_seq) || !stmt_bind_i64(stmt, 2, eff_lim) {
            return false;
        }
    }

    out.append("{\"events\":[");
    var idx: i64 = 0;
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        let seq = stmt_col_i64(stmt, 0);
        var prev_h: u8[>..] = [];
        var ev_h: u8[>..] = [];
        var ten: u8[>..] = [];
        var cat: u8[>..] = [];
        var ev_j: u8[>..] = [];
        let _ = stmt_col_text(stmt, 1, prev_h);
        let _ = stmt_col_text(stmt, 2, ev_h);
        let _ = stmt_col_text(stmt, 3, ten);
        let _ = stmt_col_text(stmt, 4, cat);
        let _ = stmt_col_text(stmt, 5, ev_j);
        if idx != 0 { out.push(','); }
        out.append("{\"seq\":");
        format(out, seq);
        out.append(",\"prev_hash\":");
        write_json_string(out, prev_h);
        out.append(",\"event_hash\":");
        write_json_string(out, ev_h);
        out.append(",\"tenant\":");
        write_json_string(out, ten);
        out.append(",\"created_at\":");
        write_json_string(out, cat);
        out.append(",\"event\":");
        out.append(ev_j);
        out.push('}');
        idx++;
    }
    out.append("]}");
    return true;
}

fn audit_list_json(db: u64, tenant_filter: const u8[:], out: u8[>..]&) -> bool {
    return audit_list_page_json(db, tenant_filter, 0, 0, out);
}

fn load_or_create_ed25519_keypair(key_path: const u8[:], out_priv_pem: u8[>..]&, out_pub_pem: u8[>..]&) -> bool {
    if key_path.len > 0 && file_exists(key_path) {
        if read_file(key_path, out_priv_pem) && ed25519_pubkey_from_priv_pem(out_priv_pem, out_pub_pem) {
            return true;
        }
        out_priv_pem.clear();
        out_pub_pem.clear();
    }
    if !ed25519_keygen(out_priv_pem, out_pub_pem) { return false; }
    if key_path.len > 0 {
        if !write_file_atomic(key_path, out_priv_pem) { return false; }
        let _ = chmod_private(key_path);
    }
    return true;
}

fn audit_count_witness_receipts(db: u64, out_count: i64&) -> bool {
    let stmt = stmt_prepare(db, "SELECT COUNT(*) FROM audit_witness_receipts;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if stmt_step(stmt) != 1 { return false; }
    out_count = stmt_col_i64(stmt, 0);
    return true;
}

fn collect_unanchored_audit_events(db: u64, seqs: i64[>..]&, hashes_arena: u8[>..]&, hash_spans: Span[>..]&) -> bool {
    let stmt = stmt_prepare(
        db,
        "SELECT a.seq, a.event_hash FROM audit_events a LEFT JOIN audit_witness_receipts r ON a.seq = r.audit_seq WHERE r.audit_seq IS NULL ORDER BY a.seq ASC LIMIT 32;",
    );
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    loop {
        let rc = stmt_step(stmt);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        seqs.push(stmt_col_i64(stmt, 0));
        var h: u8[>..] = [];
        let _ = stmt_col_text(stmt, 1, h);
        hash_spans.push(arena_push(hashes_arena, h));
    }
    return true;
}

fn store_witness_receipt(
    db: u64,
    audit_seq: i64,
    event_hash: const u8[:],
    witness_seq: i64,
    anchor_hash: const u8[:],
    witness_sig: const u8[:],
    created_at: const u8[:],
) -> bool {
    let stmt = stmt_prepare(
        db,
        "INSERT OR IGNORE INTO audit_witness_receipts (audit_seq, event_hash, witness_seq, anchor_hash, witness_signature, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
    );
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, audit_seq)
        || !stmt_bind_text(stmt, 2, event_hash)
        || !stmt_bind_i64(stmt, 3, witness_seq)
        || !stmt_bind_text(stmt, 4, anchor_hash)
        || !stmt_bind_text(stmt, 5, witness_sig)
        || !stmt_bind_text(stmt, 6, created_at)
    {
        return false;
    }
    return stmt_step(stmt) == 0;
}

fn audit_sync_witness(
    db: u64,
    witness_url: const u8[:],
    witness_token: const u8[:],
    witness_ca_file: const u8[:],
) -> i64 {
    if witness_url.len == 0 { return 0; }
    var seqs: i64[>..] = [];
    var hashes_arena: u8[>..] = [];
    var hash_spans: Span[>..] = [];
    if !collect_unanchored_audit_events(db, seqs, hashes_arena, hash_spans) || seqs.len == 0 {
        return 0;
    }

    let base_u = if ends_with(witness_url, "/") { witness_url[..witness_url.len - 1] } else { witness_url };
    let sign_url = str(base_u, "/v1/witness/sign");
    var hdrs: u8[>..] = [];
    hdrs.append("Content-Type: application/json\r\n");
    if witness_token.len > 0 {
        hdrs.append("Authorization: Bearer ");
        hdrs.append(witness_token);
        hdrs.append("\r\n");
    }

    var anchored: i64 = 0;
    for i in seqs.len {
        let ev_h = span_slice(hashes_arena, hash_spans[i]);
        var req_body: u8[>..] = [];
        req_body.append("{\"payload_hash\":");
        write_json_string(req_body, ev_h);
        req_body.push('}');

        var resp = HttpMessage { .. };
        if !http_client_request("POST", sign_url, hdrs, req_body, witness_ca_file, "", "", resp) || resp.status_code < 200 || resp.status_code >= 300 {
            break;
        }
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(msg_str(resp, resp.body), doc, dec);
        if !root { break; }
        let wseq, sok = json::as_i64(json::member(root, "seq"));
        let ahash, aok = json::as_string(json::member(root, "anchor_hash"));
        let wsig, wsgok = json::as_string(json::member(root, "signature"));
        let cat, cok = json::as_string(json::member(root, "created_at"));
        if !sok || !aok || !wsgok || !cok { break; }
        if store_witness_receipt(db, seqs[i], ev_h, wseq, ahash, wsig, cat) {
            anchored++;
        }
    }
    return anchored;
}

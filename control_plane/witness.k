namespace kgateway;

import std;
import os;
import net;
import json;

fn witness_init_schema(db: u64) -> bool {
    return db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS witness_anchors (",
        "seq INTEGER PRIMARY KEY AUTOINCREMENT,",
        "prev_hash TEXT NOT NULL,",
        "payload_hash TEXT NOT NULL,",
        "anchor_hash TEXT NOT NULL,",
        "signature_b64 TEXT NOT NULL,",
        "created_at TEXT NOT NULL",
        ");",
    ));
}

fn witness_head(db: u64, out_seq: i64&, out_hash: u8[>..]&, out_sig: u8[>..]&, out_ts: u8[>..]&) -> bool {
    let stmt = stmt_prepare(db, "SELECT seq, anchor_hash, signature_b64, created_at FROM witness_anchors ORDER BY seq DESC LIMIT 1;");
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
    let _ = stmt_col_text(stmt, 2, out_sig);
    let _ = stmt_col_text(stmt, 3, out_ts);
    return true;
}

fn witness_append_anchor(
    db: u64,
    priv_pem: const u8[:],
    payload_hash: const u8[:],
    out_json: u8[>..]&,
) -> bool {
    if !valid_sha256_digest(payload_hash) && !valid_trace_id(payload_hash) && payload_hash.len != 64 {
        return false;
    }
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    var prev_hash: u8[>..] = [];
    var prev_sig: u8[>..] = [];
    var prev_ts: u8[>..] = [];
    var prev_seq: i64 = 0;
    if !witness_head(db, prev_seq, prev_hash, prev_sig, prev_ts) { return false; }

    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);
    var material: u8[>..] = [];
    material.append(prev_hash);
    material.push('|');
    material.append(payload_hash);
    material.push('|');
    material.append(ts);

    var anchor_hash: u8[>..] = [];
    if !sha256_hex(material, anchor_hash) { return false; }

    var sig_raw: u8[>..] = [];
    if !ed25519_sign_pem(priv_pem, anchor_hash, sig_raw) { return false; }
    var sig_b64: u8[>..] = [];
    b64_encode(sig_raw, sig_b64);

    let stmt = stmt_prepare(db, "INSERT INTO witness_anchors (prev_hash, payload_hash, anchor_hash, signature_b64, created_at) VALUES (?1, ?2, ?3, ?4, ?5);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, prev_hash)
        || !stmt_bind_text(stmt, 2, payload_hash)
        || !stmt_bind_text(stmt, 3, anchor_hash)
        || !stmt_bind_text(stmt, 4, sig_b64)
        || !stmt_bind_text(stmt, 5, ts)
    {
        return false;
    }
    if stmt_step(stmt) != 0 || db_changes(db) != 1 { return false; }
    let rowid = stmt_prepare(db, "SELECT last_insert_rowid();");
    if rowid == 0 { return false; }
    defer stmt_finalize(rowid);
    if stmt_step(rowid) != 1 { return false; }
    let sequence = stmt_col_i64(rowid, 0);
    if sequence <= prev_seq || !db_exec(db, "COMMIT;") { return false; }
    committed = true;

    out_json.append("{\"seq\":");
    format(out_json, sequence);
    out_json.append(",\"prev_hash\":");
    write_json_string(out_json, prev_hash);
    out_json.append(",\"payload_hash\":");
    write_json_string(out_json, payload_hash);
    out_json.append(",\"anchor_hash\":");
    write_json_string(out_json, anchor_hash);
    out_json.append(",\"signature\":");
    write_json_string(out_json, sig_b64);
    out_json.append(",\"created_at\":");
    write_json_string(out_json, ts);
    out_json.push('}');
    return true;
}

fn handle_witness_request(t: Transport, req: HttpMessage&, db: u64, priv_pem: const u8[:], token: const u8[:]) -> bool {
    let method = msg_str(req, req.method);
    let path = msg_str(req, req.path);

    if (bytes_eq(path, "/healthz") || bytes_eq(path, "/readyz")) && bytes_eq(method, "GET") {
        return http_send_json(t, 200, "{\"status\":\"ok\"}", req.keep_alive);
    }

    if token.len > 0 {
        let auth, ok = msg_header(req, "Authorization");
        if !ok || !starts_with(auth, "Bearer ") || !ct_eq(auth[7..], token) {
            return send_control_error(t, ControlErrCode.Unauthorized, "missing or invalid witness token", req.keep_alive);
        }
    }

    if (bytes_eq(path, "/v1/witness/head") || bytes_eq(path, "/v1/anchors")) && bytes_eq(method, "GET") {
        var seq: i64 = 0;
        var ah: u8[>..] = [];
        var sg: u8[>..] = [];
        var ts: u8[>..] = [];
        if !witness_head(db, seq, ah, sg, ts) {
            return send_control_error(t, ControlErrCode.Internal, "failed to read witness head", req.keep_alive);
        }
        var body: u8[>..] = [];
        body.append("{\"seq\":");
        format(body, seq);
        body.append(",\"anchor_hash\":");
        write_json_string(body, ah);
        body.append(",\"signature\":");
        write_json_string(body, sg);
        body.append(",\"created_at\":");
        write_json_string(body, ts);
        body.push('}');
        return http_send_json(t, 200, body, req.keep_alive);
    }

    if (bytes_eq(path, "/v1/witness/sign") || bytes_eq(path, "/v1/anchors")) && bytes_eq(method, "POST") {
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let root, _ = json::parse(msg_str(req, req.body), doc, decoded);
        if !root {
            return send_control_error(t, ControlErrCode.Invalid, "invalid witness JSON body", req.keep_alive);
        }
        let ph, pok = json::as_string(json::member(root, "payload_hash"));
        if !pok {
            return send_control_error(t, ControlErrCode.Contract, "missing payload_hash", req.keep_alive);
        }
        var receipt: u8[>..] = [];
        if !witness_append_anchor(db, priv_pem, ph, receipt) {
            return send_control_error(t, ControlErrCode.Contract, "invalid payload_hash or append failure", req.keep_alive);
        }
        return http_send_json(t, 201, receipt, req.keep_alive);
    }

    return send_control_error(t, ControlErrCode.NotFound, "unknown witness endpoint", req.keep_alive);
}

struct WitnessWorkerInit {
    db_path: u8[],
    priv_pem: u8[],
    token: u8[],
    archive_reader: u8[],
}

struct WitnessConnJob {
    client_fd: i64,
    tls_ctx: u64,
}

thread_fn witness_worker(init: WitnessWorkerInit) {
    defer tls_thread_stop();
    let db = db_open(init.db_path);
    if db == 0 { return; }
    defer db_close(db);

    loop {
        let job = qget<WitnessConnJob>();
        if job.client_fd <= 0 { break; }
        let _ = net_set_timeout(job.client_fd, 15000, 15000);
        var ssl: u64 = 0;
        if job.tls_ctx != 0 {
            ssl = tls_accept(job.tls_ctx, job.client_fd);
            if ssl == 0 {
                net_close(job.client_fd);
                continue;
            }
        }
        let t = Transport { net_fd: job.client_fd, tls_ssl: ssl };
        var req = HttpMessage { .. };
        loop {
            let rc = http_read_request(t, req);
            if rc <= 0 { break; }
            let cont = if init.archive_reader.len > 0 {
                witness_handle_archive(t, req, db, init.priv_pem, init.token, init.archive_reader)
            } else {
                handle_witness_request(t, req, db, init.priv_pem, init.token)
            };
            if !cont || !req.keep_alive || stop_requested() { break; }
        }
        transport_close(t);
    }
}

fn run_witness_server_tls(
    bind_host: const u8[:],
    port: i32,
    db_path: const u8[:],
    priv_pem: const u8[:],
    token: const u8[:],
    cert_file: const u8[:],
    key_file: const u8[:],
    client_ca: const u8[:],
    archive_reader: const u8[:] = "",
) -> i32 {
    install_signal_handlers();
    var eff_priv: u8[>..] = [];
    var eff_pub: u8[>..] = [];
    if priv_pem.len > 0 {
        eff_priv.append(priv_pem);
    } else {
        let key_path = str(db_path, ".ed25519.pem");
        if !load_or_create_ed25519_keypair(key_path, eff_priv, eff_pub) {
            write_stderr("kgateway witness: failed loading or generating Ed25519 signing key\n");
            return 1;
        }
    }

    let db = db_open(db_path);
    if db == 0 {
        write_stderr("kgateway witness: failed opening SQLite db\n");
        return 1;
    }
    let initialized = if archive_reader.len > 0 { witness_archive_init(db) } else { witness_init_schema(db) };
    if !initialized {
        db_close(db);
        write_stderr("kgateway witness: failed initializing schema\n");
        return 1;
    }
    db_close(db);

    var tls_ctx: u64 = 0;
    if cert_file.len > 0 && key_file.len > 0 {
        tls_ctx = tls_server_ctx_new(cert_file, key_file, client_ca);
        if tls_ctx == 0 {
            write_stderr("kgateway witness: failed configuring TLS context\n");
            return 1;
        }
    }
    defer if tls_ctx != 0 { tls_ctx_free(tls_ctx); };

    let listener = net_listen_tcp(bind_host, port);
    if listener <= 0 {
        write_stderr("kgateway witness: failed binding socket\n");
        return 1;
    }
    defer net_close(listener);

    var dbp_copy: u8[>..] = [];
    dbp_copy.append(db_path);
    var tok_copy: u8[>..] = [];
    tok_copy.append(token);
    var reader_copy: u8[>..] = [];
    reader_copy.append(archive_reader);

    let nw = clamp(hardware_threads(), 2, 8);
    qlimit<WitnessConnJob>(128);
    var wids: i64[>..] = [];
    for _ in nw {
        wids.push(thread_spawn_contained(witness_worker, WitnessWorkerInit {
            db_path: copy(dbp_copy),
            priv_pem: copy(eff_priv),
            token: copy(tok_copy),
            archive_reader: copy(reader_copy),
        }));
    }

    while !stop_requested() {
        let fd = net_accept(listener, 100);
        if fd > 0 {
            if !qput(WitnessConnJob { client_fd: fd, tls_ctx: tls_ctx }) {
                net_close(fd);
            }
        }
    }

    for _ in nw {
        let _ = qput(WitnessConnJob { client_fd: -1, tls_ctx: 0 });
    }
    for wid in wids {
        let _ = thread_wait(wid);
    }
    return 0;
}

fn run_witness_server(bind_host: const u8[:], port: i32, db_path: const u8[:], priv_pem: const u8[:], token: const u8[:]) -> i32 {
    return run_witness_server_tls(bind_host, port, db_path, priv_pem, token, "", "", "");
}

namespace kgateway;

import std;
import os;
import json;

fn recovery_handoff(
    db_path: const u8[:],
    out_dir: const u8[:],
    recipient_age: const u8[:],
    signing_priv_pem: const u8[:],
    out_err: u8[>..]&,
) -> bool {
    if !file_exists(db_path) {
        out_err.append("source state database does not exist");
        return false;
    }
    let _ = make_dir(out_dir);
    let _ = chmod_private(out_dir);

    let lock_path = str(db_path, ".recovery.lock");
    let lk = flock_open(lock_path);
    if lk < 0 {
        out_err.append("could not acquire exclusive recovery fence lock");
        return false;
    }
    defer flock_close(lk);

    let stage_db = str(out_dir, "/.staging_state.sqlite");
    let _ = delete_file(stage_db);
    if !db_backup(db_path, stage_db) {
        out_err.append("sqlite backup failed");
        return false;
    }
    var pt_db: u8[>..] = [];
    if !read_file(stage_db, pt_db) {
        let _ = delete_file(stage_db);
        out_err.append("failed reading backup file");
        return false;
    }
    let _ = delete_file(stage_db);

    var state_sha: u8[>..] = [];
    let _ = sha256_hex(pt_db, state_sha);

    var ct_age: u8[>..] = [];
    if !age_encrypt(recipient_age, pt_db, ct_age, out_err) { return false; }

    var ct_sha: u8[>..] = [];
    let _ = sha256_hex(ct_age, ct_sha);

    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);

    var payload_meta: u8[>..] = [];
    payload_meta.append("{\"ciphertext_sha256\":");
    write_json_string(payload_meta, ct_sha);
    payload_meta.append(",\"created_at\":");
    write_json_string(payload_meta, ts);
    payload_meta.append(",\"schema\":\"kgateway.recovery-bundle.v1\",\"state_sha256\":");
    write_json_string(payload_meta, state_sha);
    payload_meta.push('}');

    var sig_raw: u8[>..] = [];
    if !ed25519_sign_pem(signing_priv_pem, payload_meta, sig_raw) {
        out_err.append("failed signing recovery manifest");
        return false;
    }
    var sig_b64: u8[>..] = [];
    b64_encode(sig_raw, sig_b64);

    var raw_manifest: u8[>..] = [];
    raw_manifest.append("{\"ciphertext_sha256\":");
    write_json_string(raw_manifest, ct_sha);
    raw_manifest.append(",\"created_at\":");
    write_json_string(raw_manifest, ts);
    raw_manifest.append(",\"schema\":\"kgateway.recovery-bundle.v1\",\"signature\":");
    write_json_string(raw_manifest, sig_b64);
    raw_manifest.append(",\"state_sha256\":");
    write_json_string(raw_manifest, state_sha);
    raw_manifest.push('}');
    var pretty_manifest: u8[>..] = [];
    let _ = pretty_json(raw_manifest, pretty_manifest);

    let age_path = str(out_dir, "/state.age");
    let man_path = str(out_dir, "/manifest.json");
    if !write_file_atomic(age_path, ct_age) || !chmod_private(age_path) {
        out_err.append("failed writing encrypted recovery archive");
        return false;
    }
    if !write_file_atomic(man_path, pretty_manifest) || !chmod_private(man_path) {
        out_err.append("failed writing recovery manifest");
        return false;
    }
    return true;
}

fn recovery_restore(
    bundle_dir: const u8[:],
    dst_db_path: const u8[:],
    identity_age: const u8[:],
    verify_pub_pem: const u8[:],
    out_err: u8[>..]&,
) -> bool {
    let man_path = str(bundle_dir, "/manifest.json");
    let age_path = str(bundle_dir, "/state.age");
    if !file_exists(man_path) || !file_exists(age_path) {
        out_err.append("recovery bundle missing manifest.json or state.age");
        return false;
    }

    var man_bytes: u8[>..] = [];
    var ct_age: u8[>..] = [];
    if !read_file(man_path, man_bytes) || !read_file(age_path, ct_age) {
        out_err.append("failed reading recovery bundle files");
        return false;
    }

    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(man_bytes, doc, decoded);
    if !root {
        out_err.append("malformed recovery manifest.json");
        return false;
    }
    let schema, _ = json::as_string(json::member(root, "schema"));
    let ct_sha, ct_ok = json::as_string(json::member(root, "ciphertext_sha256"));
    let st_sha, st_ok = json::as_string(json::member(root, "state_sha256"));
    let ts, ts_ok = json::as_string(json::member(root, "created_at"));
    let sig_b64, sig_ok = json::as_string(json::member(root, "signature"));
    if !bytes_eq(schema, "kgateway.recovery-bundle.v1") || !ct_ok || !st_ok || !ts_ok || !sig_ok {
        out_err.append("invalid recovery manifest schema");
        return false;
    }

    // Reconstruct canonical signed metadata payload
    var payload_meta: u8[>..] = [];
    payload_meta.append("{\"ciphertext_sha256\":");
    write_json_string(payload_meta, ct_sha);
    payload_meta.append(",\"created_at\":");
    write_json_string(payload_meta, ts);
    payload_meta.append(",\"schema\":\"kgateway.recovery-bundle.v1\",\"state_sha256\":");
    write_json_string(payload_meta, st_sha);
    payload_meta.push('}');

    var sig_raw: u8[>..] = [];
    if !b64_decode(sig_b64, sig_raw) || !ed25519_verify_pem(verify_pub_pem, payload_meta, sig_raw) {
        out_err.append("recovery manifest Ed25519 signature verification failed");
        return false;
    }

    var actual_ct_sha: u8[>..] = [];
    let _ = sha256_hex(ct_age, actual_ct_sha);
    if !ct_eq(actual_ct_sha, ct_sha) {
        out_err.append("recovery archive ciphertext SHA-256 mismatch");
        return false;
    }

    var pt_db: u8[>..] = [];
    if !age_decrypt(identity_age, ct_age, pt_db, out_err) { return false; }

    var actual_st_sha: u8[>..] = [];
    let _ = sha256_hex(pt_db, actual_st_sha);
    if !ct_eq(actual_st_sha, st_sha) {
        out_err.append("decrypted state database SHA-256 mismatch");
        return false;
    }

    let lock_path = str(dst_db_path, ".lock");
    let lk = flock_open(lock_path);
    if lk < 0 {
        out_err.append("could not acquire exclusive recovery fence lock");
        return false;
    }
    defer flock_close(lk);

    // Never unlink an existing state file or any sidecar, even on an interrupted restore.
    for suffix in ["", "-wal", "-shm", "-journal", ".restore", ".fenced"] {
        if stat_kind(str(dst_db_path, suffix), false) != 0 {
            out_err.append("restore requires a fresh control-plane state path");
            return false;
        }
    }
    var dir: u8[>..] = [];
    if !make_private_temp_dir(managed_recovery_parent(dst_db_path), dir) {
        out_err.append("failed to create staging directory");
        return false;
    }
    defer { let _ = delete_dir(dir); };
    let tmp_db = str(dir, "/state.sqlite");
    defer {
        let _ = delete_file(str(tmp_db, "-shm"));
        let _ = delete_file(str(tmp_db, "-wal"));
        let _ = delete_file(tmp_db);
    };
    if !write_file_atomic(tmp_db, pt_db) || !chmod_private(tmp_db) {
        out_err.append("failed staging restored sqlite file");
        return false;
    }

    let chk_db = db_open_readonly(tmp_db);
    if chk_db == 0 {
        out_err.append("restored file is not a valid SQLite database");
        return false;
    }
    let istmt = stmt_prepare(chk_db, "PRAGMA integrity_check;");
    var ok_int = false;
    if istmt != 0 {
        if stmt_step(istmt) == 1 {
            var res_s: u8[>..] = [];
            let _ = stmt_col_text(istmt, 0, res_s);
            ok_int = bytes_eq(res_s, "ok");
        }
        stmt_finalize(istmt);
    }
    db_close(chk_db);
    if !ok_int {
        out_err.append("restored SQLite failed PRAGMA integrity_check");
        return false;
    }

    // The hard link publishes only if the destination is absent. The staged file
    // and parent directory are synced by the same helper as managed recovery.
    if !managed_recovery_publish(tmp_db, dst_db_path) {
        out_err.append("failed to publish or sync restored database");
        return false;
    }
    return true;
}

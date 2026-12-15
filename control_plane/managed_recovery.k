namespace kgateway;

import std;
import os;
import json;

fn managed_recovery_error(out: u8[>..]&, message: const u8[:]) -> bool {
    out.append(message);
    return false;
}

fn managed_recovery_parent(path: const u8[:]) -> const u8[:] {
    var end = path.len;
    while end > 0 && path[end - 1] != '/' { end--; }
    return if end == 0 { "." } else { path[..end] };
}

fn managed_recovery_publish(source: const u8[:], target: const u8[:]) -> bool {
    return sync_path(source) && hard_link(source, target) && sync_path(managed_recovery_parent(target));
}

fn managed_recovery_marker(path: const u8[:], data: const u8[:]) -> bool {
    var temporary: u8[>..] = [];
    if !make_private_temp_dir(managed_recovery_parent(path), temporary) { return false; }
    defer { let _ = delete_dir(temporary); };
    let staged = str(temporary, "/marker");
    let writer = private_writer_open(staged);
    if writer == 0 { return false; }
    defer { let _ = delete_file(staged); };
    let written = private_writer_write(writer, data);
    let closed = private_writer_close(writer, written);
    return written && closed && managed_recovery_publish(staged, path);
}

fn managed_recovery_window(config: json::Node?) -> i64 {
    let field = json::member(config, "budget_window_seconds");
    if !field { return 3600; }
    let seconds, valid = json::as_i64(field);
    return if valid && seconds >= 60 && seconds <= 86400 { seconds } else { 0 };
}

fn managed_recovery_policy(config: json::Node?, config_path: const u8[:], out: u8[>..]&) -> bool {
    let replicas = json::member(config, "replicas");
    let routes = json::member(config, "routes");
    let budgets = json::member(config, "budgets");
    let window = managed_recovery_window(config);
    if !replicas || !platform_array(replicas) || !replicas.first || !routes || !platform_object(routes) ||
        !budgets || !platform_array(budgets) || window == 0 { return false; }
    var raw: u8[>..] = [];
    raw.append("{\"routes\":");
    write_json_node(raw, routes, JsonStyle.Compact, 0);
    raw.append(",\"budgets\":");
    write_json_node(raw, budgets, JsonStyle.Compact, 0);
    raw.append(",\"window\":");
    format(raw, window);
    raw.append(",\"replicas\":{");
    var first = true;
    var entry = replicas.first;
    while entry {
        let replica_id = managed_control_string(entry, "id");
        let signer = json::member(entry, "signer");
        let acl = managed_control_string(entry, "snapshot_acl");
        if replica_id.len == 0 || !signer || !platform_object(signer) || acl.len == 0 { return false; }
        var resolved: u8[>..] = [];
        witness_resolve_path(config_path, acl, resolved);
        var digest: u8[>..] = [];
        if !file_sha256_hex(resolved, digest) { return false; }
        if !first { raw.push(','); }
        first = false;
        write_json_string(raw, replica_id);
        raw.append(":{\"signer\":");
        write_json_node(raw, signer, JsonStyle.Compact, 0);
        raw.append(",\"acl_sha256\":");
        write_json_string(raw, digest);
        raw.push('}');
        entry .= entry.next;
    }
    raw.append("}}");
    var canonical: u8[>..] = [];
    return canonicalize_json(raw, canonical) && sha256_hex(canonical, out);
}

fn managed_recovery_db_heads(path: const u8[:], out: u8[>..]&) -> bool {
    let db = db_open_readonly(path);
    if db == 0 { return false; }
    defer db_close(db);
    block {
        let check = stmt_prepare(db, "PRAGMA quick_check;");
        if check == 0 { return false; }
        defer stmt_finalize(check);
        var result: u8[>..] = [];
        if stmt_step(check) != 1 || !stmt_col_text(check, 0, result) ||
            !bytes_eq(result, "ok") || stmt_step(check) != 0 { return false; }
    }
    return audit_checkpoint_heads(db, "SELECT tenant, MAX(sequence), digest FROM tenant_audit GROUP BY tenant ORDER BY tenant;", out);
}

fn managed_recovery_sync_heads(path: const u8[:], window: i64, witness: ManagedWitnessClient&) -> bool {
    let db = db_open(path);
    if db == 0 { return false; }
    defer db_close(db);
    if !managed_control_initialize(db, window) { return false; }
    loop {
        var names: u8[>..] = [];
        var tenants: Span[>..] = [];
        var sequences: i64[>..] = [];
        if !managed_witness_pending(db, names, tenants, sequences) { return false; }
        if tenants.len == 0 { return true; }
        for i in tenants.len {
            if !managed_witness_confirm(db, witness, span_slice(names, tenants[i]), sequences[i], "", "") { return false; }
        }
    }
}

fn managed_recovery_witness(
    witness: ManagedWitnessClient&, path: const u8[:], draft: const u8[:], out: u8[>..]&,
) -> i32 {
    let anchor = "/v1/anchors";
    if !ends_with(witness.endpoint, anchor) { return 503; }
    let prefix = witness.endpoint[..witness.endpoint.len - anchor.len];
    let endpoint = str(prefix, path);
    let method = if draft.len == 0 { "GET" } else { "POST" };
    var response = HttpMessage { .. };
    if !http_client_request_timeout(method, endpoint, witness.headers, draft, witness.ca, "", "", 5000, response) {
        return 503;
    }
    if response.status_code == 409 { return 409; }
    if response.status_code != 200 || response.body.len > 8192 { return 503; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let record, _ = json::parse(msg_str(response, response.body), doc, strings);
    if !record || !platform_object(record) { return 503; }
    let encoded = managed_control_string(record, "signature");
    var signature: u8[>..] = [];
    if !b64_decode(encoded, signature) || signature.len != 64 { return 503; }
    var raw: u8[>..] = [];
    raw.push('{');
    var first = true;
    var field = record.first;
    while field {
        if !platform_rpc_unique_fields(record, [field.key]) { return 503; }
        if !bytes_eq(field.key, "signature") {
            if !first { raw.push(','); }
            first = false;
            write_json_string(raw, field.key);
            raw.push(':');
            write_json_node(raw, field, JsonStyle.Compact, 0);
        }
        field .= field.next;
    }
    raw.push('}');
    if !canonicalize_json(raw, out) || !ed25519_verify_pem(witness.verification_key, out, signature) { return 503; }
    return 200;
}

fn managed_recovery_checkpoint_valid(draft: json::Node?, evidence: bool) -> bool {
    var fields: const u8[:][>..] = [];
    fields.append(["schema", "archive_sha256", "policy_sha256", "audit_heads_sha256"]);
    if evidence { fields.append(["at", "revision"]); }
    if !json_exact_object_fields(draft, fields) ||
        !witness_checkpoint_schema(managed_control_string(draft, "schema")) { return false; }
    for hash in ["archive_sha256", "policy_sha256", "audit_heads_sha256"] {
        if !witness_lower_hex(managed_control_string(draft, hash), 64) { return false; }
    }
    if evidence {
        let revision, valid = json::as_i64(json::member(draft, "revision"));
        var at: i64 = 0;
        if !valid || revision <= 0 || !platform_json_timestamp(json::member(draft, "at"), at) { return false; }
    }
    return true;
}

fn managed_recovery_checkpoint(
    source: const u8[:], archive: const u8[:], recipients: const u8[:], policy: const u8[:],
    window: i64, witness: ManagedWitnessClient&, draft: u8[>..]&, err: u8[>..]&,
) -> bool {
    if stat_kind(str(source, ".restore"), false) != 0 {
        return managed_recovery_error(err, "handoff requires a completed recovery on the source");
    }
    let fence = str(source, ".fenced");
    let marker = read_private_state(fence, 8192, draft);
    if marker < 0 { return managed_recovery_error(err, "invalid fenced state marker"); }
    if marker == 1 {
        var doc: json::Node[>..] = [];
        var strings: u8[>..] = [];
        let prior, _ = json::parse(draft, doc, strings);
        var hash: u8[>..] = [];
        if !managed_recovery_checkpoint_valid(prior, false) || !file_sha256_hex(archive, hash) ||
            !bytes_eq(hash, managed_control_string(prior, "archive_sha256")) ||
            !bytes_eq(policy, managed_control_string(prior, "policy_sha256")) {
            return managed_recovery_error(err, "fenced source requires its original checkpoint archive and policy");
        }
        return true;
    }
    if stat_kind(source, false) != 1 {
        return managed_recovery_error(err, "control-plane source database does not exist");
    }
    if stat_kind(archive, false) != 0 {
        return managed_recovery_error(err, "handoff archive already exists");
    }
    if !managed_recovery_sync_heads(source, window, witness) {
        return managed_recovery_error(err, "could not reconcile source audit heads with the witness");
    }
    var database_tmp: u8[>..] = [];
    var archive_tmp: u8[>..] = [];
    if !make_private_temp_dir(managed_recovery_parent(source), database_tmp) {
        return managed_recovery_error(err, "could not create private SQLite staging");
    }
    defer { let _ = delete_dir(database_tmp); };
    if !make_private_temp_dir(managed_recovery_parent(archive), archive_tmp) {
        return managed_recovery_error(err, "could not create private archive staging");
    }
    defer { let _ = delete_dir(archive_tmp); };
    let snapshot = str(database_tmp, "/checkpoint.sqlite");
    let sealed = str(archive_tmp, "/checkpoint.age");
    defer { let _ = delete_file(snapshot); };
    defer { let _ = delete_file(sealed); };
    var heads: u8[>..] = [];
    if !db_backup(source, snapshot) || !managed_recovery_db_heads(snapshot, heads) {
        return managed_recovery_error(err, "checkpoint SQLite integrity check failed");
    }
    var key_list: u8[>..] = [];
    if stat_kind(recipients, true) != 1 || stat_size(recipients, true) > 1024 * 1024 || !read_file(recipients, key_list) {
        return managed_recovery_error(err, "could not read age recipients");
    }
    var digest: u8[>..] = [];
    if !age_transform_file(snapshot, sealed, key_list, false, err) { return false; }
    if !file_sha256_hex(sealed, digest) { return managed_recovery_error(err, "could not hash checkpoint archive"); }
    draft.append("{\"archive_sha256\":");
    write_json_string(draft, digest);
    draft.append(",\"audit_heads_sha256\":");
    write_json_string(draft, heads);
    draft.append(",\"policy_sha256\":");
    write_json_string(draft, policy);
    draft.append(",\"schema\":");
    write_json_string(draft, WITNESS_CHECKPOINT_SCHEMA);
    draft.push('}');
    if !managed_recovery_publish(sealed, archive) || !managed_recovery_marker(fence, draft) {
        return managed_recovery_error(err, "could not durably publish checkpoint archive and source fence");
    }
    return true;
}

fn managed_recovery_handoff(
    source: const u8[:], archive: const u8[:], recipients: const u8[:], policy: const u8[:],
    window: i64, witness: ManagedWitnessClient&, result: u8[>..]&, err: u8[>..]&,
) -> bool {
    var draft: u8[>..] = [];
    if !managed_recovery_checkpoint(source, archive, recipients, policy, window, witness, draft, err) { return false; }
    let status = managed_recovery_witness(witness, WITNESS_CHECKPOINT_PATH, draft, result);
    if status != 200 {
        return managed_recovery_error(err, if status == 409 { "independent witness rejected the checkpoint" }
            else { "could not verify the independent witness checkpoint" });
    }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let expected, _ = json::parse(draft, doc, strings);
    var reply_doc: json::Node[>..] = [];
    var reply_strings: u8[>..] = [];
    let receipt, _ = json::parse(result, reply_doc, reply_strings);
    if !managed_recovery_checkpoint_valid(receipt, true) {
        return managed_recovery_error(err, "invalid independent witness checkpoint receipt");
    }
    for key in ["archive_sha256", "policy_sha256", "audit_heads_sha256"] {
        if !bytes_eq(managed_control_string(receipt, key), managed_control_string(expected, key)) {
            return managed_recovery_error(err, "independent witness confirmed a different checkpoint");
        }
    }
    return true;
}

fn managed_recovery_copy(source: const u8[:], target: const u8[:]) -> bool {
    if stat_kind(source, true) != 1 { return false; }
    let reader = os_reader::open(source);
    if reader == 0 { return false; }
    defer os_reader::close(reader);
    let writer = private_writer_open(target);
    if writer == 0 { return false; }
    var closed = false;
    defer if !closed { let _ = private_writer_close(writer, false); };
    loop {
        var buffer: u8[>..] = [];
        let size = os_reader::read(reader, buffer, 65536);
        if size < 0 { return false; }
        if size == 0 { break; }
        if !private_writer_write(writer, buffer) { return false; }
    }
    closed = true;
    return private_writer_close(writer, true);
}

fn managed_recovery_claim(
    writer: ManagedWitnessClient&, marker: const u8[:], checkpoint: json::Node?, linked: bool, err: u8[>..]&,
) -> bool {
    let digest = managed_control_string(checkpoint, "archive_sha256");
    var claim: u8[>..] = [];
    let pending = read_private_state(marker, 8192, claim);
    if pending < 0 { return managed_recovery_error(err, "invalid incomplete recovery marker"); }
    if pending == 0 {
        var nonce: u8[>..] = [];
        var destination: u8[>..] = [];
        if !random_bytes(16, nonce) { return managed_recovery_error(err, "could not generate recovery destination"); }
        hex_encode(nonce, destination);
        claim.append("{\"archive_sha256\":");
        write_json_string(claim, digest);
        claim.append(",\"destination\":");
        write_json_string(claim, destination);
        claim.append(",\"schema\":");
        write_json_string(claim, WITNESS_CLAIM_SCHEMA);
        claim.push('}');
        if !managed_recovery_marker(marker, claim) {
            return managed_recovery_error(err, "could not durably reserve the recovery destination");
        }
    }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let expected, _ = json::parse(claim, doc, strings);
    let destination = managed_control_string(expected, "destination");
    if !json_exact_object_fields(expected, ["schema", "archive_sha256", "destination"]) ||
        !witness_claim_schema(managed_control_string(expected, "schema")) ||
        !bytes_eq(managed_control_string(expected, "archive_sha256"), digest) || !witness_lower_hex(destination, 32) {
        return managed_recovery_error(err, "incomplete recovery belongs to another checkpoint");
    }
    var receipt: u8[>..] = [];
    let status = managed_recovery_witness(writer, WITNESS_CLAIM_PATH, claim, receipt);
    if status == 409 {
        if !linked && (!delete_file(marker) || !sync_path(managed_recovery_parent(marker))) {
            return managed_recovery_error(err, "independent witness rejected the destination and the marker cleanup failed");
        }
        return managed_recovery_error(err, "independent witness rejected the checkpoint or destination");
    }
    if status != 200 { return managed_recovery_error(err, "could not verify the independent witness claim"); }
    var receipt_doc: json::Node[>..] = [];
    var receipt_strings: u8[>..] = [];
    let signed, _ = json::parse(receipt, receipt_doc, receipt_strings);
    let revision, valid = json::as_i64(json::member(signed, "revision"));
    let expected_revision, known = json::as_i64(json::member(checkpoint, "revision"));
    if !valid || !known || revision != expected_revision ||
        !witness_claim_schema(managed_control_string(signed, "schema")) ||
        !bytes_eq(managed_control_string(signed, "archive_sha256"), digest) ||
        !bytes_eq(managed_control_string(signed, "destination"), destination) {
        return managed_recovery_error(err, "independent witness confirmed a different recovery destination");
    }
    return true;
}

fn managed_recovery_restore(
    output: const u8[:], archive: const u8[:], identity: const u8[:], policy: const u8[:],
    reader: ManagedWitnessClient&, writer: ManagedWitnessClient&, result: u8[>..]&, err: u8[>..]&,
) -> bool {
    let marker = str(output, ".restore");
    let kind = stat_kind(output, false);
    let linked = kind == 1;
    if (kind != 0 && !linked) || (linked && stat_kind(marker, false) != 1) ||
        stat_kind(str(output, ".fenced"), false) != 0 ||
        stat_kind(str(output, "-wal"), false) != 0 || stat_kind(str(output, "-shm"), false) != 0 {
        return managed_recovery_error(err, "restore requires a fresh control-plane state path");
    }
    var nonce: u8[>..] = [];
    var challenge: u8[>..] = [];
    if !random_bytes(16, nonce) { return managed_recovery_error(err, "could not generate witness challenge"); }
    hex_encode(nonce, challenge);
    var record: u8[>..] = [];
    let status = managed_recovery_witness(reader, str(WITNESS_CHECKPOINT_PATH, "?challenge=", challenge), "", record);
    if status != 200 {
        return managed_recovery_error(err, if status == 409 { "independent witness rejected the checkpoint request" }
            else { "could not verify independent witness recovery status" });
    }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let latest, _ = json::parse(record, doc, strings);
    let checkpoint = json::member(latest, "checkpoint");
    let heads = managed_control_string(checkpoint, "audit_heads_sha256");
    if !managed_recovery_checkpoint_valid(checkpoint, true) ||
        !witness_checkpoint_status_schema(managed_control_string(latest, "schema")) ||
        !bytes_eq(managed_control_string(latest, "challenge"), challenge) ||
        !bytes_eq(managed_control_string(latest, "audit_heads_sha256"), heads) ||
        !bytes_eq(managed_control_string(checkpoint, "policy_sha256"), policy) {
        return managed_recovery_error(err, "checkpoint is stale or incompatible with the recovery policy");
    }
    var temporary: u8[>..] = [];
    if !make_private_temp_dir(managed_recovery_parent(output), temporary) {
        return managed_recovery_error(err, "could not create private restoration staging");
    }
    defer { let _ = delete_dir(temporary); };
    let sealed = str(temporary, "/checkpoint.age");
    let recovered = str(temporary, "/checkpoint.sqlite");
    defer { let _ = delete_file(sealed); };
    defer { let _ = delete_file(recovered); };
    var sealed_hash: u8[>..] = [];
    if !managed_recovery_copy(archive, sealed) || !file_sha256_hex(sealed, sealed_hash) ||
        !bytes_eq(sealed_hash, managed_control_string(checkpoint, "archive_sha256")) {
        return managed_recovery_error(err, "archive does not match the latest witnessed checkpoint");
    }
    var identities: u8[>..] = [];
    if stat_kind(identity, true) != 1 || stat_size(identity, true) > 1024 * 1024 || !read_file(identity, identities) {
        return managed_recovery_error(err, "could not read age identities");
    }
    if !age_transform_file(sealed, recovered, identities, true, err) { return false; }
    var actual_heads: u8[>..] = [];
    if !managed_recovery_db_heads(recovered, actual_heads) || !ct_eq(actual_heads, heads) {
        return managed_recovery_error(err, "recovered database does not match the witnessed audit heads");
    }
    if linked {
        var installed_hash: u8[>..] = [];
        var recovered_hash: u8[>..] = [];
        if !file_sha256_hex(output, installed_hash) || !file_sha256_hex(recovered, recovered_hash) ||
            !ct_eq(installed_hash, recovered_hash) {
            return managed_recovery_error(err, "incomplete recovery database differs from the checkpoint");
        }
    }
    if !managed_recovery_claim(writer, marker, checkpoint, linked, err) { return false; }
    if !linked && !managed_recovery_publish(recovered, output) {
        return managed_recovery_error(err, "could not durably publish recovered database");
    }
    if !delete_file(marker) || !sync_path(managed_recovery_parent(output)) {
        return managed_recovery_error(err, "could not clear the completed recovery marker");
    }
    if !checkpoint { return false; }
    write_json_node(result, checkpoint, JsonStyle.Compact, 0);
    return true;
}

fn managed_control_recovery(
    config_file: const u8[:], archive: const u8[:], key_file: const u8[:], reader_env: const u8[:],
    result: u8[>..]&, err: u8[>..]&,
) -> bool {
    var config_path: u8[>..] = [];
    var raw: u8[>..] = [];
    if !realpath(config_file, config_path) || !read_file(config_path, raw) {
        return managed_recovery_error(err, "could not read control-plane recovery configuration");
    }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let config, _ = json::parse(raw, doc, strings);
    let db = managed_control_string(config, "state_db");
    var location: u8[>..] = [];
    witness_resolve_path(config_path, db, location);
    var state: u8[>..] = [];
    if !realpath(location, state) { state.append(location); }
    var writer = ManagedWitnessClient { .. };
    if !config || state.len == 0 || !managed_witness_client_load(config, config_path, writer) || writer.endpoint.len == 0 {
        return managed_recovery_error(err, "recovery requires state_db and the configured witness writer credential");
    }
    let lock = flock_open(str(state, ".lock"));
    if lock <= 0 { return managed_recovery_error(err, "control-plane state already has an active writer"); }
    defer flock_close(lock);
    var policy: u8[>..] = [];
    if !managed_recovery_policy(config, config_path, policy) {
        return managed_recovery_error(err, "invalid control-plane recovery policy");
    }
    if reader_env.len == 0 {
        return managed_recovery_handoff(state, archive, key_file, policy,
            managed_recovery_window(config), writer, result, err);
    }
    var reader = ManagedWitnessClient { .. };
    if !managed_witness_client_load(config, config_path, reader, reader_env) || reader.endpoint.len == 0 {
        return managed_recovery_error(err, "invalid witness reader credential");
    }
    return managed_recovery_restore(state, archive, key_file, policy, reader, writer, result, err);
}

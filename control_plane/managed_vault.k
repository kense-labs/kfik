namespace kgateway;

import std;
import json;

let MANAGED_VAULT_SCOPE: const u8[:][5] = ["tenant", "org", "project", "env", "provider"];
let MANAGED_VAULT_PREDICATE = " WHERE tenant = ?1 AND org = ?2 AND project = ?3 AND env = ?4 AND provider = ?5";

fn managed_vault_bind_scope(stmt: u64, event: json::Node?) -> bool {
    for i in MANAGED_VAULT_SCOPE.len {
        if !stmt_bind_text(stmt, (i + 1) as! i32, managed_control_string(event, MANAGED_VAULT_SCOPE[i])) { return false; }
    }
    return true;
}

fn managed_vault_scope_json(event: json::Node?, out: u8[>..]&) {
    out.push('{');
    for i in MANAGED_VAULT_SCOPE.len {
        if i > 0 { out.push(','); }
        let key = MANAGED_VAULT_SCOPE[i];
        write_json_string(out, key);
        out.push(':');
        write_json_string(out, managed_control_string(event, key));
    }
    out.push('}');
}

fn managed_vault_sealed(value: const u8[:]) -> bool {
    if value.len < 24 || value.len > 65536 { return false; }
    var decoded: u8[>..] = [];
    var canonical: u8[>..] = [];
    if !b64_decode(value, decoded) || decoded.len < 16 { return false; }
    b64_encode(decoded, canonical);
    return bytes_eq(value, canonical);
}

fn managed_vault_scope_head(db: u64, command: json::Node?, head: i64&, latest: i64&) -> bool {
    let stmt = stmt_prepare(db, str("SELECT aggregate_version, version FROM vault_providers", MANAGED_VAULT_PREDICATE));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !managed_vault_bind_scope(stmt, command) { return false; }
    let row = stmt_step(stmt);
    if row == 0 { return true; }
    if row != 1 { return false; }
    head = stmt_col_i64(stmt, 0);
    latest = stmt_col_i64(stmt, 1);
    return head > 0 && latest > 0 && latest <= head && stmt_step(stmt) == 0;
}

fn managed_vault_write_head(db: u64, command: json::Node?, head: i64, latest: i64) -> bool {
    let stmt = stmt_prepare(db, str(
        "INSERT INTO vault_providers VALUES (?1,?2,?3,?4,?5,?6,?7)",
        " ON CONFLICT (tenant,org,project,env,provider) DO UPDATE SET",
        " aggregate_version = excluded.aggregate_version, version = excluded.version;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    return managed_vault_bind_scope(stmt, command) && stmt_bind_i64(stmt, 6, head) &&
        stmt_bind_i64(stmt, 7, latest) && stmt_step(stmt) == 0;
}

fn managed_vault_insert(db: u64, command: json::Node?, version: i64, expiry: i64) -> bool {
    let stmt = stmt_prepare(db, "INSERT INTO vault_versions VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'sealed');");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    var at: u8[>..] = [];
    format_rfc3339(expiry, at);
    return managed_vault_bind_scope(stmt, command) && stmt_bind_i64(stmt, 6, version) &&
        stmt_bind_text(stmt, 7, managed_control_string(command, "audience")) &&
        stmt_bind_text(stmt, 8, managed_control_string(command, "secret_ref")) &&
        stmt_bind_text(stmt, 9, managed_control_string(command, "ciphertext")) &&
        stmt_bind_text(stmt, 10, managed_control_string(command, "key_id")) &&
        stmt_bind_text(stmt, 11, at) && stmt_step(stmt) == 0;
}

fn managed_vault_version_command(
    db: u64, command: json::Node?, version: i64, apply: bool, now: i64,
) -> i32 {
    let select = stmt_prepare(db, str("SELECT secret_ref, state, expires_at FROM vault_versions",
        MANAGED_VAULT_PREDICATE, " AND version = ?6;"));
    if select == 0 { return 503; }
    defer stmt_finalize(select);
    if !managed_vault_bind_scope(select, command) || !stmt_bind_i64(select, 6, version) { return 503; }
    let row = stmt_step(select);
    if row <= 0 { return if row == 0 { 409 } else { 503 }; }
    var stored_ref: u8[>..] = [];
    var state: u8[>..] = [];
    var valid_until: u8[>..] = [];
    if !stmt_col_text(select, 0, stored_ref) || !stmt_col_text(select, 1, state) ||
        !stmt_col_text(select, 2, valid_until) || stmt_step(select) != 0 { return 503; }
    if !bytes_eq(stored_ref, managed_control_string(command, "secret_ref")) || bytes_eq(state, "revoked") { return 409; }
    if apply {
        var expiry: i64 = 0;
        if !bytes_eq(state, "sealed") || !parse_rfc3339(valid_until, expiry) || expiry <= now { return 409; }
        let latest = stmt_prepare(db, str("SELECT COALESCE(MAX(version),0) FROM vault_versions",
            MANAGED_VAULT_PREDICATE, " AND state != 'sealed';"));
        if latest == 0 { return 503; }
        defer stmt_finalize(latest);
        if !managed_vault_bind_scope(latest, command) || stmt_step(latest) != 1 { return 503; }
        if stmt_col_i64(latest, 0) >= version { return 409; }
        if stmt_step(latest) != 0 { return 503; }

        let active = stmt_prepare(db, str("SELECT version, secret_ref FROM vault_versions",
            MANAGED_VAULT_PREDICATE, " AND state = 'active';"));
        if active == 0 { return 503; }
        defer stmt_finalize(active);
        if !managed_vault_bind_scope(active, command) { return 503; }
        let found = stmt_step(active);
        if found < 0 { return 503; }
        if found == 1 {
            let old_version = stmt_col_i64(active, 0);
            var reference: u8[>..] = [];
            if !stmt_col_text(active, 1, reference) || stmt_step(active) != 0 { return 503; }
            let retire = stmt_prepare(db, str("UPDATE vault_versions SET state = 'revoked', ciphertext = NULL",
                MANAGED_VAULT_PREDICATE, " AND version = ?6 AND state = 'active';"));
            if retire == 0 { return 503; }
            defer stmt_finalize(retire);
            if !managed_vault_bind_scope(retire, command) || !stmt_bind_i64(retire, 6, old_version) ||
                stmt_step(retire) != 0 || db_changes(db) != 1 { return 503; }
            var details: u8[>..] = [];
            details.append(",\"scope\":");
            managed_vault_scope_json(command, details);
            details.append(",\"secret_ref\":");
            write_json_string(details, reference);
            details.append(",\"status\":\"revoked\",\"version\":");
            format(details, old_version);
            var proof: u8[>..] = [];
            if !managed_control_actor_audit(db, managed_control_string(command, "tenant"), "vault.rotation-revoke",
                "vault-operator", details, now, proof) { return 503; }
        }
    }
    let action = if apply { "UPDATE vault_versions SET state = 'active'" }
        else { "UPDATE vault_versions SET state = 'revoked', ciphertext = NULL" };
    let update = stmt_prepare(db, str(action, MANAGED_VAULT_PREDICATE, " AND version = ?6;"));
    if update == 0 { return 503; }
    defer stmt_finalize(update);
    return if managed_vault_bind_scope(update, command) && stmt_bind_i64(update, 6, version) &&
        stmt_step(update) == 0 && db_changes(db) == 1 { 200 } else { 503 };
}

fn managed_vault_update(db: u64, action: const u8[:], command: json::Node?, out: u8[>..]&) -> i32 {
    let materialize = bytes_eq(action, "materialize");
    let apply = bytes_eq(action, "apply");
    var fields: const u8[:][>..] = [];
    fields.append(MANAGED_VAULT_SCOPE);
    fields.append(["secret_ref", "expected_aggregate_version"]);
    if materialize { fields.append(["audience", "ciphertext", "key_id", "expires_at"]); }
    else { fields.push("version"); }
    let reference = managed_control_string(command, "secret_ref");
    let expected, valid = json::as_i64(json::member(command, "expected_aggregate_version"));
    if !json_exact_object_fields(command, fields) || !valid_secret_ref(reference) || !valid ||
        expected < 0 || expected >= MAX_SAFE_INT { return 400; }
    for key in MANAGED_VAULT_SCOPE {
        if !valid_identifier(managed_control_string(command, key)) { return 400; }
    }
    let now = now_unix_us();
    var expires: i64 = 0;
    let requested, versioned = json::as_i64(json::member(command, "version"));
    if materialize {
        if !valid_identifier(managed_control_string(command, "audience")) ||
            !valid_vault_key_id(managed_control_string(command, "key_id")) ||
            !managed_vault_sealed(managed_control_string(command, "ciphertext")) ||
            !platform_json_timestamp(json::member(command, "expires_at"), expires) || expires <= now { return 400; }
    } else if !versioned || requested < 1 || requested > expected {
        return 400;
    }
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    var head: i64 = 0;
    var latest: i64 = 0;
    if !managed_vault_scope_head(db, command, head, latest) { return 503; }
    if head != expected { return 409; }
    var version = requested;
    if materialize {
        latest++;
        version = latest;
        if !managed_vault_insert(db, command, version, expires) { return 503; }
    } else {
        let updated = managed_vault_version_command(db, command, version, apply, now);
        if updated != 200 { return updated; }
    }
    if !managed_vault_write_head(db, command, head + 1, latest) { return 503; }
    var receipt_id: u8[>..] = [];
    if !uuid_v4(receipt_id) { return 503; }
    var fields_json: u8[>..] = [];
    fields_json.append(",\"aggregate_version\":");
    format(fields_json, head + 1);
    fields_json.append(",\"receipt_id\":");
    write_json_string(fields_json, receipt_id);
    fields_json.append(",\"scope\":");
    managed_vault_scope_json(command, fields_json);
    fields_json.append(",\"secret_ref\":");
    write_json_string(fields_json, reference);
    fields_json.append(",\"status\":");
    write_json_string(fields_json, if materialize { "sealed" } else if apply { "active" } else { "revoked" });
    fields_json.append(",\"version\":");
    format(fields_json, version);
    var proof: u8[>..] = [];
    if !managed_control_actor_audit(db, managed_control_string(command, "tenant"), str("vault.", action),
        "vault-operator", fields_json, now, proof) || !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    out.append("{\"at\":");
    snapshot_write_time(out, now);
    out.append(",\"audit\":");
    out.append(proof);
    out.append(",\"schema\":\"kfik.vault-receipt.v1\"");
    out.append(fields_json);
    out.push('}');
    return if materialize { 201 } else { 200 };
}

fn managed_vault_redeem(
    db: u64, audience: const u8[:], require_witness: bool, command: json::Node?, out: u8[>..]&,
) -> i32 {
    let request_id = managed_control_string(command, "request_id");
    let reference = managed_control_string(command, "secret_ref");
    let version, versioned = json::as_i64(json::member(command, "version"));
    var canonical: u8[>..] = [];
    if !json_exact_object_fields(command, ["request_id", "secret_ref", "version"]) ||
        !canonical_uuid_str(request_id, canonical) || !bytes_eq(request_id, canonical) ||
        !valid_secret_ref(reference) || !versioned || version < 1 || version > MAX_SAFE_INT { return 400; }
    let now = now_unix_us();
    var at: u8[>..] = [];
    format_rfc3339(now, at);
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let stmt = stmt_prepare(db, str(
        "SELECT a.tenant, v.ciphertext, v.key_id FROM vault_admissions a",
        " JOIN vault_versions v ON (v.tenant,v.org,v.project,v.env,v.provider,v.version) =",
        " (a.tenant,a.org,a.project,a.env,a.provider,a.version)",
        " JOIN credentials c ON c.subject = a.subject",
        " WHERE a.request_id = ?1 AND a.audience = ?2 AND a.secret_ref = ?3 AND a.version = ?4",
        " AND v.audience = a.audience AND v.secret_ref = a.secret_ref AND v.state = 'active'",
        " AND a.expires_at > ?5 AND v.expires_at > ?5 AND c.expires_at > ?5",
        " AND (?6 = 0 OR EXISTS (SELECT 1 FROM audit_witness_receipts w WHERE w.request_id = a.request_id))",
        " AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.subject = a.subject);",
    ));
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, request_id) || !stmt_bind_text(stmt, 2, audience) ||
        !stmt_bind_text(stmt, 3, reference) || !stmt_bind_i64(stmt, 4, version) ||
        !stmt_bind_text(stmt, 5, at) || !stmt_bind_i64(stmt, 6, if require_witness { 1 } else { 0 }) { return 503; }
    let row = stmt_step(stmt);
    if row < 1 { return if row == 0 { 409 } else { 503 }; }
    var tenant: u8[>..] = [];
    var ciphertext: u8[>..] = [];
    var key_id: u8[>..] = [];
    if !stmt_col_text(stmt, 0, tenant) || !valid_identifier(tenant) || !stmt_col_text(stmt, 1, ciphertext) ||
        !stmt_col_text(stmt, 2, key_id) || stmt_step(stmt) != 0 { return 503; }
    var fields: u8[>..] = [];
    fields.append(",\"request_id\":");
    write_json_string(fields, request_id);
    fields.append(",\"secret_ref\":");
    write_json_string(fields, reference);
    fields.append(",\"version\":");
    format(fields, version);
    var proof: u8[>..] = [];
    if !managed_control_actor_audit(db, tenant, "vault.redeemed", audience, fields, now, proof) ||
        !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    out.append("{\"schema\":\"kfik.vault-envelope.v1\",\"ciphertext\":");
    write_json_string(out, ciphertext);
    out.append(",\"key_id\":");
    write_json_string(out, key_id);
    out.push('}');
    return 200;
}

fn managed_vault_http(t: Transport, req: HttpMessage&, cp: ControlPlaneRuntime&, action: const u8[:]) -> bool {
    var config_doc: json::Node[>..] = [];
    var config_decoded: u8[>..] = [];
    let config, _ = json::parse(cp.config_json, config_doc, config_decoded);
    let redeem = bytes_eq(action, "redeem");
    let consumers = json::member(config, "vault_consumers");
    let operator, configured = json::as_string(json::member(config, "vault_operator_token_env"));
    var audience: u8[>..] = [];
    if redeem && consumers && consumers.first {
        if !managed_control_workload_actor(req, consumers, audience) {
            return managed_control_reply(t, req, 401, "{\"error\":\"vault consumer credential required\"}");
        }
    } else if configured && (bytes_eq(action, "materialize") || bytes_eq(action, "apply") || bytes_eq(action, "revoke")) {
        var token: u8[>..] = [];
        if !env(operator, token) || !managed_control_bearer(req, token) {
            return managed_control_reply(t, req, 401, "{\"error\":\"vault operator credential required\"}");
        }
    } else {
        return managed_control_reply(t, req, 404, "{\"error\":\"unknown route\"}");
    }
    if !managed_control_json_request(req) { return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID); }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let command, _ = json::parse(msg_str(req, req.body), doc, decoded);
    var out: u8[>..] = [];
    let status = if redeem {
        managed_vault_redeem(cp.db, audience, json::member(config, "audit_witness") != null, command, out)
    } else { managed_vault_update(cp.db, action, command, out) };
    return managed_control_reply(t, req, status, if status == 200 || status == 201 { out[..] }
        else if status == 400 { MANAGED_CONTROL_INVALID }
        else if status == 409 { "{\"error\":\"Vault command conflicts with durable state\"}" }
        else { MANAGED_CONTROL_UNAVAILABLE });
}

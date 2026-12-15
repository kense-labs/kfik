namespace kgateway;

import std;
import json;

fn managed_control_initialize(db: u64, window_seconds: i64) -> bool {
    if window_seconds < 60 || window_seconds > 86400 || !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let legacy = stmt_prepare(db, "SELECT name FROM pragma_table_info('vault_providers') WHERE name = 'provider_id';");
    if legacy == 0 { return false; }
    let schema_matches = stmt_step(legacy) == 0;
    stmt_finalize(legacy);
    if !schema_matches { return false; }
    if !db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS settings (\n",
        "    key TEXT PRIMARY KEY, value INTEGER NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS credentials (\n",
        "    subject TEXT PRIMARY KEY, prefix TEXT NOT NULL UNIQUE,\n",
        "    entry TEXT NOT NULL, expires_at TEXT NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS revocations (\n",
        "    id INTEGER PRIMARY KEY, subject TEXT NOT NULL UNIQUE,\n",
        "    generation INTEGER NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS revocation_delivery (\n",
        "    replica TEXT PRIMARY KEY, sequence INTEGER NOT NULL,\n",
        "    through INTEGER NOT NULL, pending TEXT, pending_through INTEGER\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS budget_windows (\n",
        "    tenant TEXT NOT NULL, operation TEXT NOT NULL, window INTEGER NOT NULL,\n",
        "    hard_limit INTEGER NOT NULL, granted INTEGER NOT NULL,\n",
        "    PRIMARY KEY (tenant, operation, window)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS leases (\n",
        "    tenant TEXT NOT NULL, operation TEXT NOT NULL, window INTEGER NOT NULL,\n",
        "    replica TEXT NOT NULL, id TEXT NOT NULL UNIQUE, requests INTEGER NOT NULL,\n",
        "    PRIMARY KEY (tenant, operation, window, replica)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS prepared_leases (id TEXT PRIMARY KEY);\n",
        "CREATE TABLE IF NOT EXISTS scoped_budget_windows (\n",
        "    tenant TEXT NOT NULL, operation TEXT NOT NULL, window INTEGER NOT NULL,\n",
        "    project TEXT NOT NULL, env TEXT NOT NULL,\n",
        "    hard_limit INTEGER NOT NULL, granted INTEGER NOT NULL,\n",
        "    PRIMARY KEY (tenant, operation, window, project, env)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS scoped_leases (\n",
        "    tenant TEXT NOT NULL, operation TEXT NOT NULL, window INTEGER NOT NULL,\n",
        "    project TEXT NOT NULL, env TEXT NOT NULL, replica TEXT NOT NULL,\n",
        "    id TEXT NOT NULL UNIQUE, requests INTEGER NOT NULL,\n",
        "    PRIMARY KEY (tenant, operation, window, project, env, replica)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS usage_events (\n",
        "    id TEXT PRIMARY KEY, kind TEXT NOT NULL, parent TEXT,\n",
        "    replica TEXT NOT NULL, payload BLOB NOT NULL, digest TEXT NOT NULL\n",
        ");\n",
        "CREATE UNIQUE INDEX IF NOT EXISTS usage_one_terminal\n",
        "    ON usage_events (parent) WHERE parent IS NOT NULL;\n",
        "CREATE TABLE IF NOT EXISTS usage_positions (\n",
        "    replica TEXT NOT NULL, epoch TEXT NOT NULL, seq INTEGER NOT NULL,\n",
        "    event_id TEXT NOT NULL,\n",
        "    PRIMARY KEY (replica, epoch, seq)\n",
        ");\n",
    )) || !db_exec(db, str(
        "CREATE TABLE IF NOT EXISTS usage_tips (\n",
        "    replica TEXT PRIMARY KEY, epoch TEXT NOT NULL, seq INTEGER NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS usage_receipts (\n",
        "    replica TEXT NOT NULL, id TEXT NOT NULL, digest TEXT NOT NULL,\n",
        "    receipt TEXT NOT NULL, PRIMARY KEY (replica, id)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS maas_usage_events (\n",
        "    request_id TEXT PRIMARY KEY, reservation_id TEXT NOT NULL UNIQUE,\n",
        "    payload TEXT NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS maas_batch_reports (\n",
        "    report_id TEXT PRIMARY KEY, payload TEXT NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS maas_batches (\n",
        "    batch_id TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE,\n",
        "    revision INTEGER NOT NULL, status TEXT NOT NULL,\n",
        "    completed INTEGER NOT NULL, failed INTEGER NOT NULL, total INTEGER NOT NULL,\n",
        "    reserved_requests INTEGER NOT NULL, attempts INTEGER, unused_requests INTEGER\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS audit (\n",
        "    id INTEGER PRIMARY KEY, action TEXT NOT NULL,\n",
        "    subject TEXT NOT NULL, at TEXT NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS tenant_audit (\n",
        "    tenant TEXT NOT NULL, sequence INTEGER NOT NULL, previous TEXT NOT NULL,\n",
        "    digest TEXT NOT NULL, event TEXT NOT NULL, PRIMARY KEY (tenant, sequence)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS tenant_audit_heads (\n",
        "    tenant TEXT PRIMARY KEY, sequence INTEGER NOT NULL, witnessed INTEGER NOT NULL DEFAULT 0\n",
        ");\n",
        "INSERT INTO tenant_audit_heads (tenant, sequence)\n",
        "    SELECT tenant, MAX(sequence) FROM tenant_audit GROUP BY tenant\n",
        "    ON CONFLICT (tenant) DO UPDATE SET sequence = excluded.sequence;\n",
        "CREATE TABLE IF NOT EXISTS audit_admissions (\n",
        "    id TEXT PRIMARY KEY, request TEXT NOT NULL, receipt TEXT NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS audit_witness_receipts (\n",
        "    request_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, sequence INTEGER NOT NULL,\n",
        "    receipt TEXT NOT NULL, UNIQUE (tenant, sequence)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS delegation_grants (\n",
        "    id TEXT PRIMARY KEY, parent TEXT NOT NULL, operation TEXT NOT NULL,\n",
        "    action TEXT NOT NULL, urn TEXT NOT NULL, claims TEXT NOT NULL,\n",
        "    used_request TEXT UNIQUE,\n",
        "    UNIQUE (parent, operation, action, urn)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS vault_providers (\n",
        "    tenant TEXT NOT NULL, org TEXT NOT NULL, project TEXT NOT NULL, env TEXT NOT NULL,\n",
        "    provider TEXT NOT NULL, aggregate_version INTEGER NOT NULL CHECK (aggregate_version >= 1),\n",
        "    version INTEGER NOT NULL CHECK (version >= 1),\n",
        "    PRIMARY KEY (tenant, org, project, env, provider)\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS vault_versions (\n",
        "    tenant TEXT NOT NULL, org TEXT NOT NULL, project TEXT NOT NULL, env TEXT NOT NULL,\n",
        "    provider TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1),\n",
        "    audience TEXT NOT NULL, secret_ref TEXT NOT NULL, ciphertext TEXT, key_id TEXT NOT NULL,\n",
        "    expires_at TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('sealed','active','revoked')),\n",
        "    CHECK ((state = 'revoked' AND ciphertext IS NULL) OR (state != 'revoked' AND ciphertext IS NOT NULL)),\n",
        "    PRIMARY KEY (tenant, org, project, env, provider, version)\n",
        ");\n",
        "CREATE UNIQUE INDEX IF NOT EXISTS vault_single_active_provider\n",
        "    ON vault_versions (tenant, org, project, env, provider) WHERE state = 'active';\n",
        "CREATE TABLE IF NOT EXISTS vault_admissions (\n",
        "    request_id TEXT PRIMARY KEY, subject TEXT NOT NULL, audience TEXT NOT NULL,\n",
        "    tenant TEXT NOT NULL, org TEXT NOT NULL, project TEXT NOT NULL, env TEXT NOT NULL,\n",
        "    provider TEXT NOT NULL, secret_ref TEXT NOT NULL, version INTEGER NOT NULL, expires_at TEXT NOT NULL\n",
        ");\n",
        "CREATE INDEX IF NOT EXISTS vault_admissions_expiry ON vault_admissions (expires_at);\n",
        "CREATE TABLE IF NOT EXISTS maas_releases (\n",
        "    revision INTEGER PRIMARY KEY, targets TEXT NOT NULL, change TEXT NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS maas_release_tenants (\n",
        "    revision INTEGER PRIMARY KEY, targets TEXT NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS maas_release_publications (\n",
        "    replica TEXT PRIMARY KEY, release_revision INTEGER NOT NULL,\n",
        "    node_revision INTEGER NOT NULL, snapshot_digest TEXT NOT NULL\n",
        ");\n",
        "CREATE TABLE IF NOT EXISTS maas_release_requests (\n",
        "    request_key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, revision INTEGER NOT NULL\n",
        ");\n",
    )) { return false; }
    let setting = stmt_prepare(db, "INSERT OR IGNORE INTO settings VALUES ('budget_window_seconds', ?1);");
    if setting == 0 { return false; }
    defer stmt_finalize(setting);
    if !stmt_bind_i64(setting, 1, window_seconds) || stmt_step(setting) != 0 { return false; }
    let check = stmt_prepare(db, "SELECT value FROM settings WHERE key = 'budget_window_seconds';");
    if check == 0 { return false; }
    defer stmt_finalize(check);
    if stmt_step(check) != 1 || stmt_col_i64(check, 0) != window_seconds || stmt_step(check) != 0 ||
        !db_exec(db, "COMMIT;") { return false; }
    committed = true;
    return true;
}

fn managed_control_reply(t: Transport, req: HttpMessage&, status: i32, body: const u8[:]) -> bool {
    return http_send_response(t, status, "application/json", body, req.keep_alive, "Cache-Control: no-store\r\n");
}

fn managed_control_audit_append(
    db: u64, tenant: const u8[:], canonical_event: const u8[:],
    sequence: i64&, digest: u8[>..]&,
) -> bool {
    var previous: u8[>..] = [];
    let tip = stmt_prepare(db, "SELECT sequence, digest FROM tenant_audit WHERE tenant = ?1 ORDER BY sequence DESC LIMIT 1;");
    if tip == 0 { return false; }
    defer stmt_finalize(tip);
    if !stmt_bind_text(tip, 1, tenant) { return false; }
    let result = stmt_step(tip);
    if result < 0 { return false; }
    sequence = 1;
    if result == 1 {
        let last = stmt_col_i64(tip, 0);
        if last <= 0 || last >= 9223372036854775806 || !stmt_col_text(tip, 1, previous) ||
            previous.len != 64 || stmt_step(tip) != 0 { return false; }
        sequence = last + 1;
    } else {
        previous.append("0000000000000000000000000000000000000000000000000000000000000000");
    }
    var preimage: u8[>..] = [];
    preimage.append("kfik.audit.v1");
    preimage.push(0);
    preimage.append(tenant);
    preimage.push(0);
    format(preimage, sequence);
    preimage.push(0);
    preimage.append(previous);
    preimage.push(0);
    preimage.append(canonical_event);
    if !sha256_hex(preimage, digest) { return false; }
    let insert = stmt_prepare(db,
        "INSERT INTO tenant_audit (tenant, sequence, previous, digest, event) VALUES (?1, ?2, ?3, ?4, ?5);");
    if insert == 0 { return false; }
    defer stmt_finalize(insert);
    if !stmt_bind_text(insert, 1, tenant) || !stmt_bind_i64(insert, 2, sequence) ||
        !stmt_bind_text(insert, 3, previous) || !stmt_bind_text(insert, 4, digest) ||
        !stmt_bind_text(insert, 5, canonical_event) || stmt_step(insert) != 0 { return false; }
    let head = stmt_prepare(db, str(
        "INSERT INTO tenant_audit_heads (tenant, sequence) VALUES (?1, ?2)",
        " ON CONFLICT (tenant) DO UPDATE SET sequence = excluded.sequence;",
    ));
    if head == 0 { return false; }
    defer stmt_finalize(head);
    return stmt_bind_text(head, 1, tenant) && stmt_bind_i64(head, 2, sequence) && stmt_step(head) == 0;
}

fn managed_control_key_audit(db: u64, tenant: const u8[:], action: const u8[:], subject: const u8[:]) -> bool {
    var now: u8[>..] = [];
    let timestamp = now_unix_us();
    snapshot_write_time(now, timestamp);
    let insert = stmt_prepare(db, "INSERT INTO audit (action, subject, at) VALUES (?1, ?2, ?3);");
    if insert == 0 { return false; }
    defer stmt_finalize(insert);
    if !stmt_bind_text(insert, 1, action) || !stmt_bind_text(insert, 2, subject) ||
        !stmt_bind_text(insert, 3, now[1..now.len - 1]) || stmt_step(insert) != 0 { return false; }
    var event: u8[>..] = [];
    event.append("{\"action\":");
    write_json_string(event, action);
    event.append(",\"actor\":\"operator\",\"at\":");
    event.append(now);
    event.append(",\"schema\":\"kfik.audit.v1\",\"subject\":");
    write_json_string(event, subject);
    event.push('}');
    var sequence: i64 = 0;
    var digest: u8[>..] = [];
    return managed_control_audit_append(db, tenant, event, sequence, digest);
}

fn managed_control_actor_audit(
    db: u64, tenant: const u8[:], action: const u8[:], issuer: const u8[:], fields: const u8[:],
    now: i64, proof: u8[>..]&,
) -> bool {
    var raw: u8[>..] = [];
    raw.append("{\"action\":");
    write_json_string(raw, action);
    raw.append(",\"actor\":");
    write_json_string(raw, issuer);
    raw.append(",\"schema\":\"kfik.audit.v1\",\"at\":");
    snapshot_write_time(raw, now);
    raw.append(fields);
    raw.push('}');
    var event: u8[>..] = [];
    var seq: i64 = 0;
    var digest: u8[>..] = [];
    if !canonicalize_json(raw, event) || !managed_control_audit_append(db, tenant, event, seq, digest) { return false; }
    proof.append("{\"digest\":");
    write_json_string(proof, digest);
    proof.append(",\"sequence\":");
    format(proof, seq);
    proof.push('}');
    return true;
}

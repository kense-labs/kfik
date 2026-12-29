namespace kgateway;

import std;
import json;

struct KenseKeyRecord {
    id: Span,
    phc_hash: Span,
    tenant: Span,
    project: Span,
    env_name: Span,
    org: Span,
    plane: Span,
    allowed_ops: Span, // comma-separated, "*" for wildcard
    revoked: bool = false,
    expires_at_us: i64 = 0, // 0 = no expiry
}

struct BudgetTierLimit {
    tier: Span, // "tenant" | "project" | "env"
    scope: Span,
    operation: Span,
    limit_requests: i64 = 0,
    used_requests: i64 = 0,
}

root struct PlatformAdmission {
    buf: u8[>..] = [],
    signing_priv_pem: u8[>..] = [],
    delegation_verify_pub_pem: u8[>..] = [],
    signing_kid: u8[>..] = [],
    issuer: u8[>..] = [],
    ttl_sec: i64 = 300,
    revocation_synced_at_us: i64 = 0,
    policy_revision: i64 = 0,
    policy_writer: u64 = 0,
    policy_reader: u64 = 0,
    max_revocation_age_us: i64 = 0,
    managed_budget_path: u8[>..] = [],
    managed_budget_lock: i64 = 0,
    managed_revocation_sequence: u64 = 0,
    budget_db: u64 = 0,
    shared_budget_db: bool = false,
    keys: KenseKeyRecord[>..] = [],
    budgets: BudgetTierLimit[>..] = [],
}

fn admission_init_budget_schema(db: u64) -> bool {
    return db_exec(db, "CREATE TABLE IF NOT EXISTS budget_usage (tier TEXT NOT NULL, scope TEXT NOT NULL, operation TEXT NOT NULL, used_requests INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (tier, scope, operation));");
}

fn admission_open_budget_db(pa: PlatformAdmission&, db_path: const u8[:]) -> bool {
    if db_path.len == 0 { return true; }
    if pa.budget_db != 0 {
        db_close(pa.budget_db);
        pa.budget_db = 0;
    }
    let db = db_open(db_path);
    if db == 0 { return false; }
    if !admission_init_budget_schema(db) {
        db_close(db);
        return false;
    }
    pa.budget_db = db;
    return true;
}

fn admission_close_budget_db(pa: PlatformAdmission&) {
    if pa.budget_db != 0 {
        db_close(pa.budget_db);
        pa.budget_db = 0;
    }
}

fn budget_db_get_used(db: u64, tier: const u8[:], scope: const u8[:], op: const u8[:], out_used: i64&) -> bool {
    let stmt = stmt_prepare(db, "SELECT used_requests FROM budget_usage WHERE tier = ?1 AND scope = ?2 AND operation = ?3;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, tier) || !stmt_bind_text(stmt, 2, scope) || !stmt_bind_text(stmt, 3, op) {
        return false;
    }
    let rc = stmt_step(stmt);
    if rc < 0 { return false; }
    out_used = if rc == 1 { stmt_col_i64(stmt, 0) } else { 0 };
    return true;
}

fn budget_db_set_used(db: u64, tier: const u8[:], scope: const u8[:], op: const u8[:], new_used: i64) -> bool {
    let stmt = stmt_prepare(db, "INSERT OR REPLACE INTO budget_usage (tier, scope, operation, used_requests) VALUES (?1, ?2, ?3, ?4);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, tier) || !stmt_bind_text(stmt, 2, scope) || !stmt_bind_text(stmt, 3, op) || !stmt_bind_i64(stmt, 4, new_used) {
        return false;
    }
    return stmt_step(stmt) == 0;
}

fn admission_set_signer(pa: PlatformAdmission&, priv_pem: const u8[:], kid: const u8[:], issuer: const u8[:]) {
    pa.signing_priv_pem.clear();
    pa.signing_priv_pem.append(priv_pem);
    pa.delegation_verify_pub_pem.clear();
    if priv_pem.len > 0 {
        let _ = ed25519_pubkey_from_priv_pem(priv_pem, pa.delegation_verify_pub_pem);
    }
    pa.signing_kid.clear();
    pa.signing_kid.append(kid);
    pa.issuer.clear();
    pa.issuer.append(issuer);
}

fn admission_set_delegation_pubkey(pa: PlatformAdmission&, pub_pem: const u8[:]) {
    pa.delegation_verify_pub_pem.clear();
    pa.delegation_verify_pub_pem.append(pub_pem);
}

fn admission_add_key(
    pa: PlatformAdmission&,
    id: const u8[:],
    secret: const u8[:],
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    org: const u8[:],
    plane: const u8[:],
    allowed_ops: const u8[:],
    expires_at_us: i64 = 0,
) -> bool {
    var phc: u8[>..] = [];
    if !argon2id_hash(secret, phc) { return false; }
    pa.keys.push(KenseKeyRecord {
        id: arena_push(pa.buf, id),
        phc_hash: arena_push(pa.buf, phc),
        tenant: arena_push(pa.buf, tenant),
        project: arena_push(pa.buf, project),
        env_name: arena_push(pa.buf, env_name),
        org: arena_push(pa.buf, org),
        plane: arena_push(pa.buf, plane),
        allowed_ops: arena_push(pa.buf, allowed_ops),
        revoked: false,
        expires_at_us: expires_at_us,
    });
    return true;
}

fn admission_revoke_key(pa: PlatformAdmission&, id: const u8[:]) -> bool {
    for i in pa.keys.len {
        if bytes_eq(span_slice(pa.buf, pa.keys[i].id), id) {
            pa.keys[i].revoked = true;
            return true;
        }
    }
    return false;
}

fn admission_set_budget(pa: PlatformAdmission&, tier: const u8[:], scope: const u8[:], operation: const u8[:], limit_requests: i64) {
    for i in pa.budgets.len {
        if bytes_eq(span_slice(pa.buf, pa.budgets[i].tier), tier)
            && bytes_eq(span_slice(pa.buf, pa.budgets[i].scope), scope)
            && bytes_eq(span_slice(pa.buf, pa.budgets[i].operation), operation)
        {
            pa.budgets[i].limit_requests = limit_requests;
            return;
        }
    }
    pa.budgets.push(BudgetTierLimit {
        tier: arena_push(pa.buf, tier),
        scope: arena_push(pa.buf, scope),
        operation: arena_push(pa.buf, operation),
        limit_requests: limit_requests,
        used_requests: 0,
    });
}

fn parse_kense_key_token(token: const u8[:]) -> const u8[:], const u8[:], bool {
    // Format: kk_<key_id>_<secret>
    if !starts_with(token, "kk_") { return "", "", false; }
    let rest = token[3..];
    let sep = find_byte(rest, '_');
    if sep <= 0 || sep + 1 >= rest.len { return "", "", false; }
    return rest[..sep], rest[sep + 1..], true;
}

fn ops_allow(allowed_csv: const u8[:], op: const u8[:]) -> bool {
    if bytes_eq(allowed_csv, "*") { return true; }
    var pos: i64 = 0;
    while pos <= allowed_csv.len {
        var next = find_byte(allowed_csv, ',', pos);
        if next < 0 { next = allowed_csv.len; }
        let item = trim_ascii(allowed_csv[pos..next]);
        if bytes_eq(item, "*") || bytes_eq(item, op) { return true; }
        if next == allowed_csv.len { break; }
        pos = next + 1;
    }
    return false;
}

fn rpc_operation_prefix(path: const u8[:]) -> const u8[:] {
    if find_bytes(path, "/mcp") >= 0 { return "mcp."; }
    if find_bytes(path, "/a2a") >= 0 { return "a2a."; }
    return "";
}

fn inspect_rpc_operation(path: const u8[:], body: const u8[:], out_op: u8[>..]&) -> bool {
    let prefix = rpc_operation_prefix(path);
    if prefix.len == 0 { return false; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(body, doc, decoded);
    if !root { return false; }
    let meth, ok = json::as_string(json::member(root, "method"));
    if !ok || meth.len == 0 { return false; }
    out_op.append(prefix);
    out_op.append(meth);
    return true;
}

struct AdmissionOutcome {
    allowed: bool = false,
    status_code: i32 = 401,
    error_code: u8[32] = [0; 32],
    key_idx: i64 = -1,
}

fn admission_check_and_reserve(
    pa: PlatformAdmission&,
    raw_token: const u8[:],
    operation: const u8[:],
    now_us: i64,
    out_res_id: u8[>..]&,
    out_err: u8[>..]&,
) -> i32, i64 {
    if pa.max_revocation_age_us > 0 {
        if pa.revocation_synced_at_us == 0 || (now_us - pa.revocation_synced_at_us) > pa.max_revocation_age_us {
            out_err.append("revocation state is stale");
            return 503, -1;
        }
    }
    let kid, secret, tok_ok = parse_kense_key_token(raw_token);
    if !tok_ok {
        out_err.append("invalid Kense Key format");
        return 401, -1;
    }
    var found_idx: i64 = -1;
    for i in pa.keys.len {
        if bytes_eq(span_slice(pa.buf, pa.keys[i].id), kid) {
            found_idx = i;
            break;
        }
    }
    if found_idx < 0 {
        out_err.append("unknown Kense Key");
        return 401, -1;
    }
    let rec = pa.keys[found_idx];
    if rec.revoked {
        out_err.append("Kense Key revoked");
        return 401, -1;
    }
    if rec.expires_at_us > 0 && now_us >= rec.expires_at_us {
        out_err.append("Kense Key expired");
        return 401, -1;
    }
    if !argon2id_verify(secret, span_slice(pa.buf, rec.phc_hash)) {
        out_err.append("invalid Kense Key secret");
        return 401, -1;
    }
    if !ops_allow(span_slice(pa.buf, rec.allowed_ops), operation) {
        out_err.append("operation not permitted by key scope");
        return 403, -1;
    }

    let tenant = span_slice(pa.buf, rec.tenant);
    let project = span_slice(pa.buf, rec.project);
    let env_name = span_slice(pa.buf, rec.env_name);

    var generated_id: u8[>..] = [];
    if !uuid_v4(generated_id) { out_err.append("reservation identifier unavailable"); return 503, -1; }
    // Check 3-tier budgets before mutating (transactional SQLite when budget_db is attached)
    if pa.budgets.len > 0 && pa.policy_reader != 0 && pa.budget_db == 0 {
        out_err.append("budget store unavailable");
        return 503, -1;
    }
    if pa.budget_db != 0 && pa.budgets.len > 0 {
        // SQLite serializes individual calls. Hold the shared connection across the whole transaction.
        if pa.shared_budget_db { db_lock(pa.budget_db); }
        defer if pa.shared_budget_db { db_unlock(pa.budget_db); };
        if !db_exec(pa.budget_db, "BEGIN IMMEDIATE;") {
            out_err.append("budget store unavailable");
            return 503, -1;
        }
        var db_err = false;
        var over_quota = false;
        for i in pa.budgets.len {
            let b = pa.budgets[i];
            let tier = span_slice(pa.buf, b.tier);
            let scope = span_slice(pa.buf, b.scope);
            let bop = span_slice(pa.buf, b.operation);
            if !bytes_eq(bop, "*") && !bytes_eq(bop, operation) { continue; }
            let match_scope = (bytes_eq(tier, "tenant") && bytes_eq(scope, tenant))
                || (bytes_eq(tier, "project") && bytes_eq(scope, project))
                || (bytes_eq(tier, "env") && bytes_eq(scope, env_name));
            if !match_scope { continue; }
            var db_used: i64 = 0;
            if !budget_db_get_used(pa.budget_db, tier, scope, bop, db_used) {
                db_err = true;
                break;
            }
            let eff_used = max(b.used_requests, db_used);
            if eff_used >= b.limit_requests {
                over_quota = true;
                break;
            }
        }
        if db_err {
            let _ = db_exec(pa.budget_db, "ROLLBACK;");
            out_err.append("budget store read error");
            return 503, -1;
        }
        if over_quota {
            let _ = db_exec(pa.budget_db, "ROLLBACK;");
            out_err.append("quota exceeded for budget tier");
            return 429, -1;
        }
        for i in pa.budgets.len {
            let b = pa.budgets[i];
            let tier = span_slice(pa.buf, b.tier);
            let scope = span_slice(pa.buf, b.scope);
            let bop = span_slice(pa.buf, b.operation);
            if !bytes_eq(bop, "*") && !bytes_eq(bop, operation) { continue; }
            let match_scope = (bytes_eq(tier, "tenant") && bytes_eq(scope, tenant))
                || (bytes_eq(tier, "project") && bytes_eq(scope, project))
                || (bytes_eq(tier, "env") && bytes_eq(scope, env_name));
            if !match_scope { continue; }
            var db_used: i64 = 0;
            if !budget_db_get_used(pa.budget_db, tier, scope, bop, db_used) {
                db_err = true;
                break;
            }
            let next_used = max(b.used_requests, db_used) + 1;
            if !budget_db_set_used(pa.budget_db, tier, scope, bop, next_used) {
                db_err = true;
                break;
            }
            // Keep the synced floor immutable. A later tier or COMMIT can still fail.
        }
        if db_err || !db_exec(pa.budget_db, "COMMIT;") {
            let _ = db_exec(pa.budget_db, "ROLLBACK;");
            out_err.append("budget store commit failed");
            return 503, -1;
        }
        out_res_id.append(generated_id);
        return 200, found_idx;
    }

    for i in pa.budgets.len {
        let b = pa.budgets[i];
        let tier = span_slice(pa.buf, b.tier);
        let scope = span_slice(pa.buf, b.scope);
        let bop = span_slice(pa.buf, b.operation);
        if !bytes_eq(bop, "*") && !bytes_eq(bop, operation) { continue; }
        let match_scope = (bytes_eq(tier, "tenant") && bytes_eq(scope, tenant))
            || (bytes_eq(tier, "project") && bytes_eq(scope, project))
            || (bytes_eq(tier, "env") && bytes_eq(scope, env_name));
        if match_scope && b.used_requests >= b.limit_requests {
            out_err.append("quota exceeded for budget tier");
            return 429, -1;
        }
    }
    // Commit 1 request unit across matching budget tiers
    for i in pa.budgets.len {
        let b = pa.budgets[i];
        let tier = span_slice(pa.buf, b.tier);
        let scope = span_slice(pa.buf, b.scope);
        let bop = span_slice(pa.buf, b.operation);
        if !bytes_eq(bop, "*") && !bytes_eq(bop, operation) { continue; }
        let match_scope = (bytes_eq(tier, "tenant") && bytes_eq(scope, tenant))
            || (bytes_eq(tier, "project") && bytes_eq(scope, project))
            || (bytes_eq(tier, "env") && bytes_eq(scope, env_name));
        if match_scope {
            pa.budgets[i].used_requests += 1;
        }
    }
    out_res_id.append(generated_id);
    return 200, found_idx;
}

fn mint_service_invocation_jwt(
    pa: PlatformAdmission&,
    key_idx: i64,
    audience: const u8[:],
    urn: const u8[:],
    operation: const u8[:],
    method: const u8[:],
    path: const u8[:],
    request_id: const u8[:],
    trace_id: const u8[:],
    reservation_id: const u8[:],
    now_us: i64,
    out_jwt: u8[>..]&,
) -> bool {
    if pa.signing_priv_pem.len == 0 || key_idx < 0 || key_idx >= pa.keys.len { return false; }
    let rec = pa.keys[key_idx];
    let iat = now_us / 1000000;
    let exp = iat + max(10, pa.ttl_sec);

    var hdr_json: u8[>..] = [];
    hdr_json.append("{\"typ\":\"JWT\",\"alg\":\"EdDSA\",\"kid\":");
    write_json_string(hdr_json, pa.signing_kid);
    hdr_json.push('}');

    var claims: u8[>..] = [];
    claims.append("{\"v\":1,\"iss\":");
    write_json_string(claims, pa.issuer);
    claims.append(",\"aud\":");
    write_json_string(claims, audience);
    claims.append(",\"sub\":");
    write_json_string(claims, span_slice(pa.buf, rec.id));
    claims.append(",\"iat\":");
    format(claims, iat);
    claims.append(",\"exp\":");
    format(claims, exp);
    claims.append(",\"tenant\":");
    write_json_string(claims, span_slice(pa.buf, rec.tenant));
    claims.append(",\"project\":");
    write_json_string(claims, span_slice(pa.buf, rec.project));
    claims.append(",\"env\":");
    write_json_string(claims, span_slice(pa.buf, rec.env_name));
    claims.append(",\"org\":");
    write_json_string(claims, span_slice(pa.buf, rec.org));
    claims.append(",\"plane\":");
    write_json_string(claims, span_slice(pa.buf, rec.plane));
    claims.append(",\"urn\":");
    write_json_string(claims, urn);
    claims.append(",\"operation\":");
    write_json_string(claims, operation);
    claims.append(",\"method\":");
    write_json_string(claims, method);
    claims.append(",\"path\":");
    write_json_string(claims, path);
    claims.append(",\"request_id\":");
    write_json_string(claims, request_id);
    claims.append(",\"trace_id\":");
    write_json_string(claims, trace_id);
    claims.append(",\"reservation_id\":");
    write_json_string(claims, reservation_id);
    claims.push('}');

    var signing_input: u8[>..] = [];
    b64url_encode(hdr_json, signing_input);
    signing_input.push('.');
    b64url_encode(claims, signing_input);

    var sig: u8[>..] = [];
    if !ed25519_sign_pem(pa.signing_priv_pem, signing_input, sig) { return false; }

    out_jwt.append(signing_input);
    out_jwt.push('.');
    b64url_encode(sig, out_jwt);
    return true;
}

fn verify_service_invocation_jwt(pub_pem: const u8[:], jwt: const u8[:], now_sec: i64, out_claims: u8[>..]&) -> bool {
    let dot1 = find_byte(jwt, '.');
    if dot1 <= 0 { return false; }
    let dot2 = find_byte(jwt, '.', dot1 + 1);
    if dot2 <= dot1 + 1 || dot2 + 1 >= jwt.len { return false; }
    if find_byte(jwt, '.', dot2 + 1) >= 0 { return false; }

    var sig: u8[>..] = [];
    if !b64url_decode(jwt[dot2 + 1..], sig) { return false; }
    if !ed25519_verify_pem(pub_pem, jwt[..dot2], sig) { return false; }

    var hdr_bytes: u8[>..] = [];
    if !b64url_decode(jwt[..dot1], hdr_bytes) { return false; }
    var hdoc: json::Node[>..] = [];
    var hdec: u8[>..] = [];
    let hroot, _ = json::parse(hdr_bytes, hdoc, hdec);
    if !hroot { return false; }
    let alg, aok = json::as_string(json::member(hroot, "alg"));
    if !aok || !bytes_eq(alg, "EdDSA") { return false; }

    var cbytes: u8[>..] = [];
    if !b64url_decode(jwt[dot1 + 1..dot2], cbytes) { return false; }
    var cdoc: json::Node[>..] = [];
    var cdec: u8[>..] = [];
    let croot, _ = json::parse(cbytes, cdoc, cdec);
    if !croot { return false; }
    let ver, vok = json::as_i64(json::member(croot, "v"));
    let exp, eok = json::as_i64(json::member(croot, "exp"));
    if !vok || ver != 1 || !eok || now_sec >= exp { return false; }

    out_claims.append(cbytes);
    return true;
}

fn admission_serialize_policy_json(pa: PlatformAdmission&, out: u8[>..]&) {
    out.append("{\"revocation_synced_at_us\":");
    format(out, pa.revocation_synced_at_us);
    out.append(",\"max_revocation_age_us\":");
    format(out, pa.max_revocation_age_us);
    out.append(",\"ttl_sec\":");
    format(out, pa.ttl_sec);
    out.append(",\"keys\":[");
    for i in pa.keys.len {
        let k = pa.keys[i];
        if i != 0 { out.push(','); }
        out.append("{\"id\":");
        write_json_string(out, span_slice(pa.buf, k.id));
        out.append(",\"phc_hash\":");
        write_json_string(out, span_slice(pa.buf, k.phc_hash));
        out.append(",\"tenant\":");
        write_json_string(out, span_slice(pa.buf, k.tenant));
        out.append(",\"project\":");
        write_json_string(out, span_slice(pa.buf, k.project));
        out.append(",\"env\":");
        write_json_string(out, span_slice(pa.buf, k.env_name));
        out.append(",\"org\":");
        write_json_string(out, span_slice(pa.buf, k.org));
        out.append(",\"plane\":");
        write_json_string(out, span_slice(pa.buf, k.plane));
        out.append(",\"allowed_ops\":");
        write_json_string(out, span_slice(pa.buf, k.allowed_ops));
        out.append(",\"revoked\":");
        out.append(if k.revoked { "true" } else { "false" });
        out.append(",\"expires_at_us\":");
        format(out, k.expires_at_us);
        out.push('}');
    }
    out.append("],\"budgets\":[");
    for i in pa.budgets.len {
        let b = pa.budgets[i];
        if i != 0 { out.push(','); }
        out.append("{\"tier\":");
        write_json_string(out, span_slice(pa.buf, b.tier));
        out.append(",\"scope\":");
        write_json_string(out, span_slice(pa.buf, b.scope));
        out.append(",\"operation\":");
        write_json_string(out, span_slice(pa.buf, b.operation));
        out.append(",\"limit_requests\":");
        format(out, b.limit_requests);
        out.append(",\"used_requests\":");
        format(out, b.used_requests);
        out.push('}');
    }
    out.append("]}");
}

fn admission_load_policy_json(pa: PlatformAdmission&, policy_json: const u8[:]) -> bool {
    // Validate in isolation. All record spans refer to offsets in the candidate arena.
    if pa.policy_revision == 9223372036854775807 { return false; }
    var next = PlatformAdmission { ttl_sec: pa.ttl_sec, max_revocation_age_us: pa.max_revocation_age_us, .. };
    if !admission_decode_policy_json(next, policy_json) { return false; }
    if pa.policy_writer != 0 {
        var encoded: u8[>..] = [];
        admission_serialize_policy_json(next, encoded);
        if !policy_publish(pa.policy_writer, pa.policy_revision + 1, encoded) { return false; }
    }
    admission_commit_policy(pa, next);
    pa.policy_revision++;
    return true;
}

fn admission_refresh_policy(pa: PlatformAdmission&) -> bool {
    if pa.policy_reader == 0 || policy_revision(pa.policy_reader) == pa.policy_revision { return true; }
    var encoded: u8[>..] = [];
    let revision = policy_read(pa.policy_reader, encoded);
    var next = PlatformAdmission { .. };
    if revision < 0 || !admission_decode_policy_json(next, encoded) { return false; }
    admission_commit_policy(pa, next);
    pa.policy_revision = revision;
    return true;
}

fn admission_commit_policy(pa: PlatformAdmission&, next: PlatformAdmission&) {
    pa.buf.clear();
    pa.buf.append(next.buf);
    pa.keys.clear();
    pa.keys.append(next.keys);
    pa.budgets.clear();
    pa.budgets.append(next.budgets);
    pa.revocation_synced_at_us = next.revocation_synced_at_us;
    pa.max_revocation_age_us = next.max_revocation_age_us;
    pa.ttl_sec = next.ttl_sec;
}

fn admission_decode_policy_json(pa: PlatformAdmission&, policy_json: const u8[:]) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(policy_json, doc, decoded);
    if !platform_object(root) || !platform_rpc_unique_fields(root,
        ["revocation_synced_at_us", "max_revocation_age_us", "ttl_sec", "keys", "budgets"]) { return false; }

    let rs, rsok = json::as_i64(json::member(root, "revocation_synced_at_us"));
    if json::member(root, "revocation_synced_at_us") && (!rsok || rs < 0) { return false; }
    if rsok { pa.revocation_synced_at_us = rs; }
    else { pa.revocation_synced_at_us = now_unix_us(); }
    let ma, maok = json::as_i64(json::member(root, "max_revocation_age_us"));
    if json::member(root, "max_revocation_age_us") && (!maok || ma < 0) { return false; }
    if maok { pa.max_revocation_age_us = ma; }
    let ttl, tok = json::as_i64(json::member(root, "ttl_sec"));
    if json::member(root, "ttl_sec") && (!tok || ttl <= 0 || ttl > 9223372036854775807 - now_unix_us() / 1000000) { return false; }
    if tok && ttl > 0 { pa.ttl_sec = ttl; }

    let keys_n = json::member(root, "keys");
    if !platform_array(keys_n) { return false; }
    if keys_n {
        var kc = keys_n.first;
        while kc {
            let id_s, id_ok = json::as_string(json::member(kc, "id"));
            let phc_s, phc_ok = json::as_string(json::member(kc, "phc_hash"));
            let ten_s, ten_sok = json::as_string(json::member(kc, "tenant"));
            let proj_s, proj_sok = json::as_string(json::member(kc, "project"));
            let env_s, env_sok = json::as_string(json::member(kc, "env"));
            let org_s, org_sok = json::as_string(json::member(kc, "org"));
            let pl_s, plok = json::as_string(json::member(kc, "plane"));
            let ops_s, opsok = json::as_string(json::member(kc, "allowed_ops"));
            let rev, revok = json::as_bool(json::member(kc, "revoked"));
            let exp, expok = json::as_i64(json::member(kc, "expires_at_us"));
            if !platform_object(kc) || !platform_rpc_unique_fields(kc,
                ["id", "phc_hash", "tenant", "project", "env", "org", "plane", "allowed_ops", "revoked", "expires_at_us"]) ||
                !id_ok || id_s.len == 0 || !phc_ok || phc_s.len == 0 ||
                !ten_sok || ten_s.len == 0 || !proj_sok || proj_s.len == 0 || !env_sok || env_s.len == 0 ||
                (json::member(kc, "org") && !org_sok) || (json::member(kc, "plane") && !plok) ||
                (json::member(kc, "allowed_ops") && !opsok) || (json::member(kc, "revoked") && !revok) ||
                (json::member(kc, "expires_at_us") && (!expok || exp < 0)) { return false; }
            for old in pa.keys {
                if bytes_eq(span_slice(pa.buf, old.id), id_s) { return false; }
            }
            pa.keys.push(KenseKeyRecord {
                id: arena_push(pa.buf, id_s),
                phc_hash: arena_push(pa.buf, phc_s),
                tenant: arena_push(pa.buf, ten_s),
                project: arena_push(pa.buf, proj_s),
                env_name: arena_push(pa.buf, env_s),
                org: arena_push(pa.buf, org_s),
                plane: arena_push(pa.buf, if plok { pl_s } else { "tenant" }),
                allowed_ops: arena_push(pa.buf, if opsok { ops_s } else { "*" }),
                revoked: rev,
                expires_at_us: exp,
            });
            kc .= kc.next;
        }
    }

    let b_n = json::member(root, "budgets");
    if b_n {
        if !platform_array(b_n) { return false; }
        var bc = b_n.first;
        while bc {
            let tier_s, tok1 = json::as_string(json::member(bc, "tier"));
            let scope_s, sok1 = json::as_string(json::member(bc, "scope"));
            let op_s, ook1 = json::as_string(json::member(bc, "operation"));
            let lim, limok = json::as_i64(json::member(bc, "limit_requests"));
            let used, usedok = json::as_i64(json::member(bc, "used_requests"));
            if !platform_object(bc) || !platform_rpc_unique_fields(bc,
                ["tier", "scope", "operation", "limit_requests", "used_requests"]) ||
                !tok1 || !(bytes_eq(tier_s, "tenant") || bytes_eq(tier_s, "project") || bytes_eq(tier_s, "env")) ||
                !sok1 || scope_s.len == 0 || !ook1 || op_s.len == 0 || !limok || lim < 0 ||
                (json::member(bc, "used_requests") && (!usedok || used < 0)) { return false; }
            for old in pa.budgets {
                if bytes_eq(span_slice(pa.buf, old.tier), tier_s) && bytes_eq(span_slice(pa.buf, old.scope), scope_s) &&
                    bytes_eq(span_slice(pa.buf, old.operation), op_s) { return false; }
            }
            pa.budgets.push(BudgetTierLimit {
                tier: arena_push(pa.buf, tier_s),
                scope: arena_push(pa.buf, scope_s),
                operation: arena_push(pa.buf, op_s),
                limit_requests: lim,
                used_requests: used,
            });
            bc .= bc.next;
        }
    }
    return true;
}

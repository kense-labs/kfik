namespace kgateway;

import std;
import json;
import os;

let PLATFORM_USAGE_SCHEMA = "kgateway.platform-usage.v1";
let PLATFORM_TERMINAL_RESERVATION: i64 = MANAGED_USAGE_RECORD_LINE_LIMIT;

root struct PlatformInvocation {
    audience: u8[>..] = [],
    subject: u8[>..] = [],
    tenant: u8[>..] = [],
    project: u8[>..] = [],
    environment: u8[>..] = [],
    org: u8[>..] = [],
    generation: u64 = 0,
    operation: u8[>..] = [],
    resource: u8[>..] = [],
    action: u8[>..] = [],
    method: u8[>..] = [],
    path: u8[>..] = [],
    query: u8[>..] = [],
    deployments: u8[>..] = [],
    model_aliases: u8[>..] = [],
    batch_targets: u8[>..] = [],
    batch_models: u8[>..] = [],
    vault_binding: u8[>..] = [],
    delegation_chain: u8[>..] = [],
    delegation_id: u8[>..] = [],
    delegation_expiry: i64 = 0,
    delegation_route: bool = false,
    cost: i64 = 1,
    request_id: u8[>..] = [],
    reservation_id: u8[>..] = [],
    trace_id: u8[>..] = [],
}

fn platform_has_grant(credential: json::Node&, operation: const u8[:], urn: const u8[:]) -> bool {
    let grants = json::member(json::member(credential, "grants"), operation);
    if !grants || !platform_array(grants) { return false; }
    var resource = grants.first;
    while resource {
        let value, _ = json::as_string(resource);
        if bytes_eq(value, urn) { return true; }
        resource .= resource.next;
    }
    return false;
}

fn platform_check_credential(cfg: GatewayConfig&, gateway_id: const u8[:], credential: json::Node&) -> i32 {
    platform_budget_enter();
    defer platform_budget_leave();
    if !platform_budget_available() { return 503; }
    var spent: u8[>..] = [];
    var last = RevocationUpdate { .. };
    var revoked: RevocationChange[>..] = [];
    let path = cfg_str(cfg, cfg.budget_state_file);
    if !revocation_read_ledger(path, gateway_id, spent, last, revoked) {
        platform_budget_disable();
        return 503;
    }
    let subject, _ = json::as_string(json::member(credential, "subject"));
    let generation, present = json::as_i64(json::member(credential, "generation"));
    if !present || generation <= 0 { return 503; }
    return platform_check_revocation(last, revoked, subject, generation as! u64, now_unix_us());
}

fn platform_write_claim_fields(out: u8[>..]&, value: PlatformInvocation&) {
    out.append(",\"sub\":");
    write_json_string(out, value.subject);
    out.append(",\"tenant\":");
    write_json_string(out, value.tenant);
    out.append(",\"project\":");
    write_json_string(out, value.project);
    out.append(",\"env\":");
    write_json_string(out, value.environment);
    out.append(",\"org\":");
    write_json_string(out, value.org);
    out.append(",\"plane\":\"tenant\",\"urn\":");
    write_json_string(out, value.resource);
    out.append(",\"operation\":");
    write_json_string(out, value.operation);
    if value.action.len > 0 {
        out.append(",\"action\":");
        write_json_string(out, value.action);
    }
    out.append(",\"method\":");
    write_json_string(out, value.method);
    out.append(",\"path\":");
    write_json_string(out, value.path);
    if value.query.len > 0 {
        out.append(",\"query\":");
        write_json_string(out, value.query);
    }
    out.append(",\"request_id\":");
    write_json_string(out, value.request_id);
    out.append(",\"trace_id\":");
    write_json_string(out, value.trace_id);
    out.append(",\"reservation_id\":");
    write_json_string(out, value.reservation_id);
}

fn platform_sign_invocation(
    signer: json::Node?, signing_key: const u8[:], request: PlatformInvocation&, out: u8[>..]&,
) -> bool {
    let issuer, _ = json::as_string(json::member(signer, "issuer"));
    let kid, _ = json::as_string(json::member(signer, "key_id"));
    var authorized_until: i64 = 0;
    if !valid_identifier(issuer) || !valid_identifier(kid) ||
        !platform_json_timestamp(json::member(signer, "authorized_until"), authorized_until) { return false; }
    let issued = now_unix_us() / 1000000;
    let delegated = request.delegation_expiry > 0;
    let expires = min(authorized_until / 1000000, if delegated { request.delegation_expiry } else { issued + 900 });
    if expires - issued < (if delegated { 1 } else { 300 }) { return false; }
    var header: u8[>..] = [];
    header.append("{\"typ\":\"JWT\",\"alg\":\"EdDSA\",\"kid\":");
    write_json_string(header, kid);
    header.push('}');
    var claims: u8[>..] = [];
    claims.append("{\"v\":1,\"iss\":");
    write_json_string(claims, issuer);
    claims.append(",\"iat\":");
    format(claims, issued);
    claims.append(",\"exp\":");
    format(claims, expires);
    claims.append(",\"aud\":");
    write_json_string(claims, request.audience);
    platform_write_claim_fields(claims, request);
    claims.append(",\"deployments\":[");
    claims.append(request.deployments);
    claims.push(']');
    if request.model_aliases.len > 0 {
        claims.append(",\"model_aliases\":{");
        claims.append(request.model_aliases);
        claims.push('}');
    }
    if request.batch_targets.len > 0 {
        claims.append(",\"batch\":{\"max_requests\":");
        format(claims, request.cost);
        claims.append(",\"targets\":{");
        claims.append(request.batch_targets);
        claims.append("}}");
    }
    if request.vault_binding.len > 0 {
        claims.append(",\"vault_binding\":");
        claims.append(request.vault_binding);
    }
    if delegated {
        claims.append(",\"delegation_chain\":");
        claims.append(request.delegation_chain);
        claims.append(",\"on_behalf_of\":");
        write_json_string(claims, request.subject);
    }
    claims.push('}');
    var bytes: u8[>..] = [];
    b64url_encode(header, bytes);
    bytes.push('.');
    b64url_encode(claims, bytes);
    var signature: u8[>..] = [];
    if !ed25519_sign_pem(signing_key, bytes, signature) { return false; }
    out.append(bytes);
    out.push('.');
    b64url_encode(signature, out);
    return true;
}

fn platform_usage_request_fields(invocation: PlatformInvocation&, payload: u8[>..]&) {
    payload.append(",\"request_id\":");
    write_json_string(payload, invocation.request_id);
    payload.append(",\"reservation_id\":");
    write_json_string(payload, invocation.reservation_id);
    payload.append(",\"trace_id\":");
    write_json_string(payload, invocation.trace_id);
    payload.append(",\"tenant\":");
    write_json_string(payload, invocation.tenant);
    payload.append(",\"project\":");
    write_json_string(payload, invocation.project);
    payload.append(",\"env\":");
    write_json_string(payload, invocation.environment);
    payload.append(",\"subject\":");
    write_json_string(payload, invocation.subject);
    payload.append(",\"operation\":");
    write_json_string(payload, invocation.operation);
    payload.append(",\"urn\":");
    write_json_string(payload, invocation.resource);
}

fn platform_usage_debit_fields(invocation: PlatformInvocation&, debit: PlatformBudgetReceipt&, payload: u8[>..]&) {
    platform_write_lease_ids(payload, debit);
    if invocation.action.len > 0 {
        payload.append(",\"action\":");
        write_json_string(payload, invocation.action);
    }
    if invocation.batch_models.len > 0 {
        payload.append(",\"reserved_requests\":");
        format(payload, invocation.cost);
        payload.append(",\"batch_models\":[");
        payload.append(invocation.batch_models);
        payload.push(']');
    }
}

// Reserve the right to close each started request in the same writer
// transaction as its durable start. An upload may acknowledge that start
// before the request returns, so this row must outlive spool compaction.
fn platform_pending_update(db: u64, gateway_id: const u8[:], request_id: const u8[:],
    request_fields: const u8[:], debit_fields: const u8[:], starting: bool, required: bool,
) -> bool {
    let stmt = stmt_prepare(db, if starting {
        "INSERT INTO platform_pending_usage(gateway,request,fields,debit) VALUES (?1,?2,?3,?4);"
    } else {
        "DELETE FROM platform_pending_usage WHERE gateway=?1 AND request=?2;"
    });
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    return stmt_bind_text(stmt, 1, gateway_id) && stmt_bind_text(stmt, 2, request_id) &&
        (!starting || (stmt_bind_text(stmt, 3, request_fields) && stmt_bind_text(stmt, 4, debit_fields))) &&
        stmt_step(stmt) == 0 && (!required || db_changes(db) == 1);
}

fn platform_pending_next(db: u64, gateway_id: const u8[:], request_id: u8[>..]&,
    fields: u8[>..]&, debit: u8[>..]&,
) -> i32 {
    let stmt = stmt_prepare(db, "SELECT request,fields,debit FROM platform_pending_usage WHERE gateway=?1 LIMIT 1;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, gateway_id) { return -1; }
    let status = stmt_step(stmt);
    if status != 1 { return status; }
    return if stmt_col_text(stmt, 0, request_id) && stmt_col_text(stmt, 1, fields) &&
        stmt_col_text(stmt, 2, debit) { 1 } else { -1 };
}

// A crash between file append and SQLite commit can leave a complete
// terminal at EOF. The writer refuses another append on offset mismatch.
// Recover that case before generating any missing terminals.
fn platform_reconcile_tails(db: u64, cfg: GatewayConfig&, gateway_id: const u8[:]) -> bool {
    let dir = cfg_str(cfg, cfg.usage_dir);
    var manifest = ManagedUsageManifest { .. };
    if !managed_usage_read_manifest(dir, gateway_id, manifest) { return false; }
    for epoch in manifest.epochs {
        var raw: u8[>..] = [];
        if read_private_state(managed_usage_path(dir, epoch.file), cfg.managed_usage_max_bytes, raw) != 1 ||
            raw.len == 0 || raw[raw.len - 1] != '\n' { return false; }
        var start = raw.len - 1;
        while start > 0 && raw[start - 1] != '\n' { start--; }
        if start == 0 { continue; }
        var doc: json::Node[>..] = []; var decoded: u8[>..] = [];
        let record, _ = json::parse(raw[start..raw.len - 1], doc, decoded);
        let encoded, ok = json::as_string(json::member(record, "payload_base64"));
        var payload: u8[>..] = [];
        if !ok || !b64_decode(encoded, payload) { return false; }
        var items: json::Node[>..] = []; var text: u8[>..] = [];
        let event, _ = json::parse(payload, items, text);
        let kind, _ = json::as_string(json::member(event, "kind"));
        if bytes_eq(kind, "request-terminal") {
            let parent, known = json::as_string(json::member(event, "billing_parent"));
            if !known || !platform_pending_update(db, gateway_id, parent, "", "", false, false) { return false; }
        }
    }
    return true;
}

fn platform_recover_usage(db: u64, cfg: GatewayConfig&) -> bool {
    var gateway_id: u8[>..] = [];
    if !snapshot_uuid(cfg_str(cfg, cfg.gateway_id), gateway_id) ||
        !db_exec(db, "CREATE TABLE IF NOT EXISTS platform_pending_usage(gateway TEXT NOT NULL,request TEXT NOT NULL,fields TEXT NOT NULL,debit TEXT NOT NULL,PRIMARY KEY(gateway,request));") {
        return false;
    }
    var checked = false;
    loop {
        var id: u8[>..] = []; var fields: u8[>..] = []; var debit: u8[>..] = [];
        let pending = platform_pending_next(db, gateway_id, id, fields, debit);
        if pending != 1 { return pending == 0; }
        if !checked {
            if !platform_reconcile_tails(db, cfg, gateway_id) { return false; }
            checked = true;
            continue;
        }
        // Never replay the operation or the debit. Its outcome after process
        // loss is unknown. The new epoch has no live byte reservation to release.
        if !platform_commit_usage(db, gateway_id, id, fields, debit, 0, "disconnected", 0, 0, true) { return false; }
    }
}

fn platform_commit_usage(db: u64, gateway_id: const u8[:], request_id: const u8[:],
    request_fields: const u8[:], debit_fields: const u8[:], charged_at: i64,
    outcome: const u8[:], status: i32, transferred: i64, recovering: bool = false,
) -> bool {
    var event_id: u8[>..] = [];
    let terminal = outcome.len > 0;
    if terminal {
        if !uuid_v4(event_id) { return false; }
    } else {
        event_id.append(request_id);
    }
    var payload: u8[>..] = [];
    payload.append("{\"schema\":");
    write_json_string(payload, PLATFORM_USAGE_SCHEMA);
    payload.append(",\"kind\":");
    write_json_string(payload, if terminal { "request-terminal" } else { "request-started" });
    payload.append(",\"event_id\":");
    write_json_string(payload, event_id);
    payload.append(request_fields);
    payload.append(",\"at\":");
    snapshot_write_time(payload, if terminal { now_unix_us() } else { charged_at });
    payload.append(debit_fields);
    if terminal {
        payload.append(",\"billing_parent\":");
        write_json_string(payload, request_id);
        payload.append(",\"status\":");
        if status >= 100 && status <= 599 { format(payload, status); }
        else { payload.append("null"); }
        payload.append(",\"outcome\":");
        write_json_string(payload, outcome);
        payload.append(",\"egress_bytes\":");
        format(payload, transferred);
    }
    payload.push('}');
    // The corresponding terminal adds status, outcome, byte count and parent.
    if !terminal && payload.len > 65536 - 256 { return false; }
    return managed_usage_write_events(db, gateway_id, event_id, payload, "", "",
        if recovering { 0 } else if terminal { -PLATFORM_TERMINAL_RESERVATION } else { PLATFORM_TERMINAL_RESERVATION },
        request_id, request_fields, debit_fields);
}

fn platform_write_usage(db: u64, gateway_id: const u8[:], invocation: PlatformInvocation&,
    debit: PlatformBudgetReceipt&, outcome: const u8[:], status: i32, transferred: i64,
) -> bool {
    var request_fields: u8[>..] = [];
    var debit_fields: u8[>..] = [];
    platform_usage_request_fields(invocation, request_fields);
    platform_usage_debit_fields(invocation, debit, debit_fields);
    return platform_commit_usage(db, gateway_id, invocation.request_id, request_fields, debit_fields,
        debit.charged_at, outcome, status, transferred);
}

fn platform_completion_outcome(disconnected: bool, status: i32) -> const u8[:] {
    return if disconnected { "disconnected" } else if status >= 200 && status < 400 { "succeeded" } else { "failed" };
}

fn platform_reject(
    client: Transport, capture: bool, req: HttpMessage&, response: HttpMessage&,
    status: i32, stats: GatewayRuntimeStats&, started: i64,
) -> bool {
    let detail: const u8[:] = if status == 401 { "Platform key is missing, invalid, or expired" }
        else if status == 403 { "Platform scope does not permit this resource" }
        else if status == 404 { "Platform operation is not registered" }
        else if status == 400 { "Invalid platform request" }
        else if status == 413 { "Platform request body is too large" }
        else if status == 415 { "Platform operation requires application/json" }
        else if status == 429 { "Platform request allowance is exhausted" }
        else { "Platform authorization or metering is unavailable" };
    var body: u8[>..] = [];
    body.append("{\"error\":");
    write_json_string(body, detail);
    body.push('}');
    stats.rejected_requests++;
    var sent: i32 = 0;
    return respond_edge_json_metric(client, capture, req.keep_alive, status, body, response, sent, stats, started);
}

fn platform_new_invocation(
    credential: json::Node&, operation: json::Node&, req: HttpMessage&,
    invocation: PlatformInvocation&,
) -> bool {
    let audience, _ = json::as_string(json::member(operation, "audience"));
    let operation_id, _ = json::as_string(json::member(operation, "operation"));
    let subject, _ = json::as_string(json::member(credential, "subject"));
    let tenant, _ = json::as_string(json::member(credential, "tenant"));
    let project, _ = json::as_string(json::member(credential, "project"));
    let environment, _ = json::as_string(json::member(credential, "env"));
    let org, _ = json::as_string(json::member(credential, "org"));
    let generation, generation_valid = json::as_i64(json::member(credential, "generation"));
    if !generation_valid || generation <= 0 { return false; }
    invocation.audience.append(audience);
    invocation.operation.append(operation_id);
    invocation.subject.append(subject);
    invocation.tenant.append(tenant);
    invocation.project.append(project);
    invocation.environment.append(environment);
    invocation.org.append(org);
    invocation.generation = generation as! u64;
    invocation.method.append(msg_str(req, req.method));
    invocation.path.append(msg_str(req, req.path));
    invocation.query.append(msg_str(req, req.query));
    var random: u8[>..] = [];
    if !uuid_v4(invocation.request_id) || !uuid_v4(invocation.reservation_id) || !random_bytes(16, random) {
        return false;
    }
    hex_encode(random, invocation.trace_id);
    return true;
}

fn platform_token_prefix(token: const u8[:]) -> const u8[:] {
    let dot = find_byte(token, '.');
    if dot <= 0 || dot > 128 || token.len - dot - 1 < 32 || token.len - dot - 1 > 256 { return ""; }
    let prefix = token[..dot];
    if !starts_with(prefix, "kense_") || !valid_identifier(prefix) { return ""; }
    for byte in token[dot + 1..] {
        if !is_ascii_alnum(byte) && byte != '-' && byte != '_' { return ""; }
    }
    return prefix;
}

fn platform_credential_for_token(
    credentials: json::Node?, token: const u8[:], delegated: bool, proof: PlatformDelegation&,
) -> json::Node? {
    if delegated { return platform_delegation_credential(credentials, proof); }
    let prefix = platform_token_prefix(token);
    if prefix.len == 0 { return null; }
    return json::member(credentials, prefix);
}

fn platform_dispatch(
    client: Transport, capture: bool, req: HttpMessage&, cfg: GatewayConfig&, router: RouterCfg&,
    balancer: BalancerPool&, mw: MiddlewareState&, pa: PlatformAdmission&, stats: GatewayRuntimeStats&,
    response: HttpMessage&, extra_resp: u8[>..]&, stream_id: u64, streamed: bool&,
    pool: UpstreamPool&, started: i64, h2_conn: H2Connection? = null, http1_relay: Http1Relay? = null,
) -> bool {
    if !managed_http_protocol_allowed(req) {
        return platform_reject(client, capture, req, response, 404, stats, started);
    }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let policy, _ = json::parse(cfg_str(cfg, cfg.platform_policy_json), doc, decoded);
    let operation = json::member(json::member(policy, "routes"), cfg_str(cfg, router.name));
    if !operation || !platform_request_matches(req, operation) {
        return platform_reject(client, capture, req, response, 404, stats, started);
    }
    let token = msg_single_bearer(req);
    let credentials = json::member(policy, "credentials");
    let delegated = starts_with(token, "kdel.");
    var proof = PlatformDelegation { .. };
    if delegated && !platform_delegation_verify(cfg, operation, token[5..], proof) {
        return platform_reject(client, capture, req, response, 401, stats, started);
    }
    let credential = platform_credential_for_token(credentials, token, delegated, proof);
    if !credential {
        return platform_reject(client, capture, req, response, 401, stats, started);
    }
    var id: u8[>..] = [];
    var expires: i64 = 0;
    if !snapshot_uuid(cfg_str(cfg, cfg.gateway_id), id) ||
        !platform_json_timestamp(json::member(policy, "expires_at"), expires) || expires <= now_unix_us() {
        return platform_reject(client, capture, req, response, 503, stats, started);
    }
    var credential_expiry: i64 = 0;
    if !platform_json_timestamp(json::member(credential, "expires_at"), credential_expiry) ||
        credential_expiry <= now_unix_us() {
        return platform_reject(client, capture, req, response, 401, stats, started);
    }
    let eligible = platform_check_credential(cfg, id, credential);
    if eligible != 200 {
        if eligible == 503 { write_stderr("kgateway: platform credential state is unavailable\n"); }
        return platform_reject(client, capture, req, response, eligible, stats, started);
    }
    if !delegated {
        let verifier, _ = json::as_string(json::member(credential, "verifier_hash"));
        var normalized: u8[>..] = [];
        if !normalize_inference_phc(verifier, normalized) {
            return platform_reject(client, capture, req, response, 503, stats, started);
        }
        let authenticated = verify_managed_inference_key(token, normalized);
        if authenticated != 1 {
            return platform_reject(client, capture, req, response, if authenticated < 0 { 503 } else { 401 }, stats, started);
        }
    }
    var invocation = PlatformInvocation { .. };
    if !platform_new_invocation(credential, operation, req, invocation) {
        return platform_reject(client, capture, req, response, 503, stats, started);
    }
    invocation.delegation_route = platform_delegation_route(operation);
    if delegated {
        if !platform_has_grant(credential, invocation.operation, proof.urn) {
            return platform_reject(client, capture, req, response, 403, stats, started);
        }
        invocation.trace_id.clear();
        invocation.trace_id.append(proof.trace_id);
        invocation.delegation_chain.append(proof.chain);
        invocation.delegation_id.append(proof.id);
        invocation.delegation_expiry = proof.expires;
    }
    let service = find_service_index(cfg, cfg_str(cfg, router.service));
    if service < 0 { return platform_reject(client, capture, req, response, 503, stats, started); }
    let resource = json::member(operation, "resource");
    let kind, _ = json::as_string(json::member(resource, "kind"));
    let rpc_policy = json::member(resource, "policy");
    let session_route = bytes_eq(kind, "mcp-session");
    let is_mcp = block {
        let protocol, _ = json::as_string(json::member(rpc_policy, "protocol"));
        bytes_eq(protocol, "mcp")
    };
    var rewritten: u8[>..] = [];
    var local: u8[>..] = [];
    if bytes_eq(kind, "rpc") {
        let authorized = platform_rpc_authorize(req, rpc_policy, credential, invocation, rewritten, local);
        if authorized != 200 { return platform_reject(client, capture, req, response, authorized, stats, started); }
    } else if !bytes_eq(kind, "model") {
        let urn, _ = json::as_string(json::member(resource, "urn"));
        invocation.resource.append(urn);
        if !valid_urn(invocation.resource) || !platform_has_grant(credential, invocation.operation, invocation.resource) {
            return platform_reject(client, capture, req, response, 403, stats, started);
        }
        if session_route {
            if !platform_rpc_origin_allowed(req, json::member(resource, "origins")) {
                return platform_reject(client, capture, req, response, 403, stats, started);
            }
            invocation.action.append(if bytes_eq(invocation.method, "GET") { "session/stream" } else { "session/end" });
        }
    }
    block {
        let resource_kind, _ = json::as_string(json::member(resource, "kind"));
        if bytes_eq(resource_kind, "model") || bytes_eq(resource_kind, "model-list") ||
            bytes_eq(resource_kind, "maas-asset") {
            let authorized = platform_model_authorize(req, operation, resource, credential, invocation, resource_kind);
            if authorized != 200 { return platform_reject(client, capture, req, response, authorized, stats, started); }
        }
    }
    if session_route || is_mcp {
        let session_status = platform_mcp_prepare(req, cfg, service, invocation, credential_expiry, session_route);
        if session_status != 200 { return platform_reject(client, capture, req, response, session_status, stats, started); }
    }
    if delegated && (!bytes_eq(proof.urn, invocation.resource) || !bytes_eq(proof.action, invocation.action)) {
        return platform_reject(client, capture, req, response, 403, stats, started);
    }
    // Dispatch has already admitted this request against its snapshot. A publication
    // governs later requests. Expiry and the live revocation ledger still apply here.
    if expires <= now_unix_us() || snapshot_generation_get() < 0 {
        write_stderr("kgateway: platform admission policy is unavailable before debit\n");
        return platform_reject(client, capture, req, response, 503, stats, started);
    }
    if credential_expiry <= now_unix_us() {
        return platform_reject(client, capture, req, response, 401, stats, started);
    }
    var debit = PlatformBudgetReceipt { .. };
    let charged = platform_budget_debit(cfg, id, credential, invocation.operation, json::member(policy, "leases"),
        invocation.cost, debit, mw.rl_db, invocation);
    if charged != 200 {
        if charged == 503 { write_stderr("kgateway: platform budget debit unavailable\n"); }
        return platform_reject(client, capture, req, response, charged, stats, started);
    }
    let audit, _ = json::as_bool(json::member(operation, "requires_audit_receipt"));
    if audit {
        let provider, _ = json::as_string(json::member(operation, "vault_provider"));
        if !platform_confirm_audit(cfg, id, invocation, debit, provider) {
            if !platform_write_usage(mw.rl_db, id, invocation, debit, "failed", 503, 0) {
                write_stderr("kgateway: platform terminal event unavailable\n");
                return platform_reject(client, capture, req, response, 503, stats, started);
            }
            return platform_reject(client, capture, req, response, 503, stats, started);
        }
    }
    let signed_at = now_unix_us();
    let active = if expires <= signed_at || credential_expiry <= signed_at || debit.starts_at > signed_at ||
        debit.expires_at <= signed_at || snapshot_generation_get() < 0 { 503 }
        else { platform_check_credential(cfg, id, credential) };
    var token_out: u8[>..] = [];
    if active != 200 ||
        !platform_sign_invocation(json::member(policy, "signer"), pa.signing_priv_pem, invocation, token_out) {
        let status = if active != 200 { active } else { 503 };
        if !platform_write_usage(mw.rl_db, id, invocation, debit, "failed", status, 0) {
            write_stderr("kgateway: platform terminal event unavailable\n");
            return platform_reject(client, capture, req, response, 503, stats, started);
        }
        return platform_reject(client, capture, req, response, status, stats, started);
    }
    if local.len > 0 {
        if !platform_write_usage(mw.rl_db, id, invocation, debit, "succeeded", 200, local.len) {
            write_stderr("kgateway: platform terminal event unavailable\n");
            return platform_reject(client, capture, req, response, 503, stats, started);
        }
        var sent: i32 = 0;
        return respond_edge_json_metric(client, capture, req.keep_alive, 200, local, response, sent, stats, started);
    }

    req.managed_platform_request = true;
    if rewritten.len > 0 {
        req.body = arena_push(req.buf, rewritten);
    }
    var headers: u8[>..] = [];
    headers.append("Authorization: Bearer ");
    headers.append(token_out);
    headers.append("\r\nX-Kense-Subject: ");
    headers.append(invocation.subject);
    headers.append("\r\nX-Kense-Plane: tenant\r\nX-Kense-Org: ");
    headers.append(invocation.org);
    headers.append("\r\nX-Request-Id: ");
    headers.append(invocation.request_id);
    headers.append("\r\nTraceparent: 00-");
    headers.append(invocation.trace_id);
    headers.push('-');
    headers.append(invocation.trace_id[16..]);
    headers.append("-01\r\n");
    if req.platform_mcp.upstream.len > 0 {
        headers.append("Mcp-Session-Id: ");
        headers.append(req.platform_mcp.upstream);
        headers.append("\r\n");
    }
    if h2_conn && h2_relay_has_capacity(h2_conn) {
        var request_fields: u8[>..] = [];
        var debit_fields: u8[>..] = [];
        platform_usage_request_fields(invocation, request_fields);
        platform_usage_debit_fields(invocation, debit, debit_fields);
        let state = h2_conn.state;
        let account = H2RequestAccounting { service: service, route: -1, start_us: started,
            concurrency_acquired: false, extra_headers: h2_store_request_bytes(state, extra_resp),
            platform: PlatformRelayAccounting {
                gateway_id: h2_store_request_bytes(state, id),
                request_id: h2_store_request_bytes(state, invocation.request_id),
                request_fields: h2_store_request_bytes(state, request_fields),
                debit_fields: h2_store_request_bytes(state, debit_fields),
            }, ..
        };
        if h2_start_http_exchange(h2_conn, service, account, req, invocation.path, headers, "",
            H2HttpRouteOptions { relay_http_body: false, .. }) { return true; }
        h2_relay_free_account(state, account);
    }
    if http1_relay && !capture && http1_start_upstream(http1_relay, client, req, service, invocation.path,
        headers, "", H2HttpRouteOptions { relay_http_body: false, .. }, false) {
        var request_fields: u8[>..] = [];
        var debit_fields: u8[>..] = [];
        platform_usage_request_fields(invocation, request_fields);
        platform_usage_debit_fields(invocation, debit, debit_fields);
        http1_relay.state.account.started = started;
        http1_relay.state.account.extra_headers = arena_push(http1_relay.metadata, extra_resp);
        http1_relay.state.account.platform = PlatformRelayAccounting {
            gateway_id: arena_push(http1_relay.metadata, id),
            request_id: arena_push(http1_relay.metadata, invocation.request_id),
            request_fields: arena_push(http1_relay.metadata, request_fields),
            debit_fields: arena_push(http1_relay.metadata, debit_fields),
        };
        return true;
    }
    var status: i32 = 0;
    var transferred: i64 = 0;
    var used_pool = false;
    var sse: u8[>..] = [];
    let keep = forward_request_impl_ex(cfg, balancer, service, req, invocation.path, headers,
        extra_resp, client, capture, response, status, transferred, stream_id, streamed, pool, "", sse, used_pool,
        false, h2_conn);
    let terminal_status = if status > 0 { status } else { response.status_code };
    let outcome = platform_completion_outcome(streamed && !response.sse_complete, terminal_status);
    if !platform_write_usage(mw.rl_db, id, invocation, debit, outcome, terminal_status, transferred) {
        write_stderr("kgateway: failed committing platform usage terminal\n");
    }
    stats.proxied_requests++;
    if used_pool { stats.upstream_pool_hits++; }
    stats_record_response(stats, terminal_status, now_unix_us() - started);
    return keep;
}

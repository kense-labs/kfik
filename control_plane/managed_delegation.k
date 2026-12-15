namespace kgateway;

import std;
import os;
import json;

let MANAGED_DELEGATION_PATH = "/v1/delegations/exchange";
let MANAGED_DELEGATION_LIFETIME: i64 = 240;

fn managed_delegation_key(config: json::Node?, config_path: const u8[:], out: u8[>..]&) -> bool {
    let exchange = json::member(config, "delegation");
    if !exchange { return true; }
    let name = managed_control_string(exchange, "signing_key_file");
    if name.len == 0 { return false; }
    var path: u8[>..] = [];
    witness_resolve_path(config_path, name, path);
    let size = stat_size(path, false);
    var public_key: u8[>..] = [];
    return size > 0 && size <= 4096 && read_file(path, out) && ed25519_pubkey_from_priv_pem(out, public_key);
}

fn managed_delegation_config_valid(config: json::Node?, key_available: bool) -> bool {
    let routes = json::member(config, "routes");
    if !routes || !platform_delegation_validate_graph(routes, key_available) { return false; }
    let clients = json::member(json::member(config, "delegation"), "client_token_env");
    var route = routes.first;
    while route {
        let accept = json::member(route, "accept_delegation");
        if accept {
            let _, valid = json::as_bool(accept);
            if !valid { return false; }
        }
        if platform_delegation_route(route) &&
            (!bytes_eq(managed_control_string(json::member(route, "resource"), "kind"), "rpc") ||
                !json::member(clients, managed_control_string(route, "audience"))) { return false; }
        route .= route.next;
    }
    return true;
}

fn managed_delegation_load(sql: const u8[:], db: u64, id: const u8[:], out: u8[>..]&) -> i32 {
    let stmt = stmt_prepare(db, sql);
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, id) { return 503; }
    let row = stmt_step(stmt);
    if row < 1 { return if row == 0 { 409 } else { 503 }; }
    return if stmt_col_text(stmt, 0, out) && stmt_step(stmt) == 0 { 200 } else { 503 };
}

fn managed_delegation_parent(
    db: u64, parent_id: const u8[:], require_witness: bool, raw: u8[>..]&, receipt: u8[>..]&,
) -> i32 {
    let stmt = stmt_prepare(db, str(
        "SELECT request, receipt FROM audit_admissions a WHERE id = ?1",
        " AND (?2 = 0 OR EXISTS(SELECT 1 FROM audit_witness_receipts w WHERE w.request_id = a.id));",
    ));
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, parent_id) || !stmt_bind_i64(stmt, 2, if require_witness { 1 } else { 0 }) { return 503; }
    let row = stmt_step(stmt);
    if row < 1 { return if row == 0 { 409 } else { 503 }; }
    return if stmt_col_text(stmt, 0, raw) && stmt_col_text(stmt, 1, receipt) && stmt_step(stmt) == 0 { 200 } else { 503 };
}

fn managed_delegation_parent_time(db: u64, tenant: const u8[:], sequence: i64, at: i64&) -> i32 {
    let stmt = stmt_prepare(db, "SELECT event FROM tenant_audit WHERE tenant = ?1 AND sequence = ?2;");
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, tenant) || !stmt_bind_i64(stmt, 2, sequence) { return 503; }
    let row = stmt_step(stmt);
    if row < 1 { return if row == 0 { 409 } else { 503 }; }
    var event: u8[>..] = [];
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    if !stmt_col_text(stmt, 0, event) || stmt_step(stmt) != 0 { return 503; }
    let parsed, _ = json::parse(event, doc, strings);
    return if platform_json_timestamp(json::member(parsed, "at"), at) { 200 } else { 503 };
}

fn managed_delegation_target_equal(a: json::Node?, b: json::Node?) -> bool {
    for field in ["operation", "action", "urn"] {
        if !bytes_eq(managed_control_string(a, field), managed_control_string(b, field)) { return false; }
    }
    return true;
}

fn managed_delegation_contains(targets: json::Node?, target: json::Node?) -> bool {
    if !targets || !platform_array(targets) { return false; }
    var candidate = targets.first;
    while candidate {
        if managed_delegation_target_equal(candidate, target) { return true; }
        candidate .= candidate.next;
    }
    return false;
}

fn managed_delegation_chain(prior: json::Node?, actor: const u8[:], audience: const u8[:], out: u8[>..]&) -> bool {
    if bytes_eq(actor, audience) { return false; }
    out.push('[');
    if prior {
        if !platform_array(prior) { return false; }
        var entry = prior.first;
        var depth = 0;
        while entry {
            let value, valid = json::as_string(entry);
            depth++;
            if !valid || depth >= 4 || bytes_eq(value, actor) || bytes_eq(value, audience) { return false; }
            write_json_string(out, value);
            out.push(',');
            entry .= entry.next;
        }
    }
    write_json_string(out, actor);
    out.push(']');
    return true;
}

fn managed_delegation_remaining(
    targets: json::Node&, prior: json::Node?, excluded: json::Node?, credential: json::Node&, out: u8[>..]&,
) {
    var items: u8[>..] = [];
    var item_spans: Span[>..] = [];
    var keys: u8[>..] = [];
    var key_spans: Span[>..] = [];
    var order: i64[>..] = [];
    var candidate = targets.first;
    while candidate {
        let operation = managed_control_string(candidate, "operation");
        let urn = managed_control_string(candidate, "urn");
        if !managed_delegation_target_equal(candidate, excluded) &&
            (!prior || managed_delegation_contains(prior, candidate)) && platform_has_grant(credential, operation, urn) {
            var target: u8[>..] = [];
            write_json_node(target, candidate, JsonStyle.Compact, 0);
            item_spans.push(arena_push(items, target));
            var key: u8[>..] = [];
            key.append(operation);
            key.push(0);
            key.append(managed_control_string(candidate, "action"));
            key.push(0);
            key.append(urn);
            key_spans.push(arena_push(keys, key));
            order.push(order.len);
        }
        candidate .= candidate.next;
    }
    for i in order.len {
        var position = i;
        while position > 0 {
            let left = order[position - 1];
            let right = order[position];
            if compare_bytes_lex(span_slice(keys, key_spans[left]), span_slice(keys, key_spans[right])) <= 0 { break; }
            order[position - 1] = right;
            order[position] = left;
            position--;
        }
    }
    out.push('[');
    for i in order.len {
        if i > 0 { out.push(','); }
        out.append(span_slice(items, item_spans[order[i]]));
    }
    out.push(']');
}

fn managed_delegation_reply(key: const u8[:], claims: const u8[:], expires: i64, out: u8[>..]&) -> bool {
    var signing_input: u8[>..] = [];
    b64url_encode("{\"alg\":\"EdDSA\",\"kid\":\"delegation-1\",\"typ\":\"kgateway-delegation\"}", signing_input);
    signing_input.push('.');
    b64url_encode(claims, signing_input);
    var signature: u8[>..] = [];
    if !ed25519_sign_pem(key, signing_input, signature) { return false; }
    out.append("{\"schema\":\"kgateway.delegation.v1\",\"access_token\":\"kdel.");
    out.append(signing_input);
    out.push('.');
    b64url_encode(signature, out);
    out.append("\",\"token_type\":\"Bearer\",\"expires_at\":");
    format(out, expires);
    out.push('}');
    return true;
}

fn managed_delegation_bind_target(stmt: u64, offset: i32, parent: const u8[:], target: json::Node?) -> bool {
    return stmt_bind_text(stmt, offset, parent) &&
        stmt_bind_text(stmt, offset + 1, managed_control_string(target, "operation")) &&
        stmt_bind_text(stmt, offset + 2, managed_control_string(target, "action")) &&
        stmt_bind_text(stmt, offset + 3, managed_control_string(target, "urn"));
}

fn managed_delegation_replay(
    db: u64, parent: const u8[:], target: json::Node?, generation: i64, now: i64, key: const u8[:], out: u8[>..]&,
) -> i32 {
    let stmt = stmt_prepare(db, "SELECT claims, used_request FROM delegation_grants WHERE parent = ?1 AND operation = ?2 AND action = ?3 AND urn = ?4;");
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !managed_delegation_bind_target(stmt, 1, parent, target) { return 503; }
    let row = stmt_step(stmt);
    if row < 1 { return if row == 0 { 0 } else { 503 }; }
    if !stmt_col_is_null(stmt, 1) { return 409; }
    var raw: u8[>..] = [];
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    if !stmt_col_text(stmt, 0, raw) || stmt_step(stmt) != 0 { return 503; }
    let claims, _ = json::parse(raw, doc, strings);
    let expiry, valid = json::as_i64(json::member(claims, "exp"));
    let issued, known = json::as_i64(json::member(claims, "generation"));
    if !valid || !known { return 503; }
    if issued != generation || expiry <= now { return 409; }
    return if managed_delegation_reply(key, raw, expiry, out) { 200 } else { 503 };
}

fn managed_delegation_json_field(out: u8[>..]&, key: const u8[:], value: json::Node?) {
    out.push(',');
    write_json_string(out, key);
    out.push(':');
    if value { write_json_node(out, value, JsonStyle.Compact, 0); }
    else { out.append("null"); }
}

fn managed_delegation_issue(
    db: u64, key: const u8[:], actor: const u8[:], parent: json::Node?, identity: json::Node&,
    target: json::Node?, destination: json::Node?, chain: const u8[:], remaining: const u8[:],
    now: i64, deadline: i64, out: u8[>..]&,
) -> i32 {
    var expires_at: i64 = 0;
    if !platform_json_timestamp(json::member(identity, "expires_at"), expires_at) { return 503; }
    let chain_deadline = min(deadline, expires_at) / 1000000;
    let issued = now / 1000000;
    let expiry = min(issued + 120, chain_deadline);
    if expiry <= issued { return 409; }
    let request_id = managed_control_string(parent, "request_id");
    var ticket_id: u8[>..] = [];
    if !uuid_v4(ticket_id) { return 503; }
    var raw: u8[>..] = [];
    raw.append("{\"v\":1,\"iss\":\"urn:plat:identity:delegation\",\"iat\":");
    format(raw, issued);
    raw.append(",\"exp\":");
    format(raw, expiry);
    raw.append(",\"chain_deadline\":");
    format(raw, chain_deadline);
    raw.append(",\"jti\":");
    write_json_string(raw, ticket_id);
    managed_delegation_json_field(raw, "parent_request_id", json::member(parent, "request_id"));
    managed_delegation_json_field(raw, "aud", json::member(destination, "audience"));
    managed_delegation_json_field(raw, "sub", json::member(parent, "subject"));
    for field in ["generation", "tenant", "project", "env", "org"] {
        managed_delegation_json_field(raw, field, json::member(identity, field));
    }
    managed_delegation_json_field(raw, "trace_id", json::member(parent, "trace_id"));
    for field in ["method", "path"] {
        managed_delegation_json_field(raw, field, json::member(destination, field));
    }
    for field in ["operation", "action", "urn"] {
        managed_delegation_json_field(raw, field, json::member(target, field));
    }
    raw.append(",\"chain\":");
    raw.append(chain);
    raw.append(",\"remaining\":");
    raw.append(remaining);
    raw.push('}');
    var claims: u8[>..] = [];
    if !canonicalize_json(raw, claims) { return 503; }
    let insert = stmt_prepare(db, "INSERT INTO delegation_grants VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL);");
    if insert == 0 { return 503; }
    defer stmt_finalize(insert);
    if !stmt_bind_text(insert, 1, ticket_id) || !managed_delegation_bind_target(insert, 2, request_id, target) ||
        !stmt_bind_text(insert, 6, claims) || stmt_step(insert) != 0 { return 503; }
    var fields: u8[>..] = [];
    managed_delegation_json_field(fields, "subject", json::member(parent, "subject"));
    managed_delegation_json_field(fields, "parent_request_id", json::member(parent, "request_id"));
    fields.append(",\"ticket_id\":");
    write_json_string(fields, ticket_id);
    managed_delegation_json_field(fields, "audience", json::member(destination, "audience"));
    managed_delegation_json_field(fields, "operation", json::member(target, "operation"));
    managed_delegation_json_field(fields, "protocol_action", json::member(target, "action"));
    managed_delegation_json_field(fields, "urn", json::member(target, "urn"));
    fields.append(",\"delegation_chain\":");
    fields.append(chain);
    var proof: u8[>..] = [];
    if !managed_control_actor_audit(db, managed_control_string(parent, "tenant"),
        "a2a.delegation-issued", actor, fields, now, proof) ||
        !managed_delegation_reply(key, claims, expiry, out) { return 503; }
    return 200;
}

fn managed_delegation_exchange(
    db: u64, key: const u8[:], actor: const u8[:], config: json::Node?, request: json::Node?, out: u8[>..]&,
) -> i32 {
    let parent_id = managed_control_string(request, "parent_request_id");
    let target = json::member(request, "target");
    var canonical_id: u8[>..] = [];
    if !json_exact_object_fields(request, ["parent_request_id", "target"]) ||
        !platform_delegation_target_valid(target) || !canonical_uuid_str(parent_id, canonical_id) ||
        !bytes_eq(parent_id, canonical_id) { return 400; }
    let now = now_unix_us();
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    var parent_raw: u8[>..] = [];
    var receipt_raw: u8[>..] = [];
    let loaded = managed_delegation_parent(db, parent_id, json::member(config, "audit_witness") != null,
        parent_raw, receipt_raw);
    if loaded != 200 { return loaded; }
    var parent_doc: json::Node[>..] = [];
    var parent_strings: u8[>..] = [];
    let parent, _ = json::parse(parent_raw, parent_doc, parent_strings);
    var receipt_doc: json::Node[>..] = [];
    var receipt_strings: u8[>..] = [];
    let receipt, _ = json::parse(receipt_raw, receipt_doc, receipt_strings);
    let sequence, sequenced = json::as_i64(json::member(receipt, "sequence"));
    if !parent || !sequenced || sequence <= 0 || !bytes_eq(managed_control_string(parent, "request_id"), parent_id) {
        return 503;
    }
    let source = managed_audit_route(config, managed_control_string(parent, "operation"));
    let targets = json::member(source, "delegate_to");
    let operation = managed_control_string(target, "operation");
    let urn = managed_control_string(target, "urn");
    let destination = managed_audit_route(config, operation);
    let audience = managed_control_string(destination, "audience");
    if !targets || !destination || !managed_delegation_contains(targets, target) ||
        !bytes_eq(managed_control_string(source, "audience"), actor) ||
        !bytes_eq(managed_control_string(parent, "audience"), actor) { return 409; }
    var recorded: i64 = 0;
    let recorded_status = managed_delegation_parent_time(db, managed_control_string(parent, "tenant"), sequence, recorded);
    if recorded_status != 200 { return recorded_status; }
    var deadline = recorded + MANAGED_DELEGATION_LIFETIME * 1000000;
    if recorded > now || deadline <= now { return 409; }

    var identity_raw: u8[>..] = [];
    let subject = managed_control_string(parent, "subject");
    let identity_status = managed_audit_load_credential(db, subject, now, identity_raw);
    if identity_status != 200 { return if identity_status == 400 { 409 } else { identity_status }; }
    var identity_doc: json::Node[>..] = [];
    var identity_strings: u8[>..] = [];
    let identity, _ = json::parse(identity_raw, identity_doc, identity_strings);
    if !identity { return 503; }
    for field in ["tenant", "project", "env"] {
        if !bytes_eq(managed_control_string(identity, field), managed_control_string(parent, field)) { return 409; }
    }
    let generation, active = json::as_i64(json::member(identity, "generation"));
    let original, original_valid = json::as_i64(json::member(parent, "credential_generation"));
    if !active || !original_valid || generation != original ||
        !platform_has_grant(identity, managed_control_string(parent, "operation"), managed_control_string(parent, "urn")) ||
        !platform_has_grant(identity, operation, urn) { return 409; }

    var prior_raw: u8[>..] = [];
    var prior_doc: json::Node[>..] = [];
    var prior_strings: u8[>..] = [];
    var prior: json::Node? = null;
    let previous_ticket = json::member(parent, "delegation_ticket");
    if previous_ticket {
        let ticket, _ = json::as_string(previous_ticket);
        let found = managed_delegation_load("SELECT claims FROM delegation_grants WHERE id = ?1;", db, ticket, prior_raw);
        if found != 200 { return found; }
        let parsed, _ = json::parse(prior_raw, prior_doc, prior_strings);
        prior .= parsed;
        let old_generation, known = json::as_i64(json::member(prior, "generation"));
        let old_deadline, valid = json::as_i64(json::member(prior, "chain_deadline"));
        if !known || old_generation != generation || !valid || old_deadline <= 0 ||
            old_deadline > MAX_SAFE_INT / 1000000 || !platform_array(json::member(prior, "chain")) ||
            !managed_delegation_contains(json::member(prior, "remaining"), target) { return 409; }
        deadline = min(deadline, old_deadline * 1000000);
    }
    var chain: u8[>..] = [];
    if !managed_delegation_chain(json::member(prior, "chain"), actor, audience, chain) { return 409; }
    var status = managed_delegation_replay(db, parent_id, target, generation, now / 1000000, key, out);
    if status == 0 {
        var remaining: u8[>..] = [];
        managed_delegation_remaining(targets, json::member(prior, "remaining"), target, identity, remaining);
        status = managed_delegation_issue(db, key, actor, parent, identity, target, destination, chain, remaining, now, deadline, out);
    }
    if status != 200 { return status; }
    if !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    return 200;
}

fn managed_delegation_http(t: Transport, req: HttpMessage&, cp: ControlPlaneRuntime&) -> bool {
    if cp.delegation_key.len == 0 { return managed_control_reply(t, req, 404, "{\"error\":\"unknown route\"}"); }
    var config_doc: json::Node[>..] = [];
    var config_strings: u8[>..] = [];
    let config, _ = json::parse(cp.config_json, config_doc, config_strings);
    let clients = json::member(json::member(config, "delegation"), "client_token_env");
    var actor: u8[>..] = [];
    if !managed_control_workload_actor(req, clients, actor) {
        return managed_control_reply(t, req, 401, "{\"error\":\"delegation workload credential required\"}");
    }
    if !managed_control_json_request(req) { return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID); }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let request, _ = json::parse(msg_str(req, req.body), doc, strings);
    var out: u8[>..] = [];
    let status = managed_delegation_exchange(cp.db, cp.delegation_key, actor, config, request, out);
    return managed_control_reply(t, req, status, if status == 200 { out[..] }
        else if status == 400 { MANAGED_CONTROL_INVALID }
        else if status == 409 { "{\"error\":\"delegation grant is unavailable\"}" }
        else { MANAGED_CONTROL_UNAVAILABLE });
}

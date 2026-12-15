namespace kgateway;

import std;
import json;

let CONTROL_AUDIT_FIELDS: const u8[:][15] = ["schema", "gateway_id", "request_id", "reservation_id", "lease_id",
    "subject", "tenant", "project", "env", "trace_id", "method", "path", "operation", "urn", "protocol_action"];

fn managed_audit_route(config: json::Node?, operation: const u8[:]) -> json::Node? {
    let routes = json::member(config, "routes");
    if !routes { return null; }
    var route = routes.first;
    while route {
        let name, _ = json::as_string(json::member(route, "operation"));
        if bytes_eq(name, operation) { return route; }
        route .= route.next;
    }
    return null;
}

fn managed_control_string(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let value, _ = json::as_string(json::member(node, key));
    return value;
}

fn managed_audit_target(route: json::Node?, event: json::Node?) -> bool {
    let target_path = managed_control_string(event, "path");
    let query = json::member(event, "query");
    let method = managed_control_string(event, "method");
    let route_path = managed_control_string(route, "path");
    if !bytes_eq(method, managed_control_string(route, "method")) || target_path.len == 0 { return false; }
    let kind = managed_control_string(json::member(route, "resource"), "kind");
    if !bytes_eq(kind, "maas-asset") { return !query && bytes_eq(target_path, route_path); }
    var request = HttpMessage { .. };
    request.method = arena_push(request.buf, method);
    request.path = arena_push(request.buf, target_path);
    if query {
        let value, valid = json::as_string(query);
        if !valid { return false; }
        request.target = arena_push(request.buf, str(target_path, "?", value));
        request.query = arena_push(request.buf, value);
    } else {
        request.target = arena_push(request.buf, target_path);
    }
    return platform_request_matches(request, route);
}

fn managed_audit_scope_count(config: json::Node?, event: json::Node?) -> i64 {
    let budgets = json::member(config, "budgets");
    if !budgets { return 0; }
    let tenant = managed_control_string(event, "tenant");
    let project = managed_control_string(event, "project");
    let environment = managed_control_string(event, "env");
    let operation = managed_control_string(event, "operation");
    var found = 0;
    var budget = budgets.first;
    while budget {
        let env = managed_control_string(budget, "env");
        if bytes_eq(tenant, managed_control_string(budget, "tenant")) &&
            bytes_eq(operation, managed_control_string(budget, "operation")) &&
            bytes_eq(project, managed_control_string(budget, "project")) &&
            (env.len == 0 || bytes_eq(env, environment)) { found++; }
        budget .= budget.next;
    }
    return found;
}

fn managed_audit_claim(
    db: u64, event: json::Node?, credential: json::Node?, route: json::Node?, now: i64, authority: u8[>..]&,
) -> i32 {
    let token = json::member(event, "delegation_ticket");
    if !token { return 200; }
    let accepts, _ = json::as_bool(json::member(route, "accept_delegation"));
    let ticket, _ = json::as_string(token);
    var canonical: u8[>..] = [];
    if !accepts || !canonical_uuid_str(ticket, canonical) || !bytes_eq(ticket, canonical) { return 400; }
    let stmt = stmt_prepare(db, "SELECT claims FROM delegation_grants WHERE id = ?1;");
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, ticket) { return 503; }
    let row = stmt_step(stmt);
    if row != 1 { return if row == 0 { 409 } else { 503 }; }
    var raw: u8[>..] = [];
    if !stmt_col_text(stmt, 0, raw) || stmt_step(stmt) != 0 { return 503; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let claims, _ = json::parse(raw, doc, strings);
    let expiry, valid = json::as_i64(json::member(claims, "exp"));
    let generation, known = json::as_i64(json::member(claims, "generation"));
    let active, active_known = json::as_i64(json::member(credential, "generation"));
    if !valid || expiry <= now / 1000000 || !known || !active_known || generation != active ||
        !bytes_eq(managed_control_string(claims, "sub"), managed_control_string(event, "subject")) ||
        !bytes_eq(managed_control_string(claims, "aud"), managed_control_string(route, "audience")) ||
        !bytes_eq(managed_control_string(claims, "action"), managed_control_string(event, "protocol_action")) {
        return 409;
    }
    for name in ["tenant", "project", "env", "trace_id", "method", "path", "operation", "urn"] {
        if !bytes_eq(managed_control_string(claims, name), managed_control_string(event, name)) { return 409; }
    }
    let chain = json::member(claims, "chain");
    if !chain || !platform_array(chain) { return 503; }
    let consume = stmt_prepare(db, "UPDATE delegation_grants SET used_request = ?1 WHERE id = ?2 AND used_request IS NULL;");
    if consume == 0 { return 503; }
    defer stmt_finalize(consume);
    if !stmt_bind_text(consume, 1, managed_control_string(event, "request_id")) ||
        !stmt_bind_text(consume, 2, ticket) || stmt_step(consume) != 0 { return 503; }
    if db_changes(db) != 1 { return 409; }
    authority.append(",\"parent_request_id\":");
    write_json_string(authority, managed_control_string(claims, "parent_request_id"));
    authority.append(",\"delegation_chain\":");
    write_json_node(authority, chain, JsonStyle.Compact, 0);
    authority.append(",\"on_behalf_of\":");
    write_json_string(authority, managed_control_string(claims, "sub"));
    return 200;
}

fn managed_audit_binding(
    db: u64, event: json::Node?, credential: json::Node?, route: json::Node?,
    provider: const u8[:], now: i64, reserve: bool, binding: u8[>..]&,
) -> i32 {
    if provider.len == 0 { return 200; }
    let tenant = managed_control_string(event, "tenant");
    let org = managed_control_string(credential, "org");
    let project = managed_control_string(event, "project");
    let environment = managed_control_string(event, "env");
    let audience = managed_control_string(route, "audience");
    var at: u8[>..] = [];
    format_rfc3339(now, at);
    let lookup = stmt_prepare(db, str(
        "SELECT secret_ref, version FROM vault_versions WHERE tenant = ?1 AND org = ?2 AND project = ?3",
        " AND env = ?4 AND provider = ?5 AND audience = ?6 AND state = 'active' AND expires_at > ?7;",
    ));
    if lookup == 0 { return 503; }
    defer stmt_finalize(lookup);
    if !stmt_bind_text(lookup, 1, tenant) || !stmt_bind_text(lookup, 2, org) || !stmt_bind_text(lookup, 3, project) ||
        !stmt_bind_text(lookup, 4, environment) || !stmt_bind_text(lookup, 5, provider) ||
        !stmt_bind_text(lookup, 6, audience) || !stmt_bind_text(lookup, 7, at) { return 503; }
    let row = stmt_step(lookup);
    if row != 1 { return if row == 0 { 409 } else { 503 }; }
    var reference: u8[>..] = [];
    let version = stmt_col_i64(lookup, 1);
    if !stmt_col_text(lookup, 0, reference) || !valid_secret_ref(reference) || version <= 0 ||
        version > MAX_SAFE_INT || stmt_step(lookup) != 0 { return 503; }

    if reserve {
        let purge = stmt_prepare(db, "DELETE FROM vault_admissions WHERE expires_at <= ?1;");
        if purge == 0 { return 503; }
        defer stmt_finalize(purge);
        if !stmt_bind_text(purge, 1, at) || stmt_step(purge) != 0 { return 503; }
        let row = stmt_prepare(db, "INSERT INTO vault_admissions VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11);");
        if row == 0 { return 503; }
        defer stmt_finalize(row);
        var expiry: u8[>..] = [];
        format_rfc3339(now + 240000000, expiry);
        if !stmt_bind_text(row, 1, managed_control_string(event, "request_id")) ||
            !stmt_bind_text(row, 2, managed_control_string(event, "subject")) ||
            !stmt_bind_text(row, 3, audience) || !stmt_bind_text(row, 4, tenant) ||
            !stmt_bind_text(row, 5, org) || !stmt_bind_text(row, 6, project) ||
            !stmt_bind_text(row, 7, environment) || !stmt_bind_text(row, 8, provider) ||
            !stmt_bind_text(row, 9, reference) || !stmt_bind_i64(row, 10, version) ||
            !stmt_bind_text(row, 11, expiry) || stmt_step(row) != 0 { return 503; }
    }
    binding.append("{\"secret_ref\":");
    write_json_string(binding, reference);
    binding.append(",\"version\":");
    format(binding, version);
    binding.push('}');
    return 200;
}

fn managed_audit_replay(db: u64, request_id: const u8[:], canonical: const u8[:], received: u8[>..]&) -> i32 {
    let lookup = stmt_prepare(db, "SELECT request, receipt FROM audit_admissions WHERE id = ?1;");
    if lookup == 0 { return 503; }
    defer stmt_finalize(lookup);
    if !stmt_bind_text(lookup, 1, request_id) { return 503; }
    let row = stmt_step(lookup);
    if row == 0 { return 0; }
    var original: u8[>..] = [];
    if row != 1 || !stmt_col_text(lookup, 0, original) { return 503; }
    if !bytes_eq(original, canonical) { return 400; }
    return if stmt_col_text(lookup, 1, received) { 200 } else { 503 };
}

fn managed_audit_load_credential(db: u64, subject: const u8[:], now: i64, raw: u8[>..]&) -> i32 {
    var at: u8[>..] = [];
    format_rfc3339(now, at);
    let entry = stmt_prepare(db, str(
        "SELECT c.entry FROM credentials c WHERE c.subject = ?1 AND c.expires_at > ?2",
        " AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.subject = c.subject);",
    ));
    if entry == 0 { return 503; }
    defer stmt_finalize(entry);
    if !stmt_bind_text(entry, 1, subject) || !stmt_bind_text(entry, 2, at) { return 503; }
    let row = stmt_step(entry);
    if row != 1 { return if row == 0 { 400 } else { 503 }; }
    return if stmt_col_text(entry, 0, raw) { 200 } else { 503 };
}

fn managed_audit_confirm(
    db: u64, config: json::Node?, replica: const u8[:], raw: const u8[:], receipt: u8[>..]&, tenant_out: u8[>..]&,
) -> i32 {
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let event, _ = json::parse(raw, doc, strings);
    var fields: const u8[:][>..] = [];
    fields.append(CONTROL_AUDIT_FIELDS);
    for field in ["query", "vault_provider", "audience", "credential_generation", "delegation_ticket", "scope_lease_ids"] {
        if json::member(event, field) { fields.push(field); }
    }
    if !event || !json_exact_object_fields(event, fields) ||
        (!bytes_eq(managed_control_string(event, "schema"), "kgateway.audit-admission.v1") &&
         !bytes_eq(managed_control_string(event, "schema"), "kfik.audit-admission.v1")) ||
        !bytes_eq(managed_control_string(event, "gateway_id"), replica) ||
        !witness_lower_hex(managed_control_string(event, "trace_id"), 32) { return 400; }
    for field in ["request_id", "reservation_id", "lease_id", "subject"] {
        let raw = managed_control_string(event, field);
        var id: u8[>..] = [];
        if !canonical_uuid_str(raw, id) || !bytes_eq(raw, id) { return 400; }
    }
    let operation = managed_control_string(event, "operation");
    let route = managed_audit_route(config, operation);
    let audit, _ = json::as_bool(json::member(route, "requires_audit_receipt"));
    let provider_field = json::member(event, "vault_provider");
    let provider = managed_control_string(event, "vault_provider");
    let delegated = platform_delegation_route(route);
    let generation, has_generation = json::as_i64(json::member(event, "credential_generation"));
    let audience = json::member(event, "audience");
    if !route || !audit || !managed_audit_target(route, event) ||
        !bytes_eq(provider, managed_control_string(route, "vault_provider")) ||
        (provider_field && !valid_identifier(provider)) ||
        (delegated && (!json::member(config, "delegation") || !has_generation ||
            !bytes_eq(managed_control_string(event, "audience"), managed_control_string(route, "audience")))) ||
        (!delegated && (audience || json::member(event, "credential_generation") ||
            json::member(event, "delegation_ticket"))) { return 400; }
    let tenant = managed_control_string(event, "tenant");
    let project = managed_control_string(event, "project");
    let environment = managed_control_string(event, "env");
    let subject = managed_control_string(event, "subject");
    let request_id = managed_control_string(event, "request_id");
    if !valid_identifier(tenant) || !valid_identifier(project) || !valid_identifier(environment) { return 400; }

    var canonical: u8[>..] = [];
    write_json_node(canonical, event, JsonStyle.Compact, 0);
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    var prior: u8[>..] = [];
    let replay = managed_audit_replay(db, request_id, canonical, prior);
    if replay > 200 { return replay; }
    if replay == 200 && provider.len == 0 {
        receipt.append(prior);
        tenant_out.append(tenant);
        return 200;
    }
    let now = now_unix_us();
    if replay == 0 {
        let lease = managed_control_usage_lease(db, replica, event, now, managed_audit_scope_count(config, event));
        if lease != 200 { return if lease == 409 { 400 } else { lease }; }
    }
    var credential: u8[>..] = [];
    let loaded = managed_audit_load_credential(db, subject, now, credential);
    if loaded != 200 { return loaded; }
    var credential_doc: json::Node[>..] = [];
    var credential_strings: u8[>..] = [];
    let key, _ = json::parse(credential, credential_doc, credential_strings);
    let active_generation, known_generation = json::as_i64(json::member(key, "generation"));
    if !key || !bytes_eq(tenant, managed_control_string(key, "tenant")) ||
        !bytes_eq(project, managed_control_string(key, "project")) || !bytes_eq(environment, managed_control_string(key, "env")) ||
        !platform_has_grant(key, operation, managed_control_string(event, "urn")) ||
        (delegated && (!known_generation || generation != active_generation)) { return 400; }
    var binding: u8[>..] = [];
    let binding_status = managed_audit_binding(db, event, key, route, provider, now, replay == 0, binding);
    if binding_status != 200 { return binding_status; }
    if replay == 200 {
        var prior_doc: json::Node[>..] = [];
        var prior_strings: u8[>..] = [];
        let saved, _ = json::parse(prior, prior_doc, prior_strings);
        let original = json::member(saved, "vault_binding");
        var canonical_binding: u8[>..] = [];
        if !original { return 409; }
        write_json_node(canonical_binding, original, JsonStyle.Compact, 0);
        if !bytes_eq(canonical_binding, binding) { return 409; }
        receipt.append(prior);
        tenant_out.append(tenant);
        return 200;
    }
    var authority: u8[>..] = [];
    let granted = managed_audit_claim(db, event, key, route, now, authority);
    if granted != 200 { return granted; }
    var payload: u8[>..] = [];
    payload.append("{\"action\":\"request.sensitive-admission\",\"actor\":");
    write_json_string(payload, replica);
    payload.append(",\"schema\":\"kfik.audit.v1\",\"at\":");
    snapshot_write_time(payload, now);
    var field = event.first;
    while field {
        if !bytes_eq(field.key, "schema") {
            payload.push(',');
            write_json_string(payload, field.key);
            payload.push(':');
            write_json_node(payload, field, JsonStyle.Compact, 0);
        }
        field .= field.next;
    }
    if binding.len > 0 {
        payload.append(",\"vault_binding\":");
        payload.append(binding);
    }
    payload.append(authority);
    payload.push('}');
    var sorted: u8[>..] = [];
    var sequence: i64 = 0;
    var digest: u8[>..] = [];
    if !canonicalize_json(payload, sorted) || !managed_control_audit_append(db, tenant, sorted, sequence, digest) { return 503; }

    var result: u8[>..] = [];
    result.append("{\"digest\":");
    write_json_string(result, digest);
    result.append(",\"gateway_id\":");
    write_json_string(result, replica);
    result.append(",\"request_id\":");
    write_json_string(result, request_id);
    result.append(",\"schema\":");
    write_json_string(result, if bytes_eq(managed_control_string(event, "schema"), "kfik.audit-admission.v1") {
        "kfik.audit-receipt.v1"
    } else { "kgateway.audit-receipt.v1" });
    result.append(",\"sequence\":");
    format(result, sequence);
    if binding.len > 0 {
        result.append(",\"vault_binding\":");
        result.append(binding);
    }
    result.push('}');
    let save = stmt_prepare(db, "INSERT INTO audit_admissions VALUES (?1, ?2, ?3);");
    if save == 0 { return 503; }
    defer stmt_finalize(save);
    if !stmt_bind_text(save, 1, request_id) || !stmt_bind_text(save, 2, canonical) ||
        !stmt_bind_text(save, 3, result) || stmt_step(save) != 0 || !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    receipt.append(result);
    tenant_out.append(tenant);
    return 200;
}

fn managed_audit_query(query: const u8[:], after: i64&, limit: i64&) -> bool {
    if query.len == 0 { return true; }
    var seen: i32 = 0;
    var offset = 0;
    loop {
        let separator = find_byte(query, '&', offset);
        let end = if separator < 0 { query.len } else { separator };
        let field = query[offset..end];
        let equal = find_byte(field, '=');
        if equal <= 0 { return false; }
        let key = field[..equal];
        let value, valid = parse_i64_slice(field[equal + 1..]);
        if !valid { return false; }
        if bytes_eq(key, "after") && (seen & 1) == 0 && value >= 0 && value < 9223372036854775807 {
            after = value;
            seen |= 1;
        } else if bytes_eq(key, "limit") && (seen & 2) == 0 && value >= 1 && value <= 256 {
            limit = value;
            seen |= 2;
        } else {
            return false;
        }
        if separator < 0 { return true; }
        offset = end + 1;
    }
    return false;
}

fn managed_audit_page(db: u64, tenant: const u8[:], after: i64, limit: i64, out: u8[>..]&) -> bool {
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    var read: u8[>..] = [];
    read.append("{\"action\":\"audit.read\",\"actor\":\"auditor\",\"after\":");
    format(read, after);
    read.append(",\"at\":");
    snapshot_write_time(read, now_unix_us());
    read.append(",\"schema\":\"kfik.audit.v1\"}");
    var sequence: i64 = 0;
    var digest: u8[>..] = [];
    if !managed_control_audit_append(db, tenant, read, sequence, digest) { return false; }
    let stmt = stmt_prepare(db,
        "SELECT sequence, previous, digest, event FROM tenant_audit WHERE tenant = ?1 AND sequence > ?2 ORDER BY sequence LIMIT ?3;");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, tenant) || !stmt_bind_i64(stmt, 2, after) ||
        !stmt_bind_i64(stmt, 3, limit) { return false; }
    var first = true;
    out.append("{\"events\":[");
    loop {
        let row = stmt_step(stmt);
        if row < 0 { return false; }
        if row == 0 { break; }
        var previous: u8[>..] = [];
        var row_digest: u8[>..] = [];
        var event: u8[>..] = [];
        if !stmt_col_text(stmt, 1, previous) || !stmt_col_text(stmt, 2, row_digest) ||
            !stmt_col_text(stmt, 3, event) { return false; }
        if !first { out.push(','); }
        first = false;
        out.append("{\"digest\":");
        write_json_string(out, row_digest);
        out.append(",\"event\":");
        out.append(event);
        out.append(",\"previous\":");
        write_json_string(out, previous);
        out.append(",\"sequence\":");
        format(out, stmt_col_i64(stmt, 0));
        out.push('}');
    }
    out.append("],\"read_receipt\":{\"digest\":");
    write_json_string(out, digest);
    out.append(",\"sequence\":");
    format(out, sequence);
    out.append("},\"schema\":\"kfik.audit.v1\",\"tenant\":");
    write_json_string(out, tenant);
    out.push('}');
    if !db_exec(db, "COMMIT;") { return false; }
    committed = true;
    return true;
}

fn managed_audit_http(t: Transport, req: HttpMessage&, cp: ControlPlaneRuntime&) -> bool {
    let method = msg_str(req, req.method);
    let path = msg_str(req, req.path);
    if bytes_eq(method, "GET") && starts_with(path, "/v1/audit/") {
        if cp.audit_token.len == 0 { return managed_control_reply(t, req, 404, "{\"error\":\"unknown route\"}"); }
        if !managed_control_bearer(req, cp.audit_token) {
            return managed_control_reply(t, req, 401, "{\"error\":\"auditor credential required\"}");
        }
        let tenant = path[10..];
        var after: i64 = 0;
        var limit: i64 = 128;
        if !valid_identifier(tenant) || !managed_audit_query(msg_str(req, req.query), after, limit) {
            return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID);
        }
        var out: u8[>..] = [];
        if !managed_audit_page(cp.db, tenant, after, limit, out) {
            return managed_control_reply(t, req, 503, MANAGED_CONTROL_UNAVAILABLE);
        }
        return managed_control_reply(t, req, 200, out);
    }
    if !bytes_eq(method, "POST") || !bytes_eq(path, "/v1/audit/admissions") ||
        find_byte(msg_str(req, req.target), '?') >= 0 { return managed_control_reply(t, req, 404, "{\"error\":\"unknown route\"}"); }
    var replica: u8[>..] = [];
    if !managed_control_producer(cp.config_json, req, replica) {
        return managed_control_reply(t, req, 401, "{\"error\":\"producer credential required\"}");
    }
    if !managed_control_json_request(req) { return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID); }
    var config_doc: json::Node[>..] = [];
    var config_strings: u8[>..] = [];
    let config, _ = json::parse(cp.config_json, config_doc, config_strings);
    var receipt: u8[>..] = [];
    var tenant: u8[>..] = [];
    let status = managed_audit_confirm(cp.db, config, replica, msg_str(req, req.body), receipt, tenant);
    if status != 200 {
        return managed_control_reply(t, req, status, if status == 400 { MANAGED_CONTROL_INVALID }
            else if status == 409 { "{\"error\":\"audit admission conflicts with durable state\"}" }
            else { MANAGED_CONTROL_UNAVAILABLE });
    }
    var witness = ManagedWitnessClient { .. };
    if !managed_witness_client_load(config, cp.config_path, witness) {
        return managed_control_reply(t, req, 503, "{\"error\":\"independent audit witness is unavailable\"}");
    }
    if witness.endpoint.len > 0 {
        var doc: json::Node[>..] = [];
        var strings: u8[>..] = [];
        let confirmation, _ = json::parse(receipt, doc, strings);
        let sequence, valid = json::as_i64(json::member(confirmation, "sequence"));
        if !valid || !managed_witness_confirm(cp.db, witness, tenant, sequence,
            managed_control_string(confirmation, "digest"), managed_control_string(confirmation, "request_id")) {
            return managed_control_reply(t, req, 503, "{\"error\":\"independent audit witness did not confirm the record\"}");
        }
    }
    return managed_control_reply(t, req, 200, receipt);
}

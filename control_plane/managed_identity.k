namespace kgateway;

import std;
import json;

let MANAGED_CONTROL_INVALID = "{\"error\":\"request does not match the API contract\"}";
let MANAGED_CONTROL_UNAVAILABLE = "{\"error\":\"durable state is unavailable\"}";

fn managed_control_token_valid(token: const u8[:]) -> bool {
    if token.len < 32 || token.len > 1024 { return false; }
    for byte in token {
        if byte <= ' ' || byte > '~' { return false; }
    }
    return true;
}

fn managed_control_add_token(
    field: json::Node?, token_bytes: u8[>..]&, tokens: Span[>..]&,
) -> bool {
    let name, valid = json::as_string(field);
    var token: u8[>..] = [];
    if !valid || name.len == 0 || !env(name, token) || !managed_control_token_valid(token) { return false; }
    for known in tokens {
        if ct_eq(span_slice(token_bytes, known), token) { return false; }
    }
    tokens.push(arena_push(token_bytes, token));
    return true;
}

fn managed_control_add_workloads(mapping: json::Node?, token_bytes: u8[>..]&, tokens: Span[>..]&) -> bool {
    if !mapping || !platform_object(mapping) { return false; }
    var entry = mapping.first;
    while entry {
        if !valid_identifier(entry.key) || !platform_rpc_unique_fields(mapping, [entry.key]) ||
            !managed_control_add_token(entry, token_bytes, tokens) { return false; }
        entry .= entry.next;
    }
    return true;
}

fn managed_control_tokens_valid(config: json::Node?) -> bool {
    let replicas = json::member(config, "replicas");
    if !replicas || !platform_array(replicas) || !replicas.first { return false; }
    var token_bytes: u8[>..] = [];
    var tokens: Span[>..] = [];
    var id_bytes: u8[>..] = [];
    var ids: Span[>..] = [];
    if !managed_control_add_token(json::member(config, "admin_token_env"), token_bytes, tokens) { return false; }
    for name in ["audit_token_env", "maas_release_token_env", "maas_usage_token_env", "vault_operator_token_env"] {
        let field = json::member(config, name);
        if field && !managed_control_add_token(field, token_bytes, tokens) { return false; }
    }
    let witness = json::member(config, "audit_witness");
    if witness && !managed_control_add_token(json::member(witness, "token_env"), token_bytes, tokens) { return false; }
    let consumers = json::member(config, "vault_consumers");
    let operator = json::member(config, "vault_operator_token_env");
    if consumers && (!managed_control_add_workloads(consumers, token_bytes, tokens) ||
        (consumers.first && !operator)) { return false; }
    let delegation = json::member(config, "delegation");
    if delegation && !managed_control_add_workloads(json::member(delegation, "client_token_env"), token_bytes, tokens) {
        return false;
    }
    let routes = json::member(config, "routes");
    if !routes || !platform_object(routes) { return false; }
    var route = routes.first;
    while route {
        let provider = json::member(route, "vault_provider");
        if provider {
            let name, valid = json::as_string(provider);
            let audited, typed = json::as_bool(json::member(route, "requires_audit_receipt"));
            let audience = managed_control_string(route, "audience");
            if !operator || !valid || !valid_identifier(name) || !typed || !audited ||
                bytes_eq(audience, "urn:plat:maas:kstack") || !json::member(consumers, audience) { return false; }
        }
        route .= route.next;
    }
    var replica = replicas.first;
    while replica {
        let raw_id, _ = json::as_string(json::member(replica, "id"));
        var id: u8[>..] = [];
        if !canonical_uuid_str(raw_id, id) || !bytes_eq(raw_id, id) { return false; }
        for known in ids {
            if bytes_eq(span_slice(id_bytes, known), id) { return false; }
        }
        ids.push(arena_push(id_bytes, id));
        for field in ["node_token_env", "usage_token_env"] {
            if !managed_control_add_token(json::member(replica, field), token_bytes, tokens) { return false; }
        }
        replica .= replica.next;
    }
    return true;
}

fn managed_control_registered_grants(routes: json::Node?, operation: const u8[:], out: u8[>..]&) -> bool {
    if !routes || !platform_object(routes) { return false; }
    var route = routes.first;
    while route {
        let name, _ = json::as_string(json::member(route, "operation"));
        if bytes_eq(name, operation) {
            var problem: u8[>..] = [];
            return registry_append_unique_sorted_urns(route, out, problem);
        }
        route .= route.next;
    }
    out.append("[]");
    return true;
}

fn managed_control_grants(
    config: const u8[:], grants: json::Node?, strict: bool, out: u8[>..]&,
) -> bool {
    if !grants || !platform_object(grants) || (strict && !grants.first) { return false; }
    var config_doc: json::Node[>..] = [];
    var config_decoded: u8[>..] = [];
    let root, _ = json::parse(config, config_doc, config_decoded);
    let routes = json::member(root, "routes");
    if !routes || !platform_object(routes) { return false; }
    var first = true;
    out.push('{');
    var grant = grants.first;
    while grant {
        if !platform_array(grant) || !grant.first || !platform_rpc_unique_fields(grants, [grant.key]) { return false; }
        var allowed: u8[>..] = [];
        if !managed_control_registered_grants(routes, grant.key, allowed) { return false; }
        var allowed_doc: json::Node[>..] = [];
        var allowed_decoded: u8[>..] = [];
        let candidates, _ = json::parse(allowed, allowed_doc, allowed_decoded);
        if !candidates { return false; }
        var selected: u8[>..] = [];
        var candidate = candidates.first;
        while candidate {
            let name, _ = json::as_string(candidate);
            var requested = grant.first;
            while requested {
                let urn, valid = json::as_string(requested);
                if !valid { return false; }
                if bytes_eq(name, urn) {
                    if selected.len > 0 { selected.push(','); }
                    write_json_string(selected, name);
                    break;
                }
                requested .= requested.next;
            }
            candidate .= candidate.next;
        }
        if strict {
            var requested = grant.first;
            while requested {
                let urn, valid = json::as_string(requested);
                if !valid { return false; }
                var candidate = candidates.first;
                var permitted = false;
                while candidate {
                    let name, _ = json::as_string(candidate);
                    if bytes_eq(name, urn) { permitted = true; break; }
                    candidate .= candidate.next;
                }
                if !permitted { return false; }
                requested .= requested.next;
            }
        }
        if selected.len > 0 {
            if !first { out.push(','); }
            first = false;
            write_json_string(out, grant.key);
            out.append(":[");
            out.append(selected);
            out.push(']');
        }
        grant .= grant.next;
    }
    out.push('}');
    return true;
}

fn managed_control_create_key(
    db: u64, config: const u8[:], raw: const u8[:], out: u8[>..]&,
) -> i32 {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let command, _ = json::parse(raw, doc, decoded);
    if !json_exact_object_fields(command, ["tenant", "project", "env", "org", "grants", "ttl_seconds"]) { return 400; }
    let tenant, _ = json::as_string(json::member(command, "tenant"));
    let project, _ = json::as_string(json::member(command, "project"));
    let environment, _ = json::as_string(json::member(command, "env"));
    let org, _ = json::as_string(json::member(command, "org"));
    let ttl, ttl_valid = json::as_i64(json::member(command, "ttl_seconds"));
    let grants = json::member(command, "grants");
    var checked_grants: u8[>..] = [];
    if !valid_identifier(tenant) || !valid_identifier(project) || !valid_identifier(environment) ||
        !valid_identifier(org) || !ttl_valid || ttl < 60 || ttl > 90 * 86400 ||
        !grants || !managed_control_grants(config, grants, true, checked_grants) { return 400; }

    var subject: u8[>..] = [];
    var prefix_random: u8[>..] = [];
    var secret: u8[>..] = [];
    if !uuid_v4(subject) || !random_bytes(12, prefix_random) || !random_bytes(32, secret) { return 503; }
    var prefix: u8[>..] = [];
    prefix.append("kense_");
    hex_encode(prefix_random, prefix);
    var token: u8[>..] = [];
    token.append(prefix);
    token.push('.');
    b64url_encode(secret, token);
    var verifier: u8[>..] = [];
    if !argon2id_hash(token, verifier) { return 503; }
    var expiry: u8[>..] = [];
    format_rfc3339(now_unix_us() + ttl * 1000000, expiry);
    var entry: u8[>..] = [];
    entry.append("{\"env\":");
    write_json_string(entry, environment);
    entry.append(",\"expires_at\":");
    write_json_string(entry, expiry);
    entry.append(",\"generation\":1,\"grants\":");
    write_json_node(entry, grants, JsonStyle.Compact, 0);
    entry.append(",\"org\":");
    write_json_string(entry, org);
    entry.append(",\"project\":");
    write_json_string(entry, project);
    entry.append(",\"subject\":");
    write_json_string(entry, subject);
    entry.append(",\"tenant\":");
    write_json_string(entry, tenant);
    entry.append(",\"verifier_hash\":");
    write_json_string(entry, verifier);
    entry.push('}');

    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let stmt = stmt_prepare(db, "INSERT INTO credentials VALUES (?1, ?2, ?3, ?4);");
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, subject) || !stmt_bind_text(stmt, 2, prefix) ||
        !stmt_bind_text(stmt, 3, entry) || !stmt_bind_text(stmt, 4, expiry) || stmt_step(stmt) != 0 ||
        !managed_control_key_audit(db, tenant, "key.created", subject) || !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    out.append("{\"expires_at\":");
    write_json_string(out, expiry);
    out.append(",\"key\":");
    write_json_string(out, token);
    out.append(",\"subject\":");
    write_json_string(out, subject);
    out.push('}');
    return 201;
}

fn managed_control_revoke_key(db: u64, subject: const u8[:], out: u8[>..]&) -> i32 {
    var canonical: u8[>..] = [];
    if !canonical_uuid_str(subject, canonical) || !bytes_eq(canonical, subject) { return 400; }
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let lookup = stmt_prepare(db, "SELECT entry FROM credentials WHERE subject = ?1;");
    if lookup == 0 { return 503; }
    defer stmt_finalize(lookup);
    var entry: u8[>..] = [];
    if !stmt_bind_text(lookup, 1, subject) { return 503; }
    let retrieved = stmt_step(lookup);
    if retrieved == 0 { return 404; }
    if retrieved != 1 || !stmt_col_text(lookup, 0, entry) || stmt_step(lookup) != 0 { return 503; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let stored, _ = json::parse(entry, doc, decoded);
    let tenant, _ = json::as_string(json::member(stored, "tenant"));
    let generation, valid = json::as_i64(json::member(stored, "generation"));
    if !valid || generation <= 0 || !valid_identifier(tenant) { return 503; }
    let update = stmt_prepare(db, "INSERT OR IGNORE INTO revocations (subject, generation) VALUES (?1, ?2);");
    if update == 0 { return 503; }
    defer stmt_finalize(update);
    if !stmt_bind_text(update, 1, subject) || !stmt_bind_i64(update, 2, generation) || stmt_step(update) != 0 ||
        (db_changes(db) > 0 && !managed_control_key_audit(db, tenant, "key.revoked", subject)) ||
        !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    out.append("{\"revoked\":true,\"subject\":");
    write_json_string(out, subject);
    out.push('}');
    return 200;
}

fn managed_control_bearer(req: HttpMessage&, expected: const u8[:]) -> bool {
    if expected.len == 0 { return false; }
    let value, exists, unique = msg_unique_header(req, "Authorization");
    return exists && unique && starts_with(value, "Bearer ") && ct_eq(value[7..], expected);
}

fn managed_control_workload_actor(req: HttpMessage&, mapping: json::Node?, out: u8[>..]&) -> bool {
    if !mapping || !platform_object(mapping) { return false; }
    var entry = mapping.first;
    while entry {
        let name, valid = json::as_string(entry);
        var token: u8[>..] = [];
        if valid && env(name, token) && managed_control_bearer(req, token) {
            out.append(entry.key);
            return true;
        }
        entry .= entry.next;
    }
    return false;
}

fn managed_control_json_request(req: HttpMessage&) -> bool {
    let _, has_length, unique = msg_unique_header(req, "Content-Length");
    let _, has_transfer = msg_header(req, "Transfer-Encoding");
    return has_length && unique && !has_transfer && req.body.len > 0 &&
        req.body.len <= 8 * 1024 * 1024 && req.content_length == req.body.len;
}

fn managed_control_dispatch(t: Transport, req: HttpMessage&, cp: ControlPlaneRuntime&) -> bool {
    let method = msg_str(req, req.method);
    let path = msg_str(req, req.path);
    if bytes_eq(path, "/v1/releases/maas") || starts_with(path, "/v1/releases/maas/") {
        return managed_release_http(t, req, cp);
    }
    if starts_with(path, "/v1/audit/") { return managed_audit_http(t, req, cp); }
    if find_byte(msg_str(req, req.target), '?') >= 0 {
        return managed_control_reply(t, req, 404, "{\"error\":\"unknown route\"}");
    }
    if bytes_eq(method, "GET") && bytes_eq(path, "/healthz") {
        return managed_control_reply(t, req, 200, "{\"ok\":true}");
    }
    if bytes_eq(method, "POST") && bytes_eq(path, "/v1/maas-usage") {
        return managed_maas_usage_http(t, req, cp);
    }
    let vault_prefix = "/v1/api/__local/vault/";
    if bytes_eq(method, "POST") && starts_with(path, vault_prefix) {
        return managed_vault_http(t, req, cp, path[vault_prefix.len..]);
    }
    if bytes_eq(method, "POST") && bytes_eq(path, MANAGED_DELEGATION_PATH) {
        return managed_delegation_http(t, req, cp);
    }
    if bytes_eq(method, "POST") && bytes_eq(path, "/v1/usage") {
        var replica: u8[>..] = [];
        if !managed_control_producer(cp.config_json, req, replica) {
            return managed_control_reply(t, req, 401, "{\"error\":\"producer credential required\"}");
        }
        if !managed_control_json_request(req) {
            return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID);
        }
        var result: u8[>..] = [];
        let status = managed_control_ingest_usage(cp.db, replica, msg_str(req, req.body), result);
        return managed_control_reply(t, req, status, if status == 200 { result[..] }
            else if status == 400 { MANAGED_CONTROL_INVALID }
            else if status == 409 { "{\"error\":\"usage cursor, lease, or event conflicts with durable state\"}" }
            else { MANAGED_CONTROL_UNAVAILABLE });
    }
    let create = bytes_eq(method, "POST") && bytes_eq(path, "/v1/keys");
    let revoke = bytes_eq(method, "DELETE") && starts_with(path, "/v1/keys/");
    let registry = bytes_eq(method, "GET") && bytes_eq(path, "/v1/registry/openapi.json");
    if !(create || revoke || registry) {
        return managed_control_reply(t, req, 404, "{\"error\":\"unknown route\"}");
    }
    if !managed_control_bearer(req, cp.admin_token) {
        return managed_control_reply(t, req, 401, "{\"error\":\"operator credential required\"}");
    }
    if registry { return managed_control_reply(t, req, 200, cp.openapi_cache); }
    var out: u8[>..] = [];
    var status: i32 = 400;
    if create {
        if managed_control_json_request(req) {
            status = managed_control_create_key(cp.db, cp.config_json, msg_str(req, req.body), out);
        }
    } else {
        status = managed_control_revoke_key(cp.db, path[9..], out);
    }
    if status == 400 { out.append(MANAGED_CONTROL_INVALID); }
    else if status == 404 { out.append("{\"error\":\"unknown subject\"}"); }
    else if status == 503 { out.append(MANAGED_CONTROL_UNAVAILABLE); }
    return managed_control_reply(t, req, status, out);
}

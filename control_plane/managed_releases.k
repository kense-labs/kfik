namespace kgateway;

import std;
import json;

let RELEASE_BOOTSTRAP = "{\"action\":\"bootstrap\"}";

root struct ManagedReleaseRecord {
    revision: i64 = 0,
    targets: u8[>..] = [],
    tenants: u8[>..] = [],
    change: u8[>..] = [],
}

root struct ManagedReleaseUpdate {
    alias: u8[>..] = [],
    tenant: u8[>..] = [],
    candidate: u8[>..] = [],
    source_revision: i64 = -1,
}

fn managed_release_registered(route: json::Node?) -> json::Node? {
    let audience, _ = json::as_string(json::member(route, "audience"));
    if !bytes_eq(audience, PLATFORM_MAAS_AUDIENCE) { return null; }
    return json::member(json::member(route, "resource"), "targets");
}

fn managed_release_bootstrap(routes: json::Node?, record: ManagedReleaseRecord&) -> bool {
    if !routes { return false; }
    record.targets.push('{');
    var first = true;
    var route = routes.first;
    while route {
        let registered = managed_release_registered(route);
        if registered {
            if !platform_validate_targets(registered, null) { return false; }
            if !first { record.targets.push(','); }
            first = false;
            write_json_string(record.targets, route.key);
            record.targets.push(':');
            write_json_node(record.targets, registered, JsonStyle.Compact, 0);
        }
        route .= route.next;
    }
    record.targets.push('}');
    record.tenants.append("{}");
    record.change.append(RELEASE_BOOTSTRAP);
    return true;
}

fn managed_release_load(
    db: u64, routes: json::Node?, wanted: i64, record: ManagedReleaseRecord&,
) -> i32 {
    let suffix = if wanted >= 0 { " WHERE r.revision = ?1;" } else { " ORDER BY r.revision DESC LIMIT 1;" };
    let stmt = stmt_prepare(db, str(
        "SELECT r.revision, r.targets, COALESCE(t.targets, '{}'), r.change",
        " FROM maas_releases r LEFT JOIN maas_release_tenants t ON t.revision = r.revision", suffix,
    ));
    if stmt == 0 { return 503; }
    defer stmt_finalize(stmt);
    if wanted >= 0 && !stmt_bind_i64(stmt, 1, wanted) { return 503; }
    let row = stmt_step(stmt);
    if row < 0 { return 503; }
    if row == 1 {
        record.revision = stmt_col_i64(stmt, 0);
        if record.revision < 0 || record.revision > MAX_SAFE_INT || !stmt_col_text(stmt, 1, record.targets) ||
            !stmt_col_text(stmt, 2, record.tenants) || !stmt_col_text(stmt, 3, record.change) ||
            stmt_step(stmt) != 0 { return 503; }
        return 200;
    }
    if wanted > 0 { return 409; }
    if wanted == 0 {
        let any = stmt_prepare(db, "SELECT 1 FROM maas_releases LIMIT 1;");
        if any == 0 { return 503; }
        defer stmt_finalize(any);
        let exists = stmt_step(any);
        if exists != 0 { return if exists == 1 { 409 } else { 503 }; }
    }
    return if managed_release_bootstrap(routes, record) { 200 } else { 503 };
}

fn managed_release_member(out: u8[>..]&, key: const u8[:], value: const u8[:], first: bool&) {
    if !first { out.push(','); }
    first = false;
    write_json_string(out, key);
    out.push(':');
    out.append(value);
}

fn managed_release_tenant_targets(
    registered: json::Node&, old: json::Node?, prior: json::Node?, change: ManagedReleaseUpdate&,
    applies: bool, out: u8[>..]&,
) -> bool {
    var first_tenant = true;
    out.push('{');
    if old {
        if !platform_object(old) { return false; }
        var tenant = old.first;
        while tenant {
            if !valid_identifier(tenant.key) { return false; }
            if !applies || !bytes_eq(tenant.key, change.tenant) {
                var aliases: u8[>..] = [];
                var first_alias = true;
                aliases.push('{');
                var field = tenant.first;
                while field {
                    if json::member(registered, field.key) {
                        var raw: u8[>..] = [];
                        write_json_node(raw, field, JsonStyle.Compact, 0);
                        managed_release_member(aliases, field.key, raw, first_alias);
                    }
                    field .= field.next;
                }
                aliases.push('}');
                if !first_alias { managed_release_member(out, tenant.key, aliases, first_tenant); }
            }
            tenant .= tenant.next;
        }
    }
    if applies {
        var aliases: u8[>..] = [];
        aliases.push('{');
        var first_alias = true;
        let saved = json::member(old, change.tenant);
        if saved {
            var field = saved.first;
            while field {
                if !bytes_eq(field.key, change.alias) && json::member(registered, field.key) {
                    var raw: u8[>..] = [];
                    write_json_node(raw, field, JsonStyle.Compact, 0);
                    managed_release_member(aliases, field.key, raw, first_alias);
                }
                field .= field.next;
            }
        }
        if change.source_revision < 0 {
            managed_release_member(aliases, change.alias, change.candidate, first_alias);
        } else {
            let previous = json::member(json::member(prior, change.tenant), change.alias);
            if previous {
                var raw: u8[>..] = [];
                write_json_node(raw, previous, JsonStyle.Compact, 0);
                managed_release_member(aliases, change.alias, raw, first_alias);
            }
        }
        aliases.push('}');
        if !first_alias { managed_release_member(out, change.tenant, aliases, first_tenant); }
    }
    out.push('}');
    return true;
}

fn managed_release_effective(
    routes: json::Node?, current: ManagedReleaseRecord&, prior: ManagedReleaseRecord&, update: ManagedReleaseUpdate&,
    result: ManagedReleaseRecord&,
) -> i32 {
    if !routes { return 503; }
    var target_doc: json::Node[>..] = [];
    var target_dec: u8[>..] = [];
    var tenants_doc: json::Node[>..] = [];
    var tenants_dec: u8[>..] = [];
    let targets, _ = json::parse(current.targets, target_doc, target_dec);
    let tenants, _ = json::parse(current.tenants, tenants_doc, tenants_dec);
    if !platform_object(targets) || !platform_object(tenants) { return 503; }
    var prior_target_doc: json::Node[>..] = [];
    var prior_target_dec: u8[>..] = [];
    var prior_scope_doc: json::Node[>..] = [];
    var prior_scope_dec: u8[>..] = [];
    let prior_targets, _ = json::parse(prior.targets, prior_target_doc, prior_target_dec);
    let prior_scopes, _ = json::parse(prior.tenants, prior_scope_doc, prior_scope_dec);
    var first_default = true;
    var first_scope = true;
    var found = false;
    var route = routes.first;
    result.targets.push('{');
    result.tenants.push('{');
    while route {
        let registered = managed_release_registered(route);
        if registered {
            let applies = update.alias.len > 0 && json::member(registered, update.alias);
            if applies { found = true; }
            var effective: u8[>..] = [];
            effective.push('{');
            var first_alias = true;
            let existing = json::member(targets, route.key);
            var alias = registered.first;
            while alias {
                var releases: u8[>..] = [];
                if applies && update.tenant.len == 0 && bytes_eq(alias.key, update.alias) {
                    if update.source_revision >= 0 {
                        let replacement = json::member(json::member(prior_targets, route.key), alias.key);
                        if !replacement { return 409; }
                        write_json_node(releases, replacement, JsonStyle.Compact, 0);
                    } else {
                        releases.append(update.candidate);
                    }
                } else {
                    let saved = json::member(existing, alias.key);
                    if saved { write_json_node(releases, saved, JsonStyle.Compact, 0); }
                    else { write_json_node(releases, alias, JsonStyle.Compact, 0); }
                }
                managed_release_member(effective, alias.key, releases, first_alias);
                alias .= alias.next;
            }
            effective.push('}');
            var scoped: u8[>..] = [];
            if !managed_release_tenant_targets(registered, json::member(tenants, route.key),
                json::member(prior_scopes, route.key), update, applies && update.tenant.len > 0, scoped) { return 503; }
            var check_targets: json::Node[>..] = [];
            var check_target_strings: u8[>..] = [];
            var check_scopes: json::Node[>..] = [];
            var check_scope_strings: u8[>..] = [];
            let absolute, _ = json::parse(effective, check_targets, check_target_strings);
            let overrides, _ = json::parse(scoped, check_scopes, check_scope_strings);
            if !overrides || !platform_validate_targets(absolute, null) { return 400; }
            var tenant = overrides.first;
            var count = 0;
            while tenant {
                if count == 64 || !platform_validate_targets(absolute, tenant) { return 400; }
                count++;
                tenant .= tenant.next;
            }
            managed_release_member(result.targets, route.key, effective, first_default);
            if count > 0 { managed_release_member(result.tenants, route.key, scoped, first_scope); }
        }
        route .= route.next;
    }
    result.targets.push('}');
    result.tenants.push('}');
    return if update.alias.len > 0 && !found { 400 } else { 200 };
}

fn managed_release_response(record: ManagedReleaseRecord&, out: u8[>..]&) {
    out.append("{\"change\":");
    out.append(record.change);
    out.append(",\"revision\":");
    format(out, record.revision);
    out.push('}');
}

fn managed_release_insert(db: u64, record: ManagedReleaseRecord&) -> bool {
    let stmt = stmt_prepare(db, "INSERT INTO maas_releases VALUES (?1, ?2, ?3);");
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if !stmt_bind_i64(stmt, 1, record.revision) || !stmt_bind_text(stmt, 2, record.targets) ||
        !stmt_bind_text(stmt, 3, record.change) || stmt_step(stmt) != 0 { return false; }
    if bytes_eq(record.tenants, "{}") { return true; }
    let scoped = stmt_prepare(db, "INSERT INTO maas_release_tenants VALUES (?1, ?2);");
    if scoped == 0 { return false; }
    defer stmt_finalize(scoped);
    return stmt_bind_i64(scoped, 1, record.revision) && stmt_bind_text(scoped, 2, record.tenants) &&
        stmt_step(scoped) == 0;
}

fn managed_release_actions(
    db: u64, previous: i64, result: ManagedReleaseRecord&, update: ManagedReleaseUpdate&,
) -> bool {
    let rollback = update.source_revision >= 0;
    let action = if rollback { "rollback" } else { "publish" };
    let event_action = str("maas.release.", action);
    var at: u8[>..] = [];
    format_rfc3339(now_unix_us(), at);
    result.change.append("{\"action\":");
    write_json_string(result.change, action);
    result.change.append(",\"actor\":\"operator\",\"alias\":");
    write_json_string(result.change, update.alias);
    result.change.append(",\"at\":");
    write_json_string(result.change, at);
    result.change.append(",\"previous_revision\":");
    format(result.change, previous);
    if rollback {
        result.change.append(",\"source_revision\":");
        format(result.change, update.source_revision);
    }
    if update.tenant.len > 0 {
        result.change.append(",\"tenant\":");
        write_json_string(result.change, update.tenant);
    }
    result.change.push('}');

    if update.tenant.len > 0 {
        var event: u8[>..] = [];
        event.append("{\"action\":");
        write_json_string(event, event_action);
        event.append(",\"actor\":\"operator\",\"alias\":");
        write_json_string(event, update.alias);
        event.append(",\"at\":");
        write_json_string(event, at);
        event.append(",\"previous_revision\":");
        format(event, previous);
        event.append(",\"revision\":");
        format(event, result.revision);
        event.append(",\"schema\":\"kfik.audit.v1\"");
        if rollback {
            event.append(",\"source_revision\":");
            format(event, update.source_revision);
        }
        event.append(",\"tenant\":");
        write_json_string(event, update.tenant);
        event.push('}');
        var sequence: i64 = 0;
        var digest: u8[>..] = [];
        if !managed_control_audit_append(db, update.tenant, event, sequence, digest) { return false; }
    }
    let audit = stmt_prepare(db, "INSERT INTO audit (action, subject, at) VALUES (?1, ?2, ?3);");
    if audit == 0 { return false; }
    defer stmt_finalize(audit);
    return stmt_bind_text(audit, 1, event_action) && stmt_bind_text(audit, 2, str(result.revision)) &&
        stmt_bind_text(audit, 3, at) && stmt_step(audit) == 0;
}

fn managed_release_replay(
    db: u64, routes: json::Node?, request_key: const u8[:], fingerprint: const u8[:], out: u8[>..]&,
) -> i32 {
    let replay = stmt_prepare(db, "SELECT fingerprint, revision FROM maas_release_requests WHERE request_key = ?1;");
    if replay == 0 { return 503; }
    defer stmt_finalize(replay);
    if !stmt_bind_text(replay, 1, request_key) { return 503; }
    let row = stmt_step(replay);
    if row == 0 { return 0; }
    var known: u8[>..] = [];
    if row != 1 || !stmt_col_text(replay, 0, known) { return 503; }
    if !bytes_eq(fingerprint, known) { return 409; }
    let revision = stmt_col_i64(replay, 1);
    var historical = ManagedReleaseRecord { .. };
    if managed_release_load(db, routes, revision, historical) != 200 { return 503; }
    managed_release_response(historical, out);
    return 201;
}

fn managed_release_commit(
    db: u64, routes: json::Node?, input: const u8[:], rollback: bool, request_key: const u8[:],
    out: u8[>..]&,
) -> i32 {
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let command, _ = json::parse(input, doc, strings);
    let operand = if rollback { "rollback_revision" } else { "targets" };
    let scope = json::member(command, "tenant");
    let exact = if scope {
        json_exact_object_fields(command, ["alias", "expected_revision", operand, "tenant"])
    } else {
        json_exact_object_fields(command, ["alias", "expected_revision", operand])
    };
    let alias, _ = json::as_string(json::member(command, "alias"));
    let tenant, _ = json::as_string(scope);
    let expected, valid = json::as_i64(json::member(command, "expected_revision"));
    if !command || !exact || !valid_identifier(alias) || (scope && !valid_identifier(tenant)) ||
        !valid || expected < 0 || expected > MAX_SAFE_INT ||
        (request_key.len > 0 && !valid_identifier(request_key)) { return 400; }

    var update = ManagedReleaseUpdate { .. };
    update.alias.append(alias);
    update.tenant.append(tenant);
    if rollback {
        let source, source_valid = json::as_i64(json::member(command, operand));
        if !source_valid || source < 0 || source > MAX_SAFE_INT { return 400; }
        update.source_revision = source;
    } else {
        let candidate = json::member(command, operand);
        if !candidate || !platform_array(candidate) || !candidate.first { return 400; }
        var deployments: i64[..64] = [];
        var item = candidate.first;
        while item {
            if !platform_deployment_valid(item, deployments) { return 400; }
            item .= item.next;
        }
        write_json_node(update.candidate, candidate, JsonStyle.Compact, 0);
    }
    var fingerprint: u8[>..] = [];
    if request_key.len > 0 {
        var canonical: u8[>..] = [];
        canonical.append(if rollback { "[true," } else { "[false," });
        write_json_node(canonical, command, JsonStyle.Compact, 0);
        canonical.push(']');
        if !sha256_hex(canonical, fingerprint) { return 503; }
    }
    if !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    if request_key.len > 0 {
        let replay = managed_release_replay(db, routes, request_key, fingerprint, out);
        if replay != 0 { return replay; }
    }
    var current = ManagedReleaseRecord { .. };
    if managed_release_load(db, routes, -1, current) != 200 { return 503; }
    if expected != current.revision || expected >= MAX_SAFE_INT { return 409; }
    var prior = ManagedReleaseRecord { .. };
    if rollback {
        if update.source_revision >= current.revision { return 409; }
        let loaded = managed_release_load(db, routes, update.source_revision, prior);
        if loaded != 200 { return loaded; }
    }
    var next = ManagedReleaseRecord { revision: expected + 1, .. };
    let effective = managed_release_effective(routes, current, prior, update, next);
    if effective != 200 { return effective; }
    if (expected == 0 && !managed_release_insert(db, current)) ||
        !managed_release_actions(db, expected, next, update) || !managed_release_insert(db, next) { return 503; }
    if request_key.len > 0 {
        let idem = stmt_prepare(db, "INSERT INTO maas_release_requests VALUES (?1, ?2, ?3);");
        if idem == 0 { return 503; }
        defer stmt_finalize(idem);
        if !stmt_bind_text(idem, 1, request_key) || !stmt_bind_text(idem, 2, fingerprint) ||
            !stmt_bind_i64(idem, 3, next.revision) || stmt_step(idem) != 0 { return 503; }
    }
    if !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    managed_release_response(next, out);
    return 201;
}

fn managed_release_publications(db: u64, replicas: json::Node?, out: u8[>..]&) -> bool {
    if !replicas { return false; }
    var first = true;
    out.push('{');
    var entry = replicas.first;
    while entry {
        let replica, _ = json::as_string(json::member(entry, "id"));
        let select = stmt_prepare(db,
            "SELECT release_revision, node_revision, snapshot_digest FROM maas_release_publications WHERE replica = ?1;");
        if select == 0 { return false; }
        defer stmt_finalize(select);
        if !stmt_bind_text(select, 1, replica) { return false; }
        let row = stmt_step(select);
        if row < 0 { return false; }
        if row == 1 {
            var digest: u8[>..] = [];
            if !stmt_col_text(select, 2, digest) || !valid_sha256_digest(digest) { return false; }
            var publication: u8[>..] = [];
            publication.append("{\"release_revision\":");
            format(publication, stmt_col_i64(select, 0));
            publication.append(",\"revision\":");
            format(publication, stmt_col_i64(select, 1));
            publication.append(",\"snapshot_digest\":");
            write_json_string(publication, digest);
            publication.push('}');
            managed_release_member(out, replica, publication, first);
        }
        entry .= entry.next;
    }
    out.push('}');
    return true;
}

fn managed_release_status(db: u64, config: json::Node?, wanted: i64, out: u8[>..]&) -> i32 {
    if !db_exec(db, "BEGIN;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let routes = json::member(config, "routes");
    var record = ManagedReleaseRecord { .. };
    let loaded = managed_release_load(db, routes, wanted, record);
    if loaded != 200 { return loaded; }
    var result = ManagedReleaseRecord { .. };
    if wanted < 0 {
        var none = ManagedReleaseUpdate { .. };
        var prior = ManagedReleaseRecord { .. };
        let assessed = managed_release_effective(routes, record, prior, none, result);
        if assessed != 200 { return 503; }
    } else {
        result.targets.append(record.targets);
        result.tenants.append(record.tenants);
    }
    var publications: u8[>..] = [];
    if wanted < 0 && !managed_release_publications(db, json::member(config, "replicas"), publications) { return 503; }
    if !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    out.append("{\"change\":");
    out.append(record.change);
    out.append(",\"replicas\":");
    out.append(if wanted < 0 { publications[..] } else { "{}" });
    out.append(",\"revision\":");
    format(out, record.revision);
    out.append(",\"targets\":");
    out.append(result.targets);
    out.append(",\"tenant_targets\":");
    out.append(result.tenants);
    out.push('}');
    return 200;
}

fn managed_release_readiness(
    cp: ControlPlaneRuntime&, config: json::Node?, wanted: i64, out: u8[>..]&,
) -> i32 {
    var status: u8[>..] = [];
    if managed_release_status(cp.db, config, -1, status) != 200 { return 503; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let view, _ = json::parse(status, doc, strings);
    let publications = json::member(view, "replicas");
    let replicas = json::member(config, "replicas");
    let current, valid = json::as_i64(json::member(view, "revision"));
    if !valid || !replicas || !replicas.first { return 503; }
    var revision = current;
    var state: const u8[:] = "pending";
    if current > wanted { state = "superseded"; }
    else if current == wanted {
        var ready = true;
        var entry = replicas.first;
        while entry {
            let id, _ = json::as_string(json::member(entry, "id"));
            let published = json::member(publications, id);
            let release, versioned = json::as_i64(json::member(published, "release_revision"));
            let node_revision, numbered = json::as_i64(json::member(published, "revision"));
            let digest, identified = json::as_string(json::member(published, "snapshot_digest"));
            if !versioned || release != wanted || !numbered || !identified {
                ready = false;
                break;
            }
            var publisher = ManagedPublisher { .. };
            var response = HttpMessage { .. };
            let query = str("/snapshots/status?gateway_id=", id, "&revision=", node_revision, "&snapshot_digest=", digest);
            if !managed_publisher_init(cp.config_path, entry, json::member(config, "routes"), publisher) ||
                !managed_replica_request(publisher, "GET", query, "", response) {
                ready = false;
                break;
            }
            var result: json::Node[>..] = [];
            var decoded: u8[>..] = [];
            let exact, _ = json::parse(msg_str(response, response.body), result, decoded);
            let active, known = json::as_bool(json::member(exact, "ready"));
            if !known || !active { ready = false; break; }
            entry .= entry.next;
        }
        if ready {
            var latest = ManagedReleaseRecord { .. };
            if managed_release_load(cp.db, json::member(config, "routes"), -1, latest) != 200 { return 503; }
            revision = latest.revision;
            state = if revision == wanted { "ready" } else { "superseded" };
        }
    }
    out.append("{\"revision\":");
    format(out, revision);
    out.append(",\"status\":");
    write_json_string(out, state);
    out.push('}');
    return 200;
}

fn managed_release_http(t: Transport, req: HttpMessage&, cp: ControlPlaneRuntime&) -> bool {
    let path = msg_str(req, req.path);
    let method = msg_str(req, req.method);
    let query = msg_str(req, req.query);
    let query_present = find_byte(msg_str(req, req.target), '?') >= 0;
    let release_path = bytes_eq(path, "/v1/releases/maas");
    let readiness = bytes_eq(path, "/v1/releases/maas/readiness");
    let rollback = bytes_eq(path, "/v1/releases/maas/rollback");
    let read = bytes_eq(method, "GET") && (release_path || readiness);
    let write = bytes_eq(method, "POST") && !query_present && (release_path || rollback);
    if !read && !write { return managed_control_reply(t, req, 404, "{\"error\":\"unknown route\"}"); }
    if !managed_control_bearer(req, cp.admin_token) && !managed_control_bearer(req, cp.release_token) {
        return managed_control_reply(t, req, 401, "{\"error\":\"release operator credential required\"}");
    }
    var wanted: i64 = -1;
    if query_present {
        if !starts_with(query, "revision=") { return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID); }
        let digits = query[9..];
        let revision, valid = parse_uint(digits);
        if !valid || digits.len == 0 || (digits.len > 1 && digits[0] == '0') || revision > MAX_SAFE_INT as! u64 {
            return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID);
        }
        wanted = revision as! i64;
    }
    if readiness && wanted < 0 { return managed_control_reply(t, req, 400, MANAGED_CONTROL_INVALID); }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let config, _ = json::parse(cp.config_json, doc, decoded);
    var out: u8[>..] = [];
    var status: i32 = 400;
    if read {
        if readiness { status = managed_release_readiness(cp, config, wanted, out); }
        else { status = managed_release_status(cp.db, config, wanted, out); }
    } else {
        let key, present, unique = msg_unique_header(req, "Idempotency-Key");
        if managed_control_json_request(req) && unique && (!present || valid_identifier(key)) {
            status = managed_release_commit(cp.db, json::member(config, "routes"), msg_str(req, req.body), rollback, key, out);
        }
    }
    if status == 400 { out.append(MANAGED_CONTROL_INVALID); }
    else if status == 409 { out.append("{\"error\":\"MaaS release conflicts with durable state\"}"); }
    else if status == 503 { out.append(MANAGED_CONTROL_UNAVAILABLE); }
    return managed_control_reply(t, req, status, out);
}

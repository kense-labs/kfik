namespace kgateway;

import std;
import os;
import json;

struct ManagedPublisherArgs {
    configuration: u8[],
    configuration_path: u8[],
    db_path: u8[],
    replica: u8[],
    window: i64,
}

root struct ManagedPublisher {
    replica: u8[>..] = [],
    node: u8[>..] = [],
    headers: u8[>..] = [],
    ca: u8[>..] = [],
    cert: u8[>..] = [],
    key: u8[>..] = [],
    acl: u8[>..] = [],
    signer: u8[>..] = [],
    authorized_until: i64 = 0,
    window: i64 = 0,
    last_revision: i64 = 0,
    last_digest: u8[>..] = [],
}

fn managed_publisher_init(
    configuration_path: const u8[:], entry: json::Node?, routes: json::Node?, p: ManagedPublisher&,
) -> bool {
    let id, _ = json::as_string(json::member(entry, "id"));
    let endpoint, _ = json::as_string(json::member(entry, "node_api"));
    let token_env, _ = json::as_string(json::member(entry, "node_token_env"));
    let snapshot, _ = json::as_string(json::member(entry, "snapshot_acl"));
    let signer = json::member(entry, "signer");
    let tls, host, port, _ = parse_url_parts(endpoint);
    if !routes || !signer || !json_exact_object_fields(signer, ["issuer", "key_id", "authorized_until"]) ||
        !platform_json_timestamp(json::member(signer, "authorized_until"), p.authorized_until) ||
        !canonical_uuid_str(id, p.replica) || !bytes_eq(id, p.replica) || host.len == 0 || port <= 0 ||
        !(starts_with(endpoint, "http://") || starts_with(endpoint, "https://")) ||
        (!tls && !ip_rule_matches(host, "127.0.0.0/8") && !ip_rule_matches(host, "::1")) ||
        find_byte(endpoint, '@') >= 0 || find_byte(endpoint, '?') >= 0 || find_byte(endpoint, '#') >= 0 ||
        find_byte(endpoint, '\r') >= 0 || find_byte(endpoint, '\n') >= 0 || snapshot.len == 0 { return false; }
    p.node.append(endpoint);
    while ends_with(p.node, "/") { p.node.pop(); }
    var token: u8[>..] = [];
    if token_env.len == 0 || !env(token_env, token) || !managed_control_token_valid(token) { return false; }
    p.headers.append("Content-Type: application/json\r\nAuthorization: Bearer ");
    p.headers.append(token);
    p.headers.append("\r\n");
    let ca, _ = json::as_string(json::member(entry, "node_ca"));
    let cert, _ = json::as_string(json::member(entry, "node_client_cert"));
    let key, _ = json::as_string(json::member(entry, "node_client_key"));
    if (cert.len > 0) != (key.len > 0) || (!tls && (cert.len > 0 || ca.len > 0)) { return false; }
    witness_resolve_path(configuration_path, ca, p.ca);
    witness_resolve_path(configuration_path, cert, p.cert);
    witness_resolve_path(configuration_path, key, p.key);
    var path: u8[>..] = [];
    witness_resolve_path(configuration_path, snapshot, path);
    let size = stat_size(path, false);
    if size <= 0 || size > 8 * 1024 * 1024 || !read_file(path, p.acl) || find_byte(p.acl, 0) >= 0 { return false; }
    write_json_node(p.signer, signer, JsonStyle.Compact, 0);
    p.acl.push('\n');
    var route = routes.first;
    var problem: u8[>..] = [];
    while route {
        if !registry_append_router_acl(route, p.acl, problem) { return false; }
        route .= route.next;
    }
    return true;
}

fn managed_replica_request(
    p: ManagedPublisher&, method: const u8[:], path: const u8[:], body: const u8[:], response: HttpMessage&,
) -> bool {
    let url = str(p.node, path);
    if !http_client_request_timeout(method, url, p.headers, body, p.ca, p.cert, p.key, 8000, response) ||
        response.status_code != 200 || response.body.len > 65536 { return false; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let result, _ = json::parse(msg_str(response, response.body), doc, strings);
    let gateway, _ = json::as_string(json::member(result, "gateway_id"));
    return result && bytes_eq(gateway, p.replica);
}

fn managed_publish_revocations(p: ManagedPublisher&, db: u64, more: bool&) -> bool {
    var response = HttpMessage { .. };
    if !managed_replica_request(p, "GET", "/platform/revocations", "", response) { return false; }
    var sequence: i64 = 0;
    block {
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let state, _ = json::parse(msg_str(response, response.body), doc, decoded);
        let saved, valid = json::as_i64(json::member(state, "sequence"));
        if !valid { return false; }
        sequence = saved;
    }
    var update: u8[>..] = [];
    if !managed_revocations_prepare(db, p.replica, sequence, now_unix_us(), update) { return false; }
    var update_doc: json::Node[>..] = [];
    var update_dec: u8[>..] = [];
    let sent, _ = json::parse(update, update_doc, update_dec);
    let expected, expected_ok = json::as_i64(json::member(sent, "sequence"));
    let pending, pending_ok = json::as_bool(json::member(sent, "more"));
    var confirmation = HttpMessage { .. };
    if !expected_ok || !pending_ok || !managed_replica_request(p, "POST", "/platform/revocations", update, confirmation) {
        return false;
    }
    var confirm_doc: json::Node[>..] = [];
    var confirm_dec: u8[>..] = [];
    let current, _ = json::parse(msg_str(confirmation, confirmation.body), confirm_doc, confirm_dec);
    let acknowledged, known = json::as_i64(json::member(current, "sequence"));
    let fresh, fresh_known = json::as_bool(json::member(current, "fresh"));
    more = pending;
    return known && fresh_known && acknowledged == expected && fresh != pending;
}

fn managed_control_credentials(db: u64, config: const u8[:], now: i64, out: u8[>..]&) -> bool {
    let stmt = stmt_prepare(db, str(
        "SELECT c.prefix, c.entry FROM credentials c WHERE c.expires_at > ?1",
        " AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.subject = c.subject) ORDER BY c.prefix;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    var at: u8[>..] = [];
    format_rfc3339(now, at);
    if !stmt_bind_text(stmt, 1, at) { return false; }
    out.push('{');
    var first = true;
    loop {
        let row = stmt_step(stmt);
        if row < 0 { return false; }
        if row == 0 { break; }
        var prefix: u8[>..] = [];
        var raw: u8[>..] = [];
        if !stmt_col_text(stmt, 0, prefix) || !stmt_col_text(stmt, 1, raw) { return false; }
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let key, _ = json::parse(raw, doc, decoded);
        if !key || !platform_policy_validate_credential(key, prefix) { return false; }
        if !first { out.push(','); }
        first = false;
        write_json_string(out, prefix);
        out.append(":{");
        var field = key.first;
        var first_field = true;
        while field {
            if !first_field { out.push(','); }
            first_field = false;
            write_json_string(out, field.key);
            out.push(':');
            if bytes_eq(field.key, "grants") {
                if !managed_control_grants(config, field, false, out) { return false; }
            } else {
                write_json_node(out, field, JsonStyle.Compact, 0);
            }
            field .= field.next;
        }
        out.push('}');
    }
    out.push('}');
    return true;
}

fn managed_control_policy_routes(routes: json::Node?, release: ManagedReleaseRecord&, out: u8[>..]&) -> bool {
    if !routes { return false; }
    var defaults_doc: json::Node[>..] = [];
    var defaults_dec: u8[>..] = [];
    var tenants_doc: json::Node[>..] = [];
    var tenants_dec: u8[>..] = [];
    let defaults, _ = json::parse(release.targets, defaults_doc, defaults_dec);
    let tenants, _ = json::parse(release.tenants, tenants_doc, tenants_dec);
    if !platform_object(defaults) || !platform_object(tenants) { return false; }
    var route = routes.first;
    var first_route = true;
    out.push('{');
    while route {
        if !first_route { out.push(','); }
        first_route = false;
        write_json_string(out, route.key);
        out.append(":{");
        var first_field = true;
        let selected = json::member(defaults, route.key);
        let overrides = json::member(tenants, route.key);
        var field = route.first;
        while field {
            if registry_is_policy_field(field.key) && !(overrides && bytes_eq(field.key, "tenant_targets")) {
                if !first_field { out.push(','); }
                first_field = false;
                write_json_string(out, field.key);
                out.push(':');
                if selected && bytes_eq(field.key, "resource") {
                    out.push('{');
                    var resource_field = field.first;
                    var first_resource_field = true;
                    while resource_field {
                        if !first_resource_field { out.push(','); }
                        first_resource_field = false;
                        write_json_string(out, resource_field.key);
                        out.push(':');
                        if bytes_eq(resource_field.key, "targets") {
                            write_json_node(out, selected, JsonStyle.Compact, 0);
                        } else {
                            write_json_node(out, resource_field, JsonStyle.Compact, 0);
                        }
                        resource_field .= resource_field.next;
                    }
                    out.push('}');
                } else {
                    write_json_node(out, field, JsonStyle.Compact, 0);
                }
            }
            field .= field.next;
        }
        if overrides {
            out.append(",\"tenant_targets\":");
            write_json_node(out, overrides, JsonStyle.Compact, 0);
        }
        out.push('}');
        route .= route.next;
    }
    out.push('}');
    return true;
}

fn managed_control_record_publication(db: u64, replica: const u8[:], release: i64,
    revision: i64, digest: const u8[:],
) -> bool {
    let stmt = stmt_prepare(db, str(
        "INSERT INTO maas_release_publications VALUES (?1, ?2, ?3, ?4)",
        " ON CONFLICT (replica) DO UPDATE SET release_revision = excluded.release_revision,",
        " node_revision = excluded.node_revision, snapshot_digest = excluded.snapshot_digest",
        " WHERE excluded.release_revision >= maas_release_publications.release_revision;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    return stmt_bind_text(stmt, 1, replica) && stmt_bind_i64(stmt, 2, release) &&
        stmt_bind_i64(stmt, 3, revision) && stmt_bind_text(stmt, 4, digest) && stmt_step(stmt) == 0;
}

fn managed_publish_policy(p: ManagedPublisher&, db: u64, config: const u8[:], root: json::Node?) -> bool {
    let now = now_unix_us();
    let expiry = min(now + 110000000, p.authorized_until);
    if expiry <= now + 30000000 || p.authorized_until < now + 300000000 { return false; }
    var status = HttpMessage { .. };
    if !managed_replica_request(p, "GET", "/snapshots/status", "", status) { return false; }
    var old_revision: i64 = 0;
    var old_expiry: i64 = 0;
    var old_digest: u8[>..] = [];
    block {
        var doc: json::Node[>..] = [];
        var strings: u8[>..] = [];
        let current, _ = json::parse(msg_str(status, status.body), doc, strings);
        let applied = json::member(current, "applied");
        let revision, numbered = json::as_i64(json::member(applied, "revision"));
        let digest, identified = json::as_string(json::member(applied, "snapshot_digest"));
        if numbered && identified && platform_json_timestamp(json::member(applied, "expires_at"), old_expiry) {
            old_revision = revision;
            old_digest.append(digest);
        }
    }
    if old_revision < 0 || old_revision == 9223372036854775807 { return false; }
    let routes = json::member(root, "routes");
    var active_release = ManagedReleaseRecord { .. };
    var effective_release = ManagedReleaseRecord { .. };
    var unused_release = ManagedReleaseRecord { .. };
    var unchanged = ManagedReleaseUpdate { .. };
    if managed_release_load(db, routes, -1, active_release) != 200 ||
        managed_release_effective(routes, active_release, unused_release, unchanged, effective_release) != 200 {
        return false;
    }

    var policy: u8[>..] = [];
    policy.append("{\"schema\":\"kfik.platform-policy.v1\",\"signer\":");
    policy.append(p.signer);
    policy.append(",\"credentials\":");
    if !managed_control_credentials(db, config, now, policy) { return false; }
    policy.append(",\"routes\":");
    if !managed_control_policy_routes(routes, effective_release, policy) { return false; }
    policy.append(",\"leases\":");
    if !managed_budget_allocate(db, p.replica, json::member(root, "budgets"), p.window, now, policy) { return false; }
    var fingerprint: u8[>..] = [];
    if !sha256_hex(str(active_release.revision, ":", policy), fingerprint) { return false; }
    if old_revision > 0 && old_revision == p.last_revision && old_expiry > now + 30000000 &&
        bytes_eq(p.last_digest, fingerprint) {
        let path = str("/snapshots/status?gateway_id=", p.replica, "&revision=", old_revision,
            "&snapshot_digest=", old_digest);
        var ready = HttpMessage { .. };
        if managed_replica_request(p, "GET", path, "", ready) {
            var ready_doc: json::Node[>..] = [];
            var ready_strings: u8[>..] = [];
            let result, _ = json::parse(msg_str(ready, ready.body), ready_doc, ready_strings);
            let active, _ = json::as_bool(json::member(result, "ready"));
            if active { return true; }
        }
    }
    policy.append(",\"expires_at\":");
    snapshot_write_time(policy, expiry);
    policy.push('}');
    var acl: u8[>..] = [];
    acl.append(p.acl);
    acl.append("\nplatform_policy { json = ");
    write_json_string(acl, policy);
    acl.append(" }\n");

    var checksum: u8[>..] = [];
    checksum.append("sha256:");
    var digest: u8[>..] = [];
    if !sha256_hex(acl, digest) { return false; }
    checksum.append(digest);
    let revision = old_revision + 1;

    var envelope: u8[>..] = [];
    envelope.append("{\"schema\":\"kgateway.managed-snapshot.v1\",\"gateway_id\":");
    write_json_string(envelope, p.replica);
    envelope.append(",\"revision\":");
    format(envelope, revision);
    envelope.append(",\"expected_revision\":");
    if old_revision > 0 { format(envelope, old_revision); } else { envelope.append("null"); }
    envelope.append(",\"snapshot_digest\":");
    write_json_string(envelope, checksum);
    envelope.append(",\"acl\":");
    write_json_string(envelope, acl);
    envelope.append(",\"issued_at\":");
    snapshot_write_time(envelope, now);
    envelope.append(",\"expires_at\":");
    snapshot_write_time(envelope, expiry);
    envelope.push('}');

    var applied = HttpMessage { .. };
    if !managed_replica_request(p, "POST", "/snapshots/apply", envelope, applied) { return false; }
    var applied_doc: json::Node[>..] = [];
    var applied_dec: u8[>..] = [];
    let result, _ = json::parse(msg_str(applied, applied.body), applied_doc, applied_dec);
    let active = json::member(result, "applied");
    let ready, _ = json::as_bool(json::member(result, "ready"));
    let node_revision, _ = json::as_i64(json::member(active, "revision"));
    let node_digest, _ = json::as_string(json::member(active, "snapshot_digest"));
    if !ready || node_revision != revision || !bytes_eq(node_digest, checksum) ||
        !managed_control_record_publication(db, p.replica, active_release.revision, revision, checksum) { return false; }
    p.last_revision = revision;
    p.last_digest.clear();
    p.last_digest.append(fingerprint);
    return true;
}

thread_fn managed_publisher(args: ManagedPublisherArgs) {
    defer tls_thread_stop();
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let config, _ = json::parse(args.configuration, doc, strings);
    let replicas = json::member(config, "replicas");
    if !replicas { return; }
    var entry = replicas.first;
    while entry {
        let id, _ = json::as_string(json::member(entry, "id"));
        if bytes_eq(id, args.replica) { break; }
        entry .= entry.next;
    }
    while !stop_requested() {
        // Start each attempt with empty buffers: init can fail after partially
        // filling the previous ACL, headers and paths.
        var publisher = ManagedPublisher { window: args.window, .. };
        if managed_publisher_init(args.configuration_path, entry, json::member(config, "routes"), publisher) {
            let db = db_open(args.db_path);
            if db != 0 {
                defer db_close(db);
                managed_publish_loop(publisher, db, args.configuration, config);
                return;
            }
        }
        write_stderr(str("kgateway control: publisher initialization failed for ", args.replica, ", retrying in 5s\n"));
        for _ in 50 {
            if stop_requested() { return; }
            sleep_ms(100);
        }
    }
}

fn managed_publish_loop(publisher: ManagedPublisher&, db: u64, configuration: const u8[:], config: json::Node?) {
    while !stop_requested() {
        var more = false;
        if managed_publish_revocations(publisher, db, more) && !more {
            let _ = managed_publish_policy(publisher, db, configuration, config);
        }
        if more { continue; }
        for _ in 50 {
            if stop_requested() { break; }
            sleep_ms(100);
        }
    }
}

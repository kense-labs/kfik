namespace kgateway;

import std;
import json;

let SNAPSHOT_SCHEMA = "kgateway.managed-snapshot.v1";
let SNAPSHOT_LEGACY_SCHEMA = "a3s.gateway.managed-snapshot.v1";
let SNAPSHOT_STATUS_SCHEMA = "kgateway.managed-snapshot-status.v1";
let SNAPSHOT_LEGACY_STATUS_SCHEMA = "a3s.gateway.managed-snapshot-status.v1";
let SNAPSHOT_JOURNAL_SCHEMA = "kgateway.managed-snapshot-journal.v1";
let SNAPSHOT_BODY_LIMIT: i64 = 6 * 1024 * 1024 + 64 * 1024;
let SNAPSHOT_ACL_LIMIT: i64 = 1024 * 1024;
let SNAPSHOT_CLOCK_SKEW_US: i64 = 5 * 60 * 1000000;

struct ManagedSnapshotMetadata {
    gateway_id: u8[..36] = [],
    revision: u64 = 0,
    snapshot_digest: u8[..256] = [],
    expected_revision: u64 = 0,
    has_expected_revision: bool = false,
    issued_at: i64 = 0,
    expires_at: i64 = 0,
    recorded_at: i64 = 0,
}

root struct ManagedSnapshotEnvelope {
    schema: u8[>..] = [],
    meta: ManagedSnapshotMetadata = ManagedSnapshotMetadata { .. },
    acl: u8[>..] = [],
}

fn snapshot_uuid(value: const u8[:], out: u8[>..]&) -> bool {
    var input = value;
    if starts_with(input, "urn:uuid:") { input = input[9..]; }
    if input.len == 38 && input[0] == '{' && input[37] == '}' { input = input[1..37]; }
    var normalized: u8[>..] = [];
    if input.len == 32 {
        for i in input.len {
            if i == 8 || i == 12 || i == 16 || i == 20 { normalized.push('-'); }
            normalized.push(input[i]);
        }
    } else if input.len == 36 {
        normalized.append(input);
    }
    if bytes_eq(normalized, "00000000-0000-0000-0000-000000000000") {
        out.append(normalized);
        return true;
    }
    return canonical_uuid_str(normalized, out);
}

fn snapshot_parse_revision(text: const u8[:], revision: u64&) -> bool {
    let parsed, valid = parse_uint(text);
    revision = parsed;
    return valid;
}

fn snapshot_read_revision(r: json::Reader&) -> u64 {
    let _ = json::peek(r);
    let start = r.pos;
    while r.pos < r.text.len && r.text[r.pos] >= '0' && r.text[r.pos] <= '9' { r.pos++; }
    let value = r.text[start..r.pos];
    var revision: u64 = 0;
    if (value.len > 1 && value[0] == '0') || !snapshot_parse_revision(value, revision) {
        json::fail(r, "expected an unsigned revision");
    }
    return revision;
}

fn snapshot_read_timestamp(r: json::Reader&, scratch: u8[>..]&) -> i64 {
    let raw = json::read_string(r, scratch);
    var time: i64 = 0;
    if !parse_rfc3339(raw, time) { json::fail(r, "expected a timestamp"); }
    return time;
}

fn snapshot_parse_envelope(text: const u8[:], envelope: ManagedSnapshotEnvelope&, err: u8[>..]&) -> bool {
    var r = json::reader(text);
    var scratch: u8[>..] = [];
    var seen: u16 = 0;
    json::each_member(r) { key =>
        let field: u16 = if bytes_eq(key, "schema") { 1 }
            else if bytes_eq(key, "gateway_id") { 2 }
            else if bytes_eq(key, "revision") { 4 }
            else if bytes_eq(key, "expected_revision") { 8 }
            else if bytes_eq(key, "snapshot_digest") { 16 }
            else if bytes_eq(key, "issued_at") { 32 }
            else if bytes_eq(key, "expires_at") { 64 }
            else if bytes_eq(key, "acl") { 128 }
            else { 0 };
        if field == 0 || (seen & field) != 0 {
            json::fail(r, "unknown or duplicate snapshot field");
        } else {
            seen |= field;
            match field {
            1 => { envelope.schema.append(json::read_string(r, scratch)); },
            2 => {
                var gateway_id: u8[>..] = [];
                if !snapshot_uuid(json::read_string(r, scratch), gateway_id) {
                    json::fail(r, "expected a UUID");
                }
                envelope.meta.gateway_id.append(gateway_id);
            },
            4 => { envelope.meta.revision = snapshot_read_revision(r); },
            8 => {
                if json::peek(r) == 'n' { json::word(r, "null"); }
                else {
                    envelope.meta.has_expected_revision = true;
                    envelope.meta.expected_revision = snapshot_read_revision(r);
                }
            },
            16 => {
                let digest = json::read_string(r, scratch);
                envelope.meta.snapshot_digest.append(digest[..min(256, digest.len)]);
            },
            32 => { envelope.meta.issued_at = snapshot_read_timestamp(r, scratch); },
            64 => { envelope.meta.expires_at = snapshot_read_timestamp(r, scratch); },
            _ => { envelope.acl.append(json::read_string(r, scratch)); },
            }
        }
    };
    if !json::finish(r) {
        err.append("Invalid managed snapshot JSON: ");
        err.append(json::message(r));
        return false;
    }
    if (seen & 247) != 247 {
        err.append("Invalid managed snapshot JSON: missing snapshot field");
        return false;
    }
    return true;
}

fn snapshot_digest_error(digest: const u8[:]) -> const u8[:] {
    if !starts_with(digest, "sha256:") { return "Managed snapshot digest must use the sha256:<hex> format"; }
    if digest.len != 71 { return "Managed snapshot digest must contain 64 lowercase hexadecimal digits"; }
    for c in digest[7..] {
        if !((c >= 'a' && c <= 'f') || (c >= '0' && c <= '9')) {
            return "Managed snapshot digest must contain 64 lowercase hexadecimal digits";
        }
    }
    return "";
}

fn snapshot_envelope_error(envelope: ManagedSnapshotEnvelope&, now: i64, err: u8[>..]&, recovering: bool = false) {
    let meta .= envelope.meta;
    if !bytes_eq(envelope.schema, SNAPSHOT_SCHEMA) && !bytes_eq(envelope.schema, "kfik.managed-snapshot.v1") && !bytes_eq(envelope.schema, SNAPSHOT_LEGACY_SCHEMA) {
        err.append("Unsupported managed snapshot schema ");
        write_json_string(err, envelope.schema);
    } else if bytes_eq(meta.gateway_id, "00000000-0000-0000-0000-000000000000") {
        err.append("Managed snapshot gateway_id must not be the nil UUID");
    } else if meta.revision == 0 {
        err.append("Managed snapshot revision must be positive");
    } else if meta.has_expected_revision && (meta.expected_revision == 0 || meta.expected_revision >= meta.revision) {
        err.append("Managed snapshot expected_revision must be positive and precede revision");
    } else if envelope.acl.len == 0 || envelope.acl.len > SNAPSHOT_ACL_LIMIT || find_byte(envelope.acl, 0) >= 0 {
        err.append("Managed snapshot ACL must contain 1 byte to 1 MiB without NUL");
    } else {
        err.append(snapshot_digest_error(meta.snapshot_digest));
        if err.len > 0 { return; }
        var digest: u8[>..] = [];
        if !sha256_hex(envelope.acl, digest) || !bytes_eq(meta.snapshot_digest[7..], digest) {
            err.append("Managed snapshot digest does not match the exact ACL bytes");
        } else if meta.expires_at <= meta.issued_at {
            err.append("Managed snapshot expiry must follow its issue time");
        } else if meta.expires_at - meta.issued_at > 86400000000 {
            err.append("Managed snapshot validity must not exceed 24 hours");
        } else if meta.issued_at > now + SNAPSHOT_CLOCK_SKEW_US {
            err.append("Managed snapshot issue time exceeds the 5-minute clock-skew allowance");
        } else if !recovering && meta.expires_at <= now {
            err.append("Managed snapshot has expired");
        }
    }
}

fn snapshot_form_decode(text: const u8[:], out: u8[>..]&) {
    var index = 0;
    while index < text.len {
        let c = text[index];
        if c == '%' && index + 2 < text.len {
            let hi = hex_nibble(text[index + 1]);
            let lo = hex_nibble(text[index + 2]);
            if hi >= 0 && lo >= 0 {
                out.push((hi * 16 + lo) as! u8);
                index += 3;
                continue;
            }
        }
        out.push(if c == '+' { ' ' } else { c });
        index++;
    }
}

fn snapshot_parse_status_query(query: const u8[:], requested: ManagedSnapshotMetadata&, err: u8[>..]&) -> bool {
    var start = 0;
    while start < query.len {
        let separator = find_byte(query, '&', start);
        let end = if separator < 0 { query.len } else { separator };
        let field = query[start..end];
        start = end + 1;
        if field.len == 0 { continue; }
        let equals = find_byte(field, '=');
        var key: u8[>..] = [];
        var value: u8[>..] = [];
        snapshot_form_decode(if equals < 0 { field } else { field[..equals] }, key);
        if equals >= 0 { snapshot_form_decode(field[equals + 1..], value); }
        if bytes_eq(key, "gateway_id") && requested.gateway_id.len == 0 {
            var gateway_id: u8[>..] = [];
            if snapshot_uuid(value, gateway_id) &&
                !bytes_eq(gateway_id, "00000000-0000-0000-0000-000000000000") {
                requested.gateway_id.append(gateway_id);
                continue;
            }
            err.append("Invalid gateway_id query value");
        } else if bytes_eq(key, "revision") && requested.revision == 0 {
            let raw = if starts_with(value, "+") { value[1..] } else { value };
            if snapshot_parse_revision(raw, requested.revision) && requested.revision > 0 { continue; }
            err.append("Invalid revision query value");
        } else if bytes_eq(key, "snapshot_digest") && requested.snapshot_digest.len == 0 {
            err.append(snapshot_digest_error(value));
            if err.len == 0 {
                requested.snapshot_digest.append(value);
                continue;
            }
        } else {
            let known = bytes_eq(key, "gateway_id") || bytes_eq(key, "revision") || bytes_eq(key, "snapshot_digest");
            err.append(if known { "Duplicate" } else { "Unknown" });
            err.append(" managed snapshot query field '");
            err.append(key);
            err.push('\'');
        }
        return false;
    }
    if requested.gateway_id.len == 0 || requested.revision == 0 || requested.snapshot_digest.len == 0 {
        err.append("Managed snapshot readiness requires gateway_id, revision, and snapshot_digest");
        return false;
    }
    return true;
}

fn snapshot_same_identity(left: ManagedSnapshotMetadata&, right: ManagedSnapshotMetadata&) -> bool {
    return left.revision == right.revision && bytes_eq(left.gateway_id, right.gateway_id) &&
        bytes_eq(left.snapshot_digest, right.snapshot_digest);
}

fn snapshot_write_identity(meta: ManagedSnapshotMetadata&, out: u8[>..]&) {
    out.append("\"gateway_id\":");
    write_json_string(out, meta.gateway_id);
    out.append(",\"revision\":");
    format(out, meta.revision);
    out.append(",\"snapshot_digest\":");
    write_json_string(out, meta.snapshot_digest);
}

fn snapshot_write_time(out: u8[>..]&, timestamp: i64) {
    var time: u8[>..] = [];
    format_rfc3339(timestamp, time);
    write_json_string(out, time);
}

fn snapshot_write_validity(meta: ManagedSnapshotMetadata&, out: u8[>..]&) {
    out.append(",\"expected_revision\":");
    if meta.has_expected_revision { format(out, meta.expected_revision); }
    else { out.append("null"); }
    out.append(",\"issued_at\":");
    snapshot_write_time(out, meta.issued_at);
    out.append(",\"expires_at\":");
    snapshot_write_time(out, meta.expires_at);
}

fn snapshot_v1_status(
    store: ManagedSnapshotStore&,
    gateway_id: const u8[:],
    requested: ManagedSnapshotMetadata&,
    has_requested: bool,
    replayed: bool,
    request_schema: const u8[:],
    rejection: const u8[:],
    out: u8[>..]&,
) {
    let has_applied = store.applied.revision != 0;
    let matches_applied = has_applied && (!has_requested || snapshot_same_identity(store.applied, requested));
    var reason: u8[>..] = [];
    var state: const u8[:] = "uninitialized";
    if store.recovery_required {
        state = "applying";
        reason.append("Managed snapshot journal durability is uncertain. Restart to recover");
    } else if rejection.len > 0 {
        state = "rejected";
        reason.append(rejection);
    } else if matches_applied {
        state = "applied";
        if store.applied.expires_at <= now_unix_us() {
            state = "expired";
            reason.append("Applied snapshot has expired");
        }
    } else if !has_requested && !store.controller_managed {
        state = "disabled";
        reason.append("Managed snapshots require managed.gateway_id in the bootstrap ACL");
    } else if store.rejection_reason.len > 0 && (!has_requested || snapshot_same_identity(store.rejected, requested)) {
        state = "rejected";
        reason.append(store.rejection_reason);
    } else if has_requested {
        state = "not-applied";
        reason.append("The requested snapshot is not applied");
    }
    let ready = has_requested && bytes_eq(state, "applied") && !stop_requested();
    out.append("{\"schema\":");
    write_json_string(out, if bytes_eq(request_schema, SNAPSHOT_LEGACY_SCHEMA) { SNAPSHOT_LEGACY_STATUS_SCHEMA }
        else if bytes_eq(request_schema, SNAPSHOT_SCHEMA) { SNAPSHOT_STATUS_SCHEMA }
        else { "kfik.managed-snapshot-status.v1" });
    out.append(",\"gateway_id\":");
    if gateway_id.len == 0 { out.append("null"); }
    else { write_json_string(out, gateway_id); }
    if has_requested {
        out.append(",\"requested\":{");
        snapshot_write_identity(requested, out);
        out.push('}');
    }
    out.append(",\"state\":");
    write_json_string(out, state);
    out.append(",\"ready\":");
    out.append(if ready { "true" } else { "false" });
    out.append(",\"replayed\":");
    out.append(if replayed { "true" } else { "false" });
    if reason.len > 0 {
        out.append(",\"reason\":");
        write_json_string(out, reason);
    }
    if has_applied {
        out.append(",\"applied\":{");
        snapshot_write_identity(store.applied, out);
        snapshot_write_validity(store.applied, out);
        out.append(",\"applied_at\":");
        snapshot_write_time(out, store.applied.recorded_at);
        out.push('}');
    }
    if store.rejection_reason.len > 0 {
        out.append(",\"last_rejection\":{");
        snapshot_write_identity(store.rejected, out);
        out.append(",\"rejected_at\":");
        snapshot_write_time(out, store.rejected.recorded_at);
        out.append(",\"reason\":");
        write_json_string(out, store.rejection_reason);
        out.push('}');
    }
    out.push('}');
}

fn snapshot_write_journal(
    store: ManagedSnapshotStore&,
    schema: const u8[:],
    meta: ManagedSnapshotMetadata&,
    acl: const u8[:],
    applied_at: i64,
) -> i32 {
    if store.state_file.len == 0 { return 1; }
    var out: u8[>..] = [];
    out.append("{\"schema\":");
    write_json_string(out, SNAPSHOT_JOURNAL_SCHEMA);
    out.append(",\"gateway_id\":");
    write_json_string(out, meta.gateway_id);
    out.append(",\"phase\":\"applied\",\"applied_at\":");
    snapshot_write_time(out, applied_at);
    out.append(",\"snapshot\":{");
    snapshot_write_identity(meta, out);
    snapshot_write_validity(meta, out);
    out.append(",\"schema\":");
    write_json_string(out, schema);
    out.append(",\"acl\":");
    write_json_string(out, acl);
    out.append("}}");
    return write_private_state(store.state_file, out);
}

fn snapshot_management_matches(current: GatewayConfig&, candidate: GatewayConfig&) -> bool {
    if current.management_enabled != candidate.management_enabled ||
        current.management_require_mtls != candidate.management_require_mtls ||
        current.management_tls_configured != candidate.management_tls_configured ||
        current.management_allowed_ip_count != candidate.management_allowed_ip_count { return false; }
    let old_fields: Span[8] = [current.management_address, current.management_prefix,
        current.management_token_env, current.management_token, current.management_cert_file,
        current.management_key_file, current.management_client_ca, current.management_tls_min_version];
    let new_fields: Span[8] = [candidate.management_address, candidate.management_prefix,
        candidate.management_token_env, candidate.management_token, candidate.management_cert_file,
        candidate.management_key_file, candidate.management_client_ca, candidate.management_tls_min_version];
    for i in old_fields.len {
        if !bytes_eq(cfg_str(current, old_fields[i]), cfg_str(candidate, new_fields[i])) { return false; }
    }
    for i in current.management_allowed_ip_count {
        if !bytes_eq(cfg_str(current, current.management_allowed_ips[i]),
            cfg_str(candidate, candidate.management_allowed_ips[i])) { return false; }
    }
    return true;
}

fn snapshot_entrypoints_match(current: GatewayConfig&, candidate: GatewayConfig&) -> bool {
    if current.entrypoints.len != candidate.entrypoints.len { return false; }
    for i in current.entrypoints.len {
        let old .= current.entrypoints[i];
        let new .= candidate.entrypoints[i];
        let protocol = cfg_str(current, old.protocol);
        if bytes_eq(protocol, "tcp") || bytes_eq(protocol, "udp") { return false; }
        let old_fields: Span[9] = [old.name, old.address, old.protocol, old.cert_file, old.key_file, old.client_ca_file,
            old.acme_email, old.acme_domains, old.acme_storage_path];
        let new_fields: Span[9] = [new.name, new.address, new.protocol, new.cert_file, new.key_file, new.client_ca_file,
            new.acme_email, new.acme_domains, new.acme_storage_path];
        for field in old_fields.len {
            if !bytes_eq(cfg_str(current, old_fields[field]), cfg_str(candidate, new_fields[field])) { return false; }
        }
        if old.http3 != new.http3 || old.require_client_cert != new.require_client_cert || old.tls13 != new.tls13 || old.acme != new.acme ||
            old.acme_staging != new.acme_staging || old.sni_cert_count != new.sni_cert_count ||
            old.allowed_ip_count != new.allowed_ip_count || old.max_connections != new.max_connections { return false; }
        for j in old.sni_cert_count {
            let prev .= old.sni_certs[j];
            let next .= new.sni_certs[j];
            if !bytes_eq(cfg_str(current, prev.server_name), cfg_str(candidate, next.server_name)) ||
                !bytes_eq(cfg_str(current, prev.cert_file), cfg_str(candidate, next.cert_file)) ||
                !bytes_eq(cfg_str(current, prev.key_file), cfg_str(candidate, next.key_file)) { return false; }
        }
        for j in old.allowed_ip_count {
            if !bytes_eq(cfg_str(current, old.allowed_ips[j]), cfg_str(candidate, new.allowed_ips[j])) { return false; }
        }
    }
    return true;
}

fn snapshot_validate_config(
    envelope: ManagedSnapshotEnvelope&,
    current: GatewayConfig&,
    candidate: GatewayConfig&,
    err: u8[>..]&,
) -> i32 {
    let acl = trim_ascii(envelope.acl);
    if acl.len == 0 || acl[0] == '{' || !parse_and_validate_gateway_config(acl, candidate, err) {
        if err.len == 0 { err.append("Managed snapshot requires a complete ACL configuration"); }
        return 422;
    }
    if !bytes_eq(cfg_str(candidate, candidate.mode_kind), "cloud-managed") {
        err.append("Managed snapshot ACL must use operating mode 'cloud-managed'");
        return 422;
    }
    if !normalize_managed_node_config(candidate, err) { return 422; }
    var candidate_id: u8[>..] = [];
    if !snapshot_uuid(cfg_str(candidate, candidate.gateway_id), candidate_id) ||
        !bytes_eq(candidate_id, envelope.meta.gateway_id) {
        err.append("Managed snapshot ACL gateway_id must match the envelope gateway_id");
        return 422;
    }
    if !bytes_eq(cfg_str(current, current.state_file), cfg_str(candidate, candidate.state_file)) {
        err.append("Managed snapshot cannot change managed.state_file");
        return 409;
    }
    if !bytes_eq(cfg_str(current, current.usage_dir), cfg_str(candidate, candidate.usage_dir)) ||
        current.managed_usage_max_bytes != candidate.managed_usage_max_bytes ||
        !bytes_eq(cfg_str(current, current.cloud_ingest_endpoint), cfg_str(candidate, candidate.cloud_ingest_endpoint)) ||
        !bytes_eq(cfg_str(current, current.cloud_ingest_token_env), cfg_str(candidate, candidate.cloud_ingest_token_env)) ||
        !bytes_eq(cfg_str(current, current.cloud_ingest_ca_file), cfg_str(candidate, candidate.cloud_ingest_ca_file)) ||
        !bytes_eq(cfg_str(current, current.cloud_ingest_client_identity), cfg_str(candidate, candidate.cloud_ingest_client_identity)) {
        err.append("Managed Gateway identity and local storage cannot be changed by hot reload; restart the process");
        return 422;
    }
    if !snapshot_management_matches(current, candidate) {
        err.append("Managed snapshots cannot change the bootstrap node API listener");
        return 422;
    }
    if !snapshot_entrypoints_match(current, candidate) {
        err.append("Managed snapshot requires the bootstrap HTTP entrypoints");
        return 422;
    }
    if !acme_validate_transition(current, candidate, err) { return 422; }
    if candidate.inference_policy_configured && candidate.managed_inference_expiry != envelope.meta.expires_at {
        err.append("Inference policy expires_at must exactly match the managed snapshot expiry");
        return 422;
    }
    if !platform_validate_snapshot_policy(candidate, envelope.meta, err) { return 422; }
    if current.managed_platform_configured != candidate.managed_platform_configured ||
        !bytes_eq(cfg_str(current, current.signing_key_file), cfg_str(candidate, candidate.signing_key_file)) ||
        !bytes_eq(cfg_str(current, current.budget_state_file), cfg_str(candidate, candidate.budget_state_file)) ||
        !bytes_eq(cfg_str(current, current.mcp_session_key_file), cfg_str(candidate, candidate.mcp_session_key_file)) ||
        !bytes_eq(cfg_str(current, current.delegation_verification_key_file),
            cfg_str(candidate, candidate.delegation_verification_key_file)) ||
        !bytes_eq(cfg_str(current, current.audit_receipt_endpoint), cfg_str(candidate, candidate.audit_receipt_endpoint)) {
        err.append("Managed snapshot cannot change the platform bootstrap settings");
        return 422;
    }
    if candidate.file_provider_enabled || candidate.discovery_enabled || candidate.docker_enabled {
        err.append("Managed snapshots cannot enable local providers");
        return 422;
    }
    let platform = platform_snapshot_features(candidate, err);
    if platform != 200 { return platform; }
    return managed_inference_validate_routes(candidate, err);
}

fn snapshot_commit_v1(
    store: ManagedSnapshotStore&,
    cfg: GatewayConfig&,
    envelope: ManagedSnapshotEnvelope&,
    applied_at: i64,
    err: u8[>..]&,
) -> bool {
    gateway_config_reset(cfg);
    if !parse_and_validate_gateway_config(envelope.acl, cfg, err) || !normalize_managed_node_config(cfg, err) {
        return false;
    }
    store.generation++;
    store.applied = envelope.meta;
    store.applied.recorded_at = applied_at;
    store.acl_text.clear();
    store.acl_text.append(envelope.acl);
    store.checksum.clear();
    store.checksum.append(envelope.meta.snapshot_digest[7..]);
    store.updated_at.clear();
    format_rfc3339(applied_at, store.updated_at);
    cfg.managed_snapshot_generation = store.generation;
    cfg.managed_snapshot_expiry = envelope.meta.expires_at;
    snapshot_generation_publish(store.generation);
    return true;
}

fn snapshot_apply_v1(
    store: ManagedSnapshotStore&,
    cfg: GatewayConfig&,
    gateway_id: const u8[:],
    envelope: ManagedSnapshotEnvelope&,
    err: u8[>..]&,
) -> i32, bool {
    let now = now_unix_us();
    snapshot_envelope_error(envelope, now, err);
    if err.len > 0 { return 422, false; }
    if store.recovery_required { return 503, false; }
    if !store.controller_managed {
        err.append("Managed snapshots require managed.gateway_id in the bootstrap ACL");
        return 409, false;
    }
    let meta .= envelope.meta;
    if !bytes_eq(gateway_id, meta.gateway_id) {
        err.append("Snapshot targets Gateway ");
        err.append(meta.gateway_id);
        err.append(", but this process is Gateway ");
        err.append(gateway_id);
        return 409, false;
    }
    let applied .= store.applied;
    if meta.revision == applied.revision {
        if !bytes_eq(meta.snapshot_digest, applied.snapshot_digest) {
            err.append("Snapshot revision conflicts with the digest already applied");
            return 409, false;
        }
        if meta.has_expected_revision != applied.has_expected_revision || meta.expected_revision != applied.expected_revision ||
            meta.issued_at != applied.issued_at || meta.expires_at != applied.expires_at {
            err.append("Snapshot revision and digest conflict with previously applied validity metadata");
            return 409, false;
        }
        return 200, true;
    }
    if meta.revision < applied.revision {
        err.append("Snapshot revision ");
        format(err, meta.revision);
        err.append(" is stale; revision ");
        format(err, applied.revision);
        err.append(" is already applied");
        return 409, false;
    }
    if meta.expected_revision != applied.revision {
        err.append("Snapshot expected revision ");
        if meta.has_expected_revision { format(err, meta.expected_revision); }
        else { err.append("none"); }
        err.append(", but Gateway has applied revision ");
        if applied.revision > 0 { format(err, applied.revision); }
        else { err.append("none"); }
        return 409, false;
    }
    var candidate = GatewayConfig { .. };
    let validated = snapshot_validate_config(envelope, cfg, candidate, err);
    if validated != 200 { return validated, false; }
    let applied_at = max(now_unix_us(), meta.issued_at);
    let persisted = snapshot_write_journal(store, envelope.schema, meta, envelope.acl, applied_at);
    if persisted == 0 {
        err.append("Could not commit durable managed snapshot journal");
        return 503, false;
    }
    if persisted < 0 || !snapshot_commit_v1(store, cfg, envelope, applied_at, err) {
        store.recovery_required = true;
        snapshot_generation_publish(-1);
        return 503, false;
    }
    return 200, false;
}

fn snapshot_initialize_v1(store: ManagedSnapshotStore&, cfg: GatewayConfig&, err: u8[>..]&) -> bool {
    if !bytes_eq(cfg_str(cfg, cfg.mode_kind), "cloud-managed") { return true; }
    let configured_id = cfg_str(cfg, cfg.gateway_id);
    if configured_id.len == 0 { return true; }
    var gateway_id: u8[>..] = [];
    if !canonical_uuid_str(configured_id, gateway_id) {
        err.append("managed.gateway_id must be a non-nil UUID");
        return false;
    }
    if !normalize_managed_node_config(cfg, err) { return false; }
    if cfg.routers.len > 0 || cfg.services.len > 0 || cfg.middlewares.len > 0 ||
        cfg.inference_policy_configured || cfg.platform_policy_configured {
        err.append("A cloud-managed bootstrap ACL with managed.gateway_id cannot define traffic routers, services, middlewares, or inference policy; deliver them as a managed snapshot");
        return false;
    }
    if cfg.file_provider_enabled || cfg.discovery_enabled || cfg.docker_enabled {
        err.append("Managed bootstrap cannot enable local providers");
        return false;
    }
    if cfg.managed_platform_configured {
        if cfg.state_file.len == 0 || cfg.usage_dir.len == 0 || !cfg.management_enabled ||
            cfg.signing_key_file.len == 0 || cfg.budget_state_file.len == 0 {
            err.append("managed.platform requires a signing key, budget ledger, durable snapshot journal, usage spool, and Node API listener");
            return false;
        }
        let host, _, ok = split_host_port(cfg_str(cfg, cfg.management_address), 9444);
        if !ok || (cfg.management_cert_file.len == 0 &&
            !ip_rule_matches(host, "::1") && !ip_rule_matches(host, "127.0.0.0/8")) {
            err.append("Platform Node API requires TLS outside loopback");
            return false;
        }
    }
    store.controller_managed = true;
    store.state_file.append(cfg_str(cfg, cfg.state_file));
    if store.state_file.len == 0 { return true; }
    var journal: u8[>..] = [];
    let read_status = read_private_state(store.state_file, SNAPSHOT_BODY_LIMIT, journal);
    if read_status == 0 { return true; }
    if read_status < 0 {
        err.append("Could not read private managed snapshot journal");
        return false;
    }
    var reader = json::reader(journal);
    var scratch: u8[>..] = [];
    var envelope = ManagedSnapshotEnvelope { .. };
    var applied_at: i64 = 0;
    var journal_gateway: u8[>..] = [];
    var valid_schema = false;
    var applied_phase = false;
    var prepared_phase = false;
    var fields: u16 = 0;
    json::each_member(reader) { key =>
        let field: u16 = if bytes_eq(key, "schema") { 1 }
            else if bytes_eq(key, "gateway_id") { 2 }
            else if bytes_eq(key, "phase") { 4 }
            else if bytes_eq(key, "snapshot") { 8 }
            else if bytes_eq(key, "applied_at") { 16 }
            else { 0 };
        if field == 0 || (fields & field) != 0 {
            json::fail(reader, "unknown or duplicate journal field");
        } else {
            fields |= field;
            match field {
                1 => {
                    let schema = json::read_string(reader, scratch);
                    valid_schema = bytes_eq(schema, SNAPSHOT_JOURNAL_SCHEMA) ||
                        bytes_eq(schema, "kfik.managed-snapshot-journal.v1") ||
                        bytes_eq(schema, "a3s.gateway.managed-snapshot-journal.v1");
                },
                2 => {
                    if !snapshot_uuid(json::read_string(reader, scratch), journal_gateway) {
                        json::fail(reader, "expected a gateway UUID");
                    }
                },
                4 => {
                    let phase = json::read_string(reader, scratch);
                    applied_phase = bytes_eq(phase, "applied");
                    prepared_phase = bytes_eq(phase, "prepared");
                },
                8 => {
                    let _ = json::peek(reader);
                    let start = reader.pos;
                    json::skip(reader);
                    if !snapshot_parse_envelope(journal[start..reader.pos], envelope, err) {
                        json::fail(reader, "invalid journal snapshot");
                    }
                },
                _ => { applied_at = snapshot_read_timestamp(reader, scratch); },
            }
        }
    };
    let phase_valid = (applied_phase && fields == 31) || (prepared_phase && fields == 15);
    if !json::finish(reader) || !phase_valid || !valid_schema ||
        !bytes_eq(journal_gateway, gateway_id) || !bytes_eq(envelope.meta.gateway_id, gateway_id) {
        err.clear();
        err.append("Invalid applied managed snapshot journal");
        return false;
    }
    let now = now_unix_us();
    snapshot_envelope_error(envelope, now, err, true);
    if err.len > 0 { return false; }
    if applied_phase && (applied_at < envelope.meta.issued_at || applied_at > now + SNAPSHOT_CLOCK_SKEW_US) {
        err.append("Invalid managed snapshot journal applied_at");
        return false;
    }
    var candidate = GatewayConfig { .. };
    if snapshot_validate_config(envelope, cfg, candidate, err) != 200 { return false; }
    if !snapshot_commit_v1(store, cfg, envelope, applied_at, err) { return false; }
    if prepared_phase && envelope.meta.expires_at > now { store.prepared_schema.append(envelope.schema); }
    return true;
}

fn snapshot_finalize_recovery(store: ManagedSnapshotStore&) -> bool {
    if store.prepared_schema.len == 0 { return true; }
    let applied_at = max(now_unix_us(), store.applied.issued_at);
    if store.applied.expires_at <= applied_at ||
        snapshot_write_journal(store, store.prepared_schema, store.applied, store.acl_text, applied_at) != 1 {
        return false;
    }
    store.applied.recorded_at = applied_at;
    store.updated_at.clear();
    format_rfc3339(applied_at, store.updated_at);
    store.prepared_schema.clear();
    return true;
}

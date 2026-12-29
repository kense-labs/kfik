namespace kgateway;

import std;
import os;
import json;

struct ManagedUsageCursor {
    boot_epoch: u8[..36] = [],
    sequence: u64 = 0,
}

root struct ManagedUsageBatch {
    id: u8[>..] = [],
    after: ManagedUsageCursor = ManagedUsageCursor { .. },
    next: ManagedUsageCursor = ManagedUsageCursor { .. },
    cursors: ManagedUsageCursor[>..] = [],
    body: u8[>..] = [],
}

struct UsageUploaderInit {
    config: u8[],
    runtime_db: u8[],
}

fn usage_validate_cloud_transport(cfg: GatewayConfig&, token: u8[>..]&) -> bool {
    let endpoint = cfg_str(cfg, cfg.cloud_ingest_endpoint);
    let token_env = cfg_str(cfg, cfg.cloud_ingest_token_env);
    let ca = cfg_str(cfg, cfg.cloud_ingest_ca_file);
    let identity = cfg_str(cfg, cfg.cloud_ingest_client_identity);
    if endpoint.len == 0 { return token_env.len == 0 && ca.len == 0 && identity.len == 0; }
    let tls, host, port, _ = parse_url_parts(endpoint);
    if cfg.usage_dir.len == 0 || port <= 0 || host.len == 0 || find_byte(endpoint, '#') >= 0 || find_byte(host, '@') >= 0 ||
        find_byte(endpoint, '\r') >= 0 || find_byte(endpoint, '\n') >= 0 ||
        !(starts_with(endpoint, "https://") || starts_with(endpoint, "http://")) { return false; }
    if (!tls && (ca.len > 0 || (!ip_rule_matches(host, "127.0.0.0/8") && !ip_rule_matches(host, "::1")))) ||
        (ca.len > 0 && (!starts_with(ca, "/") || ends_with(ca, "/"))) { return false; }
    if identity.len > 0 {
        if token_env.len > 0 || ca.len == 0 || !tls ||
            !starts_with(identity, "/") || ends_with(identity, "/") { return false; }
    } else {
        if token_env.len == 0 || !env(token_env, token) || token.len == 0 { return false; }
        for byte in token {
            if byte <= ' ' || byte > '~' { return false; }
        }
    }
    if tls {
        let ctx = tls_client_ctx_new(ca, identity, identity);
        if ctx == 0 { return false; }
        tls_ctx_free(ctx);
    }
    return true;
}

fn usage_cursor_equal(left: ManagedUsageCursor&, right: ManagedUsageCursor&) -> bool {
    return left.sequence == right.sequence && bytes_eq(left.boot_epoch, right.boot_epoch);
}

fn usage_write_cursor(out: u8[>..]&, cursor: ManagedUsageCursor&) {
    out.append("{\"boot_epoch\":");
    write_json_string(out, cursor.boot_epoch);
    out.append(",\"sequence\":");
    format(out, cursor.sequence);
    out.push('}');
}

fn usage_read_cursor(node: json::Node?, cursor: ManagedUsageCursor&) -> bool {
    if !json_exact_object_fields(node, ["boot_epoch", "sequence"]) { return false; }
    let boot, _ = json::as_string(json::member(node, "boot_epoch"));
    let sequence, valid = json::as_i64(json::member(node, "sequence"));
    var id: u8[>..] = [];
    if !valid || sequence <= 0 || !canonical_uuid_str(boot, id) { return false; }
    cursor.boot_epoch.append(id);
    cursor.sequence = sequence as! u64;
    return true;
}

fn usage_append_batch_record(raw: const u8[:], cursor: ManagedUsageCursor&, out: u8[>..]&) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let record, _ = json::parse(raw, doc, decoded);
    let event, eid = json::as_string(json::member(record, "event_id"));
    let encoded, payload = json::as_string(json::member(record, "payload_base64"));
    let digest, hashed = json::as_string(json::member(record, "payload_sha256"));
    if !eid || !payload || !hashed { return false; }
    out.append("{\"cursor\":");
    usage_write_cursor(out, cursor);
    out.append(",\"event_id\":");
    write_json_string(out, event);
    out.append(",\"payload_base64\":");
    write_json_string(out, encoded);
    out.append(",\"payload_sha256\":");
    write_json_string(out, digest);
    out.push('}');
    return true;
}

fn usage_collect_batch(cfg: GatewayConfig&, gateway_id: const u8[:], batch: ManagedUsageBatch&) -> bool {
    let directory = cfg_str(cfg, cfg.usage_dir);
    var manifest = ManagedUsageManifest { .. };
    if !managed_usage_read_manifest(directory, gateway_id, manifest) || !uuid_v4(batch.id) { return false; }
    batch.body.append("{\"schema\":");
    write_json_string(batch.body, if cfg.managed_platform_configured { "kgateway.usage-batch.v1" }
        else { "a3s.gateway.usage-batch.v1" });
    batch.body.append(",\"gateway_id\":");
    write_json_string(batch.body, gateway_id);
    batch.body.append(",\"batch_id\":");
    write_json_string(batch.body, batch.id);
    let ack_position = managed_usage_ack_position(manifest);
    if manifest.acknowledged_sequence != 18446744073709551615 {
        batch.after.boot_epoch.append(manifest.acknowledged_epoch);
        batch.after.sequence = manifest.acknowledged_sequence;
        batch.body.append(",\"after\":");
        usage_write_cursor(batch.body, batch.after);
    }
    batch.body.append(",\"records\":[");
    for i in manifest.epochs.len {
        if i < ack_position { continue; }
        let epoch .= manifest.epochs[i];
        var segment: u8[>..] = [];
        if epoch.phase != USAGE_EPOCH_READY || read_private_state(managed_usage_path(directory, epoch.file),
            cfg.managed_usage_max_bytes, segment) != 1 { return false; }
        let header = find_byte(segment, '\n');
        if header <= 0 { return false; }
        var offset = header + 1;
        var sequence = epoch.first_sequence;
        while offset < segment.len {
            let end = find_byte(segment, '\n', offset);
            if end <= offset { return false; }
            if i != ack_position || sequence > manifest.acknowledged_sequence {
                var cursor = ManagedUsageCursor { sequence: sequence, .. };
                cursor.boot_epoch.append(epoch.id);
                if !managed_usage_verify_record(segment[offset..end], gateway_id, epoch.id, sequence) {
                    return false;
                }
                if batch.cursors.len == 64 {
                    batch.next = cursor;
                    batch.body.append("]}");
                    return true;
                }
                if batch.cursors.len > 0 { batch.body.push(','); }
                if !usage_append_batch_record(segment[offset..end], cursor, batch.body) { return false; }
                batch.cursors.push(cursor);
            }
            sequence++;
            offset = end + 1;
        }
    }
    batch.body.append("]}");
    return true;
}

fn usage_parse_ack(
    raw: const u8[:], cfg: GatewayConfig&, batch: ManagedUsageBatch&, gateway_id: const u8[:],
    cursor: ManagedUsageCursor&,
) -> i64 {
    if raw.len > 128 * 1024 { return -1; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let result, _ = json::parse(raw, doc, decoded);
    let schema, _ = json::as_string(json::member(result, "schema"));
    let gateway, _ = json::as_string(json::member(result, "gateway_id"));
    let id, _ = json::as_string(json::member(result, "batch_id"));
    let expected = if cfg.managed_platform_configured { "kgateway.usage-batch-receipt.v1" }
        else { "a3s.gateway.usage-batch-receipt.v1" };
    if !result || !platform_object(result) || !bytes_eq(schema, expected) ||
        !bytes_eq(gateway, gateway_id) || !bytes_eq(id, batch.id) { return -1; }
    var attr = result.first;
    var seen: u32 = 0;
    while attr {
        let name = attr.key;
        let field: u32 = if bytes_eq(name, "schema") { 1 }
            else if bytes_eq(name, "gateway_id") { 2 }
            else if bytes_eq(name, "batch_id") { 4 }
            else if bytes_eq(name, "acknowledged_through") { 8 }
            else if bytes_eq(name, "gaps") { 16 } else { 0 };
        if field == 0 || (seen & field) != 0 { return -1; }
        seen |= field;
        attr .= attr.next;
    }
    var count = 0;
    let acknowledged = json::member(result, "acknowledged_through");
    if acknowledged {
        match acknowledged.val {
            Null => {},
            _ => {
                if !usage_read_cursor(acknowledged, cursor) { return -1; }
                if !usage_cursor_equal(batch.after, cursor) {
                    for i in batch.cursors.len {
                        if usage_cursor_equal(batch.cursors[i], cursor) { count = i + 1; break; }
                    }
                    if count == 0 { return -1; }
                }
            },
        }
    }
    let gaps = json::member(result, "gaps");
    if gaps {
        if !platform_array(gaps) { return -1; }
        var item = gaps.first;
        while item {
            var missing = ManagedUsageCursor { .. };
            if !usage_read_cursor(item, missing) || usage_cursor_equal(missing, cursor) { return -1; }
            for i in count {
                if usage_cursor_equal(missing, batch.cursors[i]) { return -1; }
            }
            item .= item.next;
        }
    }
    return count;
}

fn usage_commit_ack(
    db: u64, cfg: GatewayConfig&, gateway_id: const u8[:], cursor: ManagedUsageCursor&, batch: ManagedUsageBatch&, count: i64,
) -> bool {
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let directory = cfg_str(cfg, cfg.usage_dir);
    var manifest = ManagedUsageManifest { .. };
    var current = ManagedUsageActive { .. };
    if !managed_usage_read_manifest(directory, gateway_id, manifest) ||
        !managed_usage_active_read(db, current) || !current.writable || current.retained_records < count {
        return false;
    }
    if batch.after.sequence == 0 {
        if manifest.acknowledged_sequence != 18446744073709551615 { return false; }
    } else if batch.after.sequence != manifest.acknowledged_sequence ||
        !bytes_eq(batch.after.boot_epoch, manifest.acknowledged_epoch) { return false; }
    manifest.acknowledged_epoch.clear();
    manifest.acknowledged_epoch.append(cursor.boot_epoch);
    manifest.acknowledged_sequence = cursor.sequence;
    current.retained_records -= count;
    current.ack_epoch.clear();
    current.ack_epoch.append(cursor.boot_epoch);
    current.ack_sequence = cursor.sequence;
    current.oldest_epoch.clear();
    current.oldest_sequence = 0;
    if current.retained_records > 0 {
        if count < batch.cursors.len {
            current.oldest_epoch.append(batch.cursors[count].boot_epoch);
            current.oldest_sequence = batch.cursors[count].sequence;
        } else if batch.next.sequence > 0 {
            current.oldest_epoch.append(batch.next.boot_epoch);
            current.oldest_sequence = batch.next.sequence;
        } else {
            current.oldest_epoch.append(current.boot_epoch);
            current.oldest_sequence = current.next_sequence - (current.retained_records as! u64);
        }
    }
    let can_cleanup, cleanup = managed_usage_prepare_cleanup(directory, manifest, current.boot_epoch, current.capacity);
    if !can_cleanup || !managed_usage_persist_checkpoint(directory, manifest, cleanup) {
        let _ = db_exec(db, "ROLLBACK;");
        let _ = db_exec(db, "UPDATE managed_usage_writer SET writable = 0 WHERE id = 1;");
        return false;
    }
    // Compaction replaces the file. The next append must use the new EOF.
    if cleanup { current.offset = stat_size(current.segment, false); }
    current.retained_bytes = managed_usage_disk_bytes(directory, manifest);
    if current.offset <= 0 || current.retained_bytes < 0 || !managed_usage_active_write(db, current) || !db_exec(db, "COMMIT;") {
        let _ = db_exec(db, "ROLLBACK;");
        let _ = db_exec(db, "UPDATE managed_usage_writer SET writable = 0 WHERE id = 1;");
        return false;
    }
    committed = true;
    return true;
}

fn usage_upload_once(db: u64, cfg: GatewayConfig&, gateway_id: const u8[:], headers: const u8[:]) -> i32 {
    if !db_exec(db, "BEGIN IMMEDIATE;") { return -1; }
    var batch = ManagedUsageBatch { .. };
    var current = ManagedUsageActive { .. };
    let collected = managed_usage_active_read(db, current) && current.writable &&
        (current.retained_records == 0 || usage_collect_batch(cfg, gateway_id, batch));
    let _ = db_exec(db, "ROLLBACK;");
    if !collected { return -1; }
    if batch.cursors.len == 0 { return 0; }
    let uri = cfg_str(cfg, cfg.cloud_ingest_endpoint);
    let ca = cfg_str(cfg, cfg.cloud_ingest_ca_file);
    let identity = cfg_str(cfg, cfg.cloud_ingest_client_identity);
    var response = HttpMessage { .. };
    if !http_client_request_timeout("POST", uri, headers, batch.body, ca, identity, identity, 4000, response) ||
        response.status_code != 200 { return -1; }
    var accepted = ManagedUsageCursor { .. };
    let count = usage_parse_ack(msg_str(response, response.body), cfg, batch, gateway_id, accepted);
    if count <= 0 { return count as! i32; }
    return if usage_commit_ack(db, cfg, gateway_id, accepted, batch, count) { 1 } else { -1 };
}

thread_fn managed_usage_uploader(args: UsageUploaderInit) {
    defer tls_thread_stop();
    var cfg = GatewayConfig { .. };
    var problem: u8[>..] = [];
    var token: u8[>..] = [];
    var gateway_id: u8[>..] = [];
    if !parse_and_validate_gateway_config(args.config, cfg, problem) ||
        !usage_validate_cloud_transport(cfg, token) ||
        !snapshot_uuid(cfg_str(cfg, cfg.gateway_id), gateway_id) { return; }
    let db = db_open(args.runtime_db);
    if db == 0 { return; }
    defer db_close(db);
    var headers: u8[>..] = [];
    headers.append("Content-Type: application/json\r\n");
    if token.len > 0 {
        headers.append("Authorization: Bearer ");
        headers.append(token);
        headers.append("\r\n");
    }
    while !stop_requested() {
        let outcome = usage_upload_once(db, cfg, gateway_id, headers);
        let ticks = if outcome < 0 { 50 } else if outcome == 0 { 20 } else { 0 };
        for _ in ticks {
            if stop_requested() { break; }
            sleep_ms(100);
        }
    }
}

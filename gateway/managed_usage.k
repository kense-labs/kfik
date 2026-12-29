namespace kgateway;

import std;
import os;
import json;

let MANAGED_USAGE_MANIFEST_SCHEMA = "kgateway.usage-spool-manifest.v3";
let MANAGED_USAGE_SEGMENT_SCHEMA = "kgateway.usage-spool-segment.v2";
let MANAGED_USAGE_RECORD_SCHEMA = "kgateway.usage-spool-record.v1";
let MANAGED_USAGE_MANIFEST_LIMIT: i64 = 1024 * 1024;
let MANAGED_USAGE_DEFAULT_LIMIT: i64 = 256 * 1024 * 1024;
let MANAGED_USAGE_RECORD_LINE_LIMIT: i64 = 128 * 1024;
let USAGE_EPOCH_READY: i32 = 0;
let USAGE_EPOCH_PREPARED: i32 = 1;
let USAGE_EPOCH_RETIRING: i32 = 2;
let USAGE_EPOCH_COMPACTING: i32 = 3;

struct ManagedUsageEpoch {
    id: u8[..36] = [],
    file: u8[..48] = [],
    created_at: i64 = 0,
    first_sequence: u64 = 1,
    compacted_last_sequence: u64 = 0,
    phase: i32 = USAGE_EPOCH_READY,
    last_sequence: u64 = 0,
}

root struct ManagedUsageManifest {
    gateway_id: u8[>..] = [],
    acknowledged_epoch: u8[>..] = [],
    acknowledged_sequence: u64 = 18446744073709551615,
    epochs: ManagedUsageEpoch[>..] = [],
}

fn managed_usage_path(directory: const u8[:], file: const u8[:]) -> u8[>..] {
    return str(directory, if ends_with(directory, "/") { "" } else { "/" }, file);
}

fn managed_usage_sequence_json(out: u8[>..]&, sequence: u64) {
    out.push('"');
    for i in 16 { out.push("0123456789abcdef"[(sequence >> ((15 - i) * 4)) & 15]); }
    out.push('"');
}

fn managed_usage_parse_sequence(node: json::Node?, sequence: u64&) -> bool {
    let raw, ok = json::as_string(node);
    if !ok || raw.len != 16 { return false; }
    let value, valid = parse_uint(raw, 16);
    sequence = value;
    return valid;
}

fn managed_usage_write_manifest(directory: const u8[:], manifest: ManagedUsageManifest&) -> bool {
    var raw: u8[>..] = [];
    raw.append("{\"schema\":");
    write_json_string(raw, MANAGED_USAGE_MANIFEST_SCHEMA);
    raw.append(",\"gateway_id\":");
    write_json_string(raw, manifest.gateway_id);
    raw.append(",\"acknowledged_through\":{\"boot_epoch\":");
    write_json_string(raw, manifest.acknowledged_epoch);
    raw.append(",\"sequence\":");
    managed_usage_sequence_json(raw, manifest.acknowledged_sequence);
    raw.append("},\"epochs\":[");
    for i in manifest.epochs.len {
        let epoch .= manifest.epochs[i];
        if i != 0 { raw.push(','); }
        raw.append("{\"boot_epoch\":");
        write_json_string(raw, epoch.id);
        raw.append(",\"created_at\":");
        snapshot_write_time(raw, epoch.created_at);
        raw.append(",\"file\":");
        write_json_string(raw, epoch.file);
        raw.append(",\"first_sequence\":");
        managed_usage_sequence_json(raw, epoch.first_sequence);
        raw.append(",\"compacted_last_sequence\":");
        managed_usage_sequence_json(raw, epoch.compacted_last_sequence);
        raw.append(",\"phase\":");
        write_json_string(raw, if epoch.phase == USAGE_EPOCH_PREPARED { "prepared" }
            else if epoch.phase == USAGE_EPOCH_RETIRING { "gc" }
            else if epoch.phase == USAGE_EPOCH_COMPACTING { "cp" } else { "ready" });
        raw.push('}');
    }
    raw.append("]}");
    return raw.len <= MANAGED_USAGE_MANIFEST_LIMIT &&
        write_private_state(managed_usage_path(directory, "manifest.json"), raw) == 1;
}

fn managed_usage_read_manifest(directory: const u8[:], gateway_id: const u8[:], manifest: ManagedUsageManifest&) -> bool {
    manifest.gateway_id.append(gateway_id);
    let nil = "00000000-0000-0000-0000-000000000000";
    var raw: u8[>..] = [];
    let status = read_private_state(managed_usage_path(directory, "manifest.json"), MANAGED_USAGE_MANIFEST_LIMIT, raw);
    if status == 0 {
        manifest.acknowledged_epoch.append(nil);
        return true;
    }
    if status < 0 { return false; }
    var doc: json::Node[>..] = [];
    var scratch: u8[>..] = [];
    let root, _ = json::parse(raw, doc, scratch);
    let schema, _ = json::as_string(json::member(root, "schema"));
    let gateway, _ = json::as_string(json::member(root, "gateway_id"));
    let ids = json::member(root, "epochs");
    if !bytes_eq(gateway, gateway_id) || !ids || !platform_array(ids) ||
        !(bytes_eq(schema, MANAGED_USAGE_MANIFEST_SCHEMA) || bytes_eq(schema, "kfik.usage-spool-manifest.v3") ||
        bytes_eq(schema, "a3s.gateway.usage-spool-manifest.v3") ||
        bytes_eq(schema, "a3s.gateway.usage-spool-manifest.v2") ||
        bytes_eq(schema, "a3s.gateway.usage-spool-manifest.v1")) { return false; }
    let ack = json::member(root, "acknowledged_through");
    if ack {
        let stored_epoch, present = json::as_string(json::member(ack, "boot_epoch"));
        if !present || !snapshot_uuid(stored_epoch, manifest.acknowledged_epoch) ||
            !managed_usage_parse_sequence(json::member(ack, "sequence"), manifest.acknowledged_sequence) {
            return false;
        }
        if bytes_eq(manifest.acknowledged_epoch, nil) !=
            (manifest.acknowledged_sequence == 18446744073709551615) || manifest.acknowledged_sequence == 0 {
            return false;
        }
    } else {
        manifest.acknowledged_epoch.append(nil);
    }
    var item = ids.first;
    while item {
        var epoch = ManagedUsageEpoch { .. };
        let id, _ = json::as_string(json::member(item, "boot_epoch"));
        let file, _ = json::as_string(json::member(item, "file"));
        let phase, _ = json::as_string(json::member(item, "phase"));
        var canonical: u8[>..] = [];
        if !canonical_uuid_str(id, canonical) || bytes_eq(canonical, nil) ||
            !bytes_eq(file, str("epoch-", canonical, ".jsonl")) ||
            !platform_json_timestamp(json::member(item, "created_at"), epoch.created_at) {
            return false;
        }
        if bytes_eq(phase, "prepared") { epoch.phase = USAGE_EPOCH_PREPARED; }
        else if bytes_eq(phase, "gc") { epoch.phase = USAGE_EPOCH_RETIRING; }
        else if bytes_eq(phase, "cp") { epoch.phase = USAGE_EPOCH_COMPACTING; }
        else if !bytes_eq(phase, "ready") { return false; }
        let first = json::member(item, "first_sequence");
        let last = json::member(item, "compacted_last_sequence");
        if (first && !managed_usage_parse_sequence(first, epoch.first_sequence)) ||
            (last && !managed_usage_parse_sequence(last, epoch.compacted_last_sequence)) ||
            epoch.first_sequence == 0 || epoch.first_sequence == 18446744073709551615 ||
            (epoch.first_sequence == 1 && (epoch.phase == USAGE_EPOCH_COMPACTING ||
                (epoch.compacted_last_sequence != 0 && epoch.phase != USAGE_EPOCH_RETIRING))) ||
            (epoch.first_sequence > 1 && (epoch.compacted_last_sequence < epoch.first_sequence - 1 ||
            epoch.compacted_last_sequence == 18446744073709551615)) { return false; }
        for previous in manifest.epochs {
            if bytes_eq(previous.id, canonical) { return false; }
        }
        epoch.id.append(canonical);
        epoch.file.append(file);
        manifest.epochs.push(epoch);
        item .= item.next;
    }
    let acknowledged = managed_usage_ack_position(manifest);
    for i in manifest.epochs.len {
        let epoch .= manifest.epochs[i];
        // Whole-segment ACK can retire a never-compacted epoch at sequence 1.
        // Its checkpoint still carries the final sequence until GC completes.
        if epoch.first_sequence == 1 && epoch.compacted_last_sequence == 0 { continue; }
        if epoch.phase == USAGE_EPOCH_RETIRING {
            if acknowledged < 0 || i > acknowledged ||
                (i == acknowledged && manifest.acknowledged_sequence != epoch.compacted_last_sequence) { return false; }
        } else if i != acknowledged || manifest.acknowledged_sequence + 1 != epoch.first_sequence {
            return false;
        }
    }
    return true;
}

fn managed_usage_ack_position(manifest: ManagedUsageManifest&) -> i64 {
    for i in manifest.epochs.len {
        if bytes_eq(manifest.epochs[i].id, manifest.acknowledged_epoch) { return i; }
    }
    return -1;
}

fn managed_usage_private_file(path: const u8[:], allow_missing: bool) -> bool {
    let kind = stat_kind(path, false);
    return (allow_missing && kind == 0) || (kind == 1 && (stat_mode(path, false) & 63) == 0);
}

fn managed_usage_forget_retired(manifest: ManagedUsageManifest&) {
    var ready: ManagedUsageEpoch[>..] = [];
    for epoch in manifest.epochs {
        if epoch.phase != USAGE_EPOCH_RETIRING { ready.push(epoch); }
    }
    manifest.epochs = copy(ready);
}

fn managed_usage_disk_bytes(directory: const u8[:], manifest: ManagedUsageManifest&) -> i64 {
    var bytes = stat_size(managed_usage_path(directory, "manifest.json"), false);
    if bytes < 0 { return -1; }
    for epoch in manifest.epochs {
        let size = stat_size(managed_usage_path(directory, epoch.file), false);
        if size <= 0 || bytes > 9223372036854775807 - size { return -1; }
        bytes += size;
    }
    return bytes;
}

fn managed_usage_header(gateway_id: const u8[:], epoch: ManagedUsageEpoch&, out: u8[>..]&) {
    out.append("{\"schema\":");
    write_json_string(out, MANAGED_USAGE_SEGMENT_SCHEMA);
    out.append(",\"gateway_id\":");
    write_json_string(out, gateway_id);
    out.append(",\"boot_epoch\":");
    write_json_string(out, epoch.id);
    out.append(",\"created_at\":");
    snapshot_write_time(out, epoch.created_at);
    out.append(",\"first_sequence\":");
    format(out, epoch.first_sequence);
    out.append("}\n");
}

fn managed_usage_verify_header(raw: const u8[:], gateway_id: const u8[:], epoch: ManagedUsageEpoch&) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let node, _ = json::parse(raw, doc, decoded);
    let schema, _ = json::as_string(json::member(node, "schema"));
    let gateway, _ = json::as_string(json::member(node, "gateway_id"));
    let id, _ = json::as_string(json::member(node, "boot_epoch"));
    let first, has_first = json::as_i64(json::member(node, "first_sequence"));
    var timestamp: i64 = 0;
    return (bytes_eq(schema, MANAGED_USAGE_SEGMENT_SCHEMA) || bytes_eq(schema, "kfik.usage-spool-segment.v2") || bytes_eq(schema, "a3s.gateway.usage-spool-segment.v1") ||
        bytes_eq(schema, "a3s.gateway.usage-spool-segment.v2")) &&
        bytes_eq(gateway, gateway_id) && bytes_eq(id, epoch.id) &&
        platform_json_timestamp(json::member(node, "created_at"), timestamp) && timestamp == epoch.created_at &&
        (if has_first && first > 0 { first as! u64 } else { 1 }) == epoch.first_sequence;
}

fn managed_usage_verify_record(raw: const u8[:], gateway_id: const u8[:], boot_epoch: const u8[:], sequence: u64) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let node, _ = json::parse(raw, doc, decoded);
    let schema, _ = json::as_string(json::member(node, "schema"));
    let gateway, _ = json::as_string(json::member(node, "gateway_id"));
    let epoch, _ = json::as_string(json::member(node, "boot_epoch"));
    let event_id, _ = json::as_string(json::member(node, "event_id"));
    let encoded, encoded_ok = json::as_string(json::member(node, "payload_base64"));
    let digest, _ = json::as_string(json::member(node, "payload_sha256"));
    let record_sequence, sequence_ok = json::as_i64(json::member(node, "sequence"));
    var event: u8[>..] = [];
    var bytes: u8[>..] = [];
    var computed: u8[>..] = [];
    return (bytes_eq(schema, MANAGED_USAGE_RECORD_SCHEMA) || bytes_eq(schema, "kfik.usage-spool-record.v1") || bytes_eq(schema, "a3s.gateway.usage-spool-record.v1")) &&
        bytes_eq(gateway, gateway_id) && bytes_eq(epoch, boot_epoch) && sequence_ok && record_sequence > 0 &&
        record_sequence as! u64 == sequence && canonical_uuid_str(event_id, event) &&
        encoded_ok && b64_decode(encoded, bytes) && bytes.len <= 65536 && sha256_hex(bytes, computed) && bytes_eq(computed, digest);
}

fn managed_usage_prepare_cleanup(
    directory: const u8[:], manifest: ManagedUsageManifest&, active: const u8[:], limit: i64,
) -> bool, bool {
    let acknowledged = managed_usage_ack_position(manifest);
    var changed = false;
    for i in manifest.epochs.len {
        let epoch .= manifest.epochs[i];
        // The uploader owns BEGIN IMMEDIATE while compacting, including the writer's
        // segment. Keep its header and next sequence even after a complete ACK.
        let writing = bytes_eq(epoch.id, active);
        if i < acknowledged || (active.len == 0 && epoch.last_sequence == epoch.first_sequence - 1) {
            epoch.phase = USAGE_EPOCH_RETIRING;
            changed = true;
            continue;
        }
        if i != acknowledged || epoch.first_sequence == manifest.acknowledged_sequence + 1 { continue; }
        let file = managed_usage_path(directory, epoch.file);
        var raw: u8[>..] = [];
        if read_private_state(file, limit, raw) != 1 { return false, false; }
        let header = find_byte(raw, '\n');
        if header <= 0 || !managed_usage_verify_header(raw[..header], manifest.gateway_id, epoch) { return false, false; }
        var offset = header + 1;
        var sequence = epoch.first_sequence;
        var boundary = -1;
        while offset < raw.len {
            let end = find_byte(raw, '\n', offset);
            if end <= offset || end - offset >= MANAGED_USAGE_RECORD_LINE_LIMIT ||
                sequence == 18446744073709551615 ||
                !managed_usage_verify_record(raw[offset..end], manifest.gateway_id, epoch.id, sequence) {
                return false, false;
            }
            if sequence == manifest.acknowledged_sequence + 1 { boundary = offset; }
            sequence++;
            offset = end + 1;
        }
        if manifest.acknowledged_sequence == sequence - 1 && !writing {
            epoch.compacted_last_sequence = sequence - 1;
            epoch.phase = USAGE_EPOCH_RETIRING;
        } else {
            if manifest.acknowledged_sequence == sequence - 1 { boundary = raw.len; }
            if boundary < 0 { return false, false; }
            epoch.first_sequence = manifest.acknowledged_sequence + 1;
            epoch.compacted_last_sequence = sequence - 1;
            epoch.phase = USAGE_EPOCH_COMPACTING;
            var staged: u8[>..] = [];
            managed_usage_header(manifest.gateway_id, epoch, staged);
            staged.append(raw[boundary..]);
            let path = managed_usage_path(directory, str(".", epoch.file, ".compact"));
            if staged.len >= raw.len || stat_kind(path, false) != 0 || write_private_state(path, staged) != 1 {
                return false, false;
            }
        }
        changed = true;
    }
    return true, changed;
}

fn managed_usage_persist_checkpoint(
    directory: const u8[:], manifest: ManagedUsageManifest&, cleanup: bool,
) -> bool {
    if !managed_usage_write_manifest(directory, manifest) { return false; }
    if !cleanup { return true; }
    for i in manifest.epochs.len {
        let epoch .= manifest.epochs[i];
        let file = managed_usage_path(directory, epoch.file);
        if epoch.phase == USAGE_EPOCH_RETIRING {
            if !managed_usage_private_file(file, false) || !delete_file(file) { return false; }
        } else if epoch.phase == USAGE_EPOCH_COMPACTING {
            let staging = managed_usage_path(directory, str(".", epoch.file, ".compact"));
            if !managed_usage_private_file(file, false) || !managed_usage_private_file(staging, false) ||
                !rename_file(staging, file) { return false; }
            epoch.phase = USAGE_EPOCH_READY;
        }
    }
    if !sync_path(directory) { return false; }
    managed_usage_forget_retired(manifest);
    return managed_usage_write_manifest(directory, manifest);
}

fn managed_usage_recover(
    dir: const u8[:], manifest: ManagedUsageManifest&, retained_limit: i64, spool: UsageSpool&,
) -> bool {
    var directory_entries: u8[>..] = [];
    if !list_dir(dir, directory_entries) { return false; }
    var entry = 0;
    while entry < directory_entries.len {
        let newline = find_byte(directory_entries, '\n', entry);
        if newline < 0 { return false; }
        let name = directory_entries[entry..newline];
        entry = newline + 1;
        if bytes_eq(name, ".lock") || bytes_eq(name, "manifest.json") { continue; }
        var known = false;
        for epoch in manifest.epochs {
            if bytes_eq(epoch.file, name) ||
                (epoch.phase == USAGE_EPOCH_PREPARED && bytes_eq(str(".", epoch.file, ".pending"), name)) ||
                (epoch.phase == USAGE_EPOCH_COMPACTING && bytes_eq(str(".", epoch.file, ".compact"), name)) {
                known = true;
                break;
            }
        }
        if !known && starts_with(name, ".epoch-") && name.len == 57 &&
            (ends_with(name, ".jsonl.pending") || ends_with(name, ".jsonl.compact")) {
            var unpublished: u8[>..] = [];
            let path = managed_usage_path(dir, name);
            if canonical_uuid_str(name[7..43], unpublished) && managed_usage_private_file(path, false) &&
                delete_file(path) { known = true; }
        }
        if !known && name.len == 50 && starts_with(name, ".manifest-") && ends_with(name, ".tmp") {
            var unpublished: u8[>..] = [];
            let path = managed_usage_path(dir, name);
            if canonical_uuid_str(name[10..46], unpublished) && managed_usage_private_file(path, false) &&
                delete_file(path) { known = true; }
        }
        if !known { return false; }
    }
    let manifest_path = managed_usage_path(dir, "manifest.json");
    spool.managed_retained_bytes = max(0, stat_size(manifest_path, false));
    let active_ack_epoch = managed_usage_ack_position(manifest);
    var retired = false;
    var changed = false;
    for i in manifest.epochs.len {
        let epoch .= manifest.epochs[i];
        let file = managed_usage_path(dir, epoch.file);
        if epoch.phase == USAGE_EPOCH_RETIRING {
            if !managed_usage_private_file(file, true) ||
                (stat_kind(file, false) == 1 && !delete_file(file)) { return false; }
            retired = true;
            changed = true;
            continue;
        }
        var raw: u8[>..] = [];
        var staging: u8[>..] = [];
        if epoch.phase == USAGE_EPOCH_COMPACTING {
            let compacted = managed_usage_path(dir, str(".", epoch.file, ".compact"));
            if stat_kind(compacted, false) != 0 { staging.append(compacted); }
        }
        let stored = read_private_state(if staging.len > 0 { staging[..] } else { file[..] }, retained_limit, raw);
        if stored < 0 { return false; }
        if stored == 0 {
            if epoch.phase != USAGE_EPOCH_PREPARED { return false; }
            staging.append(managed_usage_path(dir, str(".", epoch.file, ".pending")));
            if read_private_state(staging, retained_limit, raw) != 1 { return false; }
        }
        let first_line = find_byte(raw, '\n');
        if first_line <= 0 || first_line > MANAGED_USAGE_RECORD_LINE_LIMIT ||
            !managed_usage_verify_header(raw[..first_line], manifest.gateway_id, epoch) ||
            raw.len > retained_limit - spool.managed_retained_bytes { return false; }
        spool.managed_retained_bytes += raw.len;
        var offset = first_line + 1;
        var sequence = epoch.first_sequence;
        while offset < raw.len {
            let end = find_byte(raw, '\n', offset);
            if end <= offset || end - offset >= MANAGED_USAGE_RECORD_LINE_LIMIT ||
                sequence == 18446744073709551615 ||
                !managed_usage_verify_record(raw[offset..end], manifest.gateway_id, epoch.id, sequence) {
                return false;
            }
            if active_ack_epoch < 0 || i > active_ack_epoch ||
                (i == active_ack_epoch && sequence > manifest.acknowledged_sequence) {
                if spool.managed_retained_records == 0 {
                    spool.managed_oldest_epoch.append(epoch.id);
                    spool.managed_oldest_sequence = sequence;
                }
                spool.managed_retained_records++;
            }
            sequence++;
            offset = end + 1;
        }
        epoch.last_sequence = sequence - 1;
        if epoch.compacted_last_sequence != 0 &&
            (epoch.last_sequence < epoch.compacted_last_sequence ||
            (epoch.phase == USAGE_EPOCH_COMPACTING && epoch.last_sequence != epoch.compacted_last_sequence)) { return false; }
        if i == active_ack_epoch && (manifest.acknowledged_sequence + 1 < epoch.first_sequence ||
            manifest.acknowledged_sequence >= sequence) { return false; }
        if epoch.phase != USAGE_EPOCH_READY {
            if staging.len > 0 && (!managed_usage_private_file(file, true) ||
                !rename_file(staging, file) || !sync_path(dir)) { return false; }
            epoch.phase = USAGE_EPOCH_READY;
            changed = true;
        }
    }
    if retired {
        if !sync_path(dir) { return false; }
        managed_usage_forget_retired(manifest);
    }
    if changed {
        if !managed_usage_write_manifest(dir, manifest) { return false; }
        spool.managed_retained_bytes = managed_usage_disk_bytes(dir, manifest);
        if spool.managed_retained_bytes < 0 { return false; }
    }
    return true;
}

// A start cannot reach the budget ledger until the writer transaction commits.
// If the process died after appending it, the previous cursor still points to
// its first byte. Remove only that exact, complete, unacknowledged start.
// Never undo a terminal here: a durable terminal closes its pending request.
fn managed_usage_recover_start(cfg: GatewayConfig&, manifest: ManagedUsageManifest&) -> bool {
    if !cfg.managed_platform_configured || manifest.epochs.len == 0 { return true; }
    let budget = cfg_str(cfg, cfg.budget_state_file);
    if budget.len == 0 { return true; }
    let path = str(budget, ".runtime.sqlite");
    if !file_exists(path) { return true; }
    let db = db_open(path);
    if db == 0 { return false; }
    defer db_close(db);
    // A first boot or interrupted table recreation may legitimately lack
    // either table. A present but unreadable writer must not be discarded.
    let exists = stmt_prepare(db, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('platform_pending_usage','managed_usage_writer') HAVING count(*)=2;");
    if exists == 0 { return false; }
    let found = stmt_step(exists);
    stmt_finalize(exists);
    if found != 1 { return found == 0; }
    let query = stmt_prepare(db, "SELECT boot_epoch,segment,offset,next_sequence FROM managed_usage_writer WHERE id=1;");
    if query == 0 { return false; }
    defer stmt_finalize(query);
    let status = stmt_step(query);
    if status != 1 { return status == 0; }
    var epoch: u8[>..] = []; var segment: u8[>..] = [];
    if !stmt_col_text(query, 0, epoch) || !stmt_col_text(query, 1, segment) { return false; }
    let offset = stmt_col_i64(query, 2);
    let sequence = stmt_col_i64(query, 3);
    if offset <= 0 || sequence <= 0 { return false; }
    for item in manifest.epochs {
        if item.phase != USAGE_EPOCH_READY || !bytes_eq(epoch, item.id) { continue; }
        let file = managed_usage_path(cfg_str(cfg, cfg.usage_dir), item.file);
        // State and volume paths may change on restore. Match the epoch
        // filename, but only ever open the file in the current manifest.
        if !ends_with(segment, str("/", item.file)) { return false; }
        if stat_size(file, false) <= offset ||
            (bytes_eq(epoch, manifest.acknowledged_epoch) && manifest.acknowledged_sequence >= sequence as! u64) {
            return true;
        }
        var raw: u8[>..] = [];
        if read_private_state(file, cfg.managed_usage_max_bytes, raw) != 1 || raw.len <= offset { return false; }
        if raw[offset - 1] != '\n' || find_byte(raw, '\n', offset) != raw.len - 1 { return true; }
        let line = raw[offset..raw.len - 1];
        if !managed_usage_verify_record(line, manifest.gateway_id, epoch, sequence as! u64) { return true; }
        var doc: json::Node[>..] = []; var decoded: u8[>..] = [];
        let record, _ = json::parse(line, doc, decoded);
        let encoded, _ = json::as_string(json::member(record, "payload_base64"));
        var payload: u8[>..] = [];
        if !b64_decode(encoded, payload) { return false; }
        var items: json::Node[>..] = []; var text: u8[>..] = [];
        let event, _ = json::parse(payload, items, text);
        let kind, _ = json::as_string(json::member(event, "kind"));
        let schema, _ = json::as_string(json::member(event, "schema"));
        if !bytes_eq(schema, PLATFORM_USAGE_SCHEMA) || !bytes_eq(kind, "request-started") { return true; }
        let id, ok = json::as_string(json::member(event, "request_id"));
        let pending = stmt_prepare(db, "SELECT 1 FROM platform_pending_usage WHERE gateway=?1 AND request=?2;");
        if pending == 0 { return false; }
        defer stmt_finalize(pending);
        if !ok || !stmt_bind_text(pending, 1, manifest.gateway_id) || !stmt_bind_text(pending, 2, id) { return false; }
        let present = stmt_step(pending);
        if present != 0 { return present == 1; }
        return write_private_state(file, raw[..offset]) == 1;
    }
    return true;
}

fn managed_usage_open(cfg: GatewayConfig&, spool: UsageSpool&) -> bool {
    let dir = cfg_str(cfg, cfg.usage_dir);
    if dir.len == 0 { return true; }
    if !starts_with(dir, "/") { return false; }
    let kind = stat_kind(dir, false);
    if kind == 0 {
        if !make_dir(dir) || !chmod_private(dir) { return false; }
    } else if kind != 2 || (stat_mode(dir, false) & 63) != 0 {
        return false;
    }
    let lock = flock_open(managed_usage_path(dir, ".lock"));
    if lock <= 0 { return false; }
    var opened = false;
    defer if !opened { flock_close(lock); };
    var id: u8[>..] = [];
    var manifest = ManagedUsageManifest { .. };
    if !snapshot_uuid(cfg_str(cfg, cfg.gateway_id), id) || !managed_usage_read_manifest(dir, id, manifest) ||
        !managed_usage_recover_start(cfg, manifest) ||
        !managed_usage_recover(dir, manifest, cfg.managed_usage_max_bytes, spool) { return false; }
    let can_cleanup, cleanup = managed_usage_prepare_cleanup(dir, manifest, "", cfg.managed_usage_max_bytes);
    if !can_cleanup || (cleanup && !managed_usage_persist_checkpoint(dir, manifest, true)) { return false; }
    if cleanup {
        spool.managed_retained_bytes = managed_usage_disk_bytes(dir, manifest);
        if spool.managed_retained_bytes < 0 { return false; }
    }
    var epoch = ManagedUsageEpoch { created_at: now_unix_us(), phase: USAGE_EPOCH_PREPARED, .. };
    var generated: u8[>..] = [];
    if !uuid_v4(generated) { return false; }
    epoch.id.append(generated);
    epoch.file.append(str("epoch-", generated, ".jsonl"));
    var header: u8[>..] = [];
    managed_usage_header(id, epoch, header);
    if spool.managed_retained_bytes + header.len + 512 > cfg.managed_usage_max_bytes { return false; }
    let pending = managed_usage_path(dir, str(".", epoch.file, ".pending"));
    let committed = managed_usage_path(dir, epoch.file);
    if write_private_state(pending, header) != 1 { return false; }
    manifest.epochs.push(epoch);
    if !managed_usage_write_manifest(dir, manifest) || !rename_file(pending, committed) || !sync_path(dir) {
        return false;
    }
    manifest.epochs[manifest.epochs.len - 1].phase = USAGE_EPOCH_READY;
    if !managed_usage_write_manifest(dir, manifest) { return false; }
    spool.managed_boot_epoch.append(epoch.id);
    spool.managed_segment_file.append(committed);
    spool.managed_guard = lock;
    spool.managed_capacity = cfg.managed_usage_max_bytes;
    spool.managed_next_sequence = 1;
    spool.managed_retained_bytes = managed_usage_disk_bytes(dir, manifest);
    if spool.managed_retained_bytes < 0 || spool.managed_retained_bytes > spool.managed_capacity { return false; }
    if !bytes_eq(manifest.acknowledged_epoch, "00000000-0000-0000-0000-000000000000") {
        spool.managed_ack_epoch.append(manifest.acknowledged_epoch);
        spool.managed_ack_sequence = manifest.acknowledged_sequence;
    }
    opened = true;
    return true;
}

fn managed_usage_status_read(db: u64, current: ManagedUsageActive&) -> bool {
    if !managed_usage_active_read(db, current) { return false; }
    if current.writable { return true; }
    // Append and compaction change the segment before committing its new offset.
    // Recheck a negative result under the same writer lock, keeping healthy
    // probes read-only and still reporting persistent file/offset mismatches.
    if !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    current.boot_epoch.clear();
    current.segment.clear();
    current.ack_epoch.clear();
    current.oldest_epoch.clear();
    let ok = managed_usage_active_read(db, current);
    return db_exec(db, "ROLLBACK;") && ok;
}

fn managed_usage_status_json(spool: UsageSpool&, gateway_id: const u8[:], db: u64, out: u8[>..]&) {
    var current = ManagedUsageActive { .. };
    let current_epoch = managed_usage_status_read(db, current) && bytes_eq(current.boot_epoch, spool.managed_boot_epoch);
    out.append("{\"gateway_id\":");
    write_json_string(out, gateway_id);
    out.append(",\"boot_epoch\":");
    write_json_string(out, spool.managed_boot_epoch);
    out.append(",\"next_sequence\":");
    format(out, if current_epoch { current.next_sequence } else { spool.managed_next_sequence });
    let ack_epoch = if current_epoch { current.ack_epoch[..] } else { spool.managed_ack_epoch[..] };
    if ack_epoch.len > 0 {
        out.append(",\"acknowledged_through\":{\"boot_epoch\":");
        write_json_string(out, ack_epoch);
        out.append(",\"sequence\":");
        format(out, if current_epoch { current.ack_sequence } else { spool.managed_ack_sequence });
        out.push('}');
    }
    let oldest_epoch = if current_epoch { current.oldest_epoch[..] } else { spool.managed_oldest_epoch[..] };
    if oldest_epoch.len > 0 {
        out.append(",\"oldest_retained_cursor\":{\"boot_epoch\":");
        write_json_string(out, oldest_epoch);
        out.append(",\"sequence\":");
        format(out, if current_epoch { current.oldest_sequence } else { spool.managed_oldest_sequence });
        out.push('}');
    }
    out.append(",\"retained_records\":");
    format(out, if current_epoch { current.retained_records } else { spool.managed_retained_records });
    out.append(",\"retained_bytes\":");
    format(out, if current_epoch { current.retained_bytes } else { spool.managed_retained_bytes });
    out.append(",\"reserved_bytes\":");
    format(out, if current_epoch { current.reserved_bytes } else { 0 });
    out.append(",\"capacity_bytes\":");
    format(out, spool.managed_capacity);
    out.append(if current.writable && current_epoch { ",\"writable\":true}" }
        else { ",\"writable\":false,\"reason\":\"Managed usage event writes are unavailable\"}" });
}

root struct ManagedUsageActive {
    boot_epoch: u8[>..] = [],
    segment: u8[>..] = [],
    offset: i64 = 0,
    next_sequence: u64 = 0,
    retained_bytes: i64 = 0,
    retained_records: i64 = 0,
    reserved_bytes: i64 = 0,
    capacity: i64 = 0,
    writable: bool = false,
    ack_epoch: u8[>..] = [],
    ack_sequence: u64 = 0,
    oldest_epoch: u8[>..] = [],
    oldest_sequence: u64 = 0,
}

fn managed_usage_prepare_runtime(db: u64, spool: UsageSpool&) -> bool {
    if spool.managed_boot_epoch.len == 0 { return true; }
    if db == 0 || !db_exec(db, str(
        "DROP TABLE IF EXISTS managed_usage_writer;",
        "CREATE TABLE managed_usage_writer (id INTEGER PRIMARY KEY CHECK (id = 1),",
        "boot_epoch TEXT NOT NULL, segment TEXT NOT NULL, offset INTEGER NOT NULL, next_sequence INTEGER NOT NULL,",
        "retained_bytes INTEGER NOT NULL, retained_records INTEGER NOT NULL, reserved_bytes INTEGER NOT NULL,",
        "capacity INTEGER NOT NULL, writable INTEGER NOT NULL, ack_epoch TEXT NOT NULL, ack_sequence TEXT NOT NULL,",
        "oldest_epoch TEXT NOT NULL, oldest_sequence TEXT NOT NULL);",
    )) { return false; }
    let stmt = stmt_prepare(db, str(
        "INSERT INTO managed_usage_writer VALUES (1, ?1, ?2, ?3, 1, ?4, ?5, 0, ?6, 1, ?7, ?8, ?9, ?10);",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    let offset = stat_size(spool.managed_segment_file, false);
    return offset > 0 && stmt_bind_text(stmt, 1, spool.managed_boot_epoch) &&
        stmt_bind_text(stmt, 2, spool.managed_segment_file) && stmt_bind_i64(stmt, 3, offset) &&
        stmt_bind_i64(stmt, 4, spool.managed_retained_bytes) && stmt_bind_i64(stmt, 5, spool.managed_retained_records) &&
        stmt_bind_i64(stmt, 6, spool.managed_capacity) && stmt_bind_text(stmt, 7, spool.managed_ack_epoch) &&
        stmt_bind_text(stmt, 8, str(spool.managed_ack_sequence)) && stmt_bind_text(stmt, 9, spool.managed_oldest_epoch) &&
        stmt_bind_text(stmt, 10, str(spool.managed_oldest_sequence)) && stmt_step(stmt) == 0 && db_changes(db) == 1;
}

fn managed_usage_active_read(db: u64, current: ManagedUsageActive&) -> bool {
    if db == 0 { return false; }
    let stmt = stmt_prepare(db, str(
        "SELECT boot_epoch, segment, offset, next_sequence, retained_bytes, retained_records, ",
        "reserved_bytes, capacity, writable, ack_epoch, ack_sequence, oldest_epoch, oldest_sequence ",
        "FROM managed_usage_writer WHERE id = 1;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    if stmt_step(stmt) != 1 || !stmt_col_text(stmt, 0, current.boot_epoch) || !stmt_col_text(stmt, 1, current.segment) {
        return false;
    }
    current.offset = stmt_col_i64(stmt, 2);
    let sequence = stmt_col_i64(stmt, 3);
    if current.offset <= 0 || sequence <= 0 { return false; }
    current.next_sequence = sequence as! u64;
    current.retained_bytes = stmt_col_i64(stmt, 4);
    current.retained_records = stmt_col_i64(stmt, 5);
    current.reserved_bytes = stmt_col_i64(stmt, 6);
    current.capacity = stmt_col_i64(stmt, 7);
    current.writable = stmt_col_i64(stmt, 8) == 1 && stat_size(current.segment, false) == current.offset;
    var ack: u8[>..] = [];
    var oldest: u8[>..] = [];
    if !stmt_col_text(stmt, 9, current.ack_epoch) || !stmt_col_text(stmt, 10, ack) ||
        !stmt_col_text(stmt, 11, current.oldest_epoch) || !stmt_col_text(stmt, 12, oldest) { return false; }
    let ack_sequence, ack_valid = parse_uint(ack);
    let oldest_sequence, oldest_valid = parse_uint(oldest);
    current.ack_sequence = ack_sequence;
    current.oldest_sequence = oldest_sequence;
    return ack_valid && oldest_valid;
}

fn managed_usage_active_write(db: u64, current: ManagedUsageActive&) -> bool {
    let stmt = stmt_prepare(db, str(
        "UPDATE managed_usage_writer SET offset = ?1, next_sequence = ?2, retained_bytes = ?3,",
        "retained_records = ?4, reserved_bytes = ?5, writable = ?6, ack_epoch = ?7, ack_sequence = ?8,",
        "oldest_epoch = ?9, oldest_sequence = ?10 WHERE id = 1;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    return stmt_bind_i64(stmt, 1, current.offset) &&
        stmt_bind_i64(stmt, 2, current.next_sequence as! i64) &&
        stmt_bind_i64(stmt, 3, current.retained_bytes) &&
        stmt_bind_i64(stmt, 4, current.retained_records) &&
        stmt_bind_i64(stmt, 5, current.reserved_bytes) &&
        stmt_bind_i64(stmt, 6, if current.writable { 1 } else { 0 }) && stmt_bind_text(stmt, 7, current.ack_epoch) &&
        stmt_bind_text(stmt, 8, str(current.ack_sequence)) && stmt_bind_text(stmt, 9, current.oldest_epoch) &&
        stmt_bind_text(stmt, 10, str(current.oldest_sequence)) && stmt_step(stmt) == 0 && db_changes(db) == 1;
}

fn managed_usage_encode_record(
    gateway_id: const u8[:], boot_epoch: const u8[:], sequence: u64,
    event_id: const u8[:], payload: const u8[:], out: u8[>..]&,
) -> bool {
    if payload.len > 65536 || event_id.len != 36 { return false; }
    var digest: u8[>..] = [];
    var encoded: u8[>..] = [];
    if !sha256_hex(payload, digest) { return false; }
    b64_encode(payload, encoded);
    out.append("{\"schema\":");
    write_json_string(out, MANAGED_USAGE_RECORD_SCHEMA);
    out.append(",\"gateway_id\":");
    write_json_string(out, gateway_id);
    out.append(",\"boot_epoch\":");
    write_json_string(out, boot_epoch);
    out.append(",\"sequence\":");
    format(out, sequence);
    out.append(",\"event_id\":");
    write_json_string(out, event_id);
    out.append(",\"payload_base64\":");
    write_json_string(out, encoded);
    out.append(",\"payload_sha256\":");
    write_json_string(out, digest);
    out.append("}\n");
    return true;
}

fn managed_usage_write_events(
    db: u64, gateway_id: const u8[:], first_id: const u8[:], first: const u8[:],
    second_id: const u8[:], second: const u8[:], reservation_delta: i64,
    platform_id: const u8[:] = "", request_fields: const u8[:] = "", debit_fields: const u8[:] = "",
) -> bool {
    if db == 0 || !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    var current = ManagedUsageActive { .. };
    if !managed_usage_active_read(db, current) || !current.writable ||
        current.reserved_bytes < 0 || current.retained_bytes < 0 ||
        reservation_delta < -current.reserved_bytes || current.capacity < current.retained_bytes ||
        current.next_sequence >= 9223372036854775806 { return false; }
    let remaining = current.capacity - current.retained_bytes;
    if reservation_delta > remaining - current.reserved_bytes { return false; }
    let next_reserved = current.reserved_bytes + reservation_delta;
    var body: u8[>..] = [];
    if !managed_usage_encode_record(gateway_id, current.boot_epoch, current.next_sequence, first_id, first, body) {
        return false;
    }
    var count: i64 = 1;
    if second.len > 0 {
        if !managed_usage_encode_record(gateway_id, current.boot_epoch, current.next_sequence + 1, second_id, second, body) {
            return false;
        }
        count = 2;
    }
    if body.len > remaining - next_reserved { return false; }
    if platform_id.len > 0 && !platform_pending_update(db, gateway_id, platform_id, request_fields, debit_fields,
        reservation_delta > 0, true) { return false; }
    let offset = current.offset;
    current.offset += body.len;
    if current.retained_records == 0 {
        current.oldest_epoch.append(current.boot_epoch);
        current.oldest_sequence = current.next_sequence;
    }
    current.next_sequence += count as! u64;
    current.retained_bytes += body.len;
    current.retained_records += count;
    current.reserved_bytes = next_reserved;
    // Check start-side database writes before touching the file. The SQLite
    // transaction stays open until the append itself is durable.
    let starting = platform_id.len > 0 && reservation_delta > 0;
    if starting && !managed_usage_active_write(db, current) { return false; }
    let saved = append_private_state(current.segment, offset, body);
    if saved != 1 {
        if saved < 0 {
            // The journal change must not commit without the file append.
            let _ = db_exec(db, "ROLLBACK;");
            committed = true;
            let _ = db_exec(db, "UPDATE managed_usage_writer SET writable=0 WHERE id=1;");
        }
        return false;
    }
    if (!starting && !managed_usage_active_write(db, current)) || !db_exec(db, "COMMIT;") { return false; }
    committed = true;
    return true;
}

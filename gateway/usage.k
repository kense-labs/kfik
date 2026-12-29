namespace kgateway;

import std;
import os;
import json;

root struct UsageSpool {
    dir_path: u8[>..] = [],
    spool_file: u8[>..] = [],
    offset_file: u8[>..] = [],
    lock_file: u8[>..] = [],
    recorded_count: i64 = 0,
    flushed_offset: i64 = 0,
    managed_guard: i64 = 0,
    managed_boot_epoch: u8[>..] = [],
    managed_segment_file: u8[>..] = [],
    managed_next_sequence: u64 = 0,
    managed_ack_epoch: u8[>..] = [],
    managed_ack_sequence: u64 = 0,
    managed_oldest_epoch: u8[>..] = [],
    managed_oldest_sequence: u64 = 0,
    managed_retained_records: i64 = 0,
    managed_retained_bytes: i64 = 0,
    managed_capacity: i64 = 0,
}

fn usage_spool_write_state(sp: UsageSpool&, path: const u8[:], body: const u8[:]) -> bool {
    return write_file_atomic(path, body) && chmod_private(path) && sync_path(path) && sync_path(sp.dir_path);
}

fn usage_spool_save_offset(sp: UsageSpool&, offset: i64) -> bool {
    if !usage_spool_write_state(sp, sp.offset_file, str(offset)) { return false; }
    sp.flushed_offset = offset;
    return true;
}

// Call with the append lock held. If compaction replaced the spool but the
// process stopped before resetting the cursor, repair it before the next append.
fn usage_spool_load_offset(sp: UsageSpool&) -> bool {
    sp.flushed_offset = 0;
    if stat_kind(sp.offset_file, false) == 0 { return true; }
    var raw: u8[>..] = [];
    if !read_file(sp.offset_file, raw) { return false; }
    let v, ok = parse_i64_slice(trim_ascii(raw));
    if !ok || v < 0 { return false; }
    let size = if stat_kind(sp.spool_file, false) == 0 { 0 } else { stat_size(sp.spool_file, false) };
    if size < 0 { return false; }
    if v > size { return usage_spool_save_offset(sp, 0); }
    sp.flushed_offset = v;
    return true;
}

// flock_open is nonblocking. Allow concurrent workers to finish brief local
// writes, without holding this lock across the collector round trip.
fn usage_spool_lock(sp: UsageSpool&) -> i64 {
    for _ in 1000 {
        let lk = flock_open(sp.lock_file);
        if lk > 0 { return lk; }
        if stop_requested() { break; }
        sleep_ms(1);
    }
    return -1;
}

fn usage_spool_init(sp: UsageSpool&, dir: const u8[:]) -> bool {
    sp.dir_path.clear();
    sp.spool_file.clear();
    sp.offset_file.clear();
    sp.lock_file.clear();
    sp.flushed_offset = 0;
    if dir.len == 0 { return true; }
    let _ = make_dir(dir);
    let _ = chmod_private(dir);
    sp.dir_path.append(dir);
    sp.spool_file.append(dir);
    if !ends_with(dir, "/") { sp.spool_file.push('/'); }
    sp.spool_file.append("usage.jsonl");
    sp.offset_file.append(dir);
    if !ends_with(dir, "/") { sp.offset_file.push('/'); }
    sp.offset_file.append("usage.offset");
    sp.lock_file.append(dir);
    if !ends_with(dir, "/") { sp.lock_file.push('/'); }
    sp.lock_file.append("usage.lock");
    let lk = usage_spool_lock(sp);
    if lk <= 0 { return false; }
    defer flock_close(lk);
    return usage_spool_load_offset(sp);
}

fn usage_spool_record_tokens(
    sp: UsageSpool&,
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    operation: const u8[:],
    urn: const u8[:],
    egress_bytes: i64,
    status_code: i32,
    prompt_tokens: i64,
    completion_tokens: i64,
) -> bool {
    if sp.spool_file.len == 0 { return true; }
    var ts: u8[>..] = [];
    format_rfc3339(now_unix_us(), ts);
    var line: u8[>..] = [];
    line.append("{\"completion_tokens\":");
    format(line, completion_tokens);
    line.append(",\"egress_bytes\":");
    format(line, egress_bytes);
    line.append(",\"env\":");
    write_json_string(line, env_name);
    line.append(",\"operation\":");
    write_json_string(line, operation);
    line.append(",\"project\":");
    write_json_string(line, project);
    line.append(",\"prompt_tokens\":");
    format(line, prompt_tokens);
    line.append(",\"requests\":1,\"status\":");
    format(line, status_code);
    line.append(",\"tenant\":");
    write_json_string(line, tenant);
    line.append(",\"ts\":");
    write_json_string(line, ts);
    line.append(",\"urn\":");
    write_json_string(line, urn);
    line.append("}\n");

    let lk = usage_spool_lock(sp);
    if lk <= 0 { return false; }
    defer flock_close(lk);
    if !usage_spool_load_offset(sp) { return false; }
    // A short append must not leave a partial JSON object in front of the
    // next record. The durable writer restores the previous EOF on failure.
    let kind = stat_kind(sp.spool_file, false);
    if kind == 0 {
        if write_private_state(sp.spool_file, line) != 1 { return false; }
    } else if kind != 1 || !chmod_private(sp.spool_file) ||
        append_private_state(sp.spool_file, stat_size(sp.spool_file, false), line) != 1 {
        return false;
    }
    sp.recorded_count++;
    return true;
}

fn usage_spool_record(
    sp: UsageSpool&,
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    operation: const u8[:],
    urn: const u8[:],
    egress_bytes: i64,
    status_code: i32,
) -> bool {
    return usage_spool_record_tokens(sp, tenant, project, env_name, operation, urn, egress_bytes, status_code, 0, 0);
}

fn usage_spool_read_pending(sp: UsageSpool&, out: u8[>..]&) -> i64 {
    if sp.spool_file.len == 0 { return 0; }
    if !usage_spool_load_offset(sp) { return -1; }
    if stat_kind(sp.spool_file, false) == 0 { return 0; }
    var all: u8[>..] = [];
    if !read_file(sp.spool_file, all) || sp.flushed_offset > all.len { return -1; }
    let pending = all[sp.flushed_offset..];
    if pending.len > 0 && pending[pending.len - 1] != '\n' { return -1; }
    out.append(pending);
    var lines: i64 = 0;
    for c in pending {
        if c == '\n' { lines++; }
    }
    return lines;
}

fn usage_spool_clear_pending(sp: UsageSpool&) -> bool {
    let path = str(sp.dir_path, "/usage.pending");
    return stat_kind(path, false) == 0 || (delete_file(path) && sync_path(sp.dir_path));
}

fn usage_spool_mark_flushed(sp: UsageSpool&, byte_count: i64) -> bool {
    let size = stat_size(sp.spool_file, false);
    if byte_count < 0 || size < sp.flushed_offset || byte_count > size - sp.flushed_offset { return false; }
    if !usage_spool_save_offset(sp, sp.flushed_offset + byte_count) || !usage_spool_clear_pending(sp) { return false; }
    if size < 65536 || size != sp.flushed_offset { return true; }
    // A failed replace leaves the old offset in place. If only the last step
    // fails, usage_spool_load_offset repairs it under the same lock.
    return usage_spool_write_state(sp, sp.spool_file, "") && usage_spool_save_offset(sp, 0);
}

// A pending delivery freezes the exact byte range and its UUID. Appends made
// during an unsuccessful POST belong to the next delivery.
fn usage_spool_prepare(sp: UsageSpool&, batch: u8[>..]&, pending: u8[>..]&) -> i64 {
    let lk = usage_spool_lock(sp);
    if lk <= 0 { return -1; }
    defer flock_close(lk);
    var data: u8[>..] = [];
    var count = usage_spool_read_pending(sp, data);
    if count < 0 { return -1; }
    let path = str(sp.dir_path, "/usage.pending");
    if stat_kind(path, false) != 0 {
        var raw: u8[>..] = [];
        if !read_file(path, raw) { return -1; }
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(raw, doc, dec);
        let id, valid = json::as_string(json::member(root, "id"));
        let start, sok = json::as_i64(json::member(root, "start"));
        let end, eok = json::as_i64(json::member(root, "end"));
        if !valid || !valid_identifier(id) || !sok || !eok || start < 0 || end <= start { return -1; }
        if end <= sp.flushed_offset {
            if !usage_spool_clear_pending(sp) { return -1; }
        } else {
            if start != sp.flushed_offset || end - start > data.len || data[end - start - 1] != '\n' { return -1; }
            if !sync_path(path) || !sync_path(sp.dir_path) { return -1; }
            batch.append(id);
            pending.append(data[..end - start]);
            var lines: i64 = 0;
            for c in pending { if c == '\n' { lines++; } }
            return lines;
        }
    }
    if count == 0 { return 0; }
    // A backlog can outgrow the receiver's HTTP body limit. Leave room for
    // JSON escaping (up to six bytes per byte) and never split a record.
    let limit = HTTP_BUFFERED_BODY_LIMIT / 8;
    if data.len > limit {
        var end = limit;
        while end > 0 && data[end - 1] != '\n' { end--; }
        if end == 0 { end = find_byte(data, '\n') + 1; }
        if end <= 0 { return -1; }
        data.resize(end);
        count = 0;
        for c in data { if c == '\n' { count++; } }
    }
    if !uuid_v4(batch) { return -1; }
    let marker = str("{\"id\":\"", batch, "\",\"start\":", sp.flushed_offset, ",\"end\":", sp.flushed_offset + data.len, "}");
    if !usage_spool_write_state(sp, path, marker) { return -1; }
    pending.append(data);
    return count;
}

fn usage_spool_ack(body: const u8[:], batch: const u8[:], lines: i64) -> bool {
    // Older external collectors acknowledge a whole POST with an empty 2xx.
    if body.len == 0 { return true; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(body, doc, dec);
    let accepted, valid = json::as_i64(json::member(root, "accepted"));
    if !valid || accepted != lines { return false; }
    let id = json::member(root, "batch_id");
    if !id { return true; }
    let value, ok = json::as_string(id);
    return ok && bytes_eq(value, batch);
}

fn usage_spool_flush_batch(
    sp: UsageSpool&,
    endpoint: const u8[:],
    token: const u8[:],
    ca_file: const u8[:],
    out_lines: i64&,
    out_bytes: i64&,
    cancel: u64 = 0,
) -> bool {
    out_lines = 0;
    out_bytes = 0;
    if sp.spool_file.len == 0 { return true; }
    let sender = flock_open(str(sp.dir_path, "/usage.send.lock"));
    if sender <= 0 { return false; }
    defer flock_close(sender);
    var batch: u8[>..] = [];
    var pending: u8[>..] = [];
    let n_lines = usage_spool_prepare(sp, batch, pending);
    if n_lines <= 0 { return n_lines == 0; }
    let start = sp.flushed_offset;
    if endpoint.len == 0 { return false; }
    var hdrs: u8[>..] = [];
    hdrs.append("Content-Type: application/json\r\n");
    if token.len > 0 {
        hdrs.append("Authorization: Bearer ");
        hdrs.append(token);
        hdrs.append("\r\n");
    }
    var body_j: u8[>..] = [];
    body_j.append("{\"batch_id\":");
    write_json_string(body_j, batch);
    body_j.append(",\"records_jsonl\":");
    write_json_string(body_j, pending);
    body_j.push('}');
    var resp = HttpMessage { .. };
    if !http_client_request_timeout("POST", endpoint, hdrs, body_j, ca_file, "", "", 10000, resp, "", -1, false, true, cancel) ||
        resp.status_code < 200 || resp.status_code >= 300 ||
        !usage_spool_ack(msg_str(resp, resp.body), batch, n_lines) { return false; }
    let lk = usage_spool_lock(sp);
    if lk <= 0 { return false; }
    defer flock_close(lk);
    if !usage_spool_load_offset(sp) || sp.flushed_offset != start ||
        !usage_spool_mark_flushed(sp, pending.len) { return false; }
    out_lines = n_lines;
    out_bytes = pending.len;
    return true;
}

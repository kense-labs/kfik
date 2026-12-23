namespace kgateway;

import std;
import os;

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

fn usage_spool_load_offset(sp: UsageSpool&) {
    if sp.offset_file.len == 0 || !file_exists(sp.offset_file) { return; }
    var raw: u8[>..] = [];
    if !read_file(sp.offset_file, raw) { return; }
    let v, ok = parse_i64_slice(trim_ascii(raw));
    if ok && v >= 0 {
        sp.flushed_offset = v;
    }
}

fn usage_spool_save_offset(sp: UsageSpool&) {
    if sp.offset_file.len == 0 { return; }
    var s: u8[>..] = [];
    format(s, sp.flushed_offset);
    let _ = write_file_atomic(sp.offset_file, s);
    let _ = chmod_private(sp.offset_file);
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
    if file_exists(sp.spool_file) {
        usage_spool_load_offset(sp);
    } else {
        sp.flushed_offset = 0;
        if file_exists(sp.offset_file) { usage_spool_save_offset(sp); }
    }
    return true;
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
    sp.recorded_count += 1;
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

    var lk: i64 = -1;
    if sp.lock_file.len > 0 { lk = flock_open(sp.lock_file); }
    defer if lk >= 0 { flock_close(lk); };
    if !append_file(sp.spool_file, line) { return false; }
    let _ = chmod_private(sp.spool_file);
    let _ = sync_path(sp.spool_file);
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
    usage_spool_load_offset(sp);
    if sp.spool_file.len == 0 || !file_exists(sp.spool_file) { return 0; }
    var all: u8[>..] = [];
    if !read_file(sp.spool_file, all) { return 0; }
    if sp.flushed_offset > all.len {
        sp.flushed_offset = all.len;
        usage_spool_save_offset(sp);
        return 0;
    }
    if sp.flushed_offset == all.len { return 0; }
    let pending = all[sp.flushed_offset..];
    out.append(pending);
    var lines: i64 = 0;
    for i in pending.len {
        if pending[i] == '\n' { lines++; }
    }
    return lines;
}

fn usage_spool_mark_flushed(sp: UsageSpool&, byte_count: i64) {
    sp.flushed_offset += byte_count;
    usage_spool_save_offset(sp);
    if sp.spool_file.len > 0 && file_exists(sp.spool_file) {
        var all: u8[>..] = [];
        if read_file(sp.spool_file, all) && sp.flushed_offset >= all.len && all.len >= 65536 {
            let _ = write_file_atomic(sp.spool_file, "");
            let _ = chmod_private(sp.spool_file);
            sp.flushed_offset = 0;
            usage_spool_save_offset(sp);
        }
    }
}

fn usage_spool_flush_batch(
    sp: UsageSpool&,
    endpoint: const u8[:],
    token: const u8[:],
    ca_file: const u8[:],
    out_lines: i64&,
    out_bytes: i64&,
) -> bool {
    out_lines = 0;
    out_bytes = 0;
    var lk: i64 = -1;
    if sp.lock_file.len > 0 {
        lk = flock_open(sp.lock_file);
        if lk < 0 { return false; }
    }
    defer if lk >= 0 { flock_close(lk); };

    var pending: u8[>..] = [];
    let n_lines = usage_spool_read_pending(sp, pending);
    out_lines = n_lines;
    out_bytes = pending.len;
    if n_lines <= 0 || pending.len == 0 { return true; }

    if endpoint.len > 0 {
        var hdrs: u8[>..] = [];
        hdrs.append("Content-Type: application/json\r\n");
        if token.len > 0 {
            hdrs.append("Authorization: Bearer ");
            hdrs.append(token);
            hdrs.append("\r\n");
        }
        var body_j: u8[>..] = [];
        body_j.append("{\"records_jsonl\":");
        write_json_string(body_j, pending);
        body_j.push('}');
        var resp = HttpMessage { .. };
        if !http_client_request("POST", endpoint, hdrs, body_j, ca_file, "", "", resp)
            || resp.status_code < 200 || resp.status_code >= 300
        {
            return false;
        }
    }
    usage_spool_mark_flushed(sp, pending.len);
    return true;
}

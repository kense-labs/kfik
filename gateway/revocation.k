namespace kgateway;

import std;
import json;

let REVOCATION_SCHEMA = "kgateway.platform-revocations.v1";
let REVOCATION_BODY_LIMIT: i64 = 256 * 1024;
let BUDGET_LEDGER_LIMIT: i64 = 16 * 1024 * 1024;

struct RevocationChange {
    subject: u8[..128] = [],
    through_generation: u64 = 0,
}

root struct RevocationUpdate {
    gateway_id: u8[>..] = [],
    sequence: u64 = 0,
    issued_at: i64 = 0,
    valid_until: i64 = 0,
    more: bool = false,
    changes: RevocationChange[>..] = [],
}

fn revocation_parse_change(r: json::Reader&, scratch: u8[>..]&, change: RevocationChange&) {
    var seen: u8 = 0;
    json::each_member(r) { key =>
        if bytes_eq(key, "subject") && (seen & 1) == 0 {
            seen |= 1;
            let subject = json::read_string(r, scratch);
            if !valid_identifier(subject) { json::fail(r, "invalid revocation subject"); }
            else { change.subject.append(subject); }
        } else if bytes_eq(key, "through_generation") && (seen & 2) == 0 {
            seen |= 2;
            change.through_generation = snapshot_read_revision(r);
        } else {
            json::fail(r, "unexpected revocation change field");
        }
    };
    if seen != 3 || change.through_generation == 0 { json::fail(r, "invalid revocation change"); }
}

fn revocation_parse(text: const u8[:], update: RevocationUpdate&) -> bool {
    var r = json::reader(text);
    var scratch: u8[>..] = [];
    var seen: u8 = 0;
    json::each_member(r) { key =>
        let field: u8 = if bytes_eq(key, "schema") { 1 }
            else if bytes_eq(key, "gateway_id") { 2 }
            else if bytes_eq(key, "sequence") { 4 }
            else if bytes_eq(key, "issued_at") { 8 }
            else if bytes_eq(key, "valid_until") { 16 }
            else if bytes_eq(key, "more") { 32 }
            else if bytes_eq(key, "changes") { 64 }
            else { 0 };
        if field == 0 || (seen & field) != 0 {
            json::fail(r, "unexpected revocation field");
        } else {
            seen |= field;
            match field {
                1 => {
                    let schema = json::read_string(r, scratch);
                    if !bytes_eq(schema, REVOCATION_SCHEMA) && !bytes_eq(schema, "kfik.platform-revocations.v1") {
                        json::fail(r, "invalid revocation schema");
                    }
                },
                2 => {
                    if !snapshot_uuid(json::read_string(r, scratch), update.gateway_id) {
                        json::fail(r, "invalid revocation gateway ID");
                    }
                },
                4 => { update.sequence = snapshot_read_revision(r); },
                8 => { update.issued_at = snapshot_read_timestamp(r, scratch); },
                16 => { update.valid_until = snapshot_read_timestamp(r, scratch); },
                32 => { update.more = json::read_bool(r); },
                _ => {
                    json::each_element(r) {
                        if update.changes.len >= 1024 {
                            json::fail(r, "too many revocations");
                        } else {
                            var change = RevocationChange { .. };
                            revocation_parse_change(r, scratch, change);
                            for i in update.changes.len {
                                if bytes_eq(update.changes[i].subject, change.subject) {
                                    json::fail(r, "duplicate revocation subject");
                                }
                            }
                            update.changes.push(change);
                        }
                    };
                },
            }
        }
    };
    return json::finish(r) && (seen & 95) == 95 && update.sequence > 0;
}

fn revocation_write_update(update: RevocationUpdate&, out: u8[>..]&) {
    out.append("{\"schema\":");
    write_json_string(out, REVOCATION_SCHEMA);
    out.append(",\"gateway_id\":");
    write_json_string(out, update.gateway_id);
    out.append(",\"sequence\":");
    format(out, update.sequence);
    out.append(",\"issued_at\":");
    snapshot_write_time(out, update.issued_at);
    out.append(",\"valid_until\":");
    snapshot_write_time(out, update.valid_until);
    out.append(",\"more\":");
    out.append(if update.more { "true" } else { "false" });
    out.append(",\"changes\":[");
    for i in update.changes.len {
        if i > 0 { out.push(','); }
        let change .= update.changes[i];
        out.append("{\"subject\":");
        write_json_string(out, change.subject);
        out.append(",\"through_generation\":");
        format(out, change.through_generation);
        out.push('}');
    }
    out.append("]}");
}

fn revocation_same_update(left: RevocationUpdate&, right: RevocationUpdate&) -> bool {
    if left.sequence != right.sequence || left.issued_at != right.issued_at ||
        left.valid_until != right.valid_until || left.more != right.more ||
        left.changes.len != right.changes.len { return false; }
    for i in left.changes.len {
        if !bytes_eq(left.changes[i].subject, right.changes[i].subject) ||
            left.changes[i].through_generation != right.changes[i].through_generation { return false; }
    }
    return true;
}

fn revocation_read_ledger(
    path: const u8[:],
    gateway_id: const u8[:],
    spent: u8[>..]&,
    last: RevocationUpdate&,
    revoked: RevocationChange[>..]&,
) -> bool {
    var raw: u8[>..] = [];
    let read_status = read_private_state(path, BUDGET_LEDGER_LIMIT, raw);
    if read_status == 0 {
        spent.append("{}");
        return true;
    }
    if read_status < 0 { return false; }
    var r = json::reader(raw);
    var scratch: u8[>..] = [];
    var fields: u8 = 0;
    var revocation_fields: u8 = 0;
    json::each_member(r) { key =>
        if bytes_eq(key, "schema") && (fields & 1) == 0 {
            fields |= 1;
            if json::read_int(r) != 1 { json::fail(r, "unsupported budget ledger schema"); }
        } else if bytes_eq(key, "gateway_id") && (fields & 2) == 0 {
            fields |= 2;
            var id: u8[>..] = [];
            if !snapshot_uuid(json::read_string(r, scratch), id) || !bytes_eq(id, gateway_id) {
                json::fail(r, "budget ledger belongs to another gateway");
            }
        } else if bytes_eq(key, "spent") && (fields & 4) == 0 {
            fields |= 4;
            if json::peek(r) != '{' { json::fail(r, "expected budget spending object"); }
            else {
                let begin = r.pos;
                json::skip(r);
                spent.append(raw[begin..r.pos]);
            }
        } else if bytes_eq(key, "revocations") && (fields & 8) == 0 {
            fields |= 8;
            json::each_member(r) { name =>
                if bytes_eq(name, "last") && (revocation_fields & 1) == 0 {
                    revocation_fields |= 1;
                    if json::peek(r) == 'n' { json::word(r, "null"); }
                    else {
                        let begin = r.pos;
                        json::skip(r);
                        if !revocation_parse(raw[begin..r.pos], last) || !bytes_eq(last.gateway_id, gateway_id) {
                            json::fail(r, "invalid previous revocation update");
                        }
                    }
                } else if bytes_eq(name, "revoked") && (revocation_fields & 2) == 0 {
                    revocation_fields |= 2;
                    json::each_member(r) { subject =>
                        let generation = snapshot_read_revision(r);
                        if !valid_identifier(subject) || generation == 0 {
                            json::fail(r, "invalid revoked subject");
                        } else {
                            var change = RevocationChange { through_generation: generation, .. };
                            change.subject.append(subject);
                            revoked.push(change);
                        }
                    };
                } else {
                    json::fail(r, "unexpected revocation ledger field");
                }
            };
        } else {
            json::fail(r, "unexpected budget ledger field");
        }
    };
    return json::finish(r) && (fields & 7) == 7 && ((fields & 8) == 0 || revocation_fields == 3);
}

fn revocation_write_ledger(
    path: const u8[:],
    spent: const u8[:],
    update: RevocationUpdate&,
    revoked: RevocationChange[>..]&,
) -> bool {
    var out: u8[>..] = [];
    out.append("{\"schema\":1,\"gateway_id\":");
    write_json_string(out, update.gateway_id);
    out.append(",\"spent\":");
    out.append(spent);
    out.append(",\"revocations\":{\"last\":");
    revocation_write_update(update, out);
    out.append(",\"revoked\":{");
    for i in revoked.len {
        if i != 0 { out.push(','); }
        write_json_string(out, revoked[i].subject);
        out.push(':');
        format(out, revoked[i].through_generation);
    }
    out.append("}}}");
    return out.len <= BUDGET_LEDGER_LIMIT && write_private_state(path, out) == 1;
}

fn revocation_status_json(gateway_id: const u8[:], last: RevocationUpdate&, out: u8[>..]&) {
    out.append("{\"gateway_id\":");
    write_json_string(out, gateway_id);
    out.append(",\"sequence\":");
    format(out, last.sequence);
    out.append(",\"valid_until\":");
    if last.sequence == 0 { out.append("null"); }
    else { snapshot_write_time(out, last.valid_until); }
    out.append(",\"fresh\":");
    let fresh = last.sequence > 0 && !last.more && last.valid_until > now_unix_us();
    out.append(if fresh { "true}" } else { "false}" });
}

fn revocation_initialize(pa: PlatformAdmission&, cfg: GatewayConfig&, managed: bool) -> bool {
    if !managed || !cfg.managed_platform_configured { return true; }
    let path = cfg_str(cfg, cfg.budget_state_file);
    var gateway_id: u8[>..] = [];
    if path.len == 0 || !snapshot_uuid(cfg_str(cfg, cfg.gateway_id), gateway_id) { return false; }
    var lock_path: u8[>..] = [];
    lock_path.append(path);
    lock_path.append(".lock");
    let lock = flock_open(lock_path);
    if lock <= 0 { return false; }
    var spent: u8[>..] = [];
    var last = RevocationUpdate { .. };
    var revoked: RevocationChange[>..] = [];
    if !revocation_read_ledger(path, gateway_id, spent, last, revoked) {
        flock_close(lock);
        return false;
    }
    pa.managed_budget_path.append(path);
    pa.managed_budget_lock = lock;
    pa.managed_revocation_sequence = last.sequence;
    return true;
}

fn revocation_access(
    pa: PlatformAdmission&,
    gateway_id: const u8[:],
    method: const u8[:],
    body: const u8[:],
    out: u8[>..]&,
) -> i32 {
    platform_budget_enter();
    defer platform_budget_leave();
    if pa.managed_budget_path.len == 0 || !platform_budget_available() { return 503; }
    var spent: u8[>..] = [];
    var last = RevocationUpdate { .. };
    var revoked: RevocationChange[>..] = [];
    if !revocation_read_ledger(pa.managed_budget_path, gateway_id, spent, last, revoked) ||
        last.sequence != pa.managed_revocation_sequence {
        platform_budget_disable();
        return 503;
    }
    if bytes_eq(method, "GET") {
        revocation_status_json(gateway_id, last, out);
        return 200;
    }
    if !bytes_eq(method, "POST") { return 405; }
    if body.len > REVOCATION_BODY_LIMIT { return 413; }
    var update = RevocationUpdate { .. };
    if !revocation_parse(body, update) { return 400; }
    if !bytes_eq(gateway_id, update.gateway_id) { return 422; }
    if update.sequence == last.sequence {
        if !revocation_same_update(update, last) { return 409; }
        revocation_status_json(gateway_id, last, out);
        return 200;
    }
    if update.sequence - 1 != last.sequence { return 409; }
    let now = now_unix_us();
    if update.valid_until <= now || update.valid_until <= update.issued_at ||
        update.valid_until - update.issued_at > 120000000 || update.issued_at > now + 5000000 ||
        (last.sequence > 0 && update.issued_at < last.issued_at) { return 422; }
    for change in update.changes {
        var existing = -1;
        for i in revoked.len {
            if bytes_eq(revoked[i].subject, change.subject) {
                existing = i;
                break;
            }
        }
        if existing < 0 { revoked.push(change); }
        else if revoked[existing].through_generation < change.through_generation {
            revoked[existing].through_generation = change.through_generation;
        }
    }
    var compacted: u8[>..] = [];
    if !platform_budget_compact(spent, now, compacted) ||
        !revocation_write_ledger(pa.managed_budget_path, compacted, update, revoked) {
        platform_budget_disable();
        return 503;
    }
    pa.managed_revocation_sequence = update.sequence;
    revocation_status_json(gateway_id, update, out);
    return 200;
}

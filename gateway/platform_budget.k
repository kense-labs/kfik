namespace kgateway;

import std;
import json;

struct PlatformLeaseDebit {
    id: u8[..36] = [],
    original: Span,
    requests: i64 = 0,
    expires_at: i64 = 0,
    starts_at: i64 = 0,
    used: i64 = 0,
}

root struct PlatformBudgetReceipt {
    leases: PlatformLeaseDebit[..3] = [],
    charged_at: i64 = 0,
    expires_at: i64 = 0,
    starts_at: i64 = 0,
}

fn platform_optional_date(node: json::Node?, out: i64&) -> bool {
    if !node { return true; }
    match node.val {
        Null => { return true; },
        _ => { return platform_json_timestamp(node, out); },
    }
}

fn platform_scope_leases(
    leases: json::Node?, credential: json::Node&, gateway_id: const u8[:],
    operation: const u8[:], now: i64, lease_json: u8[>..]&, selected: PlatformLeaseDebit[..3]&,
) -> bool {
    if !leases || !platform_array(leases) { return false; }
    let tenant, _ = json::as_string(json::member(credential, "tenant"));
    let project, _ = json::as_string(json::member(credential, "project"));
    let environment, _ = json::as_string(json::member(credential, "env"));
    var required: bool[3] = [true, false, false];
    var available: PlatformLeaseDebit[3] = [PlatformLeaseDebit { .. }; 3];
    var lease = leases.first;
    while lease {
        let scope_tenant, _ = json::as_string(json::member(lease, "tenant"));
        let scope_operation, _ = json::as_string(json::member(lease, "operation"));
        let scope_project, project_bound = json::as_string(json::member(lease, "project"));
        let scope_env, env_bound = json::as_string(json::member(lease, "env"));
        if !bytes_eq(scope_tenant, tenant) || !bytes_eq(scope_operation, operation) ||
            (project_bound && !bytes_eq(scope_project, project)) ||
            (env_bound && !bytes_eq(scope_env, environment)) {
            lease .= lease.next;
            continue;
        }
        let scope = if env_bound { 2 } else if project_bound { 1 } else { 0 };
        required[scope] = true;
        var expires: i64 = 0;
        var starts: i64 = 0;
        let raw_gateway, _ = json::as_string(json::member(lease, "gateway_id"));
        var gateway: u8[>..] = [];
        let allowance, valid = json::as_i64(json::member(lease, "requests"));
        if !snapshot_uuid(raw_gateway, gateway) || !bytes_eq(gateway, gateway_id) ||
            !platform_json_timestamp(json::member(lease, "expires_at"), expires) ||
            !platform_optional_date(json::member(lease, "starts_at"), starts) ||
            !valid || allowance < 0 { return false; }
        if starts <= now && expires > now {
            if available[scope].id.len > 0 { return false; }
            let raw_id, _ = json::as_string(json::member(lease, "id"));
            var lease_id: u8[>..] = [];
            if !canonical_uuid_str(raw_id, lease_id) { return false; }
            var encoded: u8[>..] = [];
            write_json_node(encoded, lease, JsonStyle.Compact, 0);
            available[scope].original = arena_push(lease_json, encoded);
            available[scope].id.append(lease_id);
            available[scope].requests = allowance;
            available[scope].expires_at = expires;
            available[scope].starts_at = starts;
        }
        lease .= lease.next;
    }
    for i in 3 {
        if !required[i] { continue; }
        if available[i].id.len == 0 || available[i].expires_at != available[0].expires_at { return false; }
        for p in selected {
            if bytes_eq(p.id, available[i].id) { return false; }
        }
        selected.push(available[i]);
    }
    return true;
}

fn platform_budget_same_lease(old: json::Node?, next: json::Node?) -> bool {
    if !platform_object(old) || !platform_object(next) { return false; }
    for key in ["id", "gateway_id", "tenant", "project", "env", "operation"] {
        let prior, prior_known = json::as_string(json::member(old, key));
        let active, active_known = json::as_string(json::member(next, key));
        if prior_known != active_known || !bytes_eq(prior, active) { return false; }
    }
    for key in ["expires_at", "starts_at"] {
        var prior: i64 = 0;
        var active: i64 = 0;
        if !platform_optional_date(json::member(old, key), prior) ||
            !platform_optional_date(json::member(next, key), active) || prior != active {
            return false;
        }
    }
    let old_requests, old_known = json::as_i64(json::member(old, "requests"));
    let requests, known = json::as_i64(json::member(next, "requests"));
    return old_known && known && old_requests == requests;
}

// Both revocation refreshes and debits rewrite the same ledger. Reclaim
// expired windows on either path, including the first refresh after restart.
fn platform_budget_copy_history(
    spending: const u8[:], spent: json::Node?, receipt: PlatformBudgetReceipt&, now: i64,
    out: u8[>..]&, entries: i64&,
) -> bool {
    if !spent { return false; }
    out.push('{');
    var reader = json::reader(spending);
    entries = 0;
    // The parsed children and the raw byte ranges follow the same input order.
    // Advance them together so expiry checks stay linear in ledger size.
    var item = spent.first;
    json::each_member(reader) { id =>
        let _ = json::peek(reader);
        let begin = reader.pos;
        json::skip(reader);
        var replaced = false;
        for lease in receipt.leases {
            if bytes_eq(id, lease.id) { replaced = true; }
        }
        if !replaced {
            // Keep unknown formats and a full day of history for clock skew and
            // restart. Leases outside this grace period cannot pass admission.
            var expiry: i64 = 0;
            let prior = json::member(item, "lease");
            if platform_json_timestamp(json::member(prior, "expires_at"), expiry) &&
                expiry > 0 && expiry <= now - 86400000000 { replaced = true; }
        }
        if item { item .= item.next; }
        if !replaced {
            if entries > 0 { out.push(','); }
            entries++;
            write_json_string(out, id);
            out.push(':');
            out.append(spending[begin..reader.pos]);
        }
    };
    return json::finish(reader);
}

fn platform_budget_compact(spending: const u8[:], now: i64, out: u8[>..]&) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let spent, _ = json::parse(spending, doc, decoded);
    var empty = PlatformBudgetReceipt { .. };
    var entries = 0;
    if !platform_object(spent) || !platform_budget_copy_history(spending, spent, empty, now, out, entries) { return false; }
    out.push('}');
    return true;
}

fn platform_budget_prepare_spending(
    spending: const u8[:], lease_json: const u8[:], receipt: PlatformBudgetReceipt&,
    cost: i64, out: u8[>..]&, now: i64,
) -> i32 {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let spent, _ = json::parse(spending, doc, decoded);
    if !platform_object(spent) || !spent || cost <= 0 { return 503; }
    for index in receipt.leases.len {
        let lease .= receipt.leases[index];
        let saved = json::member(spent, lease.id);
        if saved {
            var candidate_doc: json::Node[>..] = [];
            var candidate_text: u8[>..] = [];
            let active, _ = json::parse(span_slice(lease_json, lease.original), candidate_doc, candidate_text);
            let prior = json::member(saved, "lease");
            let used, known = json::as_i64(json::member(saved, "requests"));
            if !known || used < 0 || used > lease.requests || !platform_budget_same_lease(prior, active) { return 503; }
            lease.used = used;
        }
        if cost > lease.requests - lease.used { return 429; }
        lease.used += cost;
    }
    var entries = 0;
    if !platform_budget_copy_history(spending, spent, receipt, now, out, entries) { return 503; }
    for lease in receipt.leases {
        if entries > 0 { out.push(','); }
        entries++;
        write_json_string(out, lease.id);
        out.append(":{\"lease\":");
        out.append(span_slice(lease_json, lease.original));
        out.append(",\"requests\":");
        format(out, lease.used);
        out.push('}');
    }
    out.push('}');
    return 200;
}

fn platform_check_revocation(last: RevocationUpdate&, revoked: RevocationChange[>..]&,
    subject: const u8[:], generation: u64, now: i64) -> i32 {
    if last.sequence == 0 || last.more || last.valid_until <= now { return 503; }
    for change in revoked {
        if bytes_eq(change.subject, subject) && generation <= change.through_generation { return 401; }
    }
    return 200;
}

fn platform_budget_debit(
    cfg: GatewayConfig&, gateway_id: const u8[:], credential: json::Node&, operation: const u8[:],
    leases: json::Node?, cost: i64, out: PlatformBudgetReceipt&, db: u64, invocation: PlatformInvocation&,
) -> i32 {
    platform_budget_enter();
    defer platform_budget_leave();
    if !platform_budget_available() { return 503; }
    let path = cfg_str(cfg, cfg.budget_state_file);
    var spent: u8[>..] = [];
    var last = RevocationUpdate { .. };
    var revoked: RevocationChange[>..] = [];
    if path.len == 0 || !revocation_read_ledger(path, gateway_id, spent, last, revoked) {
        platform_budget_disable();
        return 503;
    }
    let now = now_unix_us();
    let subject, _ = json::as_string(json::member(credential, "subject"));
    let generation, valid = json::as_i64(json::member(credential, "generation"));
    if !valid || generation <= 0 || !valid_identifier(subject) { return 503; }
    let active = platform_check_revocation(last, revoked, subject, generation as! u64, now);
    if active != 200 { return active; }
    var raw_leases: u8[>..] = [];
    if !platform_scope_leases(leases, credential, gateway_id, operation, now, raw_leases, out.leases) {
        return 503;
    }
    var next: u8[>..] = [];
    let debit = platform_budget_prepare_spending(spent, raw_leases, out, cost, next, now);
    if debit != 200 { return debit; }
    out.charged_at = now;
    out.expires_at = out.leases[0].expires_at;
    for lease in out.leases {
        out.starts_at = max(out.starts_at, lease.starts_at);
        out.expires_at = min(out.expires_at, lease.expires_at);
    }
    // Serialize the durable start and terminal space reservation with the
    // debit. A full or unavailable usage writer must leave the ledger untouched.
    if !platform_write_usage(db, gateway_id, invocation, out, "", 0, 0) { return 503; }
    if !revocation_write_ledger(path, next, last, revoked) {
        platform_budget_disable();
        if !platform_write_usage(db, gateway_id, invocation, out, "failed", 503, 0) {
            write_stderr("kgateway: could not record failed platform debit\n");
        }
        return 503;
    }
    return 200;
}

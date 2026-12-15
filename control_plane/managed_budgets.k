namespace kgateway;

import std;
import json;

struct ManagedBudgetScope {
    tenant: u8[..128] = [],
    operation: u8[..128] = [],
    project: u8[..128] = [],
    environment: u8[..128] = [],
    cap: i64 = 0,
    window: i64 = 0,
}

fn managed_budget_parse(node: json::Node?, budget: ManagedBudgetScope&) -> bool {
    let project = json::member(node, "project");
    let environment = json::member(node, "env");
    let shape = if environment {
        json_exact_object_fields(node, ["tenant", "operation", "requests", "replicas", "project", "env"])
    } else if project {
        json_exact_object_fields(node, ["tenant", "operation", "requests", "replicas", "project"])
    } else {
        json_exact_object_fields(node, ["tenant", "operation", "requests", "replicas"])
    };
    let ten, _ = json::as_string(json::member(node, "tenant"));
    let op, _ = json::as_string(json::member(node, "operation"));
    let proj, _ = json::as_string(project);
    let env_name, _ = json::as_string(environment);
    let cap, valid = json::as_i64(json::member(node, "requests"));
    if !shape || !valid_identifier(ten) || !valid_identifier(op) ||
        (project && !valid_identifier(proj)) || (environment && !valid_identifier(env_name)) ||
        !valid || cap <= 0 || cap == 9223372036854775807 { return false; }
    budget.tenant.append(ten);
    budget.operation.append(op);
    budget.project.append(proj);
    budget.environment.append(env_name);
    budget.cap = cap;
    return true;
}

fn managed_budget_config_valid(config: json::Node?) -> bool {
    let budgets = json::member(config, "budgets");
    let replicas = json::member(config, "replicas");
    let routes = json::member(config, "routes");
    if !budgets || !platform_array(budgets) || !routes || !platform_object(routes) ||
        !replicas || !platform_array(replicas) { return false; }
    var scopes: ManagedBudgetScope[>..] = [];
    var budget = budgets.first;
    while budget {
        var scope = ManagedBudgetScope { .. };
        if !managed_budget_parse(budget, scope) { return false; }
        var route = routes.first;
        var registered = false;
        while route {
            let name, _ = json::as_string(json::member(route, "operation"));
            if bytes_eq(name, scope.operation) { registered = true; break; }
            route .= route.next;
        }
        if !registered { return false; }
        for known in scopes {
            if bytes_eq(scope.tenant, known.tenant) && bytes_eq(scope.operation, known.operation) &&
                bytes_eq(scope.project, known.project) && bytes_eq(scope.environment, known.environment) { return false; }
        }
        let allocations = json::member(budget, "replicas");
        if !allocations || !platform_object(allocations) || !allocations.first { return false; }
        var total: i64 = 0;
        var allocation = allocations.first;
        while allocation {
            let amount, valid = json::as_i64(allocation);
            if !valid || amount <= 0 || amount > scope.cap - total ||
                !platform_rpc_unique_fields(allocations, [allocation.key]) { return false; }
            var target = replicas.first;
            var configured = false;
            while target {
                let id, _ = json::as_string(json::member(target, "id"));
                if bytes_eq(allocation.key, id) { configured = true; break; }
                target .= target.next;
            }
            if !configured { return false; }
            total += amount;
            allocation .= allocation.next;
        }
        scopes.push(scope);
        budget .= budget.next;
    }
    for scope in scopes {
        if scope.project.len == 0 { continue; }
        var found = false;
        for known in scopes {
            if bytes_eq(scope.tenant, known.tenant) && bytes_eq(scope.operation, known.operation) &&
                known.environment.len == 0 && (if scope.environment.len == 0 { known.project.len == 0 }
                    else { bytes_eq(scope.project, known.project) }) { found = true; break; }
        }
        if !found { return false; }
    }
    return true;
}

fn managed_budget_bind_scope(stmt: u64, scope: ManagedBudgetScope&) -> bool {
    return stmt_bind_text(stmt, 1, scope.tenant) && stmt_bind_text(stmt, 2, scope.operation) &&
        stmt_bind_i64(stmt, 3, scope.window) && (scope.project.len == 0 ||
        (stmt_bind_text(stmt, 4, scope.project) && stmt_bind_text(stmt, 5, scope.environment)));
}

fn managed_budget_reserve(
    db: u64, replica: const u8[:], scope: ManagedBudgetScope&, allowance: i64,
    prepare: bool, lease: u8[>..]&, requests: i64&, starts: bool&,
) -> bool {
    let scoped = scope.project.len > 0;
    let budget_table = if scoped { "scoped_budget_windows" } else { "budget_windows" };
    let lease_table = if scoped { "scoped_leases" } else { "leases" };
    let predicate = if scoped {
        " WHERE tenant = ?1 AND operation = ?2 AND window = ?3 AND project = ?4 AND env = ?5"
    } else {
        " WHERE tenant = ?1 AND operation = ?2 AND window = ?3"
    };
    let reserve = stmt_prepare(db, str("INSERT OR IGNORE INTO ", budget_table,
        if scoped { " VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0);" } else { " VALUES (?1, ?2, ?3, ?6, 0);" }));
    if reserve == 0 { return false; }
    defer stmt_finalize(reserve);
    if !managed_budget_bind_scope(reserve, scope) || !stmt_bind_i64(reserve, 6, scope.cap) ||
        stmt_step(reserve) != 0 { return false; }
    let window = stmt_prepare(db, str("SELECT hard_limit, granted FROM ", budget_table, predicate, ";"));
    if window == 0 { return false; }
    defer stmt_finalize(window);
    if !managed_budget_bind_scope(window, scope) || stmt_step(window) != 1 { return false; }
    let hard_limit = stmt_col_i64(window, 0);
    let granted = stmt_col_i64(window, 1);
    if hard_limit <= 0 || granted < 0 || granted > hard_limit || stmt_step(window) != 0 { return false; }

    let existing = stmt_prepare(db, str("SELECT id, requests, ",
        if scoped { "1" } else { "EXISTS (SELECT 1 FROM prepared_leases WHERE prepared_leases.id = leases.id)" },
        " FROM ", lease_table, predicate, " AND replica = ?6;"));
    if existing == 0 { return false; }
    defer stmt_finalize(existing);
    if !managed_budget_bind_scope(existing, scope) || !stmt_bind_text(existing, 6, replica) { return false; }
    let stored = stmt_step(existing);
    if stored < 0 { return false; }
    if stored == 1 {
        if !stmt_col_text(existing, 0, lease) { return false; }
        requests = stmt_col_i64(existing, 1);
        starts = stmt_col_i64(existing, 2) != 0;
        return requests >= 0 && stmt_step(existing) == 0;
    }

    requests = if hard_limit != scope.cap && granted != 0 { 0 } else { min(allowance, scope.cap - granted) };
    if requests == 0 && !scoped { return true; }
    if requests < 0 || !uuid_v4(lease) { return false; }
    let create = stmt_prepare(db, str("INSERT INTO ", lease_table,
        if scoped { " VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);" }
        else { " VALUES (?1, ?2, ?3, ?6, ?7, ?8);" }));
    if create == 0 { return false; }
    defer stmt_finalize(create);
    if !managed_budget_bind_scope(create, scope) || !stmt_bind_text(create, 6, replica) ||
        !stmt_bind_text(create, 7, lease) || !stmt_bind_i64(create, 8, requests) || stmt_step(create) != 0 { return false; }
    if prepare && !scoped {
        let mark = stmt_prepare(db, "INSERT INTO prepared_leases VALUES (?1);");
        if mark == 0 { return false; }
        defer stmt_finalize(mark);
        if !stmt_bind_text(mark, 1, lease) || stmt_step(mark) != 0 { return false; }
    }
    starts = scoped || prepare;
    if requests == 0 { return true; }
    let update = stmt_prepare(db, str("UPDATE ", budget_table,
        " SET hard_limit = ?6, granted = granted + ?7", predicate, ";"));
    if update == 0 { return false; }
    defer stmt_finalize(update);
    return managed_budget_bind_scope(update, scope) && stmt_bind_i64(update, 6, scope.cap) &&
        stmt_bind_i64(update, 7, requests) && stmt_step(update) == 0 && db_changes(db) == 1;
}

fn managed_budget_append_window(
    db: u64, replica: const u8[:], budgets: json::Node?, window: i64, duration: i64, prepare: bool,
    first: bool&, out: u8[>..]&,
) -> bool {
    if !budgets { return false; }
    var budget = budgets.first;
    while budget {
        var scope = ManagedBudgetScope { window: window, .. };
        if !managed_budget_parse(budget, scope) { return false; }
        let allowances = json::member(budget, "replicas");
        let allowance, _ = json::as_i64(json::member(allowances, replica));
        var lease: u8[>..] = [];
        var assigned: i64 = 0;
        var starts = false;
        if allowance < 0 || !managed_budget_reserve(db, replica, scope, allowance, prepare, lease, assigned, starts) {
            return false;
        }
        if lease.len > 0 {
            if !first { out.push(','); }
            first = false;
            out.append("{\"id\":");
            write_json_string(out, lease);
            out.append(",\"gateway_id\":");
            write_json_string(out, replica);
            out.append(",\"tenant\":");
            write_json_string(out, scope.tenant);
            out.append(",\"operation\":");
            write_json_string(out, scope.operation);
            out.append(",\"requests\":");
            format(out, assigned);
            out.append(",\"expires_at\":");
            snapshot_write_time(out, (window + duration) * 1000000);
            if starts {
                out.append(",\"starts_at\":");
                snapshot_write_time(out, window * 1000000);
            }
            if scope.project.len > 0 {
                out.append(",\"project\":");
                write_json_string(out, scope.project);
            }
            if scope.environment.len > 0 {
                out.append(",\"env\":");
                write_json_string(out, scope.environment);
            }
            out.push('}');
        }
        budget .= budget.next;
    }
    return true;
}

fn managed_budget_allocate(
    db: u64, replica: const u8[:], budgets: json::Node?, duration: i64, now: i64, out: u8[>..]&,
) -> bool {
    if duration < 60 || duration > 86400 || !db_exec(db, "BEGIN IMMEDIATE;") { return false; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let window = now / 1000000 / duration * duration;
    var first = true;
    out.push('[');
    if !managed_budget_append_window(db, replica, budgets, window, duration, false, first, out) ||
        ((window + duration) * 1000000 - now <= 30000000 &&
        !managed_budget_append_window(db, replica, budgets, window + duration, duration, true, first, out)) ||
        !db_exec(db, "COMMIT;") { return false; }
    out.push(']');
    committed = true;
    return true;
}

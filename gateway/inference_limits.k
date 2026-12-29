namespace kgateway;

import std;
import os;

let INFERENCE_LIMIT_UNIT: i64 = 60000000;
let INFERENCE_MAX_CREDIT: i64 = 9223372036854775807;

struct ManagedInferenceBudget {
    requests: i64 = 0,
    tokens: i64 = 0,
    active: i64 = 0,
    updated_us: i64 = 0,
}

fn inference_budget_read(db: u64, key: const u8[:], budget: ManagedInferenceBudget&) -> i32 {
    let stmt = stmt_prepare(db,
        "SELECT requests, tokens, active, updated_us FROM managed_inference_grants WHERE key = ?1;");
    if stmt == 0 { return -1; }
    defer stmt_finalize(stmt);
    if !stmt_bind_text(stmt, 1, key) { return -1; }
    let result = stmt_step(stmt);
    if result == 1 {
        budget.requests = stmt_col_i64(stmt, 0);
        budget.tokens = stmt_col_i64(stmt, 1);
        budget.active = stmt_col_i64(stmt, 2);
        budget.updated_us = stmt_col_i64(stmt, 3);
    }
    return result;
}

fn inference_budget_write(db: u64, key: const u8[:], budget: ManagedInferenceBudget&) -> bool {
    let stmt = stmt_prepare(db, str(
        "INSERT INTO managed_inference_grants VALUES (?1, ?2, ?3, ?4, ?5) ",
        "ON CONFLICT(key) DO UPDATE SET requests = excluded.requests, tokens = excluded.tokens, ",
        "active = excluded.active, updated_us = excluded.updated_us;",
    ));
    if stmt == 0 { return false; }
    defer stmt_finalize(stmt);
    return stmt_bind_text(stmt, 1, key) && stmt_bind_i64(stmt, 2, budget.requests) &&
        stmt_bind_i64(stmt, 3, budget.tokens) && stmt_bind_i64(stmt, 4, budget.active) &&
        stmt_bind_i64(stmt, 5, budget.updated_us) && stmt_step(stmt) == 0;
}

fn inference_budget_scaled(value: i64) -> i64 {
    return if value > INFERENCE_MAX_CREDIT / INFERENCE_LIMIT_UNIT { INFERENCE_MAX_CREDIT }
        else { value * INFERENCE_LIMIT_UNIT };
}

fn inference_budget_refill(available: i64, capacity: i64, elapsed: i64, rate: i64) -> i64 {
    if available >= capacity { return capacity; }
    if elapsed > (capacity - available) / rate { return capacity; }
    return available + elapsed * rate;
}

fn inference_grant_budget(
    db: u64,
    key: const u8[:],
    grant: ManagedInferenceGrant&,
    reservation: i64,
    actual: i64,
    finish: bool,
    retry_after: i64&,
) -> i32 {
    if db == 0 || !db_exec(db, "BEGIN IMMEDIATE;") { return 503; }
    var committed = false;
    defer if !committed { let _ = db_exec(db, "ROLLBACK;"); };
    let now = clock_ns() / 1000;
    let request_capacity = inference_budget_scaled(grant.burst);
    let token_capacity = inference_budget_scaled(grant.tpm);
    var budget = ManagedInferenceBudget { .. };
    let loaded = inference_budget_read(db, key, budget);
    if loaded < 0 || (finish && loaded == 0) { return 503; }
    if loaded == 0 {
        budget.requests = request_capacity;
        budget.tokens = token_capacity;
    } else {
        let elapsed = max(0, now - budget.updated_us);
        budget.requests = inference_budget_refill(budget.requests, request_capacity, elapsed, grant.rpm);
        budget.tokens = inference_budget_refill(budget.tokens, token_capacity, elapsed, grant.tpm);
    }
    budget.updated_us = now;
    var decision: i32 = 200;
    if finish {
        if budget.active <= 0 { return 503; }
        budget.active--;
        if actual >= 0 && actual < reservation {
            budget.tokens += min(token_capacity - budget.tokens, inference_budget_scaled(reservation - actual));
        } else if actual > reservation {
            budget.tokens = max(0, budget.tokens - inference_budget_scaled(actual - reservation));
        }
    } else if budget.requests < INFERENCE_LIMIT_UNIT {
        let delay = (INFERENCE_LIMIT_UNIT - budget.requests - 1) / grant.rpm + 1;
        retry_after = (delay - 1) / 1000000 + 1;
        decision = 429;
    } else {
        budget.requests -= INFERENCE_LIMIT_UNIT;
        let must_reserve = inference_budget_scaled(reservation);
        if reservation > grant.tpm || must_reserve > budget.tokens {
            let delay = (must_reserve - min(must_reserve, budget.tokens) - 1) / grant.tpm + 1;
            retry_after = max(1, (delay - 1) / 1000000 + 1);
            decision = 429;
        } else if budget.active >= grant.concurrency {
            retry_after = 1;
            decision = 430;
        } else {
            budget.tokens -= must_reserve;
            budget.active++;
        }
    }
    if !inference_budget_write(db, key, budget) || !db_exec(db, "COMMIT;") { return 503; }
    committed = true;
    return decision;
}

// One entry per outstanding completion. Pop only after the transaction commits.
struct InferenceSettlement {
    key: Span,
    grant: ManagedInferenceGrant,
    reservation: i64,
    actual: i64,
}

fn inference_retry_settlements(ms: MiddlewareState&) {
    while ms.pending_grants.len > 0 {
        let due .= ms.pending_grants[ms.pending_grants.len - 1];
        var unused: i64 = 0;
        if inference_grant_budget(ms.rl_db, span_slice(ms.pending_keys, due.key), due.grant, due.reservation, due.actual, true, unused) != 200 { return; }
        while ms.pending_keys.len > due.key.off { ms.pending_keys.pop(); }
        ms.pending_grants.pop();
    }
}

fn inference_settle(ms: MiddlewareState&, key: const u8[:], grant: ManagedInferenceGrant&, reservation: i64, actual: i64) {
    var unused: i64 = 0;
    if inference_grant_budget(ms.rl_db, key, grant, reservation, actual, true, unused) == 200 { return; }
    var due = InferenceSettlement { key: arena_push(ms.pending_keys, key), grant: grant, reservation: reservation, actual: actual, .. };
    ms.pending_grants.push(due);
    write_stderr("kgateway: deferring inference settlement until database recovery\n");
}

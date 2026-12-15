namespace kgateway;

import std;

enum BatchStatus {
    Submitted,
    Running,
    Completed,
    Failed,
}

fn batch_status_str(s: BatchStatus) -> const u8[:] {
    match s {
        Submitted => "submitted",
        Running => "running",
        Completed => "completed",
        Failed => "failed",
    }
}

fn parse_batch_status(s: const u8[:]) -> BatchStatus, bool {
    if bytes_eq(s, "submitted") { return BatchStatus.Submitted, true; }
    if bytes_eq(s, "running") { return BatchStatus.Running, true; }
    if bytes_eq(s, "completed") { return BatchStatus.Completed, true; }
    if bytes_eq(s, "failed") { return BatchStatus.Failed, true; }
    return BatchStatus.Submitted, false;
}

fn batch_is_terminal(s: BatchStatus) -> bool {
    match s {
        Completed => true,
        Failed => true,
        _ => false,
    }
}

root struct BatchReportAggregate {
    buf: u8[>..] = [],
    batch_id: Span,
    tenant: Span,
    total_requests: i64 = 0,
    completed_requests: i64 = 0,
    failed_requests: i64 = 0,
    status: BatchStatus = BatchStatus.Submitted,
    updated_at: Span,
    pending_events: DomainEvent[>..] = [],
}

fn batch_str(agg: BatchReportAggregate&, sp: Span) -> const u8[:] {
    span_slice(agg.buf, sp)
}

fn batch_submit(
    agg: BatchReportAggregate&,
    batch_id: const u8[:],
    tenant: const u8[:],
    total_requests: i64,
    actor: const u8[:],
    now_ts: const u8[:],
    out_err: u8[>..]&,
) -> bool {
    if !valid_batch_id(batch_id) || !valid_tenant(tenant) || total_requests <= 0 {
        out_err.append("invalid batch_id, tenant, or total_requests");
        return false;
    }
    agg.batch_id = arena_push(agg.buf, batch_id);
    agg.tenant = arena_push(agg.buf, tenant);
    agg.total_requests = total_requests;
    agg.completed_requests = 0;
    agg.failed_requests = 0;
    agg.status = BatchStatus.Submitted;
    agg.updated_at = arena_push(agg.buf, now_ts);

    var detail: u8[>..] = [];
    detail.append("{\"tenant\":");
    write_json_string(detail, tenant);
    detail.append(",\"total_requests\":");
    format(detail, total_requests);
    detail.push('}');
    let d_sp = arena_push(agg.buf, detail);
    let act_sp = arena_push(agg.buf, actor);
    agg.pending_events.push(DomainEvent {
        kind: DomainEventKind.BatchReportSubmitted,
        aggregate_type: "batch_report",
        aggregate_id: batch_str(agg, agg.batch_id),
        actor: batch_str(agg, act_sp),
        occurred_at: batch_str(agg, agg.updated_at),
        detail_json: batch_str(agg, d_sp),
    });
    return true;
}

fn batch_reconcile(
    agg: BatchReportAggregate&,
    completed: i64,
    failed: i64,
    next_status: BatchStatus,
    actor: const u8[:],
    now_ts: const u8[:],
    out_err: u8[>..]&,
) -> bool {
    if batch_is_terminal(agg.status) {
        out_err.append("cannot reconcile a terminal batch report");
        return false;
    }
    if completed < agg.completed_requests || failed < agg.failed_requests {
        out_err.append("batch request counts cannot decrease");
        return false;
    }
    if completed + failed > agg.total_requests {
        out_err.append("completed + failed cannot exceed total_requests");
        return false;
    }
    agg.completed_requests = completed;
    agg.failed_requests = failed;
    agg.status = next_status;
    agg.updated_at = arena_push(agg.buf, now_ts);

    var detail: u8[>..] = [];
    detail.append("{\"completed\":");
    format(detail, completed);
    detail.append(",\"failed\":");
    format(detail, failed);
    detail.append(",\"status\":");
    write_json_string(detail, batch_status_str(next_status));
    detail.push('}');
    let d_sp = arena_push(agg.buf, detail);
    let act_sp = arena_push(agg.buf, actor);
    agg.pending_events.push(DomainEvent {
        kind: DomainEventKind.BatchReportReconciled,
        aggregate_type: "batch_report",
        aggregate_id: batch_str(agg, agg.batch_id),
        actor: batch_str(agg, act_sp),
        occurred_at: batch_str(agg, agg.updated_at),
        detail_json: batch_str(agg, d_sp),
    });
    return true;
}

fn batch_aggregate_to_json(agg: BatchReportAggregate&, out: u8[>..]&) {
    out.append("{\"batch_id\":");
    write_json_string(out, batch_str(agg, agg.batch_id));
    out.append(",\"tenant\":");
    write_json_string(out, batch_str(agg, agg.tenant));
    out.append(",\"total_requests\":");
    format(out, agg.total_requests);
    out.append(",\"completed_requests\":");
    format(out, agg.completed_requests);
    out.append(",\"failed_requests\":");
    format(out, agg.failed_requests);
    out.append(",\"status\":");
    write_json_string(out, batch_status_str(agg.status));
    out.append(",\"updated_at\":");
    write_json_string(out, batch_str(agg, agg.updated_at));
    out.push('}');
}

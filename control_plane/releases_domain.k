namespace kgateway;

import std;

enum MaasReleaseStatus {
    Active,
    RolledBack,
}

fn maas_status_str(s: MaasReleaseStatus) -> const u8[:] {
    match s {
        Active => "active",
        RolledBack => "rolled_back",
    }
}

fn parse_maas_status(s: const u8[:]) -> MaasReleaseStatus {
    if bytes_eq(s, "rolled_back") { return MaasReleaseStatus.RolledBack; }
    return MaasReleaseStatus.Active;
}

struct MaasTenantOverride {
    tenant: Span,
    digest: Span,
}

root struct MaasReleaseAggregate {
    buf: u8[>..] = [],
    model_alias: Span,
    deployment_id: i64 = 0,
    digest: Span,
    previous_digest: Span,
    revision: i64 = 0,
    status: MaasReleaseStatus = MaasReleaseStatus.Active,
    updated_at: Span,
    overrides: MaasTenantOverride[>..] = [],
    pending_events: DomainEvent[>..] = [],
}

fn rel_str(agg: MaasReleaseAggregate&, sp: Span) -> const u8[:] {
    span_slice(agg.buf, sp)
}

fn maas_publish(
    agg: MaasReleaseAggregate&,
    model_alias: const u8[:],
    deployment_id: i64,
    digest: const u8[:],
    actor: const u8[:],
    now_ts: const u8[:],
    out_err: u8[>..]&,
) -> bool {
    if !valid_id(model_alias) || deployment_id <= 0 || !valid_sha256_digest(digest) {
        out_err.append("invalid MaaS release alias, deployment_id, or sha256 digest");
        return false;
    }
    if agg.revision == 0 {
        agg.model_alias = arena_push(agg.buf, model_alias);
        agg.deployment_id = deployment_id;
        agg.digest = arena_push(agg.buf, digest);
        agg.previous_digest = Span { .. };
        agg.revision = 1;
        agg.status = MaasReleaseStatus.Active;
        agg.updated_at = arena_push(agg.buf, now_ts);
    } else {
        agg.previous_digest = agg.digest;
        agg.deployment_id = deployment_id;
        agg.digest = arena_push(agg.buf, digest);
        agg.revision += 1;
        agg.status = MaasReleaseStatus.Active;
        agg.updated_at = arena_push(agg.buf, now_ts);
    }

    var detail: u8[>..] = [];
    detail.append("{\"deployment_id\":");
    format(detail, deployment_id);
    detail.append(",\"digest\":");
    write_json_string(detail, digest);
    detail.append(",\"revision\":");
    format(detail, agg.revision);
    detail.push('}');
    let d_sp = arena_push(agg.buf, detail);
    let act_sp = arena_push(agg.buf, actor);
    agg.pending_events.push(DomainEvent {
        kind: if agg.revision == 1 { DomainEventKind.MaasReleasePublished } else { DomainEventKind.MaasReleaseUpdated },
        aggregate_type: "maas_release",
        aggregate_id: rel_str(agg, agg.model_alias),
        actor: rel_str(agg, act_sp),
        occurred_at: rel_str(agg, agg.updated_at),
        detail_json: rel_str(agg, d_sp),
    });
    return true;
}

fn maas_set_tenant_override(
    agg: MaasReleaseAggregate&,
    tenant: const u8[:],
    digest: const u8[:],
    actor: const u8[:],
    now_ts: const u8[:],
    out_err: u8[>..]&,
) -> bool {
    if agg.revision == 0 {
        out_err.append("release must exist before setting tenant override");
        return false;
    }
    if !valid_tenant(tenant) || !valid_sha256_digest(digest) {
        out_err.append("invalid tenant override tenant or sha256 digest");
        return false;
    }
    var updated = false;
    for i in agg.overrides.len {
        if bytes_eq(rel_str(agg, agg.overrides[i].tenant), tenant) {
            agg.overrides[i].digest = arena_push(agg.buf, digest);
            updated = true;
            break;
        }
    }
    if !updated {
        agg.overrides.push(MaasTenantOverride {
            tenant: arena_push(agg.buf, tenant),
            digest: arena_push(agg.buf, digest),
        });
    }
    agg.updated_at = arena_push(agg.buf, now_ts);
    var detail: u8[>..] = [];
    detail.append("{\"digest\":");
    write_json_string(detail, digest);
    detail.append(",\"tenant\":");
    write_json_string(detail, tenant);
    detail.push('}');
    let d_sp = arena_push(agg.buf, detail);
    let act_sp = arena_push(agg.buf, actor);
    agg.pending_events.push(DomainEvent {
        kind: DomainEventKind.MaasTenantOverrideSet,
        aggregate_type: "maas_release",
        aggregate_id: rel_str(agg, agg.model_alias),
        actor: rel_str(agg, act_sp),
        occurred_at: rel_str(agg, agg.updated_at),
        detail_json: rel_str(agg, d_sp),
    });
    return true;
}

fn maas_rollback(agg: MaasReleaseAggregate&, actor: const u8[:], now_ts: const u8[:], out_err: u8[>..]&) -> bool {
    if agg.revision < 2 || agg.previous_digest.len == 0 {
        out_err.append("no previous MaaS digest recorded to roll back to");
        return false;
    }
    let cur = agg.digest;
    agg.digest = agg.previous_digest;
    agg.previous_digest = cur;
    agg.revision += 1;
    agg.status = MaasReleaseStatus.RolledBack;
    agg.updated_at = arena_push(agg.buf, now_ts);

    var detail: u8[>..] = [];
    detail.append("{\"rolled_back_to\":");
    write_json_string(detail, rel_str(agg, agg.digest));
    detail.append(",\"revision\":");
    format(detail, agg.revision);
    detail.push('}');
    let d_sp = arena_push(agg.buf, detail);
    let act_sp = arena_push(agg.buf, actor);
    agg.pending_events.push(DomainEvent {
        kind: DomainEventKind.MaasReleaseRolledBack,
        aggregate_type: "maas_release",
        aggregate_id: rel_str(agg, agg.model_alias),
        actor: rel_str(agg, act_sp),
        occurred_at: rel_str(agg, agg.updated_at),
        detail_json: rel_str(agg, d_sp),
    });
    return true;
}

fn maas_effective_digest(agg: MaasReleaseAggregate&, tenant: const u8[:]) -> const u8[:] {
    for i in agg.overrides.len {
        if bytes_eq(rel_str(agg, agg.overrides[i].tenant), tenant) {
            return rel_str(agg, agg.overrides[i].digest);
        }
    }
    return rel_str(agg, agg.digest);
}

fn maas_aggregate_to_json(agg: MaasReleaseAggregate&, out: u8[>..]&) {
    out.append("{\"model_alias\":");
    write_json_string(out, rel_str(agg, agg.model_alias));
    out.append(",\"deployment_id\":");
    format(out, agg.deployment_id);
    out.append(",\"digest\":");
    write_json_string(out, rel_str(agg, agg.digest));
    out.append(",\"revision\":");
    format(out, agg.revision);
    out.append(",\"status\":");
    write_json_string(out, maas_status_str(agg.status));
    out.append(",\"updated_at\":");
    write_json_string(out, rel_str(agg, agg.updated_at));
    out.append(",\"tenant_overrides\":{");
    for i in agg.overrides.len {
        if i != 0 { out.push(','); }
        write_json_string(out, rel_str(agg, agg.overrides[i].tenant));
        out.push(':');
        write_json_string(out, rel_str(agg, agg.overrides[i].digest));
    }
    out.append("}}");
}

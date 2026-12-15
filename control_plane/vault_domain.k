namespace kgateway;

import std;

enum VaultProviderStatus {
    Active,
    Revoked,
}

fn vault_status_str(s: VaultProviderStatus) -> const u8[:] {
    match s {
        Active => "active",
        Revoked => "revoked",
    }
}

fn parse_vault_status(s: const u8[:]) -> VaultProviderStatus, bool {
    if bytes_eq(s, "active") { return VaultProviderStatus.Active, true; }
    if bytes_eq(s, "revoked") { return VaultProviderStatus.Revoked, true; }
    return VaultProviderStatus.Active, false;
}

root struct VaultProviderAggregate {
    buf: u8[>..] = [],
    provider_id: Span,
    tenant: Span,
    provider_url: Span,
    secret_ref: Span,
    kms_key_id: Span,
    status: VaultProviderStatus = VaultProviderStatus.Active,
    version: i64 = 0,
    created_at: Span,
    updated_at: Span,
    pending_events: DomainEvent[>..] = [],
}

fn vault_agg_str(agg: VaultProviderAggregate&, sp: Span) -> const u8[:] {
    span_slice(agg.buf, sp)
}

fn vault_register(
    agg: VaultProviderAggregate&,
    provider_id: const u8[:],
    tenant: const u8[:],
    provider_url: const u8[:],
    secret_ref: const u8[:],
    kms_key_id: const u8[:],
    actor: const u8[:],
    now_ts: const u8[:],
    out_err: u8[>..]&,
) -> bool {
    if !valid_id(provider_id) || !valid_tenant(tenant) || !valid_provider_url(provider_url)
        || !valid_secret_ref(secret_ref) || !valid_vault_key_id(kms_key_id)
    {
        out_err.append("invalid vault provider domain attributes");
        return false;
    }
    agg.provider_id = arena_push(agg.buf, provider_id);
    agg.tenant = arena_push(agg.buf, tenant);
    agg.provider_url = arena_push(agg.buf, provider_url);
    agg.secret_ref = arena_push(agg.buf, secret_ref);
    agg.kms_key_id = arena_push(agg.buf, kms_key_id);
    agg.status = VaultProviderStatus.Active;
    agg.version = 1;
    agg.created_at = arena_push(agg.buf, now_ts);
    agg.updated_at = arena_push(agg.buf, now_ts);

    var detail: u8[>..] = [];
    detail.append("{\"kms_key_id\":");
    write_json_string(detail, kms_key_id);
    detail.append(",\"secret_ref\":");
    write_json_string(detail, secret_ref);
    detail.append(",\"tenant\":");
    write_json_string(detail, tenant);
    detail.append(",\"version\":1}");
    let d_sp = arena_push(agg.buf, detail);
    let act_sp = arena_push(agg.buf, actor);
    agg.pending_events.push(DomainEvent {
        kind: DomainEventKind.VaultProviderRegistered,
        aggregate_type: "vault_provider",
        aggregate_id: vault_agg_str(agg, agg.provider_id),
        actor: vault_agg_str(agg, act_sp),
        occurred_at: vault_agg_str(agg, agg.updated_at),
        detail_json: vault_agg_str(agg, d_sp),
    });
    return true;
}

fn vault_rotate(
    agg: VaultProviderAggregate&,
    new_secret_ref: const u8[:],
    new_kms_key_id: const u8[:],
    actor: const u8[:],
    now_ts: const u8[:],
    out_err: u8[>..]&,
) -> bool {
    match agg.status {
        Revoked => {
            out_err.append("cannot rotate revoked vault provider");
            return false;
        },
        Active => {},
    }
    if !valid_secret_ref(new_secret_ref) {
        out_err.append("invalid rotated secret_ref");
        return false;
    }
    if new_kms_key_id.len > 0 && !valid_vault_key_id(new_kms_key_id) {
        out_err.append("invalid kms_key_id");
        return false;
    }
    agg.secret_ref = arena_push(agg.buf, new_secret_ref);
    if new_kms_key_id.len > 0 {
        agg.kms_key_id = arena_push(agg.buf, new_kms_key_id);
    }
    agg.version += 1;
    agg.updated_at = arena_push(agg.buf, now_ts);

    var detail: u8[>..] = [];
    detail.append("{\"secret_ref\":");
    write_json_string(detail, new_secret_ref);
    detail.append(",\"version\":");
    format(detail, agg.version);
    detail.push('}');
    let d_sp = arena_push(agg.buf, detail);
    let act_sp = arena_push(agg.buf, actor);
    agg.pending_events.push(DomainEvent {
        kind: DomainEventKind.VaultProviderRotated,
        aggregate_type: "vault_provider",
        aggregate_id: vault_agg_str(agg, agg.provider_id),
        actor: vault_agg_str(agg, act_sp),
        occurred_at: vault_agg_str(agg, agg.updated_at),
        detail_json: vault_agg_str(agg, d_sp),
    });
    return true;
}

fn vault_revoke(agg: VaultProviderAggregate&, actor: const u8[:], now_ts: const u8[:], out_err: u8[>..]&) -> bool {
    match agg.status {
        Revoked => {
            out_err.append("vault provider already revoked");
            return false;
        },
        Active => {},
    }
    agg.status = VaultProviderStatus.Revoked;
    agg.version += 1;
    agg.updated_at = arena_push(agg.buf, now_ts);

    let act_sp = arena_push(agg.buf, actor);
    agg.pending_events.push(DomainEvent {
        kind: DomainEventKind.VaultProviderRevoked,
        aggregate_type: "vault_provider",
        aggregate_id: vault_agg_str(agg, agg.provider_id),
        actor: vault_agg_str(agg, act_sp),
        occurred_at: vault_agg_str(agg, agg.updated_at),
        detail_json: "{\"status\":\"revoked\"}",
    });
    return true;
}

fn vault_aggregate_to_json(agg: VaultProviderAggregate&, out: u8[>..]&) {
    out.append("{\"provider_id\":");
    write_json_string(out, vault_agg_str(agg, agg.provider_id));
    out.append(",\"tenant\":");
    write_json_string(out, vault_agg_str(agg, agg.tenant));
    out.append(",\"provider_url\":");
    write_json_string(out, vault_agg_str(agg, agg.provider_url));
    out.append(",\"secret_ref\":");
    write_json_string(out, vault_agg_str(agg, agg.secret_ref));
    out.append(",\"kms_key_id\":");
    write_json_string(out, vault_agg_str(agg, agg.kms_key_id));
    out.append(",\"status\":");
    write_json_string(out, vault_status_str(agg.status));
    out.append(",\"version\":");
    format(out, agg.version);
    out.append(",\"created_at\":");
    write_json_string(out, vault_agg_str(agg, agg.created_at));
    out.append(",\"updated_at\":");
    write_json_string(out, vault_agg_str(agg, agg.updated_at));
    out.push('}');
}

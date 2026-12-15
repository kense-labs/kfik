namespace kgateway;

import std;

enum DomainEventKind {
    VaultProviderRegistered,
    VaultProviderRotated,
    VaultProviderRevoked,
    MaasReleasePublished,
    MaasReleaseUpdated,
    MaasReleaseRolledBack,
    MaasTenantOverrideSet,
    BatchReportSubmitted,
    BatchReportReconciled,
    DelegationIssued,
    KenseKeyCreated,
    KenseKeyRevoked,
    BudgetUpdated,
    RecoveryHandoffCreated,
    RecoveryRestored,
}

fn domain_event_name(kind: DomainEventKind) -> const u8[:] {
    match kind {
        VaultProviderRegistered => "vault.provider.registered",
        VaultProviderRotated => "vault.provider.rotated",
        VaultProviderRevoked => "vault.provider.revoked",
        MaasReleasePublished => "maas.release.published",
        MaasReleaseUpdated => "maas.release.updated",
        MaasReleaseRolledBack => "maas.release.rolled_back",
        MaasTenantOverrideSet => "maas.tenant_override.set",
        BatchReportSubmitted => "batch.report.submitted",
        BatchReportReconciled => "batch.report.reconciled",
        DelegationIssued => "delegation.issued",
        KenseKeyCreated => "identity.kense_key.created",
        KenseKeyRevoked => "identity.kense_key.revoked",
        BudgetUpdated => "budget.updated",
        RecoveryHandoffCreated => "recovery.handoff.created",
        RecoveryRestored => "recovery.restored",
    }
}

struct DomainEvent {
    kind: DomainEventKind,
    aggregate_type: const u8[:],
    aggregate_id: const u8[:],
    actor: const u8[:],
    occurred_at: const u8[:],
    detail_json: const u8[:],
}

fn domain_event_to_audit_json(ev: DomainEvent, out: u8[>..]&) -> bool {
    var raw: u8[>..] = [];
    raw.append("{\"actor\":");
    write_json_string(raw, ev.actor);
    raw.append(",\"aggregate_id\":");
    write_json_string(raw, ev.aggregate_id);
    raw.append(",\"aggregate_type\":");
    write_json_string(raw, ev.aggregate_type);
    raw.append(",\"detail\":");
    if ev.detail_json.len > 0 {
        raw.append(ev.detail_json);
    } else {
        raw.append("{}");
    }
    raw.append(",\"event_type\":");
    write_json_string(raw, domain_event_name(ev.kind));
    raw.append(",\"occurred_at\":");
    write_json_string(raw, ev.occurred_at);
    raw.push('}');
    return canonicalize_json(raw, out);
}

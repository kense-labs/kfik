//! First-class domain events emitted by platform control-plane aggregates.

use super::{Identifier, ReleaseRevision, VaultScope, VaultSecretRef};
use serde_json::{json, Map, Value};

/// Domain event recorded onto a tenant's immutable audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainEvent {
    VaultStateChanged {
        action: &'static str,
        receipt_id: String,
        scope: VaultScope,
        secret_ref: VaultSecretRef,
        version: i64,
        aggregate_version: i64,
        status: &'static str,
        at: String,
    },
    VaultRotationRevoked {
        scope: VaultScope,
        secret_ref: VaultSecretRef,
        version: i64,
        at: String,
    },
    VaultRedeemed {
        tenant: Identifier,
        actor: String,
        request_id: String,
        secret_ref: VaultSecretRef,
        version: i64,
    },
    MaasReleaseCommitted {
        action: &'static str,
        revision: ReleaseRevision,
        previous_revision: ReleaseRevision,
        source_revision: Option<ReleaseRevision>,
        alias: Identifier,
        tenant: Identifier,
        actor: &'static str,
        at: String,
    },
    MaasBatchCheckpointRecorded {
        tenant: Identifier,
        payload: Map<String, Value>,
        unused_requests: Option<i64>,
    },
}

impl DomainEvent {
    /// Owning tenant key used to partition the append-only audit chain.
    pub fn tenant(&self) -> &str {
        match self {
            Self::VaultStateChanged { scope, .. } | Self::VaultRotationRevoked { scope, .. } => {
                scope.tenant()
            }
            Self::VaultRedeemed { tenant, .. }
            | Self::MaasReleaseCommitted { tenant, .. }
            | Self::MaasBatchCheckpointRecorded { tenant, .. } => tenant.as_str(),
        }
    }

    /// Serializes into the exact persisted JSON shape expected by the audit chain.
    pub fn to_audit_value(&self) -> Value {
        match self {
            Self::VaultStateChanged {
                action,
                receipt_id,
                scope,
                secret_ref,
                version,
                aggregate_version,
                status,
                at,
            } => json!({
                "schema": "kgateway.vault-receipt.v1",
                "receipt_id": receipt_id,
                "scope": scope.to_json_value(),
                "secret_ref": secret_ref.as_str(),
                "version": version,
                "aggregate_version": aggregate_version,
                "status": status,
                "at": at,
                "action": action,
                "actor": "vault-operator",
            }),
            Self::VaultRotationRevoked {
                scope,
                secret_ref,
                version,
                at,
            } => json!({
                "action": "vault.rotation-revoke",
                "actor": "vault-operator",
                "scope": scope.to_json_value(),
                "secret_ref": secret_ref.as_str(),
                "version": version,
                "status": "revoked",
                "at": at,
            }),
            Self::VaultRedeemed {
                actor,
                request_id,
                secret_ref,
                version,
                ..
            } => json!({
                "action": "vault.redeemed",
                "actor": actor,
                "request_id": request_id,
                "secret_ref": secret_ref.as_str(),
                "version": version,
            }),
            Self::MaasReleaseCommitted {
                action,
                revision,
                previous_revision,
                source_revision,
                alias,
                tenant,
                actor,
                at,
            } => {
                let mut event = Map::new();
                event.insert("action".into(), json!(format!("maas.release.{action}")));
                if let Some(source) = source_revision {
                    event.insert("source_revision".into(), json!(source.value()));
                }
                event.insert("alias".into(), json!(alias.as_str()));
                event.insert("previous_revision".into(), json!(previous_revision.value()));
                event.insert("actor".into(), json!(actor));
                event.insert("at".into(), json!(at));
                event.insert("tenant".into(), json!(tenant.as_str()));
                event.insert("revision".into(), json!(revision.value()));
                Value::Object(event)
            }
            Self::MaasBatchCheckpointRecorded {
                payload,
                unused_requests,
                ..
            } => {
                let mut event = payload.clone();
                event.insert("action".into(), json!("maas.batch-checkpoint"));
                event.insert("actor".into(), json!("kstack"));
                if let Some(unused) = unused_requests {
                    event.insert("unused_requests".into(), json!(unused));
                }
                Value::Object(event)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_events_preserve_tenant_and_audit_wire_shape() {
        let scope = VaultScope::from_parts("tenant-a", "org-a", "proj-a", "prod", "boyue").unwrap();
        let secret = VaultSecretRef::parse("urn:plat:vault:secret:k1").unwrap();
        let event = DomainEvent::VaultRotationRevoked {
            scope,
            secret_ref: secret,
            version: 1,
            at: "2026-12-05T00:00:00+00:00".into(),
        };
        assert_eq!(event.tenant(), "tenant-a");
        let wire = event.to_audit_value();
        assert_eq!(wire["action"], "vault.rotation-revoke");
        assert_eq!(wire["status"], "revoked");
        assert_eq!(wire["scope"]["provider"], "boyue");
    }
}

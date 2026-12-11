//! Shared domain kernel across edge data plane and platform control plane.
//!
//! All types in this module are pure in-memory value objects, invariants, and
//! domain events with no database, filesystem, or HTTP transport dependencies.

pub mod events;
pub mod primitives;

pub use events::DomainEvent;
pub use primitives::{
    valid_batch_id, valid_deployment_digest, valid_identifier, valid_trace_id, valid_vault_key_id,
    valid_vault_secret_ref, BatchId, CanonicalUuid, DelegationCapability, DeploymentDigest,
    DeploymentTarget, DomainError, Identifier, ReleaseRevision, SealedCiphertext, TenantScope,
    TraceId, VaultKeyId, VaultScope, VaultSecretRef, MAX_SAFE_INT, VAULT_SECRET_PREFIX,
};

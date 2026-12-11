//! Pure in-memory Vault provider aggregate, state transitions, and commands.

use crate::control_plane::{
    util::{self, integer, isoformat, parse_time, string},
    Error, Result,
};
use crate::domain::{
    valid_identifier, valid_vault_key_id, valid_vault_secret_ref, CanonicalUuid, DomainEvent,
    Identifier, SealedCiphertext, VaultKeyId, VaultScope, VaultSecretRef, MAX_SAFE_INT,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use uuid::Uuid;

pub const SCOPE_FIELDS: &[&str] = &VaultScope::FIELDS;
pub const RECEIPT_SCHEMA: &str = "kgateway.vault-receipt.v1";

/// Lifecycle of one sealed upstream credential version inside a `VaultScope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultVersionState {
    Sealed,
    Active,
    Revoked,
}

impl VaultVersionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "sealed" => Ok(Self::Sealed),
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            _ => Err(Error::contract("invalid vault version state")),
        }
    }
}

/// One materialized upstream credential version tracked by a provider aggregate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultVersion {
    pub version: i64,
    pub audience: Identifier,
    pub secret_ref: VaultSecretRef,
    pub ciphertext: Option<SealedCiphertext>,
    pub key_id: VaultKeyId,
    pub expires_at: OffsetDateTime,
    pub state: VaultVersionState,
}

/// Active vault secret reference bound into an admitted service credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveVaultBinding {
    pub secret_ref: VaultSecretRef,
    pub version: i64,
}

impl ActiveVaultBinding {
    pub fn to_json_value(&self) -> Value {
        json!({
            "secret_ref": self.secret_ref.as_str(),
            "version": self.version,
        })
    }

    pub fn from_json_value(value: &Value) -> Result<Self> {
        let reference = VaultSecretRef::parse(string(value, "secret_ref")?)?;
        let version = integer(value, "version")?;
        if !(1..=MAX_SAFE_INT).contains(&version) {
            return Err(Error::contract("invalid vault version"));
        }
        Ok(Self {
            secret_ref: reference,
            version,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializeCommand {
    pub scope: VaultScope,
    pub expected_aggregate_version: i64,
    pub audience: Identifier,
    pub secret_ref: VaultSecretRef,
    pub ciphertext: SealedCiphertext,
    pub key_id: VaultKeyId,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyCommand {
    pub scope: VaultScope,
    pub expected_aggregate_version: i64,
    pub secret_ref: VaultSecretRef,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeCommand {
    pub scope: VaultScope,
    pub expected_aggregate_version: i64,
    pub secret_ref: VaultSecretRef,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultCommand {
    Materialize(MaterializeCommand),
    Apply(ApplyCommand),
    Revoke(RevokeCommand),
}

impl VaultCommand {
    pub fn scope(&self) -> &VaultScope {
        match self {
            Self::Materialize(cmd) => &cmd.scope,
            Self::Apply(cmd) => &cmd.scope,
            Self::Revoke(cmd) => &cmd.scope,
        }
    }

    pub fn action(&self) -> &'static str {
        match self {
            Self::Materialize(_) => "materialize",
            Self::Apply(_) => "apply",
            Self::Revoke(_) => "revoke",
        }
    }
}

/// Typed workload request to redeem an admitted Vault envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemCommand {
    pub request_id: CanonicalUuid,
    pub secret_ref: VaultSecretRef,
    pub version: i64,
}

impl RedeemCommand {
    pub fn from_json(entry: &Value) -> Result<Self> {
        util::exact_fields(entry, &["request_id", "secret_ref", "version"], &[])?;
        let reference = string(entry, "secret_ref")?;
        if !valid_vault_secret_ref(&reference) {
            return Err(Error::contract("invalid vault redemption fields"));
        }
        let secret_ref = VaultSecretRef::parse(reference)?;
        let request_id = CanonicalUuid::parse(string(entry, "request_id")?)?;
        let version = integer(entry, "version")?;
        if !(1..2_i64.pow(53)).contains(&version) {
            return Err(Error::contract("invalid vault redemption context"));
        }
        Ok(Self {
            request_id,
            secret_ref,
            version,
        })
    }
}

/// Parses five scope components from a Vault JSON payload.
pub fn parse_scope(entry: &Value) -> Result<VaultScope> {
    let tenant = string(entry, "tenant")?;
    let org = string(entry, "org")?;
    let project = string(entry, "project")?;
    let env = string(entry, "env")?;
    let provider = string(entry, "provider")?;
    Ok(VaultScope::from_parts(tenant, org, project, env, provider)?)
}

/// Validates and parses an operator command (`materialize`, `apply`, `revoke`).
pub fn parse_vault_command(
    action: &str,
    entry: &Value,
    now: OffsetDateTime,
) -> Result<(VaultCommand, Option<String>)> {
    if !["materialize", "apply", "revoke"].contains(&action) {
        return Err(Error::contract("invalid vault action"));
    }
    let mut required: Vec<_> = SCOPE_FIELDS.to_vec();
    required.extend(["secret_ref", "expected_aggregate_version"]);
    if action == "materialize" {
        required.extend(["audience", "ciphertext", "key_id", "expires_at"]);
    } else {
        required.push("version");
    }
    util::exact_fields(entry, &required, &[])?;

    let raw_secret_ref = string(entry, "secret_ref")?;
    if !valid_vault_secret_ref(&raw_secret_ref) {
        return Err(Error::contract("invalid vault version fields"));
    }
    let secret_ref = VaultSecretRef::parse(raw_secret_ref)?;
    let expected = integer(entry, "expected_aggregate_version")?;
    if !(0..2_i64.pow(53) - 1).contains(&expected) {
        return Err(Error::contract("invalid vault aggregate version"));
    }

    if action != "materialize" {
        let version = integer(entry, "version")?;
        if !(1..=expected).contains(&version) {
            return Err(Error::contract("invalid vault version"));
        }
        let scope = parse_scope(entry)?;
        let cmd = if action == "apply" {
            VaultCommand::Apply(ApplyCommand {
                scope,
                expected_aggregate_version: expected,
                secret_ref,
                version,
            })
        } else {
            VaultCommand::Revoke(RevokeCommand {
                scope,
                expected_aggregate_version: expected,
                secret_ref,
                version,
            })
        };
        return Ok((cmd, None));
    }

    let raw_audience = string(entry, "audience")?;
    let raw_key_id = string(entry, "key_id")?;
    if !valid_identifier(&raw_audience) || !valid_vault_key_id(&raw_key_id) {
        return Err(Error::contract("invalid vault service identifier"));
    }
    let audience = Identifier::parse(raw_audience)?;
    let key_id = VaultKeyId::parse(raw_key_id)?;
    let ciphertext = SealedCiphertext::parse(string(entry, "ciphertext")?)?;
    let expires_at = parse_time(&string(entry, "expires_at")?)?;
    if expires_at <= now {
        return Err(Error::contract(
            "sealed payload expiry must be in the future",
        ));
    }
    let scope = parse_scope(entry)?;
    let expiry_iso = isoformat(expires_at);
    let cmd = VaultCommand::Materialize(MaterializeCommand {
        scope,
        expected_aggregate_version: expected,
        audience,
        secret_ref,
        ciphertext,
        key_id,
        expires_at,
    });
    Ok((cmd, Some(expiry_iso)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultChange {
    InsertSealed(VaultVersion),
    Activate {
        version: i64,
        revoked_previous: Option<i64>,
    },
    Revoke {
        version: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultReceipt {
    pub receipt_id: String,
    pub scope: VaultScope,
    pub secret_ref: VaultSecretRef,
    pub version: i64,
    pub aggregate_version: i64,
    pub status: &'static str,
    pub at: String,
}

impl VaultReceipt {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema": RECEIPT_SCHEMA,
            "receipt_id": self.receipt_id,
            "scope": self.scope.to_json_value(),
            "secret_ref": self.secret_ref.as_str(),
            "version": self.version,
            "aggregate_version": self.aggregate_version,
            "status": self.status,
            "at": self.at,
        })
    }
}

/// Resulting state mutation and domain events emitted by `VaultProviderAggregate::execute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMutation {
    pub scope: VaultScope,
    pub aggregate_version: i64,
    pub latest_version: i64,
    pub change: VaultChange,
    pub receipt: VaultReceipt,
    pub events: Vec<DomainEvent>,
}

/// Aggregate root owning versioned sealed/active/revoked upstream credentials for one `VaultScope`.
#[derive(Debug, Clone)]
pub struct VaultProviderAggregate {
    scope: VaultScope,
    aggregate_version: i64,
    latest_version: i64,
    versions: BTreeMap<i64, VaultVersion>,
}

impl VaultProviderAggregate {
    pub fn empty(scope: VaultScope) -> Self {
        Self {
            scope,
            aggregate_version: 0,
            latest_version: 0,
            versions: BTreeMap::new(),
        }
    }

    pub fn reconstitute(
        scope: VaultScope,
        aggregate_version: i64,
        latest_version: i64,
        versions: BTreeMap<i64, VaultVersion>,
    ) -> Self {
        Self {
            scope,
            aggregate_version,
            latest_version,
            versions,
        }
    }

    pub fn execute(&mut self, command: VaultCommand, now: OffsetDateTime) -> Result<VaultMutation> {
        let now_iso = isoformat(now);
        let next_aggregate = self.aggregate_version + 1;
        let mut events = Vec::new();

        let (version_num, status, secret_ref, action, change) = match command {
            VaultCommand::Materialize(cmd) => {
                if self.aggregate_version != cmd.expected_aggregate_version {
                    return Err(Error::conflict("vault aggregate version changed"));
                }
                let version_num = self.latest_version + 1;
                let inserted = VaultVersion {
                    version: version_num,
                    audience: cmd.audience,
                    secret_ref: cmd.secret_ref.clone(),
                    ciphertext: Some(cmd.ciphertext),
                    key_id: cmd.key_id,
                    expires_at: cmd.expires_at,
                    state: VaultVersionState::Sealed,
                };
                self.latest_version = version_num;
                self.versions.insert(version_num, inserted.clone());
                (
                    version_num,
                    "sealed",
                    cmd.secret_ref,
                    "vault.materialize",
                    VaultChange::InsertSealed(inserted),
                )
            }
            VaultCommand::Apply(cmd) => {
                if self.aggregate_version != cmd.expected_aggregate_version {
                    return Err(Error::conflict("vault aggregate version changed"));
                }
                let target = self
                    .versions
                    .get(&cmd.version)
                    .filter(|item| item.secret_ref == cmd.secret_ref)
                    .ok_or_else(|| Error::conflict("vault version is unavailable"))?;
                if target.state == VaultVersionState::Revoked {
                    return Err(Error::conflict("vault version is unavailable"));
                }
                if target.state != VaultVersionState::Sealed || target.expires_at <= now {
                    return Err(Error::conflict("vault version cannot be applied"));
                }
                let latest_non_sealed = self
                    .versions
                    .values()
                    .filter(|item| item.state != VaultVersionState::Sealed)
                    .map(|item| item.version)
                    .max();
                if latest_non_sealed.is_some_and(|latest| cmd.version <= latest) {
                    return Err(Error::conflict("vault rotation must advance the version"));
                }
                let previous_active = self
                    .versions
                    .values()
                    .find(|item| item.state == VaultVersionState::Active)
                    .map(|item| (item.version, item.secret_ref.clone()));
                let revoked_previous = previous_active.as_ref().map(|(ver, _)| *ver);
                if let Some((prev_ver, prev_ref)) = previous_active {
                    if let Some(prev) = self.versions.get_mut(&prev_ver) {
                        prev.state = VaultVersionState::Revoked;
                        prev.ciphertext = None;
                    }
                    events.push(DomainEvent::VaultRotationRevoked {
                        scope: self.scope.clone(),
                        secret_ref: prev_ref,
                        version: prev_ver,
                        at: now_iso.clone(),
                    });
                }
                if let Some(entry) = self.versions.get_mut(&cmd.version) {
                    entry.state = VaultVersionState::Active;
                }
                (
                    cmd.version,
                    "active",
                    cmd.secret_ref,
                    "vault.apply",
                    VaultChange::Activate {
                        version: cmd.version,
                        revoked_previous,
                    },
                )
            }
            VaultCommand::Revoke(cmd) => {
                if self.aggregate_version != cmd.expected_aggregate_version {
                    return Err(Error::conflict("vault aggregate version changed"));
                }
                let target = self
                    .versions
                    .get(&cmd.version)
                    .filter(|item| item.secret_ref == cmd.secret_ref)
                    .ok_or_else(|| Error::conflict("vault version is unavailable"))?;
                if target.state == VaultVersionState::Revoked {
                    return Err(Error::conflict("vault version is unavailable"));
                }
                if let Some(entry) = self.versions.get_mut(&cmd.version) {
                    entry.state = VaultVersionState::Revoked;
                    entry.ciphertext = None;
                }
                (
                    cmd.version,
                    "revoked",
                    cmd.secret_ref,
                    "vault.revoke",
                    VaultChange::Revoke {
                        version: cmd.version,
                    },
                )
            }
        };

        self.aggregate_version = next_aggregate;
        let receipt_id = Uuid::new_v4().to_string();
        events.push(DomainEvent::VaultStateChanged {
            action,
            receipt_id: receipt_id.clone(),
            scope: self.scope.clone(),
            secret_ref: secret_ref.clone(),
            version: version_num,
            aggregate_version: next_aggregate,
            status,
            at: now_iso.clone(),
        });

        Ok(VaultMutation {
            scope: self.scope.clone(),
            aggregate_version: next_aggregate,
            latest_version: self.latest_version,
            change,
            receipt: VaultReceipt {
                receipt_id,
                scope: self.scope.clone(),
                secret_ref,
                version: version_num,
                aggregate_version: next_aggregate,
                status,
                at: now_iso,
            },
            events,
        })
    }

    pub fn active_binding(
        &self,
        audience: &str,
        now: OffsetDateTime,
    ) -> Result<ActiveVaultBinding> {
        let active = self
            .versions
            .values()
            .find(|item| {
                item.state == VaultVersionState::Active
                    && item.audience.as_str() == audience
                    && item.expires_at > now
            })
            .ok_or_else(|| Error::conflict("vault binding is unavailable"))?;
        Ok(ActiveVaultBinding {
            secret_ref: active.secret_ref.clone(),
            version: active.version,
        })
    }

    pub fn version(&self, version: i64) -> Option<&VaultVersion> {
        self.versions.get(&version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use time::Duration;

    fn sample_scope() -> VaultScope {
        VaultScope::from_parts("tenant-a", "org-a", "project-a", "prod", "boyue").unwrap()
    }

    fn materialize_cmd(
        expected_aggregate_version: i64,
        secret: &str,
        exp: OffsetDateTime,
    ) -> VaultCommand {
        VaultCommand::Materialize(MaterializeCommand {
            scope: sample_scope(),
            expected_aggregate_version,
            audience: Identifier::parse("urn:plat:service:directory").unwrap(),
            secret_ref: VaultSecretRef::parse(secret).unwrap(),
            ciphertext: SealedCiphertext::parse(STANDARD.encode([9_u8; 24])).unwrap(),
            key_id: VaultKeyId::parse("openbao/transit/keys/dir").unwrap(),
            expires_at: exp,
        })
    }

    #[test]
    fn aggregate_enforces_cas_single_active_rotation_and_revocation() {
        let now = OffsetDateTime::now_utc();
        let future = now + Duration::hours(1);
        let s1 = "urn:plat:vault:secret:k1";
        let s2 = "urn:plat:vault:secret:k2";
        let mut agg = VaultProviderAggregate::empty(sample_scope());

        // No active binding initially.
        assert!(agg
            .active_binding("urn:plat:service:directory", now)
            .is_err());

        // Materialize v1.
        let m1 = agg.execute(materialize_cmd(0, s1, future), now).unwrap();
        assert_eq!(m1.receipt.version, 1);
        assert_eq!(m1.aggregate_version, 1);
        assert_eq!(agg.version(1).unwrap().state, VaultVersionState::Sealed);

        // Stale CAS conflicts.
        assert!(matches!(
            agg.execute(materialize_cmd(0, s2, future), now),
            Err(Error::Conflict(_))
        ));

        // Apply v1 -> active.
        let m2 = agg
            .execute(
                VaultCommand::Apply(ApplyCommand {
                    scope: sample_scope(),
                    expected_aggregate_version: 1,
                    secret_ref: VaultSecretRef::parse(s1).unwrap(),
                    version: 1,
                }),
                now,
            )
            .unwrap();
        assert_eq!(m2.receipt.status, "active");
        let active = agg
            .active_binding("urn:plat:service:directory", now)
            .unwrap();
        assert_eq!(active.version, 1);

        // Materialize v2 and rotate to it; v1 must be revoked and ciphertext wiped.
        agg.execute(materialize_cmd(2, s2, future), now).unwrap();
        let m4 = agg
            .execute(
                VaultCommand::Apply(ApplyCommand {
                    scope: sample_scope(),
                    expected_aggregate_version: 3,
                    secret_ref: VaultSecretRef::parse(s2).unwrap(),
                    version: 2,
                }),
                now,
            )
            .unwrap();
        assert_eq!(m4.events.len(), 2);
        assert!(matches!(
            m4.events[0],
            DomainEvent::VaultRotationRevoked { version: 1, .. }
        ));
        assert_eq!(agg.version(1).unwrap().state, VaultVersionState::Revoked);
        assert!(agg.version(1).unwrap().ciphertext.is_none());
        assert_eq!(
            agg.active_binding("urn:plat:service:directory", now)
                .unwrap()
                .version,
            2
        );

        // Double-revoking v1 fails closed; revoking v2 removes active binding.
        assert!(matches!(
            agg.execute(
                VaultCommand::Revoke(RevokeCommand {
                    scope: sample_scope(),
                    expected_aggregate_version: 4,
                    secret_ref: VaultSecretRef::parse(s1).unwrap(),
                    version: 1,
                }),
                now,
            ),
            Err(Error::Conflict(_))
        ));
        agg.execute(
            VaultCommand::Revoke(RevokeCommand {
                scope: sample_scope(),
                expected_aggregate_version: 4,
                secret_ref: VaultSecretRef::parse(s2).unwrap(),
                version: 2,
            }),
            now,
        )
        .unwrap();
        assert!(agg
            .active_binding("urn:plat:service:directory", now)
            .is_err());
    }

    #[test]
    fn aggregate_rejects_expired_and_non_monotonic_apply() {
        let now = OffsetDateTime::now_utc();
        let past = now - Duration::seconds(1);
        let mut agg = VaultProviderAggregate::reconstitute(
            sample_scope(),
            2,
            2,
            BTreeMap::from([
                (
                    1,
                    VaultVersion {
                        version: 1,
                        audience: Identifier::parse("aud").unwrap(),
                        secret_ref: VaultSecretRef::parse("urn:plat:vault:secret:s1").unwrap(),
                        ciphertext: Some(
                            SealedCiphertext::parse(STANDARD.encode([1_u8; 24])).unwrap(),
                        ),
                        key_id: VaultKeyId::parse("k").unwrap(),
                        expires_at: past,
                        state: VaultVersionState::Sealed,
                    },
                ),
                (
                    2,
                    VaultVersion {
                        version: 2,
                        audience: Identifier::parse("aud").unwrap(),
                        secret_ref: VaultSecretRef::parse("urn:plat:vault:secret:s2").unwrap(),
                        ciphertext: Some(
                            SealedCiphertext::parse(STANDARD.encode([2_u8; 24])).unwrap(),
                        ),
                        key_id: VaultKeyId::parse("k").unwrap(),
                        expires_at: now + Duration::hours(1),
                        state: VaultVersionState::Active,
                    },
                ),
            ]),
        );

        // Expired sealed version cannot apply.
        let err = agg
            .execute(
                VaultCommand::Apply(ApplyCommand {
                    scope: sample_scope(),
                    expected_aggregate_version: 2,
                    secret_ref: VaultSecretRef::parse("urn:plat:vault:secret:s1").unwrap(),
                    version: 1,
                }),
                now,
            )
            .unwrap_err();
        assert!(err.to_string().contains("cannot be applied"));

        // Unexpired earlier sealed version still cannot leapfrog monotonic latest active version.
        if let Some(v1) = agg.versions.get_mut(&1) {
            v1.expires_at = now + Duration::hours(1);
        }
        let err = agg
            .execute(
                VaultCommand::Apply(ApplyCommand {
                    scope: sample_scope(),
                    expected_aggregate_version: 2,
                    secret_ref: VaultSecretRef::parse("urn:plat:vault:secret:s1").unwrap(),
                    version: 1,
                }),
                now,
            )
            .unwrap_err();
        assert!(err.to_string().contains("advance the version"));
    }
}

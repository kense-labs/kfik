//! Shared value objects and invariant validators across gateway and control plane.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fmt;
use uuid::Uuid;

/// Maximum integer representable without precision loss in JSON contracts.
pub const MAX_SAFE_INT: i64 = (1_i64 << 53) - 1;

/// Required URN prefix for externally sealed Vault secret references.
pub const VAULT_SECRET_PREFIX: &str = "urn:plat:vault:secret:";

/// Lightweight error produced when constructing a shared domain value object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainError(&'static str);

impl DomainError {
    pub const fn new(message: &'static str) -> Self {
        Self(message)
    }

    pub const fn message(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for DomainError {}

/// Canonical identifier predicate: 1..=128 ASCII `[A-Za-z0-9._:-]`.
pub fn valid_identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

/// Canonical MaaS deployment digest predicate: `sha256:` + 64 lowercase hex digits.
pub fn valid_deployment_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

/// Canonical Vault secret reference predicate: `urn:plat:vault:secret:<identifier>`.
pub fn valid_vault_secret_ref(value: &str) -> bool {
    value
        .strip_prefix(VAULT_SECRET_PREFIX)
        .is_some_and(valid_identifier)
}

/// Canonical KMS / Transit key identifier predicate: 1..=512 ASCII `[A-Za-z0-9._:/-]`.
pub fn valid_vault_key_id(value: &str) -> bool {
    (1..=512).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

/// Canonical trace ID predicate: 32 lowercase hex digits.
pub fn valid_trace_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Canonical MaaS batch ID predicate: `batch_` + 24 lowercase hex digits.
pub fn valid_batch_id(value: &str) -> bool {
    value.strip_prefix("batch_").is_some_and(|hex| {
        hex.len() == 24
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

macro_rules! string_value_object {
    ($(#[$meta:meta])* $name:ident, $validator:expr, $err:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn parse(value: impl AsRef<str>) -> Result<Self, DomainError> {
                let raw = value.as_ref();
                if !$validator(raw) {
                    return Err(DomainError::new($err));
                }
                Ok(Self(raw.to_owned()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

string_value_object!(
    /// Bounded identifier shared across tenant, project, env, org, alias, provider, and audience.
    Identifier,
    valid_identifier,
    "invalid identity field"
);

string_value_object!(
    /// Normalized Vault secret reference (`urn:plat:vault:secret:<id>`).
    VaultSecretRef,
    valid_vault_secret_ref,
    "invalid vault secret reference"
);

string_value_object!(
    /// KMS key reference (`openbao/transit/keys/<name>`).
    VaultKeyId,
    valid_vault_key_id,
    "invalid vault key identifier"
);

string_value_object!(
    /// Content-addressed MaaS deployment revision (`sha256:<64 hex>`).
    DeploymentDigest,
    valid_deployment_digest,
    "invalid MaaS deployment digest"
);

string_value_object!(
    /// Distributed 128-bit lowercase hexadecimal trace identifier.
    TraceId,
    valid_trace_id,
    "invalid trace identifier"
);

string_value_object!(
    /// OpenAI-style batch resource identifier (`batch_<24 hex>`).
    BatchId,
    valid_batch_id,
    "invalid batch identifier"
);

/// Canonical non-nil lowercase hyphenated UUID string.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CanonicalUuid(String);

impl CanonicalUuid {
    pub fn parse(value: impl AsRef<str>) -> Result<Self, DomainError> {
        let raw = value.as_ref();
        let Ok(parsed) = Uuid::parse_str(raw) else {
            return Err(DomainError::new("expected a canonical non-nil UUID"));
        };
        if parsed.is_nil() || parsed.hyphenated().to_string() != raw {
            return Err(DomainError::new("expected a canonical non-nil UUID"));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalUuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Externally sealed Vault ciphertext (canonical Base64, 24..=65536 chars, >= 16 decoded bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCiphertext(String);

impl SealedCiphertext {
    pub fn parse(value: impl AsRef<str>) -> Result<Self, DomainError> {
        let payload = value.as_ref();
        if !(24..=65536).contains(&payload.len()) {
            return Err(DomainError::new("invalid sealed payload size"));
        }
        let Ok(decoded) = STANDARD.decode(payload) else {
            return Err(DomainError::new("invalid sealed payload"));
        };
        if decoded.len() < 16 || STANDARD.encode(&decoded) != payload {
            return Err(DomainError::new("invalid sealed payload encoding"));
        }
        Ok(Self(payload.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Hierarchical four-segment tenancy boundary (`org / tenant / project / env`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TenantScope {
    pub tenant: Identifier,
    pub org: Identifier,
    pub project: Identifier,
    pub env: Identifier,
}

impl TenantScope {
    pub fn parse(
        tenant: impl AsRef<str>,
        org: impl AsRef<str>,
        project: impl AsRef<str>,
        env: impl AsRef<str>,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            tenant: Identifier::parse(tenant)?,
            org: Identifier::parse(org)?,
            project: Identifier::parse(project)?,
            env: Identifier::parse(env)?,
        })
    }
}

/// Five-segment Vault provider scope (`tenant / org / project / env / provider`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VaultScope {
    pub tenant: Identifier,
    pub org: Identifier,
    pub project: Identifier,
    pub env: Identifier,
    pub provider: Identifier,
}

impl VaultScope {
    pub const FIELDS: [&'static str; 5] = ["tenant", "org", "project", "env", "provider"];

    pub fn from_parts(
        tenant: impl AsRef<str>,
        org: impl AsRef<str>,
        project: impl AsRef<str>,
        env: impl AsRef<str>,
        provider: impl AsRef<str>,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            tenant: Identifier::parse(tenant)
                .map_err(|_| DomainError::new("invalid vault scope"))?,
            org: Identifier::parse(org).map_err(|_| DomainError::new("invalid vault scope"))?,
            project: Identifier::parse(project)
                .map_err(|_| DomainError::new("invalid vault scope"))?,
            env: Identifier::parse(env).map_err(|_| DomainError::new("invalid vault scope"))?,
            provider: Identifier::parse(provider)
                .map_err(|_| DomainError::new("invalid vault scope"))?,
        })
    }

    pub fn tenant(&self) -> &str {
        self.tenant.as_str()
    }

    pub fn org(&self) -> &str {
        self.org.as_str()
    }

    pub fn project(&self) -> &str {
        self.project.as_str()
    }

    pub fn env(&self) -> &str {
        self.env.as_str()
    }

    pub fn provider(&self) -> &str {
        self.provider.as_str()
    }

    pub fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("tenant".into(), json!(self.tenant.as_str()));
        map.insert("org".into(), json!(self.org.as_str()));
        map.insert("project".into(), json!(self.project.as_str()));
        map.insert("env".into(), json!(self.env.as_str()));
        map.insert("provider".into(), json!(self.provider.as_str()));
        Value::Object(map)
    }
}

/// Monotonic MaaS release revision in `0..=MAX_SAFE_INT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReleaseRevision(i64);

impl ReleaseRevision {
    pub const ZERO: Self = Self(0);

    pub fn new(value: i64) -> Result<Self, DomainError> {
        if !(0..=MAX_SAFE_INT).contains(&value) {
            return Err(DomainError::new("invalid MaaS release revision"));
        }
        Ok(Self(value))
    }

    pub const fn value(self) -> i64 {
        self.0
    }

    pub fn next(self) -> Result<Self, DomainError> {
        if self.0 >= MAX_SAFE_INT {
            return Err(DomainError::new("MaaS release revision overflow"));
        }
        Ok(Self(self.0 + 1))
    }
}

impl fmt::Display for ReleaseRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Weighted MaaS backend target (`deployment.id`, `deployment.version`, `weight`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentTarget {
    pub deployment_id: i64,
    pub deployment_version: DeploymentDigest,
    pub weight: u16,
}

impl DeploymentTarget {
    pub fn from_json_value(value: &Value) -> Result<Self, DomainError> {
        let Some(object) = value.as_object() else {
            return Err(DomainError::new(
                "invalid or duplicate MaaS deployment target",
            ));
        };
        if object.len() != 2 || !object.contains_key("deployment") || !object.contains_key("weight")
        {
            return Err(DomainError::new(
                "invalid or duplicate MaaS deployment target",
            ));
        }
        let Some(deployment) = object.get("deployment").and_then(Value::as_object) else {
            return Err(DomainError::new(
                "invalid or duplicate MaaS deployment target",
            ));
        };
        if deployment.len() != 2
            || !deployment.contains_key("id")
            || !deployment.contains_key("version")
        {
            return Err(DomainError::new(
                "invalid or duplicate MaaS deployment target",
            ));
        }
        let Some(id) = deployment.get("id").and_then(Value::as_i64) else {
            return Err(DomainError::new(
                "invalid or duplicate MaaS deployment target",
            ));
        };
        let Some(version) = deployment.get("version").and_then(Value::as_str) else {
            return Err(DomainError::new(
                "invalid or duplicate MaaS deployment target",
            ));
        };
        let Some(weight) = object.get("weight").and_then(Value::as_i64) else {
            return Err(DomainError::new(
                "invalid or duplicate MaaS deployment target",
            ));
        };
        if !(1..=MAX_SAFE_INT).contains(&id) || !(1..=65535).contains(&weight) {
            return Err(DomainError::new(
                "invalid or duplicate MaaS deployment target",
            ));
        }
        let digest = DeploymentDigest::parse(version)
            .map_err(|_| DomainError::new("invalid or duplicate MaaS deployment target"))?;
        Ok(Self {
            deployment_id: id,
            deployment_version: digest,
            weight: weight as u16,
        })
    }

    pub fn to_json_value(&self) -> Value {
        json!({
            "deployment": {
                "id": self.deployment_id,
                "version": self.deployment_version.as_str(),
            },
            "weight": self.weight,
        })
    }
}

/// Exact downstream capability tuple allowed for A2A workload delegation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DelegationCapability {
    pub operation: String,
    pub action: String,
    pub urn: String,
}

impl DelegationCapability {
    pub fn new(operation: String, action: String, urn: String) -> Self {
        Self {
            operation,
            action,
            urn,
        }
    }

    pub fn to_json_value(&self) -> Value {
        json!({
            "operation": self.operation,
            "action": self.action,
            "urn": self.urn,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_rejects_empty_oversized_and_special_chars() {
        assert!(Identifier::parse("tenant-a_1:prod.ok").is_ok());
        assert!(Identifier::parse("").is_err());
        assert!(Identifier::parse("a".repeat(129)).is_err());
        assert!(Identifier::parse("tenant/a").is_err());
        assert!(Identifier::parse("tenant a").is_err());
    }

    #[test]
    fn canonical_uuid_requires_non_nil_lowercase_hyphenated() {
        let u = Uuid::new_v4().to_string();
        assert_eq!(CanonicalUuid::parse(&u).unwrap().as_str(), u);
        assert!(CanonicalUuid::parse(u.to_uppercase()).is_err());
        assert!(CanonicalUuid::parse(Uuid::nil().to_string()).is_err());
        assert!(CanonicalUuid::parse(u.replace('-', "")).is_err());
    }

    #[test]
    fn vault_value_objects_enforce_boundaries() {
        let scope = VaultScope::from_parts("t", "o", "p", "e", "boyue").unwrap();
        assert_eq!(scope.tenant(), "t");
        assert_eq!(scope.provider(), "boyue");
        assert!(VaultScope::from_parts("t", "o", "p", "e", "bad/provider").is_err());

        assert!(VaultSecretRef::parse("urn:plat:vault:secret:key_1").is_ok());
        assert!(VaultSecretRef::parse("urn:plat:vault:key_1").is_err());
        assert!(VaultSecretRef::parse("urn:plat:vault:secret:").is_err());

        assert!(VaultKeyId::parse("openbao/transit/keys/k-1").is_ok());
        assert!(VaultKeyId::parse("").is_err());

        let valid_b64 = STANDARD.encode([7_u8; 24]);
        assert!(SealedCiphertext::parse(valid_b64).is_ok());
        assert!(SealedCiphertext::parse(STANDARD.encode([7_u8; 8])).is_err());
        assert!(SealedCiphertext::parse("not_valid_base64_and_over_24_chars!!").is_err());
    }

    #[test]
    fn maas_and_batch_value_objects_enforce_contracts() {
        let digest = format!("sha256:{}", "a".repeat(64));
        assert!(DeploymentDigest::parse(&digest).is_ok());
        assert!(DeploymentDigest::parse(digest.to_uppercase()).is_err());
        assert!(DeploymentDigest::parse("sha256:abc").is_err());

        let target = DeploymentTarget::from_json_value(&json!({
            "deployment": {"id": 3, "version": digest},
            "weight": 100
        }))
        .unwrap();
        assert_eq!(target.deployment_id, 3);
        assert_eq!(target.weight, 100);
        assert!(DeploymentTarget::from_json_value(&json!({
            "deployment": {"id": 0, "version": digest},
            "weight": 100
        }))
        .is_err());
        assert!(DeploymentTarget::from_json_value(&json!({
            "deployment": {"id": 1, "version": digest},
            "weight": 0
        }))
        .is_err());

        let rev = ReleaseRevision::new(5).unwrap();
        assert_eq!(rev.next().unwrap().value(), 6);
        assert!(ReleaseRevision::new(-1).is_err());
        assert!(ReleaseRevision::new(MAX_SAFE_INT).unwrap().next().is_err());

        assert!(TraceId::parse("a".repeat(32)).is_ok());
        assert!(TraceId::parse("A".repeat(32)).is_err());
        assert!(BatchId::parse(format!("batch_{}", "0".repeat(24))).is_ok());
        assert!(BatchId::parse(format!("batch_{}", "0".repeat(23))).is_err());
    }
}

//! Versioned third-party credential bindings over externally sealed ciphertext.

pub mod domain;
pub mod repository;

pub use domain::{
    parse_scope, parse_vault_command, ActiveVaultBinding, ApplyCommand, MaterializeCommand,
    RedeemCommand, RevokeCommand, VaultChange, VaultCommand, VaultMutation, VaultProviderAggregate,
    VaultReceipt, VaultVersion, VaultVersionState, RECEIPT_SCHEMA, SCOPE_FIELDS,
};
pub use repository::{SqliteVaultRepository, VaultRepository, DDL};

use crate::control_plane::{
    audit,
    state::State,
    util::{object, timestamp},
    Result,
};
use crate::domain::{valid_vault_secret_ref, DomainEvent, VaultScope};
use rusqlite::Connection;
use serde_json::{json, Value};
use time::OffsetDateTime;

pub type Scope = VaultScope;

pub fn valid_ref(value: &str) -> bool {
    valid_vault_secret_ref(value)
}

pub fn as_scope(entry: &Value) -> Result<Scope> {
    parse_scope(entry)
}

pub fn active_binding(
    db: &Connection,
    scope: &Scope,
    audience: &str,
    now: OffsetDateTime,
) -> Result<Value> {
    let repo = SqliteVaultRepository(db);
    Ok(repo
        .find_active_binding(scope, audience, now)?
        .to_json_value())
}

pub fn reserve_binding(
    db: &Connection,
    request_id: &str,
    subject: &str,
    scope: &Scope,
    audience: &str,
    binding: &Value,
    now: OffsetDateTime,
) -> Result<()> {
    let binding = ActiveVaultBinding::from_json_value(binding)?;
    let repo = SqliteVaultRepository(db);
    repo.reserve_admission(request_id, subject, scope, audience, &binding, now)
}

pub fn redeem(
    state: &State,
    audience: &str,
    entry: &Value,
    require_witness: bool,
) -> Result<Value> {
    let cmd = RedeemCommand::from_json(entry)?;
    let now = timestamp();
    state.with_write(|db| {
        let repo = SqliteVaultRepository(db);
        let (tenant, ciphertext, key_id) =
            repo.redeem_admission(audience, &cmd, require_witness, now)?;
        let event = DomainEvent::VaultRedeemed {
            tenant,
            actor: audience.to_owned(),
            request_id: cmd.request_id.as_str().to_owned(),
            secret_ref: cmd.secret_ref,
            version: cmd.version,
        };
        audit::append_event(db, &event)?;
        Ok(json!({
            "schema": "kgateway.vault-envelope.v1",
            "ciphertext": ciphertext,
            "key_id": key_id,
        }))
    })
}

pub fn validate_update(action: &str, entry: &Value, now: OffsetDateTime) -> Result<Option<String>> {
    let (_, expiry) = parse_vault_command(action, entry, now)?;
    Ok(expiry)
}

pub fn update(state: &State, action: &str, entry: &Value) -> Result<Value> {
    let now = timestamp();
    let (command, _) = parse_vault_command(action, entry, now)?;
    state.with_write(|db| {
        let repo = SqliteVaultRepository(db);
        let mut aggregate = repo.load_aggregate(command.scope())?;
        let mutation = aggregate.execute(command, now)?;
        repo.save_mutation(&mutation)?;
        let mut last_audit = Value::Null;
        for event in &mutation.events {
            last_audit = audit::append_event(db, event)?;
        }
        let receipt_json = mutation.receipt.to_json_value();
        let mut result = object(&receipt_json)?.clone();
        result.insert("audit".into(), last_audit);
        Ok(Value::Object(result))
    })
}

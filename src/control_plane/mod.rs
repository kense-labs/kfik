//! Kense OS control plane, built directly into `kgateway`.
//!
//! This module keeps the existing HTTP, SQLite, digest, and signature contracts
//! so an existing control-plane database can be reopened without a data migration.

mod age_v1;
pub mod audit;
pub mod audit_anchor;
pub mod batch_reports;
pub mod budget_window;
pub mod control;
pub mod delegation;
pub mod error;
pub mod json;
pub mod maas_releases;
pub mod recovery;
pub mod recovery_protocol;
pub mod registry;
pub mod replicas;
pub mod state;
pub mod usage;
pub mod util;
pub mod vault;
pub mod witness;

pub use error::{Error, Result};

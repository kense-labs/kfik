//! Reconcile kstack batch checkpoints against gateway reservations.

pub mod domain;
pub mod repository;

pub use domain::{
    checkpoint_report_id, BatchCheckpoint, BatchCheckpointOutcome, BatchProgress, BatchReservation,
    BatchStatus, RECEIPT, SCHEMA,
};
pub use repository::{BatchReportRepository, SqliteBatchReportRepository};

use crate::control_plane::{json::canonical_string, state::State, util::object, Error, Result};
use crate::protocol_name;
use serde_json::{json, Value};

pub fn ingest_report(state: &State, event: &Value) -> Result<Value> {
    let checkpoint = BatchCheckpoint::from_json(event)?;
    let schema = if protocol_name::is_legacy(event["schema"].as_str()) {
        "kgateway.maas-batch-report-receipt.v1"
    } else {
        RECEIPT
    };
    let receipt = json!({"schema": schema, "report_id": checkpoint.report_id});
    let wire = canonical_string(event);
    let raw_payload = object(event)?.clone();

    state.with_write(|db| {
        let repo = SqliteBatchReportRepository(db);
        if let Some(old) = repo.find_replayed_report(&checkpoint.report_id)? {
            if &old != event {
                return Err(Error::conflict("batch checkpoint identity was reused"));
            }
            return Ok(receipt);
        }
        let reservation = repo.load_admission_reservation(checkpoint.request_id.as_str())?;
        let previous =
            repo.load_progress(checkpoint.batch_id.as_str(), checkpoint.request_id.as_str())?;
        let outcome = BatchProgress::apply_checkpoint(
            previous.as_ref(),
            &reservation,
            &checkpoint,
            raw_payload,
        )?;
        repo.save_checkpoint(&checkpoint, &wire, &outcome)?;
        Ok(receipt)
    })
}

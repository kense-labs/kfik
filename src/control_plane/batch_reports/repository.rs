//! Repository trait and SQLite persistence adapter for MaaS batch checkpoints.

use super::domain::{
    BatchCheckpoint, BatchCheckpointOutcome, BatchProgress, BatchReservation, BatchStatus,
};
use crate::control_plane::{audit, Error, Result};
use crate::domain::{BatchId, CanonicalUuid};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

pub trait BatchReportRepository {
    fn find_replayed_report(&self, report_id: &str) -> Result<Option<Value>>;
    fn load_admission_reservation(&self, request_id: &str) -> Result<BatchReservation>;
    fn load_progress(&self, batch_id: &str, request_id: &str) -> Result<Option<BatchProgress>>;
    fn save_checkpoint(
        &self,
        checkpoint: &BatchCheckpoint,
        wire_payload: &str,
        outcome: &BatchCheckpointOutcome,
    ) -> Result<()>;
}

pub struct SqliteBatchReportRepository<'a>(pub &'a Connection);

impl BatchReportRepository for SqliteBatchReportRepository<'_> {
    fn find_replayed_report(&self, report_id: &str) -> Result<Option<Value>> {
        let replay = self
            .0
            .query_row(
                "SELECT payload FROM maas_batch_reports WHERE report_id = ?1",
                [report_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        replay
            .map(|raw| Ok(serde_json::from_str::<Value>(&raw)?))
            .transpose()
    }

    fn load_admission_reservation(&self, request_id: &str) -> Result<BatchReservation> {
        let parent = self
            .0
            .query_row(
                "SELECT payload FROM usage_events WHERE id = ?1 AND kind = 'request-started'",
                [request_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let Some(parent) = parent else {
            return Err(Error::conflict(
                "batch checkpoint is waiting for gateway admission",
            ));
        };
        let start: Value = serde_json::from_slice(&parent)?;
        Ok(BatchReservation::from_admission_json(&start))
    }

    fn load_progress(&self, batch_id: &str, request_id: &str) -> Result<Option<BatchProgress>> {
        let row = self
            .0
            .query_row(
                "SELECT batch_id, request_id, revision, status, completed, failed, total
                 FROM maas_batches WHERE batch_id = ?1 OR request_id = ?2",
                params![batch_id, request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((batch_id, request_id, revision, status, completed, failed, total)) = row else {
            return Ok(None);
        };
        Ok(Some(BatchProgress {
            batch_id: BatchId::parse(batch_id)?,
            request_id: CanonicalUuid::parse(request_id)?,
            revision,
            status: BatchStatus::parse(&status)?,
            completed,
            failed,
            total,
        }))
    }

    fn save_checkpoint(
        &self,
        checkpoint: &BatchCheckpoint,
        wire_payload: &str,
        outcome: &BatchCheckpointOutcome,
    ) -> Result<()> {
        self.0.execute(
            "INSERT INTO maas_batch_reports VALUES (?1, ?2)",
            params![checkpoint.report_id, wire_payload],
        )?;
        self.0.execute(
            "INSERT INTO maas_batches VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT (batch_id) DO UPDATE SET revision = excluded.revision,
             status = excluded.status, completed = excluded.completed, failed = excluded.failed,
             attempts = excluded.attempts, unused_requests = excluded.unused_requests",
            params![
                outcome.next_progress.batch_id.as_str(),
                outcome.next_progress.request_id.as_str(),
                outcome.next_progress.revision,
                outcome.next_progress.status.as_str(),
                outcome.next_progress.completed,
                outcome.next_progress.failed,
                outcome.next_progress.total,
                outcome.reserved_requests,
                outcome.attempts,
                outcome.unused_requests,
            ],
        )?;
        audit::append_event(self.0, &outcome.audit_event)?;
        Ok(())
    }
}

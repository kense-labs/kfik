//! Pure in-memory MaaS batch progress state machine and reservation reconciliation.

use crate::control_plane::{
    util::{self, object, parse_time},
    Error, Result,
};
use crate::domain::{
    valid_batch_id, valid_trace_id, BatchId, CanonicalUuid, DomainEvent, Identifier, TraceId,
};
use crate::protocol_name;
use serde_json::{Map, Value};
use uuid::Uuid;

pub const SCHEMA: &str = "kfik.maas-batch-report.v1";
pub const RECEIPT: &str = "kfik.maas-batch-report-receipt.v1";
pub const BATCH_CREATE: &str = "maas.batches.create";
pub const BATCH_URN: &str = "urn:plat:maas:batches";

const FIELDS: &[&str] = &[
    "schema",
    "report_id",
    "batch_id",
    "revision",
    "observed_at",
    "request_id",
    "reservation_id",
    "trace_id",
    "tenant",
    "project",
    "env",
    "status",
    "total",
    "completed",
    "failed",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchStatus {
    Validating,
    InProgress,
    Cancelling,
    Finalizing,
    Completed,
    Failed,
    Expired,
    Cancelled,
}

impl BatchStatus {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "validating" => Ok(Self::Validating),
            "in_progress" => Ok(Self::InProgress),
            "cancelling" => Ok(Self::Cancelling),
            "finalizing" => Ok(Self::Finalizing),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "expired" => Ok(Self::Expired),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(Error::contract("invalid batch checkpoint fields")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validating => "validating",
            Self::InProgress => "in_progress",
            Self::Cancelling => "cancelling",
            Self::Finalizing => "finalizing",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Expired | Self::Cancelled
        )
    }

    pub const fn active_rank(self) -> Option<u8> {
        match self {
            Self::Validating => Some(0),
            Self::InProgress => Some(1),
            Self::Cancelling => Some(2),
            Self::Finalizing => Some(3),
            Self::Completed | Self::Failed | Self::Expired | Self::Cancelled => None,
        }
    }
}

/// Validated checkpoint reported by kstack for one active or terminal batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCheckpoint {
    pub report_id: String,
    pub batch_id: BatchId,
    pub revision: i64,
    pub observed_at: String,
    pub request_id: CanonicalUuid,
    pub reservation_id: CanonicalUuid,
    pub trace_id: TraceId,
    pub tenant: Identifier,
    pub project: Identifier,
    pub env: Identifier,
    pub status: BatchStatus,
    pub total: i64,
    pub completed: i64,
    pub failed: i64,
    pub attempts: Option<i64>,
}

impl BatchCheckpoint {
    pub fn from_json(event: &Value) -> Result<Self> {
        let status_raw = util::string(event, "status")?;
        let status = BatchStatus::parse(&status_raw)?;
        let terminal = status.is_terminal();
        util::exact_fields(event, FIELDS, if terminal { &["attempts"] } else { &[] })?;
        if terminal && !object(event)?.contains_key("attempts") {
            return Err(Error::contract("invalid batch checkpoint fields"));
        }

        let batch_raw = util::string(event, "batch_id")?;
        let trace_raw = util::string(event, "trace_id")?;
        if !protocol_name::matches(event.get("schema").and_then(Value::as_str), SCHEMA)
            || !valid_batch_id(&batch_raw)
            || !valid_trace_id(&trace_raw)
        {
            return Err(Error::contract("invalid batch checkpoint fields"));
        }
        let batch_id = BatchId::parse(batch_raw)?;
        let trace_id = TraceId::parse(trace_raw)?;

        let revision = util::integer(event, "revision")?;
        if !(1..2_i64.pow(53)).contains(&revision) {
            return Err(Error::contract("invalid batch checkpoint revision"));
        }

        let request_id = CanonicalUuid::parse(util::string(event, "request_id")?)?;
        let reservation_id = CanonicalUuid::parse(util::string(event, "reservation_id")?)?;
        let report_id = util::string(event, "report_id")?;
        let expected_report_id = Uuid::new_v5(
            &Uuid::parse_str(request_id.as_str())?,
            format!("batch-status:{revision}").as_bytes(),
        )
        .to_string();
        if expected_report_id != report_id {
            return Err(Error::contract("invalid batch checkpoint identity"));
        }

        let observed_at = util::string(event, "observed_at")?;
        parse_time(&observed_at)?;
        let total = util::integer(event, "total")?;
        let completed = util::integer(event, "completed")?;
        let failed = util::integer(event, "failed")?;
        if [total, completed, failed]
            .iter()
            .any(|count| !(0..=50000).contains(count))
        {
            return Err(Error::contract("invalid batch checkpoint counts"));
        }
        if total == 0 || completed + failed > total {
            return Err(Error::contract(
                "batch checkpoint counts exceed the file size",
            ));
        }

        let attempts = if terminal {
            let attempts = util::integer(event, "attempts")?;
            if attempts < completed || attempts > total {
                return Err(Error::contract("invalid terminal batch attempts"));
            }
            Some(attempts)
        } else {
            None
        };

        let tenant = Identifier::parse(util::string(event, "tenant")?)?;
        let project = Identifier::parse(util::string(event, "project")?)?;
        let env = Identifier::parse(util::string(event, "env")?)?;

        Ok(Self {
            report_id,
            batch_id,
            revision,
            observed_at,
            request_id,
            reservation_id,
            trace_id,
            tenant,
            project,
            env,
            status,
            total,
            completed,
            failed,
            attempts,
        })
    }
}

/// Admitted gateway reservation record used to reconcile a batch submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchReservation {
    pub operation: String,
    pub urn: String,
    pub reservation_id: String,
    pub trace_id: String,
    pub tenant: String,
    pub project: String,
    pub env: String,
    pub reserved_requests: i64,
}

impl BatchReservation {
    pub fn from_admission_json(start: &Value) -> Self {
        Self {
            operation: start
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            urn: start
                .get("urn")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            reservation_id: start
                .get("reservation_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            trace_id: start
                .get("trace_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            tenant: start
                .get("tenant")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            project: start
                .get("project")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            env: start
                .get("env")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            reserved_requests: start
                .get("reserved_requests")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        }
    }
}

/// Durable progress snapshot for one MaaS batch job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchProgress {
    pub batch_id: BatchId,
    pub request_id: CanonicalUuid,
    pub revision: i64,
    pub status: BatchStatus,
    pub completed: i64,
    pub failed: i64,
    pub total: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCheckpointOutcome {
    pub next_progress: BatchProgress,
    pub reserved_requests: i64,
    pub attempts: Option<i64>,
    pub unused_requests: Option<i64>,
    pub audit_event: DomainEvent,
}

impl BatchProgress {
    /// Applies one checkpoint against reservation bounds and monotonic progress invariants.
    pub fn apply_checkpoint(
        previous: Option<&Self>,
        reservation: &BatchReservation,
        checkpoint: &BatchCheckpoint,
        raw_payload: Map<String, Value>,
    ) -> Result<BatchCheckpointOutcome> {
        if reservation.operation != BATCH_CREATE
            || reservation.urn != BATCH_URN
            || reservation.reservation_id != checkpoint.reservation_id.as_str()
            || reservation.trace_id != checkpoint.trace_id.as_str()
            || reservation.tenant != checkpoint.tenant.as_str()
            || reservation.project != checkpoint.project.as_str()
            || reservation.env != checkpoint.env.as_str()
            || checkpoint.total > reservation.reserved_requests
        {
            return Err(Error::conflict(
                "batch checkpoint exceeds its gateway reservation",
            ));
        }

        if let Some(prev) = previous {
            let active_regression =
                match (prev.status.active_rank(), checkpoint.status.active_rank()) {
                    (Some(prev_rank), Some(next_rank)) => prev_rank > next_rank,
                    _ => false,
                };
            if prev.batch_id != checkpoint.batch_id
                || prev.request_id != checkpoint.request_id
                || prev.revision >= checkpoint.revision
                || prev.status.is_terminal()
                || prev.completed > checkpoint.completed
                || prev.failed > checkpoint.failed
                || prev.total != checkpoint.total
                || active_regression
            {
                return Err(Error::conflict("batch checkpoint went backwards"));
            }
        }

        let unused_requests = checkpoint
            .attempts
            .map(|attempts| reservation.reserved_requests - attempts);

        Ok(BatchCheckpointOutcome {
            next_progress: Self {
                batch_id: checkpoint.batch_id.clone(),
                request_id: checkpoint.request_id.clone(),
                revision: checkpoint.revision,
                status: checkpoint.status,
                completed: checkpoint.completed,
                failed: checkpoint.failed,
                total: checkpoint.total,
            },
            reserved_requests: reservation.reserved_requests,
            attempts: checkpoint.attempts,
            unused_requests,
            audit_event: DomainEvent::MaasBatchCheckpointRecorded {
                tenant: checkpoint.tenant.clone(),
                payload: raw_payload,
                unused_requests,
            },
        })
    }
}

pub fn checkpoint_report_id(request_id: &str, revision: i64) -> Result<String> {
    Ok(Uuid::new_v5(
        &Uuid::parse_str(request_id)?,
        format!("batch-status:{revision}").as_bytes(),
    )
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reservation() -> BatchReservation {
        BatchReservation {
            operation: BATCH_CREATE.into(),
            urn: BATCH_URN.into(),
            reservation_id: "11111111-1111-4111-8111-111111111111".into(),
            trace_id: "a".repeat(32),
            tenant: "tenant-a".into(),
            project: "proj-a".into(),
            env: "prod".into(),
            reserved_requests: 10,
        }
    }

    fn checkpoint_json(
        revision: i64,
        status: &str,
        completed: i64,
        attempts: Option<i64>,
    ) -> Value {
        let req = "22222222-2222-4222-8222-222222222222";
        let report = checkpoint_report_id(req, revision).unwrap();
        let mut obj = json!({
            "schema": SCHEMA,
            "report_id": report,
            "batch_id": format!("batch_{}", "b".repeat(24)),
            "revision": revision,
            "observed_at": "2026-12-05T00:00:00+00:00",
            "request_id": req,
            "reservation_id": "11111111-1111-4111-8111-111111111111",
            "trace_id": "a".repeat(32),
            "tenant": "tenant-a",
            "project": "proj-a",
            "env": "prod",
            "status": status,
            "total": 8,
            "completed": completed,
            "failed": 0,
        });
        if let Some(attempts) = attempts {
            obj["attempts"] = json!(attempts);
        }
        obj
    }

    #[test]
    fn batch_progress_enforces_monotonic_transitions_and_reconciles_unused() {
        let res = reservation();
        let c1_raw = checkpoint_json(1, "in_progress", 2, None);
        let c1 = BatchCheckpoint::from_json(&c1_raw).unwrap();
        let o1 =
            BatchProgress::apply_checkpoint(None, &res, &c1, c1_raw.as_object().unwrap().clone())
                .unwrap();
        assert_eq!(o1.unused_requests, None);

        // Regressing active status from in_progress -> validating is rejected.
        let reg_raw = checkpoint_json(2, "validating", 2, None);
        let reg = BatchCheckpoint::from_json(&reg_raw).unwrap();
        assert!(matches!(
            BatchProgress::apply_checkpoint(
                Some(&o1.next_progress),
                &res,
                &reg,
                reg_raw.as_object().unwrap().clone(),
            ),
            Err(Error::Conflict(_))
        ));

        // Terminal checkpoint reconciles reserved - attempts.
        let c2_raw = checkpoint_json(2, "completed", 8, Some(8));
        let c2 = BatchCheckpoint::from_json(&c2_raw).unwrap();
        let o2 = BatchProgress::apply_checkpoint(
            Some(&o1.next_progress),
            &res,
            &c2,
            c2_raw.as_object().unwrap().clone(),
        )
        .unwrap();
        assert_eq!(o2.unused_requests, Some(2));
        assert_eq!(o2.audit_event.to_audit_value()["unused_requests"], json!(2));

        // Any update after terminal is rejected.
        let post_raw = checkpoint_json(3, "completed", 8, Some(8));
        let post = BatchCheckpoint::from_json(&post_raw).unwrap();
        assert!(matches!(
            BatchProgress::apply_checkpoint(
                Some(&o2.next_progress),
                &res,
                &post,
                post_raw.as_object().unwrap().clone(),
            ),
            Err(Error::Conflict(_))
        ));
    }
}

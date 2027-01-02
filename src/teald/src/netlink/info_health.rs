// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5e4b: on-demand snapshots and interval comparison, not a delivery ACK.
//! A sampler belongs to one managed daemon/session and is never reused after
//! replacing its workers. No event-path changes or background task.
//! Live counters are independently sampled; even zero residuals do not prove
//! complete delivery. No signed residual is a confirmed loss count.

use super::info_status::{KernelInfoCounts, KernelInfoStatus};
use super::rx::{InfoRxCounts, RxProgress};
use super::{ManagedNetlinkSession, NlWriter};
use crate::evidence::{EvidenceManager, InfoEvidenceCounts, InfoEvidenceProgress};
use crate::worker::audit::{AuditWorkerMonitor, InfoAuditCounts, InfoAuditProgress};
use std::time::Instant;
use uuid::Uuid;

mod report;
pub use report::{InfoHealthReceiver, InfoHealthView, INFO_SAMPLE_INTERVAL};

/// Fresh identity for the lifetime of the sampler and the workers it observes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct InfoIdentity {
    pub boot_id: Uuid,
    pub daemon_instance: Uuid,
}

#[derive(Debug, Clone)]
pub struct InfoSnapshot {
    pub identity: InfoIdentity,
    pub started_at: Instant,
    pub finished_at: Instant,
    /// Wall-clock label only; comparisons and freshness use Instant.
    pub finished_at_utc: chrono::DateTime<chrono::Utc>,
    /// Query errors are not converted to zero counters or stale success.
    pub kernel: Result<KernelInfoStatus, String>,
    pub rx: RxProgress,
    pub audit: InfoAuditProgress,
    pub evidence: Result<InfoEvidenceProgress, String>,
}

pub struct InfoSampler {
    identity: InfoIdentity,
}

impl InfoSampler {
    pub fn new() -> anyhow::Result<Self> {
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        Ok(Self {
            identity: InfoIdentity {
                boot_id: Uuid::parse_str(boot_id.trim())?,
                daemon_instance: Uuid::new_v4(),
            },
        })
    }

    /// Caller owns all workers and serializes sampling with session replacement.
    /// The optional TX query has its own deadline. Local progress is still
    /// captured if Kernel INFO_STATUS or Evidence progress is unavailable.
    /// No lock is held across the query. Intended for the managed Supervisor.
    pub async fn capture(
        &mut self,
        writer: &NlWriter,
        session: &ManagedNetlinkSession,
        audit: &AuditWorkerMonitor,
        evidence: &EvidenceManager,
    ) -> InfoSnapshot {
        let started_at = Instant::now();
        let kernel = writer.info_status().await.map_err(|e| format!("{e:#}"));
        self.finish_capture(started_at, kernel, session, audit, evidence)
    }

    /// Complete a capture whose query was polled separately by the Supervisor.
    /// This avoids borrowing the session across the asynchronous TX query.
    pub fn finish_capture(
        &self,
        started_at: Instant,
        kernel: Result<KernelInfoStatus, String>,
        session: &ManagedNetlinkSession,
        audit: &AuditWorkerMonitor,
        evidence: &EvidenceManager,
    ) -> InfoSnapshot {
        let rx = session.progress().rx;
        let audit = audit.snapshot().info_counts;
        let evidence = evidence.info_progress().map_err(|e| e.to_string());
        InfoSnapshot {
            identity: self.identity, started_at, finished_at: Instant::now(),
            finished_at_utc: chrono::Utc::now(),
            kernel, rx, audit, evidence,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ComparisonError {
    #[error("different boot or daemon instance")]
    DifferentInstance,
    #[error("overlapping or reversed sampling intervals")]
    InvalidInterval,
    #[error("Kernel INFO_STATUS unavailable")]
    KernelUnavailable,
    #[error("Evidence INFO progress unavailable")]
    EvidenceUnavailable,
    #[error("unsupported INFO_STATUS schema")]
    UnsupportedSchema,
    #[error("INFO_STATUS schema changed")]
    SchemaChanged,
    #[error("different or invalid Kernel registration")]
    DifferentRegistration,
    #[error("Kernel was not READY at an endpoint")]
    NotReady,
    #[error("counter exhausted or saturated")]
    CounterExhausted,
    #[error("counter decreased: {0}")]
    CounterDecreased(&'static str),
}

/// All fields of each stage are interval increments. In particular, failed,
/// abandoned, and admission failures must not be summed across stages: an
/// Evidence queue error can also be an Audit processing failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct InfoClassDelta {
    /// Local backlog at both endpoints, not necessarily the same event population.
    pub pending_before: InfoLocalPending,
    pub pending_after: InfoLocalPending,
    pub kernel: KernelInfoCounts,
    pub rx: InfoRxCounts,
    pub audit: InfoAuditCounts,
    pub evidence: InfoEvidenceCounts,
    pub kernel_known_failed: u128,
    /// Change in eligible-but-not-terminal population (including sampling skew).
    pub kernel_unresolved_change: i128,
    /// sent_ok - valid RX observed; does not allocate malformed to a subtype.
    pub receive_unconfirmed: i128,
    /// Change in RX admitted-but-not-terminal population.
    pub rx_pending_change: i128,
    /// RX completed - Audit admitted, including handoff timing and queue backlog.
    pub audit_handoff_difference: i128,
    pub audit_pending_change: i128,
    /// Audit evidence_queued - Evidence queued; publication/completion are
    /// not simultaneous. Negative values may be normal.
    pub evidence_handoff_difference: i128,
    pub evidence_admission_pending_change: i128,
    pub evidence_write_pending_change: i128,
}

/// Signed to preserve arithmetic anomalies instead of clamping to zero.
/// Each of these derives from the respective worker's own counter snapshot.
/// No cross-worker timestamp equality or persistence guarantee is implied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct InfoLocalPending {
    pub rx: i128,
    pub audit: i128,
    pub evidence_admission: i128,
    pub evidence_write: i128,
}

fn local_pending(rx: InfoRxCounts, audit: InfoAuditCounts, e: InfoEvidenceCounts) -> InfoLocalPending {
    let n = |value: u64| i128::from(value);
    InfoLocalPending {
        rx: n(rx.admitted) - n(rx.completed) - n(rx.failed) - n(rx.abandoned),
        audit: n(audit.admitted) - n(audit.evidence_queued) - n(audit.failed) - n(audit.abandoned),
        evidence_admission: n(e.admitted) - n(e.queued) - n(e.queue_failed) - n(e.abandoned_before_queue),
        evidence_write: n(e.queued) - n(e.written) - n(e.write_failed) - n(e.abandoned_after_queue),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct InfoInterval {
    pub identity: InfoIdentity,
    pub generation: u64,
    pub rx_portid: u32,
    pub start_epoch: u32,
    pub end_epoch: u32,
    pub ticket_consumed: InfoClassDelta,
    pub ticket_expired: InfoClassDelta,
    pub epoch_mismatch: InfoClassDelta,
    /// None on INFO_STATUS v1: Kernel RIM_FINAL counters are unavailable.
    /// Online ticket correlation is not applicable to this class.
    pub rim_final: Option<InfoClassDelta>,
    /// Recognized but unclassifiable INFO. Separate from subtype residuals.
    pub malformed: InfoRxCounts,
    pub unexpected_family: u64,
    pub unexpected_audit_message: u64,
    /// Transport observations include REQ; not counts of lost INFO.
    pub overrun_events: u64,
    pub receive_failed: bool,
    pub rx_deadline_expired: bool,
}

// Checked arithmetic for every field, including diagnostics. Max is treated
// conservatively as unusable (Kernel has no explicit exhaustion flag).
fn difference(old: u64, new: u64, field: &'static str) -> Result<u64, ComparisonError> {
    if old == u64::MAX || new == u64::MAX {
        return Err(ComparisonError::CounterExhausted);
    }
    new.checked_sub(old).ok_or(ComparisonError::CounterDecreased(field))
}

macro_rules! counter_delta {
    ($name:ident, $kind:ident, $($field:ident),+ $(,)?) => {
        fn $name(old: $kind, new: $kind) -> Result<$kind, ComparisonError> {
            Ok($kind {
                $($field: difference(old.$field, new.$field,
                    concat!(stringify!($kind), ".", stringify!($field)))?,)+
            })
        }
    };
}

counter_delta!(kernel_delta, KernelInfoCounts,
    eligible, sent_ok, context_alloc_failed, no_receiver, skb_alloc_failed,
    encode_failed, unicast_failed);
counter_delta!(rx_delta, InfoRxCounts,
    observed, admitted, completed, failed, abandoned, after_boundary, admission_failed);
counter_delta!(audit_delta, InfoAuditCounts,
    admitted, correlation_matched, correlation_missing, evidence_queued, failed, abandoned);
counter_delta!(evidence_delta, InfoEvidenceCounts,
    admitted, queued, written, queue_failed, write_failed,
    abandoned_before_queue, abandoned_after_queue);

fn class_delta(
    kernel: KernelInfoCounts, rx: InfoRxCounts, audit: InfoAuditCounts,
    evidence: InfoEvidenceCounts, pending_before: InfoLocalPending,
    pending_after: InfoLocalPending,
) -> InfoClassDelta {
    let kernel_known_failed = u128::from(kernel.context_alloc_failed)
        + u128::from(kernel.no_receiver) + u128::from(kernel.skb_alloc_failed)
        + u128::from(kernel.encode_failed) + u128::from(kernel.unicast_failed);
    let n = |value: u64| i128::from(value);
    InfoClassDelta {
        kernel, rx, audit, evidence, kernel_known_failed, pending_before, pending_after,
        kernel_unresolved_change: n(kernel.eligible) - n(kernel.sent_ok)
            - kernel_known_failed as i128,
        receive_unconfirmed: n(kernel.sent_ok) - n(rx.observed),
        rx_pending_change: n(rx.admitted) - n(rx.completed) - n(rx.failed) - n(rx.abandoned),
        audit_handoff_difference: n(rx.completed) - n(audit.admitted),
        audit_pending_change: n(audit.admitted) - n(audit.evidence_queued)
            - n(audit.failed) - n(audit.abandoned),
        evidence_handoff_difference: n(audit.evidence_queued) - n(evidence.queued),
        evidence_admission_pending_change: n(evidence.admitted) - n(evidence.queued)
            - n(evidence.queue_failed) - n(evidence.abandoned_before_queue),
        evidence_write_pending_change: n(evidence.queued) - n(evidence.written)
            - n(evidence.write_failed) - n(evidence.abandoned_after_queue),
    }
}

/// Compare non-overlapping captures from one boot, one daemon instance and
/// one registration. Epoch transitions alone do not reset these counters.
/// This is aggregate flow accounting, not proof of per-event delivery.
/// Persistence/sync outcomes are deliberately kept in EvidenceShutdownReport.
pub fn compare(old: &InfoSnapshot, new: &InfoSnapshot) -> Result<InfoInterval, ComparisonError> {
    compare_inner(old, new, true)
}

/// Validate an endpoint without interpreting any cross-snapshot difference.
fn validate_snapshot(snapshot: &InfoSnapshot) -> Result<(), ComparisonError> {
    compare_inner(snapshot, snapshot, false).map(|_| ())
}

fn compare_inner(
    old: &InfoSnapshot, new: &InfoSnapshot, require_disjoint: bool,
) -> Result<InfoInterval, ComparisonError> {
    use ComparisonError::*;
    if old.identity != new.identity {
        return Err(DifferentInstance);
    }
    if old.started_at > old.finished_at || new.started_at > new.finished_at
        || (require_disjoint && old.finished_at > new.started_at)
    {
        return Err(InvalidInterval);
    }
    let k0 = old.kernel.as_ref().map_err(|_| KernelUnavailable)?;
    let k1 = new.kernel.as_ref().map_err(|_| KernelUnavailable)?;
    let e0 = old.evidence.as_ref().map_err(|_| EvidenceUnavailable)?;
    let e1 = new.evidence.as_ref().map_err(|_| EvidenceUnavailable)?;
    if !k0.has_supported_schema() || !k1.has_supported_schema() {
        return Err(UnsupportedSchema);
    }
    if k0.generation == 0 || k0.generation != k1.generation
        || k0.rx_portid == 0 || k0.rx_portid != k1.rx_portid
    {
        return Err(DifferentRegistration);
    }
    if k0.begin_ns > k0.end_ns || k1.begin_ns > k1.end_ns || (require_disjoint && k0.end_ns > k1.begin_ns) {
        return Err(InvalidInterval);
    }
    if !k0.daemon_ready || !k1.daemon_ready || k0.epoch == 0 || k1.epoch == 0 {
        return Err(NotReady);
    }
    // Preserve the existing three-class interval math on both schemas.
    // RIM_FINAL requires two v2 endpoints; never compare across schemas.
    if k0.schema_version != k1.schema_version {
        return Err(SchemaChanged);
    }
    if old.rx.counter_exhausted || new.rx.counter_exhausted
        || old.audit.counter_exhausted || new.audit.counter_exhausted
        || e0.counter_exhausted || e1.counter_exhausted
    {
        return Err(CounterExhausted);
    }
    macro_rules! class {
        ($field:ident) => {
            class_delta(
                kernel_delta(k0.$field, k1.$field)?,
                rx_delta(old.rx.info_counts.$field, new.rx.info_counts.$field)?,
                audit_delta(old.audit.$field, new.audit.$field)?,
                evidence_delta(e0.$field, e1.$field)?,
                local_pending(old.rx.info_counts.$field, old.audit.$field, e0.$field),
                local_pending(new.rx.info_counts.$field, new.audit.$field, e1.$field),
            )
        };
    }
    let rim_final = match (k0.rim_final, k1.rim_final) {
        (Some(before), Some(after)) => Some(class_delta(
            kernel_delta(before, after)?,
            rx_delta(old.rx.info_counts.rim_final, new.rx.info_counts.rim_final)?,
            audit_delta(old.audit.rim_final, new.audit.rim_final)?,
            evidence_delta(e0.rim_final, e1.rim_final)?,
            local_pending(old.rx.info_counts.rim_final, old.audit.rim_final, e0.rim_final),
            local_pending(new.rx.info_counts.rim_final, new.audit.rim_final, e1.rim_final),
        )),
        (None, None) => None,
        // The schema checks above normally reject this combination.
        _ => return Err(UnsupportedSchema),
    };
    Ok(InfoInterval {
        identity: old.identity, generation: k0.generation, rx_portid: k0.rx_portid,
        start_epoch: k0.epoch, end_epoch: k1.epoch,
        ticket_consumed: class!(ticket_consumed),
        ticket_expired: class!(ticket_expired),
        epoch_mismatch: class!(epoch_mismatch),
        rim_final,
        malformed: rx_delta(old.rx.info_counts.malformed, new.rx.info_counts.malformed)?,
        unexpected_family: difference(old.rx.info_counts.unexpected_family,
            new.rx.info_counts.unexpected_family, "unexpected_family")?,
        unexpected_audit_message: difference(old.audit.unexpected_message,
            new.audit.unexpected_message, "unexpected_audit_message")?,
        overrun_events: difference(old.rx.overrun_events, new.rx.overrun_events, "overrun_events")?,
        receive_failed: old.rx.receive_failed || new.rx.receive_failed,
        rx_deadline_expired: old.rx.deadline_expired || new.rx.deadline_expired,
    })
}

/// Result of the latest sampling opportunity; retained values are stale
/// whenever the status is not Baseline, Rebased or Interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamplingStatus {
    Waiting,
    SkippedBusy,
    Baseline,
    Rebased(ComparisonError),
    Interval,
    Unavailable(ComparisonError),
}

/// Fixed-size history: no event retention or unbounded samples. The first
/// valid endpoint is the session baseline; the latest valid endpoint is
/// also the rolling baseline. Failed attempts never replace either.
#[derive(Debug, Clone)]
pub struct InfoHistory {
    pub status: SamplingStatus,
    pub baseline: Option<InfoSnapshot>,
    pub last_valid: Option<InfoSnapshot>,
    pub last_attempt: Option<InfoSnapshot>,
    pub interval: Option<InfoInterval>,
    pub interval_start: Option<Instant>,
    pub since_baseline: Option<InfoInterval>,
    pub skipped_busy: u64,
}

impl Default for InfoHistory {
    fn default() -> Self {
        Self {
            status: SamplingStatus::Waiting,
            baseline: None, last_valid: None, last_attempt: None,
            interval: None, interval_start: None, since_baseline: None, skipped_busy: 0,
        }
    }
}

impl InfoHistory {
    pub fn skip_busy(&mut self) -> SamplingStatus {
        self.skipped_busy = self.skipped_busy.saturating_add(1);
        self.status = SamplingStatus::SkippedBusy;
        self.status
    }

    pub fn observe(&mut self, sample: InfoSnapshot) -> SamplingStatus {
        self.last_attempt = Some(sample.clone());
        if let Err(error) = validate_snapshot(&sample) {
            self.status = SamplingStatus::Unavailable(error);
            return self.status;
        }

        let result = match (&self.baseline, &self.last_valid) {
            (Some(baseline), Some(previous)) => {
                compare(previous, &sample)
                    .and_then(|interval| compare(baseline, &sample).map(|total| (interval, total)))
            }
            _ => {
                self.reset(sample, SamplingStatus::Baseline);
                return self.status;
            }
        };

        match result {
            Ok((interval, total)) => {
                self.interval_start = self.last_valid.as_ref().map(|s| s.finished_at);
                self.interval = Some(interval);
                self.since_baseline = Some(total);
                self.last_valid = Some(sample);
                self.status = SamplingStatus::Interval;
            }
            Err(error @ (ComparisonError::DifferentInstance
                | ComparisonError::DifferentRegistration
                | ComparisonError::SchemaChanged
                | ComparisonError::CounterDecreased(_))) => {
                // Discontinuity, not a zero interval or an unsigned wrap.
                // The current independently validated sample starts a new scope.
                self.reset(sample, SamplingStatus::Rebased(error));
            }
            Err(error) => {
                self.status = SamplingStatus::Unavailable(error);
            }
        }
        self.status
    }

    fn reset(&mut self, sample: InfoSnapshot, status: SamplingStatus) {
        self.baseline = Some(sample.clone());
        self.last_valid = Some(sample);
        self.interval = None;
        self.interval_start = None;
        self.since_baseline = None;
        self.status = status;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn kernel_counts(sent_ok: u64) -> KernelInfoCounts {
        KernelInfoCounts {
            eligible: sent_ok, sent_ok, context_alloc_failed: 0, no_receiver: 0,
            skb_alloc_failed: 0, encode_failed: 0, unicast_failed: 0,
        }
    }

    fn pair() -> (InfoSnapshot, InfoSnapshot) {
        let now = Instant::now();
        let first = InfoSnapshot {
            identity: InfoIdentity { boot_id: Uuid::new_v4(), daemon_instance: Uuid::new_v4() },
            started_at: now, finished_at: now + Duration::from_millis(1),
            finished_at_utc: chrono::Utc::now(),
            kernel: Ok(KernelInfoStatus {
                schema_version: 1, epoch: 3, daemon_ready: true, rx_portid: 50,
                generation: 7, begin_ns: 10, end_ns: 11,
                ticket_consumed: kernel_counts(800),
                ticket_expired: kernel_counts(25),
                epoch_mismatch: kernel_counts(1),
                rim_final: None,
            }),
            rx: RxProgress::default(), audit: InfoAuditProgress::default(),
            evidence: Ok(InfoEvidenceProgress::default()),
        };
        let mut second = first.clone();
        second.started_at = now + Duration::from_millis(10);
        second.finished_at = now + Duration::from_millis(11);
        let k = second.kernel.as_mut().unwrap();
        k.begin_ns = 20;
        k.end_ns = 21;
        (first, second)
    }

    fn completed(snapshot: &mut InfoSnapshot, count: u64) {
        snapshot.rx.info_counts.ticket_consumed = InfoRxCounts {
            observed: count, admitted: count, completed: count, ..Default::default()
        };
        snapshot.audit.ticket_consumed = InfoAuditCounts {
            admitted: count, correlation_matched: count, evidence_queued: count, ..Default::default()
        };
        snapshot.evidence.as_mut().unwrap().ticket_consumed = InfoEvidenceCounts {
            admitted: count, queued: count, written: count, ..Default::default()
        };
    }

    #[test]
    fn c5e4b_subtract_boot_history_and_allow_epoch_transition() {
        let (mut a, mut b) = pair();
        completed(&mut a, 11);
        completed(&mut b, 14);
        b.kernel.as_mut().unwrap().ticket_consumed = kernel_counts(803);
        b.kernel.as_mut().unwrap().epoch = 4;
        let d = compare(&a, &b).unwrap();
        assert_eq!((d.start_epoch, d.end_epoch), (3, 4));
        assert_eq!(d.ticket_consumed.kernel.sent_ok, 3);
        assert_eq!(d.ticket_consumed.rx.observed, 3);
        assert_eq!(d.ticket_consumed.evidence.written, 3);
        assert_eq!(d.ticket_consumed.receive_unconfirmed, 0);
        assert_eq!(d.ticket_expired.kernel.sent_ok, 0);
        assert_eq!(d.epoch_mismatch.kernel.sent_ok, 0);
    }

    #[test]
    fn c5e4b_pending_at_endpoint_is_not_a_loss() {
        let (mut a, mut b) = pair();
        a.rx.info_counts.ticket_consumed = InfoRxCounts {
            observed: 2, admitted: 2, completed: 1, ..Default::default()
        };
        a.audit.ticket_consumed.admitted = 1;
        completed(&mut b, 2);
        let d = compare(&a, &b).unwrap().ticket_consumed;
        assert_eq!(d.kernel.sent_ok, 0);
        assert_eq!(d.rx.completed, 1);
        assert_eq!(d.evidence.written, 2);
        assert_eq!(d.pending_before.rx, 1);
        assert_eq!(d.pending_before.audit, 1);
        assert_eq!(d.pending_after.rx, 0);
        assert_eq!(d.rx_pending_change, -1);
        assert_eq!(d.audit_pending_change, -1);
        assert_eq!(d.audit_handoff_difference, 0);
    }

    #[test]
    fn c5e4b_signed_residuals_preserve_sampling_skew_and_previous_work() {
        let (a, mut b) = pair();
        completed(&mut b, 2);
        b.kernel.as_mut().unwrap().ticket_consumed = kernel_counts(801);
        let d = compare(&a, &b).unwrap().ticket_consumed;
        assert_eq!(d.receive_unconfirmed, -1);
        b.kernel.as_mut().unwrap().ticket_consumed = kernel_counts(804);
        assert_eq!(compare(&a, &b).unwrap().ticket_consumed.receive_unconfirmed, 2);
        // A terminal Kernel counter may advance beyond eligible in this interval.
        b.kernel.as_mut().unwrap().ticket_consumed.eligible = 801;
        assert_eq!(compare(&a, &b).unwrap().ticket_consumed.kernel_unresolved_change, -3);
    }

    #[test]
    fn c5e4b_keep_failure_stages_and_metadata_misses_separate() {
        let (a, mut b) = pair();
        let k = &mut b.kernel.as_mut().unwrap().ticket_expired;
        k.eligible += 4;
        k.sent_ok += 2;
        k.context_alloc_failed = 1;
        k.unicast_failed = 1;
        b.rx.info_counts.ticket_expired = InfoRxCounts {
            observed: 2, admitted: 2, completed: 2, ..Default::default()
        };
        b.audit.ticket_expired = InfoAuditCounts {
            admitted: 2, correlation_missing: 2, evidence_queued: 1,
            failed: 1, ..Default::default()
        };
        b.evidence.as_mut().unwrap().ticket_expired = InfoEvidenceCounts {
            admitted: 2, queued: 1, written: 1, queue_failed: 1, ..Default::default()
        };
        let d = compare(&a, &b).unwrap().ticket_expired;
        assert_eq!(d.kernel_known_failed, 2);
        assert_eq!(d.kernel_unresolved_change, 0);
        assert_eq!(d.audit.correlation_missing, 2);
        assert_eq!(d.audit.failed, 1);
        assert_eq!(d.evidence.queue_failed, 1);
        assert_eq!(d.evidence.written, 1);
        assert_eq!(d.evidence_handoff_difference, 0);
        assert_eq!(d.pending_after.evidence_admission, 0);
    }

    #[test]
    fn c5e4b_malformed_transport_and_boundary_observations_remain_separate() {
        let (a, mut b) = pair();
        b.kernel.as_mut().unwrap().epoch_mismatch = kernel_counts(3);
        b.rx.info_counts.epoch_mismatch = InfoRxCounts {
            observed: 1, after_boundary: 1, ..Default::default()
        };
        b.rx.info_counts.malformed = InfoRxCounts {
            observed: 1, admitted: 1, failed: 1, ..Default::default()
        };
        b.rx.info_counts.unexpected_family = 1;
        b.rx.overrun_events = 2;
        b.audit.unexpected_message = 1;
        let d = compare(&a, &b).unwrap();
        assert_eq!(d.epoch_mismatch.receive_unconfirmed, 1);
        assert_eq!(d.epoch_mismatch.rx.after_boundary, 1);
        assert_eq!(d.malformed.failed, 1);
        assert_eq!(d.overrun_events, 2);
        assert_eq!(d.unexpected_family, 1);
        assert_eq!(d.unexpected_audit_message, 1);
        assert_eq!(d.ticket_consumed.receive_unconfirmed, 0);
    }

    #[test]
    fn c5e4b_backpressure_at_each_boundary_is_not_a_failure() {
        let (a, mut b) = pair();
        b.kernel.as_mut().unwrap().ticket_consumed = kernel_counts(805);
        b.rx.info_counts.ticket_consumed = InfoRxCounts {
            observed: 5, admitted: 5, completed: 4, ..Default::default()
        };
        b.audit.ticket_consumed = InfoAuditCounts {
            admitted: 3, correlation_matched: 3, evidence_queued: 1, ..Default::default()
        };
        b.evidence.as_mut().unwrap().ticket_consumed = InfoEvidenceCounts {
            admitted: 2, queued: 1, ..Default::default()
        };
        let d = compare(&a, &b).unwrap().ticket_consumed;
        assert_eq!(d.receive_unconfirmed, 0);
        assert_eq!(d.pending_after.rx, 1);
        assert_eq!(d.audit_handoff_difference, 1);
        assert_eq!(d.pending_after.audit, 2);
        assert_eq!(d.pending_after.evidence_admission, 1);
        assert_eq!(d.pending_after.evidence_write, 1);
        assert_eq!(d.kernel_known_failed, 0);
        assert_eq!(d.rx.failed, 0);
        assert_eq!(d.audit.failed, 0);
        assert_eq!(d.evidence.write_failed, 0);
    }

    #[test]
    fn c5e4b_kernel_unavailable_is_not_zero() {
        let (a, mut b) = pair();
        b.kernel = Err("unsupported".into());
        assert_eq!(compare(&a, &b), Err(ComparisonError::KernelUnavailable));
        let (a, mut b) = pair();
        b.evidence = Err("not managed".into());
        assert_eq!(compare(&a, &b), Err(ComparisonError::EvidenceUnavailable));
    }

    #[test]
    fn c5e4b_reboot_restart_reregistration_and_recovery_reject_comparison() {
        let (a, mut b) = pair();
        b.identity.boot_id = Uuid::new_v4();
        assert_eq!(compare(&a, &b), Err(ComparisonError::DifferentInstance));
        b.identity = a.identity;
        b.identity.daemon_instance = Uuid::new_v4();
        assert_eq!(compare(&a, &b), Err(ComparisonError::DifferentInstance));
        b.identity = a.identity;
        b.kernel.as_mut().unwrap().generation += 1;
        assert_eq!(compare(&a, &b), Err(ComparisonError::DifferentRegistration));
        b.kernel.as_mut().unwrap().generation -= 1;
        b.kernel.as_mut().unwrap().rx_portid += 1;
        assert_eq!(compare(&a, &b), Err(ComparisonError::DifferentRegistration));
        b.kernel.as_mut().unwrap().rx_portid -= 1;
        b.kernel.as_mut().unwrap().daemon_ready = false;
        assert_eq!(compare(&a, &b), Err(ComparisonError::NotReady));
    }

    #[test]
    fn c5e4b_bad_time_and_schema_rejected() {
        let (a, mut b) = pair();
        b.started_at = a.started_at;
        assert_eq!(compare(&a, &b), Err(ComparisonError::InvalidInterval));
        let (a, mut b) = pair();
        b.kernel.as_mut().unwrap().begin_ns = 9;
        assert_eq!(compare(&a, &b), Err(ComparisonError::InvalidInterval));
        let (a, mut b) = pair();
        b.kernel.as_mut().unwrap().schema_version = 3;
        assert_eq!(compare(&a, &b), Err(ComparisonError::UnsupportedSchema));
    }

    #[test]
    fn c6a3c3c3a_schema_shape_and_legacy_interval_compatibility() {
        let (mut a, mut b) = pair();
        let legacy = compare(&a, &b).unwrap();
        b.kernel.as_mut().unwrap().schema_version = 2;
        assert_eq!(compare(&a, &b), Err(ComparisonError::UnsupportedSchema));
        b.kernel.as_mut().unwrap().rim_final = Some(kernel_counts(3));
        assert_eq!(compare(&a, &b), Err(ComparisonError::SchemaChanged));
        a.kernel.as_mut().unwrap().rim_final = Some(kernel_counts(2));
        assert_eq!(compare(&a, &b), Err(ComparisonError::UnsupportedSchema));
        a.kernel.as_mut().unwrap().schema_version = 2;
        let mut extended = compare(&a, &b).unwrap();
        assert_eq!(extended.rim_final.take().unwrap().kernel.sent_ok, 1);
        assert!(legacy.rim_final.is_none());
        assert_eq!(extended, legacy);
    }

    #[test]
    fn c6a3c3c3a_schema_change_rebases_without_fabricating_rim_deltas() {
        let (a, _) = pair();
        let b = next_sample(&a, 801);
        let mut c = next_sample(&b, 802);
        c.kernel.as_mut().unwrap().schema_version = 2;
        c.kernel.as_mut().unwrap().rim_final = Some(kernel_counts(0));
        let mut view = InfoHealthView::default();
        assert_eq!(view.history.observe(a), SamplingStatus::Baseline);
        assert_eq!(view.history.observe(b), SamplingStatus::Interval);
        assert_eq!(view.history.observe(c.clone()),
            SamplingStatus::Rebased(ComparisonError::SchemaChanged));
        let r = health_json(&view, c.finished_at, 3);
        assert!(r["interval"].is_null() && r["since_baseline"].is_null());
        assert_eq!(r["baseline"]["kernel"]["schema_version"], 2);
        assert_eq!(r["baseline"]["kernel"]["rim_final"]["eligible"], 0);
        let mut d = next_sample(&c, 803);
        d.kernel.as_mut().unwrap().rim_final = Some(kernel_counts(1));
        assert_eq!(view.history.observe(d.clone()), SamplingStatus::Interval);
        let r = health_json(&view, d.finished_at, 3);
        assert_eq!(r["latest_valid"]["kernel"]["rim_final"]["eligible"], 1);
        assert_eq!(r["interval"]["ticket_consumed"]["kernel"]["sent_ok"], 1);
        assert_eq!(r["interval"]["rim_final"]["kernel"]["sent_ok"], 1);
        assert_eq!(r["since_baseline"]["rim_final"]["kernel"]["sent_ok"], 1);
        let mut e = next_sample(&d, 804);
        e.kernel.as_mut().unwrap().schema_version = 1;
        e.kernel.as_mut().unwrap().rim_final = None;
        assert_eq!(view.history.observe(e.clone()),
            SamplingStatus::Rebased(ComparisonError::SchemaChanged));
        let r = health_json(&view, e.finished_at, 3);
        assert!(r["baseline"]["kernel"]["rim_final"].is_null());
        assert!(r["interval"].is_null());
    }

    fn rim_pair() -> (InfoSnapshot, InfoSnapshot) {
        let (mut a, mut b) = pair();
        for snapshot in [&mut a, &mut b] {
            let kernel = snapshot.kernel.as_mut().unwrap();
            kernel.schema_version = 2;
            kernel.rim_final = Some(kernel_counts(0));
        }
        (a, b)
    }

    #[test]
    fn c6a3c3c3d_v1_unavailable_differs_from_v2_zero_in_report() {
        let (a, b) = pair();
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        assert_eq!(view.history.observe(b.clone()), SamplingStatus::Interval);
        let legacy = health_json(&view, b.finished_at, 3);
        assert_eq!(legacy["schema_version"], 1);
        assert!(legacy["latest_valid"]["kernel"]["rim_final"].is_null());
        assert_eq!(legacy["latest_valid"]["rx"]["rim_final"]["observed"], 0);
        assert!(legacy["interval"]["rim_final"].is_null());
        assert!(legacy["since_baseline"]["rim_final"].is_null());

        let (a, b) = rim_pair();
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        assert_eq!(view.history.observe(b.clone()), SamplingStatus::Interval);
        let v2 = health_json(&view, b.finished_at, 3);
        assert_eq!(v2["schema_version"], 1);
        assert_eq!(v2["rim_final_correlation"], "not_applicable_online");
        assert_eq!(v2["latest_valid"]["kernel"]["rim_final"]["eligible"], 0);
        assert_eq!(v2["interval"]["rim_final"]["kernel"]["sent_ok"], 0);
        assert_eq!(v2["since_baseline"]["rim_final"]["evidence"]["written"], 0);
    }

    #[test]
    fn c6a3c3c3d_failures_separate_from_pending_and_unconfirmed_delivery() {
        let (a, mut b) = rim_pair();
        b.kernel.as_mut().unwrap().rim_final = Some(KernelInfoCounts {
            eligible: 15, sent_ok: 10, context_alloc_failed: 1, no_receiver: 1,
            skb_alloc_failed: 1, encode_failed: 1, unicast_failed: 1,
        });
        b.rx.info_counts.rim_final = InfoRxCounts {
            observed: 9, admitted: 7, completed: 5, failed: 1, abandoned: 1,
            after_boundary: 1, admission_failed: 1,
        };
        b.audit.rim_final = InfoAuditCounts {
            admitted: 5, evidence_queued: 3, failed: 1, abandoned: 1,
            ..Default::default()
        };
        b.evidence.as_mut().unwrap().rim_final = InfoEvidenceCounts {
            admitted: 4, queued: 3, written: 1, queue_failed: 1, write_failed: 1,
            abandoned_before_queue: 0, abandoned_after_queue: 1,
        };
        b.rx.info_counts.malformed.observed = 1;
        b.rx.overrun_events = 1;
        let interval = compare(&a, &b).unwrap();
        let d = interval.rim_final.unwrap();
        assert_eq!(d.kernel, b.kernel.as_ref().unwrap().rim_final.unwrap());
        assert_eq!(d.rx, b.rx.info_counts.rim_final);
        assert_eq!(d.audit, b.audit.rim_final);
        assert_eq!(d.evidence, b.evidence.as_ref().unwrap().rim_final);
        assert_eq!(d.kernel_known_failed, 5);
        assert_eq!(d.receive_unconfirmed, 1);
        assert_eq!(d.audit.correlation_matched + d.audit.correlation_missing, 0);
        for n in [d.kernel_unresolved_change, d.rx_pending_change,
            d.audit_handoff_difference, d.audit_pending_change,
            d.evidence_handoff_difference, d.evidence_admission_pending_change,
            d.evidence_write_pending_change, d.pending_after.rx, d.pending_after.audit,
            d.pending_after.evidence_admission, d.pending_after.evidence_write] {
            assert_eq!(n, 0);
        }
        assert_eq!(interval.malformed.observed, 1);
        assert_eq!(interval.overrun_events, 1);
        assert_eq!(interval.ticket_consumed.kernel.sent_ok, 0);
        assert_eq!(interval.ticket_expired.rx.observed, 0);
        assert_eq!(interval.epoch_mismatch.evidence.written, 0);
    }

    #[test]
    fn c6a3c3c3d_rim_counter_decreases_rebase_every_stage() {
        for stage in 0..4 {
            let (mut a, b) = rim_pair();
            let field = match stage {
                0 => {
                    a.kernel.as_mut().unwrap().rim_final.as_mut().unwrap().sent_ok = 1;
                    "KernelInfoCounts.sent_ok"
                }
                1 => {
                    a.rx.info_counts.rim_final.admission_failed = 1;
                    "InfoRxCounts.admission_failed"
                }
                2 => {
                    a.audit.rim_final.abandoned = 1;
                    "InfoAuditCounts.abandoned"
                }
                _ => {
                    a.evidence.as_mut().unwrap().rim_final.write_failed = 1;
                    "InfoEvidenceCounts.write_failed"
                }
            };
            let mut history = InfoHistory::default();
            assert_eq!(history.observe(a), SamplingStatus::Baseline);
            assert_eq!(history.observe(b), SamplingStatus::Rebased(
                ComparisonError::CounterDecreased(field)));
            assert!(history.interval.is_none() && history.since_baseline.is_none());
        }
    }

    #[test]
    fn c6a3c3c3d_rim_counter_saturation_rejects_endpoint_every_stage() {
        for stage in 0..4 {
            let (a, mut b) = rim_pair();
            match stage {
                0 => b.kernel.as_mut().unwrap().rim_final.as_mut().unwrap().eligible = u64::MAX,
                1 => b.rx.info_counts.rim_final.completed = u64::MAX,
                2 => b.audit.rim_final.failed = u64::MAX,
                _ => b.evidence.as_mut().unwrap().rim_final.written = u64::MAX,
            }
            let mut history = InfoHistory::default();
            assert_eq!(history.observe(a.clone()), SamplingStatus::Baseline);
            assert_eq!(history.observe(b),
                SamplingStatus::Unavailable(ComparisonError::CounterExhausted));
            assert_eq!(history.last_valid.as_ref().unwrap().finished_at, a.finished_at);
            assert!(history.interval.is_none());
        }
    }

    #[test]
    fn c6a3c3c3d_rim_history_epoch_and_registration_boundaries() {
        let (a, mut b) = rim_pair();
        b.kernel.as_mut().unwrap().epoch = 4;
        b.kernel.as_mut().unwrap().rim_final = Some(kernel_counts(5));
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        assert_eq!(view.history.observe(b.clone()), SamplingStatus::Interval);
        let d = view.history.interval.unwrap();
        assert_eq!((d.start_epoch, d.end_epoch), (3, 4));
        assert_eq!(d.rim_final.unwrap().receive_unconfirmed, 5);
        let mut failed = next_sample(&b, 800);
        failed.kernel = Err("injected timeout".into());
        assert_eq!(view.history.observe(failed.clone()),
            SamplingStatus::Unavailable(ComparisonError::KernelUnavailable));
        let r = health_json(&view, failed.finished_at, 4);
        assert_eq!(r["fresh"], false);
        assert_eq!(r["interval"]["rim_final"]["receive_unconfirmed"], 5);

        let mut c = next_sample(&b, 800);
        c.started_at += Duration::from_millis(20);
        c.finished_at += Duration::from_millis(20);
        c.kernel.as_mut().unwrap().begin_ns += 20;
        c.kernel.as_mut().unwrap().end_ns += 20;
        c.rx.info_counts.rim_final = InfoRxCounts {
            observed: 5, admitted: 5, completed: 5, ..Default::default()
        };
        c.audit.rim_final = InfoAuditCounts {
            admitted: 5, evidence_queued: 5, ..Default::default()
        };
        c.evidence.as_mut().unwrap().rim_final = InfoEvidenceCounts {
            admitted: 5, queued: 5, written: 5, ..Default::default()
        };
        assert_eq!(view.history.observe(c.clone()), SamplingStatus::Interval);
        let r = health_json(&view, c.finished_at, 4);
        assert_eq!(r["fresh"], true);
        assert_eq!(r["interval"]["rim_final"]["receive_unconfirmed"], -5);
        assert_eq!(r["since_baseline"]["rim_final"]["receive_unconfirmed"], 0);
        assert_eq!(r["since_baseline"]["rim_final"]["evidence"]["written"], 5);

        let mut d = next_sample(&c, 800);
        d.kernel.as_mut().unwrap().generation += 1;
        assert_eq!(view.history.observe(d.clone()),
            SamplingStatus::Rebased(ComparisonError::DifferentRegistration));
        let r = health_json(&view, d.finished_at, 4);
        assert!(r["interval"].is_null() && r["since_baseline"].is_null());
        let mut e = next_sample(&d, 800);
        e.identity.daemon_instance = Uuid::new_v4();
        assert_eq!(view.history.observe(e),
            SamplingStatus::Rebased(ComparisonError::DifferentInstance));
    }

    #[test]
    fn c5e4b_decrease_is_never_an_unsigned_wrap() {
        let (a, mut b) = pair();
        b.kernel.as_mut().unwrap().ticket_expired.sent_ok -= 1;
        assert_eq!(compare(&a, &b), Err(ComparisonError::CounterDecreased("KernelInfoCounts.sent_ok")));
        let (mut a, b) = pair();
        a.audit.ticket_expired.correlation_missing = 1;
        assert_eq!(compare(&a, &b), Err(ComparisonError::CounterDecreased("InfoAuditCounts.correlation_missing")));
        let (mut a, b) = pair();
        a.evidence.as_mut().unwrap().ticket_consumed.written = 1;
        assert_eq!(compare(&a, &b), Err(ComparisonError::CounterDecreased("InfoEvidenceCounts.written")));
    }

    #[test]
    fn c5e4b_saturation_and_wide_arithmetic() {
        let (a, mut b) = pair();
        b.rx.counter_exhausted = true;
        assert_eq!(compare(&a, &b), Err(ComparisonError::CounterExhausted));
        b.rx.counter_exhausted = false;
        b.audit.counter_exhausted = true;
        assert_eq!(compare(&a, &b), Err(ComparisonError::CounterExhausted));
        b.audit.counter_exhausted = false;
        b.evidence.as_mut().unwrap().counter_exhausted = true;
        assert_eq!(compare(&a, &b), Err(ComparisonError::CounterExhausted));
        b.evidence.as_mut().unwrap().counter_exhausted = false;
        let k = &mut b.kernel.as_mut().unwrap().ticket_consumed;
        k.context_alloc_failed = u64::MAX;
        assert_eq!(compare(&a, &b), Err(ComparisonError::CounterExhausted));
        let k = &mut b.kernel.as_mut().unwrap().ticket_consumed;
        k.context_alloc_failed = u64::MAX - 1;
        k.no_receiver = u64::MAX - 1;
        let d = compare(&a, &b).unwrap().ticket_consumed;
        assert_eq!(d.kernel_known_failed, 2 * u128::from(u64::MAX - 1));
        assert_eq!(d.kernel_unresolved_change, -2 * i128::from(u64::MAX - 1));
    }

    fn next_sample(previous: &InfoSnapshot, sent_ok: u64) -> InfoSnapshot {
        let mut next = previous.clone();
        next.started_at = previous.finished_at + Duration::from_millis(10);
        next.finished_at = next.started_at + Duration::from_millis(1);
        let k = next.kernel.as_mut().unwrap();
        k.begin_ns = k.end_ns + 10;
        k.end_ns = k.begin_ns + 1;
        k.ticket_consumed = kernel_counts(sent_ok);
        next
    }

    #[test]
    fn c5e4c1_first_sample_is_baseline_not_zero_interval() {
        let (a, b) = pair();
        let mut history = InfoHistory::default();
        assert_eq!(history.status, SamplingStatus::Waiting);
        assert_eq!(history.observe(a), SamplingStatus::Baseline);
        assert!(history.interval.is_none());
        assert!(history.since_baseline.is_none());
        assert_eq!(history.observe(b), SamplingStatus::Interval);
        assert_eq!(history.interval.unwrap().ticket_consumed.kernel.sent_ok, 0);
    }

    #[test]
    fn c5e4c1_baseline_and_rolling_interval_survive_epoch_change() {
        let (a, _) = pair();
        let mut b = next_sample(&a, 805);
        b.kernel.as_mut().unwrap().epoch = 4;
        let mut c = next_sample(&b, 809);
        c.kernel.as_mut().unwrap().epoch = 5;
        let mut history = InfoHistory::default();
        history.observe(a.clone());
        history.observe(b);
        assert_eq!(history.observe(c), SamplingStatus::Interval);
        assert_eq!(history.baseline.as_ref().unwrap().started_at, a.started_at);
        let rolling = history.interval.unwrap();
        let total = history.since_baseline.unwrap();
        assert_eq!((rolling.start_epoch, rolling.end_epoch), (4, 5));
        assert_eq!(rolling.ticket_consumed.kernel.sent_ok, 4);
        assert_eq!(total.ticket_consumed.kernel.sent_ok, 9);
    }

    #[test]
    fn c5e4c1_unavailable_and_busy_preserve_valid_values() {
        let (a, _) = pair();
        let b = next_sample(&a, 805);
        let c = next_sample(&b, 809);
        let mut failure = next_sample(&b, 807);
        failure.kernel = Err("timeout".into());
        let mut history = InfoHistory::default();
        history.observe(a);
        history.observe(b.clone());
        assert_eq!(history.observe(failure), SamplingStatus::Unavailable(ComparisonError::KernelUnavailable));
        assert!(history.last_attempt.as_ref().unwrap().kernel.is_err());
        assert_eq!(history.last_valid.as_ref().unwrap().started_at, b.started_at);
        assert_eq!(history.interval.unwrap().ticket_consumed.kernel.sent_ok, 5);
        assert_eq!(history.skip_busy(), SamplingStatus::SkippedBusy);
        assert_eq!(history.skipped_busy, 1);
        assert_eq!(history.observe(c), SamplingStatus::Interval);
        assert_eq!(history.interval.unwrap().ticket_consumed.kernel.sent_ok, 4);
        assert_eq!(history.since_baseline.unwrap().ticket_consumed.kernel.sent_ok, 9);
    }

    #[test]
    fn c5e4c1_invalid_initial_sample_never_becomes_baseline() {
        let (a, _) = pair();
        let mut b = a.clone();
        b.kernel.as_mut().unwrap().daemon_ready = false;
        let mut history = InfoHistory::default();
        assert_eq!(history.observe(b), SamplingStatus::Unavailable(ComparisonError::NotReady));
        assert!(history.baseline.is_none());
        let mut b = a.clone();
        b.rx.counter_exhausted = true;
        assert_eq!(history.observe(b), SamplingStatus::Unavailable(ComparisonError::CounterExhausted));
        assert!(history.last_valid.is_none());
        assert_eq!(history.observe(a), SamplingStatus::Baseline);
    }

    #[test]
    fn c5e4c1_registration_change_and_counter_reset_rebase_without_delta() {
        let (a, _) = pair();
        let mut b = next_sample(&a, 805);
        b.kernel.as_mut().unwrap().generation += 1;
        let c = next_sample(&b, 3);
        let mut history = InfoHistory::default();
        history.observe(a);
        assert_eq!(history.observe(b.clone()), SamplingStatus::Rebased(ComparisonError::DifferentRegistration));
        assert!(history.interval.is_none());
        assert_eq!(history.baseline.as_ref().unwrap().started_at, b.started_at);
        assert_eq!(history.observe(c.clone()), SamplingStatus::Rebased(ComparisonError::CounterDecreased("KernelInfoCounts.eligible")));
        assert!(history.since_baseline.is_none());
        assert_eq!(history.baseline.as_ref().unwrap().started_at, c.started_at);
    }

    #[test]
    fn c5e4c1_invalid_interval_preserves_previous_baseline() {
        let (a, mut b) = pair();
        b.started_at = a.started_at;
        let mut history = InfoHistory::default();
        history.observe(a.clone());
        assert_eq!(history.observe(b), SamplingStatus::Unavailable(ComparisonError::InvalidInterval));
        assert_eq!(history.baseline.as_ref().unwrap().started_at, a.started_at);
        assert!(history.interval.is_none());
    }

    fn health_json(view: &InfoHealthView, now: Instant, epoch: u32) -> serde_json::Value {
        serde_json::from_str(&view.render(now, epoch).unwrap()).unwrap()
    }

    #[test]
    fn c5e4c2_waiting_disabled_and_first_baseline_do_not_fabricate_deltas() {
        let (a, _) = pair();
        let now = a.finished_at;
        let mut view = InfoHealthView::default();
        let waiting = health_json(&view, now, 3);
        assert_eq!(waiting["sampling_status"], "waiting");
        assert_eq!(waiting["fresh"], false);
        assert!(waiting["latest_valid"].is_null());
        assert!(waiting["interval"].is_null());
        view.disabled_reason = Some("boot identity unavailable".into());
        let disabled = health_json(&view, now, 3);
        assert_eq!(disabled["sampling_status"], "disabled");
        assert_eq!(disabled["sampling_reason"], "boot identity unavailable");
        assert_eq!(disabled["fresh"], false);
        view.disabled_reason = None;
        view.history.observe(a);
        let baseline = health_json(&view, now, 3);
        assert_eq!(baseline["sampling_status"], "baseline");
        assert_eq!(baseline["fresh"], true);
        assert_eq!(baseline["latest_valid"]["kernel"]["ticket_consumed"]["sent_ok"], 800);
        assert!(baseline["interval"].is_null());
        assert!(baseline["since_baseline"].is_null());
    }

    #[test]
    fn c5e4c2_interval_and_since_baseline_preserve_signed_differences() {
        let (a, _) = pair();
        let mut b = next_sample(&a, 803);
        completed(&mut b, 4); // independent counters can be ahead of Kernel
        b.kernel.as_mut().unwrap().epoch = 4;
        let mut c = next_sample(&b, 805);
        c.kernel.as_mut().unwrap().epoch = 5;
        let now = c.finished_at;
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        view.history.observe(b);
        let first = health_json(&view, now, 4);
        assert_eq!(first["interval"]["ticket_consumed"]["receive_unconfirmed"], -1);
        view.history.observe(c);
        let report = health_json(&view, now, 5);
        assert_eq!(report["fresh"], true);
        assert_eq!(report["interval"]["start_epoch"], 4);
        assert_eq!(report["interval"]["end_epoch"], 5);
        assert_eq!(report["interval"]["ticket_consumed"]["kernel"]["sent_ok"], 2);
        assert_eq!(report["since_baseline"]["start_epoch"], 3);
        assert_eq!(report["since_baseline"]["ticket_consumed"]["kernel"]["sent_ok"], 5);
        assert_eq!(report["interval_endpoint_gap_ms"], 11);
        assert_eq!(report["since_baseline_endpoint_gap_ms"], 22);
    }

    #[test]
    fn c5e4c2_invalid_and_skipped_attempts_do_not_hide_retained_data() {
        let (a, _) = pair();
        let b = next_sample(&a, 805);
        let mut failure = next_sample(&b, 805);
        failure.kernel = Err("query timed out".into());
        let now = failure.finished_at;
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        view.history.observe(b);
        view.history.observe(failure);
        let report = health_json(&view, now, 3);
        assert_eq!(report["sampling_status"], "unavailable");
        assert_eq!(report["fresh"], false);
        assert_eq!(report["latest_valid"]["kernel"]["ticket_consumed"]["sent_ok"], 805);
        assert_eq!(report["last_attempt"]["kernel_error"], "query timed out");
        assert!(report["last_attempt"]["kernel"].is_null());
        assert_eq!(report["interval"]["ticket_consumed"]["kernel"]["sent_ok"], 5);
        view.history.skip_busy();
        let report = health_json(&view, now, 3);
        assert_eq!(report["sampling_status"], "skipped_busy");
        assert_eq!(report["fresh"], false);
        assert_eq!(report["skipped_busy"], 1);
        assert_eq!(report["last_attempt"]["kernel_error"], "query timed out");
    }

    #[test]
    fn c5e4c2_freshness_uses_monotonic_age_epoch_and_shutdown_state() {
        let (a, _) = pair();
        let now = a.finished_at;
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        assert_eq!(health_json(&view, now, 3)["fresh"], true);
        let changed = health_json(&view, now, 4);
        assert_eq!(changed["fresh"], false);
        assert!(changed["freshness_reasons"].as_array().unwrap()
            .contains(&serde_json::json!("sample_epoch_differs")));
        let aged = health_json(&view, now + Duration::from_secs(21), 3);
        assert_eq!(aged["fresh"], false);
        assert_eq!(aged["latest_valid"]["age_ms"], 21000);
        view.stopped = true;
        let stopped = health_json(&view, now, 3);
        assert_eq!(stopped["sampling_status"], "stopped");
        assert_eq!(stopped["fresh"], false);
    }

    #[test]
    fn c5e4c2_rebase_removes_comparison_to_previous_registration() {
        let (a, _) = pair();
        let b = next_sample(&a, 801);
        let mut c = next_sample(&b, 802);
        c.kernel.as_mut().unwrap().generation += 1;
        let now = c.finished_at;
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        view.history.observe(b);
        view.history.observe(c);
        let report = health_json(&view, now, 3);
        assert_eq!(report["sampling_status"], "rebased");
        assert_eq!(report["baseline"]["kernel"]["generation"], 8);
        assert!(report["interval"].is_null());
        assert!(report["interval_endpoint_gap_ms"].is_null());
        assert!(report["since_baseline"].is_null());
    }

    #[test]
    fn c5e4c2_large_wide_integer_differences_remain_exact_json_text() {
        let (a, mut b) = pair();
        let k = &mut b.kernel.as_mut().unwrap().ticket_consumed;
        k.context_alloc_failed = u64::MAX - 1;
        k.no_receiver = u64::MAX - 1;
        let now = b.finished_at;
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        view.history.observe(b);
        let report = view.render(now, 3).unwrap();
        let sum = 2 * u128::from(u64::MAX - 1);
        assert!(report.contains(&format!("\"kernel_known_failed\": {sum}")));
        assert!(report.contains(&format!("\"kernel_unresolved_change\": -{sum}")));
    }

    #[test]
    fn c5e4c2_published_view_is_immutable_across_updates() {
        let (a, _) = pair();
        let now = a.finished_at;
        let (tx, rx) = tokio::sync::watch::channel(std::sync::Arc::new(InfoHealthView::default()));
        let old = std::sync::Arc::clone(&*rx.borrow());
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        let _ = tx.send_replace(std::sync::Arc::new(view));
        let published = std::sync::Arc::clone(&*rx.borrow());
        tx.send_modify(|v| std::sync::Arc::make_mut(v).stopped = true);
        assert_eq!(health_json(&old, now, 3)["sampling_status"], "waiting");
        assert_eq!(health_json(&published, now, 3)["sampling_status"], "baseline");
        assert_eq!(health_json(&rx.borrow(), now, 3)["sampling_status"], "stopped");
    }


    // Synthetic endpoints test aggregate accounting and the diagnostic JSON,
    // not actual kernel fault injection. Keep the real worker tests separate.
    #[test]
    fn c5e5a_each_kernel_failure_is_reported_for_each_info_class() {
        for class in ["ticket_consumed", "ticket_expired", "epoch_mismatch"] {
            for cause in ["context_alloc_failed", "no_receiver", "skb_alloc_failed",
                "encode_failed", "unicast_failed"] {
                let (a, mut b) = pair();
                let k = b.kernel.as_mut().unwrap();
                let counts = match class {
                    "ticket_consumed" => &mut k.ticket_consumed,
                    "ticket_expired" => &mut k.ticket_expired,
                    _ => &mut k.epoch_mismatch,
                };
                counts.eligible += 1;
                match cause {
                    "context_alloc_failed" => counts.context_alloc_failed += 1,
                    "no_receiver" => counts.no_receiver += 1,
                    "skb_alloc_failed" => counts.skb_alloc_failed += 1,
                    "encode_failed" => counts.encode_failed += 1,
                    "unicast_failed" => counts.unicast_failed += 1,
                    _ => unreachable!(),
                }
                let now = b.finished_at;
                let mut view = InfoHealthView::default();
                view.history.observe(a);
                assert_eq!(view.history.observe(b), SamplingStatus::Interval);
                let report = health_json(&view, now, 3);
                assert_eq!(report["fresh"], true); // Fresh data can report failures.
                for other in ["ticket_consumed", "ticket_expired", "epoch_mismatch"] {
                    let d = &report["since_baseline"][other];
                    let expected = u64::from(class == other);
                    assert_eq!(d["kernel"]["eligible"], expected);
                    assert_eq!(d["kernel"][cause], expected);
                    assert_eq!(d["kernel_known_failed"], expected);
                    assert_eq!(d["kernel"]["sent_ok"], 0);
                    assert_eq!(d["kernel_unresolved_change"], 0);
                    assert_eq!(d["receive_unconfirmed"], 0);
                    assert_eq!(d["rx"]["observed"], 0);
                    assert_eq!(d["evidence"]["written"], 0);
                }
            }
        }
    }

    #[test]
    fn c5e5a_mixed_failures_remain_visible_with_zero_pending_and_residuals() {
        let (a, mut b) = pair();
        let k = &mut b.kernel.as_mut().unwrap().ticket_consumed;
        k.eligible += 15;
        k.sent_ok += 10;
        k.context_alloc_failed = 1;
        k.no_receiver = 1;
        k.skb_alloc_failed = 1;
        k.encode_failed = 1;
        k.unicast_failed = 1;
        // One unconfirmed delivery, one post-boundary observation,
        // one failed RX handoff and one abandoned RX permit.
        b.rx.info_counts.ticket_consumed = InfoRxCounts {
            observed: 9, admitted: 8, completed: 6, failed: 1,
            abandoned: 1, after_boundary: 1, ..Default::default()
        };
        // One failed audit handoff overlaps one Evidence admission failure.
        b.audit.ticket_consumed = InfoAuditCounts {
            admitted: 6, correlation_matched: 4, correlation_missing: 1,
            evidence_queued: 4, failed: 1, abandoned: 1,
        };
        b.evidence.as_mut().unwrap().ticket_consumed = InfoEvidenceCounts {
            admitted: 5, queued: 4, written: 2, queue_failed: 1,
            write_failed: 1, abandoned_after_queue: 1, ..Default::default()
        };
        b.rx.overrun_events = 1;
        let now = b.finished_at;
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        view.history.observe(b);
        let report = health_json(&view, now, 3);
        assert_eq!(report["status"], "ok");
        assert_eq!(report["fresh"], true);
        for scope in ["interval", "since_baseline"] {
            let d = &report[scope]["ticket_consumed"];
            assert_eq!(d["kernel_known_failed"], 5);
            assert_eq!(d["receive_unconfirmed"], 1);
            assert_eq!(d["rx"]["failed"], 1);
            assert_eq!(d["rx"]["abandoned"], 1);
            assert_eq!(d["rx"]["after_boundary"], 1);
            assert_eq!(d["audit"]["correlation_missing"], 1);
            assert_eq!(d["audit"]["failed"], 1);
            assert_eq!(d["audit"]["abandoned"], 1);
            assert_eq!(d["evidence"]["queue_failed"], 1);
            assert_eq!(d["evidence"]["write_failed"], 1);
            assert_eq!(d["evidence"]["abandoned_after_queue"], 1);
            assert_eq!(d["evidence"]["written"], 2);
            for key in ["kernel_unresolved_change", "rx_pending_change",
                "audit_handoff_difference", "audit_pending_change",
                "evidence_handoff_difference", "evidence_admission_pending_change",
                "evidence_write_pending_change"] {
                assert_eq!(d[key], 0, "{scope}.{key}");
            }
            for key in ["rx", "audit", "evidence_admission", "evidence_write"] {
                assert_eq!(d["pending_after"][key], 0);
            }
            assert_eq!(report[scope]["overrun_events"], 1);
            assert_eq!(report[scope]["ticket_expired"]["kernel_known_failed"], 0);
            assert_eq!(report[scope]["epoch_mismatch"]["kernel_known_failed"], 0);
        }
    }

    #[test]
    fn c5e5a_unavailable_samples_keep_known_failure_history_until_recovery() {
        let (a, _) = pair();
        let mut b = next_sample(&a, 801);
        completed(&mut b, 1);
        let k = &mut b.kernel.as_mut().unwrap().ticket_consumed;
        k.eligible += 1;
        k.unicast_failed = 1;
        let mut view = InfoHealthView::default();
        view.history.observe(a);
        view.history.observe(b.clone());

        let mut no_kernel = next_sample(&b, 802);
        no_kernel.kernel = Err("injected timeout".into());
        let now = no_kernel.finished_at;
        assert_eq!(view.history.observe(no_kernel),
            SamplingStatus::Unavailable(ComparisonError::KernelUnavailable));
        let r = health_json(&view, now, 3);
        assert_eq!(r["fresh"], false);
        assert!(r["last_attempt"]["kernel"].is_null());
        assert_eq!(r["last_attempt"]["kernel_error"], "injected timeout");
        assert_eq!(r["since_baseline"]["ticket_consumed"]["kernel_known_failed"], 1);

        let mut no_evidence = next_sample(&b, 802);
        no_evidence.evidence = Err("injected unavailable writer".into());
        let now = no_evidence.finished_at;
        assert_eq!(view.history.observe(no_evidence),
            SamplingStatus::Unavailable(ComparisonError::EvidenceUnavailable));
        let r = health_json(&view, now, 3);
        assert_eq!(r["fresh"], false);
        assert!(r["last_attempt"]["evidence"].is_null());
        assert_eq!(r["last_attempt"]["evidence_error"], "injected unavailable writer");
        assert_eq!(r["latest_valid"]["evidence"]["ticket_consumed"]["written"], 1);
        assert_eq!(r["interval"]["ticket_consumed"]["kernel_known_failed"], 1);

        let mut recovered = next_sample(&b, 803);
        completed(&mut recovered, 3);
        let k = &mut recovered.kernel.as_mut().unwrap().ticket_consumed;
        k.eligible += 2;
        k.unicast_failed = 1;
        k.encode_failed = 1;
        // Keep the recovered endpoint later than the failed attempts.
        recovered.started_at += Duration::from_millis(20);
        recovered.finished_at += Duration::from_millis(20);
        recovered.kernel.as_mut().unwrap().begin_ns += 20;
        recovered.kernel.as_mut().unwrap().end_ns += 20;
        let now = recovered.finished_at;
        assert_eq!(view.history.observe(recovered), SamplingStatus::Interval);
        let r = health_json(&view, now, 3);
        assert_eq!(r["fresh"], true);
        assert_eq!(r["interval"]["ticket_consumed"]["kernel"]["sent_ok"], 2);
        assert_eq!(r["interval"]["ticket_consumed"]["kernel_known_failed"], 1);
        assert_eq!(r["since_baseline"]["ticket_consumed"]["kernel_known_failed"], 2);
        assert_eq!(r["since_baseline"]["ticket_consumed"]["evidence"]["written"], 3);
        assert_eq!(r["since_baseline"]["ticket_consumed"]["receive_unconfirmed"], 0);
    }

}

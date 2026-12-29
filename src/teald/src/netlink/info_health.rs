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

use super::info_status::{KernelInfoCounts, KernelInfoStatus, INFO_STATUS_SCHEMA_VERSION};
use super::rx::{InfoRxCounts, RxProgress};
use super::{ManagedNetlinkSession, NlWriter};
use crate::evidence::{EvidenceManager, InfoEvidenceCounts, InfoEvidenceProgress};
use crate::worker::audit::{AuditWorkerMonitor, InfoAuditCounts, InfoAuditProgress};
use std::time::Instant;
use uuid::Uuid;

/// Fresh identity for the lifetime of the sampler and the workers it observes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoIdentity {
    pub boot_id: Uuid,
    pub daemon_instance: Uuid,
}

#[derive(Debug, Clone)]
pub struct InfoSnapshot {
    pub identity: InfoIdentity,
    pub started_at: Instant,
    pub finished_at: Instant,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoInterval {
    pub identity: InfoIdentity,
    pub generation: u64,
    pub rx_portid: u32,
    pub start_epoch: u32,
    pub end_epoch: u32,
    pub ticket_consumed: InfoClassDelta,
    pub ticket_expired: InfoClassDelta,
    pub epoch_mismatch: InfoClassDelta,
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
    if k0.schema_version != INFO_STATUS_SCHEMA_VERSION || k1.schema_version != INFO_STATUS_SCHEMA_VERSION {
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
    Ok(InfoInterval {
        identity: old.identity, generation: k0.generation, rx_portid: k0.rx_portid,
        start_epoch: k0.epoch, end_epoch: k1.epoch,
        ticket_consumed: class!(ticket_consumed),
        ticket_expired: class!(ticket_expired),
        epoch_mismatch: class!(epoch_mismatch),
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
    pub since_baseline: Option<InfoInterval>,
    pub skipped_busy: u64,
}

impl Default for InfoHistory {
    fn default() -> Self {
        Self {
            status: SamplingStatus::Waiting,
            baseline: None, last_valid: None, last_attempt: None,
            interval: None, since_baseline: None, skipped_busy: 0,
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
                self.interval = Some(interval);
                self.since_baseline = Some(total);
                self.last_valid = Some(sample);
                self.status = SamplingStatus::Interval;
            }
            Err(error @ (ComparisonError::DifferentInstance
                | ComparisonError::DifferentRegistration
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
            kernel: Ok(KernelInfoStatus {
                schema_version: 1, epoch: 3, daemon_ready: true, rx_portid: 50,
                generation: 7, begin_ns: 10, end_ns: 11,
                ticket_consumed: kernel_counts(800),
                ticket_expired: kernel_counts(25),
                epoch_mismatch: kernel_counts(1),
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
        b.kernel.as_mut().unwrap().schema_version = 2;
        assert_eq!(compare(&a, &b), Err(ComparisonError::UnsupportedSchema));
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

}

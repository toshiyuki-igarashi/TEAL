// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5f2e: preserve audit producers, then persist Evidence, AI and notifications.
//! A terminal but failed report permits safe downstream cleanup; an unknown
//! completion does not. Never renew the Supervisor's absolute deadline.

use super::*;
use super::drain::join_before;
use std::io;
use teald::ai::lifecycle::AiShutdownReport;
use teald::evidence::EvidenceShutdownReport;
use teald::netlink::session::SessionPhase;
use teald::notification::{NotificationShutdownReport, SnapshotOutcome};
use teald::shutdown::ShutdownPhase;

// The explicit status distinguishes no AI runtime from no completion report.
#[derive(Default)]
pub(super) struct DownstreamReports {
    audit: Option<AuditWorkerProgress>,
    sweep: Option<TicketAuditSweepProgress>,
    sweep_not_started: bool,
    evidence: Option<EvidenceShutdownReport>,
    ai: Option<Option<AiShutdownReport>>,
    notification: Option<NotificationShutdownReport>,
    notification_unavailable: bool,
}

impl DownstreamReports {
    /// A phase transition alone is not proof that all required work succeeded.
    pub(super) fn is_clean(&self) -> bool {
        self.audit.is_some_and(audit_clean)
            && !self.sweep_not_started
            && self.sweep.is_some_and(|report| report.is_clean())
            && self.evidence.as_ref().is_some_and(|report| report.is_clean())
            && self.ai.as_ref().is_some_and(|report| {
                report.as_ref().is_none_or(|report| report.is_clean())
            })
            && !self.notification_unavailable
            && self.notification.as_ref().is_some_and(|report| report.is_clean())
    }

    pub(super) fn log(&self) {
        eprintln!(
            "{}[INFO] downstream reports: audit={:?} sweep={:?} sweep_not_started={} evidence={:?} ai={:?} notification={:?} notification_unavailable={}",
            ktime_prefix(), self.audit, self.sweep, self.sweep_not_started,
            self.evidence, self.ai, self.notification, self.notification_unavailable,
        );
    }
}

fn issue(state: &mut ShutdownState, kind: ShutdownIssueKind, label: &str) {
    eprintln!("{}[WARN] shutdown downstream issue: {label} {kind:?}", ktime_prefix());
    if let Err(error) = state.record_issue(kind) {
        eprintln!("{}[ERROR] record shutdown issue: {error:?}", ktime_prefix());
    }
}

// Physical cleanup can still proceed if a previous independent obligation
// failed, but the ordered phase state must never skip that obligation.
fn advance_if_current(state: &mut ShutdownState, expected: ShutdownPhase) -> Result<()> {
    if state.phase() == expected {
        let phase = state.complete_phase(expected, Instant::now())
            .map_err(|error| anyhow::anyhow!("complete {expected:?}: {error:?}"))?;
        eprintln!("{}[INFO] TEAL_SHUTDOWN_PHASE completed={expected:?} phase={phase:?}",
            ktime_prefix());
    }
    Ok(())
}

fn within_budget(state: &mut ShutdownState, deadline: Instant, label: &str) -> bool {
    if Instant::now() >= deadline {
        issue(state, ShutdownIssueKind::DeadlineExceeded, label);
        false
    } else {
        true
    }
}

fn io_failure(state: &mut ShutdownState, label: &str, error: io::Error) {
    eprintln!("{}[ERROR] {label}: {error}", ktime_prefix());
    let kind = if error.kind() == io::ErrorKind::TimedOut {
        ShutdownIssueKind::DeadlineExceeded
    } else {
        // No report: the result does not establish producer termination.
        ShutdownIssueKind::WorkerFailed
    };
    issue(state, kind, label);
    issue(state, ShutdownIssueKind::UnfinishedWork, label);
}

fn audit_clean(report: AuditWorkerProgress) -> bool {
    report.requests.handlers_finished_without_known_failure()
        && report.info.handlers_finished_without_known_failure()
        && report.internal.handlers_finished_without_known_failure()
        && !report.info_counts.counter_exhausted
}

// A private interface allows deterministic tests of the actual sequencing
// without global singletons, real SMTP, or a kernel registration.
trait PersistenceOps {
    async fn evidence(&self, deadline: Instant) -> io::Result<EvidenceShutdownReport>;
    async fn ai(&self, deadline: Instant) -> io::Result<Option<AiShutdownReport>>;
    async fn notification(&self, deadline: Instant) -> io::Result<Option<NotificationShutdownReport>>;
}

struct LivePersistence<'a> {
    evidence: &'a EvidenceManager,
    notification: Option<&'a NotificationRuntime>,
}

impl PersistenceOps for LivePersistence<'_> {
    async fn evidence(&self, deadline: Instant) -> io::Result<EvidenceShutdownReport> {
        // shutdown_until atomically closes admission before waiting.
        self.evidence.shutdown_until(deadline).await
    }

    async fn ai(&self, deadline: Instant) -> io::Result<Option<AiShutdownReport>> {
        self.evidence.shutdown_ai_until(deadline).await
    }

    async fn notification(&self, deadline: Instant) -> io::Result<Option<NotificationShutdownReport>> {
        match self.notification {
            Some(runtime) => runtime.shutdown_until(deadline).await.map(Some),
            None => Ok(None),
        }
    }
}

async fn drain_persistence(
    ops: &impl PersistenceOps,
    state: &mut ShutdownState,
    reports: &mut DownstreamReports,
    deadline: Instant,
) -> Result<()> {
    // This report is published only after parent join; a lane snapshot alone
    // is not sufficient to close Evidence or Notification admission.
    if !reports.audit.is_some_and(|report| report.all_drained()) {
        issue(state, ShutdownIssueKind::UnfinishedWork, "Audit producer boundary");
        return Ok(());
    }
    if !within_budget(state, deadline, "Evidence not started") {
        return Ok(());
    }
    let evidence = match ops.evidence(deadline).await {
        Ok(report) => report,
        Err(error) => { io_failure(state, "Evidence", error); return Ok(()); }
    };
    eprintln!("{}[INFO] TEAL_EVIDENCE_DRAIN {evidence:?}", ktime_prefix());
    reports.evidence = Some(evidence);
    if !evidence.is_clean() {
        issue(state, ShutdownIssueKind::WorkerFailed, "Evidence");
        if !evidence.records.is_clean() || !evidence.final_sync_ok
            || evidence.periodic_sync_failed != 0 || evidence.rotation_failed != 0
        {
            issue(state, ShutdownIssueKind::PersistenceFailed, "Evidence");
        }
    }
    // A returned report means writer and auxiliary joins have returned,
    // including failed joins. AI input EOF follows writer termination.
    if !evidence.records.is_drained() {
        issue(state, ShutdownIssueKind::UnfinishedWork, "Evidence records");
        return Ok(());
    }
    advance_if_current(state, ShutdownPhase::DrainingEvidence)?;

    if !within_budget(state, deadline, "AI not started") {
        return Ok(());
    }
    match ops.ai(deadline).await {
        Ok(report) => {
            eprintln!("{}[INFO] TEAL_AI_DRAIN {report:?}", ktime_prefix());
            if let Some(value) = &report {
                if !value.is_clean() {
                    issue(state, ShutdownIssueKind::WorkerFailed, "AI");
                }
                if value.analysis.as_ref().is_some_and(|analysis| analysis.save_failed != 0) {
                    issue(state, ShutdownIssueKind::PersistenceFailed, "AI results");
                }
            }
            reports.ai = Some(report);
        }
        Err(error) => { io_failure(state, "AI", error); return Ok(()); }
    }
    advance_if_current(state, ShutdownPhase::DrainingAi)?;

    if !within_budget(state, deadline, "Notification not started") {
        return Ok(());
    }
    match ops.notification(deadline).await {
        Ok(Some(report)) => {
            eprintln!("{}[INFO] TEAL_NOTIFICATION_DRAIN {report:?}", ktime_prefix());
            if !report.is_clean() {
                issue(state, ShutdownIssueKind::WorkerFailed, "Notification");
            }
            if report.snapshot != SnapshotOutcome::Saved
                || report.stats.ai_spool_failed != 0
                || report.stats.ai_save_failed != 0 || report.stats.deny_save_failed != 0
                || report.unrecoverable_deny_events != 0
            {
                issue(state, ShutdownIssueKind::PersistenceFailed, "Notification");
            }
            if report.deadline_exceeded {
                issue(state, ShutdownIssueKind::DeadlineExceeded, "Notification");
            }
            reports.notification = Some(report);
        }
        Ok(None) => {
            // Current main attempts startup unconditionally; None indicates
            // startup failure, not a deliberately disabled notification config.
            reports.notification_unavailable = true;
            issue(state, ShutdownIssueKind::WorkerFailed, "Notification unavailable at startup");
        }
        Err(error) => { io_failure(state, "Notification", error); return Ok(()); }
    }
    advance_if_current(state, ShutdownPhase::SavingNotifications)?;
    Ok(())
}

impl Supervisor {
    pub(super) async fn drain_downstream(&mut self) -> Result<()> {
        let deadline = self.state.deadline().context("shutdown deadline unavailable")?;
        // Do not shut the Audit parent down by aborting it. After transport
        // release the RX senders are gone; Admin/Decision own InternalEvent.
        // Audit itself proves every lane reached EOF and joined its children.
        if !self.transport_report.is_some_and(|r| r.phase == SessionPhase::Released
            && r.rx_joined_ok.is_some() && r.tx_joined_ok.is_some())
        {
            self.record_drain_issue(ShutdownIssueKind::UnfinishedWork, "transport not released");
            return Ok(());
        }
        let joined = join_before(&mut self.audit.join, deadline).await;
        let Some(Some(audit)) = self.collect_join("Audit parent", joined) else {
            self.record_drain_issue(ShutdownIssueKind::UnfinishedWork, "Audit join");
            return Ok(());
        };
        self.downstream_reports.audit = Some(audit);
        eprintln!("{}[INFO] TEAL_AUDIT_DRAIN {audit:?}", ktime_prefix());
        if !audit_clean(audit) {
            self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "Audit lanes");
        }
        if !audit.all_drained() {
            self.record_drain_issue(ShutdownIssueKind::UnfinishedWork, "Audit lanes");
            return Ok(());
        }

        // Preserve ticket audit correlation until all INFO handlers finish.
        self.sweep_control.request_stop();
        let joined = join_before(&mut self.sweep.join, deadline).await;
        let sweep_drained = match self.collect_join("ticket audit sweep", joined) {
            Some(Some(report)) => {
                self.downstream_reports.sweep = Some(report);
                if !report.is_clean() {
                    self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "ticket audit sweep");
                }
                report.is_drained()
            }
            Some(None) if !self.ready_released => {
                self.downstream_reports.sweep_not_started = true;
                true
            }
            _ => false,
        };
        if sweep_drained {
            advance_if_current(&mut self.state, ShutdownPhase::DrainingAudit)?;
        } else {
            self.record_drain_issue(ShutdownIssueKind::UnfinishedWork, "ticket audit sweep");
        }

        // Sweep only reclaims metadata and reports counters, never queues
        // Evidence or notifications. Its independent failure does not make
        // closing Evidence unsafe once all three Audit lanes have drained.
        let ops = LivePersistence {
            evidence: EvidenceManager::instance(),
            notification: self.notification.as_ref(),
        };
        drain_persistence(&ops, &mut self.state, &mut self.downstream_reports, deadline).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use teald::notification::NotificationStats;
    use teald::worker::audit::{AuditLaneProgress, AuditOutcomeCounts};

    const PHASES: [ShutdownPhase; 4] = [
        ShutdownPhase::QuiescingIngress, ShutdownPhase::DrainingProducers,
        ShutdownPhase::DrainingTransport, ShutdownPhase::DrainingAudit,
    ];

    fn state_at_evidence() -> ShutdownState {
        let now = Instant::now();
        let mut state = ShutdownState::default();
        assert!(state.begin(ShutdownCause::AuthorizedManagement, now, Duration::from_secs(5)).unwrap());
        for phase in PHASES {
            state.complete_phase(phase, now).unwrap();
        }
        state
    }

    fn lane() -> AuditLaneProgress {
        AuditLaneProgress {
            work: WorkerProgress { closed: true, admitted: 1, completed: 1, ..Default::default() },
            outcomes: AuditOutcomeCounts::default(),
            children_joined: true, child_join_failed: false,
        }
    }

    fn reports() -> DownstreamReports {
        DownstreamReports {
            audit: Some(AuditWorkerProgress { requests: lane(), info: lane(), info_counts: Default::default(), internal: lane() }),
            ..Default::default()
        }
    }

    fn good_evidence() -> EvidenceShutdownReport {
        EvidenceShutdownReport {
            records: WorkerProgress { closed: true, admitted: 2, completed: 2, ..Default::default() },
            info_counts: Default::default(),
            writer_joined_ok: true, periodic_joined_ok: true, rotation_joined_ok: true,
            periodic_sync_failed: 0, rotation_failed: 0, final_sync_ok: true,
        }
    }

    fn saved_notification() -> NotificationShutdownReport {
        NotificationShutdownReport {
            ai_joined: true, deny_joined: true, emergency_joined: true, sweeper_joined: true,
            pending: 3, pending_uncertain: 1, stats: NotificationStats::default(),
            unrecoverable_deny_events: 0, snapshot: SnapshotOutcome::Saved,
            deadline_exceeded: false,
        }
    }

    struct Fake {
        calls: RefCell<Vec<(&'static str, Instant)>>,
        evidence: EvidenceShutdownReport,
        evidence_error: Option<io::ErrorKind>,
        ai_error: Option<io::ErrorKind>,
        ai_report: Option<AiShutdownReport>,
        notification_error: Option<io::ErrorKind>,
        notification: Option<NotificationShutdownReport>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                calls: RefCell::new(Vec::new()), evidence: good_evidence(), evidence_error: None,
                ai_error: None, ai_report: None, notification_error: None,
                notification: Some(saved_notification()),
            }
        }
    }

    impl PersistenceOps for Fake {
        async fn evidence(&self, deadline: Instant) -> io::Result<EvidenceShutdownReport> {
            self.calls.borrow_mut().push(("Evidence", deadline));
            if let Some(kind) = self.evidence_error { return Err(io::Error::from(kind)); }
            Ok(self.evidence)
        }
        async fn ai(&self, deadline: Instant) -> io::Result<Option<AiShutdownReport>> {
            self.calls.borrow_mut().push(("AI", deadline));
            if let Some(kind) = self.ai_error { return Err(io::Error::from(kind)); }
            Ok(self.ai_report)
        }
        async fn notification(&self, deadline: Instant) -> io::Result<Option<NotificationShutdownReport>> {
            self.calls.borrow_mut().push(("Notification", deadline));
            if let Some(kind) = self.notification_error { return Err(io::Error::from(kind)); }
            Ok(self.notification.clone())
        }
    }

    fn assert_calls(fake: &Fake, deadline: Instant, expected: &[&str]) {
        let calls = fake.calls.borrow();
        assert_eq!(calls.iter().map(|(name, _)| *name).collect::<Vec<_>>(), expected);
        assert!(calls.iter().all(|(_, d)| *d == deadline));
    }

    fn has_issue(state: &ShutdownState, kind: ShutdownIssueKind) -> bool {
        state.issues().iter().any(|issue| issue.kind == kind)
    }

    #[tokio::test]
    async fn c5c5f2f_final_reports_require_every_downstream_boundary() {
        let fake = Fake::default();
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert!(!reports.is_clean()); // no sweep completion report yet
        reports.sweep = Some(TicketAuditSweepProgress {
            work: WorkerProgress { closed: true, ..Default::default() },
            finished: true,
        });
        assert!(reports.is_clean()); // disabled AI and saved pending notifications
        reports.evidence.as_mut().unwrap().final_sync_ok = false;
        assert!(!reports.is_clean());
        reports.evidence.as_mut().unwrap().final_sync_ok = true;
        reports.ai = None; // unknown is NOT disabled
        assert!(!reports.is_clean());
        reports.ai = Some(None);
        reports.notification_unavailable = true;
        assert!(!reports.is_clean());
        reports.notification_unavailable = false;
        reports.audit.as_mut().unwrap().info.children_joined = false;
        assert!(!reports.is_clean());
    }

    #[tokio::test]
    async fn c5c5f2e_ordered_persistence_disabled_ai_pending_saved() {
        let fake = Fake::default();
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &["Evidence", "AI", "Notification"]);
        assert!(matches!(reports.ai, Some(None)));
        let notification = reports.notification.unwrap();
        assert_eq!(notification.pending, 3);
        assert_eq!(notification.pending_uncertain, 1);
        assert!(state.issues().is_empty());
        assert_eq!(state.phase(), ShutdownPhase::Finalizing);
    }

    #[tokio::test]
    async fn c5c5f2e_no_evidence_close_before_audit_parent_and_all_lanes() {
        let fake = Fake::default();
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut missing = DownstreamReports::default();
        drain_persistence(&fake, &mut state, &mut missing, deadline).await.unwrap();
        let mut unfinished = reports();
        unfinished.audit.as_mut().unwrap().info.children_joined = false;
        drain_persistence(&fake, &mut state, &mut unfinished, deadline).await.unwrap();
        assert_calls(&fake, deadline, &[]);
        assert!(has_issue(&state, ShutdownIssueKind::UnfinishedWork));
        assert_eq!(state.phase(), ShutdownPhase::DrainingEvidence);
    }

    #[tokio::test]
    async fn c5c5f2e_failed_final_sync_does_not_discard_notifications() {
        let mut fake = Fake::default();
        fake.evidence.final_sync_ok = false;
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &["Evidence", "AI", "Notification"]);
        assert!(has_issue(&state, ShutdownIssueKind::PersistenceFailed));
        assert!(reports.notification.is_some());
        assert_eq!(state.phase(), ShutdownPhase::Finalizing);
    }

    #[tokio::test]
    async fn c5c5f2e_evidence_timeout_preserves_downstream_admission() {
        let fake = Fake { evidence_error: Some(io::ErrorKind::TimedOut), ..Default::default() };
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &["Evidence"]);
        assert!(reports.evidence.is_none());
        assert!(reports.ai.is_none());
        assert!(has_issue(&state, ShutdownIssueKind::DeadlineExceeded));
        assert_eq!(state.phase(), ShutdownPhase::DrainingEvidence);
    }

    #[tokio::test]
    async fn c5c5f2e_ai_timeout_does_not_close_notification() {
        let fake = Fake { ai_error: Some(io::ErrorKind::TimedOut), ..Default::default() };
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &["Evidence", "AI"]);
        assert!(reports.evidence.is_some());
        assert!(reports.ai.is_none());
        assert!(has_issue(&state, ShutdownIssueKind::DeadlineExceeded));
        assert_eq!(state.phase(), ShutdownPhase::DrainingAi);
    }

    #[tokio::test]
    async fn c5c5f2e_failed_ai_result_save_still_drains_notifications() {
        use teald::ai::collector::{AnalysisReport, CollectorReport};

        let report = AiShutdownReport {
            input: Default::default(),
            collector: Some(CollectorReport::default()),
            analysis: Some(AnalysisReport { save_failed: 1, ..Default::default() }),
        };
        let fake = Fake { ai_report: Some(report), ..Default::default() };
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &["Evidence", "AI", "Notification"]);
        assert_eq!(reports.ai, Some(Some(report)));
        assert!(has_issue(&state, ShutdownIssueKind::PersistenceFailed));
        assert!(reports.notification.is_some());
    }

    #[tokio::test]
    async fn c5c5f2e_notification_timeout_keeps_finalizing_unreached() {
        let fake = Fake { notification_error: Some(io::ErrorKind::TimedOut), ..Default::default() };
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &["Evidence", "AI", "Notification"]);
        assert!(reports.notification.is_none());
        assert!(has_issue(&state, ShutdownIssueKind::DeadlineExceeded));
        assert_eq!(state.phase(), ShutdownPhase::SavingNotifications);
    }

    #[tokio::test]
    async fn c5c5f2e_notification_snapshot_failure_is_sticky() {
        let mut fake = Fake::default();
        fake.notification.as_mut().unwrap().snapshot = SnapshotOutcome::Uncertain("test".into());
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &["Evidence", "AI", "Notification"]);
        assert!(matches!(reports.notification.unwrap().snapshot, SnapshotOutcome::Uncertain(_)));
        assert!(has_issue(&state, ShutdownIssueKind::PersistenceFailed));
    }

    #[tokio::test]
    async fn c5c5f2e_notification_unavailable_is_not_disabled_success() {
        let fake = Fake { notification: None, ..Default::default() };
        let mut state = state_at_evidence();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert!(reports.notification_unavailable);
        assert!(has_issue(&state, ShutdownIssueKind::WorkerFailed));
    }

    #[tokio::test]
    async fn c5c5f2e_expired_budget_never_starts_new_stage() {
        let fake = Fake::default();
        let mut state = state_at_evidence();
        let mut reports = reports();
        let deadline = Instant::now();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &[]);
        assert!(has_issue(&state, ShutdownIssueKind::DeadlineExceeded));
    }

    #[test]
    fn c5e3b_saturated_info_counts_are_not_a_clean_audit_report() {
        let mut audit = reports().audit.unwrap();
        assert!(audit_clean(audit));
        audit.info_counts.counter_exhausted = true;
        assert!(audit.all_drained());
        assert!(!audit_clean(audit));
    }

    #[test]
    fn c5e3c_saturated_info_counts_are_not_a_clean_evidence_report() {
        let mut evidence = good_evidence();
        assert!(evidence.is_clean());
        evidence.info_counts.counter_exhausted = true;
        assert!(evidence.records.is_drained());
        assert!(!evidence.is_clean());
    }

    #[test]
    fn c5c5f2e_audit_failure_distinguished_from_unfinished() {
        let mut audit = reports().audit.unwrap();
        audit.internal.work.completed = 0;
        audit.internal.work.failed = 1;
        assert!(audit.all_drained());
        assert!(!audit_clean(audit));
        audit.internal.children_joined = false;
        assert!(!audit.all_drained());
    }

    #[tokio::test]
    async fn c5c5f2e_best_effort_does_not_skip_incomplete_phase() {
        let fake = Fake::default();
        let now = Instant::now();
        let mut state = ShutdownState::default();
        state.begin(ShutdownCause::AuthorizedManagement, now, Duration::from_secs(5)).unwrap();
        state.record_issue(ShutdownIssueKind::UnfinishedWork).unwrap();
        let deadline = state.deadline().unwrap();
        let mut reports = reports();
        drain_persistence(&fake, &mut state, &mut reports, deadline).await.unwrap();
        assert_calls(&fake, deadline, &["Evidence", "AI", "Notification"]);
        assert_eq!(state.phase(), ShutdownPhase::QuiescingIngress);
        assert!(has_issue(&state, ShutdownIssueKind::UnfinishedWork));
    }
}

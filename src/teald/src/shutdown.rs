// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5a: process shutdown state, separate from authorization mode.
//!
//! The coordinator owns this state. Later stages must implement actual
//! admission barriers and joins before reporting a phase complete. This
//! module does not change DaemonMode, Epoch, kernel state or worker behavior.

pub mod worker;

use std::time::{Duration, Instant};

/// Final MPA authorization, not a claim that any worker has stopped.
/// Retained for this daemon instance even if the approving client disconnects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorizedShutdown {
    pub(crate) audit_id: String,
    pub(crate) epoch: u32,
    pub(crate) initiator_uid: u32,
    pub(crate) final_approver_uid: u32,
    pub(crate) authorized_at: Instant,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownCause {
    AuthorizedManagement,
    Sigint,
    Sigterm,
    UnexpectedWorkerExit,
    StartupFailure,
}

impl ShutdownCause {
    /// External signals are not signed management requests. This local alert
    /// is independent of Evidence and Notification queues and does not claim
    /// that the signal was malicious or that cleanup has completed.
    pub fn external_signal_alert(self, observed_epoch: u32, pid: u32) -> Option<String> {
        let signal = match self {
            Self::Sigint => "SIGINT",
            Self::Sigterm => "SIGTERM",
            _ => return None,
        };
        Some(format!(
            "TEAL_SHUTDOWN_ALERT event=EXTERNAL_SIGNAL cause={signal} mpa_authorized=false pid={pid} observed_epoch={observed_epoch}"
        ))
    }
}

/// The selected trigger, not a proof of worker completion. Only the
/// selection boundary can construct this value; MPA details come from
/// the immutable, already verified management latch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownSelection {
    cause: ShutdownCause,
    selected_at: Instant,
    authorization: Option<AuthorizedShutdown>,
}

impl ShutdownSelection {
    pub fn cause(&self) -> ShutdownCause { self.cause }
    pub fn selected_at(&self) -> Instant { self.selected_at }

    pub fn authorization_details(&self) -> Option<(&str, u32, u32, u32)> {
        self.authorization.as_ref().map(|request| (
            request.audit_id.as_str(), request.epoch,
            request.initiator_uid, request.final_approver_uid,
        ))
    }
}

// Notification is only a wakeup; the AppState latch remains authoritative.
// notify_one retains a permit if the single supervisor has not begun waiting.
static AUTHORIZED_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub(crate) fn wake_authorized_shutdown() {
    AUTHORIZED_WAKE.notify_one();
}

/// Same AppState lock as final publication. If MPA was already published,
/// it wins over a later observation. If an external cause wins first,
/// the final authorization publisher must reject subsequent publication.
/// An AuthorizedManagement observation alone cannot synthesize approval.
pub(crate) fn select_shutdown_locked(
    state: &mut crate::types::AppState,
    observed: ShutdownCause,
    now: Instant,
) -> Option<ShutdownSelection> {
    if let Some(selected) = &state.shutdown_selection {
        return Some(selected.clone());
    }
    let selected = if let Some(request) = &state.authorized_shutdown {
        ShutdownSelection {
            cause: ShutdownCause::AuthorizedManagement,
            selected_at: request.authorized_at,
            authorization: Some(request.clone()),
        }
    } else {
        if observed == ShutdownCause::AuthorizedManagement {
            return None;
        }
        ShutdownSelection { cause: observed, selected_at: now, authorization: None }
    };
    state.shutdown_selection = Some(selected.clone());
    Some(selected)
}

/// The sole supervisor uses this API for non-MPA trigger observations.
/// No external cause is allowed to overwrite a prior selection.
pub async fn select_shutdown(observed: ShutdownCause) -> Option<ShutdownSelection> {
    let mut state = crate::state::app_state().lock().await;
    select_shutdown_locked(&mut state, observed, Instant::now())
}

pub(crate) async fn wait_for_authorized_shutdown_with(
    state: &tokio::sync::Mutex<crate::types::AppState>,
    wake: &tokio::sync::Notify,
) -> ShutdownSelection {
    loop {
        let notified = wake.notified();
        {
            let mut state = state.lock().await;
            if let Some(selected) = select_shutdown_locked(
                &mut state, ShutdownCause::AuthorizedManagement, Instant::now(),
            ) {
                return selected;
            }
        }
        // A notification before this await is retained as a permit.
        notified.await;
    }
}

pub async fn wait_for_authorized_shutdown() -> ShutdownSelection {
    wait_for_authorized_shutdown_with(crate::state::app_state().as_ref(), &AUTHORIZED_WAKE).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownPhase {
    Running,
    QuiescingIngress,
    DrainingProducers,
    DrainingTransport,
    DrainingAudit,
    DrainingEvidence,
    DrainingAi,
    SavingNotifications,
    Finalizing,
    Complete,
    Incomplete,
}

impl ShutdownPhase {
    fn next(self) -> Option<Self> {
        use ShutdownPhase::*;
        match self {
            QuiescingIngress => Some(DrainingProducers),
            DrainingProducers => Some(DrainingTransport),
            DrainingTransport => Some(DrainingAudit),
            DrainingAudit => Some(DrainingEvidence),
            DrainingEvidence => Some(DrainingAi),
            DrainingAi => Some(SavingNotifications),
            SavingNotifications => Some(Finalizing),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Incomplete)
    }

    fn is_active(self) -> bool {
        self != Self::Running && !self.is_terminal()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownIssueKind {
    DeadlineExceeded,
    WorkerFailed,
    AdmissionFailed,
    PersistenceFailed,
    UnfinishedWork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownIssue {
    pub phase: ShutdownPhase,
    pub kind: ShutdownIssueKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownStateError {
    InvalidDeadline,
    NotActive,
    UnexpectedPhase {
        actual: ShutdownPhase,
        expected: ShutdownPhase,
    },
}

/// Owned by one supervisor, not a global authorization flag. All clocks are
/// monotonic; repeated shutdown requests cannot replace the cause or deadline.
#[derive(Debug)]
pub struct ShutdownState {
    phase: ShutdownPhase,
    cause: Option<ShutdownCause>,
    deadline: Option<Instant>,
    issues: Vec<ShutdownIssue>,
}

impl Default for ShutdownState {
    fn default() -> Self {
        Self {
            phase: ShutdownPhase::Running,
            cause: None,
            deadline: None,
            issues: Vec::new(),
        }
    }
}

impl ShutdownState {
    pub fn phase(&self) -> ShutdownPhase {
        self.phase
    }

    pub fn cause(&self) -> Option<ShutdownCause> {
        self.cause
    }

    pub fn issues(&self) -> &[ShutdownIssue] {
        &self.issues
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.deadline.map(|deadline| deadline.saturating_duration_since(now))
    }

    /// Returns true only for the first request. No phase is completed here.
    pub fn begin(
        &mut self,
        cause: ShutdownCause,
        now: Instant,
        grace: Duration,
    ) -> Result<bool, ShutdownStateError> {
        if self.phase != ShutdownPhase::Running {
            return Ok(false);
        }
        let deadline = now.checked_add(grace)
            .filter(|_| !grace.is_zero())
            .ok_or(ShutdownStateError::InvalidDeadline)?;

        self.cause = Some(cause);
        self.deadline = Some(deadline);
        self.phase = ShutdownPhase::QuiescingIngress;
        if matches!(cause, ShutdownCause::UnexpectedWorkerExit | ShutdownCause::StartupFailure) {
            self.record_issue(ShutdownIssueKind::WorkerFailed)?;
        }
        Ok(true)
    }

    /// Issue presence is sticky. Repeated observations of the same phase and
    /// kind are coalesced; detailed counts and errors belong in worker reports.
    pub fn record_issue(&mut self, kind: ShutdownIssueKind) -> Result<(), ShutdownStateError> {
        if !self.phase.is_active() {
            return Err(ShutdownStateError::NotActive);
        }
        let issue = ShutdownIssue { phase: self.phase, kind };
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
        Ok(())
    }

    fn observe_deadline(&mut self, now: Instant) -> Result<(), ShutdownStateError> {
        if self.remaining(now) == Some(Duration::ZERO)
            && !self.issues.iter().any(|issue| issue.kind == ShutdownIssueKind::DeadlineExceeded)
        {
            self.record_issue(ShutdownIssueKind::DeadlineExceeded)?;
        }
        Ok(())
    }

    /// Call only after the actual phase obligations finish. A deadline overrun
    /// is sticky but does not prohibit best-effort cleanup of remaining phases.
    /// The final result is Complete only if every phase ran without an issue.
    pub fn complete_phase(
        &mut self,
        expected: ShutdownPhase,
        now: Instant,
    ) -> Result<ShutdownPhase, ShutdownStateError> {
        if !self.phase.is_active() {
            return Err(ShutdownStateError::NotActive);
        }
        if self.phase != expected {
            return Err(ShutdownStateError::UnexpectedPhase {
                actual: self.phase,
                expected,
            });
        }
        self.observe_deadline(now)?;
        self.phase = if self.phase == ShutdownPhase::Finalizing {
            if self.issues.is_empty() {
                ShutdownPhase::Complete
            } else {
                ShutdownPhase::Incomplete
            }
        } else {
            // Every other active phase has a defined successor.
            self.phase.next().expect("active non-final shutdown phase")
        };
        Ok(self.phase)
    }

    /// Final report when a phase cannot be completed. Call after the
    /// supervisor's best-effort cleanup; never pretend later phases completed.
    pub fn finish_incomplete(&mut self, now: Instant) -> Result<(), ShutdownStateError> {
        if !self.phase.is_active() {
            return Err(ShutdownStateError::NotActive);
        }
        self.observe_deadline(now)?;
        self.record_issue(ShutdownIssueKind::UnfinishedWork)?;
        self.phase = ShutdownPhase::Incomplete;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHASES: [ShutdownPhase; 8] = [
        ShutdownPhase::QuiescingIngress,
        ShutdownPhase::DrainingProducers,
        ShutdownPhase::DrainingTransport,
        ShutdownPhase::DrainingAudit,
        ShutdownPhase::DrainingEvidence,
        ShutdownPhase::DrainingAi,
        ShutdownPhase::SavingNotifications,
        ShutdownPhase::Finalizing,
    ];

    fn start(now: Instant, cause: ShutdownCause) -> ShutdownState {
        let mut state = ShutdownState::default();
        assert_eq!(state.begin(cause, now, Duration::from_secs(10)), Ok(true));
        state
    }

    #[test]
    fn c5c5a_normal_shutdown_completes_in_order() {
        let now = Instant::now();
        let mut state = start(now, ShutdownCause::Sigterm);
        for phase in PHASES {
            assert_eq!(state.phase(), phase);
            state.complete_phase(phase, now).unwrap();
        }
        assert_eq!(state.phase(), ShutdownPhase::Complete);
        assert!(state.issues().is_empty());
        assert_eq!(state.complete_phase(ShutdownPhase::Complete, now),
                   Err(ShutdownStateError::NotActive));
    }

    #[test]
    fn c5c5a_repeated_signal_keeps_first_cause_and_deadline() {
        let now = Instant::now();
        let mut state = start(now, ShutdownCause::Sigint);
        let later = now + Duration::from_secs(2);
        assert_eq!(state.begin(ShutdownCause::Sigterm, later, Duration::from_secs(30)), Ok(false));
        assert_eq!(state.cause(), Some(ShutdownCause::Sigint));
        assert_eq!(state.deadline(), Some(now + Duration::from_secs(10)));
        assert_eq!(state.remaining(later), Some(Duration::from_secs(8)));
    }

    #[test]
    fn c5c5a_rejects_skipped_or_duplicate_phases() {
        let now = Instant::now();
        let mut state = start(now, ShutdownCause::Sigterm);
        assert_eq!(state.complete_phase(ShutdownPhase::DrainingAudit, now),
                   Err(ShutdownStateError::UnexpectedPhase {
                       actual: ShutdownPhase::QuiescingIngress,
                       expected: ShutdownPhase::DrainingAudit,
                   }));
        state.complete_phase(ShutdownPhase::QuiescingIngress, now).unwrap();
        assert!(state.complete_phase(ShutdownPhase::QuiescingIngress, now).is_err());
        assert_eq!(state.phase(), ShutdownPhase::DrainingProducers);
    }

    #[test]
    fn c5c5a_deadline_overrun_stays_incomplete_after_cleanup() {
        let now = Instant::now();
        let mut state = start(now, ShutdownCause::Sigint);
        let deadline = state.deadline().unwrap();
        assert_eq!(state.remaining(deadline), Some(Duration::ZERO));
        for phase in PHASES {
            state.complete_phase(phase, deadline).unwrap();
        }
        assert_eq!(state.phase(), ShutdownPhase::Incomplete);
        assert_eq!(state.issues(), &[ShutdownIssue {
            phase: ShutdownPhase::QuiescingIngress,
            kind: ShutdownIssueKind::DeadlineExceeded,
        }]);
    }

    #[test]
    fn c5c5a_failure_is_sticky_and_coalesced() {
        let now = Instant::now();
        let mut state = start(now, ShutdownCause::Sigint);
        state.record_issue(ShutdownIssueKind::PersistenceFailed).unwrap();
        state.record_issue(ShutdownIssueKind::PersistenceFailed).unwrap();
        for phase in PHASES {
            state.complete_phase(phase, now).unwrap();
        }
        assert_eq!(state.phase(), ShutdownPhase::Incomplete);
        assert_eq!(state.issues().len(), 1);
    }

    #[test]
    fn c5c5a_abnormal_start_or_worker_exit_is_not_clean_success() {
        let now = Instant::now();
        for cause in [ShutdownCause::UnexpectedWorkerExit, ShutdownCause::StartupFailure] {
            let mut state = start(now, cause);
            for phase in PHASES {
                state.complete_phase(phase, now).unwrap();
            }
            assert_eq!(state.phase(), ShutdownPhase::Incomplete);
            assert_eq!(state.cause(), Some(cause));
        }
    }

    #[test]
    fn c5c5a_unfinished_phase_never_reports_later_success() {
        let now = Instant::now();
        let mut state = start(now, ShutdownCause::Sigterm);
        state.complete_phase(ShutdownPhase::QuiescingIngress, now).unwrap();
        state.finish_incomplete(now).unwrap();
        assert_eq!(state.phase(), ShutdownPhase::Incomplete);
        assert_eq!(state.issues(), &[ShutdownIssue {
            phase: ShutdownPhase::DrainingProducers,
            kind: ShutdownIssueKind::UnfinishedWork,
        }]);
        assert!(state.complete_phase(ShutdownPhase::Finalizing, now).is_err());
        assert_eq!(state.begin(ShutdownCause::Sigint, now, Duration::from_secs(20)), Ok(false));
    }

    #[test]
    fn c5c5a_invalid_deadline_leaves_running_state() {
        let now = Instant::now();
        let mut state = ShutdownState::default();
        assert_eq!(state.remaining(now), None);
        assert_eq!(state.begin(ShutdownCause::Sigterm, now, Duration::ZERO),
                   Err(ShutdownStateError::InvalidDeadline));
        assert_eq!(state.phase(), ShutdownPhase::Running);
        assert_eq!(state.cause(), None);
        assert_eq!(state.record_issue(ShutdownIssueKind::WorkerFailed),
                   Err(ShutdownStateError::NotActive));
    }
}

#[cfg(test)]
mod c5c5f1d_tests {
    use super::*;

    #[test]
    fn c5c5f1d_external_signals_are_distinct_from_mpa_shutdown() {
        for (cause, name) in [
            (ShutdownCause::Sigint, "SIGINT"),
            (ShutdownCause::Sigterm, "SIGTERM"),
        ] {
            assert_eq!(
                cause.external_signal_alert(42, 1234),
                Some(format!(
                    "TEAL_SHUTDOWN_ALERT event=EXTERNAL_SIGNAL cause={name} mpa_authorized=false pid=1234 observed_epoch=42"
                ))
            );
        }
        for cause in [
            ShutdownCause::AuthorizedManagement,
            ShutdownCause::UnexpectedWorkerExit,
            ShutdownCause::StartupFailure,
        ] {
            assert_eq!(cause.external_signal_alert(42, 1234), None);
        }
    }

    #[test]
    fn c5c5f1d_signal_cleanup_does_not_imply_mpa_authorization() {
        let now = Instant::now();
        let mut state = ShutdownState::default();
        assert_eq!(
            state.begin(ShutdownCause::Sigterm, now, Duration::from_secs(10)),
            Ok(true)
        );
        assert_eq!(
            state.begin(ShutdownCause::AuthorizedManagement, now, Duration::from_secs(10)),
            Ok(false)
        );
        while !state.phase().is_terminal() {
            state.complete_phase(state.phase(), now).unwrap();
        }
        assert_eq!(state.phase(), ShutdownPhase::Complete);
        assert_eq!(state.cause(), Some(ShutdownCause::Sigterm));
        assert!(state.issues().is_empty());
        assert!(state.cause().unwrap().external_signal_alert(42, 1234).is_some());
    }
}

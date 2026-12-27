// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5f2f: terminal outcome and service restart boundary.

use super::*;
use teald::shutdown::{ShutdownPhase, ShutdownStateError};

// Keep in sync with examples/systemd/teald.service. This exit code is
// reserved for a completed MPA-authorized management shutdown.
const AUTHORIZED_EXIT_CODE: i32 = 42;
const FAILED_EXIT_CODE: i32 = 1;

fn finish_state(
    state: &mut ShutdownState,
    cause: ShutdownCause,
    authorized: bool,
    all_reports_clean: bool,
    now: Instant,
) -> std::result::Result<i32, ShutdownStateError> {
    // Trigger authorization and cleanup are different facts. Do not let
    // inconsistent selection metadata suppress service recovery.
    if state.cause() != Some(cause)
        || authorized != (cause == ShutdownCause::AuthorizedManagement)
    {
        state.record_issue(ShutdownIssueKind::UnfinishedWork)?;
    }
    if state.phase() != ShutdownPhase::Finalizing {
        state.finish_incomplete(now)?;
        return Ok(FAILED_EXIT_CODE);
    }
    if !all_reports_clean && state.issues().is_empty() {
        state.record_issue(ShutdownIssueKind::UnfinishedWork)?;
    }
    if state.complete_phase(ShutdownPhase::Finalizing, now)? != ShutdownPhase::Complete {
        return Ok(FAILED_EXIT_CODE);
    }
    Ok(match cause {
        ShutdownCause::AuthorizedManagement => AUTHORIZED_EXIT_CODE,
        ShutdownCause::Sigint | ShutdownCause::Sigterm => 0,
        ShutdownCause::StartupFailure | ShutdownCause::UnexpectedWorkerExit => FAILED_EXIT_CODE,
    })
}

impl Supervisor {
    fn final_reports_clean(&self) -> bool {
        self.ready_released
            && !self.worker_fault_observed
            && *self.startup_stop.borrow()
            && self.startup.is_none()
            && self.admin_report.is_some_and(|report| report.is_clean())
            && self.pam_ingress_report.is_some_and(|(report, join_failures)| {
                report.is_clean() && join_failures == 0
            })
            && self.pam_ingress.is_none()
            && self.pam_monitoring_task.is_none()
            && self.pam_session_report.is_some_and(|report| report.is_clean())
            && self.decision_report.is_some_and(|report| report.is_clean())
            && self.transport_report.is_some_and(|report| report.is_clean())
            && self.downstream_reports.is_clean()
    }

    pub(super) fn finalize_shutdown(&mut self, selected: &ShutdownSelection) -> i32 {
        let prior_phase = self.state.phase();
        let all_reports_clean = self.final_reports_clean();

        eprintln!(
            "{}[INFO] managed drain reports: ready_released={} admin={:?} pam_ingress={:?} pam_sessions={:?} decision={:?} transport={:?}",
            ktime_prefix(), self.ready_released, self.admin_report, self.pam_ingress_report,
            self.pam_session_report, self.decision_report, self.transport_report,
        );
        self.downstream_reports.log();
        eprintln!(
            "{}[INFO] managed progress: netlink={:?} admin={:?} pam={:?} decision={:?} audit={:?} sweep={:?} evidence={:?}",
            ktime_prefix(), self.session.progress(), self.admin_control.snapshot(),
            self.pam_control.snapshot(), self.decision_monitor.snapshot(),
            self.audit_monitor.snapshot(), self.sweep_control.snapshot(), EvidenceManager::instance().progress(),
        );

        let authorization = selected.authorization_details();
        let now = Instant::now();
        let code = match finish_state(
            &mut self.state, selected.cause(), authorization.is_some(), all_reports_clean, now,
        ) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("{}[ERROR] shutdown final state: {error:?}", ktime_prefix());
                FAILED_EXIT_CODE
            }
        };
        let (audit_id, epoch, initiator, approver) = match authorization {
            Some((id, epoch, initiator, approver)) => (
                id, epoch.to_string(), initiator.to_string(), approver.to_string(),
            ),
            None => ("-", "-".into(), "-".into(), "-".into()),
        };
        let complete = self.state.phase() == ShutdownPhase::Complete && code != FAILED_EXIT_CODE;
        eprintln!(
            "{}[{}] TEAL_SHUTDOWN_END result={} cause={:?} mpa_authorized={} audit_id={} epoch={} initiator_uid={} approver_uid={} exit_code={} prior_phase={:?} terminal_phase={:?} all_reports_clean={} elapsed_ms={} issues={:?}",
            ktime_prefix(), if complete { "INFO" } else { "ERROR" },
            if complete { "COMPLETE" } else { "INCOMPLETE" }, selected.cause(),
            authorization.is_some(), audit_id, epoch, initiator, approver, code,
            prior_phase, self.state.phase(), all_reports_clean,
            now.saturating_duration_since(selected.selected_at()).as_millis(), self.state.issues(),
        );
        code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHASES: [ShutdownPhase; 7] = [
        ShutdownPhase::QuiescingIngress, ShutdownPhase::DrainingProducers,
        ShutdownPhase::DrainingTransport, ShutdownPhase::DrainingAudit,
        ShutdownPhase::DrainingEvidence, ShutdownPhase::DrainingAi,
        ShutdownPhase::SavingNotifications,
    ];

    fn state_at_finalizing(cause: ShutdownCause, now: Instant) -> ShutdownState {
        let mut state = ShutdownState::default();
        assert!(state.begin(cause, now, SHUTDOWN_GRACE).unwrap());
        for phase in PHASES {
            state.complete_phase(phase, now).unwrap();
        }
        state
    }

    #[test]
    fn c5c5f2f_authorized_complete_is_only_restart_preventing_exit() {
        let now = Instant::now();
        let cause = ShutdownCause::AuthorizedManagement;
        let mut state = state_at_finalizing(cause, now);
        assert_eq!(finish_state(&mut state, cause, true, true, now).unwrap(), 42);
        assert_eq!(state.phase(), ShutdownPhase::Complete);
        assert!(state.issues().is_empty());
    }

    #[test]
    fn c5c5f2f_clean_external_signal_is_not_management_authorization() {
        let now = Instant::now();
        for cause in [ShutdownCause::Sigint, ShutdownCause::Sigterm] {
            let mut state = state_at_finalizing(cause, now);
            assert_eq!(finish_state(&mut state, cause, false, true, now).unwrap(), 0);
            assert_eq!(state.phase(), ShutdownPhase::Complete);
        }
    }

    #[test]
    fn c5c5f2f_invalid_authorization_or_cause_never_prevents_restart() {
        let now = Instant::now();
        for (original, selected, authorized) in [
            (ShutdownCause::AuthorizedManagement, ShutdownCause::AuthorizedManagement, false),
            (ShutdownCause::Sigterm, ShutdownCause::Sigterm, true),
            (ShutdownCause::Sigterm, ShutdownCause::AuthorizedManagement, true),
        ] {
            let mut state = state_at_finalizing(original, now);
            assert_eq!(finish_state(&mut state, selected, authorized, true, now).unwrap(), 1);
            assert_eq!(state.phase(), ShutdownPhase::Incomplete);
        }
    }

    #[test]
    fn c5c5f2f_no_success_without_all_phases() {
        let now = Instant::now();
        let cause = ShutdownCause::AuthorizedManagement;
        let mut state = ShutdownState::default();
        state.begin(cause, now, SHUTDOWN_GRACE).unwrap();
        assert_eq!(finish_state(&mut state, cause, true, true, now).unwrap(), 1);
        assert_eq!(state.phase(), ShutdownPhase::Incomplete);
    }

    #[test]
    fn c5c5f2f_missing_report_is_incomplete_even_at_finalizing() {
        let now = Instant::now();
        let cause = ShutdownCause::AuthorizedManagement;
        let mut state = state_at_finalizing(cause, now);
        assert_eq!(finish_state(&mut state, cause, true, false, now).unwrap(), 1);
        assert_eq!(state.phase(), ShutdownPhase::Incomplete);
    }

    #[test]
    fn c5c5f2f_prior_failure_is_sticky_even_if_all_workers_finish() {
        let now = Instant::now();
        let cause = ShutdownCause::AuthorizedManagement;
        for kind in [ShutdownIssueKind::WorkerFailed, ShutdownIssueKind::PersistenceFailed,
            ShutdownIssueKind::AdmissionFailed, ShutdownIssueKind::UnfinishedWork] {
            let mut state = state_at_finalizing(cause, now);
            state.record_issue(kind).unwrap();
            assert_eq!(finish_state(&mut state, cause, true, true, now).unwrap(), 1);
            assert_eq!(state.phase(), ShutdownPhase::Incomplete);
            assert!(state.issues().iter().any(|issue| issue.kind == kind));
        }
    }

    #[test]
    fn c5c5f2f_exact_deadline_is_not_clean_shutdown() {
        let now = Instant::now();
        let cause = ShutdownCause::AuthorizedManagement;
        let mut state = state_at_finalizing(cause, now);
        let deadline = state.deadline().unwrap();
        assert_eq!(finish_state(&mut state, cause, true, true, deadline).unwrap(), 1);
        assert!(state.issues().iter().any(|issue| issue.kind == ShutdownIssueKind::DeadlineExceeded));
    }

    #[test]
    fn c5c5f2f_startup_and_worker_fault_never_report_clean() {
        let now = Instant::now();
        for cause in [ShutdownCause::StartupFailure, ShutdownCause::UnexpectedWorkerExit] {
            let mut state = state_at_finalizing(cause, now);
            assert_eq!(finish_state(&mut state, cause, false, true, now).unwrap(), 1);
            assert_eq!(state.phase(), ShutdownPhase::Incomplete);
        }
    }

    #[test]
    fn c5c5f2f_terminal_state_cannot_be_finalized_twice() {
        let now = Instant::now();
        let cause = ShutdownCause::AuthorizedManagement;
        let mut state = state_at_finalizing(cause, now);
        assert_eq!(finish_state(&mut state, cause, true, true, now).unwrap(), 42);
        assert!(finish_state(&mut state, cause, true, true, now).is_err());
    }
}

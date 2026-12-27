// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5f2d: order ingress, producers, session readers and transport.
//! Audit INFO/InternalEvent and all persistence consumers stay alive.
//! A deadline is not evidence of successful drain.

use super::*;
use teald::netlink::session::SessionPhase;
use teald::shutdown::ShutdownPhase;
use teald::worker::audit::AuditLaneProgress;

#[derive(Debug)]
pub(super) enum JoinFailure {
    Deadline,
    Task(tokio::task::JoinError),
}

/// Borrow the handle so a deadline never silently detaches a running task.
/// All waits use the original supervisor deadline, never a fresh budget.
pub(super) async fn join_before<T>(
    task: &mut JoinHandle<T>,
    deadline: Instant,
) -> std::result::Result<T, JoinFailure> {
    match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(JoinFailure::Task(error)),
        Err(_) => Err(JoinFailure::Deadline),
    }
}

async fn join_startup_before(
    task: &mut Option<JoinHandle<()>>,
    deadline: Instant,
) -> std::result::Result<(), JoinFailure> {
    let Some(handle) = task.as_mut() else { return Ok(()); };
    let result = join_before(handle, deadline).await;
    if !matches!(&result, Err(JoinFailure::Deadline)) {
        *task = None;
    }
    result
}

#[derive(Debug, Clone, Copy, Default)]
struct ProducerProof {
    admin: bool,
    pam_ingress: bool,
    decision: bool,
    startup: bool,
    rx_requests: bool,
    audit_requests: bool,
}

impl ProducerProof {
    /// All TX-producing handlers have returned, even if a handler reported
    /// a processing failure. The whole Audit parent must NOT be awaited here.
    fn tx_drained(self) -> bool {
        self.admin && self.decision && self.startup
            && self.rx_requests && self.audit_requests
    }

    /// Do not clear session state while any admitted session reader or
    /// publisher may still be alive.
    fn can_finish_pam_sessions(self) -> bool {
        self.tx_drained() && self.pam_ingress
    }
}

#[derive(Debug, Clone, Copy)]
struct RequestBoundary {
    rx: WorkerProgress,
    audit: AuditLaneProgress,
}

impl RequestBoundary {
    fn is_drained(self) -> bool {
        self.rx.is_drained() && self.audit.is_drained()
    }

    fn is_clean(self) -> bool {
        self.rx.is_clean() && self.audit.handlers_finished_without_known_failure()
    }
}

fn request_boundary(session: &ManagedNetlinkSession, audit: &AuditWorkerMonitor) -> RequestBoundary {
    RequestBoundary {
        rx: session.progress().rx.requests,
        audit: audit.snapshot().requests,
    }
}

async fn wait_request_boundary(
    session: &mut ManagedNetlinkSession,
    audit: &AuditWorkerMonitor,
    audit_task: &WorkerTask<AuditWorkerProgress>,
    deadline: Instant,
) -> RequestBoundary {
    loop {
        session.poll();
        let boundary = request_boundary(session, audit);
        if boundary.is_drained()
            || audit_task.is_finished()
            || Instant::now() >= deadline
        {
            return boundary;
        }
        wait_tick(deadline).await;
    }
}

async fn wait_tick(deadline: Instant) {
    let next = (Instant::now() + MONITOR_INTERVAL).min(deadline);
    tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
}

/// Only explicitly release when BOTH Netlink thread joins are available.
/// On deadline, poll once for forced cleanup; no new deadline is granted.
async fn release_transport_until(
    session: &mut ManagedNetlinkSession,
    deadline: Instant,
) -> Result<Option<SessionProgress>> {
    loop {
        let progress = session.poll();
        match progress.phase {
            SessionPhase::ReadyToRelease => return Ok(Some(session.release()?)),
            SessionPhase::Released => return Ok(Some(progress)),
            _ if Instant::now() >= deadline => return Ok(None),
            _ => wait_tick(deadline).await,
        }
    }
}

impl Supervisor {
    pub(super) fn record_drain_issue(&mut self, kind: ShutdownIssueKind, name: &str) {
        eprintln!("{}[WARN] shutdown drain issue: {name} {kind:?}", ktime_prefix());
        if let Err(error) = self.state.record_issue(kind) {
            eprintln!("{}[ERROR] record shutdown issue: {error:?}", ktime_prefix());
        }
    }

    pub(super) fn collect_join<T>(
        &mut self, name: &str, result: std::result::Result<T, JoinFailure>,
    ) -> Option<T> {
        match result {
            Ok(report) => Some(report),
            Err(JoinFailure::Deadline) => {
                self.record_drain_issue(ShutdownIssueKind::DeadlineExceeded, name);
                None
            }
            Err(JoinFailure::Task(error)) => {
                eprintln!("{}[ERROR] {name} join failed: {error}", ktime_prefix());
                self.record_drain_issue(ShutdownIssueKind::WorkerFailed, name);
                None
            }
        }
    }

    fn advance_drain_phase(&mut self, expected: ShutdownPhase) -> Result<()> {
        let phase = self.state.complete_phase(expected, Instant::now())
            .map_err(|error| anyhow::anyhow!("complete {expected:?}: {error:?}"))?;
        eprintln!("{}[INFO] TEAL_SHUTDOWN_PHASE completed={expected:?} phase={phase:?}",
            ktime_prefix());
        Ok(())
    }

    pub(super) async fn drain_worker_prefix(&mut self) -> Result<()> {
        let deadline = self.state.deadline().context("shutdown deadline unavailable")?;
        // Do not change the authorization mode or epoch. External ENFORCE
        // exits use the same local barriers, not an implicit STOP/FLUSH.
        self.admin_control.close();
        self.pam_control.close();
        self.startup_stop.send_replace(true);
        EvidenceManager::instance().quiesce_ai();
        self.session.begin_shutdown(deadline)?;
        let ingress = self.admin_control.snapshot().closed
            && self.pam_control.snapshot().closed
            && self.session.progress().rx.requests.closed;
        if ingress {
            self.advance_drain_phase(ShutdownPhase::QuiescingIngress)?;
        } else {
            self.record_drain_issue(ShutdownIssueKind::AdmissionFailed, "ingress");
        }

        // All these waits are concurrent. No worker is cancelled on another
        // worker's failure, and the independent INFO/Internal lanes stay open.
        let (admin, pam, decision, startup, _) = tokio::join!(
            join_before(&mut self.admin.join, deadline),
            join_before(&mut self.pam.join, deadline),
            join_before(&mut self.decision.join, deadline),
            join_startup_before(&mut self.startup, deadline),
            wait_request_boundary(&mut self.session, &self.audit_monitor, &self.audit, deadline),
        );
        let mut proof = ProducerProof::default();
        match self.collect_join("admin", admin) {
            Some(Some(report)) => {
                proof.admin = report.commands.is_drained();
                if !report.is_clean() {
                    self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "admin");
                }
                self.admin_report = Some(report);
            }
            Some(None) if !self.admin_released => proof.admin = true,
            Some(None) => self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "admin gate"),
            None => {}
        }
        let mut pam_never_started = false;
        match self.collect_join("PAM ingress", pam) {
            Some(Some(owner)) => {
                proof.pam_ingress = owner.connections.is_drained();
                if !owner.is_clean() {
                    self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "PAM ingress");
                }
                self.pam_ingress_report = Some((owner.connections, owner.connection_join_failures));
                self.pam_ingress = Some(owner);
            }
            Some(None) if !self.pam_released => {
                proof.pam_ingress = true;
                pam_never_started = true;
            }
            Some(None) => self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "PAM gate"),
            None => {}
        }
        match self.collect_join("decision", decision) {
            Some(Some(report)) => {
                proof.decision = report.is_drained();
                if !report.is_clean() {
                    self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "decision");
                }
                self.decision_report = Some(report);
            }
            Some(None) => self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "decision gate"),
            None => {}
        }
        proof.startup = self.collect_join("startup", startup).is_some();
        // Refresh after concurrent waits; REQ completion may have advanced.
        self.session.poll();
        let requests = request_boundary(&self.session, &self.audit_monitor);
        proof.rx_requests = requests.rx.is_drained();
        proof.audit_requests = requests.audit.is_drained();
        if requests.is_drained() && !requests.is_clean() {
            self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "REQ handoff / Audit REQ");
        }
        if Instant::now() >= deadline {
            self.record_drain_issue(ShutdownIssueKind::DeadlineExceeded, "producer deadline");
        }

        // Retain the PAM owner if any reader might still access the registry.
        // The cleanup task owns watcher joins; timeout retains its handle.
        let mut sessions_drained = pam_never_started;
        if proof.can_finish_pam_sessions() && !pam_never_started && Instant::now() < deadline {
            if let Some(owner) = self.pam_ingress.take() {
                self.pam_monitoring_task = Some(tokio::spawn(owner.finish_session_monitoring()));
                let result = join_before(
                    self.pam_monitoring_task.as_mut().expect("PAM monitoring owner"), deadline,
                ).await;
                if !matches!(&result, Err(JoinFailure::Deadline)) {
                    self.pam_monitoring_task = None;
                }
                if let Some(report) = self.collect_join("PAM session monitoring", result) {
                    sessions_drained = true;
                    if !report.is_clean() {
                        self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "PAM watchers");
                    }
                    self.pam_session_report = Some(report);
                }
            }
        }

        eprintln!("{}[INFO] TEAL_PRODUCER_DRAIN proof={proof:?} pam_sessions_drained={sessions_drained}",
            ktime_prefix());
        if ingress && proof.can_finish_pam_sessions() && sessions_drained {
            self.advance_drain_phase(ShutdownPhase::DrainingProducers)?;
        } else {
            self.record_drain_issue(ShutdownIssueKind::UnfinishedWork, "producer/session drain");
        }

        if self.audit.is_finished() && !self.session.progress().rx.info.closed {
            self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "Audit exited before INFO closure");
        }
        if self.ready_released && self.sweep.is_finished() {
            self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "ticket audit sweep exited early");
        }

        // Even if PAM cleanup failed independently, it is safe to close TX
        // when ALL actual TX producers finished. Otherwise let the session
        // force its deadline boundary, never assert producer success.
        if proof.tx_drained() && Instant::now() < deadline {
            if let Err(error) = self.session.close_tx_after_producers_drained() {
                eprintln!("{}[ERROR] TX closure refused: {error}", ktime_prefix());
                self.record_drain_issue(ShutdownIssueKind::AdmissionFailed, "TX");
            }
        }
        match release_transport_until(&mut self.session, deadline).await? {
            Some(report) => {
                if !report.is_clean() {
                    self.record_drain_issue(ShutdownIssueKind::WorkerFailed, "Netlink transport");
                }
                if report.deadline_exceeded {
                    self.record_drain_issue(ShutdownIssueKind::DeadlineExceeded, "Netlink transport");
                }
                self.transport_report = Some(report);
                if self.state.phase() == ShutdownPhase::DrainingTransport
                    && report.producers_drained
                    && report.rx_joined_ok.is_some() && report.tx_joined_ok.is_some()
                {
                    self.advance_drain_phase(ShutdownPhase::DrainingTransport)?;
                }
            }
            None => {
                self.record_drain_issue(ShutdownIssueKind::DeadlineExceeded, "Netlink join");
                // No explicit release of either socket without both joins.
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teald::worker::audit::AuditOutcomeCounts;

    fn proof_from_mask(mask: u8) -> ProducerProof {
        ProducerProof {
            admin: mask & 1 != 0,
            decision: mask & 2 != 0,
            startup: mask & 4 != 0,
            rx_requests: mask & 8 != 0,
            audit_requests: mask & 16 != 0,
            pam_ingress: mask & 32 != 0,
        }
    }

    #[test]
    fn c5c5f2d_tx_requires_all_producers() {
        for mask in 0..64 {
            assert_eq!(proof_from_mask(mask).tx_drained(), mask & 31 == 31);
        }
    }

    #[test]
    fn c5c5f2d_pam_session_cleanup_requires_all_readers_and_ingress() {
        for mask in 0..64 {
            assert_eq!(proof_from_mask(mask).can_finish_pam_sessions(), mask == 63);
        }
    }

    fn completed_requests() -> RequestBoundary {
        let work = WorkerProgress {
            closed: true, admitted: 1, completed: 1, ..Default::default()
        };
        RequestBoundary {
            rx: work,
            audit: AuditLaneProgress {
                work, outcomes: AuditOutcomeCounts::default(),
                children_joined: true, child_join_failed: false,
            },
        }
    }

    #[test]
    fn c5c5f2d_request_boundary_requires_handoff_and_joined_handlers() {
        let mut boundary = completed_requests();
        assert!(boundary.is_drained());
        assert!(boundary.is_clean());
        boundary.rx.closed = false;
        assert!(!boundary.is_drained());
        boundary.rx.closed = true;
        boundary.audit.work.closed = false;
        assert!(!boundary.is_drained());
        boundary.audit.work.closed = true;
        boundary.audit.children_joined = false;
        assert!(!boundary.is_drained());
        boundary.audit.children_joined = true;
        boundary.audit.work.completed = 0;
        assert!(!boundary.is_drained());
    }

    #[test]
    fn c5c5f2d_failed_requests_can_be_drained_but_not_clean() {
        let mut boundary = completed_requests();
        boundary.audit.work.completed = 0;
        boundary.audit.work.failed = 1;
        assert!(boundary.is_drained());
        assert!(!boundary.is_clean());
        boundary = completed_requests();
        boundary.rx.completed = 0;
        boundary.rx.abandoned = 1;
        assert!(boundary.is_drained());
        assert!(!boundary.is_clean());
        boundary = completed_requests();
        boundary.audit.child_join_failed = true;
        assert!(boundary.is_drained());
        assert!(!boundary.is_clean());
    }

    #[tokio::test]
    async fn c5c5f2d_join_timeout_retains_pending_task() {
        let (release, gate) = oneshot::channel();
        let mut task = tokio::spawn(async move { gate.await.unwrap(); 42 });
        let deadline = Instant::now() + Duration::from_millis(5);
        assert!(matches!(join_before(&mut task, deadline).await, Err(JoinFailure::Deadline)));
        assert!(!task.is_finished());
        release.send(()).unwrap();
        // Test-only cleanup. The production supervisor does not renew its deadline.
        assert_eq!(task.await.unwrap(), 42);
    }

    #[tokio::test]
    async fn c5c5f2d_startup_join_retains_handle_until_terminal() {
        let (release, gate) = oneshot::channel();
        let mut task = Some(tokio::spawn(async move { gate.await.unwrap(); }));
        let deadline = Instant::now() + Duration::from_millis(5);
        assert!(matches!(join_startup_before(&mut task, deadline).await, Err(JoinFailure::Deadline)));
        assert!(task.is_some());
        release.send(()).unwrap();
        // A new deadline is used solely to reap the test fixture.
        let cleanup = Instant::now() + Duration::from_secs(5);
        assert!(join_startup_before(&mut task, cleanup).await.is_ok());
        assert!(task.is_none());
        assert!(join_startup_before(&mut task, cleanup).await.is_ok());
    }

    #[tokio::test]
    async fn c5c5f2d_panicked_worker_is_not_a_successful_join() {
        let mut task: JoinHandle<()> = tokio::spawn(async { panic!("test worker failure") });
        let result = join_before(&mut task, Instant::now() + Duration::from_secs(5)).await;
        assert!(matches!(result, Err(JoinFailure::Task(error)) if error.is_panic()));
    }

    #[tokio::test]
    async fn c5c5f2d_waits_share_the_original_expired_deadline() {
        let (release1, gate1) = oneshot::channel();
        let (release2, gate2) = oneshot::channel();
        let mut first = tokio::spawn(async move { gate1.await.unwrap(); });
        let mut second = tokio::spawn(async move { gate2.await.unwrap(); });
        let deadline = Instant::now();
        assert!(matches!(join_before(&mut first, deadline).await, Err(JoinFailure::Deadline)));
        assert!(matches!(join_before(&mut second, deadline).await, Err(JoinFailure::Deadline)));
        release1.send(()).unwrap();
        release2.send(()).unwrap();
        first.await.unwrap();
        second.await.unwrap();
    }
}

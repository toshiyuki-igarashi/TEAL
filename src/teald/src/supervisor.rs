// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! Managed startup, trigger arbitration, ordered drain and persistence.

use anyhow::{Context, Result};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UnixListener;
use tokio::signal;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use teald::bundle::policy_snapshot;
use teald::evidence::EvidenceManager;
use teald::netlink::{ManagedNetlinkSession, NlWriter, TealNetlinkMessage};
use teald::netlink::session::SessionProgress;
use teald::netlink::info_health::{InfoHealthView, InfoHistory, InfoSampler};
use teald::notification::NotificationRuntime;
use teald::pam_server::{PamIngressDrained, PamListener, PamSessionShutdownReport, PamWorkerControl, PamWorkerLifecycle};
use teald::shutdown::{
    select_shutdown, wait_for_authorized_shutdown, ShutdownCause, ShutdownIssueKind,
    ShutdownSelection, ShutdownState,
};
use teald::shutdown::worker::WorkerProgress;
use teald::types::InternalEvent;
use teald::worker::admin::{AdminWorkerControl, AdminWorkerLifecycle, AdminWorkerReport};
use teald::worker::audit::{
    AuditWorkerLifecycle, AuditWorkerMonitor, AuditWorkerProgress,
    TicketAuditSweepControl, TicketAuditSweepLifecycle, TicketAuditSweepProgress,
};
use teald::worker::decision::{DecisionWorkerLifecycle, DecisionWorkerMonitor};
use teal_policy_engine::util::ktime_prefix;

mod drain;
mod downstream;
mod finalize;
mod info_sampling;

// Initial deployment values; validate under real workloads in C5c6.
const ADMIN_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const MONITOR_INTERVAL: Duration = Duration::from_millis(100);
// Keep the service TimeoutStopSec longer than this shared deadline.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// A retained typed handle. None is returned by a gated task only if its
/// startup gate was cancelled; it is never a successful worker drain.
struct WorkerTask<T> {
    join: JoinHandle<Option<T>>,
}

impl<T> WorkerTask<T> {
    fn is_finished(&self) -> bool {
        self.join.is_finished()
    }
}

/// Acknowledgement means the task reached its startup boundary, not that
/// it has processed a request. Admin/PAM cannot poll their listeners until
/// the caller releases their gate after verified READY.
fn spawn_worker<T, F>(
    work: F,
    release: Option<oneshot::Receiver<()>>,
) -> (WorkerTask<T>, oneshot::Receiver<()>)
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let (started_tx, started_rx) = oneshot::channel();
    let join = tokio::spawn(async move {
        if started_tx.send(()).is_err() {
            return None;
        }
        if let Some(release) = release {
            if release.await.is_err() {
                return None;
            }
        }
        Some(work.await)
    });
    (WorkerTask { join }, started_rx)
}

/// Monitoring does not consume the join handle/report. The next stage owns
/// the actual join and must distinguish normal return, failure and panic.
fn first_finished(tasks: &[(&'static str, bool)]) -> Option<&'static str> {
    tasks.iter().find_map(|&(name, finished)| finished.then_some(name))
}

/// The startup follow-up is finite, unlike the five long-lived workers.
/// Its successful return is expected; a panic is a worker fault.
async fn check_startup(
    task: &mut Option<JoinHandle<()>>,
) -> Result<()> {
    if task.as_ref().is_some_and(|task| task.is_finished()) {
        // Retain the handle across the await (even if the caller is cancelled).
        let result = task.as_mut().expect("startup task present").await;
        *task = None;
        result.context("startup follow-up task failed")?;
    }
    Ok(())
}

struct Supervisor {
    state: ShutdownState,
    ready_released: bool,
    admin_released: bool,
    pam_released: bool,
    worker_fault_observed: bool,
    session: ManagedNetlinkSession,
    admin: WorkerTask<AdminWorkerReport>,
    admin_report: Option<AdminWorkerReport>,
    pam: WorkerTask<PamIngressDrained>,
    pam_ingress: Option<PamIngressDrained>,
    pam_ingress_report: Option<(WorkerProgress, u64)>,
    pam_monitoring_task: Option<JoinHandle<PamSessionShutdownReport>>,
    pam_session_report: Option<PamSessionShutdownReport>,
    decision: WorkerTask<WorkerProgress>,
    decision_report: Option<WorkerProgress>,
    transport_report: Option<SessionProgress>,
    downstream_reports: downstream::DownstreamReports,
    audit: WorkerTask<AuditWorkerProgress>,
    sweep: WorkerTask<TicketAuditSweepProgress>,
    admin_control: AdminWorkerControl,
    pam_control: PamWorkerControl,
    decision_monitor: DecisionWorkerMonitor,
    audit_monitor: AuditWorkerMonitor,
    sweep_control: TicketAuditSweepControl,
    startup: Option<JoinHandle<()>>,
    startup_stop: watch::Sender<bool>,
    notification: Option<NotificationRuntime>,
    info_health: watch::Sender<Arc<InfoHealthView>>,
}

impl Supervisor {
    fn unexpected_worker_exit(&mut self) -> Option<&'static str> {
        let transport = self.session.poll();
        first_finished(&[
            ("netlink", transport.unexpected_exit),
            ("admin", self.admin.is_finished()),
            ("pam", self.pam.is_finished()),
            ("decision", self.decision.is_finished()),
            ("audit", self.audit.is_finished()),
            ("ticket_audit_sweep", self.sweep.is_finished()),
        ])
    }

    async fn wait_for_exit(
        &mut self,
        interrupt: &mut signal::unix::Signal,
        terminate: &mut signal::unix::Signal,
        writer: &NlWriter,
    ) -> Result<ShutdownSelection> {
        // Diagnostic initialization failure is not a daemon startup failure.
        let sampler = match InfoSampler::new() {
            Ok(sampler) => Some(sampler),
            Err(error) => {
                eprintln!("{}[WARN] INFO_HEALTH_DISABLED reason={error:#}", ktime_prefix());
                let _ = self.info_health.send_replace(Arc::new(InfoHealthView {
                    disabled_reason: Some(format!("{error:#}")), ..Default::default()
                }));
                None
            }
        };
        let mut history = InfoHistory::default();
        let mut query: Option<info_sampling::Query<'_>> = None;
        let mut info_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + info_sampling::INTERVAL,
            info_sampling::INTERVAL,
        );
        info_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut interval = tokio::time::interval(MONITOR_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                // Shutdown selection and worker health take precedence over
                // optional diagnostics. The query is retained across ticks.
                biased;
                value = interrupt.recv() => {
                    value.context("SIGINT listener closed unexpectedly")?;
                    return observe_signal(ShutdownCause::Sigint).await;
                }
                value = terminate.recv() => {
                    value.context("SIGTERM listener closed unexpectedly")?;
                    return observe_signal(ShutdownCause::Sigterm).await;
                }
                selected = wait_for_authorized_shutdown() => return Ok(selected),
                _ = interval.tick() => {
                    if let Some(name) = self.unexpected_worker_exit() {
                        self.worker_fault_observed = true;
                        eprintln!("{}[ERROR] managed worker exited: {name}", ktime_prefix());
                        return select_shutdown(ShutdownCause::UnexpectedWorkerExit).await
                            .context("worker failure selection unavailable");
                    }
                    check_startup(&mut self.startup).await?;
                }
                (started, result) = info_sampling::poll_query(&mut query) => {
                    // No session borrow was held while the TX reply was pending.
                    drop(query.take());
                    if let Some(sampler) = &sampler {
                        let sample = sampler.finish_capture(started, result,
                            &self.session, &self.audit_monitor, EvidenceManager::instance());
                        let previous = history.status;
                        history.observe(sample);
                        info_sampling::log_change(&history, previous);
                        let _ = self.info_health.send_replace(Arc::new(InfoHealthView {
                            history: history.clone(), ..Default::default()
                        }));
                    }
                }
                _ = info_interval.tick(), if sampler.is_some() => {
                    // Wait for startup preload and DRAIN settling. No catch-up
                    // burst, duplicate query or blocking queue reservation.
                    if self.startup.is_none() && query.is_none() {
                        if info_sampling::can_sample(self.session.progress(), writer.ticket_transition_active()) {
                            query = Some(info_sampling::query(writer));
                        } else {
                            let previous = history.status;
                            history.skip_busy();
                            info_sampling::log_change(&history, previous);
                            let _ = self.info_health.send_replace(Arc::new(InfoHealthView {
                                history: history.clone(), ..Default::default()
                            }));
                        }
                    }
                }
            }
        }
        // Returning drops the pending query before drain_worker_prefix.
    }

    /// Start exactly one lifecycle. The selection time is the MPA publication
    /// time or the external observation's linearization time, not the
    /// eventual wakeup time. No completed phase is implied.
    fn begin_shutdown(&mut self, selected: &ShutdownSelection) -> Result<()> {
        let first = self.state.begin(
            selected.cause(), selected.selected_at(), SHUTDOWN_GRACE,
        ).map_err(|e| anyhow::anyhow!("shutdown begin: {e:?}"))?;
        anyhow::ensure!(first, "shutdown already started");
        // A worker fault observed concurrently with an earlier MPA publication
        // must remain an issue even though the selected cause is management.
        if !self.ready_released {
            self.state.record_issue(ShutdownIssueKind::UnfinishedWork)
                .map_err(|e| anyhow::anyhow!("startup interrupted: {e:?}"))?;
        }
        if self.worker_fault_observed {
            self.state.record_issue(ShutdownIssueKind::WorkerFailed)
                .map_err(|e| anyhow::anyhow!("shutdown issue: {e:?}"))?;
        }
        eprintln!("{}[INFO] TEAL_SHUTDOWN_BEGIN cause={:?} mpa_authorized={} phase={:?}",
            ktime_prefix(), selected.cause(), selected.authorization_details().is_some(),
            self.state.phase());
        if let Some((audit_id, epoch, initiator, approver)) = selected.authorization_details() {
            eprintln!("{}[AUDIT] SHUTDOWN selected audit_id={} epoch={} initiator_uid={} approver_uid={}",
                ktime_prefix(), audit_id, epoch, initiator, approver);
        }
        Ok(())
    }
}

// Log the observed external signal even when an earlier MPA publication
// wins the arbitration. The alert classifies the signal, not the selected
// shutdown's authorization status.
async fn observe_signal(cause: ShutdownCause) -> Result<ShutdownSelection> {
    if let Some(alert) = cause.external_signal_alert(policy_snapshot().epoch, std::process::id()) {
        eprintln!("{}[WARN] {alert}", ktime_prefix());
    }
    select_shutdown(cause).await.context("external shutdown selection unavailable")
}

/// Sole daemon worker startup and shutdown path.
pub(super) async fn run_managed(
    nl_tx: NlWriter,
    rx_decision: mpsc::Receiver<TealNetlinkMessage>,
    rx_audit: mpsc::Receiver<TealNetlinkMessage>,
    rx_info: mpsc::Receiver<TealNetlinkMessage>,
    session: ManagedNetlinkSession,
    admin_listener: UnixListener,
    pam_listener: PamListener,
    inherited_kernel_mode: u32,
    notification: Option<NotificationRuntime>,
) -> Result<i32> {
    // Install before the managed worker startup and READY handshake.
    // Earlier main initialization is still outside the managed boundary.
    let mut interrupt = signal::unix::signal(signal::unix::SignalKind::interrupt())
        .context("install SIGINT listener")?;
    let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
        .context("install SIGTERM listener")?;
    let (info_health, info_health_rx) = watch::channel(Arc::new(InfoHealthView::default()));
    let admin = AdminWorkerLifecycle::new(ADMIN_REPLY_TIMEOUT)?
        .with_info_health(info_health_rx);
    let admin_control = admin.control();
    let pam = PamWorkerLifecycle::new();
    let pam_control = pam.control();
    let decision = DecisionWorkerLifecycle::new();
    let decision_monitor = decision.monitor();
    let audit = AuditWorkerLifecycle::new();
    let audit_monitor = audit.monitor();
    let sweep = TicketAuditSweepLifecycle::new();
    let sweep_control = sweep.control();

    let (internal_tx, internal_rx) = mpsc::channel::<InternalEvent>(5000);
    // Exactly two InternalEvent senders, owned by the producers.
    let admin_tx = internal_tx.clone();
    let (admin_release, admin_gate) = oneshot::channel();
    let (pam_release, pam_gate) = oneshot::channel();
    let (sweep_release, sweep_gate) = oneshot::channel();

    // Keep all typed join handles, including the distinct PAM ingress owner.
    let (audit, audit_started) = spawn_worker(
        audit.run(rx_audit, rx_info, internal_rx, nl_tx.clone()), None,
    );
    let (decision, decision_started) = spawn_worker(
        decision.run(rx_decision, internal_tx, nl_tx.clone()), None,
    );
    let (admin, admin_started) = spawn_worker(
        admin.run(admin_listener, admin_tx, nl_tx.clone()), Some(admin_gate),
    );
    let (pam, pam_started) = spawn_worker(pam.run(pam_listener), Some(pam_gate));
    let (sweep, sweep_started) = spawn_worker(sweep.run(), Some(sweep_gate));
    let (startup_stop, startup_stop_rx) = watch::channel(false);

    let mut supervisor = Supervisor {
        state: ShutdownState::default(),
        ready_released: false,
        admin_released: false,
        pam_released: false,
        worker_fault_observed: false,
        session, admin, admin_report: None, pam, pam_ingress: None,
        pam_ingress_report: None, pam_monitoring_task: None, pam_session_report: None,
        decision, decision_report: None, transport_report: None,
        downstream_reports: downstream::DownstreamReports::default(), audit, sweep,
        admin_control, pam_control, decision_monitor, audit_monitor, sweep_control,
        startup: None, startup_stop, notification, info_health,
    };

    let result: Result<ShutdownSelection> = async {
        // No Admin/PAM/Sweep gate is released until this stage completes.
        // If a signal interrupts an in-flight READY, its result is uncertain;
        // report incomplete, never a successful kernel switch.
        tokio::select! {
            biased;
            value = interrupt.recv() => {
                value.context("SIGINT listener closed during startup")?;
                return observe_signal(ShutdownCause::Sigint).await;
            }
            value = terminate.recv() => {
                value.context("SIGTERM listener closed during startup")?;
                return observe_signal(ShutdownCause::Sigterm).await;
            }
            result = async {
                tokio::try_join!(audit_started, decision_started, admin_started, pam_started, sweep_started)
                    .context("managed worker startup failed before DAEMON_READY")?;
                if let Some(name) = supervisor.unexpected_worker_exit() {
                    anyhow::bail!("managed worker exited before DAEMON_READY: {name}");
                }
                super::confirm_ready(&nl_tx, inherited_kernel_mode).await?;
                if let Some(name) = supervisor.unexpected_worker_exit() {
                    anyhow::bail!("managed worker exited before READY release: {name}");
                }
                Ok::<(), anyhow::Error>(())
            } => result?,
        }

        // Same verified READY gate as normal startup. No prior PAM/Admin work.
        admin_release.send(()).map_err(|_| anyhow::anyhow!("Admin READY gate closed"))?;
        supervisor.admin_released = true;
        pam_release.send(()).map_err(|_| anyhow::anyhow!("PAM READY gate closed"))?;
        supervisor.pam_released = true;
        sweep_release.send(()).map_err(|_| anyhow::anyhow!("Sweep READY gate closed"))?;
        supervisor.startup = Some(tokio::spawn(super::startup_followup(
            nl_tx.clone(), inherited_kernel_mode, startup_stop_rx,
        )));
        supervisor.ready_released = true;
        eprintln!("{}[INFO] C5C5F2_MANAGED_WORKERS_READY", ktime_prefix());

        supervisor.wait_for_exit(&mut interrupt, &mut terminate, &nl_tx).await
    }.await;
    // Publish stopped before closing ingress; an already admitted diagnostic
    // may still read the last report, but must not present it as current.
    supervisor.info_health.send_modify(|view| Arc::make_mut(view).stopped = true);
    // The optional query and its borrow are gone. Release the additional
    // writer owner before entering the pre-existing shutdown sequence.
    drop(nl_tx);

    let selected = match result {
        Ok(selected) => selected,
        Err(error) => {
            supervisor.worker_fault_observed = true;
            eprintln!("{}[ERROR] managed startup/monitor: {error:#}", ktime_prefix());
            let cause = if supervisor.ready_released {
                ShutdownCause::UnexpectedWorkerExit
            } else {
                ShutdownCause::StartupFailure
            };
            select_shutdown(cause).await.context("failure selection unavailable")?
        }
    };
    // A concurrently selected MPA or signal must not mask a worker that
    // had already stopped before admission closure.
    if let Some(name) = supervisor.unexpected_worker_exit() {
        supervisor.worker_fault_observed = true;
        eprintln!("{}[ERROR] managed worker exited before drain: {name}", ktime_prefix());
    }
    supervisor.begin_shutdown(&selected)?;
    if let Err(error) = supervisor.drain_worker_prefix().await {
        eprintln!("{}[ERROR] ordered worker drain: {error:#}", ktime_prefix());
        let _ = supervisor.state.record_issue(ShutdownIssueKind::UnfinishedWork);
    }
    if let Err(error) = supervisor.drain_downstream().await {
        eprintln!("{}[ERROR] downstream drain: {error:#}", ktime_prefix());
        let _ = supervisor.state.record_issue(ShutdownIssueKind::UnfinishedWork);
    }
    Ok(supervisor.finalize_shutdown(&selected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn c5c5f2b_gated_worker_does_not_run_before_release() {
        let (release, gate) = oneshot::channel();
        let (entered, mut observed) = oneshot::channel();
        let (task, started) = spawn_worker(async move {
            entered.send(()).unwrap();
            17u32
        }, Some(gate));
        started.await.unwrap();
        assert!(matches!(observed.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        release.send(()).unwrap();
        observed.await.unwrap();
        assert_eq!(task.join.await.unwrap(), Some(17));
    }

    #[tokio::test]
    async fn c5c5f2b_cancelled_startup_gate_is_not_a_worker_completion() {
        let (release, gate) = oneshot::channel();
        let (entered, mut observed) = oneshot::channel();
        let (task, started) = spawn_worker(async move {
            entered.send(()).unwrap();
            17u32
        }, Some(gate));
        started.await.unwrap();
        drop(release);
        assert_eq!(task.join.await.unwrap(), None);
        assert!(matches!(observed.try_recv(), Err(oneshot::error::TryRecvError::Closed)));
    }

    #[tokio::test]
    async fn c5c5f2b_first_worker_exit_does_not_wait_for_other_workers() {
        let (stay_alive, gate) = oneshot::channel();
        let (pending, pending_started) = spawn_worker(async { 1u32 }, Some(gate));
        let (finished, finished_started) = spawn_worker(async { 2u32 }, None);
        pending_started.await.unwrap();
        finished_started.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !finished.is_finished() {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert_eq!(first_finished(&[
            ("pending", pending.is_finished()),
            ("finished", finished.is_finished()),
        ]), Some("finished"));
        assert_eq!(finished.join.await.unwrap(), Some(2));
        stay_alive.send(()).unwrap();
        assert_eq!(pending.join.await.unwrap(), Some(1));
    }

    #[tokio::test]
    async fn c5c5f2b_startup_completion_is_not_a_worker_fault() {
        let mut startup = Some(tokio::spawn(async {}));
        tokio::time::timeout(Duration::from_secs(2), async {
            while startup.is_some() {
                check_startup(&mut startup).await.unwrap();
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert!(startup.is_none());
        check_startup(&mut startup).await.unwrap();
    }

    #[tokio::test]
    async fn c5c5f2b_startup_panic_is_reported() {
        let mut startup = Some(tokio::spawn(async { panic!("test startup panic"); }));
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Err(error) = check_startup(&mut startup).await {
                    break error;
                }
                assert!(startup.is_some());
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert!(result.to_string().contains("startup follow-up task failed"));
    }
}

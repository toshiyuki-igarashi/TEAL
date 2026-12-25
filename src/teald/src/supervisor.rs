// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5f2b: managed startup and ownership. Lab-only until the ordered
//! shutdown sequence is connected. Never report a graceful stop here.

use anyhow::{Context, Result};
use std::future::Future;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::signal;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use teald::bundle::policy_snapshot;
use teald::evidence::EvidenceManager;
use teald::netlink::{ManagedNetlinkSession, NlWriter, TealNetlinkMessage};
use teald::notification::NotificationRuntime;
use teald::pam_server::{PamIngressDrained, PamListener, PamWorkerControl, PamWorkerLifecycle};
use teald::shutdown::{ShutdownCause, ShutdownState};
use teald::shutdown::worker::WorkerProgress;
use teald::types::InternalEvent;
use teald::worker::admin::{AdminWorkerControl, AdminWorkerLifecycle, AdminWorkerReport};
use teald::worker::audit::{
    AuditWorkerLifecycle, AuditWorkerMonitor, AuditWorkerProgress,
    TicketAuditSweepControl, TicketAuditSweepLifecycle, TicketAuditSweepProgress,
};
use teald::worker::decision::{DecisionWorkerLifecycle, DecisionWorkerMonitor};
use teal_policy_engine::util::ktime_prefix;

// Lab values only; production timeout policy is decided in C5c5f2f.
const ADMIN_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const MONITOR_INTERVAL: Duration = Duration::from_millis(100);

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
    session: ManagedNetlinkSession,
    admin: WorkerTask<AdminWorkerReport>,
    pam: WorkerTask<PamIngressDrained>,
    decision: WorkerTask<WorkerProgress>,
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
    ) -> Result<ShutdownCause> {
        let mut interval = tokio::time::interval(MONITOR_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                value = interrupt.recv() => {
                    value.context("SIGINT listener closed unexpectedly")?;
                    return Ok(ShutdownCause::Sigint);
                }
                value = terminate.recv() => {
                    value.context("SIGTERM listener closed unexpectedly")?;
                    return Ok(ShutdownCause::Sigterm);
                }
                _ = interval.tick() => {
                    if let Some(name) = self.unexpected_worker_exit() {
                        eprintln!("{}[ERROR] managed worker exited: {name}", ktime_prefix());
                        return Ok(ShutdownCause::UnexpectedWorkerExit);
                    }
                    check_startup(&mut self.startup).await?;
                }
            }
        }
    }

    /// This is a deliberate lab-only failure exit, not a graceful shutdown
    /// implementation. Do not release the session or consume its reports
    /// as if ordered shutdown had completed.
    fn report_incomplete(&self, cause: ShutdownCause) {
        if let Some(alert) = cause.external_signal_alert(policy_snapshot().epoch, std::process::id()) {
            eprintln!("{}[WARN] {alert}", ktime_prefix());
        }
        eprintln!(
            "{}[ERROR] C5C5F2_MANAGED_STARTUP_EXIT result=INCOMPLETE cause={cause:?} prior_phase={:?} ready_released={} notification_present={} startup_stop_requested={}",
            ktime_prefix(), self.state.phase(), self.ready_released, self.notification.is_some(), *self.startup_stop.borrow(),
        );
        eprintln!(
            "{}[INFO] managed progress: netlink={:?} admin={:?} pam={:?} decision={:?} audit={:?} sweep={:?} evidence={:?}",
            ktime_prefix(), self.session.progress(), self.admin_control.snapshot(),
            self.pam_control.snapshot(), self.decision_monitor.snapshot(),
            self.audit_monitor.snapshot(), self.sweep_control.snapshot(), EvidenceManager::instance().progress(),
        );
    }
}

/// Called only by the explicit lab feature. The production legacy path
/// remains in main until the MPA trigger and all drain phases are integrated.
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
) -> Result<()> {
    let admin = AdminWorkerLifecycle::new(ADMIN_REPLY_TIMEOUT)?;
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
        session, admin, pam, decision, audit, sweep,
        admin_control, pam_control, decision_monitor, audit_monitor, sweep_control,
        startup: None, startup_stop, notification,
    };

    let result: Result<ShutdownCause> = async {
        tokio::try_join!(audit_started, decision_started, admin_started, pam_started, sweep_started)
            .context("managed worker startup failed before DAEMON_READY")?;
        if let Some(name) = supervisor.unexpected_worker_exit() {
            anyhow::bail!("managed worker exited before DAEMON_READY: {name}");
        }

        super::confirm_ready(&nl_tx, inherited_kernel_mode).await?;
        if let Some(name) = supervisor.unexpected_worker_exit() {
            anyhow::bail!("managed worker exited before READY release: {name}");
        }

        let mut interrupt = signal::unix::signal(signal::unix::SignalKind::interrupt())
            .context("install SIGINT listener")?;
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
            .context("install SIGTERM listener")?;

        // Same verified READY gate as normal startup. No prior PAM/Admin work.
        admin_release.send(()).map_err(|_| anyhow::anyhow!("Admin READY gate closed"))?;
        pam_release.send(()).map_err(|_| anyhow::anyhow!("PAM READY gate closed"))?;
        sweep_release.send(()).map_err(|_| anyhow::anyhow!("Sweep READY gate closed"))?;
        supervisor.startup = Some(tokio::spawn(super::startup_followup(
            nl_tx, inherited_kernel_mode, Some(startup_stop_rx),
        )));
        supervisor.ready_released = true;
        eprintln!("{}[INFO] C5C5F2_MANAGED_WORKERS_READY", ktime_prefix());

        supervisor.wait_for_exit(&mut interrupt, &mut terminate).await
    }.await;

    let cause = match result {
        Ok(cause) => cause,
        Err(error) => {
            eprintln!("{}[ERROR] managed startup/monitor: {error:#}", ktime_prefix());
            if supervisor.ready_released {
                ShutdownCause::UnexpectedWorkerExit
            } else {
                ShutdownCause::StartupFailure
            }
        }
    };
    supervisor.report_incomplete(cause);
    // C5c5f2c-f will replace this lab-only termination with the ordered
    // lifecycle. Until then the OS closes the process's resources; there
    // is deliberately no claim of durable evidence or notification save.
    // Do not let detached blocking I/O hold the lab process indefinitely.
    std::process::exit(1)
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

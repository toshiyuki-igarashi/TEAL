// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! TEAL Phase 2 step 1: non-blocking notification queues and IPC senders.
//!
//! Confirmed DENY events are aggregated in fixed five-minute windows before
//! enqueue. Recipient-role resolution and persistence are separate steps.

pub mod admin_mutation;
pub mod aggregation;
pub mod ai_event;
pub mod config;
pub mod deny_event;
pub mod ipc_client;
pub mod queue;
pub mod recovery;
mod shutdown_save;

use std::sync::{Arc, Mutex, OnceLock, Weak};
use tokio::{sync::{mpsc, watch}, task::JoinHandle};
use std::{io, time::Instant};

pub use ai_event::{AiAttackEvent, AiSubmitError};
pub use config::NotificationTransportConfig;
pub use queue::{EnqueueError, NotificationHandle, NotificationKind, NotificationStats};

use queue::NotificationCounters;

/// Global read-only entry point for future event handlers.
/// Registration is once per teald process, after policy initialization.
static GLOBAL_NOTIFIER: OnceLock<NotificationHandle> = OnceLock::new();

// Admin requests must use the *same* store as the active runtime, including
// deployments with a nondefault recovery_path. A Weak reference avoids keeping
// a stale store alive after the runtime is dropped. Never open a second store
// from an admin connection.
static ADMIN_RECOVERY_STORE: OnceLock<Mutex<Weak<recovery::RecoveryStore>>> = OnceLock::new();
static ADMIN_RETRY_CONFIG: OnceLock<Mutex<Option<NotificationTransportConfig>>> = OnceLock::new();

pub(crate) fn admin_retry_config() -> Option<NotificationTransportConfig> {
    admin_recovery_store()?;
    ADMIN_RETRY_CONFIG.get()?.lock().ok()?.clone()
}

pub(crate) fn admin_recovery_store() -> Option<Arc<recovery::RecoveryStore>> {
    let guard = ADMIN_RECOVERY_STORE.get()?.lock().ok()?;
    guard.upgrade()
}

fn publish_admin_recovery_store(
    store: &Arc<recovery::RecoveryStore>,
    config: &NotificationTransportConfig,
) {
    let lock = ADMIN_RECOVERY_STORE.get_or_init(|| Mutex::new(Weak::new()));
    let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Arc::downgrade(store);
    let config_lock = ADMIN_RETRY_CONFIG.get_or_init(|| Mutex::new(None));
    *config_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(config.clone());
}

pub fn global_handle() -> Option<&'static NotificationHandle> {
    GLOBAL_NOTIFIER.get()
}

pub fn install_global(handle: NotificationHandle) -> Result<(), NotificationHandle> {
    GLOBAL_NOTIFIER.set(handle)
}

/// The durable snapshot result is separate from worker completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotOutcome {
    Saved,
    Failed(String),
    Uncertain(String),
}

#[derive(Debug, Clone)]
pub struct NotificationShutdownReport {
    pub ai_joined: bool,
    pub deny_joined: bool,
    pub emergency_joined: bool,
    pub sweeper_joined: bool,
    pub pending: usize,
    pub pending_uncertain: usize,
    pub stats: NotificationStats,
    pub unrecoverable_deny_events: u64,
    pub snapshot: SnapshotOutcome,
    pub deadline_exceeded: bool,
}

impl NotificationShutdownReport {
    pub fn is_clean(&self) -> bool {
        self.ai_joined && self.deny_joined && self.emergency_joined && self.sweeper_joined
            && self.snapshot == SnapshotOutcome::Saved
            && !self.deadline_exceeded
            && self.stats.ai_spool_failed == 0
            && self.stats.ai_save_failed == 0 && self.stats.deny_save_failed == 0
            && self.unrecoverable_deny_events == 0
    }
}

#[derive(Debug)]
struct Workers {
    ai: JoinHandle<Vec<recovery::PendingNotification>>,
    deny: JoinHandle<Vec<recovery::PendingNotification>>,
    emergency: JoinHandle<Vec<recovery::PendingNotification>>,
    sweeper: JoinHandle<()>,
    stop: watch::Sender<bool>,
    dispatcher: Arc<aggregation::AggregationDispatcher>,
    storage: Arc<recovery::RecoveryStore>,
}

#[derive(Debug)]
enum Completion {
    Running(JoinHandle<NotificationShutdownReport>),
    Finished(Result<NotificationShutdownReport, String>),
}

/// The runtime retains the supervisor and its outcome across cancelled waits.
#[derive(Debug)]
pub struct NotificationRuntime {
    handle: NotificationHandle,
    workers: Mutex<Option<Workers>>,
    completion: tokio::sync::Mutex<Option<Completion>>,
    config: NotificationTransportConfig,
}

impl NotificationRuntime {
    pub fn handle(&self) -> NotificationHandle {
        self.handle.clone()
    }

    /// Call only after all notification producers have completed. A timeout
    /// does not cancel the supervisor or prove that blocking storage stopped.
    pub async fn shutdown_until(&self, deadline: Instant) -> io::Result<NotificationShutdownReport> {
        let mut completion = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline), self.completion.lock()
        ).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut,
            "notification shutdown wait deadline exceeded"))?;
        if completion.is_none() {
            let workers = self.workers.lock().unwrap_or_else(|e| e.into_inner())
                .take().expect("notification workers owned once");
            self.handle.stop_accepting();
            workers.stop.send_replace(true);
            *completion = Some(Completion::Running(tokio::spawn(finish_shutdown(
                workers, self.handle.clone(), self.config.clone(), deadline,
            ))));
        }
        if let Some(Completion::Running(task)) = &mut *completion {
            let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut,
                    "notification shutdown incomplete; worker or persistence may still be running"))?;
            *completion = Some(Completion::Finished(result.map_err(|e| e.to_string())));
        }
        match completion.as_ref().expect("shutdown started") {
            Completion::Finished(Ok(report)) => Ok(report.clone()),
            Completion::Finished(Err(error)) => Err(io::Error::other(error.clone())),
            Completion::Running(_) => unreachable!(),
        }
    }

    /// Compatibility entry point. A timed-out shutdown is not successful.
    pub async fn shutdown(self) -> io::Result<()> {
        let deadline = Instant::now() + self.config.shutdown_grace;
        let report = self.shutdown_until(deadline).await?;
        if report.is_clean() {
            Ok(())
        } else {
            Err(io::Error::other(format!("notification shutdown incomplete: {report:?}")))
        }
    }
}

async fn finish_shutdown(
    workers: Workers,
    handle: NotificationHandle,
    config: NotificationTransportConfig,
    deadline: Instant,
) -> NotificationShutdownReport {
    let Workers { ai, deny, emergency, sweeper, stop: _stop, dispatcher, storage } = workers;
    // All external and emergency->AI admissions are closed before signalling.
    // Join independently: a panic in one lane never skips the others.
    let (a, d, e, s) = tokio::join!(ai, deny, emergency, sweeper);
    let (ai_joined, deny_joined, emergency_joined, sweeper_joined) =
        (a.is_ok(), d.is_ok(), e.is_ok(), s.is_ok());
    let mut pending = Vec::new();
    for result in [a, d, e] {
        match result {
            Ok(jobs) => pending.extend(jobs),
            Err(error) => eprintln!("[TEAL][notify][ERROR] worker join: {error}"),
        }
    }
    if let Err(error) = s {
        eprintln!("[TEAL][notify][ERROR] sweeper join: {error}");
    }
    pending.extend(dispatcher.drain_pending_for_shutdown().into_iter()
        .map(recovery::PendingNotification::fresh));
    let (_, unrecoverable_deny_events) = dispatcher.overflow_stats();
    let pending_uncertain = pending.iter().filter(|job| job.delivery_uncertain).count();

    // After a caller deadline overrun, make a best-effort save anyway. This
    // cannot turn an incomplete shutdown into a clean one. No concurrent save
    // retry is launched after an uncertain blocking operation.
    let save_deadline = if Instant::now() >= deadline {
        tokio::time::Instant::now() + config.shutdown_grace
    } else {
        tokio::time::Instant::from_std(deadline)
    };
    let result = shutdown_save::persist_until(&config, save_deadline, || {
        let store = Arc::clone(&storage);
        let jobs = pending.clone();
        async move { store.save_pending_async(jobs).await }
    }).await;
    let snapshot = match result {
        Ok(()) => SnapshotOutcome::Saved,
        Err(error) if error.kind() == io::ErrorKind::TimedOut =>
            SnapshotOutcome::Uncertain(error.to_string()),
        Err(error) => SnapshotOutcome::Failed(error.to_string()),
    };
    let report = NotificationShutdownReport {
        ai_joined, deny_joined, emergency_joined, sweeper_joined,
        pending: pending.len(), pending_uncertain, stats: handle.stats(),
        unrecoverable_deny_events, snapshot, deadline_exceeded: Instant::now() >= deadline,
    };
    if report.is_clean() {
        eprintln!("[TEAL][notify] shutdown snapshot saved: pending={} uncertain={}", report.pending, report.pending_uncertain);
    } else {
        eprintln!("[TEAL][notify][ERROR] shutdown incomplete: {report:?}");
    }
    report
}

async fn run_emergency_writer(
    mut rx: mpsc::Receiver<teal_notify_protocol::NotificationRequest>,
    ai_tx: mpsc::Sender<teal_notify_protocol::NotificationRequest>,
    store: Arc<recovery::RecoveryStore>,
    counters: Arc<NotificationCounters>,
    mut shutdown: watch::Receiver<bool>,
    handle: NotificationHandle,
) -> Vec<recovery::PendingNotification> {
    use std::sync::atomic::Ordering;
    let mut pending = Vec::new();
    loop {
        let req = tokio::select! {
            biased;
            _ = async { if !*shutdown.borrow() { let _ = shutdown.changed().await; } } => {
                rx.close();
                // The emergency channel has a fixed capacity (64 by default).
                // Flush all queued requests to disk without blocking producers.
                while let Ok(req) = rx.try_recv() {
                    let job = recovery::PendingNotification::fresh(req);
                    match store.spool_ai_async(job.clone()).await {
                        Ok(()) => { counters.emergency_saved.fetch_add(1, Ordering::Relaxed); }
                        Err(e) => {
                            counters.ai_spool_failed.fetch_add(1, Ordering::Relaxed);
                            eprintln!("[TEAL][notify][AI][ERROR] emergency shutdown spool failed: {e}");
                            pending.push(job);
                        }
                    }
                }
                break;
            }
            message = rx.recv() => match message { Some(req) => req, None => break },
        };
        let id = req.notification_id.clone();
        if let Err(e) = store
            .spool_ai_async(recovery::PendingNotification::fresh(req.clone()))
            .await
        {
            counters.ai_spool_failed.fetch_add(1, Ordering::Relaxed);
            eprintln!("[TEAL][notify][AI][ERROR] emergency spool failed: id={id:?} error={e}");
            if handle.with_admission(|| ()).is_err() {
                pending.push(recovery::PendingNotification::fresh(req));
            }
            continue;
        }
        counters.emergency_saved.fetch_add(1, Ordering::Relaxed);
        // Requeue in-process as soon as capacity is available. On shutdown the
        // saved emergency record stays for next-start recovery.
        let placed = tokio::select! {
            biased;
            _ = async { if !*shutdown.borrow() { let _ = shutdown.changed().await; } } => false,
            result = ai_tx.reserve() => match result {
                Ok(permit) => handle.with_admission(|| permit.send(req)).is_ok(),
                Err(_) => false,
            },
        };
        if placed {
            if let Err(e) = store.clear_spooled_async(id.clone()).await {
                counters.increment_save_failed(NotificationKind::Ai);
                eprintln!(
                    "[TEAL][notify][AI][WARN] emergency cleanup uncertain: id={id:?} error={e}"
                );
            }
        }
    }
    pending
}

pub fn start(config: NotificationTransportConfig) -> Result<NotificationRuntime, &'static str> {
    start_inner(config, true)
}

// Integration tests must not replace the daemon's process-global admin store.
#[cfg(test)]
pub(crate) fn start_isolated(config: NotificationTransportConfig) -> Result<NotificationRuntime, &'static str> {
    start_inner(config, false)
}

fn start_inner(config: NotificationTransportConfig, publish_admin: bool) -> Result<NotificationRuntime, &'static str> {
    config.validate()?;
    let _ = deny_event::cached_hostname();
    let storage = recovery::RecoveryStore::open(&config).map_err(|err| {
        eprintln!("[TEAL][notify][ERROR] recovery initialization failed: {err}");
        "notification recovery initialization failed"
    })?;
    let restored = storage.restore_pending().map_err(|err| {
        eprintln!("[TEAL][notify][ERROR] recovery restoration failed: {err}");
        "notification recovery restoration failed"
    })?;
    let (ai_tx, ai_rx) = mpsc::channel(config.ai_queue_capacity);
    let (deny_tx, deny_rx) = mpsc::channel(config.deny_queue_capacity);
    let (emergency_tx, emergency_rx) = mpsc::channel(config.ai_emergency_spool_capacity);
    let counters = Arc::new(NotificationCounters::default());
    let handle = NotificationHandle::new(ai_tx.clone(), deny_tx, counters.clone())
        .with_emergency(emergency_tx);
    let (stop, stop_rx) = watch::channel(false);
    let dispatcher = Arc::new(aggregation::AggregationDispatcher::new(
        handle.clone(), aggregation::AggregationConfig::default(),
    ));
    handle.install_aggregator(&dispatcher);
    let sweeper = tokio::spawn(Arc::clone(&dispatcher).run_sweeper(stop_rx.clone()));

    let (ai_saved, deny_saved): (Vec<_>, Vec<_>) = restored.into_iter().partition(|job| {
        queue::NotificationKind::from_request(&job.request) == NotificationKind::Ai
    });
    let ai_worker = tokio::spawn(ipc_client::run_sender_managed(
        NotificationKind::Ai,
        ai_rx,
        config.clone(),
        counters.clone(),
        Some(Arc::clone(&storage)),
        Some(stop_rx.clone()),
        ai_saved,
    ));
    let deny_worker = tokio::spawn(ipc_client::run_sender_managed(
        NotificationKind::Deny,
        deny_rx,
        config.clone(),
        counters.clone(),
        Some(Arc::clone(&storage)),
        Some(stop_rx.clone()),
        deny_saved,
    ));
    let emergency_worker = tokio::spawn(run_emergency_writer(
        emergency_rx,
        ai_tx,
        Arc::clone(&storage),
        counters,
        stop_rx,
        handle.clone(),
    ));
    if publish_admin {
        publish_admin_recovery_store(&storage, &config);
    }
    Ok(NotificationRuntime {
        handle,
        workers: Mutex::new(Some(Workers {
            ai: ai_worker, deny: deny_worker, emergency: emergency_worker,
            sweeper, stop, dispatcher, storage,
        })),
        completion: tokio::sync::Mutex::new(None),
        config,
    })
}

#[cfg(test)]
mod lifecycle_tests;

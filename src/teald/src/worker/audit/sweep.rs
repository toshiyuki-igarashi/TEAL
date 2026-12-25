// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! The sweep is independent of audit admission. Keep it alive through INFO
//! drain; stop and join it afterwards, using the supervisor's shared deadline.

use crate::shutdown::worker::{AdmissionError, WorkerGate, WorkerProgress};
use crate::types::{
    sweep_ticket_audit_records, ticket_audit_capacity_skips, TICKET_AUDIT_RECORDS,
    TICKET_AUDIT_GRACE, TICKET_AUDIT_MAX_RECORDS, TICKET_AUDIT_SWEEP_INTERVAL,
};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use teal_policy_engine::util::ktime_prefix;

#[derive(Default)]
struct SweepState {
    gate: WorkerGate,
    finished: AtomicBool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketAuditSweepProgress {
    pub work: WorkerProgress,
    pub finished: bool,
}

impl TicketAuditSweepProgress {
    pub fn is_drained(self) -> bool {
        self.finished && self.work.is_drained()
    }

    pub fn is_clean(self) -> bool {
        self.is_drained() && self.work.is_clean()
    }
}

#[derive(Clone)]
pub struct TicketAuditSweepControl {
    state: Arc<SweepState>,
}

impl TicketAuditSweepControl {
    /// Close admission, not the running iteration. Call only after INFO drain.
    pub fn request_stop(&self) -> bool {
        self.state.gate.close()
    }

    pub fn snapshot(&self) -> TicketAuditSweepProgress {
        let finished = self.state.finished.load(Ordering::Acquire);
        TicketAuditSweepProgress { work: self.state.gate.snapshot(), finished }
    }
}

#[derive(Default)]
pub struct TicketAuditSweepLifecycle {
    state: Arc<SweepState>,
}

impl TicketAuditSweepLifecycle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn control(&self) -> TicketAuditSweepControl {
        TicketAuditSweepControl { state: self.state.clone() }
    }

    /// The caller retains and joins this task, even on timeout. Do not abort an
    /// admitted blocking sweep and mistake cancellation for completed cleanup.
    pub async fn run(self) -> TicketAuditSweepProgress {
        self.run_with(TICKET_AUDIT_SWEEP_INTERVAL, SweepDiagnostics::default(), sweep_once).await
    }

    async fn run_with<S, F, Fut>(self, period: Duration, state: S, tick: F)
        -> TicketAuditSweepProgress
    where
        F: FnMut(S) -> Fut,
        Fut: Future<Output = (S, bool)>,
    {
        run_ticks(Some(&self.state.gate), period, state, tick).await;
        self.state.finished.store(true, Ordering::Release);
        self.control().snapshot()
    }
}

/// Legacy entry point; orchestration remains unchanged until C5c5f2.
pub async fn ticket_audit_sweep_loop() {
    run_ticks(None, TICKET_AUDIT_SWEEP_INTERVAL, SweepDiagnostics::default(), sweep_once).await;
}

async fn run_ticks<S, F, Fut>(
    gate: Option<&WorkerGate>, period: Duration, mut state: S, mut tick: F,
) where
    F: FnMut(S) -> Fut,
    Fut: Future<Output = (S, bool)>,
{
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let permit = if let Some(gate) = gate {
            tokio::select! {
                biased;
                _ = gate.wait_closed() => break,
                _ = interval.tick() => {}
            }
            match gate.try_admit() {
                Ok(permit) => Some(permit),
                Err(AdmissionError::Closed) => break,
                Err(error) => {
                    eprintln!("{}[ERROR] Audit sweep admission failed: {:?}", ktime_prefix(), error);
                    gate.close();
                    break;
                }
            }
        } else {
            interval.tick().await;
            None
        };
        // Do not select cancellation against the admitted sweep: its blocking
        // child must finish before the lifecycle can report drained.
        let (next_state, success) = tick(state).await;
        state = next_state;
        if let Some(permit) = permit {
            if success { permit.complete(); } else { permit.fail(); }
        }
    }
}

#[derive(Default)]
struct SweepDiagnostics {
    previous_skips: u64,
    retired_total: u64,
    expiry_unconfirmed_total: u64,
    not_sent_total: u64,
    queue_timeout_total: u64,
    previous_info: [u64; 5],
}

fn info_health_counters() -> [u64; 5] {
    use crate::types::{
        INFO_PARSE_FAILED, INFO_AUDIT_QUEUE_FAILED, TICKET_INFO_METADATA_MISSING,
        INFO_PROCESS_FAILED, INFO_WRITE_FAILED,
    };
    [INFO_PARSE_FAILED.load(Ordering::Relaxed),
        INFO_AUDIT_QUEUE_FAILED.load(Ordering::Relaxed),
        TICKET_INFO_METADATA_MISSING.load(Ordering::Relaxed),
        INFO_PROCESS_FAILED.load(Ordering::Relaxed),
        INFO_WRITE_FAILED.load(Ordering::Relaxed)]
}

async fn sweep_once(mut state: SweepDiagnostics) -> (SweepDiagnostics, bool) {
    let info = info_health_counters();
    if info != state.previous_info {
        eprintln!(
            "{}[INFO] INFO_AUDIT_HEALTH parse_failed_total={} audit_queue_failed_total={} ticket_metadata_missing_total={} processing_failed_total={} write_failed_total={}",
            ktime_prefix(), info[0], info[1], info[2], info[3], info[4],
        );
        state.previous_info = info;
    }
    let success = match tokio::task::spawn_blocking(|| {
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
        let stats = sweep_ticket_audit_records(
            &TICKET_AUDIT_RECORDS, Instant::now(), wall, TICKET_AUDIT_GRACE,
        );
        (stats, TICKET_AUDIT_RECORDS.len())
    }).await {
        Ok((stats, len)) => {
            let skips = ticket_audit_capacity_skips();
            state.retired_total = state.retired_total.saturating_add(stats.retired_evicted as u64);
            state.expiry_unconfirmed_total = state.expiry_unconfirmed_total
                .saturating_add(stats.expiry_unconfirmed_evicted as u64);
            state.not_sent_total = state.not_sent_total.saturating_add(stats.not_sent_evicted as u64);
            state.queue_timeout_total = state.queue_timeout_total.saturating_add(stats.queue_timeout_evicted as u64);
            if stats.retired_evicted != 0 || stats.expiry_unconfirmed_evicted != 0
                || stats.not_sent_evicted != 0 || stats.queue_timeout_evicted != 0
                || skips != state.previous_skips
            {
                eprintln!(
                    "{}[INFO] TICKET_AUDIT_SWEEP entries={} capacity={} retired_evicted={} expiry_unconfirmed_evicted={} capacity_skipped={} not_sent_evicted={} queue_timeout_evicted={} retired_evicted_total={} expiry_unconfirmed_evicted_total={} capacity_skipped_total={} not_sent_evicted_total={} queue_timeout_evicted_total={}",
                    ktime_prefix(), len, TICKET_AUDIT_MAX_RECORDS,
                    stats.retired_evicted, stats.expiry_unconfirmed_evicted,
                    skips.saturating_sub(state.previous_skips), stats.not_sent_evicted,
                    stats.queue_timeout_evicted, state.retired_total,
                    state.expiry_unconfirmed_total, skips, state.not_sent_total, state.queue_timeout_total,
                );
            }
            state.previous_skips = skips;
            true
        }
        Err(e) => {
            eprintln!("{}[WARN] TICKET_AUDIT_SWEEP failed: {}", ktime_prefix(), e);
            false
        },
    };
    (state, success)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;
    use tokio::time::{timeout, timeout_at};

    const TIMEOUT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn c5c5d3_sweep_stop_before_first_tick() {
        let lifecycle = TicketAuditSweepLifecycle::new();
        let control = lifecycle.control();
        assert!(control.request_stop());
        assert!(!control.request_stop());
        assert!(!control.snapshot().is_drained());
        let report = lifecycle.run_with(Duration::from_secs(60), (), |_| async {
            panic!("no tick may start after stop");
            #[allow(unreachable_code)]
            ((), true)
        }).await;
        assert_eq!(report.work.admitted, 0);
        assert!(report.is_clean());
    }

    #[tokio::test]
    async fn c5c5d3_sweep_deadline_does_not_cancel_admitted_iteration() {
        let lifecycle = TicketAuditSweepLifecycle::new();
        let control = lifecycle.control();
        let (entered, started) = oneshot::channel();
        let (release, blocked) = oneshot::channel();
        let mut inputs = Some((entered, blocked));
        let mut task = tokio::spawn(lifecycle.run_with(Duration::from_secs(60), (), move |_| {
            let (entered, blocked) = inputs.take().expect("no second tick");
            async move {
                // Exercise a real blocking child, not merely an async sleep.
                let joined = tokio::task::spawn_blocking(move || {
                    entered.send(()).unwrap();
                    blocked.blocking_recv().unwrap();
                }).await;
                ((), joined.is_ok())
            }
        }));
        timeout(TIMEOUT, started).await.unwrap().unwrap();
        assert!(control.request_stop());
        assert_eq!(control.snapshot().work.in_flight(), 1);
        assert!(!control.snapshot().is_drained());
        // The supervisor's absolute deadline expires, retaining the owner.
        let expired = tokio::time::Instant::now();
        assert!(timeout_at(expired, &mut task).await.is_err());
        assert!(!control.snapshot().finished);
        assert!(!task.is_finished());
        release.send(()).unwrap();
        let report = timeout(TIMEOUT, task).await.unwrap().unwrap();
        assert_eq!(report.work.completed, 1);
        assert_eq!(report.work.admitted, 1);
        assert!(report.is_clean());
        assert_eq!(control.snapshot(), report);
        // A supervisor must still retain the earlier deadline failure.
    }

    #[tokio::test]
    async fn c5c5d3_sweep_blocking_failure_is_not_clean() {
        let lifecycle = TicketAuditSweepLifecycle::new();
        let control = lifecycle.control();
        let stop = control.clone();
        let report = timeout(TIMEOUT, lifecycle.run_with(Duration::from_secs(60), (), move |_| {
            let stop = stop.clone();
            async move {
                let joined = tokio::task::spawn_blocking(|| panic!("injected sweep failure")).await;
                stop.request_stop();
                ((), joined.is_ok())
            }
        })).await.unwrap();
        assert!(report.is_drained());
        assert!(!report.is_clean());
        assert_eq!(report.work.failed, 1);
        assert_eq!(report.work.admitted, 1);
    }
}

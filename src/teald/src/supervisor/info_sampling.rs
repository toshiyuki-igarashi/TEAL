// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! Optional diagnostics polled in the existing Supervisor, not a task.
//! Dropping the slot cancels the caller's wait; TX still owns any admitted
//! envelope and applies its existing bounded query/shutdown accounting.

use std::future::{pending, Future};
use std::pin::Pin;
use std::time::{Duration, Instant};
use teald::netlink::info_health::{InfoHistory, SamplingStatus};
use teald::netlink::info_status::KernelInfoStatus;
use teald::netlink::session::{SessionPhase, SessionProgress};
use teald::netlink::NlWriter;
use teal_policy_engine::util::ktime_prefix;

pub(super) const INTERVAL: Duration = teald::netlink::info_health::INFO_SAMPLE_INTERVAL;
pub(super) type QueryResult = (Instant, Result<KernelInfoStatus, String>);
pub(super) type Query<'a> = Pin<Box<dyn Future<Output = QueryResult> + Send + 'a>>;

pub(super) fn query(writer: &NlWriter) -> Query<'_> {
    Box::pin(async move {
        let started = Instant::now();
        let result = writer.info_status().await.map_err(|error| format!("{error:#}"));
        (started, result)
    })
}

/// Losing a select race drops this borrow, not the owned query future.
/// Never await a missing slot or recreate an in-flight transaction.
pub(super) async fn poll_query(slot: &mut Option<Query<'_>>) -> QueryResult {
    match slot.as_mut() {
        Some(query) => query.as_mut().await,
        None => pending().await,
    }
}

/// Best effort: the existing FIFO TX queue is not a priority scheduler.
/// Required work may arrive after this observation; the optional query
/// still has the C5e4a deadline and cannot wait for queue capacity.
pub(super) fn can_sample(progress: SessionProgress, transition: bool) -> bool {
    progress.phase == SessionPhase::Running
        && !progress.unexpected_exit
        && !progress.deadline_exceeded
        && !progress.tx.work.closed
        && !progress.tx.worker_failed
        && !progress.tx.deadline_expired
        && progress.tx.work.in_flight() == 0
        && !transition
}

/// Lifecycle observability without logging every 10-second sample.
/// Detailed operational statistics / anomaly notifications are C5e4c2/c3.
pub(super) fn log_change(history: &InfoHistory, previous: SamplingStatus) {
    let current = history.status;
    match current {
        SamplingStatus::Baseline | SamplingStatus::Rebased(_) => {
            if let Some(k) = history.last_valid.as_ref().and_then(|s| s.kernel.as_ref().ok()) {
                eprintln!("{}[INFO] INFO_HEALTH_BASELINE status={current:?} epoch={} generation={} rx_portid={}",
                    ktime_prefix(), k.epoch, k.generation, k.rx_portid);
            }
        }
        SamplingStatus::Interval => {
            if let Some(d) = history.interval {
                if previous != current || d.start_epoch != d.end_epoch {
                    eprintln!("{}[INFO] INFO_HEALTH_INTERVAL start_epoch={} end_epoch={} generation={} consumed_sent={} consumed_rx={} consumed_written={} expired_sent={} expired_rx={} expired_written={} mismatch_sent={} mismatch_rx={} mismatch_written={}",
                        ktime_prefix(), d.start_epoch, d.end_epoch, d.generation,
                        d.ticket_consumed.kernel.sent_ok, d.ticket_consumed.rx.observed, d.ticket_consumed.evidence.written,
                        d.ticket_expired.kernel.sent_ok, d.ticket_expired.rx.observed, d.ticket_expired.evidence.written,
                        d.epoch_mismatch.kernel.sent_ok, d.epoch_mismatch.rx.observed, d.epoch_mismatch.evidence.written);
                }
            }
        }
        SamplingStatus::Unavailable(reason) if previous != current => {
            let error = history.last_attempt.as_ref().and_then(|s| {
                s.kernel.as_ref().err().or_else(|| s.evidence.as_ref().err())
            });
            eprintln!("{}[WARN] INFO_HEALTH_UNAVAILABLE reason={reason:?} detail={error:?} retained_valid={}",
                ktime_prefix(), history.last_valid.is_some());
        }
        SamplingStatus::SkippedBusy if previous != current => {
            eprintln!("{}[INFO] INFO_HEALTH_SKIPPED reason=tx_busy_or_transition retained_valid={}",
                ktime_prefix(), history.last_valid.is_some());
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[test]
    fn c5e4c1_sample_only_idle_running_transport() {
        let mut progress = SessionProgress {
            phase: SessionPhase::Running,
            deadline: None,
            rx: Default::default(),
            tx: Default::default(),
            rx_joined_ok: None,
            tx_joined_ok: None,
            producers_drained: false,
            deadline_exceeded: false,
            unexpected_exit: false,
        };
        assert!(can_sample(progress, false));
        assert!(!can_sample(progress, true));
        progress.tx.work.admitted = 1;
        assert!(!can_sample(progress, false));
        progress.tx.work.completed = 1;
        assert!(can_sample(progress, false));
        progress.tx.work.closed = true;
        assert!(!can_sample(progress, false));
        progress.tx.work.closed = false;
        progress.phase = SessionPhase::DrainingProducers;
        assert!(!can_sample(progress, false));
        progress.phase = SessionPhase::Running;
        progress.unexpected_exit = true;
        assert!(!can_sample(progress, false));
    }

    #[tokio::test]
    async fn c5e4c1_monitor_tick_does_not_drop_inflight_query() {
        let (tx, rx) = oneshot::channel::<()>();
        let mut slot: Option<Query<'_>> = Some(Box::pin(async move {
            rx.await.unwrap();
            (Instant::now(), Err("fixture".into()))
        }));
        // A competing monitor branch can win after the query has been polled.
        // The slot must retain the same receiver for the next select.
        tokio::select! {
            _ = poll_query(&mut slot) => panic!("query completed prematurely"),
            _ = tokio::task::yield_now() => {}
        }
        assert!(!tx.is_closed());
        tx.send(()).unwrap();
        assert_eq!(poll_query(&mut slot).await.1.unwrap_err(), "fixture");
        drop(slot.take());
        assert!(slot.is_none());
    }

    #[tokio::test]
    async fn c5e4c1_shutdown_drops_inflight_query_without_detaching_task() {
        let (tx, rx) = oneshot::channel::<()>();
        let mut slot: Option<Query<'_>> = Some(Box::pin(async move {
            let _ = rx.await;
            (Instant::now(), Err("fixture".into()))
        }));
        tokio::select! {
            _ = poll_query(&mut slot) => panic!("query completed prematurely"),
            _ = tokio::task::yield_now() => {}
        }
        drop(slot);
        assert!(tx.is_closed());
    }
}

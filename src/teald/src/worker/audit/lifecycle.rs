// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5d2: independently drain the three managed audit inputs.
//! Upstream producers own admission closure. EOF, not queue length or a
//! shutdown signal, closes each consumer gate. C5c5d3 propagates required
//! handoff results and separates skips from queue admission and failures.
//! This is not disk persistence or notification delivery.

use super::{handle_audit_req, handle_internal_event, handle_kernel_info_tracked, suppress_drain_request, AuditOutcome};
use super::info::InfoAuditTracker;
use super::{InfoAuditCorrelation, InfoAuditProgress};
use crate::netlink::{NlWriter, TealNetlinkMessage};
use crate::shutdown::worker::{WorkerGate, WorkerProgress};
use crate::types::{is_drain, InternalEvent, INFO_PROCESS_FAILED};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

// Bound outstanding handler tasks per lane independently. This is a
// managed-path initial limit, to be measured during regression testing.
const MAX_LANE_TASKS: usize = 64;

/// Counts of joined, explicitly returned handler outcomes. During runtime
/// they can lag WorkerGate counters until the JoinSet is reaped. At a
/// drained boundary all returned outcomes have been collected. Panics
/// and cancelled work remain in WorkerProgress and child_join_failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditOutcomeCounts {
    pub evidence_queued: u64,
    pub notification_submitted: u64,
    pub notification_failed: u64,
    pub drain_skipped: u64,
    pub epoch_skipped: u64,
    pub evidence_failed: u64,
    pub enrichment_failed: u64,
    pub unexpected_message: u64,
    pub test_hook_failed: u64,
}

impl AuditOutcomeCounts {
    fn record(&mut self, outcome: AuditOutcome) {
        let counter = match outcome {
            AuditOutcome::EvidenceQueued => &mut self.evidence_queued,
            AuditOutcome::NotificationSubmitted | AuditOutcome::NotificationFailed => {
                // The audit record was queued even if subsequent notification failed.
                self.evidence_queued = self.evidence_queued.saturating_add(1);
                if outcome == AuditOutcome::NotificationSubmitted {
                    &mut self.notification_submitted
                } else {
                    &mut self.notification_failed
                }
            }
            AuditOutcome::DrainSkipped => &mut self.drain_skipped,
            AuditOutcome::EpochSkipped => &mut self.epoch_skipped,
            AuditOutcome::EvidenceFailed => &mut self.evidence_failed,
            AuditOutcome::EnrichmentFailed => &mut self.enrichment_failed,
            AuditOutcome::UnexpectedMessage => &mut self.unexpected_message,
            AuditOutcome::TestHookFailed => &mut self.test_hook_failed,
        };
        *counter = (*counter).saturating_add(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLaneProgress {
    pub work: WorkerProgress,
    pub outcomes: AuditOutcomeCounts,
    pub children_joined: bool,
    pub child_join_failed: bool,
}

impl AuditLaneProgress {
    /// All accepted local work is terminal and every handler join has
    /// returned. Can be true after failure; does not prove upstream success.
    pub fn is_drained(self) -> bool {
        self.children_joined && self.work.is_drained()
    }

    /// Required local handoffs succeeded or were intentionally skipped.
    /// Not proof of persistence, upstream completeness or notification delivery.
    pub fn handlers_finished_without_known_failure(self) -> bool {
        self.is_drained() && self.work.is_clean() && !self.child_join_failed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditWorkerProgress {
    pub requests: AuditLaneProgress,
    pub info: AuditLaneProgress,
    /// Subtype refinement, coherent by itself; may lag the lane counters
    /// while handlers are running. Compare after all children join.
    pub info_counts: InfoAuditProgress,
    pub internal: AuditLaneProgress,
}

impl AuditWorkerProgress {
    /// Only the REQ lane can produce TX. The supervisor must also finish
    /// other TX producers and inspect upstream RX and lane failures.
    pub fn request_producer_drained(self) -> bool {
        self.requests.is_drained()
    }

    /// The supervisor must additionally join the parent worker, inspect
    /// upstream failures and apply its shared absolute shutdown deadline.
    pub fn all_drained(self) -> bool {
        self.requests.is_drained() && self.info.is_drained() && self.internal.is_drained()
    }
}

#[derive(Default)]
struct Lane {
    gate: WorkerGate,
    children_joined: AtomicBool,
    child_join_failed: AtomicBool,
    outcomes: Mutex<AuditOutcomeCounts>,
}

impl Lane {
    fn snapshot(&self) -> AuditLaneProgress {
        // Acquire completion before reading the terminal gate counters.
        let children_joined = self.children_joined.load(Ordering::Acquire);
        AuditLaneProgress {
            work: self.gate.snapshot(),
            outcomes: *self.outcomes.lock().unwrap(),
            children_joined,
            child_join_failed: self.child_join_failed.load(Ordering::Acquire),
        }
    }

    fn record_join(&self, joined: Result<AuditOutcome, tokio::task::JoinError>) {
        match joined {
            Ok(outcome) => self.outcomes.lock().unwrap().record(outcome),
            Err(error) => {
                self.child_join_failed.store(true, Ordering::Release);
                eprintln!("[ERROR] Audit handler join failed: {error}");
            }
        }
    }
}

#[derive(Default)]
struct Lanes {
    requests: Lane,
    info: Lane,
    info_counts: InfoAuditTracker,
    internal: Lane,
}

/// Read-only progress, including after cancellation of the parent worker.
#[derive(Clone)]
pub struct AuditWorkerMonitor {
    lanes: Arc<Lanes>,
}

impl AuditWorkerMonitor {
    pub fn snapshot(&self) -> AuditWorkerProgress {
        AuditWorkerProgress {
            requests: self.lanes.requests.snapshot(),
            info: self.lanes.info.snapshot(),
            info_counts: self.lanes.info_counts.snapshot(),
            internal: self.lanes.internal.snapshot(),
        }
    }
}

/// Consumed once by the managed Audit Worker. All lane loops are owned by
/// the parent future, and each owns its children through a JoinSet.
#[derive(Default)]
pub struct AuditWorkerLifecycle {
    lanes: Arc<Lanes>,
}

impl AuditWorkerLifecycle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn monitor(&self) -> AuditWorkerMonitor {
        AuditWorkerMonitor { lanes: self.lanes.clone() }
    }

    pub async fn run(
        self,
        requests: mpsc::Receiver<TealNetlinkMessage>,
        info: mpsc::Receiver<TealNetlinkMessage>,
        internal: mpsc::Receiver<InternalEvent>,
        nl_tx: NlWriter,
    ) -> AuditWorkerProgress {
        self.run_with_handlers(requests, info, internal, move |message| {
                let writer = nl_tx.clone();
                // Preserve the existing DRAIN admission check at dequeue.
                let suppressed = suppress_drain_request(&message, is_drain());
                async move {
                    match message {
                        TealNetlinkMessage::Req(req) => {
                            if suppressed {
                                AuditOutcome::DrainSkipped
                            } else {
                                handle_audit_req(*req, writer).await
                            }
                        }
                        TealNetlinkMessage::Info(_) | TealNetlinkMessage::RimReq(_) => {
                            eprintln!("[ERROR] unexpected message on Audit REQ lane");
                            AuditOutcome::UnexpectedMessage
                        }
                    }
                }
            },
            |message, correlation| async move {
                match message {
                    TealNetlinkMessage::Info(info) => {
                        if let Err(error) = handle_kernel_info_tracked(info, correlation).await {
                            INFO_PROCESS_FAILED.fetch_add(1, Ordering::Relaxed);
                            eprintln!("[ERROR] Info processing failed: {error}");
                            AuditOutcome::EvidenceFailed
                        } else {
                            AuditOutcome::EvidenceQueued
                        }
                    }
                    TealNetlinkMessage::Req(_) | TealNetlinkMessage::RimReq(_) => {
                        eprintln!("[ERROR] REQ on Audit INFO lane");
                        AuditOutcome::UnexpectedMessage
                    }
                }
            },
            |event| async move { handle_internal_event(event).await },
        ).await
    }

    // The same lane ownership and completion boundaries are exercised by the
    // isolated transport fixtures. Production supplies the normal handlers.
    pub(crate) async fn run_with_handlers<R, I, E, RF, IF, EF>(
        self,
        requests: mpsc::Receiver<TealNetlinkMessage>,
        info: mpsc::Receiver<TealNetlinkMessage>,
        internal: mpsc::Receiver<InternalEvent>,
        request_handler: R,
        mut info_handler: I,
        internal_handler: E,
    ) -> AuditWorkerProgress
    where
        R: FnMut(TealNetlinkMessage) -> RF,
        I: FnMut(TealNetlinkMessage, Option<InfoAuditCorrelation>) -> IF,
        E: FnMut(InternalEvent) -> EF,
        RF: Future<Output = AuditOutcome> + Send + 'static,
        IF: Future<Output = AuditOutcome> + Send + 'static,
        EF: Future<Output = AuditOutcome> + Send + 'static,
    {
        let monitor = self.monitor();
        tokio::join!(
            drain_lane(&self.lanes.requests, requests, MAX_LANE_TASKS, request_handler),
            drain_lane(&self.lanes.info, info, MAX_LANE_TASKS, |message| {
                let mut work = self.lanes.info_counts.admit(&message);
                let correlation = work.as_mut().and_then(|w| w.take_correlation());
                let future = info_handler(message, correlation);
                async move {
                    let outcome = future.await;
                    if let Some(work) = work {
                        work.finish(outcome);
                    }
                    outcome
                }
            }),
            drain_lane(&self.lanes.internal, internal, MAX_LANE_TASKS, internal_handler),
        );
        monitor.snapshot()
    }
}

/// Join completed children during normal operation as well as at EOF.
/// Do not close a receiver while upstream may still hold accepted work.
/// Bound task creation rather than turning a bounded input queue into an
/// unbounded collection of detached tasks.
async fn drain_lane<T, F, Fut>(
    lane: &Lane,
    mut receiver: mpsc::Receiver<T>,
    limit: usize,
    mut process: F,
) where
    T: Send + 'static,
    F: FnMut(T) -> Fut,
    Fut: Future<Output = AuditOutcome> + Send + 'static,
{
    assert!(limit > 0);
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            message = receiver.recv(), if children.len() < limit => {
                let Some(message) = message else {
                    lane.gate.close();
                    break;
                };
                let permit = match lane.gate.try_admit() {
                    Ok(permit) => Some(permit),
                    Err(error) => {
                        // Do not discard a dequeued event because accounting
                        // exhausted its counter. The gate retains the error.
                        eprintln!("[ERROR] Audit work accounting failed: {error:?}");
                        None
                    }
                };
                let future = process(message);
                children.spawn(async move {
                    let outcome = future.await;
                    if let Some(permit) = permit {
                        if outcome.is_success() {
                            permit.complete();
                        } else {
                            permit.fail();
                        }
                    }
                    outcome
                });
            }
            joined = children.join_next(), if !children.is_empty() => {
                if let Some(result) = joined {
                    lane.record_join(result);
                }
            }
        }
    }
    while let Some(result) = children.join_next().await {
        lane.record_join(result);
    }
    // Drop the REQ producer closure (including NlWriter) before publishing
    // completion. No handler or further TX production may follow.
    drop(process);
    lane.children_joined.store(true, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{ticket_transition_test_writer, TealInfo, TealReq, TicketInfo};
    use std::time::Duration;
    use tokio::sync::{oneshot, Semaphore};
    use tokio::time::timeout;

    const TIMEOUT: Duration = Duration::from_secs(5);

    async fn until(mut condition: impl FnMut() -> bool) {
        timeout(TIMEOUT, async {
            while !condition() {
                tokio::task::yield_now().await;
            }
        }).await.expect("audit lifecycle condition timed out");
    }

    #[tokio::test]
    async fn c5c5d3_outcomes_distinguish_handoff_skip_and_notification_failure() {
        let lane = Lane::default();
        let (sender, receiver) = mpsc::channel(9);
        for outcome in [
            AuditOutcome::EvidenceQueued, AuditOutcome::NotificationSubmitted,
            AuditOutcome::NotificationFailed, AuditOutcome::DrainSkipped,
            AuditOutcome::EpochSkipped, AuditOutcome::EvidenceFailed,
            AuditOutcome::EnrichmentFailed, AuditOutcome::UnexpectedMessage,
            AuditOutcome::TestHookFailed,
        ] {
            sender.send(outcome).await.unwrap();
        }
        drop(sender);
        timeout(TIMEOUT, drain_lane(&lane, receiver, 2, |outcome| async move { outcome }))
            .await.unwrap();
        let report = lane.snapshot();
        assert!(report.is_drained());
        assert!(!report.handlers_finished_without_known_failure());
        assert_eq!(report.work.admitted, 9);
        assert_eq!(report.work.completed, 4);
        assert_eq!(report.work.failed, 5);
        assert_eq!(report.work.abandoned, 0);
        assert_eq!(report.outcomes, AuditOutcomeCounts {
            evidence_queued: 3, notification_submitted: 1, notification_failed: 1,
            drain_skipped: 1, epoch_skipped: 1, evidence_failed: 1,
            enrichment_failed: 1, unexpected_message: 1, test_hook_failed: 1,
        });
    }

    #[tokio::test]
    async fn c5c5d2_managed_req_eof_does_not_close_info_or_internal() {
        let lifecycle = AuditWorkerLifecycle::new();
        let monitor = lifecycle.monitor();
        let (writer, mut tx_output) = ticket_transition_test_writer(7);
        let (req_tx, req_rx) = mpsc::channel(1);
        let (info_tx, info_rx) = mpsc::channel(1);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        let task = tokio::spawn(lifecycle.run(req_rx, info_rx, internal_rx, writer));

        assert!(!monitor.snapshot().request_producer_drained());
        drop(req_tx);
        until(|| monitor.snapshot().request_producer_drained()).await;
        let progress = monitor.snapshot();
        assert!(progress.requests.handlers_finished_without_known_failure());
        assert!(!progress.info.work.closed && !progress.internal.work.closed);
        assert!(!progress.all_drained());
        assert!(!task.is_finished());
        // The actual REQ producer closure no longer retains its writer.
        assert!(matches!(timeout(TIMEOUT, tx_output.recv()).await.unwrap(), None));

        drop(info_tx);
        until(|| monitor.snapshot().info.is_drained()).await;
        assert!(!monitor.snapshot().internal.work.closed);
        drop(internal_tx);
        let final_report = timeout(TIMEOUT, task).await.unwrap().unwrap();
        assert!(final_report.all_drained());
        assert_eq!(monitor.snapshot(), final_report);
    }

    #[tokio::test]
    async fn c6a3b2b_rim_on_wrong_audit_lanes_is_failed_without_tx() {
        use crate::netlink::rim::{test_rim_request, RimRole};
        let lifecycle = AuditWorkerLifecycle::new();
        let (writer, mut tx_output) = ticket_transition_test_writer(9);
        let (req_tx, req_rx) = mpsc::channel(1);
        let (info_tx, info_rx) = mpsc::channel(1);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        req_tx.send(TealNetlinkMessage::RimReq(Box::new(test_rim_request(RimRole::Admin))))
            .await.unwrap();
        info_tx.send(TealNetlinkMessage::RimReq(Box::new(test_rim_request(RimRole::Pam))))
            .await.unwrap();
        drop((req_tx, info_tx, internal_tx));
        let report = timeout(TIMEOUT, lifecycle.run(req_rx, info_rx, internal_rx, writer))
            .await.unwrap();
        assert!(report.all_drained());
        assert_eq!(report.requests.work.failed, 1);
        assert_eq!(report.info.work.failed, 1);
        assert_eq!(report.info_counts.unexpected_message, 1);
        assert!(timeout(TIMEOUT, tx_output.recv()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn c5c5d2_wrong_lane_is_failed_and_no_tx_is_generated() {
        let lifecycle = AuditWorkerLifecycle::new();
        let (writer, mut tx_output) = ticket_transition_test_writer(7);
        let (req_tx, req_rx) = mpsc::channel(1);
        let (info_tx, info_rx) = mpsc::channel(1);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        req_tx.send(TealNetlinkMessage::Info(TealInfo::TicketConsumed(
            TicketInfo::default(),
        ))).await.unwrap();
        info_tx.send(TealNetlinkMessage::Req(Box::new(TealReq::default()))).await.unwrap();
        drop((req_tx, info_tx, internal_tx));
        let report = timeout(TIMEOUT, lifecycle.run(req_rx, info_rx, internal_rx, writer))
            .await.unwrap();
        assert!(report.all_drained());
        assert_eq!(report.requests.work.failed, 1);
        assert_eq!(report.info.work.failed, 1);
        assert_eq!(report.info.outcomes.unexpected_message, 1);
        assert_eq!(report.info_counts.unexpected_message, 1);
        assert_eq!(report.info_counts.ticket_consumed.admitted, 0);
        assert_eq!(report.requests.outcomes.unexpected_message, 1);
        assert!(!report.requests.handlers_finished_without_known_failure());
        assert!(!report.info.handlers_finished_without_known_failure());
        assert!(timeout(TIMEOUT, tx_output.recv()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn c5e3b_actual_ticket_correlation_and_evidence_backpressure() {
        use crate::evidence::EvidenceManager;
        use crate::types::{ticket_audit_key, TicketAuditMetadata, TicketAuditRecord, TicketAuditStore};
        use crate::worker::audit::{shutdown_test_support as fixture, InfoAuditCounts};

        let store = Arc::new(TicketAuditStore::new());
        let id = "T-000000042";
        store.insert(ticket_audit_key(15, id), TicketAuditRecord::new(TicketAuditMetadata {
            epoch: 15, ticket_id: id.into(), object: "/epoch-15".into(), ..Default::default()
        }));
        let (manager, mut evidence) = EvidenceManager::isolated_test_manager(1);
        let manager = Arc::new(manager);
        let lifecycle = AuditWorkerLifecycle::new();
        let monitor = lifecycle.monitor();
        let (req_tx, req_rx) = mpsc::channel(1);
        let (info_tx, info_rx) = mpsc::channel(1);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        drop((req_tx, internal_tx));
        let task = tokio::spawn(lifecycle.run_with_handlers(
            req_rx, info_rx, internal_rx,
            |_| std::future::ready(AuditOutcome::UnexpectedMessage),
            move |message, correlation| {
                let (store, manager) = (store.clone(), manager.clone());
                async move { fixture::observe_info(message, &store, &manager, correlation).await }
            },
            |_| std::future::ready(AuditOutcome::UnexpectedMessage),
        ));
        let ticket = |epoch| TicketInfo {
            epoch, ticket_id: 42, uses_left: 1,
            event_time_ns: 1_765_000_000_123_456_789, ..Default::default()
        };
        info_tx.send(TealNetlinkMessage::Info(TealInfo::TicketConsumed(ticket(15))))
            .await.unwrap();
        until(|| monitor.snapshot().info_counts.ticket_consumed.evidence_queued == 1).await;
        // Same ID, different Epoch: missing metadata, NOT a failed handoff.
        info_tx.send(TealNetlinkMessage::Info(TealInfo::TicketConsumed(ticket(16))))
            .await.unwrap();
        until(|| monitor.snapshot().info_counts.ticket_consumed.correlation_missing == 1).await;
        let blocked = monitor.snapshot().info_counts.ticket_consumed;
        assert_eq!(blocked.admitted, 2);
        assert_eq!(blocked.correlation_matched, 1);
        assert_eq!(blocked.evidence_queued, 1);
        assert_eq!(blocked.failed, 0);

        let first = timeout(TIMEOUT, evidence.recv()).await.unwrap().unwrap();
        assert_eq!(first.epoch, 15);
        assert_eq!(serde_json::to_value(first).unwrap()["ticket_context"]["correlation_status"], "matched");
        let second = timeout(TIMEOUT, evidence.recv()).await.unwrap().unwrap();
        assert_eq!(second.epoch, 16);
        assert_eq!(serde_json::to_value(second).unwrap()["ticket_context"]["correlation_status"], "metadata_missing");
        drop(evidence);
        // Metadata match still counts when the downstream channel is closed.
        info_tx.send(TealNetlinkMessage::Info(TealInfo::TicketExpired(ticket(15))))
            .await.unwrap();
        drop(info_tx);
        let report = timeout(TIMEOUT, task).await.unwrap().unwrap();
        assert!(report.all_drained());
        assert_eq!(report.info.work.admitted, 3);
        assert_eq!(report.info.work.completed, 2);
        assert_eq!(report.info.work.failed, 1);
        assert_eq!(report.info.outcomes.evidence_queued, 2);
        assert_eq!(report.info_counts.ticket_consumed, InfoAuditCounts {
            admitted: 2, correlation_matched: 1, correlation_missing: 1,
            evidence_queued: 2, ..Default::default()
        });
        assert_eq!(report.info_counts.ticket_expired, InfoAuditCounts {
            admitted: 1, correlation_matched: 1, failed: 1, ..Default::default()
        });
        assert_eq!(report.info_counts.epoch_mismatch, InfoAuditCounts::default());
    }

    #[tokio::test]
    async fn c5e3b_handler_panic_and_parent_abort_keep_info_subtypes() {
        let lifecycle = AuditWorkerLifecycle::new();
        let monitor = lifecycle.monitor();
        let (req_tx, req_rx) = mpsc::channel(1);
        let (info_tx, info_rx) = mpsc::channel(2);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        drop((req_tx, internal_tx));
        info_tx.send(TealNetlinkMessage::Info(TealInfo::TicketExpired(TicketInfo::default())))
            .await.unwrap();
        info_tx.send(TealNetlinkMessage::Info(TealInfo::TicketConsumed(TicketInfo::default())))
            .await.unwrap();
        drop(info_tx);
        let task = tokio::spawn(lifecycle.run_with_handlers(
            req_rx, info_rx, internal_rx, |_| std::future::ready(AuditOutcome::UnexpectedMessage),
            |message, correlation| async move {
                match message {
                    TealNetlinkMessage::Info(TealInfo::TicketExpired(_)) => panic!("injected INFO panic"),
                    _ => {
                        correlation.unwrap().record(true);
                        std::future::pending::<AuditOutcome>().await
                    }
                }
            },
            |_| std::future::ready(AuditOutcome::UnexpectedMessage),
        ));
        until(|| {
            let p = monitor.snapshot();
            p.info.child_join_failed && p.info_counts.ticket_consumed.correlation_matched == 1
        }).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        until(|| {
            let p = monitor.snapshot();
            p.info.work.abandoned == 2 && p.info_counts.ticket_consumed.abandoned == 1
        }).await;
        let report = monitor.snapshot();
        assert_eq!(report.info_counts.ticket_expired.abandoned, 1);
        assert_eq!(report.info_counts.ticket_consumed.correlation_matched, 1);
        assert_eq!(report.info_counts.ticket_consumed.evidence_queued, 0);
        assert!(!report.info.children_joined);
    }

    #[tokio::test]
    async fn c5c5d2_preserves_reserved_input_and_waits_for_blocked_handoff() {
        let lane = Arc::new(Lane::default());
        let (sender, receiver) = mpsc::channel::<u32>(2);
        // EOF cannot be inferred from an empty queue or loss of other senders.
        let reservation = sender.reserve_owned().await.unwrap();
        let (out, mut output) = mpsc::channel(1);
        out.send(0).await.unwrap();
        let worker_lane = lane.clone();
        let task = tokio::spawn(async move {
            drain_lane(&worker_lane, receiver, 2, move |event| {
                let out = out.clone();
                async move { if out.send(event).await.is_ok() { AuditOutcome::EvidenceQueued } else { AuditOutcome::EvidenceFailed } }
            }).await;
        });
        assert!(!lane.snapshot().is_drained());
        let sender = reservation.send(42);
        drop(sender);
        until(|| lane.snapshot().work.closed).await;
        assert_eq!(lane.snapshot().work.in_flight(), 1);
        assert!(!lane.snapshot().is_drained());
        assert_eq!(output.recv().await, Some(0));
        assert_eq!(timeout(TIMEOUT, output.recv()).await.unwrap(), Some(42));
        timeout(TIMEOUT, task).await.unwrap().unwrap();
        assert!(lane.snapshot().handlers_finished_without_known_failure());
        assert_eq!(lane.snapshot().work.completed, 1);
    }

    #[tokio::test]
    async fn c5c5d2_independent_lane_progress_with_bounded_tasks() {
        let lanes = Arc::new(Lanes::default());
        let (rq, req_rx) = mpsc::channel::<u32>(4);
        let (iq, info_rx) = mpsc::channel::<u32>(1);
        let gate = Arc::new(Semaphore::new(0));
        for n in 0..4 {
            rq.send(n).await.unwrap();
        }
        drop(rq);
        let (done, mut observed) = mpsc::channel(1);
        let worker_lanes = lanes.clone();
        let release = gate.clone();
        let task = tokio::spawn(async move {
            tokio::join!(
                drain_lane(&worker_lanes.requests, req_rx, 2, move |_| {
                    let release = release.clone();
                    async move {
                        release.acquire().await.unwrap().forget();
                        AuditOutcome::EvidenceQueued
                    }
                }),
                drain_lane(&worker_lanes.info, info_rx, 1, move |event| {
                    let done = done.clone();
                    async move { if done.send(event).await.is_ok() { AuditOutcome::EvidenceQueued } else { AuditOutcome::EvidenceFailed } }
                }),
            );
        });
        until(|| lanes.requests.snapshot().work.in_flight() == 2).await;
        assert_eq!(lanes.requests.snapshot().work.admitted, 2);
        iq.send(99).await.unwrap();
        assert_eq!(timeout(TIMEOUT, observed.recv()).await.unwrap(), Some(99));
        assert!(!lanes.requests.snapshot().is_drained());
        gate.add_permits(4);
        until(|| lanes.requests.snapshot().is_drained()).await;
        assert_eq!(lanes.requests.snapshot().work.completed, 4);
        assert!(!lanes.info.snapshot().work.closed);
        drop(iq);
        timeout(TIMEOUT, task).await.unwrap().unwrap();
        assert!(lanes.info.snapshot().handlers_finished_without_known_failure());
    }

    #[tokio::test]
    async fn c5c5d2_failed_and_panicking_handlers_do_not_discard_remaining_events() {
        let lane = Lane::default();
        let (sender, receiver) = mpsc::channel(3);
        for n in 0..3 {
            sender.send(n).await.unwrap();
        }
        drop(sender);
        timeout(TIMEOUT, drain_lane(&lane, receiver, 2, |n| async move {
            match n {
                0 => AuditOutcome::EvidenceFailed,
                1 => panic!("injected handler panic"),
                _ => AuditOutcome::EvidenceQueued,
            }
        })).await.unwrap();
        let progress = lane.snapshot();
        assert!(progress.is_drained());
        assert!(!progress.handlers_finished_without_known_failure());
        assert_eq!(progress.work.completed, 1);
        assert_eq!(progress.work.failed, 1);
        assert_eq!(progress.work.abandoned, 1);
        assert!(progress.child_join_failed);
    }

    #[tokio::test]
    async fn c5c5d2_cancelled_parent_cannot_report_joined_children() {
        let lane = Arc::new(Lane::default());
        let (sender, receiver) = mpsc::channel(1);
        let (entered, started) = oneshot::channel();
        sender.send(()).await.unwrap();
        drop(sender);
        let worker_lane = lane.clone();
        let task = tokio::spawn(async move {
            let mut entered = Some(entered);
            drain_lane(&worker_lane, receiver, 2, move |_| {
                let entered = entered.take().unwrap();
                async move {
                    entered.send(()).unwrap();
                    std::future::pending::<AuditOutcome>().await
                }
            }).await;
        });
        timeout(TIMEOUT, started).await.unwrap().unwrap();
        until(|| lane.snapshot().work.closed).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        until(|| lane.snapshot().work.abandoned == 1).await;
        assert!(!lane.snapshot().children_joined);
        assert!(!lane.snapshot().is_drained());
    }
}

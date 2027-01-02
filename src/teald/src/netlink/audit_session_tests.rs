// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5d4: real WorkerGate/RX/TX/Audit ownership; simulated wire transport,
//! isolated evidence queue and test-only policy observations. No globals
//! initialized and no production daemon or kernel required.

use super::*;
use super::session::{NetlinkSession, SessionPhase};
use crate::evidence::{schema::{AuditLogEntry, LogType}, EvidenceManager};
use crate::types::TicketAuditStore;
use crate::worker::audit::{AuditOutcome, AuditWorkerLifecycle};
use crate::worker::audit::shutdown_test_support as fixture;
use std::sync::{mpsc as std_mpsc, Mutex};
use tokio::sync::Semaphore;

const BUDGET: Duration = Duration::from_secs(10);
const EVENT_NS: u64 = 1_765_000_000_123_456_789;

struct Transport {
    session: NetlinkSession<(), ()>,
    input: std_mpsc::Sender<rx::Received>,
    tx: tx::TxSender,
    decision: mpsc::Receiver<TealNetlinkMessage>,
    audit: mpsc::Receiver<TealNetlinkMessage>,
    info: mpsc::Receiver<TealNetlinkMessage>,
}

fn transport(
    dispatch: impl FnMut(NetlinkSendRequest, &Arc<Mutex<()>>, &tx::TxControl)
        -> tx::Outcome + Send + 'static,
) -> Transport {
    let (input, receive) = std_mpsc::channel();
    let (decision_tx, decision) = mpsc::channel(1);
    let (audit_tx, audit) = mpsc::channel(1);
    let (info_tx, info) = mpsc::channel(1);
    let rx = rx::RxWorker::spawn((), decision_tx, audit_tx, Some(info_tx),
        move |_| match receive.recv_timeout(Duration::from_millis(10)) {
            Ok(message) => message,
            Err(std_mpsc::RecvTimeoutError::Timeout) => rx::Received::Idle,
            Err(std_mpsc::RecvTimeoutError::Disconnected) => rx::Received::Fatal("fixture disconnected".into()),
        }).unwrap();
    let (tx, queue, control) = tx::TxSender::tracked(1);
    let worker = tx::TxWorker::spawn(Arc::new(Mutex::new(())), queue, control,
        tokio::runtime::Handle::current(), dispatch).unwrap();
    Transport { session: NetlinkSession::new(rx, worker, tx.clone()), input, tx, decision, audit, info }
}

fn req(id: u64) -> rx::Received {
    rx::Received::Request(Box::new(TealReq {
        trans_id: id, request_epoch: Some(7), flags: 1,
        uid: 1001, action: "READ".into(), program: "/usr/bin/cat".into(),
        target: "/opt/teal-test/c5c5d4-fixture".into(), ..Default::default()
    }))
}

fn info(id: u64) -> rx::Received {
    rx::Received::Info(TealInfo::TicketConsumed(TicketInfo {
        ticket_id: id, epoch: 6, event_time_ns: EVENT_NS,
        uid: 1001, prog_dev: 2, prog_ino: 3, target_dev: 4, target_ino: 5,
        uses_left: 1, ..Default::default()
    }))
}

async fn until(deadline: Instant, mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        while !predicate() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }).await.expect("fixture deadline");
}

async fn evidence(deadline: Instant, queue: &mut mpsc::Receiver<AuditLogEntry>) -> AuditLogEntry {
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), queue.recv())
        .await.expect("evidence deadline").expect("evidence queue closed")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5c5d4_audit_producer_and_late_info_drain_with_evidence_backpressure() {
    let (entered, dispatched) = oneshot::channel();
    let mut entered = Some(entered);
    let (release_tx, blocked) = std_mpsc::channel();
    let (ack, reply) = oneshot::channel();
    let mut ack = Some(ack);
    let Transport { mut session, input, tx, mut decision, audit, info: info_rx } =
        transport(move |command, _, _| {
            // Read-only command, simulated dispatch; no authorization.
            let NetlinkSendRequest::GuardStatus(reply) = command else { panic!("wrong command") };
            entered.take().unwrap().send(()).unwrap();
            blocked.recv_timeout(BUDGET).unwrap();
            reply.send(Ok(GuardStatus {
                current_epoch: 7, last_epoch: 7, guard_epoch: 7, guard_state: 1,
                daemon_ready: true, runtime_mode: Some(0), active_sha256: Some([0; 32]),
                staged: false, staged_tx_id: None, base_epoch: None, next_epoch: None,
                expected_count: None, received_count: None, total_bytes: None, sha256: None,
            })).unwrap();
            tx::Outcome::Confirmed
        });
    let (manager, mut queue) = EvidenceManager::isolated_test_manager(1);
    let manager = Arc::new(manager);
    // Fill the single slot before admitting a REQ.
    assert_eq!(fixture::observe_internal(fixture::resolved(90, 6), &manager).await,
        AuditOutcome::EvidenceQueued);

    let worker = AuditWorkerLifecycle::new();
    let monitor = worker.monitor();
    let (internal, internal_rx) = mpsc::channel(1);
    let store = Arc::new(TicketAuditStore::new());
    let gate = Arc::new(Semaphore::new(0));
    let req_gate = gate.clone();
    let req_manager = manager.clone();
    let info_manager = manager.clone();
    let internal_manager = manager.clone();
    let req_tx = tx.clone();
    let task = tokio::spawn(worker.run_with_handlers(audit, info_rx, internal_rx,
        move |message| {
            let (gate, manager, tx) = (req_gate.clone(), req_manager.clone(), req_tx.clone());
            let ack = ack.take().expect("one fixture REQ");
            async move {
                let TealNetlinkMessage::Req(req) = message else { panic!("wrong REQ lane") };
                gate.acquire().await.unwrap().forget();
                tx.send(NetlinkSendRequest::GuardStatus(ack)).await.unwrap();
                fixture::observe_req(*req, &manager).await
            }
        },
        move |message, correlation| {
            let (manager, store) = (info_manager.clone(), store.clone());
            async move { fixture::observe_info(message, &store, &manager, correlation).await }
        },
        move |event| {
            let manager = internal_manager.clone();
            async move { fixture::observe_internal(event, &manager).await }
        },
    ));

    let deadline = Instant::now() + BUDGET;
    input.send(req(91)).unwrap();
    until(deadline, || monitor.snapshot().requests.work.in_flight() == 1).await;
    session.begin_shutdown(deadline).unwrap();
    until(deadline, || session.poll().rx.requests.is_drained()).await;
    until(deadline, || monitor.snapshot().requests.work.closed).await;
    assert!(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), decision.recv())
        .await.unwrap().is_none());
    assert!(!monitor.snapshot().request_producer_drained());
    assert!(!session.progress().tx.work.closed);

    // Accepted producer can still reserve TX after RX REQ closure.
    gate.add_permits(1);
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), dispatched)
        .await.unwrap().unwrap();
    assert_eq!(monitor.snapshot().requests.work.in_flight(), 1);
    assert_eq!(evidence(deadline, &mut queue).await.transaction_id, Some(90));
    until(deadline, || monitor.snapshot().request_producer_drained()).await;
    assert!(monitor.snapshot().requests.handlers_finished_without_known_failure());
    assert!(!monitor.snapshot().info.work.closed);
    assert!(!monitor.snapshot().internal.work.closed);

    session.close_tx_after_producers_drained().unwrap();
    assert_eq!(session.progress().phase, SessionPhase::DrainingTx);
    assert!(!session.progress().rx.info.closed);
    assert!(session.release().is_err());

    // Late INFO and Resolved must survive independently while TX is blocked.
    // The REQ record still occupies the only Evidence slot.
    input.send(info(42)).unwrap();
    internal.send(fixture::resolved(92, 6)).await.unwrap();
    drop(internal);
    until(deadline, || {
        let p = monitor.snapshot();
        p.info.work.in_flight() == 1 && p.internal.work.in_flight() == 1
    }).await;
    release_tx.send(()).unwrap();
    let status = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), reply)
        .await.unwrap().unwrap().unwrap();
    assert_eq!(status.current_epoch, 7);
    until(deadline, || session.poll().phase == SessionPhase::ReadyToRelease).await;
    let transport = session.release().unwrap();
    assert!(transport.is_clean());
    assert_eq!(transport.rx.requests.completed, 1);
    assert_eq!(transport.rx.info.completed, 1);
    assert_eq!(transport.tx.confirmed, 1);
    assert!(!monitor.snapshot().all_drained());

    let first = evidence(deadline, &mut queue).await;
    assert_eq!(first.transaction_id, Some(91));
    assert_eq!(first.epoch, 7);
    let mut rest = vec![evidence(deadline, &mut queue).await, evidence(deadline, &mut queue).await];
    let index = rest.iter().position(|r| r.log_type == LogType::TicketConsumed).unwrap();
    let observed = rest.swap_remove(index);
    assert_eq!(observed.epoch, 6);
    assert_eq!(observed.ts.timestamp_nanos_opt(), Some(EVENT_NS as i64));
    let value = serde_json::to_value(observed).unwrap();
    assert_eq!(value["ticket_context"]["ticket_id"], "T-000000042");
    assert_eq!(value["ticket_context"]["correlation_status"], "metadata_missing");
    assert_eq!(rest[0].transaction_id, Some(92));
    assert_eq!(rest[0].epoch, 6);
    assert_eq!(rest[0].ts.timestamp_nanos_opt(), Some(1_765_000_000_000_000_123));

    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task)
        .await.unwrap().unwrap();
    assert!(result.all_drained());
    for lane in [result.requests, result.info, result.internal] {
        assert!(lane.handlers_finished_without_known_failure());
        assert_eq!(lane.work.admitted, 1);
        assert_eq!(lane.outcomes.evidence_queued, 1);
    }
    assert_eq!(result.info_counts.ticket_consumed.admitted, transport.rx.info_counts.ticket_consumed.completed);
    assert_eq!(result.info_counts.ticket_consumed.correlation_missing, 1);
    assert_eq!(result.info_counts.ticket_consumed.evidence_queued, 1);
    assert_eq!(result.info_counts.ticket_consumed.failed, 0);
    assert!(queue.try_recv().is_err());

}

async fn failed_handoffs(rx_fails: bool, tx_fails: bool) {
    let Transport { mut session, input, tx: sender, mut decision, audit, info: info_rx } =
        transport(move |command, _, _| {
            assert!(tx_fails && matches!(command, NetlinkSendRequest::GuardStatus(_)));
            tx::Outcome::FatalUncertain
        });
    let (manager, queue) = EvidenceManager::isolated_test_manager(1);
    drop(queue);
    let manager = Arc::new(manager);
    let r = manager.clone();
    let i = manager.clone();
    let store = Arc::new(TicketAuditStore::new());
    let (internal, internal_rx) = mpsc::channel(1);
    let worker = AuditWorkerLifecycle::new();
    let monitor = worker.monitor();
    let task = tokio::spawn(worker.run_with_handlers(audit, info_rx, internal_rx,
        move |message| {
            let r = r.clone();
            async move {
                let TealNetlinkMessage::Req(req) = message else { panic!("wrong lane") };
                fixture::observe_req(*req, &r).await
            }
        },
        move |message, correlation| {
            let (i, store) = (i.clone(), store.clone());
            async move { fixture::observe_info(message, &store, &i, correlation).await }
        },
        move |event| {
            let manager = manager.clone();
            async move { fixture::observe_internal(event, &manager).await }
        },
    ));
    let deadline = Instant::now() + BUDGET;
    input.send(req(91)).unwrap();
    input.send(info(42)).unwrap();
    internal.send(fixture::resolved(92, 6)).await.unwrap();
    drop(internal);
    until(deadline, || session.progress().rx.requests.completed == 1
        && session.progress().rx.info.completed == 1).await;
    if rx_fails {
        input.send(rx::Received::Fatal("fixture RX failure".into())).unwrap();
        until(deadline, || session.poll().rx_joined_ok.is_some()).await;
    }
    if tx_fails {
        let (ack, reply) = oneshot::channel();
        sender.send(NetlinkSendRequest::GuardStatus(ack)).await.unwrap();
        assert!(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), reply)
            .await.unwrap().is_err());
        until(deadline, || session.poll().tx_joined_ok.is_some()).await;
    }
    session.begin_shutdown(deadline).unwrap();
    until(deadline, || monitor.snapshot().request_producer_drained()).await;
    assert!(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), decision.recv())
        .await.unwrap().is_none());
    session.close_tx_after_producers_drained().unwrap();
    until(deadline, || session.poll().phase == SessionPhase::ReadyToRelease).await;
    let transport = session.release().unwrap();
    assert_eq!(transport.is_clean(), !(rx_fails || tx_fails));
    assert_eq!(transport.unexpected_exit, rx_fails || tx_fails);
    assert_eq!(transport.tx.worker_failed, tx_fails);
    if tx_fails { assert_eq!(transport.tx.uncertain, 1); }
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task)
        .await.unwrap().unwrap();
    assert!(result.all_drained());
    assert_eq!(result.info_counts.ticket_consumed.admitted, transport.rx.info_counts.ticket_consumed.completed);
    assert_eq!(result.info_counts.ticket_consumed.correlation_missing, 1);
    assert_eq!(result.info_counts.ticket_consumed.failed, 1);
    assert_eq!(result.info_counts.ticket_consumed.evidence_queued, 0);
    for lane in [result.requests, result.info, result.internal] {
        assert!(lane.is_drained());
        assert!(!lane.handlers_finished_without_known_failure());
        assert_eq!(lane.work.failed, 1);
        assert_eq!(lane.outcomes.evidence_failed, 1);
        assert_eq!(lane.outcomes.evidence_queued, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5c5d4_clean_transport_does_not_imply_successful_audit() {
    failed_handoffs(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5c5d4_rx_failure_and_eof_preserve_both_failure_domains() {
    failed_handoffs(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5c5d4_tx_failure_and_eof_preserve_both_failure_domains() {
    failed_handoffs(false, true).await;
}


/// Exercise real tracked RX, Audit and managed Evidence workers together.
/// Kernel counts and wire delivery are simulated; the first storage write
/// blocks deterministically so backpressure propagates through every queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5e5b_backpressure_propagates_then_accounting_converges() {
    use super::info_health::{InfoHealthView, InfoIdentity, InfoSnapshot, SamplingStatus};
    use super::info_status::{KernelInfoCounts, KernelInfoStatus, INFO_STATUS_SCHEMA_V1};
    use crate::evidence::EvidenceStorage;
    use crate::types::{ticket_audit_key, TicketAuditMetadata, TicketAuditRecord};
    use std::io;

    const LANE_LIMIT: u64 = 64; // current Audit MAX_LANE_TASKS
    const COUNT: u64 = 80; // exceeds the bounded pipeline capacity
    type FirstWriteGate = (oneshot::Sender<()>, std_mpsc::Receiver<()>);
    struct BlockFirstWrite {
        gate: Mutex<Option<FirstWriteGate>>,
        records: Mutex<Vec<serde_json::Value>>,
    }
    impl EvidenceStorage for BlockFirstWrite {
        fn write(&self, entry: &AuditLogEntry) -> io::Result<()> {
            if let Some((entered, release)) = self.gate.lock().unwrap().take() {
                entered.send(()).map_err(|_| io::Error::other("fixture dropped"))?;
                release.recv_timeout(BUDGET).map_err(io::Error::other)?;
            }
            self.records.lock().unwrap().push(serde_json::to_value(entry).map_err(io::Error::other)?);
            Ok(())
        }
        fn sync(&self) -> io::Result<()> { Ok(()) }
        fn rotate(&self) -> io::Result<()> { Ok(()) }
    }

    let (entered, wait) = oneshot::channel();
    let (release, blocked) = std_mpsc::channel();
    let storage = Arc::new(BlockFirstWrite {
        gate: Mutex::new(Some((entered, blocked))),
        records: Mutex::new(Vec::new()),
    });
    let manager = Arc::new(EvidenceManager::managed_test_manager(1, storage.clone()).unwrap());
    let Transport { mut session, input, tx: _tx, mut decision, audit, info: info_rx } =
        transport(|_, _, _| panic!("INFO-only fixture must not generate TX"));
    let worker = AuditWorkerLifecycle::new();
    let monitor = worker.monitor();
    let (internal, internal_rx) = mpsc::channel(1);
    drop(internal);
    let store = Arc::new(TicketAuditStore::new());
    for id in 1..=COUNT {
        let ticket = format!("T-{id:09}");
        store.insert(ticket_audit_key(6, &ticket), TicketAuditRecord::new(TicketAuditMetadata {
            epoch: 6, ticket_id: ticket, object: "/fixture".into(), ..Default::default()
        }));
    }
    let handler_manager = manager.clone();
    let task = tokio::spawn(worker.run_with_handlers(
        audit, info_rx, internal_rx,
        |_| std::future::ready(AuditOutcome::UnexpectedMessage),
        move |message, correlation| {
            let (manager, store) = (handler_manager.clone(), store.clone());
            async move { fixture::observe_info(message, &store, &manager, correlation).await }
        },
        |_| std::future::ready(AuditOutcome::UnexpectedMessage),
    ));

    let identity = InfoIdentity {
        boot_id: uuid::Uuid::new_v4(), daemon_instance: uuid::Uuid::new_v4(),
    };
    let counts = |sent_ok| KernelInfoCounts {
        eligible: sent_ok, sent_ok, context_alloc_failed: 0, no_receiver: 0,
        skb_alloc_failed: 0, encode_failed: 0, unicast_failed: 0,
    };
    // Capture actual local worker progress; the wire fixture supplies only
    // the synthetic Kernel endpoint. Endpoint order is explicit.
    let capture = |session: &NetlinkSession<(), ()>, sent: u64, stamp: u64| {
        let started_at = Instant::now();
        let rx = session.progress().rx;
        let audit = monitor.snapshot().info_counts;
        let evidence = manager.info_progress().map_err(|e| e.to_string());
        InfoSnapshot {
            identity, started_at, finished_at: Instant::now(),
            finished_at_utc: chrono::Utc::now(),
            kernel: Ok(KernelInfoStatus {
                schema_version: INFO_STATUS_SCHEMA_V1, epoch: 6, daemon_ready: true,
                rx_portid: 50, generation: 1, begin_ns: stamp, end_ns: stamp + 1,
                ticket_consumed: counts(sent), ticket_expired: counts(0),
                epoch_mismatch: counts(0),
                rim_final: None,
            }),
            rx, audit, evidence,
        }
    };
    let mut view = InfoHealthView::default();
    assert_eq!(view.history.observe(capture(&session, 0, 10)), SamplingStatus::Baseline);
    for id in 1..=COUNT {
        input.send(info(id)).unwrap();
    }
    tokio::time::timeout(BUDGET, wait).await.unwrap().unwrap();

    let deadline = Instant::now() + BUDGET;
    until(deadline, || {
        let r = session.progress().rx.info_counts.ticket_consumed;
        let a = monitor.snapshot().info_counts.ticket_consumed;
        let e = manager.info_progress().unwrap().ticket_consumed;
        // Wait for the fully saturated fixed point, not a transient send.
        // One active storage write + one Evidence queue slot, 64 blocked
        // Audit tasks, one INFO queue slot and one blocked RX handoff.
        r.completed == a.admitted + 1 && r.admitted == r.completed + 1
            && a.admitted == LANE_LIMIT + 2 && a.admitted == e.admitted
            && a.evidence_queued == 2 && e.queued == 2 && e.written == 0
    }).await;
    let sample = capture(&session, COUNT, 20);
    let now = sample.finished_at;
    assert_eq!(view.history.observe(sample), SamplingStatus::Interval);
    let stalled = view.history.interval.as_ref().unwrap().ticket_consumed;
    assert!(stalled.receive_unconfirmed > 0);
    assert!(stalled.pending_after.rx > 0);
    assert!(stalled.pending_after.audit > 0);
    assert!(stalled.pending_after.evidence_admission > 0);
    assert_eq!(stalled.pending_after.evidence_write, 2);
    assert_eq!(stalled.kernel_known_failed, 0);
    assert_eq!(stalled.rx.failed, 0);
    assert_eq!(stalled.rx.abandoned, 0);
    assert_eq!(stalled.audit.failed, 0);
    assert_eq!(stalled.audit.abandoned, 0);
    assert_eq!(stalled.evidence.queue_failed, 0);
    assert_eq!(stalled.evidence.write_failed, 0);
    let json: serde_json::Value = serde_json::from_str(&view.render(now, 6).unwrap()).unwrap();
    assert_eq!(json["fresh"], true);
    assert_eq!(json["interval"]["ticket_consumed"]["pending_after"]["evidence_write"], 2);

    // Release storage while the workers remain open. No new INFO is sent.
    release.send(()).unwrap();
    let deadline = Instant::now() + BUDGET;
    until(deadline, || {
        let r = session.progress().rx.info_counts.ticket_consumed;
        let a = monitor.snapshot().info_counts.ticket_consumed;
        let e = manager.info_progress().unwrap().ticket_consumed;
        r.completed == COUNT && a.evidence_queued == COUNT && e.written == COUNT
    }).await;
    let sample = capture(&session, COUNT, 30);
    let now = sample.finished_at;
    assert_eq!(view.history.observe(sample), SamplingStatus::Interval);
    let recovery = view.history.interval.as_ref().unwrap().ticket_consumed;
    assert_eq!(recovery.kernel.sent_ok, 0);
    assert_eq!(recovery.receive_unconfirmed, -stalled.receive_unconfirmed);
    assert_eq!(recovery.pending_before, stalled.pending_after);
    assert_eq!(recovery.rx_pending_change, -stalled.pending_after.rx);
    assert_eq!(recovery.audit_pending_change, -stalled.pending_after.audit);
    assert_eq!(recovery.evidence_admission_pending_change, -stalled.pending_after.evidence_admission);
    assert_eq!(recovery.evidence_write_pending_change, -2);
    assert_eq!(recovery.evidence.written, COUNT);
    let total = view.history.since_baseline.as_ref().unwrap().ticket_consumed;
    assert_eq!(total.kernel.sent_ok, COUNT);
    assert_eq!(total.rx.observed, COUNT);
    assert_eq!(total.rx.completed, COUNT);
    assert_eq!(total.audit.admitted, COUNT);
    assert_eq!(total.audit.correlation_matched, COUNT);
    assert_eq!(total.evidence.written, COUNT);
    for value in [total.kernel_unresolved_change, total.receive_unconfirmed,
        total.rx_pending_change, total.audit_handoff_difference,
        total.audit_pending_change, total.evidence_handoff_difference,
        total.evidence_admission_pending_change, total.evidence_write_pending_change,
        total.pending_after.rx, total.pending_after.audit,
        total.pending_after.evidence_admission, total.pending_after.evidence_write] {
        assert_eq!(value, 0);
    }
    let json: serde_json::Value = serde_json::from_str(&view.render(now, 6).unwrap()).unwrap();
    assert_eq!(json["interval"]["ticket_consumed"]["receive_unconfirmed"],
        -(stalled.receive_unconfirmed as i64));
    assert_eq!(json["since_baseline"]["ticket_consumed"]["receive_unconfirmed"], 0);
    assert_eq!(json["since_baseline"]["ticket_consumed"]["evidence"]["written"], COUNT);

    // Finish in the normal ownership order, after the runtime recovery.
    let deadline = Instant::now() + BUDGET;
    session.begin_shutdown(deadline).unwrap();
    until(deadline, || session.poll().rx.requests.is_drained()).await;
    until(deadline, || monitor.snapshot().request_producer_drained()).await;
    assert!(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), decision.recv())
        .await.unwrap().is_none());
    session.close_tx_after_producers_drained().unwrap();
    until(deadline, || session.poll().phase == SessionPhase::ReadyToRelease).await;
    let transport = session.release().unwrap();
    assert!(transport.is_clean());
    assert_eq!(transport.rx.info_counts.ticket_consumed, total.rx);
    let audit = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task)
        .await.unwrap().unwrap();
    assert!(audit.all_drained());
    assert!(audit.info.handlers_finished_without_known_failure());
    assert_eq!(audit.info_counts.ticket_consumed, total.audit);
    manager.close_admission().unwrap();
    let report = manager.shutdown_until(deadline).await.unwrap();
    assert!(report.is_clean());
    assert_eq!(report.info_counts.ticket_consumed, total.evidence);

    // No duplicate or missing record in the isolated storage.
    let records = storage.records.lock().unwrap();
    assert_eq!(records.len(), COUNT as usize);
    let mut ids = Vec::new();
    for value in records.iter() {
        assert_eq!(value["type"], "TICKET_CONSUMED");
        assert_eq!(value["epoch"], 6);
        assert_eq!(value["ticket_context"]["correlation_status"], "matched");
        ids.push(value["ticket_context"]["ticket_id"].as_str().unwrap().to_owned());
    }
    ids.sort();
    assert_eq!(ids, (1..=COUNT).map(|id| format!("T-{id:09}")).collect::<Vec<_>>());
}

// C6a3b2c: exercise the C5 shutdown boundaries with a dedicated RIM
// request. The transport and policy mode are isolated, but the production
// worker gates, response publication, Audit and Evidence queues are real.
async fn rim_lifecycle_case(
    role: rim::RimRole,
    effect: Option<teal_policy_engine::types::Effect>,
    has_grant: bool,
    transition: bool,
    dispatch_failure: bool,
    write_failure: bool,
    notification_failure: bool,
) {
    use crate::evidence::EvidenceStorage;
    use crate::worker::decision::{DecisionWorkerLifecycle, rim::tests::run_rim_lifecycle};
    use teal_policy_engine::types::Effect;
    use std::io::{self, Write};

    type Block = (oneshot::Sender<()>, std_mpsc::Receiver<()>);
    struct FileStorage {
        file: Mutex<std::fs::File>,
        block: Mutex<Option<Block>>,
        fail_rim_write: bool,
    }
    impl EvidenceStorage for FileStorage {
        fn write(&self, entry: &AuditLogEntry) -> io::Result<()> {
            if let Some((entered, release)) = self.block.lock().unwrap().take() {
                entered.send(()).map_err(|_| io::Error::other("fixture dropped"))?;
                release.recv_timeout(BUDGET).map_err(io::Error::other)?;
            }
            if self.fail_rim_write && entry.transaction_id == Some(101) {
                return Err(io::Error::other("injected RIM write failure"));
            }
            let mut file = self.file.lock().unwrap();
            serde_json::to_writer(&mut *file, entry).map_err(io::Error::other)?;
            file.write_all(b"\n")
        }
        fn sync(&self) -> io::Result<()> { self.file.lock().unwrap().sync_all() }
        fn rotate(&self) -> io::Result<()> { Ok(()) }
    }

    let expected_stamp = rim::test_rim_request(role).into_parts().1;
    let explicit = effect == Some(Effect::Allow) || has_grant;
    let (tx_enter, tx_entered) = oneshot::channel();
    let (tx_release, tx_block) = std_mpsc::channel();
    let mut tx_enter = Some(tx_enter);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let observed = sent.clone();
    let Transport { mut session, input, tx, decision, audit, info: info_rx } =
        transport(move |command, _, _| {
            let (id, approved) = match command {
                NetlinkSendRequest::Deny(id) => (id, false),
                NetlinkSendRequest::RimApprove(stamp) => {
                    assert_eq!(stamp, expected_stamp);
                    (stamp.trans_id(), true)
                }
                _ => panic!("RIM generated unexpected generic response or cache ticket"),
            };
            if id == 90 {
                assert!(transition);
                tx_enter.take().unwrap().send(()).unwrap();
                tx_block.recv_timeout(BUDGET).unwrap();
            }
            observed.lock().unwrap().push((id, approved));
            if dispatch_failure && id == 101 { tx::Outcome::NotSent }
            else { tx::Outcome::SentUnconfirmed }
        });

    let epoch = Arc::new(AtomicU32::new(9));
    let writer = NlWriter {
        registration_identity: None,
        tx: tx.clone(), family_id: 32, ticket_transition: Arc::new(AtomicBool::new(false)),
        ticket_publication: Arc::new(Mutex::new(())), test_epoch: Some(epoch.clone()),
        test_audit_capacity: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rim.jsonl");
    let (write_enter, write_entered) = oneshot::channel();
    let (write_release, write_block) = std_mpsc::channel();
    let storage = Arc::new(FileStorage {
        file: Mutex::new(std::fs::File::create(&path).unwrap()),
        block: Mutex::new(transition.then_some((write_enter, write_block))),
        fail_rim_write: write_failure,
    });
    let manager = Arc::new(EvidenceManager::managed_test_manager(1, storage).unwrap());

    if transition {
        // Exactly one write in progress plus one queued record fills Evidence.
        assert_eq!(fixture::observe_internal(fixture::resolved(90, 8), &manager).await,
            AuditOutcome::EvidenceQueued);
        tokio::time::timeout(BUDGET, write_entered).await.unwrap().unwrap();
        assert_eq!(fixture::observe_internal(fixture::resolved(91, 8), &manager).await,
            AuditOutcome::EvidenceQueued);
        tx.send(NetlinkSendRequest::Deny(90)).await.unwrap();
        tokio::time::timeout(BUDGET, tx_entered).await.unwrap().unwrap();
        tx.send(NetlinkSendRequest::Deny(91)).await.unwrap();
    }

    let (internal, internal_rx) = mpsc::channel(1);
    let decision_worker = DecisionWorkerLifecycle::new();
    let decision_monitor = decision_worker.monitor();
    let (at_capacity, capacity_wait) = oneshot::channel();
    let decision_task = tokio::spawn(run_rim_lifecycle(
        decision_worker, decision, internal, writer.clone(), effect, has_grant,
        transition.then_some(at_capacity),
    ));
    let worker = AuditWorkerLifecycle::new();
    let monitor = worker.monitor();
    let notifications = Arc::new(Mutex::new(Vec::<String>::new()));
    let notify = notifications.clone();
    let info_manager = manager.clone();
    let internal_manager = manager.clone();
    let store = Arc::new(TicketAuditStore::new());
    let audit_task = tokio::spawn(worker.run_with_handlers(
        audit, info_rx, internal_rx,
        |_| std::future::ready(AuditOutcome::UnexpectedMessage),
        move |message, correlation| {
            let (manager, store) = (info_manager.clone(), store.clone());
            async move { fixture::observe_info(message, &store, &manager, correlation).await }
        },
        move |event| {
            let (manager, notify) = (internal_manager.clone(), notify.clone());
            async move {
                fixture::observe_internal_with_submit(event, &manager, |event| {
                    assert_eq!(event.action, "CONNECT");
                    assert_eq!(event.target, role.canonical_path());
                    assert_eq!(event.policy_epoch, 9);
                    // A notification requires successful Evidence queue admission.
                    assert_eq!(manager.progress().unwrap().admitted, 1);
                    notify.lock().unwrap().push(event.audit_id.to_owned());
                    if notification_failure {
                        Err(crate::notification::deny_event::DenySubmitError::Uninitialized)
                    } else { Ok(()) }
                }).await
            }
        },
    ));

    input.send(rx::Received::RimRequest(Box::new(rim::test_rim_request(role)))).unwrap();
    let deadline = Instant::now() + BUDGET;
    if transition {
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), capacity_wait)
            .await.unwrap().unwrap();
        assert_eq!(decision_monitor.snapshot().in_flight(), 1);
        assert_eq!(session.progress().tx.work.admitted, 2);
    } else {
        until(deadline, || decision_monitor.snapshot().completed == 1).await;
    }
    let transition_guard = transition.then(|| {
        let guard = writer.begin_ticket_transition().unwrap();
        epoch.store(10, Ordering::Release);
        guard
    });
    session.begin_shutdown(deadline).unwrap();
    until(deadline, || session.poll().rx.requests.is_drained()).await;
    if transition {
        assert_eq!(decision_monitor.snapshot().in_flight(), 1);
        assert!(!session.progress().tx.work.closed);
        tx_release.send(()).unwrap();
    }
    let decisions = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), decision_task)
        .await.unwrap().unwrap();
    assert!(decisions.is_clean());
    assert_eq!(decisions.completed, 1);
    drop(transition_guard);
    until(deadline, || monitor.snapshot().request_producer_drained()).await;
    if transition {
        // The RIM InternalEvent is admitted but cannot finish until
        // Evidence has space. INFO is still independent of REQ closure.
        until(deadline, || manager.progress().unwrap().admitted == 3).await;
        assert_eq!(monitor.snapshot().internal.work.in_flight(), 1);
        assert_eq!(manager.progress().unwrap().completed, 0);
        input.send(info(42)).unwrap();
        until(deadline, || session.poll().rx.info.completed == 1).await;
    }
    session.close_tx_after_producers_drained().unwrap();
    until(deadline, || session.poll().phase == SessionPhase::ReadyToRelease).await;
    let transport = session.release().unwrap();
    assert_eq!(transport.is_clean(), !dispatch_failure);
    assert_eq!(transport.rx.requests.completed, 1);
    assert_eq!(transport.tx.not_sent, u64::from(dispatch_failure));
    assert_eq!(transport.tx.sent_unconfirmed,
        if transition { 3 } else { u64::from(!dispatch_failure) });
    assert_eq!(*sent.lock().unwrap(), if transition {
        vec![(90, false), (91, false), (101, false)]
    } else { vec![(101, explicit)] });

    if transition {
        assert!(!monitor.snapshot().all_drained());
        write_release.send(()).unwrap();
    }
    let report = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), audit_task)
        .await.unwrap().unwrap();
    assert!(report.all_drained());
    assert_eq!(report.internal.handlers_finished_without_known_failure(), !notification_failure);
    assert_eq!(report.internal.work.admitted, 1);
    assert_eq!(report.internal.outcomes.evidence_queued, 1);
    assert_eq!(report.internal.outcomes.notification_submitted,
        u64::from(!explicit && !notification_failure));
    assert_eq!(report.internal.outcomes.notification_failed, u64::from(notification_failure));
    assert_eq!(report.info_counts.ticket_consumed.evidence_queued, u64::from(transition));

    manager.close_admission().unwrap();
    let evidence = manager.shutdown_until(deadline).await.unwrap();
    assert_eq!(evidence.is_clean(), !write_failure);
    assert!(evidence.final_sync_ok);
    assert_eq!(evidence.records.admitted, if transition { 4 } else { 1 });
    assert_eq!(evidence.records.failed, u64::from(write_failure));
    assert_eq!(evidence.records.completed, evidence.records.admitted - u64::from(write_failure));
    assert_eq!(evidence.info_counts.ticket_consumed.written, u64::from(transition));
    let records: Vec<serde_json::Value> = std::fs::read_to_string(&path).unwrap()
        .lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(records.len(), if transition { 4 } else if write_failure { 0 } else { 1 });
    if write_failure {
        assert!(notifications.lock().unwrap().is_empty());
        return;
    }
    let record = records.iter().find(|r| r["transaction_id"] == 101).unwrap();
    assert_eq!(record["epoch"], 9);
    assert_eq!(record["type"], if transition {
        if has_grant { "MPA_EPOCH_REJECTED" } else { "RESPONSE_ERROR" }
    } else if explicit { "ACCESS_ALLOWED" } else { "ACCESS_DENIED" });
    assert!(record.get("ticket_context").is_none());
    assert_eq!(record["ver"], "1.7");
    let observation = &record["policy_eval"]["rim_policy"];
    assert_eq!(observation["registration"], "UNVERIFIED");
    assert_eq!(observation["request"]["trans_id"], expected_stamp.trans_id());
    assert_eq!(observation["request"]["epoch"], expected_stamp.epoch());
    assert_eq!(observation["request"]["generation"], expected_stamp.generation());
    assert_eq!(observation["request"]["role"], match role {
        rim::RimRole::Admin => "ADMIN", rim::RimRole::Pam => "PAM", rim::RimRole::Notify => "NOTIFY",
    });
    assert_eq!(observation["outcome"], if has_grant { "MPA_APPROVED" }
        else { match effect {
            Some(Effect::Allow) => "EXPLICIT_ALLOW",
            Some(Effect::Deny) => "DENIED",
            Some(Effect::AuditOnly) => "AUDIT_ONLY",
            Some(Effect::NeedApproval) => "NEED_APPROVAL",
            None => "NOT_MANAGED",
        } });
    let typed: AuditLogEntry = serde_json::from_value(record.clone()).unwrap();
    let key = typed.rim_correlation_candidate();
    if let Some(boot) = crate::evidence::rim_boot_id().filter(|id| !id.is_nil()) {
        let key = key.unwrap();
        assert_eq!(key.boot_id, boot);
        assert_eq!(key.request.trans_id, expected_stamp.trans_id());
    } else {
        assert!(key.is_none());
    }
    // Ordinary records written by the same pipeline remain in the old
    // schema, with no RIM stamp fabricated from transaction_id or epoch.
    for ordinary in records.iter().filter(|r| r["transaction_id"] != 101) {
        assert!(ordinary["policy_eval"].get("rim_policy").is_none());
    }
    let response = &record["policy_eval"]["response"];
    assert_eq!(response["policy_decision"], if has_grant { "approved" }
        else if effect == Some(Effect::Allow) { "allow" }
        else if effect == Some(Effect::NeedApproval) { "need_approval" } else { "deny" });
    assert_eq!(response["primary"], if explicit && !transition { "approve_queued" } else { "deny_queued" });
    assert_eq!(response["cache"], "not_requested");
    assert_eq!(response["mpa_epoch_rejected"], has_grant && transition);
    if has_grant { assert_eq!(response["approval_ticket_id"], "T-000000123"); }
    else { assert!(response.get("approval_ticket_id").is_none()); }
    let notices = notifications.lock().unwrap();
    if explicit { assert!(notices.is_empty()); }
    else { assert_eq!(notices.as_slice(), &[record["id"].as_str().unwrap().to_owned()]); }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6a3b2c_rim_allow_and_mpa_drain_without_cache_ticket() {
    use teal_policy_engine::types::Effect;
    rim_lifecycle_case(rim::RimRole::Admin, Some(Effect::Allow), false, false, false, false, false).await;
    rim_lifecycle_case(rim::RimRole::Pam, Some(Effect::NeedApproval), true, false, false, false, false).await;
    rim_lifecycle_case(rim::RimRole::Notify, Some(Effect::Allow), false, false, false, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6a3b2c_rim_policy_denial_notifies_with_matching_evidence() {
    use teal_policy_engine::types::Effect;
    for effect in [Some(Effect::Deny), Some(Effect::AuditOnly), Some(Effect::NeedApproval), None] {
        rim_lifecycle_case(rim::RimRole::Admin, effect, false, false, false, false, false).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6a3b2c_rim_transition_and_shutdown_drain_under_backpressure() {
    use teal_policy_engine::types::Effect;
    rim_lifecycle_case(rim::RimRole::Admin, Some(Effect::Allow), false, true, false, false, false).await;
    rim_lifecycle_case(rim::RimRole::Notify, Some(Effect::NeedApproval), true, true, false, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6a3b2c_rim_transport_and_evidence_failures_are_not_clean() {
    use teal_policy_engine::types::Effect;
    rim_lifecycle_case(rim::RimRole::Admin, Some(Effect::Allow), false, false, true, false, false).await;
    rim_lifecycle_case(rim::RimRole::Admin, Some(Effect::Allow), false, false, false, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6a3b2c_rim_notification_failure_preserves_evidence() {
    use teal_policy_engine::types::Effect;
    rim_lifecycle_case(rim::RimRole::Admin, Some(Effect::Deny), false, false, false, false, true).await;
}

// Real managed RX/Audit/Evidence lifecycle, isolated transport and storage.
// RIM_FINAL cannot produce TX, policy evaluation or ticket correlation.
async fn rim_final_evidence_case(fail_write: bool, fail_sync: bool) {
    use super::info_health::{InfoHealthView, InfoIdentity, InfoSnapshot, SamplingStatus};
    use super::info_status::{KernelInfoCounts, KernelInfoStatus, INFO_STATUS_SCHEMA_V2};
    use crate::evidence::{EvidenceStorage, schema::AuthInfo};
    use crate::netlink::rim_final::{Origin, Outcome, Reason, RimFinalRoleValue, Route, Stage};
    use std::io::{self, Write};

    type FirstWriteGate = (oneshot::Sender<()>, std_mpsc::Receiver<()>);
    struct Storage {
        file: Mutex<std::fs::File>,
        gate: Mutex<Option<FirstWriteGate>>,
        fail_write: bool,
        fail_sync: bool,
    }
    impl EvidenceStorage for Storage {
        fn write(&self, entry: &AuditLogEntry) -> io::Result<()> {
            if let Some((entered, release)) = self.gate.lock().unwrap().take() {
                entered.send(()).map_err(|_| io::Error::other("fixture dropped"))?;
                release.recv_timeout(BUDGET).map_err(io::Error::other)?;
            }
            let AuthInfo::RimFinal { rim } = &entry.auth_info else {
                return Err(io::Error::other("wrong evidence kind"));
            };
            if self.fail_write && rim.event.event_id == 1 {
                return Err(io::Error::other("injected RIM_FINAL write failure"));
            }
            let mut file = self.file.lock().unwrap();
            serde_json::to_writer(&mut *file, entry).map_err(io::Error::other)?;
            file.write_all(b"\n")
        }
        fn sync(&self) -> io::Result<()> {
            if self.fail_sync {
                return Err(io::Error::other("injected final synchronization failure"));
            }
            self.file.lock().unwrap().sync_all()
        }
        fn rotate(&self) -> io::Result<()> { Ok(()) }
    }

    let path = std::env::temp_dir().join(format!("teal-c6a3c3c3c-{}.jsonl", uuid::Uuid::new_v4()));
    let (entered, wait) = oneshot::channel();
    let (release, blocked) = std_mpsc::channel();
    let storage = Arc::new(Storage {
        file: Mutex::new(std::fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap()),
        gate: Mutex::new(Some((entered, blocked))),
        fail_write, fail_sync,
    });
    let manager = Arc::new(EvidenceManager::managed_test_manager(1, storage).unwrap());
    let Transport { mut session, input, tx: _tx, mut decision, audit, info: info_rx } =
        transport(|_, _, _| panic!("RIM_FINAL must never generate TX"));
    let worker = AuditWorkerLifecycle::new();
    let monitor = worker.monitor();
    let (internal, internal_rx) = mpsc::channel(1);
    drop(internal);
    let store = Arc::new(TicketAuditStore::new());
    let handler_manager = manager.clone();
    let task = tokio::spawn(worker.run_with_handlers(
        audit, info_rx, internal_rx,
        |_| std::future::ready(AuditOutcome::UnexpectedMessage),
        move |message, correlation| {
            let (manager, store) = (handler_manager.clone(), store.clone());
            async move { fixture::observe_info(message, &store, &manager, correlation).await }
        },
        |_| std::future::ready(AuditOutcome::UnexpectedMessage),
    ));

    // Kernel counts are synthetic; all user-space endpoints are real worker
    // snapshots, including the deterministic blocked write below.
    let identity = InfoIdentity {
        boot_id: uuid::Uuid::new_v4(), daemon_instance: uuid::Uuid::new_v4(),
    };
    let counts = |sent_ok| KernelInfoCounts {
        eligible: sent_ok, sent_ok, context_alloc_failed: 0, no_receiver: 0,
        skb_alloc_failed: 0, encode_failed: 0, unicast_failed: 0,
    };
    let capture = |session: &NetlinkSession<(), ()>, sent: u64, stamp: u64| {
        let started_at = Instant::now();
        let rx = session.progress().rx;
        let audit = monitor.snapshot().info_counts;
        let evidence = manager.info_progress().map_err(|e| e.to_string());
        InfoSnapshot {
            identity, started_at, finished_at: Instant::now(),
            finished_at_utc: chrono::Utc::now(),
            kernel: Ok(KernelInfoStatus {
                schema_version: INFO_STATUS_SCHEMA_V2, epoch: 6, daemon_ready: true,
                rx_portid: 50, generation: 1, begin_ns: stamp, end_ns: stamp + 1,
                ticket_consumed: counts(0), ticket_expired: counts(0),
                epoch_mismatch: counts(0), rim_final: Some(counts(sent)),
            }),
            rx, audit, evidence,
        }
    };
    let mut view = InfoHealthView::default();
    assert_eq!(view.history.observe(capture(&session, 0, 10)), SamplingStatus::Baseline);

    let mut explicit = rim_final::test_event();
    explicit.event_id = 1;
    let mut owner = explicit.clone();
    owner.event_id = 2;
    owner.request = None;
    owner.origin = Origin::Owner;
    owner.reason = Reason::OwnerConsumed;
    owner.route = Some(Route::OwnerNotify);
    owner.requested_role = RimFinalRoleValue::Notify;
    owner.peer_role = Some(RimFinalRoleValue::Notify);
    let mut incomplete = explicit.clone();
    incomplete.event_id = 3;
    incomplete.request = None;
    incomplete.origin = Origin::NoArmedProof;
    incomplete.stage = Stage::End;
    incomplete.outcome = Outcome::NotReached;
    incomplete.reason = Reason::Unspecified;
    incomplete.peer = None;
    incomplete.peer_role = None;
    incomplete.stage_errno = None;
    let events = [explicit, owner, incomplete];
    for event in &events {
        input.send(rx::Received::RimFinal(Box::new(event.clone()))).unwrap();
    }
    tokio::time::timeout(BUDGET, wait).await.unwrap().unwrap();
    let deadline = Instant::now() + BUDGET;
    until(deadline, || {
        let a = monitor.snapshot().info_counts.rim_final;
        let e = manager.info_progress().unwrap().rim_final;
        session.progress().rx.info_counts.rim_final.completed == 3
            && a.admitted == 3 && a.evidence_queued == 2
            && e.admitted == 3 && e.queued == 2 && e.written == 0
    }).await;

    let stalled_sample = capture(&session, 3, 20);
    let now = stalled_sample.finished_at;
    assert_eq!(view.history.observe(stalled_sample), SamplingStatus::Interval);
    let stalled = view.history.interval.unwrap().rim_final.unwrap();
    assert_eq!(stalled.kernel.sent_ok, 3);
    assert_eq!(stalled.rx.completed, 3);
    assert_eq!(stalled.receive_unconfirmed, 0);
    assert_eq!(stalled.pending_after.rx, 0);
    assert_eq!(stalled.pending_after.audit, 1);
    assert_eq!(stalled.pending_after.evidence_admission, 1);
    assert_eq!(stalled.pending_after.evidence_write, 2);
    assert_eq!(stalled.evidence.written, 0);
    assert_eq!(stalled.evidence.write_failed, 0);
    let json: serde_json::Value = serde_json::from_str(&view.render(now, 6).unwrap()).unwrap();
    assert_eq!(json["fresh"], true);
    assert_eq!(json["interval"]["rim_final"]["pending_after"]["evidence_write"], 2);

    // The third handoff is pending, not lost or written. Release only after
    // the bounded queue is full; no further events are required for recovery.
    release.send(()).unwrap();
    until(deadline, || {
        let e = manager.info_progress().unwrap().rim_final;
        let a = monitor.snapshot().info_counts.rim_final;
        e.written + e.write_failed == 3 && a.evidence_queued == 3
    }).await;
    let recovered = capture(&session, 3, 30);
    let now = recovered.finished_at;
    assert_eq!(view.history.observe(recovered), SamplingStatus::Interval);
    let delta = view.history.interval.unwrap().rim_final.unwrap();
    assert_eq!(delta.kernel.sent_ok, 0);
    assert_eq!(delta.pending_before, stalled.pending_after);
    assert_eq!(delta.audit_pending_change, -1);
    assert_eq!(delta.evidence_admission_pending_change, -1);
    assert_eq!(delta.evidence_write_pending_change, -2);
    assert_eq!(delta.evidence.written, 3 - u64::from(fail_write));
    assert_eq!(delta.evidence.write_failed, u64::from(fail_write));
    let total = view.history.since_baseline.unwrap().rim_final.unwrap();
    assert_eq!(total.kernel.sent_ok, 3);
    assert_eq!(total.rx.observed, 3);
    assert_eq!(total.audit.evidence_queued, 3);
    assert_eq!(total.evidence.queued, 3);
    assert_eq!(total.evidence.written + total.evidence.write_failed, 3);
    assert_eq!(total.audit.correlation_matched + total.audit.correlation_missing, 0);
    for n in [total.kernel_unresolved_change, total.receive_unconfirmed,
        total.rx_pending_change, total.audit_handoff_difference, total.audit_pending_change,
        total.evidence_handoff_difference, total.evidence_admission_pending_change,
        total.evidence_write_pending_change, total.pending_after.rx, total.pending_after.audit,
        total.pending_after.evidence_admission, total.pending_after.evidence_write] {
        assert_eq!(n, 0);
    }
    let json: serde_json::Value = serde_json::from_str(&view.render(now, 6).unwrap()).unwrap();
    assert_eq!(json["since_baseline"]["rim_final"]["evidence"]["written"], 3 - u64::from(fail_write));
    assert_eq!(json["since_baseline"]["rim_final"]["evidence"]["write_failed"], u64::from(fail_write));
    assert_eq!(json["since_baseline"]["ticket_consumed"]["kernel"]["sent_ok"], 0);


    session.begin_shutdown(deadline).unwrap();
    until(deadline, || session.poll().rx.requests.is_drained()).await;
    until(deadline, || monitor.snapshot().request_producer_drained()).await;
    assert!(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), decision.recv())
        .await.unwrap().is_none());
    session.close_tx_after_producers_drained().unwrap();
    until(deadline, || session.poll().phase == SessionPhase::ReadyToRelease).await;
    let transport = session.release().unwrap();
    assert!(transport.is_clean());
    let r = transport.rx.info_counts;
    assert_eq!(r.rim_final.completed, 3);
    assert_eq!(r.rim_final.failed, 0);
    assert_eq!(r.ticket_consumed, Default::default());

    let audit = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task)
        .await.unwrap().unwrap();
    assert!(audit.all_drained());
    assert!(audit.info.handlers_finished_without_known_failure());
    let a = audit.info_counts.rim_final;
    assert_eq!(a.admitted, 3);
    assert_eq!(a.evidence_queued, 3);
    assert_eq!(a.correlation_matched, 0);
    assert_eq!(a.correlation_missing, 0);
    assert_eq!(a.failed + a.abandoned, 0);

    manager.close_admission().unwrap();
    let report = manager.shutdown_until(deadline).await.unwrap();
    assert_eq!(report.is_clean(), !fail_write && !fail_sync);
    assert_eq!(report.final_sync_ok, !fail_sync);
    let e = report.info_counts.rim_final;
    assert_eq!(e.admitted, 3);
    assert_eq!(e.queued, 3);
    assert_eq!(e.written, 3 - u64::from(fail_write));
    assert_eq!(e.write_failed, u64::from(fail_write));
    assert_eq!(e.queue_failed + e.abandoned_before_queue + e.abandoned_after_queue, 0);
    assert_eq!(report.info_counts.ticket_consumed, Default::default());

    let jsonl = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let mut ids = Vec::new();
    for line in jsonl.lines() {
        let record: AuditLogEntry = serde_json::from_str(line).unwrap();
        assert_eq!(record.log_type, LogType::RimFinal);
        let AuthInfo::RimFinal { rim } = record.auth_info else { panic!("wrong record"); };
        assert_eq!(record.transaction_id, rim.event.request.map(|stamp| stamp.trans_id));
        assert_eq!(rim.event, events[(rim.event.event_id - 1) as usize]);
        ids.push(rim.event.event_id);
    }
    ids.sort_unstable();
    assert_eq!(ids, if fail_write { vec![2, 3] } else { vec![1, 2, 3] });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6a3c3c3c_final_backpressure_and_jsonl_drain() {
    rim_final_evidence_case(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6a3c3c3c_final_write_failure_does_not_change_upstream_outcomes() {
    rim_final_evidence_case(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6a3c3c3c_final_sync_failure_is_not_a_write_failure() {
    rim_final_evidence_case(false, true).await;
}

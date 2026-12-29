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

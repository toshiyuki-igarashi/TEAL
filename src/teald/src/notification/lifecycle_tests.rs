// SPDX-License-Identifier: MIT
use super::*;
use std::time::Duration;
use teal_notify_protocol::{AiNotification, DenyNotification, NotificationPayload, NotificationRequest, PROTOCOL_VERSION};
use tokio::{io::AsyncReadExt, net::UnixListener, sync::oneshot};

fn config(dir: &std::path::Path) -> NotificationTransportConfig {
    NotificationTransportConfig {
        socket_path: dir.join("mailer.sock"),
        recovery_path: dir.join("recovery"),
        shutdown_grace: Duration::from_secs(5),
        ..Default::default()
    }
}

fn ai(id: &str) -> NotificationRequest {
    NotificationRequest {
        version: PROTOCOL_VERSION, notification_id: id.into(), recipients: vec![],
        payload: NotificationPayload::Ai(AiNotification {
            hostname: "host".into(), confidence: 0.99, reason: "test".into(),
            related_event_ids: vec![], program: "/bin/true".into(),
            action: "EXEC".into(), target: "/bin/true".into(),
        }),
    }
}

fn deny(id: &str) -> NotificationRequest {
    NotificationRequest {
        version: PROTOCOL_VERSION, notification_id: format!("DENY-{id}"), recipients: vec![],
        payload: NotificationPayload::Deny(DenyNotification {
            hostname: "host".into(), uid: 1001, pid: None, program: "/bin/true".into(),
            action: "READ".into(), rule_id: Some("test".into()), policy_epoch: 1,
            target_parent: "/tmp".into(), target_samples: vec!["/tmp/probe".into()],
            count: 1, first_seen: "2026-12-25T00:00:00Z".into(),
            last_seen: "2026-12-25T00:00:00Z".into(),
            representative_event_id: id.into(), early_flush: false,
        }),
    }
}

#[tokio::test]
async fn closes_all_admission_and_saves_partial_aggregate_once() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let runtime = start(cfg.clone()).unwrap();
    let handle = runtime.handle();
    let dispatcher = handle.aggregator().unwrap();
    dispatcher.submit(deny("FIRST")).unwrap();
    dispatcher.submit(deny("SECOND")).unwrap();
    handle.try_enqueue_ai(ai("AI-1")).unwrap();
    let report = runtime.shutdown_until(Instant::now() + cfg.shutdown_grace).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(handle.try_enqueue_ai(ai("LATE")), Err(EnqueueError::QueueClosed));
    assert_eq!(handle.try_enqueue_deny(deny("LATE")), Err(EnqueueError::QueueClosed));
    assert_eq!(dispatcher.submit(deny("LATE")), Err(EnqueueError::QueueClosed));
    dispatcher.tick();
    assert!(dispatcher.drain_pending_for_shutdown().is_empty());
    let again = runtime.shutdown_until(Instant::now() + cfg.shutdown_grace).await.unwrap();
    assert_eq!(again.pending, report.pending);
    let jobs = recovery::RecoveryStore::open(&cfg).unwrap().restore_pending().unwrap();
    assert_eq!(jobs.len(), 3);
    assert!(jobs.iter().any(|j| j.request.notification_id == "DAG-SECOND"));
    assert!(jobs.iter().any(|j| j.request.notification_id == "DENY-FIRST"));
}

#[tokio::test]
async fn cancelled_ipc_preserves_uncertainty_and_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let listener = UnixListener::bind(&cfg.socket_path).unwrap();
    let (seen_tx, seen_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let count = stream.read_u32().await.unwrap();
        let mut bytes = vec![0; count as usize];
        stream.read_exact(&mut bytes).await.unwrap();
        seen_tx.send(()).unwrap();
        // Never return mailer acceptance. Keep the connection live until cancelled.
        std::future::pending::<()>().await;
    });
    let runtime = start(cfg.clone()).unwrap();
    runtime.handle().try_enqueue_ai(ai("IN-FLIGHT")).unwrap();
    tokio::time::timeout(Duration::from_secs(2), seen_rx).await.unwrap().unwrap();
    let report = runtime.shutdown_until(Instant::now() + cfg.shutdown_grace).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.pending_uncertain, 1);
    server.abort();
    let _ = server.await;
    let jobs = recovery::RecoveryStore::open(&cfg).unwrap().restore_pending().unwrap();
    assert_eq!(jobs.len(), 1);
    assert!(jobs[0].delivery_uncertain);
    assert_eq!(jobs[0].attempts, 1);
    assert!(jobs[0].first_attempt_ms.is_some());
    assert_eq!(jobs[0].last_error.as_deref(), Some("SHUTDOWN_IPC_UNCERTAIN"));
}

#[tokio::test]
async fn failed_sender_does_not_skip_other_lane_or_aggregate() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let runtime = start(cfg.clone()).unwrap();
    {
        let workers = runtime.workers.lock().unwrap();
        workers.as_ref().unwrap().ai.abort();
    }
    runtime.handle().aggregator().unwrap().submit(deny("FIRST")).unwrap();
    runtime.handle().aggregator().unwrap().submit(deny("SECOND")).unwrap();
    let report = runtime.shutdown_until(Instant::now() + cfg.shutdown_grace).await.unwrap();
    assert!(!report.is_clean());
    assert!(!report.ai_joined);
    assert!(report.deny_joined && report.sweeper_joined && report.emergency_joined);
    assert_eq!(report.snapshot, SnapshotOutcome::Saved);
    let jobs = recovery::RecoveryStore::open(&cfg).unwrap().restore_pending().unwrap();
    assert_eq!(jobs.len(), 2);
}

#[tokio::test]
async fn emergency_queue_preserved_without_mailer() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.ai_queue_capacity = 1;
    cfg.ai_emergency_spool_capacity = 8;
    let runtime = start(cfg.clone()).unwrap();
    // On a current-thread runtime no spawned worker polls before this loop yields.
    let handle = runtime.handle();
    for i in 0..5 {
        handle.try_enqueue_ai(ai(&format!("EMERGENCY-{i}"))).unwrap();
    }
    assert_eq!(handle.stats().ai_emergency_queued, 4);
    let report = runtime.shutdown_until(Instant::now() + cfg.shutdown_grace).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    let jobs = recovery::RecoveryStore::open(&cfg).unwrap().restore_pending().unwrap();
    let ids: std::collections::HashSet<_> = jobs.iter().map(|j| &j.request.notification_id).collect();
    assert_eq!(ids.len(), 5);
}

#[tokio::test]
async fn cancelled_wait_retains_supervisor_and_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let runtime = start(cfg.clone()).unwrap();
    // Deliberately hold a worker join to force a caller timeout without I/O.
    let (release, wait) = oneshot::channel::<()>();
    {
        let mut workers = runtime.workers.lock().unwrap();
        let workers = workers.as_mut().unwrap();
        let old = std::mem::replace(&mut workers.emergency, tokio::spawn(async { Vec::new() }));
        workers.emergency = tokio::spawn(async move {
            let result = old.await.unwrap();
            let _ = wait.await;
            result
        });
    }
    runtime.handle().try_enqueue_ai(ai("WAIT")).unwrap();
    let first = runtime.shutdown_until(Instant::now() + Duration::from_millis(20)).await;
    assert_eq!(first.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(runtime.handle().try_enqueue_ai(ai("LATE")), Err(EnqueueError::QueueClosed));
    release.send(()).unwrap();
    let report = runtime.shutdown_until(Instant::now() + cfg.shutdown_grace).await.unwrap();
    assert!(report.deadline_exceeded);
    assert!(!report.is_clean());
    assert_eq!(report.snapshot, SnapshotOutcome::Saved);
    assert_eq!(report.pending, 1);
}

#[tokio::test]
async fn snapshot_failure_is_not_clean_worker_completion() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.recovery_max_total_bytes = 32;
    let runtime = start(cfg.clone()).unwrap();
    runtime.handle().try_enqueue_ai(ai("SAVE-FAIL")).unwrap();
    let report = runtime.shutdown_until(Instant::now() + cfg.shutdown_grace).await.unwrap();
    assert!(report.ai_joined && report.deny_joined && report.sweeper_joined && report.emergency_joined);
    assert_eq!(report.pending, 1);
    assert!(matches!(&report.snapshot, SnapshotOutcome::Failed(_)));
    assert!(!report.is_clean());
}

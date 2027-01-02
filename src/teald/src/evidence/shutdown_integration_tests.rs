// SPDX-License-Identifier: MIT
//! C5c5e5: real local storage and managed workers, isolated from daemon globals.
//! Only the AI provider and mailer peer are synthetic. No TEAL kernel or IP
//! traffic and no production audit/notification paths are used.
use super::{schema::*, storage::FileStorage, EvidenceBackend, EvidenceManager};
use crate::ai::{
    collector::{collect_ai_event, AiCollectorConfig, NotificationReport},
    emit_notifications_with,
    engine::{AiAnalysisEngine, AiAnalysisOutcome},
    error::AiError,
    lifecycle::{PendingAi, ResultSink},
    provider::AiProvider,
    results::{append_result_to, AiStoredAnalysis},
    types::{AiAnalysisRequest, AiAnalysisResult, AiAnomaly, AiOperationalContext, AiProviderRequest, Severity},
    AggregatorConfig, AiRuntime,
};
use crate::notification::{
    self, ai_event, deny_event, recovery::PendingNotification,
    EnqueueError, NotificationHandle, NotificationTransportConfig, SnapshotOutcome,
};
use chrono::Utc;
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    sync::{atomic::{AtomicUsize, Ordering}, Arc, Mutex},
    time::{Duration, Instant},
};
use teal_notify_protocol::{DeliveryResponse, DeliveryStatus, NotificationPayload, NotificationRequest, MAX_FRAME_LENGTH};
use teal_policy_engine::types::Effect;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::UnixListener, sync::oneshot};

const LIMIT: Duration = Duration::from_secs(10);

fn config(dir: &Path) -> NotificationTransportConfig {
    NotificationTransportConfig {
        socket_path: dir.join("mailer.sock"),
        recovery_path: dir.join("notify"),
        shutdown_grace: LIMIT,
        // No retry exhaustion during the controlled shutdown tests.
        retry_max_elapsed: Duration::from_secs(120),
        ..Default::default()
    }
}

fn entry(id: &str, denied: bool) -> AuditLogEntry {
    AuditLogEntry {
        transaction_id: None,
        ver: "1.5".into(), id: id.into(), ts: Utc::now(), host: "c5c5e5".into(), epoch: 12,
        log_type: if denied { LogType::AccessDenied } else { LogType::AccessAllowed },
        syscall_context: SyscallContext {
            uid: 1001, user: "tealadmin".into(), pid: 42, action: "READ".into(),
            subject: SubjectInfo {
                path: "/usr/bin/cat".into(), hash: "test".into(), script_path: None,
                applet: None, args: None, session_tty: None,
            },
            object: ObjectInfo {
                path: "/opt/teal-test/c5c5e5.txt".into(), inode: 123, device_id: 10,
                kind: "file".into(), new_path: None, new_inode: None, new_device_id: None,
            },
        },
        auth_info: AuthInfo::SlowPath {
            policy_eval: PolicyEvalResult {
                rule_id: "c5c5e5".into(), matched_file: "test.json".into(),
                mpa_level_required: 0,
                decision: if denied { Effect::Deny } else { Effect::Allow },
                response: None, issued_ticket: None, rim_policy: None,
            },
            mpa_proof: Default::default(),
        },
        environment_context: None,
    }
}

#[derive(Default)]
struct Provider {
    calls: AtomicUsize,
    cancelled: AtomicUsize,
    pending: bool,
    entered: Mutex<Option<oneshot::Sender<()>>>,
}

struct Cancelled<'a>(&'a AtomicUsize);
impl Drop for Cancelled<'_> {
    fn drop(&mut self) { self.0.fetch_add(1, Ordering::SeqCst); }
}

#[async_trait::async_trait]
impl AiProvider for Provider {
    fn name(&self) -> &'static str { "c5c5e5-test" }
    async fn set_operational_context(&self, _: &AiOperationalContext) -> Result<(), AiError> {
        Ok(())
    }
    async fn analyze(&self, request: &AiProviderRequest) -> Result<AiAnalysisResult, AiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(sender) = self.entered.lock().unwrap().take() {
            let _ = sender.send(());
        }
        if self.pending {
            let _cancel = Cancelled(&self.cancelled);
            std::future::pending::<()>().await;
            unreachable!();
        }
        Ok(AiAnalysisResult {
            analysis_id: request.analysis_id.clone(),
            anomalies: vec![AiAnomaly {
                severity: Severity::High, attack_type: None, summary: "Synthetic anomaly".into(),
                explanation: "Regression test".into(), confidence_score: 0.99,
                evidence_event_ids: vec![request.events[0].evidence_event_ids[0].clone()],
            }],
        })
    }
}

struct LocalSink {
    handle: NotificationHandle,
    path: PathBuf,
    // Hold acquired-result persistence after notification submission.
    barrier: Mutex<Option<(oneshot::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
}

impl ResultSink for LocalSink {
    fn notify(&self, request: &AiAnalysisRequest, outcome: &AiAnalysisOutcome) -> NotificationReport {
        emit_notifications_with(request, outcome, |event| {
            ai_event::enqueue_to(&self.handle, event, 0.95, &[])
        })
    }
    fn save(&self, record: &AiStoredAnalysis) -> io::Result<()> {
        if let Some((entered, release)) = self.barrier.lock().unwrap().take() {
            let _ = entered.send(());
            release.recv_timeout(LIMIT).map_err(io::Error::other)?;
        }
        append_result_to(&self.path, record)
    }
}

fn manager(
    audit_path: &Path,
    provider: Arc<Provider>,
    sink: Arc<LocalSink>,
) -> EvidenceManager {
    let (input, pending) = PendingAi::prepare(AiRuntime {
        engine: Arc::new(AiAnalysisEngine::new(provider, AggregatorConfig::default())),
        collector: AiCollectorConfig { window: Duration::from_secs(3600), max_events: 1 },
        event_queue_capacity: 8,
        analysis_queue_capacity: 8,
    }, "c5c5e5".into());
    // The production writer and forwarding/filtering functions, with a local
    // file path instead of /var/log/teal and no global singleton installation.
    let managed = super::lifecycle::ManagedEvidence::start(
        8, Arc::new(FileStorage::new(audit_path)), None, Duration::from_secs(3600),
        move |entry| {
            if let Some(event) = collect_ai_event(entry) { input.offer(event); }
        },
        |_| {},
    ).unwrap();
    let ai = pending.start(sink);
    EvidenceManager { backend: EvidenceBackend::Managed(managed), ai: Some(ai) }
}

fn sink(handle: NotificationHandle, path: PathBuf) -> Arc<LocalSink> {
    Arc::new(LocalSink { handle, path, barrier: Mutex::new(None) })
}

fn read_jsonl(path: &Path) -> Vec<serde_json::Value> {
    fs::read_to_string(path).unwrap().lines()
        .map(|line| serde_json::from_str(line).unwrap()).collect()
}

fn audit_ids(path: &Path) -> HashSet<String> {
    read_jsonl(path).into_iter().map(|v| v["id"].as_str().unwrap().to_owned()).collect()
}

fn pending_jobs(cfg: &NotificationTransportConfig) -> Vec<PendingNotification> {
    // Inspect without consuming the actual recovery snapshot.
    let json: serde_json::Value = serde_json::from_slice(
        &fs::read(cfg.recovery_path.join("pending.json")).unwrap()
    ).unwrap();
    assert_eq!(json["version"], 1);
    serde_json::from_value(json["jobs"].clone()).unwrap()
}

async fn record_deny(manager: &EvidenceManager, handle: &NotificationHandle, id: &str) {
    let record = entry(id, true);
    let timestamp = record.ts.to_rfc3339();
    // Match the actual producer ordering: Evidence queue admission before
    // ordinary DENY notification submission.
    manager.send_entry_checked(record).await.unwrap();
    let request = deny_event::build_request(deny_event::ConfirmedDenyEvent {
        audit_id: id, hostname: "c5c5e5", uid: 1001, pid: Some(42),
        program: "/usr/bin/cat", action: "READ", rule_id: Some("c5c5e5"),
        policy_epoch: 12, target: "/opt/teal-test/c5c5e5.txt", timestamp: &timestamp,
    }, &[]).unwrap();
    handle.aggregator().unwrap().submit(request).unwrap();
}

async fn answer(listener: &UnixListener) -> String {
    let (mut stream, _) = listener.accept().await.unwrap();
    let size = stream.read_u32().await.unwrap() as usize;
    assert!((1..=MAX_FRAME_LENGTH).contains(&size));
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await.unwrap();
    let req: NotificationRequest = serde_json::from_slice(&bytes).unwrap();
    let response = DeliveryResponse {
        notification_id: req.notification_id.clone(),
        status: DeliveryStatus::AcceptedBySmtp, error_code: None,
    };
    let bytes = serde_json::to_vec(&response).unwrap();
    stream.write_u32(bytes.len() as u32).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    req.notification_id
}

#[tokio::test]
async fn c5c5e5_acquired_result_late_evidence_and_deny_recover_together() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let results = dir.path().join("ai.jsonl");
    let notify = notification::start_isolated(cfg.clone()).unwrap();
    let handle = notify.handle();
    let provider = Arc::new(Provider::default());
    let local = sink(handle.clone(), results.clone());
    let (entered, reached) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *local.barrier.lock().unwrap() = Some((entered, wait));
    let manager = manager(&audit, provider.clone(), local);

    manager.send_entry_checked(entry("AI-SOURCE", false)).await.unwrap();
    tokio::time::timeout(LIMIT, reached).await.unwrap().unwrap();
    assert_eq!(handle.stats().ai_enqueued, 1);
    // The AI result has already been acquired and handed to Notification,
    // but its durable write is held until after Evidence has drained.
    manager.quiesce_ai();
    manager.send_entry_checked(entry("LATE-ALLOW", false)).await.unwrap();
    record_deny(&manager, &handle, "FIRST").await;
    record_deny(&manager, &handle, "SECOND").await;
    let deadline = Instant::now() + LIMIT;
    let evidence = manager.shutdown_until(deadline).await.unwrap();
    assert!(evidence.is_clean(), "{evidence:?}");
    assert_eq!(evidence.records.completed, 4);
    assert!(manager.send_entry_checked(entry("REJECTED", false)).await.is_err());
    assert_eq!(audit_ids(&audit), HashSet::from(["AI-SOURCE".into(), "LATE-ALLOW".into(), "FIRST".into(), "SECOND".into()]));
    // No final clean AI result while its actual storage task is held.
    assert_eq!(
        manager.shutdown_ai_until(Instant::now() + Duration::from_millis(20))
            .await.unwrap_err().kind(),
        io::ErrorKind::TimedOut,
    );
    release.send(()).unwrap();
    let ai = manager.shutdown_ai_until(deadline).await.unwrap().unwrap();
    assert!(ai.is_clean(), "{ai:?}");
    assert_eq!(ai.input.offered_events, 2);
    assert_eq!(ai.input.shutdown_skipped_events, 1);
    assert_eq!(ai.analysis.unwrap().saved, 1);
    assert_eq!(ai.analysis.unwrap().notifications.submitted, 1);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    let saved = read_jsonl(&results);
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0]["result"]["anomalies"][0]["evidence_event_ids"][0], "AI-SOURCE");
    let id = format!("AI-{}-A1", saved[0]["result"]["analysis_id"].as_str().unwrap());

    let report = notify.shutdown_until(deadline).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.snapshot, SnapshotOutcome::Saved);
    assert_eq!(report.pending, 3);
    let jobs = pending_jobs(&cfg);
    let ids: HashSet<_> = jobs.iter().map(|job| job.request.notification_id.clone()).collect();
    assert_eq!(ids, HashSet::from([id.clone(), "DENY-FIRST".into(), "DAG-SECOND".into()]));
    let ai_job = jobs.iter().find(|j| j.request.notification_id == id).unwrap();
    match &ai_job.request.payload {
        NotificationPayload::Ai(payload) => assert_eq!(payload.related_event_ids, vec!["AI-SOURCE"]),
        _ => panic!("expected AI notification"),
    }
    let deny_job = jobs.iter().find(|j| j.request.notification_id == "DAG-SECOND").unwrap();
    match &deny_job.request.payload {
        NotificationPayload::Deny(payload) => {
            assert_eq!(payload.count, 1);
            assert_eq!(payload.policy_epoch, 12);
            assert_eq!(payload.representative_event_id, "SECOND");
        }
        _ => panic!("expected partial DENY aggregate"),
    }
    drop(notify);

    // Start an isolated fake mailer only AFTER snapshot persistence. Recovery
    // is the real startup path, not a manual resubmission of the test jobs.
    let listener = UnixListener::bind(&cfg.socket_path).unwrap();
    let server = tokio::spawn(async move {
        let mut delivered = HashSet::new();
        for _ in 0..3 { assert!(delivered.insert(answer(&listener).await)); }
        delivered
    });
    let restarted = notification::start_isolated(cfg.clone()).unwrap();
    let delivered = tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
    assert_eq!(delivered, ids);
    tokio::time::timeout(LIMIT, async {
        loop {
            let stats = restarted.handle().stats();
            if stats.ai_accepted == 1 && stats.deny_accepted == 2 { break; }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await.unwrap();
    let recovered = restarted.shutdown_until(Instant::now() + LIMIT).await.unwrap();
    assert!(recovered.is_clean(), "{recovered:?}");
    assert_eq!(recovered.pending, 0);
    assert!(pending_jobs(&cfg).is_empty());
}

#[tokio::test]
async fn c5c5e5_unresolved_provider_cancelled_but_audit_is_durable() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let results = dir.path().join("ai.jsonl");
    let notify = notification::start_isolated(cfg.clone()).unwrap();
    let (entered, reached) = oneshot::channel();
    let provider = Arc::new(Provider {
        pending: true, entered: Mutex::new(Some(entered)), ..Default::default()
    });
    let manager = manager(&audit, provider.clone(), sink(notify.handle(), results.clone()));
    manager.send_entry_checked(entry("PENDING", false)).await.unwrap();
    tokio::time::timeout(LIMIT, reached).await.unwrap().unwrap();
    manager.quiesce_ai();
    manager.send_entry_checked(entry("LATE", false)).await.unwrap();
    let deadline = Instant::now() + LIMIT;
    assert!(manager.shutdown_until(deadline).await.unwrap().is_clean());
    let ai = manager.shutdown_ai_until(deadline).await.unwrap().unwrap();
    assert!(ai.is_clean(), "{ai:?}");
    assert_eq!(ai.analysis.unwrap().cancelled_batches, 1);
    assert_eq!(ai.input.shutdown_skipped_events, 1);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(provider.cancelled.load(Ordering::SeqCst), 1);
    assert_eq!(audit_ids(&audit), HashSet::from(["PENDING".into(), "LATE".into()]));
    assert!(!results.exists());
    let report = notify.shutdown_until(deadline).await.unwrap();
    assert!(report.is_clean());
    assert_eq!(report.pending, 0);
}

#[tokio::test]
async fn c5c5e5_failed_evidence_write_is_not_forwarded_to_ai() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let audit = dir.path().join("missing").join("audit.jsonl");
    let results = dir.path().join("ai.jsonl");
    let notify = notification::start_isolated(cfg.clone()).unwrap();
    let provider = Arc::new(Provider::default());
    let manager = manager(&audit, provider.clone(), sink(notify.handle(), results.clone()));
    manager.send_entry_checked(entry("WRITE-FAILED", false)).await.unwrap();
    manager.quiesce_ai();
    let deadline = Instant::now() + LIMIT;
    let evidence = manager.shutdown_until(deadline).await.unwrap();
    assert!(!evidence.is_clean());
    assert_eq!(evidence.records.failed, 1);
    assert!(!evidence.final_sync_ok);
    let ai = manager.shutdown_ai_until(deadline).await.unwrap().unwrap();
    assert!(ai.is_clean());
    assert_eq!(ai.input.offered_events, 0);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert!(!results.exists());
    let report = notify.shutdown_until(deadline).await.unwrap();
    assert!(report.is_clean());
    assert_eq!(report.pending, 0);
}

#[tokio::test]
async fn c5c5e5_failed_ai_save_does_not_discard_admitted_notification() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let results = dir.path().join("missing").join("ai.jsonl");
    let notify = notification::start_isolated(cfg.clone()).unwrap();
    let handle = notify.handle();
    let provider = Arc::new(Provider::default());
    let local = sink(handle.clone(), results.clone());
    let (entered, reached) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *local.barrier.lock().unwrap() = Some((entered, wait));
    let manager = manager(&audit, provider, local);
    manager.send_entry_checked(entry("SAVE-FAIL", false)).await.unwrap();
    tokio::time::timeout(LIMIT, reached).await.unwrap().unwrap();
    manager.quiesce_ai();
    let deadline = Instant::now() + LIMIT;
    assert!(manager.shutdown_until(deadline).await.unwrap().is_clean());
    release.send(()).unwrap();
    let ai = manager.shutdown_ai_until(deadline).await.unwrap().unwrap();
    assert!(!ai.is_clean());
    assert_eq!(ai.analysis.unwrap().save_failed, 1);
    assert_eq!(ai.analysis.unwrap().notifications.submitted, 1);
    assert!(!results.exists());
    assert_eq!(audit_ids(&audit), HashSet::from(["SAVE-FAIL".into()]));
    let report = notify.shutdown_until(deadline).await.unwrap();
    assert!(report.is_clean());
    assert_eq!(report.pending, 1);
    let jobs = pending_jobs(&cfg);
    assert_eq!(jobs.len(), 1);
    match &jobs[0].request.payload {
        NotificationPayload::Ai(payload) => assert_eq!(payload.related_event_ids, vec!["SAVE-FAIL"]),
        _ => panic!("expected AI"),
    }
}

#[tokio::test]
async fn c5c5e5_early_notification_close_is_reported_not_silent_success() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let results = dir.path().join("ai.jsonl");
    let notify = notification::start_isolated(cfg.clone()).unwrap();
    let handle = notify.handle();
    let deadline = Instant::now() + LIMIT;
    assert!(notify.shutdown_until(deadline).await.unwrap().is_clean());
    let rejected = deny_event::build_request(deny_event::ConfirmedDenyEvent {
        audit_id: "LATE-DENY", hostname: "c5c5e5", uid: 1001, pid: None,
        program: "/usr/bin/cat", action: "READ", rule_id: None,
        policy_epoch: 12, target: "/opt/teal-test/c5c5e5.txt",
        timestamp: "2026-12-25T00:00:00Z",
    }, &[]).unwrap();
    assert_eq!(handle.try_enqueue_deny(rejected), Err(EnqueueError::QueueClosed));
    let local = sink(handle, results.clone());
    let (entered, reached) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *local.barrier.lock().unwrap() = Some((entered, wait));
    let manager = manager(&audit, Arc::new(Provider::default()), local);
    manager.send_entry_checked(entry("LATE-NOTIFY", false)).await.unwrap();
    tokio::time::timeout(LIMIT, reached).await.unwrap().unwrap();
    manager.quiesce_ai();
    assert!(manager.shutdown_until(deadline).await.unwrap().is_clean());
    release.send(()).unwrap();
    let ai = manager.shutdown_ai_until(deadline).await.unwrap().unwrap();
    assert!(!ai.is_clean());
    assert_eq!(ai.analysis.unwrap().notifications.failed, 1);
    assert_eq!(ai.analysis.unwrap().saved, 1);
    assert_eq!(read_jsonl(&results).len(), 1);
    assert_eq!(audit_ids(&audit), HashSet::from(["LATE-NOTIFY".into()]));
    assert!(pending_jobs(&cfg).is_empty());
}

#[tokio::test]
async fn c5c5e5_notification_storage_failure_preserves_audit_and_ai_result() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.recovery_max_total_bytes = 32;
    let audit = dir.path().join("audit.jsonl");
    let results = dir.path().join("ai.jsonl");
    let notify = notification::start_isolated(cfg.clone()).unwrap();
    let handle = notify.handle();
    let local = sink(handle, results.clone());
    let (entered, reached) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *local.barrier.lock().unwrap() = Some((entered, wait));
    let manager = manager(&audit, Arc::new(Provider::default()), local);
    manager.send_entry_checked(entry("SNAPSHOT-FAIL", false)).await.unwrap();
    tokio::time::timeout(LIMIT, reached).await.unwrap().unwrap();
    manager.quiesce_ai();
    let deadline = Instant::now() + LIMIT;
    assert!(manager.shutdown_until(deadline).await.unwrap().is_clean());
    release.send(()).unwrap();
    let ai = manager.shutdown_ai_until(deadline).await.unwrap().unwrap();
    assert!(ai.is_clean());
    assert_eq!(ai.analysis.unwrap().saved, 1);
    assert_eq!(ai.analysis.unwrap().notifications.submitted, 1);
    let report = notify.shutdown_until(deadline).await.unwrap();
    assert!(!report.is_clean());
    assert!(matches!(&report.snapshot, SnapshotOutcome::Failed(_)));
    assert_eq!(report.pending, 1);
    assert_eq!(audit_ids(&audit), HashSet::from(["SNAPSHOT-FAIL".into()]));
    assert_eq!(read_jsonl(&results).len(), 1);
    assert!(!cfg.recovery_path.join("pending.json").exists());
}

#[tokio::test]
async fn c5c5e5_ai_disabled_keeps_deny_evidence_and_notification() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let notify = notification::start_isolated(cfg.clone()).unwrap();
    let managed = super::lifecycle::ManagedEvidence::start(
        8, Arc::new(FileStorage::new(&audit)), None, Duration::from_secs(3600),
        |_| {}, |_| {},
    ).unwrap();
    let manager = EvidenceManager { backend: EvidenceBackend::Managed(managed), ai: None };
    record_deny(&manager, &notify.handle(), "AI-DISABLED").await;
    manager.quiesce_ai();
    let deadline = Instant::now() + LIMIT;
    assert!(manager.shutdown_until(deadline).await.unwrap().is_clean());
    assert!(manager.shutdown_ai_until(deadline).await.unwrap().is_none());
    let report = notify.shutdown_until(deadline).await.unwrap();
    assert!(report.is_clean());
    assert_eq!(report.pending, 1);
    assert_eq!(audit_ids(&audit), HashSet::from(["AI-DISABLED".into()]));
    assert_eq!(pending_jobs(&cfg)[0].request.notification_id, "DENY-AI-DISABLED");
}

// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5e3: AI is advisory. Stop new analyses without blocking Evidence,
//! account for unanalysed input, and join storage/notification work for
//! already acquired results. EOF is established by the Evidence writer.

use std::future::{poll_fn, Future};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio::task::JoinHandle;

use super::collector::{run_analysis_managed, AiCollector, AnalysisReport, CollectorReport};
use super::engine::{AiAnalysisEngine, AiAnalysisOutcome};
use super::notify_bridge::{emit_notifications, NotificationReport};
use super::results::{append_result, AiStoredAnalysis};
use super::types::{AiAnalysisRequest, AiEvent};
use super::AiRuntime;

#[derive(Clone)]
pub(crate) struct AiStop {
    requested: Arc<AtomicBool>,
    signal: Arc<watch::Sender<bool>>,
}

impl AiStop {
    pub(crate) fn new() -> Self {
        let (signal, _) = watch::channel(false);
        Self {
            requested: Arc::new(AtomicBool::new(false)),
            signal: Arc::new(signal),
        }
    }

    pub(crate) fn requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    pub(crate) fn quiesce(&self) {
        self.requested.store(true, Ordering::Release);
        // Serialize the closure boundary with provider polling, not with
        // Evidence queue submission. No guard is held across an await.
        self.signal.send_replace(true);
    }

    pub(crate) async fn wait(&self) {
        let mut rx = self.signal.subscribe();
        loop {
            if *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// A provider poll that already began may finish before quiesce returns.
    /// After that boundary no further poll enters the provider. The caller
    /// also selects on wait() to wake a pending provider on shutdown.
    pub(crate) async fn poll_provider<F: Future>(&self, future: F) -> Option<F::Output> {
        tokio::pin!(future);
        poll_fn(|cx| {
            let boundary = self.signal.borrow();
            if *boundary || self.requested() {
                Poll::Ready(None)
            } else {
                let result = future.as_mut().poll(cx).map(Some);
                drop(boundary);
                result
            }
        }).await
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AiInputReport {
    pub offered_events: u64,
    pub queued_events: u64,
    pub shutdown_skipped_events: u64,
    pub full_dropped_events: u64,
    pub closed_dropped_events: u64,
}

#[derive(Default)]
struct InputCounters {
    offered: AtomicU64,
    queued: AtomicU64,
    skipped: AtomicU64,
    full: AtomicU64,
    closed: AtomicU64,
}

impl InputCounters {
    fn report(&self) -> AiInputReport {
        AiInputReport {
            offered_events: self.offered.load(Ordering::Relaxed),
            queued_events: self.queued.load(Ordering::Relaxed),
            shutdown_skipped_events: self.skipped.load(Ordering::Relaxed),
            full_dropped_events: self.full.load(Ordering::Relaxed),
            closed_dropped_events: self.closed.load(Ordering::Relaxed),
        }
    }
}

/// The Evidence writer owns the only sender. Keep the runtime monitor free
/// of sender clones, so its join cannot keep the collector waiting for EOF.
pub(crate) struct AiInput {
    tx: mpsc::Sender<AiEvent>,
    stop: AiStop,
    counts: Arc<InputCounters>,
    _input_lifetime: oneshot::Sender<()>,
}

impl AiInput {
    pub(crate) fn offer(&self, event: AiEvent) {
        self.counts.offered.fetch_add(1, Ordering::Relaxed);
        if self.stop.requested() {
            self.counts.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // If stop races this try_send, the already admitted event is drained
        // and accounted for by the collector. Never wait on AI capacity.
        match self.tx.try_send(event) {
            Ok(()) => { self.counts.queued.fetch_add(1, Ordering::Relaxed); }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.counts.full.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.counts.closed.fetch_add(1, Ordering::Relaxed);
                eprintln!("[TEAL][AI][WARN] AI event receiver closed");
            }
        }
    }
}

pub(crate) trait ResultSink: Send + Sync + 'static {
    fn notify(&self, request: &AiAnalysisRequest, outcome: &AiAnalysisOutcome) -> NotificationReport;
    fn save(&self, record: &AiStoredAnalysis) -> io::Result<()>;
}

pub(crate) struct ProductionSink;

impl ResultSink for ProductionSink {
    fn notify(&self, request: &AiAnalysisRequest, outcome: &AiAnalysisOutcome) -> NotificationReport {
        emit_notifications(request, outcome)
    }

    fn save(&self, record: &AiStoredAnalysis) -> io::Result<()> {
        append_result(record)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiShutdownReport {
    pub input: AiInputReport,
    pub collector: Option<CollectorReport>,
    pub analysis: Option<AnalysisReport>,
}

impl AiShutdownReport {
    /// Provider outages, ordinary full-queue drops and deliberate shutdown
    /// skips are advisory, not missing durable audit records. Unexpected
    /// channel loss, task failure, or acquired-result handoff failure is not
    /// a clean completion.
    pub fn is_clean(&self) -> bool {
        let (Some(c), Some(a)) = (self.collector, self.analysis) else {
            return false;
        };
        self.input.closed_dropped_events == 0
            && self.input.offered_events == self.input.queued_events
                + self.input.shutdown_skipped_events + self.input.full_dropped_events
                + self.input.closed_dropped_events
            && self.input.queued_events == c.received_events
            && c.is_accounted()
            && c.closed_dropped_batches == 0
            && c.submitted_batches == a.received_batches
            && c.submitted_events == a.received_events
            && a.is_accounted()
            && a.save_failed == 0
            && a.notifications.failed == 0
    }
}

/// Channel construction before Evidence startup; no AI tasks are started
/// until Evidence succeeds.
pub(crate) struct PendingAi {
    stop: AiStop,
    counts: Arc<InputCounters>,
    collector: AiCollector,
    rx: mpsc::Receiver<AiEvent>,
    analysis_tx: mpsc::Sender<AiAnalysisRequest>,
    analysis_rx: mpsc::Receiver<AiAnalysisRequest>,
    engine: Arc<AiAnalysisEngine>,
    input_done: oneshot::Receiver<()>,
}

impl PendingAi {
    pub(crate) fn prepare(runtime: AiRuntime, host: String) -> (AiInput, Self) {
        let stop = AiStop::new();
        let counts = Arc::new(InputCounters::default());
        let (tx, rx) = mpsc::channel(runtime.event_queue_capacity);
        let (analysis_tx, analysis_rx) = mpsc::channel(runtime.analysis_queue_capacity);
        let (input_lifetime, input_done) = oneshot::channel();
        let input = AiInput { tx, stop: stop.clone(), counts: counts.clone(), _input_lifetime: input_lifetime };
        let pending = Self {
            stop, counts, rx, analysis_tx, analysis_rx, input_done,
            collector: AiCollector::new(host, runtime.collector),
            engine: runtime.engine,
        };
        (input, pending)
    }

    pub(crate) fn start(self, sink: Arc<dyn ResultSink>) -> ManagedAi {
        let Self { stop, counts, collector, rx, analysis_tx, analysis_rx, engine, input_done } = self;
        let collector_job = tokio::spawn(collector.run_managed(rx, analysis_tx, Some(stop.clone())));
        let analysis_job = tokio::spawn(run_analysis_managed(engine, analysis_rx, Some(stop.clone()), sink));
        // Supervisor owns both handles. Waiting on it borrows its handle;
        // a timeout/cancelled wait cannot detach the actual workers.
        let supervisor = tokio::spawn(async move {
            let (collector, analysis) = tokio::join!(collector_job, analysis_job);
            let collector = collector.map_err(|e| eprintln!("[TEAL][AI][ERROR] collector join: {e}")).ok();
            let analysis = analysis.map_err(|e| eprintln!("[TEAL][AI][ERROR] analysis join: {e}")).ok();
            // Even on collector panic, do not take a final input snapshot
            // while Evidence can still offer events.
            let _ = input_done.await;
            AiShutdownReport { input: counts.report(), collector, analysis }
        });
        ManagedAi { stop, completion: Mutex::new(Completion::Running(supervisor)) }
    }
}

enum Completion {
    Running(JoinHandle<AiShutdownReport>),
    Finished(Result<AiShutdownReport, String>),
}

pub(crate) struct ManagedAi {
    stop: AiStop,
    completion: Mutex<Completion>,
}

impl ManagedAi {
    pub(crate) fn quiesce(&self) {
        self.stop.quiesce();
    }

    pub(crate) async fn wait(&self) -> io::Result<AiShutdownReport> {
        let mut completion = self.completion.lock().await;
        if let Completion::Running(handle) = &mut *completion {
            let result = handle.await.map_err(|e| format!("AI supervisor failed: {e}"));
            *completion = Completion::Finished(result);
        }
        match &*completion {
            Completion::Finished(Ok(report)) => Ok(*report),
            Completion::Finished(Err(error)) => Err(io::Error::other(error.clone())),
            Completion::Running(_) => unreachable!(),
        }
    }

    pub(crate) async fn shutdown_until(&self, deadline: Instant) -> io::Result<AiShutdownReport> {
        self.quiesce();
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), self.wait())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "AI shutdown incomplete; workers may still be running"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai::collector::AiCollectorConfig;
    use crate::ai::error::AiError;
    use crate::ai::provider::AiProvider;
    use crate::ai::types::{AiAnalysisResult, AiAnomaly, AiOperationalContext, AiProviderRequest, Severity};
    use crate::ai::AggregatorConfig;
    use crate::evidence::schema::LogType;
    use chrono::Utc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    const LIMIT: Duration = Duration::from_secs(5);

    fn event(id: &str) -> AiEvent {
        AiEvent {
            event_id: id.into(),
            timestamp: Utc::now(),
            log_type: LogType::AccessAllowed,
            epoch: 12,
            user: "tealadmin".into(),
            pid: 1,
            action: "READ".into(),
            binary: "/usr/bin/cat".into(),
            script_path: None,
            applet: None,
            args: None,
            target_path: "/opt/teal-test/ai.txt".into(),
            target_kind: "file".into(),
            new_path: None,
            remote_client: None,
            rule: None,
            ticket_id: None,
        }
    }

    fn request(id: &str) -> AiAnalysisRequest {
        let now = Utc::now();
        AiAnalysisRequest {
            analysis_id: id.into(),
            host: "test".into(),
            time_window_start: now,
            time_window_end: now,
            events: vec![event(id)],
        }
    }

    #[derive(Default)]
    struct Provider {
        calls: AtomicUsize,
        cancelled: AtomicUsize,
        entered: StdMutex<Option<oneshot::Sender<()>>>,
        pending: bool,
        fail: bool,
    }

    struct Cancellation<'a>(&'a AtomicUsize);
    impl Drop for Cancellation<'_> {
        fn drop(&mut self) { self.0.fetch_add(1, Ordering::SeqCst); }
    }

    #[async_trait::async_trait]
    impl AiProvider for Provider {
        fn name(&self) -> &'static str { "c5c5e3-test" }
        async fn set_operational_context(&self, _: &AiOperationalContext) -> Result<(), AiError> {
            Ok(())
        }

        async fn analyze(&self, request: &AiProviderRequest) -> Result<AiAnalysisResult, AiError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(entered) = self.entered.lock().unwrap().take() {
                let _ = entered.send(());
            }
            if self.pending {
                let _cancel = Cancellation(&self.cancelled);
                std::future::pending::<()>().await;
                unreachable!();
            }
            if self.fail {
                return Err(AiError::Timeout);
            }
            Ok(AiAnalysisResult {
                analysis_id: request.analysis_id.clone(),
                anomalies: vec![AiAnomaly {
                    severity: Severity::High,
                    attack_type: None,
                    summary: "Test anomaly".into(),
                    explanation: "Test only".into(),
                    evidence_event_ids: vec![request.events[0].evidence_event_ids[0].clone()],
                    confidence_score: 0.99,
                }],
            })
        }
    }

    #[derive(Default)]
    struct Sink {
        notifications: AtomicUsize,
        saves: AtomicUsize,
        notify_failed: bool,
        save_failed: bool,
        saving: StdMutex<Option<(oneshot::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    impl ResultSink for Sink {
        fn notify(&self, _: &AiAnalysisRequest, outcome: &AiAnalysisOutcome) -> NotificationReport {
            let count = outcome.result.anomalies.len();
            self.notifications.fetch_add(count, Ordering::SeqCst);
            if self.notify_failed {
                NotificationReport { failed: count as u64, ..Default::default() }
            } else {
                NotificationReport { submitted: count as u64, ..Default::default() }
            }
        }

        fn save(&self, _: &AiStoredAnalysis) -> io::Result<()> {
            self.saves.fetch_add(1, Ordering::SeqCst);
            if let Some((entered, release)) = self.saving.lock().unwrap().take() {
                let _ = entered.send(());
                release.recv_timeout(LIMIT).map_err(io::Error::other)?;
            }
            if self.save_failed { Err(io::Error::other("injected AI save failure")) } else { Ok(()) }
        }
    }

    fn prepare(provider: Arc<Provider>, capacity: usize, max_events: usize) -> (AiInput, PendingAi) {
        PendingAi::prepare(AiRuntime {
            engine: Arc::new(AiAnalysisEngine::new(provider, AggregatorConfig::default())),
            collector: AiCollectorConfig { window: Duration::from_secs(3600), max_events },
            event_queue_capacity: capacity,
            analysis_queue_capacity: capacity,
        }, "test-host".into())
    }

    async fn finish(runtime: &ManagedAi) -> AiShutdownReport {
        runtime.shutdown_until(Instant::now() + LIMIT).await.unwrap()
    }

    #[tokio::test]
    async fn c5c5e3_shutdown_skips_input_and_preserves_full_drop_count() {
        let provider = Arc::new(Provider::default());
        let (input, pending) = prepare(provider.clone(), 1, 1);
        input.offer(event("queued"));
        input.offer(event("full"));
        pending.stop.quiesce();
        input.offer(event("skipped"));
        let runtime = pending.start(Arc::new(Sink::default()));
        drop(input);
        let report = finish(&runtime).await;
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.input.offered_events, 3);
        assert_eq!(report.input.queued_events, 1);
        assert_eq!(report.input.full_dropped_events, 1);
        assert_eq!(report.input.shutdown_skipped_events, 1);
        assert_eq!(report.collector.unwrap().shutdown_skipped_events, 1);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn c5c5e3_collector_discards_partial_window_after_stop() {
        let stop = AiStop::new();
        let collector = AiCollector::new("host".into(), AiCollectorConfig {
            window: Duration::from_secs(3600), max_events: 10,
        });
        let (tx, rx) = mpsc::channel(1);
        let (analysis_tx, mut analysis_rx) = mpsc::channel(1);
        tx.send(event("partial")).await.unwrap();
        let run = collector.run_managed(rx, analysis_tx, Some(stop.clone()));
        tokio::pin!(run);
        tokio::select! {
            biased;
            _ = &mut run => panic!("collector must wait for input EOF"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(tx.capacity(), 1); // input is already in the local window
        stop.quiesce();
        drop(tx);
        let result = tokio::time::timeout(LIMIT, run).await.unwrap();
        assert_eq!(result.received_events, 1);
        assert_eq!(result.shutdown_skipped_events, 1);
        assert!(result.is_accounted());
        assert!(analysis_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn c5c5e3_analysis_stop_cancels_inflight_and_skips_queued_requests() {
        let (entered, waiting) = oneshot::channel();
        let provider = Arc::new(Provider {
            pending: true,
            entered: StdMutex::new(Some(entered)),
            ..Default::default()
        });
        let engine = Arc::new(AiAnalysisEngine::new(provider.clone(), AggregatorConfig::default()));
        let stop = AiStop::new();
        let sink = Arc::new(Sink::default());
        let (tx, rx) = mpsc::channel(2);
        tx.send(request("first")).await.unwrap();
        let worker = tokio::spawn(run_analysis_managed(engine, rx, Some(stop.clone()), sink.clone()));
        tokio::time::timeout(LIMIT, waiting).await.unwrap().unwrap();
        tx.send(request("second")).await.unwrap();
        stop.quiesce();
        drop(tx);
        let report = tokio::time::timeout(LIMIT, worker).await.unwrap().unwrap();
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.cancelled.load(Ordering::SeqCst), 1);
        assert_eq!(report.cancelled_batches, 1);
        assert_eq!(report.skipped_batches, 1);
        assert_eq!(report.results_obtained, 0);
        assert_eq!(sink.saves.load(Ordering::SeqCst), 0);
        assert!(report.is_accounted());
    }

    #[tokio::test]
    async fn c5c5e3_acquired_result_survives_stop_and_wait_timeout() {
        let (entered, waiting) = oneshot::channel();
        let (release, blocking) = std::sync::mpsc::channel();
        let sink = Arc::new(Sink {
            saving: StdMutex::new(Some((entered, blocking))),
            ..Default::default()
        });
        let provider = Arc::new(Provider::default());
        let (input, pending) = prepare(provider.clone(), 4, 1);
        let runtime = pending.start(sink.clone());
        input.offer(event("analysed"));
        tokio::time::timeout(LIMIT, waiting).await.unwrap().unwrap();
        runtime.quiesce();
        input.offer(event("skipped"));
        drop(input);
        assert_eq!(sink.notifications.load(Ordering::SeqCst), 1);
        let err = runtime.shutdown_until(Instant::now() + Duration::from_millis(20)).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        release.send(()).unwrap();
        let report = finish(&runtime).await;
        assert!(report.is_clean(), "{report:?}");
        let analysis = report.analysis.unwrap();
        assert_eq!(analysis.results_obtained, 1);
        assert_eq!(analysis.saved, 1);
        assert_eq!(analysis.notifications.submitted, 1);
        assert_eq!(report.input.shutdown_skipped_events, 1);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
        assert_eq!(finish(&runtime).await, report);
    }

    #[tokio::test]
    async fn c5c5e3_result_save_and_notification_failures_are_independent() {
        let sink = Arc::new(Sink {
            notify_failed: true, save_failed: true, ..Default::default()
        });
        let (input, pending) = prepare(Arc::new(Provider::default()), 4, 2);
        let runtime = pending.start(sink.clone());
        input.offer(event("one"));
        drop(input); // ordinary EOF flushes partial window without stop
        let report = tokio::time::timeout(LIMIT, runtime.wait()).await.unwrap().unwrap();
        let analysis = report.analysis.unwrap();
        assert!(analysis.is_accounted());
        assert_eq!(analysis.results_obtained, 1);
        assert_eq!(analysis.save_failed, 1);
        assert_eq!(analysis.notifications.failed, 1);
        assert_eq!(sink.saves.load(Ordering::SeqCst), 1);
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5e3_provider_failure_is_not_shutdown_cancellation() {
        let (input, pending) = prepare(Arc::new(Provider { fail: true, ..Default::default() }), 4, 2);
        let runtime = pending.start(Arc::new(Sink::default()));
        input.offer(event("one"));
        drop(input);
        let report = tokio::time::timeout(LIMIT, runtime.wait()).await.unwrap().unwrap();
        let analysis = report.analysis.unwrap();
        assert_eq!(analysis.analysis_failed_batches, 1);
        assert_eq!(analysis.cancelled_batches, 0);
        assert!(report.is_clean()); // advisory provider failure is reported
    }

    #[tokio::test]
    async fn c5c5e3_analysis_queue_full_is_nonblocking_and_counted() {
        let collector = AiCollector::new("host".into(), AiCollectorConfig {
            window: Duration::from_secs(3600), max_events: 1,
        });
        let (tx, rx) = mpsc::channel(2);
        let (analysis_tx, mut analysis_rx) = mpsc::channel(1);
        tx.send(event("first")).await.unwrap();
        tx.send(event("second")).await.unwrap();
        drop(tx);
        let report = tokio::time::timeout(LIMIT, collector.run_managed(rx, analysis_tx, None)).await.unwrap();
        assert_eq!(report.submitted_batches, 1);
        assert_eq!(report.full_dropped_batches, 1);
        assert_eq!(report.full_dropped_events, 1);
        assert!(report.is_accounted());
        assert_eq!(analysis_rx.recv().await.unwrap().events[0].event_id, "first");
        assert!(analysis_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn c5c5e3_closed_analysis_queue_is_not_full_drop() {
        let collector = AiCollector::new("host".into(), AiCollectorConfig {
            window: Duration::from_secs(3600), max_events: 1,
        });
        let (tx, rx) = mpsc::channel(1);
        let (analysis_tx, analysis_rx) = mpsc::channel(1);
        drop(analysis_rx);
        tx.send(event("one")).await.unwrap();
        drop(tx);
        let report = tokio::time::timeout(LIMIT, collector.run_managed(rx, analysis_tx, None)).await.unwrap();
        assert_eq!(report.closed_dropped_batches, 1);
        assert_eq!(report.closed_dropped_events, 1);
        assert_eq!(report.full_dropped_batches, 0);
        assert!(report.is_accounted());
    }

    #[tokio::test]
    async fn c5c5e3_provider_poll_is_not_entered_after_stop() {
        let stop = AiStop::new();
        stop.quiesce();
        let calls = AtomicUsize::new(0);
        let result = stop.poll_provider(async { calls.fetch_add(1, Ordering::SeqCst) }).await;
        assert!(result.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn c5c5e3_wait_does_not_complete_before_evidence_input_eof() {
        let (input, pending) = prepare(Arc::new(Provider::default()), 1, 1);
        let runtime = pending.start(Arc::new(Sink::default()));
        let err = runtime.shutdown_until(Instant::now() + Duration::from_millis(20)).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        input.offer(event("late"));
        drop(input);
        let report = finish(&runtime).await;
        assert_eq!(report.input.shutdown_skipped_events, 1);
        assert!(report.is_clean());
    }

    #[tokio::test]
    async fn c5c5e3_disabled_ai_has_no_worker_to_join() {
        let (manager, _rx) = crate::evidence::EvidenceManager::isolated_test_manager(1);
        manager.quiesce_ai();
        assert!(manager.shutdown_ai_until(Instant::now() + LIMIT).await.unwrap().is_none());
    }
}

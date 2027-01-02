// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

use chrono::{DateTime, Utc};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::time::{self, Duration, Instant};
use uuid::Uuid;

use crate::ai::engine::AiAnalysisEngine;
use crate::ai::results::AiStoredAnalysis;
use super::lifecycle::{AiStop, ProductionSink, ResultSink};
pub use super::notify_bridge::NotificationReport;
use crate::ai::types::AiAnalysisRequest;
use crate::ai::types::AiEvent;
use crate::evidence::schema::{AuditLogEntry, AuthInfo};
use teal_policy_engine::types::Effect;

static AI_ANALYSIS_BATCHES_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Collectorの設定
#[derive(Debug, Clone)]
pub struct AiCollectorConfig {
    pub window: Duration,
    pub max_events: usize,
}

impl Default for AiCollectorConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(60),
            max_events: 4096,
        }
    }
}

/// AI監査イベント収集器
pub struct AiCollector {
    host: String,
    config: AiCollectorConfig,
    events: Vec<AiEvent>,
    window_start: DateTime<Utc>,
}

impl AiCollector {
    pub fn new(host: String, config: AiCollectorConfig) -> Self {
        assert!(config.window > Duration::ZERO);
        assert!(config.max_events > 0);

        Self {
            host,
            config,
            events: Vec::new(),
            window_start: Utc::now(),
        }
    }

    /// 現在蓄積しているイベントから分析要求を生成
    fn flush(&mut self, end_time: DateTime<Utc>) -> Option<AiAnalysisRequest> {
        let events = std::mem::take(&mut self.events);
        let start_time = self.window_start;

        self.window_start = end_time;

        if events.is_empty() {
            return None;
        }

        Some(AiAnalysisRequest {
            analysis_id: Uuid::new_v4().to_string(),
            host: self.host.clone(),
            time_window_start: start_time,
            time_window_end: end_time,
            events,
        })
    }

    /// Nonblocking optional handoff; account for both batches and events.
    fn submit(
        request: AiAnalysisRequest,
        tx: &mpsc::Sender<AiAnalysisRequest>,
        stop: Option<&AiStop>,
        report: &mut CollectorReport,
    ) {
        let count = request.events.len() as u64;
        if stop.is_some_and(AiStop::requested) {
            report.shutdown_skipped_events += count;
            report.shutdown_skipped_batches += 1;
            return;
        }
        match tx.try_send(request) {
            Ok(()) => {
                report.submitted_batches += 1;
                report.submitted_events += count;
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                eprintln!("[WARN] AI analysis queue full; analysis batch dropped");
                AI_ANALYSIS_BATCHES_DROPPED.fetch_add(1, Ordering::Relaxed);
                report.full_dropped_batches += 1;
                report.full_dropped_events += count;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                eprintln!("[WARN] AI analysis receiver closed");
                report.closed_dropped_batches += 1;
                report.closed_dropped_events += count;
            }
        }
    }

    /// Existing standalone interface (including smoke test): normal EOF
    /// still flushes the last window. Managed shutdown uses explicit stop.
    pub async fn run(self, rx: mpsc::Receiver<AiEvent>, analysis_tx: mpsc::Sender<AiAnalysisRequest>) {
        let _ = self.run_managed(rx, analysis_tx, None).await;
    }

    pub(crate) async fn run_managed(
        mut self,
        mut rx: mpsc::Receiver<AiEvent>,
        analysis_tx: mpsc::Sender<AiAnalysisRequest>,
        stop: Option<AiStop>,
    ) -> CollectorReport {
        let mut report = CollectorReport::default();
        let window = self.config.window;
        let mut interval = time::interval_at(Instant::now() + window, window);
        interval.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let mut quiescing = false;
        loop {
            if quiescing || stop.as_ref().is_some_and(AiStop::requested) {
                // Discard the local window, then drain all previously queued
                // events until Evidence drops its sender. Never flush to AI.
                report.shutdown_skipped_events += self.events.len() as u64;
                self.events.clear();
                while rx.recv().await.is_some() {
                    report.received_events += 1;
                    report.shutdown_skipped_events += 1;
                }
                break;
            }

            tokio::select! {
                // Preserve the original unbiased event/timer scheduling.
                _ = wait_stop(stop.as_ref()) => { quiescing = true; }
                event = rx.recv() => {
                    match event {
                        Some(event) => {
                            report.received_events += 1;
                            self.events.push(event);
                            if self.events.len() >= self.config.max_events {
                                if let Some(request) = self.flush(Utc::now()) {
                                    Self::submit(request, &analysis_tx, stop.as_ref(), &mut report);
                                }
                            }
                        }
                        None => {
                            if let Some(request) = self.flush(Utc::now()) {
                                Self::submit(request, &analysis_tx, stop.as_ref(), &mut report);
                            }
                            break;
                        }
                    }
                }
                _ = interval.tick() => {
                    if let Some(request) = self.flush(Utc::now()) {
                        Self::submit(request, &analysis_tx, stop.as_ref(), &mut report);
                    }
                }
            }
        }
        report
    }

}

/// 管理対象外パスへのアクションを示す特殊チケットID
pub const NOT_MANAGED_TICKET_ID: &str = "T-000000000";

/// 監査ログエントリが AI 分析の対象かどうかを客観的に判定
pub fn is_target_for_ai(log: &AuditLogEntry) -> bool {
    use crate::evidence::schema::LogType;
    if matches!(log.log_type, LogType::ResponseError | LogType::MpaEpochRejected | LogType::RimFinal) {
        return false;
    }

    // 管理操作はAI分析対象外
    if matches!(
        log.syscall_context.action.as_str(),
        "enable enforce mode"
            | "disable enforce mode"
            | "update policies"
            | "flush caches and lockdown"
    ) {
        return false;
    }

    match &log.auth_info {
        // Fast Pathは対象外
        AuthInfo::FastPath { .. } | AuthInfo::KernelRejection { .. } | AuthInfo::RimFinal { .. } => false,

        AuthInfo::SlowPath { policy_eval, .. } => {
            // 管理対象外は除外
            if policy_eval
                .issued_ticket
                .as_ref()
                .is_some_and(|ticket| ticket.ticket_id == NOT_MANAGED_TICKET_ID)
            {
                return false;
            }

            // Allow / AuditOnlyのみ対象
            matches!(policy_eval.decision, Effect::Allow | Effect::AuditOnly)
        }
    }
}

/// 監査ログエントリを評価し、AI 分析対象であれば AiEvent に変換して返す
pub fn collect_ai_event(log: &AuditLogEntry) -> Option<AiEvent> {
    if is_target_for_ai(log) {
        Some(AiEvent::from(log))
    } else {
        None
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CollectorReport {
    pub received_events: u64,
    pub submitted_batches: u64,
    pub submitted_events: u64,
    pub full_dropped_batches: u64,
    pub full_dropped_events: u64,
    pub closed_dropped_batches: u64,
    pub closed_dropped_events: u64,
    // Already formed batches discarded at the stop boundary. Other skipped
    // events may never have formed a batch.
    pub shutdown_skipped_batches: u64,
    pub shutdown_skipped_events: u64,
}

impl CollectorReport {
    pub fn is_accounted(&self) -> bool {
        self.received_events == self.submitted_events + self.full_dropped_events
            + self.closed_dropped_events + self.shutdown_skipped_events
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AnalysisReport {
    pub received_batches: u64,
    pub received_events: u64,
    pub skipped_batches: u64,
    pub skipped_events: u64,
    pub cancelled_batches: u64,
    pub cancelled_events: u64,
    pub analysis_failed_batches: u64,
    pub analysis_failed_events: u64,
    pub results_obtained: u64,
    pub analysed_events: u64,
    pub saved: u64,
    pub save_failed: u64,
    pub anomalies: u64,
    pub notifications: NotificationReport,
}

impl AnalysisReport {
    pub fn is_accounted(&self) -> bool {
        self.received_batches == self.skipped_batches + self.cancelled_batches
            + self.analysis_failed_batches + self.results_obtained
            && self.received_events == self.skipped_events + self.cancelled_events
                + self.analysis_failed_events + self.analysed_events
            && self.results_obtained == self.saved + self.save_failed
            && self.anomalies == self.notifications.submitted
                + self.notifications.filtered + self.notifications.failed
    }
}

async fn wait_stop(stop: Option<&AiStop>) {
    match stop {
        Some(stop) => stop.wait().await,
        None => std::future::pending::<()>().await,
    }
}

/// Existing standalone worker API; managed mode records completion.
pub async fn run_ai_analysis_worker(
    engine: Arc<AiAnalysisEngine>,
    rx: mpsc::Receiver<AiAnalysisRequest>,
) {
    let _ = run_analysis_managed(engine, rx, None, Arc::new(ProductionSink)).await;
}

pub(crate) async fn run_analysis_managed(
    engine: Arc<AiAnalysisEngine>,
    mut rx: mpsc::Receiver<AiAnalysisRequest>,
    stop: Option<AiStop>,
    sink: Arc<dyn ResultSink>,
) -> AnalysisReport {
    let mut report = AnalysisReport::default();
    while let Some(request) = rx.recv().await {
        let count = request.events.len() as u64;
        report.received_batches += 1;
        report.received_events += count;
        if stop.as_ref().is_some_and(AiStop::requested) {
            report.skipped_batches += 1;
            report.skipped_events += count;
            continue;
        }

        // A ready stop wins over a result not yet observed. Once an outcome
        // is obtained, do NOT select cancellation around notify or save.
        let result = tokio::select! {
            biased;
            _ = wait_stop(stop.as_ref()) => Ok(None),
            result = engine.analyze_controlled(&request, stop.as_ref()) => result,
        };
        match result {
            Ok(Some(outcome)) => {
                report.results_obtained += 1;
                report.analysed_events += count;
                report.anomalies += outcome.result.anomalies.len() as u64;
                let notifications = sink.notify(&request, &outcome);
                report.notifications.submitted += notifications.submitted;
                report.notifications.filtered += notifications.filtered;
                report.notifications.failed += notifications.failed;

                let record = AiStoredAnalysis::from_outcome(&request, engine.provider_name(), outcome);
                let id = record.result.analysis_id.clone();
                let anomaly_count = record.result.anomalies.len();
                let sink = sink.clone();
                match tokio::task::spawn_blocking(move || sink.save(&record)).await {
                    Ok(Ok(())) => {
                        report.saved += 1;
                        eprintln!("[INFO] AI analysis saved: id={}, anomalies={}", id, anomaly_count);
                    }
                    Ok(Err(e)) => {
                        report.save_failed += 1;
                        eprintln!("[ERROR] AI analysis save failed: id={}, error={}", id, e);
                    }
                    Err(e) => {
                        report.save_failed += 1;
                        eprintln!("[ERROR] AI analysis storage task failed: id={}, error={}", id, e);
                    }
                }
            }
            Ok(None) => {
                report.cancelled_batches += 1;
                report.cancelled_events += count;
            }
            Err(e) => {
                report.analysis_failed_batches += 1;
                report.analysis_failed_events += count;
                eprintln!("[WARN] AI analysis failed: id={}, error={}", request.analysis_id, e);
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::schema::{
        AuditLogEntry, AuthInfo, IssuedTicketInfo, LogType, ObjectInfo, PolicyEvalResult,
        SubjectInfo, SyscallContext,
    };
    use chrono::Utc;

    fn make_test_audit_entry(ticket_id: Option<&str>, effect: Effect) -> AuditLogEntry {
        AuditLogEntry {
            transaction_id: None,
            ver: "1.5".to_string(),
            id: "evt-001".to_string(),
            ts: Utc::now(),
            host: "test-host".to_string(),
            epoch: 1,
            log_type: LogType::AccessAllowed, // 判定には使用されない
            syscall_context: SyscallContext {
                uid: 0,
                user: "root".to_string(),
                pid: 1000,
                action: "OPEN".to_string(),
                subject: SubjectInfo {
                    path: "/bin/ls".to_string(),
                    hash: "".to_string(),
                    script_path: None,
                    applet: None,
                    args: None,
                    session_tty: None,
                },
                object: ObjectInfo {
                    path: "/data/file.txt".to_string(),
                    inode: 0,
                    device_id: 0,
                    kind: "file".to_string(),
                    new_path: None,
                    new_inode: None,
                    new_device_id: None,
                },
            },
            auth_info: AuthInfo::SlowPath {
                policy_eval: PolicyEvalResult {
                    rule_id: "rule_1".to_string(),
                    matched_file: "".to_string(),
                    mpa_level_required: 0,
                    decision: effect,
                    response: None, rim_policy: None,
                    issued_ticket: ticket_id.map(|id| IssuedTicketInfo {
                        ticket_id: id.to_string(),
                        ttl_sec: 0,
                    }),
                },
                mpa_proof: Default::default(),
            },
            environment_context: None,
        }
    }

    #[test]
    fn test_filter_not_managed() {
        // T-000000000 の場合は除外されること
        let entry = make_test_audit_entry(Some(NOT_MANAGED_TICKET_ID), Effect::Allow);
        assert!(!is_target_for_ai(&entry));
        assert!(collect_ai_event(&entry).is_none());
    }

    #[test]
    fn test_filter_effects() {
        // Allow: 対象
        let allow_entry = make_test_audit_entry(Some("T-000000001"), Effect::Allow);
        assert!(is_target_for_ai(&allow_entry));
        assert!(collect_ai_event(&allow_entry).is_some());

        // AuditOnly: 対象
        let audit_entry = make_test_audit_entry(Some("T-000000002"), Effect::AuditOnly);
        assert!(is_target_for_ai(&audit_entry));
        assert!(collect_ai_event(&audit_entry).is_some());

        // NeedApproval: 対象外
        let na_entry = make_test_audit_entry(None, Effect::NeedApproval);
        assert!(!is_target_for_ai(&na_entry));
        assert!(collect_ai_event(&na_entry).is_none());

        // Deny: 対象外
        let deny_entry = make_test_audit_entry(None, Effect::Deny);
        assert!(!is_target_for_ai(&deny_entry));
        assert!(collect_ai_event(&deny_entry).is_none());
    }

    #[test]
    fn test_filter_management_actions() {
        let actions = [
            "enable enforce mode",
            "disable enforce mode",
            "update policies",
            "flush caches and lockdown",
        ];

        for action in actions {
            let mut entry = make_test_audit_entry(None, Effect::Allow);

            entry.syscall_context.action = action.to_string();

            assert!(
                !is_target_for_ai(&entry),
                "Management action should be excluded: {}",
                action
            );

            assert!(collect_ai_event(&entry).is_none());
        }
    }

    #[tokio::test]
    async fn test_collector_pipeline_batch_and_submit() {
        let host = "test-host".to_string();
        let config = AiCollectorConfig {
            window: Duration::from_secs(60),
            max_events: 5, // 5件で即時フラッシュ
        };

        let (ai_tx, ai_rx) = mpsc::channel(16);
        let (analysis_tx, mut analysis_rx) = mpsc::channel(4);

        let collector = AiCollector::new(host, config);

        // Collectorをバックグラウンド実行
        tokio::spawn(collector.run(ai_rx, analysis_tx));

        // 1. イベントを5件投入（max_events到達による即時フラッシュを検証）
        for i in 0..5 {
            let entry = make_test_audit_entry(Some("T-000000001"), Effect::Allow);
            let mut event = collect_ai_event(&entry).unwrap();
            event.event_id = format!("evt-{:03}", i);
            ai_tx.send(event).await.unwrap();
        }

        // 2. 分析要求がキューに届いたことを確認
        let req = tokio::time::timeout(Duration::from_millis(500), analysis_rx.recv())
            .await
            .expect("Timeout waiting for analysis request")
            .expect("Channel closed unexpectedly");

        assert_eq!(req.events.len(), 5);
        assert_eq!(req.events[0].event_id, "evt-000");
        assert_eq!(req.events[4].event_id, "evt-004");
        assert_eq!(req.host, "test-host");
    }
}

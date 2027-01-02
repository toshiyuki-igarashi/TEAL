// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! Read-only C5e4c2 diagnostic view. No transport access or event-path work.
//! The Supervisor publishes bounded immutable copies; reporting never waits
//! for a sample and never interprets a difference as a confirmed loss count.

use super::{InfoHistory, InfoIdentity, InfoInterval, InfoSnapshot, SamplingStatus};
use crate::evidence::InfoEvidenceProgress;
use crate::netlink::info_status::KernelInfoStatus;
use crate::netlink::rx::InfoRxProgress;
use crate::worker::audit::InfoAuditProgress;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type InfoHealthReceiver = tokio::sync::watch::Receiver<Arc<InfoHealthView>>;

pub const INFO_HEALTH_SCHEMA_VERSION: u16 = 1;
pub const INFO_SAMPLE_INTERVAL: Duration = Duration::from_secs(10);
const MAX_SAMPLE_AGE: Duration = Duration::from_secs(20);

/// One view per publication; only the Supervisor can publish it.
#[derive(Debug, Clone, Default)]
pub struct InfoHealthView {
    pub history: InfoHistory,
    pub disabled_reason: Option<String>,
    pub stopped: bool,
}

#[derive(Serialize)]
struct SnapshotReport<'a> {
    identity: InfoIdentity,
    finished_at_utc: &'a DateTime<Utc>,
    age_ms: Option<u128>,
    capture_duration_ms: Option<u128>,
    kernel: Option<&'a KernelInfoStatus>,
    kernel_error: Option<&'a str>,
    rx: &'a InfoRxProgress,
    rx_counter_exhausted: bool,
    rx_overrun_events: u64,
    rx_receive_failed: bool,
    rx_deadline_expired: bool,
    audit: &'a InfoAuditProgress,
    evidence: Option<&'a InfoEvidenceProgress>,
    evidence_error: Option<&'a str>,
}

impl<'a> SnapshotReport<'a> {
    fn new(snapshot: &'a InfoSnapshot, now: Instant) -> Self {
        Self {
            identity: snapshot.identity,
            finished_at_utc: &snapshot.finished_at_utc,
            age_ms: now.checked_duration_since(snapshot.finished_at).map(|d| d.as_millis()),
            capture_duration_ms: snapshot.finished_at.checked_duration_since(snapshot.started_at)
                .map(|d| d.as_millis()),
            kernel: snapshot.kernel.as_ref().ok(),
            kernel_error: snapshot.kernel.as_ref().err().map(String::as_str),
            rx: &snapshot.rx.info_counts,
            rx_counter_exhausted: snapshot.rx.counter_exhausted,
            rx_overrun_events: snapshot.rx.overrun_events,
            rx_receive_failed: snapshot.rx.receive_failed,
            rx_deadline_expired: snapshot.rx.deadline_expired,
            audit: &snapshot.audit,
            evidence: snapshot.evidence.as_ref().ok(),
            evidence_error: snapshot.evidence.as_ref().err().map(String::as_str),
        }
    }
}

#[derive(Serialize)]
struct HealthReport<'a> {
    status: &'static str,
    schema_version: u16,
    source: &'static str,
    current_epoch: u32,
    report_at_utc: DateTime<Utc>,
    sampling_status: &'static str,
    sampling_reason: Option<String>,
    sample_interval_ms: u128,
    max_sample_age_ms: u128,
    fresh: bool,
    freshness_reasons: Vec<&'static str>,
    skipped_busy: u64,
    baseline: Option<SnapshotReport<'a>>,
    latest_valid: Option<SnapshotReport<'a>>,
    last_attempt: Option<SnapshotReport<'a>>,
    interval: Option<&'a InfoInterval>,
    interval_endpoint_gap_ms: Option<u128>,
    since_baseline: Option<&'a InfoInterval>,
    since_baseline_endpoint_gap_ms: Option<u128>,
    counter_scopes: &'static str,
    accounting_limitations: &'static str,
    rim_final_correlation: &'static str,
}

impl InfoHealthView {
    /// Command success only means a report was obtained. Missing, invalid or
    /// stale samples remain explicit; no dummy counters or asserted health.
    pub fn render(&self, now: Instant, current_epoch: u32) -> serde_json::Result<String> {
        let history = &self.history;
        let (sampling_status, sampling_reason) = if self.stopped {
            ("stopped", None)
        } else if let Some(reason) = &self.disabled_reason {
            ("disabled", Some(reason.clone()))
        } else {
            match history.status {
                SamplingStatus::Waiting => ("waiting", None),
                SamplingStatus::SkippedBusy => ("skipped_busy", Some("TX busy or transition".into())),
                SamplingStatus::Baseline => ("baseline", None),
                SamplingStatus::Rebased(reason) => ("rebased", Some(reason.to_string())),
                SamplingStatus::Interval => ("interval", None),
                SamplingStatus::Unavailable(reason) => ("unavailable", Some(reason.to_string())),
            }
        };
        let mut freshness_reasons = Vec::new();
        if !matches!(sampling_status, "baseline" | "rebased" | "interval") {
            freshness_reasons.push("sampling_not_current");
        }
        if let Some(snapshot) = &history.last_valid {
            match now.checked_duration_since(snapshot.finished_at) {
                Some(age) if age <= MAX_SAMPLE_AGE => {}
                Some(_) => freshness_reasons.push("sample_too_old"),
                None => freshness_reasons.push("sample_time_invalid"),
            }
            if snapshot.kernel.as_ref().ok().map(|k| k.epoch) != Some(current_epoch) {
                freshness_reasons.push("sample_epoch_differs");
            }
        } else {
            freshness_reasons.push("no_valid_sample");
        }
        let gap = |start: Instant| {
            history.last_valid.as_ref()?.finished_at.checked_duration_since(start)
                .map(|d| d.as_millis())
        };
        // Use the streaming Serializer, not an intermediate JSON Value:
        // time and accounting include u128/i128 and must not be truncated.
        serde_json::to_string_pretty(&HealthReport {
            status: "ok", schema_version: INFO_HEALTH_SCHEMA_VERSION,
            source: "cached_supervisor_samples",
            current_epoch, report_at_utc: Utc::now(), sampling_status, sampling_reason,
            sample_interval_ms: INFO_SAMPLE_INTERVAL.as_millis(),
            max_sample_age_ms: MAX_SAMPLE_AGE.as_millis(),
            fresh: freshness_reasons.is_empty(), freshness_reasons,
            skipped_busy: history.skipped_busy,
            baseline: history.baseline.as_ref().map(|s| SnapshotReport::new(s, now)),
            latest_valid: history.last_valid.as_ref().map(|s| SnapshotReport::new(s, now)),
            last_attempt: history.last_attempt.as_ref().map(|s| SnapshotReport::new(s, now)),
            interval: history.interval.as_ref(),
            interval_endpoint_gap_ms: history.interval_start.and_then(gap),
            since_baseline: history.since_baseline.as_ref(),
            since_baseline_endpoint_gap_ms: history.since_baseline.as_ref()
                .and_then(|_| history.baseline.as_ref())
                .and_then(|s| gap(s.finished_at)),
            counter_scopes: "Kernel counters are boot-lifetime; RX, Audit and Evidence counters are daemon-worker lifetime. Deltas compare validated endpoints within one boot, daemon instance and registration.",
            accounting_limitations: "Live snapshots are not atomic across stages. Signed residuals are unconfirmed differences, not loss counts. Do not sum failures across stages. Correlation misses are not evidence loss. Evidence written is not fsync confirmation. RIM_FINAL interval is null with INFO_STATUS v1; local counters alone do not establish Kernel delivery. The RIM_FINAL counters do not establish per-event or policy/final correlation.",
            rim_final_correlation: "not_applicable_online",
        })
    }
}

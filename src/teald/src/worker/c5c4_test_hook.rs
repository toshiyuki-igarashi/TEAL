// SPDX-License-Identifier: MIT
// Lab-only delayed Resolved integration hook; not in normal release builds.
use std::ffi::OsStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use crate::bundle::policy_snapshot;
use crate::types::{
    get_daemon_mode, CacheQueueOutcome, DaemonMode, PendingEntry, Request, ResolvedAuditPolicy,
    ResolvedDecisionKind, ResolvedResponse, ResponseQueueOutcome,
};
use teal_policy_engine::types::Effect;
use teal_policy_engine::util::ktime_prefix;

const TEST_UID: u32 = 1001;
const TEST_PROGRAM: &str = "/usr/bin/cat";
const HOLD_TIMEOUT: Duration = Duration::from_secs(600);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const OLD_TTL: u64 = 120;
const OLD_MAX_USES: u32 = 100;
const NEW_TTL: u64 = 60;
const NEW_MAX_USES: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Allow,
    NeedApproval,
}

impl Case {
    fn rule_id(self) -> &'static str {
        match self {
            Self::Allow => "test-b054-normal",
            Self::NeedApproval => "test-b054-mpa-unverified",
        }
    }

    fn target(self) -> &'static str {
        match self {
            Self::Allow => "/opt/teal-test/b054-normal.txt",
            Self::NeedApproval => "/opt/teal-test/b054-mpa-unverified.txt",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Allow => 0,
            Self::NeedApproval => 1,
        }
    }

    fn replacement_effect(self) -> Effect {
        match self {
            Self::Allow => Effect::Deny,
            Self::NeedApproval => Effect::Allow,
        }
    }

    fn expected_response(self, response: &ResolvedResponse, ticket_id: Option<&str>) -> bool {
        if response.mpa_epoch_rejected || response.fallback_deny.is_some()
            || response.approval_ticket_id.is_some()
        {
            return false;
        }
        match self {
            Self::Allow => response.policy_decision == ResolvedDecisionKind::Allow
                && response.primary == ResponseQueueOutcome::ApproveQueued
                && response.cache == CacheQueueOutcome::Queued
                && ticket_id.is_some_and(|id| !id.is_empty() && id != "T-000000000"),
            Self::NeedApproval => response.policy_decision == ResolvedDecisionKind::NeedApproval
                && response.primary == ResponseQueueOutcome::DenyQueued
                && response.cache == CacheQueueOutcome::NotRequested
                && ticket_id.is_none(),
        }
    }

    fn replacement_matches(self, rule: Option<(Effect, u64, u32, bool, bool)>) -> bool {
        matches!(rule, Some((effect, NEW_TTL, NEW_MAX_USES, enabled, has_mpa))
            if effect == self.replacement_effect()
                && enabled == (self == Self::NeedApproval)
                && !has_mpa)
    }
}

/// Select only the exact ENFORCE test requests and their original captured
/// metadata. Never infer the original rule from the current policy.
fn select_case(
    req: &Request,
    response: &ResolvedResponse,
    ticket_id: Option<&str>,
    epoch: u32,
    rule_id: &str,
    ttl: u64,
    max_uses: u32,
    current_epoch: u32,
    mode: DaemonMode,
) -> Option<Case> {
    if mode != DaemonMode::Enforce || req.is_audit
        || epoch == 0 || current_epoch != epoch || req.request_epoch != Some(epoch)
        || req.id == 0 || req.uid != TEST_UID || req.raw_program != TEST_PROGRAM
        || req.raw_action != "READ" || ttl != OLD_TTL || max_uses != OLD_MAX_USES
    {
        return None;
    }
    [Case::Allow, Case::NeedApproval].into_iter().find(|case| {
        rule_id == case.rule_id() && req.raw_target == case.target()
            && case.expected_response(response, ticket_id)
    })
}

struct HoldState {
    // At most one event per case, and both must belong to the same generation.
    // Never hold a mutex guard or policy snapshot across await.
    claimed: Mutex<Option<(u32, [Option<u64>; 2])>>,
    completed_update_epoch: AtomicU32,
}

impl HoldState {
    const fn new() -> Self {
        Self {
            claimed: Mutex::new(None),
            completed_update_epoch: AtomicU32::new(0),
        }
    }

    fn claim(&self, epoch: u32, case: Case, trans_id: u64) -> Option<u32> {
        // POLICY_UPDATE is AUDIT-only: STOP advances E->E+1,
        // then POLICY_UPDATE advances E+1->E+2.
        let expected = epoch.checked_add(2)?;
        if epoch == 0 || trans_id == 0 { return None; }
        let mut claimed = self.claimed.lock().ok()?;
        let (first_epoch, slots) = claimed.get_or_insert((epoch, [None; 2]));
        if *first_epoch != epoch || slots[case.index()].is_some()
            || slots.contains(&Some(trans_id))
        {
            return None;
        }
        slots[case.index()] = Some(trans_id);
        Some(expected)
    }

    fn claimed_event(&self, epoch: u32, trans_id: u64) -> bool {
        self.claimed.lock().ok().is_some_and(|claimed| {
            claimed.as_ref().is_some_and(|(first_epoch, slots)| {
                *first_epoch == epoch && slots.contains(&Some(trans_id))
            })
        })
    }
}

static HOLD: HoldState = HoldState::new();

/// Only the successful real management executor calls this, after READY.
pub(super) fn policy_update_completed(epoch: u32) {
    HOLD.completed_update_epoch.store(epoch, Ordering::Release);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Release {
    Wait,
    Resume,
    Invalid,
}

/// A mere epoch change (including STOP/START) cannot release the event as
/// a successful test. Require exact completed POLICY_UPDATE and changed
/// same-ID rule attributes while still in AUDIT.
fn poll_release(
    expected: u32,
    current: u32,
    completed: u32,
    mode: DaemonMode,
    replacement_matches: bool,
) -> Release {
    if current > expected || completed > expected {
        return Release::Invalid;
    }
    if completed != expected || current != expected {
        return Release::Wait;
    }
    if mode != DaemonMode::Audit || !replacement_matches {
        return Release::Invalid;
    }
    Release::Resume
}

/// Called in the spawned audit task, after the decision worker has completed
/// ordinary response/cache admission. Does not hold any authorization locks,
/// mutate policy or the event, resend a response, or block management work.
/// Even timeout/invalid test conditions continue the original evidence path.
pub(super) async fn hold_before_evidence(
    req: &Request,
    response: &ResolvedResponse,
    audit_policy: &ResolvedAuditPolicy,
    ticket_id: Option<&str>,
) {
    if std::env::var_os("TEAL_C5C4_TEST_HOLD").as_deref() != Some(OsStr::new("1")) {
        return;
    }
    let Some((epoch, decided_at, rule_id, ttl, max_uses)) = audit_policy.c5c4_test_fields() else {
        return;
    };
    let Some(case) = select_case(
        req, response, ticket_id, epoch, rule_id, ttl, max_uses,
        policy_snapshot().epoch, get_daemon_mode(),
    ) else { return; };
    let Some(expected) = HOLD.claim(epoch, case, req.id) else { return; };

    // Machine-readable independent reference captured before the hold.
    let original = serde_json::json!({
        "case": format!("{case:?}"),
        "epoch": epoch,
        "transaction_id": req.id,
        "ts": decided_at,
        "uid": req.uid,
        "action": req.raw_action,
        "program": req.raw_program,
        "target": req.raw_target,
        "rule_id": rule_id,
        "ttl_sec": ttl,
        "max_uses": max_uses,
        "ticket_id": ticket_id,
        "response": response,
        "expected_update_epoch": expected,
    });
    eprintln!("{}[WARN] C5C4_TEST_HOLD {}", ktime_prefix(), original);

    let result = tokio::time::timeout(HOLD_TIMEOUT, async {
        loop {
            // Read completion before acquiring the current snapshot.
            let completed = HOLD.completed_update_epoch.load(Ordering::Acquire);
            let (current, replacement) = {
                let snapshot = policy_snapshot();
                let rule = snapshot.bundle.policy.rules.iter()
                    .find(|rule| rule.id == case.rule_id());
                let fields = rule.map(|rule| (
                    rule.effect, rule.pre_approval.ttl_sec, rule.max_uses,
                    rule.pre_approval.enabled, rule.mpa.is_some(),
                ));
                (snapshot.epoch, case.replacement_matches(fields))
            };
            match poll_release(expected, current, completed, get_daemon_mode(), replacement) {
                Release::Wait => tokio::time::sleep(POLL_INTERVAL).await,
                outcome => break outcome,
            }
        }
    }).await;
    let label = match result {
        Ok(Release::Resume) => "C5C4_TEST_RESUME",
        Ok(Release::Invalid) => "C5C4_TEST_INVALID",
        _ => "C5C4_TEST_TIMEOUT",
    };
    eprintln!("{}[WARN] {} case={case:?} epoch={} trans_id={} current_epoch={} completed_update_epoch={}; returning to original evidence path",
        ktime_prefix(), label, epoch, req.id, policy_snapshot().epoch,
        HOLD.completed_update_epoch.load(Ordering::Acquire));
}

/// Observe the output of the actual audit worker, including the reconstructed
/// TTL/max_uses (max_uses is not a field in the existing JSONL schema).
pub(super) fn audit_observed(pending: &PendingEntry, enqueued: bool, notify: bool) {
    if HOLD.claimed_event(pending.policy_epoch, pending.transport_id) {
        eprintln!("{}[WARN] C5C4_TEST_AUDIT {}", ktime_prefix(), serde_json::json!({
            "epoch": pending.policy_epoch,
            "transaction_id": pending.transport_id,
            "audit_id": pending.audit_id,
            "ts": pending.timestamp,
            "rule_id": pending.rule_id,
            "ttl_sec": pending.ttl_seconds,
            "max_uses": pending.max_uses,
            "audit_enqueued": enqueued,
            "notify_eligible": notify,
        }));
    }
}

/// Observe actual submission to the notification subsystem, not SMTP receipt.
pub(super) fn notification_observed(pending: &PendingEntry, submitted: bool) {
    if HOLD.claimed_event(pending.policy_epoch, pending.transport_id) {
        eprintln!("{}[WARN] C5C4_TEST_NOTIFICATION {}", ktime_prefix(), serde_json::json!({
            "epoch": pending.policy_epoch,
            "transaction_id": pending.transport_id,
            "audit_id": pending.audit_id,
            "submitted": submitted,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::TealReq;

    fn request(case: Case) -> Request {
        Request::from_teal_req(TealReq {
            trans_id: 42,
            request_epoch: Some(12),
            uid: TEST_UID,
            program: TEST_PROGRAM.into(),
            action: "READ".into(),
            target: case.target().into(),
            ..Default::default()
        }, false)
    }

    fn response(case: Case) -> ResolvedResponse {
        let (policy_decision, primary, cache) = match case {
            Case::Allow => (ResolvedDecisionKind::Allow,
                ResponseQueueOutcome::ApproveQueued, CacheQueueOutcome::Queued),
            Case::NeedApproval => (ResolvedDecisionKind::NeedApproval,
                ResponseQueueOutcome::DenyQueued, CacheQueueOutcome::NotRequested),
        };
        ResolvedResponse { policy_decision, approval_ticket_id: None, primary,
            mpa_epoch_rejected: false, fallback_deny: None, cache }
    }

    #[test]
    fn c5c4_selects_only_exact_captured_test_event() {
        for case in [Case::Allow, Case::NeedApproval] {
            let mut req = request(case);
            let mut result = response(case);
            let ticket = (case == Case::Allow).then_some("T-000000042");
            let select = |req: &Request, result: &ResolvedResponse, rule, epoch, mode| {
                select_case(req, result, ticket, 12, rule, OLD_TTL, OLD_MAX_USES, epoch, mode)
            };
            assert_eq!(select(&req, &result, case.rule_id(), 12, DaemonMode::Enforce), Some(case));
            assert_eq!(select(&req, &result, case.rule_id(), 13, DaemonMode::Enforce), None);
            assert_eq!(select(&req, &result, case.rule_id(), 12, DaemonMode::Audit), None);
            assert_eq!(select(&req, &result, "other", 12, DaemonMode::Enforce), None);
            req.raw_target.push_str(".other");
            assert_eq!(select(&req, &result, case.rule_id(), 12, DaemonMode::Enforce), None);
            req.raw_target = case.target().into();
            assert_eq!(select_case(&req, &result, ticket, 12, case.rule_id(),
                60, OLD_MAX_USES, 12, DaemonMode::Enforce), None);
            assert_eq!(select_case(&req, &result, ticket, 12, case.rule_id(),
                OLD_TTL, 1, 12, DaemonMode::Enforce), None);
            req.uid += 1;
            assert_eq!(select(&req, &result, case.rule_id(), 12, DaemonMode::Enforce), None);
            req.uid = TEST_UID;
            req.is_audit = true;
            assert_eq!(select(&req, &result, case.rule_id(), 12, DaemonMode::Enforce), None);
            req.is_audit = false;
            result.primary = ResponseQueueOutcome::ApproveFailed;
            assert_eq!(select(&req, &result, case.rule_id(), 12, DaemonMode::Enforce), None);
        }
    }

    #[test]
    fn c5c4_claims_at_most_two_events_of_same_epoch() {
        let state = HoldState::new();
        assert_eq!(state.claim(0, Case::Allow, 42), None);
        assert_eq!(state.claim(u32::MAX, Case::Allow, 42), None);
        assert_eq!(state.claim(12, Case::NeedApproval, 42), Some(14));
        assert_eq!(state.claim(12, Case::NeedApproval, 42), None);
        assert_eq!(state.claim(13, Case::Allow, 43), None);
        assert_eq!(state.claim(12, Case::Allow, 42), None);
        assert_eq!(state.claim(12, Case::Allow, 43), Some(14));
        assert_eq!(state.claim(12, Case::Allow, 43), None);
        assert!(state.claimed_event(12, 42));
        assert!(state.claimed_event(12, 43));
        assert!(!state.claimed_event(13, 42));
        assert!(!state.claimed_event(12, 44));
    }

    #[test]
    fn c5c4_requires_verified_policy_update_not_just_epoch_change() {
        assert_eq!(poll_release(14, 12, 0, DaemonMode::Enforce, false), Release::Wait);
        assert_eq!(poll_release(14, 13, 0, DaemonMode::Audit, false), Release::Wait);
        assert_eq!(poll_release(14, 14, 0, DaemonMode::Audit, true), Release::Wait);
        assert_eq!(poll_release(14, 14, 0, DaemonMode::Enforce, false), Release::Wait);
        assert_eq!(poll_release(14, 14, 14, DaemonMode::Audit, false), Release::Invalid);
        assert_eq!(poll_release(14, 14, 14, DaemonMode::Enforce, true), Release::Invalid);
        assert_eq!(poll_release(14, 15, 14, DaemonMode::Enforce, true), Release::Invalid);
        assert_eq!(poll_release(14, 14, 14, DaemonMode::Audit, true), Release::Resume);
    }

    #[test]
    fn c5c4_requires_same_id_replacement_attributes() {
        for case in [Case::Allow, Case::NeedApproval] {
            let effect = case.replacement_effect();
            let enabled = case == Case::NeedApproval;
            assert!(case.replacement_matches(Some((effect, NEW_TTL, NEW_MAX_USES, enabled, false))));
            assert!(!case.replacement_matches(None));
            assert!(!case.replacement_matches(Some((effect, OLD_TTL, NEW_MAX_USES, enabled, false))));
            assert!(!case.replacement_matches(Some((effect, NEW_TTL, OLD_MAX_USES, enabled, false))));
            assert!(!case.replacement_matches(Some((effect, NEW_TTL, NEW_MAX_USES, !enabled, false))));
            assert!(!case.replacement_matches(Some((effect, NEW_TTL, NEW_MAX_USES, enabled, true))));
        }
    }
}

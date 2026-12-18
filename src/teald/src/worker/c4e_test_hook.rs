// SPDX-License-Identifier: MIT
// Lab-only C4e integration hook. Never compiled in a normal release.
use std::ffi::OsStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::bundle::policy_snapshot;
use crate::netlink::TicketInfo;
use crate::types::{
    get_daemon_mode, ticket_audit_key, DaemonMode, TicketAuditRecord,
    TICKET_AUDIT_GRACE, TICKET_AUDIT_RECORDS,
};
use teal_policy_engine::types::Action;
use teal_policy_engine::util::ktime_prefix;

const TEST_UID: u32 = 1001;
const TEST_PROGRAM: &str = "/usr/bin/cat";
const TEST_TARGET: &str = "/opt/teal-test/b054-normal.txt";
const TEST_RULE: &str = "test-b054-normal";
const HOLD_TIMEOUT: Duration = Duration::from_secs(360);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldKind {
    Matched,
    Evicted,
}

#[derive(Debug)]
struct Claims {
    epoch: u32,
    ticket_id: u64,
    first_uses_left: u32,
    second_claimed: bool,
}

struct HoldState {
    claims: Mutex<Option<Claims>>,
    completed_start_epoch: AtomicU32,
}

impl HoldState {
    const fn new() -> Self {
        Self {
            claims: Mutex::new(None),
            completed_start_epoch: AtomicU32::new(0),
        }
    }

    fn claim(&self, info: &TicketInfo) -> Option<HoldKind> {
        let mut claims = self.claims.lock().ok()?;
        match claims.as_mut() {
            None => {
                *claims = Some(Claims {
                    epoch: info.epoch,
                    ticket_id: info.ticket_id,
                    first_uses_left: info.uses_left,
                    second_claimed: false,
                });
                Some(HoldKind::Matched)
            }
            Some(first) if !first.second_claimed
                && first.epoch == info.epoch
                && first.ticket_id == info.ticket_id
                && info.uses_left.checked_add(1) == Some(first.first_uses_left) =>
            {
                first.second_claimed = true;
                Some(HoldKind::Evicted)
            }
            _ => None,
        }
    }

    fn start_ready(&self, expected: u32, current: u32, mode: DaemonMode) -> bool {
        self.completed_start_epoch.load(Ordering::Acquire) == expected
            && current == expected
            && mode == DaemonMode::Enforce
    }
}

static HOLD: HoldState = HoldState::new();

/// Called only after actual START has verified READY and released the gate.
pub(super) fn start_completed(epoch: u32) {
    HOLD.completed_start_epoch.store(epoch, Ordering::Release);
}

fn eligible(info: &TicketInfo, record: &TicketAuditRecord, epoch: u32, mode: DaemonMode) -> bool {
    let metadata = &record.metadata;
    mode == DaemonMode::Enforce
        && epoch != 0 && epoch == info.epoch
        && info.ticket_id != 0 && info.uses_left > 0
        && info.uid == TEST_UID && metadata.uid == TEST_UID
        && metadata.epoch == info.epoch
        && metadata.ticket_id == format!("T-{:09}", info.ticket_id)
        && metadata.rule_id == TEST_RULE
        && metadata.origin_program == TEST_PROGRAM
        && metadata.object == TEST_TARGET
        && metadata.op_mask == Action::Read.to_mask()
        && record.retired_at.is_none()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordState {
    Active,
    Retired(Instant),
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollOutcome {
    Wait,
    Resume,
    Invalid,
}

/// A missing record is a valid eviction test only if retirement was actually
/// observed and the real monotonic grace has elapsed. No forced eviction.
fn poll_release(
    kind: HoldKind,
    record: RecordState,
    observed_retirement: &mut Option<Instant>,
    start_ready: bool,
    now: Instant,
) -> PollOutcome {
    match record {
        RecordState::Active => {
            if observed_retirement.is_some() { PollOutcome::Invalid } else { PollOutcome::Wait }
        }
        RecordState::Retired(at) => {
            let first = *observed_retirement.get_or_insert(at);
            if first != at {
                return PollOutcome::Invalid;
            }
            if kind == HoldKind::Matched && start_ready {
                PollOutcome::Resume
            } else {
                PollOutcome::Wait
            }
        }
        RecordState::Missing => {
            if kind != HoldKind::Evicted {
                return PollOutcome::Invalid;
            }
            let Some(retired_at) = *observed_retirement else {
                return PollOutcome::Invalid;
            };
            if !now.checked_duration_since(retired_at).is_some_and(|age| age >= TICKET_AUDIT_GRACE) {
                return PollOutcome::Invalid;
            }
            if start_ready { PollOutcome::Resume } else { PollOutcome::Wait }
        }
    }
}

/// Hold at most two consecutive nonterminal CONSUMED messages of the exact
/// test ticket. Never alter the INFO, policy, authorization, or audit record.
/// No map guard or snapshot is held across await. Even an invalid/timeout
/// test resumes the original evidence path, rather than discarding INFO.
pub(super) async fn hold_before_correlation(info: &TicketInfo) {
    if std::env::var_os("TEAL_C4E_TEST_HOLD").as_deref() != Some(OsStr::new("1"))
        || info.uid != TEST_UID || info.uses_left == 0
    {
        return;
    }

    // The real test performs STOP and then START without a policy update.
    let Some(expected_start_epoch) = info.epoch.checked_add(2) else { return; };
    let key = ticket_audit_key(info.epoch, &format!("T-{:09}", info.ticket_id));
    let selected = {
        let Some(record) = TICKET_AUDIT_RECORDS.get(&key) else { return; };
        eligible(info, &record, policy_snapshot().epoch, get_daemon_mode())
    };
    if !selected { return; }
    let Some(kind) = HOLD.claim(info) else { return; };

    eprintln!(
        "{}[WARN] C4E_TEST_HOLD kind={:?} epoch={} ticket_id={} event_time_ns={} uses_left={} expected_start_epoch={}",
        ktime_prefix(), kind, info.epoch, key.1, info.event_time_ns, info.uses_left, expected_start_epoch,
    );

    let mut retirement = None;
    let result = tokio::time::timeout(HOLD_TIMEOUT, async {
        loop {
            let record = {
                match TICKET_AUDIT_RECORDS.get(&key) {
                    Some(record) => match record.retired_at {
                        Some(at) => RecordState::Retired(at),
                        None => RecordState::Active,
                    },
                    None => RecordState::Missing,
                }
            };
            let ready = HOLD.start_ready(expected_start_epoch, policy_snapshot().epoch, get_daemon_mode());
            match poll_release(kind, record, &mut retirement, ready, Instant::now()) {
                PollOutcome::Wait => tokio::time::sleep(POLL_INTERVAL).await,
                outcome => break outcome,
            }
        }
    }).await;

    let result_label = match result {
        Ok(PollOutcome::Resume) => "C4E_TEST_RESUME",
        Ok(PollOutcome::Invalid) => "C4E_TEST_INVALID",
        _ => "C4E_TEST_TIMEOUT",
    };
    eprintln!(
        "{}[WARN] {} kind={:?} epoch={} ticket_id={} event_time_ns={} uses_left={} current_epoch={}; returning to normal evidence path",
        ktime_prefix(), result_label, kind, info.epoch, key.1,
        info.event_time_ns, info.uses_left, policy_snapshot().epoch,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TicketAuditMetadata;

    fn fixture() -> (TicketInfo, TicketAuditRecord) {
        let info = TicketInfo {
            epoch: 12, ticket_id: 42, uid: TEST_UID, uses_left: 99,
            event_time_ns: 123456789, ..Default::default()
        };
        let metadata = TicketAuditMetadata {
            epoch: 12, ticket_id: "T-000000042".into(), uid: TEST_UID,
            rule_id: TEST_RULE.into(), origin_program: TEST_PROGRAM.into(),
            object: TEST_TARGET.into(), op_mask: Action::Read.to_mask(),
            ..Default::default()
        };
        (info, TicketAuditRecord::new(metadata))
    }

    #[test]
    fn c4e_hold_selects_only_current_exact_nonterminal_test_info() {
        let (mut info, mut record) = fixture();
        assert!(eligible(&info, &record, 12, DaemonMode::Enforce));
        assert!(!eligible(&info, &record, 13, DaemonMode::Enforce));
        assert!(!eligible(&info, &record, 12, DaemonMode::Audit));
        info.uid += 1;
        assert!(!eligible(&info, &record, 12, DaemonMode::Enforce));
        info.uid = TEST_UID;
        info.uses_left = 0;
        assert!(!eligible(&info, &record, 12, DaemonMode::Enforce));
        info.uses_left = 99;
        record.metadata.object.push_str(".other");
        assert!(!eligible(&info, &record, 12, DaemonMode::Enforce));
        record.metadata.object = TEST_TARGET.into();
        record.retire(Instant::now());
        assert!(!eligible(&info, &record, 12, DaemonMode::Enforce));
    }

    #[test]
    fn c4e_hold_claims_two_consecutive_events_of_one_ticket_only() {
        let state = HoldState::new();
        let (mut info, _) = fixture();
        assert_eq!(state.claim(&info), Some(HoldKind::Matched));
        assert_eq!(state.claim(&info), None);
        info.uses_left = 98;
        info.ticket_id += 1;
        assert_eq!(state.claim(&info), None);
        info.ticket_id -= 1;
        info.epoch += 1;
        assert_eq!(state.claim(&info), None);
        info.epoch -= 1;
        assert_eq!(state.claim(&info), Some(HoldKind::Evicted));
        info.uses_left = 97;
        assert_eq!(state.claim(&info), None);
    }

    #[test]
    fn c4e_hold_requires_actual_verified_start() {
        let state = HoldState::new();
        assert!(!state.start_ready(14, 14, DaemonMode::Enforce));
        state.completed_start_epoch.store(14, Ordering::Release);
        assert!(!state.start_ready(14, 14, DaemonMode::Audit));
        assert!(!state.start_ready(14, 15, DaemonMode::Enforce));
        assert!(state.start_ready(14, 14, DaemonMode::Enforce));
    }

    #[test]
    fn c4e_hold_matched_requires_retirement_and_verified_start() {
        let at = Instant::now();
        let mut seen = None;
        assert_eq!(poll_release(HoldKind::Matched, RecordState::Active, &mut seen, true, at), PollOutcome::Wait);
        assert_eq!(poll_release(HoldKind::Matched, RecordState::Retired(at), &mut seen, false, at), PollOutcome::Wait);
        assert_eq!(poll_release(HoldKind::Matched, RecordState::Retired(at), &mut seen, true, at), PollOutcome::Resume);
        assert_eq!(poll_release(HoldKind::Matched, RecordState::Missing, &mut seen, true, at), PollOutcome::Invalid);
    }

    #[test]
    fn c4e_hold_evicted_requires_real_grace_and_absence() {
        let at = Instant::now();
        let after = at + TICKET_AUDIT_GRACE;
        let mut seen = None;
        assert_eq!(poll_release(HoldKind::Evicted, RecordState::Missing, &mut seen, true, after), PollOutcome::Invalid);
        assert_eq!(poll_release(HoldKind::Evicted, RecordState::Retired(at), &mut seen, true, after), PollOutcome::Wait);
        assert_eq!(poll_release(HoldKind::Evicted, RecordState::Missing, &mut seen, true, after - Duration::from_secs(1)), PollOutcome::Invalid);
        assert_eq!(poll_release(HoldKind::Evicted, RecordState::Missing, &mut seen, false, after), PollOutcome::Wait);
        assert_eq!(poll_release(HoldKind::Evicted, RecordState::Missing, &mut seen, true, after), PollOutcome::Resume);
    }
}

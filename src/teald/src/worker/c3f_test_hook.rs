// SPDX-License-Identifier: MIT
// Lab-only C3f integration hook. Never compiled in a normal release.
use std::ffi::OsStr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use crate::bundle::policy_snapshot;
use crate::netlink::NlWriter;
use crate::types::{get_daemon_mode, DaemonMode, Request};
use teal_policy_engine::util::ktime_prefix;

const TEST_UID: u32 = 1001;
const TEST_PROGRAM: &str = "/usr/bin/cat";
const TEST_TARGET: &str = "/opt/teal-test/b054-normal.txt";
const HOLD_TIMEOUT: Duration = Duration::from_secs(180);
const POLL_INTERVAL: Duration = Duration::from_millis(20);

struct HoldState {
    claimed: AtomicBool,
    completed_start_epoch: AtomicU32,
}

impl HoldState {
    const fn new() -> Self {
        Self {
            claimed: AtomicBool::new(false),
            completed_start_epoch: AtomicU32::new(0),
        }
    }

    fn try_claim(
        &self,
        req: &Request,
        current_epoch: u32,
        mode: DaemonMode,
        transitioning: bool,
    ) -> Option<u32> {
        if mode != DaemonMode::Audit
            || transitioning
            || current_epoch == 0
            || req.request_epoch != Some(current_epoch)
            || req.uid != TEST_UID
            || req.raw_program != TEST_PROGRAM
            || req.raw_action != "READ"
            || req.raw_target != TEST_TARGET
        {
            return None;
        }
        let next_epoch = current_epoch.checked_add(1)?;
        self.claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(next_epoch)
    }

    fn start_completed(&self, epoch: u32) {
        self.completed_start_epoch.store(epoch, Ordering::Release);
    }

    fn ready(
        &self,
        expected_epoch: u32,
        current_epoch: u32,
        mode: DaemonMode,
        transitioning: bool,
    ) -> bool {
        expected_epoch != 0
            && self.completed_start_epoch.load(Ordering::Acquire) == expected_epoch
            && current_epoch == expected_epoch
            && mode == DaemonMode::Enforce
            && !transitioning
    }
}

static HOLD: HoldState = HoldState::new();

/// Called only at the successful end of the real START implementation.
pub(super) fn start_completed(epoch: u32) {
    HOLD.start_completed(epoch);
}

/// Returns true to run the normal AUDIT handler. False means this lab test
/// timed out and the single held observation is discarded, not authorized.
/// No state mutex, transition guard, or snapshot is retained across await.
pub(super) async fn hold_before_evaluation(req: &Request, nl_tx: &NlWriter) -> bool {
    if std::env::var_os("TEAL_C3F_TEST_HOLD").as_deref() != Some(OsStr::new("1")) {
        return true;
    }
    // Avoid touching unrelated AUDIT traffic beyond the exact selector.
    if req.uid != TEST_UID
        || req.raw_program != TEST_PROGRAM
        || req.raw_action != "READ"
        || req.raw_target != TEST_TARGET
        || HOLD.claimed.load(Ordering::Acquire)
    {
        return true;
    }
    let Some(expected_epoch) = HOLD.try_claim(
        req,
        policy_snapshot().epoch,
        get_daemon_mode(),
        nl_tx.ticket_transition_active(),
    ) else {
        return true;
    };

    eprintln!(
        "{}[WARN] C3F_TEST_HOLD trans_id={} request_epoch={:?} expected_start_epoch={} uid={} pid={} target={:?}",
        ktime_prefix(), req.id, req.request_epoch, expected_epoch, req.uid, req.pid, req.raw_target
    );

    let result = tokio::time::timeout(HOLD_TIMEOUT, async {
        loop {
            if HOLD.ready(
                expected_epoch,
                policy_snapshot().epoch,
                get_daemon_mode(),
                nl_tx.ticket_transition_active(),
            ) {
                break;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await;

    if result.is_err() {
        eprintln!(
            "{}[WARN] C3F_TEST_TIMEOUT trans_id={} request_epoch={:?} current_epoch={} expected_start_epoch={}; test invalid, held observation discarded",
            ktime_prefix(), req.id, req.request_epoch, policy_snapshot().epoch, expected_epoch
        );
        return false;
    }

    // Do not edit request_epoch or select an evaluation snapshot here.
    // The original handle_audit_req C3f checks must reject this very REQ.
    eprintln!(
        "{}[WARN] C3F_TEST_RESUME trans_id={} request_epoch={:?} current_epoch={} expected_start_epoch={}",
        ktime_prefix(), req.id, req.request_epoch, policy_snapshot().epoch, expected_epoch
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::TealReq;

    fn request() -> Request {
        Request::from_audit_teal_req(TealReq {
            trans_id: 42,
            request_epoch: Some(12),
            uid: TEST_UID,
            program: TEST_PROGRAM.into(),
            action: "READ".into(),
            target: TEST_TARGET.into(),
            ..TealReq::default()
        })
    }

    #[test]
    fn c3f_test_hold_selects_exactly_one_current_audit_req() {
        let state = HoldState::new();
        let req = request();
        let mut other = req.clone();
        other.uid += 1;
        assert_eq!(state.try_claim(&other, 12, DaemonMode::Audit, false), None);
        other = req.clone();
        other.raw_target.push_str(".other");
        assert_eq!(state.try_claim(&other, 12, DaemonMode::Audit, false), None);
        other = req.clone();
        other.raw_program = "/usr/bin/other".into();
        assert_eq!(state.try_claim(&other, 12, DaemonMode::Audit, false), None);
        other = req.clone();
        other.raw_action = "WRITE".into();
        assert_eq!(state.try_claim(&other, 12, DaemonMode::Audit, false), None);
        assert_eq!(state.try_claim(&req, 13, DaemonMode::Audit, false), None);
        assert_eq!(state.try_claim(&req, 12, DaemonMode::Enforce, false), None);
        assert_eq!(state.try_claim(&req, 12, DaemonMode::Drain, false), None);
        assert_eq!(state.try_claim(&req, 12, DaemonMode::Audit, true), None);
        other = req.clone();
        other.request_epoch = Some(0);
        assert_eq!(state.try_claim(&other, 0, DaemonMode::Audit, false), None);
        other.request_epoch = None;
        assert_eq!(state.try_claim(&other, 12, DaemonMode::Audit, false), None);
        assert_eq!(state.try_claim(&req, 12, DaemonMode::Audit, false), Some(13));
        assert_eq!(state.try_claim(&req, 12, DaemonMode::Audit, false), None);
        assert_eq!(req.request_epoch, Some(12));
    }

    #[test]
    fn c3f_test_hold_waits_for_exact_completed_start_and_ready_gate() {
        let state = HoldState::new();
        assert!(!state.ready(13, 13, DaemonMode::Enforce, false));
        state.start_completed(12);
        assert!(!state.ready(13, 13, DaemonMode::Enforce, false));
        state.start_completed(13);
        assert!(!state.ready(13, 13, DaemonMode::Enforce, true));
        assert!(!state.ready(13, 13, DaemonMode::Audit, false));
        assert!(!state.ready(13, 14, DaemonMode::Enforce, false));
        assert!(state.ready(13, 13, DaemonMode::Enforce, false));
    }
}

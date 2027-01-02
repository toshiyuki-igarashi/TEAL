// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5e3b: subtype accounting at the managed Audit INFO boundary.
//! These counts refine the existing INFO lane; they are not additional lost
//! events. A correlation miss is independent of Evidence queue admission.

use super::AuditOutcome;
use crate::netlink::{TealInfo, TealNetlinkMessage};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct InfoAuditCounts {
    pub admitted: u64,
    pub correlation_matched: u64,
    pub correlation_missing: u64,
    pub evidence_queued: u64,
    pub failed: u64,
    pub abandoned: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct InfoAuditProgress {
    pub ticket_consumed: InfoAuditCounts,
    pub ticket_expired: InfoAuditCounts,
    /// Correlation is not applicable: both correlation counters stay zero.
    pub epoch_mismatch: InfoAuditCounts,
    /// No online correlation is performed for RIM_FINAL.
    pub rim_final: InfoAuditCounts,
    /// A REQ misrouted to this lane is not a valid INFO.
    pub unexpected_message: u64,
    /// Saturation invalidates arithmetic comparisons, not event processing.
    pub counter_exhausted: bool,
}

#[derive(Clone, Copy)]
enum Class {
    Consumed,
    Expired,
    EpochMismatch,
    RimFinal,
}

impl InfoAuditProgress {
    fn count(&mut self, class: Class, field: fn(&mut InfoAuditCounts) -> &mut u64) {
        let counts = match class {
            Class::Consumed => &mut self.ticket_consumed,
            Class::Expired => &mut self.ticket_expired,
            Class::EpochMismatch => &mut self.epoch_mismatch,
            Class::RimFinal => &mut self.rim_final,
        };
        if !increment(field(counts)) {
            self.counter_exhausted = true;
        }
    }
}

fn increment(counter: &mut u64) -> bool {
    match counter.checked_add(1) {
        Some(next) => {
            *counter = next;
            true
        }
        None => false,
    }
}

/// One fixed-size allocation per managed Audit Worker. No event history.
#[derive(Clone, Default)]
pub(super) struct InfoAuditTracker(Arc<Mutex<InfoAuditProgress>>);

impl InfoAuditTracker {
    pub(super) fn snapshot(&self) -> InfoAuditProgress {
        *self.0.lock().unwrap()
    }

    /// Called at dequeue before spawning the handler, so cancellations
    /// before its first poll are also visible. This is local dequeue/handler
    /// admission; compare to the lane gate only if its accounting is valid.
    pub(super) fn admit(&self, message: &TealNetlinkMessage) -> Option<InfoAuditWork> {
        let class = match message {
            TealNetlinkMessage::Info(TealInfo::TicketConsumed(_)) => Class::Consumed,
            TealNetlinkMessage::Info(TealInfo::TicketExpired(_)) => Class::Expired,
            TealNetlinkMessage::Info(TealInfo::EpochMismatch(_)) => Class::EpochMismatch,
            TealNetlinkMessage::Info(TealInfo::RimFinal(_)) => Class::RimFinal,
            TealNetlinkMessage::Req(_) | TealNetlinkMessage::RimReq(_) => {
                let mut p = self.0.lock().unwrap();
                if !increment(&mut p.unexpected_message) {
                    p.counter_exhausted = true;
                }
                return None;
            }
        };
        self.count(class, |p| &mut p.admitted);
        Some(InfoAuditWork {
            tracker: self.clone(),
            class,
            finished: false,
            correlation_issued: false,
        })
    }

    fn count(&self, class: Class, field: fn(&mut InfoAuditCounts) -> &mut u64) {
        self.0.lock().unwrap().count(class, field);
    }
}

/// Single-use correlation observation, consumed at the existing lookup site,
/// before waiting on Evidence. No new lookup and no lock held across await.
pub(crate) struct InfoAuditCorrelation {
    tracker: InfoAuditTracker,
    class: Class,
}

impl InfoAuditCorrelation {
    pub(super) fn record(self, matched: bool) {
        if matched {
            self.tracker.count(self.class, |p| &mut p.correlation_matched);
        } else {
            self.tracker.count(self.class, |p| &mut p.correlation_missing);
        }
    }
}

#[must_use = "finish or drop the INFO work observation"]
pub(super) struct InfoAuditWork {
    tracker: InfoAuditTracker,
    class: Class,
    finished: bool,
    correlation_issued: bool,
}

impl InfoAuditWork {
    pub(super) fn take_correlation(&mut self) -> Option<InfoAuditCorrelation> {
        if self.correlation_issued || matches!(self.class, Class::EpochMismatch | Class::RimFinal) {
            return None;
        }
        self.correlation_issued = true;
        Some(InfoAuditCorrelation {
            tracker: self.tracker.clone(),
            class: self.class,
        })
    }

    pub(super) fn finish(mut self, outcome: AuditOutcome) {
        // The INFO handler only returns EvidenceQueued or a failure.
        // Any other outcome is not a successful INFO handoff.
        if outcome == AuditOutcome::EvidenceQueued {
            self.tracker.count(self.class, |p| &mut p.evidence_queued);
        } else {
            self.tracker.count(self.class, |p| &mut p.failed);
        }
        self.finished = true;
    }
}

impl Drop for InfoAuditWork {
    fn drop(&mut self) {
        if !self.finished {
            self.tracker.count(self.class, |p| &mut p.abandoned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{EpochMismatchEvent, TealReq, TicketInfo};

    fn consumed() -> TealNetlinkMessage {
        TealNetlinkMessage::Info(TealInfo::TicketConsumed(TicketInfo::default()))
    }

    #[test]
    fn c5e3b_correlation_and_terminal_outcomes_are_independent() {
        let tracker = InfoAuditTracker::default();
        // Cancellation before the first poll is accounted for.
        drop(tracker.admit(&consumed()).unwrap());
        let mut work = tracker.admit(&consumed()).unwrap();
        work.take_correlation().unwrap().record(true);
        assert!(work.take_correlation().is_none());
        drop(work); // cancellation after correlation, before Evidence
        let mut work = tracker.admit(&consumed()).unwrap();
        work.take_correlation().unwrap().record(false);
        work.finish(AuditOutcome::EvidenceQueued);
        let mut work = tracker.admit(&consumed()).unwrap();
        work.take_correlation().unwrap().record(true);
        work.finish(AuditOutcome::EvidenceFailed);

        let progress = tracker.snapshot();
        assert_eq!(progress.ticket_consumed, InfoAuditCounts {
            admitted: 4, correlation_matched: 2, correlation_missing: 1,
            evidence_queued: 1, failed: 1, abandoned: 2,
        });
        assert_eq!(progress.ticket_expired, InfoAuditCounts::default());
        assert_eq!(progress.epoch_mismatch, InfoAuditCounts::default());
    }

    #[test]
    fn c5e3b_separate_subtypes_and_wrong_lane() {
        let tracker = InfoAuditTracker::default();
        let expired = TealNetlinkMessage::Info(TealInfo::TicketExpired(TicketInfo::default()));
        let mut work = tracker.admit(&expired).unwrap();
        work.take_correlation().unwrap().record(false);
        work.finish(AuditOutcome::EvidenceFailed);

        let mismatch = TealNetlinkMessage::Info(TealInfo::EpochMismatch(Box::new(
            EpochMismatchEvent {
                req: TealReq::default(), decision_epoch: 15, kernel_epoch: 16, event_time_ns: 1,
            },
        )));
        let mut work = tracker.admit(&mismatch).unwrap();
        assert!(work.take_correlation().is_none());
        work.finish(AuditOutcome::EvidenceQueued);
        assert!(tracker.admit(&TealNetlinkMessage::Req(Box::new(TealReq::default()))).is_none());

        let progress = tracker.snapshot();
        assert_eq!(progress.ticket_expired, InfoAuditCounts {
            admitted: 1, correlation_missing: 1, failed: 1, ..Default::default()
        });
        assert_eq!(progress.epoch_mismatch, InfoAuditCounts {
            admitted: 1, evidence_queued: 1, ..Default::default()
        });
        assert_eq!(progress.ticket_consumed, InfoAuditCounts::default());
        assert_eq!(progress.unexpected_message, 1);
    }

    #[test]
    fn c5e3b_saturation_is_explicit_and_does_not_stop_processing() {
        let tracker = InfoAuditTracker::default();
        tracker.0.lock().unwrap().ticket_consumed.admitted = u64::MAX;
        let mut work = tracker.admit(&consumed()).unwrap();
        work.take_correlation().unwrap().record(true);
        work.finish(AuditOutcome::EvidenceQueued);
        let progress = tracker.snapshot();
        assert!(progress.counter_exhausted);
        assert_eq!(progress.ticket_consumed.admitted, u64::MAX);
        assert_eq!(progress.ticket_consumed.evidence_queued, 1);
        assert_eq!(progress.ticket_consumed.correlation_matched, 1);
    }
    #[test]
    fn c6a3c3c3c_final_audit_failure_and_cancellation_are_independent() {
        let tracker = InfoAuditTracker::default();
        let event = || TealNetlinkMessage::Info(TealInfo::RimFinal(Box::new(
            crate::netlink::rim_final::test_event())));
        let mut work = tracker.admit(&event()).unwrap();
        assert!(work.take_correlation().is_none());
        work.finish(AuditOutcome::EvidenceFailed);
        drop(tracker.admit(&event()).unwrap());
        let mut work = tracker.admit(&event()).unwrap();
        assert!(work.take_correlation().is_none());
        work.finish(AuditOutcome::EvidenceQueued);
        let progress = tracker.snapshot();
        assert_eq!(progress.rim_final, InfoAuditCounts {
            admitted: 3, evidence_queued: 1, failed: 1, abandoned: 1,
            ..Default::default()
        });
        assert_eq!(progress.ticket_consumed, InfoAuditCounts::default());
    }

}

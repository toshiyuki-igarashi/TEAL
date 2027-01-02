// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5e3c: count INFO records at the Evidence boundary.
//! A successful write is not a successful fsync. Persistence outcomes
//! remain in EvidenceShutdownReport; no per-record sync is introduced.

use super::schema::LogType;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct InfoEvidenceCounts {
    pub admitted: u64,
    pub queued: u64,
    pub written: u64,
    pub queue_failed: u64,
    pub write_failed: u64,
    pub abandoned_before_queue: u64,
    pub abandoned_after_queue: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct InfoEvidenceProgress {
    pub ticket_consumed: InfoEvidenceCounts,
    pub ticket_expired: InfoEvidenceCounts,
    pub epoch_mismatch: InfoEvidenceCounts,
    pub rim_final: InfoEvidenceCounts,
    /// Saturation invalidates arithmetic comparisons, not record processing.
    pub counter_exhausted: bool,
}

#[derive(Clone, Copy)]
enum Class {
    Consumed,
    Expired,
    EpochMismatch,
    RimFinal,
}

impl InfoEvidenceProgress {
    fn count(&mut self, class: Class, field: fn(&mut InfoEvidenceCounts) -> &mut u64) {
        let counts = match class {
            Class::Consumed => &mut self.ticket_consumed,
            Class::Expired => &mut self.ticket_expired,
            Class::EpochMismatch => &mut self.epoch_mismatch,
            Class::RimFinal => &mut self.rim_final,
        };
        let counter = field(counts);
        if let Some(next) = counter.checked_add(1) {
            *counter = next;
        } else {
            self.counter_exhausted = true;
        }
    }
}

/// One fixed-size allocation per managed Evidence writer, no event history.
#[derive(Clone, Default)]
pub(super) struct InfoEvidenceTracker(Arc<Mutex<InfoEvidenceProgress>>);

impl InfoEvidenceTracker {
    pub(super) fn snapshot(&self) -> InfoEvidenceProgress {
        *self.0.lock().unwrap()
    }

    pub(super) fn admit(&self, kind: &LogType) -> Option<InfoEvidenceWork> {
        let class = match kind {
            LogType::TicketConsumed => Class::Consumed,
            LogType::TicketExpired => Class::Expired,
            LogType::EpochMismatch => Class::EpochMismatch,
            LogType::RimFinal => Class::RimFinal,
            _ => return None,
        };
        self.count(class, |p| &mut p.admitted);
        Some(InfoEvidenceWork {
            tracker: self.clone(),
            class,
            stage: Stage::Admitted,
        })
    }

    fn count(&self, class: Class, field: fn(&mut InfoEvidenceCounts) -> &mut u64) {
        self.0.lock().unwrap().count(class, field);
    }
}

enum Stage {
    Admitted,
    Queued,
    Finished,
}

/// Local ownership follows the existing work permit, including cancellation.
pub(super) struct InfoEvidenceWork {
    tracker: InfoEvidenceTracker,
    class: Class,
    stage: Stage,
}

impl InfoEvidenceWork {
    pub(super) fn queued(&mut self) {
        debug_assert!(matches!(self.stage, Stage::Admitted));
        self.tracker.count(self.class, |p| &mut p.queued);
        self.stage = Stage::Queued;
    }

    pub(super) fn queue_failed(mut self) {
        debug_assert!(matches!(self.stage, Stage::Admitted));
        self.tracker.count(self.class, |p| &mut p.queue_failed);
        self.stage = Stage::Finished;
    }

    pub(super) fn written(mut self) {
        debug_assert!(matches!(self.stage, Stage::Queued));
        self.tracker.count(self.class, |p| &mut p.written);
        self.stage = Stage::Finished;
    }

    pub(super) fn write_failed(mut self) {
        debug_assert!(matches!(self.stage, Stage::Queued));
        self.tracker.count(self.class, |p| &mut p.write_failed);
        self.stage = Stage::Finished;
    }
}

impl Drop for InfoEvidenceWork {
    fn drop(&mut self) {
        match self.stage {
            Stage::Admitted => self.tracker.count(self.class, |p| &mut p.abandoned_before_queue),
            Stage::Queued => self.tracker.count(self.class, |p| &mut p.abandoned_after_queue),
            Stage::Finished => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c5e3c_counter_saturation_does_not_wrap_or_reject_work() {
        let tracker = InfoEvidenceTracker::default();
        tracker.0.lock().unwrap().ticket_consumed.admitted = u64::MAX;
        let mut work = tracker.admit(&LogType::TicketConsumed).unwrap();
        work.queued();
        work.written();
        let progress = tracker.snapshot();
        assert!(progress.counter_exhausted);
        assert_eq!(progress.ticket_consumed.admitted, u64::MAX);
        assert_eq!(progress.ticket_consumed.written, 1);
        assert_eq!(progress.ticket_expired, InfoEvidenceCounts::default());
    }
    #[test]
    fn c6a3c3c3c_final_evidence_counts_all_terminal_stages() {
        let tracker = InfoEvidenceTracker::default();
        let admit = || tracker.admit(&LogType::RimFinal).unwrap();
        admit().queue_failed();
        drop(admit());
        let mut work = admit();
        work.queued();
        drop(work);
        let mut work = admit();
        work.queued();
        work.write_failed();
        let mut work = admit();
        work.queued();
        work.written();
        let progress = tracker.snapshot();
        assert_eq!(progress.rim_final, InfoEvidenceCounts {
            admitted: 5, queued: 3, written: 1, queue_failed: 1, write_failed: 1,
            abandoned_before_queue: 1, abandoned_after_queue: 1
        });
        assert_eq!(progress.ticket_consumed, InfoEvidenceCounts::default());
    }

}

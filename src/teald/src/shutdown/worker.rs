// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5b1: admission and completion accounting for worker-local obligations.
//!
//! Admission is a process shutdown boundary, NOT a policy authorization
//! decision. Keep downstream channels and workers alive during draining.
//! The supervisor must also join the actual worker and any untracked tasks.
//! Do not close a consumer's gate while an upstream producer can still
//! deliver work that has already been accepted.

use std::sync::Arc;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    Closed,
    CounterExhausted,
}

/// A coherent snapshot. Every admitted obligation is either in flight or
/// has exactly one terminal outcome. Counts are local to one gate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkerProgress {
    pub closed: bool,
    pub admitted: u64,
    pub completed: u64,
    pub failed: u64,
    pub abandoned: u64,
    pub admission_failed: bool,
}

impl WorkerProgress {
    pub fn in_flight(self) -> u64 {
        self.admitted - self.completed - self.failed - self.abandoned
    }

    /// Drained is not necessarily successful: failed and abandoned work
    /// is terminal too. Open and idle is not drained.
    pub fn is_drained(self) -> bool {
        self.closed && self.in_flight() == 0
    }

    pub fn is_clean(self) -> bool {
        self.is_drained() && self.failed == 0 && self.abandoned == 0 && !self.admission_failed
    }
}

/// Cloneable, one-way admission gate for a single worker or work class.
/// watch's write lock serializes admission, close and terminal accounting.
/// No guard is exposed or retained across an await.
#[derive(Clone)]
pub struct WorkerGate {
    progress: Arc<watch::Sender<WorkerProgress>>,
}

impl Default for WorkerGate {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerGate {
    pub fn new() -> Self {
        let (progress, _) = watch::channel(WorkerProgress::default());
        Self {
            progress: Arc::new(progress),
        }
    }

    pub fn snapshot(&self) -> WorkerProgress {
        *self.progress.borrow()
    }

    /// Linearization point is the increment under the same lock as close.
    /// Transfer the non-cloneable permit to the task owning the obligation.
    pub fn try_admit(&self) -> Result<WorkPermit, AdmissionError> {
        let mut result = Err(AdmissionError::Closed);
        self.progress.send_if_modified(|progress| {
            if progress.closed {
                return false;
            }
            match progress.admitted.checked_add(1) {
                Some(next) => {
                    progress.admitted = next;
                    result = Ok(());
                    true
                }
                None => {
                    result = Err(AdmissionError::CounterExhausted);
                    let changed = !progress.admission_failed;
                    progress.admission_failed = true;
                    changed
                }
            }
        });
        result?;
        Ok(WorkPermit {
            progress: Arc::clone(&self.progress),
            finished: false,
        })
    }

    /// Stop new admission permanently. Existing permits remain valid.
    /// Returns true only for the first successful close.
    pub fn close(&self) -> bool {
        self.progress.send_if_modified(|progress| {
            if progress.closed {
                return false;
            }
            progress.closed = true;
            true
        })
    }

    /// Cancellation-safe: suitable for select! during an idle accept/read.
    /// An actual handler must still claim a permit before starting work.
    pub async fn wait_closed(&self) {
        self.wait_for(|p| p.closed).await;
    }

    /// Wait for close AND all admitted obligations to become terminal.
    /// This does not cancel work, close channels, join tasks, transmit a
    /// Netlink response or flush a file. Apply the shared shutdown deadline
    /// in the supervisor and inspect the returned failure counts.
    pub async fn wait_drained(&self) -> WorkerProgress {
        self.wait_for(WorkerProgress::is_drained).await
    }

    async fn wait_for(&self, predicate: impl Fn(WorkerProgress) -> bool) -> WorkerProgress {
        let mut rx = self.progress.subscribe();
        loop {
            // Copy the value and release the read lock before awaiting.
            let progress = *rx.borrow_and_update();
            if predicate(progress) {
                return progress;
            }
            // self keeps a Sender alive; closure cannot occur here.
            rx.changed().await.expect("worker progress sender retained");
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum TerminalOutcome {
    Completed,
    Failed,
    Abandoned,
}

/// Unique RAII token. Dropping it without explicit completion records an
/// abandoned obligation (including task cancellation and unwind).
/// A normal DENY is not a processing failure; finish only after all
/// worker-local obligations, including required handoffs, are satisfied.
#[must_use = "admitted work must be completed or explicitly failed"]
pub struct WorkPermit {
    progress: Arc<watch::Sender<WorkerProgress>>,
    finished: bool,
}

impl WorkPermit {
    pub fn complete(self) {
        self.finish(TerminalOutcome::Completed);
    }

    pub fn fail(self) {
        self.finish(TerminalOutcome::Failed);
    }

    fn finish(mut self, outcome: TerminalOutcome) {
        self.record(outcome);
        self.finished = true;
    }

    fn record(&self, outcome: TerminalOutcome) {
        self.progress.send_modify(|progress| {
            // Each permit corresponds to exactly one admission. A permit
            // is consumed once, so each terminal counter is <= admitted.
            match outcome {
                TerminalOutcome::Completed => progress.completed += 1,
                TerminalOutcome::Failed => progress.failed += 1,
                TerminalOutcome::Abandoned => progress.abandoned += 1,
            }
        });
    }
}

impl Drop for WorkPermit {
    fn drop(&mut self) {
        if !self.finished {
            self.record(TerminalOutcome::Abandoned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use std::sync::Barrier;
    use std::time::Duration;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn c5c5b1_close_is_one_way_across_clones() {
        let gate = WorkerGate::new();
        let other = gate.clone();
        assert!(!gate.snapshot().is_drained());
        assert!(gate.close());
        assert!(!other.close());
        assert!(matches!(other.try_admit(), Err(AdmissionError::Closed)));
        assert_eq!(gate.snapshot().admitted, 0);
        assert!(other.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b1_close_preserves_admitted_work() {
        let gate = WorkerGate::new();
        let first = gate.try_admit().unwrap();
        let second = gate.try_admit().unwrap();
        gate.close();
        assert_eq!(gate.snapshot().in_flight(), 2);
        first.complete();
        assert_eq!(gate.snapshot().in_flight(), 1);
        assert!(!gate.snapshot().is_drained());

        // Poll the actual wait and prove it cannot finish yet.
        let wait = gate.wait_drained();
        tokio::pin!(wait);
        tokio::select! {
            biased;
            _ = &mut wait => panic!("drained with an admitted obligation"),
            _ = std::future::ready(()) => {}
        }
        second.complete();
        let report = timeout(TEST_TIMEOUT, wait).await.unwrap();
        assert_eq!(report.completed, 2);
        assert!(report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b1_open_idle_does_not_finish_drain() {
        let gate = WorkerGate::new();
        let wait = gate.wait_drained();
        tokio::pin!(wait);
        tokio::select! {
            biased;
            _ = &mut wait => panic!("open gate reported drained"),
            _ = std::future::ready(()) => {}
        }
        gate.close();
        assert!(timeout(TEST_TIMEOUT, wait).await.unwrap().is_clean());
    }

    #[tokio::test]
    async fn c5c5b1_failure_and_abandonment_remain_visible() {
        let gate = WorkerGate::new();
        gate.try_admit().unwrap().fail();
        drop(gate.try_admit().unwrap());
        gate.try_admit().unwrap().complete();
        gate.close();
        let report = timeout(TEST_TIMEOUT, gate.wait_drained()).await.unwrap();
        assert_eq!(report, WorkerProgress {
            closed: true,
            admitted: 3,
            completed: 1,
            failed: 1,
            abandoned: 1,
            admission_failed: false,
        });
        assert!(report.is_drained());
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b1_cancelled_task_is_abandoned() {
        let gate = WorkerGate::new();
        let permit = gate.try_admit().unwrap();
        let (started_tx, started_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = started_tx.send(());
            pending::<()>().await;
            permit.complete();
        });
        timeout(TEST_TIMEOUT, started_rx).await.unwrap().unwrap();
        gate.close();
        task.abort();
        assert!(timeout(TEST_TIMEOUT, task).await.unwrap().unwrap_err().is_cancelled());
        let report = timeout(TEST_TIMEOUT, gate.wait_drained()).await.unwrap();
        assert_eq!(report.abandoned, 1);
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b1_panicking_task_is_abandoned() {
        let gate = WorkerGate::new();
        let permit = gate.try_admit().unwrap();
        let task = tokio::spawn(async move {
            let _permit = permit;
            panic!("test worker panic");
        });
        gate.close();
        assert!(timeout(TEST_TIMEOUT, task).await.unwrap().unwrap_err().is_panic());
        let report = timeout(TEST_TIMEOUT, gate.wait_drained()).await.unwrap();
        assert_eq!(report.abandoned, 1);
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b1_late_waiters_observe_state_without_prior_receivers() {
        let gate = WorkerGate::new();
        gate.try_admit().unwrap().complete();
        gate.close();
        timeout(TEST_TIMEOUT, gate.wait_closed()).await.unwrap();
        let report = timeout(TEST_TIMEOUT, gate.wait_drained()).await.unwrap();
        assert_eq!(report.completed, 1);
        assert!(report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b1_multiple_waiters_and_cancelled_wait_are_safe() {
        let gate = WorkerGate::new();
        let permit = gate.try_admit().unwrap();
        let one = gate.clone();
        let two = gate.clone();
        let three = gate.clone();
        let ((), second, third, ()) = timeout(TEST_TIMEOUT, async {
            tokio::join!(
                one.wait_closed(),
                two.wait_drained(),
                three.wait_drained(),
                async {
                    tokio::select! {
                        biased;
                        _ = gate.wait_drained() => panic!("gate still open"),
                        _ = std::future::ready(()) => {}
                    }
                    gate.close();
                    permit.complete();
                }
            )
        }).await.unwrap();
        assert_eq!(second, third);
        assert!(second.is_clean());
    }

    #[test]
    fn c5c5b1_concurrent_close_and_admission_are_serialized() {
        const THREADS: usize = 8;
        let gate = WorkerGate::new();
        let barrier = Barrier::new(THREADS + 1);
        std::thread::scope(|scope| {
            let mut threads = Vec::new();
            for _ in 0..THREADS {
                let gate = gate.clone();
                let barrier = &barrier;
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    match gate.try_admit() {
                        Ok(permit) => {
                            permit.complete();
                            1_u64
                        }
                        Err(AdmissionError::Closed) => 0,
                        Err(other) => panic!("unexpected admission error: {other:?}"),
                    }
                }));
            }
            barrier.wait();
            gate.close();
            let admitted: u64 = threads.into_iter().map(|t| t.join().unwrap()).sum();
            let report = gate.snapshot();
            assert_eq!(report.admitted, admitted);
            assert_eq!(report.completed, admitted);
            assert!(report.is_clean());
            assert!(matches!(gate.try_admit(), Err(AdmissionError::Closed)));
        });
    }

    #[test]
    fn c5c5b1_counter_overflow_never_wraps_or_admits_work() {
        let gate = WorkerGate::new();
        // Model a gate that has already completed u64::MAX obligations.
        gate.progress.send_modify(|p| {
            p.admitted = u64::MAX;
            p.completed = u64::MAX;
        });
        assert!(matches!(gate.try_admit(), Err(AdmissionError::CounterExhausted)));
        assert_eq!(gate.snapshot().in_flight(), 0);
        gate.close();
        assert!(gate.snapshot().is_drained());
        assert!(gate.snapshot().admission_failed);
        assert!(!gate.snapshot().is_clean());
        assert!(matches!(gate.try_admit(), Err(AdmissionError::Closed)));
    }
}

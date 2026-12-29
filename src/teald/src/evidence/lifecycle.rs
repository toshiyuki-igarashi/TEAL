// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5e2: queue admission, write completion and persistence are distinct.
//! The caller must drain all producers before closing Evidence admission.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::signal::unix::Signal;
use tokio::sync::{mpsc, watch};
use tokio::task::{self, JoinHandle};

use super::info::{InfoEvidenceProgress, InfoEvidenceTracker, InfoEvidenceWork};
use super::schema::AuditLogEntry;
use crate::shutdown::worker::{WorkPermit, WorkerGate, WorkerProgress};

pub(crate) trait EvidenceStorage: Send + Sync + 'static {
    fn write(&self, entry: &AuditLogEntry) -> io::Result<()>;
    fn sync(&self) -> io::Result<()>;
    fn rotate(&self) -> io::Result<()>;
}

struct TrackedEntry {
    entry: AuditLogEntry,
    work: TrackedWork,
}

struct TrackedWork {
    // Drop INFO accounting before the aggregate permit on cancellation,
    // including queued records discarded when the writer exits.
    info: Option<InfoEvidenceWork>,
    permit: WorkPermit,
}

impl TrackedWork {
    fn mark_queued(&mut self) {
        if let Some(info) = &mut self.info {
            info.queued();
        }
    }

    fn queue_failed(self) {
        if let Some(info) = self.info {
            info.queue_failed();
        }
        self.permit.fail();
    }

    fn written(self) {
        if let Some(info) = self.info {
            info.written();
        }
        self.permit.complete();
    }

    fn write_failed(self) {
        if let Some(info) = self.info {
            info.write_failed();
        }
        self.permit.fail();
    }
}

/// "completed" in records means write_log succeeded, NOT fsync succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceShutdownReport {
    pub records: WorkerProgress,
    pub info_counts: InfoEvidenceProgress,
    pub writer_joined_ok: bool,
    pub periodic_joined_ok: bool,
    pub rotation_joined_ok: bool,
    pub periodic_sync_failed: u64,
    pub rotation_failed: u64,
    pub final_sync_ok: bool,
}

impl EvidenceShutdownReport {
    pub fn is_clean(&self) -> bool {
        self.records.is_clean()
            && !self.info_counts.counter_exhausted
            && self.writer_joined_ok
            && self.periodic_joined_ok
            && self.rotation_joined_ok
            && self.periodic_sync_failed == 0
            && self.rotation_failed == 0
            && self.final_sync_ok
    }
}

enum Completion {
    Running(JoinHandle<EvidenceShutdownReport>),
    Finished(Result<EvidenceShutdownReport, String>),
}

pub(crate) struct ManagedEvidence {
    // Keep gate admission and clone of the sole root sender under one lock.
    tx: Mutex<Option<mpsc::Sender<TrackedEntry>>>,
    gate: WorkerGate,
    info_counts: InfoEvidenceTracker,
    completion: tokio::sync::Mutex<Completion>,
}

impl ManagedEvidence {
    pub(crate) fn start(
        capacity: usize,
        store: Arc<dyn EvidenceStorage>,
        sighup: Option<Signal>,
        flush_interval: Duration,
        mut after_write: impl FnMut(&AuditLogEntry) + Send + 'static,
        mut on_write_failure: impl FnMut(&AuditLogEntry) + Send + 'static,
    ) -> io::Result<Self> {
        if capacity == 0 || flush_interval.is_zero() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid Evidence capacity or flush interval"));
        }

        let (tx, mut rx) = mpsc::channel::<TrackedEntry>(capacity);
        let gate = WorkerGate::new();
        let info_counts = InfoEvidenceTracker::default();

        // A single dedicated OS thread handles synchronous record writes.
        // Unlike a lifetime-long spawn_blocking task, an unclosed channel on
        // an unrelated early main exit won't prevent Tokio runtime teardown.
        let writer_store = Arc::clone(&store);
        let writer = std::thread::Builder::new()
            .name("teal-evidence".into())
            .spawn(move || {
                while let Some(TrackedEntry { entry, work }) = rx.blocking_recv() {
                    match writer_store.write(&entry) {
                        Ok(()) => {
                            work.written();
                            after_write(&entry);
                        }
                        Err(e) => {
                            work.write_failed();
                            on_write_failure(&entry);
                            eprintln!("[TEAL][evidence][ERROR] write failed: {e}");
                        }
                    }
                }
                // The AI sender owned by after_write is dropped here.
            })?;

        let (stop_aux, stop_rx) = watch::channel(false);
        let periodic = task::spawn(run_periodic(
            Arc::clone(&store), stop_rx.clone(), flush_interval,
        ));
        let rotation = task::spawn(run_rotation(Arc::clone(&store), stop_rx, sighup));

        let supervisor_gate = gate.clone();
        let supervisor_info = info_counts.clone();
        // Independent supervisor retains ownership even if a caller cancels
        // its shutdown wait. Only the actual joins can establish completion.
        let supervisor = task::spawn(async move {
            supervisor_gate.wait_closed().await;
            while !writer.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let writer_joined_ok = writer.join().is_ok();

            // Keep periodic sync and rotation alive during writer drain.
            // Stop both and wait for in-progress I/O before the final sync.
            stop_aux.send_replace(true);
            let (periodic_result, rotation_result) = tokio::join!(periodic, rotation);
            let (periodic_joined_ok, periodic_sync_failed) = match periodic_result {
                Ok(result) => result,
                Err(_) => (false, 0),
            };
            let (rotation_joined_ok, rotation_failed) = match rotation_result {
                Ok(result) => result,
                Err(_) => (false, 0),
            };
            let final_sync_ok = match task::spawn_blocking(move || store.sync()).await {
                Ok(Ok(())) => true,
                Ok(Err(error)) => {
                    eprintln!("[TEAL][evidence][ERROR] final sync failed: {error}");
                    false
                }
                Err(error) => {
                    eprintln!("[TEAL][evidence][ERROR] final sync task failed: {error}");
                    false
                }
            };
            // Even if the writer panicked, its receiver and queued permits
            // have been dropped. Outstanding admitted sends must account for
            // their terminal outcome before claiming a complete report.
            let records = supervisor_gate.wait_drained().await;
            EvidenceShutdownReport {
                records,
                info_counts: supervisor_info.snapshot(),
                writer_joined_ok,
                periodic_joined_ok,
                rotation_joined_ok,
                periodic_sync_failed,
                rotation_failed,
                final_sync_ok,
            }
        });

        Ok(Self {
            tx: Mutex::new(Some(tx)),
            gate,
            info_counts,
            completion: tokio::sync::Mutex::new(Completion::Running(supervisor)),
        })
    }

    pub(crate) async fn send(&self, entry: AuditLogEntry) -> anyhow::Result<()> {
        let (tx, mut work) = {
            let root = self.tx.lock().map_err(|_| anyhow::anyhow!("Evidence tx lock poisoned"))?;
            let tx = root.as_ref()
                .ok_or_else(|| anyhow::anyhow!("Audit event produced after logger shutdown"))?
                .clone();
            let permit = self.gate.try_admit()
                .map_err(|e| anyhow::anyhow!("Evidence admission rejected: {e:?}"))?;
            let info = self.info_counts.admit(&entry.log_type);
            (tx, TrackedWork { info, permit })
        };
        // Neither the gate lock nor the sender lock is held while waiting.
        // Cancellation drops the RAII permit; a closed channel is a failure.
        let result = match tx.reserve().await {
            Ok(slot) => {
                // Reservation is the queue admission boundary: update before
                // publication so even an immediate writer completion is ordered.
                work.mark_queued();
                slot.send(TrackedEntry { entry, work });
                Ok(())
            }
            Err(_) => {
                work.queue_failed();
                Err(anyhow::anyhow!("Evidence writer channel closed"))
            }
        };
        result
    }

    pub(crate) fn close(&self) -> io::Result<()> {
        let mut root = self.tx.lock()
            .map_err(|_| io::Error::other("Evidence tx lock poisoned"))?;
        self.gate.close();
        root.take();
        Ok(())
    }

    pub(crate) fn progress(&self) -> WorkerProgress {
        self.gate.snapshot()
    }

    pub(crate) fn info_progress(&self) -> InfoEvidenceProgress {
        self.info_counts.snapshot()
    }

    // Await by mutable reference, never take a JoinHandle before awaiting.
    // Repeated waits return the original outcome, including failures.
    pub(crate) async fn wait(&self) -> io::Result<EvidenceShutdownReport> {
        let mut completion = self.completion.lock().await;
        if let Completion::Running(handle) = &mut *completion {
            let result = handle.await.map_err(|err| format!("Evidence supervisor failed: {err}"));
            *completion = Completion::Finished(result);
        }
        match &*completion {
            Completion::Finished(Ok(report)) => Ok(*report),
            Completion::Finished(Err(error)) => Err(io::Error::other(error.clone())),
            Completion::Running(_) => unreachable!(),
        }
    }

    pub(crate) async fn shutdown_until(&self, deadline: Instant) -> io::Result<EvidenceShutdownReport> {
        self.close()?;
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), self.wait())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Evidence shutdown incomplete; tasks still may be running"))?
    }
}

async fn stopped(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn run_periodic(
    store: Arc<dyn EvidenceStorage>,
    mut stop: watch::Receiver<bool>,
    interval: Duration,
) -> (bool, u64) {
    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failures = 0u64;
    loop {
        tokio::select! {
            biased;
            _ = stopped(&mut stop) => break,
            _ = timer.tick() => {}
        }
        let io = Arc::clone(&store);
        match task::spawn_blocking(move || io.sync()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                failures = failures.saturating_add(1);
                eprintln!("[TEAL][evidence][ERROR] periodic sync failed: {error}");
            }
            Err(error) => {
                eprintln!("[TEAL][evidence][ERROR] periodic sync task failed: {error}");
                return (false, failures);
            }
        }
    }
    (true, failures)
}

async fn run_rotation(
    store: Arc<dyn EvidenceStorage>,
    mut stop: watch::Receiver<bool>,
    sighup: Option<Signal>,
) -> (bool, u64) {
    let Some(mut sighup) = sighup else {
        stopped(&mut stop).await;
        return (true, 0);
    };
    let mut failures = 0u64;
    loop {
        tokio::select! {
            biased;
            _ = stopped(&mut stop) => break,
            received = sighup.recv() => {
                if received.is_none() {
                    return (false, failures);
                }
            }
        }
        eprintln!("[TEAL][evidence] SIGHUP received; reopening audit log");
        let io = Arc::clone(&store);
        match task::spawn_blocking(move || io.rotate()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                failures = failures.saturating_add(1);
                eprintln!("[TEAL][evidence][ERROR] log rotation failed: {error}");
            }
            Err(error) => {
                eprintln!("[TEAL][evidence][ERROR] rotation task failed: {error}");
                return (false, failures);
            }
        }
    }
    (true, failures)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{EvidenceManager, InfoEvidenceCounts, storage::FileStorage};
    use crate::evidence::schema::LogType;
    use crate::types::KernelEventLog;
    use crate::netlink::{EpochMismatchEvent, TealReq};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const LIMIT: Duration = Duration::from_secs(5);
    const INTERVAL: Duration = Duration::from_secs(3600);

    fn entry(id: u64) -> AuditLogEntry {
        EvidenceManager::epoch_mismatch_entry(EpochMismatchEvent {
            req: TealReq {
                trans_id: id,
                uid: 1001,
                pid: 42,
                action: "READ".into(),
                program: "/usr/bin/cat".into(),
                target: "/opt/teal-test/evidence".into(),
                target_ino: 123,
                target_dev: 10,
                ..Default::default()
            },
            decision_epoch: 5,
            kernel_epoch: 6,
            event_time_ns: 1_765_000_000_000_000_000,
        }).unwrap()
    }

    #[derive(Default)]
    struct FakeStorage {
        writes: Mutex<Vec<u64>>,
        // Block first write at a deterministic synchronization point.
        first_write: Mutex<Option<(tokio::sync::oneshot::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
        fail_id: Option<u64>,
        sync_failed: AtomicBool,
        sync_calls: AtomicUsize,
        // First sync can fail yet subsequent final sync succeeds.
        fail_first_sync: bool,
        // Block first sync to check that the final sync cannot overtake it.
        first_sync: Mutex<Option<(tokio::sync::oneshot::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    impl EvidenceStorage for FakeStorage {
        fn write(&self, entry: &AuditLogEntry) -> io::Result<()> {
            if let Some((entered, release)) = self.first_write.lock().unwrap().take() {
                let _ = entered.send(());
                release.recv_timeout(LIMIT).map_err(io::Error::other)?;
            }
            let id = entry.transaction_id.unwrap();
            if self.fail_id == Some(id) {
                return Err(io::Error::other("injected write failure"));
            }
            self.writes.lock().unwrap().push(id);
            Ok(())
        }

        fn sync(&self) -> io::Result<()> {
            let call = self.sync_calls.fetch_add(1, Ordering::SeqCst);
            if let Some((entered, release)) = self.first_sync.lock().unwrap().take() {
                let _ = entered.send(());
                release.recv_timeout(LIMIT).map_err(io::Error::other)?;
            }
            if self.sync_failed.load(Ordering::SeqCst) || (call == 0 && self.fail_first_sync) {
                Err(io::Error::other("injected sync failure"))
            } else {
                Ok(())
            }
        }

        fn rotate(&self) -> io::Result<()> { Ok(()) }
    }

    fn start(store: Arc<dyn EvidenceStorage>) -> ManagedEvidence {
        ManagedEvidence::start(1, store, None, INTERVAL, |_| {}, |_| {}).unwrap()
    }

    async fn finish(manager: &ManagedEvidence) -> EvidenceShutdownReport {
        manager.shutdown_until(Instant::now() + LIMIT).await.unwrap()
    }

    #[tokio::test]
    async fn c5c5e2_admitted_backpressure_survives_close() {
        let (entered, wait) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let store = Arc::new(FakeStorage {
            first_write: Mutex::new(Some((entered, blocked))),
            ..Default::default()
        });
        let manager = start(store.clone());
        manager.send(entry(1)).await.unwrap();
        tokio::time::timeout(LIMIT, wait).await.unwrap().unwrap();
        manager.send(entry(2)).await.unwrap();

        let third = manager.send(entry(3));
        tokio::pin!(third);
        tokio::select! {
            biased;
            _ = &mut third => panic!("full queue must backpressure"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(manager.progress().admitted, 3);
        assert_eq!(manager.progress().in_flight(), 3);
        manager.close().unwrap();
        assert!(manager.send(entry(4)).await.is_err());
        assert!(!manager.progress().is_drained());
        release.send(()).unwrap();
        tokio::time::timeout(LIMIT, third).await.unwrap().unwrap();
        let report = finish(&manager).await;
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.records.completed, 3);
        assert_eq!(report.info_counts.epoch_mismatch, InfoEvidenceCounts {
            admitted: 3, queued: 3, written: 3, ..Default::default()
        });
        assert_eq!(*store.writes.lock().unwrap(), vec![1, 2, 3]);
        assert_eq!(finish(&manager).await, report);
    }

    #[tokio::test]
    async fn c5c5e2_cancelled_admission_is_abandoned() {
        let (entered, wait) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let store = Arc::new(FakeStorage {
            first_write: Mutex::new(Some((entered, blocked))),
            ..Default::default()
        });
        let manager = start(store.clone());
        manager.send(entry(1)).await.unwrap();
        tokio::time::timeout(LIMIT, wait).await.unwrap().unwrap();
        manager.send(entry(2)).await.unwrap();
        {
            let third = manager.send(entry(3));
            tokio::pin!(third);
            tokio::select! {
                biased;
                _ = &mut third => panic!("full queue must backpressure"),
                _ = std::future::ready(()) => {}
            }
            manager.close().unwrap();
        }
        assert_eq!(manager.progress().abandoned, 1);
        assert_eq!(manager.info_progress().epoch_mismatch, InfoEvidenceCounts {
            admitted: 3, queued: 2, abandoned_before_queue: 1, ..Default::default()
        });
        release.send(()).unwrap();
        let report = finish(&manager).await;
        assert!(report.records.is_drained());
        assert!(!report.is_clean());
        assert_eq!(report.records.completed, 2);
        assert_eq!(report.info_counts.epoch_mismatch, InfoEvidenceCounts {
            admitted: 3, queued: 2, written: 2, abandoned_before_queue: 1, ..Default::default()
        });
        assert_eq!(*store.writes.lock().unwrap(), vec![1, 2]);
    }

    #[tokio::test]
    async fn c5c5e2_write_failure_does_not_stop_remaining_records() {
        let store = Arc::new(FakeStorage { fail_id: Some(2), ..Default::default() });
        let manager = start(store.clone());
        for id in 1..=3 {
            manager.send(entry(id)).await.unwrap();
        }
        let report = finish(&manager).await;
        assert_eq!(report.records.failed, 1);
        assert_eq!(report.records.completed, 2);
        assert_eq!(report.info_counts.epoch_mismatch, InfoEvidenceCounts {
            admitted: 3, queued: 3, written: 2, write_failed: 1, ..Default::default()
        });
        assert!(report.final_sync_ok);
        assert!(!report.is_clean());
        assert_eq!(*store.writes.lock().unwrap(), vec![1, 3]);
    }

    #[tokio::test]
    async fn c5c5e2_final_sync_failure_is_not_clean() {
        let store = Arc::new(FakeStorage::default());
        let manager = start(store.clone());
        manager.send(entry(1)).await.unwrap();
        store.sync_failed.store(true, Ordering::SeqCst);
        let report = finish(&manager).await;
        assert!(report.records.is_clean());
        assert!(!report.final_sync_ok);
        assert_eq!(report.info_counts.epoch_mismatch, InfoEvidenceCounts {
            admitted: 1, queued: 1, written: 1, ..Default::default()
        });
        assert!(!report.is_clean());
        assert_eq!(finish(&manager).await, report);
    }

    #[tokio::test]
    async fn c5c5e2_periodic_sync_failure_survives_final_sync() {
        let (entered, wait) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let store = Arc::new(FakeStorage {
            fail_first_sync: true,
            first_sync: Mutex::new(Some((entered, blocked))),
            ..Default::default()
        });
        let manager = start(store);
        tokio::time::timeout(LIMIT, wait).await.unwrap().unwrap();
        manager.close().unwrap();
        release.send(()).unwrap();
        let report = finish(&manager).await;
        assert_eq!(report.periodic_sync_failed, 1);
        assert!(report.final_sync_ok);
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5e2_deadline_preserves_join_and_waits_for_inflight_sync() {
        let (entered, wait) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let store = Arc::new(FakeStorage {
            first_sync: Mutex::new(Some((entered, blocked))),
            ..Default::default()
        });
        let manager = start(store.clone());
        tokio::time::timeout(LIMIT, wait).await.unwrap().unwrap();
        manager.send(entry(1)).await.unwrap();
        let error = manager.shutdown_until(Instant::now() + Duration::from_millis(20))
            .await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(store.sync_calls.load(Ordering::SeqCst), 1);
        release.send(()).unwrap();
        let report = finish(&manager).await;
        assert!(report.is_clean());
        assert_eq!(store.sync_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn c5c5e2_writer_panic_is_not_clean_and_joins_auxiliary_tasks() {
        struct PanicStorage;
        impl EvidenceStorage for PanicStorage {
            fn write(&self, _: &AuditLogEntry) -> io::Result<()> {
                panic!("injected writer panic")
            }
            fn sync(&self) -> io::Result<()> { Ok(()) }
            fn rotate(&self) -> io::Result<()> { Ok(()) }
        }

        let manager = start(Arc::new(PanicStorage));
        manager.send(entry(1)).await.unwrap();
        let report = finish(&manager).await;
        assert!(!report.writer_joined_ok);
        assert_eq!(report.records.abandoned, 1);
        assert!(report.records.is_drained());
        assert!(report.periodic_joined_ok && report.rotation_joined_ok);
        assert!(report.final_sync_ok);
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5e2_forward_only_written_records_and_share_shutdown_result() {
        let store = Arc::new(FakeStorage { fail_id: Some(2), ..Default::default() });
        let forwarded = Arc::new(Mutex::new(Vec::new()));
        let recorded = forwarded.clone();
        let manager = ManagedEvidence::start(
            1, store, None, INTERVAL,
            move |entry| recorded.lock().unwrap().push(entry.transaction_id.unwrap()),
            |_| {},
        ).unwrap();
        for id in 1..=3 {
            manager.send(entry(id)).await.unwrap();
        }
        let (first, second) = tokio::join!(finish(&manager), finish(&manager));
        assert_eq!(first, second);
        assert!(!first.is_clean());
        assert_eq!(*forwarded.lock().unwrap(), vec![1, 3]);
    }

    #[tokio::test]
    async fn c5c5e2_real_file_contains_all_accepted_entries_after_sync() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let manager = start(Arc::new(FileStorage::new(path.clone())));
        manager.send(entry(1)).await.unwrap();
        manager.send(entry(2)).await.unwrap();
        let report = finish(&manager).await;
        assert!(report.is_clean(), "{report:?}");
        let result = std::fs::read_to_string(path).unwrap();
        let rows: Vec<AuditLogEntry> = result.lines()
            .map(|line| serde_json::from_str(line).unwrap()).collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].transaction_id, Some(1));
        assert_eq!(rows[1].transaction_id, Some(2));
        assert!(rows.iter().all(|row| row.epoch == 5));
    }

    #[tokio::test]
    async fn c5e3c_all_info_types_written_and_read_back_after_sync() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let manager = start(Arc::new(FileStorage::new(path.clone())));
        let wire = KernelEventLog {
            epoch: 5, ticket_id: 42, event_time_ns: 1_765_000_000_123_456_789,
            uid: 1001, uses_left: 7, prog_dev: 4, prog_ino: 123,
            obj_dev: 10, obj_ino: 456, new_obj_dev: None, new_obj_ino: None,
        };
        for kind in [LogType::TicketConsumed, LogType::TicketExpired] {
            let record = EvidenceManager::fast_path_entry(kind, &wire, None).unwrap();
            manager.send(record).await.unwrap();
        }
        manager.send(entry(1)).await.unwrap();
        let report = finish(&manager).await;
        let expected = InfoEvidenceCounts {
            admitted: 1, queued: 1, written: 1, ..Default::default()
        };
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.info_counts.ticket_consumed, expected);
        assert_eq!(report.info_counts.ticket_expired, expected);
        assert_eq!(report.info_counts.epoch_mismatch, expected);
        assert_eq!(manager.info_progress(), report.info_counts);
        let content = std::fs::read_to_string(path).unwrap();
        let rows: Vec<AuditLogEntry> = content.lines()
            .map(|line| serde_json::from_str(line).unwrap()).collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].log_type, LogType::TicketConsumed);
        assert_eq!(rows[1].log_type, LogType::TicketExpired);
        assert_eq!(rows[2].log_type, LogType::EpochMismatch);
    }

    #[tokio::test]
    async fn c5e5a_write_failure_isolated_by_info_type_and_final_sync() {
        struct FailType {
            kind: LogType,
            writes: Mutex<Vec<LogType>>,
        }
        impl EvidenceStorage for FailType {
            fn write(&self, entry: &AuditLogEntry) -> io::Result<()> {
                if entry.log_type == self.kind {
                    return Err(io::Error::other("injected INFO write failure"));
                }
                self.writes.lock().unwrap().push(entry.log_type.clone());
                Ok(())
            }
            fn sync(&self) -> io::Result<()> { Ok(()) }
            fn rotate(&self) -> io::Result<()> { Ok(()) }
        }
        let wire = KernelEventLog {
            epoch: 5, ticket_id: 42, event_time_ns: 1_765_000_000_123_456_789,
            uid: 1001, uses_left: 7, prog_dev: 4, prog_ino: 123,
            obj_dev: 10, obj_ino: 456, new_obj_dev: None, new_obj_ino: None,
        };
        let kinds = [LogType::TicketConsumed, LogType::TicketExpired, LogType::EpochMismatch];
        for kind in &kinds {
            let store = Arc::new(FailType { kind: kind.clone(), writes: Mutex::new(Vec::new()) });
            let manager = start(store.clone());
            // Real managed writer accepts all three records, with a single
            // test-local storage error. No production files are touched.
            for sent in &kinds {
                let record = if *sent == LogType::EpochMismatch {
                    entry(1)
                } else {
                    EvidenceManager::fast_path_entry(sent.clone(), &wire, None).unwrap()
                };
                manager.send(record).await.unwrap();
            }
            let report = finish(&manager).await;
            assert!(report.records.is_drained());
            assert_eq!(report.records.admitted, 3);
            assert_eq!(report.records.completed, 2);
            assert_eq!(report.records.failed, 1);
            assert!(report.final_sync_ok);
            assert!(!report.is_clean());
            assert_eq!(manager.info_progress(), report.info_counts);
            for (current, counts) in [
                (&LogType::TicketConsumed, report.info_counts.ticket_consumed),
                (&LogType::TicketExpired, report.info_counts.ticket_expired),
                (&LogType::EpochMismatch, report.info_counts.epoch_mismatch),
            ] {
                let failed = u64::from(current == kind);
                assert_eq!(counts, InfoEvidenceCounts {
                    admitted: 1, queued: 1, written: 1 - failed,
                    write_failed: failed, ..Default::default()
                });
            }
            let expected: Vec<_> = kinds.iter().filter(|k| *k != kind).cloned().collect();
            assert_eq!(*store.writes.lock().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn c5e3c_non_info_and_post_close_records_are_not_admitted_as_info() {
        let manager = start(Arc::new(FakeStorage::default()));
        // FakeStorage uses only transaction_id; no synthetic record is
        // written to the real log or forwarded to AI.
        let mut normal = entry(1);
        normal.log_type = LogType::AccessAllowed;
        manager.send(normal).await.unwrap();
        manager.send(entry(2)).await.unwrap();
        manager.close().unwrap();
        assert!(manager.send(entry(3)).await.is_err());
        let report = finish(&manager).await;
        assert!(report.is_clean());
        assert_eq!(report.records.completed, 2);
        assert_eq!(report.info_counts.epoch_mismatch, InfoEvidenceCounts {
            admitted: 1, queued: 1, written: 1, ..Default::default()
        });
        assert_eq!(report.info_counts.ticket_consumed, InfoEvidenceCounts::default());
        assert_eq!(report.info_counts.ticket_expired, InfoEvidenceCounts::default());
    }

    #[tokio::test]
    async fn c5e3c_writer_panic_discards_queued_records_and_rejects_later_send() {
        struct BlockThenPanic(Mutex<Option<(tokio::sync::oneshot::Sender<()>,
            std::sync::mpsc::Receiver<()>)>>);
        impl EvidenceStorage for BlockThenPanic {
            fn write(&self, _: &AuditLogEntry) -> io::Result<()> {
                let (entered, release) = self.0.lock().unwrap().take().unwrap();
                entered.send(()).unwrap();
                release.recv_timeout(LIMIT).unwrap();
                panic!("injected writer panic");
            }
            fn sync(&self) -> io::Result<()> { Ok(()) }
            fn rotate(&self) -> io::Result<()> { Ok(()) }
        }
        let (entered, wait) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let manager = start(Arc::new(BlockThenPanic(Mutex::new(Some((entered, blocked))))));
        manager.send(entry(1)).await.unwrap();
        tokio::time::timeout(LIMIT, wait).await.unwrap().unwrap();
        manager.send(entry(2)).await.unwrap();
        let sender = manager.tx.lock().unwrap().as_ref().unwrap().clone();
        release.send(()).unwrap();
        tokio::time::timeout(LIMIT, sender.closed()).await.unwrap();
        assert!(manager.send(entry(3)).await.is_err());
        drop(sender);
        let report = finish(&manager).await;
        assert!(!report.is_clean());
        assert!(!report.writer_joined_ok);
        assert_eq!(report.records.abandoned, 2);
        assert_eq!(report.records.failed, 1);
        assert_eq!(report.info_counts.epoch_mismatch, InfoEvidenceCounts {
            admitted: 3, queued: 2, queue_failed: 1, abandoned_after_queue: 2,
            ..Default::default()
        });
    }

    #[test]
    fn c5c5e2_rotation_keeps_old_writer_when_new_open_fails() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let old = directory.path().join("audit.old");
        let store = FileStorage::new(path.clone());
        store.write(&entry(1)).unwrap();
        std::fs::rename(&path, &old).unwrap();
        std::fs::create_dir(&path).unwrap(); // opening directory as append fails
        assert!(store.rotate().is_err());
        store.write(&entry(2)).unwrap();
        store.sync().unwrap();
        assert_eq!(std::fs::read_to_string(&old).unwrap().lines().count(), 2);
        std::fs::remove_dir(&path).unwrap();
        store.rotate().unwrap();
        store.write(&entry(3)).unwrap();
        store.sync().unwrap();
        assert_eq!(std::fs::read_to_string(old).unwrap().lines().count(), 2);
        assert_eq!(std::fs::read_to_string(path).unwrap().lines().count(), 1);
    }
}

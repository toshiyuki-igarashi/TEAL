// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5c3: tracked TX reservations, dispatch and transport ownership.
//! Close only after all upstream producers have drained, in authorized AUDIT
//! shutdown. Local dispatch is not proof of a kernel decision or installation.

use super::NetlinkSendRequest;
use crate::shutdown::worker::{WorkPermit, WorkerGate, WorkerProgress};
use anyhow::{anyhow, Result};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;
use tokio::sync::{mpsc, watch};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    SentUnconfirmed,
    Confirmed,
    Rejected,
    NotSent,
    Uncertain,
    FatalUncertain,
    OptionalSkipped,
    DiagnosticFailed,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TxProgress {
    /// One obligation per accepted reservation. Release without publication
    /// (e.g. stale epoch at revalidation) is a normal terminal outcome.
    pub work: WorkerProgress,
    pub released_reservations: u64,
    pub sent_unconfirmed: u64,
    pub confirmed: u64,
    pub rejected: u64,
    pub not_sent: u64,
    pub uncertain: u64,
    pub optional_skipped: u64,
    pub diagnostic_failed: u64,
    pub deadline_expired: bool,
    pub worker_failed: bool,
}

impl TxProgress {
    pub fn is_clean(self) -> bool {
        self.work.is_clean() && !self.deadline_expired && !self.worker_failed
    }
}

#[derive(Clone)]
pub struct TxControl {
    gate: WorkerGate,
    counts: Arc<Mutex<TxProgress>>,
    deadline: Arc<watch::Sender<Option<Instant>>>,
    publication: Arc<Mutex<bool>>,
}

impl Default for TxControl {
    fn default() -> Self {
        let (deadline, _) = watch::channel(None);
        Self {
            gate: WorkerGate::new(),
            counts: Arc::new(Mutex::new(TxProgress::default())),
            deadline: Arc::new(deadline),
            publication: Arc::new(Mutex::new(true)),
        }
    }
}

impl TxControl {
    pub fn snapshot(&self) -> TxProgress {
        let counts = self.counts.lock().unwrap();
        let mut result = *counts;
        result.work = self.gate.snapshot();
        result
    }

    /// Immutable first deadline. All clones share the admission boundary.
    /// Reservations already admitted may publish or release their permits.
    pub fn close(&self, deadline: Instant) -> bool {
        self.deadline.send_if_modified(|current| {
            if current.is_some() {
                return false;
            }
            *current = Some(deadline);
            self.gate.close();
            true
        })
    }

    pub fn deadline(&self) -> Option<Instant> {
        *self.deadline.borrow()
    }

    pub(super) fn check_deadline(&self) -> Result<()> {
        if self.deadline().is_some_and(|d| Instant::now() >= d) {
            self.counts.lock().unwrap().deadline_expired = true;
            Err(anyhow!("TX shutdown deadline expired"))
        } else {
            Ok(())
        }
    }

    async fn deadline_elapsed(&self) {
        let mut rx = self.deadline.subscribe();
        loop {
            let deadline = *rx.borrow_and_update();
            if let Some(deadline) = deadline {
                tokio::time::sleep_until(deadline.into()).await;
                return;
            }
            rx.changed().await.expect("TX deadline sender retained");
        }
    }

    fn release(&self, work: WorkPermit) {
        let mut counts = self.counts.lock().unwrap();
        counts.released_reservations += 1;
        work.complete();
    }

    fn finish(&self, work: WorkPermit, outcome: Outcome) {
        let mut counts = self.counts.lock().unwrap();
        match outcome {
            Outcome::SentUnconfirmed => counts.sent_unconfirmed += 1,
            Outcome::Confirmed => counts.confirmed += 1,
            Outcome::Rejected => counts.rejected += 1,
            Outcome::NotSent => counts.not_sent += 1,
            Outcome::Uncertain | Outcome::FatalUncertain => counts.uncertain += 1,
            Outcome::OptionalSkipped => counts.optional_skipped += 1,
            Outcome::DiagnosticFailed => counts.diagnostic_failed += 1,
        }
        // A rejected command was definitively answered, but it did not
        // succeed; its caller sees the original kernel rejection.
        if matches!(outcome, Outcome::SentUnconfirmed | Outcome::Confirmed | Outcome::OptionalSkipped | Outcome::DiagnosticFailed) {
            work.complete();
        } else {
            work.fail();
        }
    }
}

/// No raw tracked sender is exposed to producers. Existing legacy test
/// fixtures retain their original raw receiver and use this same facade.
#[derive(Clone)]
pub(crate) struct TxSender {
    inner: SenderKind,
}

#[derive(Clone)]
enum SenderKind {
    Legacy(mpsc::Sender<NetlinkSendRequest>),
    Tracked(mpsc::Sender<Envelope>, TxControl),
}

impl TxSender {
    pub(super) fn legacy(tx: mpsc::Sender<NetlinkSendRequest>) -> Self {
        Self { inner: SenderKind::Legacy(tx) }
    }

    pub(super) fn tracked(capacity: usize) -> (Self, mpsc::Receiver<Envelope>, TxControl) {
        let (sender, receiver) = mpsc::channel(capacity);
        let control = TxControl::default();
        (Self { inner: SenderKind::Tracked(sender, control.clone()) }, receiver, control)
    }

    pub(crate) async fn reserve(&self) -> Result<TxPermit<'_>> {
        match &self.inner {
            SenderKind::Legacy(sender) => Ok(TxPermit {
                inner: Some(PermitKind::Legacy(sender.reserve().await.map_err(|_| anyhow!("TX closed"))?)),
            }),
            SenderKind::Tracked(sender, control) => {
                // Capacity acquisition is not admission. Closure can cancel
                // a waiter; recheck the gate after acquiring capacity.
                let permit = tokio::select! {
                    biased;
                    _ = control.gate.wait_closed() => return Err(anyhow!("TX admission closed")),
                    permit = sender.reserve() => permit.map_err(|_| anyhow!("TX channel closed"))?,
                };
                let work = control.gate.try_admit().map_err(|e| anyhow!("TX admission rejected: {e:?}"))?;
                Ok(TxPermit { inner: Some(PermitKind::Tracked(permit, control.clone(), work)) })
            }
        }
    }

    pub(crate) async fn send(&self, request: NetlinkSendRequest) -> Result<()> {
        self.reserve().await?.send(request)
    }

    /// Diagnostics never wait for queue space; they still use the existing
    /// tracked gate and publication boundary.
    pub(super) fn try_send_diagnostic(&self, request: NetlinkSendRequest) -> Result<()> {
        anyhow::ensure!(matches!(&request, NetlinkSendRequest::InfoStatus { .. }),
            "not an optional diagnostic");
        let permit = match &self.inner {
            SenderKind::Legacy(sender) => TxPermit {
                inner: Some(PermitKind::Legacy(sender.try_reserve()
                    .map_err(|_| anyhow!("TX diagnostic unavailable"))?)),
            },
            SenderKind::Tracked(sender, control) => {
                let permit = sender.try_reserve().map_err(|_| anyhow!("TX diagnostic unavailable"))?;
                let work = control.gate.try_admit()
                    .map_err(|e| anyhow!("TX diagnostic admission rejected: {e:?}"))?;
                TxPermit { inner: Some(PermitKind::Tracked(permit, control.clone(), work)) }
            }
        };
        permit.send(request)
    }

    /// Physical receiver state only. A previously admitted reservation
    /// remains valid after logical closure while the receiver is alive.
    pub(crate) fn is_closed(&self) -> bool {
        match &self.inner {
            SenderKind::Legacy(s) => s.is_closed(),
            SenderKind::Tracked(s, _) => s.is_closed(),
        }
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        match &self.inner {
            SenderKind::Legacy(s) => s.capacity(),
            SenderKind::Tracked(s, _) => s.capacity(),
        }
    }

    #[cfg(test)]
    pub(crate) fn try_send(&self, request: NetlinkSendRequest) -> Result<()> {
        // Existing tests use this only for legacy queue fixtures.
        match &self.inner {
            SenderKind::Legacy(s) => s.try_send(request).map_err(|_| anyhow!("TX unavailable")),
            SenderKind::Tracked(_, _) => Err(anyhow!("use tracked reservation path")),
        }
    }
}

pub(crate) struct TxPermit<'a> {
    inner: Option<PermitKind<'a>>,
}

enum PermitKind<'a> {
    Legacy(mpsc::Permit<'a, NetlinkSendRequest>),
    Tracked(mpsc::Permit<'a, Envelope>, TxControl, WorkPermit),
}

impl TxPermit<'_> {
    pub(crate) fn send(mut self, request: NetlinkSendRequest) -> Result<()> {
        match self.inner.take().expect("unique TX reservation") {
            PermitKind::Legacy(permit) => { permit.send(request); Ok(()) },
            PermitKind::Tracked(permit, control, work) => {
                // Serialize publication with receiver teardown, including
                // permits held past the deadline. Never strand an envelope
                // in a channel whose receiver has already exited.
                let publication = Arc::clone(&control.publication);
                let open = publication.lock().unwrap();
                let envelope = Envelope { request: Some(request), control, work: Some(work) };
                if *open {
                    permit.send(envelope);
                    Ok(())
                } else {
                    drop(permit);
                    drop(envelope);
                    Err(anyhow!("TX stopped before publication"))
                }
            }
        }
    }
}

impl Drop for TxPermit<'_> {
    fn drop(&mut self) {
        if let Some(PermitKind::Tracked(permit, control, work)) = self.inner.take() {
            // Release capacity before reporting the reservation complete.
            drop(permit);
            control.release(work);
        }
    }
}

pub(super) struct Envelope {
    request: Option<NetlinkSendRequest>,
    control: TxControl,
    work: Option<WorkPermit>,
}

impl Envelope {
    fn finish(&mut self, outcome: Outcome) {
        if let Some(work) = self.work.take() {
            self.control.finish(work, outcome);
        }
    }
}

impl Drop for Envelope {
    fn drop(&mut self) {
        if self.work.is_none() {
            return;
        }
        if let Some(request) = self.request.take() {
            let optional = matches!(&request, NetlinkSendRequest::TicketAdd(_) | NetlinkSendRequest::InfoStatus { .. });
            reject_unsent(request);
            self.finish(if optional { Outcome::OptionalSkipped } else { Outcome::NotSent });
        } else {
            // Panic/cancellation after dispatch began: do not invent a
            // known-unsent outcome, even if the send might not have happened.
            self.finish(Outcome::Uncertain);
        }
    }
}

fn reject_unsent(request: NetlinkSendRequest) {
    let error = || anyhow!("TX stopped before dispatch");
    match request {
        NetlinkSendRequest::TicketAdd(ticket) => {
            super::retire_unsent_ticket(&ticket);
        }
        NetlinkSendRequest::Approve(..) | NetlinkSendRequest::RimApprove(..)
        | NetlinkSendRequest::Deny(..) => {}
        NetlinkSendRequest::SyncEpoch(_, ack)
        | NetlinkSendRequest::ModeSwitch(_, ack)
        | NetlinkSendRequest::CommitGuard { ack, .. }
        | NetlinkSendRequest::ReuseGuard { ack, .. }
        | NetlinkSendRequest::GuardBegin(_, ack)
        | NetlinkSendRequest::GuardAdd { ack, .. }
        | NetlinkSendRequest::GuardAbort(_, ack)
        | NetlinkSendRequest::DaemonReady { ack, .. } => {
            let _ = ack.send(Err(error()));
        }
        NetlinkSendRequest::GuardStatus(ack) => {
            let _ = ack.send(Err(error()));
        }
        NetlinkSendRequest::InfoStatus { reply, .. } => {
            let _ = reply.send(Err(error()));
        }
    }
}

struct ExitGuard {
    control: TxControl,
    normal: bool,
}
impl Drop for ExitGuard {
    fn drop(&mut self) {
        self.control.gate.close();
        *self.control.publication.lock().unwrap() = false;
        if !self.normal {
            self.control.counts.lock().unwrap().worker_failed = true;
        }
    }
}

#[must_use]
pub struct TxWorker<S> {
    control: TxControl,
    thread: JoinHandle<()>,
    socket: Arc<Mutex<S>>,
}

#[must_use]
pub struct StoppedTx<S> {
    pub progress: TxProgress,
    pub joined_ok: bool,
    _socket: Arc<Mutex<S>>,
}

// Test-only read-only probe: prove that joining the TX worker has not
// released the registered socket. This is not an application send path.
#[cfg(test)]
impl StoppedTx<super::NlSocketHandle> {
    pub(super) fn test_guard_status(
        &self,
        family_id: u16,
        control: &TxControl,
    ) -> Result<super::GuardStatus> {
        let mut sock = self._socket.lock().unwrap();
        let seq = super::NEXT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut packet = super::build_guard_status_packet(family_id)?;
        packet.nl_seq = seq;
        control.check_deadline()?;
        sock.send(packet)?;
        super::wait_guard_status(&sock, seq, family_id, Some(control))
    }
}

impl<S> TxWorker<S> {
    pub fn control(&self) -> TxControl {
        self.control.clone()
    }

    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Call only after is_finished or on a blocking supervisor thread.
    /// Socket ownership continues until StoppedTx is dropped.
    pub fn join(self) -> StoppedTx<S> {
        let joined_ok = self.thread.join().is_ok();
        StoppedTx { progress: self.control.snapshot(), joined_ok, _socket: self.socket }
    }
}

impl<S: Send + 'static> TxWorker<S> {
    pub(super) fn spawn(
        socket: Arc<Mutex<S>>,
        mut receiver: mpsc::Receiver<Envelope>,
        control: TxControl,
        runtime: tokio::runtime::Handle,
        mut dispatch: impl FnMut(NetlinkSendRequest, &Arc<Mutex<S>>, &TxControl) -> Outcome + Send + 'static,
    ) -> std::io::Result<Self> {
        let thread_control = control.clone();
        let thread_socket = Arc::clone(&socket);
        let thread = thread::Builder::new().name("teal-netlink-tx".into()).spawn(move || {
            let c = &thread_control;
            let mut exit = ExitGuard { control: c.clone(), normal: false };
            loop {
                // Only the wait runs on the async runtime. Synchronous
                // Netlink send/ACK never occupies a Tokio worker thread.
                let next = runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = c.deadline_elapsed() => {
                            let _ = c.check_deadline();
                            None
                        }
                        _ = c.gate.wait_drained() => None,
                        next = receiver.recv() => next,
                    }
                });
                let Some(mut envelope) = next else { break };
                if c.check_deadline().is_err() {
                    drop(envelope);
                    break;
                }
                if c.gate.snapshot().closed
                    && matches!(&envelope.request, Some(NetlinkSendRequest::TicketAdd(_) | NetlinkSendRequest::InfoStatus { .. })) {
                    // Optional caches are unnecessary during approved
                    // AUDIT shutdown, including ID 0. Diagnostics are also optional.
                    drop(envelope);
                    continue;
                }
                let request = envelope.request.take().expect("queued TX request");
                let outcome = dispatch(request, &thread_socket, c);
                envelope.finish(outcome);
                if outcome == Outcome::FatalUncertain {
                    c.counts.lock().unwrap().worker_failed = true;
                    break;
                }
            }
            c.gate.close();
            *c.publication.lock().unwrap() = false;
            if c.deadline().is_none() {
                c.counts.lock().unwrap().worker_failed = true;
            }
            receiver.close();
            // Drop of buffered/late envelopes records known unsent work.
            // Do not wait forever for a producer holding a reservation.
            drop(receiver);
            exit.normal = true;
        })?;
        Ok(Self { control, thread, socket })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::oneshot;

    async fn finish(worker: TxWorker<()>) -> StoppedTx<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !worker.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await.expect("TX worker did not stop");
        worker.join()
    }

    fn worker(
        receiver: mpsc::Receiver<Envelope>, control: TxControl,
        dispatch: impl FnMut(NetlinkSendRequest, &Arc<Mutex<()>>, &TxControl) -> Outcome
            + Send + 'static,
    ) -> TxWorker<()> {
        TxWorker::spawn(Arc::new(Mutex::new(())), receiver, control,
            tokio::runtime::Handle::current(), dispatch).unwrap()
    }

    fn diagnostic() -> (NetlinkSendRequest, oneshot::Receiver<Result<super::super::info_status::KernelInfoStatus>>) {
        let (reply, rx) = oneshot::channel();
        (NetlinkSendRequest::InfoStatus {
            expected_rx_portid: 42,
            deadline: Instant::now() + Duration::from_secs(1),
            reply,
        }, rx)
    }

    #[tokio::test]
    async fn c5e4a_diagnostic_does_not_wait_for_capacity_or_cross_closed_gate() {
        let (sender, receiver, control) = TxSender::tracked(1);
        let held = sender.reserve().await.unwrap();
        let (request, _) = diagnostic();
        assert!(sender.try_send_diagnostic(request).is_err());
        assert_eq!(control.snapshot().work.admitted, 1);
        drop(held);
        control.close(Instant::now() + Duration::from_secs(5));
        let (request, _) = diagnostic();
        assert!(sender.try_send_diagnostic(request).is_err());
        let worker = worker(receiver, control.clone(), |_, _, _| panic!("unexpected dispatch"));
        let stopped = finish(worker).await;
        assert!(stopped.progress.is_clean());
        assert_eq!(stopped.progress.work.admitted, 1);
    }

    #[tokio::test]
    async fn c5e4a_diagnostic_failure_does_not_fail_required_work_or_shutdown() {
        let (sender, receiver, control) = TxSender::tracked(2);
        let (request, reply) = diagnostic();
        sender.try_send_diagnostic(request).unwrap();
        let worker = worker(receiver, control.clone(), |request, _, _| {
            match request {
                NetlinkSendRequest::InfoStatus { reply, .. } => {
                    reply.send(Err(super::super::info_status::InfoStatusError::Unsupported.into())).unwrap();
                    Outcome::DiagnosticFailed
                }
                NetlinkSendRequest::Deny(7) => Outcome::SentUnconfirmed,
                _ => panic!("unexpected request"),
            }
        });
        assert!(tokio::time::timeout(Duration::from_secs(5), reply).await.unwrap().unwrap().is_err());
        sender.send(NetlinkSendRequest::Deny(7)).await.unwrap();
        control.close(Instant::now() + Duration::from_secs(5));
        let stopped = finish(worker).await;
        assert!(stopped.progress.is_clean());
        assert_eq!(stopped.progress.diagnostic_failed, 1);
        assert_eq!(stopped.progress.sent_unconfirmed, 1);
        assert_eq!(stopped.progress.work.completed, 2);
    }

    #[tokio::test]
    async fn c5e4a_queued_diagnostic_is_skipped_on_shutdown() {
        let (sender, receiver, control) = TxSender::tracked(1);
        let (request, reply) = diagnostic();
        sender.try_send_diagnostic(request).unwrap();
        control.close(Instant::now() + Duration::from_secs(5));
        let worker = worker(receiver, control.clone(), |_, _, _| panic!("unexpected diagnostic dispatch"));
        let stopped = finish(worker).await;
        assert!(reply.await.unwrap().is_err());
        assert!(stopped.progress.is_clean());
        assert_eq!(stopped.progress.optional_skipped, 1);
    }

    #[tokio::test]
    async fn c5c5c3_tx_close_preserves_admitted_reservations() {
        let (sender, receiver, control) = TxSender::tracked(1);
        let other = sender.clone();
        let held = sender.reserve().await.unwrap();
        let worker = worker(receiver, control.clone(), |request, _, _| {
            assert!(matches!(request, NetlinkSendRequest::Approve(9, 2)));
            Outcome::SentUnconfirmed
        });
        let first = Instant::now() + Duration::from_secs(5);
        assert!(control.close(first));
        assert!(!control.close(first + Duration::from_secs(10)));
        assert_eq!(control.deadline(), Some(first));
        assert!(other.reserve().await.is_err());
        assert!(!control.snapshot().work.is_drained());
        held.send(NetlinkSendRequest::Approve(9, 2)).unwrap();
        let stopped = finish(worker).await;
        assert!(stopped.joined_ok && stopped.progress.is_clean());
        assert_eq!(stopped.progress.sent_unconfirmed, 1);
        assert_eq!(stopped.progress.confirmed, 0);
    }

    #[tokio::test]
    async fn c5c5c3_tx_capacity_wait_is_cancelled_and_reservation_released() {
        let (sender, receiver, control) = TxSender::tracked(1);
        let held = sender.reserve().await.unwrap();
        let mut waiting = Box::pin(sender.reserve());
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("unexpected admission"),
            _ = tokio::task::yield_now() => {}
        }
        let worker = worker(receiver, control.clone(), |_, _, _| panic!("unexpected dispatch"));
        control.close(Instant::now() + Duration::from_secs(5));
        assert!(waiting.await.is_err());
        drop(held);
        let stopped = finish(worker).await;
        assert!(stopped.progress.is_clean());
        assert_eq!(stopped.progress.work.admitted, 1);
        assert_eq!(stopped.progress.released_reservations, 1);
    }

    #[tokio::test]
    async fn c5c5c3_tx_deadline_rejects_late_publication_and_preserves_socket() {
        let (sender, receiver, control) = TxSender::tracked(1);
        let held = sender.reserve().await.unwrap();
        let worker = worker(receiver, control.clone(), |_, _, _| panic!("unexpected dispatch"));
        let weak = Arc::downgrade(&worker.socket);
        control.close(Instant::now());
        let stopped = finish(worker).await;
        assert!(stopped.progress.deadline_expired);
        assert!(!stopped.progress.is_clean());
        assert_eq!(stopped.progress.work.in_flight(), 1);
        assert!(weak.upgrade().is_some());
        let (ack, result) = oneshot::channel();
        assert!(held.send(NetlinkSendRequest::SyncEpoch(2, ack)).is_err());
        assert!(result.await.unwrap().is_err());
        assert_eq!(control.snapshot().not_sent, 1);
        assert!(control.snapshot().work.is_drained());
        drop(stopped);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn c5c5c3_tx_waits_for_inflight_and_distinguishes_ack_outcomes() {
        let (sender, receiver, control) = TxSender::tracked(3);
        let (entered, entered_rx) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let mut entered = Some(entered);
        let (ack_ok, ok_rx) = oneshot::channel();
        let (ack_err, err_rx) = oneshot::channel();
        sender.send(NetlinkSendRequest::SyncEpoch(2, ack_ok)).await.unwrap();
        sender.send(NetlinkSendRequest::GuardAbort(3, ack_err)).await.unwrap();
        sender.send(NetlinkSendRequest::Deny(4)).await.unwrap();
        let worker = worker(receiver, control.clone(), move |request, _, _| {
            match request {
                NetlinkSendRequest::SyncEpoch(_, ack) => {
                    entered.take().unwrap().send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(5)).unwrap();
                    ack.send(Ok(())).unwrap();
                    Outcome::Confirmed
                }
                NetlinkSendRequest::GuardAbort(_, ack) => {
                    ack.send(Err(anyhow!("simulated kernel rejection"))).unwrap();
                    Outcome::Rejected
                }
                NetlinkSendRequest::Deny(4) => Outcome::SentUnconfirmed,
                _ => panic!("unexpected TX request"),
            }
        });
        tokio::time::timeout(Duration::from_secs(5), entered_rx).await.unwrap().unwrap();
        control.close(Instant::now() + Duration::from_secs(5));
        assert_eq!(control.snapshot().work.in_flight(), 3);
        assert!(!worker.is_finished());
        release.send(()).unwrap();
        let stopped = finish(worker).await;
        assert!(ok_rx.await.unwrap().is_ok());
        assert!(err_rx.await.unwrap().is_err());
        assert_eq!(stopped.progress.confirmed, 1);
        assert_eq!(stopped.progress.rejected, 1);
        assert_eq!(stopped.progress.sent_unconfirmed, 1);
        assert!(stopped.progress.work.is_drained());
        assert!(!stopped.progress.is_clean());
    }

    #[tokio::test]
    async fn c5c5c3_tx_fatal_discards_queued_required_commands() {
        let (sender, receiver, control) = TxSender::tracked(4);
        sender.send(NetlinkSendRequest::Approve(1, 2)).await.unwrap();
        let (ack, result) = oneshot::channel();
        sender.send(NetlinkSendRequest::SyncEpoch(2, ack)).await.unwrap();
        let worker = worker(receiver, control.clone(), |_, _, _| Outcome::FatalUncertain);
        control.close(Instant::now() + Duration::from_secs(5));
        let stopped = finish(worker).await;
        assert!(result.await.unwrap().is_err());
        assert_eq!(stopped.progress.uncertain, 1);
        assert_eq!(stopped.progress.not_sent, 1);
        assert_eq!(stopped.progress.work.failed, 2);
        assert!(stopped.progress.worker_failed);
        assert!(!stopped.progress.is_clean());
    }

    #[tokio::test]
    async fn c5c5c3_tx_optional_ticket_retired_without_dispatch() {
        use crate::types::{TicketAuditMetadata, TicketAuditRecord, TicketAuditDispatch,
            TicketPayload, TICKET_AUDIT_RECORDS, ticket_audit_key};
        let (sender, receiver, control) = TxSender::tracked(2);
        let ticket = TicketPayload {
            uid: 1001, op: 1, prog_dev: 1, prog_ino: 2,
            script_dev: 0, script_ino: 0, applet_hash: 0,
            target_dev: 1, target_ino: 3, new_target_dev: 0, new_target_ino: 0,
            expires_in_sec: 60, flags: 0, uses_left: 1,
            ticket_id: crate::types::next_audit_ticket_id(), epoch: 1023, audit_flags: 0,
        };
        let key = ticket_audit_key(ticket.epoch, &ticket.ticket_id);
        TICKET_AUDIT_RECORDS.insert(key.clone(), TicketAuditRecord::new(TicketAuditMetadata {
            ticket_id: ticket.ticket_id.clone(), epoch: ticket.epoch, uid: ticket.uid,
            ..Default::default()
        }));
        let id0 = TicketPayload { ticket_id: "T-000000000".into(), ..ticket.clone() };
        sender.send(NetlinkSendRequest::TicketAdd(ticket)).await.unwrap();
        sender.send(NetlinkSendRequest::TicketAdd(id0)).await.unwrap();
        control.close(Instant::now() + Duration::from_secs(5));
        let worker = worker(receiver, control.clone(), |_, _, _| panic!("unexpected ticket dispatch"));
        let stopped = finish(worker).await;
        assert!(stopped.progress.is_clean());
        assert_eq!(stopped.progress.optional_skipped, 2);
        let (_, record) = TICKET_AUDIT_RECORDS.remove(&key).unwrap();
        assert_eq!(record.dispatch, TicketAuditDispatch::NotSent);
        assert!(record.retired_at.is_some());
    }

    #[tokio::test]
    async fn c5c5c3_tx_panic_is_unknown_not_clean() {
        let (sender, receiver, control) = TxSender::tracked(2);
        sender.send(NetlinkSendRequest::Deny(1)).await.unwrap();
        let (ack, result) = oneshot::channel();
        sender.send(NetlinkSendRequest::SyncEpoch(2, ack)).await.unwrap();
        let worker = worker(receiver, control.clone(), |_, _, _| panic!("injected TX failure"));
        control.close(Instant::now() + Duration::from_secs(5));
        let stopped = finish(worker).await;
        assert!(!stopped.joined_ok);
        assert!(!stopped.progress.is_clean());
        assert_eq!(stopped.progress.uncertain, 1);
        assert_eq!(stopped.progress.not_sent, 1);
        assert!(result.await.unwrap().is_err());
    }
}

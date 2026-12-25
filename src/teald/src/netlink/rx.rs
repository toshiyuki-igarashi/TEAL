// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5c2: local RX admission and drain. No kernel shutdown protocol.
//! The future supervisor must authorize shutdown in AUDIT before closing
//! admission, keep downstream consumers alive, and drain TX before releasing
//! the stopped RX socket. No claim is made about unread kernel events.

use super::{TealInfo, TealNetlinkMessage, TealReq};
use crate::shutdown::worker::{AdmissionError, WorkPermit, WorkerGate, WorkerProgress};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const BACKPRESSURE_RETRY: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RxKind {
    Request,
    Info,
}

#[derive(Debug)]
pub(super) enum Received {
    Request(Box<TealReq>),
    Info(TealInfo),
    Malformed(RxKind, String),
    Idle,
    Ignore,
    Overrun(String),
    Fatal(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RxProgress {
    pub requests: WorkerProgress,
    pub info: WorkerProgress,
    pub requests_after_boundary: u64,
    pub info_after_boundary: u64,
    pub overrun_events: u64,
    pub receive_failed: bool,
    pub deadline_expired: bool,
    pub counter_exhausted: bool,
}

impl RxProgress {
    /// Local handoff only. Joining the RX thread and draining downstream
    /// workers are independent obligations.
    pub fn is_clean(self) -> bool {
        self.requests.is_clean()
            && self.info.is_clean()
            && self.overrun_events == 0
            && !self.receive_failed
            && !self.deadline_expired
            && !self.counter_exhausted
    }
}

#[derive(Default)]
struct ControlState {
    deadline: Option<Instant>,
    requests_after_boundary: u64,
    info_after_boundary: u64,
    overrun_events: u64,
    receive_failed: bool,
    deadline_expired: bool,
    counter_exhausted: bool,
}

#[derive(Default)]
struct Shared {
    // Serializes both admission boundaries with admission and the deadline.
    // Never held across socket I/O, channel backpressure or thread join.
    state: Mutex<ControlState>,
    requests: WorkerGate,
    info: WorkerGate,
}

#[derive(Clone, Default)]
pub struct RxControl {
    shared: Arc<Shared>,
}

impl RxControl {
    pub fn snapshot(&self) -> RxProgress {
        let state = self.shared.state.lock().unwrap();
        RxProgress {
            requests: self.shared.requests.snapshot(),
            info: self.shared.info.snapshot(),
            requests_after_boundary: state.requests_after_boundary,
            info_after_boundary: state.info_after_boundary,
            overrun_events: state.overrun_events,
            receive_failed: state.receive_failed,
            deadline_expired: state.deadline_expired,
            counter_exhausted: state.counter_exhausted,
        }
    }

    /// Stop ENFORCE and AUDIT REQ admission at the same local boundary.
    /// The first absolute shutdown deadline is immutable.
    pub fn close_requests(&self, deadline: Instant) -> bool {
        let mut state = self.shared.state.lock().unwrap();
        if state.deadline.is_some() {
            return false;
        }
        state.deadline = Some(deadline);
        self.shared.requests.close()
    }

    /// After TX producers and queued sends finish, close local INFO
    /// admission. Never implies a final kernel INFO has been received.
    /// False means REQ close was not requested or INFO was already closed.
    pub fn close_info(&self) -> bool {
        let state = self.shared.state.lock().unwrap();
        if state.deadline.is_none() {
            return false;
        }
        self.shared.info.close()
    }

    fn deadline(&self) -> Option<Instant> {
        self.shared.state.lock().unwrap().deadline
    }

    fn expire_if_due(&self) -> bool {
        let mut state = self.shared.state.lock().unwrap();
        if state.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            state.deadline_expired = true;
            self.shared.requests.close();
            self.shared.info.close();
            true
        } else {
            false
        }
    }

    fn admit(&self, kind: RxKind) -> Option<WorkPermit> {
        let mut state = self.shared.state.lock().unwrap();
        if state.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            state.deadline_expired = true;
            self.shared.requests.close();
            self.shared.info.close();
        }
        let gate = match kind {
            RxKind::Request => &self.shared.requests,
            RxKind::Info => &self.shared.info,
        };
        match gate.try_admit() {
            Ok(permit) => Some(permit),
            Err(AdmissionError::Closed) => {
                let count = match kind {
                    RxKind::Request => &mut state.requests_after_boundary,
                    RxKind::Info => &mut state.info_after_boundary,
                };
                if let Some(next) = count.checked_add(1) {
                    *count = next;
                } else {
                    state.counter_exhausted = true;
                }
                None
            }
            Err(AdmissionError::CounterExhausted) => {
                state.counter_exhausted = true;
                None
            }
        }
    }

    fn overrun(&self) {
        let mut state = self.shared.state.lock().unwrap();
        if let Some(next) = state.overrun_events.checked_add(1) {
            state.overrun_events = next;
        } else {
            state.counter_exhausted = true;
        }
    }

    fn close_on_exit(&self, failed: bool) {
        // A panicking receiver also needs to leave a terminal admission
        // boundary; the owner still holds the actual socket.
        let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        state.receive_failed |= failed;
        self.shared.requests.close();
        self.shared.info.close();
    }
}

struct ExitGuard {
    control: RxControl,
    clean_exit: bool,
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        self.control.close_on_exit(!self.clean_exit);
    }
}

/// One socket owner and one RX thread. The owner retains the transport
/// independently of the thread, including when the thread panics.
#[must_use]
pub struct RxWorker<S> {
    control: RxControl,
    thread: JoinHandle<()>,
    socket: Arc<Mutex<S>>,
}

/// A joined thread with its socket still owned. Only drop this after TX
/// drain (or an explicitly incomplete shutdown). No fd is exposed.
#[must_use]
pub struct StoppedRx<S> {
    pub progress: RxProgress,
    pub joined_ok: bool,
    _socket: Arc<Mutex<S>>,
}

impl<S> RxWorker<S> {
    pub fn control(&self) -> RxControl {
        self.control.clone()
    }

    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Join only after is_finished(), or on a blocking supervisor thread.
    /// This does not release the socket.
    pub fn join(self) -> StoppedRx<S> {
        let joined_ok = self.thread.join().is_ok();
        StoppedRx {
            progress: self.control.snapshot(),
            joined_ok,
            _socket: self.socket,
        }
    }
}

impl<S: Send + 'static> RxWorker<S> {
    pub(super) fn spawn(
        socket: S,
        decision: mpsc::Sender<TealNetlinkMessage>,
        audit: mpsc::Sender<TealNetlinkMessage>,
        info: Option<mpsc::Sender<TealNetlinkMessage>>,
        mut receive: impl FnMut(&mut S) -> Received + Send + 'static,
    ) -> std::io::Result<Self> {
        let control = RxControl::default();
        let thread_control = control.clone();
        let socket = Arc::new(Mutex::new(socket));
        let thread_socket = Arc::clone(&socket);
        let thread = thread::Builder::new().name("teal-netlink-rx".into()).spawn(move || {
            let mut exit = ExitGuard { control: thread_control.clone(), clean_exit: false };
            // This mutex is used only for transport ownership. Control
            // never needs it, even when recv is waiting.
            run_rx(&thread_control, decision, audit, info, || {
                receive(&mut *thread_socket.lock().unwrap())
            });
            exit.clean_exit = true;
        })?;
        Ok(Self { control, thread, socket })
    }
}

/// The legacy untracked path still uses blocking_send. For the tracked path
/// retry only on backpressure, retaining the same message and its permit.
/// No additional queue or unbounded pending list is introduced.
fn handoff(
    control: &RxControl,
    sender: &mpsc::Sender<TealNetlinkMessage>,
    mut message: TealNetlinkMessage,
) -> bool {
    loop {
        if control.expire_if_due() {
            return false;
        }
        match sender.try_send(message) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
            Err(mpsc::error::TrySendError::Full(value)) => {
                message = value;
                let wait = control.deadline().map_or(BACKPRESSURE_RETRY, |deadline| {
                    BACKPRESSURE_RETRY.min(deadline.saturating_duration_since(Instant::now()))
                });
                thread::sleep(wait);
            }
        }
    }
}

fn run_rx(
    control: &RxControl,
    decision: mpsc::Sender<TealNetlinkMessage>,
    audit: mpsc::Sender<TealNetlinkMessage>,
    info: Option<mpsc::Sender<TealNetlinkMessage>>,
    mut receive: impl FnMut() -> Received,
) {
    // Drop REQ senders only after the current admitted handoff returns.
    // In the managed split path the AUDIT REQ sender is independent of
    // INFO, allowing the Audit REQ producer to finish before TX closes.
    // The RX-only compatibility path still retains the shared sender.
    let mut decision = Some(decision);
    let mut audit = Some(audit);
    loop {
        if control.expire_if_due() {
            break;
        }
        if control.shared.requests.snapshot().closed {
            decision.take();
            if info.is_some() {
                audit.take();
            }
        }
        if control.shared.info.snapshot().closed {
            break;
        }

        let (kind, msg) = match receive() {
            Received::Request(req) => (RxKind::Request, TealNetlinkMessage::Req(req)),
            Received::Info(info) => (RxKind::Info, TealNetlinkMessage::Info(info)),
            Received::Malformed(kind, error) => {
                if let Some(permit) = control.admit(kind) {
                    if kind == RxKind::Info {
                        crate::types::INFO_PARSE_FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    eprintln!("[ERROR-NETLINK] RX parse: {error}");
                    permit.fail();
                }
                continue;
            }
            Received::Overrun(error) => {
                control.overrun();
                eprintln!("[ERROR-NETLINK] RX overrun: {error}");
                thread::sleep(BACKPRESSURE_RETRY);
                continue;
            }
            Received::Fatal(error) => {
                eprintln!("[ERROR-NETLINK] RX stopped: {error}");
                control.close_on_exit(true);
                break;
            }
            Received::Idle => {
                // A timed socket read normally provides the wait itself;
                // also bound retry rate if the transport reports idle early.
                thread::sleep(BACKPRESSURE_RETRY);
                continue;
            }
            Received::Ignore => continue,
        };
        let Some(permit) = control.admit(kind) else { continue };
        let sender = match &msg {
            TealNetlinkMessage::Req(req) if (req.flags & 1) == 0 => {
                decision.as_ref().expect("admitted REQ retains Decision sender")
            }
            TealNetlinkMessage::Req(_) => {
                audit.as_ref().expect("admitted AUDIT REQ retains sender")
            }
            TealNetlinkMessage::Info(_) => {
                info.as_ref().or(audit.as_ref()).expect("INFO retains sender")
            }
        };
        if handoff(control, sender, msg) {
            permit.complete();
        } else {
            if kind == RxKind::Info {
                crate::types::INFO_AUDIT_QUEUE_FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            eprintln!("[ERROR-NETLINK] RX {kind:?} handoff failed");
            permit.fail();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::TicketInfo;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc as std_mpsc;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    struct FakeTransport {
        input: std_mpsc::Receiver<Received>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for FakeTransport {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    struct Fixture {
        worker: RxWorker<FakeTransport>,
        input: std_mpsc::Sender<Received>,
        decision: mpsc::Receiver<TealNetlinkMessage>,
        audit: mpsc::Receiver<TealNetlinkMessage>,
        dropped: Arc<AtomicBool>,
    }

    fn fixture(capacity: usize) -> Fixture {
        let (input, input_rx) = std_mpsc::channel();
        let (decision_tx, decision) = mpsc::channel(capacity);
        let (audit_tx, audit) = mpsc::channel(capacity);
        let dropped = Arc::new(AtomicBool::new(false));
        let worker = RxWorker::spawn(
            FakeTransport { input: input_rx, dropped: dropped.clone() },
            decision_tx,
            audit_tx,
            None,
            |transport| match transport.input.recv_timeout(Duration::from_millis(10)) {
                Ok(message) => message,
                Err(std_mpsc::RecvTimeoutError::Timeout) => Received::Idle,
                Err(std_mpsc::RecvTimeoutError::Disconnected) => Received::Fatal("disconnected".into()),
            },
        ).unwrap();
        Fixture { worker, input, decision, audit, dropped }
    }

    fn req(id: u64, audit: bool) -> Received {
        Received::Request(Box::new(TealReq {
            trans_id: id,
            flags: if audit { 1 } else { 0 },
            request_epoch: Some(7),
            ..Default::default()
        }))
    }

    fn info(id: u64) -> Received {
        Received::Info(TealInfo::TicketConsumed(TicketInfo {
            ticket_id: id,
            epoch: 7,
            ..Default::default()
        }))
    }

    fn until(mut predicate: impl FnMut() -> bool) {
        let deadline = Instant::now() + TEST_TIMEOUT;
        while !predicate() {
            assert!(Instant::now() < deadline, "RX test wait exceeded deadline");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn finish(worker: RxWorker<FakeTransport>) -> StoppedRx<FakeTransport> {
        until(|| worker.is_finished());
        worker.join()
    }

    fn recv(receiver: &mut mpsc::Receiver<TealNetlinkMessage>) -> TealNetlinkMessage {
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            match receiver.try_recv() {
                Ok(value) => return value,
                Err(mpsc::error::TryRecvError::Empty) => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(1));
                }
                Err(mpsc::error::TryRecvError::Disconnected) => panic!("unexpected channel closure"),
            }
        }
    }

    fn assert_req(msg: TealNetlinkMessage, id: u64) {
        match msg {
            TealNetlinkMessage::Req(req) => {
                assert_eq!(req.trans_id, id);
                assert_eq!(req.request_epoch, Some(7));
            }
            _ => panic!("expected REQ"),
        }
    }

    #[test]
    fn c5c5c2_idle_rx_joins_without_releasing_transport() {
        let f = fixture(2);
        let control = f.worker.control();
        assert!(!control.close_info());
        let deadline = Instant::now() + TEST_TIMEOUT;
        assert!(control.close_requests(deadline));
        assert!(!control.close_requests(deadline + TEST_TIMEOUT));
        assert_eq!(control.deadline(), Some(deadline));
        assert!(control.close_info());
        assert!(!control.close_info());
        let stopped = finish(f.worker);
        assert!(stopped.joined_ok);
        assert!(stopped.progress.is_clean());
        assert!(!f.dropped.load(Ordering::SeqCst));
        drop(stopped);
        assert!(f.dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn c5c5c2_req_boundary_preserves_info_and_routes_both_req_classes() {
        let mut f = fixture(4);
        let c = f.worker.control();
        f.input.send(req(1, false)).unwrap();
        f.input.send(req(2, true)).unwrap();
        assert_req(recv(&mut f.decision), 1);
        assert_req(recv(&mut f.audit), 2);
        assert!(c.close_requests(Instant::now() + TEST_TIMEOUT));
        f.input.send(req(3, false)).unwrap();
        f.input.send(req(4, true)).unwrap();
        f.input.send(info(5)).unwrap();
        match recv(&mut f.audit) {
            TealNetlinkMessage::Info(TealInfo::TicketConsumed(info)) => {
                assert_eq!((info.ticket_id, info.epoch), (5, 7));
            }
            _ => panic!("expected INFO"),
        }
        until(|| c.snapshot().info.completed == 1);
        until(|| f.decision.is_closed());
        assert_eq!(c.snapshot().requests_after_boundary, 2);
        assert_eq!(c.snapshot().requests.completed, 2);
        assert!(!f.audit.is_closed());
        c.close_info();
        let stopped = finish(f.worker);
        assert!(stopped.progress.is_clean());
        assert!(f.audit.is_closed());
    }

    #[test]
    fn c5c5d2_split_req_eof_preserves_admitted_handoff_and_later_info() {
        let (input, input_rx) = std_mpsc::channel();
        let (decision_tx, mut decision) = mpsc::channel(1);
        let (audit_tx, mut audit) = mpsc::channel(1);
        let (info_tx, mut information) = mpsc::channel(1);
        let dropped = Arc::new(AtomicBool::new(false));
        let worker = RxWorker::spawn(
            FakeTransport { input: input_rx, dropped: dropped.clone() },
            decision_tx, audit_tx, Some(info_tx),
            |transport| match transport.input.recv_timeout(Duration::from_millis(10)) {
                Ok(message) => message,
                Err(std_mpsc::RecvTimeoutError::Timeout) => Received::Idle,
                Err(std_mpsc::RecvTimeoutError::Disconnected) => Received::Fatal("disconnected".into()),
            },
        ).unwrap();
        let control = worker.control();
        input.send(req(1, false)).unwrap();
        assert_req(recv(&mut decision), 1);
        input.send(req(2, true)).unwrap();
        input.send(req(3, true)).unwrap();
        until(|| control.snapshot().requests.in_flight() == 1
            && control.snapshot().requests.completed == 2);
        assert!(control.close_requests(Instant::now() + TEST_TIMEOUT));
        assert!(!audit.is_closed());
        assert_req(recv(&mut audit), 2);
        assert_req(recv(&mut audit), 3);
        until(|| audit.is_closed() && decision.is_closed());
        assert!(matches!(audit.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));
        assert!(control.snapshot().requests.is_clean());
        assert!(!information.is_closed());
        input.send(req(4, true)).unwrap();
        input.send(info(5)).unwrap();
        match recv(&mut information) {
            TealNetlinkMessage::Info(TealInfo::TicketConsumed(info)) => {
                assert_eq!(info.ticket_id, 5);
            }
            other => panic!("unexpected INFO lane message: {other:?}"),
        }
        until(|| control.snapshot().info.completed == 1);
        assert_eq!(control.snapshot().requests_after_boundary, 1);
        assert!(control.close_info());
        let stopped = finish(worker);
        assert!(information.is_closed());
        assert!(stopped.joined_ok && stopped.progress.is_clean());
        assert!(!dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn c5c5c2_receive_in_progress_does_not_cross_admission_boundary() {
        let (decision_tx, mut decision) = mpsc::channel(1);
        let (audit_tx, _audit) = mpsc::channel(1);
        let (entered_tx, entered) = std_mpsc::channel();
        let (release, release_rx) = std_mpsc::channel();
        let mut first = true;
        let worker = RxWorker::spawn((), decision_tx, audit_tx, None, move |_| {
            if first {
                first = false;
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(TEST_TIMEOUT).unwrap();
                req(12, false)
            } else {
                Received::Idle
            }
        }).unwrap();
        entered.recv_timeout(TEST_TIMEOUT).unwrap();
        let c = worker.control();
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        release.send(()).unwrap();
        until(|| c.snapshot().requests_after_boundary == 1);
        until(|| decision.is_closed());
        assert!(matches!(decision.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));
        c.close_info();
        until(|| worker.is_finished());
        let stopped = worker.join();
        assert!(stopped.progress.is_clean());
        assert_eq!(stopped.progress.requests.admitted, 0);
    }

    #[test]
    fn c5c5c2_admitted_request_drains_under_backpressure() {
        let mut f = fixture(1);
        let c = f.worker.control();
        f.input.send(req(1, false)).unwrap();
        f.input.send(req(2, false)).unwrap();
        until(|| c.snapshot().requests.in_flight() == 1 && c.snapshot().requests.completed == 1);
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        assert!(!c.snapshot().requests.is_drained());
        assert_req(recv(&mut f.decision), 1);
        assert_req(recv(&mut f.decision), 2);
        until(|| c.snapshot().requests.is_clean());
        c.close_info();
        let stopped = finish(f.worker);
        assert!(stopped.progress.is_clean());
    }

    #[test]
    fn c5c5c2_full_queue_deadline_is_incomplete_not_success() {
        let f = fixture(1);
        let c = f.worker.control();
        f.input.send(req(1, false)).unwrap();
        f.input.send(req(2, false)).unwrap();
        until(|| c.snapshot().requests.in_flight() == 1 && c.snapshot().requests.completed == 1);
        c.close_requests(Instant::now() + Duration::from_millis(30));
        let stopped = finish(f.worker);
        assert!(stopped.joined_ok);
        assert!(stopped.progress.deadline_expired);
        assert_eq!(stopped.progress.requests.failed, 1);
        assert_eq!(stopped.progress.requests.completed, 1);
        assert!(stopped.progress.requests.is_drained());
        assert!(!stopped.progress.is_clean());
        assert!(!f.dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn c5c5c2_closed_consumer_and_malformed_events_count_as_failures() {
        let mut f = fixture(2);
        let c = f.worker.control();
        f.decision.close();
        f.input.send(req(1, false)).unwrap();
        f.input.send(Received::Malformed(RxKind::Request, "bad REQ".into())).unwrap();
        f.input.send(Received::Malformed(RxKind::Info, "bad INFO".into())).unwrap();
        f.input.send(Received::Overrun("lost messages".into())).unwrap();
        f.input.send(info(9)).unwrap();
        assert!(matches!(recv(&mut f.audit), TealNetlinkMessage::Info(_)));
        until(|| c.snapshot().info.completed == 1);
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        c.close_info();
        let stopped = finish(f.worker);
        assert_eq!(stopped.progress.requests.failed, 2);
        assert_eq!(stopped.progress.info.failed, 1);
        assert_eq!(stopped.progress.overrun_events, 1);
        assert!(!stopped.progress.is_clean());
    }

    #[test]
    fn c5c5c2_info_handoff_survives_close_until_queue_drains() {
        let mut f = fixture(1);
        let c = f.worker.control();
        f.input.send(info(1)).unwrap();
        f.input.send(info(2)).unwrap();
        until(|| c.snapshot().info.completed == 1 && c.snapshot().info.in_flight() == 1);
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        c.close_info();
        assert!(!c.snapshot().info.is_drained());
        assert!(matches!(recv(&mut f.audit), TealNetlinkMessage::Info(_)));
        assert!(matches!(recv(&mut f.audit), TealNetlinkMessage::Info(_)));
        let stopped = finish(f.worker);
        assert_eq!(stopped.progress.info.completed, 2);
        assert!(stopped.progress.is_clean());
    }

    #[test]
    fn c5c5c2_fatal_receive_terminates_without_dropping_socket() {
        let f = fixture(1);
        f.input.send(Received::Fatal("failure".into())).unwrap();
        let stopped = finish(f.worker);
        assert!(stopped.progress.receive_failed);
        assert!(stopped.progress.requests.closed && stopped.progress.info.closed);
        assert!(!stopped.progress.is_clean());
        assert!(!f.dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn c5c5c2_panicked_receiver_keeps_transport_owned() {
        let (decision, _d) = mpsc::channel(1);
        let (audit, _a) = mpsc::channel(1);
        let dropped = Arc::new(AtomicBool::new(false));
        let (_tx, input) = std_mpsc::channel();
        let worker = RxWorker::spawn(
            FakeTransport { input, dropped: dropped.clone() }, decision, audit, None,
            |_| panic!("injected RX panic"),
        ).unwrap();
        let stopped = finish(worker);
        assert!(!stopped.joined_ok);
        assert!(stopped.progress.receive_failed);
        assert!(!stopped.progress.is_clean());
        assert!(!dropped.load(Ordering::SeqCst));
        drop(stopped);
        assert!(dropped.load(Ordering::SeqCst));
    }
}

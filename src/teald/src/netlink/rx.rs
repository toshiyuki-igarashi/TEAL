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
    RimRequest(Box<super::rim::RimRequest>),
    Info(TealInfo),
    RimFinal(Box<super::rim_final::RimFinalEvent>),
    Malformed(RxKind, String),
    Idle,
    Ignore,
    UnexpectedFamily,
    Overrun(String),
    Fatal(String),
}

/// INFO counts are local to one RX worker, never reset at an Epoch change.
/// For valid INFO, completed/failed are queue handoff results; for malformed
/// INFO, failed is a parse failure. They refine (do not add to) WorkerProgress.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct InfoRxCounts {
    pub observed: u64,
    pub admitted: u64,
    pub completed: u64,
    pub failed: u64,
    pub abandoned: u64,
    pub after_boundary: u64,
    pub admission_failed: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct InfoRxProgress {
    pub ticket_consumed: InfoRxCounts,
    pub ticket_expired: InfoRxCounts,
    pub epoch_mismatch: InfoRxCounts,
    /// Valid RIM_FINAL payloads use the existing INFO handoff.
    /// Completion means queue admission, not Evidence persistence.
    pub rim_final: InfoRxCounts,
    /// Kernel/TEAL-family INFO with a failed payload parse. No subtype
    /// is attributed until the complete payload is validated.
    pub malformed: InfoRxCounts,
    /// Decoded non-control messages belonging to another Netlink family.
    /// Not part of the INFO population.
    pub unexpected_family: u64,
}

#[derive(Clone, Copy)]
enum InfoClass {
    Consumed,
    Expired,
    EpochMismatch,
    RimFinal,
    Malformed,
}

impl InfoClass {
    fn of(info: &TealInfo) -> Self {
        match info {
            TealInfo::TicketConsumed(_) => Self::Consumed,
            TealInfo::TicketExpired(_) => Self::Expired,
            TealInfo::EpochMismatch(_) => Self::EpochMismatch,
            TealInfo::RimFinal(_) => Self::RimFinal,
        }
    }
}

impl InfoRxProgress {
    fn counts_mut(&mut self, class: InfoClass) -> &mut InfoRxCounts {
        match class {
            InfoClass::Consumed => &mut self.ticket_consumed,
            InfoClass::Expired => &mut self.ticket_expired,
            InfoClass::EpochMismatch => &mut self.epoch_mismatch,
            InfoClass::RimFinal => &mut self.rim_final,
            InfoClass::Malformed => &mut self.malformed,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RxProgress {
    pub requests: WorkerProgress,
    pub info: WorkerProgress,
    pub info_counts: InfoRxProgress,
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
    info_counts: InfoRxProgress,
    requests_after_boundary: u64,
    info_after_boundary: u64,
    overrun_events: u64,
    receive_failed: bool,
    deadline_expired: bool,
    counter_exhausted: bool,
}

impl ControlState {
    fn count_info(&mut self, class: InfoClass, field: fn(&mut InfoRxCounts) -> &mut u64) {
        let count = field(self.info_counts.counts_mut(class));
        if let Some(next) = count.checked_add(1) {
            *count = next;
        } else {
            // Retain the saturated value and invalidate comparisons.
            // Statistics must not affect the ordinary handoff decision.
            self.counter_exhausted = true;
        }
    }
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
    registration_identity: Option<super::registration::RegistrationIdentity>,
}

impl RxControl {
    /// Immutable observation owned by this RX transport; closing admission
    /// does not erase historical provenance or establish current liveness.
    pub fn registration_identity(&self) -> Option<super::registration::RegistrationIdentity> {
        self.registration_identity
    }

    pub fn snapshot(&self) -> RxProgress {
        let state = self.shared.state.lock().unwrap();
        RxProgress {
            requests: self.shared.requests.snapshot(),
            info: self.shared.info.snapshot(),
            info_counts: state.info_counts,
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

    fn admit(&self, kind: RxKind, class: Option<InfoClass>) -> Option<RxPermit<'_>> {
        debug_assert_eq!(kind == RxKind::Info, class.is_some());
        let mut state = self.shared.state.lock().unwrap();
        // Observe the event before evaluating the admission boundary.
        // Keep these increments and the aggregate gate coherent in snapshots.
        if let Some(class) = class {
            state.count_info(class, |c| &mut c.observed);
        }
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
            Ok(permit) => {
                if let Some(class) = class {
                    state.count_info(class, |c| &mut c.admitted);
                }
                Some(RxPermit { permit: Some(permit), info: class.map(|class| (self, class)) })
            }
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
                if let Some(class) = class {
                    state.count_info(class, |c| &mut c.after_boundary);
                }
                None
            }
            Err(AdmissionError::CounterExhausted) => {
                if let Some(class) = class {
                    state.count_info(class, |c| &mut c.admission_failed);
                }
                state.counter_exhausted = true;
                None
            }
        }
    }

    fn unexpected_family(&self) {
        let mut state = self.shared.state.lock().unwrap();
        if let Some(next) = state.info_counts.unexpected_family.checked_add(1) {
            state.info_counts.unexpected_family = next;
        } else {
            state.counter_exhausted = true;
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

#[derive(Clone, Copy)]
enum RxOutcome {
    Completed,
    Failed,
    Abandoned,
}

/// Refine the existing permit by INFO class without another gate, queue
/// entry or allocation. A panic/cancellation still accounts abandonment.
struct RxPermit<'a> {
    permit: Option<WorkPermit>,
    info: Option<(&'a RxControl, InfoClass)>,
}

impl RxPermit<'_> {
    fn complete(mut self) {
        self.finish(RxOutcome::Completed);
    }

    fn fail(mut self) {
        self.finish(RxOutcome::Failed);
    }

    fn finish(&mut self, outcome: RxOutcome) {
        let Some(permit) = self.permit.take() else { return };
        if let Some((control, class)) = self.info {
            // Same lock order as admission and snapshot. Never held across I/O.
            let mut state = control.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            match outcome {
                RxOutcome::Completed => state.count_info(class, |c| &mut c.completed),
                RxOutcome::Failed => state.count_info(class, |c| &mut c.failed),
                RxOutcome::Abandoned => state.count_info(class, |c| &mut c.abandoned),
            }
            Self::finish_gate(permit, outcome);
        } else {
            Self::finish_gate(permit, outcome);
        }
    }

    fn finish_gate(permit: WorkPermit, outcome: RxOutcome) {
        match outcome {
            RxOutcome::Completed => permit.complete(),
            RxOutcome::Failed => permit.fail(),
            RxOutcome::Abandoned => drop(permit),
        }
    }
}

impl Drop for RxPermit<'_> {
    fn drop(&mut self) {
        self.finish(RxOutcome::Abandoned);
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
    #[cfg(test)]
    pub(super) fn spawn(
        socket: S,
        decision: mpsc::Sender<TealNetlinkMessage>,
        audit: mpsc::Sender<TealNetlinkMessage>,
        info: Option<mpsc::Sender<TealNetlinkMessage>>,
        receive: impl FnMut(&mut S) -> Received + Send + 'static,
    ) -> std::io::Result<Self> {
        Self::spawn_registered(socket, decision, audit, info, None, receive)
    }

    pub(super) fn spawn_registered(
        socket: S,
        decision: mpsc::Sender<TealNetlinkMessage>,
        audit: mpsc::Sender<TealNetlinkMessage>,
        info: Option<mpsc::Sender<TealNetlinkMessage>>,
        registration_identity: Option<super::registration::RegistrationIdentity>,
        mut receive: impl FnMut(&mut S) -> Received + Send + 'static,
    ) -> std::io::Result<Self> {
        let control = RxControl { registration_identity, ..RxControl::default() };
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
            Received::RimRequest(req) => (RxKind::Request, TealNetlinkMessage::RimReq(req)),
            Received::Info(info) => (RxKind::Info, TealNetlinkMessage::Info(info)),
            Received::RimFinal(event) => (RxKind::Info,
                TealNetlinkMessage::Info(TealInfo::RimFinal(event))),
            Received::Malformed(kind, error) => {
                let class = (kind == RxKind::Info).then_some(InfoClass::Malformed);
                if let Some(permit) = control.admit(kind, class) {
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
            Received::UnexpectedFamily => {
                control.unexpected_family();
                continue;
            }
        };
        let class = match &msg {
            TealNetlinkMessage::Info(info) => Some(InfoClass::of(info)),
            _ => None,
        };
        let Some(permit) = control.admit(kind, class) else { continue };
        let sender = match &msg {
            TealNetlinkMessage::RimReq(_) => {
                decision.as_ref().expect("admitted RIM REQ retains Decision sender")
            }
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

    fn assert_info_accounting(progress: RxProgress) {
        assert!(!progress.counter_exhausted);
        let counts = progress.info_counts;
        let classes = [counts.ticket_consumed, counts.ticket_expired,
            counts.epoch_mismatch, counts.rim_final, counts.malformed];
        for class in classes {
            assert_eq!(class.observed, class.admitted + class.after_boundary + class.admission_failed);
            assert!(class.admitted >= class.completed + class.failed + class.abandoned);
        }
        assert_eq!(classes.iter().map(|c| c.admitted).sum::<u64>(), progress.info.admitted);
        assert_eq!(classes.iter().map(|c| c.completed).sum::<u64>(), progress.info.completed);
        assert_eq!(classes.iter().map(|c| c.failed).sum::<u64>(), progress.info.failed);
        assert_eq!(classes.iter().map(|c| c.abandoned).sum::<u64>(), progress.info.abandoned);
        assert_eq!(classes.iter().map(|c| c.after_boundary).sum::<u64>(), progress.info_after_boundary);
    }

    #[test]
    fn c6a3b2b_rx_routes_rim_only_to_decision_and_preserves_req_accounting() {
        use crate::netlink::rim::{test_rim_request, RimRole};
        let mut f = fixture(4);
        let control = f.worker.control();
        f.input.send(Received::RimRequest(Box::new(test_rim_request(RimRole::Admin)))).unwrap();
        f.input.send(req(12, true)).unwrap();
        f.input.send(req(13, false)).unwrap();
        let TealNetlinkMessage::RimReq(rim) = recv(&mut f.decision)
            else { panic!("RIM must enter Decision lane") };
        let (_, stamp) = rim.into_parts();
        assert_eq!((stamp.trans_id(), stamp.epoch(), stamp.role(), stamp.generation()),
            (101, 9, RimRole::Admin, 7));
        assert_req(recv(&mut f.decision), 13);
        assert_req(recv(&mut f.audit), 12);
        until(|| control.snapshot().requests.completed == 3);
        assert!(f.audit.try_recv().is_err());
        assert!(f.decision.try_recv().is_err());
        control.close_requests(Instant::now() + TEST_TIMEOUT);
        control.close_info();
        let progress = finish(f.worker).progress;
        assert_eq!(progress.requests.admitted, 3);
        assert_eq!(progress.requests.completed, 3);
        assert_eq!(progress.info.admitted, 0);
    }

    #[test]
    fn c6a3c3c3c_valid_final_event_uses_only_info_lane() {
        let mut f = fixture(4);
        let c = f.worker.control();
        f.input.send(Received::RimFinal(Box::new(super::super::rim_final::test_event()))).unwrap();
        f.input.send(info(12)).unwrap();
        f.input.send(req(13, false)).unwrap();
        assert_req(recv(&mut f.decision), 13);
        assert!(matches!(recv(&mut f.audit), TealNetlinkMessage::Info(TealInfo::RimFinal(event))
            if *event == super::super::rim_final::test_event()));
        assert!(matches!(recv(&mut f.audit), TealNetlinkMessage::Info(TealInfo::TicketConsumed(t))
            if t.ticket_id == 12));
        until(|| c.snapshot().info.completed == 2 && c.snapshot().info.failed == 0);
        assert!(f.audit.try_recv().is_err() && f.decision.try_recv().is_err());
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        c.close_info();
        let progress = finish(f.worker).progress;
        assert_info_accounting(progress);
        assert_eq!(progress.info_counts.rim_final, InfoRxCounts {
            observed: 1, admitted: 1, completed: 1, ..Default::default()
        });
        assert_eq!(progress.info_counts.malformed, InfoRxCounts::default());
        assert_eq!(progress.requests.completed, 1);
        assert!(progress.is_clean());
    }

    #[test]
    fn c6a3c3c3c_closed_info_receiver_counts_final_handoff_failure() {
        let f = fixture(1);
        let c = f.worker.control();
        drop(f.audit);
        f.input.send(Received::RimFinal(Box::new(super::super::rim_final::test_event()))).unwrap();
        until(|| c.snapshot().info.failed == 1);
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        c.close_info();
        let progress = finish(f.worker).progress;
        assert_info_accounting(progress);
        assert_eq!(progress.info_counts.rim_final, InfoRxCounts {
            observed: 1, admitted: 1, failed: 1, ..Default::default()
        });
        assert_eq!(progress.info_counts.malformed, InfoRxCounts::default());
        assert_eq!(progress.requests.admitted, 0);
        assert!(!progress.is_clean());
    }

    #[test]
    fn c6a3c3c3b_final_event_after_info_boundary_is_not_admitted() {
        let c = RxControl::default();
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        c.close_info();
        assert!(c.admit(RxKind::Info, Some(InfoClass::RimFinal)).is_none());
        let progress = c.snapshot();
        assert_info_accounting(progress);
        assert_eq!(progress.info_counts.rim_final, InfoRxCounts {
            observed: 1, after_boundary: 1, ..Default::default()
        });
    }

    #[test]
    fn c5e3a_info_subtypes_malformed_and_foreign_family_are_distinct() {
        let mut f = fixture(4);
        let c = f.worker.control();
        f.input.send(Received::UnexpectedFamily).unwrap();
        f.input.send(Received::Malformed(RxKind::Info, "bad INFO".into())).unwrap();
        f.input.send(info(1)).unwrap();
        f.input.send(Received::Info(TealInfo::TicketExpired(TicketInfo {
            ticket_id: 2, epoch: 6, ..Default::default()
        }))).unwrap();
        f.input.send(Received::Info(TealInfo::EpochMismatch(Box::new(
            crate::netlink::EpochMismatchEvent {
                req: TealReq::default(), decision_epoch: 6, kernel_epoch: 7, event_time_ns: 1,
            },
        )))).unwrap();
        for _ in 0..3 {
            assert!(matches!(recv(&mut f.audit), TealNetlinkMessage::Info(_)));
        }
        until(|| c.snapshot().info.completed == 3);
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        c.close_info();
        let progress = finish(f.worker).progress;
        assert_info_accounting(progress);
        let counts = progress.info_counts;
        let success = InfoRxCounts { observed: 1, admitted: 1, completed: 1, ..Default::default() };
        assert_eq!(counts.ticket_consumed, success);
        assert_eq!(counts.ticket_expired, success);
        assert_eq!(counts.epoch_mismatch, success);
        assert_eq!(counts.malformed, InfoRxCounts {
            observed: 1, admitted: 1, failed: 1, ..Default::default()
        });
        assert_eq!(counts.unexpected_family, 1);
        assert_eq!(progress.requests.admitted, 0);
    }

    #[test]
    fn c5e3a_info_queue_failure_counts_only_the_admitted_event() {
        let mut f = fixture(1);
        let c = f.worker.control();
        f.audit.close();
        f.input.send(info(1)).unwrap();
        until(|| c.snapshot().info.failed == 1);
        c.close_requests(Instant::now() + TEST_TIMEOUT);
        c.close_info();
        let progress = finish(f.worker).progress;
        assert_info_accounting(progress);
        assert_eq!(progress.info_counts.ticket_consumed, InfoRxCounts {
            observed: 1, admitted: 1, failed: 1, ..Default::default()
        });
        assert!(!progress.is_clean());
    }

    #[test]
    fn c5e3a_info_backpressure_deadline_is_counted_as_failed_handoff() {
        let f = fixture(1);
        let c = f.worker.control();
        f.input.send(info(1)).unwrap();
        f.input.send(info(2)).unwrap();
        until(|| c.snapshot().info.in_flight() == 1 && c.snapshot().info.completed == 1);
        let in_flight = c.snapshot();
        assert_info_accounting(in_flight);
        assert_eq!(in_flight.info_counts.ticket_consumed, InfoRxCounts {
            observed: 2, admitted: 2, completed: 1, ..Default::default()
        });
        c.close_requests(Instant::now() + Duration::from_millis(30));
        let progress = finish(f.worker).progress;
        assert_info_accounting(progress);
        assert!(progress.deadline_expired);
        assert_eq!(progress.info_counts.ticket_consumed, InfoRxCounts {
            observed: 2, admitted: 2, completed: 1, failed: 1, ..Default::default()
        });
        assert!(!progress.is_clean());
    }

    #[test]
    fn c5e3a_info_observed_after_boundary_is_not_admitted() {
        // Deterministically return a receive already in progress at closure.
        for malformed in [false, true] {
            let (decision, _d) = mpsc::channel(1);
            let (audit, mut a) = mpsc::channel(1);
            let (entered_tx, entered) = std_mpsc::channel();
            let (release, release_rx) = std_mpsc::channel();
            let worker = RxWorker::spawn((), decision, audit, None, move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(TEST_TIMEOUT).unwrap();
                if malformed {
                    Received::Malformed(RxKind::Info, "bad INFO".into())
                } else {
                    info(12)
                }
            }).unwrap();
            entered.recv_timeout(TEST_TIMEOUT).unwrap();
            let c = worker.control();
            c.close_requests(Instant::now() + TEST_TIMEOUT);
            c.close_info();
            release.send(()).unwrap();
            until(|| worker.is_finished());
            let progress = worker.join().progress;
            assert_info_accounting(progress);
            let class = if malformed { progress.info_counts.malformed }
                else { progress.info_counts.ticket_consumed };
            assert_eq!(class, InfoRxCounts {
                observed: 1, after_boundary: 1, ..Default::default()
            });
            assert_eq!(progress.info.admitted, 0);
            assert!(matches!(a.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));
        }
    }

    #[test]
    fn c5e3a_info_permit_abandonment_matches_aggregate_gate() {
        let c = RxControl::default();
        let permit = c.admit(RxKind::Info, Some(InfoClass::Expired)).unwrap();
        assert_info_accounting(c.snapshot());
        assert_eq!(c.snapshot().info.in_flight(), 1);
        drop(permit);
        let progress = c.snapshot();
        assert_info_accounting(progress);
        assert_eq!(progress.info_counts.ticket_expired, InfoRxCounts {
            observed: 1, admitted: 1, abandoned: 1, ..Default::default()
        });
    }

    #[test]
    fn c5e3a_counter_exhaustion_does_not_wrap_or_block_handoff() {
        let c = RxControl::default();
        c.shared.state.lock().unwrap().info_counts.ticket_consumed.observed = u64::MAX;
        c.admit(RxKind::Info, Some(InfoClass::Consumed)).unwrap().complete();
        let progress = c.snapshot();
        assert!(progress.counter_exhausted);
        assert_eq!(progress.info_counts.ticket_consumed.observed, u64::MAX);
        assert_eq!(progress.info_counts.ticket_consumed.completed, 1);
        assert_eq!(progress.info.completed, 1);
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
        assert_info_accounting(stopped.progress);
        assert_eq!(stopped.progress.info_counts.ticket_consumed, InfoRxCounts {
            observed: 2, admitted: 2, completed: 2, ..Default::default()
        });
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

#[cfg(test)]
mod registration_identity_tests {
    use super::*;
    use crate::netlink::registration::tests::test_identity;

    #[test]
    fn c6a3c3c3e1b2_rx_registration_identity_is_owned_per_transport() {
        let boot = uuid::Uuid::new_v4();
        let first = test_identity(7, 42, boot);
        let second = test_identity(8, 42, boot);
        let spawn = |identity| {
            let (decision, _decision_rx) = mpsc::channel(1);
            let (audit, _audit_rx) = mpsc::channel(1);
            RxWorker::spawn_registered((), decision, audit, None, identity,
                |_| Received::Fatal("test transport stopped".into())).unwrap()
        };

        let a = spawn(Some(first));
        let old_control = a.control();
        let b = spawn(Some(second));
        let new_control = b.control();
        let legacy = spawn(None);
        assert_eq!(old_control.registration_identity(), Some(first));
        assert_eq!(new_control.registration_identity(), Some(second));
        assert_eq!(legacy.control().registration_identity(), None);
        let _ = old_control.close_requests(Instant::now() + Duration::from_secs(1));
        let _ = old_control.close_info();
        let _ = a.join();
        let _ = b.join();
        let _ = legacy.join();
        assert_eq!(old_control.registration_identity(), Some(first));
        assert_eq!(new_control.registration_identity(), Some(second));
        assert_eq!(RxControl::default().registration_identity(), None);
    }
}

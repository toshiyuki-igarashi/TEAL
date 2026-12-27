// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5c4: one owner for the tracked RX/TX transport pair.
//!
//! An authorized, isolated AUDIT maintenance shutdown is the planned
//! operation. External exits also use these local drain boundaries; they
//! do not establish authorization or change the kernel runtime mode.
//! No kernel shutdown command is introduced.

use super::{rx, tx};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPhase {
    Running,
    DrainingProducers,
    DrainingTx,
    DrainingInfo,
    ReadyToRelease,
    Released,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    #[error("unexpected Netlink session phase: {0:?}")]
    UnexpectedPhase(SessionPhase),
    #[error("RX request handoff is not drained")]
    RequestsNotDrained,
    #[error("Netlink session shutdown deadline exceeded")]
    DeadlineExceeded,
}

#[derive(Debug, Clone, Copy)]
pub struct SessionProgress {
    pub phase: SessionPhase,
    pub deadline: Option<Instant>,
    pub rx: rx::RxProgress,
    pub tx: tx::TxProgress,
    pub rx_joined_ok: Option<bool>,
    pub tx_joined_ok: Option<bool>,
    /// An explicit assertion by the supervisor *after* its TX producers
    /// have completed. RX handoff alone is not upstream completion.
    pub producers_drained: bool,
    pub deadline_exceeded: bool,
    /// A worker exited before its planned stop boundary was established.
    pub unexpected_exit: bool,
}

impl SessionProgress {
    /// Local transport result only, not syscall success, kernel delivery
    /// completeness, persistent audit evidence or overall daemon shutdown.
    pub fn is_clean(self) -> bool {
        self.phase == SessionPhase::Released
            && self.producers_drained
            && self.rx_joined_ok == Some(true)
            && self.tx_joined_ok == Some(true)
            && self.rx.is_clean()
            && self.tx.is_clean()
            && !self.deadline_exceeded
            && !self.unexpected_exit
    }
}

/// The normal managed API does not expose independent worker/socket
/// ownership or admission controls. A stopped worker remains owned by
/// this pair until explicit release of both joined transports.
/// Keep this owner alive through shutdown, including deadline overrun.
/// Dropping it early is NOT a graceful shutdown (e.g. process failure).
#[must_use = "retain the session until both workers are joined and released"]
pub struct NetlinkSession<R, T> {
    phase: SessionPhase,
    deadline: Option<Instant>,
    producers_drained: bool,
    deadline_exceeded: bool,
    unexpected_exit: bool,
    rx_control: rx::RxControl,
    tx_control: tx::TxControl,
    // Keep channel ownership independent of producer lifetimes. The final
    // producer may drop its sender before the supervisor proves completion.
    // Only the explicit shutdown boundary (or a real fault) may stop TX.
    tx_keepalive: Option<tx::TxSender>,
    rx: Option<rx::RxWorker<R>>,
    tx: Option<tx::TxWorker<T>>,
    stopped_rx: Option<rx::StoppedRx<R>>,
    stopped_tx: Option<tx::StoppedTx<T>>,
    released: Option<SessionProgress>,
}

impl<R, T> NetlinkSession<R, T> {
    pub(super) fn new(rx: rx::RxWorker<R>, tx: tx::TxWorker<T>, tx_keepalive: tx::TxSender) -> Self {
        Self {
            phase: SessionPhase::Running,
            deadline: None,
            producers_drained: false,
            deadline_exceeded: false,
            unexpected_exit: false,
            rx_control: rx.control(),
            tx_control: tx.control(),
            tx_keepalive: Some(tx_keepalive),
            rx: Some(rx),
            tx: Some(tx),
            stopped_rx: None,
            stopped_tx: None,
            released: None,
        }
    }

    pub fn progress(&self) -> SessionProgress {
        if let Some(report) = self.released {
            return report;
        }
        SessionProgress {
            phase: self.phase,
            deadline: self.deadline,
            rx: self.rx_control.snapshot(),
            tx: self.tx_control.snapshot(),
            rx_joined_ok: self.stopped_rx.as_ref().map(|w| w.joined_ok),
            tx_joined_ok: self.stopped_tx.as_ref().map(|w| w.joined_ok),
            producers_drained: self.producers_drained,
            deadline_exceeded: self.deadline_exceeded,
            unexpected_exit: self.unexpected_exit,
        }
    }

    /// Called by the supervisor after selecting a process shutdown cause.
    /// The supervisor supplies the same absolute deadline as other workers.
    /// This is a local RX boundary, also for external ENFORCE exits; it is
    /// not an assertion that the kernel is in AUDIT or severs all access.
    /// INFO and TX admission remain open.
    pub fn begin_shutdown(&mut self, deadline: Instant) -> Result<(), SessionError> {
        if self.phase != SessionPhase::Running {
            return Err(SessionError::UnexpectedPhase(self.phase));
        }
        self.deadline = Some(deadline);
        if !self.rx_control.close_requests(deadline) {
            self.unexpected_exit = true;
        }
        self.phase = SessionPhase::DrainingProducers;
        self.poll();
        Ok(())
    }

    /// Call ONLY after all upstream TX-producing tasks (including Audit REQ
    /// and any startup/preload tasks) have stopped producing TX. Do not
    /// wait for the independent Audit INFO channel to close to establish this.
    /// This checks the necessary local REQ handoff boundary as well.
    pub fn close_tx_after_producers_drained(&mut self) -> Result<(), SessionError> {
        self.poll();
        if self.deadline_exceeded {
            return Err(SessionError::DeadlineExceeded);
        }
        if self.phase != SessionPhase::DrainingProducers {
            return Err(SessionError::UnexpectedPhase(self.phase));
        }
        if !self.rx_control.snapshot().requests.is_drained() {
            return Err(SessionError::RequestsNotDrained);
        }
        self.producers_drained = true;
        self.close_tx();
        self.poll();
        Ok(())
    }

    fn close_tx(&mut self) {
        let deadline = self.deadline.expect("shutdown deadline established");
        if !self.tx_control.close(deadline) {
            self.unexpected_exit = true;
        }
        self.phase = SessionPhase::DrainingTx;
    }

    /// Nonblocking supervisor step. No await, no detached join task and no
    /// socket lock across a wait. Call periodically while draining workers,
    /// and continue best-effort polling after deadline expiry if needed.
    /// Only join threads which have actually terminated.
    pub fn poll(&mut self) -> SessionProgress {
        if self.phase == SessionPhase::Released {
            return self.progress();
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.deadline_exceeded = true;
            if self.phase == SessionPhase::DrainingProducers {
                // Deadline expiry is forced cleanup, NOT producer success.
                // RX independently closes both admission gates on expiry.
                self.close_tx();
            }
        }

        if self.rx.as_ref().is_some_and(|w| w.is_finished()) {
            if matches!(self.phase, SessionPhase::Running | SessionPhase::DrainingProducers
                | SessionPhase::DrainingTx) && !self.deadline_exceeded {
                self.unexpected_exit = true;
            }
            self.stopped_rx = self.rx.take().map(|w| w.join());
        }
        if self.tx.as_ref().is_some_and(|w| w.is_finished()) {
            if matches!(self.phase, SessionPhase::Running | SessionPhase::DrainingProducers) {
                self.unexpected_exit = true;
            }
            self.stopped_tx = self.tx.take().map(|w| w.join());
        }

        // No early INFO close just because TX is idle or its queue empty.
        // A joined TX owner proves its synchronous dispatch has returned.
        // Even a failed TX is retained until the RX thread terminates.
        if self.phase == SessionPhase::DrainingTx && self.stopped_tx.is_some() {
            self.rx_control.close_info();
            self.phase = SessionPhase::DrainingInfo;
        }

        if self.phase == SessionPhase::DrainingInfo
            && self.stopped_rx.is_some() && self.stopped_tx.is_some()
        {
            self.phase = SessionPhase::ReadyToRelease;
        }
        self.progress()
    }

    /// Release is explicit and possible only when both threads are joined.
    /// Failed/expired shutdowns may release the pair as incomplete. If a
    /// syscall is still stuck, return without dropping either owner.
    /// The first release invalidates the existing kernel registration;
    /// no ordering-dependent Netlink traffic may follow.
    pub fn release(&mut self) -> Result<SessionProgress, SessionError> {
        self.poll();
        if self.phase != SessionPhase::ReadyToRelease {
            return Err(SessionError::UnexpectedPhase(self.phase));
        }
        self.phase = SessionPhase::Released;
        let report = self.progress();
        drop(self.stopped_rx.take());
        drop(self.stopped_tx.take());
        drop(self.tx_keepalive.take());
        self.released = Some(report);
        Ok(report)
    }
}

#[cfg(test)]
impl NetlinkSession<super::NlSocketHandle, super::NlSocketHandle> {
    // Only available after both real worker threads have terminated.
    pub(super) fn test_guard_status_after_join(
        &self,
        family_id: u16,
    ) -> anyhow::Result<super::GuardStatus> {
        anyhow::ensure!(
            self.phase == SessionPhase::ReadyToRelease
                && self.stopped_rx.as_ref().is_some_and(|w| w.joined_ok)
                && self.stopped_tx.as_ref().is_some_and(|w| w.joined_ok),
            "read-only kernel probe requires both successful joins"
        );
        self.stopped_tx.as_ref().unwrap()
            .test_guard_status(family_id, &self.tx_control)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{NetlinkSendRequest, TealInfo, TealNetlinkMessage, TealReq, TicketInfo};
    use std::sync::{Arc, Mutex, mpsc as std_mpsc};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::sync::{mpsc, oneshot};

    const TIMEOUT: Duration = Duration::from_secs(5);

    struct TrackedDrop(Arc<AtomicBool>);

    impl Drop for TrackedDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct Fixture {
        session: NetlinkSession<TrackedDrop, TrackedDrop>,
        input: std_mpsc::Sender<rx::Received>,
        decision: mpsc::Receiver<TealNetlinkMessage>,
        audit: mpsc::Receiver<TealNetlinkMessage>,
        sender: tx::TxSender,
        rx_dropped: Arc<AtomicBool>,
        tx_dropped: Arc<AtomicBool>,
    }

    fn fixture(
        capacity: usize,
        dispatch: impl FnMut(NetlinkSendRequest, &Arc<Mutex<TrackedDrop>>, &tx::TxControl)
            -> tx::Outcome + Send + 'static,
    ) -> Fixture {
        let (input, input_rx) = std_mpsc::channel();
        let (decision_tx, decision) = mpsc::channel(capacity);
        let (audit_tx, audit) = mpsc::channel(capacity);
        let rx_dropped = Arc::new(AtomicBool::new(false));
        let tx_dropped = Arc::new(AtomicBool::new(false));
        let receiver = rx::RxWorker::spawn(
            TrackedDrop(rx_dropped.clone()), decision_tx, audit_tx, None,
            move |_| match input_rx.recv_timeout(Duration::from_millis(10)) {
                Ok(message) => message,
                Err(std_mpsc::RecvTimeoutError::Timeout) => rx::Received::Idle,
                Err(std_mpsc::RecvTimeoutError::Disconnected) => rx::Received::Fatal("disconnected".into()),
            },
        ).unwrap();
        let (sender, queue, control) = tx::TxSender::tracked(capacity);
        let transmitter = tx::TxWorker::spawn(
            Arc::new(Mutex::new(TrackedDrop(tx_dropped.clone()))), queue, control,
            tokio::runtime::Handle::current(), dispatch,
        ).unwrap();
        Fixture {
            session: NetlinkSession::new(receiver, transmitter, sender.clone()), input, decision,
            audit, sender, rx_dropped, tx_dropped,
        }
    }

    fn request(id: u64, audit: bool) -> rx::Received {
        rx::Received::Request(Box::new(TealReq {
            trans_id: id, flags: u32::from(audit), request_epoch: Some(7),
            ..Default::default()
        }))
    }

    fn info(id: u64) -> rx::Received {
        rx::Received::Info(TealInfo::TicketConsumed(TicketInfo {
            ticket_id: id, epoch: 7, ..Default::default()
        }))
    }

    async fn receive(queue: &mut mpsc::Receiver<TealNetlinkMessage>) -> Option<TealNetlinkMessage> {
        tokio::time::timeout(TIMEOUT, queue.recv()).await.expect("receive deadline")
    }

    async fn wait_for(
        session: &mut NetlinkSession<TrackedDrop, TrackedDrop>,
        mut condition: impl FnMut(SessionProgress) -> bool,
    ) -> SessionProgress {
        tokio::time::timeout(TIMEOUT, async {
            loop {
                let progress = session.poll();
                if condition(progress) {
                    return progress;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }).await.expect("session test deadline")
    }

    fn assert_held(f: &Fixture) {
        assert!(!f.rx_dropped.load(Ordering::SeqCst));
        assert!(!f.tx_dropped.load(Ordering::SeqCst));
    }

    fn assert_released(f: &Fixture) {
        assert!(f.rx_dropped.load(Ordering::SeqCst));
        assert!(f.tx_dropped.load(Ordering::SeqCst));
    }

    fn assert_req(msg: Option<TealNetlinkMessage>, id: u64) {
        assert!(matches!(msg, Some(TealNetlinkMessage::Req(req))
            if req.trans_id == id && req.request_epoch == Some(7)));
    }

    fn assert_info(msg: Option<TealNetlinkMessage>, id: u64) {
        assert!(matches!(msg, Some(TealNetlinkMessage::Info(TealInfo::TicketConsumed(info)))
            if info.ticket_id == id && info.epoch == 7));
    }

    #[tokio::test]
    async fn c5c5c4_session_orders_req_producer_tx_info_and_release() {
        let (entered, entered_rx) = oneshot::channel();
        let mut entered = Some(entered);
        let (unblock, blocked) = std_mpsc::channel();
        let mut f = fixture(1, move |command, _, _| {
            assert!(matches!(command, NetlinkSendRequest::Deny(20)));
            entered.take().unwrap().send(()).unwrap();
            blocked.recv_timeout(TIMEOUT).unwrap();
            tx::Outcome::SentUnconfirmed
        });

        assert!(f.session.release().is_err());
        assert!(f.session.close_tx_after_producers_drained().is_err());
        assert_held(&f);

        // Two already admitted REQs, one stalled in the handoff.
        f.input.send(request(10, false)).unwrap();
        f.input.send(request(11, false)).unwrap();
        wait_for(&mut f.session, |p| p.rx.requests.admitted == 2
            && p.rx.requests.in_flight() == 1).await;
        let deadline = Instant::now() + TIMEOUT;
        f.session.begin_shutdown(deadline).unwrap();
        assert_eq!(f.session.begin_shutdown(deadline + TIMEOUT),
            Err(SessionError::UnexpectedPhase(SessionPhase::DrainingProducers)));
        assert_eq!(f.session.progress().deadline, Some(deadline));
        assert_eq!(f.session.close_tx_after_producers_drained(), Err(SessionError::RequestsNotDrained));
        assert!(!f.session.progress().tx.work.closed);
        assert_req(receive(&mut f.decision).await, 10);
        assert_req(receive(&mut f.decision).await, 11);
        assert!(receive(&mut f.decision).await.is_none());

        // No new REQ admission, including Audit REQ, while INFO is alive.
        f.input.send(request(12, true)).unwrap();
        f.input.send(info(30)).unwrap();
        assert_info(receive(&mut f.audit).await, 30);
        assert_eq!(f.session.progress().rx.requests_after_boundary, 1);

        // Upstream completion is external. An actual required response
        // may still be dispatched after local REQ handoff has drained.
        f.sender.send(NetlinkSendRequest::Deny(20)).await.unwrap();
        tokio::time::timeout(TIMEOUT, entered_rx).await.unwrap().unwrap();
        f.session.close_tx_after_producers_drained().unwrap();
        assert_eq!(f.session.progress().phase, SessionPhase::DrainingTx);
        assert!(f.sender.send(NetlinkSendRequest::Deny(21)).await.is_err());
        assert!(!f.session.progress().rx.info.closed);
        assert!(f.session.release().is_err());
        assert_held(&f);

        // Hold one already accepted INFO in backpressure when TX finishes.
        f.input.send(info(31)).unwrap();
        f.input.send(info(32)).unwrap();
        wait_for(&mut f.session, |p| p.rx.info.admitted == 3
            && p.rx.info.in_flight() == 1).await;
        unblock.send(()).unwrap();
        let progress = wait_for(&mut f.session, |p| p.phase == SessionPhase::DrainingInfo).await;
        assert_eq!(progress.tx_joined_ok, Some(true));
        assert_eq!(progress.tx.sent_unconfirmed, 1);
        assert!(progress.rx.info.closed);
        assert!(progress.rx_joined_ok.is_none());
        assert!(f.session.release().is_err());
        assert_held(&f);
        assert_info(receive(&mut f.audit).await, 31);
        assert_info(receive(&mut f.audit).await, 32);
        let progress = wait_for(&mut f.session, |p| p.phase == SessionPhase::ReadyToRelease).await;
        assert_eq!(progress.rx_joined_ok, Some(true));
        assert!(receive(&mut f.audit).await.is_none());
        assert_held(&f);
        assert!(!progress.is_clean()); // joining is not socket release
        let report = f.session.release().unwrap();
        assert!(report.is_clean());
        assert_released(&f);
        assert!(f.session.release().is_err());
        assert!(f.session.progress().is_clean());
    }

    #[tokio::test]
    async fn c5c5c4_session_deadline_before_producer_completion_is_incomplete() {
        let mut f = fixture(1, |_, _, _| panic!("unexpected dispatch"));
        // Existing TX reservation is still outstanding when deadline expires.
        let sender = f.sender.clone();
        let held = sender.reserve().await.unwrap();
        let deadline = Instant::now() + Duration::from_millis(300);
        f.session.begin_shutdown(deadline).unwrap();
        let progress = wait_for(&mut f.session, |p| p.phase == SessionPhase::ReadyToRelease).await;
        assert!(progress.deadline_exceeded);
        assert!(!progress.producers_drained);
        assert!(progress.tx.work.closed);
        assert_eq!(progress.tx.work.in_flight(), 1);
        assert_held(&f);
        assert_eq!(f.session.close_tx_after_producers_drained(), Err(SessionError::DeadlineExceeded));
        // Retire the abandoned reservation without late dispatch.
        assert!(held.send(NetlinkSendRequest::Deny(9)).is_err());
        let report = f.session.release().unwrap();
        assert!(!report.is_clean());
        assert!(report.deadline_exceeded);
        assert_eq!(report.tx.not_sent, 1);
        assert_released(&f);
    }

    #[tokio::test]
    async fn c5c5c4_session_stalled_tx_retains_both_sockets_past_deadline() {
        let (entered, entered_rx) = oneshot::channel();
        let mut entered = Some(entered);
        let (unblock, blocked) = std_mpsc::channel();
        let mut f = fixture(1, move |_, _, _| {
            entered.take().unwrap().send(()).unwrap();
            blocked.recv_timeout(TIMEOUT).unwrap();
            tx::Outcome::Uncertain
        });
        f.sender.send(NetlinkSendRequest::Deny(7)).await.unwrap();
        tokio::time::timeout(TIMEOUT, entered_rx).await.unwrap().unwrap();
        f.session.begin_shutdown(Instant::now() + Duration::from_millis(300)).unwrap();
        assert!(f.session.progress().rx.requests.is_drained());
        f.session.close_tx_after_producers_drained().unwrap();
        let progress = wait_for(&mut f.session, |p| p.deadline_exceeded
            && p.rx_joined_ok.is_some()).await;
        assert_eq!(progress.phase, SessionPhase::DrainingTx);
        assert!(progress.tx_joined_ok.is_none());
        assert!(f.session.release().is_err());
        assert_held(&f);
        unblock.send(()).unwrap();
        let p = wait_for(&mut f.session, |p| p.phase == SessionPhase::ReadyToRelease).await;
        assert_eq!(p.tx.uncertain, 1);
        assert_held(&f);
        assert!(!f.session.release().unwrap().is_clean());
        assert_released(&f);
    }

    #[tokio::test]
    async fn c5c5c4_session_early_rx_failure_keeps_transport_for_tx() {
        let mut f = fixture(1, |_, _, _| tx::Outcome::SentUnconfirmed);
        f.input.send(rx::Received::Fatal("injected RX failure".into())).unwrap();
        let p = wait_for(&mut f.session, |p| p.rx_joined_ok.is_some()).await;
        assert!(p.unexpected_exit && p.rx.receive_failed);
        assert!(!p.tx.work.closed);
        assert_held(&f);
        f.session.begin_shutdown(Instant::now() + TIMEOUT).unwrap();
        f.sender.send(NetlinkSendRequest::Deny(1)).await.unwrap();
        f.session.close_tx_after_producers_drained().unwrap();
        wait_for(&mut f.session, |p| p.phase == SessionPhase::ReadyToRelease).await;
        assert_held(&f);
        let report = f.session.release().unwrap();
        assert!(!report.is_clean());
        assert_eq!(report.tx.sent_unconfirmed, 1);
        assert_released(&f);
    }

    #[tokio::test]
    async fn c5c6c_session_last_producer_drop_waits_for_explicit_tx_boundary() {
        let Fixture {
            mut session, sender, input: _input, decision: _decision,
            audit: _audit, rx_dropped, tx_dropped,
        } = fixture(1, |_, _, _| tx::Outcome::SentUnconfirmed);
        sender.send(NetlinkSendRequest::Deny(20)).await.unwrap();
        wait_for(&mut session, |p| p.tx.sent_unconfirmed == 1).await;
        session.begin_shutdown(Instant::now() + TIMEOUT).unwrap();
        wait_for(&mut session, |p| p.rx.requests.is_drained()).await;

        // All actual producers are gone, but the supervisor has not yet
        // established the TX boundary. Keep polling as in production.
        drop(sender);
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let p = session.poll();
            assert_eq!(p.phase, SessionPhase::DrainingProducers);
            assert!(!p.tx.work.closed && !p.tx.worker_failed);
            assert!(!p.unexpected_exit && p.tx_joined_ok.is_none());
            assert!(!p.rx.info.closed);
        }
        session.close_tx_after_producers_drained().unwrap();
        wait_for(&mut session, |p| p.phase == SessionPhase::ReadyToRelease).await;
        assert!(!rx_dropped.load(Ordering::SeqCst));
        assert!(!tx_dropped.load(Ordering::SeqCst));
        let report = session.release().unwrap();
        assert!(report.is_clean());
        assert_eq!(report.tx.sent_unconfirmed, 1);
        assert!(rx_dropped.load(Ordering::SeqCst));
        assert!(tx_dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn c5c5c4_session_early_tx_failure_keeps_info_open() {
        let mut f = fixture(1, |_, _, _| tx::Outcome::FatalUncertain);
        f.sender.send(NetlinkSendRequest::Deny(2)).await.unwrap();
        let p = wait_for(&mut f.session, |p| p.tx_joined_ok.is_some()).await;
        assert!(p.unexpected_exit && p.tx.worker_failed);
        assert_held(&f);
        f.session.begin_shutdown(Instant::now() + TIMEOUT).unwrap();
        assert!(!f.session.progress().rx.info.closed);
        f.input.send(info(40)).unwrap();
        assert_info(receive(&mut f.audit).await, 40);
        assert!(f.session.release().is_err());
        f.session.close_tx_after_producers_drained().unwrap();
        wait_for(&mut f.session, |p| p.phase == SessionPhase::ReadyToRelease).await;
        assert_held(&f);
        assert!(!f.session.release().unwrap().is_clean());
        assert_released(&f);
    }
}

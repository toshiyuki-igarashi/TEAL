// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
use blst::min_pk::{PublicKey, Signature};
use blst::BLST_ERROR;
use once_cell::sync::Lazy;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::future::Future;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio::sync::Mutex;
use tokio::task::{JoinError, JoinSet};
use uuid::Uuid;

use crate::bundle::{advance_epoch, load_bundle_from_dir, policy_snapshot, update_bundle};
use crate::bundle::{compute_directory_hash, DEFAULT_TEAL_DIR, STAGE_TEAL_DIR};
use crate::common::{find_rule, is_mgmt_id, DecisionKind, NetlinkStatus, QueueStatus, TealStatus};
use crate::management::{commit_management, management, prepare_management};
use crate::management_login_context::ManagementAuthorization;
use crate::netlink::get_netlink_socket_metrics;
use crate::netlink::info_health::InfoHealthReceiver;
use crate::netlink::{
    compile_guard_manifest, GuardManifest, GuardMatchType, GuardObjectType, GuardStatus,
    ModeSwitchOutcome, ModeSwitchRequest, NlWriter,
};
use crate::peer_identity::PeerProcess;
use crate::state::app_state;
use crate::shutdown::worker::{AdmissionError, WorkPermit, WorkerGate, WorkerProgress};
use crate::ticket::{draft_from_rule, is_ticketable, preload_silent_directory_tickets};
use crate::types::{
    get_daemon_mode, is_enforce, retire_old_ticket_audit_records, set_daemon_mode, DaemonMode, TicketAuditStore,
    TICKET_AUDIT_RECORDS,
};
use crate::types::{
    AppState, ApprovedTicket, InternalEvent, MgmtCtlKind, MgmtPendingCtl, MpaState, PendingEntry,
    SignedCmdArgs, TicketAuditMetadata, TicketPayload,
};

use teal_policy_engine::ir::CompiledBundle;
use teal_policy_engine::ir::CompiledRule;
#[cfg(test)]
use teal_policy_engine::management::CompiledMgmtMpaEnabled;
use teal_policy_engine::management::{CompiledManagement, CompiledMgmtControl, CompiledMgmtMpa};
use teal_policy_engine::util::{ktime_prefix, uid_to_name};

// --- ループとルーティング ---
/// Admin Socket Worker (管理ソケット) のメインループ
pub async fn admin_socket_loop(
    listener: UnixListener,
    admin_tx: mpsc::Sender<InternalEvent>,
    nl_tx: NlWriter,
) {
    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let tx_clone = admin_tx.clone();
            let nl_tx_clone = nl_tx.clone();

            tokio::spawn(async move {
                if let Some(event) = handle_admin_connection(stream, &nl_tx_clone).await {
                    if let Err(e) = tx_clone.send(event).await {
                        eprintln!(
                            "{}[ERROR] Failed to send event to Audit Worker: {}",
                            ktime_prefix(),
                            e
                        );
                    }
                }
            });
        }
    }
}

/// C5c5b3: one tracked listener invocation. The supervisor can close
/// command admission, but only the listener owns and joins its children.
pub struct AdminWorkerLifecycle {
    gate: WorkerGate,
    reply_timeout: Duration,
    info_health: Option<InfoHealthReceiver>,
}

#[derive(Clone)]
pub struct AdminWorkerControl {
    gate: WorkerGate,
}

impl AdminWorkerControl {
    /// Atomically stop command admission and wake the idle listener/readers.
    /// Does not cancel an admitted command or change authorization mode.
    pub fn close(&self) -> bool {
        self.gate.close()
    }

    /// Command-local snapshot only; idle connections and task joins are
    /// not represented here. Wait for the listener's joined report too.
    pub fn snapshot(&self) -> WorkerProgress {
        self.gate.snapshot()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminWorkerReport {
    pub commands: WorkerProgress,
    pub listener_failed: bool,
    pub task_join_failures: u64,
}

impl AdminWorkerReport {
    pub fn is_clean(self) -> bool {
        self.commands.is_clean() && !self.listener_failed && self.task_join_failures == 0
    }
}

impl AdminWorkerLifecycle {
    /// Bound only the client reply, not the management transaction or
    /// audit handoff. The caller chooses the limit; no production default
    /// or global shutdown deadline is introduced in this stage.
    pub fn new(reply_timeout: Duration) -> anyhow::Result<Self> {
        anyhow::ensure!(!reply_timeout.is_zero()
            && std::time::Instant::now().checked_add(reply_timeout).is_some(),
            "invalid Admin reply timeout");
        Ok(Self { gate: WorkerGate::new(), reply_timeout, info_health: None })
    }

    /// Give the managed listener read-only access to published diagnostics.
    pub fn with_info_health(mut self, receiver: InfoHealthReceiver) -> Self {
        self.info_health = Some(receiver);
        self
    }

    pub fn control(&self) -> AdminWorkerControl {
        AdminWorkerControl { gate: self.gate.clone() }
    }

    /// This path is not selected by main until supervisor integration.
    pub async fn run(
        self,
        listener: UnixListener,
        admin_tx: mpsc::Sender<InternalEvent>,
        nl_tx: NlWriter,
    ) -> AdminWorkerReport {
        let gate = self.gate.clone();
        let reply_timeout = self.reply_timeout;
        let info_health = self.info_health;
        run_tracked_admin_listener(listener, &self.gate, move |stream| {
            let gate = gate.clone();
            let admin_tx = admin_tx.clone();
            let nl_tx = nl_tx.clone();
            let info_health = info_health.clone();
            async move {
                handle_tracked_admin_connection(
                    stream, &gate, &admin_tx, &nl_tx, reply_timeout, info_health.as_ref(),
                ).await;
            }
        }).await
    }
}

fn record_admin_join(
    joined: Option<Result<(), JoinError>>,
    failures: &mut u64,
) {
    if let Some(Err(e)) = joined {
        *failures = failures.saturating_add(1);
        eprintln!("{}[ERROR] Admin connection task failed: {}", ktime_prefix(), e);
    }
}

/// Stop accepting as soon as close is observed, then join every child.
/// No normal shutdown path calls abort_all. Dropping the parent before
/// this returns is an abnormal/incomplete shutdown handled by supervisor.
async fn run_tracked_admin_listener<F, Fut>(
    listener: UnixListener,
    gate: &WorkerGate,
    mut handle: F,
) -> AdminWorkerReport
where
    F: FnMut(UnixStream) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    let mut listener_failed = false;
    let mut task_join_failures = 0_u64;
    loop {
        tokio::select! {
            biased;
            _ = gate.wait_closed() => break,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                record_admin_join(joined, &mut task_join_failures);
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    // Even if close races this accept, the command must
                    // acquire its own permit under the same gate.
                    tasks.spawn(handle(stream));
                }
                Err(e) => {
                    listener_failed = true;
                    eprintln!("{}[ERROR] Admin listener failed: {}", ktime_prefix(), e);
                    gate.close();
                    break;
                }
            },
        }
    }
    drop(listener);
    while let Some(joined) = tasks.join_next().await {
        record_admin_join(Some(joined), &mut task_join_failures);
    }
    AdminWorkerReport {
        commands: gate.snapshot(),
        listener_failed,
        task_join_failures,
    }
}

/// Keep the old one-read wire protocol. The actual admission point is
/// after a nonempty read, before peer/session authorization and dispatch.
/// Cancellation while awaiting input is safe: there is no admitted work.
async fn admit_admin_command(
    stream: &mut UnixStream,
    gate: &WorkerGate,
) -> Option<(u32, String, WorkPermit)> {
    if gate.snapshot().closed {
        return None;
    }
    let uid = match stream.peer_cred() {
        Ok(cred) => cred.uid(),
        Err(_) => return None, // no authenticated command to process
    };
    let mut buf = [0_u8; 1024];
    let n = tokio::select! {
        biased;
        _ = gate.wait_closed() => return None,
        read = stream.read(&mut buf) => match read {
            Ok(n) if n != 0 => n,
            _ => return None,
        },
    };
    // The read can win a race with close; never authorize/execute based
    // on a separate snapshot check. Only a permit admits the command.
    let permit = match gate.try_admit() {
        Ok(permit) => permit,
        Err(AdmissionError::Closed) => return None,
        Err(e) => {
            eprintln!("{}[ERROR] Admin command admission failed: {:?}", ktime_prefix(), e);
            return None;
        }
    };
    let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();
    Some((uid, cmd, permit))
}

async fn handle_tracked_admin_connection(
    mut stream: UnixStream,
    gate: &WorkerGate,
    admin_tx: &mpsc::Sender<InternalEvent>,
    nl_tx: &NlWriter,
    reply_timeout: Duration,
    info_health: Option<&InfoHealthReceiver>,
) {
    let Some((uid, cmd, permit)) = admit_admin_command(&mut stream, gate).await else {
        return;
    };
    // Do NOT select on shutdown here: existing authorization,
    // lifecycle locks and commit/rollback must run to their own result.
    let (response, event) = dispatch_admin_command(&stream, uid, &cmd, nl_tx, info_health).await;
    finish_tracked_admin_command(
        &mut stream, admin_tx, response, event, permit, reply_timeout,
    ).await;
}

/// Audit admission precedes potentially blocked client I/O. Do not
/// fabricate a different management result when either handoff fails.
/// Counts describe listener-local obligations, not policy success,
/// kernel delivery, or persistence. Existing handler ERR/PENDING/OK
/// responses retain their meaning without string-based classification.
async fn finish_tracked_admin_command(
    stream: &mut UnixStream,
    admin_tx: &mpsc::Sender<InternalEvent>,
    response: String,
    event: Option<InternalEvent>,
    permit: WorkPermit,
    reply_timeout: Duration,
) {
    let audit_ok = match event {
        Some(event) => match admin_tx.send(event).await {
            Ok(()) => true,
            Err(e) => {
                eprintln!("{}[ERROR] Failed to send event to Audit Worker: {}",
                    ktime_prefix(), e);
                false
            }
        },
        None => true,
    };
    // This timeout applies ONLY to client reply I/O, after dispatch
    // and audit handoff. Never retry a partially written response.
    let reply_ok = match tokio::time::timeout(
        reply_timeout, stream.write_all(response.as_bytes())
    ).await {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            eprintln!("{}[ERROR] Admin reply write failed: {}", ktime_prefix(), e);
            false
        }
        Err(_) => {
            eprintln!("{}[ERROR] Admin reply write timed out", ktime_prefix());
            false
        }
    };
    if audit_ok && reply_ok {
        permit.complete();
    } else {
        permit.fail();
    }
}

/// Only basic monitoring commands are exempt from management
/// login-context authorization. Guard diagnostics expose protected paths.
fn requires_management_login(cmd_name: &str) -> bool {
    !matches!(cmd_name, "STATUS" | "NETLINK_STATUS")
}

async fn handle_admin_connection(
    mut stream: tokio::net::UnixStream,
    nl_tx: &NlWriter,
) -> Option<InternalEvent> {
    let uid = match stream.peer_cred() {
        Ok(cred) => cred.uid(),
        Err(_) => {
            let _ = stream.write_all(b"ERR cannot get peer credential\n").await;
            return None;
        }
    };

    let mut buf = [0u8; 1024];
    let n = match stream.read(&mut buf).await {
        Ok(n) => n,
        Err(_) => return None,
    };
    if n == 0 {
        return None;
    }

    let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();

    let (response, event) = dispatch_admin_command(&stream, uid, &cmd, nl_tx, None).await;
    let _ = stream.write_all(response.as_bytes()).await;
    event
}

/// Shared authorization and dispatch. Return a response and the actual
/// handler event separately, so the tracked path can delegate audit
/// evidence before client I/O. The legacy path keeps its old ordering.
async fn dispatch_admin_command(
    stream: &UnixStream,
    uid: u32,
    cmd: &str,
    nl_tx: &NlWriter,
    info_health: Option<&InfoHealthReceiver>,
) -> (String, Option<InternalEvent>) {
    let cmd_name = cmd.split_whitespace().next().unwrap_or("");

    // Also record diagnostic requests rejected before reaching their handler.
    let diagnostic_login_denied = |reason: &str| {
        if matches!(cmd_name, "GUARD_VERIFY" | "INFO_HEALTH") {
            eprintln!("{}[AUDIT] {cmd_name} uid={} success=false reason={reason}",
                ktime_prefix(), uid);
        }
    };
    let management_peer = if requires_management_login(cmd_name) {
        match PeerProcess::from_socket(stream) {
            Ok(peer) => Some(peer),
            Err(_) => {
                diagnostic_login_denied("peer_identity_unavailable");
                return ("ERR management peer identity unavailable\n".into(), None);
            }
        }
    } else {
        None
    };

    let management_auth = if let Some(peer) = management_peer {
        match ManagementAuthorization::new(peer).await {
            Ok(auth) if auth.uid() == uid => Some(auth),
            Ok(_) => {
                diagnostic_login_denied("peer_uid_mismatch");
                return ("ERR management peer UID mismatch\n".into(), None);
            }
            Err(err) => {
                diagnostic_login_denied("login_context_rejected");
                let response = format!("ERR management login context rejected: {:?}\n", err);

                return (response, None);
            }
        }
    } else {
        None
    };

    // Reject a policy change during initial authorization.
    if let Some(auth) = &management_auth {
        if policy_snapshot().epoch != auth.epoch() {
            diagnostic_login_denied("authorization_epoch_changed");
            return ("ERR management authorization epoch changed\n".into(), None);
        }
    }

    // Netlinkの送信が必要なコマンドには nl_tx を渡す
    match cmd_name {
        "STATUS" => handle_status().await,
        "NETLINK_STATUS" => (handle_netlink_status(), None),
        "INFO_HEALTH" => match management_auth.as_ref() {
            Some(auth) => handle_info_health(cmd, auth, info_health).await,
            None => ("ERR management authorization required\n".into(), None),
        },
        "GUARD_VERIFY" => match management_auth.as_ref() {
            Some(auth) => handle_guard_verify(cmd, auth, nl_tx).await,
            None => ("ERR management authorization required\n".into(), None),
        },
        "LIST" => match management_auth.as_ref() {
            Some(auth) => handle_list(auth).await,
            None => ("ERR management authorization required\n".into(), None),
        },
        "STAGE_INIT" => match management_auth.as_ref() {
            Some(auth) => handle_stage_init(cmd, auth).await,
            None => ("ERR management authorization required\n".into(), None),
        },
        "REGISTER" => match management_auth.as_ref() {
            Some(auth) => handle_register(cmd, auth).await,
            None => ("ERR management authorization required\n".into(), None),
        },
        "TICKET" | "APPROVE" | "DENY" | "START" | "STOP" | "POLICY_UPDATE" | "FLUSH" | "SHUTDOWN" => {
            match management_auth.as_ref() {
                Some(auth) => match cmd_name {
                    "TICKET" => handle_ticket(cmd, auth, nl_tx).await,
                    "APPROVE" => handle_approve(cmd, auth, nl_tx).await,
                    "DENY" => handle_deny(cmd, auth, nl_tx).await,
                    "START" => {
                        handle_mgmt(cmd, MgmtCtlKind::Start, DecisionKind::Start, auth, nl_tx)
                            .await
                    }
                    "STOP" => {
                        handle_mgmt(cmd, MgmtCtlKind::Stop, DecisionKind::Stop, auth, nl_tx).await
                    }
                    "SHUTDOWN" => {
                        handle_mgmt(cmd, MgmtCtlKind::Shutdown, DecisionKind::Shutdown, auth, nl_tx).await
                    }
                    "POLICY_UPDATE" => {
                        handle_mgmt(
                            cmd,
                            MgmtCtlKind::PolicyUpdate,
                            DecisionKind::PolicyUpdate,
                            auth,
                            nl_tx,
                        )
                        .await
                    }
                    "FLUSH" => {
                        handle_mgmt(cmd, MgmtCtlKind::Flush, DecisionKind::Flush, auth, nl_tx)
                            .await
                    }
                    _ => ("ERR unknown signed cmd\n".into(), None),
                },
                None => ("ERR management authorization required\n".into(), None),
            }
        }
        // Read-only undelivered notification management. Mutating actions
        // (RETRY/RESOLVE) have a separate implementation/approval phase.
        "NOTIFY" => match management_auth.as_ref() {
            Some(auth) => match cmd.split_whitespace().nth(1) {
                Some("RETRY" | "RESOLVE") => handle_notify_write(cmd, auth).await,
                _ => handle_notify_read(cmd, auth).await,
            },
            None => ("ERR management authorization required\n".into(), None),
        },

        _ => ("ERR unknown cmd\n".to_string(), None),
    }
}

#[cfg(test)]
mod c5c5b3_admin_shutdown_tests {
    use super::*;
    use crate::netlink::ticket_transition_test_writer;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn event(id: &str) -> InternalEvent {
        InternalEvent::CtlApproved {
            pending_ctl: MgmtPendingCtl {
                kind: MgmtCtlKind::Stop,
                initiator_uid: 1001,
                initiator_user: "test-admin".into(),
                audit_id: id.into(),
                target_hash: String::new(),
                epoch: 37,
                mpa_state: MpaState::default(),
                timeout_minutes: 0,
                shutdown_deadline: None,
            },
        }
    }

    fn is_event(event: InternalEvent, id: &str) -> bool {
        matches!(event, InternalEvent::CtlApproved { pending_ctl } if pending_ctl.audit_id == id)
    }

    fn listener() -> (tempfile::TempDir, PathBuf, UnixListener) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let listener = UnixListener::bind(&path).unwrap();
        (dir, path, listener)
    }

    #[test]
    fn c5c5b3_invalid_reply_timeout_is_rejected() {
        assert!(AdminWorkerLifecycle::new(Duration::ZERO).is_err());
        assert!(AdminWorkerLifecycle::new(Duration::MAX).is_err());
        assert!(AdminWorkerLifecycle::new(TEST_TIMEOUT).is_ok());
    }

    #[tokio::test]
    async fn c5c5b3_idle_reader_wakes_on_close_without_admission() {
        let gate = WorkerGate::new();
        let (mut server, _client) = UnixStream::pair().unwrap();
        let read = admit_admin_command(&mut server, &gate);
        tokio::pin!(read);
        tokio::select! {
            biased;
            _ = &mut read => panic!("idle connection must wait for input"),
            _ = std::future::ready(()) => {}
        }
        gate.close();
        assert!(timeout(TEST_TIMEOUT, read).await.unwrap().is_none());
        assert_eq!(gate.snapshot().admitted, 0);
        assert!(gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_pending_read_cannot_admit_after_close() {
        let gate = WorkerGate::new();
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let read = admit_admin_command(&mut server, &gate);
        tokio::pin!(read);
        tokio::select! {
            biased;
            _ = &mut read => panic!("idle connection must wait for input"),
            _ = std::future::ready(()) => {}
        }
        // Both input and shutdown will be ready on the next poll.
        client.write_all(b"STOP test-signature\n").await.unwrap();
        gate.close();
        assert!(timeout(TEST_TIMEOUT, read).await.unwrap().is_none());
        assert_eq!(gate.snapshot().admitted, 0);
        assert!(gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_eof_before_command_is_not_an_admitted_failure() {
        let gate = WorkerGate::new();
        let (mut server, client) = UnixStream::pair().unwrap();
        drop(client);
        assert!(timeout(TEST_TIMEOUT, admit_admin_command(&mut server, &gate))
            .await.unwrap().is_none());
        gate.close();
        assert_eq!(gate.snapshot().admitted, 0);
        assert!(gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_admitted_command_finishes_after_close() {
        let gate = WorkerGate::new();
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let (audit, mut events) = mpsc::channel(1);
        client.write_all(b"STOP test-signature\n").await.unwrap();
        let (_, cmd, permit) = timeout(TEST_TIMEOUT, admit_admin_command(&mut server, &gate))
            .await.unwrap().unwrap();
        assert_eq!(cmd, "STOP test-signature");
        gate.close();
        assert_eq!(gate.snapshot().in_flight(), 1);
        // Inject the result of a finished management handler, not a real STOP.
        finish_tracked_admin_command(&mut server, &audit, "OK\n".into(),
            Some(event("accepted")), permit, TEST_TIMEOUT).await;
        assert!(is_event(events.try_recv().unwrap(), "accepted"));
        let mut reply = [0_u8; 3];
        timeout(TEST_TIMEOUT, client.read_exact(&mut reply)).await.unwrap().unwrap();
        assert_eq!(&reply, b"OK\n");
        assert!(gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_audit_backpressure_holds_permit_before_reply() {
        let gate = WorkerGate::new();
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let (audit, mut events) = mpsc::channel(1);
        audit.send(event("earlier")).await.unwrap();
        let permit = gate.try_admit().unwrap();
        gate.close();
        let finish = finish_tracked_admin_command(&mut server, &audit, "OK\n".into(),
            Some(event("pending")), permit, TEST_TIMEOUT);
        tokio::pin!(finish);
        tokio::select! {
            biased;
            _ = &mut finish => panic!("audit handoff still blocked"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(gate.snapshot().in_flight(), 1);
        let mut reply = [0_u8; 3];
        tokio::select! {
            biased;
            _ = client.read_exact(&mut reply) => panic!("reply before audit admission"),
            _ = std::future::ready(()) => {}
        }
        assert!(is_event(events.try_recv().unwrap(), "earlier"));
        timeout(TEST_TIMEOUT, finish).await.unwrap();
        assert!(is_event(events.try_recv().unwrap(), "pending"));
        timeout(TEST_TIMEOUT, client.read_exact(&mut reply)).await.unwrap().unwrap();
        assert_eq!(&reply, b"OK\n");
        assert!(gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_audit_failure_preserves_reply_and_marks_failed() {
        let gate = WorkerGate::new();
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let (audit, events) = mpsc::channel(1);
        drop(events);
        let permit = gate.try_admit().unwrap();
        gate.close();
        finish_tracked_admin_command(&mut server, &audit, "OK\n".into(),
            Some(event("missing")), permit, TEST_TIMEOUT).await;
        let mut reply = [0_u8; 3];
        timeout(TEST_TIMEOUT, client.read_exact(&mut reply)).await.unwrap().unwrap();
        assert_eq!(&reply, b"OK\n");
        assert_eq!(gate.snapshot().failed, 1);
        assert!(gate.snapshot().is_drained());
        assert!(!gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_disconnected_client_does_not_lose_event() {
        let gate = WorkerGate::new();
        let (mut server, client) = UnixStream::pair().unwrap();
        let (audit, mut events) = mpsc::channel(1);
        let permit = gate.try_admit().unwrap();
        gate.close();
        drop(client);
        finish_tracked_admin_command(&mut server, &audit, "OK\n".into(),
            Some(event("disconnected")), permit, TEST_TIMEOUT).await;
        assert!(is_event(events.try_recv().unwrap(), "disconnected"));
        assert_eq!(gate.snapshot().failed, 1);
        assert!(!gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_blocked_reply_times_out_after_event_admission() {
        let gate = WorkerGate::new();
        let (mut server, _client) = UnixStream::pair().unwrap();
        // Force a small real socket send buffer; the peer never reads.
        let sndbuf: libc::c_int = 4096;
        let rc = unsafe {
            libc::setsockopt(server.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF,
                (&sndbuf as *const libc::c_int).cast(),
                std::mem::size_of_val(&sndbuf) as libc::socklen_t)
        };
        assert_eq!(rc, 0);
        let (audit, mut events) = mpsc::channel(1);
        let permit = gate.try_admit().unwrap();
        gate.close();
        timeout(TEST_TIMEOUT, finish_tracked_admin_command(
            &mut server, &audit, "X".repeat(1024 * 1024),
            Some(event("blocked")), permit, Duration::from_millis(20)
        )).await.unwrap();
        assert!(is_event(events.try_recv().unwrap(), "blocked"));
        assert_eq!(gate.snapshot().failed, 1);
        assert!(gate.snapshot().is_drained());
        assert!(!gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_policy_rejection_reply_is_not_a_handoff_failure() {
        let gate = WorkerGate::new();
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let (audit, mut events) = mpsc::channel(1);
        let permit = gate.try_admit().unwrap();
        gate.close();
        finish_tracked_admin_command(&mut server, &audit, "ERR not permitted\n".into(),
            None, permit, TEST_TIMEOUT).await;
        let mut reply = vec![0_u8; "ERR not permitted\n".len()];
        timeout(TEST_TIMEOUT, client.read_exact(&mut reply)).await.unwrap().unwrap();
        assert_eq!(reply.as_slice(), b"ERR not permitted\n");
        assert!(matches!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        assert!(gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_listener_joins_idle_and_admitted_connections() {
        let (_dir, path, socket) = listener();
        let gate = WorkerGate::new();
        let listener_gate = gate.clone();
        let handler_gate = gate.clone();
        let (admitted_tx, mut admitted_rx) = mpsc::channel(1);
        let (started_tx, mut started_rx) = mpsc::channel(2);
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let handler_release = release.clone();
        let task = tokio::spawn(async move {
            run_tracked_admin_listener(socket, &listener_gate, move |mut stream| {
                let gate = handler_gate.clone();
                let admitted = admitted_tx.clone();
                let started = started_tx.clone();
                let release = handler_release.clone();
                async move {
                    started.send(()).await.unwrap();
                    if let Some((_uid, _cmd, permit)) = admit_admin_command(&mut stream, &gate).await {
                        admitted.send(()).await.unwrap();
                        release.notified().await;
                        permit.complete(); // mock command completion
                    }
                }
            }).await
        });
        let mut active = UnixStream::connect(&path).await.unwrap();
        active.write_all(b"STATUS\n").await.unwrap();
        timeout(TEST_TIMEOUT, admitted_rx.recv()).await.unwrap().unwrap();
        let mut idle = UnixStream::connect(&path).await.unwrap();
        for _ in 0..2 {
            timeout(TEST_TIMEOUT, started_rx.recv()).await.unwrap().unwrap();
        }
        gate.close();
        let mut buf = [0_u8; 1];
        assert_eq!(timeout(TEST_TIMEOUT, idle.read(&mut buf)).await.unwrap().unwrap(), 0);
        assert_eq!(gate.snapshot().in_flight(), 1);
        assert!(!task.is_finished());
        release.notify_one();
        let report = timeout(TEST_TIMEOUT, task).await.unwrap().unwrap();
        assert_eq!(report.commands.completed, 1);
        assert_eq!(report.task_join_failures, 0);
        assert!(report.is_clean());
        assert_eq!(timeout(TEST_TIMEOUT, active.read(&mut buf)).await.unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn c5c5b3_panicking_child_cannot_report_clean_listener_exit() {
        let (_dir, path, socket) = listener();
        let gate = WorkerGate::new();
        let listener_gate = gate.clone();
        let handler_gate = gate.clone();
        let (admitted_tx, admitted_rx) = oneshot::channel();
        let mut admitted_tx = Some(admitted_tx);
        let task = tokio::spawn(async move {
            run_tracked_admin_listener(socket, &listener_gate, move |mut stream| {
                let gate = handler_gate.clone();
                let signal = admitted_tx.take().unwrap();
                async move {
                    let (_, _, _permit) = admit_admin_command(&mut stream, &gate).await.unwrap();
                    let _ = signal.send(());
                    panic!("test Admin child panic");
                }
            }).await
        });
        let mut client = UnixStream::connect(&path).await.unwrap();
        client.write_all(b"STATUS\n").await.unwrap();
        timeout(TEST_TIMEOUT, admitted_rx).await.unwrap().unwrap();
        gate.close();
        let report = timeout(TEST_TIMEOUT, task).await.unwrap().unwrap();
        assert_eq!(report.task_join_failures, 1);
        assert_eq!(report.commands.abandoned, 1);
        assert!(report.commands.is_drained());
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b3_tracked_listener_dispatches_real_netlink_status() {
        let (_dir, path, socket) = listener();
        let lifecycle = AdminWorkerLifecycle::new(TEST_TIMEOUT).unwrap();
        let control = lifecycle.control();
        let (audit, mut events) = mpsc::channel(1);
        let (writer, mut responses) = ticket_transition_test_writer(37);
        let task = tokio::spawn(lifecycle.run(socket, audit, writer));
        let mut client = UnixStream::connect(&path).await.unwrap();
        client.write_all(b"NETLINK_STATUS\n").await.unwrap();
        let mut reply = String::new();
        timeout(TEST_TIMEOUT, client.read_to_string(&mut reply)).await.unwrap().unwrap();
        let json: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert!(json.get("buffer_usage_pct").is_some());
        assert!(json.get("drops").is_some());
        control.close();
        let report = timeout(TEST_TIMEOUT, task).await.unwrap().unwrap();
        assert_eq!(report.commands.completed, 1);
        assert!(report.is_clean());
        assert_eq!(control.snapshot(), report.commands);
        assert!(events.try_recv().is_err());
        assert!(responses.try_recv().is_err());
    }
}

// --- Privileged staging initialization (no MPA; policy-update authorization) ---

const STAGE_REVIEW_GROUP: &str = "teal-review";

fn parse_stage_init(cmd: &str) -> Result<bool, &'static str> {
    match cmd {
        "STAGE_INIT" => Ok(false),
        "STAGE_INIT FORCE" => Ok(true),
        _ => Err("usage: STAGE_INIT [FORCE]"),
    }
}

fn authorize_stage_init(
    uid: u32,
    control: Option<&CompiledMgmtControl>,
) -> Result<(), &'static str> {
    let control = control.ok_or("POLICY_UPDATE control is not configured")?;
    if !control.initiator_uids.contains(&uid) {
        return Err("STAGE_INIT not permitted for this UID");
    }
    // Deliberately do not evaluate control.mpa here. That policy applies to
    // activation (POLICY_UPDATE), not to preparation (STAGE_INIT).
    Ok(())
}

async fn handle_stage_init(
    cmd: &str,
    auth: &ManagementAuthorization,
) -> (String, Option<InternalEvent>) {
    let uid = auth.uid();
    let force = match parse_stage_init(cmd) {
        Ok(force) => force,
        Err(err) => return (format!("ERR {err}\n"), None),
    };
    // Take the lifecycle lock so that STAGE_INIT cannot race the policy
    // directory switch or creation of a pending POLICY_UPDATE request.
    let _lifecycle = MGMT_EXEC_LOCK.lock().await;
    if app_state().lock().await.authorized_shutdown.is_some() {
        return ("ERR SHUTDOWN already authorized\n".into(), None);
    }
    let mgmt = management();
    if let Err(reason) = authorize_stage_init(uid, mgmt.controls.policy_update.as_ref()) {
        return (format!("ERR {reason}\n"), None);
    }
    if MGMT_APPROVAL_EXECUTING.load(Ordering::Acquire) {
        return ("ERR management finalization in progress\n".into(), None);
    }
    let epoch = auth.epoch();
    {
        let state = app_state().lock().await;
        if let Err(err) = auth.revalidate_locked(&state) {
            return (format!("ERR management authorization: {err:?}\n"), None);
        }
        if state.slow.pending_ctl.is_some() {
            return (
                "ERR management command pending; stage-init refused\n".into(),
                None,
            );
        }
    }
    // Acquire the potentially blocking flock before the final authorization.
    let stage_lock = match tokio::task::spawn_blocking(staging_exclusive_lock).await {
        Ok(Ok(lock)) => lock,
        Ok(Err(err)) => return (format!("ERR STAGE_INIT: {err}\n"), None),
        Err(err) => return (format!("ERR STAGE_INIT lock worker: {err}\n"), None),
    };
    let result = match after_revalidation(auth.revalidate(), move || {
        tokio::task::spawn_blocking(move || prepare_staging_directory(uid, force, stage_lock))
    })
    .await
    {
        Ok(result) => result,
        Err(err) => return (format!("ERR management authorization: {err:?}\n"), None),
    };
    let reply = match result {
        Ok(Ok(count)) if policy_snapshot().epoch == epoch => {
            eprintln!(
                "{}[AUDIT] STAGE_INIT uid={uid} force={force} files={count}",
                ktime_prefix()
            );
            format!("OK staged {count} files\n")
        }
        Ok(Ok(_)) => "ERR policy epoch changed during STAGE_INIT\n".into(),
        Ok(Err(e)) => {
            eprintln!(
                "{}[AUDIT] STAGE_INIT denied uid={uid} reason={e}",
                ktime_prefix()
            );
            format!("ERR STAGE_INIT: {e}\n")
        }
        Err(e) => format!("ERR STAGE_INIT worker: {e}\n"),
    };
    (reply, None)
}

/// Linux flock(2) accepts an O_RDONLY descriptor with LOCK_EX. The same lock
/// inode is used by diff (LOCK_SH) and by this privileged staging operation.
fn staging_exclusive_lock() -> Result<File, String> {
    let meta = fs::symlink_metadata(crate::bundle::STAGE_LOCK_PATH)
        .map_err(|e| format!("stat staging lock: {e}"))?;
    if !meta.file_type().is_file() || meta.uid() != 0 {
        return Err("unsafe staging lock (must be a root-owned regular file)".into());
    }
    if (meta.mode() & 0o7777) != 0o644 || meta.nlink() != 1 {
        return Err("unsafe staging lock permissions/link count".into());
    }
    let lock = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(crate::bundle::STAGE_LOCK_PATH)
        .map_err(|e| format!("open staging lock: {e}"))?;
    let opened = lock
        .metadata()
        .map_err(|e| format!("fstat staging lock: {e}"))?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err("staging lock inode changed during open".into());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!("lock staging: {}", std::io::Error::last_os_error()));
    }
    Ok(lock)
}

fn group_id(name: &str) -> Result<u32, String> {
    let name = CString::new(name).map_err(|e| e.to_string())?;
    let ptr = unsafe { libc::getgrnam(name.as_ptr()) };
    if ptr.is_null() {
        return Err("required review group does not exist".into());
    }
    Ok(unsafe { (*ptr).gr_gid })
}

fn set_owner(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    if unsafe { libc::chown(cpath.as_ptr(), uid, gid) } != 0 {
        return Err(format!(
            "chown {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn set_acl(path: &Path, args: &[String]) -> Result<(), String> {
    let status = Command::new("/usr/bin/setfacl")
        .args(args)
        .arg("--")
        .arg(path)
        .status()
        .map_err(|e| format!("setfacl {}: {e}", path.display()))?;
    if !status.success() {
        return Err(format!("setfacl {} exited {status}", path.display()));
    }
    Ok(())
}

/// Reject non-regular objects. Never follow symlinks in either policy tree.
fn copy_policy_tree(src: &Path, dst: &Path, root: bool) -> Result<usize, String> {
    let mut count = 0;
    for entry in fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let label = name.to_string_lossy();
        if label.starts_with('.') || (root && label == "new") {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let kind = fs::symlink_metadata(&from)
            .map_err(|e| e.to_string())?
            .file_type();
        if kind.is_dir() {
            fs::create_dir(&to).map_err(|e| format!("mkdir {}: {e}", to.display()))?;
            count += copy_policy_tree(&from, &to, false)?;
        } else if kind.is_file() {
            fs::copy(&from, &to).map_err(|e| format!("copy {}: {e}", from.display()))?;
            count += 1;
        } else {
            return Err(format!(
                "refusing symlink/special policy entry {}",
                from.display()
            ));
        }
    }
    Ok(count)
}

fn walk_regular_tree<F>(dir: &Path, visitor: &mut F) -> Result<(), String>
where
    F: FnMut(&Path, bool) -> Result<(), String>,
{
    let kind = fs::symlink_metadata(dir)
        .map_err(|e| e.to_string())?
        .file_type();
    if !kind.is_dir() {
        return Err(format!("not a directory: {}", dir.display()));
    }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let kind = fs::symlink_metadata(&path)
            .map_err(|e| e.to_string())?
            .file_type();
        if kind.is_dir() {
            walk_regular_tree(&path, visitor)?;
        } else if kind.is_file() {
            visitor(&path, false)?;
        } else {
            return Err(format!("unsafe policy entry: {}", path.display()));
        }
    }
    visitor(dir, true)
}

fn configure_editable_stage(dir: &Path, editor_uid: u32) -> Result<(), String> {
    let review_gid = group_id(STAGE_REVIEW_GROUP)?;
    walk_regular_tree(dir, &mut |path, is_dir| {
        set_owner(path, editor_uid, review_gid)?;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if is_dir { 0o2750 } else { 0o640 }),
        )
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;

        // --set replaces inherited ACL entries. An explicit mask avoids
        // setfacl's automatic mask recalculation reintroducing execute bits.
        // The default ACL applies to newly created children, not to this dir.
        let acl = if is_dir {
            format!(
                "u::rwx,g::r-x,g:{STAGE_REVIEW_GROUP}:r-x,m::r-x,o::---,\
                 d:u::rwx,d:g::r-x,d:g:{STAGE_REVIEW_GROUP}:r-x,d:m::r-x,d:o::---"
            )
        } else {
            format!("u::rw-,g::r--,g:{STAGE_REVIEW_GROUP}:r--,m::r--,o::---")
        };
        set_acl(path, &["--set".into(), acl])?;
        Ok(())
    })
}

/// After rename, /etc/teal.d must NEVER remain owned by the editor.
/// Preserve read-only access for the reviewer group and policy_update initiators.
fn secure_active_tree(dir: &Path, editor_uid: u32, active_gid: u32) -> Result<(), String> {
    let mailer_config = dir.join("mailer.json");

    // Resolve the service account only when its configuration exists.
    let has_mailer_config = match fs::symlink_metadata(&mailer_config) {
        Ok(meta) if meta.is_file() => true,
        Ok(_) => {
            return Err("unsafe mailer.json entry".into());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(format!("stat {}: {e}", mailer_config.display()));
        }
    };

    walk_regular_tree(dir, &mut |path, is_dir| {
        set_owner(path, 0, active_gid)?;

        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if is_dir { 0o750 } else { 0o640 }),
        )
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;

        // Replace inherited ACLs with the canonical active ACL.
        let mut acl = if is_dir {
            format!(
                "u::rwx,u:{editor_uid}:r-x,g::r-x,\
                 g:{STAGE_REVIEW_GROUP}:r-x,m::r-x,o::---,\
                 d:u::rwx,d:u:{editor_uid}:r-x,d:g::r-x,\
                 d:g:{STAGE_REVIEW_GROUP}:r-x,d:m::r-x,d:o::---"
            )
        } else {
            format!(
                "u::rw-,u:{editor_uid}:r--,g::r--,\
                 g:{STAGE_REVIEW_GROUP}:r--,m::r--,o::---"
            )
        };

        // Grant the mailer only the access required to read
        // its own configuration in the active policy tree.
        if has_mailer_config {
            if is_dir && path == dir {
                acl.push_str(",u:teal-mailer:--x");
            } else if !is_dir && path == mailer_config.as_path() {
                acl.push_str(",u:teal-mailer:r--");
            }
        }

        set_acl(path, &["--set".into(), acl])?;

        Ok(())
    })
}

fn prepare_staging_directory(uid: u32, force: bool, _stage_lock: File) -> Result<usize, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("teald must run as root".into());
    }
    let base = Path::new(DEFAULT_TEAL_DIR);
    let stage = Path::new(STAGE_TEAL_DIR);
    let base_meta = fs::symlink_metadata(base).map_err(|e| e.to_string())?;
    if !base_meta.is_dir() || base_meta.uid() != 0 || (base_meta.mode() & 0o022) != 0 {
        return Err("unsafe active policy directory ownership/mode".into());
    }
    let previous = match fs::symlink_metadata(stage) {
        Ok(meta) if meta.is_dir() => Some(meta),
        Ok(_) => return Err("staging path is not a directory".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    if let Some(_) = previous {
        if !force
            && fs::read_dir(stage)
                .map_err(|e| e.to_string())?
                .next()
                .is_some()
        {
            return Err("staging already contains files (use --force)".into());
        }
    }
    let tmp = base.join(format!(".stage-init-{}", Uuid::new_v4()));
    fs::create_dir(&tmp).map_err(|e| format!("create temp staging: {e}"))?;
    let build = (|| {
        let count = copy_policy_tree(base, &tmp, true)?;
        configure_editable_stage(&tmp, uid)?;
        Ok::<_, String>(count)
    })();
    let count = match build {
        Ok(count) => count,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    let old = base.join(format!(".stage-old-{}", Uuid::new_v4()));
    if previous.is_some() {
        if let Err(e) = fs::rename(stage, &old) {
            let _ = fs::remove_dir_all(&tmp);
            return Err(format!("move old staging: {e}"));
        }
    }
    if let Err(e) = fs::rename(&tmp, stage) {
        if previous.is_some() && fs::rename(&old, stage).is_err() {
            eprintln!("[CRITICAL] STAGE_INIT rollback failed; stopping teald");
            std::process::exit(1);
        }
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("activate staging: {e}"));
    }
    if previous.is_some() {
        // Failed cleanup does not damage the newly installed staging tree.
        if let Err(e) = fs::remove_dir_all(old) {
            eprintln!("[WARN] STAGE_INIT old staging cleanup: {e}");
        }
    }
    Ok(count)
}

#[cfg(test)]
mod stage_init_tests {
    use super::*;
    #[test]
    fn stage_init_parser_is_strict() {
        assert_eq!(parse_stage_init("STAGE_INIT"), Ok(false));
        assert_eq!(parse_stage_init("STAGE_INIT FORCE"), Ok(true));
        for bad in [
            "STAGE_INIT force",
            "STAGE_INIT FORCE EXTRA",
            "STAGE_INIT ",
            "STAGE_INIT\nFORCE",
        ] {
            assert!(parse_stage_init(bad).is_err());
        }
    }
    #[test]
    fn stage_init_reuses_initiator_roles_not_mpa() {
        let mut ctl = CompiledMgmtControl {
            description: None,
            initiator_uids: HashSet::from([1003]),
            mpa: CompiledMgmtMpa::Enabled(CompiledMgmtMpaEnabled {
                threshold: 1,
                approver_roles: HashSet::from(["security_officer".into()]),
                timeout_minutes: 30,
            }),
        };
        assert!(authorize_stage_init(1003, Some(&ctl)).is_ok());
        assert!(authorize_stage_init(1000, Some(&ctl)).is_err());
        assert!(authorize_stage_init(0, Some(&ctl)).is_err());
        assert!(authorize_stage_init(1003, None).is_err());
        ctl.mpa = CompiledMgmtMpa::Disabled;
        assert!(authorize_stage_init(1003, Some(&ctl)).is_ok());
    }
    #[test]
    fn copy_policy_tree_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        let input = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        fs::write(input.path().join("policy.json"), "{}").unwrap();
        assert_eq!(
            copy_policy_tree(input.path(), output.path(), true).unwrap(),
            1
        );
        symlink("/etc/passwd", input.path().join("bad.json")).unwrap();
        assert!(copy_policy_tree(input.path(), output.path(), true).is_err());
    }
}

// --- Read-only notification administration ---

const NOTIFY_LIST_DEFAULT_LIMIT: usize = 50;
const NOTIFY_LIST_MAX_LIMIT: usize = 100;

#[derive(Debug, PartialEq, Eq)]
enum NotifyReadCommand {
    List { offset: usize, limit: usize },
    Show { id: String },
}

fn parse_notify_read(cmd: &str) -> Result<NotifyReadCommand, &'static str> {
    let mut args = cmd.split_whitespace();
    if args.next() != Some("NOTIFY") {
        return Err("expected NOTIFY");
    }
    match args.next() {
        Some("LIST") => {
            let offset = match args.next() {
                Some(v) => v.parse::<usize>().map_err(|_| "invalid offset")?,
                None => 0,
            };
            let limit = match args.next() {
                Some(v) => v.parse::<usize>().map_err(|_| "invalid limit")?,
                None => NOTIFY_LIST_DEFAULT_LIMIT,
            };
            if args.next().is_some() || limit == 0 || limit > NOTIFY_LIST_MAX_LIMIT {
                return Err("usage: NOTIFY LIST [offset] [limit] (limit 1..=100)");
            }
            Ok(NotifyReadCommand::List { offset, limit })
        }
        Some("SHOW") => {
            let id = args.next().ok_or("usage: NOTIFY SHOW <notification-id>")?;
            if args.next().is_some()
                || id.len() > 512
                || id.is_empty()
                || id.chars().any(char::is_control)
            {
                return Err("usage: NOTIFY SHOW <notification-id>");
            }
            Ok(NotifyReadCommand::Show { id: id.to_owned() })
        }
        _ => Err("usage: NOTIFY LIST [offset] [limit] | NOTIFY SHOW <notification-id>"),
    }
}

/// No implicit root bypass: the roles compiler already expanded the configured
/// initiator_roles into UIDs. Until the NOTIFY MPA execution path is added,
/// enabled MPA must fail closed for every NOTIFY subcommand.
fn authorize_notify_read(
    control: Option<&CompiledMgmtControl>,
    uid: u32,
) -> Result<(), &'static str> {
    let control = control.ok_or("NOTIFY control is not configured")?;
    if !control.initiator_uids.contains(&uid) {
        return Err("NOTIFY not permitted for this UID");
    }
    if !matches!(&control.mpa, CompiledMgmtMpa::Disabled) {
        return Err("NOTIFY MPA is enabled but this command has no approval flow");
    }
    Ok(())
}

async fn handle_notify_read(
    cmd: &str,
    auth: &ManagementAuthorization,
) -> (String, Option<InternalEvent>) {
    let uid = auth.uid();
    let _lifecycle = MGMT_EXEC_LOCK.lock().await;
    let mgmt = management();
    if let Err(reason) = authorize_notify_read(mgmt.controls.notify.as_ref(), uid) {
        eprintln!(
            "{}[AUDIT] NOTIFY denied uid={} reason={reason}",
            ktime_prefix(),
            uid
        );
        return (format!("ERR {reason}\n"), None);
    }
    let request = match parse_notify_read(cmd) {
        Ok(request) => request,
        Err(reason) => return (format!("ERR {reason}\n"), None),
    };
    let Some(store) = crate::notification::admin_recovery_store() else {
        return (
            "ERR notification recovery store is unavailable\n".into(),
            None,
        );
    };
    let operation = match &request {
        NotifyReadCommand::List { .. } => "LIST",
        NotifyReadCommand::Show { .. } => "SHOW",
    };
    if let Err(err) = auth.revalidate().await {
        return (format!("ERR management authorization: {err:?}\n"), None);
    }
    let response =
        match tokio::task::spawn_blocking(move || render_notify_read(&store, request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => format!("ERR notification storage: {error}\n"),
            Err(error) => format!("ERR notification read worker: {error}\n"),
        };
    // Do not disclose the result if the session was revoked during the read.
    if let Err(err) = auth.revalidate().await {
        return (format!("ERR management authorization: {err:?}\n"), None);
    }
    eprintln!(
        "{}[AUDIT] NOTIFY {} uid={} success={}",
        ktime_prefix(),
        operation,
        uid,
        !response.starts_with("ERR "),
    );
    (response, None)
}

/// Runs on Tokio's blocking pool, never in the kernel decision/audit path.
fn render_notify_read(
    store: &crate::notification::recovery::RecoveryStore,
    request: NotifyReadCommand,
) -> std::io::Result<String> {
    use teal_notify_protocol::NotificationPayload;

    match request {
        NotifyReadCommand::List { offset, limit } => {
            let mut records = store.list_undelivered()?;
            records.sort_unstable_by(|a, b| {
                b.stored_at_ms.cmp(&a.stored_at_ms).then_with(|| {
                    a.job
                        .request
                        .notification_id
                        .cmp(&b.job.request.notification_id)
                })
            });
            let total = records.len();
            let page: Vec<_> = records
                .iter()
                .skip(offset)
                .take(limit)
                .map(|record| {
                    serde_json::json!({
                        "notification_id": record.job.request.notification_id,
                        "kind": match &record.job.request.payload {
                            NotificationPayload::Ai(_) => "ai",
                            NotificationPayload::Deny(_) => "deny",
                        },
                        "attempts": record.job.attempts,
                        "first_attempt_ms": record.job.first_attempt_ms,
                        "last_attempt_ms": record.job.last_attempt_ms,
                        "delivery_uncertain": record.job.delivery_uncertain,
                        "reason": record.reason,
                        "stored_at_ms": record.stored_at_ms,
                    })
                })
                .collect();
            let output = serde_json::json!({
                "status": "ok",
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": offset.saturating_add(page.len()) < total,
                "records": page,
            });
            Ok(format!("{output}\n"))
        }
        NotifyReadCommand::Show { id } => {
            let record = store.get_undelivered(&id)?.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "notification ID not found")
            })?;
            let output = serde_json::json!({ "status": "ok", "record": record });
            Ok(format!("{output}\n"))
        }
    }
}

/// Writing commands use the same UID authorization as LIST/SHOW. No implicit
/// root exception; if the policy enables MPA, the mutation is denied until a
/// signed approval path is explicitly implemented (never silently bypass MPA).
#[derive(Debug, PartialEq, Eq)]
enum NotifyWriteCommand {
    Retry(String),
    Resolve(String),
}

fn parse_notify_write(cmd: &str) -> Result<NotifyWriteCommand, &'static str> {
    let mut parts = cmd.split_whitespace();
    if parts.next() != Some("NOTIFY") {
        return Err("expected NOTIFY");
    }
    let op = parts
        .next()
        .ok_or("usage: NOTIFY RETRY|RESOLVE <notification-id>")?;
    let id = parts.next().ok_or("missing notification ID")?;
    if parts.next().is_some()
        || id.is_empty()
        || id.len() > 512
        || id.chars().any(char::is_whitespace)
        || id.chars().any(char::is_control)
    {
        return Err("invalid notification ID or extra arguments");
    }
    match op {
        "RETRY" => Ok(NotifyWriteCommand::Retry(id.to_owned())),
        "RESOLVE" => Ok(NotifyWriteCommand::Resolve(id.to_owned())),
        _ => Err("usage: NOTIFY RETRY|RESOLVE <notification-id>"),
    }
}

async fn handle_notify_write(
    cmd: &str,
    auth: &ManagementAuthorization,
) -> (String, Option<InternalEvent>) {
    let uid = auth.uid();
    let _lifecycle = MGMT_EXEC_LOCK.lock().await;
    let mgmt = management();
    if let Err(reason) = authorize_notify_read(mgmt.controls.notify.as_ref(), uid) {
        eprintln!(
            "{}[AUDIT] NOTIFY mutation denied uid={uid} reason={reason}",
            ktime_prefix()
        );
        return (format!("ERR {reason}\n"), None);
    }
    let operation = match parse_notify_write(cmd) {
        Ok(op) => op,
        Err(reason) => return (format!("ERR {reason}\n"), None),
    };
    let Some(store) = crate::notification::admin_recovery_store() else {
        return (
            "ERR notification recovery store is unavailable\n".into(),
            None,
        );
    };
    let response = match operation {
        NotifyWriteCommand::Resolve(id) => {
            let id_to_commit = id.clone();
            let result = match after_revalidation(auth.revalidate(), move || {
                tokio::task::spawn_blocking(move || store.mark_resolved(&id_to_commit, uid))
            })
            .await
            {
                Ok(result) => result,
                Err(err) => return (format!("ERR management authorization: {err:?}\n"), None),
            };
            match result {
                Ok(Ok(())) => {
                    eprintln!(
                        "{}[AUDIT] NOTIFY RESOLVE uid={} id={:?} success=true",
                        ktime_prefix(),
                        uid,
                        id
                    );
                    serde_json::json!({"status":"ok","operation":"resolve","notification_id":id})
                        .to_string()
                        + "\n"
                }
                Ok(Err(error)) => {
                    eprintln!(
                        "{}[AUDIT] NOTIFY RESOLVE uid={} id={:?} success=false error={error}",
                        ktime_prefix(),
                        uid,
                        id
                    );
                    format!("ERR NOTIFY resolve: {error}\n")
                }
                Err(error) => format!("ERR NOTIFY resolve worker: {error}\n"),
            }
        }
        NotifyWriteCommand::Retry(id) => {
            let Some(config) = crate::notification::admin_retry_config() else {
                return (
                    "ERR notification retry configuration is unavailable\n".into(),
                    None,
                );
            };
            let result = match after_revalidation(auth.revalidate(), || {
                crate::notification::admin_mutation::retry(store, config, id.clone(), uid)
            })
            .await
            {
                Ok(result) => result,
                Err(err) => return (format!("ERR management authorization: {err:?}\n"), None),
            };
            match result {
                Ok(outcome) => {
                    eprintln!(
                        "{}[AUDIT] NOTIFY RETRY uid={} id={:?} accepted={} attempts={} uncertain={} reason={:?}",
                        ktime_prefix(), uid, id, outcome.accepted, outcome.attempts,
                        outcome.delivery_uncertain, outcome.reason,
                    );
                    serde_json::json!({
                        "status": if outcome.accepted { "ok" } else { "undelivered" },
                        "operation":"retry", "notification_id":id,
                        "accepted_by_smtp":outcome.accepted,
                        "attempts":outcome.attempts,
                        "delivery_uncertain":outcome.delivery_uncertain,
                        "reason":outcome.reason,
                    })
                    .to_string()
                        + "\n"
                }
                Err(error) => {
                    eprintln!(
                        "{}[AUDIT] NOTIFY RETRY uid={} id={:?} success=false error={error}",
                        ktime_prefix(),
                        uid,
                        id
                    );
                    format!("ERR NOTIFY retry: {error}\n")
                }
            }
        }
    };
    (response, None)
}

#[cfg(test)]
mod notify_read_tests {
    use super::*;
    use crate::notification::{
        config::NotificationTransportConfig,
        recovery::{PendingNotification, RecoveryStore},
    };
    use teal_notify_protocol::{
        AiNotification, NotificationPayload, NotificationRequest, PROTOCOL_VERSION,
    };

    #[test]
    fn notify_command_parser_limits_list_and_rejects_writes() {
        assert_eq!(
            parse_notify_read("NOTIFY LIST").unwrap(),
            NotifyReadCommand::List {
                offset: 0,
                limit: 50
            }
        );
        assert_eq!(
            parse_notify_read("NOTIFY LIST 20 100").unwrap(),
            NotifyReadCommand::List {
                offset: 20,
                limit: 100
            }
        );
        assert!(parse_notify_read("NOTIFY LIST 0 101").is_err());
        assert!(parse_notify_read("NOTIFY LIST 0 0").is_err());
        assert!(parse_notify_read("NOTIFY LIST 0 1 extra").is_err());
        assert!(parse_notify_read("NOTIFY SHOW X Y").is_err());
        assert!(parse_notify_read("NOTIFY RETRY X").is_err());
        assert_eq!(
            parse_notify_read("NOTIFY SHOW X-001").unwrap(),
            NotifyReadCommand::Show { id: "X-001".into() }
        );
    }

    #[test]
    fn notify_role_and_mpa_checks_fail_closed() {
        assert!(authorize_notify_read(None, 0).is_err());
        let mut control = CompiledMgmtControl {
            description: None,
            initiator_uids: HashSet::from([1001]),
            mpa: CompiledMgmtMpa::Disabled,
        };
        assert!(authorize_notify_read(Some(&control), 0).is_err());
        assert!(authorize_notify_read(Some(&control), 1001).is_ok());
        control.mpa = CompiledMgmtMpa::Enabled(CompiledMgmtMpaEnabled {
            threshold: 1,
            approver_roles: HashSet::from(["security".into()]),
            timeout_minutes: 30,
        });
        assert!(authorize_notify_read(Some(&control), 1001).is_err());
    }

    fn job(id: &str) -> PendingNotification {
        PendingNotification::fresh(NotificationRequest {
            version: PROTOCOL_VERSION,
            notification_id: id.to_owned(),
            recipients: vec![],
            payload: NotificationPayload::Ai(AiNotification {
                hostname: "test".into(),
                confidence: 0.97,
                reason: "test".into(),
                related_event_ids: vec![],
                program: "/bin/true".into(),
                action: "EXEC".into(),
                target: "/bin/true".into(),
            }),
        })
    }

    #[test]
    fn list_is_paginated_and_show_is_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NotificationTransportConfig::default();
        config.recovery_path = dir.path().join("recovery");
        let store = RecoveryStore::open(&config).unwrap();
        store
            .store_undelivered(job("N-1"), "SMTP_PERMANENT".into())
            .unwrap();
        store
            .store_undelivered(job("N-2"), "RETRY_EXHAUSTED".into())
            .unwrap();
        let list = render_notify_read(
            &store,
            NotifyReadCommand::List {
                offset: 0,
                limit: 1,
            },
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&list).unwrap();
        assert_eq!(parsed["total"], 2);
        assert_eq!(parsed["records"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["has_more"], true);
        let show =
            render_notify_read(&store, NotifyReadCommand::Show { id: "N-1".into() }).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&show).unwrap();
        assert_eq!(parsed["record"]["job"]["request"]["notification_id"], "N-1");
        assert_eq!(store.list_undelivered().unwrap().len(), 2);
        assert!(render_notify_read(
            &store,
            NotifyReadCommand::Show {
                id: "MISSING".into()
            }
        )
        .is_err());
    }
}

// --- 各コマンドの入り口 ---

/// ログストーム（バッファ高負荷）と判定する Netlink 受信バッファ使用率のしきい値 (%)
const LOG_STORM_BUFFER_USAGE_THRESHOLD_PCT: f64 = 50.0;

/// 前回の測定時の累積ドロップ数を保持する静的変数
static PREV_DROPS: AtomicU64 = AtomicU64::new(0);

/// ドロップ数の差分（増加量）を計算し、静的変数を最新値に更新する
fn record_drops_and_calc_delta(current_drops: u64) -> u64 {
    let prev = PREV_DROPS.swap(current_drops, Ordering::Relaxed);
    current_drops.saturating_sub(prev)
}

async fn handle_status() -> (String, Option<InternalEvent>) {
    let (is_flushed, pending_len) = {
        let st = app_state().lock().await;
        (st.is_flushed, st.slow.pending_requests.len())
    };

    let (buffer_usage_pct, drops) = get_netlink_socket_metrics();

    // ★ ドロップ差分の計算（NETLINK_STATUS 側で更新済みなら 0 になる）
    let drops_delta = record_drops_and_calc_delta(drops);

    // バッファ使用率超過、または直近サンプリング以降に新規ドロップがあればストームと判定
    let is_storming = buffer_usage_pct > LOG_STORM_BUFFER_USAGE_THRESHOLD_PCT || drops_delta > 0;

    let status_obj = TealStatus {
        status: "ok".to_string(),
        is_enforce: is_enforce(),
        is_flushed,
        current_epoch: policy_snapshot().epoch,
        netlink: NetlinkStatus {
            buffer_usage_pct,
            drops,
            recv_rate_per_sec: 0,
        },
        queues: QueueStatus {
            decision_channel_len: 0,
            audit_channel_len: 0,
            pending_requests_len: pending_len,
        },
        is_storming,
    };

    match serde_json::to_string_pretty(&status_obj) {
        Ok(json) => (format!("{}\n", json), None),
        Err(e) => (format!("ERR failed to serialize status: {}\n", e), None),
    }
}

/// Check only immutable committed kernel Guard metadata. This is not an
/// active-entry dump: the expected entries are reconstructed from the current
/// policy and authenticated by the kernel's canonical SHA-256 commitment.
///
/// A mismatch MUST NOT be presented as an authoritative Guard listing.
fn guard_verify_status(
    status: &GuardStatus,
    expected_epoch: u32,
    expected_sha256: &[u8; 32],
) -> Result<(), String> {
    if expected_epoch == 0
        || status.guard_state != 1
        || status.staged
        || status.guard_epoch != expected_epoch
        || status.current_epoch != expected_epoch
        || status.last_epoch != expected_epoch
        || status.active_sha256.as_ref() != Some(expected_sha256)
    {
        return Err(format!(
            "Guard mismatch: expected_epoch={expected_epoch}, expected_sha256={}, kernel={status:?}",
            hex::encode(expected_sha256)
        ));
    }
    Ok(())
}

fn guard_operation_names(op_mask: u32) -> Vec<&'static str> {
    const OPERATIONS: [(u32, &str); 9] = [
        (1, "READ"),
        (2, "WRITE"),
        (4, "EXECUTE"),
        (8, "DELETE"),
        (16, "UNLINK"),
        (32, "RENAME"),
        (64, "CHMOD"),
        (128, "CHOWN"),
        (256, "CONNECT"),
    ];
    OPERATIONS
        .iter()
        .filter_map(|(bit, name)| (op_mask & bit != 0).then_some(*name))
        .collect()
}

/// The read-only diagnostic has its own explicitly configured role set.
/// Root is not a diagnostic principal, even if a malformed compiled control
/// includes UID 0. No approval flow exists for this operation.
fn authorize_guard_verify(
    control: Option<&CompiledMgmtControl>,
    uid: u32,
) -> Result<(), &'static str> {
    let control = control.ok_or("GUARD_VERIFY control is not configured")?;
    if uid == 0 || !control.initiator_uids.contains(&uid) {
        return Err("GUARD_VERIFY not permitted for this UID");
    }
    if !matches!(&control.mpa, CompiledMgmtMpa::Disabled) {
        return Err("GUARD_VERIFY MPA must be disabled");
    }
    Ok(())
}

/// INFO_HEALTH shares the existing explicit diagnostic role set, not the
/// public STATUS permission. It never obtains a Netlink writer or invokes MPA.
fn authorize_info_health(
    control: Option<&CompiledMgmtControl>,
    uid: u32,
) -> Result<(), String> {
    authorize_guard_verify(control, uid)
        .map_err(|reason| format!("INFO_HEALTH requires GUARD_VERIFY diagnostic permission: {reason}"))
}

async fn handle_info_health(
    cmd: &str,
    auth: &ManagementAuthorization,
    receiver: Option<&InfoHealthReceiver>,
) -> (String, Option<InternalEvent>) {
    let result = async {
        if cmd != "INFO_HEALTH" {
            return Err("usage: INFO_HEALTH".to_string());
        }
        // Same lifecycle lock and login revalidation as GUARD_VERIFY.
        // No network query and no wait for the sampling producer.
        let _lifecycle = tokio::time::timeout(Duration::from_secs(5), MGMT_EXEC_LOCK.lock())
            .await.map_err(|_| "INFO_HEALTH lifecycle busy".to_string())?;
        auth.revalidate().await.map_err(|e| format!("management authorization: {e:?}"))?;
        let mgmt = management();
        authorize_info_health(mgmt.controls.guard_verify.as_ref(), auth.uid())?;
        let current_epoch = policy_snapshot().epoch;
        if current_epoch == 0 || current_epoch != auth.epoch() {
            return Err("INFO_HEALTH authorization epoch changed".into());
        }
        let receiver = receiver.ok_or("INFO_HEALTH sampling interface unavailable")?;
        // Clone the Arc, not a watch borrow. Never retain the channel lock
        // during JSON generation, authorization or client I/O.
        let view = std::sync::Arc::clone(&*receiver.borrow());
        view.render(Instant::now(), current_epoch)
            .map(|json| format!("{json}\n"))
            .map_err(|e| format!("INFO_HEALTH report encoding: {e}"))
    }.await;
    eprintln!(
        "{}[AUDIT] INFO_HEALTH uid={} sid={} epoch={} success={}",
        ktime_prefix(), auth.uid(), auth.identity().audit_session_id, auth.epoch(), result.is_ok()
    );
    match result {
        Ok(json) => (json, None),
        Err(reason) => (format!("ERR {reason}\n"), None),
    }
}

async fn handle_guard_verify(
    cmd: &str,
    auth: &ManagementAuthorization,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    let result = guard_verify_authorized(cmd, auth, nl_tx).await;
    eprintln!(
        "{}[AUDIT] GUARD_VERIFY uid={} sid={} epoch={} success={}",
        ktime_prefix(), auth.uid(), auth.identity().audit_session_id, auth.epoch(), result.is_ok()
    );
    match result {
        Ok(json) => (json, None),
        Err(reason) => (format!("ERR {reason}\n"), None),
    }
}

async fn guard_verify_authorized(
    cmd: &str,
    auth: &ManagementAuthorization,
    nl_tx: &NlWriter,
) -> Result<String, String> {
    if cmd != "GUARD_VERIFY" {
        return Err("usage: GUARD_VERIFY".into());
    }

    // Serialize with lifecycle operations and management snapshot publication.
    // Do not hold AppState across the Netlink round-trip. Bound the wait so a
    // diagnostic cannot hold the lifecycle lock indefinitely on a full queue.
    let _lifecycle = tokio::time::timeout(
        std::time::Duration::from_secs(5), MGMT_EXEC_LOCK.lock()
    ).await.map_err(|_| "GUARD_VERIFY lifecycle busy".to_string())?;
    auth.revalidate().await.map_err(|e| format!("management authorization: {e:?}"))?;
    let mgmt = management();
    authorize_guard_verify(mgmt.controls.guard_verify.as_ref(), auth.uid())?;
    let before = policy_snapshot();
    let expected_epoch = before.epoch;
    if expected_epoch == 0 || expected_epoch != auth.epoch() {
        return Err("GUARD_VERIFY authorization epoch changed".into());
    }
    let manifest = compile_guard_manifest(&before.bundle)
        .map_err(|e| format!("Guard manifest compilation: {e:#}"))?;
    let kernel_result = tokio::time::timeout(
        std::time::Duration::from_secs(6), nl_tx.guard_status()
    ).await;
    // Revalidate after the asynchronous request, even on error, before
    // disclosing kernel diagnostics or the protected path list.
    auth.revalidate().await.map_err(|e| format!("management authorization: {e:?}"))?;
    let kernel = kernel_result
        .map_err(|_| "GUARD_STATUS timed out".to_string())?
        .map_err(|e| format!("GUARD_STATUS: {e:#}"))?;
    guard_verify_status(&kernel, expected_epoch, &manifest.sha256)?;

    let entries: Vec<_> = manifest
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let obj = match entry.object_type {
                GuardObjectType::Path => "PATH",
                GuardObjectType::Any => "ANY",
            };
            let matcher = match entry.match_type {
                GuardMatchType::Exact => "EXACT",
                GuardMatchType::Prefix => "PREFIX",
                GuardMatchType::All => "ALL",
            };
            let path_hex = entry.path.as_ref().map(hex::encode);
            let path_utf8 = entry
                .path
                .as_ref()
                .and_then(|bytes| std::str::from_utf8(bytes).ok());
            serde_json::json!({
                "index": index,
                "op_mask": entry.op_mask,
                "operations": guard_operation_names(entry.op_mask),
                "object_type": obj,
                "object_type_id": entry.object_type as u8,
                "match_type": matcher,
                "match_type_id": entry.match_type as u8,
                "target_mask": entry.target_mask,
                "path": path_utf8,
                "path_hex": path_hex,
            })
        })
        .collect();

    let json = serde_json::json!({
        "status": "ok",
        "verified": true,
        "verification_method": "kernel GUARD_STATUS digest == compiled canonical Guard SHA-256",
        "source_of_entries": "teald compiled policy snapshot, verified by kernel digest (NOT a kernel entry dump)",
        "policy_epoch": expected_epoch,
        "kernel": {
            "current_epoch": kernel.current_epoch,
            "last_epoch": kernel.last_epoch,
            "guard_epoch": kernel.guard_epoch,
            "guard_state": "READY",
            "guard_state_id": kernel.guard_state,
            "runtime_mode": kernel.runtime_mode,
            "daemon_ready": kernel.daemon_ready,
            "staged": kernel.staged,
            "active_sha256": hex::encode(kernel.active_sha256.unwrap()),
        },
        "manifest": {
            "sha256": hex::encode(manifest.sha256),
            "expected_entry_count": manifest.entries.len(),
            "total_bytes": manifest.total_bytes,
            "entries": entries,
        },
    });
    // A logout or peer identity change during rendering must also deny disclosure.
    auth.revalidate().await.map_err(|e| format!("management authorization: {e:?}"))?;
    Ok(format!("{json}\n"))
}

#[cfg(test)]
mod guard_verify_status_tests {
    use super::*;

    fn ready(epoch: u32, digest: [u8; 32]) -> GuardStatus {
        GuardStatus {
            current_epoch: epoch,
            last_epoch: epoch,
            guard_epoch: epoch,
            guard_state: 1,
            daemon_ready: true,
            runtime_mode: Some(0),
            active_sha256: Some(digest),
            staged: false,
            staged_tx_id: None,
            base_epoch: None,
            next_epoch: None,
            expected_count: None,
            received_count: None,
            total_bytes: None,
            sha256: None,
        }
    }

    #[test]
    fn c5c5f1c_shutdown_requires_ready_audit_guard() {
        let digest = [7; 32];
        let mut status = ready(42, digest);
        assert!(verify_shutdown_guard(&status, 42, &digest).is_ok());
        status.runtime_mode = Some(1);
        assert!(verify_shutdown_guard(&status, 42, &digest).is_err());
        status.runtime_mode = Some(0);
        status.daemon_ready = false;
        assert!(verify_shutdown_guard(&status, 42, &digest).is_err());
        status.daemon_ready = true;
        assert!(verify_shutdown_guard(&status, 43, &digest).is_err());
        assert!(verify_shutdown_guard(&status, 42, &[8; 32]).is_err());
        status.staged = true;
        assert!(verify_shutdown_guard(&status, 42, &digest).is_err());
    }

    #[test]
    fn c3a2_guard_verify_requires_explicit_non_root_role_and_no_mpa() {
        let mut control = CompiledMgmtControl {
            description: None,
            initiator_uids: HashSet::from([0, 1001, 1002]),
            mpa: CompiledMgmtMpa::Disabled,
        };
        assert!(authorize_guard_verify(None, 1001).is_err());
        assert!(authorize_info_health(None, 1001).is_err());
        assert!(authorize_info_health(Some(&control), 0).is_err());
        assert!(authorize_info_health(Some(&control), 1003).is_err());
        assert!(authorize_info_health(Some(&control), 1001).is_ok());
        assert!(authorize_info_health(Some(&control), 1002).is_ok());
        assert!(authorize_guard_verify(Some(&control), 0).is_err());
        assert!(authorize_guard_verify(Some(&control), 1003).is_err());
        assert!(authorize_guard_verify(Some(&control), 1001).is_ok());
        assert!(authorize_guard_verify(Some(&control), 1002).is_ok());
        control.mpa = CompiledMgmtMpa::Enabled(CompiledMgmtMpaEnabled {
            threshold: 1,
            approver_roles: HashSet::from(["security".into()]),
            timeout_minutes: 30,
        });
        assert!(authorize_guard_verify(Some(&control), 1001).is_err());
        assert!(authorize_info_health(Some(&control), 1001).is_err());
    }

    #[test]
    fn rejects_uninitialized_staged_epoch_drift_and_digest_drift() {
        let digest = [0x5a; 32];
        let ok = ready(7, digest);
        assert!(guard_verify_status(&ok, 7, &digest).is_ok());
        assert!(guard_verify_status(&ok, 0, &digest).is_err());
        let mut bad = ok.clone();
        bad.guard_state = 0;
        assert!(guard_verify_status(&bad, 7, &digest).is_err());
        bad = ok.clone();
        bad.staged = true;
        assert!(guard_verify_status(&bad, 7, &digest).is_err());
        bad = ok.clone();
        bad.guard_epoch = 6;
        assert!(guard_verify_status(&bad, 7, &digest).is_err());
        bad = ok.clone();
        bad.current_epoch = 0;
        assert!(guard_verify_status(&bad, 7, &digest).is_err());
        bad = ok.clone();
        bad.last_epoch = 6;
        assert!(guard_verify_status(&bad, 7, &digest).is_err());
        bad = ok.clone();
        bad.active_sha256 = None;
        assert!(guard_verify_status(&bad, 7, &digest).is_err());
        bad = ok.clone();
        bad.active_sha256 = Some([0x22; 32]);
        assert!(guard_verify_status(&bad, 7, &digest).is_err());
    }

    #[test]
    fn canonical_operation_labels() {
        assert_eq!(guard_operation_names(1 | 32), vec!["READ", "RENAME"]);
        assert_eq!(guard_operation_names(256), vec!["CONNECT"]);
        assert!(guard_operation_names(0).is_empty());
    }
}

/// ログストーム時でも app_state() のロックを取得せずに即座に Netlink の健康状態を返す
fn handle_netlink_status() -> String {
    let (buffer_usage_pct, drops) = get_netlink_socket_metrics();

    // ★ ポーリング中にも PREV_DROPS を最新値へ進める
    let _drops_delta = record_drops_and_calc_delta(drops);

    let netlink_obj = NetlinkStatus {
        buffer_usage_pct,
        drops,
        recv_rate_per_sec: 0,
    };

    match serde_json::to_string(&netlink_obj) {
        Ok(json) => format!("{}\n", json),
        Err(e) => format!("ERR failed to serialize netlink status: {}\n", e),
    }
}

async fn handle_list(auth: &ManagementAuthorization) -> (String, Option<InternalEvent>) {
    // 1. ロックを取得し、必要なデータだけを「スナップショット」として手元にコピーする
    let (drafts, pending_ctl, pending_requests, shutdown) = {
        // Lock order: lifecycle, then AppState.
        let _lifecycle = MGMT_EXEC_LOCK.lock().await;
        let mut lock = app_state().lock().await;
        if let Err(err) = auth.revalidate_locked(&lock) {
            return (format!("ERR management authorization: {err:?}\n"), None);
        }
        discard_expired_shutdown_locked(&mut lock, Instant::now());

        // 空判定（早期リターン）
        if lock.fast.drafts.is_empty()
            && lock.slow.pending_requests.is_empty()
            && lock.slow.pending_ctl.is_none()
            && lock.authorized_shutdown.is_none()
        {
            return ("No pending requests.\n".to_string(), None); // ここでロック自動解除
        }

        // 必要なデータをクローン
        (
            lock.fast.drafts.clone(),
            lock.slow.pending_ctl.clone(),
            lock.slow.pending_requests.clone(),
            lock.authorized_shutdown.clone(),
        )
    }; // スコープを抜けてここで即座にロック解除！

    // -------------------------------------------------------------
    // これ以降はロックを持っていないため、どれだけ時間がかかっても安全！
    // -------------------------------------------------------------

    let mut s = String::new();
    if let Some(request) = shutdown {
        s.push_str(&format!("SHUTDOWN AUTHORIZED | audit_id: {} | epoch: {} | UID: {} | approver: {} | age_sec: {}\n",
            request.audit_id, request.epoch, request.initiator_uid, request.final_approver_uid,
            request.authorized_at.elapsed().as_secs()));
    }


    // クローンしたデータを使って、安全に文字列を生成する
    for (id, draft) in &drafts {
        s.push_str(&format!("DRAFT ID: {} | Rule-ID: {} | Status: {} | MPA: {}/{} | Roles: {:?} | ttl_sec: {} | max_uses = {}\n",
            id, draft.rule_id, draft.mpa_state.is_fulfilled(), draft.mpa_state.approvals.len(), draft.mpa_state.threshold, draft.mpa_state.required_roles, draft.ttl_sec, draft.max_uses,
        ));
    }

    // 集約された pending_ctl のハンドリング (kindに応じて表示ラベルを切り替え)
    if let Some(ctl) = &pending_ctl {
        let label = match ctl.kind {
            MgmtCtlKind::Start => "START",
            MgmtCtlKind::Stop => "STOP",
            MgmtCtlKind::Shutdown => "SHUTDOWN",
            MgmtCtlKind::PolicyUpdate => "POLICY_UPDATE",
            MgmtCtlKind::Flush => "FLUSH",
        };

        s.push_str(&format!(
            "ID: {} | audit_id: {} | target_hash: {} | UID: {} | Status: {} | MPA: {}/{} | Roles: {:?} | timeout_minutes: {}\n",
            label,
            ctl.audit_id,
            if ctl.kind == MgmtCtlKind::PolicyUpdate { ctl.target_hash.as_str() } else { "-" },
            ctl.initiator_uid,
            ctl.mpa_state.is_fulfilled(),
            ctl.mpa_state.approvals.len(),
            ctl.mpa_state.threshold,
            ctl.mpa_state.required_roles,
            ctl.timeout_minutes,
        ));
    }

    for (id, entry) in &pending_requests {
        s.push_str(&format!(
            "ID: {} | PID: {} | Target: {} | Status: {} | Reason: {} | MPA: {}/{} | Roles: {:?}\n",
            id,
            entry.subject.pid,
            entry.object.path,
            entry.mpa_state.is_fulfilled(),
            entry.reason,
            entry.mpa_state.approvals.len(),
            entry.mpa_state.threshold,
            entry.mpa_state.required_roles,
        ));
    }

    (s, None)
}

async fn handle_register(
    cmd: &str,
    auth: &ManagementAuthorization,
) -> (String, Option<InternalEvent>) {
    let uid = auth.uid();
    let mut it = cmd.split_whitespace();
    let head = it.next().unwrap_or("");
    if head != "REGISTER" {
        return ("ERR bad cmd head (expected REGISTER)\n".to_string(), None);
    }

    let hex = it.next();
    if hex.is_none() || it.next().is_some() {
        return ("Usage: REGISTER <hex_pubkey>\n".to_string(), None);
    }

    let hex = hex.unwrap().trim().to_string();
    let is_hex = !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
    if !is_hex {
        return ("Invalid pubkey (expected hex)\n".to_string(), None);
    }

    {
        // Lock order: lifecycle, then AppState.
        let _lifecycle = MGMT_EXEC_LOCK.lock().await;
        let mut lock = app_state().lock().await;
        if let Err(err) = register_key_locked(uid, hex.clone(), &mut lock, |state| {
            auth.revalidate_locked(state)
                .map_err(|err| format!("management authorization: {err:?}"))
        }) {
            return (format!("ERR {err}\n"), None);
        }
    }
    eprintln!(
        "{}[INFO] Admin REGISTER uid={} pubkey={}",
        ktime_prefix(),
        uid,
        hex
    );
    ("OK\n".to_string(), None)
}

fn register_key_locked(
    uid: u32,
    key: String,
    state: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> Result<(), String> {
    revalidate(state)?;
    if state.authorized_shutdown.is_some() {
        return Err("SHUTDOWN already authorized".into());
    }
    state.slow.registered_keys.insert(uid, key);
    Ok(())
}

async fn handle_ticket(
    cmd: &str,
    auth: &ManagementAuthorization,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    if nl_tx.ticket_transition_active() {
        return (
            "ERR policy epoch transition in progress\n".to_string(),
            None,
        );
    }
    handle_signed_decision(cmd, DecisionKind::Ticket, auth, Some(nl_tx)).await
}

async fn handle_approve(
    cmd: &str,
    auth: &ManagementAuthorization,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    handle_signed_decision(cmd, DecisionKind::Approve, auth, Some(nl_tx)).await
}

async fn handle_deny(
    cmd: &str,
    auth: &ManagementAuthorization,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    handle_signed_decision(cmd, DecisionKind::Deny, auth, Some(nl_tx)).await
}

/// 管理操作コマンド（START/STOP等）の受付共通ハンドラ
async fn handle_mgmt(
    cmd: &str,
    ctl_kind: MgmtCtlKind,
    decision_kind: DecisionKind,
    auth: &ManagementAuthorization,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    eprintln!(
        "{}[INFO] {}: user={}",
        ktime_prefix(),
        ctl_kind.as_str(),
        resolve_account(auth.uid()).await
    );
    handle_signed_decision(cmd, decision_kind, auth, Some(nl_tx)).await
}

// --- 署名検証とメイン制御 ---
async fn handle_signed_decision(
    cmd: &str,
    kind: DecisionKind,
    auth: &ManagementAuthorization,
    nl_tx: Option<&NlWriter>,
) -> (String, Option<InternalEvent>) {
    let uid = auth.uid();
    let mut args = match parse_args(cmd, kind, uid) {
        Ok(a) => a,
        Err(err_msg) => return (err_msg, None),
    };

    let verified_key = match fetch_pubkey_and_verify(uid, kind, &args).await {
        Ok(key) => key,
        Err(err_msg) => return (err_msg, None),
    };

    args.account = resolve_account(uid).await;

    apply_decision(kind, args, auth, &verified_key, nl_tx).await
}

fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_args(cmd: &str, kind: DecisionKind, uid: u32) -> Result<SignedCmdArgs, String> {
    let mut it = cmd.split_whitespace();

    let head = it.next().unwrap_or("");
    if head != kind.as_str() {
        return Err(format!("ERR bad cmd head (expected {})\n", kind.as_str()));
    }

    let id = match kind {
        DecisionKind::Approve
        | DecisionKind::Deny
        | DecisionKind::Ticket
        | DecisionKind::PolicyUpdate => it.next().ok_or("ERR missing id\n")?.to_string(),
        _ => String::new(),
    };

    let is_mgmt_decision =
        matches!(kind, DecisionKind::Approve | DecisionKind::Deny) && is_mgmt_id(&id);

    let audit_id = if is_mgmt_decision {
        Some(it.next().ok_or("ERR missing audit_id\n")?.to_string())
    } else {
        None
    };

    if is_mgmt_decision && id.eq_ignore_ascii_case("SHUTDOWN") {
        if id != "SHUTDOWN" {
            return Err("ERR SHUTDOWN management id must be canonical\n".into());
        }
        let value = audit_id.as_deref().ok_or("ERR missing audit_id")?;
        if Uuid::parse_str(value).map(|uuid| uuid.to_string()).ok().as_deref() != Some(value) {
            return Err("ERR invalid SHUTDOWN audit_id\n".into());
        }
    }

    let is_policy_approval =
        matches!(kind, DecisionKind::Approve) && id.eq_ignore_ascii_case("POLICY_UPDATE");
    let staged_hash = if is_policy_approval {
        let hash = it.next().ok_or("ERR missing staged_hash\n")?;
        if !is_valid_sha256_hex(hash) {
            return Err(
                "ERR invalid staged_hash: expected 64 lowercase hex characters\n".to_string(),
            );
        }
        Some(hash.to_owned())
    } else {
        None
    };

    let sig_hex = it.next().ok_or("ERR missing signature\n")?.to_string();

    if it.next().is_some() {
        return Err("ERR too many args\n".to_string());
    }

    Ok(SignedCmdArgs {
        id,
        uid,
        account: String::new(),
        sig_hex,
        audit_id,
        staged_hash,
    })
}

async fn fetch_public_key(uid: u32, kind: DecisionKind) -> Result<String, String> {
    // 1. まず一瞬だけロックを取り、鍵があるかどうかだけを確認（クローン）する
    let key_opt = {
        let st = app_state().lock().await;
        st.slow.registered_keys.get(&uid).cloned()
    }; // スコープを抜けて確実にロック解除！

    // 2. ロックを持たない安全な状態で分岐処理
    match key_opt {
        Some(k) => Ok(k),
        None => {
            // エラー時：ロックを持っていないので、どれだけ時間がかかってもデーモンは止まらない

            // 非同期でユーザー名を安全に解決
            let username = resolve_account(uid).await;

            // ロックなしで安全にログ出力
            eprintln!(
                "{}[WARN] {} user={} not registered",
                ktime_prefix(),
                kind.as_str(),
                username
            );

            Err("ERR user not registered\n".to_string())
        }
    }
}

fn decision_message(kind: DecisionKind, args: &SignedCmdArgs) -> Result<String, String> {
    if matches!(kind, DecisionKind::Approve | DecisionKind::Deny) && is_mgmt_id(&args.id) {
        let audit_id = args.audit_id.as_deref().ok_or("Missing audit_id")?;

        if matches!(kind, DecisionKind::Approve) && args.id.eq_ignore_ascii_case("POLICY_UPDATE") {
            let hash = args.staged_hash.as_deref().ok_or("Missing staged_hash")?;
            if !is_valid_sha256_hex(hash) {
                return Err("Invalid staged_hash".to_string());
            }
            Ok(format!(
                "{}:{}:{}:{}",
                kind.as_str(),
                args.id,
                audit_id,
                hash
            ))
        } else {
            Ok(format!("{}:{}:{}", kind.as_str(), args.id, audit_id))
        }
    } else {
        Ok(format!("{}:{}", kind.as_str(), args.id))
    }
}

fn verify_request(
    pubkey_hex: &str,
    kind: DecisionKind,
    args: &SignedCmdArgs,
) -> Result<(), String> {
    let message = decision_message(kind, args)?;

    verify_signature_message(pubkey_hex, message.as_bytes(), &args.sig_hex).map_err(|e| {
        eprintln!(
            "{}[WARN] {} verify failed: ID={} uid={} err={}",
            ktime_prefix(),
            kind.as_str(),
            args.id,
            args.uid,
            e
        );
        "ERR invalid signature\n".to_string()
    })?;

    Ok(())
}

fn verify_signature_message(pubkey_hex: &str, msg: &[u8], sig_hex: &str) -> Result<(), String> {
    let pub_bytes =
        hex::decode(pubkey_hex).map_err(|_| "Invalid public key hex format".to_string())?;
    let pubkey = PublicKey::from_bytes(&pub_bytes)
        .map_err(|e| format!("Invalid public key bytes: {:?}", e))?;
    let sig_bytes = hex::decode(sig_hex).map_err(|_| "Invalid signature hex format".to_string())?;
    let signature = Signature::from_bytes(&sig_bytes)
        .map_err(|e| format!("Invalid signature bytes: {:?}", e))?;

    match signature.verify(true, msg, TEAL_DST, &[], &pubkey, true) {
        BLST_ERROR::BLST_SUCCESS => Ok(()),
        _ => Err("Invalid BLS signature verification failed".to_string()),
    }
}

async fn fetch_pubkey_and_verify(
    uid: u32,
    kind: DecisionKind,
    args: &SignedCmdArgs,
) -> Result<String, String> {
    let pubkey_hex = fetch_public_key(uid, kind).await?;
    verify_request(&pubkey_hex, kind, args)?;
    Ok(pubkey_hex)
}

const TEAL_DST: &[u8] = b"TEAL_SYSTEM_V1_MPA_SIG";

// --- 分岐と適用 ---
async fn apply_decision(
    kind: DecisionKind,
    args: SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
    nl_tx: Option<&NlWriter>,
) -> (String, Option<InternalEvent>) {
    match kind {
        DecisionKind::Approve => process_approval(args, auth, verified_key, nl_tx.unwrap()).await,
        DecisionKind::Deny => process_deny(args, auth, verified_key, nl_tx.unwrap()).await,
        DecisionKind::Ticket => process_ticket(&args.id, auth, verified_key, nl_tx.unwrap()).await,

        DecisionKind::Start => {
            check_initiator_and_handle(MgmtCtlKind::Start, auth, verified_key, "", nl_tx.unwrap())
                .await
        }
        DecisionKind::Stop => {
            check_initiator_and_handle(MgmtCtlKind::Stop, auth, verified_key, "", nl_tx.unwrap())
                .await
        }
        DecisionKind::Shutdown => {
            check_initiator_and_handle(MgmtCtlKind::Shutdown, auth, verified_key, "", nl_tx.unwrap())
                .await
        }
        DecisionKind::Flush => {
            check_initiator_and_handle(MgmtCtlKind::Flush, auth, verified_key, "", nl_tx.unwrap())
                .await
        }
        DecisionKind::PolicyUpdate => {
            check_initiator_and_handle(
                MgmtCtlKind::PolicyUpdate,
                auth,
                verified_key,
                &args.id,
                nl_tx.unwrap(),
            )
            .await
        }
    }
}

// Prevent new pending management requests during an MPA finalization.
static MGMT_APPROVAL_EXECUTING: AtomicBool = AtomicBool::new(false);

struct MgmtApprovalExecution;
impl Drop for MgmtApprovalExecution {
    fn drop(&mut self) {
        MGMT_APPROVAL_EXECUTING.store(false, Ordering::Release);
    }
}

/// Caller holds MGMT_EXEC_LOCK and AppState, in that order.
fn revalidate_signed_locked(
    auth: &ManagementAuthorization,
    verified_key: &str,
    state: &AppState,
) -> Result<(), String> {
    auth.revalidate_locked(state)
        .map_err(|err| format!("management authorization: {err:?}"))?;

    validate_registered_key(auth.uid(), verified_key, &state.slow.registered_keys)
}

/// Confirm that the registered key still matches
/// the key used for signature verification.
fn validate_registered_key(
    uid: u32,
    verified_key: &str,
    registered_keys: &HashMap<u32, String>,
) -> Result<(), String> {
    if registered_keys.get(&uid).map(String::as_str) != Some(verified_key) {
        return Err("registered public key changed during authorization".into());
    }

    Ok(())
}

enum ApprovalResult {
    Pending,
    CtlReady(Box<MgmtPendingCtl>),
    DraftReady,
    EntryReady,
}

async fn process_approval(
    args: SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    let lifecycle = MGMT_EXEC_LOCK.lock().await;
    if app_state().lock().await.authorized_shutdown.is_some() {
        return ("ERR SHUTDOWN already authorized\n".into(), None);
    }
    let result = match record_approval(&args, auth, verified_key).await {
        Ok(result) => result,
        Err(e) => return (format!("ERR {}\n", e), None),
    };

    let event = match result {
        ApprovalResult::Pending => {
            return ("PENDING\n".to_string(), None);
        }

        ApprovalResult::CtlReady(pending_ctl) => {
            let _execution = MgmtApprovalExecution;
            // The lifecycle executor acquires this lock itself.
            drop(lifecycle);
            let authorization = LifecycleAuthorization { auth, verified_key };
            let result = finalize_ctl_approval(*pending_ctl.clone(), &authorization, nl_tx).await;
            if let Err(ref error) = result {
                eprintln!(
                    "{}[AUDIT] management finalization FAILED kind={} audit_id={} target_hash={} error={}",
                    ktime_prefix(), pending_ctl.kind.as_str(), pending_ctl.audit_id,
                    pending_ctl.target_hash, error,
                );
            }
            result
        }

        ApprovalResult::DraftReady => finalize_draft_approval(&args.id, auth, verified_key).await,

        ApprovalResult::EntryReady => {
            finalize_entry_approval(&args, auth, verified_key, nl_tx).await
        }
    };

    match event {
        Ok(event) => ("OK\n".to_string(), Some(event)),
        Err(e) => (format!("ERR {}\n", e), None),
    }
}

async fn process_approve_entry(
    args: &SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
) -> Result<bool, String> {
    let mut st = app_state().lock().await;
    approve_entry_locked(args, &mut st, |state| {
        revalidate_signed_locked(auth, verified_key, state)
    })
}

fn approve_entry_locked(
    args: &SignedCmdArgs,
    st: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> Result<bool, String> {
    let id_num = args
        .id
        .parse::<u64>()
        .map_err(|_| "ERR invalid pending id".to_string())?;
    revalidate(st)?;

    let pending = st
        .slow
        .pending_requests
        .get_mut(&id_num)
        .ok_or_else(|| "ERR no such pending id".to_string())?;

    check_fully_approved(args, &mut pending.mpa_state, pending.policy_epoch)
}

async fn process_approve_draft(
    args: &SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
) -> Result<bool, String> {
    let mut st = app_state().lock().await;
    approve_draft_locked(args, &mut st, |state| {
        revalidate_signed_locked(auth, verified_key, state)
    })
}

fn approve_draft_locked(
    args: &SignedCmdArgs,
    st: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> Result<bool, String> {
    revalidate(st)?;

    let pending = st
        .fast
        .drafts
        .get_mut(&args.id)
        .ok_or("ERR no such pending ticket")?;

    let expected_epoch = pending.epoch;

    if policy_snapshot().epoch != expected_epoch {
        return Err("Policy epoch changed".to_string());
    }

    check_fully_approved(args, &mut pending.mpa_state, expected_epoch)
}

fn validate_management_approval_hash(
    pending: &MgmtPendingCtl,
    args: &SignedCmdArgs,
) -> Result<(), String> {
    if pending.kind == MgmtCtlKind::PolicyUpdate {
        if args.staged_hash.as_deref() != Some(pending.target_hash.as_str()) {
            return Err("POLICY_UPDATE staged_hash does not match pending target_hash".to_string());
        }
    } else if args.staged_hash.is_some() {
        return Err("staged_hash is only valid for POLICY_UPDATE".to_string());
    }
    Ok(())
}

async fn process_approve_ctl(
    args: &SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
) -> Result<Option<MgmtPendingCtl>, String> {
    let mut st = app_state().lock().await;
    approve_ctl_locked(args, &mut st, |state| {
        revalidate_signed_locked(auth, verified_key, state)
    })
}

fn approve_ctl_locked(
    args: &SignedCmdArgs,
    st: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> Result<Option<MgmtPendingCtl>, String> {
    revalidate(st)?;

    let pending = st
        .slow
        .pending_ctl
        .as_mut()
        .ok_or("ERR no pending management command")?;

    if !args.id.eq_ignore_ascii_case(pending.kind.as_str()) {
        return Err("Management command mismatch".to_string());
    }

    if args.audit_id.as_deref() != Some(pending.audit_id.as_str()) {
        return Err("Management audit_id mismatch".to_string());
    }

    // Reject mismatched hashes before recording an approval signature.
    validate_management_approval_hash(pending, args)?;

    if pending.kind == MgmtCtlKind::Shutdown {
        validate_shutdown_vote(pending, args.uid, get_daemon_mode(), policy_snapshot().epoch, Instant::now())?;
        if pending.mpa_state.approvals.contains_key(&args.uid) {
            return Err("duplicate SHUTDOWN approval".into());
        }
    }

    if MGMT_APPROVAL_EXECUTING.load(Ordering::Acquire) {
        return Err("management approval finalization already in progress".into());
    }
    let fulfilled = check_fully_approved(args, &mut pending.mpa_state, pending.epoch)?;

    if !fulfilled {
        return Ok(None);
    }

    // Reserve the execution slot while the AppState mutex is held.
    if MGMT_APPROVAL_EXECUTING.swap(true, Ordering::AcqRel) {
        return Err("management approval finalization already in progress".to_string());
    }
    Ok(st.slow.pending_ctl.take())
}

/// 管理コマンドの最終決裁共通関数
async fn finalize_ctl_approval(
    mut pending_ctl: MgmtPendingCtl,
    authorization: &LifecycleAuthorization<'_>,
    nl_tx: &NlWriter,
) -> Result<InternalEvent, String> {
    // epoch整合性
    if pending_ctl.epoch != policy_snapshot().epoch {
        return Err("Policy epoch changed".to_string());
    }

    // MPA成立確認
    if !pending_ctl.mpa_state.is_fulfilled() {
        return Err("MPA requirements are not fulfilled".to_string());
    }

    if pending_ctl.kind == MgmtCtlKind::Shutdown {
        validate_shutdown_vote(&pending_ctl, authorization.auth.uid(), get_daemon_mode(),
            policy_snapshot().epoch, Instant::now())?;
    }

    // BLS署名集約（AppState Mutex外）
    pending_ctl = tokio::task::spawn_blocking(move || {
        pending_ctl.mpa_state.try_aggregate_for_epoch(pending_ctl.epoch)?;
        Ok::<_, String>(pending_ctl)
    })
    .await
    .map_err(|e| format!("Aggregation task failed: {}", e))??;

    if pending_ctl.kind == MgmtCtlKind::Shutdown {
        finalize_shutdown_request(&pending_ctl, authorization, nl_tx).await?;
        return Ok(InternalEvent::CtlApproved { pending_ctl });
    }

    // 管理コマンド実行
    // epochはexecute_mgmt_ctl_core()でロック取得後に再確認
    execute_mgmt_ctl_core(
        pending_ctl.kind.clone(),
        &pending_ctl.target_hash,
        pending_ctl.epoch,
        authorization,
        nl_tx,
    )
    .await?;

    Ok(InternalEvent::CtlApproved { pending_ctl })
}

/// No STOP, mode change, worker cancellation or exit is performed here.
async fn finalize_shutdown_request(
    pending: &MgmtPendingCtl,
    authorization: &LifecycleAuthorization<'_>,
    nl_tx: &NlWriter,
) -> Result<(), String> {
    // MPA finalization slot is held by the caller. Serialize the final
    // authorization against START/STOP/FLUSH/POLICY_UPDATE and key updates.
    let _lifecycle = MGMT_EXEC_LOCK.lock().await;
    let snapshot = policy_snapshot();
    if snapshot.epoch != pending.epoch || authorization.auth.epoch() != pending.epoch {
        return Err("SHUTDOWN authorization epoch changed".into());
    }
    let manifest = compile_guard_manifest(&snapshot.bundle)
        .map_err(|e| format!("SHUTDOWN Guard compilation: {e:#}"))?;
    // Never hold AppState over a Netlink wait.
    let kernel = tokio::time::timeout(Duration::from_secs(6), nl_tx.guard_status())
        .await.map_err(|_| "SHUTDOWN GUARD_STATUS timed out".to_string())?
        .map_err(|e| format!("SHUTDOWN GUARD_STATUS: {e:#}"))?;
    verify_shutdown_guard(&kernel, pending.epoch, &manifest.sha256)?;
    let mgmt = management();
    let control = mgmt.controls.shutdown.as_ref().ok_or("SHUTDOWN control missing")?;
    let mut state = app_state().lock().await;
    // Revalidate after the last await. The current policy and registered
    // keys are protected by the lifecycle lock.
    let current = policy_snapshot();
    for (&uid, approval) in &pending.mpa_state.approvals {
        let roles = current.bundle.roles.assignments.uid_roles.get(&uid)
            .ok_or("SHUTDOWN approver no longer has a role")?;
        if !approval.roles.iter().all(|role| roles.contains(role)) {
            return Err("SHUTDOWN approver role changed".into());
        }
    }
    if nl_tx.ticket_transition_active() {
        return Err("SHUTDOWN kernel transition in progress".into());
    }
    commit_shutdown_request_locked(
        &mut state, pending, authorization.auth.uid(), control,
        current.epoch, get_daemon_mode(),
        Instant::now(),
        |state| authorization.revalidate_locked(state),
    )?;
    crate::shutdown::wake_authorized_shutdown();
    Ok(())
}

fn verify_shutdown_guard(
    kernel: &GuardStatus, epoch: u32, digest: &[u8; 32],
) -> Result<(), String> {
    guard_verify_status(kernel, epoch, digest)?;
    if !kernel.daemon_ready || kernel.runtime_mode != Some(0) {
        return Err("SHUTDOWN requires kernel AUDIT and READY".into());
    }
    Ok(())
}

/// The only publication point. An accepted request cannot be replaced.
/// Callers must hold MGMT_EXEC_LOCK and AppState. No await after validation.
fn commit_shutdown_request_locked(
    state: &mut AppState,
    pending: &MgmtPendingCtl,
    final_uid: u32,
    control: &CompiledMgmtControl,
    epoch: u32,
    mode: DaemonMode,
    now: Instant,
    revalidate: impl Fn(&AppState) -> Result<(), String>,
) -> Result<(), String> {
    revalidate(state)?;
    if state.authorized_shutdown.is_some() || state.shutdown_selection.is_some()
        || state.slow.pending_ctl.is_some() {
        return Err("SHUTDOWN request slot unavailable".into());
    }
    if pending.kind != MgmtCtlKind::Shutdown
        || Uuid::parse_str(&pending.audit_id).is_err()
        || !pending.target_hash.is_empty()
    {
        return Err("invalid SHUTDOWN request identity".into());
    }
    validate_shutdown_vote(pending, final_uid, mode, epoch, now)?;
    validate_shutdown_initiation(pending.initiator_uid, epoch, mode, control)?;
    if !control.initiator_uids.contains(&pending.initiator_uid) {
        return Err("SHUTDOWN initiator no longer permitted".into());
    }
    let CompiledMgmtMpa::Enabled(mpa) = &control.mpa else {
        return Err("SHUTDOWN MPA disabled".into());
    };
    if pending.mpa_state.threshold != mpa.threshold
        || pending.mpa_state.required_roles != mpa.approver_roles
        || pending.timeout_minutes != mpa.timeout_minutes
        || !pending.mpa_state.is_fulfilled()
        || pending.mpa_state.aggregated_signature.as_ref().map(Vec::len) != Some(96)
        || !pending.mpa_state.approvals.contains_key(&final_uid)
    {
        return Err("SHUTDOWN final MPA requirements not fulfilled".into());
    }
    let message = format!("APPROVE:SHUTDOWN:{}", pending.audit_id);
    for (&uid, approval) in &pending.mpa_state.approvals {
        if uid == 0 || uid == pending.initiator_uid || approval.epoch != epoch
            || approval.roles.is_empty()
            || !approval.roles.is_subset(&mpa.approver_roles)
        {
            return Err("invalid SHUTDOWN approval identity or epoch".into());
        }
        let key = state.slow.registered_keys.get(&uid)
            .ok_or("SHUTDOWN approver key no longer registered")?;
        verify_signature_message(key, message.as_bytes(), &hex::encode(&approval.signature))?;
    }
    // Recheck the monotonic deadline after signature verification, not before it.
    revalidate(state)?;
    let accepted_at = Instant::now().max(now);
    validate_shutdown_vote(pending, final_uid, mode, epoch, accepted_at)?;
    state.authorized_shutdown = Some(crate::shutdown::AuthorizedShutdown {
        audit_id: pending.audit_id.clone(), epoch,
        initiator_uid: pending.initiator_uid, final_approver_uid: final_uid,
        authorized_at: accepted_at,
    });
    eprintln!("{}[AUDIT] SHUTDOWN authorized audit_id={} epoch={} initiator_uid={} approver_uid={}",
        ktime_prefix(), pending.audit_id, epoch, pending.initiator_uid, final_uid);
    Ok(())
}

async fn finalize_draft_approval(
    id: &str,
    auth: &ManagementAuthorization,
    verified_key: &str,
) -> Result<InternalEvent, String> {
    // Caller holds MGMT_EXEC_LOCK throughout finalization.
    // Consume the fulfilled draft; failed finalization requires a new request.
    let mut draft = {
        let mut st = app_state().lock().await;
        let pending = st.fast.drafts.get(id).ok_or("no such pending ticket")?;
        if pending.epoch != auth.epoch() || pending.epoch != policy_snapshot().epoch {
            return Err("Policy epoch changed".into());
        }
        if !pending.mpa_state.is_fulfilled() {
            return Err("MPA requirements are not fulfilled".into());
        }
        st.fast.drafts.remove(id).ok_or("no such pending ticket")?
    };

    if !is_enforce() {
        return Err("Draft finalization requires ENFORCE mode".into());
    }

    // Aggregate signatures and construct the ticket outside the AppState lock.
    draft.mpa_state.try_aggregate_for_epoch(draft.epoch)?;
    let ticket = ApprovedTicket::from_draft(&draft)
        .ok_or_else(|| format!("can't generate ticket for draft={}", draft.draft_id))?;

    // Revalidate the final approver under the same lock as publication.
    {
        let mut st = app_state().lock().await;
        publish_approved_draft_locked(&draft.draft_id, draft.epoch, ticket.clone(), &mut st, |state| {
            revalidate_signed_locked(auth, verified_key, state)
        })?;
    }

    eprintln!(
        "{}[INFO] Draft {} approved (Lazy Binding).",
        ktime_prefix(),
        id
    );

    Ok(InternalEvent::MpaApproved { draft, ticket })
}

/// Caller holds the lifecycle lock and AppState mutex.
fn publish_approved_draft_locked(
    id: &str,
    expected_epoch: u32,
    ticket: ApprovedTicket,
    state: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> Result<(), String> {
    revalidate(state)?;
    if expected_epoch == 0 || ticket.epoch != expected_epoch || ticket.ticket_id != id {
        return Err("MPA draft identity or epoch mismatch".into());
    }
    state.fast.approved.insert(id.to_owned(), ticket);
    Ok(())
}

/// Reserve capacity before revalidating; never await a send under AppState.
async fn queue_final_entry_approval(
    id: u64,
    decision_epoch: u32,
    writer: &NlWriter,
    state: &Mutex<AppState>,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> Result<(), String> {
    if decision_epoch == 0 {
        return Err("MPA approval requires a nonzero epoch".into());
    }
    let permit = writer
        .tx
        .reserve()
        .await
        .map_err(|_| "Failed to queue APPROVE")?;
    let state = state.lock().await;
    revalidate(&state)?;
    // A receiver may still disappear after this check: no kernel ACK is implied.
    if writer.tx.is_closed() {
        return Err("Failed to queue APPROVE".into());
    }
    writer.with_current_ticket_epoch(decision_epoch, || {
        permit.send(crate::netlink::NetlinkSendRequest::Approve(id, decision_epoch))
    }).ok_or_else(|| "MPA approval rejected: stale epoch or active transition".to_string())?
        .map_err(|_| "Failed to queue APPROVE".to_string())
}

/// Called only after APPROVE was queued. The original requester identity and
/// generation remain authoritative. Queue success is not a kernel ACK.
async fn queue_prepared_entry_cache(
    writer: &NlWriter,
    entry: &PendingEntry,
    payload: TicketPayload,
    metadata: TicketAuditMetadata,
) -> Result<bool, String> {
    if !payload.is_cacheable_for_epoch(entry.policy_epoch)
        || metadata.epoch != entry.policy_epoch
        || metadata.ticket_id != payload.ticket_id
        || entry.rule_id.as_deref() != Some(metadata.rule_id.as_str())
    {
        return Err("MPA cache identity or epoch mismatch".into());
    }
    crate::worker::decision::queue_ticket_for_mpa_entry(
        writer,
        payload,
        metadata,
        entry.subject.audit_session_id,
        entry.subject.loginuid,
        entry.subject.verified_loginuid_at_request,
    )
    .await
    .map_err(|e| e.to_string())
}

async fn finalize_entry_approval(
    args: &SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
    nl_tx: &NlWriter,
) -> Result<InternalEvent, String> {
    // Caller holds MGMT_EXEC_LOCK throughout finalization.
    let id_num = args.id.parse::<u64>().map_err(|_| "invalid pending id")?;
    let mut entry = {
        let mut state = app_state().lock().await;
        let pending = state
            .slow
            .pending_requests
            .get(&id_num)
            .ok_or("no such pending id")?;
        if pending.policy_epoch != auth.epoch() || pending.policy_epoch != policy_snapshot().epoch {
            return Err("Policy epoch changed".into());
        }
        if !pending.mpa_state.is_fulfilled() {
            return Err("MPA requirements are not fulfilled".into());
        }
        state
            .slow
            .pending_requests
            .remove(&id_num)
            .ok_or("no such pending id")?
    };

    // Fail closed before any APPROVE or cache creation.
    entry.mpa_state.try_aggregate_for_epoch(entry.policy_epoch)?;

    let mut cache_queued = false;
    let mut ticket_id = "0".to_string();
    if is_enforce() {
        // Wait for queue capacity BEFORE the final authorization check.
        // Sending through a reserved permit does not await under AppState.
        queue_final_entry_approval(id_num, entry.policy_epoch, nl_tx, app_state(), |state| {
            revalidate_signed_locked(auth, verified_key, state)
        })
        .await?;

        // APPROVE has been queued, not acknowledged by the kernel.
        // Cache creation is optional and must not precede the final check.
        let rule_id = entry.rule_id.as_deref().unwrap_or("");
        match find_rule(Some(rule_id)) {
            Ok((Some(rule), epoch)) => match entry.prepare_cache(&rule, epoch).await {
                Ok(Some((payload, metadata))) => {
                    let candidate_id = metadata.ticket_id.clone();
                    match queue_prepared_entry_cache(nl_tx, &entry, payload, metadata).await {
                        Ok(true) => {
                            cache_queued = true;
                            ticket_id = candidate_id;
                        }
                        Ok(false) => eprintln!(
                            "{}[WARN] MPA TICKET_ADD skipped: login context or audit cache admission (sid={:?}, loginuid={:?})",
                            ktime_prefix(), entry.subject.audit_session_id, entry.subject.loginuid,
                        ),
                        Err(e) => eprintln!(
                            "{}[WARN] MPA TICKET_ADD not queued: {}",
                            ktime_prefix(), e,
                        ),
                    }
                }
                Ok(None) => (),
                Err(msg) => eprintln!("{}[WARN] Cannot create MPA cache: {}", ktime_prefix(), msg),
            },
            Ok((None, epoch)) => eprintln!(
                "{}[WARN] Cannot create cache: Rule is None, request_id={}, epoch={}",
                ktime_prefix(),
                id_num,
                epoch,
            ),
            Err(msg) => eprintln!("{}[WARN] Cannot create MPA cache: {}", ktime_prefix(), msg),
        }
    } else {
        // AUDIT records the approval without sending or creating a cache.
        let state = app_state().lock().await;
        revalidate_signed_locked(auth, verified_key, &state)?;
    }

    Ok(InternalEvent::EntryApproved {
        entry,
        cacheable: cache_queued,
        ticket_id,
    })
}

async fn record_approval(
    args: &SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
) -> Result<ApprovalResult, String> {
    if is_mgmt_id(&args.id) {
        return match process_approve_ctl(args, auth, verified_key).await? {
            Some(pending_ctl) => Ok(ApprovalResult::CtlReady(Box::new(pending_ctl))),
            None => Ok(ApprovalResult::Pending),
        };
    }

    if is_draft_id(&args.id) {
        return if process_approve_draft(args, auth, verified_key).await? {
            Ok(ApprovalResult::DraftReady)
        } else {
            Ok(ApprovalResult::Pending)
        };
    }

    if process_approve_entry(args, auth, verified_key).await? {
        Ok(ApprovalResult::EntryReady)
    } else {
        Ok(ApprovalResult::Pending)
    }
}

fn check_fully_approved(
    args: &SignedCmdArgs,
    mpa_state: &mut MpaState,
    expected_epoch: u32,
) -> Result<bool, String> {
    mpa_state.insert_approver(args, expected_epoch)?;

    Ok(mpa_state.is_fulfilled())
}

async fn process_deny(
    args: SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    let _lifecycle = MGMT_EXEC_LOCK.lock().await;
    if is_mgmt_id(&args.id) {
        process_deny_ctl(&args, auth, verified_key).await
    } else if is_draft_id(&args.id) {
        process_deny_draft(&args.id, auth, verified_key).await
    } else {
        process_deny_entry(&args, auth, verified_key, nl_tx).await
    }
}

/// 保留中の管理コマンド要求を拒否する
async fn process_deny_ctl(
    args: &SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
) -> (String, Option<InternalEvent>) {
    let mut st = app_state().lock().await;
    deny_ctl_locked(args, &mut st, |state| {
        revalidate_signed_locked(auth, verified_key, state)
    })
}

fn deny_ctl_locked(
    args: &SignedCmdArgs,
    st: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> (String, Option<InternalEvent>) {
    if let Err(err) = revalidate(st) {
        return (format!("ERR {err}\n"), None);
    }

    // 1. Pending管理コマンドを取得
    let pending = match st.slow.pending_ctl.as_ref() {
        Some(p) => p,
        None => {
            return ("ERR no pending management command\n".to_string(), None);
        }
    };

    // 2. コマンド種別の照合
    if !args.id.eq_ignore_ascii_case(pending.kind.as_str()) {
        return (
            format!(
                "ERR pending command is {}, not {}\n",
                pending.kind.as_str(),
                args.id,
            ),
            None,
        );
    }

    // 3. audit_idの照合
    if args.audit_id.as_deref() != Some(pending.audit_id.as_str()) {
        return ("ERR management audit_id mismatch\n".to_string(), None);
    }

    if pending.kind == MgmtCtlKind::Shutdown {
        if let Err(err) = validate_shutdown_vote(pending, args.uid, get_daemon_mode(),
            policy_snapshot().epoch, Instant::now()) {
            return (format!("ERR {err}\n"), None);
        }
    }

    // 4. 拒否権限の確認
    let (has_permission, _) =
        match check_permission(args.uid, &pending.mpa_state.required_roles, pending.epoch) {
            Ok(result) => result,
            Err(e) => return (format!("ERR {}\n", e), None),
        };

    if !has_permission {
        return ("ERR user is not allowed to deny\n".to_string(), None);
    }

    // 5. 権限確認済みのPendingを取り出す
    let pending_ctl = st
        .slow
        .pending_ctl
        .take()
        .expect("pending_ctl was checked above");

    let kind = pending_ctl.kind.clone();

    let event = Some(InternalEvent::CtlDenied {
        pending_ctl,
        denier_uid: args.uid,
    });

    (format!("OK {} denied\n", kind.as_str()), event)
}

async fn process_deny_draft(
    id: &str,
    auth: &ManagementAuthorization,
    verified_key: &str,
) -> (String, Option<InternalEvent>) {
    let uid = auth.uid();
    let mut lock = app_state().lock().await;
    deny_draft_locked(id, uid, &mut lock, |state| {
        revalidate_signed_locked(auth, verified_key, state)
    })
}

fn deny_draft_locked(
    id: &str,
    uid: u32,
    lock: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> (String, Option<InternalEvent>) {
    if let Err(err) = revalidate(lock) {
        return (format!("ERR {err}\n"), None);
    }
    let Some(pending) = lock.fast.drafts.get(id) else {
        return ("ERR no such pending ticket\n".into(), None);
    };
    match check_permission(uid, &pending.mpa_state.required_roles, pending.epoch) {
        Ok((true, _)) => {}
        Ok((false, _)) => return ("ERR user is not allowed to deny\n".into(), None),
        Err(err) => return (format!("ERR {err}\n"), None),
    }
    let draft = lock
        .fast
        .drafts
        .remove(id)
        .expect("draft checked under lock");
    // A denied draft was never installed as a kernel ticket. Do not read or
    // remove correlation metadata here; only the draft is the denial evidence.
    (
        "DENIED\n".into(),
        Some(InternalEvent::DraftDenied {
            draft,
            denier_uid: uid,
        }),
    )
}

async fn process_deny_entry(
    args: &SignedCmdArgs,
    auth: &ManagementAuthorization,
    verified_key: &str,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    let id = match args.id.parse::<u64>() {
        Ok(id) => id,
        Err(_) => return ("ERR invalid pending id\n".into(), None),
    };
    let removed_request = {
        let mut lock = app_state().lock().await;
        match deny_entry_locked(args, id, &mut lock, |state| {
            revalidate_signed_locked(auth, verified_key, state)
        }) {
            Ok(entry) => entry,
            Err(err) => return (format!("ERR {err}\n"), None),
        }
    };
    let event = Some(InternalEvent::EntryDenied {
        entry: removed_request,
        denier_uid: args.uid,
    });
    if is_enforce() {
        let _ = nl_tx.send_deny(id).await;
    }
    ("DENIED\n".into(), event)
}

fn deny_entry_locked(
    args: &SignedCmdArgs,
    id: u64,
    lock: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
) -> Result<crate::types::PendingEntry, String> {
    revalidate(lock)?;
    let Some(pending) = lock.slow.pending_requests.get(&id) else {
        return Err("no such pending id".into());
    };
    match check_permission(
        args.uid,
        &pending.mpa_state.required_roles,
        pending.policy_epoch,
    ) {
        Ok((true, _)) => {}
        Ok((false, _)) => return Err("user is not allowed to deny".into()),
        Err(err) => return Err(err),
    }
    Ok(lock
        .slow
        .pending_requests
        .remove(&id)
        .expect("entry checked under lock"))
}

async fn process_ticket(
    id: &str,
    auth: &ManagementAuthorization,
    verified_key: &str,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    let uid = auth.uid();
    if nl_tx.ticket_transition_active() {
        return (
            "ERR policy epoch transition in progress\n".to_string(),
            None,
        );
    }
    let (rule, epoch) = match find_rule(Some(id)) {
        Ok((Some(rule), epoch)) => (rule, epoch),
        Ok((None, epoch)) => {
            return (
                format!("ERR Rule id={} is None in policy epoch={}\n", id, epoch),
                None,
            )
        }
        Err(err) => return (format!("ERR {}\n", err), None),
    };

    if epoch != auth.epoch() {
        return ("ERR management authorization epoch changed\n".into(), None);
    }

    if let Err(err) = is_ticketable(&rule) {
        return (format!("ERR {}\n", err), None);
    }
    let draft = match draft_from_rule(&rule, uid, epoch).await {
        Ok(d) => d,
        Err(err) => return (format!("ERR {}\n", err), None),
    };
    match is_allowed_user(uid, &rule, epoch) {
        Ok(true) => {}
        Ok(false) => {
            return (
                "ERR user is not allowed to ticket this rule\n".to_string(),
                None,
            );
        }
        Err(err) => {
            return (format!("ERR {}\n", err), None);
        }
    }

    {
        // Lock order: lifecycle, then AppState.
        let _lifecycle = MGMT_EXEC_LOCK.lock().await;
        let mut state = app_state().lock().await;
        if let Err(err) = register_draft_locked(
            &rule.id,
            draft,
            &mut state,
            |state| revalidate_signed_locked(auth, verified_key, state),
            || policy_snapshot().epoch == epoch && !nl_tx.ticket_transition_active(),
        ) {
            return (format!("ERR {err}\n"), None);
        }
    }
    ("OK\n".to_string(), None)
}

fn register_draft_locked(
    rule_id: &str,
    draft: crate::types::PreApprovalDraft,
    state: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
    epoch_ready: impl FnOnce() -> bool,
) -> Result<(), String> {
    revalidate(state)?;
    if state.authorized_shutdown.is_some() {
        return Err("SHUTDOWN already authorized".into());
    }
    if draft.epoch == 0 || draft.rule_id != rule_id {
        return Err("MPA draft identity or epoch mismatch".into());
    }
    if state.fast.has_draft_for_rule(rule_id) {
        return Err("ticket is already in waiting list for approval".into());
    }
    if !epoch_ready() {
        return Err("policy epoch transition in progress".into());
    }
    state.fast.drafts.insert(draft.draft_id.clone(), draft);
    Ok(())
}

/// Verified signed request of the direct initiator or the final MPA approver.
struct LifecycleAuthorization<'a> {
    auth: &'a ManagementAuthorization,
    verified_key: &'a str,
}

impl LifecycleAuthorization<'_> {
    fn revalidate_locked(&self, state: &AppState) -> Result<(), String> {
        revalidate_signed_locked(self.auth, self.verified_key, state)
    }
}

/// Start a privileged operation only after successful revalidation.
/// The caller remains responsible for lifecycle locking and preparation.
async fn after_revalidation<T, E, F, Fut>(
    validation: impl std::future::Future<Output = Result<(), E>>,
    operation: F,
) -> Result<T, E>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    validation.await?;
    Ok(operation().await)
}

/// Revalidate the direct initiator or final MPA approver before execution.
/// Earlier recorded approvals do not require their signers to stay logged in.
async fn revalidate_lifecycle_execution(
    authorization: &LifecycleAuthorization<'_>,
) -> Result<(), String> {
    let state = app_state().lock().await;
    authorization.revalidate_locked(&state)
}

async fn check_initiator_and_handle(
    kind: MgmtCtlKind,
    auth: &ManagementAuthorization,
    verified_key: &str,
    target_hash: &str,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    if kind == MgmtCtlKind::PolicyUpdate && !is_valid_sha256_hex(target_hash) {
        return ("ERR invalid POLICY_UPDATE target_hash\n".into(), None);
    }
    let uid = auth.uid();
    let initiator_user = resolve_account(uid).await;
    let audit_id = Uuid::new_v4().to_string();
    let initiator = LifecycleAuthorization { auth, verified_key };
    // Lock order: lifecycle, then AppState. Read management only after
    // acquiring the lifecycle lock, which also protects snapshot publication.
    let _lifecycle = MGMT_EXEC_LOCK.lock().await;
    let mgmt = management();
    let control = match kind {
        MgmtCtlKind::Start => Some(&mgmt.controls.start),
        MgmtCtlKind::Stop => Some(&mgmt.controls.stop),
        MgmtCtlKind::Shutdown => mgmt.controls.shutdown.as_ref(),
        MgmtCtlKind::PolicyUpdate => mgmt.controls.policy_update.as_ref(),
        MgmtCtlKind::Flush => mgmt.controls.flush.as_ref(),
    };
    let Some(control) = control else {
        return (
            format!(
                "ERR {} control is not configured in policy\n",
                kind.as_str()
            ),
            None,
        );
    };
    let mut pending_ctl = MgmtPendingCtl {
        kind: kind.clone(),
        initiator_uid: uid,
        initiator_user,
        audit_id,
        target_hash: target_hash.to_string(),
        epoch: auth.epoch(),
        mpa_state: MpaState::default(),
        timeout_minutes: 0,
        shutdown_deadline: None,
    };
    {
        let mut state = app_state().lock().await;
        match prepare_lifecycle_request_locked(
            &mut pending_ctl,
            control,
            &mut state,
            |state| initiator.revalidate_locked(state),
            || MGMT_APPROVAL_EXECUTING.load(Ordering::Acquire),
        ) {
            Ok(true) => return ("PENDING\n".into(), None),
            Ok(false) => {}
            Err(err) => return (format!("ERR {err}\n"), None),
        }
    }
    // No AppState guard across Netlink or filesystem operations.
    // The lifecycle lock remains held; do not reacquire it in the executor.
    match execute_mgmt_ctl_locked(kind.clone(), target_hash, auth.epoch(), &initiator, nl_tx).await
    {
        Ok(outcome) => (
            format!("OK {} executed (Epoch: {})\n", kind.as_str(), outcome.epoch),
            Some(InternalEvent::CtlApproved { pending_ctl }),
        ),
        Err(e) => (format!("ERR {}: {}\n", kind.as_str(), e), None),
    }
}

/// Caller holds MGMT_EXEC_LOCK and AppState.
fn discard_expired_shutdown_locked(state: &mut AppState, now: Instant) {
    let expired = state.slow.pending_ctl.as_ref().is_some_and(|pending| {
        pending.kind == MgmtCtlKind::Shutdown
            && pending.shutdown_deadline.map_or(true, |deadline| now >= deadline)
    });
    if expired {
        if let Some(pending) = state.slow.pending_ctl.take() {
            eprintln!("{}[AUDIT] SHUTDOWN expired audit_id={} epoch={}",
                ktime_prefix(), pending.audit_id, pending.epoch);
        }
    }
}

fn validate_shutdown_vote(
    pending: &MgmtPendingCtl,
    uid: u32,
    mode: DaemonMode,
    current_epoch: u32,
    now: Instant,
) -> Result<(), String> {
    if pending.kind != MgmtCtlKind::Shutdown {
        return Ok(());
    }
    if uid == 0 || uid == pending.initiator_uid {
        return Err("SHUTDOWN requires an independent non-root approver".into());
    }
    if pending.epoch == 0 || pending.epoch != current_epoch {
        return Err("SHUTDOWN policy epoch changed".into());
    }
    if mode != DaemonMode::Audit {
        return Err("SHUTDOWN requires AUDIT mode".into());
    }
    if pending.shutdown_deadline.map_or(true, |deadline| now >= deadline) {
        return Err("SHUTDOWN request expired".into());
    }
    if pending.mpa_state.threshold == 0 || pending.mpa_state.required_roles.is_empty() {
        return Err("SHUTDOWN requires MPA".into());
    }
    Ok(())
}

fn validate_shutdown_initiation(
    uid: u32,
    epoch: u32,
    mode: DaemonMode,
    control: &CompiledMgmtControl,
) -> Result<(), String> {
    if uid == 0 || epoch == 0 {
        return Err("SHUTDOWN requires a non-root initiator and valid epoch".into());
    }
    if mode != DaemonMode::Audit {
        return Err("SHUTDOWN requires AUDIT mode".into());
    }
    if !matches!(&control.mpa, CompiledMgmtMpa::Enabled(mpa)
        if mpa.threshold > 0 && !mpa.approver_roles.is_empty() && mpa.timeout_minutes > 0)
    {
        return Err("SHUTDOWN requires enabled MPA".into());
    }
    Ok(())
}

/// Returns true when an MPA request was stored, false for direct execution.
/// Caller holds MGMT_EXEC_LOCK and AppState.
fn prepare_lifecycle_request_locked(
    pending_ctl: &mut MgmtPendingCtl,
    control: &CompiledMgmtControl,
    state: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
    finalization_active: impl FnOnce() -> bool,
) -> Result<bool, String> {
    prepare_lifecycle_request_at_locked(pending_ctl, control, state, revalidate,
        finalization_active, get_daemon_mode(), Instant::now())
}

fn prepare_lifecycle_request_at_locked(
    pending_ctl: &mut MgmtPendingCtl,
    control: &CompiledMgmtControl,
    state: &mut AppState,
    revalidate: impl FnOnce(&AppState) -> Result<(), String>,
    finalization_active: impl FnOnce() -> bool,
    mode: DaemonMode,
    now: Instant,
) -> Result<bool, String> {
    revalidate(state)?;
    if state.authorized_shutdown.is_some() {
        return Err("SHUTDOWN already authorized".into());
    }
    if !control.initiator_uids.contains(&pending_ctl.initiator_uid) {
        return Err(format!("not permitted to {}", pending_ctl.kind.as_str()));
    }
    if finalization_active() {
        return Err("management finalization is in progress".into());
    }
    if pending_ctl.kind == MgmtCtlKind::Shutdown {
        if state.shutdown_selection.is_some() {
            return Err("daemon shutdown already selected".into());
        }
        validate_shutdown_initiation(pending_ctl.initiator_uid, pending_ctl.epoch,
            mode, control)?;
    }
    discard_expired_shutdown_locked(state, now);
    if let Some(existing) = &state.slow.pending_ctl {
        return Err(format!("{} is already pending", existing.kind.as_str()));
    }
    if let CompiledMgmtMpa::Enabled(mpa) = &control.mpa {
        pending_ctl.mpa_state = MpaState {
            threshold: mpa.threshold,
            required_roles: mpa.approver_roles.clone(),
            approvals: HashMap::new(),
            aggregated_signature: None,
        };
        pending_ctl.timeout_minutes = mpa.timeout_minutes;
        if pending_ctl.kind == MgmtCtlKind::Shutdown {
            pending_ctl.shutdown_deadline = Some(now.checked_add(
                Duration::from_secs(u64::from(mpa.timeout_minutes) * 60)
            ).ok_or("SHUTDOWN deadline overflow")?);
            eprintln!("{}[AUDIT] SHUTDOWN pending audit_id={} uid={} epoch={}",
                ktime_prefix(), pending_ctl.audit_id, pending_ctl.initiator_uid, pending_ctl.epoch);
        }
        state.slow.pending_ctl = Some(pending_ctl.clone());
        return Ok(true);
    }
    Ok(false)
}

/// 管理コマンドの即時実行、またはMPA承認完了後の状態変更とカーネル通知を行う
static MGMT_EXEC_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

type MgmtResult<T> = Result<T, String>;

/// Kernel Epoch の成否が判定不能になった場合、通常処理を即時停止する。
/// panic! では管理タスクだけが終了してワーカーが動き続けるため使用しない。
/// プロセスのFDはOSにより閉じられ、Netlink切断通知から再登録が可能になる。
/// 注意: 現行カーネルの切断時Fail-Open動作までは変更しない。
fn terminate_on_epoch_uncertainty(
    operation: &str,
    old_epoch: u32,
    new_epoch: u32,
    cause: &str,
) -> ! {
    eprintln!(
        concat!(
            "{}[CRITICAL] {}: kernel epoch result UNKNOWN ({} -> {}): {}. ",
            "Stopping teald; policy files will NOT be rolled back. ",
            "Recovery requires REGISTER and a fresh Epoch synchronization."
        ),
        ktime_prefix(),
        operation,
        old_epoch,
        new_epoch,
        cause
    );
    std::process::exit(1);
}

struct MgmtOutcome {
    epoch: u32,
    // The caller may retain the original MPA-approved MgmtPendingCtl for audit.
}

struct PreparedPolicyUpdate {
    old_epoch: u32,
    new_epoch: u32,
    new_bundle: CompiledBundle,
    new_guard: GuardManifest,
    new_management: CompiledManagement,
    backup_dir: PathBuf,
}

async fn execute_mgmt_ctl_core(
    kind: MgmtCtlKind,
    target_hash: &str,
    expected_epoch: u32,
    authorization: &LifecycleAuthorization<'_>,
    nl_tx: &NlWriter,
) -> MgmtResult<MgmtOutcome> {
    let _guard = MGMT_EXEC_LOCK.lock().await;
    execute_mgmt_ctl_locked(kind, target_hash, expected_epoch, authorization, nl_tx).await
}

/// Caller holds MGMT_EXEC_LOCK. Authorization is mandatory for every execution path.
async fn execute_mgmt_ctl_locked(
    kind: MgmtCtlKind,
    target_hash: &str,
    expected_epoch: u32,
    authorization: &LifecycleAuthorization<'_>,
    nl_tx: &NlWriter,
) -> MgmtResult<MgmtOutcome> {
    // 管理コマンドの実行直前にepoch確認
    let current_epoch = policy_snapshot().epoch;

    if current_epoch != expected_epoch {
        return Err(format!(
            "Policy epoch changed before management execution: expected={}, current={}",
            expected_epoch, current_epoch
        ));
    }

    if authorization.auth.epoch() != expected_epoch {
        return Err("management authorization epoch mismatch".into());
    }
    revalidate_lifecycle_execution(authorization).await?;

    match kind {
        MgmtCtlKind::Start => execute_start(nl_tx, authorization).await,
        MgmtCtlKind::Stop => execute_stop(nl_tx, authorization).await,
        MgmtCtlKind::Shutdown => Err("SHUTDOWN requires final MPA authorization".into()),
        MgmtCtlKind::PolicyUpdate => execute_policy_update(target_hash, nl_tx, authorization).await,
        MgmtCtlKind::Flush => execute_flush(nl_tx, authorization).await,
    }
}

async fn execute_start(
    nl_tx: &NlWriter,
    authorization: &LifecycleAuthorization<'_>,
) -> MgmtResult<MgmtOutcome> {
    execute_mode_switch(1, nl_tx, authorization).await
}

async fn execute_stop(
    nl_tx: &NlWriter,
    authorization: &LifecycleAuthorization<'_>,
) -> MgmtResult<MgmtOutcome> {
    execute_mode_switch(0, nl_tx, authorization).await
}

// Called under MGMT_EXEC_LOCK, like FLUSH/POLICY_UPDATE. The kernel is
// authoritative: never change local Mode/Epoch before verified publication.
async fn execute_mode_switch(
    new_mode: u32,
    nl_tx: &NlWriter,
    authorization: &LifecycleAuthorization<'_>,
) -> MgmtResult<MgmtOutcome> {
    let snapshot = policy_snapshot();
    let old_epoch = snapshot.epoch;
    let old_mode = if is_enforce() { 1 } else { 0 };
    let digest = compile_guard_manifest(&snapshot.bundle)
        .map_err(|e| format!("MODE_SWITCH Guard compilation failed: {e:#}"))?
        .sha256;
    let request = ModeSwitchRequest::new(old_mode, new_mode, old_epoch, digest)
        .map_err(|e| e.to_string())?;
    let new_epoch = request.new_epoch;
    let before = nl_tx.guard_status().await.map_err(|e| e.to_string())?;

    if !request.matches_before(&before) {
        return Err(format!("MODE_SWITCH precondition failed: {before:?}"));
    }

    // A same-mode request is a verified no-op: no local invalidation,
    // suspension of ticket dispatch, re-preload or new READY handshake.
    if request.is_noop() {
        revalidate_lifecycle_execution(authorization).await?;
        return Ok(MgmtOutcome { epoch: old_epoch });
    }

    let ticket_guard = nl_tx.begin_ticket_transition().map_err(|e| e.to_string())?;
    let result = after_revalidation(revalidate_lifecycle_execution(authorization), || {
        nl_tx.mode_switch_verified(request)
    })
    .await?;
    match result {
        Ok(ModeSwitchOutcome::Committed) => {}
        Ok(ModeSwitchOutcome::Unchanged) => {
            return Err("MODE_SWITCH not committed; verified old kernel state".into());
        }
        Err(e) => terminate_on_epoch_uncertainty(
            "MODE_SWITCH", old_epoch, new_epoch, &e.to_string(),
        ),
    }

    // Kernel committed and closed READY. Publish only the new generation of
    // the same policy, invalidate old ephemeral state, then reopen READY.
    {
        let mut state = app_state().lock().await;
        match advance_epoch(old_epoch) {
            Ok(epoch) if epoch == new_epoch => {}
            Ok(epoch) => terminate_on_epoch_uncertainty(
                "MODE_SWITCH snapshot commit", old_epoch, new_epoch,
                &format!("unexpected committed epoch {epoch}"),
            ),
            Err(e) => terminate_on_epoch_uncertainty(
                "MODE_SWITCH snapshot commit", old_epoch, new_epoch, &e.to_string(),
            ),
        }
        invalidate_ephemeral_approvals_locked(&mut state, &TICKET_AUDIT_RECORDS, new_epoch);
        if new_mode == 1 {
            state.is_flushed = false;
            set_daemon_mode(DaemonMode::Enforce);
        } else {
            set_daemon_mode(DaemonMode::Audit);
        }
    }

    if let Err(e) = nl_tx.daemon_ready_verified(new_epoch, digest, new_mode).await {
        terminate_on_epoch_uncertainty(
            "MODE_SWITCH DAEMON_READY", old_epoch, new_epoch, &e.to_string(),
        );
    }
    drop(ticket_guard);

    if new_mode == 1 {
        if let Err(e) = preload_silent_directory_tickets(nl_tx).await {
            eprintln!(
                "{}[WARN] START committed, but preloading tickets failed: {}",
                ktime_prefix(), e
            );
        }
        // Notify the lab-only hook after verified READY, gate release and preload.
        #[cfg(feature = "c3f-test-hold")]
        super::c3f_test_hook::start_completed(new_epoch);
        #[cfg(feature = "c4e-test-hold")]
        super::c4e_test_hook::start_completed(new_epoch);
    }
    Ok(MgmtOutcome { epoch: new_epoch })
}

async fn execute_policy_update(
    target_hash: &str,
    nl_tx: &NlWriter,
    authorization: &LifecycleAuthorization<'_>,
) -> MgmtResult<MgmtOutcome> {
    // Stage 3 cannot yet guarantee that in-flight ALLOW/APPROVE decisions are
    // serialized with the Rust-side policy snapshot. Restrict updates to AUDIT.
    if is_enforce() {
        return Err("Guard policy replacement in ENFORCE requires epoch-bound decision barrier (pending stage)".into());
    }
    // STAGE_INIT and CLI readers share this stable flock inode. Take exclusive
    // ownership before preparing the staged policy and keep it until commit.
    // flock is blocking, so never call it on a Tokio executor thread.
    let _stage_lock = tokio::task::spawn_blocking(staging_exclusive_lock)
        .await
        .map_err(|e| format!("stage lock worker failed: {e}"))??;

    // Stop new ticket dispatch before validation / directory switching.
    // The guard is released on all ordinary returns; fatal paths exit teald.
    let ticket_guard = nl_tx.begin_ticket_transition().map_err(|e| e.to_string())?;
    let prepared = prepare_policy_update(target_hash).await?;
    let old_epoch = prepared.old_epoch;

    // The caller must ensure other kernel ticket-producing paths cannot race
    // through this transition; see integration notes.
    after_revalidation(revalidate_lifecycle_execution(authorization), || {
        switch_policy_directory(&prepared, target_hash)
    })
    .await??;

    if let Err(e) = nl_tx
        .sync_guard_manifest(&prepared.new_guard, old_epoch, prepared.new_epoch)
        .await
    {
        // ACKが欠落していても、kernelでは更新が完了している可能性がある。
        // /etc/teal.dを旧版に戻さず、処理を停止してREGISTER同期から復旧する。
        terminate_on_epoch_uncertainty(
            "POLICY_UPDATE",
            old_epoch,
            prepared.new_epoch,
            &e.to_string(),
        );
    }

    // ACK成功後にユーザー空間のSnapshot確定に失敗した場合も同期不整合。
    let new_epoch = match commit_policy_snapshot(prepared.new_bundle, old_epoch, prepared.new_epoch)
    {
        Ok(epoch) => epoch,
        Err(e) => terminate_on_epoch_uncertainty(
            "POLICY_UPDATE snapshot commit",
            old_epoch,
            prepared.new_epoch,
            &e,
        ),
    };

    // Prepared together with the staged bundle. Publication is infallible.
    // Both snapshots are switched while the ticket transition gate is held.
    commit_management(prepared.new_management);

    invalidate_old_approvals(new_epoch).await;
    // COMMIT closed the kernel decision gate. Open it only after publishing
    // both the new policy and management snapshots and clearing old approvals.
    if let Err(e) = nl_tx
        .daemon_ready_verified(new_epoch, prepared.new_guard.sha256, 0)
        .await
    {
        terminate_on_epoch_uncertainty(
            "POLICY_UPDATE DAEMON_READY",
            old_epoch,
            new_epoch,
            &e.to_string(),
        );
    }
    drop(ticket_guard);
    if let Err(e) = preload_silent_directory_tickets(nl_tx).await {
        // Policy is committed. Never claim that the update was rolled back.
        eprintln!(
            "{}[WARN] policy updated, but preloading tickets failed: {}",
            ktime_prefix(),
            e
        );
    }
    // C5c4 may release evidence only after real POLICY_UPDATE completed
    // verified READY, released the transition gate and attempted preload.
    #[cfg(feature = "c5c4-test-hold")]
    super::c5c4_test_hook::policy_update_completed(new_epoch);
    Ok(MgmtOutcome { epoch: new_epoch })
}

async fn prepare_policy_update(target_hash: &str) -> MgmtResult<PreparedPolicyUpdate> {
    let old_epoch = policy_snapshot().epoch;
    let new_epoch = old_epoch.checked_add(1).ok_or("epoch overflow")?;
    let target_hash = target_hash.to_owned();

    tokio::task::spawn_blocking(move || {
        validate_staged_policy(&target_hash)?;
        let new_bundle = compile_staged_bundle()?;
        // Validate the entire Guard before filesystem switch or kernel commit.
        let new_guard = compile_guard_manifest(&new_bundle)
            .map_err(|e| format!("Guard compilation failed: {e:#}"))?;
        let staged_management_path = std::path::Path::new(STAGE_TEAL_DIR).join("management.json");
        let new_management = prepare_management(&staged_management_path, &new_bundle.roles)
            .map_err(|e| format!("staged management validation failed: {:#}", e))?;
        // Detect edits during compilation, guard, and management preparation.
        validate_staged_policy(&target_hash)?;
        // Unique suffix prevents backup-directory collisions.
        let backup_dir = PathBuf::from(format!(
            "/var/lib/teal/epochs/epoch_{}_{}_{}",
            old_epoch,
            chrono::Utc::now().format("%Y%m%d_%H%M%S"),
            Uuid::new_v4()
        ));
        Ok(PreparedPolicyUpdate {
            old_epoch,
            new_epoch,
            new_bundle,
            new_guard,
            new_management,
            backup_dir,
        })
    })
    .await
    .map_err(|e| format!("policy preparation task failed: {}", e))?
}

fn validate_staged_policy(expected_hash: &str) -> MgmtResult<()> {
    let actual = compute_directory_hash(STAGE_TEAL_DIR)
        .map_err(|e| format!("staged policy hash failed: {}", e))?;
    if actual != expected_hash {
        return Err("TOCTOU validation failed: hash mismatch".into());
    }
    Ok(())
}

fn compile_staged_bundle() -> MgmtResult<CompiledBundle> {
    load_bundle_from_dir(STAGE_TEAL_DIR)
        .map_err(|e| format!("staged bundle compilation failed: {:#}", e))
}

async fn switch_policy_directory(
    update: &PreparedPolicyUpdate,
    expected_hash: &str,
) -> MgmtResult<()> {
    let backup = update.backup_dir.clone();
    let expected_hash = expected_hash.to_owned();
    tokio::task::spawn_blocking(move || {
        let base = std::path::Path::new(DEFAULT_TEAL_DIR);
        let stage_child = backup.join("new");
        std::fs::create_dir_all("/var/lib/teal/epochs")
            .map_err(|e| format!("create backup parent: {}", e))?;

        // Re-validate and revoke editor writes before publishing the staged tree.
        // Re-owning /etc/teal.d to root is essential: stage-init makes "new"
        // sysadmin-owned, but the committed policy must never be sysadmin-owned.
        validate_staged_policy(&expected_hash)?;
        let stage = Path::new(STAGE_TEAL_DIR);
        let editor_uid = fs::symlink_metadata(stage)
            .map_err(|e| e.to_string())?
            .uid();
        let active_gid = fs::symlink_metadata(base).map_err(|e| e.to_string())?.gid();
        secure_active_tree(stage, editor_uid, active_gid)?;
        // The policy hash is content-based; detect mutation after chmod/chown.
        validate_staged_policy(&expected_hash)?;
        std::fs::rename(base, &backup).map_err(|e| format!("backup current policy: {}", e))?;
        if let Err(e) = std::fs::rename(&stage_child, base) {
            if let Err(rollback) = std::fs::rename(&backup, base) {
                fatal_policy_fs_rollback(&format!(
                    "apply staged policy failed ({e}); restore old directory failed ({rollback})"
                ));
            }
            return Err(format!("apply staged policy: {}", e));
        }

        // The new active directory must match the exact hash approved by MPA.
        // This is BEFORE any kernel Guard / Epoch commit.
        let actual = compute_directory_hash(base)
            .map_err(|e| format!("post-switch active hash failed: {e:#}"));
        match actual {
            Ok(actual) if actual == expected_hash => Ok(()),
            failure => {
                let reason = match failure {
                    Ok(actual) => format!(
                        "post-switch hash mismatch: expected={}, actual={}",
                        expected_hash, actual
                    ),
                    Err(e) => e,
                };
                // Put the untrusted candidate back under the restored staging path.
                if let Err(e) = std::fs::rename(base, &stage_child) {
                    fatal_policy_fs_rollback(&format!(
                        "{reason}; move rejected candidate failed: {e}"
                    ));
                }
                if let Err(e) = std::fs::rename(&backup, base) {
                    fatal_policy_fs_rollback(&format!(
                        "{reason}; restore old directory failed: {e}"
                    ));
                }
                Err(reason)
            }
        }
    })
    .await
    .map_err(|e| format!("directory switch task failed: {}", e))?
}

/// Never continue with a half-switched active policy directory.
fn fatal_policy_fs_rollback(cause: &str) -> ! {
    eprintln!(
        "{}[CRITICAL] POLICY_UPDATE filesystem rollback failed: {}. Stopping teald.",
        ktime_prefix(),
        cause
    );
    std::process::exit(1);
}

fn commit_policy_snapshot(
    new_bundle: CompiledBundle,
    expected_old_epoch: u32,
    expected_new_epoch: u32,
) -> MgmtResult<u32> {
    if policy_snapshot().epoch != expected_old_epoch {
        return Err("policy epoch changed during update".into());
    }
    let actual = update_bundle(new_bundle, expected_old_epoch).map_err(|e| e.to_string())?;
    if actual != expected_new_epoch {
        return Err(format!(
            "unexpected committed epoch {} != {}",
            actual, expected_new_epoch
        ));
    }
    Ok(actual)
}

async fn invalidate_old_approvals(new_epoch: u32) {
    let mut state = app_state().lock().await;
    invalidate_ephemeral_approvals_locked(&mut state, &TICKET_AUDIT_RECORDS, new_epoch);
}

async fn execute_flush(
    nl_tx: &NlWriter,
    authorization: &LifecycleAuthorization<'_>,
) -> MgmtResult<MgmtOutcome> {
    let ticket_guard = nl_tx.begin_ticket_transition().map_err(|e| e.to_string())?;
    let old_epoch = policy_snapshot().epoch;
    let new_epoch = old_epoch.checked_add(1).ok_or("epoch overflow")?;
    if let Err(e) = after_revalidation(revalidate_lifecycle_execution(authorization), || {
        nl_tx.reuse_guard_verified(old_epoch, new_epoch)
    })
    .await?
    {
        terminate_on_epoch_uncertainty("FLUSH", old_epoch, new_epoch, &e.to_string());
    }
    let actual_epoch = match advance_epoch(old_epoch) {
        Ok(epoch) if epoch == new_epoch => epoch,
        Ok(epoch) => terminate_on_epoch_uncertainty(
            "FLUSH snapshot commit",
            old_epoch,
            new_epoch,
            &format!("committed unexpected epoch {}", epoch),
        ),
        Err(e) => terminate_on_epoch_uncertainty(
            "FLUSH snapshot commit",
            old_epoch,
            new_epoch,
            &e.to_string(),
        ),
    };
    {
        let mut state = app_state().lock().await;
        state.is_flushed = true;
        invalidate_ephemeral_approvals_locked(&mut state, &TICKET_AUDIT_RECORDS, new_epoch);
    }
    // FLUSH also advances the kernel Epoch and closes READY. Validate that
    // the retained Guard matches this compiled policy before resuming.
    let digest = match compile_guard_manifest(&policy_snapshot().bundle) {
        Ok(manifest) => manifest.sha256,
        Err(e) => terminate_on_epoch_uncertainty(
            "FLUSH Guard compile",
            old_epoch,
            new_epoch,
            &e.to_string(),
        ),
    };
    let mode = if is_enforce() { 1 } else { 0 };
    if let Err(e) = nl_tx.daemon_ready_verified(actual_epoch, digest, mode).await {
        terminate_on_epoch_uncertainty("FLUSH DAEMON_READY", old_epoch, new_epoch, &e.to_string());
    }
    drop(ticket_guard);
    Ok(MgmtOutcome {
        epoch: actual_epoch,
    })
}

// Caller owns AppState and the transition gate. All approval generations
// are invalidated together; registered keys and PAM sessions survive.
fn invalidate_ephemeral_approvals_locked(
    state: &mut AppState,
    audit_records: &TicketAuditStore,
    new_epoch: u32,
) {
    clear_pending_approvals(state);
    // Audit metadata has no authorization power. Retain it for delayed
    // kernel INFO, with the original epoch and first retirement timestamp.
    retire_old_ticket_audit_records(audit_records, new_epoch);
}

fn clear_pending_approvals(state: &mut AppState) {
    state.fast.drafts.clear();
    state.fast.approved.clear();
    state.slow.pending_requests.clear();
    state.slow.pending_ctl = None;
}

// --- ヘルパー関数 ---
fn check_permission(
    uid: u32,
    required_roles: &HashSet<String>,
    expected_epoch: u32,
) -> Result<(bool, HashSet<String>), String> {
    let snapshot = policy_snapshot();

    if snapshot.epoch != expected_epoch {
        return Err(format!(
            "Policy epoch changed: expected={}, current={}",
            expected_epoch, snapshot.epoch
        ));
    }

    let user_roles = snapshot
        .bundle
        .roles
        .assignments
        .uid_roles
        .get(&uid)
        .cloned()
        .unwrap_or_default();

    let has_permission = !user_roles.is_disjoint(required_roles);

    Ok((has_permission, user_roles))
}

fn is_draft_id(id: &str) -> bool {
    id.starts_with("T-")
}

pub fn is_allowed_user(uid: u32, rule: &CompiledRule, expected_epoch: u32) -> Result<bool, String> {
    let snapshot = policy_snapshot();

    if snapshot.epoch != expected_epoch {
        return Err(format!(
            "Policy epoch changed: expected={}, current={}",
            expected_epoch, snapshot.epoch
        ));
    }

    let m = &rule.subject;
    let uid_roles = &snapshot.bundle.roles.assignments.uid_roles;
    let subject_roles = uid_roles.get(&uid).cloned().unwrap_or_default();

    if let Some(rule_uid) = m.uid {
        if uid != rule_uid {
            return Ok(false);
        }
    }

    if !m.required_roles.is_empty() {
        return Ok(m.required_roles.iter().any(|r| subject_roles.contains(r)));
    }

    Ok(true)
}

static ACCOUNT_CACHE: Lazy<dashmap::DashMap<u32, String>> = Lazy::new(dashmap::DashMap::new);

async fn resolve_account(uid: u32) -> String {
    if let Some(name) = ACCOUNT_CACHE.get(&uid) {
        return name.value().clone();
    }

    let account =
        tokio::task::spawn_blocking(move || uid_to_name(uid).unwrap_or_else(|_| uid.to_string()))
            .await
            .unwrap_or_else(|_| uid.to_string());

    ACCOUNT_CACHE.insert(uid, account.clone());
    account
}

#[cfg(test)]
mod notify_write_tests {
    use super::*;
    #[test]
    fn parses_only_explicit_single_id_mutations() {
        assert_eq!(
            parse_notify_write("NOTIFY RETRY N-AI-001").unwrap(),
            NotifyWriteCommand::Retry("N-AI-001".into())
        );
        assert_eq!(
            parse_notify_write("NOTIFY RESOLVE N-DENY-001").unwrap(),
            NotifyWriteCommand::Resolve("N-DENY-001".into())
        );
        assert!(parse_notify_write("NOTIFY RETRY N-1 garbage").is_err());
        assert!(parse_notify_write("NOTIFY RESOLVE N-1\nNOTIFY RETRY N-2").is_err());
        assert!(parse_notify_write("NOTIFY RETRY").is_err());
        assert!(parse_notify_write("NOTIFY DELETE N-1").is_err());
    }
    #[test]
    fn unauthorized_and_mpa_enabled_mutations_fail_closed() {
        assert!(authorize_notify_read(None, 0).is_err());
        let control = CompiledMgmtControl {
            description: None,
            initiator_uids: HashSet::from([0]),
            mpa: CompiledMgmtMpa::Enabled(CompiledMgmtMpaEnabled {
                threshold: 1,
                approver_roles: HashSet::from(["security_officer".into()]),
                timeout_minutes: 30,
            }),
        };
        assert!(authorize_notify_read(Some(&control), 0).is_err());
        assert!(authorize_notify_read(Some(&control), 1000).is_err());
    }
}

#[cfg(test)]
mod policy_update_hash_approval_tests {
    use super::*;

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const AUDIT: &str = "123e4567-e89b-12d3-a456-426614174000";

    #[test]
    fn policy_update_approval_binds_audit_and_hash() {
        let command = format!("APPROVE POLICY_UPDATE {AUDIT} {HASH} deadbeef");
        let args = parse_args(&command, DecisionKind::Approve, 1001).unwrap();
        assert_eq!(args.staged_hash.as_deref(), Some(HASH));
        assert_eq!(
            decision_message(DecisionKind::Approve, &args).unwrap(),
            format!("APPROVE:POLICY_UPDATE:{AUDIT}:{HASH}")
        );
    }

    #[test]
    fn policy_update_approval_rejects_missing_bad_and_extra_hash() {
        assert!(parse_args(
            &format!("APPROVE POLICY_UPDATE {AUDIT} deadbeef"),
            DecisionKind::Approve,
            1001
        )
        .is_err());
        assert!(parse_args(
            &format!("APPROVE POLICY_UPDATE {AUDIT} {} deadbeef", "A".repeat(64)),
            DecisionKind::Approve,
            1001
        )
        .is_err());
        assert!(parse_args(
            &format!("APPROVE POLICY_UPDATE {AUDIT} {HASH} deadbeef extra"),
            DecisionKind::Approve,
            1001
        )
        .is_err());
        assert!(parse_args(
            &format!("APPROVE START {AUDIT} {HASH} deadbeef"),
            DecisionKind::Approve,
            1001
        )
        .is_err());
    }

    #[test]
    fn bls_signature_covers_policy_update_hash() {
        let key = blst::min_pk::SecretKey::key_gen(&[7u8; 32], &[]).unwrap();
        let pubkey = hex::encode(key.sk_to_pk().to_bytes());
        let mut args = parse_args(
            &format!("APPROVE POLICY_UPDATE {AUDIT} {HASH} placeholder"),
            DecisionKind::Approve,
            1001,
        )
        .unwrap();
        let message = decision_message(DecisionKind::Approve, &args).unwrap();
        args.sig_hex = hex::encode(key.sign(message.as_bytes(), TEAL_DST, &[]).to_bytes());
        assert!(verify_request(&pubkey, DecisionKind::Approve, &args).is_ok());
        args.staged_hash =
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into());
        assert!(verify_request(&pubkey, DecisionKind::Approve, &args).is_err());
    }

    #[test]
    fn mismatched_approval_hash_does_not_modify_mpa_state() {
        let pending = MgmtPendingCtl {
            kind: MgmtCtlKind::PolicyUpdate,
            initiator_uid: 0,
            initiator_user: "admin".into(),
            audit_id: AUDIT.into(),
            target_hash: HASH.into(),
            epoch: 1,
            mpa_state: MpaState::default(),
            timeout_minutes: 30,
            shutdown_deadline: None,
        };
        let bad_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let bad = parse_args(
            &format!("APPROVE POLICY_UPDATE {AUDIT} {bad_hash} deadbeef"),
            DecisionKind::Approve,
            1001,
        )
        .unwrap();
        assert!(validate_management_approval_hash(&pending, &bad).is_err());
        assert!(pending.mpa_state.approvals.is_empty());
        let good = parse_args(
            &format!("APPROVE POLICY_UPDATE {AUDIT} {HASH} deadbeef"),
            DecisionKind::Approve,
            1001,
        )
        .unwrap();
        assert!(validate_management_approval_hash(&pending, &good).is_ok());
    }

    #[test]
    fn policy_update_signature_rejects_changed_audit_and_legacy_format() {
        let key = blst::min_pk::SecretKey::key_gen(&[33u8; 32], &[]).unwrap();
        let pubkey = hex::encode(key.sk_to_pk().to_bytes());
        let mut args = parse_args(
            &format!("APPROVE POLICY_UPDATE {AUDIT} {HASH} placeholder"),
            DecisionKind::Approve,
            1001,
        )
        .unwrap();
        let signed_message = decision_message(DecisionKind::Approve, &args).unwrap();
        args.sig_hex = hex::encode(
            key.sign(signed_message.as_bytes(), TEAL_DST, &[])
                .to_bytes(),
        );
        assert!(verify_request(&pubkey, DecisionKind::Approve, &args).is_ok());
        args.audit_id = Some("123e4567-e89b-12d3-a456-426614174001".into());
        assert!(verify_request(&pubkey, DecisionKind::Approve, &args).is_err());
        // An old client that signs without the hash must not pass new verification.
        args.audit_id = Some(AUDIT.into());
        args.sig_hex = hex::encode(
            key.sign(
                format!("APPROVE:POLICY_UPDATE:{AUDIT}").as_bytes(),
                TEAL_DST,
                &[],
            )
            .to_bytes(),
        );
        assert!(verify_request(&pubkey, DecisionKind::Approve, &args).is_err());
    }

    #[test]
    fn policy_update_rejects_hash_modification_without_consuming_approval() {
        let mut pending = MgmtPendingCtl {
            kind: MgmtCtlKind::PolicyUpdate,
            initiator_uid: 0,
            initiator_user: "admin".into(),
            audit_id: AUDIT.into(),
            target_hash: HASH.into(),
            epoch: 1,
            mpa_state: MpaState::default(),
            timeout_minutes: 30,
            shutdown_deadline: None,
        };
        let args = parse_args(
            &format!("APPROVE POLICY_UPDATE {AUDIT} {HASH} placeholder"),
            DecisionKind::Approve,
            1001,
        )
        .unwrap();
        assert!(validate_management_approval_hash(&pending, &args).is_ok());
        pending.target_hash =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
        assert!(validate_management_approval_hash(&pending, &args).is_err());
        assert_eq!(pending.mpa_state.approvals.len(), 0);
    }

    #[test]
    fn other_management_signatures_keep_existing_format() {
        let args = parse_args(
            &format!("APPROVE START {AUDIT} deadbeef"),
            DecisionKind::Approve,
            1001,
        )
        .unwrap();
        assert_eq!(
            decision_message(DecisionKind::Approve, &args).unwrap(),
            format!("APPROVE:START:{AUDIT}")
        );
        let deny = parse_args(
            &format!("DENY POLICY_UPDATE {AUDIT} deadbeef"),
            DecisionKind::Deny,
            1001,
        )
        .unwrap();
        assert_eq!(
            decision_message(DecisionKind::Deny, &deny).unwrap(),
            format!("DENY:POLICY_UPDATE:{AUDIT}")
        );
    }
}

#[cfg(test)]
mod management_login_gate_tests {
    use super::*;

    #[test]
    fn monitoring_commands_are_exempt() {
        for cmd in ["STATUS", "NETLINK_STATUS"] {
            assert!(!requires_management_login(cmd));
        }
    }

    #[test]
    fn management_commands_require_login() {
        for cmd in [
            "GUARD_VERIFY",
            "INFO_HEALTH",
            "LIST",
            "STAGE_INIT",
            "REGISTER",
            "TICKET",
            "APPROVE",
            "DENY",
            "START",
            "STOP",
            "SHUTDOWN",
            "POLICY_UPDATE",
            "FLUSH",
            "NOTIFY",
        ] {
            assert!(requires_management_login(cmd));
        }
    }

    #[test]
    fn unknown_commands_require_login_by_default() {
        assert!(requires_management_login("UNKNOWN"));
        assert!(requires_management_login("FUTURE_COMMAND"));
        assert!(requires_management_login(""));
    }
}

#[cfg(test)]
mod management_login_flush_tests {
    use super::*;

    #[test]
    fn flush_requires_signature_and_no_extra_arguments() {
        for cmd in ["FLUSH", "FLUSH deadbeef extra", "START deadbeef"] {
            assert!(parse_args(cmd, DecisionKind::Flush, 1001).is_err());
        }
        let args = parse_args("FLUSH deadbeef", DecisionKind::Flush, 1001).unwrap();
        assert!(args.id.is_empty());
        assert_eq!(
            decision_message(DecisionKind::Flush, &args).unwrap(),
            "FLUSH:"
        );
    }

    #[test]
    fn flush_signature_is_command_bound() {
        let key = blst::min_pk::SecretKey::key_gen(&[41u8; 32], &[]).unwrap();
        let public = hex::encode(key.sk_to_pk().to_bytes());
        let mut args = parse_args("FLUSH placeholder", DecisionKind::Flush, 1001).unwrap();
        args.sig_hex = hex::encode(key.sign(b"FLUSH:", TEAL_DST, &[]).to_bytes());
        assert!(verify_request(&public, DecisionKind::Flush, &args).is_ok());
        assert!(verify_request(&public, DecisionKind::Start, &args).is_err());
        let other = blst::min_pk::SecretKey::key_gen(&[42u8; 32], &[]).unwrap();
        assert!(verify_request(
            &hex::encode(other.sk_to_pk().to_bytes()),
            DecisionKind::Flush,
            &args
        )
        .is_err());
    }
}

#[cfg(test)]
mod management_login_key_revalidation_tests {
    use super::*;

    const UID: u32 = 1001;
    const OTHER_UID: u32 = 1000;
    const KEY_A: &str = "verified-key-a";
    const KEY_B: &str = "replacement-key-b";

    #[test]
    fn registered_key_unchanged() {
        let keys = HashMap::from([(UID, KEY_A.to_string())]);

        assert_eq!(validate_registered_key(UID, KEY_A, &keys), Ok(()));
    }

    #[test]
    fn registered_key_replaced() {
        let mut keys = HashMap::from([(UID, KEY_A.to_string())]);

        assert!(validate_registered_key(UID, KEY_A, &keys).is_ok());

        keys.insert(UID, KEY_B.to_string());

        assert!(validate_registered_key(UID, KEY_A, &keys).is_err());
    }

    #[test]
    fn registered_key_removed() {
        let mut keys = HashMap::from([(UID, KEY_A.to_string())]);

        assert!(validate_registered_key(UID, KEY_A, &keys).is_ok());

        keys.remove(&UID);

        assert!(validate_registered_key(UID, KEY_A, &keys).is_err());
    }

    #[test]
    fn another_users_key_is_not_accepted() {
        let keys = HashMap::from([(UID, KEY_B.to_string()), (OTHER_UID, KEY_A.to_string())]);

        assert!(validate_registered_key(UID, KEY_A, &keys).is_err());
    }

    #[test]
    fn unrelated_key_change_does_not_revoke_authorization() {
        let mut keys = HashMap::from([(UID, KEY_A.to_string()), (OTHER_UID, KEY_A.to_string())]);

        keys.insert(OTHER_UID, KEY_B.to_string());

        assert_eq!(validate_registered_key(UID, KEY_A, &keys), Ok(()));
    }
}

#[cfg(test)]
mod management_login_state_invariance_tests {
    use super::*;
    use crate::types::{
        ApproverAction, EntityId, FastState, ObjectContext, PendingEntry, PreApprovalDraft,
        SlowState, SubjectContext, TealDeviceState,
    };

    const UID: u32 = 1001;
    const EPOCH: u32 = 7;
    const DRAFT: &str = "T-test";
    const ENTRY: u64 = 42;
    const ENTRY_EPOCH: u32 = 37;
    const AUDIT: &str = "123e4567-e89b-12d3-a456-426614174000";
    const KEY: &str = "verified-key";

    fn mpa() -> MpaState {
        MpaState {
            threshold: 2,
            required_roles: HashSet::from(["security_officer".into()]),
            approvals: HashMap::from([(
                1000,
                ApproverAction {
                    account: "officer".into(),
                    roles: HashSet::from(["security_officer".into()]),
                    approved_at: chrono::Utc::now(),
                    method: "test".into(),
                    comment: None,
                    signature: vec![1; 96],
                    epoch: EPOCH,
                },
            )]),
            aggregated_signature: None,
        }
    }

    fn state() -> AppState {
        AppState {
            fast: FastState {
                drafts: HashMap::from([(
                    DRAFT.into(),
                    PreApprovalDraft {
                        draft_id: DRAFT.into(),
                        epoch: EPOCH,
                        audit_id: AUDIT.into(),
                        rule_id: "test-rule".into(),
                        uid: UID,
                        origin_program_id: EntityId::default(),
                        origin_script_id: None,
                        origin_applet: None,
                        object_id: EntityId::default(),
                        new_object_id: None,
                        op_mask: 1,
                        mpa_state: mpa(),
                        ttl_sec: 60,
                        max_uses: 1,
                    },
                )]),
                approved: HashMap::new(),
            },
            slow: SlowState {
                pending_requests: HashMap::from([(
                    ENTRY,
                    PendingEntry {
                        audit_id: AUDIT.into(),
                        transport_id: ENTRY,
                        timestamp: chrono::Utc::now(),
                        subject: SubjectContext {
                            pid: 1234,
                            ppid: 1233,
                            uid: UID,
                            gid: UID,
                            session_id: 1,
                            audit_session_id: Some(42),
                            loginuid: Some(UID),
                            verified_loginuid_at_request: Some(UID),
                            prog_dev: 1,
                            prog_ino: 2,
                            program_path: "/bin/cat".into(),
                            script_dev: 0,
                            script_ino: 0,
                            script_path: None,
                            applet_name: None,
                            program_hash: None,
                            lsm_label: String::new(),
                            client_ip: None,
                            auth_method: None,
                            session_tty: "pts/1".into(),
                            pam_session_verified: Some(true),
                            cmd_args: None,
                        },
                        object: ObjectContext {
                            path: "/test".into(),
                            inode: 3,
                            device_id: 1,
                            new_path: None,
                            new_inode: None,
                            new_device_id: None,
                        },
                        op: 1,
                        rule_id: Some("test-rule".into()),
                        reason: "test".into(),
                        policy_epoch: EPOCH,
                        ttl_seconds: 60,
                        max_uses: 1,
                        mpa_state: mpa(),
                    },
                )]),
                registered_keys: HashMap::from([(UID, "replacement-key".into())]),
                pending_ctl: Some(MgmtPendingCtl {
                    kind: MgmtCtlKind::Stop,
                    initiator_uid: 1000,
                    initiator_user: "admin".into(),
                    audit_id: AUDIT.into(),
                    target_hash: String::new(),
                    epoch: EPOCH,
                    mpa_state: mpa(),
                    timeout_minutes: 30,
                    shutdown_deadline: None,
                }),
                active_login_sessions: HashMap::new(),
                session_watches: crate::types::SessionWatchRegistry::from_process_limit().unwrap(),
            },
            dev: TealDeviceState {
                dev_teal_path: "test".into(),
                device_file: None,
            },
            is_flushed: false,
            authorized_shutdown: None,
            shutdown_selection: None,
        }
    }

    fn rejected(state: &AppState) -> Result<(), String> {
        validate_registered_key(UID, KEY, &state.slow.registered_keys)
    }

    fn args(id: &str) -> SignedCmdArgs {
        SignedCmdArgs {
            id: id.into(),
            uid: UID,
            account: "test".into(),
            sig_hex: "deadbeef".into(),
            audit_id: Some(AUDIT.into()),
            staged_hash: None,
        }
    }

    const ERROR: &str = "registered public key changed during authorization";

    // Exercise the actual locked mutation paths, with a local state and
    // an injected revalidation failure. No policy snapshot or Netlink is needed.
    #[test]
    fn approve_entry_rejected_preserves_state() {
        let mut st = state();
        let before = format!("{st:?}");
        assert_eq!(
            approve_entry_locked(&args("42"), &mut st, rejected).unwrap_err(),
            ERROR
        );
        assert_eq!(format!("{st:?}"), before);
    }
    #[test]
    fn approve_draft_rejected_preserves_state() {
        let mut st = state();
        let before = format!("{st:?}");
        assert_eq!(
            approve_draft_locked(&args(DRAFT), &mut st, rejected).unwrap_err(),
            ERROR
        );
        assert_eq!(format!("{st:?}"), before);
    }
    #[test]
    fn approve_ctl_rejected_preserves_state() {
        let mut st = state();
        let before = format!("{st:?}");
        assert_eq!(
            approve_ctl_locked(&args("STOP"), &mut st, rejected).unwrap_err(),
            ERROR
        );
        assert_eq!(format!("{st:?}"), before);
    }
    #[test]
    fn deny_entry_rejected_preserves_state() {
        let mut st = state();
        let before = format!("{st:?}");
        assert_eq!(
            deny_entry_locked(&args("42"), ENTRY, &mut st, rejected).unwrap_err(),
            ERROR
        );
        assert_eq!(format!("{st:?}"), before);
    }
    #[test]
    fn deny_draft_rejected_preserves_state() {
        let mut st = state();
        let before = format!("{st:?}");
        let (reply, event) = deny_draft_locked(DRAFT, UID, &mut st, rejected);
        assert_eq!(reply, format!("ERR {ERROR}\n"));
        assert!(event.is_none());
        assert_eq!(format!("{st:?}"), before);
    }
    #[test]
    fn deny_ctl_rejected_preserves_state() {
        let mut st = state();
        let before = format!("{st:?}");
        let (reply, event) = deny_ctl_locked(&args("STOP"), &mut st, rejected);
        assert_eq!(reply, format!("ERR {ERROR}\n"));
        assert!(event.is_none());
        assert_eq!(format!("{st:?}"), before);
    }

    fn candidate_draft(st: &AppState) -> PreApprovalDraft {
        let mut draft = st.fast.drafts.get(DRAFT).unwrap().clone();
        draft.draft_id = "T-new".into();
        draft.rule_id = "new-rule".into();
        draft.mpa_state = MpaState::default();
        draft
    }

    fn candidate_ctl(st: &AppState) -> MgmtPendingCtl {
        let mut ctl = st.slow.pending_ctl.as_ref().unwrap().clone();
        ctl.kind = MgmtCtlKind::Flush;
        ctl.initiator_uid = UID;
        ctl.audit_id = "new-audit".into();
        ctl.mpa_state = MpaState::default();
        ctl.timeout_minutes = 0;
        ctl
    }

    fn control() -> CompiledMgmtControl {
        CompiledMgmtControl {
            description: None,
            initiator_uids: HashSet::from([UID]),
            mpa: CompiledMgmtMpa::Enabled(CompiledMgmtMpaEnabled {
                threshold: 2,
                approver_roles: HashSet::from(["security_officer".into()]),
                timeout_minutes: 30,
            }),
        }
    }

    #[test]
    fn register_rejected_preserves_existing_key() {
        let mut st = state();
        let before = st.slow.registered_keys.clone();
        let err = register_key_locked(UID, "new-key".into(), &mut st, |_| {
            Err("management authorization: SessionNotRegistered".into())
        })
        .unwrap_err();
        assert_eq!(err, "management authorization: SessionNotRegistered");
        assert_eq!(st.slow.registered_keys, before);
    }

    #[test]
    fn register_rejected_does_not_create_key() {
        let mut st = state();
        let before = st.slow.registered_keys.clone();
        assert!(!before.contains_key(&1002));
        assert!(register_key_locked(1002, "new-key".into(), &mut st, |_| {
            Err("management authorization: EpochChanged".into())
        })
        .is_err());
        assert_eq!(st.slow.registered_keys, before);
    }

    #[test]
    fn ticket_rejected_preserves_state() {
        let mut st = state();
        let draft = candidate_draft(&st);
        let before = format!("{st:?}");
        assert_eq!(
            register_draft_locked("new-rule", draft, &mut st, rejected, || panic!(
                "epoch check reached after failed authorization"
            ))
            .unwrap_err(),
            ERROR
        );
        assert_eq!(format!("{st:?}"), before);
    }

    #[test]
    fn ticket_duplicate_preserves_state() {
        let mut st = state();
        let mut draft = candidate_draft(&st);
        draft.rule_id = "test-rule".into();
        let before = format!("{st:?}");
        assert_eq!(
            register_draft_locked("test-rule", draft, &mut st, |_| Ok(()), || true).unwrap_err(),
            "ticket is already in waiting list for approval"
        );
        assert_eq!(format!("{st:?}"), before);
    }

    #[test]
    fn ticket_epoch_transition_preserves_state() {
        let mut st = state();
        let draft = candidate_draft(&st);
        let before = format!("{st:?}");
        assert_eq!(
            register_draft_locked("new-rule", draft, &mut st, |_| Ok(()), || false).unwrap_err(),
            "policy epoch transition in progress"
        );
        assert_eq!(format!("{st:?}"), before);
    }

    #[test]
    fn lifecycle_rejected_does_not_create_pending() {
        let mut st = state();
        let mut candidate = candidate_ctl(&st);
        st.slow.pending_ctl = None;
        let before = format!("{st:?}");
        assert_eq!(
            prepare_lifecycle_request_locked(
                &mut candidate,
                &control(),
                &mut st,
                rejected,
                || panic!("finalization check reached after failed authorization")
            )
            .unwrap_err(),
            ERROR
        );
        assert_eq!(format!("{st:?}"), before);
    }

    #[test]
    fn lifecycle_rejected_preserves_existing_pending() {
        let mut st = state();
        let mut candidate = candidate_ctl(&st);
        let before = format!("{st:?}");
        assert_eq!(
            prepare_lifecycle_request_locked(&mut candidate, &control(), &mut st, rejected, || {
                false
            })
            .unwrap_err(),
            ERROR
        );
        assert_eq!(format!("{st:?}"), before);
    }

    #[test]
    fn lifecycle_existing_pending_is_not_overwritten() {
        let mut st = state();
        let mut candidate = candidate_ctl(&st);
        let before = format!("{st:?}");
        assert_eq!(
            prepare_lifecycle_request_locked(
                &mut candidate,
                &control(),
                &mut st,
                |_| Ok(()),
                || false
            )
            .unwrap_err(),
            "STOP is already pending"
        );
        assert_eq!(format!("{st:?}"), before);
    }

    #[test]
    fn lifecycle_finalization_blocks_new_pending() {
        let mut st = state();
        let mut candidate = candidate_ctl(&st);
        st.slow.pending_ctl = None;
        let before = format!("{st:?}");
        assert_eq!(
            prepare_lifecycle_request_locked(
                &mut candidate,
                &control(),
                &mut st,
                |_| Ok(()),
                || true
            )
            .unwrap_err(),
            "management finalization is in progress"
        );
        assert_eq!(format!("{st:?}"), before);
    }

    #[test]
    fn lifecycle_authorized_creates_pending_with_original_epoch() {
        let mut st = state();
        let mut candidate = candidate_ctl(&st);
        st.slow.pending_ctl = None;
        assert_eq!(
            prepare_lifecycle_request_locked(
                &mut candidate,
                &control(),
                &mut st,
                |_| Ok(()),
                || false
            ),
            Ok(true)
        );
        let pending = st.slow.pending_ctl.as_ref().unwrap();
        assert_eq!(pending.epoch, EPOCH);
        assert_eq!(pending.audit_id, "new-audit");
        assert_eq!(pending.mpa_state.threshold, 2);
        assert!(pending.mpa_state.approvals.is_empty());
        assert_eq!(pending.timeout_minutes, 30);
    }

    #[test]
    fn c5c5f1b_shutdown_request_requires_independent_mpa_and_audit_mode() {
        let mut st = state();
        st.slow.pending_ctl = None;
        let mut request = candidate_ctl(&state());
        request.kind = MgmtCtlKind::Shutdown;
        let now = Instant::now();
        let mut disabled = control();
        disabled.mpa = CompiledMgmtMpa::Disabled;
        for (mode, config) in [(DaemonMode::Enforce, control()),
            (DaemonMode::Drain, control()), (DaemonMode::Audit, disabled)] {
            assert!(prepare_lifecycle_request_at_locked(
                &mut request, &config, &mut st, |_| Ok(()), || false, mode, now,
            ).is_err());
            assert!(st.slow.pending_ctl.is_none());
        }
        assert!(prepare_lifecycle_request_at_locked(
            &mut request, &control(), &mut st, rejected, || false, DaemonMode::Audit, now,
        ).is_err());
        assert!(st.slow.pending_ctl.is_none());
        let mut wrong_uid = request.clone();
        wrong_uid.initiator_uid = 12345;
        assert!(prepare_lifecycle_request_at_locked(
            &mut wrong_uid, &control(), &mut st, |_| Ok(()), || false, DaemonMode::Audit, now,
        ).is_err());
        assert!(st.slow.pending_ctl.is_none());

        assert_eq!(prepare_lifecycle_request_at_locked(
            &mut request, &control(), &mut st, |_| Ok(()), || false, DaemonMode::Audit, now,
        ), Ok(true));
        let pending = st.slow.pending_ctl.as_ref().unwrap();
        assert_eq!(pending.kind, MgmtCtlKind::Shutdown);
        assert_eq!(pending.epoch, EPOCH);
        assert_eq!(pending.shutdown_deadline, Some(now + Duration::from_secs(1800)));
        assert!(pending.mpa_state.approvals.is_empty());
        let original_id = pending.audit_id.clone();
        let mut duplicate = request.clone();
        duplicate.audit_id = "replacement".into();
        assert!(prepare_lifecycle_request_at_locked(
            &mut duplicate, &control(), &mut st, |_| Ok(()), || false,
            DaemonMode::Audit, now + Duration::from_secs(1),
        ).is_err());
        assert_eq!(st.slow.pending_ctl.as_ref().unwrap().audit_id, original_id);
        discard_expired_shutdown_locked(&mut st, now + Duration::from_secs(1799));
        assert!(st.slow.pending_ctl.is_some());
        discard_expired_shutdown_locked(&mut st, now + Duration::from_secs(1800));
        assert!(st.slow.pending_ctl.is_none());
    }

    #[test]
    fn c5c5f1b_shutdown_vote_checks_identity_epoch_mode_and_expiry() {
        let mut request = candidate_ctl(&state());
        request.kind = MgmtCtlKind::Shutdown;
        request.mpa_state = MpaState {
            threshold: 1, required_roles: HashSet::from(["security_officer".into()]),
            ..Default::default()
        };
        let now = Instant::now();
        request.shutdown_deadline = Some(now + Duration::from_secs(1));
        let independent = UID + 1;
        assert!(validate_shutdown_vote(&request, independent, DaemonMode::Audit, EPOCH, now).is_ok());
        for uid in [0, UID] {
            assert!(validate_shutdown_vote(&request, uid, DaemonMode::Audit, EPOCH, now).is_err());
        }
        assert!(validate_shutdown_vote(&request, independent, DaemonMode::Audit, EPOCH + 1, now).is_err());
        assert!(validate_shutdown_vote(&request, independent, DaemonMode::Enforce, EPOCH, now).is_err());
        assert!(validate_shutdown_vote(&request, independent, DaemonMode::Drain, EPOCH, now).is_err());
        assert!(validate_shutdown_vote(&request, independent, DaemonMode::Audit, EPOCH, now + Duration::from_secs(1)).is_err());
        request.shutdown_deadline = None;
        assert!(validate_shutdown_vote(&request, independent, DaemonMode::Audit, EPOCH, now).is_err());
        assert!(request.mpa_state.approvals.is_empty());
    }

    #[test]
    fn c5c5f1b_shutdown_mismatched_request_preserves_pending() {
        let mut st = state();
        let pending = st.slow.pending_ctl.as_mut().unwrap();
        pending.kind = MgmtCtlKind::Shutdown;
        let before = format!("{st:?}");
        assert!(approve_ctl_locked(&args("STOP"), &mut st, |_| Ok(())).is_err());
        let mut wrong = args("SHUTDOWN");
        wrong.audit_id = Some("different-id".into());
        assert!(approve_ctl_locked(&wrong, &mut st, |_| Ok(())).is_err());
        assert_eq!(format!("{st:?}"), before);
        assert!(deny_ctl_locked(&args("STOP"), &mut st, |_| Ok(())).1.is_none());
        assert_eq!(format!("{st:?}"), before);
    }

    fn final_shutdown_fixture() -> (AppState, MgmtPendingCtl, Instant) {
        let mut st = state();
        let mut pending = candidate_ctl(&st);
        let now = Instant::now();
        pending.kind = MgmtCtlKind::Shutdown;
        pending.audit_id = AUDIT.into();
        pending.timeout_minutes = 30;
        pending.shutdown_deadline = Some(now + Duration::from_secs(1800));
        pending.mpa_state = mpa();
        let action = pending.mpa_state.approvals[&1000].clone();
        pending.mpa_state.approvals.insert(1002, action);
        for (&uid, approval) in &mut pending.mpa_state.approvals {
            let key = blst::min_pk::SecretKey::key_gen(&[(uid % 251) as u8; 32], &[]).unwrap();
            let message = format!("APPROVE:SHUTDOWN:{AUDIT}");
            approval.signature = key.sign(message.as_bytes(), TEAL_DST, &[]).to_bytes().to_vec();
            st.slow.registered_keys.insert(uid, hex::encode(key.sk_to_pk().to_bytes()));
        }
        pending.mpa_state.try_aggregate_for_epoch(EPOCH).unwrap();
        st.slow.pending_ctl = None;
        (st, pending, now)
    }

    #[test]
    fn c5c5f2c_external_selection_blocks_late_final_mpa() {
        use crate::shutdown::{select_shutdown_locked, ShutdownCause};
        let (mut st, pending, now) = final_shutdown_fixture();
        let chosen = select_shutdown_locked(&mut st, ShutdownCause::Sigterm, now).unwrap();
        assert_eq!(chosen.cause(), ShutdownCause::Sigterm);
        assert!(chosen.authorization_details().is_none());
        assert!(commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).is_err());
        assert!(st.authorized_shutdown.is_none());
        assert_eq!(select_shutdown_locked(&mut st, ShutdownCause::Sigint,
            now + Duration::from_secs(1)), Some(chosen));
        let mut next = pending.clone();
        assert!(prepare_lifecycle_request_at_locked(&mut next, &control(), &mut st,
            |_| Ok(()), || false, DaemonMode::Audit, now).is_err());
    }

    #[test]
    fn c5c5f2c_published_mpa_precedes_external_observation() {
        use crate::shutdown::{select_shutdown_locked, ShutdownCause, ShutdownState};
        let (mut st, pending, now) = final_shutdown_fixture();
        commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).unwrap();
        let original = st.authorized_shutdown.clone().unwrap();
        let chosen = select_shutdown_locked(&mut st, ShutdownCause::Sigterm,
            original.authorized_at + Duration::from_secs(3)).unwrap();
        assert_eq!(chosen.cause(), ShutdownCause::AuthorizedManagement);
        assert_eq!(chosen.authorization_details(), Some((AUDIT, EPOCH, UID, 1002)));
        assert_eq!(chosen.selected_at(), original.authorized_at);
        assert_eq!(st.authorized_shutdown, Some(original));
        let mut lifecycle = ShutdownState::default();
        assert_eq!(lifecycle.begin(chosen.cause(), chosen.selected_at(),
            Duration::from_secs(30)), Ok(true));
        let deadline = lifecycle.deadline();
        assert_eq!(lifecycle.begin(ShutdownCause::Sigint, now + Duration::from_secs(5),
            Duration::from_secs(60)), Ok(false));
        assert_eq!(lifecycle.deadline(), deadline);
        assert_eq!(lifecycle.cause(), Some(ShutdownCause::AuthorizedManagement));
    }

    #[test]
    fn c5c5f2c_unverified_trigger_cannot_create_management_authorization() {
        use crate::shutdown::{select_shutdown_locked, ShutdownCause};
        let mut st = state();
        assert!(select_shutdown_locked(&mut st, ShutdownCause::AuthorizedManagement,
            Instant::now()).is_none());
        assert!(st.authorized_shutdown.is_none());
        assert!(st.shutdown_selection.is_none());
    }

    #[test]
    fn c5c5f2c_all_non_mpa_causes_keep_first_selection() {
        use crate::shutdown::{select_shutdown_locked, ShutdownCause};
        let causes = [ShutdownCause::Sigint, ShutdownCause::Sigterm,
            ShutdownCause::UnexpectedWorkerExit, ShutdownCause::StartupFailure];
        for cause in causes {
            let mut st = state();
            let now = Instant::now();
            let chosen = select_shutdown_locked(&mut st, cause, now).unwrap();
            assert_eq!(chosen.cause(), cause);
            assert_eq!(chosen.selected_at(), now);
            for later in causes {
                assert_eq!(select_shutdown_locked(&mut st, later,
                    now + Duration::from_secs(1)), Some(chosen.clone()));
            }
            assert!(chosen.authorization_details().is_none());
            assert!(st.authorized_shutdown.is_none());
        }
    }

    #[tokio::test]
    async fn c5c5f2c_latch_is_authoritative_without_notification() {
        use crate::shutdown::{wait_for_authorized_shutdown_with, ShutdownCause};
        let (mut st, pending, now) = final_shutdown_fixture();
        commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).unwrap();
        let st = tokio::sync::Mutex::new(st);
        let wake = tokio::sync::Notify::new();
        let chosen = tokio::time::timeout(Duration::from_secs(2),
            wait_for_authorized_shutdown_with(&st, &wake)).await.unwrap();
        assert_eq!(chosen.cause(), ShutdownCause::AuthorizedManagement);
        assert!(st.lock().await.authorized_shutdown.is_some());
    }

    #[tokio::test]
    async fn c5c5f2c_waiter_rechecks_latch_after_wakeup() {
        use crate::shutdown::{wait_for_authorized_shutdown_with, ShutdownCause};
        let (st, pending, now) = final_shutdown_fixture();
        let st = tokio::sync::Mutex::new(st);
        let wake = tokio::sync::Notify::new();
        // An early or spurious notification is not an authorization.
        wake.notify_one();
        let mut waiter = Box::pin(wait_for_authorized_shutdown_with(&st, &wake));
        tokio::select! {
            biased;
            _ = &mut waiter => panic!("unverified wakeup selected shutdown"),
            _ = std::future::ready(()) => {}
        }
        {
            let mut guard = st.lock().await;
            commit_shutdown_request_locked(&mut guard, &pending, 1002, &control(),
                EPOCH, DaemonMode::Audit, now, |_| Ok(())).unwrap();
        }
        wake.notify_one();
        let chosen = tokio::time::timeout(Duration::from_secs(2), waiter).await.unwrap();
        assert_eq!(chosen.cause(), ShutdownCause::AuthorizedManagement);
        assert!(st.lock().await.authorized_shutdown.is_some());
    }

    #[tokio::test]
    async fn c5c5f2c_cancelled_waiter_does_not_consume_authorization() {
        use crate::shutdown::{wait_for_authorized_shutdown_with, ShutdownCause};
        let (st, pending, now) = final_shutdown_fixture();
        let st = tokio::sync::Mutex::new(st);
        let wake = tokio::sync::Notify::new();
        let mut first = Box::pin(wait_for_authorized_shutdown_with(&st, &wake));
        tokio::select! {
            biased;
            _ = &mut first => panic!("missing authorization"),
            _ = std::future::ready(()) => {}
        }
        drop(first);
        {
            let mut guard = st.lock().await;
            commit_shutdown_request_locked(&mut guard, &pending, 1002, &control(),
                EPOCH, DaemonMode::Audit, now, |_| Ok(())).unwrap();
        }
        wake.notify_one();
        let chosen = tokio::time::timeout(Duration::from_secs(2),
            wait_for_authorized_shutdown_with(&st, &wake)).await.unwrap();
        assert_eq!(chosen.cause(), ShutdownCause::AuthorizedManagement);
        assert!(st.lock().await.authorized_shutdown.is_some());
    }

    #[test]
    fn c5c5f1c_shutdown_final_commit_is_single_and_immutable() {
        let (mut st, pending, now) = final_shutdown_fixture();
        assert!(commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).is_ok());
        let request = st.authorized_shutdown.clone().unwrap();
        assert_eq!(request.audit_id, AUDIT);
        assert_eq!(request.epoch, EPOCH);
        assert_eq!(request.final_approver_uid, 1002);
        assert_eq!(request.initiator_uid, UID);
        assert!(commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).is_err());
        let mut next = candidate_ctl(&state());
        assert!(prepare_lifecycle_request_at_locked(&mut next, &control(), &mut st,
            |_| Ok(()), || false, DaemonMode::Audit, now).is_err());
        assert_eq!(st.authorized_shutdown, Some(request));
    }

    #[test]
    fn c5c5f1c_shutdown_final_rejects_stale_unverified_or_expired() {
        let (mut st, pending, now) = final_shutdown_fixture();
        for (uid, epoch, mode, time) in [
            (0, EPOCH, DaemonMode::Audit, now),
            (UID, EPOCH, DaemonMode::Audit, now),
            (1003, EPOCH, DaemonMode::Audit, now),
            (1002, EPOCH + 1, DaemonMode::Audit, now),
            (1002, EPOCH, DaemonMode::Enforce, now),
            (1002, EPOCH, DaemonMode::Drain, now),
            (1002, EPOCH, DaemonMode::Audit, now + Duration::from_secs(1800)),
        ] {
            assert!(commit_shutdown_request_locked(&mut st, &pending, uid, &control(),
                epoch, mode, time, |_| Ok(())).is_err());
            assert!(st.authorized_shutdown.is_none());
        }
        assert!(commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, rejected).is_err());
        assert!(st.authorized_shutdown.is_none());
    }

    #[test]
    fn c5c5f1c_shutdown_final_rejects_changed_keys_and_request() {
        let (mut st, mut pending, now) = final_shutdown_fixture();
        let original = pending.audit_id.clone();
        pending.audit_id = Uuid::new_v4().to_string();
        assert!(commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).is_err());
        pending.audit_id = original;
        st.slow.registered_keys.remove(&1000);
        assert!(commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).is_err());
        assert!(st.authorized_shutdown.is_none());
    }

    #[test]
    fn c5c5f1c_shutdown_final_rejects_lost_quorum_or_changed_config() {
        let (mut st, mut pending, now) = final_shutdown_fixture();
        let mut changed = control();
        changed.initiator_uids.clear();
        assert!(commit_shutdown_request_locked(&mut st, &pending, 1002, &changed,
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).is_err());
        pending.mpa_state.approvals.remove(&1000);
        assert!(commit_shutdown_request_locked(&mut st, &pending, 1002, &control(),
            EPOCH, DaemonMode::Audit, now, |_| Ok(())).is_err());
        assert!(st.authorized_shutdown.is_none());
    }

    // Use genuine BLS signatures for a locally constructed two-person approval.
    fn fulfilled_mpa() -> MpaState {
        let mut mpa = mpa();
        let mut second = mpa.approvals.get(&1000).unwrap().clone();
        second.account = "final-officer".into();
        mpa.approvals.insert(UID, second);
        for (uid, action) in &mut mpa.approvals {
            let key = blst::min_pk::SecretKey::key_gen(&[(*uid % 251) as u8; 32], &[]).unwrap();
            action.signature = key.sign(b"APPROVE:42", TEAL_DST, &[]).to_bytes().to_vec();
        }
        mpa
    }

    #[test]
    fn mpa_final_recorded_approval_survives_logout() {
        let st = state(); // No active login sessions in this fixture.
        assert!(st.slow.active_login_sessions.is_empty());
        let mut mpa = fulfilled_mpa();
        assert!(mpa.is_fulfilled());
        mpa.try_aggregate().unwrap();
        assert_eq!(mpa.approvals.len(), 2);
        assert_eq!(mpa.aggregated_signature.as_ref().unwrap().len(), 96);
    }

    #[test]
    fn mpa_final_invalid_signature_fails_aggregation() {
        let mut mpa = fulfilled_mpa();
        mpa.approvals.get_mut(&UID).unwrap().signature = vec![0];
        assert!(mpa.is_fulfilled());
        assert!(mpa.try_aggregate().is_err());
        assert!(mpa.aggregated_signature.is_none());
    }

    #[test]
    fn mpa_final_draft_rejected_preserves_approved_map() {
        let mut st = state();
        let before = st.fast.approved.clone();
        assert_eq!(
            publish_approved_draft_locked(DRAFT, EPOCH, ApprovedTicket::default(), &mut st, rejected),
            Err(ERROR.into())
        );
        assert_eq!(st.fast.approved, before);
    }

    #[test]
    fn mpa_final_draft_authorized_publishes() {
        let mut st = state();
        let ticket = ApprovedTicket {
            ticket_id: DRAFT.into(),
            epoch: EPOCH,
            ..ApprovedTicket::default()
        };
        publish_approved_draft_locked(DRAFT, EPOCH, ticket, &mut st, |_| Ok(()))
            .unwrap();
        assert!(st.fast.approved.contains_key(DRAFT));
    }

    #[test]
    fn c2d_mixed_epoch_quorum_is_rejected_without_aggregation() {
        let mut mpa = fulfilled_mpa();
        mpa.approvals.get_mut(&UID).unwrap().epoch = EPOCH - 1;
        assert!(mpa.is_fulfilled());
        assert!(mpa.try_aggregate_for_epoch(EPOCH).is_err());
        assert!(mpa.aggregated_signature.is_none());
        // The stale quorum must also be rejected before a new signature is recorded.
        let before = format!("{mpa:?}");
        assert!(mpa.insert_approver(&args(DRAFT), EPOCH).is_err());
        assert_eq!(format!("{mpa:?}"), before);
    }

    #[test]
    fn c2d_current_epoch_quorum_aggregates_but_zero_does_not() {
        let mut mpa = fulfilled_mpa();
        assert!(mpa.try_aggregate_for_epoch(0).is_err());
        assert!(mpa.aggregated_signature.is_none());
        mpa.try_aggregate_for_epoch(EPOCH).unwrap();
        assert_eq!(mpa.aggregated_signature.as_ref().unwrap().len(), 96);
    }

    #[test]
    fn c2d_draft_registration_rejects_zero_epoch_or_wrong_rule() {
        let mut st = state();
        let before = format!("{st:?}");
        let mut draft = candidate_draft(&st);
        draft.epoch = 0;
        assert!(register_draft_locked("new-rule", draft, &mut st, |_| Ok(()), || true).is_err());
        let draft = candidate_draft(&st);
        assert!(register_draft_locked("wrong-rule", draft, &mut st, |_| Ok(()), || true).is_err());
        assert_eq!(format!("{st:?}"), before);
    }

    #[test]
    fn c2d_draft_publication_rejects_wrong_epoch_or_id() {
        let mut st = state();
        let before = st.fast.approved.clone();
        for (expected, epoch, id) in [
            (EPOCH, EPOCH - 1, DRAFT), (EPOCH, EPOCH + 1, DRAFT),
            (0, 0, DRAFT), (EPOCH, EPOCH, "T-other"),
        ] {
            let ticket = ApprovedTicket {
                ticket_id: id.into(), epoch, ..ApprovedTicket::default()
            };
            assert!(publish_approved_draft_locked(DRAFT, expected, ticket, &mut st, |_| Ok(())).is_err());
            assert_eq!(st.fast.approved, before);
        }
    }

    #[test]
    fn c3e_switch_clears_every_pending_approval_but_preserves_identity() {
        let mut st = state();
        st.fast.approved.insert(DRAFT.into(), ApprovedTicket {
            ticket_id: DRAFT.into(), epoch: EPOCH, ..ApprovedTicket::default()
        });
        let key_before = st.slow.registered_keys.clone();
        st.slow.active_login_sessions.insert(42, teal_policy_engine::ir::RegisteredSession {
            uid: UID,
            source_ip: None,
            auth_method: None,
            pam_service: "lightdm".into(),
            session_kind: teal_policy_engine::ir::LoginSessionKind::Gui,
            session_tty: "tty1".into(),
        });
        assert!(!st.fast.drafts.is_empty());
        assert!(!st.fast.approved.is_empty());
        assert!(!st.slow.pending_requests.is_empty());
        assert!(st.slow.pending_ctl.is_some());
        clear_pending_approvals(&mut st);
        assert!(st.fast.drafts.is_empty());
        assert!(st.fast.approved.is_empty());
        assert!(st.slow.pending_requests.is_empty());
        assert!(st.slow.pending_ctl.is_none());
        assert_eq!(st.slow.registered_keys, key_before);
        assert_eq!(st.slow.active_login_sessions.get(&42).unwrap().uid, UID);
        assert!(!st.is_flushed);
    }

    #[test]
    fn c4c4_transition_clears_authorization_but_preserves_audit_records() {
        use crate::types::{ticket_audit_key, TicketAuditRecord};

        let mut st = state();
        st.fast.approved.insert(DRAFT.into(), ApprovedTicket {
            ticket_id: DRAFT.into(), epoch: EPOCH, ..ApprovedTicket::default()
        });
        let keys_before = st.slow.registered_keys.clone();
        let store = TicketAuditStore::new();
        let id = "T-000000042";
        // A local store prevents this test from retiring other tests' records.
        for epoch in [EPOCH - 1, EPOCH, EPOCH + 1] {
            let metadata = TicketAuditMetadata {
                ticket_id: id.into(), epoch, object: format!("/epoch-{epoch}"),
                ..Default::default()
            };
            store.insert(ticket_audit_key(epoch, id), TicketAuditRecord::new(metadata));
        }

        invalidate_ephemeral_approvals_locked(&mut st, &store, EPOCH + 1);
        assert!(st.fast.drafts.is_empty());
        assert!(st.fast.approved.is_empty());
        assert!(st.slow.pending_requests.is_empty());
        assert!(st.slow.pending_ctl.is_none());
        assert_eq!(st.slow.registered_keys, keys_before);
        assert_eq!(store.len(), 3);
        for epoch in [EPOCH - 1, EPOCH, EPOCH + 1] {
            let record = store.get(&ticket_audit_key(epoch, id)).unwrap();
            assert_eq!(record.metadata.epoch, epoch);
            assert_eq!(record.metadata.object, format!("/epoch-{epoch}"));
            assert_eq!(record.retired_at.is_some(), epoch < EPOCH + 1);
        }
    }

    #[tokio::test]
    async fn c3e_delayed_entry_approval_is_rejected_after_switch() {
        let (writer, mut rx) = crate::netlink::ticket_transition_test_writer(ENTRY_EPOCH + 1);
        let state = Mutex::new(state());
        assert!(queue_final_entry_approval(ENTRY, ENTRY_EPOCH, &writer, &state, |_| Ok(())).await.is_err());
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn c2d_zero_epoch_entry_never_queues_approve() {
        let (writer, mut rx) = crate::netlink::ticket_transition_test_writer(ENTRY_EPOCH);
        let state = Mutex::new(state());
        assert!(queue_final_entry_approval(ENTRY, 0, &writer, &state, |_| Ok(())).await.is_err());
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    fn c2d_cache_fixture() -> (PendingEntry, TicketPayload, TicketAuditMetadata) {
        let mut entry = state().slow.pending_requests.remove(&ENTRY).unwrap();
        // Keep the original requester's attestation, not the final approver's.
        entry.subject.verified_loginuid_at_request = Some(UID);
        let ticket_id = crate::types::next_audit_ticket_id();
        let payload = TicketPayload {
            uid: UID, op: 1, prog_dev: 1, prog_ino: 2,
            script_dev: 0, script_ino: 0, applet_hash: 0,
            target_dev: 1, target_ino: 3, new_target_dev: 0, new_target_ino: 0,
            expires_in_sec: 60, flags: 0, uses_left: 1,
            ticket_id: ticket_id.clone(), epoch: entry.policy_epoch, audit_flags: 0,
        };
        let metadata = TicketAuditMetadata {
            ticket_id, epoch: entry.policy_epoch,
            rule_id: entry.rule_id.clone().unwrap(), uid: payload.uid,
            ..TicketAuditMetadata::default()
        };
        (entry, payload, metadata)
    }

    #[tokio::test]
    async fn c2d_entry_cache_failure_does_not_publish_metadata() {
        let (mut entry, payload, metadata) = c2d_cache_fixture();
        let id = metadata.ticket_id.clone();
        let (writer, mut rx) = crate::netlink::ticket_transition_test_writer(entry.policy_epoch);
        let state = Mutex::new(state());
        queue_final_entry_approval(ENTRY, entry.policy_epoch, &writer, &state, |_| Ok(())).await.unwrap();
        let mut stale = payload.clone();
        stale.epoch -= 1;
        assert!(queue_prepared_entry_cache(&writer, &entry, stale, metadata.clone()).await.is_err());
        let guard = writer.begin_ticket_transition().unwrap();
        assert!(queue_prepared_entry_cache(&writer, &entry, payload.clone(), metadata.clone()).await.is_err());
        drop(guard);
        let mut wrong_metadata = metadata.clone();
        wrong_metadata.epoch += 1;
        assert!(queue_prepared_entry_cache(&writer, &entry, payload.clone(), wrong_metadata).await.is_err());
        entry.subject.verified_loginuid_at_request = None;
        assert!(!queue_prepared_entry_cache(&writer, &entry, payload.clone(), metadata.clone()).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), crate::netlink::NetlinkSendRequest::Approve(ENTRY, e) if e == entry.policy_epoch));
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        drop(rx);
        entry.subject.verified_loginuid_at_request = Some(UID);
        assert!(queue_prepared_entry_cache(&writer, &entry, payload, metadata).await.is_err());
        assert!(!crate::types::ticket_audit_metadata_contains_id(&id));
    }

    #[tokio::test]
    async fn c2d_entry_cache_success_preserves_epoch_and_order() {
        use crate::netlink::NetlinkSendRequest;
        let (entry, payload, metadata) = c2d_cache_fixture();
        let id = metadata.ticket_id.clone();
        let epoch = entry.policy_epoch;
        let (writer, mut rx) = crate::netlink::ticket_transition_test_writer(entry.policy_epoch);
        let state = Mutex::new(state());
        queue_final_entry_approval(ENTRY, epoch, &writer, &state, |_| Ok(())).await.unwrap();
        assert!(!crate::types::ticket_audit_metadata_contains_id(&id));
        assert!(queue_prepared_entry_cache(&writer, &entry, payload, metadata.clone()).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Approve(ENTRY, e) if e == epoch));
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t) if t.epoch == epoch && t.ticket_id == id));
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        let (_, actual) = TICKET_AUDIT_RECORDS.remove(&crate::types::ticket_audit_key(epoch, &id)).unwrap();
        assert_eq!(actual.metadata, metadata);
    }

    #[tokio::test]
    async fn mpa_final_entry_revoked_while_queue_full() {
        use crate::netlink::{ticket_transition_test_writer, NetlinkSendRequest};
        let (writer, mut rx) = ticket_transition_test_writer(ENTRY_EPOCH);
        let mut initial = state();
        initial.slow.registered_keys.insert(UID, KEY.into());
        let state = Mutex::new(initial);
        let capacity = writer.tx.capacity();
        assert!(capacity > 0);
        for _ in 0..capacity {
            assert!(writer.tx.try_send(NetlinkSendRequest::Approve(99, 1)).is_ok());
        }
        let mut future = Box::pin(queue_final_entry_approval(
            ENTRY, ENTRY_EPOCH, &writer, &state, rejected,
        ));
        assert_waiting(future.as_mut()).await;
        state.lock().await.slow.registered_keys.remove(&UID);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetlinkSendRequest::Approve(99, 1)
        ));
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(5), future)
                .await
                .unwrap(),
            Err(ERROR.into())
        );
        for _ in 1..capacity {
            assert!(matches!(
                rx.try_recv().unwrap(),
                NetlinkSendRequest::Approve(99, 1)
            ));
        }
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(writer.tx.capacity(), capacity);
    }

    #[tokio::test]
    async fn mpa_final_entry_closed_queue_rejected() {
        let (writer, rx) = crate::netlink::ticket_transition_test_writer(ENTRY_EPOCH);
        drop(rx);
        let state = Mutex::new(state());
        assert!(
            queue_final_entry_approval(ENTRY, ENTRY_EPOCH, &writer, &state, |_| panic!(
                "closed queue must fail before validation"
            ))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn mpa_final_entry_authorized_queues_once() {
        use crate::netlink::{ticket_transition_test_writer, NetlinkSendRequest};
        let (writer, mut rx) = ticket_transition_test_writer(ENTRY_EPOCH);
        let state = Mutex::new(state());
        queue_final_entry_approval(ENTRY, ENTRY_EPOCH, &writer, &state, |_| Ok(()))
            .await
            .unwrap();
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetlinkSendRequest::Approve(ENTRY, ENTRY_EPOCH)
        ));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn mpa_final_lifecycle_rejected_after_aggregation() {
        let mut mpa = fulfilled_mpa();
        mpa.try_aggregate().unwrap();
        let (writer, mut rx) = crate::netlink::ticket_transition_test_writer(ENTRY_EPOCH);
        let result = after_revalidation(
            std::future::ready(Err::<(), _>("SessionNotRegistered")),
            || writer.mode_switch_verified(ModeSwitchRequest::new(1, 0, 1, [0; 32]).unwrap()),
        )
        .await;
        assert!(matches!(result, Err("SessionNotRegistered")));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    // Poll once while another request owns the lifecycle lock. No sleeps or
    // scheduler timing assumptions are needed to establish contention.
    async fn assert_waiting<F: std::future::Future>(mut future: std::pin::Pin<&mut F>) {
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn lifecycle_contention_revalidates_key_after_wait() {
        use std::time::Duration;
        use tokio::time::timeout;
        let state = Mutex::new(state());
        let owner = timeout(Duration::from_secs(5), MGMT_EXEC_LOCK.lock())
            .await
            .unwrap();
        {
            let mut st = state.lock().await;
            st.slow.registered_keys.insert(UID, KEY.into());
            st.slow.pending_ctl = None;
        }
        let mut waiter = std::pin::pin!(async {
            let _lifecycle = MGMT_EXEC_LOCK.lock().await;
            let mut st = state.lock().await;
            let draft = candidate_draft(&st);
            register_draft_locked("new-rule", draft, &mut st, rejected, || true)
        });
        assert_waiting(waiter.as_mut()).await;
        // Simulate REGISTER winning the lifecycle lock before the TICKET.
        {
            let mut st = state.lock().await;
            register_key_locked(UID, "replacement-key".into(), &mut st, |_| Ok(())).unwrap();
        }
        drop(owner);
        assert_eq!(
            timeout(Duration::from_secs(5), waiter)
                .await
                .unwrap()
                .unwrap_err(),
            ERROR
        );
        assert!(!state.lock().await.fast.drafts.contains_key("T-new"));
    }

    #[tokio::test]
    async fn lifecycle_contention_pending_not_overwritten() {
        use std::time::Duration;
        use tokio::time::timeout;
        let mut initial = state();
        let mut first = candidate_ctl(&initial);
        let mut second = first.clone();
        second.audit_id = "second-audit".into();
        initial.slow.pending_ctl = None;
        let state = Mutex::new(initial);
        let owner = timeout(Duration::from_secs(5), MGMT_EXEC_LOCK.lock())
            .await
            .unwrap();
        let mut waiter = std::pin::pin!(async {
            let _lifecycle = MGMT_EXEC_LOCK.lock().await;
            let mut st = state.lock().await;
            prepare_lifecycle_request_locked(&mut second, &control(), &mut st, |_| Ok(()), || false)
        });
        assert_waiting(waiter.as_mut()).await;
        {
            let mut st = state.lock().await;
            assert_eq!(
                prepare_lifecycle_request_locked(
                    &mut first,
                    &control(),
                    &mut st,
                    |_| Ok(()),
                    || false
                ),
                Ok(true)
            );
        }
        drop(owner);
        assert_eq!(
            timeout(Duration::from_secs(5), waiter)
                .await
                .unwrap()
                .unwrap_err(),
            "FLUSH is already pending"
        );
        assert_eq!(
            state
                .lock()
                .await
                .slow
                .pending_ctl
                .as_ref()
                .unwrap()
                .audit_id,
            "new-audit"
        );
    }

    #[tokio::test]
    async fn lifecycle_contention_finalization_reservation_released() {
        use std::time::Duration;
        use tokio::time::timeout;
        let _lifecycle = timeout(Duration::from_secs(5), MGMT_EXEC_LOCK.lock())
            .await
            .unwrap();
        assert!(MGMT_APPROVAL_EXECUTING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok());
        let execution = MgmtApprovalExecution;
        let mut st = state();
        let mut candidate = candidate_ctl(&st);
        st.slow.pending_ctl = None;
        let mut direct = control();
        direct.mpa = CompiledMgmtMpa::Disabled;
        for ctl in [&control(), &direct] {
            assert_eq!(
                prepare_lifecycle_request_locked(
                    &mut candidate,
                    ctl,
                    &mut st,
                    |_| Ok(()),
                    || MGMT_APPROVAL_EXECUTING.load(Ordering::Acquire)
                )
                .unwrap_err(),
                "management finalization is in progress"
            );
            assert!(st.slow.pending_ctl.is_none());
        }
        drop(execution);
        assert!(!MGMT_APPROVAL_EXECUTING.load(Ordering::Acquire));
        assert_eq!(
            prepare_lifecycle_request_locked(
                &mut candidate,
                &direct,
                &mut st,
                |_| Ok(()),
                || MGMT_APPROVAL_EXECUTING.load(Ordering::Acquire)
            ),
            Ok(false)
        );
        assert!(st.slow.pending_ctl.is_none());
    }
}

#[cfg(test)]
mod management_login_effect_gate_tests {
    use super::*;
    use std::future::ready;

    #[tokio::test]
    async fn rejected_does_not_construct_or_poll_operation() {
        let result = after_revalidation(
            ready(Err("SessionNotRegistered")),
            || -> std::future::Ready<()> {
                panic!("operation constructed after failed authorization")
            },
        )
        .await;
        assert_eq!(result, Err("SessionNotRegistered"));
    }

    #[tokio::test]
    async fn rejected_preserves_file_and_message_queue() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        fs::write(&path, b"original").unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let result = after_revalidation(ready(Err("EpochChanged")), || async {
            fs::write(&path, b"changed").unwrap();
            tx.send(1u32).await.unwrap();
        })
        .await;
        assert_eq!(result, Err("EpochChanged"));
        assert_eq!(fs::read(&path).unwrap(), b"original");
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn authorized_runs_operation_once_after_validation() {
        let phase = std::cell::Cell::new(0);
        let result = after_revalidation(
            async {
                phase.set(1);
                Ok::<(), &str>(())
            },
            || {
                assert_eq!(phase.get(), 1);
                phase.set(2);
                async {
                    assert_eq!(phase.get(), 2);
                    phase.set(3);
                    42
                }
            },
        )
        .await;
        assert_eq!(result, Ok(42));
        assert_eq!(phase.get(), 3);
    }

    #[tokio::test]
    async fn authorized_preserves_operation_error() {
        let result = after_revalidation(ready(Ok::<(), &str>(())), || {
            ready(Err::<(), _>("operation failed"))
        })
        .await;
        assert_eq!(result, Ok(Err("operation failed")));
    }
}

#[cfg(test)]
mod management_login_ticket_transition_tests {
    use super::*;
    use crate::netlink::ticket_transition_test_writer;
    use std::future::Future;
    use std::time::Duration;

    #[tokio::test]
    async fn ticket_transition_revalidation_error_releases_both_locks() {
        async fn run(writer: &NlWriter) -> Result<(), String> {
            let _lifecycle = MGMT_EXEC_LOCK.lock().await;
            let _transition = writer
                .begin_ticket_transition()
                .map_err(|e| e.to_string())?;
            after_revalidation(
                async {
                    assert!(writer.ticket_transition_active());
                    Err::<(), _>("SessionNotRegistered".to_string())
                },
                || writer.mode_switch_verified(ModeSwitchRequest::new(1, 0, 1, [0; 32]).unwrap()),
            )
            .await?
            .map_err(|e| e.to_string())?;
            Ok(())
        }
        let (writer, mut rx) = ticket_transition_test_writer(1);
        let outcome = tokio::time::timeout(Duration::from_secs(5), run(&writer))
            .await
            .unwrap();
        assert_eq!(outcome.unwrap_err(), "SessionNotRegistered");
        assert!(!writer.ticket_transition_active());
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let _lifecycle = tokio::time::timeout(Duration::from_secs(5), MGMT_EXEC_LOCK.lock())
            .await
            .unwrap();
        let _transition = writer.begin_ticket_transition().unwrap();
    }

    #[tokio::test]
    async fn ticket_transition_precommit_cancellation_releases_both_locks() {
        let (writer, mut rx) = ticket_transition_test_writer(1);
        let lifecycle = tokio::time::timeout(Duration::from_secs(5), MGMT_EXEC_LOCK.lock())
            .await
            .unwrap();
        let mut operation = Box::pin(async {
            let _lifecycle = lifecycle;
            let _transition = writer.begin_ticket_transition().unwrap();
            std::future::pending::<()>().await;
        });
        std::future::poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(writer.ticket_transition_active());
        assert!(MGMT_EXEC_LOCK.try_lock().is_err());
        drop(operation);
        assert!(!writer.ticket_transition_active());
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let _lifecycle = tokio::time::timeout(Duration::from_secs(5), MGMT_EXEC_LOCK.lock())
            .await
            .unwrap();
        let _transition = writer.begin_ticket_transition().unwrap();
    }
}


#[cfg(test)]
mod c5c5f1b_shutdown_wire_tests {
    use super::*;

    const AUDIT: &str = "123e4567-e89b-12d3-a456-426614174000";

    #[test]
    fn c5c5f1b_shutdown_signed_request_and_votes() {
        let key = blst::min_pk::SecretKey::key_gen(&[71u8; 32], &[]).unwrap();
        let public = hex::encode(key.sk_to_pk().to_bytes());
        let mut request = parse_args("SHUTDOWN placeholder", DecisionKind::Shutdown, 1001).unwrap();
        request.sig_hex = hex::encode(key.sign(b"SHUTDOWN:", TEAL_DST, &[]).to_bytes());
        assert!(verify_request(&public, DecisionKind::Shutdown, &request).is_ok());
        assert!(verify_request(&public, DecisionKind::Stop, &request).is_err());

        for kind in [DecisionKind::Approve, DecisionKind::Deny] {
            let mut vote = parse_args(&format!("{} SHUTDOWN {AUDIT} placeholder", kind.as_str()), kind, 1002).unwrap();
            let message = format!("{}:SHUTDOWN:{AUDIT}", kind.as_str());
            assert_eq!(decision_message(kind, &vote).unwrap(), message);
            vote.sig_hex = hex::encode(key.sign(message.as_bytes(), TEAL_DST, &[]).to_bytes());
            assert!(verify_request(&public, kind, &vote).is_ok());
            vote.audit_id = Some("123e4567-e89b-12d3-a456-426614174001".into());
            assert!(verify_request(&public, kind, &vote).is_err());
            vote.audit_id = Some(AUDIT.into());
            vote.id = "STOP".into();
            assert!(verify_request(&public, kind, &vote).is_err());
        }
    }

    #[test]
    fn c5c5f1b_shutdown_rejects_malformed_commands() {
        for cmd in ["SHUTDOWN", "SHUTDOWN signature extra", "STOP signature"] {
            assert!(parse_args(cmd, DecisionKind::Shutdown, 1001).is_err());
        }
        for cmd in [
            "APPROVE SHUTDOWN signature".to_owned(),
            "APPROVE SHUTDOWN invalid signature".to_owned(),
            format!("APPROVE shutdown {AUDIT} signature"),
            format!("APPROVE SHUTDOWN {AUDIT} hash signature"),
        ] {
            assert!(parse_args(&cmd, DecisionKind::Approve, 1002).is_err());
        }
    }
}

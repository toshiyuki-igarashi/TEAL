// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
// teald/src/pam_server.rs

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(test)]
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, MutexGuard, Semaphore};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio::time::{timeout, timeout_at, Instant as TokioInstant};

use teal_common::{
    is_supported_login_service, PamLoginNotification, PAM_SOCKET_PATH, TEAL_SOCKET_ROOT,
};
use teal_policy_engine::ir::{LoginSessionKind, RegisteredSession};

use crate::peer_identity::{PamPeerIdentity, PeerLifetime, PeerProcess};
use crate::shutdown::worker::{AdmissionError, WorkerGate, WorkerProgress};
use crate::state::app_state;
use crate::types::AppState;

const MAX_PAM_EVENT_BYTES: usize = 8 * 1024;
const PAM_READ_TIMEOUT: Duration = Duration::from_secs(2);
const PAM_REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const PAM_LOGIN_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
// E6a: shortest measured interval meeting the retry CPU budget in QEMU.
const PAM_ACCEPT_RETRY_INTERVAL: Duration = Duration::from_millis(750);
const MAX_CONCURRENT_PAM_CONNECTIONS: usize = 64;

// Serialize LOGIN/LOGOUT and peer expiry to prevent reorder in teald.
static PAM_EVENT_LOCK: Mutex<()> = Mutex::const_new(());

// Only PAM processing and its exit watchers mutate session state. Lock order:
// PAM_EVENT_LOCK -> watches -> AppState. Never await task completion while holding AppState.
struct PamWatchState {
    tasks: HashMap<u32, JoinHandle<()>>,
    // Only the tracked listener retains naturally completed handles for join.
    // Reap before processing the next event; no new watch can be published
    // behind an unreaped handle. Legacy listener behavior remains unchanged.
    tracked: bool,
    retired: Vec<JoinHandle<()>>,
    failures: u64,
}

impl PamWatchState {
    fn new() -> Self {
        Self {
            tasks: HashMap::new(),
            tracked: false,
            retired: Vec::new(),
            failures: 0,
        }
    }

    fn record_join(&mut self, result: Result<(), JoinError>, expected_abort: bool) {
        match result {
            Err(err) if expected_abort && err.is_cancelled() => {}
            Err(err) => {
                self.failures = self.failures.saturating_add(1);
                eprintln!("[ERROR] teald-PAM: session watch join failed: {err}");
            }
            Ok(()) if expected_abort => {
                self.failures = self.failures.saturating_add(1);
                eprintln!("[ERROR] teald-PAM: watch exited without retirement");
            }
            Ok(()) => {}
        }
    }

    // These tasks have passed expiry's state mutation and will never acquire
    // PAM_EVENT_LOCK again. Join with the existing LOGIN deadline; retain the
    // handle on timeout or cancellation. No AppState guard is held.
    async fn reap_retired(&mut self, budget: &PamLockBudget) -> io::Result<()> {
        while let Some(task) = self.retired.last_mut() {
            let result = match budget.deadline {
                Some(deadline) => timeout_at(deadline, task)
                    .await
                    .map_err(|_| budget.timed_out("RETIRED_WATCH_JOIN"))?,
                None => task.await,
            };
            self.retired.pop();
            self.record_join(result, false);
            budget.check("RETIRED_WATCH_JOIN")?;
        }
        Ok(())
    }
}

pub struct PamListener {
    listener: UnixListener,
    watches: Arc<Mutex<PamWatchState>>,
}

// LightDM's PAM peer lifetime has not yet been validated on the workstation.
// Preserve its existing behavior until that service is explicitly verified.
fn monitor_service(service: &str) -> bool {
    matches!(service, "sshd" | "login")
}

fn watch_error(err: impl std::fmt::Debug) -> io::Error {
    io::Error::new(
        io::ErrorKind::Other,
        format!("PAM session watch rejected: {err:?}"),
    )
}

#[cfg(test)]
async fn expire_watch(
    event_lock: &Mutex<()>,
    watches: &Mutex<PamWatchState>,
    state: &Mutex<AppState>,
    sid: u32,
    loginuid: u32,
    generation: u64,
) {
    expire_watch_with_result(event_lock, watches, state, sid, loginuid, generation, false).await;
}

async fn expire_watch_with_result(
    event_lock: &Mutex<()>,
    watches: &Mutex<PamWatchState>,
    state: &Mutex<AppState>,
    sid: u32,
    loginuid: u32,
    generation: u64,
    wait_failed: bool,
) {
    let _event = event_lock.lock().await;
    {
        let mut watches = watches.lock().await;
        if watches.tracked && wait_failed {
            watches.failures = watches.failures.saturating_add(1);
        }
        let mut state = state.lock().await;
        if state
            .slow
            .session_watches
            .remove_if_matches(sid, loginuid, generation)
            .is_none()
        {
            return;
        }
        // Retain our own handle only on the tracked path. It is joined by
        // a later event or the shutdown owner, never by this task itself.
        if let Some(task) = watches.tasks.remove(&sid) {
            if watches.tracked {
                watches.retired.push(task);
            }
        }
        if state
            .slow
            .active_login_sessions
            .get(&sid)
            .is_some_and(|s| s.uid == loginuid)
        {
            state.slow.active_login_sessions.remove(&sid);
        }
    }
    eprintln!("[TEAL-AUDIT] SESSION_PEER_EXIT sid={sid} uid={loginuid} generation={generation}");
}

/// PAM ソケットの配置先が安全であることを確認する。
/// /run/teal は他の TEAL ソケットとも共有するため 0700 を要求しない。
fn verify_socket_directory() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "teald PAM listener must run as root",
        ));
    }

    fs::create_dir_all(TEAL_SOCKET_ROOT)?;
    let meta = fs::symlink_metadata(TEAL_SOCKET_ROOT)?;

    if !meta.is_dir() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "unsafe PAM socket directory: {} (uid={}, mode={:o})",
                TEAL_SOCKET_ROOT,
                meta.uid(),
                meta.mode() & 0o7777
            ),
        ));
    }

    Ok(())
}

// A startup probe only needs to distinguish a refused connection from a
// live or indeterminate endpoint. Never wait for an accept queue to drain.
fn probe_pam_socket(path: &str) -> io::Result<OwnedFd> {
    let bytes = path.as_bytes();
    // SAFETY: sockaddr_un contains only integer fields; zero is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid PAM socket pathname",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = src as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    // SAFETY: valid Linux socket parameters; both flags are set atomically.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a fresh owned FD. Drop closes it on all paths.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: addr is initialized and len covers its used bytes.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            len as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(fd)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// root 所有の残存ソケットに限り削除する。
/// 動作中の別リスナー、symlink、通常ファイル等は削除せず起動を拒否する。
fn remove_stale_pam_socket(path: &str) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };

    if meta.uid() != 0 || !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to remove non-root or non-socket path: {path}"),
        ));
    }

    match probe_pam_socket(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("PAM socket already has an active listener: {path}"),
        )),
        Err(err) if err.raw_os_error() == Some(libc::ECONNREFUSED) => {
            // A changed pathname must not be deleted. This is an additional
            // check, not atomic protection against concurrent privileged bind/unlink.
            let current = fs::symlink_metadata(path)?;
            if current.uid() != 0
                || !current.file_type().is_socket()
                || current.dev() != meta.dev()
                || current.ino() != meta.ino()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("PAM socket changed during stale check: {path}"),
                ));
            }
            fs::remove_file(path)
        }
        Err(err) => Err(io::Error::new(
            err.kind(),
            format!("cannot establish that PAM socket is stale ({path}): {err}"),
        )),
    }
}

fn is_authorized_pam_peer(uid: u32) -> bool {
    uid == 0
}

fn verify_pam_event_peer(event: &PamLoginNotification, peer: &PamPeerIdentity) -> io::Result<()> {
    if event.audit_session_id != Some(peer.session_id) || event.loginuid != Some(peer.loginuid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "PAM audit identity mismatch (peer pid={}, sid={}, auid={})",
                peer.pid, peer.session_id, peer.loginuid
            ),
        ));
    }
    Ok(())
}

// The executable check is defense in depth, not a root-resistant trust anchor.
// Exact paths for the currently supported deployment; other paths fail closed.
fn expected_pam_executable(service: &str) -> Option<&'static str> {
    match service {
        "sshd" => Some("/usr/sbin/sshd"),
        "login" => Some("/usr/bin/login"),
        "lightdm" => Some("/usr/sbin/lightdm"),
        _ => None,
    }
}

fn verify_pam_service(event: &PamLoginNotification, exe: &Path) -> io::Result<()> {
    if !is_supported_login_service(&event.pam_service) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsupported PAM service",
        ));
    }
    let expected = expected_pam_executable(&event.pam_service)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown PAM executable"))?;
    // canonicalize the configured system path (e.g. merged /usr).
    // Do not canonicalize the peer's readlink result: deleted executables fail.
    if exe != fs::canonicalize(expected)?.as_path() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "PAM service/executable mismatch",
        ));
    }
    Ok(())
}

fn login_session(event: &PamLoginNotification) -> io::Result<RegisteredSession> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid PAM login source");
    let (session_kind, source_ip) = match (event.pam_service.as_str(), event.source_ip.as_deref()) {
        ("sshd", Some(ip)) => (
            LoginSessionKind::Terminal,
            Some(ip.parse::<IpAddr>().map_err(|_| invalid())?.to_string()),
        ),
        ("login", None) => (LoginSessionKind::Terminal, None),
        ("lightdm", None) => (LoginSessionKind::Gui, None),
        _ => return Err(invalid()),
    };
    Ok(RegisteredSession {
        uid: event.uid,
        source_ip,
        auth_method: event.auth_method.clone(),
        pam_service: event.pam_service.clone(),
        session_kind,
        session_tty: event.session_tty.clone(),
    })
}

fn same_login(a: &RegisteredSession, b: &RegisteredSession) -> bool {
    a.uid == b.uid
        && a.pam_service == b.pam_service
        && a.session_kind == b.session_kind
        && a.session_tty == b.session_tty
        && a.source_ip == b.source_ip
        && a.auth_method == b.auth_method
}

fn owns_logout(session: &RegisteredSession, event: &PamLoginNotification) -> bool {
    session.uid == event.uid && session.pam_service == event.pam_service
}

/// PAM ソケットを初期化する。Tokio ランタイム内で呼び出す。
/// 初期化失敗は呼び出し側に返し、受信処理は開始しない。
pub fn init_pam_socket() -> io::Result<PamListener> {
    let watches = Arc::new(Mutex::new(PamWatchState::new()));
    let socket_path = PAM_SOCKET_PATH;

    verify_socket_directory()?;
    remove_stale_pam_socket(socket_path)?;
    let listener = UnixListener::bind(socket_path)?;

    // 受信前に root 専用権限へ変更し、所有者・種別・権限を検証する。
    let result = (|| -> io::Result<()> {
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
        let meta = fs::symlink_metadata(socket_path)?;
        if meta.uid() != 0 || !meta.file_type().is_socket() || (meta.mode() & 0o777) != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "unsafe PAM socket ownership/mode: uid={} mode={:o}",
                    meta.uid(),
                    meta.mode() & 0o777
                ),
            ));
        }
        Ok(())
    })();

    if let Err(err) = result {
        drop(listener);
        let _ = fs::remove_file(socket_path);
        return Err(err);
    }

    Ok(PamListener { listener, watches })
}

// Back off only after accept errors. A successful accept ends the error
// episode even if the connection is subsequently rejected by admission checks.
async fn accept_pam_stream(listener: &UnixListener) -> UnixStream {
    let mut failure: Option<(TokioInstant, u64)> = None;
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                if let Some((started, failures)) = failure {
                    eprintln!(
                        "[INFO] teald-PAM: socket accept recovered: failures={failures} duration_ms={}",
                        started.elapsed().as_millis()
                    );
                }
                return stream;
            }
            Err(err) => {
                if let Some((_, failures)) = failure.as_mut() {
                    *failures = failures.saturating_add(1);
                } else {
                    failure = Some((TokioInstant::now(), 1));
                    eprintln!("[ERROR] teald-PAM: socket accept failed: {err}");
                }
                // No session lock or connection permit is held here. Yield
                // to the runtime timer rather than polling a ready listener.
                tokio::time::sleep(PAM_ACCEPT_RETRY_INTERVAL).await;
            }
        }
    }
}

/// 初期化済み PAM ソケットでイベントを受信する。
pub async fn run_pam_listener(pam: PamListener) {
    let PamListener { listener, watches } = pam;
    let limit = Arc::new(Semaphore::new(MAX_CONCURRENT_PAM_CONNECTIONS));

    loop {
        let stream = accept_pam_stream(&listener).await;
        let permit = match Arc::clone(&limit).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                eprintln!("[WARN] teald-PAM: concurrent connection limit reached");
                continue;
            }
        };

        let watches = Arc::clone(&watches);
        tokio::spawn(async move {
            let _permit = permit;
            handle_pam_connection(stream, &watches).await;
        });
    }
}

/// Tracked PAM ingress. Closing the control stops admission only; existing
/// authenticated session watchers must stay alive until their consumers drain.
pub struct PamWorkerLifecycle {
    connections: WorkerGate,
}

#[derive(Clone)]
pub struct PamWorkerControl {
    connections: WorkerGate,
}

impl PamWorkerControl {
    pub fn close(&self) -> bool {
        self.connections.close()
    }

    pub fn snapshot(&self) -> WorkerProgress {
        self.connections.snapshot()
    }
}

/// Returned only after the listener and every admitted connection have exited.
/// The supervisor must retain this owner until Decision/Admin and any other
/// session readers have stopped, then explicitly finish session monitoring.
#[must_use = "PAM session monitoring requires a separate shutdown phase"]
pub struct PamIngressDrained {
    pub connections: WorkerProgress,
    pub connection_join_failures: u64,
    watches: Arc<Mutex<PamWatchState>>,
}

impl PamIngressDrained {
    pub fn is_clean(&self) -> bool {
        self.connections.is_clean() && self.connection_join_failures == 0
    }

    /// Call only AFTER all authorization/session readers have stopped.
    /// This is process-local disposal, not a LOGOUT and not a mode change.
    pub async fn finish_session_monitoring(self) -> PamSessionShutdownReport {
        finish_session_monitoring(&PAM_EVENT_LOCK, &self.watches, app_state()).await
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PamSessionShutdownReport {
    pub active_watch_tasks: usize,
    pub retired_watch_tasks: usize,
    pub released_sessions: usize,
    pub released_registry_watches: usize,
    pub watch_failures: u64,
}

impl PamSessionShutdownReport {
    pub fn is_clean(self) -> bool {
        self.watch_failures == 0
    }
}

impl Default for PamWorkerLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl PamWorkerLifecycle {
    pub fn new() -> Self {
        Self {
            connections: WorkerGate::new(),
        }
    }

    pub fn control(&self) -> PamWorkerControl {
        PamWorkerControl {
            connections: self.connections.clone(),
        }
    }

    pub async fn run(self, pam: PamListener) -> PamIngressDrained {
        let PamListener { listener, watches } = pam;
        watches.lock().await.tracked = true;
        let handler_watches = Arc::clone(&watches);
        let failures = run_tracked_pam_ingress(listener, &self.connections, move |stream| {
            let watches = Arc::clone(&handler_watches);
            async move { handle_pam_connection(stream, &watches).await }
        })
        .await;
        PamIngressDrained {
            connections: self.connections.snapshot(),
            connection_join_failures: failures,
            watches,
        }
    }
}

// Admission is at connection acceptance (not at JSON parsing). An admitted
// peer may finish its bounded read, authentication, update and reply after
// close. The semaphore retains the existing concurrent-connection limit.
async fn run_tracked_pam_ingress<F, Fut>(
    listener: UnixListener,
    gate: &WorkerGate,
    handler: F,
) -> u64
where
    F: Fn(UnixStream) -> Fut,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let limit = Arc::new(Semaphore::new(MAX_CONCURRENT_PAM_CONNECTIONS));
    let mut tasks = JoinSet::new();
    let mut failures = 0u64;
    let mut accept = Box::pin(accept_pam_stream(&listener));
    loop {
        tokio::select! {
            biased;
            _ = gate.wait_closed() => break,
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(err)) = result {
                    failures = failures.saturating_add(1);
                    eprintln!("[ERROR] teald-PAM: connection task failed: {err}");
                }
            }
            stream = &mut accept => {
                // Retain the same accept future across child joins so EMFILE
                // retry backoff and recovery episode accounting are preserved.
                accept = Box::pin(accept_pam_stream(&listener));
                let Ok(slot) = Arc::clone(&limit).try_acquire_owned() else {
                    eprintln!("[WARN] teald-PAM: concurrent connection limit reached");
                    continue;
                };
                let permit = match gate.try_admit() {
                    Ok(permit) => permit,
                    Err(AdmissionError::Closed) => break,
                    Err(AdmissionError::CounterExhausted) => {
                        gate.close();
                        break;
                    }
                };
                let future = handler(stream);
                tasks.spawn(async move {
                    let _slot = slot;
                    if future.await {
                        permit.complete();
                    } else {
                        permit.fail();
                    }
                });
            }
        }
    }
    gate.close();
    drop(accept);
    drop(listener);
    while let Some(result) = tasks.join_next().await {
        if let Err(err) = result {
            failures = failures.saturating_add(1);
            eprintln!("[ERROR] teald-PAM: connection task failed: {err}");
        }
    }
    failures
}

async fn finish_session_monitoring(
    event_lock: &Mutex<()>,
    watches: &Mutex<PamWatchState>,
    state: &Mutex<AppState>,
) -> PamSessionShutdownReport {
    // No handlers can publish a new watch: ingress was joined. Serialize
    // with natural expiry. Abort active watches while holding the event lock
    // so none can subsequently perform expiry against disposed state.
    let (active, retired, mut report) = {
        let _event = event_lock.lock().await;
        let mut watches = watches.lock().await;
        let mut state = state.lock().await;
        let active = std::mem::take(&mut watches.tasks);
        let retired = std::mem::take(&mut watches.retired);
        let report = PamSessionShutdownReport {
            active_watch_tasks: active.len(),
            retired_watch_tasks: retired.len(),
            released_sessions: state.slow.active_login_sessions.len(),
            released_registry_watches: state.slow.session_watches.clear_for_shutdown(),
            watch_failures: watches.failures,
        };
        state.slow.active_login_sessions.clear();
        for task in active.values() {
            task.abort();
        }
        (active, retired, report)
    };
    // Never await a watcher while holding AppState or the registry lock.
    // Cancelled active watches are intentional; a panic is not.
    for task in active.into_values() {
        match task.await {
            Err(err) if err.is_cancelled() => {}
            Err(err) => {
                report.watch_failures = report.watch_failures.saturating_add(1);
                eprintln!("[ERROR] teald-PAM: active watch shutdown failed: {err}");
            }
            Ok(()) => {
                // A naturally completed watcher must have retired its own
                // handle. An already completed task still in active is an
                // inconsistent watcher lifecycle, not a successful abort.
                report.watch_failures = report.watch_failures.saturating_add(1);
                eprintln!("[ERROR] teald-PAM: watch exited without retirement");
            }
        }
    }
    for task in retired {
        if let Err(err) = task.await {
            report.watch_failures = report.watch_failures.saturating_add(1);
            eprintln!("[ERROR] teald-PAM: retired watch shutdown failed: {err}");
        }
    }
    report
}

/// 8 KiB を超える入力や、2 秒以内に完了しない入力を拒否する。
/// pam_teal.so は JSON と LF を送信後、送信方向のみを閉じる。
async fn read_pam_payload(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut limited = stream.take((MAX_PAM_EVENT_BYTES + 1) as u64);
    let mut bytes = Vec::with_capacity(256);

    match timeout(PAM_READ_TIMEOUT, limited.read_to_end(&mut bytes)).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "PAM notification read timed out",
            ));
        }
    }

    if bytes.len() > MAX_PAM_EVENT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PAM notification exceeds 8 KiB",
        ));
    }
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty PAM notification",
        ));
    }

    Ok(bytes)
}

async fn handle_pam_connection(mut stream: UnixStream, watches: &Arc<Mutex<PamWatchState>>) -> bool {
    let mut verified = false;
    let result = authenticate_and_process_pam(&mut stream, watches, &mut verified).await;
    finish_pam_connection(&mut stream, result, verified).await
}

async fn finish_pam_connection(
    stream: &mut UnixStream,
    result: io::Result<()>,
    verified: bool,
) -> bool {
    if let Err(err) = &result {
        eprintln!("[WARN] teald-PAM: notification rejected: {err}");
    }
    if let Err(err) = write_pam_reply(stream, &result).await {
        eprintln!("[WARN] teald-PAM: notification result not delivered: {err}");
        return false;
    }
    // A rejected unauthenticated/malformed input with an ERR reply is
    // handled. A failure after peer/event verification is conservatively
    // counted as unsuccessful processing (including a conflicting update).
    !verified || result.is_ok()
}

async fn write_pam_reply(stream: &mut UnixStream, result: &io::Result<()>) -> io::Result<()> {
    // Do not expose internal errors to the peer. Details stay in server logs.
    let reply: &[u8] = if result.is_ok() { b"OK\n" } else { b"ERR\n" };
    timeout(PAM_REPLY_WRITE_TIMEOUT, stream.write_all(reply))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PAM reply write timed out"))?
}

async fn authenticate_and_process_pam(
    stream: &mut UnixStream,
    watches: &Arc<Mutex<PamWatchState>>,
    verified: &mut bool,
) -> io::Result<()> {
    let peer_process = PeerProcess::from_socket(stream).map_err(|err| {
        eprintln!("[SECURITY] teald-PAM: cannot establish peer process: {err}");
        err
    })?;
    if !is_authorized_pam_peer(peer_process.connection_uid()) {
        eprintln!("[SECURITY] teald-PAM: unauthorized peer UID");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "PAM peer or notification rejected",
        ));
    }
    let peer = peer_process.read_pam_identity().map_err(|err| {
        eprintln!("[SECURITY] teald-PAM: cannot establish peer audit identity: {err}");
        err
    })?;
    let pid = peer.pid;

    let bytes = match read_pam_payload(stream).await {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("[WARN] teald-PAM: invalid notification stream: {err}");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "PAM peer or notification rejected",
            ));
        }
    };

    match serde_json::from_slice::<PamLoginNotification>(&bytes) {
        Ok(event) => {
            if let Err(err) = verify_pam_event_peer(&event, &peer) {
                eprintln!("[SECURITY] teald-PAM: rejecting forged notification: {err}");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "PAM peer or notification rejected",
                ));
            }
            if let Err(err) = verify_pam_service(&event, &peer.exe) {
                eprintln!("[SECURITY] teald-PAM: rejecting login source pid={pid}: {err}");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "PAM peer or notification rejected",
                ));
            }
            eprintln!(
                "[TEAL-AUDIT] PAM_PEER action={} peer_pid={} sid={:?} loginuid={:?} service={:?}",
                event.action, pid, event.audit_session_id, event.loginuid, event.pam_service
            );
            *verified = true;
            process_pam_event(event, &peer_process, &peer, watches).await
        }
        Err(err) => {
            // 受信した本文そのものはログへ出さない。
            eprintln!(
                "[WARN] teald-PAM: invalid notification JSON ({} bytes): {err}",
                bytes.len()
            );
            Err(io::Error::new(io::ErrorKind::InvalidData, err))
        }
    }
}

/// Publish and revoke authenticated sessions locally.
/// SESSION_LOGOUT removes the session, not any issued tickets.
async fn process_pam_event(
    event: PamLoginNotification,
    peer_process: &PeerProcess,
    initial_peer: &PamPeerIdentity,
    watches: &Arc<Mutex<PamWatchState>>,
) -> io::Result<()> {
    process_pam_event_with(
        event,
        initial_peer,
        &PAM_EVENT_LOCK,
        app_state(),
        watches,
        || peer_process.read_pam_identity(),
        || peer_process.lifetime_handle().map(Arc::new),
        |sid, loginuid, generation, lifetime| {
            let watches = Arc::clone(watches);
            tokio::spawn(async move {
                let result = lifetime.wait_for_exit().await;
                drop(lifetime);
                let wait_failed = result.is_err();
                if let Err(err) = result {
                    eprintln!("[WARN] teald-PAM: lifetime wait failed sid={sid}: {err}");
                }
                expire_watch_with_result(
                    &PAM_EVENT_LOCK,
                    &watches,
                    app_state(),
                    sid,
                    loginuid,
                    generation,
                    wait_failed,
                )
                .await;
            })
        },
    )
    .await
}

// One monotonic deadline for all LOGIN lock waits. LOGOUT and peer expiry
// must not abandon revocation due to this admission deadline.
struct PamLockBudget {
    deadline: Option<TokioInstant>,
    sid: Option<u32>,
    uid: u32,
}

impl PamLockBudget {
    fn timed_out(&self, phase: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "PAM LOGIN deadline exceeded sid={:?} uid={} phase={phase}",
                self.sid, self.uid
            ),
        )
    }

    fn check(&self, phase: &str) -> io::Result<()> {
        if self
            .deadline
            .is_some_and(|deadline| TokioInstant::now() >= deadline)
        {
            return Err(self.timed_out(phase));
        }
        Ok(())
    }

    async fn lock<'a, T>(
        &self,
        mutex: &'a Mutex<T>,
        phase: &'static str,
    ) -> io::Result<MutexGuard<'a, T>> {
        let Some(deadline) = self.deadline else {
            return Ok(mutex.lock().await);
        };
        self.check(phase)?;
        let guard = timeout_at(deadline, mutex.lock())
            .await
            .map_err(|_| self.timed_out(phase))?;
        // timeout_at may observe a ready lock at the deadline. Do not admit it.
        self.check(phase)?;
        Ok(guard)
    }
}

// Explicit dependencies allow rejection tests to exercise the production
// ordering with isolated state and without sending kernel messages.
async fn process_pam_event_with(
    event: PamLoginNotification,
    initial_peer: &PamPeerIdentity,
    event_lock: &Mutex<()>,
    state: &Mutex<AppState>,
    watches: &Mutex<PamWatchState>,
    read_peer: impl Fn() -> io::Result<PamPeerIdentity>,
    create_lifetime: impl FnOnce() -> io::Result<Arc<PeerLifetime>>,
    start_watch: impl FnOnce(u32, u32, u64, Arc<PeerLifetime>) -> JoinHandle<()>,
) -> io::Result<()> {
    process_pam_event_with_budget(
        event,
        initial_peer,
        event_lock,
        state,
        watches,
        read_peer,
        create_lifetime,
        start_watch,
        PAM_LOGIN_LOCK_TIMEOUT,
    )
    .await
}

async fn process_pam_event_with_budget(
    event: PamLoginNotification,
    initial_peer: &PamPeerIdentity,
    event_lock: &Mutex<()>,
    state: &Mutex<AppState>,
    watches: &Mutex<PamWatchState>,
    read_peer: impl Fn() -> io::Result<PamPeerIdentity>,
    create_lifetime: impl FnOnce() -> io::Result<Arc<PeerLifetime>>,
    start_watch: impl FnOnce(u32, u32, u64, Arc<PeerLifetime>) -> JoinHandle<()>,
    login_timeout: Duration,
) -> io::Result<()> {
    let budget = PamLockBudget {
        deadline: (event.action == "login").then(|| TokioInstant::now() + login_timeout),
        sid: event.audit_session_id,
        uid: event.uid,
    };
    let _guard = budget.lock(event_lock, "PAM_EVENT_LOCK").await?;

    let Some(sid) = event.audit_session_id.filter(|&v| v != u32::MAX) else {
        eprintln!("[WARN] teald-PAM: invalid audit session ID");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PAM session update rejected",
        ));
    };
    let Some(loginuid) = event.loginuid.filter(|&v| v != u32::MAX) else {
        eprintln!("[WARN] teald-PAM: invalid loginuid sid={sid}");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PAM session update rejected",
        ));
    };
    if event.uid != loginuid {
        eprintln!(
            "[SECURITY] teald-PAM: uid/loginuid mismatch sid={sid} uid={} auid={loginuid}",
            event.uid
        );
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PAM session update rejected",
        ));
    }
    let add = match event.action.as_str() {
        "login" => true,
        "logout" => false,
        _ => {
            eprintln!("[WARN] teald-PAM: unknown notification action");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PAM session update rejected",
            ));
        }
    };

    if !is_supported_login_service(&event.pam_service) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PAM session update rejected",
        ));
    }

    let candidate = if add {
        match login_session(&event) {
            Ok(session) => Some(session),
            Err(err) => {
                eprintln!("[SECURITY] teald-PAM: rejecting login sid={sid}: {err}");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PAM session update rejected",
                ));
            }
        }
    } else {
        None
    };

    let mut watches = budget.lock(watches, "PAM_WATCHES").await?;
    if watches.tracked {
        watches.reap_retired(&budget).await?;
    }
    let mut stopped_task = None;
    // PAM_EVENT_LOCK serializes inspection, publication and revocation.
    // Never replace an existing login's attributes. Exact duplicates are no-ops.
    // Revoke local authentication before joining the stopped watcher.
    {
        let mut state = budget.lock(state, "APP_STATE").await?;
        // Revalidate after both waits, immediately before state inspection or
        // mutation.
        let current = read_peer().map_err(|err| {
            eprintln!("[SECURITY] teald-PAM: peer revalidation failed sid={sid}: {err}");
            err
        })?;
        if current != *initial_peer {
            eprintln!("[SECURITY] teald-PAM: peer identity changed sid={sid}");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "PAM peer identity changed",
            ));
        }
        verify_pam_service(&event, &current.exe)?;
        budget.check("PRE_INSPECTION")?;
        let slow = &mut state.slow;
        let sessions = &mut slow.active_login_sessions;
        match (sessions.get(&sid), candidate.as_ref()) {
            (Some(existing), Some(next)) => {
                if !same_login(existing, next) {
                    eprintln!("[SECURITY] teald-PAM: conflicting login sid={sid}");
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "conflicting login",
                    ));
                }
                if monitor_service(&event.pam_service) {
                    let watch = slow
                        .session_watches
                        .get(sid)
                        .ok_or_else(|| watch_error("missing watch"))?;
                    if watch.loginuid != loginuid || watch.peer_pid != current.pid {
                        return Err(watch_error("conflicting LOGIN peer"));
                    }
                    watch.lifetime.ensure_alive()?;
                }
                budget.check("DUPLICATE_LOGIN")?;
                return Ok(());
            }
            (Some(existing), None) if !owns_logout(existing, &event) => {
                eprintln!("[SECURITY] teald-PAM: conflicting logout sid={sid}");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PAM session update rejected",
                ));
            }
            (Some(_), None) => {
                if let Some(watch) = slow.session_watches.get(sid) {
                    if watch.loginuid != loginuid || watch.peer_pid != current.pid {
                        return Err(watch_error("conflicting LOGOUT peer"));
                    }
                    let generation = watch.generation;
                    slow.session_watches
                        .remove_if_matches(sid, loginuid, generation);
                    stopped_task = watches.tasks.remove(&sid);
                }
                sessions.remove(&sid);
            }
            // A trusted duplicate logout is idempotent.
            (None, None) => {
                if slow.session_watches.get(sid).is_some() {
                    return Err(watch_error("watch without session"));
                }
            }
            (None, Some(session)) => {
                let lifetime = if monitor_service(&event.pam_service) {
                    Some(create_lifetime()?)
                } else {
                    None
                };
                // Preserve the final identity check before publication, without
                // inserting provisional state or releasing AppState.
                let final_peer = read_peer()?;
                if final_peer != *initial_peer {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "PAM peer identity changed before publication",
                    ));
                }
                verify_pam_service(&event, &final_peer.exe)?;
                // Last cancellation point: no state has been changed, and a
                // provisional lifetime is released by Drop on error.
                budget.check("PRE_PUBLICATION")?;
                if let Some(lifetime) = lifetime {
                    let generation = slow
                        .session_watches
                        .insert(sid, loginuid, current.pid, Arc::clone(&lifetime))
                        .map_err(watch_error)?;
                    let task = start_watch(sid, loginuid, generation, lifetime);
                    watches.tasks.insert(sid, task);
                }
                sessions.insert(sid, session.clone());
            }
        }
    }

    // A normal logout must release the task's Arc before freeing its capacity
    // for another LOGIN. The task cannot own PAM_EVENT_LOCK at this point.
    if let Some(task) = stopped_task {
        task.abort();
        let result = task.await;
        if watches.tracked {
            watches.record_join(result, true);
        }
    }

    if let Some(session) = candidate {
        eprintln!(
            "[TEAL-AUDIT] SESSION_LOGIN sid={} uid={} tty={:?} source_ip={:?} auth_method={:?} service={:?}",
            sid, loginuid, session.session_tty, session.source_ip, session.auth_method, session.pam_service,
        );
    } else {
        eprintln!(
            "[TEAL-AUDIT] SESSION_LOGOUT sid={} uid={} tty={:?} service={:?}",
            sid, loginuid, event.session_tty, event.pam_service
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;

    fn startup_fill_accept_queue(
        listener: &std::os::unix::net::UnixListener,
        path: &str,
    ) -> Vec<OwnedFd> {
        // SAFETY: the listener owns a valid AF_UNIX listening socket.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
        let mut clients = Vec::new();
        for _ in 0..8 {
            match probe_pam_socket(path) {
                Ok(fd) => clients.push(fd),
                Err(err) => {
                    assert_eq!(err.raw_os_error(), Some(libc::EAGAIN));
                    assert!(!clients.is_empty());
                    return clients;
                }
            }
        }
        panic!("could not fill private AF_UNIX accept queue");
    }

    #[test]
    fn startup_socket_probe_full_queue_returns_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let path = path.to_str().unwrap();
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        let _clients = startup_fill_accept_queue(&listener, path);
        let start = std::time::Instant::now();
        let err = probe_pam_socket(path).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EAGAIN));
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    #[ignore = "requires root for socket ownership; run alone in a VM"]
    fn startup_stale_socket_removal_preserves_live_and_unsafe_paths() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let path = path.to_str().unwrap();
        remove_stale_pam_socket(path).unwrap();

        fs::write(path, b"not a socket").unwrap();
        assert_eq!(
            remove_stale_pam_socket(path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(fs::read(path).unwrap(), b"not a socket");
        fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink("missing-target", path).unwrap();
        assert_eq!(
            remove_stale_pam_socket(path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_symlink());
        fs::remove_file(path).unwrap();

        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        let before = fs::symlink_metadata(path).unwrap();
        assert_eq!(
            remove_stale_pam_socket(path).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        // Consume the connection made by the successful startup probe.
        drop(listener.accept().unwrap());
        let clients = startup_fill_accept_queue(&listener, path);
        let fd_before = c6_fd_count();
        let start = std::time::Instant::now();
        for _ in 0..16 {
            assert_eq!(
                remove_stale_pam_socket(path).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(c6_fd_count(), fd_before);
        let after = fs::symlink_metadata(path).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        drop(clients);
        drop(listener);
        remove_stale_pam_socket(path).unwrap();
        assert_eq!(
            fs::symlink_metadata(path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    // E2 exercises the same production path with an injected shorter budget.
    async fn e2_update(
        fixture: &C6Fixture,
        identity: &PamPeerIdentity,
        add: bool,
        budget: Duration,
        create: impl FnOnce() -> io::Result<Arc<PeerLifetime>>,
        start: impl FnOnce(u32, u32, u64, Arc<PeerLifetime>) -> JoinHandle<()>,
    ) -> io::Result<()> {
        let mut req = event("login", None);
        req.audit_session_id = Some(identity.session_id);
        req.loginuid = Some(identity.loginuid);
        req.uid = identity.loginuid;
        if !add {
            req.action = "logout".into();
        }
        process_pam_event_with_budget(
            req,
            identity,
            &fixture.lock,
            &fixture.state,
            &fixture.watches,
            || Ok(identity.clone()),
            create,
            start,
            budget,
        )
        .await
    }

    fn e2_assert_timeout(err: &io::Error, phase: &str) {
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains(&format!("phase={phase}")), "{err}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e2_each_lock_timeout_releases_and_recovers() {
        for (blocked, phase) in ["PAM_EVENT_LOCK", "PAM_WATCHES", "APP_STATE"]
            .into_iter()
            .enumerate()
        {
            let fixture = C6Fixture::new(2);
            let target = console_peer();
            let other = c6_identity(124, 43, 1001);
            fixture
                .update(&other, true, test_lifetime, test_watch)
                .await
                .unwrap();
            let eg = if blocked == 0 {
                Some(fixture.lock.lock().await)
            } else {
                None
            };
            let wg = if blocked == 1 {
                Some(fixture.watches.lock().await)
            } else {
                None
            };
            let sg = if blocked == 2 {
                Some(fixture.state.lock().await)
            } else {
                None
            };
            let err = e2_update(
                &fixture,
                &target,
                true,
                Duration::from_millis(100),
                || panic!("timed-out LOGIN allocated lifetime"),
                |_, _, _, _| panic!("timed-out LOGIN started watcher"),
            )
            .await
            .unwrap_err();
            e2_assert_timeout(&err, phase);
            // Earlier guards must already be released, even before the blocked lock is freed.
            if blocked > 0 {
                assert!(fixture.lock.try_lock().is_ok());
            }
            if blocked == 2 {
                assert!(fixture.watches.try_lock().is_ok());
            }
            drop((eg, wg, sg));
            assert!(fixture.lock.try_lock().is_ok());
            assert!(fixture.watches.try_lock().is_ok());
            assert!(fixture.state.try_lock().is_ok());
            fixture.assert_absent(42).await;
            fixture.assert_live(43, 1001).await;
            let (mut server, mut client) = UnixStream::pair().unwrap();
            write_pam_reply(&mut server, &Err(err)).await.unwrap();
            let mut reply = [0u8; 4];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ERR\n");
            fixture
                .update(&target, true, test_lifetime, test_watch)
                .await
                .unwrap();
            fixture.assert_live(42, 1000).await;
            fixture.logout(&target).await;
            fixture.logout(&other).await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e2_cumulative_lock_deadline() {
        let fixture = C6Fixture::new(1);
        let target = console_peer();
        let eg = fixture.lock.lock().await;
        let wg = fixture.watches.lock().await;
        let sg = fixture.state.lock().await;
        let start = TokioInstant::now();
        let mut operation = Box::pin(e2_update(
            &fixture,
            &target,
            true,
            Duration::from_secs(1),
            || panic!("late LOGIN allocated lifetime"),
            |_, _, _, _| panic!("late LOGIN started watcher"),
        ));
        std::future::poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::sleep_until(start + Duration::from_millis(350)).await;
        drop(eg);
        std::future::poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(fixture.lock.try_lock().is_err());
        tokio::time::sleep_until(start + Duration::from_millis(700)).await;
        drop(wg);
        std::future::poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(fixture.watches.try_lock().is_err());
        // Independent per-lock 1s deadlines would exceed this watchdog.
        let err = timeout_at(start + Duration::from_millis(1450), operation)
            .await
            .expect("cumulative deadline was extended")
            .unwrap_err();
        e2_assert_timeout(&err, "APP_STATE");
        assert!(start.elapsed() >= Duration::from_secs(1));
        assert!(fixture.lock.try_lock().is_ok());
        assert!(fixture.watches.try_lock().is_ok());
        drop(sg);
        fixture.assert_absent(42).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e2_expired_before_acquisition() {
        let fixture = C6Fixture::new(1);
        let target = console_peer();
        let err = e2_update(
            &fixture,
            &target,
            true,
            Duration::ZERO,
            || panic!("expired LOGIN allocated lifetime"),
            |_, _, _, _| panic!("expired LOGIN started watcher"),
        )
        .await
        .unwrap_err();
        e2_assert_timeout(&err, "PAM_EVENT_LOCK");
        fixture.assert_absent(42).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e2_expiry_before_publication_releases_lifetime() {
        let fixture = C6Fixture::new(1);
        let target = console_peer();
        let lifetime = test_lifetime().unwrap();
        let weak = Arc::downgrade(&lifetime);
        let budget = Duration::from_millis(200);
        let err = e2_update(
            &fixture,
            &target,
            true,
            budget,
            || {
                std::thread::sleep(budget);
                Ok(lifetime)
            },
            |_, _, _, _| panic!("expired LOGIN started watcher"),
        )
        .await
        .unwrap_err();
        e2_assert_timeout(&err, "PRE_PUBLICATION");
        fixture.assert_absent(42).await;
        assert!(weak.upgrade().is_none());
        assert!(fixture.lock.try_lock().is_ok());
        fixture
            .update(&target, true, test_lifetime, test_watch)
            .await
            .unwrap();
        fixture.logout(&target).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e2_production_timeout_preserves_existing_login() {
        let fixture = C6Fixture::new(1);
        let target = console_peer();
        fixture
            .update(&target, true, test_lifetime, test_watch)
            .await
            .unwrap();
        let (generation, weak) = {
            let state = fixture.state.lock().await;
            let watch = state.slow.session_watches.get(42).unwrap();
            (watch.generation, Arc::downgrade(&watch.lifetime))
        };
        let held = fixture.lock.lock().await;
        let start = TokioInstant::now();
        // Use the default production wrapper, not an injected short deadline.
        let err = timeout(
            Duration::from_secs(8),
            fixture.update(
                &target,
                true,
                || panic!("duplicate allocated a new lifetime"),
                |_, _, _, _| panic!("duplicate started a new watcher"),
            ),
        )
        .await
        .expect("production LOGIN deadline did not fire")
        .unwrap_err();
        e2_assert_timeout(&err, "PAM_EVENT_LOCK");
        assert!(start.elapsed() >= PAM_LOGIN_LOCK_TIMEOUT);
        eprintln!(
            "E2 production deadline: wall_ms={:.3}",
            start.elapsed().as_secs_f64() * 1000.0
        );
        drop(held);
        fixture.assert_live(42, 1000).await;
        {
            let state = fixture.state.lock().await;
            let watch = state.slow.session_watches.get(42).unwrap();
            assert_eq!(watch.generation, generation);
            assert!(Arc::ptr_eq(&weak.upgrade().unwrap(), &watch.lifetime));
        }
        fixture.logout(&target).await;
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e2_logout_and_expiry_wait_past_login_deadline() {
        let fixture = C6Fixture::new(2);
        let target = console_peer();
        let other = c6_identity(124, 43, 1001);
        fixture
            .update(&target, true, test_lifetime, test_watch)
            .await
            .unwrap();
        // Simulate the exit callback after its watcher has finished waiting.
        fixture
            .update(&other, true, test_lifetime, |_, _, _, lifetime| {
                tokio::spawn(async move {
                    drop(lifetime);
                })
            })
            .await
            .unwrap();
        let generation = fixture
            .state
            .lock()
            .await
            .slow
            .session_watches
            .get(43)
            .unwrap()
            .generation;
        let held = fixture.lock.lock().await;
        let mut logout = Box::pin(fixture.logout(&target));
        let mut expiry = Box::pin(expire_watch(
            &fixture.lock,
            &fixture.watches,
            &fixture.state,
            43,
            1001,
            generation,
        ));
        std::future::poll_fn(|cx| {
            assert!(logout.as_mut().poll(cx).is_pending());
            assert!(expiry.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::sleep(PAM_LOGIN_LOCK_TIMEOUT + Duration::from_millis(100)).await;
        std::future::poll_fn(|cx| {
            assert!(logout.as_mut().poll(cx).is_pending());
            assert!(expiry.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(held);
        timeout(Duration::from_secs(5), async {
            tokio::join!(logout, expiry);
        })
        .await
        .unwrap();
        fixture.assert_absent(42).await;
        fixture.assert_absent(43).await;
    }

    // E4a: poll the actual operation once while a particular mutex is held.
    // Dropping the boxed future cancels it at that exact await point.
    #[tokio::test(flavor = "current_thread")]
    async fn e4a_cancel_lock_waits_preserves_state() {
        for add in [true, false] {
            for blocked in 0..3 {
                let fixture = C6Fixture::new(2);
                let target = console_peer();
                let other = c6_identity(124, 43, 1001);
                fixture
                    .update(&other, true, test_lifetime, test_watch)
                    .await
                    .unwrap();
                if !add {
                    fixture
                        .update(&target, true, test_lifetime, test_watch)
                        .await
                        .unwrap();
                }
                let original = {
                    let state = fixture.state.lock().await;
                    state
                        .slow
                        .session_watches
                        .get(42)
                        .map(|w| (w.generation, Arc::downgrade(&w.lifetime)))
                };
                let event_guard = if blocked == 0 {
                    Some(fixture.lock.lock().await)
                } else {
                    None
                };
                let watch_guard = if blocked == 1 {
                    Some(fixture.watches.lock().await)
                } else {
                    None
                };
                let state_guard = if blocked == 2 {
                    Some(fixture.state.lock().await)
                } else {
                    None
                };
                let mut operation = Box::pin(fixture.update(
                    &target,
                    add,
                    || panic!("cancelled operation allocated a lifetime"),
                    |_, _, _, _| panic!("cancelled operation started a watcher"),
                ));
                std::future::poll_fn(|cx| {
                    assert!(operation.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                // For the later waits, verify the earlier locks were acquired.
                if blocked > 0 {
                    assert!(fixture.lock.try_lock().is_err());
                }
                if blocked == 2 {
                    assert!(fixture.watches.try_lock().is_err());
                }
                drop(operation);
                drop(state_guard);
                drop(watch_guard);
                drop(event_guard);
                assert!(fixture.lock.try_lock().is_ok());
                assert!(fixture.watches.try_lock().is_ok());
                assert!(fixture.state.try_lock().is_ok());
                fixture.assert_live(43, 1001).await;
                if let Some((generation, weak)) = original {
                    fixture.assert_live(42, 1000).await;
                    {
                        let state = fixture.state.lock().await;
                        let watch = state.slow.session_watches.get(42).unwrap();
                        assert_eq!(watch.generation, generation);
                        assert!(Arc::ptr_eq(&weak.upgrade().unwrap(), &watch.lifetime));
                    }
                    fixture.logout(&target).await;
                    assert!(weak.upgrade().is_none());
                } else {
                    fixture.assert_absent(42).await;
                }
                // A subsequent LOGIN must succeed, not just acquire the locks.
                timeout(
                    Duration::from_secs(5),
                    fixture.update(&target, true, test_lifetime, test_watch),
                )
                .await
                .unwrap()
                .unwrap();
                fixture.assert_live(42, 1000).await;
                fixture.logout(&target).await;
                fixture.logout(&other).await;
                fixture.assert_absent(42).await;
                fixture.assert_absent(43).await;
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e4a_cancel_logout_join_preserves_revocation() {
        let fixture = C6Fixture::new(2);
        let target = console_peer();
        let other = c6_identity(124, 43, 1001);
        fixture
            .update(&other, true, test_lifetime, test_watch)
            .await
            .unwrap();
        let lifetime = test_lifetime().unwrap();
        let weak = Arc::downgrade(&lifetime);
        let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
        fixture
            .update(
                &target,
                true,
                || Ok(lifetime),
                |_, _, _, lifetime| {
                    tokio::spawn(async move {
                        let mut wait = std::pin::pin!(lifetime.wait_for_exit());
                        std::future::poll_fn(|cx| {
                            assert!(wait.as_mut().poll(cx).is_pending());
                            std::task::Poll::Ready(())
                        })
                        .await;
                        waiting_tx.send(()).unwrap();
                        let _ = wait.await;
                    })
                },
            )
            .await
            .unwrap();
        timeout(Duration::from_secs(5), waiting_rx)
            .await
            .unwrap()
            .unwrap();
        let mut operation = Box::pin(fixture.logout(&target));
        // On a current-thread runtime the aborted watcher cannot finish until
        // this poll yields. All mutexes were free, so Pending is the join.
        std::future::poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        {
            let state = fixture.state.try_lock().unwrap();
            assert!(!state.slow.active_login_sessions.contains_key(&42));
            assert!(state.slow.session_watches.get(42).is_none());
            assert!(state
                .check_registered_session(Some(42), Some(1000))
                .is_none());
        }
        assert!(fixture.lock.try_lock().is_err());
        assert!(fixture.watches.try_lock().is_err());
        drop(operation);
        assert!(fixture.lock.try_lock().is_ok());
        fixture.assert_absent(42).await;
        fixture.assert_live(43, 1001).await;
        timeout(Duration::from_secs(5), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        fixture
            .update(&target, true, test_lifetime, test_watch)
            .await
            .unwrap();
        fixture.assert_live(42, 1000).await;
        fixture.logout(&target).await;
        fixture.logout(&other).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e4a_reply_failure_preserves_committed_login() {
        let fixture = C6Fixture::new(1);
        let target = console_peer();
        let (mut server, client) = UnixStream::pair().unwrap();
        let result = fixture
            .update(&target, true, test_lifetime, test_watch)
            .await;
        assert!(result.is_ok());
        fixture.assert_live(42, 1000).await;
        drop(client);
        let err = write_pam_reply(&mut server, &result).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        fixture.assert_live(42, 1000).await;
        fixture.logout(&target).await;
        fixture.assert_absent(42).await;
    }

    // E5a: use isolated state and real pidfds. The watcher follows the
    // production wait/drop/expire sequence, with signals at controlled awaits.
    async fn e5a_start_waiting_watch(
        fixture: &C6Fixture,
        identity: &PamPeerIdentity,
        lifetime: Arc<PeerLifetime>,
        blocked_exit: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> std::sync::Weak<PeerLifetime> {
        let weak = Arc::downgrade(&lifetime);
        let lock = Arc::clone(&fixture.lock);
        let watches = Arc::clone(&fixture.watches);
        let state = Arc::clone(&fixture.state);
        let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
        fixture
            .update(
                identity,
                true,
                || Ok(lifetime),
                |sid, uid, generation, lifetime| {
                    tokio::spawn(async move {
                        {
                            let mut wait = std::pin::pin!(lifetime.wait_for_exit());
                            std::future::poll_fn(|cx| {
                                assert!(wait.as_mut().poll(cx).is_pending());
                                std::task::Poll::Ready(())
                            })
                            .await;
                            waiting_tx.send(()).unwrap();
                            wait.await.unwrap();
                        }
                        drop(lifetime);
                        let mut expiry =
                            Box::pin(expire_watch(&lock, &watches, &state, sid, uid, generation));
                        if let Some(tx) = blocked_exit {
                            std::future::poll_fn(|cx| {
                                assert!(expiry.as_mut().poll(cx).is_pending());
                                std::task::Poll::Ready(())
                            })
                            .await;
                            tx.send(()).unwrap();
                        }
                        expiry.await;
                    })
                },
            )
            .await
            .unwrap();
        timeout(Duration::from_secs(5), waiting_rx)
            .await
            .unwrap()
            .unwrap();
        weak
    }

    #[test]
    fn e5a_listener_and_runtime_shutdown_with_live_sessions() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (fixture, weak_a, weak_b) = runtime.block_on(async {
            let fixture = C6Fixture::new(2);
            let pid = std::process::id() as i32;
            let a = c6_identity(pid, 42, 1000);
            let b = c6_identity(pid, 43, 1001);
            let weak_a =
                e5a_start_waiting_watch(&fixture, &a, test_lifetime().unwrap(), None).await;
            let weak_b =
                e5a_start_waiting_watch(&fixture, &b, test_lifetime().unwrap(), None).await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("pam.sock");
            let pam = PamListener {
                listener: UnixListener::bind(&path).unwrap(),
                watches: Arc::clone(&fixture.watches),
            };
            let mut listener = Box::pin(run_pam_listener(pam));
            std::future::poll_fn(|cx| {
                assert!(listener.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(listener);
            assert!(StdUnixStream::connect(&path).is_err());
            fixture.assert_live(42, 1000).await;
            fixture.assert_live(43, 1001).await;
            assert_eq!(weak_a.strong_count(), 2);
            assert_eq!(weak_b.strong_count(), 2);
            assert!(fixture
                .watches
                .lock()
                .await
                .tasks
                .values()
                .all(|task| !task.is_finished()));
            (fixture, weak_a, weak_b)
        });

        // Neither monitored peer (the test process itself) has exited.
        // Runtime shutdown must not wait for either pidfd to become readable.
        drop(runtime);
        assert_eq!(weak_a.strong_count(), 1);
        assert_eq!(weak_b.strong_count(), 1);
        assert_eq!(Arc::strong_count(&fixture.watches), 1);
        assert_eq!(Arc::strong_count(&fixture.state), 1);
        {
            let watches = fixture.watches.try_lock().unwrap();
            assert_eq!(watches.tasks.len(), 2);
            assert!(watches.tasks.values().all(|task| task.is_finished()));
            let state = fixture.state.try_lock().unwrap();
            for (sid, uid) in [(42, 1000), (43, 1001)] {
                assert!(state.slow.active_login_sessions.contains_key(&sid));
                assert!(state.slow.session_watches.get(sid).is_some());
                assert!(state
                    .check_registered_session(Some(sid), Some(uid))
                    .is_some());
            }
        }
        drop(fixture);
        assert!(weak_a.upgrade().is_none());
        assert!(weak_b.upgrade().is_none());
    }

    // Count only pidfds: runtime-owned epoll/eventfd descriptors are unrelated.
    fn e5a_pidfd_count() -> usize {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                fs::read_link(entry.path())
                    .is_ok_and(|path| path == Path::new("anon_inode:[pidfd]"))
            })
            .count()
    }

    #[test]
    #[ignore = "requires root, valid audit login, SO_PEERPIDFD and python3; counts process-wide pidfds; run alone"]
    fn pam_live_e5a_runtime_shutdown_with_blocked_expiry() {
        use crate::peer_identity::pam_test_support::TestPeer;
        let baseline = e5a_pidfd_count();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (fixture, guard, weak_dead, weak_live) = runtime.block_on(async {
            let fixture = C6Fixture::new(2);
            let (mut child, stream, peer) = TestPeer::connect();
            let dead = c6_identity(peer.read_pam_identity().unwrap().pid, 42, 1000);
            let live = c6_identity(std::process::id() as i32, 43, 1001);
            let (blocked_tx, blocked_rx) = tokio::sync::oneshot::channel();
            let weak_dead = e5a_start_waiting_watch(
                &fixture,
                &dead,
                Arc::new(peer.lifetime_handle().unwrap()),
                Some(blocked_tx),
            )
            .await;
            let weak_live =
                e5a_start_waiting_watch(&fixture, &live, test_lifetime().unwrap(), None).await;
            fixture.assert_live(42, 1000).await;
            fixture.assert_live(43, 1001).await;
            let guard = Arc::clone(&fixture.lock).lock_owned().await;
            drop((stream, peer));
            child.finish();
            timeout(Duration::from_secs(5), blocked_rx)
                .await
                .unwrap()
                .unwrap();
            {
                let state = fixture.state.lock().await;
                assert!(state.slow.active_login_sessions.contains_key(&42));
                assert!(state.slow.session_watches.get(42).is_some());
                assert!(state
                    .check_registered_session(Some(42), Some(1000))
                    .is_none());
            }
            fixture.assert_live(43, 1001).await;
            assert_eq!(weak_dead.strong_count(), 1);
            assert_eq!(weak_live.strong_count(), 2);
            assert_eq!(e5a_pidfd_count(), baseline + 2);
            (fixture, guard, weak_dead, weak_live)
        });

        // Keep EVENT_LOCK held across runtime shutdown. The blocked expiry
        // cannot complete normally, so task completion requires cancellation.
        drop(runtime);
        assert_eq!(weak_dead.strong_count(), 1);
        assert_eq!(weak_live.strong_count(), 1);
        assert_eq!(Arc::strong_count(&fixture.watches), 1);
        assert_eq!(Arc::strong_count(&fixture.state), 1);
        assert!(fixture.lock.try_lock().is_err());
        {
            let watches = fixture.watches.try_lock().unwrap();
            assert_eq!(watches.tasks.len(), 2);
            assert!(watches.tasks.values().all(|task| task.is_finished()));
            let state = fixture.state.try_lock().unwrap();
            assert!(state.slow.active_login_sessions.contains_key(&42));
            assert!(state.slow.active_login_sessions.contains_key(&43));
            assert!(state.slow.session_watches.get(42).is_some());
            assert!(state.slow.session_watches.get(43).is_some());
            assert!(state
                .check_registered_session(Some(42), Some(1000))
                .is_none());
            assert!(state
                .check_registered_session(Some(43), Some(1001))
                .is_some());
        }
        assert_eq!(e5a_pidfd_count(), baseline + 2);
        drop(guard);
        assert!(fixture.lock.try_lock().is_ok());
        drop(fixture);
        assert!(weak_dead.upgrade().is_none());
        assert!(weak_live.upgrade().is_none());
        assert_eq!(e5a_pidfd_count(), baseline);
    }

    // E6a: process-wide FD exhaustion is confined to ignored tests run alone.
    fn e6a_fill_fds() -> Vec<fs::File> {
        let mut fill = Vec::new();
        loop {
            match fs::File::open("/dev/null") {
                Ok(fd) => fill.push(fd),
                Err(err) => {
                    assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
                    return fill;
                }
            }
            assert!(fill.len() <= 128);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "changes process-wide RLIMIT_NOFILE; run alone"]
    async fn e6a_real_accept_emfile_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let _client = StdUnixStream::connect(&path).unwrap();
        let baseline = c6_fd_count();
        let limit = C6FdLimit::lower();
        let mut fill = e6a_fill_fds();
        let err = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        drop(fill.pop().unwrap());
        let (accepted, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop(accepted);
        drop(fill);
        drop(limit);
        assert_eq!(c6_fd_count(), baseline);
    }

    fn e6a_cpu_ns() -> u64 {
        let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, ts.as_mut_ptr()) },
            0
        );
        let ts = unsafe { ts.assume_init() };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }

    // Prototype only: compare asynchronous retry intervals before changing
    // the production listener. Keep heartbeat and handler work out of CPU data.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "changes process-wide RLIMIT_NOFILE; quantitative benchmark; run alone in release mode"]
    async fn e6a_accept_retry_interval_benchmark() {
        use std::time::Instant;

        let baseline = c6_fd_count();
        println!("interval_ms,repeat,wall_ms,cpu_ms,cpu_pct,accept_errors,recovery_ms");
        for (repeat, extra_ms) in [37u64, 263, 521, 781, 989].into_iter().enumerate() {
            for interval_ms in [500u64, 750, 1000] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("pam.sock");
                let listener = UnixListener::bind(&path).unwrap();
                let client = UnixStream::connect(&path).await.unwrap();
                let limit = C6FdLimit::lower();
                let fill = e6a_fill_fds();
                // Establish that this is genuine accept EMFILE before timing.
                let err = timeout(Duration::from_secs(1), listener.accept())
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EMFILE));

                // Release independently of the Tokio runtime under test.
                let (start_tx, start_rx) = std::sync::mpsc::channel();
                let release = std::thread::spawn(move || {
                    let (start, cpu_start): (Instant, u64) = start_rx.recv().unwrap();
                    std::thread::sleep(Duration::from_millis(10000 + extra_ms));
                    let cpu = e6a_cpu_ns() - cpu_start;
                    let release_begin = Instant::now();
                    let wall = release_begin.duration_since(start);
                    drop(fill);
                    (wall, cpu, release_begin)
                });
                let start = Instant::now();
                let cpu_start = e6a_cpu_ns();
                start_tx.send((start, cpu_start)).unwrap();
                let mut errors = 0u64;
                let result = timeout(Duration::from_secs(20), async {
                    loop {
                        match listener.accept().await {
                            Ok((accepted, _)) => break (accepted, Instant::now()),
                            Err(err) => {
                                assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
                                errors += 1;
                                if errors == 1 {
                                    eprintln!("E6a benchmark: first accept error: {err}");
                                }
                                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                            }
                        }
                    }
                })
                .await;
                let (wall, cpu, release_begin) = release.join().unwrap();
                let (accepted, accepted_at) = result.unwrap();
                assert!(errors > 0);
                assert!(accepted_at >= release_begin);
                let recovery = accepted_at.duration_since(release_begin);
                let wall_ms = wall.as_secs_f64() * 1000.0;
                let cpu_ms = cpu as f64 / 1_000_000.0;
                println!(
                    "{interval_ms},{},{wall_ms:.6},{cpu_ms:.6},{:.6},{errors},{:.6}",
                    repeat + 1,
                    cpu_ms / wall_ms * 100.0,
                    recovery.as_secs_f64() * 1000.0,
                );
                drop((accepted, client, listener));
                drop(limit);
                drop(dir);
                assert_eq!(c6_fd_count(), baseline);
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e6a_accept_normal_has_no_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let listener = UnixListener::bind(&path).unwrap();
        for _ in 0..2 {
            let client = UnixStream::connect(&path).await.unwrap();
            let accepted = timeout(Duration::from_millis(500), accept_pam_stream(&listener))
                .await
                .unwrap();
            drop((accepted, client));
        }
    }

    // Measure the exact production accept helper, not the prototype loop.
    // Exclude heartbeat and handler work from the CPU budget, as before.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "changes process-wide RLIMIT_NOFILE; quantitative benchmark; run alone in release mode"]
    async fn e6a_production_accept_cpu_budget() {
        use std::time::Instant;

        let baseline = c6_fd_count();
        println!("repeat,wall_ms,cpu_ms,cpu_pct,recovery_ms");
        let mut all_pass = true;
        for (repeat, extra_ms) in [37u64, 263, 521, 550, 989].into_iter().enumerate() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("pam.sock");
            let listener = UnixListener::bind(&path).unwrap();
            let client = UnixStream::connect(&path).await.unwrap();
            let limit = C6FdLimit::lower();
            let fill = e6a_fill_fds();
            let err = timeout(Duration::from_secs(1), listener.accept())
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EMFILE));

            let (start_tx, start_rx) = std::sync::mpsc::channel();
            let release = std::thread::spawn(move || {
                let (start, cpu_start): (Instant, u64) = start_rx.recv().unwrap();
                std::thread::sleep(Duration::from_millis(10000 + extra_ms));
                let cpu = e6a_cpu_ns() - cpu_start;
                let release_begin = Instant::now();
                let wall = release_begin.duration_since(start);
                drop(fill);
                (wall, cpu, release_begin)
            });
            let start = Instant::now();
            let cpu_start = e6a_cpu_ns();
            start_tx.send((start, cpu_start)).unwrap();
            let result = timeout(Duration::from_secs(20), accept_pam_stream(&listener)).await;
            let accepted_at = Instant::now();
            let (wall, cpu, release_begin) = release.join().unwrap();
            let accepted = result.unwrap();
            assert!(accepted_at >= release_begin);
            let recovery_ms = accepted_at.duration_since(release_begin).as_secs_f64() * 1000.0;
            let wall_ms = wall.as_secs_f64() * 1000.0;
            let cpu_ms = cpu as f64 / 1_000_000.0;
            let cpu_pct = cpu_ms / wall_ms * 100.0;
            println!(
                "{},{wall_ms:.6},{cpu_ms:.6},{cpu_pct:.6},{recovery_ms:.6}",
                repeat + 1
            );
            all_pass &= cpu_pct <= 0.1 && recovery_ms <= 1100.0;
            drop((accepted, client, listener));
            drop(limit);
            drop(dir);
            assert_eq!(c6_fd_count(), baseline);
        }
        assert!(all_pass, "E6a production CPU or recovery budget exceeded");
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "changes RLIMIT_NOFILE; emits accept error logs; run alone with bounded external log collector and watchdog"]
    async fn e6a_pam_listener_emfile_observation() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;

        // No valid PAM notification is sent, so the production handler never
        // accesses global APP_STATE. The ERR reply proves actual acceptance.
        let baseline = c6_fd_count();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let fixture = C6Fixture::new(1);
        let pam = PamListener {
            listener: UnixListener::bind(&path).unwrap(),
            watches: Arc::clone(&fixture.watches),
        };
        let mut client = UnixStream::connect(&path).await.unwrap();
        client.shutdown().await.unwrap();
        let limit = C6FdLimit::lower();
        let fill = e6a_fill_fds();
        let released = Arc::new(AtomicBool::new(false));
        let heartbeat_flag = Arc::clone(&released);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let heartbeat = tokio::spawn(async move {
            let mut last = Instant::now();
            started_tx.send(()).unwrap();
            let mut ticks = 0u64;
            let mut max_gap = Duration::ZERO;
            while !heartbeat_flag.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let now = Instant::now();
                max_gap = max_gap.max(now.duration_since(last));
                last = now;
                ticks += 1;
            }
            (ticks, max_gap)
        });
        started_rx.await.unwrap();
        // Recovery must not depend on the runtime that is being measured.
        let release_flag = Arc::clone(&released);
        let release = std::thread::spawn(move || {
            let start = Instant::now();
            let cpu_start = e6a_cpu_ns();
            std::thread::sleep(Duration::from_millis(250));
            let elapsed = start.elapsed();
            let cpu = e6a_cpu_ns() - cpu_start;
            let release_begin = Instant::now();
            drop(fill);
            release_flag.store(true, Ordering::Release);
            (elapsed, cpu, release_begin)
        });
        let listener = tokio::spawn(run_pam_listener(pam));
        let mut reply = [0u8; 4];
        let result = timeout(Duration::from_secs(5), client.read_exact(&mut reply)).await;
        let reply_at = Instant::now();
        let (elapsed, cpu, release_begin) = release.join().unwrap();
        let (ticks, max_gap) = timeout(Duration::from_secs(2), heartbeat)
            .await
            .unwrap()
            .unwrap();
        result.unwrap().unwrap();
        assert_eq!(&reply, b"ERR\n");
        assert!(reply_at >= release_begin);
        let recovery = reply_at.duration_since(release_begin);
        assert!(recovery <= Duration::from_millis(1100));
        assert!(ticks > 0);
        assert!(max_gap <= Duration::from_millis(100));
        // Also verify a fresh connection after all filler FDs are released.
        let mut fresh = UnixStream::connect(&path).await.unwrap();
        fresh.shutdown().await.unwrap();
        let mut fresh_reply = [0u8; 4];
        timeout(Duration::from_secs(2), fresh.read_exact(&mut fresh_reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&fresh_reply, b"ERR\n");
        listener.abort();
        assert!(listener.await.unwrap_err().is_cancelled());
        drop(limit);
        eprintln!(
            "E6a observation: wall_ms={:.3} cpu_ms={:.3} heartbeat_ticks={} max_gap_ms={:.3} recovery_reply_ms={:.3}",
            elapsed.as_secs_f64() * 1000.0,
            cpu as f64 / 1_000_000.0,
            ticks,
            max_gap.as_secs_f64() * 1000.0,
            recovery.as_secs_f64() * 1000.0
        );
        fixture.assert_absent(42).await;
        drop((fresh, client, fixture, dir));
        assert_eq!(c6_fd_count(), baseline);
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires root, valid audit login, SO_PEERPIDFD and python3; changes RLIMIT_NOFILE; run alone"]
    async fn pam_live_e6a_expiry_under_emfile_releases_fd() {
        use crate::peer_identity::pam_test_support::TestPeer;
        let fixture = C6Fixture::new(2);
        let (mut child, stream, peer) = TestPeer::connect();
        let dead = c6_identity(peer.read_pam_identity().unwrap().pid, 42, 1000);
        let live = c6_identity(std::process::id() as i32, 43, 1001);
        let weak_dead = e5a_start_waiting_watch(
            &fixture,
            &dead,
            Arc::new(peer.lifetime_handle().unwrap()),
            None,
        )
        .await;
        let weak_live =
            e5a_start_waiting_watch(&fixture, &live, test_lifetime().unwrap(), None).await;
        drop((stream, peer));
        // Finish closes the child's stdin pipe as well as waiting for exit.
        // Refill that freed slot while EVENT_LOCK prevents PIDFD removal.
        let held = fixture.lock.lock().await;
        let limit = C6FdLimit::lower();
        let mut fill = e6a_fill_fds();
        fixture.assert_live(42, 1000).await;
        fixture.assert_live(43, 1001).await;
        child.finish();
        fill.extend(e6a_fill_fds());
        {
            let state = fixture.state.lock().await;
            assert!(state.slow.session_watches.get(42).is_some());
            assert!(state
                .check_registered_session(Some(42), Some(1000))
                .is_none());
        }
        assert_eq!(
            fs::File::open("/dev/null").unwrap_err().raw_os_error(),
            Some(libc::EMFILE)
        );
        drop(held);
        timeout(Duration::from_secs(5), async {
            while weak_dead.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        fixture.assert_absent(42).await;
        fixture.assert_live(43, 1001).await;
        // Exactly one slot is now available: the expired session's pidfd.
        let recovered = fs::File::open("/dev/null").unwrap();
        assert_eq!(
            fs::File::open("/dev/null").unwrap_err().raw_os_error(),
            Some(libc::EMFILE)
        );
        drop(recovered);
        drop(fill);
        drop(limit);
        fixture.logout(&live).await;
        assert!(weak_live.upgrade().is_none());
    }

    // C6 uses isolated state, never the live daemon.
    struct C6Fixture {
        state: Arc<Mutex<AppState>>,
        watches: Arc<Mutex<PamWatchState>>,
        lock: Arc<Mutex<()>>,
    }

    impl C6Fixture {
        fn new(capacity: usize) -> Self {
            let mut state = isolated_state(42, None).into_inner();
            state.slow.active_login_sessions.clear();
            state.slow.session_watches =
                crate::types::SessionWatchRegistry::with_test_capacity(capacity);
            Self {
                state: Arc::new(Mutex::new(state)),
                watches: Arc::new(test_watches()),
                lock: Arc::new(Mutex::new(())),
            }
        }

        async fn update(
            &self,
            identity: &PamPeerIdentity,
            add: bool,
            create: impl FnOnce() -> io::Result<Arc<PeerLifetime>>,
            start: impl FnOnce(u32, u32, u64, Arc<PeerLifetime>) -> JoinHandle<()>,
        ) -> io::Result<()> {
            let mut req = event("login", None);
            req.audit_session_id = Some(identity.session_id);
            req.loginuid = Some(identity.loginuid);
            req.uid = identity.loginuid;
            if !add {
                req.action = "logout".into();
            }
            process_pam_event_with(
                req,
                identity,
                &self.lock,
                &self.state,
                &self.watches,
                || Ok(identity.clone()),
                create,
                start,
            )
            .await
        }

        async fn login(&self, identity: &PamPeerIdentity, peer: &PeerProcess) -> io::Result<()> {
            self.update(
                identity,
                true,
                || peer.lifetime_handle().map(Arc::new),
                test_watch,
            )
            .await
        }

        async fn logout(&self, identity: &PamPeerIdentity) {
            self.update(
                identity,
                false,
                || panic!("LOGOUT allocated a watch"),
                |_, _, _, _| panic!("LOGOUT started a watcher"),
            )
            .await
            .unwrap();
        }

        async fn assert_live(&self, sid: u32, uid: u32) {
            let state = self.state.lock().await;
            assert!(state
                .check_registered_session(Some(sid), Some(uid))
                .is_some());
            assert!(state.slow.session_watches.get(sid).is_some());
            drop(state);
            assert!(self.watches.lock().await.tasks.contains_key(&sid));
        }

        async fn assert_absent(&self, sid: u32) {
            let state = self.state.lock().await;
            assert!(!state.slow.active_login_sessions.contains_key(&sid));
            assert!(state.slow.session_watches.get(sid).is_none());
            drop(state);
            assert!(!self.watches.lock().await.tasks.contains_key(&sid));
        }
    }

    fn c6_identity(pid: i32, sid: u32, uid: u32) -> PamPeerIdentity {
        let mut identity = console_peer();
        identity.pid = pid;
        identity.session_id = sid;
        identity.loginuid = uid;
        identity
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires root, valid audit login, SO_PEERPIDFD and python3; run alone"]
    async fn pam_live_c6_waiting_watcher_capacity_and_isolation() {
        use crate::peer_identity::pam_test_support::TestPeer;
        use tokio::sync::oneshot;
        let fixture = C6Fixture::new(2);
        let (mut child_a, stream_a, peer_a) = TestPeer::connect();
        let (mut child_b, stream_b, peer_b) = TestPeer::connect();
        let (mut child_c, stream_c, peer_c) = TestPeer::connect();
        let a = c6_identity(peer_a.read_pam_identity().unwrap().pid, 42, 1000);
        let b = c6_identity(peer_b.read_pam_identity().unwrap().pid, 43, 1001);
        let c = c6_identity(peer_c.read_pam_identity().unwrap().pid, 44, 1002);
        let (waiting_tx, waiting_rx) = oneshot::channel();
        let (exit_tx, exit_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let lock = Arc::clone(&fixture.lock);
        let watches = Arc::clone(&fixture.watches);
        let state = Arc::clone(&fixture.state);

        let handle = Arc::new(peer_a.lifetime_handle().unwrap());
        let weak = Arc::downgrade(&handle);
        fixture
            .update(
                &a,
                true,
                || Ok(handle),
                |sid, uid, generation, lifetime| {
                    tokio::spawn(async move {
                        {
                            let mut wait = std::pin::pin!(lifetime.wait_for_exit());
                            // Prove the same future has actually suspended before exit.
                            std::future::poll_fn(|cx| {
                                assert!(wait.as_mut().poll(cx).is_pending());
                                std::task::Poll::Ready(())
                            })
                            .await;
                            waiting_tx.send(()).unwrap();
                            wait.await.unwrap();
                        }
                        drop(lifetime);
                        exit_tx.send(()).unwrap();
                        expire_watch(&lock, &watches, &state, sid, uid, generation).await;
                        done_tx.send(()).unwrap();
                    })
                },
            )
            .await
            .unwrap();
        timeout(Duration::from_secs(5), waiting_rx)
            .await
            .unwrap()
            .unwrap();
        fixture.login(&b, &peer_b).await.unwrap();
        fixture.assert_live(42, 1000).await;
        fixture.assert_live(43, 1001).await;
        let baseline = c6_fd_count();
        let err = fixture.login(&c, &peer_c).await.unwrap_err();
        assert!(err.to_string().contains("CapacityExceeded"));
        assert_eq!(c6_fd_count(), baseline);
        fixture.assert_absent(44).await;

        // Hold only the event lock: the watcher must wake but cannot remove state.
        let guard = fixture.lock.lock().await;
        drop(peer_a);
        drop(stream_a);
        child_a.finish();
        timeout(Duration::from_secs(5), exit_rx)
            .await
            .unwrap()
            .unwrap();
        {
            let state = fixture.state.lock().await;
            assert!(state.slow.active_login_sessions.contains_key(&42));
            assert!(state.slow.session_watches.get(42).is_some());
            assert!(state
                .check_registered_session(Some(42), Some(1000))
                .is_none());
        }
        fixture.assert_live(43, 1001).await;
        assert!(weak.upgrade().is_some());

        drop(guard);
        timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        fixture.assert_absent(42).await;
        assert!(weak.upgrade().is_none());
        fixture.assert_live(43, 1001).await;
        fixture.login(&c, &peer_c).await.unwrap();
        fixture.assert_live(44, 1002).await;
        fixture.logout(&b).await;
        fixture.logout(&c).await;
        fixture.assert_absent(43).await;
        fixture.assert_absent(44).await;

        drop((stream_b, peer_b, stream_c, peer_c));
        child_b.finish();
        child_c.finish();
    }

    // Limit changes are process-wide. Run this ignored test alone in a separate
    // test executable; RAII restores the original limit even during unwinding.
    struct C6FdLimit(libc::rlimit);

    impl C6FdLimit {
        fn lower() -> Self {
            let mut original = std::mem::MaybeUninit::<libc::rlimit>::uninit();
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, original.as_mut_ptr()) },
                0
            );
            let original = unsafe { original.assume_init() };
            let lower = libc::rlimit {
                rlim_cur: original.rlim_cur.min(128),
                rlim_max: original.rlim_max,
            };
            assert!(lower.rlim_cur as usize > c6_fd_count() + 16);
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lower) }, 0);
            Self(original)
        }
    }

    impl Drop for C6FdLimit {
        fn drop(&mut self) {
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.0) }, 0);
        }
    }

    fn c6_fd_count() -> usize {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .map(|entry| entry.unwrap())
            .count()
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "changes RLIMIT_NOFILE of this test process; run alone"]
    async fn c6_real_emfile_preserves_existing_session_and_recovers() {
        let fixture = C6Fixture::new(2);
        let (a, _b) = StdUnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        let existing = c6_identity(std::process::id() as i32, 42, 1000);
        let next = c6_identity(std::process::id() as i32, 43, 1001);
        fixture.login(&existing, &peer).await.unwrap();
        let baseline = c6_fd_count();
        let limit = C6FdLimit::lower();
        let mut fill = Vec::new();
        loop {
            match fs::File::open("/dev/null") {
                Ok(fd) => fill.push(fd),
                Err(err) => {
                    assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
                    break;
                }
            }
            assert!(fill.len() <= 128);
        }
        // Real acquisition and duplication failures, not injected errors.
        assert_eq!(
            PeerProcess::from_socket(&a).unwrap_err().raw_os_error(),
            Some(libc::EMFILE)
        );
        let err = fixture.login(&next, &peer).await.unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        fixture.assert_absent(43).await;
        fixture.assert_live(42, 1000).await;

        drop(fill);
        drop(limit);
        assert_eq!(c6_fd_count(), baseline);
        fixture.login(&next, &peer).await.unwrap();
        fixture.assert_live(43, 1001).await;
        fixture.logout(&next).await;
        fixture.assert_live(42, 1000).await;
        assert_eq!(c6_fd_count(), baseline);
        fixture.logout(&existing).await;
        fixture.assert_absent(42).await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "counts process-wide FDs; run alone"]
    async fn c6_repeated_login_logout_releases_fds() {
        let fixture = C6Fixture::new(1);
        let (a, _b) = StdUnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        let identity = c6_identity(std::process::id() as i32, 42, 1000);
        // Warm up the runtime before taking the FD baseline.
        fixture.login(&identity, &peer).await.unwrap();
        fixture.logout(&identity).await;
        let baseline = c6_fd_count();
        let mut last_generation = 0;
        for _ in 0..100 {
            let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
            fixture
                .update(
                    &identity,
                    true,
                    || peer.lifetime_handle().map(Arc::new),
                    |_, _, _, lifetime| {
                        tokio::spawn(async move {
                            let mut wait = std::pin::pin!(lifetime.wait_for_exit());
                            std::future::poll_fn(|cx| {
                                assert!(wait.as_mut().poll(cx).is_pending());
                                std::task::Poll::Ready(())
                            })
                            .await;
                            waiting_tx.send(()).unwrap();
                            wait.await.unwrap();
                        })
                    },
                )
                .await
                .unwrap();
            timeout(Duration::from_secs(5), waiting_rx)
                .await
                .unwrap()
                .unwrap();
            fixture.assert_live(42, 1000).await;
            assert_eq!(c6_fd_count(), baseline + 1);
            let (generation, weak) = {
                let state = fixture.state.lock().await;
                let watch = state.slow.session_watches.get(42).unwrap();
                (watch.generation, Arc::downgrade(&watch.lifetime))
            };
            assert!(generation > last_generation);
            last_generation = generation;
            fixture.logout(&identity).await;
            fixture.assert_absent(42).await;
            assert!(weak.upgrade().is_none());
            assert_eq!(c6_fd_count(), baseline);
        }
    }

    #[test]
    fn pam_peer_audit_identity_must_match_notification() {
        let peer = PamPeerIdentity::for_test(123, 42, 1000);
        let mut event = PamLoginNotification {
            action: "login".into(),
            uid: 1000,
            session_tty: "ssh".into(),
            pam_service: "sshd".into(),
            audit_session_id: Some(42),
            loginuid: Some(1000),
            source_ip: None,
            auth_method: None,
        };
        assert!(verify_pam_event_peer(&event, &peer).is_ok());
        event.audit_session_id = Some(43);
        assert!(verify_pam_event_peer(&event, &peer).is_err());
        event.audit_session_id = Some(42);
        event.loginuid = Some(0);
        assert!(verify_pam_event_peer(&event, &peer).is_err());
        event.loginuid = None;
        assert!(verify_pam_event_peer(&event, &peer).is_err());
    }

    #[test]
    fn pam_peer_uid_policy() {
        assert!(is_authorized_pam_peer(0));
        assert!(!is_authorized_pam_peer(1000));
        assert!(!is_authorized_pam_peer(u32::MAX));
    }

    #[tokio::test]
    async fn payload_rejects_oversize() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let writer = tokio::spawn(async move {
            client
                .write_all(&vec![b'x'; MAX_PAM_EVENT_BYTES + 1])
                .await
                .unwrap();
        });

        let err = read_pam_payload(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn payload_accepts_valid_size() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let writer = tokio::spawn(async move {
            client.write_all(b"{}\n").await.unwrap();
        });

        let bytes = read_pam_payload(&mut server).await.unwrap();
        assert_eq!(bytes, b"{}\n");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn half_close_allows_processing_reply() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        client.write_all(b"{}\n").await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(read_pam_payload(&mut server).await.unwrap(), b"{}\n");
        write_pam_reply(&mut server, &Ok(())).await.unwrap();
        let mut reply = [0u8; 3];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"OK\n");
    }

    #[tokio::test]
    async fn processing_error_returns_err_reply() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let result = Err(io::Error::new(io::ErrorKind::Other, "internal failure"));
        write_pam_reply(&mut server, &result).await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ERR\n");
    }

    fn event(service: &str, ip: Option<&str>) -> PamLoginNotification {
        PamLoginNotification {
            action: "login".into(),
            uid: 1000,
            session_tty: ":0".into(),
            pam_service: service.into(),
            audit_session_id: Some(42),
            loginuid: Some(1000),
            source_ip: ip.map(str::to_owned),
            auth_method: Some("password".into()),
        }
    }

    #[test]
    fn only_login_entry_points_are_supported() {
        for service in ["sshd", "login", "lightdm"] {
            assert!(is_supported_login_service(service));
            assert!(expected_pam_executable(service).is_some());
        }
        for service in [
            "sudo",
            "sudo-i",
            "su",
            "su-l",
            "cron",
            "systemd-user",
            "lightdm-greeter",
            "lightdm-autologin",
            "gdm-password",
            "sddm",
            "",
        ] {
            assert!(!is_supported_login_service(service));
            assert!(expected_pam_executable(service).is_none());
            assert!(
                verify_pam_service(&event(service, None), Path::new("/usr/sbin/lightdm")).is_err()
            );
        }
    }

    #[test]
    fn login_source_must_be_valid() {
        assert!(login_session(&event("sshd", None)).is_err());
        assert!(login_session(&event("sshd", Some("invalid"))).is_err());
        assert!(login_session(&event("sshd", Some("192.0.2.10"))).is_ok());
        assert!(login_session(&event("lightdm", None)).is_ok());
        assert!(login_session(&event("login", Some("192.0.2.10"))).is_err());
    }

    #[test]
    fn session_kind_is_derived_from_verified_login_service() {
        assert_eq!(
            login_session(&event("sshd", Some("192.0.2.10")))
                .unwrap()
                .session_kind,
            LoginSessionKind::Terminal
        );
        assert_eq!(
            login_session(&event("login", None)).unwrap().session_kind,
            LoginSessionKind::Terminal
        );
        assert_eq!(
            login_session(&event("lightdm", None)).unwrap().session_kind,
            LoginSessionKind::Gui
        );
        assert!(login_session(&event("systemd-user", None)).is_err());
    }

    // C4: exercise the real revocation boundary with isolated state. No test
    // below sends Netlink messages or touches the running daemon's registry.
    async fn assert_c4_revoked(state: &Mutex<AppState>, watches: &Mutex<PamWatchState>) {
        let watches = watches.lock().await;
        let state = state.lock().await;
        assert!(state.slow.session_watches.get(42).is_none());
        assert!(!watches.tasks.contains_key(&42));
        assert!(!state.slow.active_login_sessions.contains_key(&42));
        assert!(state.slow.active_login_sessions.contains_key(&43));
        assert_eq!(
            state.slow.registered_keys.get(&1000).map(String::as_str),
            Some("test-key")
        );
    }

    #[tokio::test]
    async fn c4_logout_cancels_watcher_waiting_for_event_lock() {
        use std::task::Poll;
        use tokio::sync::oneshot;

        // The task models an already delivered PIDFD readiness event. Queue
        // LOGOUT first, then the watcher, using the real event mutex.
        let initial = console_peer();
        let mut logout = event("login", None);
        logout.action = "logout".into();
        let state = Arc::new(isolated_state(42, Some(login_session(&logout).unwrap())));
        let watches = Arc::new(test_watches());
        let lock = Arc::new(Mutex::new(()));
        let handle = test_lifetime().unwrap();
        let weak = Arc::downgrade(&handle);
        let generation = state
            .lock()
            .await
            .slow
            .session_watches
            .insert(42, 1000, initial.pid, Arc::clone(&handle))
            .unwrap();
        let held = lock.lock().await;

        let mut future = Box::pin(process_pam_event_with(
            logout,
            &initial,
            &lock,
            &state,
            &watches,
            || Ok(initial.clone()),
            test_lifetime,
            test_watch,
        ));
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let (waiting_tx, waiting_rx) = oneshot::channel();
        let task_lock = Arc::clone(&lock);
        let task_state = Arc::clone(&state);
        let task_watches = Arc::clone(&watches);
        let task = tokio::spawn(async move {
            // Match the production watcher: drop its handle before expiry.
            drop(handle);
            waiting_tx.send(()).unwrap();
            expire_watch(&task_lock, &task_watches, &task_state, 42, 1000, generation).await;
        });
        watches.lock().await.tasks.insert(42, task);
        timeout(Duration::from_secs(5), waiting_rx)
            .await
            .unwrap()
            .unwrap();
        // On the current-thread runtime the task has yielded at the held mutex.
        drop(held);
        timeout(Duration::from_secs(5), future)
            .await
            .unwrap()
            .unwrap();

        assert_c4_revoked(&state, &watches).await;
        assert!(weak.upgrade().is_none());
        assert!(lock.try_lock().is_ok());
        expire_watch(&lock, &watches, &state, 42, 1000, generation).await;
    }

    #[tokio::test]
    async fn c4_logout_revokes_and_releases() {
        let initial = console_peer();
        let mut logout = event("login", None);
        logout.action = "logout".into();
        let state = isolated_state(42, Some(login_session(&logout).unwrap()));
        let watches = test_watches();
        let lock = Mutex::new(());
        let handle = test_lifetime().unwrap();
        let weak = Arc::downgrade(&handle);
        let generation = state
            .lock()
            .await
            .slow
            .session_watches
            .insert(42, 1000, initial.pid, Arc::clone(&handle))
            .unwrap();
        watches
            .lock()
            .await
            .tasks
            .insert(42, test_watch(42, 1000, generation, handle));

        timeout(
            Duration::from_secs(5),
            process_pam_event_with(
                logout,
                &initial,
                &lock,
                &state,
                &watches,
                || Ok(initial.clone()),
                test_lifetime,
                test_watch,
            ),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(weak.upgrade().is_none());
        assert_c4_revoked(&state, &watches).await;
        assert!(lock.try_lock().is_ok());
    }

    #[tokio::test]
    async fn c4_old_exit_cannot_revoke_replacement_watch_or_task() {
        let initial = console_peer();
        let request = event("login", None);
        let state = isolated_state(42, Some(login_session(&request).unwrap()));
        let watches = test_watches();
        let lock = Mutex::new(());
        let old = state
            .lock()
            .await
            .slow
            .session_watches
            .insert(42, 1000, initial.pid, test_lifetime().unwrap())
            .unwrap();
        expire_watch(&lock, &watches, &state, 42, 1000, old).await;
        let handle = test_lifetime().unwrap();
        let weak = Arc::downgrade(&handle);
        process_pam_event_with(
            request.clone(),
            &initial,
            &lock,
            &state,
            &watches,
            || Ok(initial.clone()),
            || Ok(handle),
            test_watch,
        )
        .await
        .unwrap();
        let new = state
            .lock()
            .await
            .slow
            .session_watches
            .get(42)
            .unwrap()
            .generation;
        assert!(new > old);
        expire_watch(&lock, &watches, &state, 42, 1000, old).await;
        expire_watch(&lock, &watches, &state, 42, 1001, new).await;
        {
            let w = watches.lock().await;
            let state_guard = state.lock().await;
            assert_eq!(
                state_guard.slow.session_watches.get(42).unwrap().generation,
                new
            );
            assert!(!w.tasks.get(&42).unwrap().is_finished());
        }
        assert!(state
            .lock()
            .await
            .slow
            .active_login_sessions
            .contains_key(&42));
        assert!(weak.upgrade().is_some());
        let mut logout = request;
        logout.action = "logout".into();
        process_pam_event_with(
            logout,
            &initial,
            &lock,
            &state,
            &watches,
            || Ok(initial.clone()),
            test_lifetime,
            test_watch,
        )
        .await
        .unwrap();
        assert_c4_revoked(&state, &watches).await;
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    #[ignore = "requires root, valid audit login, Linux SO_PEERPIDFD and python3; run alone"]
    async fn pam_live_c4_watcher_exit_revokes_and_releases() {
        use crate::peer_identity::pam_test_support::TestPeer;
        use tokio::sync::oneshot;

        let (mut child, stream, peer) = TestPeer::connect();
        let actual = peer.read_pam_identity().unwrap();
        // Synthetic SID/UID for isolated state; real PIDFD for exit wait.
        // Python is not a trusted PAM executable; no authentication bypass
        // is introduced into the production listener.
        let state = Arc::new(isolated_state(
            42,
            Some(login_session(&event("login", None)).unwrap()),
        ));
        let watches = Arc::new(test_watches());
        let lock = Arc::new(Mutex::new(()));
        let handle = Arc::new(peer.lifetime_handle().unwrap());
        let weak = Arc::downgrade(&handle);
        let generation = state
            .lock()
            .await
            .slow
            .session_watches
            .insert(42, 1000, actual.pid, Arc::clone(&handle))
            .unwrap();
        let (done_tx, done_rx) = oneshot::channel();
        let task_lock = Arc::clone(&lock);
        let task_state = Arc::clone(&state);
        let task_watches = Arc::clone(&watches);
        let task = tokio::spawn(async move {
            handle.wait_for_exit().await.unwrap();
            drop(handle);

            expire_watch(&task_lock, &task_watches, &task_state, 42, 1000, generation).await;
            done_tx.send(()).unwrap();
        });
        watches.lock().await.tasks.insert(42, task);
        drop(peer);
        drop(stream);
        child.finish();
        timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        assert_c4_revoked(&state, &watches).await;
        assert!(weak.upgrade().is_none());
        assert!(lock.try_lock().is_ok());
        expire_watch(&lock, &watches, &state, 42, 1000, generation).await;
    }

    #[test]
    fn duplicate_login_and_logout_ownership() {
        let original = event("lightdm", None);
        let session = login_session(&original).unwrap();
        assert!(same_login(&session, &login_session(&original).unwrap()));
        let mut changed = original.clone();
        changed.auth_method = None;
        assert!(!same_login(&session, &login_session(&changed).unwrap()));
        assert!(!owns_logout(&session, &event("sudo-i", None)));
        assert!(!owns_logout(&session, &event("login", None)));
        changed = original.clone();
        changed.uid = 1001;
        assert!(!owns_logout(&session, &changed));
        assert!(owns_logout(&session, &original));
    }

    fn isolated_state(sid: u32, existing: Option<RegisteredSession>) -> Mutex<AppState> {
        use crate::types::{FastState, SlowState, TealDeviceState};
        use std::collections::HashMap;

        let mut sessions = HashMap::new();
        sessions.insert(
            sid.wrapping_add(1),
            login_session(&event("login", None)).unwrap(),
        );
        if let Some(session) = existing {
            sessions.insert(sid, session);
        }
        Mutex::new(AppState {
            fast: FastState {
                drafts: HashMap::new(),
                approved: HashMap::new(),
            },
            slow: SlowState {
                pending_requests: HashMap::new(),
                registered_keys: HashMap::from([(1000, "test-key".into())]),
                pending_ctl: None,
                active_login_sessions: sessions,
                session_watches: crate::types::SessionWatchRegistry::from_process_limit().unwrap(),
            },
            dev: TealDeviceState {
                dev_teal_path: "test-only".into(),
                device_file: None,
            },
            is_flushed: false,
            authorized_shutdown: None,
            shutdown_selection: None,
        })
    }

    fn test_watches() -> Mutex<PamWatchState> {
        Mutex::new(PamWatchState::new())
    }

    fn test_lifetime() -> io::Result<Arc<PeerLifetime>> {
        let (a, _b) = StdUnixStream::pair()?;
        PeerProcess::from_socket(&a)?
            .lifetime_handle()
            .map(Arc::new)
    }

    fn test_watch(_: u32, _: u32, _: u64, lifetime: Arc<PeerLifetime>) -> JoinHandle<()> {
        tokio::spawn(async move {
            let _ = lifetime.wait_for_exit().await;
        })
    }

    fn console_peer() -> PamPeerIdentity {
        let mut peer = PamPeerIdentity::for_test(123, 42, 1000);
        peer.exe = fs::canonicalize("/usr/bin/login").expect("target VM login executable");
        peer
    }

    #[tokio::test]
    async fn pam_revalidation_unchanged_login_logout() {
        let initial = console_peer();
        let login = event("login", None);
        let expected = login_session(&login).unwrap();
        let state = isolated_state(42, None);
        let event_lock = Mutex::new(());
        let watches = test_watches();
        timeout(
            Duration::from_secs(5),
            process_pam_event_with(
                login.clone(),
                &initial,
                &event_lock,
                &state,
                &watches,
                || Ok(initial.clone()),
                test_lifetime,
                test_watch,
            ),
        )
        .await
        .expect("LOGIN processing timed out")
        .unwrap();
        {
            let guard = state.lock().await;
            assert_eq!(guard.slow.active_login_sessions.len(), 2);
            let watch = guard.slow.session_watches.get(42).unwrap();
            assert_eq!(watch.loginuid, 1000);
            assert_eq!(watch.peer_pid, initial.pid);
            watch.lifetime.ensure_alive().unwrap();
            assert!(same_login(
                guard.slow.active_login_sessions.get(&42).unwrap(),
                &expected
            ));
        }
        let mut logout = login;
        logout.action = "logout".into();
        timeout(
            Duration::from_secs(5),
            process_pam_event_with(
                logout,
                &initial,
                &event_lock,
                &state,
                &watches,
                || Ok(initial.clone()),
                test_lifetime,
                test_watch,
            ),
        )
        .await
        .expect("LOGOUT processing timed out")
        .unwrap();
        assert!(state.lock().await.slow.session_watches.get(42).is_none());
        let guard = state.lock().await;
        assert_eq!(guard.slow.active_login_sessions.len(), 1);
        assert!(guard.slow.active_login_sessions.contains_key(&43));
    }

    #[tokio::test]
    async fn local_duplicate_login_logout_preserves_state() {
        let fixture = C6Fixture::new(1);
        let (a, _b) = StdUnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        let identity = c6_identity(std::process::id() as i32, 42, 1000);
        fixture.login(&identity, &peer).await.unwrap();
        let generation = fixture
            .state
            .lock()
            .await
            .slow
            .session_watches
            .get(42)
            .unwrap()
            .generation;
        fixture
            .update(
                &identity,
                true,
                || panic!("duplicate LOGIN allocated a watch"),
                |_, _, _, _| panic!("duplicate LOGIN started a watcher"),
            )
            .await
            .unwrap();
        fixture.assert_live(42, 1000).await;
        assert_eq!(
            fixture
                .state
                .lock()
                .await
                .slow
                .session_watches
                .get(42)
                .unwrap()
                .generation,
            generation
        );
        fixture.logout(&identity).await;
        fixture.logout(&identity).await;
        fixture.assert_absent(42).await;
    }

    #[tokio::test]
    async fn pam_revalidation_changed_identity_preserves_state() {
        let initial = console_peer();
        let mut changes = Vec::new();
        let mut changed = initial.clone();
        changed.pid += 1;
        changes.push(changed);
        let mut changed = initial.clone();
        changed.session_id += 1;
        changes.push(changed);
        let mut changed = initial.clone();
        changed.loginuid += 1;
        changes.push(changed);
        let mut changed = initial.clone();
        changed.exe = "/not-the-login-executable".into();
        changes.push(changed);
        for action in ["login", "logout"] {
            for current in &changes {
                let mut request = event("login", None);
                request.action = action.into();
                let existing = if action == "logout" {
                    Some(login_session(&request).unwrap())
                } else {
                    None
                };
                let state = isolated_state(42, existing);
                let event_lock = Mutex::new(());
                let watches = test_watches();
                let before = format!("{:?}", &*state.lock().await);
                let err = process_pam_event_with(
                    request,
                    &initial,
                    &event_lock,
                    &state,
                    &watches,
                    || Ok(current.clone()),
                    test_lifetime,
                    test_watch,
                )
                .await
                .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(err.to_string(), "PAM peer identity changed");
                assert_eq!(format!("{:?}", &*state.lock().await), before);
            }
        }
    }

    #[tokio::test]
    async fn pam_revalidation_read_error_preserves_state() {
        let initial = console_peer();
        for action in ["login", "logout"] {
            let mut request = event("login", None);
            request.action = action.into();
            let existing = if action == "logout" {
                Some(login_session(&request).unwrap())
            } else {
                None
            };
            let state = isolated_state(42, existing);
            let event_lock = Mutex::new(());
            let watches = test_watches();
            let before = format!("{:?}", &*state.lock().await);
            let err = process_pam_event_with(
                request,
                &initial,
                &event_lock,
                &state,
                &watches,
                || {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "test identity unavailable",
                    ))
                },
                test_lifetime,
                test_watch,
            )
            .await
            .unwrap_err();
            assert_eq!(err.to_string(), "test identity unavailable");
            assert_eq!(format!("{:?}", &*state.lock().await), before);
        }
    }

    #[tokio::test]
    async fn pam_revalidation_service_executable_mismatch() {
        let mut initial = console_peer();
        let request = event("login", None);
        assert!(verify_pam_service(&request, &initial.exe).is_ok());
        initial.exe = "/not-the-login-executable".into();
        let err = verify_pam_service(&request, &initial.exe).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(err.to_string(), "PAM service/executable mismatch");
        let state = isolated_state(42, None);
        let event_lock = Mutex::new(());
        let watches = test_watches();
        let before = format!("{:?}", &*state.lock().await);
        let err = process_pam_event_with(
            request,
            &initial,
            &event_lock,
            &state,
            &watches,
            || Ok(initial.clone()),
            test_lifetime,
            test_watch,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "PAM service/executable mismatch");
        assert_eq!(format!("{:?}", &*state.lock().await), before);
    }

    #[tokio::test]
    #[ignore = "requires root, valid audit login, Linux SO_PEERPIDFD and python3; run alone"]
    async fn pam_live_peer_exit_while_waiting_for_locks() {
        use crate::peer_identity::pam_test_support::TestPeer;
        use std::task::Poll;

        for hold_event_lock in [true, false] {
            for action in ["login", "logout"] {
                let (mut child, _stream, peer) = TestPeer::connect();
                let initial = peer.read_pam_identity().unwrap();
                let mut request = event("login", None);
                request.action = action.into();
                request.uid = initial.loginuid;
                request.audit_session_id = Some(initial.session_id);
                request.loginuid = Some(initial.loginuid);
                // The real Python process is not a supported login entry point.
                assert_eq!(
                    verify_pam_service(&request, &initial.exe)
                        .unwrap_err()
                        .to_string(),
                    "PAM service/executable mismatch"
                );
                // Exercise the post-authentication processing boundary directly
                // to isolate the liveness check from the initial executable gate.
                let existing = if action == "logout" {
                    Some(login_session(&request).unwrap())
                } else {
                    None
                };
                let state = isolated_state(initial.session_id, existing);
                let event_lock = Mutex::new(());
                let watches = test_watches();
                let before = format!("{:?}", &*state.lock().await);
                let event_guard = if hold_event_lock {
                    Some(event_lock.lock().await)
                } else {
                    None
                };
                let state_guard = if hold_event_lock {
                    None
                } else {
                    Some(state.lock().await)
                };
                let read_count = std::cell::Cell::new(0);
                let mut future = Box::pin(process_pam_event_with(
                    request,
                    &initial,
                    &event_lock,
                    &state,
                    &watches,
                    || {
                        read_count.set(read_count.get() + 1);
                        peer.read_pam_identity()
                    },
                    test_lifetime,
                    test_watch,
                ));
                // Poll once while a real mutex is held. The operation must wait,
                // and the second identity read must not have happened yet.
                std::future::poll_fn(|cx| {
                    assert!(future.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert_eq!(read_count.get(), 0);
                child.finish();
                drop(state_guard);
                drop(event_guard);
                let err = timeout(Duration::from_secs(5), future)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(
                    err.to_string(),
                    "peer process exited or pidfd is not usable"
                );
                assert_eq!(read_count.get(), 1);
                assert_eq!(format!("{:?}", &*state.lock().await), before);
                assert!(event_lock.try_lock().is_ok());
            }
        }
    }

    #[tokio::test]
    async fn watch_creation_failure_never_publishes() {
        let initial = console_peer();
        let state = isolated_state(42, None);
        let watches = test_watches();
        let lock = Mutex::new(());
        let err = process_pam_event_with(
            event("login", None),
            &initial,
            &lock,
            &state,
            &watches,
            || Ok(initial.clone()),
            || Err(io::Error::from_raw_os_error(libc::EMFILE)),
            test_watch,
        )
        .await
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        assert!(watches.lock().await.tasks.is_empty());
        assert!(state.lock().await.slow.session_watches.get(42).is_none());
        assert!(!state
            .lock()
            .await
            .slow
            .active_login_sessions
            .contains_key(&42));
    }

    #[tokio::test]
    async fn changed_identity_before_publication_rejected() {
        let initial = console_peer();
        let state = isolated_state(42, None);
        let watches = test_watches();
        let lock = Mutex::new(());
        let reads = std::cell::Cell::new(0);
        let handle = test_lifetime().unwrap();
        let weak = Arc::downgrade(&handle);

        let err = process_pam_event_with(
            event("login", None),
            &initial,
            &lock,
            &state,
            &watches,
            || {
                let mut current = initial.clone();
                if reads.replace(reads.get() + 1) != 0 {
                    current.pid += 1;
                }
                Ok(current)
            },
            || Ok(handle),
            |_, _, _, _| panic!("rejected LOGIN started a watcher"),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "PAM peer identity changed before publication"
        );
        assert_eq!(reads.get(), 2);
        assert!(weak.upgrade().is_none());

        assert!(state.lock().await.slow.session_watches.get(42).is_none());
        assert!(watches.lock().await.tasks.is_empty());
        assert!(!state
            .lock()
            .await
            .slow
            .active_login_sessions
            .contains_key(&42));
    }

    #[tokio::test]
    async fn stale_exit_does_not_remove_current_session() {
        let request = event("login", None);
        let state = isolated_state(42, Some(login_session(&request).unwrap()));
        let watches = test_watches();
        let lock = Mutex::new(());
        let generation = state
            .lock()
            .await
            .slow
            .session_watches
            .insert(42, 1000, 123, test_lifetime().unwrap())
            .unwrap();
        expire_watch(&lock, &watches, &state, 42, 1000, generation + 1).await;
        assert!(state
            .lock()
            .await
            .slow
            .active_login_sessions
            .contains_key(&42));
        assert!(state.lock().await.slow.session_watches.get(42).is_some());
        expire_watch(&lock, &watches, &state, 42, 1000, generation).await;
        assert!(!state
            .lock()
            .await
            .slow
            .active_login_sessions
            .contains_key(&42));
        assert!(state
            .lock()
            .await
            .slow
            .active_login_sessions
            .contains_key(&43));
        assert!(state.lock().await.slow.session_watches.get(42).is_none());
        expire_watch(&lock, &watches, &state, 42, 1000, generation).await;
    }

    #[tokio::test]
    #[ignore = "requires root, valid audit login, Linux SO_PEERPIDFD and python3; run alone"]
    async fn pam_live_exit_before_publication_rejected() {
        use crate::peer_identity::pam_test_support::TestPeer;
        let (mut child, _stream, peer) = TestPeer::connect();
        // Test only the post-authentication boundary: Python is not login.
        let actual = peer.read_pam_identity().unwrap();
        let mut initial = console_peer();
        initial.pid = actual.pid;
        initial.session_id = actual.session_id;
        initial.loginuid = actual.loginuid;
        let sid = initial.session_id;
        let uid = initial.loginuid;
        let mut request = event("login", None);
        request.audit_session_id = Some(sid);
        request.loginuid = Some(uid);
        request.uid = uid;
        let state = isolated_state(sid, None);
        let watches = test_watches();
        let lock = Mutex::new(());

        let err = process_pam_event_with(
            request,
            &initial,
            &lock,
            &state,
            &watches,
            || Ok(initial.clone()),
            || {
                let lifetime = Arc::new(peer.lifetime_handle()?);
                child.finish();
                Ok(lifetime)
            },
            test_watch,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("PeerUnavailable"));

        assert!(state.lock().await.slow.session_watches.get(sid).is_none());
        assert!(watches.lock().await.tasks.is_empty());
        assert!(!state
            .lock()
            .await
            .slow
            .active_login_sessions
            .contains_key(&sid));
    }
    // C5c5b4: real Unix socket admission and isolated session state.
    // No test modifies the running daemon or sends Netlink messages.
    const C5C5B4_TIMEOUT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn c5c5b4_closed_ingress_never_dispatches_queued_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).await.unwrap();
        let gate = WorkerGate::new();
        gate.close();
        let joins = run_tracked_pam_ingress(listener, &gate, |_| async {
            panic!("connection admitted after close");
        }).await;
        assert_eq!(joins, 0);
        assert_eq!(gate.snapshot().admitted, 0);
        assert!(gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b4_ingress_close_drains_admitted_read_and_reply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let mut client = UnixStream::connect(&path).await.unwrap();
        let gate = WorkerGate::new();
        let other_gate = gate.clone();
        let entered = Arc::new(tokio::sync::Notify::new());
        let child_entered = Arc::clone(&entered);
        let task = tokio::spawn(async move {
            run_tracked_pam_ingress(listener, &other_gate, move |mut stream| {
                let entered = Arc::clone(&child_entered);
                async move {
                    entered.notify_one();
                    assert_eq!(read_pam_payload(&mut stream).await.unwrap(), b"event");
                    finish_pam_connection(&mut stream, Ok(()), true).await
                }
            }).await
        });
        timeout(C5C5B4_TIMEOUT, entered.notified()).await.unwrap();
        gate.close();
        assert_eq!(gate.snapshot().in_flight(), 1);
        assert!(!gate.snapshot().is_drained());
        client.write_all(b"event").await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        timeout(C5C5B4_TIMEOUT, client.read_to_end(&mut reply)).await.unwrap().unwrap();
        assert_eq!(reply, b"OK\n");
        assert_eq!(timeout(C5C5B4_TIMEOUT, task).await.unwrap().unwrap(), 0);
        assert!(gate.snapshot().is_clean());
        assert_eq!(gate.snapshot().completed, 1);
    }

    #[tokio::test]
    async fn c5c5b4_failed_connection_does_not_stop_other_connections() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let gate = WorkerGate::new();
        let other_gate = gate.clone();
        let task = tokio::spawn(async move {
            run_tracked_pam_ingress(listener, &other_gate, |mut stream| async move {
                let good = stream.read_u8().await.unwrap() == 1;
                stream.write_all(b"done").await.unwrap();
                good
            }).await
        });
        for input in [0u8, 1] {
            let mut client = UnixStream::connect(&path).await.unwrap();
            client.write_all(&[input]).await.unwrap();
            let mut reply = Vec::new();
            timeout(C5C5B4_TIMEOUT, client.read_to_end(&mut reply)).await.unwrap().unwrap();
            assert_eq!(reply, b"done");
        }
        gate.close();
        assert_eq!(timeout(C5C5B4_TIMEOUT, task).await.unwrap().unwrap(), 0);
        let progress = gate.snapshot();
        assert_eq!(progress.completed, 1);
        assert_eq!(progress.failed, 1);
        assert!(progress.is_drained());
        assert!(!progress.is_clean());
    }

    #[tokio::test]
    async fn c5c5b4_connection_panic_is_abandoned_and_join_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pam.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let gate = WorkerGate::new();
        let child_gate = gate.clone();
        let _client = UnixStream::connect(&path).await.unwrap();
        let task = tokio::spawn(async move {
            let close_gate = gate.clone();
            run_tracked_pam_ingress(listener, &gate, move |_| {
                let gate = close_gate.clone();
                async move {
                    gate.close();
                    panic!("test PAM connection panic");
                }
            }).await
        });
        assert_eq!(timeout(C5C5B4_TIMEOUT, task).await.unwrap().unwrap(), 1);
        assert_eq!(child_gate.snapshot().abandoned, 1);
        assert!(!child_gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b4_reply_outcomes_distinguish_rejection_and_processing_failure() {
        for verified in [false, true] {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            let result = Err(io::Error::new(io::ErrorKind::PermissionDenied, "test rejection"));
            assert_eq!(finish_pam_connection(&mut server, result, verified).await, !verified);
            let mut bytes = [0; 4];
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ERR\n");
        }
        let (mut server, client) = UnixStream::pair().unwrap();
        drop(client);
        assert!(!finish_pam_connection(&mut server, Ok(()), true).await);
    }

    #[tokio::test]
    async fn c5c5b4_ingress_owner_preserves_monitoring_until_explicit_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("pam.sock")).unwrap();
        let watches = Arc::new(test_watches());
        let handle = test_lifetime().unwrap();
        let weak = Arc::downgrade(&handle);
        let request = event("login", None);
        let state = isolated_state(42, Some(login_session(&request).unwrap()));
        state.lock().await.slow.session_watches.insert(42, 1000, 123, Arc::clone(&handle)).unwrap();
        watches.lock().await.tasks.insert(42, test_watch(42, 1000, 1, handle));
        let lifecycle = PamWorkerLifecycle::new();
        let control = lifecycle.control();
        control.close();
        let drained = lifecycle.run(PamListener { listener, watches: Arc::clone(&watches) }).await;
        assert!(drained.is_clean());
        assert!(drained.watches.lock().await.tracked);
        assert!(weak.upgrade().is_some());
        assert!(state.lock().await.slow.active_login_sessions.contains_key(&42));
        let lock = Mutex::new(());
        let report = timeout(C5C5B4_TIMEOUT, finish_session_monitoring(&lock, &drained.watches, &state)).await.unwrap();
        assert!(report.is_clean());
        assert_eq!(report.active_watch_tasks, 1);
        assert_eq!(report.released_registry_watches, 1);
        assert_eq!(report.released_sessions, 2);
        assert!(weak.upgrade().is_none());
        let state = state.lock().await;
        assert!(state.slow.active_login_sessions.is_empty());
        assert_eq!(state.slow.registered_keys.get(&1000).map(String::as_str), Some("test-key"));
        assert!(state.slow.session_watches.get(42).is_none());
    }

    #[tokio::test]
    async fn c5c5b4_natural_expiry_retains_join_and_preserves_other_sessions() {
        let fixture = C6Fixture::new(2);
        fixture.watches.lock().await.tracked = true;
        let request = event("login", None);
        let handle = test_lifetime().unwrap();
        let weak = Arc::downgrade(&handle);
        let generation = {
            let mut state = fixture.state.lock().await;
            state.slow.active_login_sessions.insert(42, login_session(&request).unwrap());
            state.slow.active_login_sessions.insert(43, login_session(&request).unwrap());
            state.slow.session_watches.insert(42, 1000, 123, handle).unwrap()
        };
        let lock = Arc::clone(&fixture.lock);
        let watches = Arc::clone(&fixture.watches);
        let state = Arc::clone(&fixture.state);
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (expired_tx, expired_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            release_rx.await.unwrap();
            expire_watch(&lock, &watches, &state, 42, 1000, generation).await;
            expired_tx.send(()).unwrap();
        });
        fixture.watches.lock().await.tasks.insert(42, task);
        release_tx.send(()).unwrap();
        timeout(C5C5B4_TIMEOUT, expired_rx).await.unwrap().unwrap();
        assert!(weak.upgrade().is_none());
        {
            let watches = fixture.watches.lock().await;
            assert!(watches.tasks.is_empty());
            assert_eq!(watches.retired.len(), 1);
        }
        {
            let state = fixture.state.lock().await;
            assert!(!state.slow.active_login_sessions.contains_key(&42));
            assert!(state.slow.active_login_sessions.contains_key(&43));
        }
        let report = finish_session_monitoring(&fixture.lock, &fixture.watches, &fixture.state).await;
        assert_eq!(report.retired_watch_tasks, 1);
        assert!(report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b4_retired_join_timeout_keeps_handle_for_later_cleanup() {
        let mut watches = PamWatchState::new();
        watches.tracked = true;
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        watches.retired.push(tokio::spawn(async move { release_rx.await.unwrap(); }));
        let budget = PamLockBudget { deadline: Some(TokioInstant::now()), sid: Some(42), uid: 1000 };
        assert!(watches.reap_retired(&budget).await.is_err());
        assert_eq!(watches.retired.len(), 1);
        release_tx.send(()).unwrap();
        let budget = PamLockBudget { deadline: None, sid: Some(42), uid: 1000 };
        timeout(C5C5B4_TIMEOUT, watches.reap_retired(&budget)).await.unwrap().unwrap();
        assert!(watches.retired.is_empty());
        assert_eq!(watches.failures, 0);
    }

    #[tokio::test]
    async fn c5c5b4_normal_logout_joins_aborted_watcher_without_failure() {
        let initial = console_peer();
        let mut request = event("login", None);
        let state = isolated_state(42, None);
        let lock = Mutex::new(());
        let watches = test_watches();
        watches.lock().await.tracked = true;
        process_pam_event_with(request.clone(), &initial, &lock, &state, &watches,
            || Ok(initial.clone()), test_lifetime, test_watch).await.unwrap();
        request.action = "logout".into();
        process_pam_event_with(request, &initial, &lock, &state, &watches,
            || Ok(initial.clone()), test_lifetime, test_watch).await.unwrap();
        assert_c4_revoked(&state, &watches).await;
        assert_eq!(watches.lock().await.failures, 0);
    }

    #[tokio::test]
    async fn c5c5b4_watch_cleanup_reports_panic_and_unretired_exit() {
        let watches = test_watches();
        let lock = Mutex::new(());
        let state = isolated_state(42, None);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let panic_task = tokio::spawn(async move {
            tx.send(()).unwrap();
            panic!("test PAM watcher panic");
        });
        rx.await.unwrap();
        // Ensure both handles reached their terminal result before shutdown.
        let normal_task = tokio::spawn(async {});
        timeout(C5C5B4_TIMEOUT, async {
            while !panic_task.is_finished() || !normal_task.is_finished() {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        {
            let mut watches = watches.lock().await;
            watches.tracked = true;
            watches.tasks.insert(42, panic_task);
            watches.tasks.insert(43, normal_task);
        }
        let report = finish_session_monitoring(&lock, &watches, &state).await;
        assert_eq!(report.active_watch_tasks, 2);
        assert_eq!(report.watch_failures, 2);
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b4_lifetime_wait_failure_survives_natural_revocation() {
        let state = isolated_state(42, Some(login_session(&event("login", None)).unwrap()));
        let watches = test_watches();
        watches.lock().await.tracked = true;
        let lock = Mutex::new(());
        let generation = state.lock().await.slow.session_watches.insert(42, 1000, 123, test_lifetime().unwrap()).unwrap();
        expire_watch_with_result(&lock, &watches, &state, 42, 1000, generation, true).await;
        assert_c4_revoked(&state, &watches).await;
        let report = finish_session_monitoring(&lock, &watches, &state).await;
        assert_eq!(report.watch_failures, 1);
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b4_new_login_reaps_retired_handles_before_publication() {
        let initial = console_peer();
        let state = isolated_state(42, None);
        let lock = Mutex::new(());
        let watches = test_watches();
        {
            let mut w = watches.lock().await;
            w.tracked = true;
            w.retired.push(tokio::spawn(async {}));
        }
        process_pam_event_with(event("login", None), &initial, &lock, &state, &watches,
            || Ok(initial.clone()), test_lifetime, test_watch).await.unwrap();
        {
            let w = watches.lock().await;
            assert!(w.retired.is_empty());
            assert_eq!(w.tasks.len(), 1);
            assert_eq!(w.failures, 0);
        }
        let report = finish_session_monitoring(&lock, &watches, &state).await;
        assert!(report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b4_shutdown_serializes_with_pending_expiry() {
        use std::task::Poll;
        let state = Arc::new(isolated_state(42, Some(login_session(&event("login", None)).unwrap())));
        let watches = Arc::new(test_watches());
        let lock = Arc::new(Mutex::new(()));
        let handle = test_lifetime().unwrap();
        let weak = Arc::downgrade(&handle);
        let generation = state.lock().await.slow.session_watches.insert(42, 1000, 123, Arc::clone(&handle)).unwrap();
        let held = lock.lock().await;
        // Queue shutdown first, then expiry waiting for the same lock.
        let mut closing = Box::pin(finish_session_monitoring(&lock, &watches, &state));
        std::future::poll_fn(|cx| {
            assert!(closing.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
        let task_lock = Arc::clone(&lock);
        let task_watches = Arc::clone(&watches);
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            drop(handle);
            let mut expiry = Box::pin(expire_watch(&task_lock, &task_watches, &task_state, 42, 1000, generation));
            std::future::poll_fn(|cx| {
                assert!(expiry.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
            waiting_tx.send(()).unwrap();
            expiry.await;
        });
        {
            let mut w = watches.lock().await;
            w.tracked = true;
            w.tasks.insert(42, task);
        }
        timeout(C5C5B4_TIMEOUT, waiting_rx).await.unwrap().unwrap();
        drop(held);
        let report = timeout(C5C5B4_TIMEOUT, closing).await.unwrap();
        assert!(report.is_clean());
        assert_eq!(report.active_watch_tasks, 1);
        assert_eq!(report.retired_watch_tasks, 0);
        assert_eq!(report.released_registry_watches, 1);
        assert!(weak.upgrade().is_none());
        assert!(state.lock().await.slow.active_login_sessions.is_empty());
    }

}

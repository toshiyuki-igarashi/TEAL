// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
// teald/src/pam_server.rs

use std::fs;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;

use teal_common::{
    is_supported_login_service, PamLoginNotification, PAM_SOCKET_PATH, TEAL_SOCKET_ROOT,
};
use teal_policy_engine::ir::{LoginSessionKind, RegisteredSession};

use crate::netlink::pam_netlink_writer;
use crate::peer_identity::{PamPeerIdentity, PeerProcess};
use crate::state::app_state;
use crate::types::AppState;

const MAX_PAM_EVENT_BYTES: usize = 8 * 1024;
const PAM_READ_TIMEOUT: Duration = Duration::from_secs(2);
const PAM_REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONCURRENT_PAM_CONNECTIONS: usize = 64;

// Serialize LOGIN/LOGOUT including kernel ACK to prevent reorder in teald.
static PAM_EVENT_LOCK: Mutex<()> = Mutex::const_new(());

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

    match StdUnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("PAM socket already has an active listener: {path}"),
        )),
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path),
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
pub fn init_pam_socket() -> io::Result<UnixListener> {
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

    Ok(listener)
}

/// 初期化済み PAM ソケットでイベントを受信する。
pub async fn run_pam_listener(listener: UnixListener) {
    let limit = Arc::new(Semaphore::new(MAX_CONCURRENT_PAM_CONNECTIONS));

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let permit = match Arc::clone(&limit).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        eprintln!("[WARN] teald-PAM: concurrent connection limit reached");
                        continue;
                    }
                };

                tokio::spawn(async move {
                    let _permit = permit;
                    handle_pam_connection(stream).await;
                });
            }
            Err(err) => {
                eprintln!("[ERROR] teald-PAM: socket accept failed: {err}");
            }
        }
    }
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

async fn handle_pam_connection(mut stream: UnixStream) {
    let result = authenticate_and_process_pam(&mut stream).await;
    if let Err(err) = write_pam_reply(&mut stream, &result).await {
        eprintln!("[WARN] teald-PAM: notification result not delivered: {err}");
    }
}

async fn write_pam_reply(stream: &mut UnixStream, result: &io::Result<()>) -> io::Result<()> {
    // Do not expose internal errors to the peer. Details stay in server logs.
    let reply: &[u8] = if result.is_ok() { b"OK\n" } else { b"ERR\n" };
    timeout(PAM_REPLY_WRITE_TIMEOUT, stream.write_all(reply))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PAM reply write timed out"))?
}

async fn authenticate_and_process_pam(stream: &mut UnixStream) -> io::Result<()> {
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
            process_pam_event(event, &peer_process, &peer).await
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

/// Publish LOGIN after kernel ACK; revoke local LOGOUT before kernel DEL.
/// SESSION_LOGOUT removes the session, not any issued tickets.
async fn process_pam_event(
    event: PamLoginNotification,
    peer_process: &PeerProcess,
    initial_peer: &PamPeerIdentity,
) -> io::Result<()> {
    process_pam_event_with(
        event,
        initial_peer,
        &PAM_EVENT_LOCK,
        app_state(),
        || peer_process.read_pam_identity(),
        send_pam_update,
    )
    .await
}

// Explicit dependencies allow rejection tests to exercise the production
// ordering with isolated state and without sending kernel messages.
async fn process_pam_event_with<F>(
    event: PamLoginNotification,
    initial_peer: &PamPeerIdentity,
    event_lock: &Mutex<()>,
    state: &Mutex<AppState>,
    read_peer: impl FnOnce() -> io::Result<PamPeerIdentity>,
    send_update: impl FnOnce(u32, u32, bool) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>>,
{
    let _guard = event_lock.lock().await;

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

    // PAM_EVENT_LOCK serializes this check, kernel update and publication.
    // Never replace an existing login's attributes. Exact duplicates are no-ops.
    // Revoke local authentication before waiting for the kernel on logout.
    {
        let mut state = state.lock().await;
        // Revalidate after both waits, immediately before state inspection or
        // mutation. Do not cancel an already submitted kernel update here.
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
        let sessions = &mut state.slow.active_login_sessions;
        match (sessions.get(&sid), candidate.as_ref()) {
            (Some(existing), Some(next)) => {
                if !same_login(existing, next) {
                    eprintln!("[SECURITY] teald-PAM: conflicting login sid={sid}");
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "conflicting login",
                    ));
                }
                // Existing registration was published only after a kernel ADD ACK.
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
                sessions.remove(&sid);
            }
            // An earlier ADD may have reached the kernel despite a lost ACK.
            // A trusted logout must still attempt an idempotent DEL.
            (None, None) => {}
            (None, Some(_)) => {}
        }
    }

    send_update(sid, loginuid, add).await?;

    if let Some(session) = candidate {
        let audit_entry = format!(
            "[TEAL-AUDIT] SESSION_LOGIN sid={} uid={} tty={:?} source_ip={:?} auth_method={:?} service={:?}",
            sid, loginuid, session.session_tty, session.source_ip, session.auth_method, session.pam_service,
        );
        state
            .lock()
            .await
            .slow
            .active_login_sessions
            .insert(sid, session);
        eprintln!("{audit_entry}");
    } else {
        eprintln!(
            "[TEAL-AUDIT] SESSION_LOGOUT sid={} uid={} tty={:?} service={:?}",
            sid, loginuid, event.session_tty, event.pam_service
        );
    }
    Ok(())
}

async fn send_pam_update(sid: u32, loginuid: u32, add: bool) -> io::Result<()> {
    let Some(writer) = pam_netlink_writer() else {
        eprintln!("[ERROR] teald-PAM: Netlink TX writer is not initialized; sid={sid}");
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "PAM Netlink writer unavailable",
        ));
    };
    // Kernel DEL is idempotent. Never restore local authentication on failure.
    let mut last_error = None;
    for _ in 0..(if add { 1 } else { 3 }) {
        match writer.send_pam_session_update(sid, loginuid, add).await {
            Ok(()) => {
                last_error = None;
                break;
            }
            Err(err) => last_error = Some(err),
        }
    }
    if let Some(err) = last_error {
        eprintln!(
            "[CRITICAL] teald-PAM: kernel PAM session {} failed: sid={} loginuid={} error={}. Kernel and user login state may differ; inspect kernel logs.",
            if add { "registration" } else { "unregistration" }, sid, loginuid, err,
        );
        return Err(io::Error::new(io::ErrorKind::Other, err.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            },
            dev: TealDeviceState {
                dev_teal_path: "test-only".into(),
                device_file: None,
            },
            is_flushed: false,
        })
    }

    fn console_peer() -> PamPeerIdentity {
        let mut peer = PamPeerIdentity::for_test(123, 42, 1000);
        peer.exe = fs::canonicalize("/usr/bin/login").expect("target VM login executable");
        peer
    }

    // Panic on construction, not just on polling the send future.
    fn unexpected_send(_: u32, _: u32, _: bool) -> std::future::Ready<io::Result<()>> {
        panic!("rejected PAM request reached the Netlink send boundary")
    }

    #[tokio::test]
    async fn pam_revalidation_unchanged_login_logout() {
        let initial = console_peer();
        let login = event("login", None);
        let expected = login_session(&login).unwrap();
        let state = isolated_state(42, None);
        let event_lock = Mutex::new(());
        let state_ref = &state;
        timeout(
            Duration::from_secs(5),
            process_pam_event_with(
                login.clone(),
                &initial,
                &event_lock,
                &state,
                || Ok(initial.clone()),
                move |sid, uid, add| async move {
                    assert_eq!((sid, uid, add), (42, 1000, true));
                    // Local LOGIN publication must follow the successful send/ACK.
                    assert!(!state_ref
                        .lock()
                        .await
                        .slow
                        .active_login_sessions
                        .contains_key(&sid));
                    Ok(())
                },
            ),
        )
        .await
        .expect("LOGIN processing timed out")
        .unwrap();
        {
            let guard = state.lock().await;
            assert_eq!(guard.slow.active_login_sessions.len(), 2);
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
                || Ok(initial.clone()),
                move |sid, uid, add| async move {
                    assert_eq!((sid, uid, add), (42, 1000, false));
                    // Local LOGOUT revocation must precede the send/ACK.
                    assert!(!state_ref
                        .lock()
                        .await
                        .slow
                        .active_login_sessions
                        .contains_key(&sid));
                    Ok(())
                },
            ),
        )
        .await
        .expect("LOGOUT processing timed out")
        .unwrap();
        let guard = state.lock().await;
        assert_eq!(guard.slow.active_login_sessions.len(), 1);
        assert!(guard.slow.active_login_sessions.contains_key(&43));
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
                let before = format!("{:?}", &*state.lock().await);
                let err = process_pam_event_with(
                    request,
                    &initial,
                    &event_lock,
                    &state,
                    || Ok(current.clone()),
                    unexpected_send,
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
            let before = format!("{:?}", &*state.lock().await);
            let err = process_pam_event_with(
                request,
                &initial,
                &event_lock,
                &state,
                || {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "test identity unavailable",
                    ))
                },
                unexpected_send,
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
        let before = format!("{:?}", &*state.lock().await);
        let err = process_pam_event_with(
            request,
            &initial,
            &event_lock,
            &state,
            || Ok(initial.clone()),
            unexpected_send,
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
                    || {
                        read_count.set(read_count.get() + 1);
                        peer.read_pam_identity()
                    },
                    unexpected_send,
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
}

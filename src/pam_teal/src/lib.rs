// SPDX-License-Identifier: MIT
//
// TEAL PAM module (pam_teal)
//
// Copyright (c) 2026 Toshiyuki Igarashi
use nix::libc;
use nix::unistd::User;
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

// pam_sys から公式の型、Enum、生C関数インポート
use pam_sys::raw::{pam_get_data, pam_get_item, pam_get_user, pam_set_data};
use pam_sys::types::{PamHandle, PamItemType, PamReturnCode};

use teal_common::{is_supported_login_service, PamLoginNotification, PAM_SOCKET_PATH};

// TEAL内部で認証状態を引き回すための一意のメモリキー名
const TEAL_AUTH_METHOD_KEY: &[u8] = b"teal_auth_method\0";
const TEAL_SESSION_IDENTITY_KEY: &[u8] = b"teal_session_identity\0";

#[derive(Debug, Clone, Copy)]
struct SessionIdentity {
    uid: u32,
    audit_session_id: Option<u32>,
    loginuid: Option<u32>,
}

// =========================================================================
// ヘルパー関数 / コールバック
// =========================================================================

/// pam_set_dataが確保したメモリを、PAMハンドル解放時に安全に破棄するためのコールバック
extern "C" fn cleanup_string(_pamh: *mut PamHandle, data: *mut c_void, _pam_status: c_int) {
    if !data.is_null() {
        unsafe {
            // RawポインタからCStringに戻すことで、Rustのメモリ管理下に引き戻して自動解放(Drop)させる
            let _ = CString::from_raw(data as *mut c_char);
        }
    }
}

extern "C" fn cleanup_identity(_pamh: *mut PamHandle, data: *mut c_void, _pam_status: c_int) {
    if !data.is_null() {
        unsafe {
            drop(Box::from_raw(data as *mut SessionIdentity));
        }
    }
}

fn read_audit_id(path: &str) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}

const PAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const PAM_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const PAM_REPLY_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_PAM_EVENT_BYTES: usize = 8 * 1024;

// Linux pathname AF_UNIX address (not an abstract namespace address).
fn pam_socket_address(path: &str) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_bytes();
    // SAFETY: sockaddr_un consists of integer fields; all-zero is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid PAM socket pathname",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = src as c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

// Test-only proof that connect() itself returned EINTR.
#[cfg(test)]
std::thread_local! {
    static E1_TEST_CONNECT_INTERRUPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// Keep the socket blocking. Linux AF_UNIX connect honors SO_SNDTIMEO, so
// backlog pressure does not require a userspace polling or retry loop.
fn connect_with_timeout(path: &str, budget: Duration) -> io::Result<UnixStream> {
    let deadline = Instant::now().checked_add(budget).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid PAM connect timeout")
    })?;
    let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "PAM socket connect timed out");
    let (addr, addr_len) = pam_socket_address(path)?;

    loop {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        // SAFETY: valid Linux socket parameters. CLOEXEC is atomic.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        // SAFETY: socket returned a fresh owned FD; UnixStream takes ownership.
        // Every error/continue path closes it through Drop.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        // set_write_timeout configures SO_SNDTIMEO. Never pass a zero timeval:
        // on Linux that would disable the timeout.
        match stream.set_write_timeout(Some(remaining.max(Duration::from_micros(1)))) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        // SAFETY: addr is initialized and addr_len covers only its used bytes.
        let rc = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc == 0 {
            if Instant::now() >= deadline {
                return Err(timed_out());
            }
            // exchange_pam_notification replaces SO_SNDTIMEO before writing.
            return Ok(stream);
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            // A failed connect leaves the socket state unspecified. Retry
            // only interruption, using a fresh FD and the original deadline.
            io::ErrorKind::Interrupted => {
                #[cfg(test)]
                E1_TEST_CONNECT_INTERRUPTS.with(|n| n.set(n.get() + 1));
                continue;
            }
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => return Err(timed_out()),
            _ => return Err(err),
        }
    }
}

// One bounded response line. EOF, malformed responses and timeouts are errors,
// not evidence that the notification had no effect.
fn read_pam_reply(stream: &mut UnixStream, budget: Duration) -> io::Result<()> {
    let deadline = Instant::now() + budget;
    let mut reply = [0u8; 4];
    for i in 0..reply.len() {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "PAM reply timed out",
                ));
            }
            stream.set_read_timeout(Some(remaining))?;
            match stream.read(&mut reply[i..=i]) {
                Ok(1) => break,
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "missing PAM reply",
                    ))
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        if reply[i] == b'\n' {
            return match &reply[..=i] {
                b"OK\n" => Ok(()),
                b"ERR\n" => Err(io::Error::new(
                    io::ErrorKind::Other,
                    "teald reported PAM notification failure",
                )),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid PAM reply",
                )),
            };
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid PAM reply",
    ))
}

fn exchange_pam_notification(
    mut stream: UnixStream,
    payload: &[u8],
    reply_budget: Duration,
) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_PAM_EVENT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PAM notification size",
        ));
    }
    stream.set_write_timeout(Some(PAM_WRITE_TIMEOUT))?;
    stream.write_all(payload)?;
    // EOF for teald's read_to_end(), without closing the reply direction.
    stream.shutdown(Shutdown::Write)?;
    read_pam_reply(&mut stream, reply_budget)
}

/// Notify teald and wait for its local session processing result.
fn notify_teald(
    action: &str,
    identity: SessionIdentity,
    tty: &str,
    service: &str,
    source_ip: Option<String>,
    auth_method: Option<String>,
) -> io::Result<()> {
    let notification = PamLoginNotification {
        action: action.to_string(),
        uid: identity.uid,
        session_tty: tty.to_string(),
        pam_service: service.to_string(),
        audit_session_id: identity.audit_session_id,
        loginuid: identity.loginuid,
        source_ip,
        auth_method,
    };

    let mut payload = serde_json::to_vec(&notification)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    payload.push(b'\n');
    let stream = connect_with_timeout(PAM_SOCKET_PATH, PAM_CONNECT_TIMEOUT)?;
    exchange_pam_notification(stream, &payload, PAM_REPLY_TIMEOUT)
}

/// PAM service is selected by the login application, not by the user shell.
unsafe fn get_pam_service(pamh: *mut PamHandle) -> Option<String> {
    let mut ptr: *const c_void = std::ptr::null();
    // PAM_SERVICE = 1 (Linux-PAM ABI); use the same pam_get_item API as TTY.
    if pam_get_item(pamh, 1, &mut ptr) != PamReturnCode::SUCCESS as c_int || ptr.is_null() {
        return None;
    }
    Some(
        CStr::from_ptr(ptr as *const c_char)
            .to_str()
            .ok()?
            .to_owned(),
    )
}

/// PamHandle からTTYを安全に一括取得する
unsafe fn get_session_tty(pamh: *mut PamHandle) -> String {
    let mut tty_ptr: *const c_void = std::ptr::null();

    if pam_get_item(pamh, PamItemType::TTY as c_int, &mut tty_ptr)
        == PamReturnCode::SUCCESS as c_int
        && !tty_ptr.is_null()
    {
        CStr::from_ptr(tty_ptr as *const c_char)
            .to_string_lossy()
            .into_owned()
    } else {
        "unknown".to_string()
    }
}

/// PamHandle からユーザー名とTTY、接続元IPを安全に一括取得する
unsafe fn get_session_info(pamh: *mut PamHandle) -> (Option<u32>, String, String, Option<String>) {
    // 1. ユーザー名の取得 (pam_sys::raw::pam_get_user を使用)
    let mut user_ptr: *const c_char = std::ptr::null();
    let get_result = pam_get_user(pamh, &mut user_ptr, std::ptr::null());
    let (uid, user) = if get_result == (PamReturnCode::SUCCESS as c_int) && !user_ptr.is_null() {
        let user = CStr::from_ptr(user_ptr).to_string_lossy().into_owned();
        // PAM環境下でUIDを解決
        (
            User::from_name(&user)
                .ok()
                .flatten()
                .map(|u| u.uid.as_raw()),
            user,
        )
    } else {
        (None, "unknown".to_string())
    };

    // 2. TTYの取得 (PamItemType::TTY を使用)
    let tty = get_session_tty(pamh);

    // 3. 接続元IP (RHOST) の取得
    let mut rhost_ptr: *const c_void = std::ptr::null();
    let source_ip = if pam_get_item(pamh, PamItemType::RHOST as c_int, &mut rhost_ptr)
        == (PamReturnCode::SUCCESS as c_int)
        && !rhost_ptr.is_null()
    {
        let s = CStr::from_ptr(rhost_ptr as *const c_char)
            .to_string_lossy()
            .trim()
            .to_string();
        if !s.is_empty() {
            Some(s)
        } else {
            None
        }
    } else {
        None
    };

    // Preserve nonempty unparseable RHOST: it must never become a local login.
    let source_ip = source_ip.map(|s| match s.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => s,
    });

    (uid, user, tty, source_ip)
}

// =========================================================================
// PAMモジュールのエントリポイント (C言語互換)
// =========================================================================

/// --- 1. 認証フェーズのフック (パスワード等の認証時にsshdからlibpam経由で呼ばれる) ---
/// 認証フェーズのフック (パスワード等の認証時にsshdからlibpam経由で呼ばれる)
///
/// # Safety
///
/// この関数は Linux-PAM フレームワーク（C-ABI）から直接呼び出されることを前提としています。
/// 呼び出し元は、`pamh` が有効な PAM ハンドルを指す有効なポインタであること、
/// および `_argv`（引数がある場合）が `_argc` 個の NULL 終端 C 文字列配列を指していることを保証する必要があります。
#[no_mangle]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    // このフックが呼ばれたということは、パスワード認証系（またはKbdInteractive）が走っている
    let method = CString::new("password").unwrap();
    let raw_ptr = method.into_raw(); // 所有権を放棄して生ポインタ化

    // メモリスタックに "password" ファクトを保存
    let result = pam_set_data(
        pamh,
        TEAL_AUTH_METHOD_KEY.as_ptr() as *const c_char,
        raw_ptr as *mut c_void,
        Some(cleanup_string),
    );

    if result != PamReturnCode::SUCCESS as c_int {
        let _ = CString::from_raw(raw_ptr);
    }

    // 認証自体はsshd側の pam_unix 等に任せるため、IGNOREを返してスタックを邪魔しない
    PamReturnCode::IGNORE as c_int
}

/// --- 2. セッション開始フェーズのフック ---
/// セッション開始フェーズのフック
///
/// # Safety
///
/// この関数は Linux-PAM フレームワーク（C-ABI）から直接呼び出されることを前提としています。
/// `pamh` は有効かつ初期化済みの PAM ハンドルポインタである必要があります。
#[no_mangle]
pub unsafe extern "C" fn pam_sm_open_session(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let Some(service) = get_pam_service(pamh).filter(|s| is_supported_login_service(s)) else {
        return PamReturnCode::IGNORE as c_int;
    };
    // ユーザー名、TTY、接続元IPを取得
    let (uid_opt, user, tty, source_ip) = get_session_info(pamh);

    let uid = match uid_opt {
        Some(u) => u,
        None => {
            eprintln!("[TEAL PAM] Failed to resolve UID for login session");
            return PamReturnCode::SESSION_ERR as c_int;
        }
    };

    let identity = SessionIdentity {
        uid,
        audit_session_id: read_audit_id("/proc/self/sessionid"),
        loginuid: read_audit_id("/proc/self/loginuid"),
    };

    if identity.audit_session_id.map_or(true, |v| v == u32::MAX) || identity.loginuid != Some(uid) {
        eprintln!("[TEAL PAM] Invalid audit identity for login service");
        return PamReturnCode::SESSION_ERR as c_int;
    }

    let identity_ptr = Box::into_raw(Box::new(identity));

    // PAMハンドルに保存
    let result = pam_set_data(
        pamh,
        TEAL_SESSION_IDENTITY_KEY.as_ptr() as *const c_char,
        identity_ptr as *mut c_void,
        Some(cleanup_identity),
    );

    if result != PamReturnCode::SUCCESS as c_int {
        drop(Box::from_raw(identity_ptr));

        eprintln!("[TEAL PAM] Failed to save session identity");
        return PamReturnCode::SESSION_ERR as c_int;
    }

    let mut auth_method: Option<String> = None;

    // ステップA: pam_get_data で auth フックが残したデータを検索
    let mut data_ptr: *const c_void = std::ptr::null();
    let res = pam_get_data(
        pamh,
        TEAL_AUTH_METHOD_KEY.as_ptr() as *const c_char,
        &mut data_ptr,
    );

    if res == (PamReturnCode::SUCCESS as c_int) && !data_ptr.is_null() {
        let c_str = CStr::from_ptr(data_ptr as *const c_char);
        auth_method = Some(c_str.to_string_lossy().into_owned());
    }

    // ログ表示（表示用には unwrap_or を使用して綺麗に整形）
    let log_ip = source_ip.as_deref().unwrap_or("<unknown>");
    let log_auth = auth_method.as_deref().unwrap_or("local/unspecified");
    println!(
        "[TEAL PAM] User '{}' UID '{}' logged in on TTY '{}' from IP '{}' via '{}'",
        user, uid, tty, log_ip, log_auth
    );

    if let Err(err) = notify_teald("login", identity, &tty, &service, source_ip, auth_method) {
        eprintln!("[TEAL PAM] LOGIN notification not confirmed: {err}");
        return PamReturnCode::SESSION_ERR as c_int;
    }

    PamReturnCode::SUCCESS as c_int
}

/// --- 3. セッション終了フェーズのフック（ログアウト通知） ---
/// セッション終了フェーズのフック（ログアウト通知）
///
/// # Safety
///
/// この関数は Linux-PAM フレームワーク（C-ABI）から直接呼び出されることを前提としています。
/// `pamh` は有効かつ初期化済みの PAM ハンドルポインタである必要があります。
#[no_mangle]
pub unsafe extern "C" fn pam_sm_close_session(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let Some(service) = get_pam_service(pamh).filter(|s| is_supported_login_service(s)) else {
        return PamReturnCode::IGNORE as c_int;
    };
    let tty = get_session_tty(pamh);

    let mut data_ptr: *const c_void = std::ptr::null();

    let result = pam_get_data(
        pamh,
        TEAL_SESSION_IDENTITY_KEY.as_ptr() as *const c_char,
        &mut data_ptr,
    );

    let identity = if result == PamReturnCode::SUCCESS as c_int && !data_ptr.is_null() {
        *(data_ptr as *const SessionIdentity)
    } else {
        eprintln!("[TEAL PAM] Failed to retrieve session identity");
        return PamReturnCode::SESSION_ERR as c_int;
    };

    // ログイン時に保存した識別情報でログアウトを通知
    if let Err(err) = notify_teald("logout", identity, &tty, &service, None, None) {
        eprintln!("[TEAL PAM] LOGOUT notification not confirmed: {err}");
        return PamReturnCode::SESSION_ERR as c_int;
    }

    PamReturnCode::SUCCESS as c_int
}

// 共有ライブラリの要件を満たすためのその他ダミーフック群

/// PAM setcred フック（未使用のスタブ）
///
/// # Safety
///
/// Linux-PAM から呼び出される前提の C-ABI インターフェースです。
#[no_mangle]
pub unsafe extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _f: c_int,
    _ac: c_int,
    _av: *const *const c_char,
) -> c_int {
    PamReturnCode::SUCCESS as c_int
}

/// PAM acct_mgmt フック（未使用のスタブ）
///
/// # Safety
///
/// Linux-PAM から呼び出される前提の C-ABI インターフェースです。
#[no_mangle]
pub unsafe extern "C" fn pam_sm_acct_mgmt(
    _pamh: *mut PamHandle,
    _f: c_int,
    _ac: c_int,
    _av: *const *const c_char,
) -> c_int {
    PamReturnCode::SUCCESS as c_int
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    fn exchange_with_reply(reply: &'static [u8]) -> io::Result<()> {
        let (client, mut server) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            let mut payload = Vec::new();
            server.read_to_end(&mut payload).unwrap();
            assert_eq!(payload, b"{}\n");
            server.write_all(reply).unwrap();
        });
        let result = exchange_pam_notification(client, b"{}\n", Duration::from_secs(2));
        worker.join().unwrap();
        result
    }

    #[test]
    fn half_close_preserves_reply_direction() {
        assert!(exchange_with_reply(b"OK\n").is_ok());
    }

    #[test]
    fn explicit_error_is_not_success() {
        assert!(exchange_with_reply(b"ERR\n").is_err());
    }

    #[test]
    fn eof_and_truncated_reply_are_not_success() {
        for reply in [b"".as_slice(), b"OK".as_slice()] {
            assert_eq!(
                exchange_with_reply(reply).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn invalid_reply_is_not_success() {
        for reply in [b"NO\n".as_slice(), b"XXXX".as_slice()] {
            assert_eq!(
                exchange_with_reply(reply).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn missing_reply_times_out() {
        let (client, _server) = UnixStream::pair().unwrap();
        let err =
            exchange_pam_notification(client, b"{}\n", Duration::from_millis(50)).unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    // Private test sockets only. No access to the live TEAL socket.
    struct TestSocket {
        dir: PathBuf,
    }

    impl TestSocket {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            loop {
                let n = NEXT.fetch_add(1, Ordering::Relaxed);
                let dir = PathBuf::from(format!("/tmp/teal-e1-{}-{n}", std::process::id()));
                match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                    Ok(()) => return Self { dir },
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("test socket directory: {err}"),
                }
            }
        }

        fn path(&self) -> PathBuf {
            self.dir.join("pam.sock")
        }
    }

    impl Drop for TestSocket {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.path());
            let _ = std::fs::remove_dir(&self.dir);
        }
    }

    fn full_listener(path: &str) -> (UnixListener, Vec<UnixStream>) {
        let listener = UnixListener::bind(path).unwrap();
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
        let (addr, len) = pam_socket_address(path).unwrap();
        let mut queued = Vec::new();
        // Confirm saturation independently with nonblocking connect, rather
        // than assuming the exact Linux backlog size or testing our helper.
        for _ in 0..8 {
            let fd = unsafe {
                libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    0,
                )
            };
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            let client = unsafe { UnixStream::from_raw_fd(fd) };
            let rc = unsafe {
                libc::connect(
                    client.as_raw_fd(),
                    (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                    len,
                )
            };
            if rc == 0 {
                queued.push(client);
            } else {
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::EAGAIN)
                );
                assert!(!queued.is_empty());
                return (listener, queued);
            }
        }
        panic!("test listener backlog did not fill");
    }

    #[test]
    fn e1_normal_connect_and_handshake() {
        let socket = TestSocket::new();
        let path = socket.path();
        let listener = UnixListener::bind(&path).unwrap();
        let stream = connect_with_timeout(path.to_str().unwrap(), PAM_CONNECT_TIMEOUT).unwrap();
        let fd = stream.as_raw_fd();
        let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(status >= 0 && flags >= 0);
        assert_eq!(status & libc::O_NONBLOCK, 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        let worker = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut payload = Vec::new();
            peer.read_to_end(&mut payload).unwrap();
            assert_eq!(payload, b"{}\n");
            peer.write_all(b"OK\n").unwrap();
        });
        let result = exchange_pam_notification(stream, b"{}\n", Duration::from_secs(2));
        worker.join().unwrap();
        result.unwrap();
    }

    #[test]
    fn e1_missing_and_stale_socket() {
        let socket = TestSocket::new();
        let path = socket.path();
        let path = path.to_str().unwrap();
        assert_eq!(
            connect_with_timeout(path, PAM_CONNECT_TIMEOUT)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        drop(UnixListener::bind(path).unwrap());
        assert_eq!(
            connect_with_timeout(path, PAM_CONNECT_TIMEOUT)
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionRefused
        );
    }

    #[test]
    fn e1_invalid_path_and_zero_budget() {
        for path in ["", "invalid\0path", &"x".repeat(108)] {
            assert_eq!(
                connect_with_timeout(path, PAM_CONNECT_TIMEOUT)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let socket = TestSocket::new();
        let path = socket.path();
        let _listener = UnixListener::bind(&path).unwrap();
        assert_eq!(
            connect_with_timeout(path.to_str().unwrap(), Duration::ZERO)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn e1_full_backlog_times_out() {
        let socket = TestSocket::new();
        let path = socket.path();
        let path = path.to_str().unwrap();
        let (_listener, _queued) = full_listener(path);
        let budget = Duration::from_millis(100);
        let start = Instant::now();
        let err = connect_with_timeout(path, budget).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= budget.saturating_sub(Duration::from_millis(10)));
        // Broad watchdog margin for scheduling delays; quantitative timing is
        // evaluated separately by the QEMU benchmark.
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn e1_backlog_release_recovers() {
        let socket = TestSocket::new();
        let path = socket.path();
        let path = path.to_str().unwrap();
        let (listener, _queued) = full_listener(path);
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            let accepted = listener.accept().unwrap();
            (listener, accepted)
        });
        let result = connect_with_timeout(path, PAM_CONNECT_TIMEOUT);
        let (_listener, _accepted) = worker.join().unwrap();
        result.unwrap();
    }

    // These tests run separately: signals and RLIMIT_NOFILE affect the test
    // process, and concurrent tests would invalidate the FD/CPU measurements.
    fn e1_fd_count() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    fn e1_thread_cpu_ns() -> u64 {
        let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, ts.as_mut_ptr()) },
            0
        );
        let ts = unsafe { ts.assume_init() };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }

    extern "C" fn e1_noop_signal(_: c_int) {}

    struct E1SignalGuard(libc::sigaction);

    impl E1SignalGuard {
        fn install() -> Self {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = e1_noop_signal as *const () as usize;
            // Deliberately do not request SA_RESTART.
            action.sa_flags = 0;
            let mut old = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            assert_eq!(unsafe { libc::sigemptyset(&mut action.sa_mask) }, 0);
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGUSR1, &action, old.as_mut_ptr()) },
                0
            );
            Self(unsafe { old.assume_init() })
        }
    }

    impl Drop for E1SignalGuard {
        fn drop(&mut self) {
            unsafe { libc::sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
        }
    }

    #[test]
    #[ignore = "changes process-wide SIGUSR1 handler; run alone"]
    fn e1_adv_eintr_preserves_deadline() {
        let socket = TestSocket::new();
        let path = socket.path();
        let path = path.to_str().unwrap();
        let (_listener, _queued) = full_listener(path);
        let baseline = e1_fd_count();
        let _signal = E1SignalGuard::install();
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        assert_eq!(
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), mask.as_mut_ptr())
            },
            0
        );
        assert_eq!(
            unsafe { libc::sigismember(&mask.assume_init(), libc::SIGUSR1) },
            0
        );
        let target = unsafe { libc::pthread_self() };
        E1_TEST_CONNECT_INTERRUPTS.with(|n| n.set(0));
        let sender = std::thread::spawn(move || {
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(100));
                assert_eq!(unsafe { libc::pthread_kill(target, libc::SIGUSR1) }, 0);
            }
        });
        let start = Instant::now();
        let result = connect_with_timeout(path, PAM_CONNECT_TIMEOUT);
        let elapsed = start.elapsed();
        sender.join().unwrap();
        let interruptions = E1_TEST_CONNECT_INTERRUPTS.with(|n| n.get());
        let after = e1_fd_count();
        eprintln!("E1 EINTR: interruptions={interruptions} wall_ms={:.3} fd_before={baseline} fd_after={after}", elapsed.as_secs_f64() * 1000.0);
        assert!(
            interruptions >= 5,
            "insufficient actual connect interruptions"
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(elapsed >= PAM_CONNECT_TIMEOUT.saturating_sub(Duration::from_millis(10)));
        assert!(elapsed <= PAM_CONNECT_TIMEOUT + Duration::from_millis(100));
        assert_eq!(after, baseline);
    }

    struct E1FdLimit(libc::rlimit);

    impl E1FdLimit {
        fn lower() -> Self {
            let mut old = std::mem::MaybeUninit::<libc::rlimit>::uninit();
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, old.as_mut_ptr()) },
                0
            );
            let old = unsafe { old.assume_init() };
            let highest = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .map(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_str()
                        .unwrap()
                        .parse::<libc::rlim_t>()
                        .unwrap()
                })
                .max()
                .unwrap();
            let limit = libc::rlimit {
                rlim_cur: old.rlim_cur.min(highest + 32),
                rlim_max: old.rlim_max,
            };
            assert!(limit.rlim_cur > highest + 4);
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
            Self(old)
        }
    }

    impl Drop for E1FdLimit {
        fn drop(&mut self) {
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.0) }, 0);
        }
    }

    #[test]
    #[ignore = "changes process-wide RLIMIT_NOFILE; run alone"]
    fn e1_adv_emfile_and_recovery() {
        let socket = TestSocket::new();
        let path = socket.path();
        let path = path.to_str().unwrap();
        let listener = UnixListener::bind(path).unwrap();
        let baseline = e1_fd_count();
        let limit = E1FdLimit::lower();
        let mut fill = Vec::new();
        loop {
            match std::fs::File::open("/dev/null") {
                Ok(fd) => fill.push(fd),
                Err(err) => {
                    assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
                    break;
                }
            }
            assert!(fill.len() <= 256, "FD test limit unexpectedly large");
        }
        let start = Instant::now();
        let err = connect_with_timeout(path, PAM_CONNECT_TIMEOUT).unwrap_err();
        let elapsed = start.elapsed();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        assert!(elapsed < Duration::from_millis(100));
        drop(fill.pop().unwrap());
        let stream = connect_with_timeout(path, PAM_CONNECT_TIMEOUT).unwrap();
        drop(stream);
        drop(fill);
        drop(limit);
        drop(listener.accept().unwrap());
        let after = e1_fd_count();
        eprintln!(
            "E1 EMFILE: wall_ms={:.3} fd_before={baseline} fd_after={after} recovered=true",
            elapsed.as_secs_f64() * 1000.0
        );
        assert_eq!(after, baseline);
    }

    #[test]
    #[ignore = "process-wide FD count; run alone"]
    fn e1_adv_repeated_fd_cleanup() {
        let socket = TestSocket::new();
        let path = socket.path();
        let path = path.to_str().unwrap();
        let baseline = e1_fd_count();
        for _ in 0..100 {
            assert_eq!(
                connect_with_timeout(path, PAM_CONNECT_TIMEOUT)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }
        assert_eq!(e1_fd_count(), baseline);
        {
            let listener = UnixListener::bind(path).unwrap();
            let with_listener = e1_fd_count();
            for _ in 0..100 {
                let stream = connect_with_timeout(path, PAM_CONNECT_TIMEOUT).unwrap();
                let accepted = listener.accept().unwrap();
                drop((stream, accepted));
            }
            assert_eq!(e1_fd_count(), with_listener);
        }
        assert_eq!(e1_fd_count(), baseline);
        for _ in 0..100 {
            assert_eq!(
                connect_with_timeout(path, PAM_CONNECT_TIMEOUT)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::ConnectionRefused
            );
        }
        assert_eq!(e1_fd_count(), baseline);
        std::fs::remove_file(path).unwrap();
        {
            let (_listener, _queued) = full_listener(path);
            let saturated = e1_fd_count();
            for _ in 0..20 {
                assert_eq!(
                    connect_with_timeout(path, Duration::from_millis(100))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::TimedOut
                );
            }
            assert_eq!(e1_fd_count(), saturated);
        }
        let after = e1_fd_count();
        eprintln!("E1 FD cleanup: missing=100 success=100 stale=100 timeout=20 fd_before={baseline} fd_after={after}");
        assert_eq!(after, baseline);
    }

    #[test]
    #[ignore = "quantitative CPU measurement; run alone in release mode"]
    fn e1_adv_rust_cpu_budget() {
        let socket = TestSocket::new();
        let path = socket.path();
        let path = path.to_str().unwrap();
        let (_listener, _queued) = full_listener(path);
        let baseline = e1_fd_count();
        let mut max_pct = 0.0_f64;
        let mut max_wall_ms = 0.0_f64;
        let mut min_wall_ms = f64::INFINITY;
        eprintln!("repeat,wall_ms,cpu_ms,cpu_pct");
        for repeat in 1..=10 {
            let start = Instant::now();
            let cpu_start = e1_thread_cpu_ns();
            let result = connect_with_timeout(path, PAM_CONNECT_TIMEOUT);
            let cpu_ms = (e1_thread_cpu_ns() - cpu_start) as f64 / 1_000_000.0;
            let wall_ms = start.elapsed().as_secs_f64() * 1000.0;
            let pct = 100.0 * cpu_ms / wall_ms;
            eprintln!("{repeat},{wall_ms:.6},{cpu_ms:.6},{pct:.6}");
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(e1_fd_count(), baseline);
            max_pct = max_pct.max(pct);
            max_wall_ms = max_wall_ms.max(wall_ms);
            min_wall_ms = min_wall_ms.min(wall_ms);
        }
        eprintln!("E1 Rust CPU: max_pct={max_pct:.6} min_wall_ms={min_wall_ms:.3} max_wall_ms={max_wall_ms:.3}");
        assert!(max_pct <= 0.1, "CPU budget exceeded");
        assert!(
            min_wall_ms >= 2000.0 && max_wall_ms <= 2100.0,
            "timeout timing outside test budget"
        );
    }
}

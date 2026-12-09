// SPDX-License-Identifier: MIT
//
// TEAL PAM module (pam_teal)
//
// Copyright (c) 2026 Toshiyuki Igarashi
use nix::unistd::User;
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown};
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

const PAM_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const PAM_REPLY_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_PAM_EVENT_BYTES: usize = 8 * 1024;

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

/// Notify teald and wait for its processing result (including kernel ACK).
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
    let stream = UnixStream::connect(PAM_SOCKET_PATH)?;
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

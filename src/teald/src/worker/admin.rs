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
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::net::UnixListener;
use tokio::sync::mpsc;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::bundle::{advance_epoch, load_bundle_from_dir, policy_snapshot, update_bundle};
use crate::bundle::{compute_directory_hash, DEFAULT_TEAL_DIR, STAGE_TEAL_DIR};
use crate::common::{find_rule, is_mgmt_id, DecisionKind, NetlinkStatus, QueueStatus, TealStatus};
use crate::management::{commit_management, management, prepare_management};
use crate::netlink::get_netlink_socket_metrics;
use crate::netlink::{
    compile_guard_manifest, GuardManifest, GuardMatchType, GuardObjectType, GuardStatus, NlWriter,
};
use crate::state::app_state;
use crate::ticket::{draft_from_rule, is_ticketable, preload_silent_directory_tickets};
use crate::types::{is_enforce, set_daemon_mode, DaemonMode, ACTIVE_TICKETS};
use crate::types::{
    AppState, ApprovedTicket, InternalEvent, MgmtCtlKind, MgmtPendingCtl, MpaState, SignedCmdArgs,
};

use teal_policy_engine::ir::CompiledBundle;
use teal_policy_engine::ir::CompiledRule;
use teal_policy_engine::management::{
    CompiledManagement, CompiledMgmtControl, CompiledMgmtMpa, CompiledMgmtMpaEnabled,
};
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

async fn handle_admin_connection(
    mut stream: tokio::net::UnixStream,
    nl_tx: &NlWriter,
) -> Option<InternalEvent> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    let cmd_name = cmd.split_whitespace().next().unwrap_or("");

    // 管理設定(CompiledManagement)の参照を取得
    let mgmt = management();

    // Netlinkの送信が必要なコマンドには nl_tx を渡す
    let (response, event) = match cmd_name {
        "STATUS" => handle_status().await,
        "NETLINK_STATUS" => (handle_netlink_status(), None),
        // VM diagnostic: verify the compiled Guard against the kernel's
        // committed digest without exposing a new kernel command.
        "GUARD_VERIFY" => handle_guard_verify(&cmd, uid, nl_tx).await,
        "LIST" => handle_list(&cmd, uid).await,
        "STAGE_INIT" => handle_stage_init(&cmd, uid).await,
        "REGISTER" => handle_register(&cmd, uid).await,
        "TICKET" => handle_ticket(&cmd, uid, nl_tx).await,
        "APPROVE" => handle_approve(&cmd, uid, nl_tx).await,
        "DENY" => handle_deny(&cmd, uid, nl_tx).await,

        // 【署名が必要なライフサイクル操作】
        "START" => handle_mgmt(&cmd, MgmtCtlKind::Start, DecisionKind::Start, uid, nl_tx).await,
        "STOP" => handle_mgmt(&cmd, MgmtCtlKind::Stop, DecisionKind::Stop, uid, nl_tx).await,

        // 【署名なしの管理・特権操作（直接チェック＆実行へ流す）】
        "POLICY_UPDATE" => {
            handle_mgmt(
                &cmd,
                MgmtCtlKind::PolicyUpdate,
                DecisionKind::PolicyUpdate,
                uid,
                nl_tx,
            )
            .await
        }
        "FLUSH" => check_initiator_and_handle(MgmtCtlKind::Flush, &mgmt, uid, "", nl_tx).await,
        // Read-only undelivered notification management. Mutating actions
        // (RETRY/RESOLVE) have a separate implementation/approval phase.
        "NOTIFY" => match cmd.split_whitespace().nth(1) {
            Some("RETRY" | "RESOLVE") => {
                handle_notify_write(&cmd, uid, mgmt.controls.notify.as_ref()).await
            }
            _ => handle_notify_read(&cmd, uid, mgmt.controls.notify.as_ref()).await,
        },

        _ => ("ERR unknown cmd\n".to_string(), None),
    };

    let _ = stream.write_all(response.as_bytes()).await;
    event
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

async fn handle_stage_init(cmd: &str, uid: u32) -> (String, Option<InternalEvent>) {
    let force = match parse_stage_init(cmd) {
        Ok(force) => force,
        Err(err) => return (format!("ERR {err}\n"), None),
    };
    // Take the lifecycle lock so that STAGE_INIT cannot race the policy
    // directory switch or creation of a pending POLICY_UPDATE request.
    let _lifecycle = MGMT_EXEC_LOCK.lock().await;
    let mgmt = management();
    if let Err(reason) = authorize_stage_init(uid, mgmt.controls.policy_update.as_ref()) {
        return (format!("ERR {reason}\n"), None);
    }
    if MGMT_APPROVAL_EXECUTING.load(Ordering::Acquire) {
        return ("ERR management finalization in progress\n".into(), None);
    }
    let epoch = policy_snapshot().epoch;
    {
        let state = app_state().lock().await;
        if state.slow.pending_ctl.is_some() {
            return (
                "ERR management command pending; stage-init refused\n".into(),
                None,
            );
        }
    }
    let result = tokio::task::spawn_blocking(move || prepare_staging_directory(uid, force)).await;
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

fn prepare_staging_directory(uid: u32, force: bool) -> Result<usize, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("teald must run as root".into());
    }
    let _lock = staging_exclusive_lock()?;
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
    uid: u32,
    control: Option<&CompiledMgmtControl>,
) -> (String, Option<InternalEvent>) {
    if let Err(reason) = authorize_notify_read(control, uid) {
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
    let response =
        match tokio::task::spawn_blocking(move || render_notify_read(&store, request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => format!("ERR notification storage: {error}\n"),
            Err(error) => format!("ERR notification read worker: {error}\n"),
        };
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
    uid: u32,
    control: Option<&CompiledMgmtControl>,
) -> (String, Option<InternalEvent>) {
    if let Err(reason) = authorize_notify_read(control, uid) {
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
    let request_epoch = policy_snapshot().epoch;
    // Recheck against the latest published management policy before mutation.
    let current_mgmt = management();
    if policy_snapshot().epoch != request_epoch
        || authorize_notify_read(current_mgmt.controls.notify.as_ref(), uid).is_err()
    {
        return (
            "ERR NOTIFY management policy changed during authorization\n".into(),
            None,
        );
    }
    let response = match operation {
        NotifyWriteCommand::Resolve(id) => {
            let id_to_commit = id.clone();
            match tokio::task::spawn_blocking(move || store.mark_resolved(&id_to_commit, uid)).await
            {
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
            if policy_snapshot().epoch != request_epoch {
                return (
                    "ERR NOTIFY management policy changed before retry\n".into(),
                    None,
                );
            }
            match crate::notification::admin_mutation::retry(store, config, id.clone(), uid).await {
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

/// The Unix socket is already peercred-authenticated. For this diagnostic
/// endpoint, limit disclosure of protected paths to root on the test VM.
/// Do not use this root-only policy as general ENFORCE management authorization.
async fn handle_guard_verify(
    cmd: &str,
    uid: u32,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    if cmd != "GUARD_VERIFY" {
        return ("ERR usage: GUARD_VERIFY\n".into(), None);
    }
    if uid != 0 {
        return ("ERR GUARD_VERIFY requires UID 0\n".into(), None);
    }

    // Snapshot first. No locks or any mutable global state are held during
    // compilation and Netlink round-trip. An epoch race fails verification.
    let before = policy_snapshot();
    let expected_epoch = before.epoch;
    let manifest = match compile_guard_manifest(&before.bundle) {
        Ok(m) => m,
        Err(e) => return (format!("ERR Guard manifest compilation: {e:#}\n"), None),
    };
    let kernel = match nl_tx.guard_status().await {
        Ok(s) => s,
        Err(e) => return (format!("ERR GUARD_STATUS: {e:#}\n"), None),
    };
    if policy_snapshot().epoch != expected_epoch {
        return (
            "ERR policy epoch changed during Guard verification\n".into(),
            None,
        );
    }
    if let Err(e) = guard_verify_status(&kernel, expected_epoch, &manifest.sha256) {
        return (format!("ERR {e}\n"), None);
    }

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
    (format!("{json}\n"), None)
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

async fn handle_list(_cmd: &str, _uid: u32) -> (String, Option<InternalEvent>) {
    // 1. ロックを取得し、必要なデータだけを「スナップショット」として手元にコピーする
    let (drafts, pending_ctl, pending_requests) = {
        let lock = app_state().lock().await; // ロック取得

        // 空判定（早期リターン）
        if lock.fast.drafts.is_empty()
            && lock.slow.pending_requests.is_empty()
            && lock.slow.pending_ctl.is_none()
        {
            return ("No pending requests.\n".to_string(), None); // ここでロック自動解除
        }

        // 必要なデータをクローン
        (
            lock.fast.drafts.clone(),
            lock.slow.pending_ctl.clone(),
            lock.slow.pending_requests.clone(),
        )
    }; // スコープを抜けてここで即座にロック解除！

    // -------------------------------------------------------------
    // これ以降はロックを持っていないため、どれだけ時間がかかっても安全！
    // -------------------------------------------------------------

    let mut s = String::new();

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

async fn handle_register(cmd: &str, uid: u32) -> (String, Option<InternalEvent>) {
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
        let mut lock = app_state().lock().await;
        lock.slow.registered_keys.insert(uid, hex.clone());
    }
    eprintln!(
        "{}[INFO] Admin REGISTER uid={} pubkey={}",
        ktime_prefix(),
        uid,
        hex
    );
    ("OK\n".to_string(), None)
}

async fn handle_ticket(cmd: &str, uid: u32, nl_tx: &NlWriter) -> (String, Option<InternalEvent>) {
    if nl_tx.ticket_transition_active() {
        return (
            "ERR policy epoch transition in progress\n".to_string(),
            None,
        );
    }
    handle_signed_decision(cmd, DecisionKind::Ticket, uid, Some(nl_tx)).await
}

async fn handle_approve(cmd: &str, uid: u32, nl_tx: &NlWriter) -> (String, Option<InternalEvent>) {
    handle_signed_decision(cmd, DecisionKind::Approve, uid, Some(nl_tx)).await
}

async fn handle_deny(cmd: &str, uid: u32, nl_tx: &NlWriter) -> (String, Option<InternalEvent>) {
    handle_signed_decision(cmd, DecisionKind::Deny, uid, Some(nl_tx)).await
}

/// 管理操作コマンド（START/STOP等）の受付共通ハンドラ
async fn handle_mgmt(
    cmd: &str,
    ctl_kind: MgmtCtlKind,
    decision_kind: DecisionKind,
    uid: u32,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    eprintln!(
        "{}[INFO] {}: user={}",
        ktime_prefix(),
        ctl_kind.as_str(),
        resolve_account(uid).await
    );
    handle_signed_decision(cmd, decision_kind, uid, Some(nl_tx)).await
}

// --- 署名検証とメイン制御 ---
async fn handle_signed_decision(
    cmd: &str,
    kind: DecisionKind,
    uid: u32,
    nl_tx: Option<&NlWriter>,
) -> (String, Option<InternalEvent>) {
    let mut args = match parse_args(cmd, kind, uid) {
        Ok(a) => a,
        Err(err_msg) => return (err_msg, None),
    };

    if let Err(err_msg) = fetch_pubkey_and_verify(uid, kind, &args).await {
        return (err_msg, None);
    }

    args.account = resolve_account(uid).await;

    apply_decision(kind, args, nl_tx).await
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
) -> Result<(), String> {
    let pubkey_hex = fetch_public_key(uid, kind).await?;
    verify_request(&pubkey_hex, kind, args)?;
    Ok(())
}

const TEAL_DST: &[u8] = b"TEAL_SYSTEM_V1_MPA_SIG";

// --- 分岐と適用 ---
async fn apply_decision(
    kind: DecisionKind,
    args: SignedCmdArgs,
    nl_tx: Option<&NlWriter>,
) -> (String, Option<InternalEvent>) {
    match kind {
        DecisionKind::Approve => process_approval(args, nl_tx.unwrap()).await,
        DecisionKind::Deny => process_deny(args, nl_tx.unwrap()).await,
        DecisionKind::Ticket => process_ticket(&args.id, args.uid, nl_tx.unwrap()).await,

        DecisionKind::Start => {
            let mgmt = management();
            check_initiator_and_handle(MgmtCtlKind::Start, &mgmt, args.uid, "", nl_tx.unwrap())
                .await
        }
        DecisionKind::Stop => {
            let mgmt = management();
            check_initiator_and_handle(MgmtCtlKind::Stop, &mgmt, args.uid, "", nl_tx.unwrap()).await
        }
        DecisionKind::PolicyUpdate => {
            let mgmt = management();
            check_initiator_and_handle(
                MgmtCtlKind::PolicyUpdate,
                &mgmt,
                args.uid,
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

enum ApprovalResult {
    Pending,
    CtlReady(Box<MgmtPendingCtl>),
    DraftReady,
    EntryReady,
}

async fn process_approval(
    args: SignedCmdArgs,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    let result = match record_approval(&args).await {
        Ok(result) => result,
        Err(e) => return (format!("ERR {}\n", e), None),
    };

    let event = match result {
        ApprovalResult::Pending => {
            return ("PENDING\n".to_string(), None);
        }

        ApprovalResult::CtlReady(pending_ctl) => {
            let _execution = MgmtApprovalExecution;
            let result = finalize_ctl_approval(*pending_ctl.clone(), nl_tx).await;
            if let Err(ref error) = result {
                eprintln!(
                    "{}[AUDIT] management finalization FAILED kind={} audit_id={} target_hash={} error={}",
                    ktime_prefix(), pending_ctl.kind.as_str(), pending_ctl.audit_id,
                    pending_ctl.target_hash, error,
                );
            }
            result.map(Some)
        }

        ApprovalResult::DraftReady => Ok(finalize_draft_approval(&args.id).await),

        ApprovalResult::EntryReady => Ok(finalize_entry_approval(&args, nl_tx).await),
    };

    match event {
        Ok(Some(event)) => ("OK\n".to_string(), Some(event)),
        Ok(None) => ("ERR approval finalization failed\n".to_string(), None),
        Err(e) => (format!("ERR {}\n", e), None),
    }
}

async fn process_approve_entry(args: &SignedCmdArgs) -> Result<bool, String> {
    let id_num = args
        .id
        .parse::<u64>()
        .map_err(|_| "ERR invalid pending id".to_string())?;

    let mut st = app_state().lock().await;

    let pending = st
        .slow
        .pending_requests
        .get_mut(&id_num)
        .ok_or_else(|| "ERR no such pending id".to_string())?;

    check_fully_approved(args, &mut pending.mpa_state, pending.policy_epoch)
}

async fn process_approve_draft(args: &SignedCmdArgs) -> Result<bool, String> {
    let mut st = app_state().lock().await;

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

async fn process_approve_ctl(args: &SignedCmdArgs) -> Result<Option<MgmtPendingCtl>, String> {
    let mut st = app_state().lock().await;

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

    // BLS署名集約（AppState Mutex外）
    pending_ctl = tokio::task::spawn_blocking(move || {
        pending_ctl.mpa_state.try_aggregate()?;
        Ok::<_, String>(pending_ctl)
    })
    .await
    .map_err(|e| format!("Aggregation task failed: {}", e))??;

    // 管理コマンド実行
    // epochはexecute_mgmt_ctl_core()でロック取得後に再確認
    execute_mgmt_ctl_core(
        pending_ctl.kind.clone(),
        &pending_ctl.target_hash,
        pending_ctl.epoch,
        nl_tx,
    )
    .await?;

    Ok(InternalEvent::CtlApproved { pending_ctl })
}

async fn finalize_draft_approval(id: &str) -> Option<InternalEvent> {
    // 1. Draftを取得し、Mutexを即座に解放
    let mut draft = {
        let mut st = app_state().lock().await;
        st.fast.drafts.remove(id)?
    };

    // 2. ENFORCEモード以外では終了
    if !is_enforce() {
        return None;
    }

    // 3. BLS署名の集約（Mutex外）
    if let Err(e) = draft.mpa_state.try_aggregate() {
        eprintln!(
            "{}[ERROR] Draft {}: signature aggregation failed: {}",
            ktime_prefix(),
            id,
            e
        );
        return None;
    }

    // 4. Ticketを生成（Mutex外）
    let ticket = match ApprovedTicket::from_draft(&draft) {
        Some(ticket) => ticket,
        None => {
            eprintln!(
                "{}[ERROR] can't generate ticket for draft={}",
                ktime_prefix(),
                draft.draft_id
            );
            return None;
        }
    };

    // 5. 承認済みTicketを登録（Mutex内）
    {
        let mut st = app_state().lock().await;
        st.fast
            .approved
            .insert(draft.draft_id.clone(), ticket.clone());
    }

    eprintln!(
        "{}[INFO] Draft {} approved (Lazy Binding).",
        ktime_prefix(),
        id
    );

    Some(InternalEvent::MpaApproved { draft, ticket })
}

async fn finalize_entry_approval(args: &SignedCmdArgs, nl_tx: &NlWriter) -> Option<InternalEvent> {
    let id_num = args.id.parse().unwrap_or(0);
    let mut event = None;

    let entry = {
        let mut lock = app_state().lock().await;
        lock.slow.pending_requests.remove(&id_num)
    };

    let (cacheable, ticket_payload) = match entry {
        Some(mut removed_request) => {
            let rule_id = removed_request
                .rule_id
                .clone()
                .unwrap_or_else(|| "".to_string());
            let (cacheable, ticket_payload, ticket_id) = match find_rule(Some(&rule_id)) {
                Ok((Some(rule), epoch)) => match removed_request.is_cacheable(&rule, epoch).await {
                    Ok(t) => t,
                    Err(msg) => {
                        eprintln!("{}[ERROR]{}", ktime_prefix(), msg);
                        (false, None, "".to_string())
                    }
                },
                Ok((None, epoch)) => {
                    eprintln!(
                        "{}[WARN] Cannot create cache: Rule is None, request_id={}, epoch={}",
                        ktime_prefix(),
                        id_num,
                        epoch
                    );
                    (false, None, "".to_string())
                }
                Err(msg) => {
                    eprintln!("{}[ERROR]{}", ktime_prefix(), msg);
                    (false, None, "".to_string())
                }
            };

            let _ = removed_request.mpa_state.try_aggregate();

            event = Some(InternalEvent::EntryApproved {
                entry: removed_request,
                cacheable,
                ticket_id,
            });

            (cacheable, ticket_payload)
        }
        None => (false, None),
    };

    let mut cache_queued = false;
    if is_enforce() {
        // Preserve current APPROVE -> TICKET_ADD ordering for this revision.
        // A future change may add a kernel ACK to confirm cache registration.
        if let Err(e) = nl_tx.send_approve(id_num).await {
            eprintln!("{}[ERROR] MPA APPROVE not queued: {}", ktime_prefix(), e);
        } else if cacheable {
            if let Some(ticket) = ticket_payload {
                // Use the original REQUESTER's verified Login UID, not the
                // approver's login or the old session's current status.
                let (audit_session_id, loginuid) = match &event {
                    Some(InternalEvent::EntryApproved { entry, .. }) => {
                        (entry.subject.audit_session_id, entry.subject.loginuid)
                    }
                    _ => (None, None),
                };
                match crate::worker::decision::queue_ticket_for_mpa_entry(
                    nl_tx,
                    ticket,
                    audit_session_id,
                    loginuid,
                    match &event {
                        Some(InternalEvent::EntryApproved { entry, .. }) => {
                            entry.subject.verified_loginuid_at_request
                        }
                        _ => None,
                    },
                )
                .await
                {
                    Ok(true) => cache_queued = true,
                    Ok(false) => eprintln!(
                        "{}[WARN] MPA TICKET_ADD skipped: requester login context was not attested (sid={:?}, loginuid={:?})",
                        ktime_prefix(), audit_session_id, loginuid,
                    ),
                    Err(e) => eprintln!(
                        "{}[WARN] MPA TICKET_ADD not queued: {}",
                        ktime_prefix(), e,
                    ),
                }
            }
        }
    }

    // is_cacheable() currently creates ACTIVE_TICKETS before sending.
    // On skip/error/disabled ENFORCE mode, clear that speculative record.
    if let Some(InternalEvent::EntryApproved {
        cacheable: logged_cacheable,
        ticket_id,
        ..
    }) = event.as_mut()
    {
        *logged_cacheable = cache_queued;
        if cacheable && !cache_queued {
            ACTIVE_TICKETS.remove(ticket_id);
            *ticket_id = "0".to_string();
        }
    }

    event
}

async fn record_approval(args: &SignedCmdArgs) -> Result<ApprovalResult, String> {
    if is_mgmt_id(&args.id) {
        return match process_approve_ctl(args).await? {
            Some(pending_ctl) => Ok(ApprovalResult::CtlReady(Box::new(pending_ctl))),
            None => Ok(ApprovalResult::Pending),
        };
    }

    if is_draft_id(&args.id) {
        return if process_approve_draft(args).await? {
            Ok(ApprovalResult::DraftReady)
        } else {
            Ok(ApprovalResult::Pending)
        };
    }

    if process_approve_entry(args).await? {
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

async fn process_deny(args: SignedCmdArgs, nl_tx: &NlWriter) -> (String, Option<InternalEvent>) {
    if is_mgmt_id(&args.id) {
        process_deny_ctl(&args).await
    } else if is_draft_id(&args.id) {
        process_deny_draft(&args.id, args.uid).await
    } else {
        process_deny_entry(&args, nl_tx).await
    }
}

/// 保留中の管理コマンド要求を拒否する
async fn process_deny_ctl(args: &SignedCmdArgs) -> (String, Option<InternalEvent>) {
    let mut st = app_state().lock().await;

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

    // Mutexはここで明示的に解放
    drop(st);

    let kind = pending_ctl.kind.clone();

    let event = Some(InternalEvent::CtlDenied {
        pending_ctl,
        denier_uid: args.uid,
    });

    (format!("OK {} denied\n", kind.as_str()), event)
}

async fn process_deny_draft(id: &str, uid: u32) -> (String, Option<InternalEvent>) {
    let (required_roles, expected_epoch) = {
        let lock = app_state().lock().await;

        match lock.fast.drafts.get(id) {
            Some(p) => (p.mpa_state.required_roles.clone(), p.epoch),
            None => {
                return ("ERR no such pending ticket\n".to_string(), None);
            }
        }
    };

    let (has_permission, _uid_roles) = match check_permission(uid, &required_roles, expected_epoch)
    {
        Ok(result) => result,
        Err(err) => return (format!("ERR {}\n", err), None),
    };

    if !has_permission {
        return ("ERR user are not allowed to deny\n".to_string(), None);
    }

    let mut event = None;
    let existed = {
        let mut lock = app_state().lock().await;

        // draft が存在していれば削除し、紐づく ticket も削除する
        if let Some(draft) = lock.fast.drafts.remove(id) {
            let ticket = ACTIVE_TICKETS
                .remove(id)
                .map(|(_, ticket)| ticket)
                .unwrap_or_default();
            event = Some(InternalEvent::DraftDenied {
                draft,
                ticket,
                denier_uid: uid,
            });
            true
        } else {
            false // チェック直後に他の人が処理済みだった場合
        }
    };

    if !existed {
        return ("ERR no such pending ticket\n".to_string(), None);
    }

    ("DENIED\n".to_string(), event)
}

async fn process_deny_entry(
    args: &SignedCmdArgs,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    let id = args.id.parse().unwrap_or(0);

    let (required_roles, expected_epoch) = {
        let lock = app_state().lock().await;

        match lock.slow.pending_requests.get(&id) {
            Some(p) => (p.mpa_state.required_roles.clone(), p.policy_epoch),
            None => {
                return ("ERR no such pending ticket\n".to_string(), None);
            }
        }
    };

    let (has_permission, _uid_roles) =
        match check_permission(args.uid, &required_roles, expected_epoch) {
            Ok(result) => result,
            Err(err) => return (format!("ERR {}\n", err), None),
        };

    if !has_permission {
        return ("ERR user are not allowed to deny\n".to_string(), None);
    }

    let removed_request_opt = {
        let mut lock = app_state().lock().await;
        lock.slow.pending_requests.remove(&id)
    };

    let Some(removed_request) = removed_request_opt else {
        return ("ERR no such pending id\n".to_string(), None);
    };

    let event = Some(InternalEvent::EntryDenied {
        entry: removed_request,
        denier_uid: args.uid,
    });

    if is_enforce() {
        let _ = nl_tx.send_deny(id).await;
    }

    ("DENIED\n".to_string(), event)
}

async fn process_ticket(id: &str, uid: u32, nl_tx: &NlWriter) -> (String, Option<InternalEvent>) {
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
        let mut state = app_state().lock().await;
        if state.fast.has_draft_for_rule(&rule.id) {
            return (
                "ERR ticket is already in waiting list for approval\n".to_string(),
                None,
            );
        }
        if policy_snapshot().epoch != epoch || nl_tx.ticket_transition_active() {
            return (
                "ERR policy epoch transition in progress\n".to_string(),
                None,
            );
        }
        state.fast.drafts.insert(draft.draft_id.clone(), draft);
    }
    ("OK\n".to_string(), None)
}

/// 管理コマンド実行者の権限チェックとハンドラ呼び出しの共通関数
async fn check_initiator_and_handle(
    kind: MgmtCtlKind,
    mgmt: &CompiledManagement,
    uid: u32,
    target_hash: &str,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    // 1. kind に応じて該当操作の control (Option) を取得
    let control_opt = match kind {
        MgmtCtlKind::Start => Some(&mgmt.controls.start),
        MgmtCtlKind::Stop => Some(&mgmt.controls.stop),
        MgmtCtlKind::PolicyUpdate => mgmt.controls.policy_update.as_ref(),
        MgmtCtlKind::Flush => mgmt.controls.flush.as_ref(),
    };

    // 2. コントロール自体がポリシーに定義されていない（None）場合は、
    //    「その操作は許可されていない（Fail-Safe）」として安全に拒否する
    let Some(control) = control_opt else {
        return (
            format!(
                "ERR {} control is not configured in policy\n",
                kind.as_str()
            ),
            None,
        );
    };

    // For policy updates, never accept an unstructured hash into Pending state.
    if kind == MgmtCtlKind::PolicyUpdate && !is_valid_sha256_hex(target_hash) {
        return ("ERR invalid POLICY_UPDATE target_hash\n".to_string(), None);
    }

    // 3. initiator 権限チェック
    if !control.initiator_uids.contains(&uid) {
        return (format!("ERR not permitted to {}\n", kind.as_str()), None);
    }

    // 4. 権限OKなら、handle_mgmt_cmd へ委約
    handle_mgmt_cmd(kind, mgmt, uid, target_hash, nl_tx).await
}

/// 管理コマンドの受付共通処理 (Start/Stop/PolicyUpdate/Flush)
async fn handle_mgmt_cmd(
    kind: MgmtCtlKind,
    mgmt: &CompiledManagement,
    uid: u32,
    target_hash: &str,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    // 1. kind に応じて該当操作の Control (Option含む) を取得
    let control_opt = match kind {
        MgmtCtlKind::Start => Some(&mgmt.controls.start),
        MgmtCtlKind::Stop => Some(&mgmt.controls.stop),
        MgmtCtlKind::PolicyUpdate => mgmt.controls.policy_update.as_ref(),
        MgmtCtlKind::Flush => mgmt.controls.flush.as_ref(),
    };

    // 2. コントロールが存在し、かつ MPA が Enabled になっているか判定
    let mpa_config = control_opt
        .map(|ctrl| &ctrl.mpa)
        .unwrap_or(&CompiledMgmtMpa::Disabled); // コントロール未定義なら MPA 不要 (Disabled) 扱い

    // 3. MPAの有効/無効に応じて処理を分岐
    match mpa_config {
        CompiledMgmtMpa::Disabled => {
            // MPA不要: 即時実行
            execute_mgmt_ctl(kind, uid, target_hash, nl_tx).await
        }
        CompiledMgmtMpa::Enabled(mpa) => {
            // MPA必要: 承認待ち状態を作成
            create_mgmt_pending(kind, uid, target_hash, mpa).await
        }
    }
}

/// ライフサイクル管理コマンドの承認待ち(Pending)状態を作成する
async fn create_mgmt_pending(
    kind: MgmtCtlKind,
    uid: u32,
    target_hash: &str,
    mpa: &CompiledMgmtMpaEnabled,
) -> (String, Option<InternalEvent>) {
    // 1. 事前準備：重い処理（名前解決とUUID生成）をロックの外で完全に終わらせる
    let initiator_user = resolve_account(uid).await;

    let audit_id = Uuid::new_v4().to_string();
    let _lifecycle = MGMT_EXEC_LOCK.lock().await;

    // 2. 具材が揃ったら、一瞬だけロックを取って状態を更新する
    {
        let mut st = app_state().lock().await; // ロック取得

        if MGMT_APPROVAL_EXECUTING.load(Ordering::Acquire) {
            return (
                "ERR management finalization is in progress\n".to_string(),
                None,
            );
        }

        // 既に何らかの管理コマンドがPending中ならエラーにする（排他制御）
        if let Some(existing) = &st.slow.pending_ctl {
            return (
                format!("ERR {} is already pending\n", existing.kind.as_str()),
                None,
            );
        }
        let epoch = policy_snapshot().epoch;
        st.slow.pending_ctl = Some(MgmtPendingCtl {
            kind: kind.clone(),
            initiator_uid: uid,
            initiator_user,
            audit_id,
            target_hash: target_hash.to_string(),
            epoch,
            mpa_state: MpaState {
                threshold: mpa.threshold,
                required_roles: mpa.approver_roles.clone(),
                approvals: HashMap::new(),
                aggregated_signature: None,
            },
            timeout_minutes: mpa.timeout_minutes,
        });
    } // ここで即座にロック解放！

    ("PENDING\n".to_string(), None)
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

async fn execute_mgmt_ctl(
    kind: MgmtCtlKind,
    uid: u32,
    target_hash: &str,
    nl_tx: &NlWriter,
) -> (String, Option<InternalEvent>) {
    // Serialize lifecycle operations. Other policy decision/ticket paths must
    // independently enforce epoch and transition safety.
    let request_epoch = policy_snapshot().epoch;

    let result = execute_mgmt_ctl_core(kind.clone(), target_hash, request_epoch, nl_tx).await;

    match result {
        Ok(outcome) => {
            let pending_ctl = MgmtPendingCtl {
                kind: kind.clone(),
                initiator_uid: uid,
                initiator_user: resolve_account(uid).await,
                audit_id: Uuid::new_v4().to_string(),
                target_hash: target_hash.to_string(),
                epoch: request_epoch,
                mpa_state: MpaState::default(),
                timeout_minutes: 0,
            };
            (
                format!("OK {} executed (Epoch: {})\n", kind.as_str(), outcome.epoch),
                Some(InternalEvent::CtlApproved { pending_ctl }),
            )
        }
        Err(e) => (format!("ERR {}: {}\n", kind.as_str(), e), None),
    }
}

async fn execute_mgmt_ctl_core(
    kind: MgmtCtlKind,
    target_hash: &str,
    expected_epoch: u32,
    nl_tx: &NlWriter,
) -> MgmtResult<MgmtOutcome> {
    let _guard = MGMT_EXEC_LOCK.lock().await;

    // 管理コマンドの実行直前にepoch確認
    let current_epoch = policy_snapshot().epoch;

    if current_epoch != expected_epoch {
        return Err(format!(
            "Policy epoch changed before management execution: expected={}, current={}",
            expected_epoch, current_epoch
        ));
    }

    match kind {
        MgmtCtlKind::Start => execute_start(nl_tx).await,
        MgmtCtlKind::Stop => execute_stop(nl_tx).await,
        MgmtCtlKind::PolicyUpdate => execute_policy_update(target_hash, nl_tx).await,
        MgmtCtlKind::Flush => execute_flush(nl_tx).await,
    }
}

async fn execute_start(nl_tx: &NlWriter) -> MgmtResult<MgmtOutcome> {
    let epoch = policy_snapshot().epoch;
    let guard = nl_tx.guard_status().await.map_err(|e| e.to_string())?;
    if !guard.daemon_ready
        || guard.guard_state != 1
        || guard.guard_epoch != epoch
        || guard.current_epoch != epoch
        || guard.last_epoch != epoch
        || guard.active_sha256.is_none()
        || guard.staged
    {
        return Err(format!(
            "Guard is not READY for ENFORCE at policy epoch {epoch}: {guard:?}"
        ));
    }
    // Switch the kernel first. A send success may not imply kernel ACK.
    nl_tx.send_mode_switch(1).await.map_err(|e| e.to_string())?;

    let ids = {
        let mut state = app_state().lock().await;
        let ids = state
            .slow
            .pending_requests
            .keys()
            .copied()
            .collect::<Vec<_>>();
        clear_ephemeral_state_for_enforce(&mut state);
        state.is_flushed = false;
        set_daemon_mode(DaemonMode::Enforce);
        ids
    };
    for id in ids {
        if let Err(e) = nl_tx.send_deny(id).await {
            eprintln!(
                "{}[WARN] failed to deny pending request {}: {}",
                ktime_prefix(),
                id,
                e
            );
        }
    }
    if let Err(e) = preload_silent_directory_tickets(nl_tx).await {
        eprintln!(
            "{}[WARN] START succeeded, but preloading tickets failed: {}",
            ktime_prefix(),
            e
        );
    }
    Ok(MgmtOutcome {
        epoch: policy_snapshot().epoch,
    })
}

async fn execute_stop(nl_tx: &NlWriter) -> MgmtResult<MgmtOutcome> {
    nl_tx.send_mode_switch(0).await.map_err(|e| e.to_string())?;
    {
        let mut state = app_state().lock().await;
        clear_ephemeral_state_for_enforce(&mut state);
        set_daemon_mode(DaemonMode::Audit);
    }
    Ok(MgmtOutcome {
        epoch: policy_snapshot().epoch,
    })
}

async fn execute_policy_update(target_hash: &str, nl_tx: &NlWriter) -> MgmtResult<MgmtOutcome> {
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
    switch_policy_directory(&prepared, target_hash).await?;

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

    invalidate_old_approvals().await;
    // COMMIT closed the kernel decision gate. Open it only after publishing
    // both the new policy and management snapshots and clearing old approvals.
    if let Err(e) = nl_tx
        .daemon_ready_verified(new_epoch, prepared.new_guard.sha256)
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

async fn invalidate_old_approvals() {
    let mut state = app_state().lock().await;
    state.fast.drafts.clear();
    state.fast.approved.clear();
    state.slow.pending_requests.clear();
    state.slow.pending_ctl = None;
    ACTIVE_TICKETS.clear();
}

async fn execute_flush(nl_tx: &NlWriter) -> MgmtResult<MgmtOutcome> {
    let ticket_guard = nl_tx.begin_ticket_transition().map_err(|e| e.to_string())?;
    let old_epoch = policy_snapshot().epoch;
    let new_epoch = old_epoch.checked_add(1).ok_or("epoch overflow")?;
    if let Err(e) = nl_tx.reuse_guard_verified(old_epoch, new_epoch).await {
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
        clear_ephemeral_state_for_enforce(&mut state);
        state.fast.approved.clear();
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
    if let Err(e) = nl_tx.daemon_ready_verified(actual_epoch, digest).await {
        terminate_on_epoch_uncertainty("FLUSH DAEMON_READY", old_epoch, new_epoch, &e.to_string());
    }
    drop(ticket_guard);
    Ok(MgmtOutcome {
        epoch: actual_epoch,
    })
}

fn clear_ephemeral_state_for_enforce(state: &mut AppState) {
    state.fast.drafts.clear();
    ACTIVE_TICKETS.clear();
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

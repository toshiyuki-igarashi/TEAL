// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;
use tokio::net::UnixListener;
#[cfg(not(feature = "c5c5f2-managed-startup"))]
use tokio::signal;
#[cfg(not(feature = "c5c5f2-managed-startup"))]
use tokio::sync::{mpsc, oneshot};
use tokio::sync::watch;

use anyhow::{Context, Result};

use teald::ai;
use teald::bundle::{
    bundle, init_bundle_at_epoch, load_bundle_from_dir, policy_snapshot, DEFAULT_TEAL_DIR,
};
use teald::evidence::EvidenceManager;
use teald::management::load_from_management;
use teald::netlink::{
    compile_guard_manifest, get_netlink_socket_metrics, kernel_next_epoch,
    kernel_runtime_mode, NlWriter,
};
use teald::pam_server::init_pam_socket;
#[cfg(not(feature = "c5c5f2-managed-startup"))]
use teald::{
    netlink::{init_socket, TealNetlinkMessage},
    pam_server::{run_pam_listener, PamListener},
    shutdown::ShutdownCause,
    types::InternalEvent,
};
#[cfg(feature = "c5c5f2-managed-startup")]
use teald::netlink::init_socket_tracked;
use teald::ticket::preload_silent_directory_tickets;
use teald::types::{finish_startup_drain, set_daemon_mode, DaemonMode};

#[cfg(feature = "c5c5f2-managed-startup")]
mod supervisor;

use teal_common::{TEALD_ADMIN_SOCKET_PATH, TEAL_SOCKET_ROOT};
use teal_policy_engine::util::ktime_prefix;

/// 1) state の初期化
use teald::state::init_state;

/// Initialize the stable flock inode before accepting any management command.
/// Never unlink or replace an existing lock: open file descriptors might still lock it.
fn init_stage_lock() -> Result<()> {
    use teald::bundle::STAGE_LOCK_PATH;

    anyhow::ensure!(
        unsafe { libc::geteuid() } == 0,
        "stage lock initialization requires root"
    );
    let path = Path::new(STAGE_LOCK_PATH);
    let parent = path
        .parent()
        .context("stage lock has no parent directory")?;
    fs::create_dir_all(parent).context("create stage lock directory")?;
    let dir_meta = fs::symlink_metadata(parent).context("stat stage lock directory")?;
    anyhow::ensure!(
        dir_meta.file_type().is_dir() && dir_meta.uid() == 0 && (dir_meta.mode() & 0o022) == 0,
        "unsafe stage lock directory: must be root-owned and not group/other writable"
    );

    // O_EXCL prevents replacing another process's inode, O_NOFOLLOW rejects symlinks.
    let created = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => Some(file),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => None,
        Err(e) => return Err(e).context("create stage lock"),
    };
    if let Some(file) = created.as_ref() {
        // umask may have removed read bits; set mode only for a newly created file.
        file.set_permissions(fs::Permissions::from_mode(0o644))
            .context("chmod new stage lock")?;
    }

    let file: File = match created {
        Some(file) => file,
        None => OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .context("open existing stage lock")?,
    };
    let fd_meta = file.metadata().context("fstat stage lock")?;
    let path_meta = fs::symlink_metadata(path).context("lstat stage lock")?;
    anyhow::ensure!(
        fd_meta.file_type().is_file()
            && fd_meta.uid() == 0
            && (fd_meta.mode() & 0o7777) == 0o644
            && fd_meta.nlink() == 1
            && fd_meta.dev() == path_meta.dev()
            && fd_meta.ino() == path_meta.ino(),
        "unsafe stage lock: expected root-owned 0644 regular file with one link"
    );
    Ok(())
}

/// 2) admin unix socket を初期化して listener を返す
async fn init_admin_socket(socket_path: &str) -> Result<UnixListener> {
    // ★ 保険: 親ディレクトリ (/run/teal) が存在しない場合は作成
    tokio::fs::create_dir_all(TEAL_SOCKET_ROOT)
        .await
        .context("create admin socket directory")?;

    if std::path::Path::new(socket_path).exists() {
        std::fs::remove_file(socket_path).context("remove existing admin socket")?;
    }

    let listener = UnixListener::bind(socket_path).context("bind admin unix socket")?;

    #[cfg(unix)]
    {
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666))
            .with_context(|| format!("chmod 0666 for {}", socket_path))?;
    }

    eprintln!(
        "{}[INFO] Admin interface listening on {}",
        ktime_prefix(),
        socket_path
    );

    Ok(listener)
}

/// 3) メインのワーカー群を起動し、待機する
#[cfg(not(feature = "c5c5f2-managed-startup"))]
pub async fn run_workers(
    nl_tx: NlWriter,                                 // ★ 送信用ハンドル
    rx_decision: mpsc::Receiver<TealNetlinkMessage>, // ★ Decision用受信
    rx_audit: mpsc::Receiver<TealNetlinkMessage>,    // ★ Audit用受信
    admin_listener: UnixListener,
    pam_listener: PamListener,
    inherited_kernel_mode: u32,
    startup_ready_tx: oneshot::Sender<()>,
) -> Result<()> {
    let (internal_tx, internal_rx) = mpsc::channel::<InternalEvent>(5000);
    let admin_tx = internal_tx.clone();

    // Worker tasks acknowledge entry into their event loops before READY.
    // Pending requests remain Guard-classified in the kernel until handshake ACK.
    let (audit_started_tx, audit_started_rx) = oneshot::channel();
    let (decision_started_tx, decision_started_rx) = oneshot::channel();
    let (admin_started_tx, admin_started_rx) = oneshot::channel();
    let (admin_release_tx, admin_release_rx) = oneshot::channel();
    let (pam_started_tx, pam_started_rx) = oneshot::channel();
    let (pam_release_tx, pam_release_rx) = oneshot::channel();

    // ① Audit Worker
    let nl_tx_audit = nl_tx.clone();
    let audit_handle = tokio::spawn(async move {
        let _ = audit_started_tx.send(());
        teald::worker::audit::audit_worker_loop(rx_audit, internal_rx, nl_tx_audit).await;
    });

    // ② Decision Worker
    let nl_tx_decision = nl_tx.clone();
    let decision_handle = tokio::spawn(async move {
        let _ = decision_started_tx.send(());
        teald::worker::decision::decision_worker_loop(rx_decision, internal_tx, nl_tx_decision)
            .await;
    });

    // ③ Admin Socket Worker (管理ソケット)
    let nl_tx_admin = nl_tx.clone();
    let admin_handle = tokio::spawn(async move {
        let _ = admin_started_tx.send(());
        // Do not accept management commands while the kernel is RECOVERING.
        if admin_release_rx.await.is_ok() {
            teald::worker::admin::admin_socket_loop(admin_listener, admin_tx, nl_tx_admin).await;
        }
    });

    // ④ PAM Socket Worker
    let pam_handle = tokio::spawn(async move {
        let _ = pam_started_tx.send(());
        // Do not process PAM notifications before the kernel is READY.
        if pam_release_rx.await.is_ok() {
            run_pam_listener(pam_listener).await;
        }
    });

    tokio::try_join!(
        audit_started_rx,
        decision_started_rx,
        admin_started_rx,
        pam_started_rx
    )
    .context("Worker startup failed before DAEMON_READY")?;

    confirm_ready(&nl_tx, inherited_kernel_mode).await?;
    // Management commands and startup preloading are released only after verified READY.
    let _ = admin_release_tx.send(());
    let _ = pam_release_tx.send(());
    let _ = startup_ready_tx.send(());
    if inherited_kernel_mode == 1 {
        tokio::spawn(startup_followup(nl_tx, inherited_kernel_mode, None));
    }

    // External signals remain compatible with OS service management.
    // They never synthesize STOP or a signed SHUTDOWN authorization.
    let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
        .context("install SIGTERM listener")?;
    let mut interrupt = signal::unix::signal(signal::unix::SignalKind::interrupt())
        .context("install SIGINT listener")?;
    let cause = tokio::select! {
        value = interrupt.recv() => {
            value.context("SIGINT listener closed unexpectedly")?;
            ShutdownCause::Sigint
        },
        value = terminate.recv() => {
            value.context("SIGTERM listener closed unexpectedly")?;
            ShutdownCause::Sigterm
        },
        _ = teald::worker::audit::ticket_audit_sweep_loop() => ShutdownCause::UnexpectedWorkerExit,
        res = async { tokio::try_join!(audit_handle, decision_handle, admin_handle, pam_handle) } => {
            if let Err(e) = res {
                eprintln!("{}[ERROR] A worker panicked: {}", ktime_prefix(), e);
            }
            ShutdownCause::UnexpectedWorkerExit
        }
    };

    // Emit before the existing shutdown cleanup. Keep this independent of
    // the queues that may already be unavailable during a daemon failure.
    if let Some(alert) = cause.external_signal_alert(policy_snapshot().epoch, std::process::id()) {
        eprintln!("{}[WARN] {alert}", ktime_prefix());
    }

    Ok(())
}

/// The legacy and managed startup paths share the same READY proof.
async fn confirm_ready(nl_tx: &NlWriter, inherited_kernel_mode: u32) -> Result<()> {
    let snapshot = policy_snapshot();
    let guard = compile_guard_manifest(&snapshot.bundle)
        .context("Failed to compile Guard before DAEMON_READY")?;
    if inherited_kernel_mode == 1 {
        set_daemon_mode(DaemonMode::Enforce);
    }
    // Exact GUARD_STATUS verification is mandatory, even if ACK was lost.
    if let Err(e) = nl_tx
        .daemon_ready_verified(snapshot.epoch, guard.sha256, inherited_kernel_mode)
        .await
    {
        set_daemon_mode(DaemonMode::Drain);
        return Err(e).context("DAEMON_READY handshake not verified; stopping teald");
    }
    eprintln!(
        "{}[INFO] DAEMON_READY confirmed: epoch={}, kernel_mode={}",
        ktime_prefix(),
        snapshot.epoch,
        if inherited_kernel_mode == 1 {
            "ENFORCE"
        } else {
            "AUDIT"
        }
    );
    Ok(())
}

// --- 定数定義 ---
/// ログストーム観測用の初期待ち時間（秒）
const INIT_WAIT: Duration = Duration::from_secs(15);

/// ログストーム収束待機時のポーリング間隔（秒）
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// 収束判定のしきい値（バッファ使用率 5% 未満）
const SETTLED_BUFFER_THRESHOLD_PCT: f64 = 5.0;

/// 収束と判定するために必要な連続成功回数（3秒連続）
const SETTLED_CONSECUTIVE_THRESHOLD: u32 = 3;

/// Wait for the managed startup task's cooperative stop request.
/// An admitted preload is not cancelled; its owner must join it later.
async fn startup_stop(stop: &mut Option<watch::Receiver<bool>>) {
    if let Some(stop) = stop {
        let _ = stop.wait_for(|value| *value).await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn startup_followup(
    nl_tx: NlWriter,
    inherited_kernel_mode: u32,
    mut stop: Option<watch::Receiver<bool>>,
) {
    if stop.as_ref().is_some_and(|rx| *rx.borrow()) {
        return;
    }
    if inherited_kernel_mode == 1 {
        if let Err(e) = preload_silent_directory_tickets(&nl_tx).await {
            eprintln!("{}[WARN] ENFORCE recovery ticket preload failed: {e}", ktime_prefix());
        }
        return;
    }

    eprintln!("{}[INFO] teald: Started in DRAIN mode. Absorbing boot storm...", ktime_prefix());
    if let Err(e) = preload_silent_directory_tickets(&nl_tx).await {
        eprintln!("{}[WARN] Failed to preload directory tickets: {e}", ktime_prefix());
    }
    // Do not retain a TX producer after the preload has returned.
    drop(nl_tx);

    tokio::select! {
        biased;
        _ = startup_stop(&mut stop) => return,
        _ = tokio::time::sleep(INIT_WAIT) => {}
    }
    eprintln!("{}[INFO] teald: Monitoring Netlink buffer settle...", ktime_prefix());
    let mut settled_consecutive = 0;
    let mut interval = tokio::time::interval(POLL_INTERVAL);
    let (_, mut prev_drops) = get_netlink_socket_metrics();
    loop {
        tokio::select! {
            biased;
            _ = startup_stop(&mut stop) => return,
            _ = interval.tick() => {}
        }
        let (usage_pct, current_drops) = get_netlink_socket_metrics();
        let drops_delta = current_drops.saturating_sub(prev_drops);
        prev_drops = current_drops;
        if usage_pct < SETTLED_BUFFER_THRESHOLD_PCT && drops_delta == 0 {
            settled_consecutive += 1;
            if settled_consecutive >= SETTLED_CONSECUTIVE_THRESHOLD {
                if finish_startup_drain() {
                    eprintln!("{}[INFO] teald: Log storm settled. Transitioning to AUDIT mode.", ktime_prefix());
                }
                return;
            }
        } else {
            settled_consecutive = 0;
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    eprintln!(
        "{}[INFO] Starting TEAL Daemon (Netlink Mode)...",
        ktime_prefix()
    );

    #[cfg(feature = "c3f-test-hold")]
    eprintln!("{}[WARN] C3F_TEST_BUILD: lab only; opt in with TEAL_C3F_TEST_HOLD=1", ktime_prefix());

    #[cfg(feature = "c4e-test-hold")]
    eprintln!("{}[WARN] C4E_TEST_BUILD: lab only; opt in with TEAL_C4E_TEST_HOLD=1", ktime_prefix());

    #[cfg(feature = "c5c5f2-managed-startup")]
    anyhow::ensure!(
        std::env::var("TEAL_C5C5F2_MANAGED_STARTUP").ok().as_deref() == Some("1"),
        "C5c5f2 managed startup is lab-only; ordered shutdown is not yet integrated"
    );
    #[cfg(feature = "c5c5f2-managed-startup")]
    eprintln!("{}[WARN] C5C5F2_MANAGED_STARTUP: lab only; shutdown is incomplete in this build", ktime_prefix());

    // Until kernel mode and Guard are verified, discard AUDIT REQs, not INFO.
    // Kernel ENFORCE, if previously set, remains active throughout.
    set_daemon_mode(DaemonMode::Drain);

    init_stage_lock().context("initialize persistent staging lock")?;

    // まずポリシーを検証・コンパイルするが、Epochはまだ確定しない。
    // REGISTERの返答でカーネルが指示するEpochを受け取ってから公開する。
    let compiled =
        load_bundle_from_dir(DEFAULT_TEAL_DIR).context("Failed to load and compile TEAL bundle")?;

    // ==============================================================
    // Generic Netlink 初期化処理
    // ==============================================================
    #[cfg(feature = "c5c5f2-managed-startup")]
    let (nl_tx, rx_decision, rx_audit, rx_info, session) = init_socket_tracked()
        .await
        .context("Failed to initialize managed Netlink session")?;

    #[cfg(not(feature = "c5c5f2-managed-startup"))]
    let (nl_tx, rx_decision, rx_audit) = init_socket()
        .await
        .context("Failed to initialize Netlink socket")?;

    eprintln!(
        "{}[INFO] Successfully attached to Kernel via Generic Netlink",
        ktime_prefix()
    );

    // REGISTERの応答(EPOCH=last_epoch+1)をローカルSnapshotに反映する。
    // 重要: 新Epochは、カーネルのPOLICY_UPDATE ACKまで運用状態と見なさない。
    let next_epoch = kernel_next_epoch();
    anyhow::ensure!(next_epoch != 0, "REGISTER did not return a valid Epoch");
    let inherited_kernel_mode = kernel_runtime_mode()?;
    init_bundle_at_epoch(compiled, next_epoch)?;
    let b = bundle();
    load_from_management(&b.roles)?;

    // On an ENFORCE reconnect, do not replace the last committed Guard
    // with a different manifest as an implicit side effect of startup.
    // A different Guard must be handled by an explicitly authorized update.
    if inherited_kernel_mode == 1 {
        let before = nl_tx
            .guard_status()
            .await
            .context("GUARD_STATUS before ENFORCE recovery")?;
        let manifest = compile_guard_manifest(&policy_snapshot().bundle)
            .context("compile policy Guard for ENFORCE recovery")?;
        anyhow::ensure!(
            before.guard_state == 1
                && before.guard_epoch == before.last_epoch
                && before.last_epoch.checked_add(1) == Some(next_epoch)
                && !before.staged
                && before.active_sha256 == Some(manifest.sha256),
            "ENFORCE recovery blocked: committed Guard and policy manifest differ \
             (kernel last={}, guard={}, new epoch={}, staged={}); refusing implicit policy change",
            before.last_epoch,
            before.guard_epoch,
            next_epoch,
            before.staged
        );
        eprintln!(
            "{}[INFO] ENFORCE recovery: old Guard verified, last_epoch={}, next_epoch={}",
            ktime_prefix(),
            before.last_epoch,
            next_epoch
        );
    }

    // 初期要求を処理するワーカーや事前チケット登録を始める前に同期を確定する。
    // netlink.rsのsend_sync_epoch()はカーネルACKを待つ実装が必須。
    nl_tx
        .send_sync_epoch(next_epoch)
        .await
        .with_context(|| format!("Kernel POLICY_UPDATE ACK failed for Epoch {}", next_epoch))?;
    anyhow::ensure!(
        policy_snapshot().epoch == next_epoch,
        "PolicySnapshot Epoch mismatch after kernel ACK"
    );
    eprintln!(
        "{}[INFO] Initial policy Epoch {} synchronized with kernel",
        ktime_prefix(),
        next_epoch
    );

    init_state().await?;

    let ai_runtime = ai::init_ai().map_err(|e| anyhow::anyhow!(e))?;

    // Phase 4: AI/DENY notification transport.
    // Real DENY events are submitted by the audit worker.
    // AI smoke injection is enabled only by the Cargo feature
    // and TEAL_AI_SMOKE_TEST=1.
    let notification_runtime = match teald::notification::start(
        teald::notification::NotificationTransportConfig::default(),
    ) {
        Ok(runtime) => {
            if teald::notification::install_global(runtime.handle()).is_err() {
                eprintln!(
                    "{}[WARN] Notification transport already installed",
                    ktime_prefix()
                );
            } else {
                eprintln!(
                    "{}[INFO] Notification AI/DENY queues started",
                    ktime_prefix()
                );

                #[cfg(feature = "ai-notify-smoke")]
                if std::env::var("TEAL_AI_SMOKE_TEST").ok().as_deref() == Some("1") {
                    use teald::notification::ai_event::{submit, AiAttackEvent};

                    let related_ids = ["TEST-AUDIT-001", "TEST-AUDIT-002"];

                    let analysis_id = format!("PHASE4-SMOKE-{}", uuid::Uuid::new_v4());

                    let event = AiAttackEvent {
                        analysis_id: &analysis_id,
                        hostname: "",
                        confidence: 0.98,
                        reason: "Phase 4 smoke test: simulated high-confidence AI detection",
                        related_event_ids: &related_ids,
                        program: "/usr/bin/cat",
                        action: "READ",
                        target: "/var/tmp/teal-deny-integration-test.txt",
                    };

                    match submit(event, &[]) {
                        Ok(()) => {
                            eprintln!("{}[INFO] Phase 4 AI smoke event enqueued", ktime_prefix())
                        }
                        Err(e) => eprintln!(
                            "{}[ERROR] Phase 4 AI smoke enqueue failed: {:?}",
                            ktime_prefix(),
                            e
                        ),
                    }
                }
            }
            Some(runtime)
        }
        Err(error) => {
            eprintln!(
                "{}[WARN] Notification transport disabled: {}",
                ktime_prefix(),
                error
            );
            None
        }
    };

    // Install the global notification transport before AI workers can run.
    EvidenceManager::init(1024, ai_runtime)?;

    // ソケット配置ディレクトリの作成と権限設定
    if let Err(e) = std::fs::create_dir_all(TEAL_SOCKET_ROOT) {
        eprintln!(
            "{}[WARN] Failed to create {} directory: {}",
            ktime_prefix(),
            TEAL_SOCKET_ROOT,
            e
        );
    } else {
        #[cfg(unix)]
        let _ = std::fs::set_permissions(TEAL_SOCKET_ROOT, std::fs::Permissions::from_mode(0o755));
    }

    // Initialize both teald-owned management sockets before DAEMON_READY.
    let admin_listener = init_admin_socket(TEALD_ADMIN_SOCKET_PATH).await?;
    let pam_listener = init_pam_socket().context("Failed to initialize PAM socket")?;

    if inherited_kernel_mode == 1 {
        eprintln!(
            "{}[INFO] ENFORCE recovery: waiting for worker startup and DAEMON_READY, epoch={}",
            ktime_prefix(),
            next_epoch
        );
    }

    #[cfg(feature = "c5c5f2-managed-startup")]
    {
        supervisor::run_managed(
            nl_tx, rx_decision, rx_audit, rx_info, session,
            admin_listener, pam_listener, inherited_kernel_mode, notification_runtime,
        ).await
    }

    #[cfg(not(feature = "c5c5f2-managed-startup"))]
    {
        let (startup_ready_tx, startup_ready_rx) = oneshot::channel::<()>();
        if inherited_kernel_mode != 1 {
            let nl_tx_monitor = nl_tx.clone();
            tokio::spawn(async move {
                if startup_ready_rx.await.is_ok() {
                    startup_followup(nl_tx_monitor, inherited_kernel_mode, None).await;
                }
            });
        }
        // メインワーカー起動へ
        let worker_result = run_workers(
            nl_tx,
            rx_decision,
            rx_audit,
            admin_listener,
            pam_listener,
            inherited_kernel_mode,
            startup_ready_tx,
        )
        .await;

        // 通知システムの終了処理
        if let Some(runtime) = notification_runtime {
            if let Err(e) = runtime.shutdown().await {
                eprintln!("[TEAL][notify][ERROR] graceful notification save failed: {e}");
            }
        }

        // 監査ログの終了処理
        if let Err(e) = EvidenceManager::shutdown_global().await {
            eprintln!("[TEAL][audit][ERROR] graceful shutdown failed: {e}");
        }

        worker_result
    }
}

#[cfg(test)]
mod c5c5f2b_startup_tests {
    use super::*;

    #[tokio::test]
    async fn c5c5f2b_startup_stop_observes_prior_request() {
        let (tx, rx) = watch::channel(false);
        tx.send_replace(true);
        let mut stop = Some(rx);
        tokio::time::timeout(Duration::from_secs(2), startup_stop(&mut stop))
            .await.unwrap();
    }

    #[tokio::test]
    async fn c5c5f2b_startup_stop_is_disabled_for_legacy_path() {
        let mut stop = None;
        assert!(tokio::time::timeout(Duration::from_millis(10), startup_stop(&mut stop))
            .await.is_err());
    }
}

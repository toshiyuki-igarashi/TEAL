// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

mod context;
mod lifecycle;
mod info;
pub use info::{InfoEvidenceCounts, InfoEvidenceProgress};
pub use lifecycle::EvidenceShutdownReport;
#[cfg(test)]
pub(crate) use lifecycle::EvidenceStorage;
pub mod schema;
mod storage;
mod rim_final;
pub(crate) use rim_final::boot_id as rim_boot_id;
#[cfg(test)]
mod shutdown_integration_tests;

use dashmap::DashMap;
use once_cell::sync::Lazy;

use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use chrono::Utc;
#[cfg(test)]
use tokio::sync::mpsc;
use uuid::Uuid;

use teal_policy_engine::types::Effect;
use teal_policy_engine::util::{ktime_prefix, u32_to_str, uid_to_name};

use self::schema::{
    AuditLogEntry, AuthInfo, IssuedTicketInfo, LogType, ObjectInfo, PolicyEvalResult, SubjectInfo,
    SyscallContext, TicketRef, KernelRejectionInfo, KernelProgramIdentity, TicketCorrelationStatus,
};
use crate::ai::collector::collect_ai_event;
use crate::ai::lifecycle::{AiShutdownReport, ManagedAi, PendingAi, ProductionSink};
use crate::ai::AiRuntime;
use crate::types::{to_kernel_dev, EntityId};
use crate::types::{
    ApprovedTicket, KernelEventLog, MgmtCtlKind, MgmtPendingCtl, PendingEntry, PreApprovalDraft,
    Request, TicketAuditMetadata, ResolvedResponse,
};

// グローバルなシングルトンインスタンス
static GLOBAL_MANAGER: OnceLock<EvidenceManager> = OnceLock::new();

/// 監査ログ管理マネージャー
/// メインスレッドとログ書き込みタスク（バックグラウンド）をつなぐ役割を持つ
enum EvidenceBackend {
    Managed(lifecycle::ManagedEvidence),
    // Existing audit integration tests intentionally observe queue handoffs
    // without a file writer or global singleton.
    #[cfg(test)]
    Isolated(Mutex<Option<mpsc::Sender<AuditLogEntry>>>),
}

pub struct EvidenceManager {
    backend: EvidenceBackend,
    ai: Option<ManagedAi>,
}

// Serialize startup before constructing any worker, including AI workers.
static INIT_LOCK: Mutex<()> = Mutex::new(());

impl EvidenceManager {
    const FLUSH_INTERVAL_MS: u64 = 1000;

    pub fn init(buffer_size: usize, ai_runtime: Option<AiRuntime>) -> io::Result<()> {
        let _init = INIT_LOCK.lock().map_err(|_| io::Error::other("Evidence init lock poisoned"))?;
        if GLOBAL_MANAGER.get().is_some() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "EvidenceManager is already initialized"));
        }

        let sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        // Construct channels first, but start AI tasks only after Evidence
        // startup succeeds. The writer owns the sole AI input sender.
        let (ai_input, ai_pending) = if let Some(runtime) = ai_runtime {
            let (input, pending) = PendingAi::prepare(runtime, get_hostname());
            (Some(input), Some(pending))
        } else {
            (None, None)
        };

        let managed = lifecycle::ManagedEvidence::start(
            buffer_size,
            Arc::new(storage::FileStorage::default()),
            Some(sighup),
            std::time::Duration::from_millis(Self::FLUSH_INTERVAL_MS),
            move |entry| {
                if let Some(input) = &ai_input {
                    if let Some(event) = collect_ai_event(entry) {
                        input.offer(event);
                    }
                }
            },
            |entry| {
                if matches!(entry.log_type, LogType::TicketConsumed | LogType::TicketExpired | LogType::EpochMismatch | LogType::RimFinal) {
                    crate::types::INFO_WRITE_FAILED.fetch_add(1, Ordering::Relaxed);
                }
            },
        )?;
        let ai = ai_pending.map(|pending| pending.start(Arc::new(ProductionSink)));
        // INIT_LOCK guarantees exclusive publication.
        GLOBAL_MANAGER.set(Self { backend: EvidenceBackend::Managed(managed), ai })
            .unwrap_or_else(|_| unreachable!("Evidence init serialized"));
        Ok(())
    }

    // ==========================================
    // Fast Path (Ticket Consumed)
    // ==========================================

    /// Queue kernel evidence independently of policy snapshots and tickets.
    /// Disk persistence is performed by the existing evidence writer.
    pub async fn log_epoch_mismatch_static(event: crate::netlink::EpochMismatchEvent) -> anyhow::Result<()> {
        let entry = Self::epoch_mismatch_entry(event)?;
        Self::checked_instance()?.send_entry_checked(entry).await
    }

    fn epoch_mismatch_entry(event: crate::netlink::EpochMismatchEvent) -> anyhow::Result<AuditLogEntry> {
        let req = event.req;
        let ts = chrono::DateTime::<Utc>::from_timestamp(
            (event.event_time_ns / 1_000_000_000) as i64,
            (event.event_time_ns % 1_000_000_000) as u32,
        ).ok_or_else(|| anyhow::anyhow!("invalid kernel rejection timestamp"))?;
        let has_new_target = req.new_target_ino != 0 || req.new_target_dev != 0;
        Ok(AuditLogEntry {
            ver: "1.6".to_string(),
            id: Uuid::new_v4().to_string(),
            log_type: LogType::EpochMismatch,
            ts,
            host: get_hostname(),
            epoch: event.decision_epoch,
            transaction_id: Some(req.trans_id),
            syscall_context: SyscallContext {
                uid: req.uid,
                user: uid_to_name(req.uid).unwrap_or_else(|_| req.uid.to_string()),
                pid: req.pid,
                action: req.action,
                subject: SubjectInfo {
                    path: req.program,
                    hash: "HASH_NOT_CALCULATED".to_string(),
                    applet: None,
                    script_path: None,
                    args: None,
                    session_tty: None,
                },
                object: ObjectInfo {
                    kind: "unknown".to_string(),
                    path: req.target,
                    inode: req.target_ino,
                    device_id: u64::from(req.target_dev),
                    new_path: has_new_target.then_some(req.new_target),
                    new_inode: has_new_target.then_some(req.new_target_ino),
                    new_device_id: has_new_target.then_some(u64::from(req.new_target_dev)),
                },
            },
            environment_context: None,
            auth_info: AuthInfo::KernelRejection {
                kernel_rejection: KernelRejectionInfo {
                    reason: "EPOCH_MISMATCH".to_string(),
                    decision_epoch: event.decision_epoch,
                    kernel_epoch: event.kernel_epoch,
                    verdict: Effect::Deny,
                },
            },
        })
    }

    /// 便利関数: static アクセス
    pub fn instance() -> &'static EvidenceManager {
        GLOBAL_MANAGER.get().unwrap_or_else(|| {
            panic!(
                "{}[ERROR]EvidenceManager is not initialized",
                ktime_prefix()
            );
        })
    }

    /// Checked access for audit producers, including startup/shutdown failure.
    pub(crate) fn checked_instance() -> anyhow::Result<&'static EvidenceManager> {
        GLOBAL_MANAGER.get().ok_or_else(|| anyhow::anyhow!("EvidenceManager is not initialized"))
    }

    #[cfg(test)]
    pub(crate) fn isolated_test_manager(capacity: usize) -> (Self, mpsc::Receiver<AuditLogEntry>) {
        let (tx, rx) = mpsc::channel(capacity);
        (Self { backend: EvidenceBackend::Isolated(Mutex::new(Some(tx))), ai: None }, rx)
    }

    /// Test-only managed writer using caller-owned isolated storage, without
    /// global initialization, signals, AI or production files.
    #[cfg(test)]
    pub(crate) fn managed_test_manager(
        capacity: usize, store: Arc<dyn EvidenceStorage>,
    ) -> io::Result<Self> {
        let managed = lifecycle::ManagedEvidence::start(
            capacity, store, None, std::time::Duration::from_secs(60), |_| {}, |_| {},
        )?;
        Ok(Self { backend: EvidenceBackend::Managed(managed), ai: None })
    }

    /// 便利関数: インスタンス取得すら隠蔽して直接ログを打てるようにする
    pub async fn log_fast_path_static(
        log_type: LogType,
        event_log: &KernelEventLog,
        ticket: Option<&TicketAuditMetadata>,
    ) -> anyhow::Result<()> {
        Self::checked_instance()?.enqueue_fast_path(log_type, event_log, ticket).await
    }

    pub(crate) async fn enqueue_fast_path(
        &self,
        log_type: LogType,
        event_log: &KernelEventLog,
        ticket: Option<&TicketAuditMetadata>,
    ) -> anyhow::Result<()> {
        let entry = Self::fast_path_entry(log_type, event_log, ticket)?;
        self.send_entry_checked(entry).await
    }

    /// The INFO itself is evidence even when its issuance metadata has been
    /// evicted or lost on restart. Never fabricate a path, rule or operation.
    fn fast_path_entry(
        log_type: LogType,
        event_log: &KernelEventLog,
        ticket: Option<&TicketAuditMetadata>,
    ) -> anyhow::Result<AuditLogEntry> {
        anyhow::ensure!(
            matches!(log_type, LogType::TicketConsumed | LogType::TicketExpired),
            "invalid ticket INFO log type"
        );
        anyhow::ensure!(event_log.epoch != 0 && event_log.ticket_id != 0,
            "invalid ticket INFO identity");
        let ticket_id = format!("T-{:09}", event_log.ticket_id);
        if let Some(ticket) = ticket {
            anyhow::ensure!(
                ticket.epoch == event_log.epoch && ticket.ticket_id == ticket_id,
                "ticket INFO correlation identity mismatch"
            );
        }
        let ts = chrono::DateTime::<Utc>::from_timestamp(
            (event_log.event_time_ns / 1_000_000_000) as i64,
            (event_log.event_time_ns % 1_000_000_000) as u32,
        ).ok_or_else(|| anyhow::anyhow!("invalid ticket INFO event timestamp"))?;

        let subject = match ticket {
            Some(ticket) => SubjectInfo {
                path: ticket.origin_program.clone(),
                hash: ticket.origin_program_sha256.clone()
                    .unwrap_or_else(|| "HASH_NOT_CALCULATED".to_string()),
                applet: ticket.origin_applet.clone(),
                script_path: ticket.origin_script.clone(),
                args: None,
                session_tty: None,
            },
            None => SubjectInfo {
                path: "-".into(),
                hash: "HASH_NOT_CALCULATED".into(),
                applet: None,
                script_path: None,
                args: None,
                session_tty: None,
            },
        };

        let correlation_status = if ticket.is_some() {
            TicketCorrelationStatus::Matched
        } else {
            TicketCorrelationStatus::MetadataMissing
        };

        Ok(AuditLogEntry {
            ver: "1.5".to_string(),
            id: Uuid::new_v4().to_string(),
            log_type,
            ts,
            host: get_hostname(),
            epoch: event_log.epoch,
            transaction_id: None,
            syscall_context: SyscallContext {
                uid: event_log.uid,
                user: uid_to_name(event_log.uid).unwrap_or_else(|_| event_log.uid.to_string()),
                pid: 0,                  // unavailable from ticket INFO
                action: "-".to_string(), // unavailable from ticket INFO
                subject,
                object: ObjectInfo {
                    kind: ticket.map(|t| u32_to_str(t.op_mask)).unwrap_or_else(|| "unknown".into()),
                    path: ticket.map(|t| t.object.clone()).unwrap_or_else(|| "-".into()),
                    inode: event_log.obj_ino,
                    device_id: event_log.obj_dev,
                    new_path: ticket.and_then(|t| t.new_object.clone()),
                    new_inode: event_log.new_obj_ino
                        .or_else(|| ticket.and_then(|t| t.new_object_id.map(|e| e.ino))),
                    new_device_id: event_log.new_obj_dev
                        .or_else(|| ticket.and_then(|t| t.new_object_id.map(|e| e.dev))),
                },
            },
            environment_context: None,
            auth_info: AuthInfo::FastPath {
                ticket_context: TicketRef {
                    ticket_id,
                    uses_left: event_log.uses_left,
                    policy_rule: if ticket.is_some() { "cached".into() } else { "-".into() },
                    correlation_status: Some(correlation_status),
                    kernel_program: Some(KernelProgramIdentity {
                        device_id: event_log.prog_dev,
                        inode: event_log.prog_ino,
                    }),
                },
            },
        })
    }

    // ==========================================
    // Slow Path (Interactive Decision)
    // ==========================================

    /// 便利関数: static アクセス
    pub async fn log_slow_path_static(
        log_type: LogType,
        decision: Effect,
        is_cache: bool,
        ticket_id: &str,
        pending: &PendingEntry,
    ) -> anyhow::Result<()> {
        // グローバルインスタンス経由で送信
        Self::checked_instance()?
            .enqueue_slow_path(log_type, decision, is_cache, ticket_id, pending)
            .await
    }

    /// Slow Path (承認時) のログ記録
    /// args, 署名情報などが必須
    pub async fn enqueue_slow_path(
        &self,
        log_type: LogType,
        decision: Effect,
        is_cache: bool,
        ticket_id: &str,
        pending: &PendingEntry,
    ) -> anyhow::Result<()> {
        let entry = Self::slow_path_entry(log_type, decision, is_cache, ticket_id, pending);
        self.send_entry_checked(entry).await
    }

    /// C5c3: report queue admission to the caller; this is not disk persistence.
    pub(crate) async fn enqueue_resolved_slow_path(
        &self,
        log_type: LogType,
        decision: Effect,
        ticket_id: Option<&str>,
        pending: &PendingEntry,
        response: ResolvedResponse,
        rim_policy: Option<schema::RimPolicyEvidence>,
    ) -> anyhow::Result<()> {
        let mut entry = Self::slow_path_entry(
            log_type, decision, ticket_id.is_some(), ticket_id.unwrap_or("0"), pending,
        );
        if let AuthInfo::SlowPath { policy_eval, .. } = &mut entry.auth_info {
            policy_eval.response = Some(response);
            if rim_policy.is_some() {
                entry.ver = "1.7".into();
            }
            policy_eval.rim_policy = rim_policy;
        }
        self.send_entry_checked(entry).await
    }

    /// Build a Slow Path audit entry without requiring a live evidence queue.
    fn slow_path_entry(
        log_type: LogType,
        decision: Effect,
        is_cache: bool,
        ticket_id: &str,
        pending: &PendingEntry,
    ) -> AuditLogEntry {
        // 1. Enrich: コンテキスト解決
        let mut env_ctx = context::ContextResolver::resolve(pending.subject.pid);

        env_ctx.audit_session_id = pending.subject.audit_session_id.filter(|&v| v != u32::MAX);

        env_ctx.loginuid = pending.subject.loginuid.filter(|&v| v != u32::MAX);

        env_ctx.pam_session_verified = pending.subject.pam_session_verified;

        // 2. Hash取得
        let hash = pending
            .subject
            .program_hash
            .clone()
            .unwrap_or_else(|| "HASH_NOT_CALCULATED".to_string());

        // 3. 構造体組み立て
        // For evaluated requests, the timestamp is frozen before response/cache
        // queueing. Interactive approval/denial keeps its existing log-time
        // semantics; PendingEntry.timestamp there is entry creation time.
        let ts = match &log_type {
            LogType::AccessAllowed | LogType::AccessDenied
            | LogType::ResponseError | LogType::MpaEpochRejected => pending.timestamp,
            _ => Utc::now(),
        };
        AuditLogEntry {
            ver: "1.5".to_string(),
            id: pending.audit_id.clone(),
            log_type,
            ts,
            host: get_hostname(),
            epoch: pending.policy_epoch,
            transaction_id: (pending.transport_id != 0).then_some(pending.transport_id),
            syscall_context: SyscallContext {
                uid: pending.subject.uid,
                user: uid_to_name(pending.subject.uid).unwrap_or_else(|_| "".to_string()),
                pid: pending.subject.pid,
                action: u32_to_str(pending.op),
                subject: SubjectInfo {
                    path: pending.subject.program_path.clone(),
                    hash,
                    applet: pending.subject.applet_name.clone(),
                    script_path: pending.subject.script_path.clone(),
                    args: pending.subject.cmd_args.clone(),
                    session_tty: if pending.subject.session_tty.is_empty() {
                        None
                    } else {
                        Some(pending.subject.session_tty.clone())
                    },
                },
                object: ObjectInfo {
                    kind: "unknown".to_string(),
                    path: pending.object.path.clone(),
                    inode: pending.object.inode,
                    device_id: pending.object.device_id,

                    new_path: pending.object.new_path.clone(),
                    new_inode: pending.object.new_inode,
                    new_device_id: pending.object.new_device_id,
                },
            },
            environment_context: Some(env_ctx),
            auth_info: AuthInfo::SlowPath {
                policy_eval: PolicyEvalResult {
                    rule_id: match &pending.rule_id {
                        Some(id) => id.clone(),
                        None => "".to_string(),
                    },
                    matched_file: "unknown".to_string(),
                    mpa_level_required: pending.mpa_state.threshold,
                    decision,
                    response: None,
                    rim_policy: None,
                    issued_ticket: if is_cache {
                        Some(IssuedTicketInfo {
                            ticket_id: ticket_id.to_string(),
                            ttl_sec: pending.ttl_seconds,
                        })
                    } else {
                        None
                    },
                },
                mpa_proof: pending.mpa_state.clone(),
            },
        }
    }

    /// 便利関数: static アクセス
    pub async fn log_ticket_add_static(
        log_type: LogType,
        decision: Effect,
        draft: &PreApprovalDraft,
        ticket: &ApprovedTicket,
    ) -> anyhow::Result<()> {
        // グローバルインスタンス経由で送信
        Self::checked_instance()?
            .enqueue_ticket_add(log_type, decision, draft, ticket)
            .await
    }

    /// Ticket Add (承認時) のログ記録
    /// args, 署名情報などが必須
    pub async fn enqueue_ticket_add(
        &self,
        log_type: LogType,
        decision: Effect,
        draft: &PreApprovalDraft,
        ticket: &ApprovedTicket,
    ) -> anyhow::Result<()> {
        // 2. Hash取得
        let hash = ticket
            .origin_program_sha256
            .clone()
            .unwrap_or_else(|| "HASH_NOT_CALCULATED".to_string());

        // 3. 構造体組み立て
        let entry = AuditLogEntry {
            ver: "1.5".to_string(),
            id: draft.audit_id.clone(),
            log_type,
            ts: Utc::now(),
            host: get_hostname(),
            epoch: ticket.epoch,
            transaction_id: None,
            syscall_context: SyscallContext {
                uid: draft.uid,
                user: uid_to_name(ticket.uid).unwrap_or_else(|_| "".to_string()),
                pid: 0,
                action: u32_to_str(draft.op_mask),
                subject: SubjectInfo {
                    path: ticket.origin_program.clone(),
                    hash,
                    applet: ticket.origin_applet.clone(),
                    script_path: ticket.origin_script.clone(),
                    args: None,
                    session_tty: None,
                },
                object: ObjectInfo {
                    kind: u32_to_str(ticket.op_mask),

                    // --- Source (移動元) ---
                    path: ticket.object.clone(),
                    inode: ticket.object_id.ino,
                    device_id: ticket.object_id.dev,

                    // --- Destination (移動先: RENAME時のみ) ---
                    new_path: ticket.new_object.clone(),
                    new_inode: ticket.new_object_id.map(|e| e.ino),
                    new_device_id: ticket.new_object_id.map(|e| e.dev),
                },
            },
            environment_context: None,
            auth_info: AuthInfo::SlowPath {
                policy_eval: PolicyEvalResult {
                    rule_id: draft.rule_id.clone(),
                    matched_file: "unknown".to_string(),
                    mpa_level_required: draft.mpa_state.threshold,
                    decision,
                    response: None,
                    rim_policy: None,
                    issued_ticket: Some(IssuedTicketInfo {
                        ticket_id: ticket.ticket_id.clone(),
                        ttl_sec: ticket.ttl_sec,
                    }),
                },
                mpa_proof: draft.mpa_state.clone(),
            },
        };

        // 4. チャネルに送信 (バッファがいっぱいの場合は待つ or エラーにする)
        self.send_entry_checked(entry).await
    }

    /// A rejected draft is an administrative decision, not an installed
    /// ticket. Never correlate it with the Fast Path observation store.
    pub async fn log_draft_denied_static(draft: &PreApprovalDraft) -> anyhow::Result<()> {
        Self::checked_instance()?.enqueue_draft_denied(draft).await
    }

    pub(crate) async fn enqueue_draft_denied(&self, draft: &PreApprovalDraft) -> anyhow::Result<()> {
        self.send_entry_checked(Self::draft_denied_entry(draft)).await
    }

    fn draft_denied_entry(draft: &PreApprovalDraft) -> AuditLogEntry {
        AuditLogEntry {
            ver: "1.5".to_string(),
            id: draft.audit_id.clone(),
            log_type: LogType::InteractiveDecision,
            ts: Utc::now(),
            host: get_hostname(),
            epoch: draft.epoch,
            transaction_id: None,
            syscall_context: SyscallContext {
                uid: draft.uid,
                user: uid_to_name(draft.uid).unwrap_or_else(|_| "".to_string()),
                pid: 0,
                action: u32_to_str(draft.op_mask),
                subject: SubjectInfo {
                    // The draft stores identity, not concrete REQ paths.
                    path: "-".to_string(),
                    hash: "HASH_NOT_CALCULATED".to_string(),
                    applet: draft.origin_applet.clone(),
                    script_path: None,
                    args: None,
                    session_tty: None,
                },
                object: ObjectInfo {
                    kind: u32_to_str(draft.op_mask),
                    path: "-".to_string(),
                    inode: draft.object_id.ino,
                    device_id: draft.object_id.dev,
                    new_path: None,
                    new_inode: draft.new_object_id.map(|e| e.ino),
                    new_device_id: draft.new_object_id.map(|e| e.dev),
                },
            },
            environment_context: None,
            auth_info: AuthInfo::SlowPath {
                policy_eval: PolicyEvalResult {
                    rule_id: draft.rule_id.clone(),
                    matched_file: "unknown".to_string(),
                    mpa_level_required: draft.mpa_state.threshold,
                    decision: Effect::Deny,
                    response: None,
                    rim_policy: None,
                    issued_ticket: None,
                },
                mpa_proof: draft.mpa_state.clone(),
            },
        }
    }

    /// 便利関数: static アクセス (ライフサイクル管理コマンド用)
    pub async fn log_mgmt_ctl_static(
        log_type: LogType,
        decision: Effect,
        pending_ctl: &MgmtPendingCtl,
    ) -> anyhow::Result<()> {
        // グローバルインスタンス経由で送信
        Self::checked_instance()?
            .enqueue_mgmt_ctl(log_type, decision, pending_ctl)
            .await
    }

    /// ライフサイクル管理（Start/Stop/PolicyUpdate/Flush）のログ記録
    pub async fn enqueue_mgmt_ctl(
        &self,
        log_type: LogType,
        decision: Effect,
        pending_ctl: &MgmtPendingCtl,
    ) -> anyhow::Result<()> {
        let hash = get_or_calculate_file_hash("/bin/teal-cli")
            .unwrap_or_else(|_| "HASH_CALC_FAILED".to_string());

        // MgmtCtlKind に応じて、ログに出力する文字列を動的に切り替える
        let (action_str, object_path, arg_str) = match pending_ctl.kind {
            MgmtCtlKind::Start => (
                "enable enforce mode",
                "system:mode/enforce",
                "start".to_string(),
            ),
            MgmtCtlKind::Stop => (
                "disable enforce mode",
                "system:mode/audit",
                "stop".to_string(),
            ),
            MgmtCtlKind::Shutdown => (
                "request daemon shutdown",
                "system:daemon/shutdown",
                "shutdown".to_string(),
            ),
            MgmtCtlKind::PolicyUpdate => (
                "update policies",
                "system:policy/update",
                format!("policy-update {}", pending_ctl.target_hash),
            ),
            MgmtCtlKind::Flush => (
                "flush caches and lockdown",
                "system:network/lockdown",
                "flush".to_string(),
            ),
        };

        let entry = AuditLogEntry {
            ver: "1.5".to_string(),
            id: pending_ctl.audit_id.clone(),
            log_type,
            ts: Utc::now(),
            host: get_hostname(),
            epoch: pending_ctl.epoch,
            transaction_id: None,
            syscall_context: SyscallContext {
                uid: pending_ctl.initiator_uid,
                user: pending_ctl.initiator_user.clone(),
                pid: 0,
                action: action_str.to_string(),
                subject: SubjectInfo {
                    path: "/bin/teal-cli".to_string(),
                    hash,
                    applet: None,
                    script_path: None,
                    args: Some(arg_str),
                    session_tty: None,
                },
                object: ObjectInfo {
                    kind: "unknown".to_string(),
                    path: object_path.to_string(),
                    inode: 0,
                    device_id: 0,
                    new_path: None,
                    new_device_id: None,
                    new_inode: None,
                },
            },
            environment_context: None,
            auth_info: AuthInfo::SlowPath {
                policy_eval: PolicyEvalResult {
                    rule_id: "".to_string(),
                    matched_file: "management.json".to_string(),
                    mpa_level_required: pending_ctl.mpa_state.threshold,
                    decision,
                    response: None,
                    rim_policy: None,
                    issued_ticket: None,
                },
                mpa_proof: pending_ctl.mpa_state.clone(),
            },
        };

        // チャネルに送信
        self.send_entry_checked(entry).await
    }

    // ==========================================
    // Helpers
    // ==========================================

    /// Success means queue admission, not persistence or fsync.
    async fn send_entry_checked(&self, entry: AuditLogEntry) -> anyhow::Result<()> {
        match &self.backend {
            EvidenceBackend::Managed(managed) => managed.send(entry).await,
            #[cfg(test)]
            EvidenceBackend::Isolated(root) => {
                let tx = root.lock()
                    .map_err(|_| anyhow::anyhow!("EvidenceManager lock poisoned"))?
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("Audit event produced after logger shutdown"))?;
                tx.send(entry).await
                    .map_err(|_| anyhow::anyhow!("Evidence writer channel closed"))
            }
        }
    }

    fn managed(&self) -> io::Result<&lifecycle::ManagedEvidence> {
        match &self.backend {
            EvidenceBackend::Managed(managed) => Ok(managed),
            #[cfg(test)]
            EvidenceBackend::Isolated(_) => Err(io::Error::other("isolated Evidence has no persistence worker")),
        }
    }

    /// Close only after all upstream audit producers are drained.
    pub fn close_admission(&self) -> io::Result<()> {
        self.managed()?.close()
    }

    /// Queue/write progress; completed records have not necessarily been synced.
    pub fn progress(&self) -> io::Result<crate::shutdown::worker::WorkerProgress> {
        Ok(self.managed()?.progress())
    }

    /// Snapshot of INFO queue and write outcomes for this daemon lifetime.
    pub fn info_progress(&self) -> io::Result<InfoEvidenceProgress> {
        Ok(self.managed()?.info_progress())
    }

    /// The future coordinator supplies its existing absolute deadline.
    /// A timeout does not cancel I/O or discard the original join outcome.
    pub async fn shutdown_until(&self, deadline: std::time::Instant) -> io::Result<EvidenceShutdownReport> {
        self.managed()?.shutdown_until(deadline).await
    }

    /// Quiesce AI at the beginning of an authorized process shutdown,
    /// before Evidence admission closes. Disabled AI is a normal no-op.
    pub fn quiesce_ai(&self) {
        if let Some(ai) = &self.ai {
            ai.quiesce();
        }
    }

    /// Call after Evidence drain has established AI input EOF. A timeout
    /// does not cancel acquired-result storage or lose the join outcome.
    pub async fn shutdown_ai_until(&self, deadline: std::time::Instant) -> io::Result<Option<AiShutdownReport>> {
        match &self.ai {
            Some(ai) => ai.shutdown_until(deadline).await.map(Some),
            None => Ok(None),
        }
    }

    /// Compatibility entry point for the current main, pending C5c5f2.
    /// The full production producer/notification ordering will be integrated
    /// separately; here we own and join Evidence and optional AI workers.
    pub async fn shutdown_global() -> io::Result<()> {
        let manager = Self::instance();
        let managed = manager.managed()?;
        manager.quiesce_ai();
        managed.close()?;
        let report = managed.wait().await?;
        eprintln!("[TEAL][evidence] shutdown: {report:?}");
        // The writer has terminated and its AI input sender has dropped,
        // even when record writes or final sync failed.
        let ai_clean = if let Some(ai) = &manager.ai {
            let ai_report = ai.wait().await?;
            eprintln!("[TEAL][AI] shutdown: {ai_report:?}");
            ai_report.is_clean()
        } else {
            true
        };
        if report.is_clean() && ai_clean {
            Ok(())
        } else {
            Err(io::Error::other(format!("Evidence/AI shutdown incomplete: evidence={report:?}, ai_clean={ai_clean}")))
        }
    }


}

/// ホスト名を取得 (簡易実装)
fn get_hostname() -> String {
    hostname::get()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|_| "localhost".to_string())
}

/// ファイルのSHA256演算のキャッシュ
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub size: u64,

    pub mtime_sec: i64,
    pub mtime_nsec: i64,

    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

#[derive(Debug, Clone)]
pub struct FileHashEntry {
    pub meta: FileMeta,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessKey {
    pub pid: u32,
    pub start_time: u64,
}

#[derive(Debug, Clone)]
pub struct ProcessBinding {
    pub file_id: EntityId,
    pub sha256: String,
}

pub static FILE_HASH_CACHE: Lazy<DashMap<EntityId, FileHashEntry>> = Lazy::new(DashMap::new);

pub static PROCESS_BINDINGS: Lazy<DashMap<ProcessKey, ProcessBinding>> = Lazy::new(DashMap::new);

static HASH_LOCKS: Lazy<DashMap<EntityId, Arc<Mutex<()>>>> = Lazy::new(DashMap::new);

fn file_meta(file: &File) -> io::Result<(EntityId, FileMeta)> {
    let metadata = file.metadata()?;

    let file_id = EntityId {
        dev: to_kernel_dev(metadata.dev()) as u64,
        ino: metadata.ino(),
    };

    let meta = FileMeta {
        size: metadata.size(),
        mtime_sec: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        ctime_sec: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
    };

    Ok((file_id, meta))
}

pub async fn ensure_program_hash(req: &mut Request) {
    if req.prog_sha256.is_some() {
        return;
    }

    let pid = req.pid;

    let file_id = EntityId::new((req.prog_dev, req.prog_ino));

    let path = req.raw_program.clone();

    let result = tokio::task::spawn_blocking(move || {
        get_or_calculate_bound_program_hash(pid, file_id, &path)
    })
    .await;

    match result {
        Ok(Ok(hash)) => {
            req.prog_sha256 = Some(hash);
        }

        Ok(Err(e)) => {
            eprintln!(
                "[WARN] SHA256 calculation failed for {}: {}",
                req.raw_program, e
            );

            req.prog_sha256 = Some("HASH_CALC_FAILED".to_string());
        }

        Err(e) => {
            eprintln!("[WARN] SHA256 worker failed for {}: {}", req.raw_program, e);

            req.prog_sha256 = Some("HASH_CALC_FAILED".to_string());
        }
    }
}

/// ファイルのSHA256ハッシュを計算
fn calculate_sha256_from_file(file: &mut File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];

    loop {
        let count = file.read(&mut buffer)?;

        if count == 0 {
            break;
        }

        hasher.update(&buffer[..count]);
    }

    let result = hasher.finalize();

    Ok(format!("sha256:{:x}", result))
}

pub fn get_or_calculate_program_hash(expected_id: EntityId, path: &str) -> io::Result<String> {
    get_or_calculate_hash(path, Some(expected_id))
}

pub fn get_or_calculate_file_hash(path: &str) -> io::Result<String> {
    get_or_calculate_hash(path, None)
}

/// ファイルのSHA256ハッシュを取得
fn get_or_calculate_hash(path: &str, expected_id: Option<EntityId>) -> io::Result<String> {
    //
    // 1. ファイルをopen
    //
    // このFDを最後まで使用する。
    //
    let mut file = File::open(path)?;

    let (actual_id, current_meta) = file_meta(&file)?;

    //
    // REQ由来の場合は、カーネルが報告した(dev, ino)との一致を確認
    //
    if let Some(file_id) = expected_id {
        if actual_id != file_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "program identity mismatch: expected dev={} ino={}, actual dev={} ino={}",
                    file_id.dev, file_id.ino, actual_id.dev, actual_id.ino,
                ),
            ));
        }
    }

    //
    // 2. Fast path: cache確認
    //
    if let Some(entry) = FILE_HASH_CACHE.get(&actual_id) {
        if entry.meta == current_meta {
            let hash = entry.sha256.clone();
            drop(entry);

            return Ok(hash);
        }
    }

    // metadataが異なる古いcacheは削除
    FILE_HASH_CACHE.remove(&actual_id);

    //
    // 3. 同一(dev, ino)のSHA計算を1workerだけにする
    //
    let lock = HASH_LOCKS
        .entry(actual_id)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone();

    let _guard = lock
        .lock()
        .map_err(|_| io::Error::other("hash lock poisoned"))?;

    //
    // 4. lock待ち中にファイルが変更されている可能性があるので
    //    同じFDからmetadataを再取得
    //
    let (actual_id_before, before) = file_meta(&file)?;

    if actual_id_before != actual_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "program identity changed before calculating SHA-256",
        ));
    }

    //
    // lock待ち中に別workerがhashを登録した可能性があるので再確認
    //
    if let Some(entry) = FILE_HASH_CACHE.get(&actual_id) {
        if entry.meta == before {
            let hash = entry.sha256.clone();
            drop(entry);

            return Ok(hash);
        }
    }

    FILE_HASH_CACHE.remove(&actual_id);

    //
    // 5. SHA-256計算
    //
    let hash = calculate_sha256_from_file(&mut file)?;

    //
    // 6. SHA計算後、同じFDのmetadataを再確認
    //
    let (actual_id_after, after) = file_meta(&file)?;

    if actual_id_after != actual_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "program identity changed while calculating SHA-256",
        ));
    }

    if before != after {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "program metadata changed while calculating SHA-256",
        ));
    }

    //
    // 7. cache登録
    //
    FILE_HASH_CACHE.insert(
        actual_id,
        FileHashEntry {
            meta: after,
            sha256: hash.clone(),
        },
    );

    Ok(hash)
}

fn process_start_time(pid: u32) -> io::Result<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid))?;

    // comm は "(...)" 内に空白を含む可能性があるので、
    // 単純な split_whitespace() をファイル全体には使わない。
    let end_comm = stat.rfind(')').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid /proc/<pid>/stat format",
        )
    })?;

    // ')' の後は field 3 (state) から始まる
    let fields: Vec<&str> = stat[end_comm + 1..].split_whitespace().collect();

    // starttime は field 22
    // field 3 を index 0 とすると 22 - 3 = 19
    let start_time = fields
        .get(19)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing starttime in /proc/<pid>/stat",
            )
        })?
        .parse::<u64>()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid process starttime: {}", e),
            )
        })?;

    Ok(start_time)
}

pub fn get_or_calculate_bound_program_hash(
    pid: u32,
    file_id: EntityId,
    path: &str,
) -> io::Result<String> {
    //
    // ProcessBinding は補助キャッシュ。
    // Audit Lane ではREQ処理時点ですでにプロセスが終了している
    // 可能性があるので、start_time取得失敗だけでhash取得を失敗させない。
    //
    let process_key = process_start_time(pid)
        .ok()
        .map(|start_time| ProcessKey { pid, start_time });

    //
    // 1. 同一プロセス・同一実行ファイルなら、
    //    REQ時に確定済みのhashをそのまま使用
    //
    if let Some(key) = process_key {
        if let Some(binding) = PROCESS_BINDINGS.get(&key) {
            if binding.file_id == file_id {
                let hash = binding.sha256.clone();
                drop(binding);

                return Ok(hash);
            }

            // file_id が異なる場合は、
            // 同じPIDでexecされた可能性があるのでエラーにはしない。
            drop(binding);
        }
    }

    //
    // 2. ProcessBindingがない、またはexec後
    //
    let hash = get_or_calculate_program_hash(file_id, path)?;

    //
    // 3. 今回確定した実体をprocessへbind
    //
    if let Some(key) = process_key {
        PROCESS_BINDINGS.insert(
            key,
            ProcessBinding {
                file_id,
                sha256: hash.clone(),
            },
        );
    }

    Ok(hash)
}

pub fn invalidate_file_hash(file_id: EntityId) {
    FILE_HASH_CACHE.remove(&file_id);
}

pub fn invalidate_hash_cache_for_request(req: &Request) {
    let action = req.raw_action.to_ascii_uppercase();

    match action.as_str() {
        "WRITE" | "UNLINK" | "RENAME" => {
            if req.target_dev != 0 || req.target_ino != 0 {
                let file_id = EntityId::new((req.target_dev, req.target_ino));

                FILE_HASH_CACHE.remove(&file_id);
            }

            // RENAME先に実体IDがある場合も保守的にinvalidate
            if action == "RENAME" && (req.new_target_dev != 0 || req.new_target_ino != 0) {
                let file_id = EntityId::new((req.new_target_dev, req.new_target_ino));

                FILE_HASH_CACHE.remove(&file_id);
            }
        }

        _ => {}
    }
}

#[cfg(test)]
mod c1c2_epoch_mismatch_evidence_tests {
    use super::*;
    use crate::netlink::{EpochMismatchEvent, TealReq};

    #[test]
    fn c1c2_epoch_mismatch_evidence_without_policy_or_ticket() {
        let event = EpochMismatchEvent {
            req: TealReq {
                trans_id: 42,
                uid: 1001,
                pid: 100,
                program: "/usr/bin/cat".into(),
                action: "READ".into(),
                target: "/opt/teal-test/dummy".into(),
                target_dev: 10,
                target_ino: 123,
                ..Default::default()
            },
            decision_epoch: 5,
            kernel_epoch: 6,
            event_time_ns: 1_765_000_000_000_000_000,
        };
        let entry = EvidenceManager::epoch_mismatch_entry(event).unwrap();
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["type"], "EPOCH_MISMATCH");
        assert_eq!(json["transaction_id"], 42);
        assert_eq!(json["epoch"], 5);
        assert_eq!(json["kernel_rejection"]["kernel_epoch"], 6);
        assert_eq!(json["kernel_rejection"]["verdict"], "deny");
        assert!(json.get("policy_eval").is_none());
        assert!(json.get("ticket_context").is_none());
        assert!(crate::ai::collector::collect_ai_event(&entry).is_none());
        let restored: AuditLogEntry = serde_json::from_value(json).unwrap();
        assert_eq!(restored.log_type, LogType::EpochMismatch);
        assert_eq!(restored.transaction_id, Some(42));
        assert_eq!(restored.syscall_context.object.inode, 123);
        assert!(matches!(restored.auth_info, AuthInfo::KernelRejection { .. }));
    }
}

#[cfg(test)]
mod c5c2_slow_path_evidence_tests {
    use super::*;
    use crate::netlink::TealReq;
    use crate::types::ResolvedAuditPolicy;

    #[test]
    fn c5c2_slow_path_json_uses_decision_time_and_actual_request_action() {
        // Deliberately historical time with nanoseconds: no sleep or current
        // wall-clock ordering is required to prove the timestamp is preserved.
        let decided_at = chrono::DateTime::from_timestamp(1_765_000_000, 123_456_789).unwrap();
        for is_audit in [false, true] {
            for action in ["READ", "WRITE", "EXECUTE", "DELETE", "UNLINK", "RENAME",
                           "CHMOD", "CHOWN", "CONNECT", "UNKNOWN"] {
                let req = Request::from_teal_req(TealReq {
                    trans_id: 42,
                    uid: 1001,
                    action: action.into(),
                    target: "/opt/teal-test/dummy".into(),
                    ..Default::default()
                }, is_audit);
                let policy = ResolvedAuditPolicy::capture(37, None, decided_at);
                let pending = PendingEntry::from_resolved_audit(&req, policy, Effect::Deny);
                let kind = if is_audit { LogType::AccessAllowed } else { LogType::AccessDenied };
                let entry = EvidenceManager::slow_path_entry(kind, Effect::Deny, false, "0", &pending);
                let json = serde_json::to_value(&entry).unwrap();
                assert_eq!(json["syscall_context"]["action"], action);
                assert_eq!(json["epoch"], 37);
                assert_eq!(json["transaction_id"], 42);
                let restored: AuditLogEntry = serde_json::from_value(json).unwrap();
                assert_eq!(restored.ts, decided_at);
                assert_eq!(restored.ts.timestamp_nanos_opt(), Some(1_765_000_000_123_456_789));
            }
        }
    }
}

#[cfg(test)]
mod c4b_fast_path_evidence_tests {
    use super::*;

    #[test]
    fn c4b_fast_path_log_uses_kernel_epoch_and_time_not_processing_time() {
        let ticket = TicketAuditMetadata {
            ticket_id: "T-000000042".into(), epoch: 15,
            origin_program: "/usr/bin/cat".into(), object: "/tmp/test".into(),
            ..TicketAuditMetadata::default()
        };
        let mut info = KernelEventLog {
            ticket_id: 42, epoch: 15, event_time_ns: 1_765_000_000_123_456_789,
            uid: 1001, uses_left: 1, prog_dev: 3, prog_ino: 9, obj_dev: 10, obj_ino: 123,
            new_obj_dev: None, new_obj_ino: None,
        };
        for kind in [LogType::TicketConsumed, LogType::TicketExpired] {
            let entry = EvidenceManager::fast_path_entry(kind, &info, Some(&ticket)).unwrap();
            assert_eq!(entry.epoch, 15);
            assert_eq!(entry.ts.timestamp_nanos_opt(), Some(1_765_000_000_123_456_789));
            assert_eq!(entry.syscall_context.object.path, "/tmp/test");
        }
        info.epoch = 16;
        assert!(EvidenceManager::fast_path_entry(LogType::TicketConsumed, &info, Some(&ticket)).is_err());
        info.epoch = 15;
        info.ticket_id = 43;
        assert!(EvidenceManager::fast_path_entry(LogType::TicketConsumed, &info, Some(&ticket)).is_err());
    }
}

#[cfg(test)]
mod c4c1_audit_metadata_tests {
    use super::*;
    use crate::types::MpaState;
    use teal_policy_engine::types::Action;

    #[test]
    fn c4c1_fast_path_metadata_preserves_evidence_and_wire_precedence() {
        let metadata = TicketAuditMetadata {
            ticket_id: "T-000000042".into(),
            epoch: 15,
            uid: 1001,
            origin_program: "/usr/bin/mv".into(),
            origin_program_sha256: Some("hash".into()),
            origin_applet: Some("mv".into()),
            object: "/tmp/from".into(),
            new_object: Some("/tmp/to".into()),
            new_object_id: Some(EntityId::new((7, 8))),
            op_mask: Action::FileRename.to_mask(),
            ..Default::default()
        };
        let mut info = KernelEventLog {
            ticket_id: 42, epoch: 15, event_time_ns: 1_765_000_000_123_456_789,
            uid: 1002, uses_left: 2, prog_dev: 3, prog_ino: 9, obj_dev: 10, obj_ino: 123,
            new_obj_dev: Some(99), new_obj_ino: Some(100),
        };
        let entry = EvidenceManager::fast_path_entry(LogType::TicketConsumed, &info, Some(&metadata)).unwrap();
        assert_eq!(entry.syscall_context.uid, 1002);
        assert_eq!(entry.syscall_context.subject.path, "/usr/bin/mv");
        assert_eq!(entry.syscall_context.subject.hash, "hash");
        let object = &entry.syscall_context.object;
        assert_eq!(object.kind, "RENAME");
        assert_eq!(object.path, "/tmp/from");
        assert_eq!(object.device_id, 10);
        assert_eq!(object.inode, 123);
        assert_eq!(object.new_path.as_deref(), Some("/tmp/to"));
        assert_eq!(object.new_device_id, Some(99));
        assert_eq!(object.new_inode, Some(100));
        let AuthInfo::FastPath { ticket_context } = entry.auth_info else { panic!("expected Fast Path") };
        assert_eq!(ticket_context.ticket_id, metadata.ticket_id);
        assert_eq!(ticket_context.uses_left, 2);
        info.new_obj_dev = None;
        info.new_obj_ino = None;
        let terminal = EvidenceManager::fast_path_entry(LogType::TicketExpired, &info, Some(&metadata)).unwrap();
        assert_eq!(terminal.syscall_context.object.new_device_id, Some(7));
        assert_eq!(terminal.syscall_context.object.new_inode, Some(8));
    }

    #[test]
    fn c4c1_denied_draft_keeps_identity_without_issued_ticket() {
        let draft = PreApprovalDraft {
            draft_id: "T-000000043".into(),
            audit_id: "draft-audit".into(),
            epoch: 15,
            rule_id: "rename-rule".into(),
            uid: 1001,
            origin_program_id: EntityId::new((1, 2)),
            origin_script_id: None,
            origin_applet: Some("mv".into()),
            object_id: EntityId::new((5, 6)),
            new_object_id: Some(EntityId::new((7, 8))),
            op_mask: Action::FileRename.to_mask(),
            mpa_state: MpaState { threshold: 1, ..Default::default() },
            ttl_sec: 120,
            max_uses: 100,
        };
        let entry = EvidenceManager::draft_denied_entry(&draft);
        assert_eq!(entry.id, draft.audit_id);
        assert_eq!(entry.epoch, 15);
        assert_eq!(entry.syscall_context.uid, 1001);
        assert_eq!(entry.syscall_context.action, "RENAME");
        assert_eq!(entry.syscall_context.object.path, "-");
        assert_eq!(entry.syscall_context.object.device_id, 5);
        assert_eq!(entry.syscall_context.object.inode, 6);
        assert_eq!(entry.syscall_context.object.new_inode, Some(8));
        let AuthInfo::SlowPath { policy_eval, mpa_proof } = entry.auth_info else { panic!("expected Slow Path") };
        assert_eq!(policy_eval.rule_id, draft.rule_id);
        assert_eq!(policy_eval.decision, Effect::Deny);
        assert!(policy_eval.issued_ticket.is_none());
        assert_eq!(mpa_proof.threshold, 1);
    }
}

#[cfg(test)]
mod c4d4_ticket_info_evidence_tests {
    use super::*;

    fn wire_info() -> KernelEventLog {
        KernelEventLog {
            epoch: 15, ticket_id: 42, event_time_ns: 1_765_000_000_123_456_789,
            uid: 1002, uses_left: 7, prog_dev: 4, prog_ino: 123,
            obj_dev: 10, obj_ino: 456, new_obj_dev: Some(0), new_obj_ino: Some(789),
        }
    }

    #[test]
    fn c4d4_missing_metadata_preserves_wire_facts_without_inventing_context() {
        let info = wire_info();
        for kind in [LogType::TicketConsumed, LogType::TicketExpired] {
            let entry = EvidenceManager::fast_path_entry(kind.clone(), &info, None).unwrap();
            let json = serde_json::to_value(entry).unwrap();
            assert_eq!(json["ticket_context"]["correlation_status"], "metadata_missing");
            assert_eq!(json["ticket_context"]["policy_rule"], "-");
            assert!(json.get("policy_eval").is_none());
            assert!(json.get("mpa_proof").is_none());
            let restored: AuditLogEntry = serde_json::from_value(json).unwrap();
            assert_eq!(restored.log_type, kind);
            assert_eq!(restored.epoch, info.epoch);
            assert_eq!(restored.ts.timestamp_nanos_opt(), Some(info.event_time_ns as i64));
            let ctx = &restored.syscall_context;
            assert_eq!(ctx.uid, info.uid);
            assert_eq!(ctx.pid, 0);
            assert_eq!(ctx.action, "-");
            assert_eq!(ctx.subject.path, "-");
            assert_eq!(ctx.subject.hash, "HASH_NOT_CALCULATED");
            assert!(ctx.subject.applet.is_none() && ctx.subject.script_path.is_none());
            assert_eq!(ctx.object.path, "-");
            assert_eq!(ctx.object.kind, "unknown");
            assert_eq!(ctx.object.device_id, info.obj_dev);
            assert_eq!(ctx.object.inode, info.obj_ino);
            assert!(ctx.object.new_path.is_none());
            assert_eq!(ctx.object.new_device_id, Some(0));
            assert_eq!(ctx.object.new_inode, Some(789));
            assert!(collect_ai_event(&restored).is_none());
            let AuthInfo::FastPath { ticket_context } = restored.auth_info else {
                panic!("expected ticket evidence");
            };
            assert_eq!(ticket_context.ticket_id, "T-000000042");
            assert_eq!(ticket_context.uses_left, 7);
            assert_eq!(ticket_context.kernel_program, Some(KernelProgramIdentity {
                device_id: info.prog_dev, inode: info.prog_ino,
            }));
        }
    }

    #[test]
    fn c4d4_matched_info_preserves_existing_context_and_labels_correlation() {
        let info = wire_info();
        let metadata = TicketAuditMetadata {
            epoch: 15, ticket_id: "T-000000042".into(),
            origin_program: "/usr/bin/mv".into(), object: "/actual/source".into(),
            new_object: Some("/actual/destination".into()),
            ..Default::default()
        };
        let entry = EvidenceManager::fast_path_entry(LogType::TicketConsumed, &info, Some(&metadata)).unwrap();
        assert_eq!(entry.syscall_context.subject.path, metadata.origin_program);
        assert_eq!(entry.syscall_context.object.path, metadata.object);
        assert_eq!(entry.syscall_context.object.new_path, metadata.new_object);
        let AuthInfo::FastPath { ticket_context } = entry.auth_info else { panic!("expected FastPath") };
        assert_eq!(ticket_context.correlation_status, Some(TicketCorrelationStatus::Matched));
        assert_eq!(ticket_context.policy_rule, "cached");
    }

    #[test]
    fn c4d4_missing_metadata_does_not_bypass_wire_identity_checks() {
        let mut info = wire_info();
        assert!(EvidenceManager::fast_path_entry(LogType::AccessDenied, &info, None).is_err());
        info.ticket_id = 0;
        assert!(EvidenceManager::fast_path_entry(LogType::TicketConsumed, &info, None).is_err());
        info.ticket_id = 42;
        info.epoch = 0;
        assert!(EvidenceManager::fast_path_entry(LogType::TicketExpired, &info, None).is_err());
    }

    #[tokio::test]
    async fn c4d4_evidence_admission_reports_queue_failure() {
        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        let entry = || EvidenceManager::fast_path_entry(LogType::TicketConsumed, &wire_info(), None).unwrap();
        manager.send_entry_checked(entry()).await.unwrap();
        let queued = rx.recv().await.unwrap();
        assert_eq!(queued.epoch, 15);
        drop(rx);
        assert!(manager.send_entry_checked(entry()).await.is_err());
        if let EvidenceBackend::Isolated(root) = &manager.backend {
            root.lock().unwrap().take();
        }
        assert!(manager.send_entry_checked(entry()).await.is_err());
    }
}

#[cfg(test)]
mod c5c3_resolved_evidence_tests {
    use super::*;
    use crate::netlink::TealReq;
    use crate::types::{CacheQueueOutcome, QueueAdmission, ResolvedAuditPolicy,
        ResolvedDecisionKind, ResponseQueueOutcome};

    #[tokio::test]
    async fn c5c3_evidence_preserves_response_and_reports_admission_failure() {
        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        let at = chrono::DateTime::from_timestamp(1_765_000_000, 123).unwrap();
        let req = Request::from_teal_req(TealReq {
            trans_id: 42, uid: 1001, action: "READ".into(), ..Default::default()
        }, false);
        let policy = ResolvedAuditPolicy::capture(37, None, at);
        let pending = PendingEntry::from_resolved_audit(&req, policy, Effect::Allow);
        let response = ResolvedResponse {
            policy_decision: ResolvedDecisionKind::Allow, approval_ticket_id: None,
            primary: ResponseQueueOutcome::ApproveFailed, mpa_epoch_rejected: false,
            fallback_deny: Some(QueueAdmission::Failed), cache: CacheQueueOutcome::NotQueued,
        };
        manager.enqueue_resolved_slow_path(LogType::ResponseError, Effect::Allow,
            None, &pending, response.clone(), None).await.unwrap();
        let entry = rx.recv().await.unwrap();
        assert_eq!(entry.ts, at);
        assert_eq!(entry.epoch, 37);
        assert_eq!(entry.transaction_id, Some(42));
        assert!(collect_ai_event(&entry).is_none());
        let mut json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["type"], "RESPONSE_ERROR");
        assert_eq!(json["policy_eval"]["decision"], "allow");
        assert_eq!(json["policy_eval"]["response"]["primary"], "approve_failed");
        assert_eq!(json["policy_eval"]["response"]["fallback_deny"], "failed");
        assert!(json["policy_eval"].get("issued_ticket").is_none());
        let restored: AuditLogEntry = serde_json::from_value(json.clone()).unwrap();
        let AuthInfo::SlowPath { policy_eval, .. } = restored.auth_info else { panic!("expected Slow Path") };
        assert_eq!(policy_eval.response, Some(response.clone()));
        assert!(policy_eval.rim_policy.is_none());
        assert!(json["policy_eval"].get("rim_policy").is_none());
        // Old logs have no response field, and must remain readable.
        json["policy_eval"].as_object_mut().unwrap().remove("response");
        json["type"] = serde_json::json!("ACCESS_ALLOWED");
        let legacy: AuditLogEntry = serde_json::from_value(json).unwrap();
        let AuthInfo::SlowPath { policy_eval, .. } = legacy.auth_info else { panic!("expected Slow Path") };
        assert!(policy_eval.response.is_none());
        drop(rx);
        assert!(manager.enqueue_resolved_slow_path(LogType::ResponseError, Effect::Allow,
            None, &pending, response, None).await.is_err());
    }
}

#[cfg(test)]
mod c5c4_mpa_requirement_tests {
    use super::*;
    use crate::netlink::TealReq;
    use crate::types::{
        CacheQueueOutcome, ResolvedAuditPolicy, ResolvedDecisionKind, ResponseQueueOutcome,
    };
    use std::collections::HashSet;
    use teal_policy_engine::ir::{
        ActionMatcher, AuditCfg, CompiledPreApproval, CompiledRule, MpaMatcher,
        SubjectMatcher, TicketProfile,
    };
    use teal_policy_engine::types::{AuditLevel, RuleType};

    fn mpa_rule() -> CompiledRule {
        CompiledRule {
            id: "same-id".into(),
            source_file: None,
            description: None,
            rule_type: RuleType::Standard,
            effect: Effect::NeedApproval,
            max_uses: 100,
            subject: SubjectMatcher {
                uid: Some(1001),
                required_roles: HashSet::new(),
                origin_program: None,
                origin_script: None,
                origin_applet: None,
                login_context: None,
            },
            time_constraints: Vec::new(),
            object: None,
            action_match: ActionMatcher::Any,
            mpa: Some(MpaMatcher {
                threshold: 1,
                approver_roles: HashSet::from(["security_officer".into()]),
            }),
            audit: AuditCfg::default(),
            pre_approval: CompiledPreApproval { enabled: true, ttl_sec: 120 },
            audit_level: AuditLevel::Standard,
            out_reason: String::new(),
            ticket_profile: TicketProfile::default(),
        }
    }

    fn request(is_audit: bool) -> Request {
        Request::from_teal_req(TealReq {
            trans_id: 42,
            uid: 1001,
            action: "READ".into(),
            target: "/opt/teal-test/dummy".into(),
            ..Default::default()
        }, is_audit)
    }

    fn check_requirements(entry: &AuditLogEntry, threshold: u32, roles: HashSet<String>) {
        let json = serde_json::to_value(entry).unwrap();
        assert_eq!(json["policy_eval"]["mpa_level_required"], threshold);
        assert_eq!(json["mpa_proof"]["threshold"], threshold);
        let recorded: HashSet<String> =
            serde_json::from_value(json["mpa_proof"]["required_roles"].clone()).unwrap();
        assert_eq!(recorded, roles);
        assert_eq!(json["mpa_proof"]["approvals"], serde_json::json!({}));
        assert!(json["mpa_proof"]["aggregated_signature"].is_null());
        let restored: AuditLogEntry = serde_json::from_value(json).unwrap();
        let AuthInfo::SlowPath { policy_eval, mpa_proof } = restored.auth_info
            else { panic!("expected Slow Path") };
        assert_eq!(policy_eval.mpa_level_required, threshold);
        assert_eq!(mpa_proof.threshold, threshold);
        assert_eq!(mpa_proof.required_roles, roles);
    }

    #[tokio::test]
    async fn c5c4_mpa_resolved_json_preserves_old_requirements_and_grant_reference() {
        let at = chrono::DateTime::from_timestamp(1_765_000_000, 123).unwrap();
        let mut rule = mpa_rule();
        let original = ResolvedAuditPolicy::capture(20, Some(&rule), at);
        // Replace the same ID with a different threshold and roles, then
        // remove the MPA requirements entirely as in the live C5c4 test.
        rule.mpa = Some(MpaMatcher {
            threshold: 2,
            approver_roles: HashSet::from(["replacement".into()]),
        });
        let changed = ResolvedAuditPolicy::capture(21, Some(&rule), at);
        rule.effect = Effect::Allow;
        rule.mpa = None;
        let removed = ResolvedAuditPolicy::capture(22, Some(&rule), at);
        drop(rule);

        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        for (policy, epoch, kind, primary, log, threshold, roles, grant) in [
            (original.clone(), 20, ResolvedDecisionKind::NeedApproval, ResponseQueueOutcome::DenyQueued,
             LogType::AccessDenied, 1, HashSet::from(["security_officer".into()]), None),
            (original, 20, ResolvedDecisionKind::Approved, ResponseQueueOutcome::ApproveQueued,
             LogType::AccessAllowed, 1, HashSet::from(["security_officer".into()]), Some("T-000000001")),
            (changed, 21, ResolvedDecisionKind::NeedApproval, ResponseQueueOutcome::DenyQueued,
             LogType::AccessDenied, 2, HashSet::from(["replacement".into()]), None),
            (removed, 22, ResolvedDecisionKind::Allow, ResponseQueueOutcome::ApproveQueued,
             LogType::AccessAllowed, 0, HashSet::new(), None),
        ] {
            let effect = kind.effect();
            let pending = PendingEntry::from_resolved_audit(&request(false), policy, effect);
            let response = ResolvedResponse {
                policy_decision: kind,
                approval_ticket_id: grant.map(str::to_owned),
                primary,
                mpa_epoch_rejected: false,
                fallback_deny: None,
                cache: CacheQueueOutcome::NotRequested,
            };
            manager.enqueue_resolved_slow_path(log, effect, None, &pending, response.clone(), None)
                .await.unwrap();
            let entry = rx.recv().await.unwrap();
            assert_eq!(entry.epoch, epoch);
            assert_eq!(entry.ts, at);
            assert_eq!(entry.transaction_id, Some(42));
            check_requirements(&entry, threshold, roles);
            let AuthInfo::SlowPath { policy_eval, .. } = entry.auth_info
                else { panic!("expected Slow Path") };
            assert_eq!(policy_eval.response, Some(response));
            assert!(policy_eval.issued_ticket.is_none());
        }
    }

    #[test]
    fn c5c4_mpa_audit_mode_and_unmatched_requirements() {
        let at = chrono::DateTime::from_timestamp(1_765_000_000, 123).unwrap();
        let rule = mpa_rule();
        let original = ResolvedAuditPolicy::capture(20, Some(&rule), at);
        drop(rule);
        let unmatched = ResolvedAuditPolicy::capture(22, None, at);
        for (policy, effect, threshold, roles) in [
            (original, Effect::NeedApproval, 1, HashSet::from(["security_officer".into()])),
            (unmatched, Effect::Deny, 0, HashSet::new()),
        ] {
            let pending = PendingEntry::from_resolved_audit(&request(true), policy, effect);
            let entry = EvidenceManager::slow_path_entry(
                LogType::AccessAllowed, effect, false, "0", &pending,
            );
            check_requirements(&entry, threshold, roles);
        }
    }
}

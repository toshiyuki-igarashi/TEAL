// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
use tokio::fs::File;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use once_cell::sync::Lazy;

use blst::min_pk::{AggregateSignature, Signature};
use chrono::{DateTime, Utc};
use hex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use teal_policy_engine::ir::{CompiledRule, RegisteredSession};
use teal_policy_engine::types::{Effect, RuleType};
use teal_policy_engine::util::normalize_opt_field;

use crate::bundle::policy_snapshot;
use crate::common::find_rule;
use crate::netlink::TealReq;
use crate::state::app_state;
use crate::ticket::{audit_metadata_from_entry, is_ticketable};

// ==============================================================
// 1. ロックフリーなチケットIDジェネレーター（アトミック操作）
// ==============================================================
static TICKET_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
pub fn next_audit_ticket_id() -> String {
    // 順番待ちせず、ナノ秒で一意の番号を取得
    let seq = TICKET_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("T-{:09}", seq)
}

// ==============================================================
// 2. 監査専用のTicket相関台帳（認可には使用しない）
// ==============================================================
pub type TicketAuditKey = (u32, String);

pub fn ticket_audit_key(epoch: u32, ticket_id: &str) -> TicketAuditKey {
    (epoch, ticket_id.to_owned())
}

pub(crate) type TicketAuditStore = DashMap<TicketAuditKey, TicketAuditRecord>;

pub(crate) static TICKET_AUDIT_RECORDS: Lazy<TicketAuditStore> = Lazy::new(DashMap::new);

// Initial lab defaults, to be tuned from workload measurements. This bounds
// record count, not the exact byte size of variable-length audit metadata.
pub(crate) const TICKET_AUDIT_MAX_RECORDS: usize = 65_536;
pub(crate) const TICKET_AUDIT_GRACE: Duration = Duration::from_secs(120);
pub(crate) const TICKET_AUDIT_SWEEP_INTERVAL: Duration = Duration::from_secs(10);
// A queue admission that never reached preparation cannot have been sent.
// Reclaim it even if the TX receiver closed/died after publication.
pub(crate) const TICKET_AUDIT_QUEUE_TIMEOUT: Duration = Duration::from_secs(300);
static TICKET_AUDIT_CAPACITY_SKIPS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn count_ticket_audit_capacity_skip() {
    TICKET_AUDIT_CAPACITY_SKIPS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn ticket_audit_capacity_skips() -> u64 {
    TICKET_AUDIT_CAPACITY_SKIPS.load(Ordering::Relaxed)
}

// INFO delivery/processing counters are diagnostic, not proof of complete
// kernel delivery. Metadata misses count accepted observations, not lost INFO.
pub(crate) static INFO_PARSE_FAILED: AtomicU64 = AtomicU64::new(0);
pub(crate) static INFO_AUDIT_QUEUE_FAILED: AtomicU64 = AtomicU64::new(0);
pub(crate) static TICKET_INFO_METADATA_MISSING: AtomicU64 = AtomicU64::new(0);
pub(crate) static INFO_PROCESS_FAILED: AtomicU64 = AtomicU64::new(0);
pub(crate) static INFO_WRITE_FAILED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TicketAuditSweepStats {
    pub(crate) retired_evicted: usize,
    pub(crate) expiry_unconfirmed_evicted: usize,
    pub(crate) not_sent_evicted: usize,
    pub(crate) queue_timeout_evicted: usize,
}

/// Best-effort audit retention only; neither authorization revocation nor
/// proof of kernel deletion. Sweep under shard locks so a concurrent INFO
/// either copies the metadata or finds it evicted, without a check/remove race.
pub(crate) fn sweep_ticket_audit_records(
    store: &TicketAuditStore,
    now: Instant,
    wall_seconds: Option<u64>,
    grace: Duration,
) -> TicketAuditSweepStats {
    let mut stats = TicketAuditSweepStats::default();
    let elapsed = |since: Instant| {
        now.checked_duration_since(since).is_some_and(|age| age >= grace)
    };
    store.retain(|_, record| {
        if let Some(retired_at) = record.retired_at {
            if elapsed(retired_at) {
                if record.dispatch == TicketAuditDispatch::NotSent {
                    stats.not_sent_evicted += 1;
                } else {
                    stats.retired_evicted += 1;
                }
                return false;
            }
            return true;
        }

        // Preparation and this eviction use the same shard lock. If eviction
        // wins, later TX preparation must fail (missing record); if TX wins,
        // this branch cannot remove a possibly transmitted ticket.
        if record.dispatch == TicketAuditDispatch::Queued
            && now.checked_duration_since(record.queued_at)
                .is_some_and(|age| age >= TICKET_AUDIT_QUEUE_TIMEOUT)
        {
            stats.queue_timeout_evicted += 1;
            return false;
        }

        // Kernel expiry is strictly now > expires_at (not >=).
        // Queued, unlimited or insufficient wall-clock evidence cannot enter
        // the expiry fallback. Recheck every sweep; rollback cancels grace.
        let expired = matches!((record.wire_expires_at, wall_seconds),
            (Some(expiry), Some(wall)) if expiry != u64::MAX && wall > expiry);
        if !expired {
            record.expiry_observed_at = None;
            return true;
        }

        // A wall clock observation is not a terminal INFO. Do not set
        // retired_at or claim the kernel deleted the ticket.
        let observed = *record.expiry_observed_at.get_or_insert(now);
        if elapsed(observed) {
            stats.expiry_unconfirmed_evicted += 1;
            return false;
        }
        true
    });
    stats
}

/// Mark all older generations after a verified epoch commit. The caller
/// holds the ticket transition gate, preventing concurrent old publication.
/// INFO processing may run concurrently and only retires (never reactivates).
pub(crate) fn retire_old_ticket_audit_records(store: &TicketAuditStore, current_epoch: u32) {
    let now = std::time::Instant::now();
    for mut record in store.iter_mut() {
        if record.key().0 < current_epoch {
            record.retire(now);
        }
    }
}

// Preserve the earlier regression assertions that check absence across ALL
// generations. Production INFO lookup always uses an exact generation.
#[cfg(test)]
pub(crate) fn ticket_audit_metadata_contains_id(id: &str) -> bool {
    TICKET_AUDIT_RECORDS.iter().any(|entry| entry.key().1.as_str() == id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DaemonMode {
    Drain = 0,   // 起動時ドレインモード（読み捨て）
    Audit = 1,   // 通常オーディットモード（ログ記録・チケット発行）
    Enforce = 2, // 同期遮断モード
}

impl From<u8> for DaemonMode {
    fn from(val: u8) -> Self {
        match val {
            0 => DaemonMode::Drain,
            1 => DaemonMode::Audit,
            2 => DaemonMode::Enforce,
            _ => DaemonMode::Audit,
        }
    }
}

// グローバルで瞬時に読み取れるアトミック変数
static GLOBAL_DAEMON_MODE: AtomicU8 = AtomicU8::new(DaemonMode::Drain as u8);

pub fn get_daemon_mode() -> DaemonMode {
    DaemonMode::from(GLOBAL_DAEMON_MODE.load(Ordering::Relaxed))
}

pub fn set_daemon_mode(mode: DaemonMode) {
    GLOBAL_DAEMON_MODE.store(mode as u8, Ordering::Relaxed);
}

/// The startup monitor may finish DRAIN, but must not replace an explicitly
/// published runtime mode after a management command.
pub fn finish_startup_drain() -> bool {
    GLOBAL_DAEMON_MODE.compare_exchange(
        DaemonMode::Drain as u8,
        DaemonMode::Audit as u8,
        Ordering::AcqRel,
        Ordering::Acquire,
    ).is_ok()
}

pub fn is_enforce() -> bool {
    get_daemon_mode() == DaemonMode::Enforce
}

pub fn is_drain() -> bool {
    get_daemon_mode() == DaemonMode::Drain
}

#[derive(Debug, Clone)]
pub struct Request {
    pub id: u64,
    pub request_epoch: Option<u32>,
    pub pid: u32,
    pub ppid: u32, // 親プロセスID

    pub session_id: u32,               // POSIX Session ID
    pub audit_session_id: Option<u32>, // Linux Audit Session ID
    pub loginuid: Option<u32>,         // Audit Login UID

    pub uid: u32, // 現在のEUID
    pub gid: u32, // グループID

    pub prog_dev: u64, // 実行バイナリのデバイス番号
    pub prog_ino: u64, // 実行バイナリのinode番号
    pub prog_sha256: Option<String>,
    pub raw_program: String,

    pub raw_action: String,

    pub target_dev: u64, // 操作対象のデバイス番号
    pub target_ino: u64, // 操作対象のinode番号
    pub raw_target: String,

    pub new_target_dev: u64,            // 移動先のデバイス番号
    pub new_target_ino: u64,            // 移動先のinode番号
    pub raw_new_target: Option<String>, // 移動先のパス

    pub script_dev: u64, // スクリプトのデバイス番号
    pub script_ino: u64, // スクリプトのinode番号
    pub raw_script: Option<String>,

    pub raw_applet: Option<String>,

    pub lsm_label_hex: String,     // LSMラベル (Hexエンコード)
    pub args_head: Option<String>, // コマンドライン引数先頭
    pub flag: u32,                 // リクエスト属性フラグ

    pub is_audit: bool,
    pub session_tty: String,
    pub pam_session_verified: Option<bool>,
}

impl Request {
    /// The current snapshot must identify the same READY generation as
    /// kernel admission. Zero and missing epochs cannot authorize a REQ.
    pub(crate) fn matches_request_epoch(&self, snapshot_epoch: u32) -> bool {
        snapshot_epoch != 0 && self.request_epoch == Some(snapshot_epoch)
    }

    /// TealReq から Request 構造体に変換する（共通処理）
    pub fn from_teal_req(nl_req: TealReq, is_audit: bool) -> Self {
        Self {
            id: nl_req.trans_id,
            request_epoch: nl_req.request_epoch,
            pid: nl_req.pid,
            ppid: nl_req.ppid,
            session_id: nl_req.session_id,
            audit_session_id: nl_req.audit_session_id,
            loginuid: nl_req.loginuid,
            uid: nl_req.uid,
            gid: nl_req.gid,
            prog_dev: nl_req.prog_dev as u64,
            prog_ino: nl_req.prog_ino,
            prog_sha256: None,
            raw_program: nl_req.program, // .clone()不要でムーブできるため高速
            raw_action: nl_req.action,
            target_dev: nl_req.target_dev as u64,
            target_ino: nl_req.target_ino,
            raw_target: nl_req.target,
            new_target_dev: nl_req.new_target_dev as u64,
            new_target_ino: nl_req.new_target_ino,
            raw_new_target: normalize_opt_field(&nl_req.new_target),
            script_dev: nl_req.script_dev as u64,
            script_ino: nl_req.script_ino,
            raw_script: normalize_opt_field(&nl_req.script),
            raw_applet: normalize_opt_field(&nl_req.applet),
            lsm_label_hex: nl_req.lsm_label,
            args_head: normalize_opt_field(&nl_req.args_head),
            flag: nl_req.flags,
            is_audit, // 指定したモードをセット
            session_tty: nl_req.session_tty,
            pam_session_verified: None,
        }
    }

    /// Audit レーン用変換ヘルパー
    pub fn from_audit_teal_req(nl_req: TealReq) -> Self {
        Self::from_teal_req(nl_req, true)
    }

    /// Enforce (Decision) レーン用変換ヘルパー
    pub fn from_enforce_teal_req(nl_req: TealReq) -> Self {
        Self::from_teal_req(nl_req, false)
    }
}

#[derive(Debug)]
pub struct AppState {
    pub fast: FastState,
    pub slow: SlowState,
    pub dev: TealDeviceState,
    pub is_flushed: bool,
    /// Process-local, immutable authorization latch; not an exit signal.
    pub(crate) authorized_shutdown: Option<crate::shutdown::AuthorizedShutdown>,
    /// First shutdown selection, serialized with final MPA publication.
    pub(crate) shutdown_selection: Option<crate::shutdown::ShutdownSelection>,
}

impl AppState {
    /// Audit SID と Login UID を台帳に照合する。実行時TTYの評価はポリシー側で行う。
    pub fn check_registered_session(
        &self,
        audit_session_id: Option<u32>,
        loginuid: Option<u32>,
    ) -> Option<RegisteredSession> {
        self.check_registered_session_with_generation(audit_session_id, loginuid)
            .map(|(session, _)| session)
    }

    /// Return the verified session and its daemon-local watch generation together.
    /// The caller holds AppState; no other lock or asynchronous wait is needed.
    pub(crate) fn check_registered_session_with_generation(
        &self,
        audit_session_id: Option<u32>,
        loginuid: Option<u32>,
    ) -> Option<(RegisteredSession, Option<u64>)> {
        // 未設定のAudit情報は認証済みセッションとして扱わない
        let sid = audit_session_id.filter(|&v| v != u32::MAX)?;
        let auid = loginuid.filter(|&v| v != u32::MAX)?;

        // Audit Session IDで検索
        let session = self.slow.active_login_sessions.get(&sid)?;

        // 現在のEUIDではなく、元のLogin UIDを照合する
        if session.uid != auid {
            eprintln!(
                "[SECURITY ALERT] Audit session mismatch: \
                 sid={} loginuid={} registered_uid={}",
                sid, auid, session.uid
            );
            return None;
        }

        let generation = match session.pam_service.as_str() {
            "sshd" | "login" => {
                let watch = self.slow.session_watches.get(sid)?;
                if watch.loginuid != auid {
                    return None;
                }
                watch.lifetime.ensure_alive().ok()?;
                Some(watch.generation)
            }
            // Temporary compatibility until LightDM peer lifetime is validated.
            "lightdm" => None,
            _ => return None,
        };

        Some((session.clone(), generation))
    }
}

#[derive(Debug)]
pub struct FastState {
    pub drafts: HashMap<String, PreApprovalDraft>,
    pub approved: HashMap<String, ApprovedTicket>, // 承認されたticket
}

impl FastState {
    pub fn has_draft_for_rule(&self, rule_id: &str) -> bool {
        // draftsの値（PreApprovalDraft）を走査し、
        // memberのrule_id が rule_id と一致するものが1つでもあれば true を返す
        self.drafts.values().any(|draft| &draft.rule_id == rule_id)
    }

    /// Consume an approval only for the rule and the generation being evaluated.
    /// The caller holds AppState and supplies the current snapshot epoch.
    /// A stale evaluation must not consume a newer approval.
    pub fn take_approved_for_epoch(
        &mut self,
        rule_id: &str,
        evaluation_epoch: u32,
        snapshot_epoch: u32,
    ) -> Option<ApprovedTicket> {
        self.take_approved_for_epoch_matching(rule_id, evaluation_epoch, snapshot_epoch, |_| true)
    }

    /// Additional scope checks must precede removal: an unrelated approval
    /// must remain available to its legitimate request.
    pub(crate) fn take_approved_for_epoch_matching(
        &mut self,
        rule_id: &str,
        evaluation_epoch: u32,
        snapshot_epoch: u32,
        matches_scope: impl Fn(&ApprovedTicket) -> bool,
    ) -> Option<ApprovedTicket> {
        if evaluation_epoch == 0 || evaluation_epoch != snapshot_epoch {
            return None;
        }

        let id = self
            .approved
            .iter()
            .find(|(_, ticket)| ticket.rule_id == rule_id
                && ticket.epoch == evaluation_epoch
                && matches_scope(ticket))
            .map(|(id, _)| id.clone())?;
        self.approved.remove(&id)
    }
}

#[cfg(test)]
mod c2a_approved_epoch_tests {
    use super::*;

    fn state(entries: &[(&str, &str, u32)]) -> FastState {
        FastState {
            drafts: HashMap::new(),
            approved: entries
                .iter()
                .map(|&(id, rule_id, epoch)| {
                    (
                        id.to_owned(),
                        ApprovedTicket {
                            ticket_id: id.to_owned(),
                            rule_id: rule_id.to_owned(),
                            epoch,
                            ..Default::default()
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn current_approval_is_consumed_once() {
        let mut st = state(&[("current", "r", 7)]);
        let ticket = st.take_approved_for_epoch("r", 7, 7).unwrap();
        assert_eq!(ticket.epoch, 7);
        assert_eq!(ticket.ticket_id, "current");
        assert!(st.take_approved_for_epoch("r", 7, 7).is_none());
    }

    #[test]
    fn old_approval_is_not_relabelled() {
        let mut st = state(&[("old", "r", 6)]);
        let before = st.approved.clone();
        assert!(st.take_approved_for_epoch("r", 7, 7).is_none());
        assert_eq!(st.approved, before);
    }

    #[test]
    fn stale_evaluation_does_not_consume_any_approval() {
        let mut st = state(&[("old", "r", 6), ("new", "r", 7)]);
        let before = st.approved.clone();
        assert!(st.take_approved_for_epoch("r", 6, 7).is_none());
        assert_eq!(st.approved, before);
    }

    #[test]
    fn selection_requires_matching_rule_and_epoch() {
        let mut st = state(&[("old", "r", 6), ("other", "s", 7), ("new", "r", 7)]);
        assert_eq!(
            st.take_approved_for_epoch("r", 7, 7).unwrap().ticket_id,
            "new"
        );
        assert!(st.take_approved_for_epoch("r", 7, 7).is_none());
        assert_eq!(st.approved.len(), 2);
        assert!(st.approved.contains_key("old"));
        assert!(st.approved.contains_key("other"));
    }

    #[test]
    fn zero_epoch_is_never_usable() {
        let mut st = state(&[("zero", "r", 0)]);
        let before = st.approved.clone();
        assert!(st.take_approved_for_epoch("r", 0, 0).is_none());
        assert!(st.take_approved_for_epoch("r", 7, 7).is_none());
        assert_eq!(st.approved, before);
    }
}

// 1. ライフサイクル操作の種類を定義する Enum を新設
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MgmtCtlKind {
    Start,
    Stop,
    Shutdown,
    PolicyUpdate,
    Flush,
}

impl MgmtCtlKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            MgmtCtlKind::Start => "START",
            MgmtCtlKind::Stop => "STOP",
            MgmtCtlKind::Shutdown => "SHUTDOWN",
            MgmtCtlKind::PolicyUpdate => "POLICY_UPDATE",
            MgmtCtlKind::Flush => "FLUSH",
        }
    }
}

// 2. 構造体を統合し、先ほどの Enum を持たせる
#[derive(Debug, Clone)]
pub struct MgmtPendingCtl {
    pub kind: MgmtCtlKind, // 何のコマンドに対する承認待ちかを識別
    pub initiator_uid: u32,
    pub initiator_user: String,
    pub audit_id: String,    // 監査用ID (UUID v7推奨)
    pub target_hash: String, // update-policy用
    pub epoch: u32,
    pub mpa_state: MpaState, // MPAの承認状態
    pub timeout_minutes: u32,
    /// Monotonic expiry for SHUTDOWN only; never serialized or renewed.
    pub shutdown_deadline: Option<Instant>,
}

// 3. SlowState は、この単一の Option を持つように変更
#[derive(Debug)]
pub struct SlowState {
    pub pending_requests: HashMap<u64, PendingEntry>,
    pub registered_keys: HashMap<u32, String>, // uid -> hex public key

    pub pending_ctl: Option<MgmtPendingCtl>,

    // PAMから通知されたアクティブなログインセッション
    pub active_login_sessions: HashMap<u32, RegisteredSession>,
    pub(crate) session_watches: SessionWatchRegistry,
}

// Session watches are daemon-local and independent of the policy epoch.
// The caller will serialize registry and session mutations with AppState.
const MAX_SESSION_WATCHES: usize = 65_536;
const RESERVED_SESSION_FDS: usize = 512;

#[derive(Debug)]
pub(crate) struct SessionWatch {
    pub(crate) generation: u64,
    pub(crate) peer_pid: i32,
    pub(crate) loginuid: u32,
    pub(crate) lifetime: std::sync::Arc<crate::peer_identity::PeerLifetime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionWatchError {
    InvalidIdentity,
    DuplicateSid,
    CapacityExceeded,
    GenerationExhausted,
    PeerUnavailable,
}

#[derive(Debug)]
pub(crate) struct SessionWatchRegistry {
    watches: HashMap<u32, SessionWatch>,
    capacity: usize,
    last_generation: u64,
}

impl SessionWatchRegistry {
    fn capacity_for_limit(soft_limit: libc::rlim_t) -> usize {
        let limit = usize::try_from(soft_limit).unwrap_or(usize::MAX);
        limit
            .saturating_sub(RESERVED_SESSION_FDS)
            .min(MAX_SESSION_WATCHES)
    }

    pub(crate) fn from_process_limit() -> std::io::Result<Self> {
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: getrlimit initializes the output on success.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let limit = unsafe { limit.assume_init() };
        Ok(Self::new(Self::capacity_for_limit(limit.rlim_cur)))
    }

    fn new(capacity: usize) -> Self {
        Self {
            watches: HashMap::new(),
            capacity: capacity.min(MAX_SESSION_WATCHES),
            last_generation: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_capacity(capacity: usize) -> Self {
        Self::new(capacity)
    }

    pub(crate) fn get(&self, sid: u32) -> Option<&SessionWatch> {
        self.watches.get(&sid)
    }

    // The handle must originate from the authenticated LOGIN peer. This
    // registry is not an authentication mechanism and does not publish a session.
    pub(crate) fn insert(
        &mut self,
        sid: u32,
        loginuid: u32,
        peer_pid: i32,
        lifetime: std::sync::Arc<crate::peer_identity::PeerLifetime>,
    ) -> Result<u64, SessionWatchError> {
        if sid == u32::MAX || loginuid == u32::MAX || peer_pid <= 0 {
            return Err(SessionWatchError::InvalidIdentity);
        }
        if self.watches.contains_key(&sid) {
            return Err(SessionWatchError::DuplicateSid);
        }
        if self.watches.len() >= self.capacity {
            return Err(SessionWatchError::CapacityExceeded);
        }
        let generation = self
            .last_generation
            .checked_add(1)
            .ok_or(SessionWatchError::GenerationExhausted)?;
        lifetime
            .ensure_alive()
            .map_err(|_| SessionWatchError::PeerUnavailable)?;
        self.watches.insert(
            sid,
            SessionWatch {
                generation,
                peer_pid,
                loginuid,
                lifetime,
            },
        );
        self.last_generation = generation;
        Ok(generation)
    }

    /// Process shutdown only, after all session readers and PAM ingress
    /// have drained. Drop registry-owned pidfds without resetting generation.
    pub(crate) fn clear_for_shutdown(&mut self) -> usize {
        let count = self.watches.len();
        self.watches.clear();
        count
    }

    // A delayed exit notification must never remove a replacement watch.
    pub(crate) fn remove_if_matches(
        &mut self,
        sid: u32,
        loginuid: u32,
        generation: u64,
    ) -> Option<SessionWatch> {
        let watch = self.watches.get(&sid)?;
        if watch.loginuid != loginuid || watch.generation != generation {
            return None;
        }
        self.watches.remove(&sid)
    }
}

#[cfg(test)]
mod session_watch_registry_tests {
    use super::*;
    use crate::peer_identity::{PeerLifetime, PeerProcess};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    fn lifetime() -> Arc<PeerLifetime> {
        let (a, _b) = UnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        Arc::new(peer.lifetime_handle().unwrap())
    }

    #[test]
    fn capacity_reserves_fds_and_caps_unlimited() {
        for (limit, expected) in [
            (0, 0),
            (511, 0),
            (512, 0),
            (513, 1),
            (1024, 512),
            (4096, 3584),
            (131072, 65536),
            (libc::RLIM_INFINITY, 65536),
        ] {
            assert_eq!(SessionWatchRegistry::capacity_for_limit(limit), expected);
        }
        let registry = SessionWatchRegistry::from_process_limit().unwrap();
        assert!(registry.capacity <= MAX_SESSION_WATCHES);
    }

    #[tokio::test]
    async fn insert_and_conditional_remove() {
        let mut registry = SessionWatchRegistry::new(2);
        let handle = lifetime();
        let generation = registry.insert(10, 1001, 42, handle.clone()).unwrap();
        assert_eq!(generation, 1);
        let watch = registry.get(10).unwrap();
        assert_eq!(
            (watch.generation, watch.loginuid, watch.peer_pid),
            (1, 1001, 42)
        );
        assert!(Arc::ptr_eq(&watch.lifetime, &handle));
        assert!(registry.remove_if_matches(10, 1000, generation).is_none());
        assert!(registry
            .remove_if_matches(10, 1001, generation + 1)
            .is_none());
        assert!(registry.remove_if_matches(11, 1001, generation).is_none());
        assert!(registry.get(10).is_some());
        let removed = registry.remove_if_matches(10, 1001, generation).unwrap();
        assert!(registry.get(10).is_none());
        assert!(registry.remove_if_matches(10, 1001, generation).is_none());
        drop(removed);
        assert_eq!(Arc::strong_count(&handle), 1);
    }

    #[tokio::test]
    async fn duplicate_and_capacity_fail_without_mutation() {
        let mut registry = SessionWatchRegistry::new(1);
        let handle = lifetime();
        assert_eq!(registry.insert(10, 1001, 42, handle.clone()), Ok(1));
        assert_eq!(
            registry.insert(10, 1000, 43, handle.clone()),
            Err(SessionWatchError::DuplicateSid)
        );
        assert_eq!(
            registry.insert(11, 1001, 42, handle.clone()),
            Err(SessionWatchError::CapacityExceeded)
        );
        assert_eq!(registry.last_generation, 1);
        assert_eq!(registry.watches.len(), 1);
        assert_eq!(registry.get(10).unwrap().loginuid, 1001);
        assert_eq!(Arc::strong_count(&handle), 2);
        drop(registry.remove_if_matches(10, 1001, 1));
        assert_eq!(registry.insert(11, 1001, 42, handle), Ok(2));
    }

    #[tokio::test]
    async fn stale_generation_cannot_remove_replacement() {
        let mut registry = SessionWatchRegistry::new(1);
        let handle = lifetime();
        let old = registry.insert(10, 1001, 42, handle.clone()).unwrap();
        drop(registry.remove_if_matches(10, 1001, old));
        let new = registry.insert(10, 1001, 42, handle).unwrap();
        assert!(new > old);
        assert!(registry.remove_if_matches(10, 1001, old).is_none());
        assert_eq!(registry.get(10).unwrap().generation, new);
    }

    #[tokio::test]
    async fn invalid_identity_and_zero_capacity() {
        let handle = lifetime();
        let mut registry = SessionWatchRegistry::new(1);
        for (sid, uid, pid) in [
            (u32::MAX, 1001, 42),
            (10, u32::MAX, 42),
            (10, 1001, 0),
            (10, 1001, -1),
        ] {
            assert_eq!(
                registry.insert(sid, uid, pid, handle.clone()),
                Err(SessionWatchError::InvalidIdentity)
            );
        }
        assert_eq!(registry.last_generation, 0);
        assert!(registry.watches.is_empty());
        let mut zero = SessionWatchRegistry::new(0);
        assert_eq!(
            zero.insert(10, 1001, 42, handle.clone()),
            Err(SessionWatchError::CapacityExceeded)
        );
        assert_eq!(Arc::strong_count(&handle), 1);
    }

    #[tokio::test]
    async fn generation_exhaustion_does_not_wrap() {
        let mut registry = SessionWatchRegistry::new(2);
        let handle = lifetime();
        registry.last_generation = u64::MAX - 1;
        assert_eq!(registry.insert(10, 1001, 42, handle.clone()), Ok(u64::MAX));
        assert_eq!(
            registry.insert(11, 1001, 42, handle.clone()),
            Err(SessionWatchError::GenerationExhausted)
        );
        drop(registry.remove_if_matches(10, 1001, u64::MAX));
        assert_eq!(
            registry.insert(10, 1001, 42, handle.clone()),
            Err(SessionWatchError::GenerationExhausted)
        );
        assert_eq!(registry.last_generation, u64::MAX);
        assert!(registry.watches.is_empty());
        assert_eq!(Arc::strong_count(&handle), 1);
    }

    #[tokio::test]
    async fn dropping_registry_releases_handle_ownership() {
        let mut registry = SessionWatchRegistry::new(1);
        let handle = lifetime();
        let weak = Arc::downgrade(&handle);
        registry.insert(10, 1001, 42, handle).unwrap();
        assert!(weak.upgrade().is_some());
        drop(registry);
        assert!(weak.upgrade().is_none());
    }
}

#[derive(Debug)]
pub struct TealDeviceState {
    pub dev_teal_path: String,
    pub device_file: Option<File>,
}

#[derive(Debug, Clone)]
pub struct PreApprovalDraft {
    pub draft_id: String,
    pub epoch: u32, // 判定に適用されたポリシーのepoch

    /// 監査用ID (UUID v7推奨)。ログやSIEMでの検索キー。
    pub audit_id: String,
    // 監査・説明用
    pub rule_id: String,

    // Strict Context Binding（確定済み）
    pub uid: u32,
    pub origin_program_id: EntityId,
    pub origin_script_id: Option<EntityId>,
    pub origin_applet: Option<String>,

    // --- Source (移動元) ---
    pub object_id: EntityId,

    // --- Destination (移動先: RENAME時のみ使用) ---
    // 承認プロセスで「どこに移動させるか」を確定させるために必要
    pub new_object_id: Option<EntityId>,

    pub op_mask: u32,

    // --- MPA Control (承認状態) ---
    pub mpa_state: MpaState,

    // Ticket 属性
    pub ttl_sec: u64,
    pub max_uses: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovedTicket {
    pub ticket_id: String,
    pub epoch: u32, // 判定に適用されたポリシーのepoch

    // 監査・説明用
    pub rule_id: String,
    pub origin_program: String,
    pub origin_script: Option<String>,
    pub object: String,
    pub new_object: Option<String>,

    // Strict Context Binding（確定済み）
    pub uid: u32,
    pub origin_program_id: EntityId,
    pub origin_program_sha256: Option<String>,
    pub origin_script_id: Option<EntityId>,
    pub origin_applet: Option<String>,
    pub object_id: EntityId,
    pub new_object_id: Option<EntityId>,
    pub op_mask: u32,

    // Ticket 属性
    pub ttl_sec: u64,
    pub max_uses: u32,
}

/// Read-only correlation context for kernel Ticket INFO. This is not an
/// authorization grant and cannot be placed in FastState::approved.
/// UID and Rule ID describe issuance; INFO remains the source of event UID,
/// epoch, timestamp, use count and object identity. No expiry/use budget or
/// program/source inode binding for authorization is copied here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TicketAuditMetadata {
    pub ticket_id: String,
    pub epoch: u32,
    pub rule_id: String,
    pub uid: u32,
    pub origin_program: String,
    pub origin_program_sha256: Option<String>,
    pub origin_script: Option<String>,
    pub origin_applet: Option<String>,
    pub object: String,
    pub new_object: Option<String>,
    pub new_object_id: Option<EntityId>,
    pub op_mask: u32,
}

/// TX observation is independent of retirement and authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TicketAuditDispatch {
    Queued,
    Prepared,
    SentUnconfirmed,
    SendOutcomeUnknown,
    Observed,
    NotSent,
}

/// Audit-only lifecycle state. Retirement does not confer or revoke
/// authorization; kernel epoch checks and AppState do that independently.
/// A retired record remains correlatable until a future retention sweep.
#[derive(Debug)]
pub(crate) struct TicketAuditRecord {
    pub(crate) metadata: TicketAuditMetadata,
    pub(crate) dispatch: TicketAuditDispatch,
    pub(crate) queued_at: Instant,
    /// Exact Unix-second ExpiresAt prepared for the kernel at TX time.
    /// None means no dispatch deadline prepared; Some(u64::MAX) is unlimited.
    /// This is NOT evidence that the socket send or kernel install succeeded.
    pub(crate) wire_expires_at: Option<u64>,
    /// First monotonic observation of wall-clock expiry without terminal INFO.
    /// Reset if a later sweep observes that expiry no longer holds.
    pub(crate) expiry_observed_at: Option<Instant>,
    /// Monotonic retirement time, independent of the kernel's wall clock.
    pub(crate) retired_at: Option<std::time::Instant>,
}

impl TicketAuditRecord {
    pub(crate) fn new(metadata: TicketAuditMetadata) -> Self {
        Self {
            metadata, dispatch: TicketAuditDispatch::Queued, queued_at: Instant::now(),
            wire_expires_at: None, expiry_observed_at: None, retired_at: None,
        }
    }

    pub(crate) fn mark_not_sent(&mut self, now: Instant) {
        // Only a definitely unprepared request can be classified as unsent.
        if self.dispatch == TicketAuditDispatch::Queued {
            self.dispatch = TicketAuditDispatch::NotSent;
            self.retire(now);
        }
    }

    pub(crate) fn mark_send_result(&mut self, sent: bool) {
        // INFO may beat the completion of socket.send(). Never downgrade it.
        if self.dispatch == TicketAuditDispatch::Prepared {
            self.dispatch = if sent {
                TicketAuditDispatch::SentUnconfirmed
            } else {
                TicketAuditDispatch::SendOutcomeUnknown
            };
        }
    }

    pub(crate) fn observe_info(&mut self, terminal: bool, now: Instant) {
        self.dispatch = TicketAuditDispatch::Observed;
        if terminal {
            self.retire(now);
        }
    }

    pub(crate) fn retire(&mut self, now: std::time::Instant) {
        // First retirement wins. Late or duplicate INFO must not renew grace.
        self.retired_at.get_or_insert(now);
        self.expiry_observed_at = None;
    }
}

impl From<&ApprovedTicket> for TicketAuditMetadata {
    fn from(ticket: &ApprovedTicket) -> Self {
        Self {
            ticket_id: ticket.ticket_id.clone(),
            epoch: ticket.epoch,
            rule_id: ticket.rule_id.clone(),
            uid: ticket.uid,
            origin_program: ticket.origin_program.clone(),
            origin_program_sha256: ticket.origin_program_sha256.clone(),
            origin_script: ticket.origin_script.clone(),
            origin_applet: ticket.origin_applet.clone(),
            object: ticket.object.clone(),
            new_object: ticket.new_object.clone(),
            new_object_id: ticket.new_object_id,
            op_mask: ticket.op_mask,
        }
    }
}

impl TicketAuditMetadata {
    pub fn from_result_with_req(
        result: &PolicyResult,
        ticket: &TicketPayload,
        req: &Request,
    ) -> Option<Self> {
        // Metadata must describe the original evaluation, not a relabelled payload.
        if !ticket.is_cacheable_for_epoch(result.current_epoch) {
            return None;
        }
        result.rule_id.as_deref()?;
        let snapshot = policy_snapshot();
        Self::from_result_in_snapshot(result, ticket, req, &snapshot)
    }

    /// The snapshot is used only to verify rule membership and generation.
    /// Paths and subject attributes describe the REQ, not policy matchers.
    pub(crate) fn from_result_in_snapshot(
        result: &PolicyResult,
        ticket: &TicketPayload,
        req: &Request,
        snapshot: &crate::bundle::PolicySnapshot,
    ) -> Option<Self> {
        if !ticket.is_cacheable_for_epoch(result.current_epoch)
            || snapshot.epoch != ticket.epoch
        {
            return None;
        }
        let rule_id = result.rule_id.as_deref()?;
        if !snapshot.bundle.policy.rules.iter().any(|rule| rule.id == rule_id) {
            return None;
        }

        Some(Self {
            ticket_id: ticket.ticket_id.clone(),
            epoch: ticket.epoch,
            rule_id: rule_id.to_owned(),
            origin_program: req.raw_program.clone(),
            origin_script: req.raw_script.clone(),
            object: req.raw_target.clone(),
            new_object: req.raw_new_target.clone(),
            uid: ticket.uid,
            origin_program_sha256: req.prog_sha256.clone(),
            origin_applet: req.raw_applet.clone(),
            new_object_id: if ticket.new_target_dev != 0 || ticket.new_target_ino != 0 {
                Some(EntityId::new((
                    ticket.new_target_dev,
                    ticket.new_target_ino,
                )))
            } else {
                None
            },
            op_mask: ticket.op,
        })
    }
}

impl ApprovedTicket {
    pub fn from_draft(draft: &PreApprovalDraft) -> Option<Self> {
        if draft.epoch == 0 {
            return None;
        }
        let (Some(rule), rule_epoch) = find_rule(Some(&draft.rule_id)).ok()? else {
            return None;
        };

        if rule_epoch != draft.epoch {
            return None;
        }

        let origin_program = rule
            .subject
            .origin_program
            .as_ref()
            .map(|p| p.to_string())
            .unwrap_or_else(|| "ANY".to_string());

        let origin_script = rule.subject.origin_script.as_ref().map(|p| p.to_string());

        let object = rule
            .object
            .as_ref()
            .and_then(|obj| obj.path.as_ref())
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());

        let new_object = rule
            .object
            .as_ref()
            .and_then(|obj| obj.new_path.as_ref())
            .map(|p| p.to_string());

        Some(ApprovedTicket {
            ticket_id: draft.draft_id.clone(),
            epoch: draft.epoch,
            rule_id: rule.id,
            origin_program,
            origin_program_sha256: None,
            origin_script,
            object,
            new_object,

            uid: draft.uid,
            origin_program_id: draft.origin_program_id,
            origin_script_id: draft.origin_script_id,
            origin_applet: draft.origin_applet.clone(),
            object_id: draft.object_id,
            new_object_id: draft.new_object_id,
            op_mask: draft.op_mask,

            ttl_sec: rule.pre_approval.ttl_sec,
            max_uses: rule.max_uses,
        })
    }

    pub async fn from_entry(entry: &PendingEntry) -> Option<Self> {
        let rule_id = entry.rule_id.clone().unwrap_or_default();

        let origin_program_id = EntityId::new((entry.subject.prog_dev, entry.subject.prog_ino));
        let object_id = EntityId::new((entry.object.device_id, entry.object.inode));

        // new_object_id の構築
        let new_object_id =
            if let (Some(dev), Some(ino)) = (entry.object.new_device_id, entry.object.new_inode) {
                Some(EntityId::new((dev, ino)))
            } else {
                None
            };

        let origin_script_id = if entry.subject.script_dev != 0 || entry.subject.script_ino != 0 {
            Some(EntityId::new((
                entry.subject.script_dev,
                entry.subject.script_ino,
            )))
        } else {
            None
        };

        Some(ApprovedTicket {
            ticket_id: next_audit_ticket_id(),
            epoch: entry.policy_epoch,
            rule_id,

            origin_program: entry.subject.program_path.clone(),
            origin_program_sha256: None,
            origin_script: entry.subject.script_path.clone(),
            object: entry.object.path.clone(),
            new_object: entry.object.new_path.clone(),

            uid: entry.subject.uid,
            origin_program_id,
            origin_script_id,
            origin_applet: entry.subject.applet_name.clone(),

            object_id,
            new_object_id,
            op_mask: entry.op,

            ttl_sec: entry.ttl_seconds,
            max_uses: entry.max_uses,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct EntityId {
    pub dev: u64,
    pub ino: u64,
}
impl EntityId {
    pub const fn new(ids: (u64, u64)) -> Self {
        let (dev, ino) = ids;
        Self { dev, ino }
    }
}
impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.dev, self.ino)
    }
}

#[inline]
pub fn to_kernel_dev(u_dev: u64) -> u32 {
    let major = ((u_dev >> 8) & 0xfff) as u32;
    let minor = ((u_dev & 0xff) | ((u_dev >> 12) & 0xfff00)) as u32;
    (major << 20) | minor
}

#[derive(Debug, Clone)]
pub struct PendingEntry {
    // --- 1. Identity & Traceability (Section 6.1) ---
    /// 監査用ID (UUID v7推奨)。ログやSIEMでの検索キー。
    pub audit_id: String,
    /// カーネル応答用ID (u64)。Kernel起源の拒否監査との相関にも使用する。
    pub transport_id: u64,
    /// Audit-only REQ: decision completion time; Control Lane: entry creation time.
    pub timestamp: DateTime<Utc>,

    // --- 2. Subject Context (誰が) ---
    pub subject: SubjectContext,

    // --- 3. Object Context (何を) ---
    pub object: ObjectContext,

    // --- 4. Action (どうする) ---
    /// 操作種別 (open, exec, unlink, etc.)
    pub op: u32, // または enum Action

    // --- 5. Policy & Decision (なぜ/結果) ---
    /// マッチしたルールID
    pub rule_id: Option<String>,
    /// ルールの説明
    pub reason: String,
    /// ポリシー世代番号 (Section 4.6 Epoch管理)
    pub policy_epoch: u32,
    /// キャッシュ有効期間 (0ならAuditのみ)
    pub ttl_seconds: u64,
    /// キャッシュ有効回数
    pub max_uses: u32,

    // --- 6. MPA Control (承認状態) ---
    pub mpa_state: MpaState,
}

pub fn str_to_mask(action: &str) -> u32 {
    match action.trim() {
        "READ" => 1,
        "WRITE" => 2,
        "EXECUTE" => 4,
        "DELETE" => 8,
        "UNLINK" => 16,
        "RENAME" => 32,
        "CHMOD" => 64,
        "CHOWN" => 128,
        "CONNECT" => 256,
        "UNKNOWN" => 512,
        _ => 512,
    }
}

/// Immutable, audit-only information captured at decision completion.
/// It is not a policy snapshot or a source of authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAuditPolicy {
    epoch: u32,
    decided_at: DateTime<Utc>,
    rule: Option<ResolvedAuditRule>,
    rim_policy: Option<crate::evidence::schema::RimPolicyEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedAuditRule {
    id: String,
    ttl_seconds: u64,
    max_uses: u32,
    // Requirements of the evaluated rule, not proof of a granted approval.
    mpa_threshold: u32,
    mpa_required_roles: HashSet<String>,
}

impl ResolvedAuditPolicy {
    /// Attach audit-only metadata to the dedicated evaluated request.
    pub(crate) fn with_rim_policy(
        mut self, rim: crate::evidence::schema::RimPolicyEvidence,
    ) -> Self {
        self.rim_policy = Some(rim);
        self
    }

    pub(crate) fn rim_policy(&self) -> Option<&crate::evidence::schema::RimPolicyEvidence> {
        self.rim_policy.as_ref()
    }

    /// Lab-only read-only view of the original captured fields.
    #[cfg(feature = "c5c4-test-hold")]
    pub(crate) fn c5c4_test_fields(&self) -> Option<(u32, &DateTime<Utc>, &str, u64, u32)> {
        let rule = self.rule.as_ref()?;
        Some((self.epoch, &self.decided_at, &rule.id, rule.ttl_seconds, rule.max_uses))
    }

    pub(crate) fn capture(
        epoch: u32,
        rule: Option<&CompiledRule>,
        decided_at: DateTime<Utc>,
    ) -> Self {
        Self {
            epoch,
            decided_at,
            rim_policy: None,
            rule: rule.map(|r| ResolvedAuditRule {
                id: r.id.clone(),
                ttl_seconds: r.pre_approval.ttl_sec,
                max_uses: r.max_uses,
                mpa_threshold: r.threshold(),
                mpa_required_roles: r.approver_roles(),
            }),
        }
    }
}

impl PendingEntry {
    /// 内部ヘルパー: Request からルール非依存のベース部分だけを構築する
    fn from_base_req(req: &Request, epoch: u32, timestamp: DateTime<Utc>) -> Self {
        let decoded_lsm = match hex::decode(&req.lsm_label_hex) {
            Ok(bytes) => String::from_utf8(bytes).unwrap_or_else(|_| req.lsm_label_hex.clone()),
            Err(_) => req.lsm_label_hex.clone(),
        };

        // op_mask などはデフォルト値を入れておき、後で上書きする
        PendingEntry {
            audit_id: Uuid::new_v4().to_string(),
            transport_id: req.id,
            timestamp,
            subject: SubjectContext {
                pid: req.pid,
                ppid: req.ppid,
                uid: req.uid,
                gid: req.gid,
                session_id: req.session_id,
                audit_session_id: req.audit_session_id,
                loginuid: req.loginuid,
                verified_loginuid_at_request: None, // set only by Decision Worker at REQ time
                prog_dev: req.prog_dev,
                prog_ino: req.prog_ino,
                program_path: req.raw_program.clone(),
                script_dev: req.script_dev,
                script_ino: req.script_ino,
                script_path: req.raw_script.clone(),
                applet_name: req.raw_applet.clone(),
                program_hash: req.prog_sha256.clone(),
                lsm_label: decoded_lsm,
                client_ip: None,
                auth_method: None,
                session_tty: req.session_tty.clone(),
                pam_session_verified: req.pam_session_verified,
                cmd_args: req.args_head.clone(),
            },
            object: ObjectContext {
                path: req.raw_target.clone(),
                inode: req.target_ino,
                device_id: req.target_dev,

                // RENAME 時のみ有効な情報を変換
                // 値が 0 なら None にする（カーネルが「無し」を示す一般的な値が 0 の場合）
                new_path: req.raw_new_target.clone(),
                new_inode: if req.new_target_ino != 0 {
                    Some(req.new_target_ino)
                } else {
                    None
                },
                new_device_id: if req.new_target_dev != 0 {
                    Some(req.new_target_dev)
                } else {
                    None
                },
            },

            // Real request operation for audit; only from_rule may replace the
            // mask for the legacy authorization entry.
            op: str_to_mask(&req.raw_action),
            rule_id: None,
            reason: "".to_string(),
            policy_epoch: epoch,
            ttl_seconds: u64::MAX,
            max_uses: 1,
            mpa_state: MpaState::default(),
        }
    }

    /// Control Lane 用: ルールにマッチした場合 (NeedApproval など) に生成する
    pub fn from_rule(rule: &CompiledRule, req: &Request, epoch: u32) -> Self {
        let mut entry = Self::from_base_req(req, epoch, Utc::now());

        entry.op = rule.action_match.to_u32();
        entry.rule_id = Some(rule.id.clone());
        entry.reason = rule.out_reason.clone();
        entry.ttl_seconds = rule.pre_approval.ttl_sec;
        entry.max_uses = rule.max_uses;
        entry.mpa_state = MpaState {
            threshold: rule.threshold(),
            required_roles: rule.approver_roles(),
            approvals: HashMap::new(),
            aggregated_signature: None,
        };

        entry
    }

    /// Build evidence from the original evaluation, without a current-policy
    /// lookup. This constructor is for audit only, never for authorization.
    pub(crate) fn from_resolved_audit(
        req: &Request,
        policy: ResolvedAuditPolicy,
        effect: Effect,
    ) -> Self {
        let mut entry = Self::from_base_req(req, policy.epoch, policy.decided_at);
        // Keep the actual REQ operation from from_base_req, not the rule mask.

        if let Some(r) = policy.rule {
            entry.rule_id = Some(r.id);
            entry.ttl_seconds = r.ttl_seconds;
            entry.max_uses = r.max_uses;
            // Preserve original policy requirements. Never fabricate approvals
            // or signatures: an approved grant is referenced by its ticket ID
            // in ResolvedResponse and its issuance evidence is separate.
            entry.mpa_state.threshold = r.mpa_threshold;
            entry.mpa_state.required_roles = r.mpa_required_roles;
        }

        // Effect に応じて理由を詰める
        // ※AUDITモードでは実際のアクセスはすべて通っているため、
        // 「本来はどう判定されるべきだったか(Effect)」を reason 等に記録する
        match effect {
            Effect::Allow => {
                entry.reason = "Audit Mode: Action would be ALLOWED by policy".to_string();
            }
            Effect::Deny => {
                entry.reason = "Audit Mode: Action would be DENIED by policy".to_string();
            }
            Effect::NeedApproval => {
                entry.reason = "Audit Mode: Action would require APPROVAL by policy".to_string();
            }
            Effect::AuditOnly => {
                entry.reason = "Audit Mode: Shadow Rule Evaluation".to_string();
            }
        }

        entry
    }

    /// Prepare optional cache data without publishing any audit metadata.
    /// The lifecycle executor owns MGMT_EXEC_LOCK.
    pub async fn prepare_cache(
        &self,
        rule: &CompiledRule,
        epoch: u32,
    ) -> Result<Option<(TicketPayload, TicketAuditMetadata)>, String> {
        let (current_epoch, has_draft) = {
            let state = app_state().lock().await;
            (policy_snapshot().epoch, state.fast.has_draft_for_rule(&rule.id))
        };
        self.prepare_cache_for_epoch(rule, epoch, current_epoch, has_draft)
    }

    pub(crate) fn prepare_cache_for_epoch(
        &self,
        rule: &CompiledRule,
        epoch: u32,
        current_epoch: u32,
        has_draft: bool,
    ) -> Result<Option<(TicketPayload, TicketAuditMetadata)>, String> {
        if epoch == 0 || self.policy_epoch != epoch || epoch != current_epoch {
            return Err(format!(
                "Policy epoch mismatch: entry={}, rule={}, current={}",
                self.policy_epoch, epoch, current_epoch
            ));
        }

        if self.rule_id.as_deref() != Some(rule.id.as_str()) {
            return Err("MPA cache rule mismatch".into());
        }

        let op = crate::ticket::cache_op_mask(rule, self.op, &self.object.path);
        if op == 0 {
            return Ok(None);
        }
        if rule.pre_approval.ttl_sec > 0 && rule.max_uses > 0 {
            match is_ticketable(rule) {
                Ok(_) => (),
                Err(err) => {
                    return Err(err);
                }
            }

            if has_draft {
                return Err(format!(
                    "ticket is already in waiting list for approval (id= {})",
                    rule.id
                ));
            }
            let mut metadata = audit_metadata_from_entry(rule, self);
            metadata.op_mask = op;

            // スクリプトパスが無い場合は dev/ino を 0 にする
            let (script_dev, script_ino) = if self.subject.script_path.is_some() {
                (self.subject.script_dev, self.subject.script_ino)
            } else {
                (0, 0)
            };

            // SubjectOnly の場合は、相手先 (target) を 0 (Any) にする
            let (target_dev, target_ino) = if rule.rule_type == RuleType::SubjectOnly {
                (0, 0)
            } else {
                (self.object.device_id, self.object.inode)
            };

            // new_target のメタデータ抽出
            let (new_target_dev, new_target_ino) = if rule.rule_type == RuleType::SubjectOnly {
                (0, 0)
            } else {
                (
                    self.object.new_device_id.unwrap_or(0),
                    self.object.new_inode.unwrap_or(0),
                )
            };

            // Netlink 送信用の構造体 (TicketPayload) を組み立てる
            let payload = TicketPayload {
                uid: self.subject.uid,
                op,
                prog_dev: self.subject.prog_dev,
                prog_ino: self.subject.prog_ino,
                script_dev,
                script_ino,
                applet_hash: 0, // Alpha版暫定
                target_dev,
                target_ino,
                new_target_dev,
                new_target_ino,
                expires_in_sec: rule.pre_approval.ttl_sec,
                flags: crate::ticket::cache_wire_flags(rule.ticket_profile.flags, op),
                uses_left: rule.max_uses,
                ticket_id: metadata.ticket_id.clone(),
                epoch: self.policy_epoch,
                audit_flags: rule.audit_level.to_u32(),
            };

            Ok(Some((payload, metadata)))
        } else {
            Ok(None)
        }
    }
}

#[derive(Debug, Clone)]
pub struct SubjectContext {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub session_id: u32,
    // Kernel audit identity captured at the original request, NOT the approver's identity.
    pub audit_session_id: Option<u32>,
    pub loginuid: Option<u32>,
    /// PAM attestation at the original kernel REQ, retained for delayed MPA.
    /// This does NOT imply the old Audit Session ID remains active.
    pub verified_loginuid_at_request: Option<u32>,

    // Execution Paths
    pub prog_dev: u64, // 実行バイナリのデバイス番号
    pub prog_ino: u64, // 実行バイナリのinode番号
    pub program_path: String,
    pub script_dev: u64,             // スクリプトのデバイス番号
    pub script_ino: u64,             // スクリプトのinode番号
    pub script_path: Option<String>, // "none" の場合は None
    pub applet_name: Option<String>, // Busybox等の実名

    // Integrity & Security Context (Section 6.7)
    /// 実行バイナリの事後計算ハッシュ (TOCTOU対策/監査用)
    pub program_hash: Option<String>,
    /// SELinux/AppArmorラベル (Hexデコード済み)
    pub lsm_label: String,

    // Environment Context (Section 6.7)
    /// 接続元IP (SSH_CLIENT等から解決)
    pub client_ip: Option<String>,
    /// ログイン認証方式 (publickey/password)
    pub auth_method: Option<String>,

    /// カーネルから取得したTTY情報
    pub session_tty: String,
    pub pam_session_verified: Option<bool>,

    // Selective Arguments (Section 6.8)
    /// 重要コマンドのみ記録される引数 (Truncated)
    pub cmd_args: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ObjectContext {
    // --- Source (移動元) ---
    pub path: String,
    pub inode: u64,     // パスが変わっても追跡できるよう、必ずDev:Inodeを持つ
    pub device_id: u64, // major:minor encoded

    // --- Destination (移動先: RENAME時のみ使用) ---
    pub new_path: Option<String>,
    pub new_inode: Option<u64>,
    pub new_device_id: Option<u64>,
}

// -------------------------------------------------------------------
// 1. データ構造 (変更なし)
// -------------------------------------------------------------------

/// MPA（多人数承認）の進行状態および最終的な証跡
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct MpaState {
    // --- 1. Requirements (承認要件) ---
    /// 承認しきい値 (例: 2)
    /// ※ ロジック判定用には u32 が必須。ログ出力で "2-of-3"
    pub threshold: u32,

    /// 承認可能/必須なロールのセット (例: {"admin", "sre_lead"})
    /// ※ ここに含まれるロールを持つユーザーのみが approvals に追加できる
    /// ※ また、ここにあるロールが approvals 内に揃わないと完了しない (AND条件)
    pub required_roles: HashSet<String>,

    // --- 2. Current State & Evidence (承認の事実) ---
    /// 承認済みアクションのリスト <key: uid, value: Action詳細>
    pub approvals: HashMap<u32, ApproverAction>,

    // --- 3. Final Result (暗号学的証拠) ---
    /// 集約されたBLS署名 (Aggregated Signature) (圧縮形式 96bytes)
    /// - None: 承認進行中
    /// - Some: 承認完了 (このバイト列が Ticket に埋め込まれる)
    #[serde(default, with = "option_hex")]
    pub aggregated_signature: Option<Vec<u8>>,
}

impl MpaState {
    /// 承認要件を満たしているか判定する
    pub fn is_fulfilled(&self) -> bool {
        if self.approvals.len() < self.threshold as usize {
            return false;
        }

        let provided_roles: HashSet<&String> = self
            .approvals
            .values()
            .flat_map(|a| a.roles.iter())
            .collect();

        self.required_roles
            .iter()
            .all(|role| provided_roles.contains(role))
    }

    /// A quorum must never mix approvals from different generations.
    fn validate_approval_epochs(&self, expected_epoch: u32) -> Result<(), String> {
        if expected_epoch == 0 || self.approvals.values().any(|a| a.epoch != expected_epoch) {
            return Err("MPA approval epoch mismatch".into());
        }
        Ok(())
    }

    pub fn try_aggregate_for_epoch(&mut self, expected_epoch: u32) -> Result<(), String> {
        self.validate_approval_epochs(expected_epoch)?;
        self.try_aggregate()
    }

    pub fn insert_approver(
        &mut self,
        args: &SignedCmdArgs,
        expected_epoch: u32,
    ) -> Result<(), String> {
        self.validate_approval_epochs(expected_epoch)?;
        let snapshot = policy_snapshot();
        if snapshot.epoch != expected_epoch {
            return Err(format!(
                "Policy epoch changed: expected={}, current={}",
                expected_epoch, snapshot.epoch
            ));
        }

        let b = &snapshot.bundle;
        let user_roles = b
            .roles
            .assignments
            .uid_roles
            .get(&args.uid)
            .cloned()
            .unwrap_or_default();
        let mut roles: HashSet<String> = HashSet::new();
        for role in user_roles {
            if self.required_roles.contains(&role) {
                roles.insert(role.clone());
            }
        }
        if roles.is_empty() {
            return Err("User does not have an authorized approver role".to_string());
        }
        let signature =
            hex::decode(&args.sig_hex).map_err(|e| format!("Invalid signature encoding: {}", e))?;
        let approver = ApproverAction {
            account: args.account.clone(),
            roles,
            approved_at: Utc::now(),
            method: "".to_string(),
            comment: None,
            signature,
            epoch: snapshot.epoch,
        };
        self.approvals.insert(args.uid, approver);
        Ok(())
    }

    // -------------------------------------------------------------------
    // 2. BLS集約ロジックの実装
    // -------------------------------------------------------------------

    /// [CORE LOGIC] BLS署名を集約する
    pub fn try_aggregate(&mut self) -> Result<(), String> {
        if !self.is_fulfilled() {
            return Err(
                "Approval requirements (threshold or required roles) are not met.".to_string(),
            );
        }

        // 1. バイト列から Signature オブジェクトへ変換 (デシリアライズ & 検証)
        let signatures: Result<Vec<Signature>, String> = self
            .approvals
            .values()
            .map(|action| {
                Signature::from_bytes(&action.signature).map_err(|e| {
                    format!(
                        "Invalid signature format (User: {}): {:?}",
                        action.account, e
                    )
                })
            })
            .collect();

        let signatures = signatures?;
        if signatures.is_empty() {
            return Err("No signatures found.".to_string());
        }

        // 2. 署名の集約 (Aggregation)
        // blst の AggregateSignature ヘルパーを使用
        // 1. 署名の参照を集めたベクタを作成
        let sig_refs: Vec<&Signature> = signatures.iter().collect();

        // 2. aggregate 関数で集約 (第2引数は sanity check フラグ。通常 true)
        let agg = AggregateSignature::aggregate(&sig_refs, true)
            .map_err(|e| format!("Failed to aggregate signatures: {:?}", e))?;

        // 3. 集約署名をバイト列 (圧縮形式) に戻す
        // to_signature() で Signature型にし、to_bytes() で Vec<u8> 化
        let agg_sig_bytes = agg.to_signature().to_bytes();

        self.aggregated_signature = Some(agg_sig_bytes.to_vec());
        Ok(())
    }
}

/// 承認アクションの記録
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ApproverAction {
    /// 承認者ユーザー名
    /// ここでは汎用性を高めるため String としています (例: "1001" や "alice")
    #[serde(rename = "user")] // JSON出力時は "user" というキー名にする
    pub account: String,

    /// 承認時のロール (例: "ops_admin")
    pub roles: HashSet<String>,

    /// 承認日時
    #[serde(rename = "ts")] // JSON出力時は "ts" (timestamp)
    pub approved_at: DateTime<Utc>,

    /// 認証方式
    pub method: String,

    /// 承認時のコメント/メモ (任意)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "note")] // JSON出力時は "note"
    pub comment: Option<String>,

    /// 個別のBLS署名シェア (圧縮形式 96bytes)
    #[serde(with = "hex")]
    pub signature: Vec<u8>,

    /// 承認時に使用されたポリシー版数
    pub epoch: u32,
}

// --- ヘルパーモジュール ---
mod option_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(data: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match data {
            Some(bytes) => serializer.serialize_str(&hex::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: Option<String> = Option::deserialize(deserializer)?;
        match s {
            Some(s) => hex::decode(s).map(Some).map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone)]
pub struct KernelEventLog {
    pub epoch: u32,
    pub event_time_ns: u64,
    //    pub event: String,          // <EVENT>
    pub ticket_id: u64, // <TICKET_ID>
    pub uid: u32,       // <UID>
    pub uses_left: u32, // <USES_LEFT>
    pub prog_dev: u32,
    pub prog_ino: u64,
    pub obj_dev: u64,             // <OBJ_DEV>
    pub obj_ino: u64,             // <OBJ_INO>
    pub new_obj_dev: Option<u64>, // <NEW_OBJ_DEV>
    pub new_obj_ino: Option<u64>, // <NEW_OBJ_INO>
                                  //    pub res: String,            // <RES>
}

/// 特急レーンでの最終的なポリシー判定結果 (リネーム: DecisionKind -> PolicyDecision)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
    NeedApproval,
    AuditOnly,
    NotManaged,
    NoRuleMatched,
    Approved(Box<ApprovedTicket>),
}

/// Immutable decision kind, without the mutable authorization grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedDecisionKind {
    Allow, Deny, NeedApproval, AuditOnly, NotManaged, NoRuleMatched, Approved,
}

impl From<&PolicyDecision> for ResolvedDecisionKind {
    fn from(decision: &PolicyDecision) -> Self {
        match decision {
            PolicyDecision::Allow => Self::Allow,
            PolicyDecision::Deny => Self::Deny,
            PolicyDecision::NeedApproval => Self::NeedApproval,
            PolicyDecision::AuditOnly => Self::AuditOnly,
            PolicyDecision::NotManaged => Self::NotManaged,
            PolicyDecision::NoRuleMatched => Self::NoRuleMatched,
            PolicyDecision::Approved(_) => Self::Approved,
        }
    }
}

impl ResolvedDecisionKind {
    pub fn is_policy_denial(self) -> bool {
        matches!(self, Self::Deny | Self::NeedApproval | Self::NoRuleMatched)
    }

    pub fn effect(self) -> Effect {
        if self.is_policy_denial() {
            Effect::Deny
        } else if self == Self::AuditOnly {
            Effect::AuditOnly
        } else {
            Effect::Allow
        }
    }
}

/// This describes TX queue admission, never kernel receipt or syscall completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseQueueOutcome {
    ApproveQueued,
    DenyQueued,
    ApproveFailed,
    DenyFailed,
}

impl ResponseQueueOutcome {
    pub fn from_admission(deny: bool, queued: bool) -> Self {
        match (deny, queued) {
            (false, true) => Self::ApproveQueued,
            (true, true) => Self::DenyQueued,
            (false, false) => Self::ApproveFailed,
            (true, false) => Self::DenyFailed,
        }
    }

    pub fn failed(self) -> bool {
        matches!(self, Self::ApproveFailed | Self::DenyFailed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueAdmission {
    Queued,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheQueueOutcome {
    NotRequested,
    NotQueued,
    Queued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedResponse {
    pub policy_decision: ResolvedDecisionKind,
    /// ID of the MPA grant evaluated, not necessarily a kernel cache ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ticket_id: Option<String>,
    pub primary: ResponseQueueOutcome,
    pub mpa_epoch_rejected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_deny: Option<QueueAdmission>,
    pub cache: CacheQueueOutcome,
}

impl ResolvedResponse {
    /// A successful DENY publication replacing an evaluated authorization.
    /// Distinct from failed queue admission and an actual policy denial.
    pub fn authorization_rejected(&self) -> bool {
        matches!(self.policy_decision, ResolvedDecisionKind::Allow | ResolvedDecisionKind::Approved)
            && self.primary == ResponseQueueOutcome::DenyQueued
            && self.fallback_deny.is_none()
    }

    pub fn is_policy_denial_queued(&self) -> bool {
        self.policy_decision.is_policy_denial()
            && self.primary == ResponseQueueOutcome::DenyQueued
            && !self.mpa_epoch_rejected
            && self.fallback_deny.is_none()
    }
}

/// ワーカー間でやり取りする非同期メッセージ（事後報告イベント）
#[derive(Debug, Clone)]
pub enum InternalEvent {
    /// 特急レーン（CTL）での判定が完了した事後報告
    Resolved {
        req_line: String,
        parsed_req: Request,
        response: ResolvedResponse,
        audit_policy: ResolvedAuditPolicy,
        ticket_id: Option<String>,
    },
    MpaApproved {
        draft: PreApprovalDraft,
        ticket: ApprovedTicket,
    },
    EntryApproved {
        entry: PendingEntry,
        cacheable: bool,
        ticket_id: String,
    },

    // ==========================================
    // ライフサイクル管理（Start/Stop/PolicyUpdate/Flush）の許可イベント
    // ==========================================
    CtlApproved {
        pending_ctl: MgmtPendingCtl,
    },

    DraftDenied {
        draft: PreApprovalDraft,
        denier_uid: u32,
    },
    EntryDenied {
        entry: PendingEntry,
        denier_uid: u32,
    },

    // ==========================================
    // ライフサイクル管理（Start/Stop/PolicyUpdate/Flush）の拒否イベント
    // ==========================================
    CtlDenied {
        pending_ctl: MgmtPendingCtl,
        denier_uid: u32,
    },
}

#[derive(Debug)]
pub struct SignedCmdArgs {
    pub id: String,
    pub uid: u32,
    pub account: String,
    pub sig_hex: String,
    pub audit_id: Option<String>,
    pub staged_hash: Option<String>,
}

// --- ポリシー評価と型 ---
#[derive(Debug)]
pub struct PolicyResult {
    /// 最終的な判定結果
    pub decision: PolicyDecision,

    /// マッチしたルールID（NotManaged や NoRuleMatched の場合は None）
    pub rule_id: Option<String>,

    /// TICKET発行に必要なペイロード（Allow の場合のみ Some）
    pub ticket: Option<TicketPayload>,

    /// 評価に使われたポリシーの世代
    pub current_epoch: u32,
}

/// チケット生成用データ（仕様書 v1.7 準拠）
#[derive(Debug, Clone)]
pub struct TicketPayload {
    pub uid: u32,
    pub op: u32, // 論理操作マスク
    pub prog_dev: u64,
    pub prog_ino: u64,
    pub script_dev: u64,
    pub script_ino: u64,
    pub applet_hash: u64, // Alphaフェーズは 0
    pub target_dev: u64,
    pub target_ino: u64,
    pub new_target_dev: u64,
    pub new_target_ino: u64,
    pub expires_in_sec: u64, // TTL
    pub flags: u32, // チケットの振る舞いフラグ (SILENT_IO | INHERIT) [0x1 SILENT_IO, 0x2 INHERIT]の論理和
    pub uses_left: u32, // 残り使用回数
    pub ticket_id: String, // "0" (予約値) または "T-xxxxxx"
    pub epoch: u32, // 発行時点のポリシー世代
    pub audit_flags: u32, // logの制御フラグ
}

impl TicketPayload {
    /// Eligibility of a reusable payload; does not imply a kernel ACK.
    pub(crate) fn is_cacheable_for_epoch(&self, evaluation_epoch: u32) -> bool {
        self.epoch != 0 && self.epoch == evaluation_epoch && self.uses_left != 0
    }
}

#[cfg(test)]
mod pending_login_identity_tests {
    use super::*;

    #[test]
    fn pending_entry_keeps_original_audit_login_identity() {
        let nl_req = TealReq {
            trans_id: 42,
            uid: 0, // EUID may differ from the original login user (sudo)
            audit_session_id: Some(81),
            loginuid: Some(1000),
            ..TealReq::default()
        };
        let req = Request::from_enforce_teal_req(nl_req);
        let pending = PendingEntry::from_base_req(&req, 7, Utc::now());
        assert_eq!(pending.subject.uid, 0);
        assert_eq!(pending.subject.audit_session_id, Some(81));
        assert_eq!(pending.subject.loginuid, Some(1000));
    }

    #[test]
    fn pending_entry_preserves_unset_service_identity() {
        let nl_req = TealReq {
            audit_session_id: Some(u32::MAX),
            loginuid: Some(u32::MAX),
            ..TealReq::default()
        };
        let req = Request::from_enforce_teal_req(nl_req);
        let pending = PendingEntry::from_base_req(&req, 7, Utc::now());
        assert_eq!(pending.subject.audit_session_id, Some(u32::MAX));
        assert_eq!(pending.subject.loginuid, Some(u32::MAX));
    }
}

#[cfg(test)]
mod c4c1_audit_metadata_tests {
    use super::*;

    #[test]
    fn c4c1_approved_ticket_projects_independent_audit_metadata() {
        let mut approved = ApprovedTicket {
            ticket_id: "T-000000042".into(),
            epoch: 15,
            rule_id: "rename-rule".into(),
            uid: 1001,
            origin_program: "/usr/bin/mv".into(),
            origin_program_sha256: Some("hash".into()),
            origin_script: Some("/tmp/script".into()),
            origin_applet: Some("mv".into()),
            object: "/tmp/from".into(),
            new_object: Some("/tmp/to".into()),
            origin_program_id: EntityId::new((1, 2)),
            origin_script_id: Some(EntityId::new((3, 4))),
            object_id: EntityId::new((5, 6)),
            new_object_id: Some(EntityId::new((7, 8))),
            op_mask: 32,
            ttl_sec: 120,
            max_uses: 100,
        };
        let metadata = TicketAuditMetadata::from(&approved);
        assert_eq!(metadata, TicketAuditMetadata {
            ticket_id: "T-000000042".into(),
            epoch: 15,
            rule_id: "rename-rule".into(),
            uid: 1001,
            origin_program: "/usr/bin/mv".into(),
            origin_program_sha256: Some("hash".into()),
            origin_script: Some("/tmp/script".into()),
            origin_applet: Some("mv".into()),
            object: "/tmp/from".into(),
            new_object: Some("/tmp/to".into()),
            new_object_id: Some(EntityId::new((7, 8))),
            op_mask: 32,
        });
        approved.object = "/changed".into();
        assert_eq!(metadata.object, "/tmp/from");
        assert_eq!(approved.ttl_sec, 120);
        assert_eq!(approved.max_uses, 100);
    }
}

#[cfg(test)]
mod c4d2_ticket_audit_sweep_tests {
    use super::*;

    const ID: &str = "T-000000042";
    const WALL_EXPIRY: u64 = 1000;
    const GRACE: Duration = TICKET_AUDIT_GRACE;

    fn insert(store: &TicketAuditStore, epoch: u32, wire: Option<u64>) -> TicketAuditKey {
        let key = ticket_audit_key(epoch, ID);
        let mut record = TicketAuditRecord::new(TicketAuditMetadata {
            epoch, ticket_id: ID.into(), object: format!("/epoch-{epoch}"),
            ..Default::default()
        });
        record.wire_expires_at = wire;
        if wire.is_some() {
            record.dispatch = TicketAuditDispatch::SentUnconfirmed;
        }
        store.insert(key.clone(), record);
        key
    }

    #[test]
    fn c4d2_retired_grace_is_monotonic_and_exact_key_only() {
        let store = TicketAuditStore::new();
        let start = Instant::now();
        let old = insert(&store, 15, Some(u64::MAX));
        let live = insert(&store, 16, Some(u64::MAX));
        store.get_mut(&old).unwrap().retire(start);
        // A later retirement cannot renew the grace period.
        store.get_mut(&old).unwrap().retire(start + Duration::from_secs(30));
        let just_before = start + GRACE - Duration::from_millis(1);
        assert_eq!(sweep_ticket_audit_records(&store, just_before, None, GRACE),
            TicketAuditSweepStats::default());
        assert!(store.contains_key(&old));
        let stats = sweep_ticket_audit_records(&store, start + GRACE, None, GRACE);
        assert_eq!(stats.retired_evicted, 1);
        assert_eq!(stats.expiry_unconfirmed_evicted, 0);
        assert!(!store.contains_key(&old));
        assert!(store.contains_key(&live));
    }

    #[test]
    fn c4d2_deadline_fallback_waits_for_observed_expiry_and_full_grace() {
        let store = TicketAuditStore::new();
        let start = Instant::now();
        let finite = insert(&store, 15, Some(WALL_EXPIRY));
        let future = insert(&store, 16, Some(WALL_EXPIRY + 10_000));
        let queued = insert(&store, 17, None);
        let unlimited = insert(&store, 18, Some(u64::MAX));
        // Kernel's strict '>' comparison: equality is still valid.
        sweep_ticket_audit_records(&store, start, Some(WALL_EXPIRY), GRACE);
        assert!(store.get(&finite).unwrap().expiry_observed_at.is_none());

        let first = start + Duration::from_secs(10);
        sweep_ticket_audit_records(&store, first, Some(WALL_EXPIRY + 1), GRACE);
        assert_eq!(store.get(&finite).unwrap().expiry_observed_at, Some(first));
        assert!(store.get(&finite).unwrap().retired_at.is_none());
        let before = first + GRACE - Duration::from_secs(1);
        assert_eq!(sweep_ticket_audit_records(&store, before, Some(WALL_EXPIRY + 500), GRACE),
            TicketAuditSweepStats::default());
        let stats = sweep_ticket_audit_records(&store, first + GRACE, Some(WALL_EXPIRY + 501), GRACE);
        assert_eq!(stats.expiry_unconfirmed_evicted, 1);
        assert_eq!(stats.retired_evicted, 0);
        assert!(!store.contains_key(&finite));
        for key in [future, queued, unlimited] {
            let record = store.get(&key).unwrap();
            assert!(record.expiry_observed_at.is_none());
            assert!(record.retired_at.is_none());
        }
    }

    #[test]
    fn c4d2_wall_clock_rollback_or_unavailable_sample_resets_expiry_wait() {
        for wall in [Some(WALL_EXPIRY), Some(WALL_EXPIRY - 1), None] {
            let store = TicketAuditStore::new();
            let start = Instant::now();
            let key = insert(&store, 15, Some(WALL_EXPIRY));
            sweep_ticket_audit_records(&store, start, Some(WALL_EXPIRY + 1), GRACE);
            let later = start + GRACE;
            assert_eq!(sweep_ticket_audit_records(&store, later, wall, GRACE),
                TicketAuditSweepStats::default());
            assert!(store.get(&key).unwrap().expiry_observed_at.is_none());
            let again = later + Duration::from_secs(1);
            sweep_ticket_audit_records(&store, again, Some(WALL_EXPIRY + 1), GRACE);
            assert_eq!(store.get(&key).unwrap().expiry_observed_at, Some(again));
            assert!(store.contains_key(&key));
            let stats = sweep_ticket_audit_records(&store, again + GRACE, Some(WALL_EXPIRY + 121), GRACE);
            assert_eq!(stats.expiry_unconfirmed_evicted, 1);
        }
    }

    #[test]
    fn c4d2_terminal_or_epoch_retirement_starts_independent_grace() {
        let store = TicketAuditStore::new();
        let start = Instant::now();
        let key = insert(&store, 15, Some(WALL_EXPIRY));
        sweep_ticket_audit_records(&store, start, Some(WALL_EXPIRY + 1), GRACE);
        let retired = start + Duration::from_secs(119);
        store.get_mut(&key).unwrap().retire(retired);
        assert!(store.get(&key).unwrap().expiry_observed_at.is_none());
        assert_eq!(sweep_ticket_audit_records(&store, start + GRACE, Some(WALL_EXPIRY + 200), GRACE),
            TicketAuditSweepStats::default());
        assert!(store.contains_key(&key));
        let stats = sweep_ticket_audit_records(&store, retired + GRACE, Some(WALL_EXPIRY - 1), GRACE);
        assert_eq!(stats.retired_evicted, 1);
        assert_eq!(stats.expiry_unconfirmed_evicted, 0);
    }
}

// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

use anyhow::{Context, Result};
use neli::consts::genl::{Cmd, NlAttrType};
use neli::consts::nl::{NlmF, NlmFFlags};
use neli::consts::socket::NlFamily;
use neli::err::SerError;
use neli::genl::{Genlmsghdr, Nlattr};
use neli::neli_enum;
use neli::nl::{NlPayload, Nlmsghdr};
use neli::socket::NlSocketHandle;
use neli::types::GenlBuffer;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::sync::oneshot;

use crate::types::{
    count_ticket_audit_capacity_skip, ticket_audit_key, TicketAuditDispatch, TicketAuditMetadata, TicketAuditRecord,
    TicketAuditStore, TicketPayload, TICKET_AUDIT_MAX_RECORDS, TICKET_AUDIT_RECORDS,
};
use teal_policy_engine::util::ktime_prefix;

pub mod info_status;
pub mod info_health;
pub mod rim;
pub mod rim_final;
pub mod registration;
pub mod rx;
pub mod tx;
pub mod session;
#[cfg(test)]
mod session_live_tests;
#[cfg(test)]
mod audit_session_tests;
pub type ManagedNetlinkSession = session::NetlinkSession<NlSocketHandle, NlSocketHandle>;
pub type NetlinkTxWorker = tx::TxWorker<NlSocketHandle>;
pub type NetlinkRxWorker = rx::RxWorker<NlSocketHandle>;

// Legacy session-bound Fast Path flags are reserved and never transmitted.
// The PAM session registry remains available for issuance-time verification
// in teald, but no login attributes are included in TICKET_ADD.
const TEAL_TICKET_FLG_SESSION_BOUND: u32 = 1 << 5;
const TEAL_TICKET_FLG_LOGIN_REQUIRED: u32 = 1 << 6;

fn ticket_wire_flags(flags: u32) -> Result<u32> {
    anyhow::ensure!(
        flags & (TEAL_TICKET_FLG_SESSION_BOUND | TEAL_TICKET_FLG_LOGIN_REQUIRED) == 0,
        "session-bound ticket flags are deprecated"
    );
    Ok(flags)
}

// --- グローバル受信 PortID 管理 ---
static RX_PORTID: AtomicU32 = AtomicU32::new(0);
static KERNEL_NEXT_EPOCH: AtomicU32 = AtomicU32::new(0);
static KERNEL_GUARD_VERSION: AtomicU32 = AtomicU32::new(0);
static KERNEL_GUARD_COMMIT_VERSION: AtomicU32 = AtomicU32::new(0);
// u32::MAX = not yet negotiated. Never assume AUDIT on missing data.
static KERNEL_RUNTIME_MODE: AtomicU32 = AtomicU32::new(u32::MAX);
// v8 requires scoped abstract-only CONNECT cache.
// v7 requires immutable ticket epoch and event time in CONSUMED/EXPIRED INFO.
// v6 requires the immutable READY epoch on each REQ.
// v5 requires the epoch-bound MODE_SWITCH compare-and-commit contract.
// v4 requires decision Epoch on APPROVE and typed INFO rejection evidence.
// v3 was the superseded draft with a separate rejection command.
const READY_PROTOCOL_VERSION: u16 = 8;
static KERNEL_READY_VERSION: AtomicU32 = AtomicU32::new(0);
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1000);

pub fn kernel_next_epoch() -> u32 {
    KERNEL_NEXT_EPOCH.load(Ordering::Acquire)
}

pub fn kernel_guard_version() -> u32 {
    KERNEL_GUARD_VERSION.load(Ordering::Acquire)
}

/// Runtime mode returned by the kernel's RX REGISTER (0=AUDIT, 1=ENFORCE).
/// This is NOT DaemonMode's internal numeric representation.
pub fn kernel_runtime_mode() -> Result<u32> {
    let mode = KERNEL_RUNTIME_MODE.load(Ordering::Acquire);
    anyhow::ensure!(mode <= 1, "kernel REGISTER runtime mode was not negotiated");
    Ok(mode)
}

fn ensure_guard_supported() -> Result<()> {
    anyhow::ensure!(
        kernel_guard_version() == GUARD_FORMAT_VERSION as u32,
        "kernel does not advertise MPA Guard wire v1 (kernel must be updated first)"
    );
    Ok(())
}

fn ensure_guard_commit_supported() -> Result<()> {
    anyhow::ensure!(
        KERNEL_GUARD_COMMIT_VERSION.load(Ordering::Acquire) == 1,
        "kernel does not advertise atomic Guard COMMIT v1"
    );
    Ok(())
}

fn parse_guard_commit_capability(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<u16> {
    for attr in msg.get_attr_handle().iter() {
        if attr.nla_type.nla_type == TealAttr::GuardCommitVersion {
            return Ok(u16::from_ne_bytes(attr.nla_payload.as_ref().try_into()?));
        }
    }
    Ok(0)
}

fn parse_guard_capability(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<u16> {
    for attr in msg.get_attr_handle().iter() {
        if attr.nla_type.nla_type == TealAttr::GuardFormatVersion {
            return Ok(u16::from_ne_bytes(attr.nla_payload.as_ref().try_into()?));
        }
    }
    Ok(0) // Older kernel: staging operations not available.
}

fn parse_register_ready_version(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<u16> {
    let mut version = None;
    for attr in msg.get_attr_handle().iter() {
        if attr.nla_type.nla_type == TealAttr::ReadyVersion {
            anyhow::ensure!(version.is_none(), "duplicate REGISTER READY version");
            let value = u16::from_ne_bytes(attr.nla_payload.as_ref().try_into()?);
            anyhow::ensure!(
                value == READY_PROTOCOL_VERSION,
                "unsupported kernel READY handshake version={value}; expected {READY_PROTOCOL_VERSION} (scoped CONNECT cache required)"
            );
            version = Some(value);
        }
    }
    version.context("kernel REGISTER missing READY handshake capability (update kernel first)")
}

fn ensure_ready_supported() -> Result<()> {
    anyhow::ensure!(
        KERNEL_READY_VERSION.load(Ordering::Acquire) == u32::from(READY_PROTOCOL_VERSION),
        "kernel does not advertise READY handshake v8 (scoped CONNECT cache required)"
    );
    Ok(())
}

fn parse_register_runtime_mode(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<u32> {
    for attr in msg.get_attr_handle().iter() {
        if attr.nla_type.nla_type == TealAttr::RuntimeMode {
            let bytes: [u8; 4] = attr
                .nla_payload
                .as_ref()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid REGISTER runtime mode length"))?;
            let mode = u32::from_ne_bytes(bytes);
            anyhow::ensure!(mode <= 1, "invalid kernel runtime mode: {mode}");
            return Ok(mode);
        }
    }
    anyhow::bail!("kernel REGISTER reply missing RuntimeMode (update kernel first)")
}

fn parse_register_epoch(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<u32> {
    for attr in msg.get_attr_handle().iter() {
        if attr.nla_type.nla_type == TealAttr::Epoch {
            let epoch = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?);
            anyhow::ensure!(epoch != 0, "kernel returned invalid Epoch=0");
            return Ok(epoch);
        }
    }
    anyhow::bail!("REGISTER reply missing TEAL_ATTR_EPOCH")
}

pub fn set_rx_portid(portid: u32) {
    RX_PORTID.store(portid, Ordering::Relaxed);
}

pub fn get_rx_portid() -> u32 {
    RX_PORTID.load(Ordering::Relaxed)
}

// ==========================================
// 1. C言語カーネルモジュールとの型マッピング
// ==========================================

#[neli_enum(serialized_type = "u8")]
pub enum TealCmd {
    Unspec = 0,
    Register = 1,
    Req = 2,
    Info = 3,
    Approve = 4,
    Deny = 5,
    TicketAdd = 6,
    ModeSwitch = 7,
    PolicyUpdate = 8,
    // Command IDs 9 and 10 are retired; do not reuse.
    GuardBegin = 11,
    GuardAdd = 12,
    GuardAbort = 13,
    GuardStatus = 14,
    DaemonReady = 15,
    InfoStatus = 16,
    RimApprove = 17,
}
impl Cmd for TealCmd {}

#[neli_enum(serialized_type = "u16")]
pub enum TealAttr {
    Unspec = 0,
    TransId = 1,
    Pid = 2,
    Ppid = 3,
    SessionId = 4,
    Uid = 5,
    Gid = 6,
    ProgDev = 7,
    ProgIno = 8,
    Program = 9,
    Action = 10,
    TargetDev = 11,
    TargetIno = 12,
    Target = 13,
    Op = 14,
    ExpiresAt = 15,
    ScriptDev = 16,
    ScriptIno = 17,
    Script = 18,
    Applet = 19,
    LsmLabel = 20,
    ArgsHead = 21,
    Flags = 22,
    InfoEvt = 23,
    UsesLeft = 24,
    TicketId = 25,
    Epoch = 26,
    AuditFlg = 27,
    AppletHash = 28,

    // --- RENAME対応用 ---
    NewTargetDev = 29,
    NewTargetIno = 30,
    NewTarget = 31,

    // --- ログインコンテキスト（TTY）用 ---
    SessionTty = 32,
    Lane = 33,
    AuditSessionId = 34,
    LoginUid = 35,
    GuardTxId = 36,
    GuardBaseEpoch = 37,
    GuardCount = 38,
    GuardSha256 = 39,
    GuardIndex = 40,
    GuardOpMask = 41,
    GuardObjectType = 42,
    GuardMatchType = 43,
    GuardTargetMask = 44,
    GuardPath = 45,
    GuardFormatVersion = 46,
    GuardTotalBytes = 47,
    GuardReuse = 48,
    GuardLastEpoch = 49,
    GuardEpoch = 50,
    GuardState = 51,
    GuardStaged = 52,
    GuardReceived = 53,
    GuardNextEpoch = 54,
    GuardActiveSha256 = 55,
    GuardCommitVersion = 56,
    RuntimeMode = 57,
    RecoveryState = 58,
    ReadyVersion = 59,
    KernelEpoch = 60,
    EventTimeNs = 61,
    ReqEpoch = 62,
    InfoStatusVersion = 63,
    InfoStatusRxPortid = 64,
    InfoStatusGeneration = 65,
    InfoStatusBeginNs = 66,
    InfoStatusEndNs = 67,
    InfoConsumedEligible = 68,
    InfoConsumedSentOk = 69,
    InfoConsumedContextAllocFailed = 70,
    InfoConsumedNoReceiver = 71,
    InfoConsumedSkbAllocFailed = 72,
    InfoConsumedEncodeFailed = 73,
    InfoConsumedUnicastFailed = 74,
    InfoExpiredEligible = 75,
    InfoExpiredSentOk = 76,
    InfoExpiredContextAllocFailed = 77,
    InfoExpiredNoReceiver = 78,
    InfoExpiredSkbAllocFailed = 79,
    InfoExpiredEncodeFailed = 80,
    InfoExpiredUnicastFailed = 81,
    InfoMismatchEligible = 82,
    InfoMismatchSentOk = 83,
    InfoMismatchContextAllocFailed = 84,
    InfoMismatchNoReceiver = 85,
    InfoMismatchSkbAllocFailed = 86,
    InfoMismatchEncodeFailed = 87,
    InfoMismatchUnicastFailed = 88,
    RimRole = 89,
    RimGeneration = 90,
    InfoRimFinalEligible = 91,
    InfoRimFinalSentOk = 92,
    InfoRimFinalContextAllocFailed = 93,
    InfoRimFinalNoReceiver = 94,
    InfoRimFinalSkbAllocFailed = 95,
    InfoRimFinalEncodeFailed = 96,
    InfoRimFinalUnicastFailed = 97,
    RimFinalVersion = 98,
    RimFinalEventId = 99,
    RimFinalStage = 100,
    RimFinalOutcome = 101,
    RimFinalReason = 102,
    RimFinalOrigin = 103,
    RimFinalRequestedRole = 104,
    RimFinalPeerRole = 105,
    RimFinalRoute = 106,
    RimFinalStageErrno = 107,
    RimFinalCaptureErrno = 108,
    RimFinalCandidateDev = 109,
    RimFinalCandidateIno = 110,
    RimFinalPeerDev = 111,
    RimFinalPeerIno = 112,
    RimFinalSelectionEpoch = 113,
    RimFinalSelectionGeneration = 114,
    RimFinalSelectionRxPortid = 115,
    RimFinalSelectionFlags = 116,
    RimFinalTerminalGeneration = 117,
    RimFinalTerminalRxPortid = 118,
    RimFinalTerminalFlags = 119,
    RimFinalRealUid = 120,
    RimFinalThreadPid = 121,
    RegisterGeneration = 122,
    RegisterRxPortid = 123,
}
impl NlAttrType for TealAttr {}

// MPA Guard wire v1; Stage 2 activates complete Guard snapshots via POLICY_UPDATE.
const GUARD_FORMAT_VERSION: u16 = 1;
const GUARD_MAX_ENTRIES: usize = 1024;
const GUARD_MAX_PATH: usize = 4096;
const GUARD_MAX_MEMORY: usize = 1024 * 1024;
const GUARD_RECORD_OVERHEAD: usize = 9;
const GUARD_OP_BITS: u32 = 0x1ff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GuardObjectType {
    Path = 1,
    Any = 3,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GuardMatchType {
    Exact = 1,
    Prefix = 2,
    All = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardEntry {
    pub op_mask: u32,
    pub object_type: GuardObjectType,
    pub match_type: GuardMatchType,
    pub target_mask: u8,       // 1=source, 2=destination
    pub path: Option<Vec<u8>>, // Linux pathname bytes (not lossy UTF-8)
}

#[derive(Debug, Clone)]
pub struct GuardBegin {
    pub tx_id: u64,
    pub base_epoch: u32,
    pub next_epoch: u32,
    pub expected_count: u32,
    pub total_bytes: u32, // sum of canonical records: (9 + path.len()) per entry
    pub sha256: [u8; 32], // expected canonical Guard digest, verified at COMMIT
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardStatus {
    pub current_epoch: u32,
    pub last_epoch: u32,
    pub guard_epoch: u32,
    pub guard_state: u8,    // 0=UNINITIALIZED, 1=READY, 2=INVALID
    pub daemon_ready: bool, // kernel RECOVERING=0, READY=1
    pub runtime_mode: Option<u32>, // STATUS: 0=AUDIT, 1=ENFORCE; None on C1 kernel
    pub active_sha256: Option<[u8; 32]>,
    pub staged: bool,
    pub staged_tx_id: Option<u64>,
    pub base_epoch: Option<u32>,
    pub next_epoch: Option<u32>,
    pub expected_count: Option<u32>,
    pub received_count: Option<u32>,
    pub total_bytes: Option<u32>,
    pub sha256: Option<[u8; 32]>,
}

/// READY v5 MODE_SWITCH compare-and-commit contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModeSwitchRequest {
    old_mode: u32,
    new_mode: u32,
    old_epoch: u32,
    pub new_epoch: u32,
    sha256: [u8; 32],
}

impl ModeSwitchRequest {
    pub fn new(old_mode: u32, new_mode: u32, old_epoch: u32, sha256: [u8; 32]) -> Result<Self> {
        let new_epoch = if old_mode == new_mode {
            old_epoch
        } else {
            old_epoch.checked_add(1).context("MODE_SWITCH epoch overflow")?
        };
        let request = Self {
            old_mode,
            new_mode,
            old_epoch,
            new_epoch,
            sha256,
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.old_mode <= 1 && self.new_mode <= 1,
            "invalid runtime mode"
        );
        anyhow::ensure!(self.old_epoch != 0, "MODE_SWITCH requires nonzero epoch");
        let expected = if self.is_noop() {
            self.old_epoch
        } else {
            self.old_epoch.checked_add(1).context("MODE_SWITCH epoch overflow")?
        };
        anyhow::ensure!(self.new_epoch == expected, "invalid MODE_SWITCH target epoch");
        Ok(())
    }

    pub fn is_noop(&self) -> bool {
        self.old_mode == self.new_mode
    }

    pub fn matches_before(&self, status: &GuardStatus) -> bool {
        status.daemon_ready
            && status.matches_generation(self.old_epoch, self.old_mode, self.sha256)
    }

    fn matches_commit(&self, status: &GuardStatus) -> bool {
        status.daemon_ready == self.is_noop()
            && status.matches_generation(self.new_epoch, self.new_mode, self.sha256)
    }
}

impl GuardStatus {
    fn matches_generation(&self, epoch: u32, mode: u32, digest: [u8; 32]) -> bool {
        epoch != 0
            && mode <= 1
            && self.current_epoch == epoch
            && self.last_epoch == epoch
            && self.guard_epoch == epoch
            && self.guard_state == 1
            && self.runtime_mode == Some(mode)
            && self.active_sha256 == Some(digest)
            && !self.staged
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeSwitchOutcome {
    Committed,
    Unchanged,
}

fn reconcile_mode_switch(
    request: &ModeSwitchRequest,
    acked: bool,
    status: &GuardStatus,
) -> Result<ModeSwitchOutcome> {
    // A no-op has identical before/after state and never closes READY.
    if request.matches_commit(status) {
        return Ok(ModeSwitchOutcome::Committed);
    }
    // The STATUS is ordered after MODE_SWITCH on the same TX worker.
    // Without an ACK, an exact old state proves no change was published.
    if !acked && request.matches_before(status) {
        return Ok(ModeSwitchOutcome::Unchanged);
    }
    anyhow::bail!("MODE_SWITCH outcome uncertain: request={request:?}, status={status:?}")
}

fn guard_path_valid(path: &[u8]) -> bool {
    if path.is_empty()
        || path.len() > GUARD_MAX_PATH
        || path[0] != b'/'
        || path.iter().any(|&b| b == 0)
    {
        return false;
    }
    for component in path.split(|&b| b == b'/').skip(1) {
        if component == b"." || component == b".." {
            return false;
        }
    }
    // Interior empty components reject repeated slashes; final trailing slash is allowed.
    let mut iter = path.split(|&b| b == b'/').skip(1).peekable();
    while let Some(component) = iter.next() {
        if component.is_empty() && iter.peek().is_some() {
            return false;
        }
    }
    true
}

impl GuardEntry {
    pub fn validate(&self) -> Result<usize> {
        anyhow::ensure!(
            self.op_mask != 0 && self.op_mask & !GUARD_OP_BITS == 0,
            "invalid Guard operation mask"
        );
        let expected_mask = if self.op_mask & 32 != 0 { 3 } else { 1 };
        anyhow::ensure!(
            self.target_mask == expected_mask,
            "invalid Guard target mask (RENAME requires SOURCE|DESTINATION)"
        );
        match (self.object_type, self.match_type, self.path.as_deref()) {
            (GuardObjectType::Path, GuardMatchType::Exact | GuardMatchType::Prefix, Some(path)) => {
                anyhow::ensure!(guard_path_valid(path), "invalid normalized Guard path");
                Ok(GUARD_RECORD_OVERHEAD + path.len())
            }
            (GuardObjectType::Any, GuardMatchType::All, None) => Ok(GUARD_RECORD_OVERHEAD),
            _ => {
                anyhow::bail!("unsupported Guard entry shape; use ANY/ALL for unsupported objects")
            }
        }
    }
}

impl GuardBegin {
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(self.tx_id != 0, "Guard tx_id must be nonzero");
        anyhow::ensure!(
            self.base_epoch != u32::MAX && self.next_epoch == self.base_epoch + 1,
            "Guard next_epoch must equal base_epoch + 1"
        );
        let count = self.expected_count as usize;
        let payload_bytes = self.total_bytes as usize;
        // Conservatively upper-bound kernel entry struct/bitmap allocation.
        let memory_bound = 256 + count * 32 + (count + 63) / 64 * 8 + payload_bytes + count;
        anyhow::ensure!(
            count <= GUARD_MAX_ENTRIES
                && payload_bytes >= count * GUARD_RECORD_OVERHEAD
                && (count != 0 || payload_bytes == 0)
                && memory_bound <= GUARD_MAX_MEMORY,
            "Guard staging exceeds limits"
        );
        Ok(())
    }
}

// ==========================================
// 2. ワーカーへ渡すためのメッセージ構造体
// ==========================================

#[derive(Debug)]
pub enum TealNetlinkMessage {
    Req(Box<TealReq>),
    RimReq(Box<rim::RimRequest>),
    Info(TealInfo),
}

#[derive(Debug, Default)]
pub struct TealReq {
    pub trans_id: u64,
    // Captured at kernel admission. Zero means not READY; None is not a REQ
    // (or a synthetic fixture). Never replace it with a later snapshot.
    pub request_epoch: Option<u32>,
    pub pid: u32,
    pub ppid: u32,
    pub session_id: u32,
    pub uid: u32,
    pub gid: u32,
    pub prog_dev: u32,
    pub prog_ino: u64,
    pub program: String,
    pub action: String,

    pub target_dev: u32,
    pub target_ino: u64,
    pub target: String,
    pub new_target_dev: u32,
    pub new_target_ino: u64,
    pub new_target: String, // RENAMEでない場合は空文字列 "" が入る想定

    pub script_dev: u32,
    pub script_ino: u64,
    pub script: String,
    pub applet: String,
    pub lsm_label: String,
    pub args_head: String,
    pub flags: u32,

    // ログインコンテキスト（TTY情報）
    // カーネルから送られてこない（非対話型プロセス）場合はデフォルトで空文字列 "" になる
    pub session_tty: String,
    pub audit_session_id: Option<u32>,
    pub loginuid: Option<u32>,
}

// INFO is a single kernel-to-daemon lane with subtype-specific payloads.
const INFO_TICKET_CONSUMED: u8 = 0;
const INFO_TICKET_EXPIRED: u8 = 1;
const INFO_EPOCH_MISMATCH: u8 = 2;

#[derive(Debug)]
pub enum TealInfo {
    TicketConsumed(TicketInfo),
    TicketExpired(TicketInfo),
    EpochMismatch(Box<EpochMismatchEvent>),
    RimFinal(Box<rim_final::RimFinalEvent>),
}

#[derive(Debug, Default)]
pub struct TicketInfo {
    pub ticket_id: u64,
    pub epoch: u32,
    pub event_time_ns: u64,
    pub uid: u32,
    pub uses_left: u32,
    pub prog_dev: u32,
    pub prog_ino: u64,
    pub target_dev: u32,
    pub target_ino: u64,

    // RENAME 用の移動先情報
    pub new_target_dev: u32,
    pub new_target_ino: u64,
}

/// Actual kernel rejection, not a policy evaluation or a ticket event.
#[derive(Debug)]
pub struct EpochMismatchEvent {
    pub req: TealReq,
    pub decision_epoch: u32,
    pub kernel_epoch: u32,
    pub event_time_ns: u64,
}

// --- [定義] 送信リクエストの列挙型 ---
#[derive(Debug)]
pub enum NetlinkSendRequest {
    // Transaction ID and the immutable Epoch of the policy decision.
    Approve(u64, u32),
    RimApprove(rim::RimRequestStamp),
    Deny(u64),
    TicketAdd(TicketPayload),
    ModeSwitch(ModeSwitchRequest, oneshot::Sender<Result<()>>),
    SyncEpoch(u32, oneshot::Sender<Result<()>>),
    CommitGuard {
        epoch: u32,
        tx_id: u64,
        sha256: [u8; 32],
        ack: oneshot::Sender<Result<()>>,
    },
    ReuseGuard {
        epoch: u32,
        sha256: [u8; 32],
        ack: oneshot::Sender<Result<()>>,
    },
    GuardBegin(GuardBegin, oneshot::Sender<Result<()>>),
    GuardAdd {
        tx_id: u64,
        index: u32,
        entry: GuardEntry,
        ack: oneshot::Sender<Result<()>>,
    },
    GuardAbort(u64, oneshot::Sender<Result<()>>),
    GuardStatus(oneshot::Sender<Result<GuardStatus>>),
    InfoStatus {
        expected_rx_portid: u32,
        deadline: Instant,
        reply: oneshot::Sender<Result<info_status::KernelInfoStatus>>,
    },
    DaemonReady {
        epoch: u32,
        sha256: [u8; 32],
        ack: oneshot::Sender<Result<()>>,
    },
}

// --- [構造体] 軽量化された NlWriter ---
#[derive(Clone)]
pub struct NlWriter {
    pub(crate) tx: tx::TxSender,
    pub family_id: u16,
    registration_identity: Option<registration::RegistrationIdentity>,
    ticket_transition: Arc<AtomicBool>,
    // Serialize final admission/publication with the start of a transition.
    // Never hold this synchronous lock across an await.
    ticket_publication: Arc<StdMutex<()>>,
    #[cfg(test)]
    test_epoch: Option<Arc<AtomicU32>>,
    #[cfg(test)]
    test_audit_capacity: Option<usize>,
}

/// RAII: all cloned NlWriter instances share this transition gate.
/// Dropping the guard resumes ticket dispatch.
pub struct TicketTransitionGuard {
    gate: Arc<AtomicBool>,
}
impl Drop for TicketTransitionGuard {
    fn drop(&mut self) {
        self.gate.store(false, Ordering::Release);
    }
}

impl NlWriter {
    /// Historical identity of the RX registration paired with this writer.
    /// This is not a check of current kernel registration or READY state.
    pub fn registration_identity(&self) -> Option<registration::RegistrationIdentity> {
        self.registration_identity
    }

    pub fn ticket_transition_active(&self) -> bool {
        self.ticket_transition.load(Ordering::Acquire)
    }

    pub fn begin_ticket_transition(&self) -> Result<TicketTransitionGuard> {
        let _publication = self.ticket_publication.lock()
            .map_err(|_| anyhow::anyhow!("ticket publication lock poisoned"))?;
        self.ticket_transition
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| anyhow::anyhow!("ticket transition already active"))?;
        Ok(TicketTransitionGuard {
            gate: Arc::clone(&self.ticket_transition),
        })
    }

    fn current_ticket_epoch(&self) -> u32 {
        #[cfg(test)]
        if let Some(epoch) = &self.test_epoch {
            return epoch.load(Ordering::Acquire);
        }
        crate::bundle::policy_snapshot().epoch
    }

    /// Commit only if the evaluation generation is still active. A transition
    /// starts under the same lock and keeps its gate closed until READY.
    pub(crate) fn with_current_ticket_epoch<T>(
        &self, epoch: u32, commit: impl FnOnce() -> T,
    ) -> Option<T> {
        let _publication = self.ticket_publication.lock().ok()?;
        if epoch == 0 || self.ticket_transition_active() || self.current_ticket_epoch() != epoch {
            return None;
        }
        Some(commit())
    }

    /// Unlike an ordinary policy ALLOW, an MPA grant is revocable ephemeral
    /// authorization. Recheck after waiting for queue capacity.
    pub(crate) async fn send_mpa_approve(&self, trans_id: u64, epoch: u32) -> Result<bool> {
        let mut permit = Some(self.tx.reserve().await
            .map_err(|_| anyhow::anyhow!("Failed to queue MPA APPROVE"))?);
        if let Some(result) = self.with_current_ticket_epoch(epoch, || {
            permit.take().expect("reserved permit").send(NetlinkSendRequest::Approve(trans_id, epoch))
        }) {
            result?;
            return Ok(true);
        }
        // Reuse the reservation for DENY; do not wait for queue space again.
        permit.take().expect("reserved permit").send(NetlinkSendRequest::Deny(trans_id))?;
        eprintln!("{}[WARN] MPA APPROVE rejected: req={} epoch={} (stale epoch or active transition)",
            ktime_prefix(), trans_id, epoch);
        Ok(false)
    }

    pub async fn send_approve(&self, trans_id: u64, decision_epoch: u32) -> Result<()> {
        self.tx
            .send(NetlinkSendRequest::Approve(trans_id, decision_epoch))
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue APPROVE"))
    }

    /// Ok(true) means explicit response publication, not Kernel ACK.
    /// Revalidate mode and epoch after waiting for required TX capacity.
    pub async fn send_rim_approve(&self, stamp: rim::RimRequestStamp) -> Result<bool> {
        self.send_rim_approve_with_mode(stamp, crate::types::is_enforce).await
    }

    #[cfg(test)]
    pub(crate) async fn send_test_rim_approve(&self, stamp: rim::RimRequestStamp) -> Result<bool> {
        self.send_rim_approve_with_mode(stamp, || true).await
    }

    async fn send_rim_approve_with_mode(
        &self, stamp: rim::RimRequestStamp, enforce: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let mut permit = Some(self.tx.reserve().await
            .map_err(|_| anyhow::anyhow!("Failed to queue RIM_APPROVE"))?);
        if let Some(Some(result)) = self.with_current_ticket_epoch(stamp.epoch(), || {
            enforce().then(|| {
                permit.take().expect("reserved permit").send(NetlinkSendRequest::RimApprove(stamp))
            })
        }) {
            result?;
            return Ok(true);
        }
        permit.take().expect("reserved permit").send(NetlinkSendRequest::Deny(stamp.trans_id()))?;
        Ok(false)
    }

    pub async fn send_deny(&self, trans_id: u64) -> Result<()> {
        self.tx
            .send(NetlinkSendRequest::Deny(trans_id))
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue DENY"))
    }

    /// Every nonzero ticket must publish its audit correlation metadata
    /// before TX can receive TICKET_ADD. Ok(false) means the audit store
    /// was full and optional cache admission was skipped.
    pub(crate) async fn send_ticket_add(
        &self, ticket: TicketPayload, metadata: TicketAuditMetadata,
    ) -> Result<bool> {
        self.enqueue_ticket_add(ticket, Some(metadata)).await
    }

    /// Only the reserved ID 0 (NotManaged / silent directory preload) is
    /// exempt from correlation. These tickets do not emit Ticket INFO.
    pub(crate) async fn send_id0_ticket_add(&self, ticket: TicketPayload) -> Result<()> {
        self.enqueue_ticket_add(ticket, None).await.map(|_| ())
    }

    #[cfg(test)]
    pub(crate) fn set_test_audit_capacity(&mut self, limit: usize) {
        self.test_audit_capacity = Some(limit);
    }

    async fn enqueue_ticket_add(
        &self, ticket: TicketPayload, metadata: Option<TicketAuditMetadata>,
    ) -> Result<bool> {
        let limit = TICKET_AUDIT_MAX_RECORDS;
        #[cfg(test)]
        let limit = self.test_audit_capacity.unwrap_or(limit);
        self.enqueue_ticket_add_in_store(ticket, metadata, &TICKET_AUDIT_RECORDS, limit).await
    }

    async fn enqueue_ticket_add_in_store(
        &self, ticket: TicketPayload, metadata: Option<TicketAuditMetadata>,
        store: &TicketAuditStore, limit: usize,
    ) -> Result<bool> {
        anyhow::ensure!(ticket.epoch != 0, "TICKET_ADD requires a nonzero epoch");
        anyhow::ensure!(ticket.uses_left != 0, "TICKET_ADD requires nonzero uses");
        anyhow::ensure!(
            !self.ticket_transition_active(),
            "TICKET_ADD suspended during epoch transition"
        );
        ticket_wire_flags(ticket.flags)?;
        let numeric_id = parse_wire_ticket_id(&ticket.ticket_id)?;
        // Protect every producer, including ID 0 and directory preload.
        let connect = crate::ticket::CONNECT_MASK;
        let abstract_flag = crate::ticket::TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT;
        if ticket.op & connect != 0 || ticket.flags & abstract_flag != 0 {
            anyhow::ensure!(
                ticket.op == connect && ticket.flags & abstract_flag != 0
                    && ticket.flags & (teal_policy_engine::raw::TEAL_TICKET_FLG_SILENT_IO
                        | teal_policy_engine::raw::TEAL_TICKET_FLG_NAMELESS_IPC) != 0
                    && numeric_id != 0 && ticket.target_dev == 0 && ticket.target_ino == 0
                    && ticket.new_target_dev == 0 && ticket.new_target_ino == 0
                    && metadata.as_ref().is_some_and(|meta| meta.object == "-"),
                "CONNECT cache requires explicit abstract IPC scope"
            );
        }
        match &metadata {
            Some(meta) => anyhow::ensure!(
                numeric_id != 0 && meta.epoch == ticket.epoch
                    && meta.ticket_id == ticket.ticket_id && meta.uid == ticket.uid,
                "TICKET_ADD correlation identity mismatch"
            ),
            None => anyhow::ensure!(
                numeric_id == 0, "TICKET_ADD requires audit metadata for a nonzero ticket ID"
            ),
        }
        // Cancellation, a full queue, or a closed receiver before reservation
        // cannot leave metadata behind. Do not hold the publication lock
        // during this await (management must be able to start a transition).
        let permit = self.tx.reserve().await
            .map_err(|_| anyhow::anyhow!("Failed to queue TICKET_ADD"))?;
        self.with_current_ticket_epoch(ticket.epoch, || -> Result<bool> {
            anyhow::ensure!(!self.tx.is_closed(), "Failed to queue TICKET_ADD");
            if let Some(meta) = metadata {
                let key = ticket_audit_key(meta.epoch, &meta.ticket_id);
                // The single production NlWriter and its clones serialize
                // all insertions under this publication lock. Sweeps only
                // remove entries. Check len BEFORE taking a DashMap entry
                // lock (len itself reads the shards).
                if store.len() >= limit {
                    anyhow::ensure!(!store.contains_key(&key), "Duplicate TICKET_ADD correlation key");
                    count_ticket_audit_capacity_skip();
                    return Ok(false);
                }
                match store.entry(key) {
                    dashmap::mapref::entry::Entry::Occupied(_) => {
                        anyhow::bail!("Duplicate TICKET_ADD correlation key");
                    }
                    dashmap::mapref::entry::Entry::Vacant(entry) => {
                        // Release the DashMap guard before exposing the message.
                        drop(entry.insert(TicketAuditRecord::new(meta)));
                    }
                }
            }
            // No await or fallible operation between publishing and sending.
            // A receiver can still disappear after the is_closed check.
            // This is queue admission, NOT TX success or a kernel ACK.
            permit.send(NetlinkSendRequest::TicketAdd(ticket))?;
            Ok(true)
        }).ok_or_else(|| anyhow::anyhow!("TICKET_ADD rejected: stale epoch or active transition"))?
    }

    async fn send_mode_switch(&self, request: ModeSwitchRequest) -> Result<()> {
        request.validate()?;
        ensure_ready_supported()?;
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(NetlinkSendRequest::ModeSwitch(request, ack))
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue MODE_SWITCH"))?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| anyhow::anyhow!("MODE_SWITCH ACK timed out"))?
            .map_err(|_| anyhow::anyhow!("Netlink sender stopped before MODE_SWITCH ACK"))?
    }

    /// Never replay an uncertain MODE_SWITCH. STATUS is queued on the same
    /// TX worker after the command, even when its ACK was lost.
    pub async fn mode_switch_verified(
        &self,
        request: ModeSwitchRequest,
    ) -> Result<ModeSwitchOutcome> {
        request.validate()?;
        ensure_ready_supported()?;
        anyhow::ensure!(
            request.is_noop() || self.ticket_transition_active(),
            "MODE_SWITCH requires the ticket transition gate"
        );
        let ack = self.send_mode_switch(request).await;
        let status = self
            .guard_status()
            .await
            .context("MODE_SWITCH STATUS unavailable")?;
        let outcome = reconcile_mode_switch(&request, ack.is_ok(), &status)?;
        if let Err(error) = ack {
            eprintln!(
                "{}[WARN] MODE_SWITCH ACK failed ({error:#}); STATUS verified {outcome:?}",
                ktime_prefix()
            );
        }
        Ok(outcome)
    }

    /// Stage a Guard generation. Phase 1 does not change active policy or Epoch.
    pub async fn guard_begin(&self, begin: GuardBegin) -> Result<()> {
        ensure_guard_supported()?;
        begin.validate()?;
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(NetlinkSendRequest::GuardBegin(begin, ack))
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue GUARD_BEGIN"))?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| anyhow::anyhow!("GUARD_BEGIN ACK timed out"))?
            .map_err(|_| anyhow::anyhow!("Guard worker exited"))?
    }

    pub async fn guard_add(&self, tx_id: u64, index: u32, entry: GuardEntry) -> Result<()> {
        ensure_guard_supported()?;
        anyhow::ensure!(
            tx_id != 0 && (index as usize) < GUARD_MAX_ENTRIES,
            "invalid Guard tx_id/index"
        );
        entry.validate()?;
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(NetlinkSendRequest::GuardAdd {
                tx_id,
                index,
                entry,
                ack,
            })
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue GUARD_ADD"))?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| anyhow::anyhow!("GUARD_ADD ACK timed out"))?
            .map_err(|_| anyhow::anyhow!("Guard worker exited"))?
    }

    pub async fn guard_abort(&self, tx_id: u64) -> Result<()> {
        ensure_guard_supported()?;
        anyhow::ensure!(tx_id != 0, "invalid Guard tx_id");
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(NetlinkSendRequest::GuardAbort(tx_id, ack))
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue GUARD_ABORT"))?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| anyhow::anyhow!("GUARD_ABORT ACK timed out"))?
            .map_err(|_| anyhow::anyhow!("Guard worker exited"))?
    }

    pub async fn guard_status(&self) -> Result<GuardStatus> {
        ensure_guard_supported()?;
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(NetlinkSendRequest::GuardStatus(ack))
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue GUARD_STATUS"))?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| anyhow::anyhow!("GUARD_STATUS timed out"))?
            .map_err(|_| anyhow::anyhow!("Guard worker exited"))?
    }

    /// Optional read-only query; never queue behind a full TX channel or
    /// require INFO_STATUS support for READY v8.
    pub async fn info_status(&self) -> Result<info_status::KernelInfoStatus> {
        let expected_rx_portid = get_rx_portid();
        anyhow::ensure!(expected_rx_portid != 0, "INFO_STATUS RX registration missing");
        let deadline = Instant::now() + info_status::QUERY_BUDGET;
        let (reply, rx) = oneshot::channel();
        self.tx.try_send_diagnostic(NetlinkSendRequest::InfoStatus {
            expected_rx_portid, deadline, reply,
        })?;
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), rx)
            .await
            .context("INFO_STATUS query deadline expired")?
            .context("INFO_STATUS worker exited")?
    }

    /// Complete RECOVERING only after policy and worker initialization.
    /// READY is bound to the active committed Epoch and Guard SHA-256.
    pub async fn daemon_ready_verified(
        &self,
        epoch: u32,
        expected_sha256: [u8; 32],
        expected_mode: u32,
    ) -> Result<GuardStatus> {
        ensure_ready_supported()?;
        anyhow::ensure!(epoch != 0, "DAEMON_READY requires a nonzero Epoch");
        let before = self.guard_status().await?;
        anyhow::ensure!(
            before.matches_generation(epoch, expected_mode, expected_sha256),
            "DAEMON_READY precondition failed: epoch={epoch}, kernel={before:?}"
        );
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(NetlinkSendRequest::DaemonReady {
                epoch,
                sha256: expected_sha256,
                ack,
            })
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue DAEMON_READY"))?;
        let ack = match tokio::time::timeout(Duration::from_secs(5), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(anyhow::anyhow!("Netlink sender stopped before DAEMON_READY ACK")),
            Err(_) => Err(anyhow::anyhow!("DAEMON_READY ACK timed out")),
        };
        let after = self.guard_status().await?;
        anyhow::ensure!(
            after.daemon_ready && after.matches_generation(epoch, expected_mode, expected_sha256),
            "DAEMON_READY outcome uncertain: ACK={ack:?}, kernel={after:?}"
        );
        if let Err(error) = ack {
            eprintln!(
                "{}[WARN] DAEMON_READY ACK failed ({error:#}); STATUS verified READY",
                ktime_prefix()
            );
        }
        Ok(after)
    }

    /// COMMIT is valid only after all BEGIN/ADD ACKs. On timeout the result
    /// is UNKNOWN: use GUARD_STATUS to reconcile, not a blind retry.
    pub async fn guard_commit(&self, epoch: u32, tx_id: u64, sha256: [u8; 32]) -> Result<()> {
        ensure_guard_commit_supported()?;
        anyhow::ensure!(epoch != 0 && tx_id != 0, "invalid COMMIT epoch/tx_id");
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(NetlinkSendRequest::CommitGuard {
                epoch,
                tx_id,
                sha256,
                ack,
            })
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue Guard COMMIT"))?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| anyhow::anyhow!("Guard COMMIT ACK timed out: reconcile using STATUS"))?
            .map_err(|_| anyhow::anyhow!("Netlink sender stopped during Guard COMMIT"))?
    }

    /// Rebind a previously committed Guard to next Epoch (e.g. FLUSH).
    pub async fn guard_reuse(&self, epoch: u32, sha256: [u8; 32]) -> Result<()> {
        ensure_guard_commit_supported()?;
        anyhow::ensure!(epoch != 0, "invalid REUSE epoch");
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(NetlinkSendRequest::ReuseGuard { epoch, sha256, ack })
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue Guard REUSE"))?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| anyhow::anyhow!("Guard REUSE ACK timed out: reconcile using STATUS"))?
            .map_err(|_| anyhow::anyhow!("Netlink sender stopped during Guard REUSE"))?
    }

    /// Compatibility entrypoint for the existing daemon STARTUP ONLY.
    /// This intentionally no longer sends an unguarded POLICY_UPDATE.
    /// Policy replacement MUST use sync_guard_manifest(new_bundle), while
    /// FLUSH MUST use reuse_guard_verified().
    pub async fn send_sync_epoch(&self, epoch: u32) -> Result<()> {
        ensure_guard_commit_supported()?;
        let current = crate::bundle::policy_snapshot();
        let manifest = compile_guard_manifest(&current.bundle)?;
        let before = self.guard_status().await?;
        let _status = self
            .sync_guard_manifest(&manifest, before.last_epoch, epoch)
            .await?;
        eprintln!(
            "{}[INFO] Initial Guard synchronized: epoch={}, entries={}",
            ktime_prefix(),
            epoch,
            manifest.entries.len()
        );
        Ok(())
    }
}

// The control (TX) socket receives all ACKs and GUARD_STATUS replies.
// SO_RCVBUF is per-socket: the large RX socket buffer does not cover TX.
fn configure_tx_receive_buffer(sock: &NlSocketHandle) -> Result<i32> {
    const TX_RCVBUF_BYTES: i32 = 4 * 1024 * 1024;
    let fd = sock.as_raw_fd();
    let optlen = std::mem::size_of::<i32>() as libc::socklen_t;
    let arg = (&TX_RCVBUF_BYTES as *const i32).cast::<libc::c_void>();
    let forced =
        unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, arg, optlen) };
    if forced != 0 {
        // CAP_NET_ADMIN may be absent: try an ordinary SO_RCVBUF instead.
        let ordinary =
            unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, arg, optlen) };
        anyhow::ensure!(
            ordinary == 0,
            "TX socket receive-buffer setup failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let mut effective: i32 = 0;
    let mut actual_len = optlen;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut effective as *mut i32).cast::<libc::c_void>(),
            &mut actual_len,
        )
    };
    anyhow::ensure!(
        rc == 0 && actual_len == optlen && effective > 0,
        "TX SO_RCVBUF verification failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(effective)
}

// ENOBUFS on recvmsg means Netlink delivery was lost. Only read-only
// GUARD_STATUS can be safely reissued; do NOT blindly retry COMMIT/REUSE/READY.
fn is_netlink_receive_overrun(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.raw_os_error() == Some(libc::ENOBUFS))
    })
}

// ==========================================
// 3. ソケット初期化とメイン処理
// ==========================================

/// カーネルの "teal_ctrl" ファミリーを解決し、非同期ソケットを準備する
/// 戻り値: (送信用ハンドル, Decisionワーカー用Receiver, Auditワーカー用Receiver)
pub async fn init_socket() -> Result<(
    NlWriter,
    mpsc::Receiver<TealNetlinkMessage>,
    mpsc::Receiver<TealNetlinkMessage>,
)> {
    let (writer, decision, audit, _, _, _) = init_socket_inner(false, false, false).await?;
    Ok((writer, decision, audit))
}

/// C5c5c2: optional tracked RX entry point. Main continues to use the
/// legacy entry point until the approved AUDIT shutdown is integrated.
/// TX ownership is addressed in C5c5c3.
pub async fn init_socket_tracked_rx() -> Result<(
    NlWriter,
    mpsc::Receiver<TealNetlinkMessage>,
    mpsc::Receiver<TealNetlinkMessage>,
    NetlinkRxWorker,
)> {
    let (writer, decision, audit, _, rx, _) = init_socket_inner(true, false, false).await?;
    Ok((writer, decision, audit, rx.expect("tracked RX requested")))
}

/// Optional managed transport with independent AUDIT REQ and INFO receivers.
/// Order: writer, Decision REQ, Audit REQ, INFO, session.
/// No normal-runtime integration yet.
pub async fn init_socket_tracked() -> Result<(
    NlWriter,
    mpsc::Receiver<TealNetlinkMessage>,
    mpsc::Receiver<TealNetlinkMessage>,
    mpsc::Receiver<TealNetlinkMessage>,
    ManagedNetlinkSession,
)> {
    let (writer, decision, audit, info, rx, tx) = init_socket_inner(true, true, true).await?;
    let session = session::NetlinkSession::new(rx.expect("tracked RX"), tx.expect("tracked TX"), writer.tx.clone());
    Ok((writer, decision, audit, info.expect("split INFO requested"), session))
}

async fn init_socket_inner(tracked_rx: bool, tracked_tx: bool, split_audit: bool) -> Result<(
    NlWriter,
    mpsc::Receiver<TealNetlinkMessage>,
    mpsc::Receiver<TealNetlinkMessage>,
    Option<mpsc::Receiver<TealNetlinkMessage>>,
    Option<NetlinkRxWorker>,
    Option<NetlinkTxWorker>,
)> {
    // --- 1. ソケット接続とファミリー解決 ---
    let mut rx_sock = NlSocketHandle::connect(NlFamily::Generic, None, &[])?;

    let fd = rx_sock.as_raw_fd();
    // Bind the RX peer to kernel port 0. Linux Netlink connected sockets
    // reject unicast from other port IDs; nlmsg_pid is not authentication.
    let mut kernel_peer: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel_peer.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    if unsafe {
        libc::connect(
            fd,
            (&kernel_peer as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } != 0 {
        return Err(std::io::Error::last_os_error()).context("connect RX to kernel peer");
    }
    let size: i32 = 16 * 1024 * 1024; // ★ 16MB に変更

    unsafe {
        // ★ SO_RCVBUFFORCE を使用して rmem_max をバイパス
        let ret = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &size as *const _ as *const libc::c_void,
            std::mem::size_of_val(&size) as libc::socklen_t,
        );

        // CAP_NET_ADMIN がない等の理由で失敗した場合は通常の SO_RCVBUF にフォールバック
        if ret < 0 {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of_val(&size) as libc::socklen_t,
            );
        }
    }

    let family_id = rx_sock.resolve_genl_family("teal_ctrl")?;
    verify_kernel_rx_peer(fd)?;
    let rx_portid = local_rx_portid(fd)?;
    eprintln!(
        "{}[INFO] Resolved teal_ctrl family ID: {}",
        ktime_prefix(),
        family_id
    );

    // --- 2. REGISTER 送信 (同期ハンドシェイク) ---
    let mut attrs = GenlBuffer::new();
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::Lane,
        1u32.to_ne_bytes().as_ref(),
    )?);

    let genlhdr = Genlmsghdr::new(TealCmd::Register, 1, attrs);
    let mut nlhdr = Nlmsghdr::new(
        None,
        family_id,
        NlmFFlags::new(&[NlmF::Request, NlmF::Ack]),
        None,
        None,
        NlPayload::Payload(genlhdr),
    );
    let rx_seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    nlhdr.nl_seq = rx_seq;
    rx_sock.send(nlhdr)?;
    // REGISTER has both a Generic Netlink reply and a successful ACK.
    // Accept capability/identity values only from the reply for our request.
    let registered = loop {
        let reply = rx_sock
            .recv::<u16, Genlmsghdr<TealCmd, TealAttr>>()?
            .ok_or_else(|| anyhow::anyhow!("REGISTER socket closed"))?;
        if let Some(parsed) = parse_rx_register_reply(
            reply, family_id, rx_seq, rx_portid, crate::evidence::rim_boot_id(),
        )? {
            break parsed;
        }
    };
    // Publish existing capability state only after the entire reply passed.
    KERNEL_GUARD_VERSION.store(registered.guard_version as u32, Ordering::Release);
    KERNEL_GUARD_COMMIT_VERSION.store(registered.commit_version as u32, Ordering::Release);
    KERNEL_READY_VERSION.store(registered.ready_version as u32, Ordering::Release);
    KERNEL_RUNTIME_MODE.store(registered.runtime_mode, Ordering::Release);
    KERNEL_NEXT_EPOCH.store(registered.next_epoch, Ordering::Release);
    set_rx_portid(rx_portid);
    eprintln!(
        "{}[INFO] REGISTER next kernel Epoch: {}",
        ktime_prefix(),
        registered.next_epoch
    );

    // RXとは独立したTXソケット。GUARD_STATUS/ACKはこのソケットで受信する。
    // RX受信バッファの16MB設定はTXには適用されないため別途設定する。
    let mut tx_sock = NlSocketHandle::connect(NlFamily::Generic, None, &[])?;
    let tx_rcvbuf = configure_tx_receive_buffer(&tx_sock)?;
    eprintln!(
        "{}[INFO] Netlink TX SO_RCVBUF effective={} bytes",
        ktime_prefix(),
        tx_rcvbuf
    );

    // TX REGISTER
    let mut attrs = GenlBuffer::new();
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::Lane,
        2u32.to_ne_bytes().as_ref(),
    )?);

    let genlhdr = Genlmsghdr::new(TealCmd::Register, 1, attrs);

    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);

    let mut nlhdr = Nlmsghdr::new(
        None,
        family_id,
        NlmFFlags::new(&[NlmF::Request, NlmF::Ack]),
        None,
        None,
        NlPayload::Payload(genlhdr),
    );

    nlhdr.nl_seq = seq;
    tx_sock.send(nlhdr)?;

    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };

    let rc = unsafe {
        libc::setsockopt(
            tx_sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const _ as *const libc::c_void,
            std::mem::size_of_val(&timeout) as libc::socklen_t,
        )
    };

    anyhow::ensure!(
        rc == 0,
        "TX SO_RCVTIMEO failed: {}",
        std::io::Error::last_os_error()
    );

    // TX REGISTERのACKを待つ
    loop {
        let reply = tx_sock
            .recv::<u16, Genlmsghdr<TealCmd, TealAttr>>()?
            .ok_or_else(|| anyhow::anyhow!("TX REGISTER socket closed"))?;

        if reply.nl_seq != seq {
            continue;
        }

        match reply.nl_payload {
            NlPayload::Ack(_) => {
                eprintln!(
                    "{}[INFO] TX REGISTER acknowledged: portid={:?}",
                    ktime_prefix(),
                    tx_sock.pid()
                );
                break;
            }
            NlPayload::Err(e) => {
                anyhow::bail!("TX REGISTER failed: {:?}", e);
            }
            _ => continue,
        }
    }

    // Retain exactly the immutable identity decoded from our RX REGISTER.
    // Only attach it to the paired writer/worker after TX has joined.
    // Missing legacy fields are never inferred from INFO_STATUS or Epoch.
    let registration_identity = registered.identity;
    match registration_identity {
        Some(identity) => eprintln!(
            "{}[INFO] REGISTER identity generation={} rx_portid={} boot_id={:?}",
            ktime_prefix(), identity.generation(), identity.rx_portid(), identity.boot_id()
        ),
        None => eprintln!("{}[INFO] REGISTER identity unavailable (legacy reply)", ktime_prefix()),
    }

    // Only the managed path changes I/O timeouts after REGISTER.
    if tracked_rx {
        configure_tracked_rx_timeout(&rx_sock)?;
    }
    if tracked_tx {
        configure_tracked_tx_timeouts(&tx_sock)?;
    }
    let tx_sock = Arc::new(StdMutex::new(tx_sock));
    let ticket_transition = Arc::new(AtomicBool::new(false));
    let (tx_decision, rx_decision) = mpsc::channel(1024);
    let (tx_audit, rx_audit) = mpsc::channel(1024);
    let (tx_info, rx_info) = if split_audit {
        let (sender, receiver) = mpsc::channel(1024);
        (Some(sender), Some(receiver))
    } else {
        (None, None)
    };

    let (send_tx, tx_worker) = if tracked_tx {
        let (sender, receiver, control) = tx::TxSender::tracked(10240);
        let transition = Arc::clone(&ticket_transition);
        let worker = tx::TxWorker::spawn(
            Arc::clone(&tx_sock), receiver, control, tokio::runtime::Handle::current(),
            move |req, socket, control| {
                dispatch_netlink_request(req, socket, family_id, &transition, Some(control))
            },
        ).context("spawn tracked Netlink TX")?;
        (sender, Some(worker))
    } else {
        let (sender, receiver) = mpsc::channel(10240);
        let worker_sock = Arc::clone(&tx_sock);
        let transition = Arc::clone(&ticket_transition);
        tokio::spawn(async move {
            netlink_send_worker_loop(receiver, worker_sock, family_id, transition).await;
        });
        (tx::TxSender::legacy(sender), None)
    };

    let nl_tx = NlWriter {
        tx: send_tx,
        family_id,
        registration_identity,
        ticket_transition,
        ticket_publication: Arc::new(StdMutex::new(())),
        #[cfg(test)]
        test_epoch: None,
        #[cfg(test)]
        test_audit_capacity: None,
    };

    if tracked_rx {
        // If RX creation fails, dropping the writer closes the TX input;
        // no receiver thread was launched and no READY was published.
        let rx_worker = rx::RxWorker::spawn_registered(
            rx_sock, tx_decision, tx_audit, tx_info, registration_identity,
            move |sock| receive_tracked_rx(sock, family_id),
        ).context("spawn tracked Netlink RX")?;
        return Ok((nl_tx, rx_decision, rx_audit, rx_info, Some(rx_worker), tx_worker));
    }

    // RX REGISTER supplied the kernel-owned runtime mode. Never send
    // MODE_SWITCH(0) at daemon startup: this would silently disable ENFORCE.

    // --- 5. 受信スレッドの起動 ---
    thread::spawn(move || {
        eprintln!(
            "{}[INFO] Netlink dedicated receiver thread started.",
            ktime_prefix()
        );
        enum Incoming {
            Request(Box<TealReq>),
            Information(TealInfo),
            Ignore,
            Error(String),
        }
        loop {
            // Parse the message while holding the socket guard: neli 0.6 may
            // return data borrowed from its internal receive buffer.
            let incoming = {
                match rx_sock.recv::<u16, Genlmsghdr<TealCmd, TealAttr>>() {
                    Ok(Some(msg)) => match msg.nl_payload {
                        NlPayload::Payload(genl) => match genl.cmd {
                            TealCmd::Req => match parse_req_msg(&genl) {
                                Ok(req) => Incoming::Request(Box::new(req)),
                                Err(e) => Incoming::Error(format!("REQ parse failed: {e}")),
                            },
                            TealCmd::Info => match parse_info_msg(&genl) {
                                Ok(info) => Incoming::Information(info),
                                Err(e) => {
                                    crate::types::INFO_PARSE_FAILED.fetch_add(1, Ordering::Relaxed);
                                    Incoming::Error(format!("INFO parse failed: {e}"))
                                }
                            },
                            _ => Incoming::Ignore,
                        },
                        NlPayload::Ack(_) => Incoming::Ignore,
                        _ => Incoming::Ignore,
                    },
                    Ok(None) => Incoming::Ignore,
                    Err(e) => Incoming::Error(format!("{:?}", e)),
                }
            };
            match incoming {
                Incoming::Request(req) => {
                    let is_audit = (req.flags & 1) != 0;
                    let _ = if is_audit {
                        tx_audit.blocking_send(TealNetlinkMessage::Req(req))
                    } else {
                        tx_decision.blocking_send(TealNetlinkMessage::Req(req))
                    };
                }
                Incoming::Information(info) => {
                    if tx_audit.blocking_send(TealNetlinkMessage::Info(info)).is_err() {
                        crate::types::INFO_AUDIT_QUEUE_FAILED.fetch_add(1, Ordering::Relaxed);
                        eprintln!("{}[ERROR] INFO audit channel closed", ktime_prefix());
                    }
                }
                Incoming::Ignore => {}
                Incoming::Error(err_str) => {
                    if err_str.contains("EAGAIN")
                        || err_str.contains("WouldBlock")
                        || err_str.contains("timed out")
                        || err_str.contains("Resource temporarily unavailable")
                    {
                        continue;
                    }
                    eprintln!("{}[ERROR-NETLINK] recv: {}", ktime_prefix(), err_str);
                }
            }
        }
    });

    // 準備が整った nl_tx (Sender内包) を返す
    Ok((nl_tx, rx_decision, rx_audit, None, None, None))
}

// Bounded idle wakeup for managed RX only. The normal RX path and
// REGISTER/TX I/O are unchanged. No change to the READY wire protocol.
fn configure_tracked_rx_timeout(sock: &NlSocketHandle) -> Result<()> {
    let timeout = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of_val(&timeout) as libc::socklen_t,
        )
    };
    anyhow::ensure!(rc == 0, "RX SO_RCVTIMEO failed: {}", std::io::Error::last_os_error());
    Ok(())
}

fn classify_tracked_receive_error(error: &anyhow::Error) -> rx::Received {
    use rx::Received;
    for cause in error.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if io.raw_os_error() == Some(libc::ENOBUFS) {
                return Received::Overrun(format!("{error:#}"));
            }
            if matches!(io.kind(), std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) {
                return Received::Idle;
            }
            return Received::Fatal(format!("{error:#}"));
        }
    }
    // neli 0.6 may wrap socket errors as textual errors rather than retain
    // the io::Error source. Keep an explicit, narrow compatibility fallback.
    let detail = format!("{error:#}");
    if detail.contains("ENOBUFS") || detail.contains("No buffer space available")
        || detail.contains("os error 105") {
        Received::Overrun(detail)
    } else if detail.contains("EAGAIN") || detail.contains("WouldBlock")
        || detail.contains("Resource temporarily unavailable")
        || detail.contains("timed out") || detail.contains("Interrupted system call")
    {
        Received::Idle
    } else {
        Received::Fatal(detail)
    }
}

#[derive(Debug)]
struct RxRegisterReply {
    next_epoch: u32,
    guard_version: u16,
    commit_version: u16,
    runtime_mode: u32,
    ready_version: u16,
    identity: Option<registration::RegistrationIdentity>,
}

fn parse_rx_register_reply(
    reply: Nlmsghdr<u16, Genlmsghdr<TealCmd, TealAttr>>,
    family_id: u16,
    expected_seq: u32,
    local_port: u32,
    boot_id: Option<uuid::Uuid>,
) -> Result<Option<RxRegisterReply>> {
    if reply.nl_seq != expected_seq {
        return Ok(None);
    }
    match reply.nl_payload {
        NlPayload::Payload(genl)
            if reply.nl_type == family_id && genl.cmd == TealCmd::Register =>
        {
            let identity = registration::decode(&genl, local_port, boot_id)?;
            Ok(Some(RxRegisterReply {
                next_epoch: parse_register_epoch(&genl)?,
                guard_version: parse_guard_capability(&genl)?,
                commit_version: parse_guard_commit_capability(&genl)?,
                runtime_mode: parse_register_runtime_mode(&genl)?,
                ready_version: parse_register_ready_version(&genl)?,
                identity,
            }))
        }
        NlPayload::Err(e) => anyhow::bail!("RX REGISTER failed: {e:?}"),
        _ => Ok(None),
    }
}

/// Read the actual bound socket address, not a pid supplied in a message.
/// The same fd is later owned by the RX worker.
fn local_rx_portid(fd: std::os::fd::RawFd) -> Result<u32> {
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
    if unsafe { libc::getsockname(fd, (&mut addr as *mut libc::sockaddr_nl).cast(), &mut len) } != 0 {
        return Err(std::io::Error::last_os_error()).context("read RX socket address");
    }
    anyhow::ensure!(
        len as usize == std::mem::size_of_val(&addr)
            && addr.nl_family == libc::AF_NETLINK as libc::sa_family_t
            && addr.nl_pid != 0 && addr.nl_groups == 0,
        "invalid RX Netlink local address"
    );
    Ok(addr.nl_pid)
}

/// Verify the connected peer after family discovery, before REGISTER.
/// The socket is privately owned by the RX worker and has no multicast
/// subscriptions. Linux netlink unicast filters by the actual sender port.
fn verify_kernel_rx_peer(fd: std::os::fd::RawFd) -> Result<()> {
    let mut peer: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    if unsafe { libc::getpeername(fd, (&mut peer as *mut libc::sockaddr_nl).cast(), &mut len) } != 0 {
        return Err(std::io::Error::last_os_error()).context("verify RX kernel peer");
    }
    anyhow::ensure!(
        len as usize == std::mem::size_of_val(&peer)
            && peer.nl_family == libc::AF_NETLINK as libc::sa_family_t
            && peer.nl_pid == 0 && peer.nl_groups == 0,
        "RX peer is not kernel unicast port 0"
    );
    Ok(())
}

// The production RX socket is connected to kernel port 0 before REGISTER
// and has no multicast memberships. Do not use nlmsg_pid as sender identity.
// neli's typed recv does not expose the recvmsg peer or MSG_TRUNC; failures
// before a message is decoded are transport failures, not counted INFO.
fn receive_tracked_rx(sock: &mut NlSocketHandle, family_id: u16) -> rx::Received {
    use rx::Received;
    match sock.recv::<u16, Genlmsghdr<TealCmd, TealAttr>>() {
        Ok(Some(msg)) => classify_tracked_message(msg, family_id),
        Ok(None) => Received::Idle,
        Err(e) => classify_tracked_receive_error(&anyhow::Error::new(e)),
    }
}

fn classify_tracked_message(
    msg: Nlmsghdr<u16, Genlmsghdr<TealCmd, TealAttr>>, family_id: u16,
) -> rx::Received {
    use rx::{Received, RxKind};
    if msg.nl_type == libc::NLMSG_OVERRUN as u16 {
        return Received::Overrun("NLMSG_OVERRUN".into());
    }
    // 0x10 is NLMSG_MIN_TYPE; leave ACK/error/control handling unchanged.
    // A matching command number alone is not a TEAL message.
    if msg.nl_type >= 0x10 && msg.nl_type != family_id {
        return Received::UnexpectedFamily;
    }
    match msg.nl_payload {
        NlPayload::Payload(genl) if msg.nl_type == family_id => match genl.cmd {
            TealCmd::Req if rim::has_rim_attributes(&genl) => {
                // Only the tracked, kernel-connected RX path can admit a
                // marked request. A partial marker never enters ordinary REQ.
                match rim::decode_marked_request(&genl) {
                    Ok(req) => Received::RimRequest(Box::new(req)),
                    Err(e) => Received::Malformed(RxKind::Request, format!("{e:#}")),
                }
            }
            TealCmd::Req => match parse_req_msg(&genl) {
                Ok(req) => Received::Request(Box::new(req)),
                Err(e) => Received::Malformed(RxKind::Request, format!("{e:#}")),
            },
            TealCmd::Info if rim_final::has_final_marker(&genl) => {
                match rim_final::decode(&genl) {
                    Ok(event) => Received::RimFinal(Box::new(event)),
                    Err(e) => Received::Malformed(RxKind::Info, format!("{e:#}")),
                }
            }
            TealCmd::Info => match parse_info_msg(&genl) {
                Ok(info) => Received::Info(info),
                Err(e) => Received::Malformed(RxKind::Info, format!("{e:#}")),
            },
            _ => Received::Ignore,
        },
        NlPayload::Err(e) => Received::Fatal(format!("RX Netlink error: {e:?}")),
        _ => Received::Ignore,
    }
}

#[cfg(test)]
mod tracked_rx_transport_tests {
    use super::*;

    #[test]
    fn c5e3a_only_matching_family_info_is_classified() {
        use rx::{Received, RxKind};
        let family = 32u16;
        let message = |id| Nlmsghdr::new(
            None, id, NlmFFlags::new(&[]), None, None,
            NlPayload::Payload(Genlmsghdr::new(TealCmd::Info, 1, GenlBuffer::new())),
        );
        // Same command number but different family: not INFO, even if
        // the payload would otherwise parse as malformed TEAL INFO.
        assert!(matches!(classify_tracked_message(message(family + 1), family),
            Received::UnexpectedFamily));
        assert!(matches!(classify_tracked_message(message(family), family),
            Received::Malformed(RxKind::Info, _)));
    }

    #[test]
    fn c5c5c2_classify_socket_receive_errors() {
        use rx::Received;
        for code in [libc::EAGAIN, libc::EINTR, libc::ETIMEDOUT] {
            let error = anyhow::Error::new(std::io::Error::from_raw_os_error(code));
            assert!(matches!(classify_tracked_receive_error(&error), Received::Idle));
        }
        let overrun = anyhow::Error::new(std::io::Error::from_raw_os_error(libc::ENOBUFS));
        assert!(matches!(classify_tracked_receive_error(&overrun), Received::Overrun(_)));
        let fatal = anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EBADF));
        assert!(matches!(classify_tracked_receive_error(&fatal), Received::Fatal(_)));
        assert!(matches!(
            classify_tracked_receive_error(&anyhow::anyhow!("Resource temporarily unavailable")),
            Received::Idle
        ));
    }

    // No TEAL kernel REGISTER or daemon state changes. Exercise the actual
    // neli socket timeout on the target Linux host; keep it explicit because
    // some unit-test environments disallow creating Netlink sockets.
    #[test]
    #[ignore]
    fn c5c5c2_live_idle_netlink_timeout() {
        let (done, result) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut sock = NlSocketHandle::connect(NlFamily::Generic, None, &[]).unwrap();
            configure_tracked_rx_timeout(&sock).unwrap();
            let before = Instant::now();
            let received = receive_tracked_rx(&mut sock, 0x10);
            done.send((received, before.elapsed())).unwrap();
        });
        let (received, elapsed) = result.recv_timeout(Duration::from_secs(5)).unwrap();
        handle.join().unwrap();
        assert!(matches!(received, rx::Received::Idle), "{received:?}");
        assert!(elapsed < Duration::from_secs(5));
    }
}

// ==========================================
// 4. TLV パースヘルパー (C -> Rust)
// ==========================================

fn parse_req_msg(genl_msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<TealReq> {
    anyhow::ensure!(!rim_final::has_final_marker(genl_msg), "RIM_FINAL is not a REQ");
    if rim::has_rim_attributes(genl_msg) {
        // Legacy RX and ordinary REQ parsing must never admit marked traffic.
        // Only classify_tracked_message can select the dedicated RIM lane.
        let _ = rim::decode_marked_request(genl_msg)?;
        anyhow::bail!("RIM REQ requires dedicated tracked RX");
    }
    parse_req_context(genl_msg)
}

fn parse_req_context(genl_msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<TealReq> {
    let mut req = TealReq::default();

    for attr in genl_msg.get_attr_handle().iter() {
        match attr.nla_type.nla_type {
            TealAttr::TransId => {
                req.trans_id = u64::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::ReqEpoch => {
                anyhow::ensure!(req.request_epoch.is_none(), "duplicate REQ epoch");
                req.request_epoch = Some(u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?));
            }
            TealAttr::Pid => req.pid = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?),
            TealAttr::Ppid => req.ppid = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?),
            TealAttr::SessionId => {
                req.session_id = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::Uid => req.uid = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?),
            TealAttr::Gid => req.gid = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?),
            TealAttr::ProgDev => {
                req.prog_dev = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::ProgIno => {
                req.prog_ino = u64::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::TargetDev => {
                req.target_dev = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::TargetIno => {
                req.target_ino = u64::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::ScriptDev => {
                req.script_dev = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::ScriptIno => {
                req.script_ino = u64::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::Flags => {
                req.flags = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }

            // 文字列のパース（終端のNUL文字をトリムしてString化）
            TealAttr::Program => {
                req.program = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }
            TealAttr::Action => {
                req.action = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }
            TealAttr::Target => {
                req.target = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }
            TealAttr::Script => {
                req.script = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }
            TealAttr::Applet => {
                req.applet = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }
            TealAttr::LsmLabel => {
                req.lsm_label = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }
            TealAttr::ArgsHead => {
                req.args_head = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }

            TealAttr::NewTargetDev => {
                req.new_target_dev = u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::NewTargetIno => {
                req.new_target_ino = u64::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)
            }
            TealAttr::NewTarget => {
                req.new_target = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }

            // SessionTty の文字列パース
            TealAttr::SessionTty => {
                req.session_tty = String::from_utf8_lossy(attr.nla_payload.as_ref())
                    .trim_end_matches('\0')
                    .to_string()
            }
            TealAttr::AuditSessionId => {
                req.audit_session_id =
                    Some(u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?));
            }
            TealAttr::LoginUid => {
                req.loginuid = Some(u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?));
            }

            _ => {}
        }
    }

    // INFO(EPOCH_MISMATCH) shares the context parser, but has a different
    // wire contract: its Epoch is the decision epoch, not admission epoch.
    if genl_msg.cmd == TealCmd::Req {
        anyhow::ensure!(req.request_epoch.is_some(), "missing REQ epoch");
    }
    Ok(req)
}

fn parse_epoch_mismatch(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<EpochMismatchEvent> {
    // Called only after parse_info_msg validated the INFO subtype.
    let mut decision_epoch = None;
    let mut kernel_epoch = None;
    let mut event_time_ns = None;
    let mut seen = Vec::new();
    for attr in msg.get_attr_handle().iter() {
        let ty = attr.nla_type.nla_type;
        // UNSPEC may occur more than once as 64-bit alignment padding.
        if ty != TealAttr::Unspec {
            anyhow::ensure!(!seen.contains(&ty), "duplicate rejection attribute");
            seen.push(ty);
        }
        match ty {
            TealAttr::Epoch => decision_epoch = Some(u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)),
            TealAttr::KernelEpoch => kernel_epoch = Some(u32::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)),
            TealAttr::EventTimeNs => event_time_ns = Some(u64::from_ne_bytes(attr.nla_payload.as_ref().try_into()?)),
            _ => {}
        }
    }
    for required in [TealAttr::TransId, TealAttr::Uid, TealAttr::Pid,
        TealAttr::Program, TealAttr::Action, TealAttr::Target,
        TealAttr::TargetDev, TealAttr::TargetIno, TealAttr::NewTarget,
        TealAttr::NewTargetDev, TealAttr::NewTargetIno] {
        anyhow::ensure!(seen.contains(&required), "missing rejection attribute {required:?}");
    }
    let req = parse_req_msg(msg)?;
    let decision_epoch = decision_epoch.context("missing decision epoch")?;
    let kernel_epoch = kernel_epoch.context("missing kernel epoch")?;
    let event_time_ns = event_time_ns.context("missing event time")?;
    anyhow::ensure!(decision_epoch != 0 && decision_epoch != kernel_epoch,
                    "not an epoch mismatch");
    anyhow::ensure!(req.trans_id != 0 && req.pid != 0
                    && !req.program.is_empty() && !req.action.is_empty() && !req.target.is_empty(),
                    "missing rejection request context");
    Ok(EpochMismatchEvent { req, decision_epoch, kernel_epoch, event_time_ns })
}

fn parse_info_msg(genl_msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<TealInfo> {
    anyhow::ensure!(genl_msg.cmd == TealCmd::Info, "wrong INFO command");
    anyhow::ensure!(!rim_final::has_final_marker(genl_msg), "RIM_FINAL requires dedicated tracked RX");
    // TLVs are unordered. Find the discriminator before interpreting payload.
    let mut event_type = None;
    for attr in genl_msg.get_attr_handle().iter() {
        if attr.nla_type.nla_type == TealAttr::InfoEvt {
            anyhow::ensure!(event_type.is_none(), "duplicate INFO_EVT");
            let bytes: &[u8] = attr.nla_payload.as_ref();
            anyhow::ensure!(bytes.len() == 1, "invalid INFO_EVT length");
            event_type = Some(bytes[0]);
        }
    }
    match event_type.context("missing INFO_EVT")? {
        INFO_TICKET_CONSUMED => Ok(TealInfo::TicketConsumed(parse_ticket_info(genl_msg)?)),
        INFO_TICKET_EXPIRED => Ok(TealInfo::TicketExpired(parse_ticket_info(genl_msg)?)),
        INFO_EPOCH_MISMATCH => Ok(TealInfo::EpochMismatch(Box::new(parse_epoch_mismatch(genl_msg)?))),
        other => anyhow::bail!("unsupported INFO_EVT={other}"),
    }
}

fn parse_ticket_info(genl_msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<TicketInfo> {
    let mut info = TicketInfo::default();
    // All ticket fields emitted by v7 are mandatory, including zero-valued
    // optional-identity slots. Ignore UNSPEC alignment padding.
    let required = [
        TealAttr::TicketId, TealAttr::Epoch, TealAttr::EventTimeNs,
        TealAttr::Uid, TealAttr::UsesLeft, TealAttr::ProgDev, TealAttr::ProgIno,
        TealAttr::TargetDev, TealAttr::TargetIno,
        TealAttr::NewTargetDev, TealAttr::NewTargetIno,
    ];
    let mut seen = 0u16;
    for attr in genl_msg.get_attr_handle().iter() {
        let ty = attr.nla_type.nla_type;
        let Some(index) = required.iter().position(|field| *field == ty) else {
            continue;
        };
        let bit = 1u16 << index;
        anyhow::ensure!(seen & bit == 0, "duplicate ticket INFO attribute {ty:?}");
        seen |= bit;
        let bytes: &[u8] = attr.nla_payload.as_ref();
        match ty {
            TealAttr::TicketId => info.ticket_id = u64::from_ne_bytes(bytes.try_into()?),
            TealAttr::Epoch => info.epoch = u32::from_ne_bytes(bytes.try_into()?),
            TealAttr::EventTimeNs => info.event_time_ns = u64::from_ne_bytes(bytes.try_into()?),
            TealAttr::Uid => info.uid = u32::from_ne_bytes(bytes.try_into()?),
            TealAttr::UsesLeft => info.uses_left = u32::from_ne_bytes(bytes.try_into()?),
            TealAttr::ProgDev => info.prog_dev = u32::from_ne_bytes(bytes.try_into()?),
            TealAttr::ProgIno => info.prog_ino = u64::from_ne_bytes(bytes.try_into()?),
            TealAttr::TargetDev => info.target_dev = u32::from_ne_bytes(bytes.try_into()?),
            TealAttr::TargetIno => info.target_ino = u64::from_ne_bytes(bytes.try_into()?),
            TealAttr::NewTargetDev => info.new_target_dev = u32::from_ne_bytes(bytes.try_into()?),
            TealAttr::NewTargetIno => info.new_target_ino = u64::from_ne_bytes(bytes.try_into()?),
            _ => unreachable!(),
        }
    }
    for (index, attr) in required.iter().enumerate() {
        anyhow::ensure!(seen & (1u16 << index) != 0, "missing ticket INFO attribute {attr:?}");
    }
    anyhow::ensure!(info.epoch != 0, "zero ticket INFO epoch");
    anyhow::ensure!(info.ticket_id != 0, "reserved ticket ID in INFO");
    Ok(info)
}

// Wait for the ACK corresponding to a specific POLICY_UPDATE sequence.
// Ignore replies belonging to earlier TX commands.
fn wait_netlink_command_ack(sock: &NlSocketHandle, seq: u32, operation: &str) -> Result<()> {
    // SO_RCVTIMEO is already configured for the TX socket.
    let fd = sock.as_raw_fd();
    let mut buf = [0u8; 65536];

    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };

        if n < 0 {
            let err = std::io::Error::last_os_error();

            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }

            anyhow::bail!("{} ACK recv failed: {}", operation, err);
        }

        if n == 0 {
            anyhow::bail!("TX socket closed while waiting for Netlink ACK");
        }

        let n = n as usize;
        let mut offset = 0usize;

        // One datagram may contain multiple Netlink messages.
        while offset + 16 <= n {
            let header = &buf[offset..];

            let len = u32::from_ne_bytes(header[0..4].try_into()?) as usize;
            let msg_type = u16::from_ne_bytes(header[4..6].try_into()?);
            let msg_seq = u32::from_ne_bytes(header[8..12].try_into()?);

            if len < 16 || len > n - offset {
                anyhow::bail!("Malformed Netlink response");
            }

            // Only accept responses from the kernel.
            if msg_seq == seq {
                // NLMSG_ERROR = 2
                // This message carries both success ACK and errors.
                if msg_type == 2 {
                    if len < 20 {
                        anyhow::bail!("Short Netlink ACK");
                    }

                    let error = i32::from_ne_bytes(header[16..20].try_into()?);

                    if error == 0 {
                        eprintln!(
                            "{}[INFO] {} ACK received: seq={}",
                            ktime_prefix(),
                            operation,
                            seq
                        );
                        return Ok(());
                    }

                    anyhow::bail!("{} rejected by kernel: errno={}", operation, error);
                }
            }

            // Netlink messages are aligned to 4 bytes.
            offset += (len + 3) & !3;
        }

        if offset < n {
            anyhow::bail!("Truncated Netlink response");
        }
    }
}

// Managed TX uses short socket wakeups and an absolute monotonic budget.
// A timeout after send is not evidence of rejection or non-installation.
fn configure_tracked_tx_timeouts(sock: &NlSocketHandle) -> Result<()> {
    let timeout = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(), libc::SOL_SOCKET, option,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            )
        };
        anyhow::ensure!(rc == 0, "TX timeout option {option} failed: {}",
            std::io::Error::last_os_error());
    }
    Ok(())
}

fn check_tx_wait(control: &tx::TxControl, local_deadline: Instant) -> Result<()> {
    control.check_deadline()?;
    anyhow::ensure!(Instant::now() < local_deadline, "TX command response deadline expired");
    Ok(())
}

fn parse_tracked_ack(buf: &[u8], seq: u32) -> Result<Option<i32>> {
    let mut offset = 0;
    let mut result = None;
    while offset < buf.len() {
        let header = &buf[offset..];
        anyhow::ensure!(header.len() >= 16, "Truncated Netlink ACK header");
        let len = u32::from_ne_bytes(header[..4].try_into()?) as usize;
        anyhow::ensure!(len >= 16 && len <= header.len(), "Malformed Netlink ACK length");
        let kind = u16::from_ne_bytes(header[4..6].try_into()?);
        let msg_seq = u32::from_ne_bytes(header[8..12].try_into()?);
        if msg_seq == seq && kind == 2 {
            anyhow::ensure!(len >= 20 && result.is_none(), "Short or duplicate Netlink ACK");
            let error = i32::from_ne_bytes(header[16..20].try_into()?);
            anyhow::ensure!(error <= 0, "Invalid positive Netlink errno");
            result = Some(error);
        }
        let aligned = (len + 3) & !3;
        anyhow::ensure!(aligned <= header.len(), "Truncated Netlink ACK padding");
        offset += aligned;
    }
    Ok(result)
}

fn wait_tracked_ack(
    sock: &NlSocketHandle, seq: u32, operation: &str, control: &tx::TxControl,
) -> Result<()> {
    let local_deadline = Instant::now() + Duration::from_secs(1);
    let mut buf = [0u8; 65536];
    loop {
        check_tx_wait(control, local_deadline)?;
        let mut peer: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_name = (&mut peer as *mut libc::sockaddr_nl).cast();
        hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut hdr, 0) };
        if n < 0 {
            let error = std::io::Error::last_os_error();
            if matches!(error.kind(), std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
                continue;
            }
            return Err(error).context("TX ACK recvmsg failed");
        }
        check_tx_wait(control, local_deadline)?;
        anyhow::ensure!(n > 0, "TX socket closed while waiting for ACK");
        anyhow::ensure!(hdr.msg_namelen as usize >= std::mem::size_of::<libc::sockaddr_nl>()
            && peer.nl_family == libc::AF_NETLINK as libc::sa_family_t && peer.nl_pid == 0,
            "TX ACK datagram did not originate from kernel");
        anyhow::ensure!(hdr.msg_flags & libc::MSG_TRUNC == 0, "Truncated TX ACK datagram");
        if let Some(error) = parse_tracked_ack(&buf[..n as usize], seq)? {
            if error != 0 {
                return Err(anyhow::anyhow!("{operation} rejected by kernel: errno={error}"))
                    .context(TxFailure::Rejected);
            }
            eprintln!("{}[INFO] {} ACK received: seq={}", ktime_prefix(), operation, seq);
            return Ok(());
        }
    }
}

// --- [ワーカー] 送信専用メインループ ---
pub async fn netlink_send_worker_loop(
    mut rx: mpsc::Receiver<NetlinkSendRequest>,
    sock_mutex: Arc<StdMutex<NlSocketHandle>>,
    family_id: u16,
    ticket_transition: Arc<AtomicBool>,
) {
    eprintln!(
        "{}[INFO] Netlink Send Worker started on dedicated TX socket.",
        ktime_prefix()
    );
    while let Some(req) = rx.recv().await {
        if dispatch_netlink_request(req, &sock_mutex, family_id, &ticket_transition, None)
            == tx::Outcome::FatalUncertain {
            return;
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum TxFailure {
    #[error("TX command not sent")]
    NotSent,
    #[error("TX command rejected by kernel")]
    Rejected,
}

fn finish_control<T>(ack: oneshot::Sender<Result<T>>, result: Result<T>) -> tx::Outcome {
    let outcome = match &result {
        Ok(_) => tx::Outcome::Confirmed,
        Err(e) => match e.downcast_ref::<TxFailure>() {
            Some(TxFailure::NotSent) => tx::Outcome::NotSent,
            Some(TxFailure::Rejected) => tx::Outcome::Rejected,
            None => tx::Outcome::Uncertain,
        },
    };
    let _ = ack.send(result);
    outcome
}

fn dispatch_netlink_request(
    req: NetlinkSendRequest,
    sock_mutex: &Arc<StdMutex<NlSocketHandle>>,
    family_id: u16,
    ticket_transition: &AtomicBool,
    control: Option<&tx::TxControl>,
) -> tx::Outcome {
    match req {
        NetlinkSendRequest::SyncEpoch(epoch, response) => {
            let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);

            let result = send_guard_command(
                sock_mutex, seq, build_sync_epoch_packet(family_id, epoch),
                "POLICY_UPDATE", control,
            );
            finish_control(response, result)
        }
        NetlinkSendRequest::ModeSwitch(request, ack) => {
            let result = send_guard_command(
                sock_mutex,
                NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
                build_mode_switch_packet(family_id, &request),
                "MODE_SWITCH", control,
            );
            finish_control(ack, result)
        }
        NetlinkSendRequest::CommitGuard {
            epoch,
            tx_id,
            sha256,
            ack,
        } => {
            let result = send_guard_command(
                sock_mutex,
                NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
                build_guard_commit_packet(family_id, epoch, tx_id, &sha256),
                "GUARD_COMMIT", control,
            );
            finish_control(ack, result)
        }
        NetlinkSendRequest::ReuseGuard { epoch, sha256, ack } => {
            let result = send_guard_command(
                sock_mutex,
                NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
                build_guard_reuse_packet(family_id, epoch, &sha256),
                "GUARD_REUSE", control,
            );
            finish_control(ack, result)
        }
        NetlinkSendRequest::GuardBegin(begin, ack) => {
            let result = send_guard_command(
                sock_mutex,
                NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
                build_guard_begin_packet(family_id, &begin),
                "GUARD_BEGIN", control,
            );
            finish_control(ack, result)
        }
        NetlinkSendRequest::GuardAdd {
            tx_id,
            index,
            entry,
            ack,
        } => {
            let result = send_guard_command(
                sock_mutex,
                NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
                build_guard_add_packet(family_id, tx_id, index, &entry),
                "GUARD_ADD", control,
            );
            finish_control(ack, result)
        }
        NetlinkSendRequest::GuardAbort(tx_id, ack) => {
            let result = send_guard_command(
                sock_mutex,
                NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
                build_guard_abort_packet(family_id, tx_id),
                "GUARD_ABORT", control,
            );
            finish_control(ack, result)
        }
        NetlinkSendRequest::DaemonReady { epoch, sha256, ack } => {
            let result = send_guard_command(
                sock_mutex,
                NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
                build_daemon_ready_packet(family_id, epoch, &sha256),
                "DAEMON_READY", control,
            );
            finish_control(ack, result)
        }
        NetlinkSendRequest::InfoStatus { expected_rx_portid, deadline, reply } => {
            if reply.is_closed() || Instant::now() >= deadline {
                let _ = reply.send(Err(anyhow::anyhow!("INFO_STATUS query expired before dispatch")));
                return tx::Outcome::OptionalSkipped;
            }
            let result = info_status::query(sock_mutex, family_id, expected_rx_portid, deadline, control);
            let outcome = if result.is_ok() {
                tx::Outcome::Confirmed
            } else {
                // Optional diagnostics may fail independently of the
                // required authorization/Guard command lifecycle.
                tx::Outcome::DiagnosticFailed
            };
            let _ = reply.send(result);
            outcome
        }
        NetlinkSendRequest::GuardStatus(ack) => {
            let result = (|| -> Result<GuardStatus> {
                let mut sock = sock_mutex.lock().unwrap();
                // Query is idempotent. A fresh sequence number is needed
                // after ENOBUFS: the previous response may have been lost.
                for attempt in 1..=3 {
                    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
                    let mut packet = if control.is_some() && attempt == 1 {
                        build_guard_status_packet(family_id).context(TxFailure::NotSent)?
                    } else { build_guard_status_packet(family_id)? };
                    packet.nl_seq = seq;
                    if let Some(c) = control {
                        // On a retry a previous query was already dispatched;
                        // a deadline failure is conservatively unconfirmed.
                        if attempt == 1 {
                            c.check_deadline().context(TxFailure::NotSent)?;
                        } else { c.check_deadline()?; }
                    }
                    sock.send(packet)?;
                    match wait_guard_status(&sock, seq, family_id, control) {
                        Ok(status) => return Ok(status),
                        Err(error) if attempt < 3 && is_netlink_receive_overrun(&error) => {
                            eprintln!(
                                "{}[WARN] GUARD_STATUS Netlink ENOBUFS: lost response; retrying read-only query ({}/3)",
                                ktime_prefix(), attempt
                            );
                        }
                        Err(error) => return Err(error),
                    }
                }
                unreachable!("three guarded GUARD_STATUS attempts completed")
            })();
            finish_control(ack, result)
        }
        other => {
            if control.is_some_and(|c| c.check_deadline().is_err()) {
                if let NetlinkSendRequest::TicketAdd(ticket) = &other {
                    retire_unsent_ticket(ticket);
                    return tx::Outcome::OptionalSkipped;
                }
                return tx::Outcome::NotSent;
            }
            let ticket = match &other {
                NetlinkSendRequest::TicketAdd(ticket) => Some(ticket),
                _ => None,
            };
            let packet = match &other {
                NetlinkSendRequest::Approve(id, epoch) => build_approve(family_id, *id, *epoch),
                NetlinkSendRequest::RimApprove(stamp) => rim::build_approve(family_id, *stamp),
                NetlinkSendRequest::Deny(id) => build_deny(family_id, *id),
                NetlinkSendRequest::TicketAdd(ticket) => {
                    prepare_ticket_for_dispatch(
                        family_id, ticket, &TICKET_AUDIT_RECORDS, SystemTime::now(),
                        ticket_transition.load(Ordering::Acquire),
                        crate::bundle::policy_snapshot().epoch,
                    )
                }
                NetlinkSendRequest::SyncEpoch(..)
                | NetlinkSendRequest::GuardBegin(..)
                | NetlinkSendRequest::GuardAdd { .. }
                | NetlinkSendRequest::GuardAbort(..)
                | NetlinkSendRequest::GuardStatus(..)
                | NetlinkSendRequest::InfoStatus { .. }
                | NetlinkSendRequest::ModeSwitch(..)
                | NetlinkSendRequest::CommitGuard { .. }
                | NetlinkSendRequest::ReuseGuard { .. }
                | NetlinkSendRequest::DaemonReady { .. } => unreachable!(),
            };
            match packet {
                Ok(packet) => {
                    let result = {
                        let mut sock = sock_mutex.lock().unwrap();
                        if control.is_some_and(|c| c.check_deadline().is_err()) {
                            if let Some(ticket) = ticket {
                                retire_prepared_unsent_ticket(ticket);
                                return tx::Outcome::OptionalSkipped;
                            }
                            return tx::Outcome::NotSent;
                        }
                        sock.send(packet)
                    };

                    if let Some(ticket) = ticket {
                        record_ticket_send_result(&TICKET_AUDIT_RECORDS, ticket, result.is_ok());
                    }
                    if let Err(e) = result {
                        eprintln!(
                            "{}[ERROR] Netlink Dispatch failure: {:?}",
                            ktime_prefix(),
                            e
                        );

                        if is_fatal_netlink_error(&e) {
                            return tx::Outcome::FatalUncertain;
                        }
                        tx::Outcome::Uncertain
                    } else {
                        tx::Outcome::SentUnconfirmed
                    }
                }

                Err(e) => {
                    eprintln!("{}[ERROR] Netlink packet build/dispatch skipped: {}", ktime_prefix(), e);
                    tx::Outcome::NotSent
                }
            }
        }
    }
}

// --- [ヘルパー] 致命的エラー判定 ---
fn is_fatal_netlink_error(e: &SerError) -> bool {
    match e {
        SerError::Wrapped(boxed_err) => {
            let err_str = format!("{:?}", boxed_err);
            err_str.contains("BrokenPipe")
                || err_str.contains("ConnectionReset")
                || err_str.contains("NotConnected")
        }
        _ => false,
    }
}

type GuardPacket = Nlmsghdr<u16, Genlmsghdr<TealCmd, TealAttr>>;

fn send_guard_command(
    sock_mutex: &Arc<StdMutex<NlSocketHandle>>,
    seq: u32,
    packet: Result<GuardPacket>,
    operation: &str,
    control: Option<&tx::TxControl>,
) -> Result<()> {
    let mut packet = if control.is_some() { packet.context(TxFailure::NotSent)? } else { packet? };
    packet.nl_seq = seq;
    let mut sock = sock_mutex.lock().unwrap();
    if let Some(c) = control {
        c.check_deadline().context(TxFailure::NotSent)?;
    }
    sock.send(packet)?;
    if let Some(c) = control {
        wait_tracked_ack(&sock, seq, operation, c)
    } else {
        wait_netlink_command_ack(&sock, seq, operation)
    }
}

// Macros preserve neli's inferred owned payload type (Buffer) across versions.
macro_rules! guard_attr_bytes {
    ($attrs:expr, $key:expr, $value:expr) => {
        $attrs.push(Nlattr::new(false, false, $key, $value)?);
    };
}
macro_rules! guard_packet {
    ($family_id:expr, $cmd:expr, $attrs:expr, $ack:expr) => {{
        let flags = if $ack {
            NlmFFlags::new(&[NlmF::Request, NlmF::Ack])
        } else {
            NlmFFlags::new(&[NlmF::Request])
        };
        Nlmsghdr::new(
            None,
            $family_id,
            flags,
            None,
            None,
            NlPayload::Payload(Genlmsghdr::new($cmd, 1, $attrs)),
        )
    }};
}

fn build_guard_begin_packet(family_id: u16, begin: &GuardBegin) -> Result<GuardPacket> {
    begin.validate()?;
    let mut attrs = GenlBuffer::new();
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardTxId,
        begin.tx_id.to_ne_bytes().as_ref()
    );
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardBaseEpoch,
        begin.base_epoch.to_ne_bytes().as_ref()
    );
    guard_attr_bytes!(
        attrs,
        TealAttr::Epoch,
        begin.next_epoch.to_ne_bytes().as_ref()
    );
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardCount,
        begin.expected_count.to_ne_bytes().as_ref()
    );
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardTotalBytes,
        begin.total_bytes.to_ne_bytes().as_ref()
    );
    guard_attr_bytes!(attrs, TealAttr::GuardSha256, begin.sha256.as_ref());
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardFormatVersion,
        GUARD_FORMAT_VERSION.to_ne_bytes().as_ref()
    );
    Ok(guard_packet!(family_id, TealCmd::GuardBegin, attrs, true))
}

fn build_guard_add_packet(
    family_id: u16,
    tx_id: u64,
    index: u32,
    entry: &GuardEntry,
) -> Result<GuardPacket> {
    anyhow::ensure!(
        tx_id != 0 && (index as usize) < GUARD_MAX_ENTRIES,
        "invalid Guard tx_id/index"
    );
    entry.validate()?;
    let mut attrs = GenlBuffer::new();
    guard_attr_bytes!(attrs, TealAttr::GuardTxId, tx_id.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::GuardIndex, index.to_ne_bytes().as_ref());
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardOpMask,
        entry.op_mask.to_ne_bytes().as_ref()
    );
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardObjectType,
        [entry.object_type as u8].as_ref()
    );
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardMatchType,
        [entry.match_type as u8].as_ref()
    );
    guard_attr_bytes!(
        attrs,
        TealAttr::GuardTargetMask,
        [entry.target_mask].as_ref()
    );
    if let Some(ref path) = entry.path {
        let mut nul_path = Vec::with_capacity(path.len() + 1);
        nul_path.extend_from_slice(path);
        nul_path.push(0);
        guard_attr_bytes!(attrs, TealAttr::GuardPath, nul_path.as_slice());
    }
    Ok(guard_packet!(family_id, TealCmd::GuardAdd, attrs, true))
}

fn build_guard_abort_packet(family_id: u16, tx_id: u64) -> Result<GuardPacket> {
    anyhow::ensure!(tx_id != 0, "invalid Guard tx_id");
    let mut attrs = GenlBuffer::new();
    guard_attr_bytes!(attrs, TealAttr::GuardTxId, tx_id.to_ne_bytes().as_ref());
    Ok(guard_packet!(family_id, TealCmd::GuardAbort, attrs, true))
}

fn build_guard_commit_packet(
    family_id: u16,
    epoch: u32,
    tx_id: u64,
    sha256: &[u8; 32],
) -> Result<GuardPacket> {
    anyhow::ensure!(epoch != 0 && tx_id != 0, "invalid COMMIT epoch/tx_id");
    let mut attrs = GenlBuffer::new();
    guard_attr_bytes!(attrs, TealAttr::Epoch, epoch.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::GuardTxId, tx_id.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::GuardSha256, sha256.as_ref());
    Ok(guard_packet!(family_id, TealCmd::PolicyUpdate, attrs, true))
}

fn build_guard_reuse_packet(family_id: u16, epoch: u32, sha256: &[u8; 32]) -> Result<GuardPacket> {
    anyhow::ensure!(epoch != 0, "invalid REUSE epoch");
    let mut attrs = GenlBuffer::new();
    guard_attr_bytes!(attrs, TealAttr::Epoch, epoch.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::GuardReuse, [1u8].as_ref());
    guard_attr_bytes!(attrs, TealAttr::GuardSha256, sha256.as_ref());
    Ok(guard_packet!(family_id, TealCmd::PolicyUpdate, attrs, true))
}

fn build_daemon_ready_packet(family_id: u16, epoch: u32, sha256: &[u8; 32]) -> Result<GuardPacket> {
    anyhow::ensure!(epoch != 0, "invalid DAEMON_READY Epoch=0");
    let mut attrs = GenlBuffer::new();
    guard_attr_bytes!(attrs, TealAttr::Epoch, epoch.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::GuardSha256, sha256.as_ref());
    Ok(guard_packet!(family_id, TealCmd::DaemonReady, attrs, true))
}

fn build_guard_status_packet(family_id: u16) -> Result<GuardPacket> {
    Ok(guard_packet!(
        family_id,
        TealCmd::GuardStatus,
        GenlBuffer::new(),
        false
    ))
}

fn build_info_status_packet(family_id: u16) -> GuardPacket {
    guard_packet!(family_id, TealCmd::InfoStatus, GenlBuffer::new(), false)
}

// Parse the typed Generic Netlink STATUS response on the TX socket.
// The kernel reply is a Generic Netlink message, not NLMSG_ERROR ACK.
fn parse_guard_status_response(
    buf: &[u8],
    family_id: u16,
    seq: u32,
) -> Result<Option<GuardStatus>> {
    if buf.len() < 16 {
        anyhow::bail!("short netlink header");
    }
    let msg_type = u16::from_ne_bytes(buf[4..6].try_into()?);
    let msg_seq = u32::from_ne_bytes(buf[8..12].try_into()?);
    // nlmsg_pid is not the sender address. For genlmsg_put_reply(), it may
    // contain the requesting TX socket's Port ID, which is nonzero.
    // Verify the sender via recvmsg()'s sockaddr_nl in wait_guard_status().
    if msg_seq != seq {
        return Ok(None);
    }
    if msg_type == 2 {
        // NLMSG_ERROR
        anyhow::ensure!(buf.len() >= 20, "short GUARD_STATUS error message");
        let error = i32::from_ne_bytes(buf[16..20].try_into()?);
        anyhow::bail!("GUARD_STATUS rejected by kernel: errno={error}");
    }
    anyhow::ensure!(
        msg_type == family_id && buf.len() >= 20 && buf[16] == 14,
        "unexpected GUARD_STATUS reply"
    );
    let mut attrs = std::collections::HashMap::<u16, &[u8]>::new();
    let mut offset = 20;
    while offset < buf.len() {
        anyhow::ensure!(buf.len() - offset >= 4, "short Guard attribute");
        let len = u16::from_ne_bytes(buf[offset..offset + 2].try_into()?) as usize;
        let key = u16::from_ne_bytes(buf[offset + 2..offset + 4].try_into()?) & 0x3fff;
        anyhow::ensure!(
            len >= 4 && len <= buf.len() - offset,
            "invalid Guard attribute length"
        );
        anyhow::ensure!(
            attrs.insert(key, &buf[offset + 4..offset + len]).is_none(),
            "duplicate Guard status attribute"
        );
        offset += (len + 3) & !3;
    }
    let get_u32 = |key: u16| -> Result<u32> {
        let b = attrs
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("missing Guard attribute {key}"))?;
        anyhow::ensure!(b.len() == 4, "invalid Guard u32 attribute");
        Ok(u32::from_ne_bytes((*b).try_into()?))
    };
    let get_u8 = |key: u16| -> Result<u8> {
        let b = attrs
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("missing Guard attribute {key}"))?;
        anyhow::ensure!(b.len() == 1, "invalid Guard u8 attribute");
        Ok(b[0])
    };
    let staged = get_u8(52)? != 0;
    let mut status = GuardStatus {
        current_epoch: get_u32(26)?,
        last_epoch: get_u32(49)?,
        guard_epoch: get_u32(50)?,
        guard_state: get_u8(51)?,
        daemon_ready: match get_u8(58)? {
            0 => false,
            1 => true,
            value => anyhow::bail!("invalid kernel RECOVERY_STATE={value}"),
        },
        runtime_mode: if attrs.contains_key(&57) {
            let mode = get_u32(57)?;
            anyhow::ensure!(mode <= 1, "invalid kernel STATUS runtime mode: {mode}");
            Some(mode)
        } else {
            // C1 compatibility only. C3 mode transitions must require Some.
            None
        },
        active_sha256: None,
        staged,
        staged_tx_id: None,
        base_epoch: None,
        next_epoch: None,
        expected_count: None,
        received_count: None,
        total_bytes: None,
        sha256: None,
    };
    if status.guard_state == 1 {
        let sha = attrs
            .get(&55)
            .ok_or_else(|| anyhow::anyhow!("READY Guard missing active digest"))?;
        anyhow::ensure!(sha.len() == 32, "invalid active Guard digest length");
        status.active_sha256 = Some((*sha).try_into()?);
    }
    if staged {
        let b = attrs
            .get(&36)
            .ok_or_else(|| anyhow::anyhow!("missing staged tx_id"))?;
        anyhow::ensure!(b.len() == 8, "invalid tx_id length");
        status.staged_tx_id = Some(u64::from_ne_bytes((*b).try_into()?));
        status.base_epoch = Some(get_u32(37)?);
        status.next_epoch = Some(get_u32(54)?);
        status.expected_count = Some(get_u32(38)?);
        status.received_count = Some(get_u32(53)?);
        status.total_bytes = Some(get_u32(47)?);
        let sha = attrs
            .get(&39)
            .ok_or_else(|| anyhow::anyhow!("missing staged digest"))?;
        anyhow::ensure!(sha.len() == 32, "invalid staged digest length");
        status.sha256 = Some((*sha).try_into()?);
    }
    Ok(Some(status))
}

fn wait_guard_status(sock: &NlSocketHandle, seq: u32, family_id: u16, control: Option<&tx::TxControl>) -> Result<GuardStatus> {
    let fd = sock.as_raw_fd();
    let mut buf = [0u8; 65536];
    let local_deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(c) = control { check_tx_wait(c, local_deadline)?; }
        // The datagram source is carried by recvmsg()'s sockaddr_nl, NOT
        // the nlmsg_pid field inside the received Netlink message header.
        let mut peer: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_name = (&mut peer as *mut libc::sockaddr_nl).cast();
        hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;

        let n = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted
                || (control.is_some() && matches!(err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)) {
                continue;
            }
            return Err(err).context("GUARD_STATUS recvmsg failed");
        }
        if let Some(c) = control { check_tx_wait(c, local_deadline)?; }
        if n == 0 {
            anyhow::bail!("GUARD_STATUS socket closed");
        }
        anyhow::ensure!(
            hdr.msg_namelen as usize >= std::mem::size_of::<libc::sockaddr_nl>()
                && peer.nl_family == libc::AF_NETLINK as libc::sa_family_t
                && peer.nl_pid == 0,
            "GUARD_STATUS datagram did not originate from the kernel"
        );
        anyhow::ensure!(
            hdr.msg_flags & libc::MSG_TRUNC == 0,
            "truncated GUARD_STATUS datagram"
        );
        let mut offset = 0usize;
        let n = n as usize;
        while offset + 16 <= n {
            let len = u32::from_ne_bytes(buf[offset..offset + 4].try_into()?) as usize;
            anyhow::ensure!(
                len >= 16 && len <= n - offset,
                "malformed GUARD_STATUS datagram"
            );
            if control.is_some() && u16::from_ne_bytes(buf[offset+4..offset+6].try_into()?) == 2 {
                if let Some(error) = parse_tracked_ack(&buf[offset..offset + len], seq)? {
                    if error < 0 {
                        return Err(anyhow::anyhow!("GUARD_STATUS rejected by kernel: errno={error}"))
                            .context(TxFailure::Rejected);
                    }
                }
            }
            if let Some(status) =
                parse_guard_status_response(&buf[offset..offset + len], family_id, seq)?
            {
                return Ok(status);
            }
            offset += (len + 3) & !3;
        }
        anyhow::ensure!(offset == n, "truncated GUARD_STATUS response");
    }
}

// --- [構築ロジック] 各パケットのビルド ---
fn build_approve(
    family_id: u16,
    trans_id: u64,
    decision_epoch: u32,
) -> Result<Nlmsghdr<u16, Genlmsghdr<TealCmd, TealAttr>>> {
    let mut attrs = GenlBuffer::new();
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::TransId,
        trans_id.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::Epoch,
        decision_epoch.to_ne_bytes().as_ref(),
    )?);
    let genlhdr = Genlmsghdr::new(TealCmd::Approve, 1, attrs);
    Ok(Nlmsghdr::new(
        None,
        family_id,
        NlmFFlags::new(&[NlmF::Request]),
        None,
        None,
        NlPayload::Payload(genlhdr),
    ))
}

fn build_deny(
    family_id: u16,
    trans_id: u64,
) -> Result<Nlmsghdr<u16, Genlmsghdr<TealCmd, TealAttr>>> {
    let mut attrs = GenlBuffer::new();
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::TransId,
        trans_id.to_ne_bytes().as_ref(),
    )?);
    let genlhdr = Genlmsghdr::new(TealCmd::Deny, 1, attrs);
    Ok(Nlmsghdr::new(
        None,
        family_id,
        NlmFFlags::new(&[NlmF::Request]),
        None,
        None,
        NlPayload::Payload(genlhdr),
    ))
}

/// The INFO receiver reconstructs exactly this canonical ID. Never turn
/// a malformed/noncanonical ID into the uncorrelated reserved ID 0.
fn parse_wire_ticket_id(id: &str) -> Result<u64> {
    let numeric: u64 = id.strip_prefix("T-")
        .ok_or_else(|| anyhow::anyhow!("invalid ticket ID"))?
        .parse().context("invalid numeric ticket ID")?;
    anyhow::ensure!(id == format!("T-{:09}", numeric), "noncanonical ticket ID");
    Ok(numeric)
}

/// Match the kernel wire convention: absolute Unix seconds; MAX is the
/// reserved unlimited value. A finite TTL must never overflow into that value.
fn ticket_wire_expiry(now: SystemTime, ttl_sec: u64) -> Result<u64> {
    if ttl_sec == u64::MAX {
        return Ok(u64::MAX);
    }
    let seconds = now.duration_since(UNIX_EPOCH)
        .context("Invalid wall clock for TICKET_ADD expiry")?.as_secs();
    seconds.checked_add(ttl_sec).filter(|&expiry| expiry != u64::MAX)
        .context("Finite TICKET_ADD expiry overflow or unlimited sentinel collision")
}

/// Check queued requests again at dispatch. Any failure before preparation
/// is known not sent; do not overwrite prior Prepared/Observed records.
fn prepare_ticket_for_dispatch(
    family_id: u16,
    ticket: &TicketPayload,
    store: &TicketAuditStore,
    now: SystemTime,
    transitioning: bool,
    current_epoch: u32,
) -> Result<GuardPacket> {
    let result = (|| {
        anyhow::ensure!(!transitioning, "dropping TICKET_ADD during epoch transition");
        anyhow::ensure!(ticket.epoch == current_epoch,
            "dropping stale TICKET_ADD epoch={}", ticket.epoch);
        prepare_ticket_add_at(family_id, ticket, store, now)
    })();
    if result.is_err() && ticket.ticket_id != "T-000000000" {
        if let Some(mut record) = store.get_mut(&ticket_audit_key(ticket.epoch, &ticket.ticket_id)) {
            record.mark_not_sent(Instant::now());
        }
    }
    result
}

// Only the queued/prepared phases are eligible for known-unsent retirement.
fn retire_unsent_ticket(ticket: &TicketPayload) {
    if ticket.ticket_id != "T-000000000" {
        if let Some(mut record) = TICKET_AUDIT_RECORDS.get_mut(
            &ticket_audit_key(ticket.epoch, &ticket.ticket_id)) {
            record.mark_not_sent(Instant::now());
        }
    }
}

// Called exclusively by the TX owner after preparation and BEFORE sock.send.
fn retire_prepared_unsent_ticket(ticket: &TicketPayload) {
    if ticket.ticket_id != "T-000000000" {
        if let Some(mut record) = TICKET_AUDIT_RECORDS.get_mut(
            &ticket_audit_key(ticket.epoch, &ticket.ticket_id)) {
            if record.dispatch == TicketAuditDispatch::Prepared {
                record.dispatch = TicketAuditDispatch::NotSent;
                record.retire(Instant::now());
            }
        }
    }
}

/// A successful socket send is not confirmation of kernel installation.
/// Even an error is treated conservatively once send() was attempted.
fn record_ticket_send_result(store: &TicketAuditStore, ticket: &TicketPayload, sent: bool) {
    if ticket.ticket_id != "T-000000000" {
        if let Some(mut record) = store.get_mut(&ticket_audit_key(ticket.epoch, &ticket.ticket_id)) {
            record.mark_send_result(sent);
        }
    }
}

/// Prepare one wire deadline at TX dispatch, NOT at queue publication.
/// Record the very same value before socket.send can expose the packet to
/// the kernel and an immediate INFO. No ACK or install success is implied.
fn prepare_ticket_add_at(
    family_id: u16,
    ticket: &TicketPayload,
    store: &TicketAuditStore,
    now: SystemTime,
) -> Result<GuardPacket> {
    let numeric_id = parse_wire_ticket_id(&ticket.ticket_id)?;
    let expires_at = ticket_wire_expiry(now, ticket.expires_in_sec)?;
    let packet = build_ticket_add(family_id, ticket, expires_at)?;
    if numeric_id != 0 {
        let key = ticket_audit_key(ticket.epoch, &ticket.ticket_id);
        let mut record = store.get_mut(&key)
            .context("Missing TICKET_ADD audit record at dispatch")?;
        anyhow::ensure!(record.retired_at.is_none(), "TICKET_ADD audit record already retired");
        anyhow::ensure!(record.wire_expires_at.is_none(), "TICKET_ADD deadline already prepared");
        anyhow::ensure!(record.dispatch == TicketAuditDispatch::Queued,
            "TICKET_ADD audit record no longer queued");
        record.wire_expires_at = Some(expires_at);
        record.dispatch = TicketAuditDispatch::Prepared;
    }
    // Release the audit record guard before dispatch. ID 0 remains exempt.
    Ok(packet)
}

fn build_ticket_add(
    family_id: u16,
    ticket: &TicketPayload,
    expires_at: u64,
) -> Result<GuardPacket> {
    let flags = ticket_wire_flags(ticket.flags)?;
    let numeric_ticket_id = parse_wire_ticket_id(&ticket.ticket_id)?;

    let mut attrs = GenlBuffer::new();
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::Uid,
        ticket.uid.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::Op,
        ticket.op.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::ProgDev,
        (ticket.prog_dev as u32).to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::ProgIno,
        ticket.prog_ino.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::ScriptDev,
        (ticket.script_dev as u32).to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::ScriptIno,
        ticket.script_ino.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::TargetDev,
        (ticket.target_dev as u32).to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::TargetIno,
        ticket.target_ino.to_ne_bytes().as_ref(),
    )?);

    // RENAME 用の移動先情報 (Dev/Ino)
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::NewTargetDev,
        (ticket.new_target_dev as u32).to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::NewTargetIno,
        ticket.new_target_ino.to_ne_bytes().as_ref(),
    )?);

    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::ExpiresAt,
        expires_at.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::Flags,
        flags.to_ne_bytes().as_ref(),
    )?);

    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::UsesLeft,
        ticket.uses_left.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::TicketId,
        numeric_ticket_id.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::Epoch,
        ticket.epoch.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::AuditFlg,
        ticket.audit_flags.to_ne_bytes().as_ref(),
    )?);
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::AppletHash,
        ticket.applet_hash.to_ne_bytes().as_ref(),
    )?);

    let genlhdr = Genlmsghdr::new(TealCmd::TicketAdd, 1, attrs);
    Ok(Nlmsghdr::new(
        None,
        family_id,
        NlmFFlags::new(&[NlmF::Request]),
        None,
        None,
        NlPayload::Payload(genlhdr),
    ))
}

fn build_mode_switch_packet(family_id: u16, request: &ModeSwitchRequest) -> Result<GuardPacket> {
    request.validate()?;
    let mut attrs = GenlBuffer::new();
    guard_attr_bytes!(attrs, TealAttr::Flags, request.new_mode.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::RuntimeMode, request.old_mode.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::GuardBaseEpoch, request.old_epoch.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::Epoch, request.new_epoch.to_ne_bytes().as_ref());
    guard_attr_bytes!(attrs, TealAttr::GuardSha256, request.sha256.as_ref());
    Ok(guard_packet!(family_id, TealCmd::ModeSwitch, attrs, true))
}

fn build_sync_epoch_packet(
    family_id: u16,
    epoch: u32,
) -> Result<Nlmsghdr<u16, Genlmsghdr<TealCmd, TealAttr>>> {
    let mut attrs = GenlBuffer::new();
    attrs.push(Nlattr::new(
        false,
        false,
        TealAttr::Epoch,
        epoch.to_ne_bytes().as_ref(),
    )?);
    let genlhdr = Genlmsghdr::new(TealCmd::PolicyUpdate, 1, attrs);
    Ok(Nlmsghdr::new(
        None,
        family_id,
        NlmFFlags::new(&[NlmF::Request, NlmF::Ack]),
        None,
        None,
        NlPayload::Payload(genlhdr),
    ))
}

/// Generic Netlink のプロトコル番号 ("16")
const NETLINK_GENERIC_ETH: &str = "16";
/// 設定された受信バッファサイズ (16MB) に対するカーネル内部の実割り当てサイズ (32MB)
const NETLINK_EFFECTIVE_RCVBUF_BYTES: f64 = 32.0 * 1024.0 * 1024.0;

/// Netlink 受信ソケットの (バッファ使用率%, ドロップ数) を取得する
pub fn get_netlink_socket_metrics() -> (f64, u64) {
    let target_portid = get_rx_portid();
    if target_portid == 0 {
        return (0.0, 0);
    }

    let file = match File::open("/proc/net/netlink") {
        Ok(f) => f,
        Err(_) => return (0.0, 0),
    };

    let reader = BufReader::new(file);

    for line in reader.lines().map_while(Result::ok) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // フォーマット: sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode
        //               0  1   2   3      4    5    6    7     8     9
        if fields.len() < 9 || fields[0] == "sk" {
            continue;
        }

        let eth = fields[1];
        let portid_val: u32 = fields[2].parse().unwrap_or(0);

        // ★ Generic Netlink (16) かつ 受信ソケットの PortID と完全一致する行を特定
        if eth == NETLINK_GENERIC_ETH && portid_val == target_portid {
            let rmem: f64 = fields[4].parse().unwrap_or(0.0);
            let drops: u64 = fields[8].parse().unwrap_or(0);

            let usage_pct = (rmem / NETLINK_EFFECTIVE_RCVBUF_BYTES) * 100.0;
            return (usage_pct.min(100.0), drops);
        }
    }

    (0.0, 0)
}

#[cfg(test)]
mod ticket_issue_flags_tests {
    use super::*;

    #[test]
    fn register_mode_is_required_and_strictly_validated() {
        fn reply(mode: Option<&[u8]>) -> Genlmsghdr<TealCmd, TealAttr> {
            let mut attrs = GenlBuffer::new();
            if let Some(bytes) = mode {
                attrs.push(
                    Nlattr::new(false, false, TealAttr::RuntimeMode, bytes)
                        .expect("build runtime mode attr"),
                );
            }
            Genlmsghdr::new(TealCmd::Register, 1, attrs)
        }
        assert!(parse_register_runtime_mode(&reply(None)).is_err());
        assert_eq!(
            parse_register_runtime_mode(&reply(Some(&0u32.to_ne_bytes()))).unwrap(),
            0
        );
        assert_eq!(
            parse_register_runtime_mode(&reply(Some(&1u32.to_ne_bytes()))).unwrap(),
            1
        );
        assert!(parse_register_runtime_mode(&reply(Some(&2u32.to_ne_bytes()))).is_err());
        assert!(parse_register_runtime_mode(&reply(Some(&[1u8]))).is_err());
    }

    #[test]
    fn approve_wire_preserves_decision_epoch_and_deny_has_no_epoch() {
        let id = 0x0102_0304_0506_0708u64;
        let epoch = 0x1122_3344u32;
        for (packet, command, has_epoch) in [
            (build_approve(32, id, epoch).unwrap(), TealCmd::Approve, true),
            (build_deny(32, id).unwrap(), TealCmd::Deny, false),
        ] {
            let NlPayload::Payload(genl) = packet.nl_payload else {
                panic!("expected decision packet");
            };
            assert_eq!(genl.cmd, command);
            let attrs = genl.get_attr_handle();
            assert_eq!(attrs.iter().count(), if has_epoch { 2 } else { 1 });
            assert!(attrs.iter().any(|attr| {
                attr.nla_type.nla_type == TealAttr::TransId
                    && attr.nla_payload.as_ref() == id.to_ne_bytes()
            }));
            assert_eq!(
                attrs.iter().filter(|attr| attr.nla_type.nla_type == TealAttr::Epoch).count(),
                if has_epoch { 1 } else { 0 }
            );
            if has_epoch {
                assert!(attrs.iter().any(|attr| attr.nla_type.nla_type == TealAttr::Epoch
                    && attr.nla_payload.as_ref() == epoch.to_ne_bytes()));
            }
        }
    }

    #[test]
    fn ordinary_and_suppression_tickets_have_no_session_binding() {
        for flags in [0, 1, 1 << 2, 1 << 4] {
            assert_eq!(ticket_wire_flags(flags).unwrap(), flags);
        }
    }

    #[test]
    fn deprecated_session_flags_cannot_be_issued() {
        assert!(ticket_wire_flags(TEAL_TICKET_FLG_SESSION_BOUND).is_err());
        assert!(ticket_wire_flags(TEAL_TICKET_FLG_LOGIN_REQUIRED).is_err());
    }
}

#[cfg(test)]
mod guard_staging_wire_tests {
    use super::*;

    fn entry() -> GuardEntry {
        GuardEntry {
            op_mask: 1,
            object_type: GuardObjectType::Path,
            match_type: GuardMatchType::Exact,
            target_mask: 1,
            path: Some(b"/etc/hostname".to_vec()),
        }
    }
    #[test]
    fn ready_capability_is_required_and_versioned() {
        fn reply(version: Option<&[u8]>) -> Genlmsghdr<TealCmd, TealAttr> {
            let mut attrs = GenlBuffer::new();
            if let Some(value) = version {
                attrs.push(Nlattr::new(false, false, TealAttr::ReadyVersion, value).unwrap());
            }
            Genlmsghdr::new(TealCmd::Register, 1, attrs)
        }
        assert!(parse_register_ready_version(&reply(None)).is_err());
        assert_eq!(
            parse_register_ready_version(&reply(Some(&8u16.to_ne_bytes()))).unwrap(),
            8
        );
        assert!(parse_register_ready_version(&reply(Some(&1u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&2u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&3u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&4u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&5u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&6u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&7u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&9u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&0u16.to_ne_bytes()))).is_err());
        assert!(parse_register_ready_version(&reply(Some(&[1u8]))).is_err());
        let mut attrs = GenlBuffer::new();
        for _ in 0..2 {
            attrs.push(Nlattr::new(false, false, TealAttr::ReadyVersion,
                                  8u16.to_ne_bytes().as_ref()).unwrap());
        }
        let duplicate = Genlmsghdr::new(TealCmd::Register, 1, attrs);
        assert!(parse_register_ready_version(&duplicate).is_err());
    }

    #[test]
    fn accepts_a_normalized_path_and_exact_packet() {
        let e = entry();
        assert_eq!(e.validate().unwrap(), GUARD_RECORD_OVERHEAD + 13);
        let p = build_guard_add_packet(32, 1, 0, &e).unwrap();
        match p.nl_payload {
            NlPayload::Payload(genl) => {
                assert_eq!(genl.cmd, TealCmd::GuardAdd);
                assert!(genl
                    .get_attr_handle()
                    .iter()
                    .any(|a| a.nla_type.nla_type == TealAttr::GuardPath
                        && a.nla_payload.as_ref() == b"/etc/hostname\0"));
            }
            _ => panic!("expected Guard payload"),
        }
    }
    #[test]
    fn rename_guard_must_include_both_paths() {
        let mut e = entry();
        e.op_mask = 32;
        assert!(e.validate().is_err());
        e.target_mask = 3;
        assert!(e.validate().is_ok());
        e.op_mask = 1;
        assert!(e.validate().is_err());
    }
    #[test]
    fn rejects_dangerous_path_shapes() {
        for path in [
            b"etc/passwd".as_slice(),
            b"/a//b",
            b"/a/../b",
            b"/a/./b",
            b"/a\0b",
        ] {
            let mut e = entry();
            e.path = Some(path.to_vec());
            assert!(e.validate().is_err(), "accepted {:?}", path);
        }
        let mut e = entry();
        e.path = Some(vec![b'a'; GUARD_MAX_PATH + 1]);
        assert!(e.validate().is_err());
    }
    #[test]
    fn enforces_count_epoch_and_budget() {
        let mut begin = GuardBegin {
            tx_id: 1,
            base_epoch: 4,
            next_epoch: 5,
            expected_count: 1,
            total_bytes: GUARD_RECORD_OVERHEAD as u32,
            sha256: [0u8; 32],
        };
        assert!(begin.validate().is_ok());
        assert!(build_guard_begin_packet(32, &begin).is_ok());
        begin.expected_count = GUARD_MAX_ENTRIES as u32 + 1;
        assert!(begin.validate().is_err());
        begin.expected_count = 1;
        begin.next_epoch = 7;
        assert!(begin.validate().is_err());
        begin.next_epoch = 5;
        begin.total_bytes = (GUARD_MAX_MEMORY + 1) as u32;
        assert!(begin.validate().is_err());
    }
    #[test]
    fn parses_status_reply_and_rejects_duplicate_tlvs() {
        fn push_attr(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
            let len = (payload.len() + 4) as u16;
            buf.extend_from_slice(&len.to_ne_bytes());
            buf.extend_from_slice(&kind.to_ne_bytes());
            buf.extend_from_slice(payload);
            while buf.len() % 4 != 0 {
                buf.push(0);
            }
        }
        let mut pkt = vec![0u8; 20];
        pkt[4..6].copy_from_slice(&32u16.to_ne_bytes());
        pkt[8..12].copy_from_slice(&700u32.to_ne_bytes());
        // genlmsg_put_reply() may write the requester's nonzero Port ID
        // into nlmsg_pid; sender authentication is on recvmsg sockaddr_nl.
        pkt[12..16].copy_from_slice(&4242682424u32.to_ne_bytes());
        pkt[16] = 14; // GuardStatus
        push_attr(&mut pkt, 26, &0u32.to_ne_bytes());
        push_attr(&mut pkt, 49, &4u32.to_ne_bytes());
        push_attr(&mut pkt, 50, &0u32.to_ne_bytes());
        push_attr(&mut pkt, 51, &[0u8]);
        push_attr(&mut pkt, 52, &[0u8]);
        push_attr(&mut pkt, 58, &[0u8]);
        let size = pkt.len() as u32;
        pkt[0..4].copy_from_slice(&size.to_ne_bytes());
        let s = parse_guard_status_response(&pkt, 32, 700).unwrap().unwrap();
        assert_eq!(s.last_epoch, 4);
        assert_eq!(s.guard_epoch, 0);
        assert!(!s.staged);
        assert!(!s.daemon_ready);
        assert_eq!(s.runtime_mode, None); // C1 compatibility
        let mut ready_packet = pkt.clone();
        let ready_offset = ready_packet
            .windows(4)
            .position(|w| w == [5, 0, 58, 0])
            .expect("RECOVERY_STATE TLV");
        ready_packet[ready_offset + 4] = 1;
        assert!(
            parse_guard_status_response(&ready_packet, 32, 700)
                .unwrap()
                .unwrap()
                .daemon_ready
        );
        assert!(parse_guard_status_response(&pkt, 32, 701)
            .unwrap()
            .is_none());
        push_attr(&mut pkt, 52, &[1u8]); // duplicate staged flag
        let size = pkt.len() as u32;
        pkt[0..4].copy_from_slice(&size.to_ne_bytes());
        assert!(parse_guard_status_response(&pkt, 32, 700).is_err());
    }

    #[test]
    fn c3a_status_runtime_mode_is_validated() {
        fn packet(modes: &[&[u8]]) -> Vec<u8> {
            fn attr(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
                let len = (payload.len() + 4) as u16;
                buf.extend_from_slice(&len.to_ne_bytes());
                buf.extend_from_slice(&kind.to_ne_bytes());
                buf.extend_from_slice(payload);
                while buf.len() % 4 != 0 {
                    buf.push(0);
                }
            }
            let mut pkt = vec![0u8; 20];
            pkt[4..6].copy_from_slice(&32u16.to_ne_bytes());
            pkt[8..12].copy_from_slice(&700u32.to_ne_bytes());
            pkt[16] = 14; // GuardStatus
            attr(&mut pkt, 26, &4u32.to_ne_bytes());
            attr(&mut pkt, 49, &4u32.to_ne_bytes());
            attr(&mut pkt, 50, &4u32.to_ne_bytes());
            attr(&mut pkt, 51, &[1]);
            attr(&mut pkt, 52, &[0]);
            attr(&mut pkt, 55, &[0x5a; 32]);
            attr(&mut pkt, 58, &[1]);
            for mode in modes {
                attr(&mut pkt, 57, mode);
            }
            let size = pkt.len() as u32;
            pkt[0..4].copy_from_slice(&size.to_ne_bytes());
            pkt
        }
        let audit = 0u32.to_ne_bytes();
        let enforce = 1u32.to_ne_bytes();
        let invalid = 2u32.to_ne_bytes();
        for (bytes, expected) in [(&audit, 0), (&enforce, 1)] {
            let status = parse_guard_status_response(&packet(&[bytes]), 32, 700)
                .unwrap()
                .unwrap();
            assert_eq!(status.runtime_mode, Some(expected));
            assert!(status.daemon_ready);
            assert_eq!(status.current_epoch, 4);
        }
        assert_eq!(
            parse_guard_status_response(&packet(&[]), 32, 700)
                .unwrap()
                .unwrap()
                .runtime_mode,
            None
        );
        assert!(parse_guard_status_response(&packet(&[&invalid]), 32, 700).is_err());
        assert!(parse_guard_status_response(&packet(&[&[1u8]]), 32, 700).is_err());
        assert!(parse_guard_status_response(&packet(&[&audit, &enforce]), 32, 700).is_err());
    }

    fn c3d_status(epoch: u32, mode: u32, ready: bool, digest: [u8; 32]) -> GuardStatus {
        GuardStatus {
            current_epoch: epoch,
            last_epoch: epoch,
            guard_epoch: epoch,
            guard_state: 1,
            daemon_ready: ready,
            runtime_mode: Some(mode),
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
    fn c3d_mode_switch_epoch_and_noop_contract() {
        let digest = [0x71; 32];
        for (old, new) in [(0, 1), (1, 0), (0, 0), (1, 1)] {
            let request = ModeSwitchRequest::new(old, new, 8, digest).unwrap();
            assert_eq!(request.new_epoch, if old == new { 8 } else { 9 });
            assert_eq!(request.is_noop(), old == new);
        }
        assert!(ModeSwitchRequest::new(0, 1, 0, digest).is_err());
        assert!(ModeSwitchRequest::new(2, 1, 8, digest).is_err());
        assert!(ModeSwitchRequest::new(0, 2, 8, digest).is_err());
        assert!(ModeSwitchRequest::new(1, 0, u32::MAX, digest).is_err());
        assert_eq!(ModeSwitchRequest::new(1, 1, u32::MAX, digest).unwrap().new_epoch, u32::MAX);
        let mut invalid = ModeSwitchRequest::new(0, 1, 8, digest).unwrap();
        invalid.new_epoch = 8;
        assert!(build_mode_switch_packet(32, &invalid).is_err());
    }

    #[test]
    fn c3d_mode_switch_v5_exact_attributes() {
        let digest = [0x72; 32];
        for (old, new) in [(0u32, 1u32), (1, 0), (1, 1)] {
            let request = ModeSwitchRequest::new(old, new, 8, digest).unwrap();
            let packet = build_mode_switch_packet(32, &request).unwrap();
            match packet.nl_payload {
                NlPayload::Payload(genl) => {
                    assert_eq!(genl.cmd, TealCmd::ModeSwitch);
                    let attrs = genl.get_attr_handle();
                    assert_eq!(attrs.iter().count(), 5);
                    for (key, value) in [
                        (TealAttr::Flags, new),
                        (TealAttr::RuntimeMode, old),
                        (TealAttr::GuardBaseEpoch, 8),
                        (TealAttr::Epoch, request.new_epoch),
                    ] {
                        assert!(attrs.iter().any(|a| a.nla_type.nla_type == key
                                                && a.nla_payload.as_ref() == value.to_ne_bytes()));
                    }
                    assert!(attrs.iter().any(|a| a.nla_type.nla_type == TealAttr::GuardSha256
                                            && a.nla_payload.as_ref() == digest));
                }
                _ => panic!("expected MODE_SWITCH payload"),
            }
        }
    }

    #[test]
    fn c3d_mode_switch_reconciles_ack_loss_without_replay() {
        let digest = [0x73; 32];
        for (old_mode, new_mode) in [(0, 1), (1, 0)] {
            let request = ModeSwitchRequest::new(old_mode, new_mode, 8, digest).unwrap();
            let before = c3d_status(8, old_mode, true, digest);
            let committed = c3d_status(9, new_mode, false, digest);
            assert!(request.matches_before(&before));
            assert_eq!(reconcile_mode_switch(&request, true, &committed).unwrap(),
                       ModeSwitchOutcome::Committed);
            assert_eq!(reconcile_mode_switch(&request, false, &committed).unwrap(),
                       ModeSwitchOutcome::Committed);
            assert_eq!(reconcile_mode_switch(&request, false, &before).unwrap(),
                       ModeSwitchOutcome::Unchanged);
            assert!(reconcile_mode_switch(&request, true, &before).is_err());
        }
    }

    #[test]
    fn c3d_mode_switch_rejects_partial_or_ambiguous_publication() {
        let digest = [0x74; 32];
        let request = ModeSwitchRequest::new(0, 1, 8, digest).unwrap();
        let expected = c3d_status(9, 1, false, digest);
        let mut bad = expected.clone();
        bad.runtime_mode = None;
        assert!(reconcile_mode_switch(&request, false, &bad).is_err());
        bad = expected.clone();
        bad.runtime_mode = Some(0);
        assert!(reconcile_mode_switch(&request, true, &bad).is_err());
        bad = expected.clone();
        bad.daemon_ready = true;
        assert!(reconcile_mode_switch(&request, false, &bad).is_err());
        bad = expected.clone();
        bad.guard_epoch = 8;
        assert!(reconcile_mode_switch(&request, false, &bad).is_err());
        bad = expected.clone();
        bad.active_sha256 = Some([0; 32]);
        assert!(reconcile_mode_switch(&request, false, &bad).is_err());
        bad = expected.clone();
        bad.staged = true;
        assert!(reconcile_mode_switch(&request, false, &bad).is_err());
        bad = expected.clone();
        bad.guard_state = 2;
        assert!(reconcile_mode_switch(&request, false, &bad).is_err());
        bad = expected.clone();
        bad.last_epoch = 8;
        assert!(reconcile_mode_switch(&request, false, &bad).is_err());
        bad = expected.clone();
        bad.current_epoch = 0;
        assert!(reconcile_mode_switch(&request, false, &bad).is_err());
    }

    #[test]
    fn c3d_mode_switch_noop_preserves_ready_and_epoch() {
        let digest = [0x75; 32];
        let request = ModeSwitchRequest::new(1, 1, 8, digest).unwrap();
        let same = c3d_status(8, 1, true, digest);
        assert!(request.matches_before(&same));
        assert_eq!(reconcile_mode_switch(&request, true, &same).unwrap(),
                   ModeSwitchOutcome::Committed);
        assert!(reconcile_mode_switch(&request, true, &c3d_status(9, 1, true, digest)).is_err());
        assert!(reconcile_mode_switch(&request, true, &c3d_status(8, 1, false, digest)).is_err());
    }

    #[test]
    fn c3d_ready_requires_exact_generation_mode_and_digest() {
        let digest = [0x76; 32];
        let before = c3d_status(9, 1, false, digest);
        let after = c3d_status(9, 1, true, digest);
        assert!(before.matches_generation(9, 1, digest));
        assert!(after.daemon_ready && after.matches_generation(9, 1, digest));
        assert!(!after.matches_generation(8, 1, digest));
        assert!(!after.matches_generation(9, 0, digest));
        assert!(!after.matches_generation(9, 1, [0; 32]));
    }

    #[test]
    fn daemon_ready_packet_requires_epoch_and_binds_digest() {
        assert!(build_daemon_ready_packet(32, 0, &[0u8; 32]).is_err());
        let digest = [0x51u8; 32];
        let packet = build_daemon_ready_packet(32, 9, &digest).unwrap();
        match packet.nl_payload {
            NlPayload::Payload(genl) => {
                assert_eq!(genl.cmd, TealCmd::DaemonReady);
                let attrs = genl.get_attr_handle();
                assert!(attrs
                    .iter()
                    .any(|attr| attr.nla_type.nla_type == TealAttr::Epoch
                        && attr.nla_payload.as_ref() == 9u32.to_ne_bytes()));
                assert!(attrs
                    .iter()
                    .any(|attr| attr.nla_type.nla_type == TealAttr::GuardSha256
                        && attr.nla_payload.as_ref() == digest));
            }
            _ => panic!("expected DAEMON_READY packet"),
        }
    }

    #[test]
    fn builds_commit_and_reuse_packets_with_typed_attributes() {
        let digest = [0x42u8; 32];
        let p = build_guard_commit_packet(32, 9, 1234, &digest).unwrap();
        match p.nl_payload {
            NlPayload::Payload(genl) => {
                assert_eq!(genl.cmd, TealCmd::PolicyUpdate);
                let attrs = genl.get_attr_handle();
                assert!(attrs
                    .iter()
                    .any(|a| a.nla_type.nla_type == TealAttr::GuardTxId
                        && a.nla_payload.as_ref() == 1234u64.to_ne_bytes()));
                assert!(attrs
                    .iter()
                    .any(|a| a.nla_type.nla_type == TealAttr::GuardSha256
                        && a.nla_payload.as_ref() == digest));
            }
            _ => panic!("COMMIT should have a payload"),
        }
        let p = build_guard_reuse_packet(32, 10, &digest).unwrap();
        match p.nl_payload {
            NlPayload::Payload(genl) => {
                assert_eq!(genl.cmd, TealCmd::PolicyUpdate);
                assert!(genl
                    .get_attr_handle()
                    .iter()
                    .any(|a| a.nla_type.nla_type == TealAttr::GuardReuse
                        && a.nla_payload.as_ref() == [1u8]));
            }
            _ => panic!("REUSE should have a payload"),
        }
        assert!(build_guard_commit_packet(32, 0, 1234, &digest).is_err());
    }

    #[test]
    fn any_all_accepts_empty_object_only() {
        let mut e = entry();
        e.object_type = GuardObjectType::Any;
        e.match_type = GuardMatchType::All;
        e.path = None;
        assert_eq!(e.validate().unwrap(), GUARD_RECORD_OVERHEAD);
        e.path = Some(b"/etc/hostname".to_vec());
        assert!(e.validate().is_err());
    }
}

// Opt-in VM integration test. Not part of teald's normal startup or admin API.
// Run ONLY with teald.service stopped; it temporarily becomes the RX/TX owner.
#[cfg(test)]
mod guard_staging_live_tests {
    use super::*;
    use anyhow::{Context, Result};

    fn check_errno(error: anyhow::Error, operation: &str, errno: i32) -> Result<()> {
        let message = format!("{error:#}");
        anyhow::ensure!(
            message.contains(&format!("errno=-{errno}")),
            "{operation}: expected errno=-{errno}, got {message}"
        );
        println!("[PASS] {operation}: errno=-{errno}");
        Ok(())
    }

    async fn run_live_test() -> Result<()> {
        // Registering a second RX socket can evict the production daemon.
        // Refuse to run unless the service was explicitly stopped first.
        let service = std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", "teald.service"])
            .status()
            .context("systemctl is required for the VM safety check")?;
        anyhow::ensure!(
            !service.success(),
            "teald.service is active: stop it before running this ignored test"
        );
        anyhow::ensure!(
            unsafe { libc::geteuid() } == 0,
            "run the prebuilt test binary with sudo (REGISTER requires privileges)"
        );

        // init_socket uses the same RX/TX REGISTER, version negotiation and
        // authenticated TX worker as normal teald. No mode change on REGISTER.
        let (writer, _rx_decision, _rx_audit) = init_socket().await?;
        anyhow::ensure!(
            kernel_guard_version() == 1,
            "kernel Guard wire v1 unavailable"
        );
        let before = writer.guard_status().await?;
        println!("[INFO] GUARD_STATUS before: {before:?}");
        anyhow::ensure!(!before.staged, "unexpected existing staging transaction");
        anyhow::ensure!(before.last_epoch != u32::MAX, "last epoch overflow");
        // The initial policy may be out of sync while teald is stopped.
        // BEGIN deliberately uses the *last committed* kernel epoch.
        let tx_id = ((std::process::id() as u64) << 32) | 0x5445_414c;
        let entry = GuardEntry {
            op_mask: 1, // READ
            object_type: GuardObjectType::Path,
            match_type: GuardMatchType::Exact,
            target_mask: 1, // source
            path: Some(b"/etc/hostname".to_vec()),
        };
        let record_bytes = entry.validate()? as u32;
        let begin = GuardBegin {
            tx_id,
            base_epoch: before.last_epoch,
            next_epoch: before.last_epoch + 1,
            expected_count: 1,
            total_bytes: record_bytes,
            sha256: [0x5a; 32], // Stage 1: length checked; digest not verified until Phase 2
        };

        // Even on assertion/error, release staging before the test exits.
        let outcome = async {
            writer.guard_begin(begin.clone()).await?;
            println!("[PASS] GUARD_BEGIN ACK");

            let s = writer.guard_status().await?;
            println!("[INFO] GUARD_STATUS after BEGIN: {s:?}");
            anyhow::ensure!(
                s.staged && s.staged_tx_id == Some(tx_id),
                "staging not created"
            );
            anyhow::ensure!(
                s.base_epoch == Some(begin.base_epoch)
                    && s.next_epoch == Some(begin.next_epoch)
                    && s.expected_count == Some(1)
                    && s.received_count == Some(0)
                    && s.total_bytes == Some(record_bytes)
                    && s.sha256 == Some(begin.sha256),
                "BEGIN status mismatch"
            );
            anyhow::ensure!(
                s.current_epoch == before.current_epoch
                    && s.last_epoch == before.last_epoch
                    && s.guard_state == 0
                    && s.guard_epoch == 0,
                "staging unexpectedly activated or changed epoch"
            );
            println!("[PASS] GUARD_STATUS staged=1, received=0, active=0");

            let error = writer
                .guard_begin(begin.clone())
                .await
                .expect_err("duplicate BEGIN must fail");
            check_errno(error, "duplicate BEGIN", libc::EBUSY)?;

            writer.guard_add(tx_id, 0, entry.clone()).await?;
            println!("[PASS] GUARD_ADD index=0 ACK");
            let s = writer.guard_status().await?;
            println!("[INFO] GUARD_STATUS after ADD: {s:?}");
            anyhow::ensure!(
                s.staged
                    && s.staged_tx_id == Some(tx_id)
                    && s.received_count == Some(1)
                    && s.expected_count == Some(1),
                "ADD status mismatch"
            );
            println!("[PASS] GUARD_STATUS staged=1, received=1");

            let error = writer
                .guard_add(tx_id, 0, entry.clone())
                .await
                .expect_err("duplicate ADD must fail");
            check_errno(error, "duplicate ADD index=0", libc::EEXIST)?;
            let error = writer
                .guard_add(tx_id, 1, entry.clone())
                .await
                .expect_err("out-of-range ADD must fail");
            check_errno(error, "out-of-range ADD index=1", libc::ERANGE)?;
            let s = writer.guard_status().await?;
            anyhow::ensure!(
                s.received_count == Some(1),
                "rejected ADD modified staging counter"
            );
            println!("[PASS] rejected ADD preserved received=1");

            writer.guard_abort(tx_id).await?;
            println!("[PASS] GUARD_ABORT ACK");
            let s = writer.guard_status().await?;
            println!("[INFO] GUARD_STATUS after ABORT: {s:?}");
            anyhow::ensure!(
                !s.staged && s.staged_tx_id.is_none(),
                "staging remains after ABORT"
            );
            anyhow::ensure!(
                s.current_epoch == before.current_epoch
                    && s.last_epoch == before.last_epoch
                    && s.guard_state == 0
                    && s.guard_epoch == 0,
                "ABORT changed active policy or epoch"
            );
            println!("[PASS] GUARD_STATUS staged=0, active=0, epoch unchanged");

            let error = writer
                .guard_abort(tx_id)
                .await
                .expect_err("duplicate ABORT must fail");
            check_errno(error, "duplicate ABORT", libc::ESTALE)?;
            Ok::<(), anyhow::Error>(())
        }
        .await;

        if let Ok(s) = writer.guard_status().await {
            if s.staged && s.staged_tx_id == Some(tx_id) {
                if let Err(e) = writer.guard_abort(tx_id).await {
                    eprintln!("[WARN] cleanup GUARD_ABORT failed: {e:#}");
                }
            }
        }
        outcome?;
        println!("[PASS] ALL Guard staging live checks (no COMMIT performed)");
        Ok(())
    }

    // Destructive VM-only test: after the first actual Guard COMMIT, the
    // legacy teald startup/flush sender cannot advance the epoch. Reboot the
    // disposable VM after this test; do not run on production machines.
    async fn run_commit_live_test() -> Result<()> {
        let service = std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", "teald.service"])
            .status()
            .context("systemctl is required for VM safety check")?;
        anyhow::ensure!(!service.success(), "stop teald.service first");
        anyhow::ensure!(unsafe { libc::geteuid() } == 0, "test requires root");

        let (writer, _rx_decision, _rx_audit) = init_socket().await?;
        ensure_guard_commit_supported()?;
        let before = writer.guard_status().await?;
        println!("[INFO] Before COMMIT: {before:?}");
        anyhow::ensure!(
            before.guard_state == 0 && !before.staged,
            "requires a fresh VM boot without a committed Guard"
        );
        anyhow::ensure!(before.last_epoch < u32::MAX - 2, "epoch overflow");

        let path = b"/etc/hostname".to_vec();
        let entry = GuardEntry {
            op_mask: 1,
            object_type: GuardObjectType::Path,
            match_type: GuardMatchType::Exact,
            target_mask: 1,
            path: Some(path),
        };
        let record_bytes = entry.validate()? as u32;
        // SHA256(LE32(1) | 01,01,01 | LE16(13) | b"/etc/hostname")
        let good_digest = [
            0x43, 0xae, 0x21, 0xfe, 0xd6, 0xff, 0x55, 0xfb, 0x77, 0xae, 0xdc, 0xb3, 0xb4, 0x47,
            0x0d, 0x9d, 0xe9, 0x25, 0xf0, 0x8f, 0x31, 0x52, 0x05, 0x0e, 0xac, 0xd2, 0x6a, 0xdf,
            0x53, 0xc3, 0x37, 0x97,
        ];
        let epoch = before.last_epoch + 1;
        let bad_tx = ((std::process::id() as u64) << 32) | 0xBAD1;
        let mut begin = GuardBegin {
            tx_id: bad_tx,
            base_epoch: before.last_epoch,
            next_epoch: epoch,
            expected_count: 1,
            total_bytes: record_bytes,
            sha256: [0x5a; 32],
        };
        writer.guard_begin(begin.clone()).await?;
        writer.guard_add(bad_tx, 0, entry.clone()).await?;
        let err = writer
            .guard_commit(epoch, bad_tx, begin.sha256)
            .await
            .expect_err("bad digest must fail COMMIT");
        check_errno(err, "invalid digest COMMIT", libc::EBADMSG)?;
        let status = writer.guard_status().await?;
        anyhow::ensure!(
            status.last_epoch == before.last_epoch && status.guard_state == 0 && status.staged,
            "failed COMMIT mutated active state"
        );
        writer.guard_abort(bad_tx).await?;
        println!("[PASS] Failed COMMIT preserved active state and epoch");

        let good_tx = bad_tx + 1;
        begin.tx_id = good_tx;
        begin.sha256 = good_digest;
        writer.guard_begin(begin).await?;
        writer.guard_add(good_tx, 0, entry).await?;
        writer.guard_commit(epoch, good_tx, good_digest).await?;
        let status = writer.guard_status().await?;
        println!("[INFO] After COMMIT: {status:?}");
        anyhow::ensure!(
            status.guard_state == 1
                && status.guard_epoch == epoch
                && status.last_epoch == epoch
                && status.current_epoch == epoch
                && !status.staged
                && status.active_sha256 == Some(good_digest),
            "COMMIT did not atomically activate Guard + Epoch"
        );
        println!("[PASS] Atomic Guard+Epoch COMMIT and active digest");

        // Guard READY後は、旧方式のEpoch-only POLICY_UPDATEを拒否すること。
        let (ack, rx) = oneshot::channel();

        writer
            .tx
            .send(NetlinkSendRequest::SyncEpoch(epoch + 1, ack))
            .await
            .map_err(|_| anyhow::anyhow!("Failed to queue legacy POLICY_UPDATE"))?;

        let result = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .context("legacy POLICY_UPDATE ACK timed out")?
            .context("Netlink worker stopped before legacy POLICY_UPDATE ACK")?;

        let err = result.expect_err("legacy epoch-only update must be rejected");
        check_errno(err, "legacy POLICY_UPDATE after READY", libc::EPERM)?;

        // 拒否によって、GuardとEpochが変更されていないことも確認。
        let status = writer.guard_status().await?;

        anyhow::ensure!(
            status.guard_state == 1
                && status.last_epoch == epoch
                && status.current_epoch == epoch
                && status.guard_epoch == epoch
                && status.active_sha256 == Some(good_digest)
                && !status.staged,
            "rejected legacy POLICY_UPDATE modified Guard or Epoch"
        );

        writer.guard_reuse(epoch + 1, good_digest).await?;
        let status = writer.guard_status().await?;
        anyhow::ensure!(
            status.guard_state == 1
                && status.last_epoch == epoch + 1
                && status.guard_epoch == epoch + 1
                && status.active_sha256 == Some(good_digest),
            "REUSE changed Guard contents or failed to advance Epoch"
        );
        println!("[PASS] Guard REUSE advanced Epoch without changing digest");

        let err = writer
            .guard_reuse(epoch + 2, [0x22; 32])
            .await
            .expect_err("wrong digest REUSE must fail");
        check_errno(err, "REUSE digest mismatch", libc::ESTALE)?;
        let status = writer.guard_status().await?;
        anyhow::ensure!(
            status.last_epoch == epoch + 1 && status.active_sha256 == Some(good_digest),
            "rejected REUSE modified committed state"
        );
        println!("[PASS] ALL atomic Guard COMMIT checks; reboot the VM now");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "DESTRUCTIVE VM only: leaves committed Guard; REBOOT VM after test"]
    async fn guard_commit_live_integration() {
        if let Err(error) = run_commit_live_test().await {
            panic!("Guard COMMIT live integration failed: {error:#}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "VM only: stop teald.service, then run test binary as root"]
    async fn guard_staging_live_integration() {
        if let Err(error) = run_live_test().await {
            panic!("Guard Netlink live integration failed: {error:#}");
        }
    }
}

#[cfg(test)]
mod netlink_overrun_tests {
    use super::*;

    #[test]
    fn retries_only_netlink_enobufs_error() {
        let overrun = anyhow::Error::new(std::io::Error::from_raw_os_error(libc::ENOBUFS))
            .context("GUARD_STATUS recvmsg failed");
        assert!(is_netlink_receive_overrun(&overrun));
        let timeout = anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EAGAIN))
            .context("GUARD_STATUS recvmsg failed");
        assert!(!is_netlink_receive_overrun(&timeout));
    }
}

// === MPA Guard source-of-truth compiler and synchronizer (Stage 3 candidate) ===
// Guard is a conservative object x operation superset; no subject/UID binding.
// NOTE: SHA-256 is used for transport integrity, NOT update authorization.
use std::os::unix::ffi::OsStrExt;
use teal_policy_engine::ir::{ActionMatcher, CompiledBundle, PathMatcher};

const GUARD_RENAME_BIT: u32 = 32;
const GUARD_CONNECT_BIT: u32 = 256;

#[derive(Debug, Clone)]
pub struct GuardManifest {
    pub entries: Vec<GuardEntry>,
    pub total_bytes: u32,
    pub sha256: [u8; 32],
}

fn guard_all(op_mask: u32) -> GuardEntry {
    GuardEntry {
        op_mask,
        object_type: GuardObjectType::Any,
        match_type: GuardMatchType::All,
        target_mask: if op_mask & GUARD_RENAME_BIT != 0 {
            3
        } else {
            1
        },
        path: None,
    }
}

fn path_guard(op_mask: u32, matcher: Option<&PathMatcher>) -> GuardEntry {
    // Unrepresentable glob, missing path, non-canonical path => protect ALL.
    let Some(matcher) = matcher else {
        return guard_all(op_mask);
    };
    let (match_type, path) = match matcher {
        PathMatcher::Exact(p) => (GuardMatchType::Exact, p.as_os_str().as_bytes()),
        PathMatcher::Prefix(p) if p.as_os_str().as_bytes().ends_with(b"/") => {
            (GuardMatchType::Prefix, p.as_os_str().as_bytes())
        }
        // A partial-component prefix (e.g. /etc/hos*) may also match
        // /etc/hostname2. Kernel v1 Prefix is component-boundary aware.
        // Until the IR semantics are reviewed, prefer ANY/ALL over undercoverage.
        PathMatcher::Prefix(_) => return guard_all(op_mask),
        PathMatcher::Glob { .. } => return guard_all(op_mask),
    };
    if !guard_path_valid(path) {
        return guard_all(op_mask);
    }
    GuardEntry {
        op_mask,
        object_type: GuardObjectType::Path,
        match_type,
        target_mask: if op_mask & GUARD_RENAME_BIT != 0 {
            3
        } else {
            1
        },
        path: Some(path.to_vec()),
    }
}

fn append_unique(entries: &mut Vec<GuardEntry>, item: GuardEntry) {
    if !entries.contains(&item) {
        entries.push(item);
    }
}

/// Converts every need_approval rule into a conservative Guard superset.
/// Unsupported path representations expand to ANY/ALL (never silently omitted).
/// No subject/role/UID constraints enter this classification.
pub fn compile_guard_manifest(bundle: &CompiledBundle) -> Result<GuardManifest> {
    let mut entries = Vec::new();
    for rule in &bundle.policy.rules {
        if rule.effect.as_str() != "need_approval" {
            continue;
        }
        let raw_ops = rule.action_match.to_u32();
        // OneOf is a logical OR of known actions: to_u32() combines their
        // individual wire bits. Preserve that union, including multi-action
        // MPA rules. Broadening WRITE|UNLINK to ALL would block daemon
        // bootstrap READ/EXECUTE and unrelated CONNECT during recovery.
        // Any, empty or unsupported masks still conservatively cover ALL.
        let ops = if matches!(&rule.action_match, ActionMatcher::Any)
            || raw_ops == 0 || raw_ops & !GUARD_OP_BITS != 0
        {
            GUARD_OP_BITS
        } else {
            raw_ops
        };
        // CONNECT has no path semantics in Guard wire v1; always ANY/ALL.
        if ops & GUARD_CONNECT_BIT != 0 {
            append_unique(&mut entries, guard_all(GUARD_CONNECT_BIT));
        }
        // RENAME compares old and new path separately; split it from all
        // other bits because its mandatory target_mask differs (3 vs 1).
        if ops & GUARD_RENAME_BIT != 0 {
            if let Some(object) = rule.object.as_ref() {
                if object.path.is_none() && object.new_path.is_none() {
                    append_unique(&mut entries, guard_all(GUARD_RENAME_BIT));
                } else {
                    if let Some(m) = object.path.as_ref() {
                        append_unique(&mut entries, path_guard(GUARD_RENAME_BIT, Some(m)));
                    }
                    if let Some(m) = object.new_path.as_ref() {
                        append_unique(&mut entries, path_guard(GUARD_RENAME_BIT, Some(m)));
                    }
                }
            } else {
                append_unique(&mut entries, guard_all(GUARD_RENAME_BIT));
            }
        }
        let other = ops & !(GUARD_CONNECT_BIT | GUARD_RENAME_BIT);
        if other != 0 {
            append_unique(
                &mut entries,
                path_guard(other, rule.object.as_ref().and_then(|o| o.path.as_ref())),
            );
        }
    }
    // A broad ANY/ALL entry subsumes all path entries for its operation bits.
    // Do not attempt more complicated compression that could shrink protection.
    let mut reduced = Vec::new();
    for item in &entries {
        if item.object_type == GuardObjectType::Path
            && entries.iter().any(|e| {
                e.object_type == GuardObjectType::Any && e.op_mask & item.op_mask == item.op_mask
            })
        {
            continue;
        }
        reduced.push(item.clone());
    }
    anyhow::ensure!(
        reduced.len() <= GUARD_MAX_ENTRIES,
        "compiled Guard requires {} entries; maximum is {} (refusing truncation)",
        reduced.len(),
        GUARD_MAX_ENTRIES
    );
    let mut encoded = Vec::new();
    for entry in &reduced {
        entry.validate()?;
        let path = entry.path.as_deref().unwrap_or(&[]);
        anyhow::ensure!(path.len() <= u16::MAX as usize, "Guard path too long");
        encoded.extend_from_slice(&entry.op_mask.to_le_bytes());
        encoded.push(entry.object_type as u8);
        encoded.push(entry.match_type as u8);
        encoded.push(entry.target_mask);
        encoded.extend_from_slice(&(path.len() as u16).to_le_bytes());
        encoded.extend_from_slice(path);
    }
    anyhow::ensure!(
        encoded.len() <= u32::MAX as usize,
        "Guard encoding too long"
    );
    let total_bytes = encoded.len() as u32;
    let sha256 = guard_sha256(&encoded);
    let manifest = GuardManifest {
        entries: reduced,
        total_bytes,
        sha256,
    };
    GuardBegin {
        tx_id: 1,
        base_epoch: 0,
        next_epoch: 1,
        expected_count: manifest.entries.len() as u32,
        total_bytes: manifest.total_bytes,
        sha256: manifest.sha256,
    }
    .validate()?;
    Ok(manifest)
}

// SHA-256 FIPS 180-4. A tiny self-contained implementation avoids adding a
// new library dependency to teald. Its known vectors are checked below.
fn guard_sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let length = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&length.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

impl NlWriter {
    /// Transfer and commit a candidate. Returns READY status after validation.
    /// The caller must stop the emission of new permits/tickets during this call.
    pub async fn sync_guard_manifest(
        &self,
        manifest: &GuardManifest,
        base_epoch: u32,
        next_epoch: u32,
    ) -> Result<GuardStatus> {
        ensure_guard_commit_supported()?;
        let before = self.guard_status().await?;
        anyhow::ensure!(
            before.last_epoch == base_epoch && !before.staged,
            "kernel Guard state not ready for BEGIN (last={}, staged={})",
            before.last_epoch,
            before.staged
        );
        anyhow::ensure!(
            next_epoch
                == base_epoch
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("epoch overflow"))?,
            "Guard requires next consecutive Epoch"
        );
        let tx_id = u64::from_le_bytes(uuid::Uuid::new_v4().as_bytes()[..8].try_into()?) | 1;
        let begin = GuardBegin {
            tx_id,
            base_epoch,
            next_epoch,
            expected_count: manifest.entries.len() as u32,
            total_bytes: manifest.total_bytes,
            sha256: manifest.sha256,
        };
        self.guard_begin(begin).await?;
        // BEGIN/ADD errors are pre-COMMIT; best-effort abort, never publish partial data.
        for (index, entry) in manifest.entries.iter().enumerate() {
            if let Err(error) = self.guard_add(tx_id, index as u32, entry.clone()).await {
                if let Err(abort_error) = self.guard_abort(tx_id).await {
                    eprintln!("[ERROR] GUARD_ABORT during staging cleanup: {abort_error:#}");
                }
                return Err(error);
            }
        }
        // Lost COMMIT ACK: kernel might already have committed. Never blindly retry.
        if let Err(error) = self.guard_commit(next_epoch, tx_id, manifest.sha256).await {
            if let Ok(status) = self.guard_status().await {
                if status.guard_state == 1
                    && status.last_epoch == next_epoch
                    && status.guard_epoch == next_epoch
                    && status.current_epoch == next_epoch
                    && status.active_sha256 == Some(manifest.sha256)
                    && !status.staged
                {
                    return Ok(status);
                }
            }
            anyhow::bail!("GUARD_COMMIT outcome uncertain: {error:#}; prohibit further permits until recovery");
        }
        let status = self.guard_status().await?;
        anyhow::ensure!(
            status.guard_state == 1
                && status.last_epoch == next_epoch
                && status.current_epoch == next_epoch
                && status.guard_epoch == next_epoch
                && !status.staged
                && status.active_sha256 == Some(manifest.sha256),
            "GUARD_COMMIT ACKed but STATUS mismatch; kernel/userland state uncertain"
        );
        Ok(status)
    }

    /// Advance Epoch without changing Guard contents (FLUSH only).
    pub async fn reuse_guard_verified(
        &self,
        base_epoch: u32,
        next_epoch: u32,
    ) -> Result<GuardStatus> {
        let before = self.guard_status().await?;
        anyhow::ensure!(
            before.guard_state == 1
                && before.last_epoch == base_epoch
                && before.guard_epoch == base_epoch
                && !before.staged,
            "Guard is not READY for reuse"
        );
        let digest = before
            .active_sha256
            .ok_or_else(|| anyhow::anyhow!("missing active digest"))?;
        anyhow::ensure!(
            next_epoch
                == base_epoch
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("epoch overflow"))?,
            "REUSE requires next consecutive Epoch"
        );
        let update = self.guard_reuse(next_epoch, digest).await;
        let status = self.guard_status().await?;
        if status.guard_state == 1
            && status.last_epoch == next_epoch
            && status.guard_epoch == next_epoch
            && status.current_epoch == next_epoch
            && status.active_sha256 == Some(digest)
            && !status.staged
        {
            return Ok(status);
        }
        if let Err(error) = update {
            anyhow::bail!("GUARD_REUSE outcome uncertain: {error:#}");
        }
        anyhow::bail!("GUARD_REUSE ACKed but STATUS mismatch");
    }
}

#[cfg(test)]
mod guard_sync_compiler_tests {
    use super::*;

    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;
    use teal_policy_engine::errors::CompileWarnings;
    use teal_policy_engine::ir::{
        AuditCfg, CompiledDefaults, CompiledPolicy, CompiledPreApproval,
        CompiledPreApprovalDefaults, CompiledRolesCore, CompiledRule,
        GroupRoleIndex, ManagedScopeIndex, MpaMatcher, ObjectMatcher, PolicyVersion,
        RoleCatalog, SubjectMatcher, SubjectRoleIndex, TicketProfile,
    };
    use teal_policy_engine::types::{Action, AuditLevel, Effect, RuleType, SystemType};

    fn mpa_rule(path: &str, actions: ActionMatcher) -> CompiledRule {
        CompiledRule {
            id: path.into(),
            source_file: None,
            description: None,
            rule_type: RuleType::Standard,
            effect: Effect::NeedApproval,
            max_uses: 1,
            subject: SubjectMatcher {
                uid: None,
                required_roles: HashSet::new(),
                origin_program: None,
                origin_script: None,
                origin_applet: None,
                login_context: None,
            },
            time_constraints: Vec::new(),
            object: Some(ObjectMatcher {
                path: Some(PathMatcher::Exact(PathBuf::from(path))),
                ..ObjectMatcher::default()
            }),
            action_match: actions,
            mpa: Some(MpaMatcher {
                threshold: 1,
                approver_roles: HashSet::from(["security_officer".into()]),
            }),
            audit: AuditCfg::default(),
            pre_approval: CompiledPreApproval { enabled: false, ttl_sec: 60 },
            audit_level: AuditLevel::Standard,
            out_reason: "Guard recovery regression".into(),
            ticket_profile: TicketProfile { flags: 0 },
        }
    }

    fn bundle_with_rules(rules: Vec<CompiledRule>) -> CompiledBundle {
        CompiledBundle {
            policy: CompiledPolicy {
                version: PolicyVersion::V1_4,
                system_type: SystemType::Server,
                scope: ManagedScopeIndex::from_rules(&rules),
                rules,
                pre_approval_defaults: CompiledPreApprovalDefaults::default(),
                ttl_minutes: 10,
                sweep_minutes: 5,
            },
            roles: CompiledRolesCore {
                roles: RoleCatalog {
                    known_roles: HashSet::new(),
                    meta: HashMap::new(),
                },
                assignments: SubjectRoleIndex::default(),
                group_assignments: GroupRoleIndex::default(),
                defaults: CompiledDefaults {
                    roles_for_unknown_user: HashSet::new(),
                    deny_if_role_unknown: true,
                },
                allowed_ssh_networks: HashMap::new(),
            },
            warnings: CompileWarnings::default(),
        }
    }

    fn actions(ops: &[Action]) -> ActionMatcher {
        ActionMatcher::OneOf(ops.iter().copied().collect())
    }

    #[test]
    fn c5c6d4b_multi_action_mpa_preserves_recovery_read_and_exec() {
        let paths = ["/usr/local/sbin/teald", "/etc/sudoers"];
        let bundle = bundle_with_rules(paths.iter().map(|path| {
            mpa_rule(path, actions(&[Action::Write, Action::FileUnlink]))
        }).collect());
        let manifest = compile_guard_manifest(&bundle).unwrap();
        assert_eq!(manifest.entries.len(), 2);
        for (entry, path) in manifest.entries.iter().zip(paths) {
            assert_eq!(entry.op_mask, 2 | 16);
            assert_eq!(entry.target_mask, 1);
            assert_eq!(entry.object_type, GuardObjectType::Path);
            assert_eq!(entry.match_type, GuardMatchType::Exact);
            assert_eq!(entry.path.as_deref(), Some(path.as_bytes()));
        }
        let again = compile_guard_manifest(&bundle).unwrap();
        assert_eq!(manifest.sha256, again.sha256);
        assert_eq!(manifest.total_bytes, again.total_bytes);
    }

    #[test]
    fn c5c6d4b_multi_action_rename_keeps_both_targets_and_explicit_write() {
        let mut rule = mpa_rule("/test/src", actions(&[
            Action::Write, Action::FileRename,
        ]));
        rule.object.as_mut().unwrap().new_path =
            Some(PathMatcher::Exact(PathBuf::from("/test/dst")));
        let bundle = bundle_with_rules(vec![rule]);
        let manifest = compile_guard_manifest(&bundle).unwrap();
        assert_eq!(manifest.entries.len(), 3);
        for (entry, path) in manifest.entries[..2].iter().zip(["/test/src", "/test/dst"]) {
            assert_eq!(entry.op_mask, GUARD_RENAME_BIT);
            assert_eq!(entry.target_mask, 3);
            assert_eq!(entry.path.as_deref(), Some(path.as_bytes()));
        }
        assert_eq!(manifest.entries[2].op_mask, Action::Write.to_mask());
        assert_eq!(manifest.entries[2].target_mask, 1);
    }

    #[test]
    fn c5c6d4b_explicit_connect_still_protects_all_connect_in_wire_v1() {
        let bundle = bundle_with_rules(vec![
            mpa_rule("/test/socket", actions(&[Action::Write, Action::NetConnect])),
        ]);
        let manifest = compile_guard_manifest(&bundle).unwrap();
        assert_eq!(manifest.entries.len(), 2);
        assert_eq!(manifest.entries[0], guard_all(GUARD_CONNECT_BIT));
        assert_eq!(manifest.entries[1].op_mask, Action::Write.to_mask());
        assert_eq!(manifest.entries[1].path.as_deref(), Some(&b"/test/socket"[..]));
    }

    #[test]
    fn c5c6d4b_unsupported_paths_broaden_paths_but_not_known_ops() {
        let mut rule = mpa_rule("/test/partial", actions(&[
            Action::Read, Action::Write,
        ]));
        rule.object.as_mut().unwrap().path =
            Some(PathMatcher::Prefix(PathBuf::from("/test/partial")));
        let manifest = compile_guard_manifest(&bundle_with_rules(vec![rule])).unwrap();
        assert_eq!(manifest.entries, vec![guard_all(1 | 2)]);
    }

    #[test]
    fn c5c6d4b_any_empty_and_unknown_masks_remain_conservative() {
        for matcher in [
            ActionMatcher::Any,
            actions(&[]),
            actions(&[Action::Write, Action::Unknown]),
        ] {
            let manifest = compile_guard_manifest(&bundle_with_rules(vec![
                mpa_rule("/test/target", matcher),
            ])).unwrap();
            assert_eq!(manifest.entries.len(), 3);
            let union = manifest.entries.iter().fold(0, |mask, entry| mask | entry.op_mask);
            assert_eq!(union, GUARD_OP_BITS);
            assert!(manifest.entries.contains(&guard_all(GUARD_CONNECT_BIT)));
        }
    }

    #[test]
    fn c5c6d4b_single_action_and_non_mpa_rules_preserve_existing_semantics() {
        let mut allow = mpa_rule("/test/allow", ActionMatcher::Any);
        allow.effect = Effect::Allow;
        let manifest = compile_guard_manifest(&bundle_with_rules(vec![
            allow,
            mpa_rule("/test/protected", actions(&[Action::Read])),
        ])).unwrap();
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].op_mask, Action::Read.to_mask());
        assert_eq!(manifest.entries[0].path.as_deref(), Some(&b"/test/protected"[..]));
    }

    #[test]
    fn digest_matches_sha256_vectors() {
        let empty = guard_sha256(b"");
        assert_eq!(
            empty,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
        let abc = guard_sha256(b"abc");
        assert_eq!(
            abc,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        let mut record = Vec::new();
        record.extend_from_slice(&1u32.to_le_bytes());
        record.extend_from_slice(&[1, 1, 1]);
        record.extend_from_slice(&(13u16).to_le_bytes());
        record.extend_from_slice(b"/etc/hostname");
        assert_eq!(
            guard_sha256(&record),
            [
                0x43, 0xae, 0x21, 0xfe, 0xd6, 0xff, 0x55, 0xfb, 0x77, 0xae, 0xdc, 0xb3, 0xb4, 0x47,
                0x0d, 0x9d, 0xe9, 0x25, 0xf0, 0x8f, 0x31, 0x52, 0x05, 0x0e, 0xac, 0xd2, 0x6a, 0xdf,
                0x53, 0xc3, 0x37, 0x97
            ]
        );
    }
}

#[cfg(test)]
pub(crate) fn ticket_transition_test_writer(epoch: u32) -> (NlWriter, mpsc::Receiver<NetlinkSendRequest>) {
    let (tx, rx) = mpsc::channel(8);
    let writer = NlWriter {
        tx: tx::TxSender::legacy(tx),
        family_id: 32,
        registration_identity: None,
        ticket_transition: Arc::new(AtomicBool::new(false)),
        ticket_publication: Arc::new(StdMutex::new(())),
        test_epoch: Some(Arc::new(AtomicU32::new(epoch))),
        test_audit_capacity: None,
    };
    (writer, rx)
}

#[cfg(test)]
mod management_login_ticket_transition_tests {
    use super::*;

    #[test]
    fn ticket_transition_shared_exclusive_and_reusable() {
        let (writer, _rx) = ticket_transition_test_writer(1);
        let cloned = writer.clone();
        assert!(!writer.ticket_transition_active());
        let guard = writer.begin_ticket_transition().unwrap();
        assert!(writer.ticket_transition_active());
        assert!(cloned.ticket_transition_active());
        assert!(cloned.begin_ticket_transition().is_err());
        assert!(writer.ticket_transition_active());
        drop(guard);
        assert!(!cloned.ticket_transition_active());
        let next = cloned.begin_ticket_transition().unwrap();
        assert!(writer.ticket_transition_active());
        drop(next);
        assert!(!writer.ticket_transition_active());
    }

    #[test]
    fn ticket_transition_released_on_preparation_error() {
        fn prepare() -> Result<()> {
            anyhow::bail!("test preparation failed")
        }
        fn run(writer: &NlWriter) -> Result<()> {
            let _guard = writer.begin_ticket_transition()?;
            assert!(writer.ticket_transition_active());
            prepare()?;
            Ok(())
        }
        let (writer, mut rx) = ticket_transition_test_writer(1);
        assert_eq!(
            run(&writer).unwrap_err().to_string(),
            "test preparation failed"
        );
        assert!(!writer.ticket_transition_active());
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(writer.begin_ticket_transition().is_ok());
    }

    #[tokio::test]
    async fn ticket_transition_released_on_future_drop() {
        use std::future::Future;
        let (writer, mut rx) = ticket_transition_test_writer(1);
        let mut operation = Box::pin(async {
            let _guard = writer.begin_ticket_transition().unwrap();
            std::future::pending::<()>().await;
        });
        std::future::poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(writer.ticket_transition_active());
        drop(operation);
        assert!(!writer.ticket_transition_active());
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(writer.begin_ticket_transition().is_ok());
    }
}

#[cfg(test)]
mod c3e_approval_transition_tests {
    use super::*;
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    const OLD: u32 = 37;
    const NEW: u32 = OLD + 1;

    fn commit_transition(writer: &NlWriter) {
        let guard = writer.begin_ticket_transition().unwrap();
        writer.test_epoch.as_ref().unwrap().store(NEW, Ordering::Release);
        drop(guard);
    }

    fn payload(epoch: u32) -> TicketPayload {
        TicketPayload {
            uid: 1001, op: 1, prog_dev: 1, prog_ino: 2,
            script_dev: 0, script_ino: 0, applet_hash: 0,
            target_dev: 1, target_ino: 3, new_target_dev: 0, new_target_ino: 0,
            expires_in_sec: 60, flags: 0, uses_left: 1,
            ticket_id: "T-999999981".into(), epoch, audit_flags: 0,
        }
    }

    fn metadata(ticket: &TicketPayload) -> TicketAuditMetadata {
        TicketAuditMetadata {
            ticket_id: ticket.ticket_id.clone(), epoch: ticket.epoch,
            uid: ticket.uid, op_mask: ticket.op,
            rule_id: "test-rule".into(), object: "/test/target".into(),
            ..Default::default()
        }
    }

    fn key(ticket: &TicketPayload) -> crate::types::TicketAuditKey {
        ticket_audit_key(ticket.epoch, &ticket.ticket_id)
    }

    fn unique_payload(epoch: u32) -> TicketPayload {
        TicketPayload { ticket_id: crate::types::next_audit_ticket_id(), ..payload(epoch) }
    }

    #[tokio::test]
    async fn c3e_mpa_approve_waiting_for_queue_is_denied_after_switch() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let capacity = writer.tx.capacity();
        for _ in 0..capacity {
            writer.send_deny(99).await.unwrap();
        }
        let mut pending = Box::pin(writer.send_mpa_approve(42, OLD));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        commit_transition(&writer.clone());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(99)));
        assert!(!tokio::time::timeout(Duration::from_secs(5), pending)
            .await.unwrap().unwrap());
        for _ in 1..capacity {
            assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(99)));
        }
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(42)));
        assert!(rx.try_recv().is_err());
        assert!(writer.send_mpa_approve(43, NEW).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Approve(43, NEW)));
    }

    #[tokio::test]
    async fn c3e_ticket_add_waiting_for_queue_is_rejected_after_switch() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let capacity = writer.tx.capacity();
        for _ in 0..capacity {
            writer.send_deny(99).await.unwrap();
        }
        let old = unique_payload(OLD);
        let old_key = key(&old);
        let mut pending = Box::pin(writer.send_ticket_add(old.clone(), metadata(&old)));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&old_key));
        commit_transition(&writer.clone());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(99)));
        assert!(tokio::time::timeout(Duration::from_secs(5), pending)
            .await.unwrap().is_err());
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&old_key));
        for _ in 1..capacity {
            assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(99)));
        }
        assert!(rx.try_recv().is_err());
        let new = unique_payload(NEW);
        writer.send_ticket_add(new.clone(), metadata(&new)).await.unwrap();
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t) if t.epoch == NEW));
        assert!(TICKET_AUDIT_RECORDS.remove(&key(&new)).is_some());
    }

    #[tokio::test]
    async fn c3e_old_metadata_cannot_be_republished_during_or_after_switch() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let old = unique_payload(OLD);
        let new = TicketPayload { epoch: NEW, ..old.clone() };
        writer.send_ticket_add(old.clone(), metadata(&old)).await.unwrap();
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t) if t.epoch == OLD));
        let guard = writer.begin_ticket_transition().unwrap();
        // Retire only this test's record (other tests share the global store).
        TICKET_AUDIT_RECORDS.get_mut(&key(&old)).unwrap().retire(std::time::Instant::now());
        assert!(writer.send_ticket_add(old.clone(), metadata(&old)).await.is_err());
        writer.test_epoch.as_ref().unwrap().store(NEW, Ordering::Release);
        assert!(writer.send_ticket_add(new.clone(), metadata(&new)).await.is_err());
        drop(guard);
        assert!(writer.send_ticket_add(old.clone(), metadata(&old)).await.is_err());
        assert!(TICKET_AUDIT_RECORDS.get(&key(&old)).unwrap().retired_at.is_some());
        assert!(rx.try_recv().is_err());
        writer.send_ticket_add(new.clone(), metadata(&new)).await.unwrap();
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t) if t.epoch == NEW));
        let new_record = TICKET_AUDIT_RECORDS.remove(&key(&new)).unwrap().1;
        assert_eq!(new_record.metadata.epoch, NEW);
        assert!(new_record.retired_at.is_none());
        let old_record = TICKET_AUDIT_RECORDS.remove(&key(&old)).unwrap().1;
        assert_eq!(old_record.metadata, metadata(&old));
        assert!(old_record.retired_at.is_some());
    }

    #[tokio::test]
    async fn c4c4_retired_key_cannot_be_republished_in_same_epoch() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let ticket = unique_payload(OLD);
        let meta = metadata(&ticket);
        let k = key(&ticket);
        writer.send_ticket_add(ticket.clone(), meta.clone()).await.unwrap();
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t) if key(&t) == k));
        let retired_at = std::time::Instant::now();
        TICKET_AUDIT_RECORDS.get_mut(&k).unwrap().retire(retired_at);
        assert!(writer.send_ticket_add(ticket, meta.clone()).await.is_err());
        assert!(rx.try_recv().is_err());
        let record = TICKET_AUDIT_RECORDS.remove(&k).unwrap().1;
        assert_eq!(record.metadata, meta);
        assert_eq!(record.retired_at, Some(retired_at));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c4c3_metadata_available_at_first_tx_receive() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let ticket = unique_payload(OLD);
        let meta = metadata(&ticket);
        let k = key(&ticket);
        let sent_meta = meta.clone();
        let send = tokio::spawn(async move {
            writer.send_ticket_add(ticket, sent_meta).await
        });
        // Check immediately at TX receipt, before waiting for producer return.
        let message = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await.unwrap().unwrap();
        assert!(matches!(message, NetlinkSendRequest::TicketAdd(t) if key(&t) == k));
        assert_eq!(TICKET_AUDIT_RECORDS.remove(&k).unwrap().1.metadata, meta);
        send.await.unwrap().unwrap();
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&k));
    }

    #[tokio::test]
    async fn c4c3_waiting_for_capacity_is_cancellable_without_metadata() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let ticket = unique_payload(OLD);
        let k = key(&ticket);
        let capacity = writer.tx.capacity();
        for _ in 0..capacity {
            writer.send_deny(99).await.unwrap();
        }
        let mut pending = Box::pin(writer.send_ticket_add(ticket.clone(), metadata(&ticket)));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&k));
        drop(pending);
        for _ in 0..capacity {
            assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(99)));
        }
        assert!(rx.try_recv().is_err());
        assert_eq!(writer.tx.capacity(), capacity);
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&k));
    }

    #[tokio::test]
    async fn c4c3_closed_receiver_does_not_publish_metadata() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let ticket = unique_payload(OLD);
        let k = key(&ticket);
        for _ in 0..writer.tx.capacity() {
            writer.send_deny(99).await.unwrap();
        }
        let mut pending = Box::pin(writer.send_ticket_add(ticket.clone(), metadata(&ticket)));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        rx.close();
        assert!(tokio::time::timeout(Duration::from_secs(5), pending)
            .await.unwrap().is_err());
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&k));
        assert!(writer.send_ticket_add(ticket.clone(), metadata(&ticket)).await.is_err());
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&k));
    }

    #[tokio::test]
    async fn c4c3_duplicate_key_does_not_overwrite_or_queue_again() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let ticket = unique_payload(OLD);
        let k = key(&ticket);
        let meta = metadata(&ticket);
        writer.send_ticket_add(ticket.clone(), meta.clone()).await.unwrap();
        let mut conflicting = meta.clone();
        conflicting.object = "/different".into();
        assert!(writer.clone().send_ticket_add(ticket.clone(), conflicting).await.is_err());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t) if key(&t) == k));
        assert!(rx.try_recv().is_err());
        assert_eq!(TICKET_AUDIT_RECORDS.remove(&k).unwrap().1.metadata, meta);
    }

    #[tokio::test]
    async fn c5b5c_reject_unscoped_connect_cache() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let connect = crate::ticket::CONNECT_MASK;
        let flag = crate::ticket::TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT
            | teal_policy_engine::raw::TEAL_TICKET_FLG_NAMELESS_IPC;
        let ticket = unique_payload(OLD);
        let base = TicketPayload { op: connect, target_dev: 0, target_ino: 0, ..ticket };
        for bad in [
            base.clone(),
            TicketPayload { flags: flag, op: connect | 1, ..base.clone() },
            TicketPayload { flags: flag, target_ino: 1, ..base.clone() },
            TicketPayload { flags: flag, op: 1, ..base.clone() },
        ] {
            assert!(writer.send_ticket_add(bad.clone(), metadata(&bad)).await.is_err());
            assert!(!TICKET_AUDIT_RECORDS.contains_key(&key(&bad)));
        }
        let id0 = TicketPayload {
            ticket_id: "T-000000000".into(), flags: flag, ..base.clone()
        };
        assert!(writer.send_id0_ticket_add(id0).await.is_err());
        assert!(rx.try_recv().is_err());
        let valid = TicketPayload { flags: flag, ..base };
        let meta = TicketAuditMetadata { object: "-".into(), ..metadata(&valid) };
        assert!(writer.send_ticket_add(valid.clone(), meta).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t)
            if key(&t) == key(&valid)));
        TICKET_AUDIT_RECORDS.remove(&key(&valid));
    }

    #[tokio::test]
    async fn c4c3_mismatched_metadata_or_invalid_payload_never_queues() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let ticket = unique_payload(OLD);
        let meta = metadata(&ticket);
        for wrong in [
            TicketAuditMetadata { epoch: OLD + 1, ..meta.clone() },
            TicketAuditMetadata { ticket_id: crate::types::next_audit_ticket_id(), ..meta.clone() },
            TicketAuditMetadata { uid: meta.uid + 1, ..meta.clone() },
        ] {
            assert!(writer.send_ticket_add(ticket.clone(), wrong).await.is_err());
        }
        for bad in [
            TicketPayload { epoch: 0, ..ticket.clone() },
            TicketPayload { uses_left: 0, ..ticket.clone() },
            TicketPayload { flags: TEAL_TICKET_FLG_SESSION_BOUND, ..ticket.clone() },
        ] {
            assert!(writer.send_ticket_add(bad.clone(), metadata(&bad)).await.is_err());
        }
        assert!(rx.try_recv().is_err());
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&key(&ticket)));
        assert_eq!(writer.tx.capacity(), 8);
    }

    #[tokio::test]
    async fn c4c3_only_canonical_id0_is_exempt_from_correlation() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let normal = unique_payload(OLD);
        assert!(writer.send_id0_ticket_add(normal.clone()).await.is_err());
        for id in ["0", "T-0", "T-invalid", "T-0000000000", "T-000000001x"] {
            let bad = TicketPayload { ticket_id: id.into(), ..normal.clone() };
            assert!(writer.send_id0_ticket_add(bad.clone()).await.is_err());
            assert!(writer.send_ticket_add(bad.clone(), metadata(&bad)).await.is_err());
            assert!(build_ticket_add(writer.family_id, &bad, 0).is_err());
        }
        let id0 = TicketPayload { ticket_id: "T-000000000".into(), ..normal.clone() };
        assert!(writer.send_ticket_add(id0.clone(), metadata(&id0)).await.is_err());
        assert!(rx.try_recv().is_err());
        writer.send_id0_ticket_add(id0.clone()).await.unwrap();
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t) if t.ticket_id == id0.ticket_id));
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&key(&id0)));
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&key(&normal)));
    }

    fn packet_expiry(packet: GuardPacket) -> u64 {
        let NlPayload::Payload(genl) = packet.nl_payload else {
            panic!("expected TICKET_ADD packet");
        };
        assert_eq!(genl.cmd, TealCmd::TicketAdd);
        let attrs = genl.get_attr_handle();
        let mut expiry = attrs.iter().filter(|attr| attr.nla_type.nla_type == TealAttr::ExpiresAt);
        let attr = expiry.next().expect("ExpiresAt required");
        let bytes: &[u8] = attr.nla_payload.as_ref();
        let value = u64::from_ne_bytes(bytes.try_into().unwrap());
        assert!(expiry.next().is_none(), "duplicate ExpiresAt");
        value
    }

    #[tokio::test]
    async fn c4d1_expiry_is_prepared_at_dispatch_not_queue_publication() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let ticket = unique_payload(OLD);
        let k = key(&ticket);
        writer.send_ticket_add(ticket.clone(), metadata(&ticket)).await.unwrap();
        assert!(TICKET_AUDIT_RECORDS.get(&k).unwrap().wire_expires_at.is_none());
        let NetlinkSendRequest::TicketAdd(queued) = rx.try_recv().unwrap() else {
            panic!("expected queued ticket");
        };
        // Inject a later TX clock; no dependence on elapsed real time.
        let now = UNIX_EPOCH + Duration::from_secs(10_000) + Duration::from_millis(900);
        let packet = prepare_ticket_add_at(writer.family_id, &queued, &TICKET_AUDIT_RECORDS, now)
            .unwrap();
        let exact = packet_expiry(packet);
        assert_eq!(exact, 10_000 + ticket.expires_in_sec);
        let record = TICKET_AUDIT_RECORDS.remove(&k).unwrap().1;
        assert_eq!(record.wire_expires_at, Some(exact));
        assert_eq!(record.metadata, metadata(&ticket));
        assert!(record.retired_at.is_none());
    }

    #[test]
    fn c4d1_dispatch_deadline_is_bound_to_exact_epoch() {
        let store = TicketAuditStore::new();
        let old = payload(OLD);
        let new = TicketPayload { epoch: NEW, ..old.clone() };
        for t in [&old, &new] {
            store.insert(key(t), TicketAuditRecord::new(metadata(t)));
        }
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        let expiry = packet_expiry(prepare_ticket_add_at(32, &new, &store, now).unwrap());
        assert!(store.get(&key(&old)).unwrap().wire_expires_at.is_none());
        assert_eq!(store.get(&key(&new)).unwrap().wire_expires_at, Some(expiry));
        // A repeated build/dispatch must not refresh the recorded deadline.
        assert!(prepare_ticket_add_at(32, &new, &store, now + Duration::from_secs(120)).is_err());
        assert_eq!(store.get(&key(&new)).unwrap().wire_expires_at, Some(expiry));
        assert_eq!(store.get(&key(&new)).unwrap().metadata, metadata(&new));
    }

    #[test]
    fn c4d1_retirement_does_not_change_wire_deadline_or_grace_origin() {
        let store = TicketAuditStore::new();
        let ticket = payload(OLD);
        let k = key(&ticket);
        store.insert(k.clone(), TicketAuditRecord::new(metadata(&ticket)));
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        let expiry = packet_expiry(prepare_ticket_add_at(32, &ticket, &store, now).unwrap());
        crate::types::retire_old_ticket_audit_records(&store, NEW);
        let first = store.get(&k).unwrap().retired_at.unwrap();
        // A different real clock cannot change an already retired record.
        assert!(prepare_ticket_add_at(32, &ticket, &store, now - Duration::from_secs(500)).is_err());
        crate::types::retire_old_ticket_audit_records(&store, NEW + 1);
        let record = store.get(&k).unwrap();
        assert_eq!(record.wire_expires_at, Some(expiry));
        assert_eq!(record.retired_at, Some(first));
    }

    #[test]
    fn c4d1_infinite_deadline_and_id0_semantics_are_preserved() {
        let store = TicketAuditStore::new();
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        let ticket = TicketPayload { expires_in_sec: u64::MAX, ..payload(OLD) };
        let k = key(&ticket);
        store.insert(k.clone(), TicketAuditRecord::new(metadata(&ticket)));
        assert_eq!(packet_expiry(prepare_ticket_add_at(32, &ticket, &store, now).unwrap()), u64::MAX);
        assert_eq!(store.get(&k).unwrap().wire_expires_at, Some(u64::MAX));
        let id0 = TicketPayload { ticket_id: "T-000000000".into(), ..ticket };
        assert_eq!(packet_expiry(prepare_ticket_add_at(32, &id0, &store, now).unwrap()), u64::MAX);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn c4d1_invalid_clock_or_finite_overflow_does_not_publish_deadline() {
        let store = TicketAuditStore::new();
        let ticket = payload(OLD);
        let k = key(&ticket);
        store.insert(k.clone(), TicketAuditRecord::new(metadata(&ticket)));
        let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
        assert!(prepare_ticket_add_at(32, &ticket, &store, before_epoch).is_err());
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        for ttl in [u64::MAX - 1000, u64::MAX - 999] {
            let bad = TicketPayload { expires_in_sec: ttl, ..ticket.clone() };
            assert!(prepare_ticket_add_at(32, &bad, &store, now).is_err());
            assert!(store.get(&k).unwrap().wire_expires_at.is_none());
        }
        assert!(store.get(&k).unwrap().wire_expires_at.is_none());
        assert_eq!(ticket_wire_expiry(now, 0).unwrap(), 1000);
        assert_eq!(ticket_wire_expiry(now, 60).unwrap(), 1060);
    }

    #[test]
    fn c4d1_missing_retired_or_invalid_record_cannot_prepare_dispatch() {
        let store = TicketAuditStore::new();
        let ticket = payload(OLD);
        let k = key(&ticket);
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        assert!(prepare_ticket_add_at(32, &ticket, &store, now).is_err());
        store.insert(k.clone(), TicketAuditRecord::new(metadata(&ticket)));
        let bad = TicketPayload { flags: TEAL_TICKET_FLG_SESSION_BOUND, ..ticket.clone() };
        assert!(prepare_ticket_add_at(32, &bad, &store, now).is_err());
        assert!(store.get(&k).unwrap().wire_expires_at.is_none());
        crate::types::retire_old_ticket_audit_records(&store, NEW);
        assert!(prepare_ticket_add_at(32, &ticket, &store, now).is_err());
        let record = store.get(&k).unwrap();
        assert!(record.wire_expires_at.is_none());
        assert!(record.retired_at.is_some());
    }

    #[tokio::test]
    async fn c4d2_capacity_skip_preserves_records_and_id0_then_recovers_after_sweep() {
        use crate::types::{sweep_ticket_audit_records, TICKET_AUDIT_GRACE};
        let store = TicketAuditStore::new();
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let old = unique_payload(OLD);
        let live = unique_payload(OLD);
        let next = unique_payload(OLD);
        for t in [&old, &live] {
            assert!(writer.enqueue_ticket_add_in_store(t.clone(), Some(metadata(t)), &store, 2)
                .await.unwrap());
            assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(p) if key(&p) == key(t)));
        }
        let first = std::time::Instant::now();
        store.get_mut(&key(&old)).unwrap().retire(first);
        let skips_before = crate::types::ticket_audit_capacity_skips();
        assert!(!writer.enqueue_ticket_add_in_store(next.clone(), Some(metadata(&next)), &store, 2)
            .await.unwrap());
        assert!(crate::types::ticket_audit_capacity_skips() > skips_before);
        assert!(rx.try_recv().is_err());
        assert_eq!(store.len(), 2);
        assert_eq!(store.get(&key(&old)).unwrap().metadata, metadata(&old));
        assert_eq!(store.get(&key(&live)).unwrap().metadata, metadata(&live));
        assert!(writer.enqueue_ticket_add_in_store(live.clone(), Some(metadata(&live)), &store, 2)
            .await.is_err());
        let id0 = TicketPayload { ticket_id: "T-000000000".into(), ..next.clone() };
        assert!(writer.enqueue_ticket_add_in_store(id0, None, &store, 2).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(p) if p.ticket_id == "T-000000000"));
        assert_eq!(store.len(), 2);
        assert_eq!(sweep_ticket_audit_records(&store, first + TICKET_AUDIT_GRACE, None, TICKET_AUDIT_GRACE)
            .retired_evicted, 1);
        assert!(writer.enqueue_ticket_add_in_store(next.clone(), Some(metadata(&next)), &store, 2)
            .await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(p) if key(&p) == key(&next)));
        assert_eq!(store.len(), 2);
        assert!(store.contains_key(&key(&live)));
        assert!(store.contains_key(&key(&next)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c4d2_concurrent_writer_clones_cannot_exceed_capacity() {
        let store = Arc::new(TicketAuditStore::new());
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let writer = writer.clone();
            let store = Arc::clone(&store);
            tasks.push(tokio::spawn(async move {
                let t = unique_payload(OLD);
                writer.enqueue_ticket_add_in_store(t.clone(), Some(metadata(&t)), &store, 3)
                    .await.unwrap()
            }));
        }
        let mut accepted = 0;
        for task in tasks {
            if task.await.unwrap() { accepted += 1; }
        }
        assert_eq!(accepted, 3);
        assert_eq!(store.len(), 3);
        for _ in 0..accepted {
            assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(p)
                if store.contains_key(&key(&p))));
        }
        assert!(rx.try_recv().is_err());
        assert_eq!(writer.tx.capacity(), 8);
    }

    #[test]
    fn c4d3_known_pre_dispatch_failures_retire_only_the_queued_record() {
        use crate::types::{sweep_ticket_audit_records, TICKET_AUDIT_GRACE};
        for (transitioning, epoch, flags) in [
            (true, OLD, 0),
            (false, NEW, 0),
            (false, OLD, TEAL_TICKET_FLG_SESSION_BOUND),
        ] {
            let store = TicketAuditStore::new();
            let ticket = TicketPayload { flags, ..payload(OLD) };
            let k = key(&ticket);
            let other = TicketPayload { epoch: NEW, ..ticket.clone() };
            store.insert(k.clone(), TicketAuditRecord::new(metadata(&ticket)));
            store.insert(key(&other), TicketAuditRecord::new(metadata(&other)));
            let now = UNIX_EPOCH + Duration::from_secs(1000);
            assert!(prepare_ticket_for_dispatch(32, &ticket, &store, now, transitioning, epoch).is_err());
            let first = {
                let record = store.get(&k).unwrap();
                assert_eq!(record.dispatch, TicketAuditDispatch::NotSent);
                assert_eq!(record.wire_expires_at, None);
                record.retired_at.unwrap()
            };
            assert!(prepare_ticket_for_dispatch(32, &ticket, &store, now, false, OLD).is_err());
            assert_eq!(store.get(&k).unwrap().retired_at, Some(first));
            assert_eq!(sweep_ticket_audit_records(&store, first + TICKET_AUDIT_GRACE, None, TICKET_AUDIT_GRACE)
                .not_sent_evicted, 1);
            assert!(!store.contains_key(&k));
            assert!(store.contains_key(&key(&other)));
        }
    }

    #[test]
    fn c4d3_success_and_error_preserve_wire_deadline_without_claiming_install() {
        for sent in [true, false] {
            let store = TicketAuditStore::new();
            let ticket = payload(OLD);
            let k = key(&ticket);
            store.insert(k.clone(), TicketAuditRecord::new(metadata(&ticket)));
            let now = UNIX_EPOCH + Duration::from_secs(1000);
            let expiry = packet_expiry(prepare_ticket_for_dispatch(32, &ticket, &store, now, false, OLD).unwrap());
            assert_eq!(store.get(&k).unwrap().dispatch, TicketAuditDispatch::Prepared);
            // Failed repeat preparation must not classify a prepared packet as unsent.
            assert!(prepare_ticket_for_dispatch(32, &ticket, &store, now, false, OLD).is_err());
            assert_eq!(store.get(&k).unwrap().dispatch, TicketAuditDispatch::Prepared);
            record_ticket_send_result(&store, &ticket, sent);
            let record = store.get(&k).unwrap();
            assert_eq!(record.dispatch, if sent {
                TicketAuditDispatch::SentUnconfirmed
            } else {
                TicketAuditDispatch::SendOutcomeUnknown
            });
            assert_eq!(record.wire_expires_at, Some(expiry));
            assert!(record.retired_at.is_none());
        }
    }

    #[test]
    fn c4d3_early_info_cannot_be_downgraded_by_send_result() {
        for sent in [true, false] {
            let store = TicketAuditStore::new();
            let ticket = payload(OLD);
            let k = key(&ticket);
            store.insert(k.clone(), TicketAuditRecord::new(metadata(&ticket)));
            let now = UNIX_EPOCH + Duration::from_secs(1000);
            prepare_ticket_for_dispatch(32, &ticket, &store, now, false, OLD).unwrap();
            let first = Instant::now();
            store.get_mut(&k).unwrap().observe_info(true, first);
            record_ticket_send_result(&store, &ticket, sent);
            assert!(prepare_ticket_for_dispatch(32, &ticket, &store, now, true, NEW).is_err());
            let record = store.get(&k).unwrap();
            assert_eq!(record.dispatch, TicketAuditDispatch::Observed);
            assert_eq!(record.retired_at, Some(first));
        }
    }

    #[test]
    fn c4d3_queue_timeout_prevents_late_dispatch_but_preserves_prepared_tickets() {
        use crate::types::{sweep_ticket_audit_records, TICKET_AUDIT_GRACE, TICKET_AUDIT_QUEUE_TIMEOUT};
        let store = TicketAuditStore::new();
        let queued = unique_payload(OLD);
        let prepared = TicketPayload { expires_in_sec: u64::MAX, ..unique_payload(OLD) };
        let start = Instant::now();
        for t in [&queued, &prepared] {
            let mut record = TicketAuditRecord::new(metadata(t));
            record.queued_at = start;
            store.insert(key(t), record);
        }
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        prepare_ticket_for_dispatch(32, &prepared, &store, now, false, OLD).unwrap();
        let before = start + TICKET_AUDIT_QUEUE_TIMEOUT - Duration::from_millis(1);
        assert_eq!(sweep_ticket_audit_records(&store, before, None, TICKET_AUDIT_GRACE)
            .queue_timeout_evicted, 0);
        let stats = sweep_ticket_audit_records(&store, start + TICKET_AUDIT_QUEUE_TIMEOUT, None, TICKET_AUDIT_GRACE);
        assert_eq!(stats.queue_timeout_evicted, 1);
        assert!(!store.contains_key(&key(&queued)));
        assert!(prepare_ticket_for_dispatch(32, &queued, &store, now, false, OLD).is_err());
        record_ticket_send_result(&store, &prepared, false);
        assert_eq!(sweep_ticket_audit_records(&store, start + TICKET_AUDIT_QUEUE_TIMEOUT * 2, None, TICKET_AUDIT_GRACE)
            .queue_timeout_evicted, 0);
        assert_eq!(store.get(&key(&prepared)).unwrap().dispatch, TicketAuditDispatch::SendOutcomeUnknown);
    }

    #[tokio::test]
    async fn c4d3_receiver_loss_reclaims_unprepared_publication() {
        use crate::types::{sweep_ticket_audit_records, TICKET_AUDIT_GRACE, TICKET_AUDIT_QUEUE_TIMEOUT};
        let store = TicketAuditStore::new();
        let (writer, rx) = ticket_transition_test_writer(OLD);
        let ticket = unique_payload(OLD);
        assert!(writer.enqueue_ticket_add_in_store(ticket.clone(), Some(metadata(&ticket)), &store, 1)
            .await.unwrap());
        drop(rx);
        let admitted = store.get(&key(&ticket)).unwrap().queued_at;
        assert_eq!(sweep_ticket_audit_records(&store, admitted + TICKET_AUDIT_QUEUE_TIMEOUT,
            None, TICKET_AUDIT_GRACE).queue_timeout_evicted, 1);
        assert!(store.is_empty());
    }

    #[test]
    fn c4d3_id0_remains_outside_audit_dispatch_tracking() {
        let store = TicketAuditStore::new();
        let ticket = TicketPayload { ticket_id: "T-000000000".into(), ..payload(OLD) };
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        assert!(prepare_ticket_for_dispatch(32, &ticket, &store, now, false, OLD).is_ok());
        record_ticket_send_result(&store, &ticket, true);
        assert!(prepare_ticket_for_dispatch(32, &ticket, &store, now, true, NEW).is_err());
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn c3e_uncommitted_switch_preserves_current_generation() {
        let (writer, mut rx) = ticket_transition_test_writer(OLD);
        let guard = writer.begin_ticket_transition().unwrap();
        assert!(!writer.send_mpa_approve(42, OLD).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(42)));
        drop(guard);
        // No epoch change: fresh processing can still use this generation.
        assert!(writer.send_mpa_approve(43, OLD).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Approve(43, OLD)));
    }
}

#[cfg(test)]
mod c1c2_epoch_mismatch_wire_tests {
    use super::*;

    fn packet(decision: Option<u32>, kernel: u32, duplicate: bool) -> Genlmsghdr<TealCmd, TealAttr> {
        let mut attrs = GenlBuffer::new();
        let mut add = |attr, bytes: &[u8]| {
            attrs.push(Nlattr::new(false, false, attr, bytes).unwrap());
        };
        add(TealAttr::TransId, &42u64.to_ne_bytes());
        if let Some(epoch) = decision {
            add(TealAttr::Epoch, &epoch.to_ne_bytes());
            if duplicate {
                add(TealAttr::Epoch, &epoch.to_ne_bytes());
            }
        }
        add(TealAttr::KernelEpoch, &kernel.to_ne_bytes());
        add(TealAttr::EventTimeNs, &1_765_000_000_000_000_000u64.to_ne_bytes());
        add(TealAttr::Uid, &1001u32.to_ne_bytes());
        add(TealAttr::Pid, &100u32.to_ne_bytes());
        add(TealAttr::Program, b"/usr/bin/cat\0");
        add(TealAttr::Action, b"READ\0");
        add(TealAttr::Target, b"/opt/teal-test/dummy\0");
        add(TealAttr::TargetDev, &10u32.to_ne_bytes());
        add(TealAttr::TargetIno, &123u64.to_ne_bytes());
        add(TealAttr::NewTarget, b"-\0");
        add(TealAttr::NewTargetDev, &0u32.to_ne_bytes());
        add(TealAttr::NewTargetIno, &0u64.to_ne_bytes());
        add(TealAttr::InfoEvt, &[INFO_EPOCH_MISMATCH]);
        Genlmsghdr::new(TealCmd::Info, 1, attrs)
    }

    fn mismatch(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<Box<EpochMismatchEvent>> {
        match parse_info_msg(msg)? {
            TealInfo::EpochMismatch(event) => Ok(event),
            _ => anyhow::bail!("wrong INFO subtype"),
        }
    }

    #[test]
    fn c1c2_epoch_mismatch_wire_preserves_kernel_evidence() {
        let event = mismatch(&packet(Some(5), 6, false)).unwrap();
        assert_eq!((event.decision_epoch, event.kernel_epoch), (5, 6));
        assert_eq!(event.event_time_ns, 1_765_000_000_000_000_000);
        assert_eq!(event.req.trans_id, 42);
        assert_eq!(event.req.uid, 1001);
        assert_eq!(event.req.target, "/opt/teal-test/dummy");
        assert_eq!(event.req.target_ino, 123);
        // Kernel epoch 0 is possible while detached/recovering. The fact
        // that a nonzero approval was refused remains valid evidence.
        assert!(mismatch(&packet(Some(5), 0, false)).is_ok());
    }

    #[test]
    fn c1c2_epoch_mismatch_wire_rejects_invalid_attributes() {
        assert!(mismatch(&packet(None, 6, false)).is_err());
        assert!(mismatch(&packet(Some(0), 6, false)).is_err());
        assert!(mismatch(&packet(Some(5), 5, false)).is_err());
        assert!(mismatch(&packet(Some(5), 6, true)).is_err());
    }
}

#[cfg(test)]
mod c1c2_info_subtype_tests {
    use super::*;

    fn ticket_packet(kinds: &[&[u8]], include_ticket: bool) -> Genlmsghdr<TealCmd, TealAttr> {
        ticket_packet_fields(kinds, include_ticket, &[&15u32.to_ne_bytes()],
                             &[&1_765_000_000_123_456_789u64.to_ne_bytes()])
    }

    fn ticket_packet_fields(kinds: &[&[u8]], include_ticket: bool,
                            epochs: &[&[u8]], times: &[&[u8]]) -> Genlmsghdr<TealCmd, TealAttr> {
        let mut attrs = GenlBuffer::new();
        let mut add = |attr, bytes: &[u8]| {
            attrs.push(Nlattr::new(false, false, attr, bytes).unwrap());
        };
        if include_ticket {
            add(TealAttr::TicketId, &42u64.to_ne_bytes());
        }
        for epoch in epochs {
            add(TealAttr::Epoch, epoch);
        }
        for time in times {
            add(TealAttr::EventTimeNs, time);
        }
        add(TealAttr::Uid, &1001u32.to_ne_bytes());
        add(TealAttr::UsesLeft, &7u32.to_ne_bytes());
        add(TealAttr::ProgDev, &10u32.to_ne_bytes());
        add(TealAttr::ProgIno, &11u64.to_ne_bytes());
        add(TealAttr::TargetDev, &20u32.to_ne_bytes());
        add(TealAttr::TargetIno, &21u64.to_ne_bytes());
        add(TealAttr::NewTargetDev, &30u32.to_ne_bytes());
        add(TealAttr::NewTargetIno, &31u64.to_ne_bytes());
        for kind in kinds {
            add(TealAttr::InfoEvt, kind);
        }
        Genlmsghdr::new(TealCmd::Info, 1, attrs)
    }

    fn assert_ticket(info: TicketInfo) {
        assert_eq!((info.ticket_id, info.uid, info.uses_left), (42, 1001, 7));
        assert_eq!(info.epoch, 15);
        assert_eq!(info.event_time_ns, 1_765_000_000_123_456_789);
        assert_eq!((info.prog_dev, info.prog_ino), (10, 11));
        assert_eq!((info.target_dev, info.target_ino), (20, 21));
        assert_eq!((info.new_target_dev, info.new_target_ino), (30, 31));
    }

    #[test]
    fn c4b_info_ticket_wire_preserves_generation_and_time() {
        match parse_info_msg(&ticket_packet(&[&[0]], true)).unwrap() {
            TealInfo::TicketConsumed(info) => assert_ticket(info),
            _ => panic!("expected CONSUMED"),
        }
        match parse_info_msg(&ticket_packet(&[&[1]], true)).unwrap() {
            TealInfo::TicketExpired(info) => assert_ticket(info),
            _ => panic!("expected EXPIRED"),
        }
    }

    #[test]
    fn c4b_info_rejects_invalid_epoch_and_time() {
        let epoch = 15u32.to_ne_bytes();
        let zero = 0u32.to_ne_bytes();
        let time = 123456789u64.to_ne_bytes();
        let invalid_epochs: &[&[&[u8]]] = &[
            &[], &[&zero], &[&epoch, &epoch], &[&[1, 2, 3]], &[&[1, 2, 3, 4, 5]],
        ];
        let invalid_times: &[&[&[u8]]] = &[
            &[], &[&time, &time], &[&time[..7]], &[&[0u8; 9]],
        ];
        for kind in [0u8, 1] {
            let kinds: &[&[u8]] = &[&[kind]];
            for epochs in invalid_epochs {
                assert!(parse_info_msg(&ticket_packet_fields(kinds, true, epochs, &[&time])).is_err());
            }
            for times in invalid_times {
                assert!(parse_info_msg(&ticket_packet_fields(kinds, true, &[&epoch], times)).is_err());
            }
        }
    }

    #[test]
    fn c1c2_info_invalid_discriminator_rejected() {
        let invalid: &[&[&[u8]]] = &[&[], &[&[]], &[&[0, 1]], &[&[0], &[1]], &[&[255]]];
        for kinds in invalid {
            assert!(parse_info_msg(&ticket_packet(kinds, true)).is_err());
        }
        // Mismatch must carry actual rejection evidence, not a ticket payload.
        assert!(parse_info_msg(&ticket_packet(&[&[2]], true)).is_err());
        assert!(parse_info_msg(&ticket_packet(&[&[0]], false)).is_err());
    }
}

#[cfg(test)]
mod c3f_req_epoch_wire_tests {
    use super::*;

    fn packet(cmd: TealCmd, epochs: &[&[u8]]) -> Genlmsghdr<TealCmd, TealAttr> {
        let mut attrs = GenlBuffer::new();
        for value in epochs {
            attrs.push(Nlattr::new(false, false, TealAttr::ReqEpoch, *value).unwrap());
        }
        Genlmsghdr::new(cmd, 1, attrs)
    }

    #[test]
    fn c3f_req_epoch_preserved_through_request_conversion() {
        for epoch in [0u32, 37, u32::MAX] {
            let msg = packet(TealCmd::Req, &[&epoch.to_ne_bytes()]);
            let req = parse_req_msg(&msg).unwrap();
            assert_eq!(req.request_epoch, Some(epoch));
            let request = crate::types::Request::from_audit_teal_req(req);
            assert_eq!(request.request_epoch, Some(epoch));
        }
    }

    #[test]
    fn c3f_req_epoch_missing_duplicate_or_invalid_length_rejected() {
        let epoch = 37u32.to_ne_bytes();
        assert!(parse_req_msg(&packet(TealCmd::Req, &[])).is_err());
        assert!(parse_req_msg(&packet(TealCmd::Req, &[&epoch, &epoch])).is_err());
        assert!(parse_req_msg(&packet(TealCmd::Req, &[&[1, 2, 3]])).is_err());
        assert!(parse_req_msg(&packet(TealCmd::Req, &[&[1, 2, 3, 4, 5]])).is_err());
    }

    #[test]
    fn c3f_info_context_does_not_require_req_epoch() {
        // The actual INFO decoder has its own strict subtype validation.
        let msg = packet(TealCmd::Info, &[]);
        assert!(parse_req_msg(&msg).unwrap().request_epoch.is_none());
    }
}

#[cfg(test)]
mod c5c5c3_tx_tests {
    use super::*;

    fn ack(seq: u32, errno: i32) -> Vec<u8> {
        let mut buf = vec![0; 36];
        buf[..4].copy_from_slice(&36u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&2u16.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        buf[16..20].copy_from_slice(&errno.to_ne_bytes());
        buf
    }

    #[test]
    fn c5c5c3_ack_requires_sequence_and_valid_framing() {
        let mut buf = ack(1, -libc::EPERM);
        buf.extend(ack(2, 0));
        assert_eq!(parse_tracked_ack(&buf, 1).unwrap(), Some(-libc::EPERM));
        assert_eq!(parse_tracked_ack(&buf, 2).unwrap(), Some(0));
        assert_eq!(parse_tracked_ack(&buf, 3).unwrap(), None);
        assert!(parse_tracked_ack(&buf[..buf.len()-1], 1).is_err());
        assert!(parse_tracked_ack(&ack(2, 1), 2).is_err());
        buf.extend(ack(2, 0));
        assert!(parse_tracked_ack(&buf, 2).is_err());
    }

    // An idle Generic Netlink socket without REGISTER or policy changes.
    #[test]
    #[ignore]
    fn c5c5c3_live_idle_tx_ack_deadline() {
        let (done, result) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let sock = NlSocketHandle::connect(NlFamily::Generic, None, &[]).unwrap();
            configure_tracked_tx_timeouts(&sock).unwrap();
            let control = tx::TxControl::default();
            let start = Instant::now();
            control.close(start + Duration::from_millis(250));
            let error = wait_tracked_ack(&sock, 12345, "TEST", &control).unwrap_err();
            done.send((control.snapshot(), error.to_string(), start.elapsed())).unwrap();
        });
        let (progress, error, elapsed) = result.recv_timeout(Duration::from_secs(5)).unwrap();
        handle.join().unwrap();
        assert!(progress.deadline_expired, "{error}");
        assert!(elapsed >= Duration::from_millis(250));
        assert!(elapsed < Duration::from_secs(5));
    }
}

// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

use anyhow::Result;
use std::fs;
use std::future::Future;
use std::os::unix::fs::MetadataExt;
use tokio::sync::mpsc;

// プロジェクト内の必要なモジュールをインポート
use crate::bundle::{policy_snapshot, PolicySnapshot};
use crate::decide::request_to_ctx;
use crate::evidence::{ensure_program_hash, invalidate_hash_cache_for_request};
use crate::netlink::{NlWriter, TealNetlinkMessage};
use crate::state::app_state;
use crate::shutdown::worker::{WorkerGate, WorkerProgress};
use crate::ticket::{cache_op_mask, cache_wire_flags, CONNECT_MASK};
use crate::types::{next_audit_ticket_id, to_kernel_dev};
#[cfg(test)]
use crate::types::{ApprovedTicket, TICKET_AUDIT_RECORDS};
use crate::types::{
    EntityId, InternalEvent, PolicyDecision, PolicyResult, Request, ResolvedAuditPolicy,
    TicketAuditMetadata, TicketPayload, CacheQueueOutcome, QueueAdmission,
    ResolvedDecisionKind, ResolvedResponse, ResponseQueueOutcome,
};

use teal_policy_engine::eval::evaluate;
use teal_policy_engine::ir::{AccessContext, CompiledRule, Decision, PathMatcher};
use teal_policy_engine::raw::{TEAL_TICKET_FLG_PARENT_MATCH, TEAL_TICKET_FLG_SILENT_IO};

// NAMELESS_IPC and SILENT_IO are intentionally session-independent.
const TEAL_TICKET_FLG_NAMELESS_IPC: u32 = 1 << 2;
use teal_policy_engine::types::Action;
use teal_policy_engine::types::AuditLevel;
use teal_policy_engine::util::ktime_prefix;

pub mod rim;

// =========================================================================
// ワーカーのメインループ
// =========================================================================

/// 特急レーン（ENFORCEモード）専用のワーカー
///
/// Keep the existing entry point untracked until the shutdown supervisor
/// and upstream/downstream termination boundaries are integrated.
pub async fn decision_worker_loop(
    rx_decision: mpsc::Receiver<TealNetlinkMessage>,
    internal_tx: mpsc::Sender<InternalEvent>,
    nl_tx: NlWriter,
) {
    let internal_tx = &internal_tx;
    let nl_tx = &nl_tx;
    drain_decision_channel(rx_decision, None, move |msg| {
        process_decision_message(msg, internal_tx, nl_tx)
    }).await;
}

/// C5c5b2: owns one tracked Decision Worker invocation. The upstream
/// producer must stop admission and release its senders/reservations.
/// Never close the receiver merely because shutdown was requested.
#[derive(Default)]
pub struct DecisionWorkerLifecycle {
    gate: WorkerGate,
}

/// Read-only observation for the future shutdown supervisor, including
/// when a worker is cancelled or panics. Cannot prematurely close the gate.
#[derive(Clone)]
pub struct DecisionWorkerMonitor {
    gate: WorkerGate,
}

impl DecisionWorkerMonitor {
    pub fn snapshot(&self) -> WorkerProgress {
        self.gate.snapshot()
    }
}

impl DecisionWorkerLifecycle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn monitor(&self) -> DecisionWorkerMonitor {
        DecisionWorkerMonitor { gate: self.gate.clone() }
    }

    /// Consume this lifecycle exactly once. A returned report describes
    /// only dequeued work and required queue handoffs. The caller must
    /// also join this worker; kernel delivery and evidence persistence
    /// are obligations of other workers.
    pub async fn run(
        self,
        rx_decision: mpsc::Receiver<TealNetlinkMessage>,
        internal_tx: mpsc::Sender<InternalEvent>,
        nl_tx: NlWriter,
    ) -> WorkerProgress {
        let internal_tx = &internal_tx;
        let nl_tx = &nl_tx;
        drain_decision_channel(rx_decision, Some(&self.gate), move |msg| {
            process_decision_message(msg, internal_tx, nl_tx)
        }).await;
        self.gate.snapshot()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecisionWorkOutcome {
    Completed,
    Failed,
    UnexpectedMessage,
}

/// The gate accounts at dequeue, not at upstream enqueue. Closing it
/// requires recv() == None, not an empty queue or a shutdown signal.
/// In-flight work retains its permit across response/audit backpressure.
async fn drain_decision_channel<F, Fut>(
    mut rx_decision: mpsc::Receiver<TealNetlinkMessage>,
    gate: Option<&WorkerGate>,
    mut process: F,
) where
    F: FnMut(TealNetlinkMessage) -> Fut,
    Fut: Future<Output = DecisionWorkOutcome>,
{
    loop {
        let Some(msg) = rx_decision.recv().await else {
            if let Some(gate) = gate {
                gate.close();
            }
            eprintln!(
                "{}[INFO] Decision Channel closed, exiting worker.",
                ktime_prefix()
            );
            break;
        };

        let permit = gate.and_then(|gate| match gate.try_admit() {
            Ok(permit) => Some(permit),
            Err(e) => {
                // The gate is owned by this loop and cannot close early.
                // Even counter exhaustion must not drop an already
                // dequeued REQ or alter its authorization outcome.
                eprintln!("{}[ERROR] Decision work accounting failed: {:?}",
                    ktime_prefix(), e);
                None
            }
        });

        let outcome = process(msg).await;
        if let Some(permit) = permit {
            match outcome {
                DecisionWorkOutcome::Completed => permit.complete(),
                DecisionWorkOutcome::Failed => permit.fail(),
                DecisionWorkOutcome::UnexpectedMessage => {
                    eprintln!("{}[ERROR] Unexpected message in Decision Lane",
                        ktime_prefix());
                    permit.fail();
                }
            }
        }
    }
}

async fn process_decision_message(
    msg: TealNetlinkMessage,
    internal_tx: &mpsc::Sender<InternalEvent>,
    nl_tx: &NlWriter,
) -> DecisionWorkOutcome {
    let nl_req = match msg {
        TealNetlinkMessage::Req(r) => *r,
        TealNetlinkMessage::RimReq(r) => {
            return rim::process_rim_message(*r, internal_tx, nl_tx).await;
        }
        _ => return DecisionWorkOutcome::UnexpectedMessage,
    };

    // Preserve the original request text before moving its ownership.
    let req_line = format!("NETLINK_REQ: {:?}", nl_req);
    let mut req = Request::from_enforce_teal_req(nl_req);
    invalidate_hash_cache_for_request(&req);

    let current = policy_snapshot();
    let Some((policy_result, audit_policy)) =
        process_policy_decision(&mut req, &current).await
    else {
        // The pending request may already have been flushed by the
        // kernel. Never consume a current MPA or seed a current cache
        // from this stale transaction. This is not a policy DENY.
        eprintln!(
            "{}[WARN] ENFORCE_REQ_EPOCH_SKIPPED trans_id={} request_epoch={:?} current_epoch={} uid={} pid={} action={:?} program={:?} target={:?}",
            ktime_prefix(), req.id, req.request_epoch, current.epoch, req.uid,
            req.pid, req.raw_action, req.raw_program, req.raw_target
        );
        return queue_stale_deny(nl_tx, req.id).await;
    };

    finish_decision_message(nl_tx, internal_tx, req_line, req, policy_result, audit_policy).await
}

/// Preserve the existing stale-REQ handling (no fabricated Resolved
/// policy decision); count its required DENY queue handoff.
async fn queue_stale_deny(nl_tx: &NlWriter, req_id: u64) -> DecisionWorkOutcome {
    match nl_tx.send_deny(req_id).await {
        Ok(()) => DecisionWorkOutcome::Completed,
        Err(e) => {
            eprintln!("{}[ERROR] Failed to queue stale REQ DENY: {}", ktime_prefix(), e);
            DecisionWorkOutcome::Failed
        }
    }
}

/// Required handoffs are the primary response and Resolved admission.
/// A fallback DENY does not erase the primary response failure, and
/// optional cache suppression is not a processing failure.
async fn finish_decision_message(
    nl_tx: &NlWriter,
    internal_tx: &mpsc::Sender<InternalEvent>,
    req_line: String,
    req: Request,
    mut policy_result: PolicyResult,
    audit_policy: ResolvedAuditPolicy,
) -> DecisionWorkOutcome {
    let (response, issued_ticket_id) =
        respond_and_capture_outcome(nl_tx, &req, &mut policy_result).await;
    let response_failed = response.primary.failed() || response.fallback_deny.is_some();

    let event = InternalEvent::Resolved {
        req_line,
        parsed_req: req,
        response,
        audit_policy,
        ticket_id: issued_ticket_id,
    };

    if let Err(e) = internal_tx.send(event).await {
        eprintln!(
            "{}[ERROR] Failed to delegate log to Audit Lane: {}",
            ktime_prefix(),
            e
        );
        return DecisionWorkOutcome::Failed;
    }

    if response_failed {
        DecisionWorkOutcome::Failed
    } else {
        DecisionWorkOutcome::Completed
    }
}

// ============================================================================
// 1. メイン関数（非同期化し、ロック期間を最小化）
// ============================================================================
async fn process_policy_decision(
    req: &mut Request,
    current: &PolicySnapshot,
) -> Option<(PolicyResult, ResolvedAuditPolicy)> {
    let current_epoch = current.epoch;
    if !req.matches_request_epoch(current_epoch) {
        return None;
    }
    let ctx = verified_request_context(req, current).await;
    let decision = evaluate(&current.bundle, &ctx);
    Some(apply_evaluated_decision(decision, req, current_epoch).await)
}

/// Both ordinary and RIM policy evaluation use the same verified login
/// context and the same immutable policy snapshot.
async fn verified_request_context(req: &mut Request, current: &PolicySnapshot) -> AccessContext {
    let session_info = {
        let state = app_state().lock().await;
        state.check_registered_session(req.audit_session_id, req.loginuid)
    };

    req.pam_session_verified = Some(session_info.is_some());
    request_to_ctx(req, &current.bundle.roles, session_info)
}

/// Freeze the audit fields directly from the matched rule, not from a
/// second lookup by ID (even within the same epoch).
async fn apply_evaluated_decision(
    decision: Decision<'_>,
    req: &mut Request,
    epoch: u32,
) -> (PolicyResult, ResolvedAuditPolicy) {
    let (result, matched_rule) = match decision {
        Decision::Pass => (build_not_managed_result(req, epoch), None),
        Decision::NoMatchManaged => {
            ensure_program_hash(req).await;
            (build_no_match_result(epoch), None)
        }
        Decision::Matched(rule) => {
            if !rule.ticket_profile.is_silent_io() {
                ensure_program_hash(req).await;
            }
            let result = apply_matched_rule(rule, req, epoch).await;
            (result, Some(rule))
        }
    };
    // Capture the completed daemon policy/MPA decision, before any kernel
    // response or audit-queue wait. This is not a kernel commit timestamp.
    let audit_policy = ResolvedAuditPolicy::capture(epoch, matched_rule, chrono::Utc::now());
    (result, audit_policy)
}

// ============================================================================
// 2. 対象外パス (NotManaged) 用の処理
// ============================================================================
fn build_not_managed_result(req: &Request, current_epoch: u32) -> PolicyResult {
    if crate::types::str_to_mask(&req.raw_action) == CONNECT_MASK {
        return PolicyResult {
            decision: PolicyDecision::NotManaged,
            rule_id: None,
            ticket: None,
            current_epoch,
        };
    }
    let payload = TicketPayload {
        ticket_id: "T-000000000".to_string(), // 予約値0
        uid: req.uid,
        op: u32::MAX & !CONNECT_MASK, // Never seed a CONNECT cache from ID 0.
        prog_dev: req.prog_dev,
        prog_ino: req.prog_ino,
        script_dev: req.script_dev,
        script_ino: req.script_ino,
        applet_hash: 0, // Alphaフェーズ固定
        target_dev: req.target_dev,
        target_ino: req.target_ino,
        new_target_dev: req.new_target_dev,
        new_target_ino: req.new_target_ino,
        expires_in_sec: u64::MAX, // Epochが変わるまで無限
        flags: 0,
        uses_left: 1,         // 予約値0でもプロトコル要件として1以上
        epoch: current_epoch, // グローバルEpochと紐付け
        audit_flags: AuditLevel::Silent.to_u32(),
    };

    PolicyResult {
        decision: PolicyDecision::NotManaged,
        rule_id: None,
        ticket: Some(payload),
        current_epoch,
    }
}

// ============================================================================
// 3. デフォルト拒否 (NoMatchManaged) 用の処理
// ============================================================================
fn build_no_match_result(current_epoch: u32) -> PolicyResult {
    PolicyResult {
        decision: PolicyDecision::NoRuleMatched,
        rule_id: None,
        ticket: None,
        current_epoch,
    }
}

// ============================================================================
// 4. ルールマッチ時の処理（状態変更が必要な場合のみ再度ロック）
// ============================================================================
async fn apply_matched_rule(r: &CompiledRule, req: &Request, current_epoch: u32) -> PolicyResult {
    let decision_kind = match r.effect.as_str() {
        "allow" => PolicyDecision::Allow,
        "deny" => PolicyDecision::Deny,
        "audit_only" => PolicyDecision::AuditOnly,
        "need_approval" => PolicyDecision::NeedApproval,
        _ => PolicyDecision::Deny,
    };

    match decision_kind {
        PolicyDecision::Allow
            if r.pre_approval.ttl_sec > 0
                && cache_op_mask(r, crate::types::str_to_mask(&req.raw_action), &req.raw_target) != 0
                && (r.max_uses > 0 || r.ticket_profile.is_silent_io()) =>
        {
            // チケット発行に必要な「次のシーケンス番号」だけを、一瞬のロックで取得
            let ticket_id = next_audit_ticket_id();

            // AppStateへの参照を渡さず、値だけを渡して純粋な関数として処理
            let ticket = generate_allow_ticket(r, req, ticket_id, current_epoch);

            PolicyResult {
                decision: decision_kind,
                rule_id: Some(r.id.clone()),
                // Preserve explicit silent-directory suppression, but do not
                // enqueue a zero-use payload that the kernel cannot cache.
                ticket: (ticket.uses_left != 0).then_some(ticket),
                current_epoch,
            }
        }
        PolicyDecision::NeedApproval => {
            // キューの操作を伴うため、内部でロックを取って安全に処理
            process_need_approval(r, req, current_epoch).await
        }
        _ => PolicyResult {
            decision: decision_kind,
            rule_id: Some(r.id.clone()),
            ticket: None,
            current_epoch,
        },
    }
}

// ============================================================================
// 5. 許可(ALLOW)チケットの生成ロジック（純粋な関数になり、ロック非依存に）
// ============================================================================
fn generate_allow_ticket(
    r: &CompiledRule,
    req: &Request,
    ticket_seq: String,
    current_epoch: u32,
) -> TicketPayload {
    let op = cache_op_mask(r, crate::types::str_to_mask(&req.raw_action), &req.raw_target);
    let mut flags = cache_wire_flags(r.ticket_profile.flags, op);
    let mut target_dev = req.target_dev;
    let mut target_ino = req.target_ino;
    let mut uses_left = r.max_uses;
    let mut expires_in_sec = r.pre_approval.ttl_sec;

    let is_silent = (flags & TEAL_TICKET_FLG_SILENT_IO) != 0;

    // ★ ログストーム対策: silent_io かつ prefix ルールの場合、包括チケット化する
    if is_silent {
        if let Some(ref obj) = r.object {
            if let Some(PathMatcher::Prefix(ref prefix_path)) = obj.path {
                // ルール指定の prefix ディレクトリが存在すれば、その Dev/Inode に差し替える
                if let Ok(meta) = fs::metadata(prefix_path) {
                    if meta.is_dir() {
                        target_dev = to_kernel_dev(meta.dev()) as u64;
                        target_ino = meta.ino();

                        // 包括フラグを追加
                        flags |= TEAL_TICKET_FLG_PARENT_MATCH;

                        // ログストームを確実に止めるため、無制限・長寿命化
                        uses_left = u32::MAX;
                        if expires_in_sec == 0 {
                            expires_in_sec = 86400; // デフォルト1日など
                        }
                    }
                }
            }
        }
    }

    TicketPayload {
        ticket_id: ticket_seq,
        uid: req.uid,
        op,
        prog_dev: req.prog_dev,
        prog_ino: req.prog_ino,
        script_dev: req.script_dev,
        script_ino: req.script_ino,
        applet_hash: 0,
        target_dev,
        target_ino,
        new_target_dev: req.new_target_dev,
        new_target_ino: req.new_target_ino,
        expires_in_sec,
        flags,
        uses_left,
        epoch: current_epoch,
        audit_flags: r.audit_level.to_u32(),
    }
}

// ============================================================================
// 6. NeedApproval 特有の処理 (究極までロックを最小化したJIT Hydration)
// ============================================================================
async fn process_need_approval(
    r: &CompiledRule,
    req: &Request,
    current_epoch: u32,
) -> PolicyResult {
    // Pre-approval is explicit (teal-cli ticket + MPA). A first access
    // without an approved draft must be DENIED immediately; never put the
    // already-denied kernel request into slow.pending_requests for later approval.
    // Approved drafts still follow JIT Hydration on their first matching REQ.
    let approved_ticket_opt = {
        let mut state = app_state().lock().await;
        let snapshot_epoch = policy_snapshot().epoch;
        state
            .fast
            .take_approved_for_epoch(&r.id, current_epoch, snapshot_epoch)
    };

    // 【フェーズ3: 結果の構築】
    // ロック解放後に、取得できたチケット情報を使ってペイロードを組み立てる
    if let Some(approved) = approved_ticket_opt {
        let payload = TicketPayload {
            ticket_id: approved.ticket_id.clone(),
            uid: req.uid,
            op: approved.op_mask & cache_op_mask(r, crate::types::str_to_mask(&req.raw_action), &req.raw_target),
            prog_dev: req.prog_dev,
            prog_ino: req.prog_ino,
            script_dev: req.script_dev,
            script_ino: req.script_ino,
            applet_hash: 0,
            target_dev: req.target_dev,
            target_ino: req.target_ino,
            new_target_dev: req.new_target_dev,
            new_target_ino: req.new_target_ino,
            expires_in_sec: approved.ttl_sec,
            flags: r.ticket_profile.flags,
            uses_left: approved.max_uses,
            // The MPA approval owns the generation; never relabel it.
            epoch: approved.epoch,
            audit_flags: r.audit_level.to_u32(),
        };

        PolicyResult {
            decision: PolicyDecision::Approved(Box::new(approved)),
            rule_id: Some(r.id.clone()),
            // MPA authorization remains valid for this request, but CONNECT
            // requires a fresh approval instead of an unbound cache.
            ticket: (payload.op != 0).then_some(payload),
            current_epoch,
        }
    } else {
        PolicyResult {
            decision: PolicyDecision::NeedApproval,
            rule_id: Some(r.id.clone()),
            ticket: None,
            current_epoch,
        }
    }
}

// ============================================================================
// Issuance-time PAM gate. Cached tickets are session-independent.
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TicketCacheChoice {
    // Special tickets for processes without a Linux Audit login session.
    Unbound,
    // PAM verified when the ticket is ISSUED. No binding is sent to kernel.
    VerifiedLogin,
    // A request with incomplete or unverified login context may be allowed
    // by Slow Path policy, but must not create a reusable unbound ticket.
    NoCache,
}

fn classify_session_cache(
    sid: Option<u32>,
    loginuid: Option<u32>,
    registered: bool,
) -> TicketCacheChoice {
    match (sid, loginuid) {
        (Some(u32::MAX), Some(u32::MAX)) => TicketCacheChoice::Unbound,
        (Some(sid), Some(loginuid)) if sid != u32::MAX && loginuid != u32::MAX => {
            if registered {
                TicketCacheChoice::VerifiedLogin
            } else {
                TicketCacheChoice::NoCache
            }
        }
        // Missing/partial attributes do not silently downgrade to Unbound.
        // The current kernel always sends both fields (u32::MAX when unset).
        _ => TicketCacheChoice::NoCache,
    }
}

// For immediate Decision/Audit tickets, check PAM registration before issuing
// a cache ticket. Delayed MPA entries retain proof from the original request.
async fn choose_ticket_cache_for_ids(
    audit_session_id: Option<u32>,
    loginuid: Option<u32>,
    flags: u32,
) -> TicketCacheChoice {
    // Log-storm suppression privileges remain intentionally session-independent.
    if flags & (TEAL_TICKET_FLG_SILENT_IO | TEAL_TICKET_FLG_NAMELESS_IPC) != 0 {
        return TicketCacheChoice::Unbound;
    }

    let registered = match (audit_session_id, loginuid) {
        (Some(sid), Some(loginuid)) if sid != u32::MAX && loginuid != u32::MAX => {
            let st = app_state().lock().await;
            st.check_registered_session(Some(sid), Some(loginuid))
                .is_some()
        }
        _ => false,
    };

    classify_session_cache(audit_session_id, loginuid, registered)
}

async fn choose_ticket_cache(req: &Request, flags: u32) -> TicketCacheChoice {
    choose_ticket_cache_for_ids(req.audit_session_id, req.loginuid, flags).await
}

async fn queue_ticket(
    nl_tx: &NlWriter,
    ticket: TicketPayload,
    metadata: Option<TicketAuditMetadata>,
    choice: TicketCacheChoice,
) -> Result<bool> {
    // Zero-use payloads represent no reusable cache, including MPA.
    if ticket.uses_left == 0 || choice == TicketCacheChoice::NoCache {
        return Ok(false);
    }
    // PAM was verified before issuance for VerifiedLogin. The cached
    // ticket has no session flags and needs no later PAM check.
    match metadata {
        Some(meta) => nl_tx.send_ticket_add(ticket, meta).await,
        None => nl_tx.send_id0_ticket_add(ticket).await.map(|_| true),
    }
}

/// Queue a cache ticket from an Audit context.
/// `Ok(true)` means queued, not acknowledged by the kernel.
/// `Ok(false)` means login context was incomplete or not PAM-registered
/// (or the ticket has no reusable uses, or the audit store is full).
pub(crate) async fn queue_ticket_for_login_context(
    nl_tx: &NlWriter,
    ticket: TicketPayload,
    metadata: TicketAuditMetadata,
    audit_session_id: Option<u32>,
    loginuid: Option<u32>,
) -> Result<bool> {
    let choice = choose_ticket_cache_for_ids(audit_session_id, loginuid, ticket.flags).await;
    queue_ticket(nl_tx, ticket, Some(metadata), choice).await
}

/// MPA PendingEntry: the original request was PAM-attested when queued.
/// On later approval, do NOT depend on the original SID still being active.
/// No live PAM session is required when the cached ticket is USED.
fn classify_mpa_ticket_cache(
    sid: Option<u32>,
    loginuid: Option<u32>,
    verified_loginuid_at_request: Option<u32>,
) -> TicketCacheChoice {
    match (sid, loginuid, verified_loginuid_at_request) {
        (Some(u32::MAX), Some(u32::MAX), None) => TicketCacheChoice::Unbound,
        (Some(sid), Some(auid), Some(verified))
            if sid != u32::MAX && auid != u32::MAX && auid == verified =>
        {
            TicketCacheChoice::VerifiedLogin
        }
        _ => TicketCacheChoice::NoCache,
    }
}

pub(crate) async fn queue_ticket_for_mpa_entry(
    nl_tx: &NlWriter,
    ticket: TicketPayload,
    metadata: TicketAuditMetadata,
    sid: Option<u32>,
    loginuid: Option<u32>,
    verified_loginuid_at_request: Option<u32>,
) -> Result<bool> {
    if ticket.flags & (TEAL_TICKET_FLG_SILENT_IO | TEAL_TICKET_FLG_NAMELESS_IPC) != 0 {
        return queue_ticket(nl_tx, ticket, Some(metadata), TicketCacheChoice::Unbound).await;
    }
    let choice = classify_mpa_ticket_cache(sid, loginuid, verified_loginuid_at_request);
    queue_ticket(nl_tx, ticket, Some(metadata), choice).await
}

/// Optional cache dispatch after APPROVE has been queued. Never propagate a
/// cache error as a decision error: the caller must not send a fallback DENY
/// for an already queued APPROVE. Neither queue operation is a kernel ACK.
async fn queue_ticket_after_approve(
    nl_tx: &NlWriter,
    req_id: u64,
    ticket: TicketPayload,
    metadata: Option<TicketAuditMetadata>,
    choice: TicketCacheChoice,
) -> bool {
    let epoch = ticket.epoch;
    match queue_ticket(nl_tx, ticket, metadata, choice).await {
        Ok(queued) => queued,
        Err(e) => {
            eprintln!(
                "{}[WARN] TICKET_ADD not queued after APPROVE: req={} epoch={}: {}",
                ktime_prefix(), req_id, epoch, e
            );
            false
        }
    }
}

/// Capture queue admission independently of policy evaluation. Do not change
/// the authorization flow or treat successful queueing as a kernel ACK.
async fn respond_and_capture_outcome(
    nl_tx: &NlWriter,
    req: &Request,
    policy_result: &mut PolicyResult,
) -> (ResolvedResponse, Option<String>) {
    let policy_decision = ResolvedDecisionKind::from(&policy_result.decision);
    let approval_ticket_id = match &policy_result.decision {
        PolicyDecision::Approved(approved) => Some(approved.ticket_id.clone()),
        _ => None,
    };
    let proposed_ticket_id = policy_result.ticket.as_ref().map(|t| t.ticket_id.clone());
    let result = reply_to_kernel(nl_tx, req, policy_result).await;
    let final_decision = ResolvedDecisionKind::from(&policy_result.decision);
    let primary = ResponseQueueOutcome::from_admission(
        final_decision.is_policy_denial(), result.is_ok(),
    );
    let mpa_epoch_rejected = policy_decision == ResolvedDecisionKind::Approved
        && final_decision == ResolvedDecisionKind::Deny;

    let (ticket_queued, fallback_deny) = match result {
        Ok(queued) => (queued, None),
        Err(e) => {
            eprintln!("{}[ERROR] Failed to queue reply for REQ {}: {}",
                ktime_prefix(), req.id, e);
            // Preserve the existing best-effort fallback, but record failure.
            let fallback = match nl_tx.send_deny(req.id).await {
                Ok(()) => QueueAdmission::Queued,
                Err(e) => {
                    eprintln!("{}[ERROR] Failed to queue fallback DENY for REQ {}: {}",
                        ktime_prefix(), req.id, e);
                    QueueAdmission::Failed
                }
            };
            (false, Some(fallback))
        }
    };
    let cache = if ticket_queued {
        CacheQueueOutcome::Queued
    } else if proposed_ticket_id.is_some() {
        CacheQueueOutcome::NotQueued
    } else {
        CacheQueueOutcome::NotRequested
    };
    let response = ResolvedResponse {
        policy_decision,
        approval_ticket_id,
        primary,
        mpa_epoch_rejected,
        fallback_deny,
        cache,
    };
    (response, if ticket_queued { proposed_ticket_id } else { None })
}

// --- カーネルへの応答 ---
/// Return true only when TICKET_ADD was successfully queued for sending.
/// Errors are returned only before a decision has been successfully queued.
/// This is not a kernel ACK; the existing Netlink writer is asynchronous.
async fn reply_to_kernel(
    nl_tx: &NlWriter,
    req: &Request,
    policy_result: &mut PolicyResult,
) -> Result<bool> {
    // Preserve the evaluation Epoch even if the current snapshot changes.
    let decision_epoch = policy_result.current_epoch;
    // MPA approval is authorization, not optional cache metadata. Even if
    // no reusable ticket is requested, a stale/zero approval cannot authorize.
    if matches!(&policy_result.decision, PolicyDecision::Approved(approved)
        if approved.epoch == 0 || approved.epoch != decision_epoch)
    {
        policy_result.decision = PolicyDecision::Deny;
        policy_result.ticket = None;
        nl_tx.send_deny(req.id).await?;
        return Ok(false);
    }
    // An MPA ticket may already have been removed from fast.approved by
    // JIT hydration. Clearing AppState alone cannot revoke this local copy.
    if matches!(&policy_result.decision, PolicyDecision::Approved(_))
        && !nl_tx.send_mpa_approve(req.id, decision_epoch).await?
    {
        policy_result.decision = PolicyDecision::Deny;
        policy_result.ticket = None;
        return Ok(false);
    }
    // A cache is optional. Drop invalid payloads, never relabel them to the
    // evaluation epoch. APPROVE itself still carries the original epoch.
    if policy_result.ticket.as_ref().is_some_and(|ticket| {
        !ticket.is_cacheable_for_epoch(decision_epoch)
    }) {
        policy_result.ticket = None;
    }
    match &mut policy_result.decision {
        PolicyDecision::NotManaged => {
            // NotManaged is outside the TEAL policy domain. Preserve its
            // existing unbound, ticket_id=0 behaviour.
            if let Some(ticket) = policy_result.ticket.take() {
                nl_tx.send_approve(req.id, decision_epoch).await?;
                Ok(queue_ticket_after_approve(
                    nl_tx,
                    req.id,
                    ticket,
                    None,
                    TicketCacheChoice::Unbound,
                )
                .await)
            } else {
                nl_tx.send_approve(req.id, decision_epoch).await?;
                Ok(false)
            }
        }
        PolicyDecision::Allow => {
            if let Some(ticket) = policy_result.ticket.take() {
                let choice = choose_ticket_cache(req, ticket.flags).await;
                if choice == TicketCacheChoice::NoCache {
                    // Policy allows the operation; only the reusable cache
                    // ticket is suppressed when login context is unverified.
                    eprintln!(
                        "{}[WARN] TICKET_ADD skipped (unverified login context): pid={} uid={} audit_sid={:?} loginuid={:?}",
                        ktime_prefix(), req.pid, req.uid,
                        req.audit_session_id, req.loginuid
                    );
                    nl_tx.send_approve(req.id, decision_epoch).await?;
                    return Ok(false);
                }

                let metadata = TicketAuditMetadata::from_result_with_req(policy_result, &ticket, req);

                // Missing/stale cache metadata is not a decision error. The
                // kernel still decides whether the original APPROVE is valid.
                nl_tx.send_approve(req.id, decision_epoch).await?;
                let Some(metadata) = metadata else {
                    eprintln!(
                        "{}[WARN] TICKET_ADD skipped (metadata unavailable): req={} epoch={}",
                        ktime_prefix(), req.id, decision_epoch
                    );
                    return Ok(false);
                };
                Ok(queue_ticket_after_approve(nl_tx, req.id, ticket, Some(metadata), choice).await)
            } else {
                nl_tx.send_approve(req.id, decision_epoch).await?;
                Ok(false)
            }
        }
        PolicyDecision::Approved(approved) => {
            // Hydrate the approved MPA ticket from the actual kernel REQ.
            approved.origin_program = req.raw_program.clone();
            approved.origin_program_sha256 = req.prog_sha256.clone();
            approved.origin_script = req.raw_script.clone();
            approved.object = req.raw_target.clone();
            approved.new_object = req.raw_new_target.clone();
            approved.uid = req.uid;
            approved.origin_program_id = EntityId::new((req.prog_dev, req.prog_ino));
            approved.origin_script_id = Some(EntityId::new((req.script_dev, req.script_ino)));
            approved.origin_applet = req.raw_applet.clone();
            approved.object_id = EntityId::new((req.target_dev, req.target_ino));
            approved.new_object_id = if req.new_target_dev != 0 || req.new_target_ino != 0 {
                Some(EntityId::new((req.new_target_dev, req.new_target_ino)))
            } else {
                None
            };
            approved.op_mask = Action::parse(&req.raw_action)
                .unwrap_or(Action::Unknown)
                .to_mask();

            if let Some(ticket) = policy_result.ticket.take() {
                let choice = choose_ticket_cache(req, ticket.flags).await;
                if choice == TicketCacheChoice::NoCache {
                    // The MPA-approved operation can proceed once, but no
                    // cross-session reusable kernel ticket is installed.
                    eprintln!(
                        "{}[WARN] MPA TICKET_ADD skipped (unverified login context): pid={} uid={} audit_sid={:?} loginuid={:?}",
                        ktime_prefix(), req.pid, req.uid,
                        req.audit_session_id, req.loginuid
                    );
                    return Ok(false);
                }

                // Like ordinary ALLOW, publish metadata before exposing the
                // cache request to TX, under the same epoch gate.
                let metadata = TicketAuditMetadata::from(approved.as_ref());
                Ok(queue_ticket_after_approve(nl_tx, req.id, ticket, Some(metadata), choice).await)
            } else {
                Ok(false)
            }
        }
        PolicyDecision::AuditOnly => {
            nl_tx.send_approve(req.id, decision_epoch).await?;
            Ok(false)
        }
        // No pre-approved MPA ticket: reject this syscall now, rather than
        // leaving the kernel waiting for its 3-second fail-open timeout.
        PolicyDecision::NeedApproval | PolicyDecision::Deny | PolicyDecision::NoRuleMatched => {
            nl_tx.send_deny(req.id).await?;
            Ok(false)
        }
    }
}

#[cfg(test)]
mod fastpath_session_cache_tests {
    use super::*;
    #[test]
    fn verified_login_allows_session_independent_ticket() {
        assert_eq!(
            classify_session_cache(Some(77), Some(1000), true),
            TicketCacheChoice::VerifiedLogin
        );
        assert_eq!(
            classify_session_cache(Some(88), Some(1000), true),
            TicketCacheChoice::VerifiedLogin
        );
    }
    #[test]
    fn unknown_login_does_not_downgrade() {
        assert_eq!(
            classify_session_cache(Some(77), Some(1000), false),
            TicketCacheChoice::NoCache
        );
        assert_eq!(
            classify_session_cache(Some(77), None, false),
            TicketCacheChoice::NoCache
        );
        assert_eq!(
            classify_session_cache(None, None, false),
            TicketCacheChoice::NoCache
        );
    }
    #[test]
    fn delayed_mpa_approval_after_logout_keeps_login_principal() {
        // The original PAM-attested SID=77 has already logged out. Ticket
        // issuance is allowed and kernel use requires no active session.
        assert_eq!(
            classify_mpa_ticket_cache(Some(77), Some(1000), Some(1000)),
            TicketCacheChoice::VerifiedLogin
        );
        assert_eq!(
            classify_mpa_ticket_cache(Some(77), Some(1000), None),
            TicketCacheChoice::NoCache
        );
        assert_eq!(
            classify_mpa_ticket_cache(Some(77), Some(1001), Some(1000)),
            TicketCacheChoice::NoCache
        );
    }
    #[test]
    fn mpa_for_daemon_without_login_remains_unbound() {
        assert_eq!(
            classify_mpa_ticket_cache(Some(u32::MAX), Some(u32::MAX), None),
            TicketCacheChoice::Unbound
        );
    }
    #[test]
    fn service_process_remains_unbound() {
        assert_eq!(
            classify_session_cache(Some(u32::MAX), Some(u32::MAX), false),
            TicketCacheChoice::Unbound
        );
    }
}

#[cfg(test)]
mod c5e_boundary_tests {
    use super::*;
    use crate::bundle::init_bundle;
    use crate::netlink::{ticket_transition_test_writer, NetlinkSendRequest, TealReq};
    use crate::peer_identity::pam_test_support::TestPeer;
    use crate::state::init_state;
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;
    use std::sync::Arc;
    use teal_policy_engine::errors::CompileWarnings;
    use teal_policy_engine::ir::*;
    use teal_policy_engine::types::{Effect, RuleType, SystemType};

    const A: u32 = 1000;
    const B: u32 = 1001;
    const LIVE: u32 = 42;
    const LATE: u32 = 43;
    const MPA: u32 = 44;
    const RESTRICTED: u32 = 45;

    fn rule(id: &str, effect: Effect, uid: Option<u32>, bound: bool, flags: u32) -> CompiledRule {
        CompiledRule {
            id: id.into(),
            source_file: None,
            description: None,
            rule_type: RuleType::Standard,
            effect,
            max_uses: 1,
            subject: SubjectMatcher {
                uid,
                required_roles: HashSet::new(),
                origin_program: None,
                origin_script: None,
                origin_applet: None,
                login_context: bound.then_some(LoginContextMatcher {
                    source_ip_network: None,
                    auth_method: None,
                    require_interactive_tty: false,
                    bind_registered_session: true,
                }),
            },
            time_constraints: Vec::new(),
            object: Some(ObjectMatcher {
                path: Some(PathMatcher::Exact(PathBuf::from(format!("/c5e/{id}")))),
                ..ObjectMatcher::default()
            }),
            action_match: ActionMatcher::OneOf(HashSet::from([Action::Write])),
            mpa: (effect == Effect::NeedApproval).then_some(MpaMatcher {
                threshold: 1,
                approver_roles: HashSet::from(["officer".into()]),
            }),
            audit: AuditCfg::default(),
            pre_approval: CompiledPreApproval {
                enabled: true,
                ttl_sec: 60,
            },
            audit_level: AuditLevel::Standard,
            out_reason: "c5e fixture".into(),
            ticket_profile: TicketProfile { flags },
        }
    }

    fn fixture() -> CompiledBundle {
        let rules = vec![
            rule("allow", Effect::Allow, None, true, 0),
            rule("independent", Effect::Allow, None, false, 0),
            rule(
                "silent",
                Effect::Allow,
                None,
                false,
                TEAL_TICKET_FLG_SILENT_IO,
            ),
            rule(
                "nameless",
                Effect::Allow,
                None,
                false,
                TEAL_TICKET_FLG_NAMELESS_IPC,
            ),
            rule("mpa", Effect::NeedApproval, None, true, 0),
            rule("uid-mpa", Effect::NeedApproval, Some(A), true, 0),
        ];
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

    fn request(id: u64, path: &str, sid: u32, uid: u32) -> Request {
        let mut req = Request::from_enforce_teal_req(TealReq {
            trans_id: id,
            uid,
            audit_session_id: Some(sid),
            loginuid: Some(uid),
            program: "/c5e/program".into(),
            action: "WRITE".into(),
            target: format!("/c5e/{path}"),
            prog_dev: 1,
            prog_ino: 2,
            target_dev: 3,
            target_ino: 4,
            session_tty: "pts/1".into(),
            ..TealReq::default()
        });
        // The evidence hash is deliberately prefilled: no real file or /proc
        // lookup is needed for these synthetic kernel requests.
        req.prog_sha256 = Some("ab".repeat(32));
        req
    }

    async fn register(sid: u32, uid: u32) -> TestPeer {
        let (child, _socket, peer) = TestPeer::connect();
        let identity = peer.read_pam_identity().unwrap();
        let lifetime = Arc::new(peer.lifetime_handle().unwrap());
        let mut state = app_state().lock().await;
        state
            .slow
            .session_watches
            .insert(sid, uid, identity.pid, lifetime)
            .unwrap();
        assert!(state
            .slow
            .active_login_sessions
            .insert(
                sid,
                RegisteredSession {
                    uid,
                    source_ip: None,
                    auth_method: Some("password".into()),
                    pam_service: "login".into(),
                    session_kind: LoginSessionKind::Terminal,
                    session_tty: "pts/1".into(),
                }
            )
            .is_none());
        child
    }

    async fn assert_dead_but_registered(sid: u32) {
        let st = app_state().lock().await;
        assert!(st.slow.active_login_sessions.contains_key(&sid));
        assert!(st
            .slow
            .session_watches
            .get(sid)
            .unwrap()
            .lifetime
            .ensure_alive()
            .is_err());
        assert!(st.check_registered_session(Some(sid), Some(B)).is_none());
    }

    async fn approved(rule_id: &str) -> String {
        let snapshot = policy_snapshot();
        let rule = snapshot
            .bundle
            .policy
            .rules
            .iter()
            .find(|r| r.id == rule_id)
            .unwrap();
        let draft = crate::ticket::draft_from_rule(rule, A, snapshot.epoch)
            .await
            .unwrap();
        // Fixture starts at the already-approved boundary, not BLS approval.
        let ticket = ApprovedTicket::from_draft(&draft).unwrap();
        assert_eq!(ticket.uid, A);
        let id = ticket.ticket_id.clone();
        assert!(app_state()
            .lock()
            .await
            .fast
            .approved
            .insert(id.clone(), ticket)
            .is_none());
        id
    }

    async fn reply(
        req: &Request,
        result: &mut PolicyResult,
        active_epoch: u32,
        allow: bool,
        cache: bool,
    ) -> Option<TicketPayload> {
        let decision_epoch = result.current_epoch;
        let (writer, mut rx) = ticket_transition_test_writer(active_epoch);
        assert_eq!(reply_to_kernel(&writer, req, result).await.unwrap(), cache);
        match rx.try_recv().unwrap() {
            NetlinkSendRequest::Approve(id, epoch) if allow => {
                assert_eq!((id, epoch), (req.id, decision_epoch));
            }
            NetlinkSendRequest::Deny(id) if !allow => assert_eq!(id, req.id),
            _ => panic!("unexpected decision for request {}", req.id),
        }
        let payload = if cache {
            match rx.try_recv().unwrap() {
                NetlinkSendRequest::TicketAdd(t) => {
                    assert_eq!(t.epoch, decision_epoch);
                    Some(t)
                }
                _ => panic!("expected TICKET_ADD"),
            }
        } else {
            None
        };
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        payload
    }

    #[tokio::test]
    async fn c1b_reply_preserves_evaluation_epoch_without_snapshot() {
        let req = request(123, "allow", LIVE, B);
        for decision in [
            PolicyDecision::Allow,
            PolicyDecision::NotManaged,
            PolicyDecision::AuditOnly,
            PolicyDecision::Approved(Box::new(ApprovedTicket {
                epoch: 37,
                ..ApprovedTicket::default()
            })),
        ] {
            let mut result = PolicyResult {
                decision,
                rule_id: None,
                ticket: None,
                current_epoch: 37,
            };
            // This path needs no initialized snapshot and performs no ACK wait.
            reply(&req, &mut result, 37, true, false).await;
        }
        for decision in [
            PolicyDecision::Deny,
            PolicyDecision::NeedApproval,
            PolicyDecision::NoRuleMatched,
        ] {
            let mut result = PolicyResult {
                decision,
                rule_id: None,
                ticket: None,
                current_epoch: 37,
            };
            reply(&req, &mut result, 37, false, false).await;
        }
    }

    #[tokio::test]
    async fn c2c_zero_use_allow_does_not_generate_ticket() {
        let mut r = rule("no-cache", Effect::Allow, None, false, 0);
        r.max_uses = 0;
        let req = request(201, "no-cache", LIVE, B);
        let mut result = apply_matched_rule(&r, &req, 37).await;
        assert_eq!(result.decision, PolicyDecision::Allow);
        assert!(result.ticket.is_none());
        reply(&req, &mut result, 37, true, false).await;
    }

    #[test]
    fn c2c_audit_metadata_is_only_prepared_for_reusable_payload() {
        let mut r = rule("audit-cache", Effect::Allow, None, false, TEAL_TICKET_FLG_SILENT_IO);
        let req = request(202, "audit-cache", LIVE, B);
        super::super::audit::c2c_check_audit_cache(&req, &mut r);
    }

    #[test]
    fn c2d_entry_cache_preparation_preserves_generation_without_publication() {
        let mut r = rule("entry-cache", Effect::NeedApproval, None, false, 0);
        r.subject.origin_program = Some(PathMatcher::Exact(PathBuf::from("/c5e/program")));
        let req = request(301, "entry-cache", LIVE, B);
        let epoch = 37;
        let entry = crate::types::PendingEntry::from_rule(&r, &req, epoch);
        assert!(entry.prepare_cache_for_epoch(&r, epoch, epoch + 1, false).is_err());
        assert!(entry.prepare_cache_for_epoch(&r, epoch - 1, epoch, false).is_err());
        assert!(entry.prepare_cache_for_epoch(&r, epoch, epoch, true).is_err());
        let (payload, metadata) = entry.prepare_cache_for_epoch(&r, epoch, epoch, false).unwrap().unwrap();
        assert_eq!(payload.epoch, epoch);
        assert_eq!(metadata.epoch, epoch);
        assert_eq!(payload.ticket_id, metadata.ticket_id);
        assert!(!crate::types::ticket_audit_metadata_contains_id(&metadata.ticket_id));
        r.max_uses = 0;
        assert!(entry.prepare_cache_for_epoch(&r, epoch, epoch, false).unwrap().is_none());
    }

    #[test]
    fn c4c2_allow_metadata_uses_request_paths_not_matchers() {
        let mut req = request(302, "from.txt", LIVE, B);
        req.raw_action = "RENAME".into();
        req.raw_script = Some("/c5e/scripts/actual.sh".into());
        req.raw_applet = Some("mv".into());
        req.raw_new_target = Some("/c5e/dst/to.txt".into());
        req.new_target_dev = 8;
        req.new_target_ino = 9;

        for path in ["prefix:/c5e/", "glob:/c5e/*.txt", "/c5e/from.txt"] {
            let mut r = rule("c4c2", Effect::Allow, None, false, 0);
            r.subject.origin_program = Some(PathMatcher::parse("prefix:/c5e/").unwrap());
            r.subject.origin_script = Some(PathMatcher::parse("glob:/c5e/scripts/*.sh").unwrap());
            r.subject.origin_applet = Some("mv".into());
            let object = r.object.as_mut().unwrap();
            object.path = Some(PathMatcher::parse(path).unwrap());
            object.new_path = Some(PathMatcher::parse("glob:/c5e/dst/*.txt").unwrap());
            r.action_match = ActionMatcher::OneOf(HashSet::from([Action::FileRename]));

            let payload = generate_allow_ticket(&r, &req, "T-000000042".into(), 37);
            let mut result = PolicyResult {
                decision: PolicyDecision::Allow, rule_id: Some(r.id.clone()),
                ticket: None, current_epoch: 37,
            };
            let mut bundle = fixture();
            bundle.policy.rules.push(r);
            let mut snapshot = PolicySnapshot { epoch: 37, bundle: Arc::new(bundle) };
            let metadata = TicketAuditMetadata::from_result_in_snapshot(
                &result, &payload, &req, &snapshot).unwrap();
            assert_eq!(metadata.object, req.raw_target);
            assert_eq!(metadata.new_object, req.raw_new_target);
            assert_eq!(metadata.origin_program, req.raw_program);
            assert_eq!(metadata.origin_script, req.raw_script);
            assert_eq!(metadata.origin_applet, req.raw_applet);
            assert_eq!(metadata.origin_program_sha256, req.prog_sha256);
            assert_eq!(metadata.rule_id, "c4c2");
            assert_eq!(metadata.new_object_id, Some(EntityId::new((8, 9))));
            assert_eq!((payload.target_dev, payload.target_ino), (req.target_dev, req.target_ino));
            assert_eq!((payload.new_target_dev, payload.new_target_ino), (8, 9));
            assert_eq!(payload.flags, 0);

            // Missing optional REQ fields must not be filled from a matcher.
            let mut missing = req.clone();
            missing.raw_script = None;
            missing.raw_applet = None;
            missing.raw_new_target = None;
            let meta = TicketAuditMetadata::from_result_in_snapshot(
                &result, &payload, &missing, &snapshot).unwrap();
            assert!(meta.origin_script.is_none());
            assert!(meta.origin_applet.is_none());
            assert!(meta.new_object.is_none());

            snapshot.epoch = 38;
            assert!(TicketAuditMetadata::from_result_in_snapshot(
                &result, &payload, &req, &snapshot).is_none());
            snapshot.epoch = 37;
            result.rule_id = Some("absent".into());
            assert!(TicketAuditMetadata::from_result_in_snapshot(
                &result, &payload, &req, &snapshot).is_none());
        }
    }

    #[test]
    fn c4c2_pending_metadata_uses_original_request() {
        let mut r = rule("entry-cache", Effect::NeedApproval, None, false, 0);
        r.subject.origin_program = Some(PathMatcher::Exact(PathBuf::from("/c5e/program")));
        let mut req = request(303, "entry-cache", LIVE, B);
        req.raw_script = Some("/c5e/actual.sh".into());
        req.raw_applet = Some("actual-applet".into());
        let entry = crate::types::PendingEntry::from_rule(&r, &req, 37);
        let (payload, meta) = entry.prepare_cache_for_epoch(&r, 37, 37, false).unwrap().unwrap();
        assert_eq!(meta.ticket_id, payload.ticket_id);
        assert_eq!(meta.origin_program, req.raw_program);
        assert_eq!(meta.origin_script, req.raw_script);
        assert_eq!(meta.origin_applet, req.raw_applet);
        assert_eq!(meta.origin_program_sha256, req.prog_sha256);
        assert_eq!(meta.object, req.raw_target);
    }

    #[test]
    fn c4c2_silent_prefix_keeps_parent_ticket_scope() {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("file.txt");
        fs::write(&child, "test").unwrap();
        let parent = fs::metadata(dir.path()).unwrap();
        let child_metadata = fs::metadata(&child).unwrap();
        let mut r = rule("silent-prefix", Effect::Allow, None, false, TEAL_TICKET_FLG_SILENT_IO);
        r.object.as_mut().unwrap().path = Some(PathMatcher::Prefix(dir.path().to_path_buf()));
        let mut req = request(304, "file.txt", LIVE, B);
        req.raw_target = child.to_string_lossy().into_owned();
        req.target_dev = to_kernel_dev(child_metadata.dev()) as u64;
        req.target_ino = child_metadata.ino();
        let payload = generate_allow_ticket(&r, &req, "T-000000043".into(), 37);
        assert_eq!(payload.flags, TEAL_TICKET_FLG_SILENT_IO | TEAL_TICKET_FLG_PARENT_MATCH);
        assert_eq!(payload.target_dev, to_kernel_dev(parent.dev()) as u64);
        assert_eq!(payload.target_ino, parent.ino());
        assert_eq!(payload.uses_left, u32::MAX);
        assert_eq!(payload.expires_in_sec, r.pre_approval.ttl_sec);
    }

    #[test]
    fn c5e_rule_scope_not_requester_uid() {
        let bundle = fixture();
        let mut req = request(1, "mpa", LIVE, B);
        let session = RegisteredSession {
            uid: B,
            source_ip: None,
            auth_method: None,
            pam_service: "login".into(),
            session_kind: LoginSessionKind::Terminal,
            session_tty: "pts/1".into(),
        };
        let ctx = request_to_ctx(&req, &bundle.roles, Some(session.clone()));
        assert!(matches!(evaluate(&bundle, &ctx), Decision::Matched(r) if r.id == "mpa"));
        req.raw_target = "/c5e/uid-mpa".into();
        let ctx = request_to_ctx(&req, &bundle.roles, Some(session));
        assert!(matches!(evaluate(&bundle, &ctx), Decision::NoMatchManaged));
    }

    async fn evaluate_live_request(req: &mut Request) -> PolicyResult {
        let current = policy_snapshot();
        req.request_epoch = Some(current.epoch);
        process_policy_decision(req, &current).await.unwrap().0
    }

    #[tokio::test]
    async fn c5b5c_connect_cache_scope() {
        let mut req = request(500, "connect", LIVE, B);
        req.raw_action = "CONNECT".into();
        req.target_dev = 0;
        req.target_ino = 0;
        let mut r = rule("connect", Effect::Allow, Some(B), false, 0);
        r.action_match = ActionMatcher::OneOf(HashSet::from([Action::NetConnect]));

        for flags in [0, TEAL_TICKET_FLG_SILENT_IO, TEAL_TICKET_FLG_NAMELESS_IPC] {
            r.ticket_profile.flags = flags;
            let result = apply_matched_rule(&r, &req, 37).await;
            assert_eq!(result.decision, PolicyDecision::Allow);
            assert!(result.ticket.is_none());
            assert_eq!(cache_op_mask(&r, CONNECT_MASK, "-"), 0);
            super::super::audit::c5b5c_check_audit_connect(&req, &r);
        }
        assert!(build_not_managed_result(&req, 37).ticket.is_none());

        r.rule_type = RuleType::SubjectOnly;
        r.object = None;
        assert!(apply_matched_rule(&r, &req, 37).await.ticket.is_none());
        req.raw_target = "-".into();
        r.ticket_profile.flags = 0;
        assert!(apply_matched_rule(&r, &req, 37).await.ticket.is_none());
        r.ticket_profile.flags = TEAL_TICKET_FLG_NAMELESS_IPC;
        let payload = apply_matched_rule(&r, &req, 37).await.ticket.unwrap();
        assert_eq!(payload.op, CONNECT_MASK);
        assert_ne!(payload.flags & crate::ticket::TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT, 0);
        r.effect = Effect::NeedApproval;
        assert_eq!(cache_op_mask(&r, CONNECT_MASK, "-"), 0);
        r.effect = Effect::Allow;
        r.action_match = ActionMatcher::Any;
        assert_eq!(cache_op_mask(&r, Action::Write.to_mask(), "/file") & CONNECT_MASK, 0);
        req.raw_action = "READ".into();
        assert_eq!(build_not_managed_result(&req, 37).ticket.unwrap().op & CONNECT_MASK, 0);
    }

    #[tokio::test]
    async fn c3f_stale_enforce_req_cannot_consume_current_mpa_or_seed_cache() {
        let current = PolicySnapshot { epoch: 38, bundle: Arc::new(fixture()) };
        // No global APP_STATE or BUNDLE: a stale REQ must return before
        // looking up a session or approval, for all rule types.
        for path in ["allow", "silent", "mpa", "not-managed"] {
            for epoch in [None, Some(0), Some(37), Some(39)] {
                let mut req = request(501, path, LIVE, B);
                req.request_epoch = epoch;
                assert!(process_policy_decision(&mut req, &current).await.is_none());
                assert!(req.pam_session_verified.is_none());
            }
        }
    }

    #[tokio::test]
    async fn c5c1_resolved_evidence_preserves_selected_rule_after_replacement() {
        use crate::evidence::schema::LogType;
        use super::super::audit::c5c1_prepare_resolved_audit;

        // No global state or BUNDLE initialization. Resolve from a local
        // snapshot, then replace its rule with the same ID but different
        // policy values (or remove it entirely).
        for (original_effect, expected_effect, expected_log, notify) in [
            (Effect::Allow, Effect::Allow, LogType::AccessAllowed, false),
            (Effect::Deny, Effect::Deny, LogType::AccessDenied, true),
            (Effect::AuditOnly, Effect::AuditOnly, LogType::AccessAllowed, false),
        ] {
            let mut req = request(601, "resolved", LIVE, B);
            req.request_epoch = Some(37);
            let mut r = rule("resolved", original_effect, None, false, 0);
            r.max_uses = 7;
            r.pre_approval.ttl_sec = 123;
            r.action_match = ActionMatcher::OneOf(HashSet::from([Action::Read, Action::Write]));
            let expected_mask = crate::types::str_to_mask(&req.raw_action);
            assert_ne!(r.action_match.to_u32(), expected_mask);
            let mut bundle = fixture();
            bundle.policy.rules = vec![r];
            bundle.policy.scope = ManagedScopeIndex::from_rules(&bundle.policy.rules);
            let mut snapshot = PolicySnapshot { epoch: 37, bundle: Arc::new(bundle) };

            let ctx = request_to_ctx(&req, &snapshot.bundle.roles, None);
            let evaluated = evaluate(&snapshot.bundle, &ctx);
            assert!(matches!(&evaluated, Decision::Matched(r) if r.id == "resolved"));
            let (result, audit_policy) =
                apply_evaluated_decision(evaluated, &mut req, snapshot.epoch).await;
            assert_eq!(result.current_epoch, 37);
            assert_eq!(result.rule_id.as_deref(), Some("resolved"));

            // The old rule can be dropped; the delayed evidence does not
            // retain an Arc to the old bundle or consult the replacement.
            let mut replacement = rule("resolved", Effect::Deny, None, false, 0);
            replacement.max_uses = 99;
            replacement.pre_approval.ttl_sec = 999;
            replacement.action_match = ActionMatcher::Any;
            let mut next = fixture();
            next.policy.rules = vec![replacement];
            snapshot = PolicySnapshot { epoch: 38, bundle: Arc::new(next) };
            for epoch in [38, 39] {
                if epoch == 39 {
                    snapshot = PolicySnapshot { epoch, bundle: Arc::new(fixture()) };
                    assert!(!snapshot.bundle.policy.rules.iter().any(|r| r.id == "resolved"));
                } else {
                    assert_eq!(snapshot.bundle.policy.rules[0].max_uses, 99);
                }
                assert_eq!(snapshot.epoch, epoch);
                let (pending, effect, log, should_notify) = c5c1_prepare_resolved_audit(
                    &req, result.decision.clone(), audit_policy.clone(), None,
                ).unwrap();
                assert_eq!(pending.policy_epoch, 37);
                assert_eq!(pending.rule_id.as_deref(), Some("resolved"));
                assert_eq!(pending.op, expected_mask);
                assert_eq!(pending.ttl_seconds, 123);
                assert_eq!(pending.max_uses, 7);
                assert_eq!(pending.transport_id, req.id);
                assert_eq!(pending.object.path, req.raw_target);
                assert_eq!(effect, expected_effect);
                assert_eq!(log, expected_log);
                assert_eq!(should_notify, notify);
            }
        }
    }

    #[tokio::test]
    async fn c5c1_resolved_no_rule_keeps_original_epoch_and_classification() {
        use crate::evidence::schema::LogType;
        use super::super::audit::c5c1_prepare_resolved_audit;

        for (evaluated, expected, log, notify) in [
            (Decision::Pass, Effect::Allow, LogType::AccessAllowed, false),
            (Decision::NoMatchManaged, Effect::Deny, LogType::AccessDenied, true),
        ] {
            let mut req = request(602, "unmatched", LIVE, B);
            req.request_epoch = Some(37);
            let (result, audit_policy) = apply_evaluated_decision(evaluated, &mut req, 37).await;
            assert!(result.rule_id.is_none());
            let (pending, effect, kind, should_notify) = c5c1_prepare_resolved_audit(
                &req, result.decision, audit_policy, None,
            ).unwrap();
            assert_eq!(pending.policy_epoch, 37);
            assert!(pending.rule_id.is_none());
            assert_eq!(pending.ttl_seconds, u64::MAX);
            assert_eq!(pending.max_uses, 1);
            assert_eq!(effect, expected);
            assert_eq!(kind, log);
            assert_eq!(should_notify, notify);
        }
    }

    #[test]
    fn c5c1_resolved_mpa_and_notification_classification() {
        use crate::evidence::schema::LogType;
        use super::super::audit::c5c1_prepare_resolved_audit;

        let mut req = request(603, "mpa", LIVE, B);
        let r = rule("mpa", Effect::NeedApproval, None, true, 0);
        let audit_policy = ResolvedAuditPolicy::capture(37, Some(&r), chrono::Utc::now());
        let (_, effect, kind, notify) = c5c1_prepare_resolved_audit(
            &req, PolicyDecision::NeedApproval, audit_policy.clone(), None,
        ).unwrap();
        assert_eq!(effect, Effect::Deny);
        assert_eq!(kind, LogType::AccessDenied);
        assert!(notify);

        req.is_audit = true;
        let (_, _, _, notify) = c5c1_prepare_resolved_audit(
            &req, PolicyDecision::NeedApproval, audit_policy.clone(), None,
        ).unwrap();
        assert!(!notify);

        req.is_audit = false;
        let approved = PolicyDecision::Approved(Box::new(ApprovedTicket {
            epoch: 37,
            ..ApprovedTicket::default()
        }));
        // C5c3 records actual approved operations separately from ticket issuance.
        let (_, effect, kind, notify) = c5c1_prepare_resolved_audit(
            &req, approved.clone(), audit_policy.clone(), Some("T-000000001"),
        ).unwrap();
        assert_eq!(effect, Effect::Allow);
        assert_eq!(kind, LogType::AccessAllowed);
        assert!(!notify);
        req.raw_action = "CONNECT".into();
        let mut connect_rule = r;
        connect_rule.action_match = ActionMatcher::OneOf(HashSet::from([Action::NetConnect]));
        let connect_audit = ResolvedAuditPolicy::capture(37, Some(&connect_rule), chrono::Utc::now());
        let (pending, effect, kind, notify) = c5c1_prepare_resolved_audit(
            &req, approved, connect_audit, None,
        ).unwrap();
        assert_eq!(pending.policy_epoch, 37);
        assert_eq!(effect, Effect::Allow);
        assert_eq!(kind, LogType::AccessAllowed);
        assert!(!notify);
    }

    #[test]
    fn c5c2_resolved_decision_keeps_actual_operation_and_frozen_time() {
        use crate::evidence::schema::LogType;
        use super::super::audit::c5c1_prepare_resolved_audit;

        let decided_at = chrono::DateTime::from_timestamp(1_765_000_000, 123_456_789).unwrap();
        let mut req = request(604, "resolved", LIVE, B);
        let mut r = rule("resolved", Effect::Deny, None, false, 0);
        for matcher in [
            ActionMatcher::OneOf(HashSet::from([Action::Read, Action::Write])),
            ActionMatcher::Any,
        ] {
            r.action_match = matcher;
            for action in ["READ", "WRITE"] {
                req.raw_action = action.into();
                let audit_policy = ResolvedAuditPolicy::capture(37, Some(&r), decided_at);
                let (pending, effect, kind, notify) = c5c1_prepare_resolved_audit(
                    &req, PolicyDecision::Deny, audit_policy, None,
                ).unwrap();
                assert_eq!(pending.timestamp, decided_at);
                assert_eq!(pending.policy_epoch, 37);
                assert_eq!(pending.op, crate::types::str_to_mask(action));
                assert_eq!(pending.rule_id.as_deref(), Some("resolved"));
                assert_eq!(effect, Effect::Deny);
                assert_eq!(kind, LogType::AccessDenied);
                assert!(notify);

                // Legacy authorization entries still carry the rule mask.
                let control = crate::types::PendingEntry::from_rule(&r, &req, 37);
                assert_eq!(control.op, r.action_match.to_u32());
                assert_ne!(control.op, pending.op);
            }
        }
    }

    #[test]
    fn c5c2_audit_lane_keeps_request_operation_without_changing_ticket_scope() {
        let mut r = rule("audit", Effect::Allow, None, false, TEAL_TICKET_FLG_SILENT_IO);
        r.action_match = ActionMatcher::OneOf(HashSet::from([Action::Read, Action::Write]));
        let mut req = request(605, "audit", LIVE, B);
        req.is_audit = true;
        super::super::audit::c5c2_check_audit_decision_metadata(&req, &r);
    }

    #[tokio::test]
    #[ignore = "requires root, valid audit login, SO_PEERPIDFD and python3; initializes global test state, run alone"]
    async fn pam_live_c5e_authorization_boundaries() {
        init_state().await.unwrap();
        init_bundle(fixture()).unwrap();
        let mut live = register(LIVE, B).await;
        let mut late = register(LATE, B).await;
        let mut mpa_peer = register(MPA, B).await;
        let mut requester = register(RESTRICTED, A).await;

        // E1: live login, actual decision and reply path.
        let mut req = request(1, "allow", LIVE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert_eq!(result.decision, PolicyDecision::Allow);
        assert_eq!(req.pam_session_verified, Some(true));
        let issued = reply(&req, &mut result, policy_snapshot().epoch, true, true).await.unwrap();
        assert_eq!(issued.uid, B);
        assert_eq!(issued.flags, 0);
        assert!(crate::types::ticket_audit_metadata_contains_id(&issued.ticket_id));

        // C2b: exercise the real ordinary ALLOW path with initialized
        // policy and a verified login, but a suspended ticket transition gate.
        let mut req = request(101, "allow", LIVE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert_eq!(result.decision, PolicyDecision::Allow);
        let epoch = result.current_epoch;
        let rejected_id = result.ticket.as_ref().unwrap().ticket_id.clone();
        let (writer, mut rx) = ticket_transition_test_writer(policy_snapshot().epoch);
        let transition = writer.begin_ticket_transition().unwrap();
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(),
            NetlinkSendRequest::Approve(id, e) if id == req.id && e == epoch));
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        assert!(!crate::types::ticket_audit_metadata_contains_id(&rejected_id));
        drop(transition);

        // E3/E4: a completed ALLOW remains valid, but no new cache is issued.
        let mut req = request(2, "allow", LATE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert_eq!(result.decision, PolicyDecision::Allow);
        let suppressed_id = result.ticket.as_ref().unwrap().ticket_id.clone();
        late.finish();
        assert_dead_but_registered(LATE).await;
        reply(&req, &mut result, policy_snapshot().epoch, true, false).await;
        assert_eq!(req.pam_session_verified, Some(true));
        assert!(!crate::types::ticket_audit_metadata_contains_id(&suppressed_id));

        // E2: a new request after exit fails before rule authorization.
        let mut req = request(3, "allow", LATE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert_eq!(req.pam_session_verified, Some(false));
        assert_eq!(result.decision, PolicyDecision::NoRuleMatched);
        reply(&req, &mut result, policy_snapshot().epoch, false, false).await;

        // E5/E6: independent allow and explicit safe special-ticket fixtures.
        for (id, path, flags) in [
            (4, "independent", 0),
            (5, "silent", TEAL_TICKET_FLG_SILENT_IO),
            (6, "nameless", TEAL_TICKET_FLG_NAMELESS_IPC),
        ] {
            let mut req = request(id, path, LATE, B);
            let mut result = evaluate_live_request(&mut req).await;
            assert_eq!(result.decision, PolicyDecision::Allow);
            assert_eq!(req.pam_session_verified, Some(false));
            let payload = reply(&req, &mut result, policy_snapshot().epoch, true, flags != 0).await;
            if let Some(payload) = payload {
                assert_eq!(payload.flags, flags);
            }
        }

        // E8/E9: A's rule approval is usable by B; dead login cannot consume it.
        let ticket_id = approved("mpa").await;
        let mut req = request(7, "mpa", LATE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert_eq!(result.decision, PolicyDecision::NoRuleMatched);
        reply(&req, &mut result, policy_snapshot().epoch, false, false).await;
        assert!(app_state()
            .lock()
            .await
            .fast
            .approved
            .contains_key(&ticket_id));
        assert!(!crate::types::ticket_audit_metadata_contains_id(&ticket_id));

        // UID restriction belongs to the rule, not to the draft initiator.
        let restricted_id = approved("uid-mpa").await;
        let mut req = request(8, "uid-mpa", LIVE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert_eq!(result.decision, PolicyDecision::NoRuleMatched);
        reply(&req, &mut result, policy_snapshot().epoch, false, false).await;
        assert!(app_state()
            .lock()
            .await
            .fast
            .approved
            .contains_key(&restricted_id));
        assert!(!crate::types::ticket_audit_metadata_contains_id(&restricted_id));

        let mut req = request(80, "uid-mpa", RESTRICTED, A);
        let mut result = evaluate_live_request(&mut req).await;
        assert!(
            matches!(&result.decision, PolicyDecision::Approved(t) if t.ticket_id == restricted_id)
        );
        let ticket = reply(&req, &mut result, policy_snapshot().epoch, true, true).await.unwrap();
        assert_eq!(ticket.uid, A);
        assert!(!app_state()
            .lock()
            .await
            .fast
            .approved
            .contains_key(&restricted_id));

        let mut req = request(9, "mpa", LIVE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert!(matches!(&result.decision, PolicyDecision::Approved(t) if t.uid == A));
        let ticket = reply(&req, &mut result, policy_snapshot().epoch, true, true).await.unwrap();
        assert_eq!(ticket.ticket_id, ticket_id);
        assert_eq!(ticket.uid, B);
        assert_eq!(
            (ticket.prog_dev, ticket.prog_ino),
            (req.prog_dev, req.prog_ino)
        );
        assert_eq!(
            (ticket.target_dev, ticket.target_ino),
            (req.target_dev, req.target_ino)
        );
        assert_eq!(TICKET_AUDIT_RECORDS.get(&crate::types::ticket_audit_key(ticket.epoch, &ticket_id)).unwrap().metadata.uid, B);
        assert!(!app_state()
            .lock()
            .await
            .fast
            .approved
            .contains_key(&ticket_id));

        // Without a further approval, another Slow Path request is denied.
        let mut req = request(90, "mpa", LIVE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert_eq!(result.decision, PolicyDecision::NeedApproval);
        reply(&req, &mut result, policy_snapshot().epoch, false, false).await;
        assert!(app_state().lock().await.slow.pending_requests.is_empty());

        // E10: split the real evaluation/dispatch stages deterministically.
        // A new approval may arrive after the request's successful evaluation.
        let mut req = request(10, "mpa", MPA, B);
        let snapshot = policy_snapshot();
        let session = app_state()
            .lock()
            .await
            .check_registered_session(req.audit_session_id, req.loginuid);
        assert!(session.is_some());
        req.pam_session_verified = Some(true);
        let ctx = request_to_ctx(&req, &snapshot.bundle.roles, session);
        let Decision::Matched(rule) = evaluate(&snapshot.bundle, &ctx) else {
            panic!("expected MPA rule")
        };
        assert_eq!(rule.effect, Effect::NeedApproval);
        mpa_peer.finish();
        assert_dead_but_registered(MPA).await;
        let late_ticket = approved("mpa").await;
        let mut result = apply_matched_rule(rule, &req, snapshot.epoch).await;
        assert!(
            matches!(&result.decision, PolicyDecision::Approved(t) if t.ticket_id == late_ticket)
        );
        reply(&req, &mut result, policy_snapshot().epoch, true, false).await;
        assert!(!app_state()
            .lock()
            .await
            .fast
            .approved
            .contains_key(&late_ticket));
        assert!(!crate::types::ticket_audit_metadata_contains_id(&late_ticket));

        // E11: real Audit evaluation + shared issuance gate, not disk logging.
        super::super::audit::c5e_audit_evaluation_and_gate(
            request(11, "allow", LIVE, B),
            request(12, "allow", LATE, B),
            issued.clone(),
        )
        .await;

        // C2c: keep a real evaluated ALLOW, then change the snapshot.
        // Metadata construction must not relabel the payload or send DENY.
        let mut req = request(102, "allow", LIVE, B);
        let mut result = evaluate_live_request(&mut req).await;
        assert_eq!(result.decision, PolicyDecision::Allow);
        let old_epoch = result.current_epoch;
        let rejected_id = result.ticket.as_ref().unwrap().ticket_id.clone();
        crate::bundle::advance_epoch(old_epoch).unwrap();
        reply(&req, &mut result, policy_snapshot().epoch, true, false).await;
        assert!(!crate::types::ticket_audit_metadata_contains_id(&rejected_id));

        // E12: local evidence survives logout; actual kernel reuse is a VM test.
        live.finish();
        requester.finish();
        assert_dead_but_registered(LIVE).await;
        assert!(crate::types::ticket_audit_metadata_contains_id(&issued.ticket_id));
        assert!(crate::types::ticket_audit_metadata_contains_id(&ticket_id));
    }
}

#[cfg(test)]
mod c2b_reply_cache_tests {
    use super::*;
    use crate::netlink::{ticket_transition_test_writer, NetlinkSendRequest, TealReq};
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    const EPOCH: u32 = 37;

    fn request() -> Request {
        Request::from_enforce_teal_req(TealReq {
            trans_id: 123,
            uid: 1001,
            audit_session_id: Some(u32::MAX),
            loginuid: Some(u32::MAX),
            action: "READ".into(),
            ..TealReq::default()
        })
    }

    fn mpa_result(req: &Request, id: &str) -> PolicyResult {
        let mut result = build_not_managed_result(req, EPOCH);
        let payload = result.ticket.as_mut().unwrap();
        payload.ticket_id = id.into();
        payload.expires_in_sec = 60;
        result.decision = PolicyDecision::Approved(Box::new(ApprovedTicket {
            ticket_id: id.into(),
            epoch: EPOCH,
            ttl_sec: 60,
            max_uses: 1,
            ..ApprovedTicket::default()
        }));
        result
    }

    fn assert_only_approve(rx: &mut mpsc::Receiver<NetlinkSendRequest>, req: &Request) {
        assert!(matches!(rx.try_recv().unwrap(),
            NetlinkSendRequest::Approve(id, epoch) if id == req.id && epoch == EPOCH));
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    const DRAIN_TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    fn drain_req(id: u64) -> TealNetlinkMessage {
        TealNetlinkMessage::Req(Box::new(TealReq {
            trans_id: id,
            action: "READ".into(),
            request_epoch: Some(EPOCH),
            ..TealReq::default()
        }))
    }

    // Inject only policy evaluation in these tests. Use the actual reply
    // and Resolved handoff code without changing global policy state.
    async fn finish_test_deny(
        msg: TealNetlinkMessage,
        writer: &NlWriter,
        audit: &mpsc::Sender<InternalEvent>,
    ) -> DecisionWorkOutcome {
        let TealNetlinkMessage::Req(req) = msg else {
            panic!("expected a test request");
        };
        let req = Request::from_enforce_teal_req(*req);
        finish_decision_message(
            writer, audit, String::new(), req, build_no_match_result(EPOCH),
            ResolvedAuditPolicy::capture(EPOCH, None, chrono::Utc::now()),
        ).await
    }

    #[tokio::test]
    async fn c5c5b2_drains_buffered_requests_after_last_sender_drop() {
        let lifecycle = DecisionWorkerLifecycle::new();
        let monitor = lifecycle.monitor();
        let (tx, rx) = mpsc::channel(3);
        for id in 1..=3 {
            tx.send(drain_req(id)).await.unwrap();
        }
        drop(tx);
        let (writer, mut responses) = ticket_transition_test_writer(EPOCH);
        let (audit, mut events) = mpsc::channel(3);
        let writer_ref = &writer;
        let audit_ref = &audit;
        tokio::time::timeout(DRAIN_TEST_TIMEOUT,
            drain_decision_channel(rx, Some(&lifecycle.gate), move |msg| {
                finish_test_deny(msg, writer_ref, audit_ref)
            })
        ).await.unwrap();
        let report = monitor.snapshot();
        assert_eq!(report.admitted, 3);
        assert_eq!(report.completed, 3);
        assert!(report.is_clean());
        for id in 1..=3 {
            assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(i) if i == id));
            assert!(matches!(events.try_recv().unwrap(), InternalEvent::Resolved {
                parsed_req, response, ..
            } if parsed_req.id == id && response.primary == ResponseQueueOutcome::DenyQueued));
        }
    }

    #[tokio::test]
    async fn c5c5b2_empty_channel_with_live_sender_is_not_drained() {
        let lifecycle = DecisionWorkerLifecycle::new();
        let monitor = lifecycle.monitor();
        let (tx, rx) = mpsc::channel(1);
        let run = drain_decision_channel(rx, Some(&lifecycle.gate), |_msg| async {
            DecisionWorkOutcome::Completed
        });
        tokio::pin!(run);
        tokio::select! {
            biased;
            _ = &mut run => panic!("empty but open Decision channel"),
            _ = std::future::ready(()) => {}
        }
        assert!(!monitor.snapshot().closed);
        tx.send(drain_req(1)).await.unwrap();
        tokio::select! {
            biased;
            _ = &mut run => panic!("upstream sender still alive"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(monitor.snapshot().completed, 1);
        assert!(!monitor.snapshot().is_drained());
        drop(tx);
        tokio::time::timeout(DRAIN_TEST_TIMEOUT, run).await.unwrap();
        assert!(monitor.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b2_reserved_upstream_send_is_drained_before_close() {
        let lifecycle = DecisionWorkerLifecycle::new();
        let (tx, rx) = mpsc::channel(1);
        let reserved = tx.reserve_owned().await.unwrap();
        let run = drain_decision_channel(rx, Some(&lifecycle.gate), |_msg| async {
            DecisionWorkOutcome::Completed
        });
        tokio::pin!(run);
        tokio::select! {
            biased;
            _ = &mut run => panic!("upstream reservation still live"),
            _ = std::future::ready(()) => {}
        }
        assert!(!lifecycle.gate.snapshot().closed);
        drop(reserved.send(drain_req(1)));
        tokio::time::timeout(DRAIN_TEST_TIMEOUT, run).await.unwrap();
        assert_eq!(lifecycle.gate.snapshot().completed, 1);
        assert!(lifecycle.gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b2_audit_backpressure_holds_permit_until_handoff() {
        let lifecycle = DecisionWorkerLifecycle::new();
        let monitor = lifecycle.monitor();
        let (tx, rx) = mpsc::channel(2);
        tx.send(drain_req(1)).await.unwrap();
        tx.send(drain_req(2)).await.unwrap();
        drop(tx);
        let (writer, mut responses) = ticket_transition_test_writer(EPOCH);
        let (audit, mut events) = mpsc::channel(1);
        let writer_ref = &writer;
        let audit_ref = &audit;
        let run = drain_decision_channel(rx, Some(&lifecycle.gate), move |msg| {
            finish_test_deny(msg, writer_ref, audit_ref)
        });
        tokio::pin!(run);
        tokio::select! {
            biased;
            _ = &mut run => panic!("second audit event has no queue capacity"),
            _ = std::future::ready(()) => {}
        }
        let report = monitor.snapshot();
        assert_eq!(report.admitted, 2);
        assert_eq!(report.completed, 1);
        assert_eq!(report.in_flight(), 1);
        assert!(!report.closed);
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(1)));
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(2)));
        assert!(matches!(events.try_recv().unwrap(), InternalEvent::Resolved { parsed_req, .. } if parsed_req.id == 1));
        tokio::time::timeout(DRAIN_TEST_TIMEOUT, run).await.unwrap();
        assert!(matches!(events.try_recv().unwrap(), InternalEvent::Resolved { parsed_req, .. } if parsed_req.id == 2));
        assert!(monitor.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b2_response_backpressure_holds_permit_before_audit() {
        let lifecycle = DecisionWorkerLifecycle::new();
        let (tx, rx) = mpsc::channel(1);
        tx.send(drain_req(1)).await.unwrap();
        drop(tx);
        let (writer, mut responses) = ticket_transition_test_writer(EPOCH);
        let capacity = responses.capacity();
        for i in 0..capacity {
            writer.send_deny(100 + i as u64).await.unwrap();
        }
        let (audit, mut events) = mpsc::channel(1);
        let writer_ref = &writer;
        let audit_ref = &audit;
        let run = drain_decision_channel(rx, Some(&lifecycle.gate), move |msg| {
            finish_test_deny(msg, writer_ref, audit_ref)
        });
        tokio::pin!(run);
        tokio::select! {
            biased;
            _ = &mut run => panic!("response queue has no capacity"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(lifecycle.gate.snapshot().in_flight(), 1);
        assert!(!lifecycle.gate.snapshot().closed);
        assert!(matches!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(100)));
        tokio::time::timeout(DRAIN_TEST_TIMEOUT, run).await.unwrap();
        for i in 1..capacity {
            assert!(matches!(responses.try_recv().unwrap(),
                NetlinkSendRequest::Deny(id) if id == 100 + i as u64));
        }
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(1)));
        assert!(matches!(events.try_recv().unwrap(), InternalEvent::Resolved { parsed_req, .. } if parsed_req.id == 1));
        assert!(lifecycle.gate.snapshot().is_clean());
    }

    #[tokio::test]
    async fn c5c5b2_failed_handoffs_do_not_stop_remaining_work() {
        let lifecycle = DecisionWorkerLifecycle::new();
        let (tx, rx) = mpsc::channel(2);
        tx.send(drain_req(1)).await.unwrap();
        tx.send(drain_req(2)).await.unwrap();
        drop(tx);
        let (writer, mut responses) = ticket_transition_test_writer(EPOCH);
        let (audit, events) = mpsc::channel(1);
        drop(events);
        let writer_ref = &writer;
        let audit_ref = &audit;
        tokio::time::timeout(DRAIN_TEST_TIMEOUT,
            drain_decision_channel(rx, Some(&lifecycle.gate), move |msg| {
                finish_test_deny(msg, writer_ref, audit_ref)
            })
        ).await.unwrap();
        let report = lifecycle.gate.snapshot();
        assert_eq!(report.admitted, 2);
        assert_eq!(report.failed, 2);
        assert!(report.is_drained());
        assert!(!report.is_clean());
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(1)));
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(2)));
        assert!(matches!(responses.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn c5c5b2_cancelled_handoff_cannot_report_clean_drain() {
        let lifecycle = DecisionWorkerLifecycle::new();
        let monitor = lifecycle.monitor();
        let (tx, rx) = mpsc::channel(2);
        tx.send(drain_req(1)).await.unwrap();
        tx.send(drain_req(2)).await.unwrap();
        drop(tx);
        let (writer, _responses) = ticket_transition_test_writer(EPOCH);
        let (audit, _events) = mpsc::channel(1);
        let writer_ref = &writer;
        let audit_ref = &audit;
        let mut run = Box::pin(drain_decision_channel(rx, Some(&lifecycle.gate), move |msg| {
            finish_test_deny(msg, writer_ref, audit_ref)
        }));
        tokio::select! {
            biased;
            _ = &mut run => panic!("second audit handoff still blocked"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(monitor.snapshot().in_flight(), 1);
        drop(run);
        let report = monitor.snapshot();
        assert_eq!(report.completed, 1);
        assert_eq!(report.abandoned, 1);
        assert_eq!(report.in_flight(), 0);
        assert!(!report.closed);
        assert!(!report.is_drained());
        assert!(!report.is_clean());
    }

    #[tokio::test]
    async fn c5c5b2_response_failure_still_delegates_evidence() {
        let (writer, responses) = ticket_transition_test_writer(EPOCH);
        drop(responses);
        let (audit, mut events) = mpsc::channel(1);
        let outcome = finish_test_deny(drain_req(10), &writer, &audit).await;
        assert_eq!(outcome, DecisionWorkOutcome::Failed);
        assert!(matches!(events.try_recv().unwrap(), InternalEvent::Resolved {
            response, ..
        } if response.primary == ResponseQueueOutcome::DenyFailed
            && response.fallback_deny == Some(QueueAdmission::Failed)));
    }

    #[tokio::test]
    async fn c5c5b2_audit_handoff_failure_does_not_repeat_response() {
        let (writer, mut responses) = ticket_transition_test_writer(EPOCH);
        let (audit, events) = mpsc::channel(1);
        drop(events);
        let outcome = finish_test_deny(drain_req(11), &writer, &audit).await;
        assert_eq!(outcome, DecisionWorkOutcome::Failed);
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(11)));
        assert!(matches!(responses.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn c5c5b2_optional_cache_skip_and_mpa_epoch_deny_are_not_failures() {
        let req = request();
        let (writer, mut responses) = ticket_transition_test_writer(EPOCH + 1);
        let (audit, mut events) = mpsc::channel(2);
        let policy = ResolvedAuditPolicy::capture(EPOCH, None, chrono::Utc::now());
        let outcome = finish_decision_message(&writer, &audit, String::new(),
            req.clone(), build_not_managed_result(&req, EPOCH), policy.clone()).await;
        assert_eq!(outcome, DecisionWorkOutcome::Completed);
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Approve(i, EPOCH) if i == req.id));
        assert!(matches!(events.try_recv().unwrap(), InternalEvent::Resolved { response, .. }
            if response.primary == ResponseQueueOutcome::ApproveQueued && response.cache == CacheQueueOutcome::NotQueued));

        let result = mpa_result(&req, "T-999999982");
        let id = req.id;
        let outcome = finish_decision_message(&writer, &audit, String::new(), req, result, policy).await;
        assert_eq!(outcome, DecisionWorkOutcome::Completed);
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(i) if i == id));
        assert!(matches!(events.try_recv().unwrap(), InternalEvent::Resolved { response, .. }
            if response.primary == ResponseQueueOutcome::DenyQueued && response.mpa_epoch_rejected));
        assert!(matches!(responses.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn c5c5b2_stale_request_counts_actual_deny_handoff() {
        let (writer, mut responses) = ticket_transition_test_writer(EPOCH);
        assert_eq!(queue_stale_deny(&writer, 12).await, DecisionWorkOutcome::Completed);
        assert!(matches!(responses.try_recv().unwrap(), NetlinkSendRequest::Deny(12)));
        drop(responses);
        assert_eq!(queue_stale_deny(&writer, 13).await, DecisionWorkOutcome::Failed);
    }

    #[tokio::test]
    async fn c5c5b2_tracked_entry_reports_unexpected_message_as_failure() {
        let lifecycle = DecisionWorkerLifecycle::new();
        let monitor = lifecycle.monitor();
        let (tx, rx) = mpsc::channel(1);
        tx.send(TealNetlinkMessage::Info(crate::netlink::TealInfo::TicketConsumed(
            crate::netlink::TicketInfo::default()
        ))).await.unwrap();
        drop(tx);
        let (writer, mut responses) = ticket_transition_test_writer(EPOCH);
        let (audit, mut events) = mpsc::channel(1);
        let report = tokio::time::timeout(DRAIN_TEST_TIMEOUT,
            lifecycle.run(rx, audit, writer)
        ).await.unwrap();
        assert_eq!(monitor.snapshot(), report);
        assert_eq!(report.admitted, 1);
        assert_eq!(report.failed, 1);
        assert!(report.is_drained());
        assert!(!report.is_clean());
        assert!(responses.try_recv().is_err());
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn c5c3_response_captures_approve_and_optional_cache() {
        let req = request();
        for transition in [false, true] {
            let mut result = build_not_managed_result(&req, EPOCH);
            let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
            let _transition = if transition {
                Some(writer.begin_ticket_transition().unwrap())
            } else { None };
            let (response, ticket_id) = respond_and_capture_outcome(&writer, &req, &mut result).await;
            assert_eq!(response.policy_decision, ResolvedDecisionKind::NotManaged);
            assert_eq!(response.primary, ResponseQueueOutcome::ApproveQueued);
            assert!(response.fallback_deny.is_none());
            assert!(!response.mpa_epoch_rejected);
            assert!(matches!(rx.try_recv().unwrap(),
                NetlinkSendRequest::Approve(id, epoch) if id == req.id && epoch == EPOCH));
            if transition {
                assert_eq!(response.cache, CacheQueueOutcome::NotQueued);
                assert!(ticket_id.is_none());
            } else {
                assert_eq!(response.cache, CacheQueueOutcome::Queued);
                assert_eq!(ticket_id.as_deref(), Some("T-000000000"));
                assert!(matches!(rx.try_recv().unwrap(),
                    NetlinkSendRequest::TicketAdd(t) if t.ticket_id == "T-000000000"));
            }
            assert!(rx.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn c5c3_response_records_mpa_approval_even_without_cache() {
        let req = request();
        for with_cache in [false, true] {
            let id = crate::types::next_audit_ticket_id();
            let mut result = mpa_result(&req, &id);
            if !with_cache {
                result.ticket = None;
            }
            let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
            let (response, ticket_id) = respond_and_capture_outcome(&writer, &req, &mut result).await;
            assert_eq!(response.policy_decision, ResolvedDecisionKind::Approved);
            assert_eq!(response.approval_ticket_id.as_deref(), Some(id.as_str()));
            assert_eq!(response.primary, ResponseQueueOutcome::ApproveQueued);
            assert!(response.fallback_deny.is_none());
            assert!(!response.mpa_epoch_rejected);
            assert!(matches!(rx.try_recv().unwrap(),
                NetlinkSendRequest::Approve(i, epoch) if i == req.id && epoch == EPOCH));
            if with_cache {
                assert_eq!(response.cache, CacheQueueOutcome::Queued);
                assert_eq!(ticket_id.as_deref(), Some(id.as_str()));
                assert!(matches!(rx.try_recv().unwrap(),
                    NetlinkSendRequest::TicketAdd(t) if t.ticket_id == id && t.epoch == EPOCH));
                TICKET_AUDIT_RECORDS.remove(&crate::types::ticket_audit_key(EPOCH, &id));
            } else {
                assert_eq!(response.cache, CacheQueueOutcome::NotRequested);
                assert!(ticket_id.is_none());
            }
            assert!(rx.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn c5c3_response_retains_original_mpa_grant_on_epoch_rejection() {
        let req = request();
        let id = "T-999999981";
        let mut result = mpa_result(&req, id);
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH + 1);
        let (response, ticket_id) = respond_and_capture_outcome(&writer, &req, &mut result).await;
        assert_eq!(response.policy_decision, ResolvedDecisionKind::Approved);
        assert_eq!(response.approval_ticket_id.as_deref(), Some(id));
        assert_eq!(response.primary, ResponseQueueOutcome::DenyQueued);
        assert!(response.mpa_epoch_rejected);
        assert!(!response.is_policy_denial_queued());
        assert!(response.fallback_deny.is_none());
        assert_eq!(response.cache, CacheQueueOutcome::NotQueued);
        assert!(ticket_id.is_none());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(i) if i == req.id));
        assert!(rx.try_recv().is_err());
        assert!(!crate::types::ticket_audit_metadata_contains_id(id));
    }

    #[tokio::test]
    async fn c5c3_response_records_primary_and_fallback_queue_failures() {
        let req = request();
        for decision in [PolicyDecision::Allow, PolicyDecision::Deny] {
            let mut result = PolicyResult {
                decision: decision.clone(), rule_id: None, ticket: None, current_epoch: EPOCH,
            };
            let original = ResolvedDecisionKind::from(&decision);
            let (writer, rx) = ticket_transition_test_writer(EPOCH);
            drop(rx);
            let (response, ticket_id) = respond_and_capture_outcome(&writer, &req, &mut result).await;
            assert_eq!(response.policy_decision, original);
            assert_eq!(response.primary, ResponseQueueOutcome::from_admission(original.is_policy_denial(), false));
            assert_eq!(response.fallback_deny, Some(QueueAdmission::Failed));
            assert_eq!(response.cache, CacheQueueOutcome::NotRequested);
            assert!(!response.is_policy_denial_queued());
            assert!(ticket_id.is_none());
        }
    }

    #[tokio::test]
    async fn c5c3_ordinary_policy_deny_reports_deny_queue_admission() {
        let req = request();
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        let mut result = build_no_match_result(EPOCH);
        let (response, ticket_id) = respond_and_capture_outcome(&writer, &req, &mut result).await;
        assert_eq!(response.policy_decision, ResolvedDecisionKind::NoRuleMatched);
        assert_eq!(response.primary, ResponseQueueOutcome::DenyQueued);
        assert!(response.is_policy_denial_queued());
        assert!(ticket_id.is_none());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(i) if i == req.id));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn not_managed_transition_rejects_cache_not_approval() {
        let req = request();
        let mut result = build_not_managed_result(&req, EPOCH);
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        let _transition = writer.begin_ticket_transition().unwrap();
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert_only_approve(&mut rx, &req);
    }

    #[tokio::test]
    async fn invalid_ticket_flags_do_not_turn_approval_into_error() {
        let req = request();
        let mut result = build_not_managed_result(&req, EPOCH);
        // Deprecated SESSION_BOUND flag is rejected by the real wire gate.
        result.ticket.as_mut().unwrap().flags = 1 << 5;
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert_only_approve(&mut rx, &req);
    }

    #[tokio::test]
    async fn mpa_transition_denies_grant_and_does_not_publish_metadata() {
        let req = request();
        let id = "T-999999991";
        let mut result = mpa_result(&req, id);
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        let _transition = writer.begin_ticket_transition().unwrap();
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert_eq!(result.decision, PolicyDecision::Deny);
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(i) if i == req.id));
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        assert!(!crate::types::ticket_audit_metadata_contains_id(id));
    }

    #[tokio::test]
    async fn c3e_jit_approval_from_previous_generation_denied_even_without_cache() {
        let req = request();
        let id = "T-999999983";
        // Both a single switch and an AUDIT/ENFORCE round trip invalidate
        // the locally held approval, even though its source matches evaluation.
        for current in [EPOCH + 1, EPOCH + 2] {
            for with_cache in [false, true] {
                let mut result = mpa_result(&req, id);
                if !with_cache {
                    result.ticket = None;
                }
                let (writer, mut rx) = ticket_transition_test_writer(current);
                assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
                assert_eq!(result.decision, PolicyDecision::Deny);
                assert!(result.ticket.is_none());
                assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(i) if i == req.id));
                assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
                assert!(!crate::types::ticket_audit_metadata_contains_id(id));
            }
        }
    }

    #[tokio::test]
    async fn mpa_success_preserves_order_epoch_and_metadata() {
        let mut req = request();
        req.raw_program = "/usr/bin/mv".into();
        req.raw_target = "/actual/source".into();
        req.raw_new_target = Some("/actual/destination".into());
        req.raw_script = Some("/actual/script".into());
        req.raw_applet = Some("mv".into());
        req.prog_sha256 = Some("original-hash".into());
        let id = "T-999999992";
        let mut result = mpa_result(&req, id);
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        assert!(reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(),
            NetlinkSendRequest::Approve(i, epoch) if i == req.id && epoch == EPOCH));
        assert!(matches!(rx.try_recv().unwrap(),
            NetlinkSendRequest::TicketAdd(t) if t.ticket_id == id && t.epoch == EPOCH));
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        let metadata = TICKET_AUDIT_RECORDS.remove(&crate::types::ticket_audit_key(EPOCH, id)).unwrap().1.metadata;
        assert_eq!(metadata.epoch, EPOCH);
        assert_eq!(metadata.uid, req.uid);
        assert_eq!(metadata.origin_program, req.raw_program);
        assert_eq!(metadata.origin_script, req.raw_script);
        assert_eq!(metadata.origin_applet, req.raw_applet);
        assert_eq!(metadata.origin_program_sha256, req.prog_sha256);
        assert_eq!(metadata.object, req.raw_target);
        assert_eq!(metadata.new_object, req.raw_new_target);
    }

    #[tokio::test]
    async fn c4c3_mpa_cache_identity_failure_does_not_deny_approved_request() {
        let req = request();
        let id = crate::types::next_audit_ticket_id();
        let mut result = mpa_result(&req, &id);
        let wrong_id = crate::types::next_audit_ticket_id();
        result.ticket.as_mut().unwrap().ticket_id = wrong_id.clone();
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        // APPROVE is still valid; an inconsistent cache must not be queued.
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert!(matches!(&result.decision, PolicyDecision::Approved(_)));
        assert_only_approve(&mut rx, &req);
        assert!(!crate::types::ticket_audit_metadata_contains_id(&id));
        assert!(!crate::types::ticket_audit_metadata_contains_id(&wrong_id));
    }

    #[tokio::test]
    async fn c4d2_capacity_skip_preserves_mpa_approval_and_audit_result() {
        let req = request();
        let id = crate::types::next_audit_ticket_id();
        let mut result = mpa_result(&req, &id);
        let (mut writer, mut rx) = ticket_transition_test_writer(EPOCH);
        writer.set_test_audit_capacity(0);
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert!(matches!(&result.decision, PolicyDecision::Approved(_)));
        assert_only_approve(&mut rx, &req);
        assert!(!crate::types::ticket_audit_metadata_contains_id(&id));

        let mut payload = build_not_managed_result(&req, EPOCH).ticket.unwrap();
        payload.ticket_id = crate::types::next_audit_ticket_id();
        let meta = TicketAuditMetadata {
            ticket_id: payload.ticket_id.clone(), epoch: EPOCH, uid: payload.uid,
            ..Default::default()
        };
        let k = crate::types::ticket_audit_key(EPOCH, &payload.ticket_id);
        assert!(!queue_ticket_for_login_context(&writer, payload, meta,
            Some(u32::MAX), Some(u32::MAX)).await.unwrap());
        assert!(rx.try_recv().is_err());
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&k));
    }

    #[tokio::test]
    async fn c4c3_audit_queue_has_metadata_and_obeys_login_gate() {
        let req = request();
        let mut payload = build_not_managed_result(&req, EPOCH).ticket.unwrap();
        payload.ticket_id = crate::types::next_audit_ticket_id();
        payload.expires_in_sec = 60;
        let meta = TicketAuditMetadata {
            ticket_id: payload.ticket_id.clone(), epoch: payload.epoch,
            uid: payload.uid, ..Default::default()
        };
        let key = crate::types::ticket_audit_key(EPOCH, &payload.ticket_id);
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        assert!(!queue_ticket_for_login_context(&writer, payload.clone(), meta.clone(), None, None)
            .await.unwrap());
        assert!(!TICKET_AUDIT_RECORDS.contains_key(&key));
        assert!(rx.try_recv().is_err());
        assert!(queue_ticket_for_login_context(&writer, payload, meta.clone(),
            Some(u32::MAX), Some(u32::MAX)).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::TicketAdd(t)
            if t.ticket_id == meta.ticket_id && t.epoch == EPOCH));
        assert_eq!(TICKET_AUDIT_RECORDS.remove(&key).unwrap().1.metadata, meta);
    }

    #[tokio::test]
    async fn closed_receiver_before_approve_is_decision_error() {
        let req = request();
        let id = "T-999999993";
        let mut result = mpa_result(&req, id);
        let (writer, rx) = ticket_transition_test_writer(EPOCH);
        drop(rx);
        assert!(reply_to_kernel(&writer, &req, &mut result).await.is_err());
        assert!(!crate::types::ticket_audit_metadata_contains_id(id));
    }

    #[tokio::test]
    async fn closed_receiver_after_approve_is_only_cache_failure() {
        let req = request();
        let mut result = build_not_managed_result(&req, EPOCH);
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        // Leave exactly one slot for APPROVE. TICKET_ADD must wait for space.
        let capacity = writer.tx.capacity();
        for _ in 1..capacity {
            writer.send_deny(999).await.unwrap();
        }
        let mut reply = Box::pin(reply_to_kernel(&writer, &req, &mut result));
        poll_fn(|cx| {
            assert!(reply.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        for _ in 1..capacity {
            assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(999)));
        }
        assert_only_approve(&mut rx, &req);
        // The pending send cannot complete: no receiver remains.
        drop(rx);
        assert!(!reply.await.unwrap());
    }

    #[tokio::test]
    async fn c2c_mismatched_payload_is_not_relabelled() {
        let req = request();
        for epoch in [0, EPOCH - 1, EPOCH + 1] {
            let mut result = build_not_managed_result(&req, EPOCH);
            result.ticket.as_mut().unwrap().epoch = epoch;
            let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
            assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
            assert_only_approve(&mut rx, &req);
        }
    }

    #[tokio::test]
    async fn c2c_stale_mpa_source_is_denied_even_without_cache() {
        let req = request();
        for epoch in [0, EPOCH - 1, EPOCH + 1] {
            for with_cache in [false, true] {
                let mut result = mpa_result(&req, "T-999999994");
                if let PolicyDecision::Approved(approved) = &mut result.decision {
                    approved.epoch = epoch;
                }
                if !with_cache {
                    result.ticket = None;
                }
                let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
                assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
                assert_eq!(result.decision, PolicyDecision::Deny);
                assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(id) if id == req.id));
                assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
                assert!(!crate::types::ticket_audit_metadata_contains_id("T-999999994"));
            }
        }
    }

    #[tokio::test]
    async fn c5b5c_approved_connect_sends_only_approve() {
        let mut req = request();
        let id = "T-999999975";
        let mut result = mpa_result(&req, id);
        req.raw_action = "CONNECT".into();
        req.raw_target = "/test/target.sock".into();
        result.ticket = None;
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert_only_approve(&mut rx, &req);
        assert!(!crate::types::ticket_audit_metadata_contains_id(id));
    }

    #[tokio::test]
    async fn c2c_zero_use_mpa_allows_once_without_metadata() {
        let req = request();
        let id = "T-999999995";
        let mut result = mpa_result(&req, id);
        result.ticket.as_mut().unwrap().uses_left = 0;
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert_only_approve(&mut rx, &req);
        assert!(!crate::types::ticket_audit_metadata_contains_id(id));
    }

    #[tokio::test]
    async fn c2c_missing_allow_metadata_is_only_cache_failure() {
        let req = request();
        let mut result = build_not_managed_result(&req, EPOCH);
        result.decision = PolicyDecision::Allow;
        result.ticket.as_mut().unwrap().ticket_id = "T-999999996".into();
        // No rule ID: metadata construction returns None without a snapshot.
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        assert!(!reply_to_kernel(&writer, &req, &mut result).await.unwrap());
        assert_only_approve(&mut rx, &req);
        assert!(!crate::types::ticket_audit_metadata_contains_id("T-999999996"));
    }

    #[tokio::test]
    async fn c2c_wire_enqueue_rejects_zero_epoch_or_uses() {
        let req = request();
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        for (epoch, uses) in [(0, 1), (EPOCH, 0)] {
            let mut payload = build_not_managed_result(&req, epoch).ticket.unwrap();
            payload.uses_left = uses;
            assert!(writer.send_id0_ticket_add(payload).await.is_err());
            assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        }
    }
}

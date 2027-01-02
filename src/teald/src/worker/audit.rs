// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
mod lifecycle;
mod info;
pub use info::{InfoAuditCounts, InfoAuditProgress};
pub(crate) use info::InfoAuditCorrelation;
mod sweep;
pub use sweep::{ticket_audit_sweep_loop, TicketAuditSweepControl, TicketAuditSweepLifecycle, TicketAuditSweepProgress};
pub use lifecycle::{AuditLaneProgress, AuditOutcomeCounts, AuditWorkerLifecycle, AuditWorkerMonitor, AuditWorkerProgress};

use anyhow::Result;
use std::fs;
use std::sync::atomic::Ordering;
use tokio::sync::mpsc;

use crate::bundle::{policy_snapshot, PolicySnapshot};
use crate::decide::request_to_ctx;
use crate::evidence::schema::LogType;
use crate::evidence::EvidenceManager;
use crate::evidence::{ensure_program_hash, invalidate_hash_cache_for_request};
use crate::netlink::{self, TealInfo, TealNetlinkMessage, TealReq, TicketInfo};
use crate::state::app_state;
use crate::types::{is_drain, next_audit_ticket_id, TICKET_AUDIT_RECORDS};
use crate::types::{
    EntityId, InternalEvent, KernelEventLog, PendingEntry, Request,
    ResolvedAuditPolicy, ResolvedResponse, TicketAuditMetadata, TicketAuditStore, TicketPayload,
};
#[cfg(test)]
use crate::types::PolicyDecision;
use crate::worker::decision::queue_ticket_for_login_context;
use crate::ticket::{cache_op_mask, cache_wire_flags, CONNECT_MASK};

use teal_policy_engine::eval::evaluate;
use teal_policy_engine::ir::{CompiledRule, Decision};
use teal_policy_engine::raw::{TEAL_TICKET_FLG_INHERIT, TEAL_TICKET_FLG_SILENT_IO};
use teal_policy_engine::types::{Effect, RuleType};
use teal_policy_engine::util::ktime_prefix;

// =========================================================================
// ワーカーのメインループ (AUDITレーン)
// =========================================================================

pub async fn audit_worker_loop(
    mut rx_audit: mpsc::Receiver<TealNetlinkMessage>,
    mut internal_rx: mpsc::Receiver<InternalEvent>,
    nl_tx: netlink::NlWriter,
) {
    loop {
        tokio::select! {
            // --------------------------------------------------------
            // A) カーネルから直接飛んできた AUDIT要求 や INFOログ
            // --------------------------------------------------------
            Some(msg) = rx_audit.recv() => {
                // DRAIN suppresses policy evaluation of boot-storm REQs, not
                // already-confirmed kernel INFO evidence.
                if suppress_drain_request(&msg, is_drain()) {
                    continue;
                }

                match msg {
                    TealNetlinkMessage::Req(nl_req) => {
                        // AUDITモード時のアクセスリクエスト（判定不要、ログのみ）
                        let tx_clone = nl_tx.clone();
                        tokio::spawn(async move {
                            handle_audit_req(*nl_req, tx_clone).await;
                        });
                    }
                    TealNetlinkMessage::RimReq(_) => {
                        eprintln!("[ERROR] RIM REQ on legacy Audit lane");
                    }
                    TealNetlinkMessage::Info(nl_info) => {
                        // カーネルで確定した事実の通知（INFO）
                        tokio::spawn(async move {
                            if let Err(e) = handle_kernel_info(nl_info).await {
                                crate::types::INFO_PROCESS_FAILED.fetch_add(1, Ordering::Relaxed);
                                eprintln!("[ERROR] Info processing failed: {}", e);
                            }
                        });
                    }
                }
            }

            // --------------------------------------------------------
            // B) Decision/Admin Worker で発生した「事後報告イベント」
            // --------------------------------------------------------
            Some(event) = internal_rx.recv() => {
                tokio::spawn(async move {
                    handle_internal_event(event).await;
                });
            }
        }
    }
}

fn suppress_drain_request(msg: &TealNetlinkMessage, draining: bool) -> bool {
    draining && matches!(msg, TealNetlinkMessage::Req(_))
}

// =========================================================================
// イベントとREQのハンドラ
// =========================================================================

/// Worker-local terminal results. EvidenceQueued and NotificationSubmitted
/// refer to handoffs only, never disk persistence or SMTP delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    EvidenceQueued,
    NotificationSubmitted,
    NotificationFailed,
    DrainSkipped,
    EpochSkipped,
    EvidenceFailed,
    EnrichmentFailed,
    UnexpectedMessage,
    TestHookFailed,
}

impl AuditOutcome {
    pub(super) fn is_success(self) -> bool {
        matches!(self, Self::EvidenceQueued | Self::NotificationSubmitted
            | Self::DrainSkipped | Self::EpochSkipped)
    }
}

fn evidence_outcome(result: Result<()>, context: &'static str) -> AuditOutcome {
    match result {
        Ok(()) => AuditOutcome::EvidenceQueued,
        Err(error) => {
            eprintln!("{}[ERROR] {context}: {error}", ktime_prefix());
            AuditOutcome::EvidenceFailed
        }
    }
}

pub async fn handle_internal_event(event: InternalEvent) -> AuditOutcome {
    match EvidenceManager::checked_instance() {
        Ok(manager) => handle_internal_event_with(event, manager, |event| {
            crate::notification::deny_event::submit(event, &[])
        }).await,
        Err(error) => evidence_outcome(Err(error), "Internal audit evidence unavailable"),
    }
}

// The same production dispatch path accepts an isolated manager and
// notification submitter for deterministic tests without global startup.
async fn handle_internal_event_with(
    event: InternalEvent,
    manager: &EvidenceManager,
    submit: impl for<'a> FnOnce(crate::notification::deny_event::ConfirmedDenyEvent<'a>)
        -> std::result::Result<(), crate::notification::deny_event::DenySubmitError>,
) -> AuditOutcome {
    let result = match event {
        InternalEvent::Resolved {
            req_line: _,
            parsed_req,
            response,
            audit_policy,
            ticket_id,
        } => {
            #[cfg(feature = "c5c4-test-hold")]
            super::c5c4_test_hook::hold_before_evidence(
                &parsed_req, &response, &audit_policy, ticket_id.as_deref(),
            ).await;
            return process_resolved_event(parsed_req, response, audit_policy, ticket_id,
                manager, submit).await;
        }
        InternalEvent::MpaApproved { draft, ticket } => {
            manager.enqueue_ticket_add(LogType::TicketIssued, Effect::Allow, &draft, &ticket).await
        }
        InternalEvent::EntryApproved { entry, cacheable, ticket_id } => {
            manager.enqueue_slow_path(LogType::InteractiveDecision, Effect::Allow,
                cacheable, &ticket_id, &entry).await
        }
        InternalEvent::DraftDenied { draft, denier_uid: _ } => {
            manager.enqueue_draft_denied(&draft).await
        }
        InternalEvent::EntryDenied { entry, denier_uid: _ } => {
            manager.enqueue_slow_path(LogType::InteractiveDecision, Effect::Deny,
                false, "", &entry).await
        }
        InternalEvent::CtlApproved { pending_ctl } => {
            manager.enqueue_mgmt_ctl(LogType::InteractiveDecision, Effect::Allow,
                &pending_ctl).await
        }
        InternalEvent::CtlDenied { pending_ctl, denier_uid: _ } => {
            manager.enqueue_mgmt_ctl(LogType::AccessDenied, Effect::Deny, &pending_ctl).await
        }
    };
    evidence_outcome(result, "Internal audit evidence handoff failed")
}

/// AUDITレーンから流れてきた REQ メッセージを処理し、ログを出力する
pub async fn handle_audit_req(nl_req: TealReq, nl_tx: netlink::NlWriter) -> AuditOutcome {
    // 1. 変換: Netlinkリクエストを内部の Request 型にマッピング
    let mut req = Request::from_audit_teal_req(nl_req);
    // Even a stale observation may describe an actual write/unlink/rename.
    // Preserve conservative hash-cache invalidation, not authorization.
    invalidate_hash_cache_for_request(&req);
    #[cfg(feature = "c3f-test-hold")]
    if !super::c3f_test_hook::hold_before_evaluation(&req, &nl_tx).await {
        return AuditOutcome::TestHookFailed; // Test timeout, not a normal skip.
    }
    // Use the SAME immutable snapshot for the admission check and evaluation.
    // A second snapshot lookup here could relabel an old observation.
    let current = policy_snapshot();
    let Some(eval_result) = evaluate_audit_request(&mut req, &current).await else {
        // This is a discarded observation, not a policy verdict or an actual
        // syscall denial. Do not emit a normal policy log/notification.
        eprintln!(
            "{}[WARN] AUDIT_REQ_EPOCH_SKIPPED trans_id={} request_epoch={:?} current_epoch={} uid={} pid={} action={:?} program={:?} target={:?}",
            ktime_prefix(), req.id, req.request_epoch, current.epoch, req.uid,
            req.pid, req.raw_action, req.raw_program, req.raw_target
        );
        return AuditOutcome::EpochSkipped;
    };

    // 3. 送信: キャッシュ登録を全チケット種別で同じ基準で扱う。
    // NotManaged はTEALの管理対象外なので従来どおり非束縛。
    // 通常チケットはPAM登録済みなら束縛し、照合不能ならキャッシュしない。
    let mut issued_ticket_id = eval_result.issued_ticket_id;
    let mut is_cache_issued = false;
    if let Some(payload) = eval_result.ticket_to_send {
        let result = if !payload.is_cacheable_for_epoch(eval_result.epoch) {
            Ok(false)
        } else if let Some(metadata) = eval_result.ticket_metadata {
            queue_ticket_for_login_context(&nl_tx, payload, metadata, req.audit_session_id, req.loginuid)
                .await
        } else {
            // The writer rejects missing metadata for every nonzero ID.
            nl_tx.send_id0_ticket_add(payload).await.map(|_| true)
        };
        match result {
            Ok(true) => {
                is_cache_issued = true;
            }
            Ok(false) => {
                issued_ticket_id = "0".to_string();
            }
            Err(e) => {
                issued_ticket_id = "0".to_string();
                eprintln!(
                    "{}[WARN] Audit TICKET_ADD not queued: {}",
                    ktime_prefix(),
                    e
                );
            }
        }
    }

    // 4. 記録: 発行IDとcacheableを実際の送信キュー投入結果に合わせる。
    process_audit_log(
        &req,
        eval_result.audit_policy,
        eval_result.effect,
        issued_ticket_id,
        is_cache_issued,
        EvidenceManager::checked_instance(),
    )
    .await
}

pub struct AuditEvalResult {
    pub effect: Effect,
    audit_policy: ResolvedAuditPolicy,
    pub ticket_to_send: Option<TicketPayload>,
    ticket_metadata: Option<TicketAuditMetadata>,
    pub issued_ticket_id: String,
    pub epoch: u32,
}

enum AuditRoute {
    Pass,
    NoMatchManaged,
    Matched(Box<CompiledRule>),
}

/// ポリシーを評価し、発行すべきチケットがあれば生成する
async fn evaluate_audit_request(
    req: &mut Request,
    current: &PolicySnapshot,
) -> Option<AuditEvalResult> {
    let epoch = current.epoch;
    // A missing, zero, older or future epoch cannot authorize any ticket,
    // including the NotManaged special ticket and Self-Baking privileges.
    if !req.matches_request_epoch(epoch) {
        return None;
    }
    let compiled = &current.bundle;

    let session_info = {
        let state = app_state().lock().await;
        state.check_registered_session(req.audit_session_id, req.loginuid)
    };

    req.pam_session_verified = Some(session_info.is_some());

    let ctx = request_to_ctx(req, &compiled.roles, session_info);

    let route = match evaluate(&compiled, &ctx) {
        Decision::Pass => AuditRoute::Pass,
        Decision::NoMatchManaged => AuditRoute::NoMatchManaged,
        Decision::Matched(r) => AuditRoute::Matched(Box::new(r.clone())),
    };

    Some(match route {
        AuditRoute::Pass => build_audit_not_managed_result(req, epoch),
        AuditRoute::NoMatchManaged => {
            ensure_program_hash(req).await;
            build_audit_no_match_result(epoch)
        }
        AuditRoute::Matched(rule) => {
            if !rule.ticket_profile.is_silent_io() {
                ensure_program_hash(req).await;
            }
            build_audit_matched_result(req, *rule, epoch)
        }
    })
}

fn build_audit_not_managed_result(req: &Request, epoch: u32) -> AuditEvalResult {
    if crate::types::str_to_mask(&req.raw_action) == CONNECT_MASK {
        return AuditEvalResult {
            effect: Effect::Allow,
            audit_policy: ResolvedAuditPolicy::capture(epoch, None, chrono::Utc::now()),
            ticket_to_send: None,
            ticket_metadata: None,
            issued_ticket_id: "0".to_string(),
            epoch,
        };
    }
    let payload = create_not_managed_ticket(req, epoch);

    AuditEvalResult {
        effect: Effect::Allow,
        audit_policy: ResolvedAuditPolicy::capture(epoch, None, chrono::Utc::now()),
        issued_ticket_id: payload.ticket_id.clone(),
        ticket_to_send: Some(payload),
        ticket_metadata: None,
        epoch,
    }
}

fn build_audit_no_match_result(epoch: u32) -> AuditEvalResult {
    AuditEvalResult {
        effect: Effect::Deny,
        audit_policy: ResolvedAuditPolicy::capture(epoch, None, chrono::Utc::now()),
        ticket_to_send: None,
        ticket_metadata: None,
        issued_ticket_id: "0".to_string(),
        epoch,
    }
}

fn build_audit_matched_result(req: &Request, r: CompiledRule, epoch: u32) -> AuditEvalResult {
    let mut ticket_to_send = None;
    let mut ticket_metadata = None;
    let mut issued_ticket_id = "0".to_string();

    let effect = match r.effect.as_str() {
        "allow" => Effect::Allow,
        "deny" => Effect::Deny,
        "need_approval" => Effect::NeedApproval,
        "audit_only" => Effect::AuditOnly,
        _ => Effect::Deny,
    };

    let op = cache_op_mask(&r, crate::types::str_to_mask(&req.raw_action), &req.raw_target);
    if (effect == Effect::Allow || effect == Effect::AuditOnly)
        && op != 0
        && r.ticket_profile.flags != 0
        && r.pre_approval.ttl_sec > 0
        && r.max_uses > 0
        && epoch != 0
    {
        let ticket_id = next_audit_ticket_id();
        issued_ticket_id = ticket_id.clone();

        let (target_dev, target_ino) = if r.rule_type == RuleType::SubjectOnly {
            (0, 0)
        } else {
            (req.target_dev, req.target_ino)
        };

        let (new_target_dev, new_target_ino) = if r.rule_type == RuleType::SubjectOnly {
            (0, 0)
        } else {
            (req.new_target_dev, req.new_target_ino)
        };

        let mut safe_flags = cache_wire_flags(r.ticket_profile.flags, op);
        if (safe_flags & TEAL_TICKET_FLG_INHERIT) != 0
            && (safe_flags & TEAL_TICKET_FLG_SILENT_IO) == 0
        {
            eprintln!("{}[WARN] Rule '{}' specifies INHERIT without SILENT_IO. Auto-appending SILENT_IO to prevent Netlink log storm.", ktime_prefix(), r.id);
            safe_flags |= TEAL_TICKET_FLG_SILENT_IO;
        }

        ticket_to_send = Some(TicketPayload {
            ticket_id: ticket_id.clone(),
            uid: req.uid,
            op,
            prog_dev: req.prog_dev,
            prog_ino: req.prog_ino,
            script_dev: req.script_dev,
            script_ino: req.script_ino,
            applet_hash: 0,
            target_dev,
            target_ino,
            new_target_dev,
            new_target_ino,
            expires_in_sec: r.pre_approval.ttl_sec,
            flags: safe_flags,
            uses_left: r.max_uses,
            epoch,
            audit_flags: r.audit_level.to_u32(),
        });

        let metadata = TicketAuditMetadata {
            ticket_id: ticket_id.clone(),
            epoch,
            rule_id: r.id.clone(),
            origin_program: req.raw_program.clone(),
            origin_program_sha256: req.prog_sha256.clone(),
            origin_script: req.raw_script.clone(),
            object: req.raw_target.clone(),
            new_object: req.raw_new_target.clone(),
            uid: req.uid,
            origin_applet: req.raw_applet.clone(),
            new_object_id: if req.new_target_dev != 0 || req.new_target_ino != 0 {
                Some(EntityId::new((req.new_target_dev, req.new_target_ino)))
            } else {
                None
            },
            op_mask: op,
        };

        ticket_metadata = Some(metadata);
    }

    AuditEvalResult {
        effect,
        audit_policy: ResolvedAuditPolicy::capture(epoch, Some(&r), chrono::Utc::now()),
        ticket_to_send,
        ticket_metadata,
        issued_ticket_id,
        epoch,
    }
}

/// ペンディングエントリを作成・エンリッチし、Evidenceキューへ引き渡す
async fn process_audit_log(
    req: &Request,
    audit_policy: ResolvedAuditPolicy,
    effect: Effect,
    issued_ticket_id: String,
    is_cache_issued: bool,
    manager: Result<&EvidenceManager>,
) -> AuditOutcome {
    let mut pending = PendingEntry::from_resolved_audit(req, audit_policy, effect);

    // エンリッチメント処理 (CPUバウンド/同期I/Oの可能性があるため spawn_blocking を使用)
    let pending = match tokio::task::spawn_blocking(move || {
        enrich_pending_entry(&mut pending);
        pending
    })
    .await
    {
        Ok(pending) => pending,

        Err(err) if err.is_cancelled() => {
            eprintln!("[WARN] Audit enrichment task cancelled: {}", err);
            return AuditOutcome::EnrichmentFailed;
        }

        Err(err) => {
            eprintln!("[ERROR] Audit enrichment task failed: {}", err);
            return AuditOutcome::EnrichmentFailed;
        }
    };

    // 必要なEvidence引き渡し（ディスク永続化とは異なる）
    let manager = match manager {
        Ok(manager) => manager,
        Err(error) => return evidence_outcome(Err(error), "AUDIT REQ evidence unavailable"),
    };
    evidence_outcome(manager.enqueue_slow_path(
        LogType::AccessAllowed, // システムAUDITモードでは実際にはアクセスは通ったので ALLOW
        effect,                 // 本来のポリシー判定結果
        is_cache_issued,
        &issued_ticket_id,
        &pending,
    )
    .await, "AUDIT REQ evidence handoff failed")
}

/// 管理対象外パス用の T-000000000 チケットを生成する
fn create_not_managed_ticket(req: &Request, epoch: u32) -> TicketPayload {
    TicketPayload {
        ticket_id: "T-000000000".to_string(),
        uid: req.uid,
        op: u32::MAX & !CONNECT_MASK, // No CONNECT in ID 0.
        prog_dev: req.prog_dev,
        prog_ino: req.prog_ino,
        script_dev: req.script_dev,
        script_ino: req.script_ino,
        applet_hash: 0,
        target_dev: req.target_dev,
        target_ino: req.target_ino,
        new_target_dev: req.new_target_dev, // --- 移動先情報を渡す ---
        new_target_ino: req.new_target_ino,
        expires_in_sec: u64::MAX, // 無期限
        flags: 0,                 // パス単位のパス（T-000000000）には主体特権は不要
        uses_left: 1,
        // Use the epoch of the evaluation, never a later snapshot.
        epoch,
        audit_flags: TEAL_TICKET_FLG_SILENT_IO,
    }
}

/// INFO is evidence of a kernel event; dispatch by its typed payload.
pub async fn handle_kernel_info(info: TealInfo) -> Result<()> {
    handle_kernel_info_tracked(info, None).await
}

async fn handle_kernel_info_tracked(info: TealInfo, correlation: Option<InfoAuditCorrelation>) -> Result<()> {
    match info {
        TealInfo::TicketConsumed(info) => handle_ticket_info(info, false, correlation).await,
        TealInfo::TicketExpired(info) => handle_ticket_info(info, true, correlation).await,
        TealInfo::EpochMismatch(event) => {
            // No policy re-evaluation, TICKET_AUDIT_RECORDS lookup or policy-DENY alert.
            EvidenceManager::log_epoch_mismatch_static(*event).await
        }
        TealInfo::RimFinal(event) => handle_rim_final_with(*event,
            EvidenceManager::checked_instance()).await,
    }
}

/// Persist the kernel observation without policy lookup, ticket correlation,
/// process enrichment, response publication or DENY notification.
async fn handle_rim_final_with(
    event: netlink::rim_final::RimFinalEvent,
    manager: Result<&EvidenceManager>,
) -> Result<()> {
    manager?.enqueue_rim_final(event).await
}

/// Look up only the generation actually observed by the kernel. Terminal
/// events retire the exact record instead of removing it: earlier INFO may
/// still be in flight. Retired records never become active again.
fn ticket_info_metadata(
    store: &TicketAuditStore,
    info: &TicketInfo,
    expired: bool,
) -> Option<TicketAuditMetadata> {
    let key = crate::types::ticket_audit_key(info.epoch, &format!("T-{:09}", info.ticket_id));
    store.get_mut(&key).and_then(|mut record| {
        if record.metadata.epoch != info.epoch || record.metadata.ticket_id != key.1 {
            return None;
        }
        record.observe_info(expired || info.uses_left == 0, std::time::Instant::now());
        Some(record.metadata.clone())
    })
}

/// Fast Path ticket evidence (including delayed INFO for retired records).
async fn handle_ticket_info(info: TicketInfo, expired: bool, correlation: Option<InfoAuditCorrelation>) -> Result<()> {
    // Hold only genuine, already-received kernel CONSUMED observations. The
    // normal lookup, retirement and evidence path runs after the lab hook.
    #[cfg(feature = "c4e-test-hold")]
    if !expired {
        super::c4e_test_hook::hold_before_correlation(&info).await;
    }
    handle_ticket_info_with(info, expired, &TICKET_AUDIT_RECORDS,
        EvidenceManager::checked_instance(), correlation).await
}

async fn handle_ticket_info_with(
    info: TicketInfo, expired: bool, store: &TicketAuditStore,
    manager: Result<&EvidenceManager>, correlation: Option<InfoAuditCorrelation>,
) -> Result<()> {
    let ticket = ticket_info_metadata(store, &info, expired);
    if let Some(observation) = correlation {
        observation.record(ticket.is_some());
    }
    if ticket.is_none() {
        crate::types::TICKET_INFO_METADATA_MISSING.fetch_add(1, Ordering::Relaxed);
    }
    // The lookup guard has been released before asynchronous evidence admission.
    let log_type = if expired { LogType::TicketExpired } else { LogType::TicketConsumed };
    let event_log = ticket_event_log(&info);
    manager?.enqueue_fast_path(log_type, &event_log, ticket.as_ref()).await
}

/// A zero device number can be meaningful if a nonzero inode is supplied.
/// Only the all-zero pair is the wire convention for no destination.
fn ticket_event_log(info: &TicketInfo) -> KernelEventLog {
    let has_destination = info.new_target_dev != 0 || info.new_target_ino != 0;
    KernelEventLog {
        epoch: info.epoch,
        event_time_ns: info.event_time_ns,
        ticket_id: info.ticket_id,
        uid: info.uid,
        uses_left: info.uses_left,
        prog_dev: info.prog_dev,
        prog_ino: info.prog_ino,
        obj_dev: info.target_dev as u64,
        obj_ino: info.target_ino,
        new_obj_dev: has_destination.then_some(info.new_target_dev as u64),
        new_obj_ino: has_destination.then_some(info.new_target_ino),
    }
}

/// Build a resolved audit record solely from captured decision-time data and
/// the outcome of response queue admission.
fn prepare_resolved_audit(
    req: &Request,
    response: &ResolvedResponse,
    audit_policy: ResolvedAuditPolicy,
) -> (PendingEntry, Effect, LogType) {
    let effect = response.policy_decision.effect();
    let log_type = if response.primary.failed() {
        LogType::ResponseError
    } else if response.mpa_epoch_rejected {
        LogType::MpaEpochRejected
    } else if response.authorization_rejected() {
        // An explicit ALLOW was evaluated, but the RIM publication gate
        // queued DENY instead. Preserve decision vs response, no new log
        // schema and no ordinary policy-denial notification.
        LogType::ResponseError
    } else if response.is_policy_denial_queued() {
        LogType::AccessDenied
    } else {
        // MPA grant issuance and actual Slow Path authorization are distinct.
        LogType::AccessAllowed
    };
    let pending = PendingEntry::from_resolved_audit(req, audit_policy, effect);
    (pending, effect, log_type)
}

fn should_notify_resolved_deny(
    is_audit: bool,
    response: &ResolvedResponse,
    audit_enqueued: bool,
) -> bool {
    audit_enqueued && crate::notification::deny_event::should_notify(
        is_audit, response.is_policy_denial_queued(),
    )
}

#[cfg(test)]
pub(super) fn c5c1_prepare_resolved_audit(
    req: &Request,
    decision: PolicyDecision,
    audit_policy: ResolvedAuditPolicy,
    ticket_id: Option<&str>,
) -> Option<(PendingEntry, Effect, LogType, bool)> {
    use crate::types::{CacheQueueOutcome, ResolvedDecisionKind, ResponseQueueOutcome};
    let policy_decision = ResolvedDecisionKind::from(&decision);
    let response = ResolvedResponse {
        policy_decision,
        approval_ticket_id: None,
        primary: ResponseQueueOutcome::from_admission(policy_decision.is_policy_denial(), true),
        mpa_epoch_rejected: false,
        fallback_deny: None,
        cache: if ticket_id.is_some() { CacheQueueOutcome::Queued }
            else { CacheQueueOutcome::NotRequested },
    };
    let (pending, effect, log_type) = prepare_resolved_audit(req, &response, audit_policy);
    Some((pending, effect, log_type, should_notify_resolved_deny(req.is_audit, &response, true)))
}

async fn process_resolved_event(
    req: Request,
    response: ResolvedResponse,
    audit_policy: ResolvedAuditPolicy,
    ticket_id: Option<String>,
    manager: &EvidenceManager,
    submit: impl for<'a> FnOnce(crate::notification::deny_event::ConfirmedDenyEvent<'a>)
        -> std::result::Result<(), crate::notification::deny_event::DenySubmitError>,
) -> AuditOutcome {
    let rim_policy = audit_policy.rim_policy().cloned();
    let (mut pending, effect, log_type) = prepare_resolved_audit(&req, &response, audit_policy);
    enrich_pending_entry(&mut pending);

    let audit_enqueued = match manager.enqueue_resolved_slow_path(
        log_type, effect, ticket_id.as_deref(), &pending, response.clone(), rim_policy,
    ).await {
        Ok(()) => true,
        Err(e) => {
            eprintln!("{}[ERROR] RESOLVED_AUDIT_QUEUE_FAILED audit_id={} epoch={} trans_id={} response={:?}: {}",
                ktime_prefix(), pending.audit_id, pending.policy_epoch, req.id, response, e);
            false
        }
    };

    // The ordinary policy DENY notification refers to an admitted audit record.
    // Neither queue admission proves kernel execution or disk persistence.
    // Do not label epoch rejection or a response failure as a policy DENY.
    let notify = should_notify_resolved_deny(req.is_audit, &response, audit_enqueued);
    #[cfg(feature = "c5c4-test-hold")]
    super::c5c4_test_hook::audit_observed(&pending, audit_enqueued, notify);
    if !audit_enqueued {
        return AuditOutcome::EvidenceFailed;
    }
    if notify {
        let timestamp = pending.timestamp.to_rfc3339();
        let event = crate::notification::deny_event::ConfirmedDenyEvent {
            audit_id: &pending.audit_id,
            hostname: crate::notification::deny_event::cached_hostname(),
            uid: pending.subject.uid,
            pid: Some(pending.subject.pid),
            program: &pending.subject.program_path,
            action: &req.raw_action,
            rule_id: pending.rule_id.as_deref(),
            policy_epoch: pending.policy_epoch,
            target: &pending.object.path,
            timestamp: &timestamp,
        };
        // Phase 2 step 2: Bcc resolution via roles.json is not wired yet.
        // A valid empty Bcc still delivers to mailer.json's mandatory To.
        let submission = submit(event);
        #[cfg(feature = "c5c4-test-hold")]
        super::c5c4_test_hook::notification_observed(&pending, submission.is_ok());
        if let Err(err) = submission {
            // QueueFull is already counted by notification::queue. Avoid an
            // unbounded eprintln() storm during a mass DENY incident.
            if !matches!(
                err,
                crate::notification::deny_event::DenySubmitError::Enqueue(
                    crate::notification::EnqueueError::QueueFull
                )
            ) {
                // Log the first error and powers of two thereafter. This
                // bounds diagnostic output even if notification startup fails.
                use std::sync::atomic::{AtomicU64, Ordering};
                static ENQUEUE_ERROR_COUNT: AtomicU64 = AtomicU64::new(0);
                let n = ENQUEUE_ERROR_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
                if n.is_power_of_two() {
                    eprintln!(
                        "[TEAL][notify][Deny][WARN] enqueue error #{} audit_id={}: {:?}",
                        n, pending.audit_id, err
                    );
                }
            }
            return AuditOutcome::NotificationFailed;
        }
        return AuditOutcome::NotificationSubmitted;
    }
    AuditOutcome::EvidenceQueued
}

// =========================================================================
// ヘルパー関数
// =========================================================================

pub fn enrich_pending_entry(entry: &mut PendingEntry) {
    let mut current_pid = entry.subject.pid;

    for _ in 0..10 {
        if current_pid == 0 || current_pid == 1 {
            break;
        }

        let environ_path = format!("/proc/{}/environ", current_pid);
        if let Ok(env_data) = fs::read(&environ_path) {
            let env_str = String::from_utf8_lossy(&env_data);
            for kv in env_str.split('\0') {
                if kv.starts_with("SSH_CLIENT=") || kv.starts_with("SSH_CONNECTION=") {
                    if let Some((_, val)) = kv.split_once('=') {
                        if entry.subject.client_ip.is_none() {
                            let ip = val.split_whitespace().next().unwrap_or(val).to_string();
                            entry.subject.client_ip = Some(ip);
                        }
                    }
                } else if kv.starts_with("SSH_USER_AUTH=") {
                    if let Some((_, val)) = kv.split_once('=') {
                        if entry.subject.auth_method.is_none() {
                            entry.subject.auth_method = Some(val.to_string());
                        }
                    }
                }
            }
        }

        if entry.subject.client_ip.is_some() && entry.subject.auth_method.is_some() {
            break;
        }

        if let Ok(stat) = fs::read_to_string(format!("/proc/{}/stat", current_pid)) {
            let parts: Vec<&str> = stat.split_whitespace().collect();
            if parts.len() > 3 {
                if let Ok(ppid) = parts[3].parse::<u32>() {
                    if ppid == current_pid {
                        break;
                    }
                    current_pid = ppid;
                    continue;
                }
            }
        }
        break;
    }

    if entry.subject.auth_method.is_none() {
        entry.subject.auth_method = Some("unknown".to_string());
    }
}

#[cfg(test)]
pub(super) async fn c5e_audit_evaluation_and_gate(
    mut live: Request,
    mut dead: Request,
    ordinary_payload: TicketPayload,
) {
    live.is_audit = true;
    dead.is_audit = true;
    let current = policy_snapshot();
    live.request_epoch = Some(current.epoch);
    dead.request_epoch = Some(current.epoch);
    let live_result = evaluate_audit_request(&mut live, &current).await.unwrap();
    assert_eq!(live.pam_session_verified, Some(true));
    assert_eq!(live_result.effect, Effect::Allow);
    let dead_result = evaluate_audit_request(&mut dead, &current).await.unwrap();
    assert_eq!(dead.pam_session_verified, Some(false));
    assert_eq!(dead_result.effect, Effect::Deny);
    assert!(PendingEntry::from_resolved_audit(
        &dead, dead_result.audit_policy.clone(), dead_result.effect,
    ).rule_id.is_none());
    assert!(dead_result.ticket_to_send.is_none());
    // The current Audit builder does not generate flags=0 tickets. Exercise
    // its shared queue gate with an ordinary payload from the Decision path.
    assert!(live_result.ticket_to_send.is_none());
    assert_eq!(ordinary_payload.flags, 0);
    let (writer, mut rx) = netlink::ticket_transition_test_writer(ordinary_payload.epoch);
    let metadata = TicketAuditMetadata {
        ticket_id: ordinary_payload.ticket_id.clone(), epoch: ordinary_payload.epoch,
        uid: ordinary_payload.uid, ..Default::default()
    };
    assert!(!queue_ticket_for_login_context(
        &writer,
        ordinary_payload,
        metadata,
        dead.audit_session_id,
        dead.loginuid
    )
    .await
    .unwrap());
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[cfg(test)]
mod c1c_epoch_tests {
    use super::*;

    #[test]
    fn c1c_audit_not_managed_preserves_evaluation_epoch() {
        // The builder must not depend on the global policy snapshot.
        let req = Request::from_audit_teal_req(TealReq {
            trans_id: 42,
            uid: 1001,
            prog_dev: 1,
            prog_ino: 2,
            target_dev: 3,
            target_ino: 4,
            ..TealReq::default()
        });
        for epoch in [5_u32, 6, u32::MAX] {
            let result = build_audit_not_managed_result(&req, epoch);
            assert_eq!(result.epoch, epoch);
            assert_eq!(result.effect, Effect::Allow);
            assert!(PendingEntry::from_resolved_audit(
                &req, result.audit_policy.clone(), result.effect,
            ).rule_id.is_none());
            assert_eq!(result.issued_ticket_id, "T-000000000");
            let payload = result.ticket_to_send.expect("NotManaged ticket");
            assert_eq!(payload.epoch, epoch);
            assert_eq!(payload.ticket_id, "T-000000000");
            assert_eq!(payload.uid, req.uid);
            assert_eq!(payload.prog_dev, req.prog_dev);
            assert_eq!(payload.prog_ino, req.prog_ino);
            assert_eq!(payload.target_dev, req.target_dev);
            assert_eq!(payload.target_ino, req.target_ino);
            assert_eq!(payload.flags, 0);
        }
    }
}

#[cfg(test)]
pub(super) fn c5b5c_check_audit_connect(req: &Request, rule: &CompiledRule) {
    let result = build_audit_matched_result(req, rule.clone(), 37);
    assert_eq!(result.effect, Effect::Allow);
    assert!(result.ticket_to_send.is_none());
    assert!(result.ticket_metadata.is_none());
    let pass = build_audit_not_managed_result(req, 37);
    assert!(pass.ticket_to_send.is_none());
    assert!(pass.ticket_metadata.is_none());
}

#[cfg(test)]
pub(super) fn c5c2_check_audit_decision_metadata(req: &Request, rule: &CompiledRule) {
    let result = build_audit_matched_result(req, rule.clone(), 37);
    let pending = PendingEntry::from_resolved_audit(req, result.audit_policy.clone(), result.effect);
    let repeated = PendingEntry::from_resolved_audit(req, result.audit_policy, result.effect);
    assert_eq!(pending.timestamp, repeated.timestamp);
    assert_eq!(pending.policy_epoch, 37);
    assert_eq!(pending.op, crate::types::str_to_mask(&req.raw_action));
    assert_ne!(pending.op, rule.action_match.to_u32());

    // The cache mask is independent of the audit operation.
    let payload = result.ticket_to_send.unwrap();
    let expected_cache = cache_op_mask(rule, crate::types::str_to_mask(&req.raw_action), &req.raw_target);
    assert_eq!(payload.op, expected_cache);
    assert_eq!(result.ticket_metadata.unwrap().op_mask, expected_cache);

    for result in [build_audit_not_managed_result(req, 37), build_audit_no_match_result(37)] {
        let entry = PendingEntry::from_resolved_audit(req, result.audit_policy.clone(), result.effect);
        let delayed = PendingEntry::from_resolved_audit(req, result.audit_policy, result.effect);
        assert_eq!(entry.timestamp, delayed.timestamp);
        assert_eq!(entry.op, crate::types::str_to_mask(&req.raw_action));
        assert_eq!(entry.policy_epoch, 37);
        assert!(entry.rule_id.is_none());
    }
}

#[cfg(test)]
pub(super) fn c2c_check_audit_cache(req: &Request, rule: &mut CompiledRule) {
    rule.max_uses = 0;
    let result = build_audit_matched_result(req, rule.clone(), 37);
    assert_eq!(result.effect, Effect::Allow);
    assert!(result.ticket_to_send.is_none());
    assert!(result.ticket_metadata.is_none());
    rule.max_uses = 1;
    let invalid = build_audit_matched_result(req, rule.clone(), 0);
    assert!(invalid.ticket_to_send.is_none());
    assert!(invalid.ticket_metadata.is_none());
    let result = build_audit_matched_result(req, rule.clone(), 37);
    let payload = result.ticket_to_send.unwrap();
    let metadata = result.ticket_metadata.unwrap();
    assert_eq!(payload.epoch, 37);
    assert_eq!(metadata.epoch, 37);
    assert_eq!(metadata.ticket_id, payload.ticket_id);
    assert_eq!(metadata.object, req.raw_target);
    assert_eq!(metadata.new_object, req.raw_new_target);
    assert_eq!(metadata.origin_program, req.raw_program);
    assert_eq!(metadata.origin_script, req.raw_script);
    assert_eq!(metadata.origin_applet, req.raw_applet);
    assert_eq!(metadata.origin_program_sha256, req.prog_sha256);
    assert!(!crate::types::ticket_audit_metadata_contains_id(&metadata.ticket_id));
}

#[cfg(test)]
mod c3f_audit_req_epoch_tests {
    use super::*;
    use std::sync::Arc;
    use teal_policy_engine::errors::CompileWarnings;
    use teal_policy_engine::ir::{
        default_policy, CompiledBundle, CompiledDefaults, CompiledRolesCore, RoleCatalog,
    };

    fn request(epoch: Option<u32>) -> Request {
        Request::from_audit_teal_req(TealReq {
            trans_id: 42, request_epoch: epoch, uid: 1001,
            prog_dev: 1, prog_ino: 2, target_dev: 3, target_ino: 4,
            ..TealReq::default()
        })
    }

    fn snapshot(epoch: u32) -> PolicySnapshot {
        PolicySnapshot {
            epoch,
            bundle: Arc::new(CompiledBundle {
                policy: default_policy(),
                roles: CompiledRolesCore {
                    roles: RoleCatalog {
                        known_roles: Default::default(),
                        meta: Default::default(),
                    },
                    assignments: Default::default(),
                    group_assignments: Default::default(),
                    defaults: CompiledDefaults {
                        roles_for_unknown_user: Default::default(),
                        deny_if_role_unknown: true,
                    },
                    allowed_ssh_networks: Default::default(),
                },
                warnings: CompileWarnings::default(),
            }),
        }
    }

    #[test]
    fn c3f_audit_accepts_only_matching_nonzero_epoch() {
        assert!(request(Some(37)).matches_request_epoch(37));
        assert!(!request(Some(37)).matches_request_epoch(38));
        assert!(!request(Some(37)).matches_request_epoch(39));
        assert!(!request(Some(39)).matches_request_epoch(38));
        assert!(!request(Some(0)).matches_request_epoch(0));
        assert!(!request(Some(0)).matches_request_epoch(38));
        assert!(!request(None).matches_request_epoch(38));
    }

    #[tokio::test]
    async fn c3f_delayed_audit_is_skipped_before_evaluation_or_state_lookup() {
        // No APP_STATE or global BUNDLE initialization: reaching policy
        // evaluation would panic. Test both a switch and a round trip.
        for current in [snapshot(38), snapshot(39)] {
            for admission in [None, Some(0), Some(37), Some(40)] {
                let mut req = request(admission);
                assert!(evaluate_audit_request(&mut req, &current).await.is_none());
                assert!(req.pam_session_verified.is_none());
            }
        }
    }

    #[tokio::test]
    async fn c3f_evaluated_audit_ticket_cannot_be_relabelled_after_switch() {
        // Existing C3e publication gate protects a REQ evaluated just before
        // the transition, even the special NotManaged ticket.
        let req = request(Some(37));
        let payload = build_audit_not_managed_result(&req, 37).ticket_to_send.unwrap();
        let (writer, mut rx) = netlink::ticket_transition_test_writer(38);
        assert!(writer.send_id0_ticket_add(payload).await.is_err());
        assert!(matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        let req = request(Some(38));
        let payload = build_audit_not_managed_result(&req, 38).ticket_to_send.unwrap();
        writer.send_id0_ticket_add(payload).await.unwrap();
        assert!(matches!(rx.try_recv().unwrap(),
            netlink::NetlinkSendRequest::TicketAdd(t) if t.epoch == 38));
    }
}

#[cfg(test)]
mod c4b_ticket_info_generation_tests {
    use super::*;

    #[test]
    fn c4b_same_id_different_epoch_never_cross_correlates() {
        let store = dashmap::DashMap::new();
        let id = "T-000000042";
        for epoch in [15, 16] {
            store.insert(crate::types::ticket_audit_key(epoch, id), crate::types::TicketAuditRecord::new(TicketAuditMetadata {
                epoch, ticket_id: id.into(), object: format!("/epoch-{epoch}"),
                ..TicketAuditMetadata::default()
            }));
        }
        let mut info = TicketInfo { ticket_id: 42, epoch: 15, uses_left: 7, ..Default::default() };
        assert_eq!(ticket_info_metadata(&store, &info, false).unwrap().object, "/epoch-15");
        info.uses_left = 0;
        assert_eq!(ticket_info_metadata(&store, &info, false).unwrap().epoch, 15);
        assert_eq!(ticket_info_metadata(&store, &info, true).unwrap().epoch, 15);
        assert!(store.get(&crate::types::ticket_audit_key(15, id)).unwrap().retired_at.is_some());
        info.epoch = 16;
        info.uses_left = 7;
        assert_eq!(ticket_info_metadata(&store, &info, false).unwrap().object, "/epoch-16");
        info.epoch = 14;
        assert!(ticket_info_metadata(&store, &info, true).is_none());
        assert!(store.contains_key(&crate::types::ticket_audit_key(16, id)));
    }
}

#[cfg(test)]
mod c4c4_retired_ticket_info_tests {
    use super::*;
    use crate::types::{retire_old_ticket_audit_records, ticket_audit_key, TicketAuditRecord};
    use std::time::{Duration, Instant};

    const ID: &str = "T-000000042";

    fn store_with_epochs() -> TicketAuditStore {
        let store = TicketAuditStore::new();
        for epoch in [15, 16] {
            let metadata = TicketAuditMetadata {
                ticket_id: ID.into(), epoch, rule_id: format!("rule-{epoch}"),
                object: format!("/epoch-{epoch}"), ..Default::default()
            };
            store.insert(ticket_audit_key(epoch, ID), TicketAuditRecord::new(metadata));
        }
        store
    }

    fn info(epoch: u32, uses_left: u32) -> TicketInfo {
        TicketInfo { ticket_id: 42, epoch, uses_left, ..Default::default() }
    }

    #[test]
    fn c4c4_delayed_info_after_transition_uses_original_metadata() {
        let store = store_with_epochs();
        retire_old_ticket_audit_records(&store, 16);
        let old_key = ticket_audit_key(15, ID);
        let new_key = ticket_audit_key(16, ID);
        let retired_at = store.get(&old_key).unwrap().retired_at.unwrap();
        for (uses, expired) in [(7, false), (0, false), (1, true), (8, false)] {
            let old = ticket_info_metadata(&store, &info(15, uses), expired).unwrap();
            assert_eq!(old.epoch, 15);
            assert_eq!(old.rule_id, "rule-15");
            assert_eq!(old.object, "/epoch-15");
        }
        assert_eq!(store.get(&old_key).unwrap().retired_at, Some(retired_at));
        assert!(store.get(&new_key).unwrap().retired_at.is_none());
        assert_eq!(ticket_info_metadata(&store, &info(16, 1), false).unwrap().object, "/epoch-16");
        assert!(ticket_info_metadata(&store, &info(14, 1), false).is_none());
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn c4d2_delayed_info_correlates_until_grace_eviction_only() {
        use crate::types::{sweep_ticket_audit_records, TICKET_AUDIT_GRACE};
        let store = store_with_epochs();
        retire_old_ticket_audit_records(&store, 16);
        let key = ticket_audit_key(15, ID);
        let first = store.get(&key).unwrap().retired_at.unwrap();
        sweep_ticket_audit_records(&store, first + Duration::from_secs(119), None, TICKET_AUDIT_GRACE);
        assert_eq!(ticket_info_metadata(&store, &info(15, 0), false).unwrap().object, "/epoch-15");
        assert_eq!(store.get(&key).unwrap().retired_at, Some(first));
        let stats = sweep_ticket_audit_records(&store, first + TICKET_AUDIT_GRACE, None, TICKET_AUDIT_GRACE);
        assert_eq!(stats.retired_evicted, 1);
        assert!(ticket_info_metadata(&store, &info(15, 7), false).is_none());
        assert_eq!(ticket_info_metadata(&store, &info(16, 1), false).unwrap().object, "/epoch-16");
    }

    #[test]
    fn c4d3_info_confirms_exact_generation_without_reactivating_retired_record() {
        use crate::types::TicketAuditDispatch;
        let store = store_with_epochs();
        let old = ticket_audit_key(15, ID);
        let current = ticket_audit_key(16, ID);
        {
            let mut record = store.get_mut(&old).unwrap();
            record.dispatch = TicketAuditDispatch::SendOutcomeUnknown;
            record.wire_expires_at = Some(1000);
        }
        retire_old_ticket_audit_records(&store, 16);
        let first = store.get(&old).unwrap().retired_at;
        assert_eq!(ticket_info_metadata(&store, &info(15, 5), false).unwrap().epoch, 15);
        {
            let record = store.get(&old).unwrap();
            assert_eq!(record.dispatch, TicketAuditDispatch::Observed);
            assert_eq!(record.retired_at, first);
            assert_eq!(record.wire_expires_at, Some(1000));
        }
        assert_eq!(store.get(&current).unwrap().dispatch, TicketAuditDispatch::Queued);
    }

    #[test]
    fn c4c4_terminal_first_does_not_lose_earlier_consumption() {
        for (uses, expired) in [(0, false), (5, true)] {
            let store = store_with_epochs();
            let key = ticket_audit_key(15, ID);
            assert!(store.get(&key).unwrap().retired_at.is_none());
            let terminal = ticket_info_metadata(&store, &info(15, uses), expired).unwrap();
            let first_retirement = store.get(&key).unwrap().retired_at.unwrap();
            let earlier = ticket_info_metadata(&store, &info(15, 9), false).unwrap();
            assert_eq!(earlier, terminal);
            assert_eq!(store.get(&key).unwrap().retired_at, Some(first_retirement));
        }
    }

    #[test]
    fn c4c4_later_transitions_and_terminal_info_do_not_renew_retirement() {
        let store = store_with_epochs();
        let old = ticket_audit_key(15, ID);
        let next = ticket_audit_key(16, ID);
        // Explicit earlier instant makes the non-renewal check independent of
        // scheduler timing and clock granularity.
        let first = Instant::now() - Duration::from_secs(1);
        store.get_mut(&old).unwrap().retire(first);
        retire_old_ticket_audit_records(&store, 16);
        assert!(store.get(&next).unwrap().retired_at.is_none());
        retire_old_ticket_audit_records(&store, 17);
        assert!(store.get(&next).unwrap().retired_at.is_some());
        assert!(ticket_info_metadata(&store, &info(15, 0), false).is_some());
        assert!(ticket_info_metadata(&store, &info(15, 1), true).is_some());
        assert_eq!(store.get(&old).unwrap().retired_at, Some(first));
    }
}

#[cfg(test)]
mod c4d4_ticket_info_worker_tests {
    use super::*;
    use crate::types::{ticket_audit_key, TicketAuditRecord};

    #[test]
    fn c4d4_drain_suppresses_req_but_preserves_all_info_subtypes() {
        let req = TealNetlinkMessage::Req(Box::new(TealReq::default()));
        assert!(suppress_drain_request(&req, true));
        assert!(!suppress_drain_request(&req, false));
        for info in [
            TealInfo::TicketConsumed(TicketInfo::default()),
            TealInfo::TicketExpired(TicketInfo::default()),
            TealInfo::EpochMismatch(Box::new(crate::netlink::EpochMismatchEvent {
                req: TealReq::default(), decision_epoch: 15, kernel_epoch: 16, event_time_ns: 1,
            })),
        ] {
            let msg = TealNetlinkMessage::Info(info);
            assert!(!suppress_drain_request(&msg, true));
            assert!(!suppress_drain_request(&msg, false));
        }
    }

    #[test]
    fn c4d4_wire_destination_preserves_partial_zero_identity() {
        let mut info = TicketInfo {
            epoch: 15, ticket_id: 42, event_time_ns: 123, uid: 1002,
            prog_dev: 10, prog_ino: 20, target_dev: 30, target_ino: 40,
            new_target_dev: 0, new_target_ino: 50, ..Default::default()
        };
        let event = ticket_event_log(&info);
        assert_eq!((event.prog_dev, event.prog_ino), (10, 20));
        assert_eq!((event.obj_dev, event.obj_ino), (30, 40));
        assert_eq!((event.new_obj_dev, event.new_obj_ino), (Some(0), Some(50)));
        info.new_target_dev = 60;
        info.new_target_ino = 0;
        let event = ticket_event_log(&info);
        assert_eq!((event.new_obj_dev, event.new_obj_ino), (Some(60), Some(0)));
        info.new_target_dev = 0;
        let event = ticket_event_log(&info);
        assert_eq!((event.new_obj_dev, event.new_obj_ino), (None, None));
    }

    #[test]
    fn c4d4_mismatched_metadata_is_not_used_or_observed() {
        let store = TicketAuditStore::new();
        let key = ticket_audit_key(15, "T-000000042");
        store.insert(key.clone(), TicketAuditRecord::new(TicketAuditMetadata {
            epoch: 16, ticket_id: "T-000000042".into(), ..Default::default()
        }));
        let info = TicketInfo { epoch: 15, ticket_id: 42, uses_left: 0, ..Default::default() };
        assert!(ticket_info_metadata(&store, &info, true).is_none());
        let record = store.get(&key).unwrap();
        assert!(record.retired_at.is_none());
        assert_eq!(record.dispatch, crate::types::TicketAuditDispatch::Queued);
    }
}

#[cfg(test)]
mod c5c3_response_audit_tests {
    use super::*;
    use crate::types::{CacheQueueOutcome, QueueAdmission, ResolvedDecisionKind, ResponseQueueOutcome};

    #[test]
    fn c6a3b2b_rim_publication_rejection_is_not_allow_or_policy_deny() {
        let (context, _) = crate::netlink::rim::test_rim_request(
            crate::netlink::rim::RimRole::Admin).into_parts();
        let req = Request::from_enforce_teal_req(context);
        let policy = ResolvedAuditPolicy::capture(9, None, chrono::Utc::now());
        let response = ResolvedResponse {
            policy_decision: ResolvedDecisionKind::Allow, approval_ticket_id: None,
            primary: ResponseQueueOutcome::DenyQueued, mpa_epoch_rejected: false,
            fallback_deny: None, cache: CacheQueueOutcome::NotRequested,
        };
        let (_, effect, kind) = prepare_resolved_audit(&req, &response, policy);
        assert_eq!(kind, LogType::ResponseError);
        assert_eq!(effect, Effect::Allow);
        assert!(response.authorization_rejected());
        assert!(!should_notify_resolved_deny(false, &response, true));
    }

    #[test]
    fn c5c3_classify_response_not_just_original_policy() {
        let req = Request::from_teal_req(TealReq {
            trans_id: 42, action: "WRITE".into(), ..Default::default()
        }, false);
        let at = chrono::DateTime::from_timestamp(1_765_000_000, 123).unwrap();
        let policy = ResolvedAuditPolicy::capture(37, None, at);
        for (decision, primary, rejected, fallback, expected, notify) in [
            (ResolvedDecisionKind::Allow, ResponseQueueOutcome::ApproveQueued, false, None,
                LogType::AccessAllowed, false),
            (ResolvedDecisionKind::NeedApproval, ResponseQueueOutcome::DenyQueued, false, None,
                LogType::AccessDenied, true),
            (ResolvedDecisionKind::Deny, ResponseQueueOutcome::DenyQueued, false, None,
                LogType::AccessDenied, true),
            (ResolvedDecisionKind::NoRuleMatched, ResponseQueueOutcome::DenyQueued, false, None,
                LogType::AccessDenied, true),
            (ResolvedDecisionKind::Approved, ResponseQueueOutcome::ApproveQueued, false, None,
                LogType::AccessAllowed, false),
            (ResolvedDecisionKind::Approved, ResponseQueueOutcome::DenyQueued, true, None,
                LogType::MpaEpochRejected, false),
            (ResolvedDecisionKind::Allow, ResponseQueueOutcome::ApproveFailed, false,
                Some(QueueAdmission::Queued), LogType::ResponseError, false),
            (ResolvedDecisionKind::Deny, ResponseQueueOutcome::DenyFailed, false,
                Some(QueueAdmission::Failed), LogType::ResponseError, false),
            (ResolvedDecisionKind::Approved, ResponseQueueOutcome::DenyFailed, true,
                Some(QueueAdmission::Failed), LogType::ResponseError, false),
        ] {
            let response = ResolvedResponse {
                policy_decision: decision, approval_ticket_id: None, primary,
                mpa_epoch_rejected: rejected, fallback_deny: fallback,
                cache: CacheQueueOutcome::NotRequested,
            };
            let (pending, effect, kind) = prepare_resolved_audit(&req, &response, policy.clone());
            assert_eq!(kind, expected);
            assert_eq!(effect, decision.effect());
            assert_eq!(pending.policy_epoch, 37);
            assert_eq!(pending.timestamp, at);
            assert_eq!(should_notify_resolved_deny(false, &response, true), notify);
            assert!(!should_notify_resolved_deny(true, &response, true));
            assert!(!should_notify_resolved_deny(false, &response, false));
        }
    }
}

#[cfg(test)]
mod c5c5d3_tests {
    use super::*;
    use crate::notification::deny_event::DenySubmitError;
    use crate::types::{ApprovedTicket, CacheQueueOutcome, MgmtCtlKind, MgmtPendingCtl,
        PreApprovalDraft, ResolvedDecisionKind, ResponseQueueOutcome};

    fn request(is_audit: bool) -> Request {
        Request::from_teal_req(TealReq {
            trans_id: 42, uid: 1001, program: "/usr/bin/cat".into(),
            target: "/opt/teal-test/audit-test".into(), action: "READ".into(),
            ..Default::default()
        }, is_audit)
    }

    fn policy() -> ResolvedAuditPolicy {
        ResolvedAuditPolicy::capture(37, None,
            chrono::DateTime::from_timestamp(1_765_000_000, 123).unwrap())
    }

    fn resolved(is_audit: bool, primary: ResponseQueueOutcome) -> InternalEvent {
        InternalEvent::Resolved {
            req_line: String::new(),
            parsed_req: request(is_audit),
            response: ResolvedResponse {
                policy_decision: ResolvedDecisionKind::Deny,
                approval_ticket_id: None, primary, mpa_epoch_rejected: false,
                fallback_deny: None, cache: CacheQueueOutcome::NotRequested,
            },
            audit_policy: policy(), ticket_id: None,
        }
    }

    fn other_events() -> Vec<(InternalEvent, LogType)> {
        let draft = PreApprovalDraft {
            draft_id: "T-000000042".into(), epoch: 37, audit_id: "draft-audit".into(),
            rule_id: "test".into(), uid: 1001, origin_program_id: EntityId::default(),
            origin_script_id: None, origin_applet: None, object_id: EntityId::default(),
            new_object_id: None, op_mask: 1, mpa_state: Default::default(), ttl_sec: 120,
            max_uses: 1,
        };
        let ticket = ApprovedTicket {
            epoch: 37, uid: 1001, ticket_id: draft.draft_id.clone(), ..Default::default()
        };
        let entry = PendingEntry::from_resolved_audit(&request(false), policy(), Effect::Allow);
        let pending_ctl = MgmtPendingCtl {
            kind: MgmtCtlKind::Stop, initiator_uid: 1001, initiator_user: "tealadmin".into(),
            audit_id: "ctl-audit".into(), target_hash: "-".into(), epoch: 37,
            mpa_state: Default::default(), timeout_minutes: 30, shutdown_deadline: None,
        };
        vec![
            (InternalEvent::MpaApproved { draft: draft.clone(), ticket }, LogType::TicketIssued),
            (InternalEvent::EntryApproved { entry: entry.clone(), cacheable: false,
                ticket_id: "0".into() }, LogType::InteractiveDecision),
            (InternalEvent::DraftDenied { draft, denier_uid: 1000 }, LogType::InteractiveDecision),
            (InternalEvent::EntryDenied { entry, denier_uid: 1000 }, LogType::InteractiveDecision),
            (InternalEvent::CtlApproved { pending_ctl: pending_ctl.clone() }, LogType::InteractiveDecision),
            (InternalEvent::CtlDenied { pending_ctl, denier_uid: 1000 }, LogType::AccessDenied),
        ]
    }

    #[tokio::test]
    async fn c5c5d3_each_internal_handler_reports_actual_evidence_admission() {
        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        for (event, expected) in other_events() {
            let outcome = handle_internal_event_with(event, &manager, |_| panic!("unexpected notify")).await;
            assert_eq!(outcome, AuditOutcome::EvidenceQueued);
            let record = rx.try_recv().unwrap();
            assert_eq!(record.epoch, 37);
            assert_eq!(record.log_type, expected);
            assert!(rx.try_recv().is_err(), "duplicate evidence");
        }
        drop(rx);
        for (event, _) in other_events() {
            assert_eq!(handle_internal_event_with(event, &manager, |_| panic!("unexpected notify")).await,
                AuditOutcome::EvidenceFailed);
        }
    }

    #[tokio::test]
    async fn c5c5d3_resolved_notification_failure_retains_evidence_and_id() {
        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        let outcome = handle_internal_event_with(
            resolved(false, ResponseQueueOutcome::DenyQueued), &manager, |event| {
                let record = rx.try_recv().expect("evidence must be queued before notification");
                assert_eq!(record.id, event.audit_id);
                assert_eq!(record.epoch, event.policy_epoch);
                assert_eq!(record.ts.to_rfc3339(), event.timestamp);
                assert_eq!(record.log_type, LogType::AccessDenied);
                Err(DenySubmitError::Uninitialized)
            },
        ).await;
        assert_eq!(outcome, AuditOutcome::NotificationFailed);
        assert!(rx.try_recv().is_err());
        assert_eq!(handle_internal_event_with(resolved(false, ResponseQueueOutcome::DenyQueued),
            &manager, |_| Ok(())).await, AuditOutcome::NotificationSubmitted);
        assert_eq!(rx.try_recv().unwrap().log_type, LogType::AccessDenied);
        drop(rx);
        assert_eq!(handle_internal_event_with(resolved(false, ResponseQueueOutcome::DenyQueued),
            &manager, |_| panic!("no notification without evidence")).await, AuditOutcome::EvidenceFailed);
    }

    #[tokio::test]
    async fn c5c5d3_response_anomaly_and_audit_mode_are_not_notification_failures() {
        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        for (audit, response, expected) in [
            (false, ResponseQueueOutcome::DenyFailed, LogType::ResponseError),
            (true, ResponseQueueOutcome::DenyQueued, LogType::AccessDenied),
        ] {
            let outcome = handle_internal_event_with(resolved(audit, response), &manager,
                |_| panic!("not ordinary ENFORCE denial")).await;
            assert_eq!(outcome, AuditOutcome::EvidenceQueued);
            assert_eq!(rx.try_recv().unwrap().log_type, expected);
        }
    }

    #[tokio::test]
    async fn c5c5d3_metadata_missing_info_is_success_only_when_queued() {
        let store = TicketAuditStore::new();
        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        let info = || TicketInfo {
            ticket_id: 42, epoch: 37, event_time_ns: 1_765_000_000_123_456_789,
            uid: 1001, uses_left: 1, prog_dev: 2, prog_ino: 3,
            target_dev: 4, target_ino: 5, ..Default::default()
        };
        handle_ticket_info_with(info(), false, &store, Ok(&manager), None).await.unwrap();
        let record = rx.try_recv().unwrap();
        assert_eq!(record.epoch, 37);
        assert_eq!(record.log_type, LogType::TicketConsumed);
        let value = serde_json::to_value(record).unwrap();
        assert_eq!(value["ticket_context"]["correlation_status"], "metadata_missing");
        assert_eq!(value["syscall_context"]["object"]["inode"], 5);
        drop(rx);
        assert!(handle_ticket_info_with(info(), true, &store, Ok(&manager), None).await.is_err());
    }

    #[tokio::test]
    async fn c5c5d3_audit_req_evidence_preserves_decision_even_without_cache() {
        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        let req = request(true);
        let outcome = process_audit_log(&req, policy(), Effect::Deny, "0".into(),
            false, Ok(&manager)).await;
        assert_eq!(outcome, AuditOutcome::EvidenceQueued);
        let record = rx.try_recv().unwrap();
        assert_eq!(record.log_type, LogType::AccessAllowed);
        assert_eq!(record.epoch, 37);
        let value = serde_json::to_value(record).unwrap();
        assert_eq!(value["policy_eval"]["decision"], "deny");
        assert!(value["policy_eval"].get("issued_ticket").is_none());
        drop(rx);
        assert_eq!(process_audit_log(&req, policy(), Effect::Deny, "0".into(),
            false, Ok(&manager)).await, AuditOutcome::EvidenceFailed);
    }

    #[tokio::test]
    async fn c5c5d3_required_evidence_backpressure_waits_for_admission() {
        let (manager, mut rx) = EvidenceManager::isolated_test_manager(1);
        let event = other_events().remove(0).0;
        assert_eq!(handle_internal_event_with(event.clone(), &manager, |_| panic!()).await,
            AuditOutcome::EvidenceQueued);
        let pending = handle_internal_event_with(event, &manager, |_| panic!());
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => panic!("completed before capacity became available"),
            _ = tokio::task::yield_now() => {}
        }
        assert_eq!(rx.try_recv().unwrap().log_type, LogType::TicketIssued);
        assert_eq!(pending.await, AuditOutcome::EvidenceQueued);
        assert_eq!(rx.try_recv().unwrap().log_type, LogType::TicketIssued);
        assert!(rx.try_recv().is_err());
    }
}

// Isolated lab-only handlers: exercise the actual evidence constructors and
// queue admission without loading global policy, granting access or sending
// tickets/notifications. No records leave the fixture's in-memory queue.
#[cfg(test)]
pub(crate) mod shutdown_test_support {
    use super::*;
    use crate::types::{CacheQueueOutcome, ResolvedDecisionKind, ResponseQueueOutcome};

    pub(crate) async fn observe_req(req: TealReq, manager: &EvidenceManager) -> AuditOutcome {
        let Some(epoch) = req.request_epoch.filter(|&epoch| epoch != 0) else {
            return AuditOutcome::UnexpectedMessage;
        };
        let req = Request::from_audit_teal_req(req);
        process_audit_log(&req, ResolvedAuditPolicy::capture(epoch, None, chrono::Utc::now()),
            Effect::AuditOnly, "0".into(), false, Ok(manager)).await
    }

    pub(crate) async fn observe_info(msg: TealNetlinkMessage, store: &TicketAuditStore,
        manager: &EvidenceManager, correlation: Option<InfoAuditCorrelation>) -> AuditOutcome {
        let (info, expired) = match msg {
            TealNetlinkMessage::Info(TealInfo::TicketConsumed(info)) => (info, false),
            TealNetlinkMessage::Info(TealInfo::TicketExpired(info)) => (info, true),
            TealNetlinkMessage::Info(TealInfo::RimFinal(event)) => {
                assert!(correlation.is_none());
                return evidence_outcome(handle_rim_final_with(*event, Ok(manager)).await,
                    "Fixture RIM_FINAL evidence handoff failed");
            }
            // An epoch-mismatch rejection is unexpected in this AUDIT-only
            // fixture. Do not silently drop it as a successful observation.
            _ => return AuditOutcome::UnexpectedMessage,
        };
        evidence_outcome(handle_ticket_info_with(info, expired, store, Ok(manager), correlation).await,
            "Fixture INFO evidence handoff failed")
    }

    pub(crate) fn resolved(id: u64, epoch: u32) -> InternalEvent {
        InternalEvent::Resolved {
            req_line: String::new(),
            parsed_req: Request::from_teal_req(TealReq {
                trans_id: id, request_epoch: Some(epoch), uid: 1001,
                action: "READ".into(), program: "/usr/bin/cat".into(),
                target: "/opt/teal-test/c5c5d4-fixture".into(), ..Default::default()
            }, false),
            response: ResolvedResponse {
                policy_decision: ResolvedDecisionKind::Allow,
                approval_ticket_id: None, primary: ResponseQueueOutcome::ApproveQueued,
                mpa_epoch_rejected: false, fallback_deny: None, cache: CacheQueueOutcome::NotRequested,
            },
            audit_policy: ResolvedAuditPolicy::capture(epoch, None,
                chrono::DateTime::from_timestamp(1_765_000_000, 123).unwrap()),
            ticket_id: None,
        }
    }

    pub(crate) async fn observe_internal_with_submit(
        event: InternalEvent,
        manager: &EvidenceManager,
        submit: impl for<'a> FnOnce(crate::notification::deny_event::ConfirmedDenyEvent<'a>)
            -> std::result::Result<(), crate::notification::deny_event::DenySubmitError>,
    ) -> AuditOutcome {
        handle_internal_event_with(event, manager, submit).await
    }

    pub(crate) async fn observe_internal(event: InternalEvent, manager: &EvidenceManager)
        -> AuditOutcome {
        handle_internal_event_with(event, manager, |_| panic!("fixture must not notify")).await
    }
}

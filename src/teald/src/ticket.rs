// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
//! TEAL Admin/MPA/Ticket 発行（そのまま貼れる最小実装）
//!
//! 前提：
//! - Admin/Approver → teald は Unix Domain Socket（tokio::net::UnixStream）
//! - peercred(uid) で approver を確定（コマンド内の approver 自己申告は使わない）
//! - `TICKET <policy_rule_id>` を受けたら、teald が Dev+Inode を確定して Draft を作る
//! - APPROVE/DENY で MPA を集約し、成立したら `/dev/teal` に `TICKET_ADD ...\n` を書く
//! - Fast Path の照合キーは Dev+Inode のみ（Hash は使わない）
//!
//! 依存：tokio（fs, io, net, sync）, std
//!   Cargo.toml 例：
//!   tokio = { version = "1", features = ["full"] }

use anyhow::Result;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use uuid::Uuid;

use teal_policy_engine::ir::{ActionMatcher, CompiledRule, PathMatcher};
use teal_policy_engine::raw::{TEAL_TICKET_FLG_NAMELESS_IPC, TEAL_TICKET_FLG_PARENT_MATCH, TEAL_TICKET_FLG_SILENT_IO};
use teal_policy_engine::types::Action;
use teal_policy_engine::types::RuleType;
use teal_policy_engine::util::ktime_prefix;

use crate::bundle::policy_snapshot;
use crate::netlink::NlWriter;
use crate::types::next_audit_ticket_id;
use crate::types::TicketPayload;
use crate::types::{EntityId, MpaState, PendingEntry, PreApprovalDraft, TicketAuditMetadata};

// Internal wire capability, not a configurable ticket_profile flag.
// The kernel accepts this only for an AF_UNIX abstract-address cache.
pub(crate) const TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT: u32 = 1 << 7;
pub(crate) const CONNECT_MASK: u32 = Action::NetConnect.to_mask();

/// CONNECT has no destination identity in the existing dev/inode wire format.
/// Only object-independent SubjectOnly ALLOW with an explicit high-volume
/// anonymous IPC privilege may seed an abstract IPC cache, and only from
/// a CONNECT observation with no pathname. The
/// kernel independently checks the actual address family and address bytes.
/// Non-CONNECT operations must never seed a CONNECT cache via a mixed mask.
pub(crate) fn cache_op_mask(rule: &CompiledRule, action: u32, target: &str) -> u32 {
    let mask = rule.action_match.to_u32();
    if action == CONNECT_MASK {
        if rule.rule_type == RuleType::SubjectOnly
            && rule.object.is_none()
            && rule.effect.as_str() == "allow"
            && rule.ticket_profile.flags & (TEAL_TICKET_FLG_NAMELESS_IPC | TEAL_TICKET_FLG_SILENT_IO) != 0
            && rule.subject.origin_script.is_none()
            && rule.subject.origin_applet.is_none()
            && rule.subject.login_context.is_none()
            && rule.time_constraints.is_empty()
            && target == "-"
        {
            mask & CONNECT_MASK
        } else {
            0
        }
    } else {
        mask & !CONNECT_MASK
    }
}

pub(crate) fn cache_wire_flags(flags: u32, op: u32) -> u32 {
    let flags = flags & !TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT;
    if op == CONNECT_MASK {
        flags | TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT
    } else {
        flags
    }
}

// ==================================
//  Ticketable 判定と Draft 生成
// ==================================

pub fn is_ticketable(rule: &CompiledRule) -> Result<(), String> {
    // 1. カーネルチケットは許可専用。deny / audit_only 等は登録不可。
    match rule.effect.as_str() {
        "allow" | "need_approval" => {}
        effect => {
            return Err(format!(
                "TICKET is not supported for effect '{}' (requires allow or need_approval)",
                effect
            ));
        }
    }

    // 2. 事前チケット発行が明示的に許可されていること
    // ttl_sec はデフォルト値が非ゼロでも、enabled=false なら発行禁止。
    if !rule.pre_approval.enabled {
        return Err("pre_approval.enabled=true is required for TICKET".to_string());
    }

    // 3. TTLチェック
    if rule.pre_approval.ttl_sec == 0 {
        return Err("ttl_sec > 0 is required for TICKET".to_string());
    }

    // 4. object path 必須（Exact相当）
    // 名無しルール (SubjectOnly または allow_nameless_ipc) の場合はチェックをスキップ
    if rule.rule_type != RuleType::SubjectOnly {
        // Standardルールの場合: object が存在し、かつ path が Exact であることを要求
        let is_obj_exact = rule
            .object
            .as_ref()
            .and_then(|obj| obj.path.as_ref())
            .is_some_and(|path| path.is_exact());

        if !is_obj_exact {
            return Err("object.path (exact) is required for standard TICKET".to_string());
        }
    }

    // 5. action(op) 単一必須
    match &rule.action_match {
        ActionMatcher::OneOf(s) if s.len() == 1 => Ok(()),
        ActionMatcher::Any => Err("ActionMatcher::Any is too broad for TICKET".to_string()),
        _ => Err("single action op is required for TICKET".to_string()),
    }?;

    // 6. origin_program は必須かつ Exact であること
    let is_origin_exact = rule
        .subject
        .origin_program
        .as_ref()
        .is_some_and(|p| p.is_exact());
    if !is_origin_exact {
        return Err("subject.origin_program (exact) is required for TICKET".to_string());
    }

    // 7. スクリプト指定がある場合も Exact が必要
    if let Some(script) = &rule.subject.origin_script {
        if !script.is_exact() {
            return Err("subject.origin_script (exact) is required if specified".to_string());
        }
    }

    Ok(())
}

/// rule_id を起点に Draft を作る。inodeの事前取得は行わない (Lazy Binding)
pub async fn draft_from_rule(
    rule: &CompiledRule,
    uid: u32,
    epoch: u32,
) -> Result<PreApprovalDraft> {
    let op_mask = rule.action_match.to_u32();

    let origin_program_id = EntityId::new((0, 0));
    let object_id = EntityId::new((0, 0));

    let origin_script_id = if rule.subject.origin_script.is_some() {
        Some(EntityId::new((0, 0)))
    } else {
        None
    };

    let draft_id = next_audit_ticket_id();

    Ok(PreApprovalDraft {
        draft_id,
        epoch,
        audit_id: Uuid::new_v4().to_string(),
        rule_id: rule.id.clone(),

        uid,
        origin_program_id,
        origin_script_id,
        origin_applet: rule.subject.origin_applet.clone(),

        object_id,
        new_object_id: None,
        op_mask,

        mpa_state: MpaState {
            threshold: rule.threshold(),
            required_roles: rule.approver_roles(),
            approvals: HashMap::new(),
            aggregated_signature: None,
        },

        ttl_sec: rule.pre_approval.ttl_sec,
        max_uses: rule.max_uses,
    })
}

/// Capture correlation metadata for a cache prepared from an approved REQ.
pub fn audit_metadata_from_entry(rule: &CompiledRule, entry: &PendingEntry) -> TicketAuditMetadata {
    let new_object_id =
        if let (Some(dev), Some(ino)) = (entry.object.new_device_id, entry.object.new_inode) {
            Some(EntityId::new((dev, ino)))
        } else {
            None
        };

    TicketAuditMetadata {
        ticket_id: next_audit_ticket_id(),
        epoch: entry.policy_epoch,
        rule_id: rule.id.clone(),
        origin_program: entry.subject.program_path.clone(),
        origin_program_sha256: entry.subject.program_hash.clone(),
        origin_script: entry.subject.script_path.clone(),
        object: entry.object.path.clone(),
        new_object: entry.object.new_path.clone(),
        uid: entry.subject.uid,
        origin_applet: entry.subject.applet_name.clone(),
        new_object_id,
        op_mask: rule.action_match.to_u32(),
    }
}

fn to_kernel_dev(u_dev: u64) -> u32 {
    // glibc / Linux の major, minor 抽出マクロ相当
    let major = ((u_dev >> 8) & 0xfff) as u32;
    let minor = ((u_dev & 0xff) | ((u_dev >> 12) & 0xfff00)) as u32;

    // カーネルの MKDEV(major, minor) = (major << 20) | minor
    (major << 20) | minor
}

/// 起動時およびポリシー更新時に、silent_io な prefix ディレクトリの包括チケットを一括投入する
pub async fn preload_silent_directory_tickets(nl_tx: &NlWriter) -> Result<()> {
    let snapshot = policy_snapshot();

    let compiled = &snapshot.bundle;
    let current_epoch = snapshot.epoch;
    let mut loaded_count = 0;

    for rule in &compiled.policy.rules {
        // 1. allow ルールかつ silent_io: true であること
        if rule.effect.as_str() != "allow" || !rule.ticket_profile.is_silent_io() {
            continue;
        }

        // 2. 対象アクションにファイル操作が含まれていること
        let op_mask = rule.action_match.to_u32() & !CONNECT_MASK;
        if (op_mask & Action::file_ops_mask()) == 0 {
            continue;
        }

        // 3. object.path が存在し、Prefix バリアントであること
        let Some(ref obj) = rule.object else {
            continue;
        };
        let Some(PathMatcher::Prefix(ref prefix_path)) = obj.path else {
            continue;
        };

        // 4. ディレクトリが存在し、ディレクトリであることを確認して Dev/Inode を取得
        let Ok(meta) = fs::metadata(prefix_path) else {
            continue;
        };

        if !meta.is_dir() {
            continue;
        }

        // ユーザー空間の dev をカーネル内部の dev_t に変換
        let target_dev = to_kernel_dev(meta.dev());
        let target_ino = meta.ino();

        // 5. Subject（実行元）の Dev/Inode を取得
        let (prog_dev, prog_ino) = if rule.rule_type == RuleType::SubjectOnly {
            (0, 0)
        } else if let Some(ref prog_matcher) = rule.subject.origin_program {
            let prog_path = match prog_matcher {
                PathMatcher::Exact(p) | PathMatcher::Prefix(p) => Some(p.as_path()),
                PathMatcher::Glob { .. } => None,
            };

            if let Some(path) = prog_path {
                if let Ok(pmeta) = fs::metadata(path) {
                    // プログラム側の dev も同様に変換
                    (to_kernel_dev(pmeta.dev()), pmeta.ino())
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };

        // 6. 包括チケットの組み立て (無制限・サイレント・包括フラグ付き)
        let payload = TicketPayload {
            ticket_id: "T-000000000".to_string(), // ID: 0 (Fast Path 恒久許可)
            // ★ 特定 UID の指定がなければワイルドカード (u32::MAX) をセット
            uid: rule.subject.uid.unwrap_or(u32::MAX),
            op: op_mask,
            prog_dev: prog_dev.into(),
            prog_ino,
            script_dev: 0,
            script_ino: 0,
            applet_hash: 0,
            target_dev: target_dev.into(),
            target_ino,
            new_target_dev: 0,
            new_target_ino: 0,
            expires_in_sec: u64::MAX, // 無期限
            flags: TEAL_TICKET_FLG_PARENT_MATCH | TEAL_TICKET_FLG_SILENT_IO,
            uses_left: u32::MAX,
            epoch: current_epoch,
            audit_flags: 1, // Silent
        };

        if let Err(e) = nl_tx.send_id0_ticket_add(payload).await {
            eprintln!(
                "{}[WARN] Failed to preload directory ticket for {}: {}",
                ktime_prefix(),
                prefix_path.display(),
                e
            );
        } else {
            loaded_count += 1;
            eprintln!(
                "{}[INFO] teald: Preloaded parent wildcard ticket: rule='{}', path='{}' (dev={}, ino={})",
                ktime_prefix(), rule.id, prefix_path.display(), target_dev, target_ino
            );
        }
    }

    eprintln!(
        "{}[INFO] teald: Successfully preloaded {} silent directory tickets into Kernel.",
        ktime_prefix(),
        loaded_count
    );

    Ok(())
}

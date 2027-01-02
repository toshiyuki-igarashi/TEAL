// SPDX-License-Identifier: MIT
/*
 * TEAL logview (teal-logview)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

mod ai;

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Seek, SeekFrom};
use std::path::Path;
use std::path::PathBuf;
use std::thread;
use std::time::Duration; // sleep のために追加 // sleep のために追加

use anyhow::{Context, Result}; // エラーハンドリング用
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand, ValueEnum};

use teal_policy_engine::raw::{
    RawAction, RawLoginContext, RawObject, RawPolicyV14, RawPreApproval, RawPreApprovalDefaults,
    RawRule, RawSubject, RawTicketProfile,
};
use teal_policy_engine::types::{Action, AuditLevel, Effect, RuleType, SystemType};
use teald::evidence::schema::{AuditLogEntry, AuthInfo, LogType, TicketCorrelationStatus};

/// ユーザー入力を相対時間 ("15m", "2h") または 絶対時間 (RFC3339) として解釈するパーサー
fn parse_time(s: &str) -> std::result::Result<DateTime<Utc>, String> {
    // 1. まず相対時間 (例: "15m", "2h") としてパースを試みる
    if let Ok(duration) = humantime::parse_duration(s) {
        // 現在時刻から指定された期間を引く
        let chrono_duration = chrono::Duration::from_std(duration)
            .map_err(|e| format!("Duration conversion error: {}", e))?;
        return Ok(Utc::now() - chrono_duration);
    }

    // 2. 次に絶対時間 (例: "2024-03-17T10:00:00Z") としてパースを試みる
    if let Ok(sys_time) = humantime::parse_rfc3339_weak(s) {
        return Ok(DateTime::<Utc>::from(sys_time));
    }

    Err(format!(
        "Invalid time format: '{}'. Use relative (e.g., '15m') or absolute time.",
        s
    ))
}

/// ログファイルの初期化とリーダの作成
pub struct LogReader {
    reader: BufReader<File>,
}

impl LogReader {
    /// 指定されたパスから JSONL ファイルをオープンし、リーダを初期化する
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self> {
        // 1. 指定された JSONL ファイルをオープンする
        // 非破壊読み取り（読み取り専用）を徹底
        let file = File::open(&path)
            .with_context(|| format!("Failed to open log file: {:?}", path.as_ref()))?;

        // 2. 行単位のバッファ付きリーダを作成する
        // これにより、数GBのログでも1行ずつメモリに読み込む「ストリーム処理」が可能になる
        Ok(Self {
            reader: BufReader::new(file),
        })
    }

    /// 行単位でイテレートし、各行を処理する (Phase 1 の基盤)
    pub fn read_lines(self) -> io::Lines<BufReader<File>> {
        self.reader.lines()
    }
}

/// チケットインデックスの定義
/// 同一OS稼働期間内でEpochとIDをキーに発行時のコンテキストを保持する。
type TicketIndex = HashMap<(u32, String), TicketMetadata>;

#[derive(Debug, Clone)]
pub struct TicketMetadata {
    pub original_path: String,    // syscall_context.object.path から取得
    pub new_path: Option<String>, // RENAME時の移動先パスをキャッシュ
}

/// 表示詳細レベルの定義
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Debug)]
pub enum OutputMode {
    /// 必要最小限の情報のみを表示
    /// (Time, User, Action, Target, Result)
    ///
    Brief,

    /// 開発者向けの情報を追加表示
    /// (Brief + RuleID, TicketID, Epoch, Applet)
    ///
    Debug,

    /// 調査用の全情報を展開して表示
    /// (Debug + Args, Hash, LSM Label, SSH Context)
    ///
    Trace,
}

pub fn process_log_line(line: &str, index: &mut TicketIndex) -> anyhow::Result<AuditLogEntry> {
    // 1. デシリアライズ
    let entry: AuditLogEntry = serde_json::from_str(line)?;

    // 2. インデックスの更新（内部状態の変更のみに専念）
    match entry.log_type {
        LogType::InteractiveDecision | LogType::AccessAllowed | LogType::TicketIssued => {
            if let AuthInfo::SlowPath {
                ref policy_eval, ..
            } = entry.auth_info
            {
                if let Some(ref ticket_info) = policy_eval.issued_ticket {
                    let meta = TicketMetadata {
                        original_path: entry.syscall_context.object.path.clone(),
                        new_path: entry.syscall_context.object.new_path.clone(),
                    };
                    index.insert((entry.epoch, ticket_info.ticket_id.clone()), meta);
                }
            }
        }
        LogType::TicketExpired => {
            if let AuthInfo::FastPath { ref ticket_context } = entry.auth_info {
                index.remove(&(entry.epoch, ticket_context.ticket_id.clone())); // メモリ解放
            }
        }
        _ => {}
    }

    // 3. パースしたデータを呼び出し元に返す
    Ok(entry)
}

fn header_output(mode: OutputMode) {
    match mode {
        OutputMode::Brief => {
            println!("TIME,USER,ACTION,TARGET,NEW_TARGET,RESULT,RULE_ID");
        }
        OutputMode::Debug => {
            println!("TIME,LOG_TYPE,USER,ACTION,TARGET,NEW_TARGET,ARGS,RESULT,RULE_ID,TICKET,EPOCH,PROG,SCRIPT,APPLET,TTY");
        }
        OutputMode::Trace => {
            eprintln!("[TODO] Trace mode will be implemented soon.");
        }
    }
}

fn format_output(entry: &AuditLogEntry, index: &TicketIndex, mode: OutputMode) {
    // View keeps a matched pathless CONNECT distinct from missing metadata.
    let (target_path, new_target_opt) = resolve_view_target_path(entry, index);

    // NEW_TARGET が無い場合(None)は "-" を出力する
    let new_target_str = new_target_opt.unwrap_or_else(|| "-".to_string());

    // --- TTY判定と色付け ---
    let raw_result = if let AuthInfo::KernelRejection { kernel_rejection } = &entry.auth_info {
        format!("DENY ({} {}->{}, trans_id={})", kernel_rejection.reason,
            kernel_rejection.decision_epoch, kernel_rejection.kernel_epoch,
            entry.transaction_id.map(|v| v.to_string()).unwrap_or_else(|| "unknown".to_string()))
    } else if let AuthInfo::RimFinal { rim } = &entry.auth_info {
        format!("{} (stage={:?} reason={:?} origin={:?} requested={:?} peer={:?} event_id={} terminal_epoch={} req_epoch={:?} req_id={:?} req_generation={:?} registration={:?} path_source={:?})",
            extract_result(entry), rim.event.stage, rim.event.reason, rim.event.origin,
            rim.event.requested_role, rim.event.peer_role, rim.event.event_id,
            rim.event.terminal.epoch, rim.event.request.map(|stamp| stamp.epoch),
            rim.event.request.map(|stamp| stamp.trans_id),
            rim.event.request.map(|stamp| stamp.generation), rim.registration,
            rim.canonical_path_source)
    } else {
        extract_result(entry)
    };

    let is_tty = std::io::stdout().is_terminal();

    let display_result = if is_tty {
        match raw_result.as_str() {
            "ALLOW" => "\x1b[32mALLOW\x1b[0m".to_string(), // 緑色
            "DENY" => "\x1b[31mDENY\x1b[0m".to_string(),   // 赤色
            "FAST PATH" => "\x1b[33mFAST PATH\x1b[0m".to_string(), // 黄色
            _ => raw_result,
        }
    } else {
        raw_result
    };

    match mode {
        OutputMode::Brief => {
            println!(
                "{},{},{},\"{}\",\"{}\",{},{}",
                entry.ts.to_rfc3339(),
                entry.syscall_context.user,
                entry.syscall_context.action.replace(",", " "),
                target_path,
                new_target_str,
                display_result,
                extract_rule_id(entry)
            );
        }
        OutputMode::Debug => {
            println!(
                "{},{},{},{},\"{}\",\"{}\",\"{}\",{},{},{},{},{},{},{},{}",
                entry.ts.to_rfc3339(),
                extract_log_type(entry),
                entry.syscall_context.user,
                entry.syscall_context.action.replace(",", " "),
                target_path,
                new_target_str,
                extract_args_short(entry).replace("\"", "\"\""), // CSVエスケープ処理
                display_result,
                extract_rule_id(entry),
                extract_ticket_id(entry),
                entry.epoch,
                extract_subject_path(entry),
                extract_script(entry),
                extract_applet(entry),
                extract_session_tty(entry)
            );
        }
        OutputMode::Trace => {}
    }
}

// ログタイプ（Enum）をCSV出力用の文字列（SCREAMING_SNAKE_CASE）に変換する
fn extract_log_type(entry: &AuditLogEntry) -> &'static str {
    match entry.log_type {
        LogType::InteractiveDecision => "INTERACTIVE_DECISION",
        LogType::AccessAllowed => "ACCESS_ALLOWED",
        LogType::AccessDenied => "ACCESS_DENIED",
        LogType::TicketIssued => "TICKET_ISSUED",
        LogType::TicketConsumed => "TICKET_CONSUMED",
        LogType::TicketExpired => "TICKET_EXPIRED",
        LogType::NotManaged => "NOT_MANAGED",
        LogType::EpochMismatch => "EPOCH_MISMATCH",
        LogType::ResponseError => "RESPONSE_ERROR",
        LogType::MpaEpochRejected => "MPA_EPOCH_REJECTED",
        LogType::RimFinal => "RIM_FINAL",
    }
}

fn extract_rule_id(entry: &AuditLogEntry) -> &str {
    // 抽出ロジックの例
    match &entry.auth_info {
        // 1. Slow Path (InteractiveDecision, AccessAllowed, AccessDenied)
        // AuthInfo::SlowPath バリアントから policy_eval を取り出し、その rule_id を参照する
        AuthInfo::SlowPath { policy_eval, .. } => &policy_eval.rule_id,

        // 2. Fast Path (TicketConsumed, TicketExpired)
        // 判定結果が存在しないため、ご要望に基づき "-" を返す
        AuthInfo::FastPath { .. } | AuthInfo::KernelRejection { .. } | AuthInfo::RimFinal { .. } => "-",
    }
}

/// An explicit metadata miss differs from an older log without this field.
fn ticket_metadata_missing(entry: &AuditLogEntry) -> bool {
    matches!(&entry.auth_info, AuthInfo::FastPath { ticket_context }
        if ticket_context.correlation_status == Some(TicketCorrelationStatus::MetadataMissing))
}

fn extract_result(entry: &AuditLogEntry) -> String {
    match entry.log_type {
        LogType::ResponseError => return "RESPONSE ERROR".to_string(),
        LogType::MpaEpochRejected => return "MPA EPOCH REJECTED".to_string(),
        _ => {}
    }
    match &entry.auth_info {
        // Fast Path の場合: チケットを使用して実行された＝自動的に許可(キャッシュヒット)
        AuthInfo::FastPath { .. } if ticket_metadata_missing(entry) => {
            "FAST PATH (METADATA MISSING)".to_string()
        }
        AuthInfo::FastPath { .. } => "FAST PATH".to_string(),
        AuthInfo::KernelRejection { .. } => "DENY".to_string(),
        AuthInfo::RimFinal { rim } => {
            use teald::netlink::rim_final::Outcome;
            match rim.event.outcome {
                Outcome::Deny => "DENY",
                Outcome::Allow => "RIM GATE ALLOW",
                Outcome::BypassAudit => "RIM BYPASS AUDIT",
                Outcome::BypassDisabled => "RIM BYPASS DISABLED",
                Outcome::NotReached => "RIM NOT REACHED",
            }.to_string()
        }
        // Slow Path の場合: ポリシーエンジンによる判定結果（Effect::Allow または Deny）を返す
        AuthInfo::SlowPath { policy_eval, .. } => {
            // ※ decision (Effect enum) が Display や Debug を実装している前提です
            // 例: Effect::Allow なら "ALLOW", Effect::Deny なら "DENY" に変換
            format!("{:?}", policy_eval.decision).to_uppercase()
        }
    }
}

fn extract_ticket_id(entry: &AuditLogEntry) -> String {
    match &entry.auth_info {
        // FastPathの場合: 消費したチケットIDを返す
        AuthInfo::FastPath { ticket_context } => ticket_context.ticket_id.clone(),
        AuthInfo::KernelRejection { .. } | AuthInfo::RimFinal { .. } => "-".to_string(),
        // SlowPathの場合: チケットが発行されていればそのIDを、なければ "-" を返す
        AuthInfo::SlowPath { policy_eval, .. } => {
            if let Some(issued) = &policy_eval.issued_ticket {
                issued.ticket_id.clone()
            } else if let Some(id) = policy_eval.response.as_ref()
                .and_then(|response| response.approval_ticket_id.as_ref())
            {
                // MPA correlation only; do not add an unissued cache to the index.
                id.clone()
            } else {
                "-".to_string()
            }
        }
    }
}

// 実行プログラム名の抽出
fn extract_subject_path(entry: &AuditLogEntry) -> &str {
    &entry.syscall_context.subject.path
}

// スクリプト名の抽出 (存在しない場合は "-")
fn extract_script(entry: &AuditLogEntry) -> &str {
    entry
        .syscall_context
        .subject
        .script_path
        .as_deref()
        .unwrap_or("-")
}

// アプレット名の抽出 (存在しない場合は "-")
fn extract_applet(entry: &AuditLogEntry) -> &str {
    entry
        .syscall_context
        .subject
        .applet
        .as_deref()
        .unwrap_or("-")
}

// セッションのtty名の抽出 (存在しない場合は "-")
fn extract_session_tty(entry: &AuditLogEntry) -> &str {
    entry
        .syscall_context
        .subject
        .session_tty
        .as_deref()
        .unwrap_or("-")
}

// Argsの抽出（短縮版）
fn extract_args_short(entry: &AuditLogEntry) -> String {
    if let Some(args) = &entry.syscall_context.subject.args {
        // 例: 30文字で切り詰める
        if args.len() > 30 {
            format!("{}...", &args[..27])
        } else {
            args.clone()
        }
    } else {
        "-".to_string()
    }
}

/// プロファイリングにおける集計用の複合キー
#[derive(Hash, Eq, PartialEq, Clone, Debug)]
pub struct ProfileKey {
    pub user: String,
    pub subject_program: String, // 実行元バイナリパス
    pub origin_applet: String,
    pub object_path: String,      // 対象パス (またはプレフィックス)
    pub new_path: Option<String>, // RENAME の宛先も集計のキー（ハッシュ計算の対象）に含める
    pub action: String,           // 操作 (Ops)
    pub login_context: Option<RawLoginContext>,
}

/// プロファイリングターゲット
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Debug)]
pub enum ProfileTarget {
    AllowDraft,
    AntiStorm,
}

/// "READ, WRITE" のようなカンマ区切り文字列を Vec<Action> に展開する
fn parse_ops(action_str: &str) -> Vec<Action> {
    action_str
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter_map(|s| Action::parse(s).ok()) // パース成功したものだけを残す
        .collect()
}

/// ルール集約のキーとなる条件
#[derive(Hash, Eq, PartialEq, Clone)]
struct MergeKey {
    effect: String,
    audit_level: Option<String>,
}

/// 実質的なパスの長さを計算するヘルパー（prefix: や glob: を除外）
fn effective_path_len(path: &str) -> usize {
    path.trim_start_matches("prefix:")
        .trim_start_matches("glob:")
        .len()
}

/// パスまたはプログラム名の包含関係を評価するヘルパー
fn json_path_contains(kept: &str, target: &str) -> bool {
    if kept == target {
        return true; // 完全一致
    }

    if kept.starts_with("prefix:") {
        let base_prefix = kept.trim_start_matches("prefix:");
        let target_clean = target
            .trim_start_matches("prefix:")
            .trim_start_matches("glob:");

        // そもそも文字列のプレフィックスすら一致しない場合は除外
        if !target_clean.starts_with(base_prefix) {
            return false;
        }

        // 1. base_prefix が末尾に '/' を持っている場合 (例: "/usr/lib/")
        // 2. 長さが完全一致する場合 (例: "/usr/lib" と "/usr/lib")
        if base_prefix.ends_with('/') || target_clean.len() == base_prefix.len() {
            return true;
        }

        // 3. base_prefix の直後の文字が '/' であるかチェック (例: "/usr/lib" に対する "/usr/lib/ext")
        return target_clean[base_prefix.len()..].starts_with('/');
    }

    false
}

/// 包含関係にある冗長なルールをクリーンアップし、ポリシーを最小化する
pub fn optimize_rules(rules: Vec<RawRule>, annotate_reason: bool) -> Vec<RawRule> {
    // 1. Grouping
    let groups = group_rules_by_effect_and_audit(rules); // mutは不要になります

    let mut optimized_rules = Vec::new();

    // 2 & 3. 包含チェックと最適化
    // into_values() で HashMap を消費し、所有権のある Vec<RawRule> を直接取り出す
    for mut group_rules in groups.into_values() {
        // メモリコピーせず、その場で直接ソートする
        sort_rules_for_optimization(&mut group_rules);

        // 所有権ごとフィルタ関数に渡す
        optimized_rules.extend(filter_shadowed_rules(group_rules, annotate_reason));
    }

    // 4. IDのユニーク化
    ensure_unique_rule_ids(&mut optimized_rules);

    // 5. 最終ソート
    sort_rules_for_display(&mut optimized_rules);

    optimized_rules
}

fn group_rules_by_effect_and_audit(rules: Vec<RawRule>) -> HashMap<MergeKey, Vec<RawRule>> {
    let mut groups = HashMap::new();
    for rule in rules {
        let key = MergeKey {
            effect: rule.effect.as_str().to_string(),
            audit_level: Some(rule.audit_level.as_str().to_string()),
        };
        groups.entry(key).or_insert_with(Vec::new).push(rule);
    }
    groups
}

fn sort_rules_for_optimization(group_rules: &mut [RawRule]) {
    // バケツの中で「最も適用範囲が広くて強いルール」が必ず先頭に来るように多段ソート
    group_rules.sort_by(|a, b| {
        let path_a_len = a
            .object
            .as_ref()
            .map(|o| effective_path_len(&o.path))
            .unwrap_or(0);
        let path_b_len = b
            .object
            .as_ref()
            .map(|o| effective_path_len(&o.path))
            .unwrap_or(0);

        let npath_a_len = a
            .object
            .as_ref()
            .and_then(|o| o.new_path.as_deref())
            .map(effective_path_len)
            .unwrap_or(0);
        let npath_b_len = b
            .object
            .as_ref()
            .and_then(|o| o.new_path.as_deref())
            .map(effective_path_len)
            .unwrap_or(0);

        path_a_len
            .cmp(&path_b_len)
            .then_with(|| npath_a_len.cmp(&npath_b_len))
            .then_with(|| {
                let prog_a_len = a
                    .subject
                    .origin_program
                    .as_deref()
                    .map(effective_path_len)
                    .unwrap_or(0);
                let prog_b_len = b
                    .subject
                    .origin_program
                    .as_deref()
                    .map(effective_path_len)
                    .unwrap_or(0);
                prog_a_len.cmp(&prog_b_len)
            })
            .then_with(|| a.subject.origin_applet.cmp(&b.subject.origin_applet))
            .then_with(|| a.subject.user.cmp(&b.subject.user))
            .then_with(|| a.subject.login_context.cmp(&b.subject.login_context))
            .then_with(|| b.action.ops.len().cmp(&a.action.ops.len()))
    });
}

fn filter_shadowed_rules(sorted_rules: Vec<RawRule>, annotate_reason: bool) -> Vec<RawRule> {
    let mut kept_rules: Vec<RawRule> = Vec::new();

    for current_rule in sorted_rules {
        // 1対1の比較ロジック(is_shadowed)を渡し、一致する要素そのものを探す
        // find() は最初に見つかった &mut RawRule を Option で包んで返します（短絡評価されます）
        let shadowed_by = kept_rules
            .iter_mut()
            .find(|kept| is_shadowed(&current_rule, kept));

        if let Some(kept) = shadowed_by {
            // 条件を満たした（自分を包含してくれた）上位ルール(kept)が見つかった場合の処理
            if annotate_reason {
                // 上位ルール側の理由を書き換える
                kept.reason = Some(update_reason(kept.reason.take()));
            }
        } else {
            // 誰にも包含されなかった場合は、新しい判定基準（上位ルール候補）として追加
            kept_rules.push(current_rule);
        }
    }
    kept_rules
}

/// 保持されているルール (kept_rule) が、現在のルール (current_rule) を包含しているかを判定する
fn is_shadowed(current_rule: &RawRule, kept_rule: &RawRule) -> bool {
    // --- A. Subject (Program) の包含チェック ---
    let is_prog_shadowed = kept_rule.subject.origin_program.is_none()
        || kept_rule
            .subject
            .origin_program
            .as_deref()
            .unwrap_or("")
            .is_empty()
        || json_path_contains(
            kept_rule.subject.origin_program.as_deref().unwrap_or(""),
            current_rule.subject.origin_program.as_deref().unwrap_or(""),
        );

    // --- B. Subject (Applet) の包含チェック ---
    let is_applet_shadowed = kept_rule.subject.origin_applet.is_none()
        || kept_rule.subject.origin_applet == current_rule.subject.origin_applet;

    // --- C. Subject (User) の包含チェック ---
    let is_user_shadowed =
        kept_rule.subject.user.is_none() || kept_rule.subject.user == current_rule.subject.user;

    // --- D. Object (Path) の包含チェック ---
    let is_path_shadowed = match (&kept_rule.object, &current_rule.object) {
        (None, None) => true,
        (Some(kept_obj), Some(curr_obj)) => {
            // 1. 移動元(path) の包含チェック
            let path_match = json_path_contains(&kept_obj.path, &curr_obj.path);

            // 2. 移動先(new_path) の包含チェック
            let new_path_match = match (&kept_obj.new_path, &curr_obj.new_path) {
                // kept側に制限がない(None)なら包含成立
                (None, _) => true,
                // kept側に制限があるのに、curr側にないなら包含不可
                (Some(_), None) => false,
                // 両方ある場合はパス文字列の包含チェック
                (Some(kept_np), Some(curr_np)) => json_path_contains(kept_np, curr_np),
            };

            path_match && new_path_match
        }
        _ => false,
    };

    // --- E. Subject (LoginContext) の包含チェック ---
    let is_login_context_shadowed = match (
        &kept_rule.subject.login_context,
        &current_rule.subject.login_context,
    ) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(kept_ctx), Some(curr_ctx)) => {
            let ip_match = kept_ctx.source_ip.is_none() || kept_ctx.source_ip == curr_ctx.source_ip;
            let auth_match =
                kept_ctx.auth_method.is_none() || kept_ctx.auth_method == curr_ctx.auth_method;
            let tty_match = kept_ctx.require_interactive_tty.is_none()
                || kept_ctx.require_interactive_tty == curr_ctx.require_interactive_tty;
            let bind_match = kept_ctx.bind_registered_session.is_none()
                || kept_ctx.bind_registered_session == curr_ctx.bind_registered_session;

            ip_match && auth_match && tty_match && bind_match
        }
    };

    // --- F. Action (ops) の包含チェック ---
    let is_ops_shadowed = current_rule
        .action
        .ops
        .iter()
        .all(|op| kept_rule.action.ops.contains(op));

    // すべての条件を満たした場合のみ true を返す
    is_prog_shadowed
        && is_applet_shadowed
        && is_user_shadowed
        && is_login_context_shadowed
        && is_path_shadowed
        && is_ops_shadowed
}

fn update_reason(reason: Option<String>) -> String {
    match reason {
        Some(mut r) => {
            if !r.contains("Merged with narrower rules") {
                r.push_str(" (Merged with narrower rules)");
            }
            r
        }
        None => "Merged with narrower rules".to_string(),
    }
}

fn ensure_unique_rule_ids(rules: &mut [RawRule]) {
    let mut seen_ids = HashMap::new();
    for rule in rules {
        let count = seen_ids.entry(rule.id.clone()).or_insert(0);
        if *count > 0 {
            rule.id = format!("{}-{}", rule.id, count);
        }
        *count += 1;
    }
}

/// 管理者の視認性を高める最終5段階ソート
fn sort_rules_for_display(optimized_rules: &mut [RawRule]) {
    optimized_rules.sort_by(|a, b| {
        a.subject
            .origin_program
            .cmp(&b.subject.origin_program)
            .then_with(|| a.subject.origin_applet.cmp(&b.subject.origin_applet))
            .then_with(|| {
                let path_a = a.object.as_ref().map(|o| o.path.as_str()).unwrap_or("");
                let path_b = b.object.as_ref().map(|o| o.path.as_str()).unwrap_or("");
                path_a.cmp(path_b)
            })
            // new_path を加えたソート
            .then_with(|| {
                let npath_a = a
                    .object
                    .as_ref()
                    .and_then(|o| o.new_path.as_deref())
                    .unwrap_or("");
                let npath_b = b
                    .object
                    .as_ref()
                    .and_then(|o| o.new_path.as_deref())
                    .unwrap_or("");
                npath_a.cmp(npath_b)
            })
            .then_with(|| a.subject.user.cmp(&b.subject.user))
    });
}

type ProfileEvents = HashMap<ProfileKey, Vec<DateTime<Utc>>>;

/// 監査ログを読み込み、ProfileKey ごとにアクセス時刻を収集する
fn collect_profile_events(
    log_file: &Path,
    since: Option<DateTime<Utc>>,
    target: ProfileTarget,
    deny_only: bool,
    object_filter: Option<&str>,
) -> Result<ProfileEvents> {
    let log_reader = LogReader::new(log_file)?;
    let mut index = TicketIndex::new();

    // ProfileKey ごとにアクセス発生時刻を保存する
    let mut profile_events: ProfileEvents = HashMap::new();

    for line_result in log_reader.reader.lines() {
        let line = line_result.context("Error reading line from log file")?;

        if line.trim().is_empty() {
            continue;
        }

        let entry = match process_log_line(&line, &mut index) {
            Ok(e) => e,
            Err(_) => continue,
        };

        // 1. 時間フィルタ (--since)
        if let Some(since_time) = since {
            if entry.ts < since_time {
                continue;
            }
        }

        // 2. deny-only フィルタ (--deny-only)
        if deny_only && extract_result(&entry) != "DENY" {
            continue;
        }

        // Evidence without concrete issuance context cannot generate a policy
        // rule, including anti-storm rules.
        if ticket_metadata_missing(&entry)
            || matches!(entry.log_type, LogType::ResponseError | LogType::MpaEpochRejected | LogType::RimFinal)
            || matches!(&entry.auth_info, AuthInfo::RimFinal { .. })
        {
            continue;
        }

        // 3. ターゲット別フィルタ
        match target {
            ProfileTarget::AllowDraft => {
                // A stale authorization is not evidence for a new ALLOW rule.
                if entry.log_type == LogType::EpochMismatch {
                    continue;
                }
                let result = extract_result(&entry);
                let rule_id = extract_rule_id(&entry);

                if result != "DENY" && !rule_id.is_empty() && rule_id != "-" {
                    continue;
                }
            }

            ProfileTarget::AntiStorm => {
                // Anti-Storm はすべてのログを対象にする
            }
        }

        // 4. パス解決
        let (target_path, new_path_opt) = resolve_target_path(&entry, &index);

        // 5. object フィルタ
        if let Some(filter_obj) = object_filter {
            let is_target_match = is_object_match(filter_obj, &target_path);

            let is_new_path_match = new_path_opt
                .as_ref()
                .is_some_and(|np| is_object_match(filter_obj, np));

            if !is_target_match && !is_new_path_match {
                continue;
            }
        }

        // 6. ProfileKey の生成
        let key = ProfileKey {
            user: entry.syscall_context.user.clone(),
            subject_program: extract_subject_path(&entry).to_string(),
            origin_applet: extract_applet(&entry).to_string(),
            object_path: target_path,
            new_path: new_path_opt,
            action: entry.syscall_context.action.clone(),
            login_context: extract_raw_login_context(&entry),
        };

        // 7. 件数ではなく発生時刻を保存
        profile_events.entry(key).or_default().push(entry.ts);
    }

    Ok(profile_events)
}

fn is_storm(timestamps: &[DateTime<Utc>], threshold: usize, window: chrono::Duration) -> bool {
    if threshold == 0 || timestamps.len() < threshold {
        return false;
    }

    for i in 0..=timestamps.len() - threshold {
        if timestamps[i + threshold - 1] - timestamps[i] <= window {
            return true;
        }
    }

    false
}

/// プロファイル生成のメイン処理
pub fn run_profile(
    log_file: &Path,
    since: Option<DateTime<Utc>>,
    target: ProfileTarget,
    threshold: usize,
    optimize: bool,
    deny_only: bool,
    object_filter: Option<String>,
) -> Result<()> {
    eprintln!("[INFO] Starting profile generation. Target: {:?}", target);

    // 1. ログファイルの集計
    let profile_events =
        collect_profile_events(log_file, since, target, deny_only, object_filter.as_deref())?;

    eprintln!(
        "[INFO] Aggregation complete. Found {} unique raw patterns.",
        profile_events.len()
    );

    // 2. AntiStorm の場合、親ディレクトリへの包括ロールアップを実施
    let profile_events = if target == ProfileTarget::AntiStorm {
        let before_count = profile_events.len();

        let rolled_up = rollup_parent_directories_for_anti_storm(profile_events);

        eprintln!(
            "[INFO] Anti-Storm clustering: Consolidated {} raw patterns into {} rules (parent-directory wildcards).",
            before_count,
            rolled_up.len()
        );

        rolled_up
    } else {
        profile_events
    };

    // 3. ルール生成 (JSON 出力)
    generate_profile_json(profile_events, target, threshold, optimize);

    Ok(())
}

// --- ヘルパー1: パスの抽象化 ---
fn abstract_path(path: &str) -> String {
    if path.contains("/tmp/") || path.contains("/var/run/") {
        if let Some(idx) = path.rfind('/') {
            return format!("prefix:{}", &path[..idx + 1]);
        }
    }
    path.to_string()
}

// --- ヘルパー2: プロファイルから単一ルールの生成 ---
fn build_raw_rule(
    key: &ProfileKey,
    count: usize,
    target: &ProfileTarget,
    threshold: usize,
    window_secs: i64,
    rule_index: usize,
) -> RawRule {
    // 1. パスと new_path の抽象化
    let final_path = abstract_path(&key.object_path);

    let ops_list = parse_ops(&key.action);
    let is_rename = ops_list.contains(&Action::FileRename);

    let final_new_path = if is_rename {
        key.new_path.as_ref().map(|np| abstract_path(np))
    } else {
        None
    };

    // 2. 名無しオブジェクト判定と Object の生成
    let is_nameless = final_path == "-" || final_path.is_empty();
    let (rule_type_val, object_val, allow_nameless_val) = if is_nameless {
        (RuleType::SubjectOnly, None::<RawObject>, true)
    } else {
        (
            RuleType::Standard,
            Some(RawObject {
                path: final_path.clone(),
                new_path: final_new_path,
            }),
            false,
        )
    };

    // 3. Subject の組み立て
    let subject_obj = RawSubject {
        user: if key.user.is_empty() || key.user == "-" || *target == ProfileTarget::AntiStorm {
            None
        } else {
            Some(key.user.clone())
        },
        uid: None,
        origin_program: if key.subject_program.is_empty() || key.subject_program == "-" {
            None
        } else {
            Some(key.subject_program.clone())
        },
        origin_script: None,
        origin_applet: if key.origin_applet.is_empty() || key.origin_applet == "-" {
            None
        } else {
            Some(key.origin_applet.clone())
        },
        roles: Vec::new(),
        login_context: key.login_context.clone(),
    };

    // 4. ルールIDの生成
    let rule_prefix = match target {
        ProfileTarget::AllowDraft => "allow",
        ProfileTarget::AntiStorm => "suppress",
    };
    let prog_name = key
        .subject_program
        .split('/')
        .next_back()
        .unwrap_or("unknown");
    let action_str = if is_rename { "rename" } else { "ops" };
    let rule_id = format!(
        "auto_{}_{}_{}_{}",
        rule_prefix, prog_name, action_str, rule_index
    );

    // 5. ターゲットに応じたルールの組み立て
    match target {
        ProfileTarget::AllowDraft => RawRule {
            id: rule_id,
            description: None,
            rule_type: rule_type_val,
            subject: subject_obj,
            time_constraints: Vec::new(),
            object: object_val,
            action: RawAction { ops: ops_list },
            effect: Effect::Allow,
            mpa: None,
            audit_level: AuditLevel::Standard,
            max_uses: 1,
            pre_approval: Some(RawPreApproval { enabled: false, ttl_sec: None }),
            ticket_profile: RawTicketProfile {
                silent_io: false,
                inherit: false,
                allow_nameless_ipc: allow_nameless_val,
            },
            reason: Some("Auto-generated allow draft".to_string()),
        },
        ProfileTarget::AntiStorm => RawRule {
            id: rule_id,
            description: None,
            rule_type: rule_type_val,
            subject: subject_obj,
            time_constraints: Vec::new(),
            object: object_val,
            action: RawAction { ops: ops_list },
            effect: Effect::Allow,
            mpa: None,
            audit_level: AuditLevel::Silent,
            max_uses: 10000,
            pre_approval: Some(RawPreApproval { enabled: false, ttl_sec: None }),
            ticket_profile: RawTicketProfile {
                silent_io: true,
                inherit: true,
                allow_nameless_ipc: allow_nameless_val,
            },
            reason: Some(format!(
                "Auto-generated suppress rule (storm threshold: {} accesses / {} sec, total observed: {})",
                threshold,
                window_secs,
                count
            )),
        },
    }
}

// --- ヘルパー3: ルールの5段階ソート ---
fn sort_rules(rules: &mut [RawRule]) {
    rules.sort_by(|a, b| {
        a.subject
            .origin_program
            .cmp(&b.subject.origin_program)
            .then_with(|| a.subject.origin_applet.cmp(&b.subject.origin_applet))
            .then_with(|| {
                let path_a = a.object.as_ref().map(|o| o.path.as_str()).unwrap_or("");
                let path_b = b.object.as_ref().map(|o| o.path.as_str()).unwrap_or("");
                path_a.cmp(path_b)
            })
            .then_with(|| {
                let npath_a = a
                    .object
                    .as_ref()
                    .and_then(|o| o.new_path.as_deref())
                    .unwrap_or("");
                let npath_b = b
                    .object
                    .as_ref()
                    .and_then(|o| o.new_path.as_deref())
                    .unwrap_or("");
                npath_a.cmp(npath_b)
            })
            .then_with(|| a.subject.user.cmp(&b.subject.user))
    });
}

const ANTI_STORM_WINDOW_SECS: i64 = 10;

// =====================================================================
// メインルーチン：プロファイリング結果からポリシードラフトを生成し、標準出力へ書き出す
// =====================================================================
pub fn generate_profile_json(
    profile_events: ProfileEvents,
    target: ProfileTarget,
    threshold: usize,
    optimize: bool,
) {
    eprintln!("[INFO] Starting heuristic abstraction...");

    let window = chrono::Duration::seconds(ANTI_STORM_WINDOW_SECS);

    // 1. ルール生成対象を選別して RawRule に変換
    let mut generated_rules: Vec<RawRule> = profile_events
        .into_iter()
        .filter_map(|(key, mut timestamps)| {
            // sliding window 判定の前提として時刻順にする
            timestamps.sort_unstable();

            match target {
                ProfileTarget::AllowDraft => {
                    let count = timestamps.len();
                    Some((key, count))
                }

                ProfileTarget::AntiStorm => {
                    if is_storm(&timestamps, threshold, window) {
                        let count = timestamps.len();
                        Some((key, count))
                    } else {
                        None
                    }
                }
            }
        })
        .enumerate()
        .map(|(index, (key, count))| {
            build_raw_rule(
                &key,
                count,
                &target,
                threshold,
                ANTI_STORM_WINDOW_SECS,
                index,
            )
        })
        .collect();

    // 2. 包含マージの実行
    if optimize {
        let before_count = generated_rules.len();

        generated_rules = optimize_rules(generated_rules, true);

        let after_count = generated_rules.len();

        if before_count != after_count {
            eprintln!(
                "[INFO] Optimization applied: {} rules merged/removed. ({} -> {})",
                before_count - after_count,
                before_count,
                after_count
            );
        }
    }

    // 3. 管理者の視認性を高めるソート
    sort_rules(&mut generated_rules);

    // 4. TEAL v1.4 スキーマ準拠の JSON オブジェクト出力
    let draft = RawPolicyV14 {
        version: "1.4".to_string(),
        system_type: SystemType::Server,
        ttl_minutes: 60,
        sweep_minutes: 5,
        pre_approval_defaults: RawPreApprovalDefaults {
            ttl_sec_default: 600,
            ttl_sec_max: Some(900),
        },
        rules: generated_rules,
    };

    let json_output =
        serde_json::to_string_pretty(&draft).expect("Failed to serialize generated rules");

    println!("{}", json_output);
    eprintln!("[INFO] Profile generation complete.");
}

/// Anti-Storm 用:
/// 同一親ディレクトリ配下に複数のファイルアクセスがある場合、
/// prefix:<親ディレクトリ> のキーに統合し、timestamp も結合する。
fn rollup_parent_directories_for_anti_storm(profile_events: ProfileEvents) -> ProfileEvents {
    #[derive(Hash, Eq, PartialEq, Clone)]
    struct GroupKey {
        user: String,
        subject_program: String,
        origin_applet: String,
        parent_dir: String,
        action: String,
        login_context: Option<RawLoginContext>,
    }

    // 親ディレクトリ単位の一時グループ
    //
    // Vec<DateTime<Utc>> : その親ディレクトリ配下で発生した全アクセス時刻
    // HashSet<String>     : アクセスされた実ファイル
    // ProfileKey          : 最終的な prefix: ルール用キー
    type DirGroupEntry = (Vec<DateTime<Utc>>, HashSet<String>, ProfileKey);
    let mut dir_groups: HashMap<GroupKey, DirGroupEntry> = HashMap::new();

    // 親ディレクトリ統合の対象外となるアクセス
    let mut result_events: ProfileEvents = HashMap::new();

    for (key, mut timestamps) in profile_events {
        let action_str = key.action.to_uppercase();

        // ファイル操作系のみ親ディレクトリへの包括化対象
        let is_file_op = action_str.contains("READ")
            || action_str.contains("WRITE")
            || action_str.contains("DELETE")
            || action_str.contains("UNLINK")
            || action_str.contains("CHMOD")
            || action_str.contains("CHOWN");

        let path_obj = Path::new(&key.object_path);
        let parent_opt = path_obj.parent().and_then(|p| p.to_str());

        // ルート直下と/devは除外
        let is_valid_parent = parent_opt.is_some_and(|p| p.len() > 1 && p != "/dev");

        if is_file_op && is_valid_parent {
            let parent_dir = parent_opt.unwrap().to_string();

            let group_key = GroupKey {
                user: key.user.clone(),
                subject_program: key.subject_program.clone(),
                origin_applet: key.origin_applet.clone(),
                parent_dir: parent_dir.clone(),
                action: key.action.clone(),
                login_context: key.login_context.clone(),
            };

            let entry = dir_groups.entry(group_key).or_insert_with(|| {
                let mut wildcard_key = key.clone();

                wildcard_key.object_path = format!("prefix:{}", parent_dir);

                wildcard_key.new_path = None;

                (Vec::new(), HashSet::new(), wildcard_key)
            });

            // timestamp を親ディレクトリグループへ統合
            entry.0.append(&mut timestamps);

            // 実際にアクセスされたファイルを記録
            entry.1.insert(key.object_path.clone());
        } else {
            result_events.insert(key, timestamps);
        }
    }

    // 親ディレクトリ単位にまとめたグループを確定
    for (_, (mut timestamps, unique_files, wildcard_key)) in dir_groups {
        if unique_files.len() >= 2 {
            // sliding window 判定に備えて時刻順に並べる
            timestamps.sort_unstable();

            result_events.insert(wildcard_key, timestamps);
        } else {
            // 単一ファイルしか存在しなければ元のパスに戻す
            if let Some(original_path) = unique_files.into_iter().next() {
                let mut single_key = wildcard_key;
                single_key.object_path = original_path;

                timestamps.sort_unstable();

                result_events.insert(single_key, timestamps);
            }
        }
    }

    result_events
}

#[derive(Parser)]
#[command(name = "teal-logview")]
#[command(about = "TEAL System Audit Log & Debugging Utility", long_about = None)]
struct Cli {
    /// 監査ログファイル (JSONL形式) へのパス
    #[arg(short, long, default_value = "/var/log/teal/audit.jsonl")]
    file: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Offline AI analysis dataset and evaluation commands
    Ai {
        #[command(subcommand)]
        command: ai::AiCommands,
    },

    /// ログ履歴の閲覧・フィルタリング
    View {
        /// 指定した時間以降のログを表示 (例: "15m", "2h", "2024-03-17T10:00:00Z")
        #[arg(long, value_parser = parse_time)]
        since: Option<DateTime<Utc>>,

        /// 指定した時間までのログを表示
        #[arg(long, value_parser = parse_time)]
        until: Option<DateTime<Utc>>,

        /// 特定のチケットID(T-xxxxxx)に関連する全ログを抽出
        #[arg(short, long)]
        ticket: Option<String>,

        /// 特定のポリシー世代(Epoch)のログに絞り込む
        #[arg(short, long)]
        epoch: Option<u32>,

        /// 拒否(ACCESS_DENIED)されたログのみを表示
        #[arg(long)]
        deny_only: bool,

        /// 特定の正規化パスへのアクセスをフィルタリング
        #[arg(short, long)]
        path: Option<String>,

        /// 出力詳細レベル
        #[arg(short, long, value_enum, default_value_t = OutputMode::Brief)]
        mode: OutputMode,
    },

    /// リアルタイムのログ監視
    Tail {
        #[arg(short, long, value_enum, default_value_t = OutputMode::Debug)]
        mode: OutputMode,
    },

    /// 特定のパスに対する現在の適用ルールとキャッシュ状態の確認
    Status {
        /// 確認対象のファイルパス
        path: String,

        /// 詳細なマッチングプロセス（優先順位など）を表示
        #[arg(short, long)]
        verbose: bool,
    },

    /// ログから実績ベースでポリシールールのドラフト(JSON)を自動生成する
    Profile {
        /// プロファイリングの対象期間 (例: "1h", "1d")
        #[arg(long, value_parser = parse_time)]
        since: Option<DateTime<Utc>>,

        /// 生成のターゲット（目的）を指定
        /// "allow-draft": DENYログから許可ルールを作成 / "anti-storm": 頻出ログから鎮静化ルールを作成
        #[arg(long, value_enum, default_value_t = ProfileTarget::AllowDraft)]
        target: ProfileTarget,

        /// anti-storm時、ルール生成の対象とするログ発生回数の閾値
        #[arg(long, default_value_t = 1000)]
        threshold: usize,

        /// 生成されたルールの包含関係を評価し、冗長なルールを自動的に集約（削除）する
        #[arg(long, default_value_t = false)]
        optimize: bool,

        /// 拒否(ACCESS_DENIED)されたログのみをプロファイリングの対象とする
        #[arg(long)]
        deny_only: bool,

        /// 特定のオブジェクト（パス）に関連するログのみをプロファイリング対象とする
        #[arg(short, long)]
        object: Option<String>,
    },

    /// ポリシーファイルの冗長なルールを評価し、包含関係にあるルールを集約・最適化する
    Optimize {
        /// 最適化対象のポリシーファイル (JSON)。指定がない場合は標準入力(stdin)から読み込む
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,

        /// 結合されたルールの `reason` フィールドに「Merged with ...」等の追記を行うか
        #[arg(long, default_value_t = false)]
        annotate_reason: bool,
    },
}

/// Only a recorded concrete path may be used as a Fast Path target.
/// Legacy matcher expressions and placeholder strings are not access paths.
/// Do not require an absolute filesystem path: CONNECT targets also use this field.
fn is_concrete_ticket_path(path: &str) -> bool {
    !path.is_empty()
        && !matches!(path, "-" | "ANY" | "UNKNOWN" | "UNKNOWN (Expired or Lost)")
        && !path.starts_with("prefix:")
        && !path.starts_with("glob:")
}

fn resolve_target_path(entry: &AuditLogEntry, index: &TicketIndex) -> (String, Option<String>) {
    let object = &entry.syscall_context.object;
    if matches!(entry.log_type, LogType::TicketConsumed | LogType::TicketExpired) {
        if let AuthInfo::FastPath { ref ticket_context } = entry.auth_info {
            if ticket_metadata_missing(entry) {
                // Do not silently equate a parent approval or matcher with
                // the actual request when teald explicitly lacked metadata.
                return ("UNKNOWN (Metadata Missing)".to_string(), None);
            }
            let parent = index.get(&(entry.epoch, ticket_context.ticket_id.clone()));
            // Prefer the issuance REQ saved in this record. The parent is
            // only a compatibility fallback for incomplete older records.
            let source = Some(object.path.as_str())
                .filter(|p| is_concrete_ticket_path(p))
                .or_else(|| parent.map(|m| m.original_path.as_str())
                    .filter(|p| is_concrete_ticket_path(p)))
                .unwrap_or("UNKNOWN (Expired or Lost)");
            let destination = object.new_path.as_deref()
                .filter(|p| is_concrete_ticket_path(p))
                .or_else(|| {
                    // A concrete source with no destination is a complete
                    // record for non-RENAME operations. Do not invent a
                    // destination from a parent approval in that case.
                    let incomplete = !is_concrete_ticket_path(&object.path)
                        || object.new_path.as_deref().is_some_and(|p|
                            p.starts_with("prefix:") || p.starts_with("glob:"));
                    if incomplete && object.new_path.as_deref() != Some("-") {
                        parent.and_then(|m| m.new_path.as_deref())
                            .filter(|p| is_concrete_ticket_path(p))
                    } else {
                        None
                    }
                });
            (source.to_owned(), destination.map(str::to_owned))
        } else {
            ("ERROR".to_string(), None)
        }
    } else {
        // Slow Path, including unbound draft approvals, is unchanged.
        (object.path.clone(), object.new_path.clone())
    }
}

/// A matched CONNECT can legitimately lack a filesystem target. Keep the
/// recorded "-" in view output without claiming an address family that older
/// INFO records did not carry. Never infer this from an uncorrelated record.
/// This is deliberately view-only: "-" has SubjectOnly semantics in profile
/// rule generation, which must not change as a side effect of display logic.
fn resolve_view_target_path(entry: &AuditLogEntry, index: &TicketIndex) -> (String, Option<String>) {
    let object = &entry.syscall_context.object;
    if matches!(entry.log_type, LogType::TicketConsumed | LogType::TicketExpired)
        && matches!(&entry.auth_info, AuthInfo::FastPath { ticket_context }
            if ticket_context.correlation_status == Some(TicketCorrelationStatus::Matched))
        && object.kind == "CONNECT"
        && object.path == "-"
        && object.inode == 0
        && object.device_id == 0
        && matches!(object.new_path.as_deref(), None | Some("-"))
        && object.new_inode.unwrap_or(0) == 0
        && object.new_device_id.unwrap_or(0) == 0
    {
        return ("-".to_string(), None);
    }

    resolve_target_path(entry, index)
}

/// --object オプションによるパスの柔軟な照合を行うヘルパー関数
fn is_object_match(filter: &str, target_path: &str) -> bool {
    if let Some(prefix) = filter.strip_prefix("prefix:") {
        // "prefix:" で始まる場合は前方一致
        target_path.starts_with(prefix)
    } else if let Some(glob_str) = filter.strip_prefix("glob:") {
        // "glob:" で始まる場合はワイルドカード(glob)一致
        // ※ TEALエンジン側で使っている既存の glob 照合関数があれば、それに置き換えてください。
        // 以下は Rust標準でよく使われる `glob` クレートを使用する場合の例です。
        if let Ok(pattern) = glob::Pattern::new(glob_str) {
            pattern.matches(target_path)
        } else {
            false // globパターンの文法エラー時は安全側に倒してマッチ失敗とする
        }
    } else {
        // プレフィックスがない場合は完全一致
        target_path == filter
    }
}

// ログエントリから集計用の LoginContext を抽出するヘルパー関数
fn extract_raw_login_context(entry: &AuditLogEntry) -> Option<RawLoginContext> {
    if let Some(tty_name) = &entry.syscall_context.subject.session_tty {
        let is_interactive = tty_name.starts_with("pts") || tty_name.starts_with("tty");

        return Some(RawLoginContext {
            source_ip: None,
            auth_method: None,
            require_interactive_tty: Some(is_interactive),
            bind_registered_session: Some(true),
        });
    }

    None
}

fn main() -> Result<()> {
    // 1. 仕様書に合わせて clap で定義した CLI 引数を解析
    let cli = Cli::parse();

    // 2. 解析した引数からログファイルのパスを取得
    let log_path = cli.file.clone();

    // 3. サブコマンドに応じた処理の分岐
    match cli.command {
        Commands::Ai { command } => ai::run(command, &log_path)?,
        Commands::View {
            since,
            until,
            ticket,
            epoch,
            deny_only,
            path,
            mode,
        } => {
            eprintln!("Starting log analysis: {}", log_path.display());

            let log_reader = LogReader::new(&log_path)?;
            let mut index: TicketIndex = HashMap::new();

            if let Some(ref t) = ticket {
                eprintln!("Filtering by Ticket ID: {}", t);
            }
            header_output(mode);

            // 4. 行単位のループ処理
            for line in log_reader.read_lines() {
                let line = line.context("Error reading line from log file")?;

                match process_log_line(&line, &mut index) {
                    Ok(entry) => {
                        // --- 1. 時間フィルタリング (要件 2.3) ---
                        // 指定時間より前ならスキップ
                        if let Some(since_time) = since {
                            if entry.ts < since_time {
                                continue;
                            }
                        }
                        // 指定時間より後ならスキップ
                        if let Some(until_time) = until {
                            if entry.ts > until_time {
                                continue;
                            }
                        }

                        // --- 2. ticket フィルタリング ---
                        if let Some(ref target) = ticket {
                            let entry_ticket = extract_ticket_id(&entry);
                            // ログが持つチケットIDと、指定されたチケットIDが一致しない場合はスキップ
                            if &entry_ticket != target {
                                continue;
                            }
                        }

                        // --- 3. path フィルタリング ---
                        if let Some(ref filter_path) = path {
                            // 1. 操作対象(Object)のパスを解決
                            let (target_path, new_path_opt) = resolve_view_target_path(&entry, &index);

                            // 2. 実行バイナリ(Subject)のパス
                            let subject_path = extract_subject_path(&entry);

                            // 各パスがフィルター文字列と一致するか判定
                            let match_target = target_path == *filter_path;
                            let match_subject = subject_path == filter_path;
                            let match_new = new_path_opt.as_ref() == Some(filter_path);

                            // 3. どれにも一致しない場合はスキップ (1つでも一致すれば表示)
                            if !match_target && !match_subject && !match_new {
                                continue;
                            }
                        }

                        // --- 4. deny-only フィルタリング ---
                        if deny_only {
                            // extract_result の結果が "DENY" でなければスキップ
                            if extract_result(&entry) != "DENY" {
                                continue;
                            }
                        }

                        // --- 5. epoch フィルタリング ---
                        if let Some(selected_epoch) = epoch {
                            if entry.epoch != selected_epoch {
                                continue;
                            }
                        }

                        // ユーザーが指定した mode (Brief / Debug / Trace) を渡して出力
                        format_output(&entry, &index, mode);
                    }
                    Err(msg) => eprintln!("[ERROR] {}", msg),
                }
            }
        }
        Commands::Tail { mode } => {
            eprintln!(
                "Starting live log monitoring (Tail mode): {}",
                log_path.display()
            );

            // 1. ファイルをオープン
            let mut file = File::open(&log_path)
                .with_context(|| format!("Failed to open log file: {:?}", log_path))?;

            // 2. ファイルポインタを末尾(EOF)に移動させる (過去のログをスキップ)
            file.seek(SeekFrom::End(0))
                .context("Failed to seek to end of file")?;

            // 3. リーダとインデックスを初期化
            let mut reader = BufReader::new(file);
            let mut index: TicketIndex = HashMap::new();

            // ヘッダーを一度だけ出力
            header_output(mode);

            let mut line_buffer = String::new();

            // 4. 無限ループでファイルの追記を監視
            loop {
                line_buffer.clear();

                // 1行読み込みを試みる
                match reader.read_line(&mut line_buffer) {
                    Ok(bytes_read) => {
                        if bytes_read == 0 {
                            // EOF (末尾) に到達した。新しい行が書き込まれるまで少し待つ。
                            // 100ms スリープしてCPU負荷を抑える
                            thread::sleep(Duration::from_millis(100));
                            continue;
                        }

                        // 新しい行が読み込めたので処理
                        // read_line は改行文字も含んでしまうため、trim() しておく
                        let trimmed_line = line_buffer.trim();
                        if trimmed_line.is_empty() {
                            continue;
                        }

                        match process_log_line(trimmed_line, &mut index) {
                            Ok(entry) => {
                                // Tailモードではリアルタイムで出力する
                                format_output(&entry, &index, mode);
                            }
                            Err(msg) => eprintln!("[ERROR] Failed to process live log: {:?}", msg),
                        }
                    }
                    Err(e) => {
                        eprintln!("[ERROR] I/O error while tailing log: {}", e);
                        // 一時的なエラーかもしれないので、少し待って再試行
                        thread::sleep(Duration::from_millis(500));
                    }
                }
            }
        }
        Commands::Status { path, verbose } => {
            // Status サブコマンドの処理
            eprintln!("Checking status for path: {}", path);
            if verbose {
                eprintln!("Verbose mode enabled.");
            }
        }
        Commands::Profile {
            since,
            target,
            threshold,
            optimize,
            deny_only,
            object,
        } => {
            run_profile(
                &cli.file, since, target, threshold, optimize, deny_only, object,
            )?;
        }
        Commands::Optimize {
            file,
            annotate_reason,
        } => {
            // ファイル指定がなければ標準入力から読み込む
            let input_data = if let Some(path) = file {
                std::fs::read_to_string(path).context("Failed to read policy file")?
            } else {
                let mut buffer = String::new();
                std::io::stdin()
                    .read_to_string(&mut buffer)
                    .context("Failed to read from stdin")?;
                buffer
            };

            // JSONデシリアライズ
            let draft: RawPolicyV14 =
                serde_json::from_str(&input_data).context("Failed to parse policy JSON")?;

            // 最適化の実行
            let optimized_rules = optimize_rules(draft.rules, annotate_reason);

            // 新しいドラフトの構築
            let optimized_draft = RawPolicyV14 {
                rules: optimized_rules,
                ..draft // version や ttl_minutes などは引き継ぐ
            };

            // JSONシリアライズして標準出力へ
            let json_output = serde_json::to_string_pretty(&optimized_draft)
                .context("Failed to serialize optimized rules")?;

            println!("{}", json_output);
        }
    }

    Ok(())
}

#[cfg(test)]
mod c1c2_epoch_mismatch_logview_tests {
    use super::*;

    #[test]
    fn c1c2_epoch_mismatch_logview_parses_actual_denial() {
        let json = serde_json::json!({
            "ver":"1.6", "id":"test-rejection", "type":"EPOCH_MISMATCH",
            "ts":"2026-12-13T07:00:00Z", "host":"test", "epoch":5,
            "transaction_id":42,
            "syscall_context":{
                "uid":1001,"user":"test","pid":100,"action":"READ",
                "subject":{"path":"/usr/bin/cat","hash":"HASH_NOT_CALCULATED"},
                "object":{"kind":"unknown","path":"/opt/teal-test/dummy","inode":123,"device_id":10}
            },
            "kernel_rejection":{"reason":"EPOCH_MISMATCH","decision_epoch":5,"kernel_epoch":6,"verdict":"deny"}
        });
        let mut index = TicketIndex::new();
        let entry = process_log_line(&json.to_string(), &mut index).unwrap();
        assert_eq!(extract_log_type(&entry), "EPOCH_MISMATCH");
        assert_eq!(extract_result(&entry), "DENY");
        assert_eq!(extract_ticket_id(&entry), "-");
        assert_eq!(resolve_target_path(&entry, &index).0, "/opt/teal-test/dummy");
        assert!(index.is_empty());
    }
}

#[cfg(test)]
mod c4b_ticket_index_tests {
    use super::*;

    #[test]
    fn c4b_logview_never_uses_same_id_from_another_epoch() {
        let mut index = TicketIndex::new();
        let id = "T-000000042".to_string();
        index.insert((15, id.clone()), TicketMetadata {
            original_path: "/epoch-15".into(), new_path: None,
        });
        index.insert((16, id.clone()), TicketMetadata {
            original_path: "/epoch-16".into(), new_path: None,
        });
        let mut json = serde_json::json!({
            "ver":"1.5", "id":"test-fast", "type":"TICKET_CONSUMED",
            "ts":"2026-12-17T07:00:00Z", "host":"test", "epoch":15,
            "syscall_context":{
                "uid":1001,"user":"test","pid":0,"action":"-",
                "subject":{"path":"/usr/bin/cat","hash":"HASH_NOT_CALCULATED"},
                "object":{"kind":"unknown","path":"-","inode":123,"device_id":10}
            },
            "ticket_context":{"ticket_id":id,"uses_left":3,"policy_rule":"cached"}
        });
        let entry = process_log_line(&json.to_string(), &mut index).unwrap();
        assert_eq!(resolve_target_path(&entry, &index).0, "/epoch-15");
        json["type"] = serde_json::json!("TICKET_EXPIRED");
        process_log_line(&json.to_string(), &mut index).unwrap();
        json["type"] = serde_json::json!("TICKET_CONSUMED");
        let entry = process_log_line(&json.to_string(), &mut index).unwrap();
        assert_eq!(resolve_target_path(&entry, &index).0, "UNKNOWN (Expired or Lost)");
        json["epoch"] = serde_json::json!(16);
        let entry = process_log_line(&json.to_string(), &mut index).unwrap();
        assert_eq!(resolve_target_path(&entry, &index).0, "/epoch-16");
    }
}

#[cfg(test)]
mod c4c2_actual_path_tests {
    use super::*;

    fn info(path: &str, new_path: Option<&str>, log_type: &str) -> String {
        serde_json::json!({
            "ver":"1.5", "id":"test-fast", "type":log_type,
            "ts":"2026-12-17T07:00:00Z", "host":"test", "epoch":15,
            "syscall_context":{
                "uid":1001,"user":"test","pid":0,"action":"-",
                "subject":{"path":"/usr/bin/mv","hash":"HASH_NOT_CALCULATED"},
                "object":{"kind":"RENAME","path":path,"new_path":new_path,"inode":123,"device_id":10}
            },
            "ticket_context":{"ticket_id":"T-000000042","uses_left":3,"policy_rule":"cached"}
        }).to_string()
    }

    #[test]
    fn c4c2_fast_path_owns_concrete_paths_even_without_parent() {
        let mut index = TicketIndex::new();
        index.insert((15, "T-000000042".into()), TicketMetadata {
            original_path: "prefix:/rule/".into(),
            new_path: Some("glob:/rule/dst/*".into()),
        });
        let line = info("/actual/from", Some("/actual/to"), "TICKET_CONSUMED");
        let entry = process_log_line(&line, &mut index).unwrap();
        let expected = ("/actual/from".to_string(), Some("/actual/to".to_string()));
        assert_eq!(resolve_target_path(&entry, &index), expected);
        index.insert((15, "T-000000042".into()), TicketMetadata {
            original_path: "/parent/from".into(),
            new_path: Some("/parent/to".into()),
        });
        assert_eq!(resolve_target_path(&entry, &index), expected);
        let expired = process_log_line(
            &info("/actual/from", Some("/actual/to"), "TICKET_EXPIRED"),
            &mut index).unwrap();
        assert_eq!(resolve_target_path(&expired, &index), expected);
        assert!(index.is_empty());
        // Even if the parent is read later or has already expired, the
        // concrete paths in the self-contained consumed record are usable.
        assert_eq!(resolve_target_path(&entry, &index), expected);
    }

    #[test]
    fn c4c2_legacy_fallback_requires_concrete_paths_in_same_epoch() {
        let mut index = TicketIndex::new();
        let line = info("prefix:/rule/", Some("glob:/rule/dst/*"), "TICKET_CONSUMED");
        let entry = process_log_line(&line, &mut index).unwrap();
        let unknown = ("UNKNOWN (Expired or Lost)".to_string(), None);
        index.insert((16, "T-000000042".into()), TicketMetadata {
            original_path: "/other/from".into(), new_path: Some("/other/to".into()),
        });
        assert_eq!(resolve_target_path(&entry, &index), unknown);
        index.insert((15, "T-000000042".into()), TicketMetadata {
            original_path: "prefix:/rule/".into(), new_path: Some("glob:/rule/dst/*".into()),
        });
        assert_eq!(resolve_target_path(&entry, &index), unknown);
        index.insert((15, "T-000000042".into()), TicketMetadata {
            original_path: "/parent/from".into(), new_path: Some("/parent/to".into()),
        });
        assert_eq!(resolve_target_path(&entry, &index),
            ("/parent/from".into(), Some("/parent/to".into())));
    }

    #[test]
    fn c4c2_connect_and_absent_destination_are_not_overwritten() {
        let mut index = TicketIndex::new();
        index.insert((15, "T-000000042".into()), TicketMetadata {
            original_path: "/parent/from".into(), new_path: Some("/parent/to".into()),
        });
        for new_path in [None, Some("-")] {
            let entry = process_log_line(
                &info("tcp://192.0.2.1:443", new_path, "TICKET_CONSUMED"),
                &mut index).unwrap();
            assert_eq!(resolve_target_path(&entry, &index),
                ("tcp://192.0.2.1:443".into(), None));
        }
    }
}

#[cfg(test)]
mod c4d4_missing_ticket_metadata_tests {
    use super::*;

    fn missing_info(log_type: &str) -> String {
        serde_json::json!({
            "ver":"1.5", "id":"unknown-info", "type":log_type,
            "ts":"2026-12-17T07:00:00Z", "host":"test", "epoch":15,
            "syscall_context":{
                "uid":1001,"user":"test","pid":0,"action":"-",
                "subject":{"path":"-","hash":"HASH_NOT_CALCULATED"},
                "object":{"kind":"unknown","path":"-","inode":123,"device_id":10}
            },
            "ticket_context":{
                "ticket_id":"T-000000042","uses_left":3,"policy_rule":"-",
                "correlation_status":"metadata_missing",
                "kernel_program":{"device_id":0,"inode":456}
            }
        }).to_string()
    }

    #[test]
    fn c4d4_missing_metadata_remains_visible_without_parent_path_fabrication() {
        let mut index = TicketIndex::new();
        index.insert((15, "T-000000042".into()), TicketMetadata {
            original_path: "/parent/from".into(), new_path: Some("/parent/to".into()),
        });
        index.insert((16, "T-000000042".into()), TicketMetadata {
            original_path: "/other/epoch".into(), new_path: None,
        });
        for kind in ["TICKET_CONSUMED", "TICKET_EXPIRED"] {
            let entry = process_log_line(&missing_info(kind), &mut index).unwrap();
            assert_eq!(extract_log_type(&entry), kind);
            assert_eq!(extract_result(&entry), "FAST PATH (METADATA MISSING)");
            assert_eq!(extract_ticket_id(&entry), "T-000000042");
            assert_eq!(extract_rule_id(&entry), "-");
            assert_eq!(entry.epoch, 15);
            assert_eq!(resolve_target_path(&entry, &index),
                ("UNKNOWN (Metadata Missing)".into(), None));
        }
        assert!(index.contains_key(&(16, "T-000000042".into())));
    }

    #[test]
    fn c4d4_profile_never_generates_rules_from_uncorrelated_info() {
        let path = std::env::temp_dir().join(format!("teal-c4d4-{}.jsonl", uuid::Uuid::new_v4()));
        std::fs::write(&path, format!("{}\n{}\n", missing_info("TICKET_CONSUMED"),
            missing_info("TICKET_EXPIRED"))).unwrap();
        let allow = collect_profile_events(&path, None, ProfileTarget::AllowDraft, false, None);
        let storm = collect_profile_events(&path, None, ProfileTarget::AntiStorm, false, None);
        std::fs::remove_file(path).unwrap();
        assert!(allow.unwrap().is_empty());
        assert!(storm.unwrap().is_empty());
    }
}

#[cfg(test)]
mod c5b5c_pathless_connect_view_tests {
    use super::*;

    fn info(log_type: &str) -> serde_json::Value {
        serde_json::json!({
            "ver":"1.5", "id":"test-connect", "type":log_type,
            "ts":"2026-12-23T12:59:04Z", "host":"test", "epoch":13,
            "syscall_context":{
                "uid":1001,"user":"tealadmin","pid":0,"action":"-",
                "subject":{"path":"/usr/local/bin/c5b5c-ipc-test","hash":"HASH_NOT_CALCULATED"},
                "object":{"kind":"CONNECT","path":"-","inode":0,"device_id":0,"new_path":"-"}
            },
            "ticket_context":{
                "ticket_id":"T-000000110","uses_left":99,"policy_rule":"cached",
                "correlation_status":"matched"
            }
        })
    }

    #[test]
    fn c5b5c_view_preserves_matched_pathless_connect_even_after_expiry() {
        for kind in ["TICKET_CONSUMED", "TICKET_EXPIRED"] {
            for new_path in [serde_json::json!("-"), serde_json::Value::Null] {
                let mut json = info(kind);
                json["syscall_context"]["object"]["new_path"] = new_path;
                let mut index = TicketIndex::new();
                let entry = process_log_line(&json.to_string(), &mut index).unwrap();
                assert_eq!(resolve_view_target_path(&entry, &index), ("-".into(), None));
                assert_eq!(extract_result(&entry), "FAST PATH");
                // Keep a display-only change from producing SubjectOnly drafts.
                assert_eq!(resolve_target_path(&entry, &index).0, "UNKNOWN (Expired or Lost)");
                index.insert((13, "T-000000110".into()), TicketMetadata {
                    original_path: "/parent".into(), new_path: Some("/not-a-destination".into()),
                });
                assert_eq!(resolve_view_target_path(&entry, &index), ("-".into(), None));
            }
        }
    }

    #[test]
    fn c5b5c_view_does_not_hide_missing_or_legacy_metadata() {
        let mut json = info("TICKET_CONSUMED");
        let mut index = TicketIndex::new();
        json["ticket_context"]["correlation_status"] = serde_json::json!("metadata_missing");
        let missing = process_log_line(&json.to_string(), &mut index).unwrap();
        assert_eq!(resolve_view_target_path(&missing, &index).0, "UNKNOWN (Metadata Missing)");
        json["ticket_context"].as_object_mut().unwrap().remove("correlation_status");
        let legacy = process_log_line(&json.to_string(), &mut index).unwrap();
        assert_eq!(resolve_view_target_path(&legacy, &index).0, "UNKNOWN (Expired or Lost)");
        index.insert((12, "T-000000110".into()), TicketMetadata {
            original_path: "/old-epoch".into(), new_path: None,
        });
        assert_eq!(resolve_view_target_path(&legacy, &index).0, "UNKNOWN (Expired or Lost)");
        index.insert((13, "T-000000110".into()), TicketMetadata {
            original_path: "/same-epoch".into(), new_path: None,
        });
        assert_eq!(resolve_view_target_path(&legacy, &index).0, "/same-epoch");
    }

    #[test]
    fn c5b5c_view_preserves_concrete_paths_and_rejects_other_placeholders() {
        for path in ["/run/example.sock", "127.0.0.1:18443", "[::1]:18444"] {
            let mut json = info("TICKET_CONSUMED");
            json["syscall_context"]["object"]["path"] = serde_json::json!(path);
            let mut index = TicketIndex::new();
            let entry = process_log_line(&json.to_string(), &mut index).unwrap();
            assert_eq!(resolve_view_target_path(&entry, &index).0, path);
        }
        for (field, value) in [
            ("kind", serde_json::json!("READ")),
            ("inode", serde_json::json!(123)),
            ("device_id", serde_json::json!(10)),
            ("new_path", serde_json::json!("/unexpected")),
            ("new_inode", serde_json::json!(123)),
            ("new_device_id", serde_json::json!(10)),
        ] {
            let mut json = info("TICKET_CONSUMED");
            json["syscall_context"]["object"][field] = value;
            let mut index = TicketIndex::new();
            let entry = process_log_line(&json.to_string(), &mut index).unwrap();
            assert_eq!(resolve_view_target_path(&entry, &index).0, "UNKNOWN (Expired or Lost)");
        }
    }
}

#[cfg(test)]
mod c5c3_response_logview_tests {
    use super::*;

    fn entry_json(kind: &str) -> serde_json::Value {
        let mpa_rejected = kind == "MPA_EPOCH_REJECTED";
        serde_json::json!({
            "ver":"1.5", "id":"response-test", "type":kind,
            "ts":"2026-12-24T00:00:00Z", "host":"test", "epoch":37,
            "transaction_id":42,
            "syscall_context":{
                "uid":1001,"user":"test","pid":100,"action":"READ",
                "subject":{"path":"/usr/bin/cat","hash":"HASH_NOT_CALCULATED"},
                "object":{"kind":"unknown","path":"/opt/teal-test/dummy","inode":123,"device_id":10}
            },
            "policy_eval":{
                "rule_id":"","matched_file":"unknown","mpa_level_required":0,"decision":"allow",
                "response":{
                    "policy_decision": if mpa_rejected { "approved" } else { "allow" },
                    "approval_ticket_id": if mpa_rejected { Some("T-000000042") } else { None },
                    "primary": if mpa_rejected { "deny_queued" } else { "approve_failed" },
                    "mpa_epoch_rejected":mpa_rejected,"cache":"not_queued"
                }
            },
            "mpa_proof":teald::types::MpaState::default()
        })
    }

    #[test]
    fn c5c3_response_errors_are_not_displayed_as_policy_allow_or_deny() {
        let mut index = TicketIndex::new();
        for (kind, result, id) in [
            ("RESPONSE_ERROR", "RESPONSE ERROR", "-"),
            ("MPA_EPOCH_REJECTED", "MPA EPOCH REJECTED", "T-000000042"),
        ] {
            let entry = process_log_line(&entry_json(kind).to_string(), &mut index).unwrap();
            assert_eq!(extract_log_type(&entry), kind);
            assert_eq!(extract_result(&entry), result);
            assert_eq!(extract_ticket_id(&entry), id);
            assert_eq!(resolve_target_path(&entry, &index).0, "/opt/teal-test/dummy");
        }
        assert!(index.is_empty());

        // Legacy policy evidence remains readable with its original display.
        let mut old = entry_json("ACCESS_ALLOWED");
        old["policy_eval"].as_object_mut().unwrap().remove("response");
        let entry = process_log_line(&old.to_string(), &mut index).unwrap();
        assert_eq!(extract_result(&entry), "ALLOW");
    }

    #[test]
    fn c5c3_response_anomalies_never_generate_profile_rules() {
        let path = std::env::temp_dir().join(format!("teal-c5c3-{}.jsonl", uuid::Uuid::new_v4()));
        std::fs::write(&path, format!("{}\n{}\n",
            entry_json("RESPONSE_ERROR"), entry_json("MPA_EPOCH_REJECTED"))).unwrap();
        let allow = collect_profile_events(&path, None, ProfileTarget::AllowDraft, false, None);
        let storm = collect_profile_events(&path, None, ProfileTarget::AntiStorm, false, None);
        std::fs::remove_file(path).unwrap();
        assert!(allow.unwrap().is_empty());
        assert!(storm.unwrap().is_empty());
    }
}

#[cfg(test)]
mod c6a3c3c3c_rim_final_view_tests {
    use super::*;

    fn record(outcome: &str) -> serde_json::Value {
        let runtime = serde_json::json!({
            "epoch": 8, "generation": 7, "rx_portid": 42,
            "enforce": outcome != "BYPASS_AUDIT", "ready": true, "transitioning": false,
            "disabled": outcome == "BYPASS_DISABLED"
        });
        serde_json::json!({
            "ver": "1.7", "id": "final", "type": "RIM_FINAL",
            "ts": "2027-01-02T00:00:00Z", "host": "test", "epoch": 8,
            "syscall_context": {
                "uid": 1001, "user": "1001", "pid": 100, "action": "CONNECT",
                "subject": {"path": "unknown", "hash": "HASH_NOT_CALCULATED"},
                "object": {"kind": "unix_socket_role", "path": "/run/teal/teald.sock",
                    "inode": 42, "device_id": 23}
            },
            "rim": {
                "boot_id": null, "registration": "UNVERIFIED",
                "canonical_path_source": if outcome == "NOT_REACHED" { "REQUESTED_ROLE" } else { "PEER_ROLE" },
                "version": 1, "event_id": 42, "event_time_ns": 1798848000000000000u64,
                "stage": if outcome == "NOT_REACHED" { "END" } else { "COMMIT" },
                "outcome": outcome,
                "reason": match outcome {
                    "DENY" => "PROOF_INVALID", "ALLOW" => "EXPLICIT_CONSUMED",
                    _ => "UNSPECIFIED"
                },
                "origin": if outcome == "ALLOW" { "EXPLICIT" } else { "NO_ARMED_PROOF" },
                "request": if outcome == "ALLOW" {
                    serde_json::json!({"trans_id": 77, "epoch": 8, "generation": 7, "role": "ADMIN"})
                } else { serde_json::Value::Null },
                "requested_role": "ADMIN",
                "peer_role": if outcome == "NOT_REACHED" { None } else { Some("ADMIN") },
                "stage_errno": if outcome == "NOT_REACHED" { None } else if outcome == "DENY" { Some(-13) } else { Some(0) },
                "selection": runtime.clone(), "terminal": runtime,
                "tgid": 100, "thread_pid": 101, "real_uid": 1001, "effective_uid": 1001
            }
        })
    }

    #[test]
    fn c6a3c3c3c_view_distinguishes_final_outcomes_without_ticket_index() {
        let mut index = TicketIndex::new();
        for (outcome, expected) in [
            ("DENY", "DENY"), ("ALLOW", "RIM GATE ALLOW"),
            ("BYPASS_AUDIT", "RIM BYPASS AUDIT"),
            ("BYPASS_DISABLED", "RIM BYPASS DISABLED"), ("NOT_REACHED", "RIM NOT REACHED")
        ] {
            let entry = process_log_line(&record(outcome).to_string(), &mut index).unwrap();
            assert_eq!(extract_log_type(&entry), "RIM_FINAL");
            assert_eq!(extract_result(&entry), expected);
            assert_eq!(extract_rule_id(&entry), "-");
            assert_eq!(extract_ticket_id(&entry), "-");
            assert_eq!(entry.epoch, 8);
            assert_eq!(resolve_view_target_path(&entry, &index).0, "/run/teal/teald.sock");
        }
        assert!(index.is_empty());
    }

    #[test]
    fn c6a3c3c3c_final_observations_never_generate_profiles() {
        let path = std::env::temp_dir().join(format!("teal-c6a3c3c3c-{}.jsonl", uuid::Uuid::new_v4()));
        std::fs::write(&path, format!("{}\n{}\n{}\n", record("DENY"), record("ALLOW"),
            record("NOT_REACHED"))).unwrap();
        let allow = collect_profile_events(&path, None, ProfileTarget::AllowDraft, false, None);
        let storm = collect_profile_events(&path, None, ProfileTarget::AntiStorm, false, None);
        std::fs::remove_file(path).unwrap();
        assert!(allow.unwrap().is_empty());
        assert!(storm.unwrap().is_empty());
    }
}

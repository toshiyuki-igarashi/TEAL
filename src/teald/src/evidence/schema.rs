// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
use chrono::{DateTime, Utc};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use crate::types::{MpaState, ResolvedResponse};
use teal_policy_engine::types::Effect;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")] // JSON出力時は "ACCESS_DENIED" のようになる
pub enum LogType {
    /// 1. Slow Path: ユーザー空間での判定 (MPAや承認プロセスを含む)
    ///    ※ PolicyEvalResult を詳細に含む
    InteractiveDecision,

    /// 2. Slow Path: ポリシーによる自動許可 (承認プロセスなし)
    ///    ※ InteractiveDecision と統合しても良いが、分けると「自動」か「手動」か区別しやすい
    AccessAllowed,

    /// 3. Slow Path: ポリシーによる拒否、または不正なリクエストによる拒否
    AccessDenied,

    /// 4. Internal: カーネルに対してチケットを発行した (TEAL -> Kernel)
    ///    ※ 「許可」と「チケット発行」のタイムラグや失敗を追跡するために重要
    TicketIssued,

    /// 5. Fast Path: カーネルキャッシュによる高速通過 (Kernel -> Audit)
    ///    ※ ユーザー空間デーモンを経由せず処理されたもの
    TicketConsumed,

    /// 6. Internal: 未使用のまま期限切れとなったチケット (Sweeper)
    TicketExpired,

    /// 7. Internal: ポリシーの対象外
    NotManaged,

    /// Kernel-confirmed stale APPROVE denial, not a policy DENY.
    EpochMismatch,

    /// The primary decision could not be queued; fallback is recorded separately.
    ResponseError,

    /// teald rejected a stale MPA grant before approving the request.
    MpaEpochRejected,

    /// Kernel RIM observation, not a policy decision or syscall result.
    RimFinal,
}

// 共通ヘッダー的なトップレベル構造
#[derive(Serialize, Deserialize, Debug)]
pub struct AuditLogEntry {
    pub ver: String,
    pub id: String,
    #[serde(rename = "type")]
    pub log_type: LogType,
    pub ts: DateTime<Utc>,
    pub host: String,

    pub epoch: u32, // 判定に適用されたポリシーのepoch

    /// Kernel transaction ID, scoped to the running kernel instance.
    /// Slow-path policy evaluation is not confirmation of the kernel verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<u64>,

    // 1. Reality (共通)
    pub syscall_context: SyscallContext,

    // 2. Context (Slow Path: 必須, Fast Path: 省略可)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment_context: Option<EnvironmentContext>,

    // 3. Authorization (Slow Path: Proof, Fast Path: Ref)
    #[serde(flatten)]
    pub auth_info: AuthInfo,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SyscallContext {
    pub uid: u32,
    pub user: String,
    pub pid: u32,
    pub action: String,
    pub subject: SubjectInfo,
    pub object: ObjectInfo,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SubjectInfo {
    pub path: String, // 実行バイナリ (例: /bin/bash, /usr/bin/busybox)
    pub hash: String, // SHA-256

    // アプレット名 (例: busybox経由で実行された "ls")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applet: Option<String>,

    // スクリプトパス (例: bashで実行された "/opt/scripts/deploy.sh")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_path: Option<String>,

    // 実際のコマンドライン引数 (例: "-u root --force")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<String>,

    // ログインコンテキスト (TTY情報)
    // チケット一覧取得APIなど、TTYが存在しないコンテキストではJSONから省略される
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tty: Option<String>,
}

/// 操作対象オブジェクト情報 (Object Information)
/// カーネルがアクセスしようとしたリソースの情報
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ObjectInfo {
    /// オブジェクト種別 (例: "file", "directory")
    pub kind: String,

    /// ソースパス (移動元)
    pub path: String,
    pub inode: u64,
    pub device_id: u64,

    /// 移動先パス (RENAME時のみ使用)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_path: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_inode: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_device_id: Option<u64>,
}

impl Default for ObjectInfo {
    fn default() -> Self {
        Self {
            kind: "unknown".to_string(),
            path: "unknown".to_string(),
            inode: 0,
            device_id: 0,
            new_path: None,
            new_inode: None,
            new_device_id: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct EnvironmentContext {
    pub tty: String,
    pub ssh_client: Option<String>,
    pub login_method: String, // "publickey", "unknown" etc.

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_session_id: Option<u32>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loginuid: Option<u32>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pam_session_verified: Option<bool>,
}

// Slow Path と Fast Path で分岐する部分
// JSON出力形式は従来どおりフラットな untagged 形式とする。
#[derive(Serialize, Debug)]
#[serde(untagged)]
pub enum AuthInfo {
    SlowPath {
        policy_eval: PolicyEvalResult,
        mpa_proof: MpaState,
    },
    FastPath {
        ticket_context: TicketRef,
    },
    KernelRejection {
        kernel_rejection: KernelRejectionInfo,
    },
    RimFinal {
        rim: Box<RimFinalEvidence>,
    },
}

/// Persist the immutable wire observation without fabricating policy/ticket
/// evidence. A boot ID identifies the local boot, not the daemon registration.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RimFinalEvidence {
    pub boot_id: Option<uuid::Uuid>,
    pub registration: RimRegistrationObservation,
    pub canonical_path_source: RimCanonicalPathSource,
    #[serde(flatten)]
    pub event: crate::netlink::rim_final::RimFinalEvent,
}

/// Audit-only copy of the actual marked REQ and its dedicated policy result.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RimPolicyEvidence {
    pub boot_id: Option<uuid::Uuid>,
    pub registration: RimRegistrationObservation,
    pub request: crate::netlink::rim_final::RequestObservation,
    pub outcome: RimPolicyDecision,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RimPolicyDecision {
    ExplicitAllow,
    MpaApproved,
    NotManaged,
    NoRuleMatched,
    AuditOnly,
    Denied,
    NeedApproval,
}

/// Candidate identity only. Equality is NOT a verified correlation:
/// receiver registration has not yet been independently established.
/// Never use this type to authorize, deduplicate, or suppress evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RimCorrelationCandidate {
    pub boot_id: uuid::Uuid,
    pub request: crate::netlink::rim_final::RequestObservation,
}

fn candidate(
    boot_id: Option<uuid::Uuid>,
    request: crate::netlink::rim_final::RequestObservation,
) -> Option<RimCorrelationCandidate> {
    use crate::netlink::rim_final::RimFinalRoleValue::{Admin, Pam, Notify};
    let boot_id = boot_id.filter(|id| !id.is_nil())?;
    if request.trans_id == 0 || request.epoch == 0 || request.generation == 0
        || !matches!(request.role, Admin | Pam | Notify) {
        return None;
    }
    Some(RimCorrelationCandidate { boot_id, request })
}

impl RimPolicyEvidence {
    /// Expose only unverified identity, not a match or delivery assertion.
    fn correlation_candidate(&self) -> Option<RimCorrelationCandidate> {
        candidate(self.boot_id, self.request)
    }
}

impl RimFinalEvidence {
    /// A bound request can be observed even if the final stage denied it or
    /// was not reached. Use request epoch/role, never terminal epoch/peer role.
    fn correlation_candidate(&self) -> Option<RimCorrelationCandidate> {
        use crate::netlink::rim_final::{Origin, Outcome, Route, RIM_FINAL_VERSION};
        let request = self.event.request?;
        if self.event.version != RIM_FINAL_VERSION || self.event.event_id == 0
            || self.event.origin == Origin::Owner
            || matches!(self.event.outcome, Outcome::BypassAudit | Outcome::BypassDisabled)
            || self.event.route != Some(Route::Dedicated)
            || request.role != self.event.requested_role
            || request.generation != self.event.selection.generation
            || request.generation != self.event.terminal.generation
            || self.event.selection.rx_portid == 0
            || self.event.selection.rx_portid != self.event.terminal.rx_portid {
            return None;
        }
        candidate(self.boot_id, request)
    }
}

impl AuditLogEntry {
    /// Extract a structurally consistent but UNVERIFIED candidate from an
    /// evidence record. Do not join on this alone: registration verification
    /// and duplicate/inconsistency classification are separate work.
    pub fn rim_correlation_candidate(&self) -> Option<RimCorrelationCandidate> {
        use crate::netlink::rim_final::RimFinalRoleValue::{Admin, Pam, Notify};
        if self.syscall_context.action != "CONNECT" {
            return None;
        }
        match &self.auth_info {
            AuthInfo::SlowPath { policy_eval, .. } => {
                let rim = policy_eval.rim_policy.as_ref()?;
                let key = rim.correlation_candidate()?;
                let path = match rim.request.role {
                    Admin => "/run/teal/teald.sock",
                    Pam => "/run/teal/teal_pam.sock",
                    Notify => "/run/teal/teal-notify.sock",
                    _ => return None,
                };
                if !matches!(self.log_type, LogType::AccessAllowed | LogType::AccessDenied
                    | LogType::ResponseError | LogType::MpaEpochRejected)
                    || self.transaction_id != Some(rim.request.trans_id)
                    || self.epoch != rim.request.epoch
                    || self.syscall_context.object.path != path
                    || policy_eval.issued_ticket.is_some()
                    || policy_eval.response.is_none() {
                    return None;
                }
                Some(key)
            }
            AuthInfo::RimFinal { rim } => {
                let key = rim.correlation_candidate()?;
                if self.log_type != LogType::RimFinal
                    || self.transaction_id != Some(key.request.trans_id)
                    || self.epoch != rim.event.terminal.epoch {
                    return None;
                }
                Some(key)
            }
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RimRegistrationObservation {
    /// The wire stamp was validated structurally, not matched to a
    /// contemporaneous daemon registration. Do not join policy records.
    Unverified,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RimCanonicalPathSource {
    RequestedRole,
    PeerRole,
    Unavailable,
}

// untagged の自動導出は内部フィールドのデシリアライズエラーを
// 「どのバリアントにも一致しない」にまとめてしまう。
// 入力側は明示的にフィールドで判別し、原因となったエラーを伝える。
impl<'de> Deserialize<'de> for AuthInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;

        if value.get("rim").is_some() {
            if ["policy_eval", "mpa_proof", "ticket_context", "kernel_rejection"]
                .iter().any(|field| value.get(*field).is_some()) {
                return Err(D::Error::custom("ambiguous RIM final record"));
            }
            #[derive(Deserialize)]
            struct RimFields {
                rim: Box<RimFinalEvidence>,
            }
            let fields: RimFields = serde_json::from_value(value).map_err(D::Error::custom)?;
            Ok(Self::RimFinal { rim: fields.rim })
        } else if value.get("kernel_rejection").is_some() {
            if value.get("policy_eval").is_some() || value.get("mpa_proof").is_some()
                || value.get("ticket_context").is_some() {
                return Err(D::Error::custom("ambiguous kernel rejection record"));
            }
            #[derive(Deserialize)]
            struct KernelRejectionFields {
                kernel_rejection: KernelRejectionInfo,
            }
            let fields: KernelRejectionFields = serde_json::from_value(value).map_err(D::Error::custom)?;
            Ok(Self::KernelRejection { kernel_rejection: fields.kernel_rejection })
        } else if value.get("policy_eval").is_some() || value.get("mpa_proof").is_some() {
            #[derive(Deserialize)]
            struct SlowPathFields {
                policy_eval: PolicyEvalResult,
                mpa_proof: MpaState,
            }

            let fields: SlowPathFields = serde_json::from_value(value).map_err(D::Error::custom)?;
            Ok(Self::SlowPath {
                policy_eval: fields.policy_eval,
                mpa_proof: fields.mpa_proof,
            })
        } else if value.get("ticket_context").is_some() {
            #[derive(Deserialize)]
            struct FastPathFields {
                ticket_context: TicketRef,
            }

            let fields: FastPathFields = serde_json::from_value(value).map_err(D::Error::custom)?;
            Ok(Self::FastPath {
                ticket_context: fields.ticket_context,
            })
        } else {
            Err(D::Error::custom(
                "AuthInfo: expected policy_eval+mpa_proof, ticket_context, kernel_rejection or rim",
            ))
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KernelRejectionInfo {
    pub reason: String,
    pub decision_epoch: u32,
    pub kernel_epoch: u32,
    pub verdict: Effect,
}

/// ポリシー評価結果 (Policy Evaluation Result)
/// どのルールに基づき、どのような権限が要求されたかを記録する。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PolicyEvalResult {
    /// 適用されたルールID / 名前 (例: "admin_ops_01")
    pub rule_id: String,

    /// マッチしたポリシーファイル名 (例: "20-files.yaml")
    /// ※ デフォルト拒否などの場合は "implicit_deny" 等が入る想定
    pub matched_file: String,

    /// 要求されたMPAレベル（必要承認数） (例: 2)
    pub mpa_level_required: u32,

    /// 判定結果 (ALLOW または DENY)
    pub decision: Effect,

    /// Legacy ticket reference. For Resolved records it means TICKET_ADD
    /// was admitted to the TX queue, not that the kernel installed it.
    /// Other entry types retain their original semantics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_ticket: Option<IssuedTicketInfo>,

    /// Present for ENFORCE Slow Path responses; absent in older records.
    /// Queue admission is not proof of kernel execution or ticket installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<ResolvedResponse>,
    /// Present only for a dedicated RIM policy evaluation. Old records and
    /// ordinary CONNECT decisions have no such identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rim_policy: Option<RimPolicyEvidence>,
}

impl Default for PolicyEvalResult {
    fn default() -> Self {
        Self {
            rule_id: "unknown".to_string(),
            matched_file: "unknown".to_string(),
            mpa_level_required: 0,
            decision: Effect::Deny,
            issued_ticket: None,
            response: None,
            rim_policy: None,
        }
    }
}

// チケット情報の定義
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct IssuedTicketInfo {
    pub ticket_id: String, // "T-xxxx..."
    pub ttl_sec: u64,      // 3600 など
}

/// Correlation describes teald's metadata lookup, not an authorization verdict.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TicketCorrelationStatus {
    Matched,
    MetadataMissing,
}

/// Program identity supplied by the kernel ticket INFO, not a path lookup.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct KernelProgramIdentity {
    pub device_id: u32,
    pub inode: u64,
}

/// チケット参照 (Ticket Reference)
/// Fast Path において、承認の根拠となったチケット情報を記録する。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TicketRef {
    /// 使用されたチケットID
    /// ※ このIDをキーにして Slow Path ログを検索することで、元の署名へ到達できる
    pub ticket_id: String,

    /// 実行時点での残り使用回数 (uses_left)
    /// ※ 0 ならば無制限チケット、または使い切り後の状態
    pub uses_left: u32,

    /// 適用されているポリシー名 (または "cached")
    /// ※ チケット発行時に決定されたルール名
    pub policy_rule: String,

    /// Absent in legacy logs; do not infer a successful correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_status: Option<TicketCorrelationStatus>,

    /// The kernel's program identity, independent of issuance metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_program: Option<KernelProgramIdentity>,
}

// 過去の実ログと同一構造を使い、JSONLの互換性を確認する回帰テスト。
#[cfg(test)]
mod auth_info_compatibility_tests {
    use super::*;

    #[test]
    fn deserialize_slow_path_log_with_unlimited_ticket() {
        let log = serde_json::json!({
            "ver":"1.5",
            "id":"be0e2a78-62c7-417f-99c3-685e6438d444",
            "type":"ACCESS_ALLOWED",
            "ts":"2026-11-16T08:16:51.720112813Z",
            "host":"cfsz5",
            "epoch":1,
            "syscall_context":{
                "uid":0,
                "user":"root",
                "pid":285,
                "action":"READ",
                "subject":{
                    "path":"/usr/lib/systemd/systemd-journald",
                    "hash":"HASH_NOT_CALCULATED",
                    "applet":"systemd-journal",
                    "script_path":"-",
                    "args":"/usr/lib/systemd/systemd-journald"
                },
                "object":{
                    "kind":"unknown",
                    "path":"/proc/507/cgroup",
                    "inode":3394,
                    "device_id":21,
                    "new_path":"-"
                }
            },
            "environment_context":{
                "tty":"/dev/null",
                "ssh_client":null,
                "login_method":"unknown"
            },
            "policy_eval":{
                "rule_id":"",
                "matched_file":"unknown",
                "mpa_level_required":0,
                "decision":"allow",
                "issued_ticket":{
                    "ticket_id":"T-000000000",
                    "ttl_sec":u64::MAX
                }
            },
            "mpa_proof":{
                "threshold":0,
                "required_roles":[],
                "approvals":{},
                "aggregated_signature":null
            }
        });

        let entry: AuditLogEntry =
            serde_json::from_value(log).expect("SlowPath log must deserialize");
        match entry.auth_info {
            AuthInfo::SlowPath {
                policy_eval,
                mpa_proof,
            } => {
                assert_eq!(policy_eval.issued_ticket.unwrap().ttl_sec, u64::MAX);
                assert_eq!(mpa_proof.threshold, 0);
            }
            _ => panic!("expected SlowPath"),
        }
    }

    #[test]
    fn deserialize_fast_path_log() {
        let log = serde_json::json!({
            "ver":"1.5",
            "id":"fast-path-test",
            "type":"TICKET_CONSUMED",
            "ts":"2026-11-16T08:47:31Z",
            "host":"cfsz5",
            "epoch":2,
            "syscall_context":{
                "uid":1000,
                "user":"toshiyuki",
                "pid":100,
                "action":"READ",
                "subject":{"path":"/usr/bin/cat","hash":"HASH_NOT_CALCULATED"},
                "object":{"kind":"file","path":"/etc/hostname","inode":1,"device_id":1}
            },
            "ticket_context":{
                "ticket_id":"T-000000001",
                "uses_left":4,
                "policy_rule":"test-ssh-ip-allow"
            }
        });
        let entry: AuditLogEntry =
            serde_json::from_value(log).expect("FastPath log must deserialize");
        match entry.auth_info {
            AuthInfo::FastPath { ticket_context } => {
                assert_eq!(ticket_context.ticket_id, "T-000000001");
                assert_eq!(ticket_context.correlation_status, None);
                assert_eq!(ticket_context.kernel_program, None);
            }
            _ => panic!("expected FastPath"),
        }
    }
}

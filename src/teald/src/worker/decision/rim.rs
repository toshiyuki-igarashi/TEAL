// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C6a3b2a: dedicated RIM policy evaluation only.
//! A successfully decoded RIM request is not itself authorization.
//! RX routing, trusted sender validation, response and audit publication
//! are intentionally deferred; this module cannot publish a kernel reply.

use super::{verified_request_context, CONNECT_MASK};
use crate::bundle::policy_snapshot;
use crate::evidence::{ensure_program_hash, invalidate_hash_cache_for_request};
use crate::netlink::{rim::{RimRequest, RimRequestStamp}, NlWriter};
use crate::state::app_state;
use crate::types::{is_enforce, ApprovedTicket, FastState, Request,
    ResolvedAuditPolicy, ResolvedDecisionKind};
use teal_policy_engine::{eval::evaluate, ir::{CompiledRule, Decision}, types::Effect};

/// A final policy result for a marked management CONNECT, NOT a kernel ACK.
/// No variant carries a TicketPayload or authorizes a generic APPROVE.
#[derive(Debug, PartialEq, Eq)]
pub enum RimPolicyOutcome {
    ExplicitAllow,
    MpaApproved { approval_ticket_id: String },
    NotManaged,
    NoRuleMatched,
    AuditOnly,
    Denied,
    NeedApproval,
}

impl RimPolicyOutcome {
    pub fn is_explicitly_authorized(&self) -> bool {
        matches!(self, Self::ExplicitAllow | Self::MpaApproved { .. })
    }

    /// Effective RIM policy outcome for the existing Resolved audit schema.
    /// Preserve the original dedicated reason in RimPolicyOutcome, but never
    /// label NotManaged/AuditOnly as ACCESS_ALLOWED for this protected lane.
    pub fn resolved_decision(&self) -> ResolvedDecisionKind {
        match self {
            Self::ExplicitAllow => ResolvedDecisionKind::Allow,
            Self::MpaApproved { .. } => ResolvedDecisionKind::Approved,
            Self::NoRuleMatched => ResolvedDecisionKind::NoRuleMatched,
            Self::NeedApproval => ResolvedDecisionKind::NeedApproval,
            Self::NotManaged | Self::AuditOnly | Self::Denied => ResolvedDecisionKind::Deny,
        }
    }

    pub fn approval_ticket_id(&self) -> Option<&str> {
        match self {
            Self::MpaApproved { approval_ticket_id } => Some(approval_ticket_id),
            _ => None,
        }
    }
}

/// Admission failures are distinct from evaluated policy denials. The
/// original request ID remains available for a later required DENY handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RimAdmissionReason {
    ContextMismatch,
    NotEnforce,
    EpochOrTransition,
}

#[derive(Debug)]
pub struct RimAdmissionRejected {
    pub stamp: RimRequestStamp,
    pub reason: RimAdmissionReason,
}

/// Owned, non-Clone result; capture the exact decision-time audit policy
/// alongside the unmodified request stamp. No ticket is created here.
#[derive(Debug)]
pub struct RimEvaluatedRequest {
    stamp: RimRequestStamp,
    request: Request,
    outcome: RimPolicyOutcome,
    audit_policy: ResolvedAuditPolicy,
}

impl RimEvaluatedRequest {
    pub fn into_parts(self) -> (RimRequestStamp, Request, RimPolicyOutcome, ResolvedAuditPolicy) {
        (self.stamp, self.request, self.outcome, self.audit_policy)
    }
}

fn context_matches_stamp(req: &Request, stamp: RimRequestStamp) -> bool {
    req.id == stamp.trans_id()
        && req.id != 0
        && req.matches_request_epoch(stamp.epoch())
        && stamp.generation() != 0
        && !req.is_audit
        && req.flag & !2u32 == 0
        && req.raw_action == "CONNECT"
        && req.raw_target == stamp.role().canonical_path()
}

fn approval_matches_scope(ticket: &ApprovedTicket) -> bool {
    // Existing management draft authorization remains rule-based. A draft
    // for another operation must not be consumed to authorize CONNECT.
    !ticket.ticket_id.is_empty() && ticket.op_mask & CONNECT_MASK == CONNECT_MASK
}

fn take_rim_approval(
    fast: &mut FastState,
    rule: &CompiledRule,
    epoch: u32,
    snapshot_epoch: u32,
) -> Option<ApprovedTicket> {
    fast.take_approved_for_epoch_matching(
        &rule.id, epoch, snapshot_epoch, approval_matches_scope,
    )
}

/// Interpret the existing evaluator's first matched rule without running
/// any normal ticket construction/hydration. Only NeedApproval accesses MPA.
fn resolve_rim_decision(
    decision: Decision<'_>,
    epoch: u32,
    take_approval: impl FnOnce(&CompiledRule) -> Option<ApprovedTicket>,
) -> RimPolicyOutcome {
    if epoch == 0 {
        return RimPolicyOutcome::Denied;
    }
    match decision {
        Decision::Pass => RimPolicyOutcome::NotManaged,
        Decision::NoMatchManaged => RimPolicyOutcome::NoRuleMatched,
        Decision::Matched(rule) => match rule.effect {
            Effect::Allow => RimPolicyOutcome::ExplicitAllow,
            Effect::Deny => RimPolicyOutcome::Denied,
            Effect::AuditOnly => RimPolicyOutcome::AuditOnly,
            Effect::NeedApproval => {
                match take_approval(rule) {
                    Some(ticket) if ticket.epoch == epoch && ticket.rule_id == rule.id
                        && approval_matches_scope(&ticket) =>
                    {
                        RimPolicyOutcome::MpaApproved { approval_ticket_id: ticket.ticket_id }
                    }
                    _ => RimPolicyOutcome::NeedApproval,
                }
            }
        },
    }
}

/// Recheck mode while holding the existing epoch publication gate. The
/// closure is synchronous: no await, hashing or TX queue wait under it.
fn with_rim_evaluation_gate<T>(
    writer: &NlWriter,
    epoch: u32,
    enforce: impl FnOnce() -> bool,
    commit: impl FnOnce() -> T,
) -> Result<T, RimAdmissionReason> {
    writer.with_current_ticket_epoch(epoch, || {
        if !enforce() {
            return Err(RimAdmissionReason::NotEnforce);
        }
        Ok(commit())
    }).ok_or(RimAdmissionReason::EpochOrTransition)?
}

/// Evaluate an owned, decoded RIM request, only after the future RX caller
/// has authenticated its source and selected the dedicated ENFORCE lane.
/// This does not grant Kernel authorization or send any message. The
/// eventual RIM_APPROVE publication must independently recheck the gate,
/// and Kernel must validate epoch/registration generation/peer identity.
pub async fn evaluate_rim_request(
    request: RimRequest,
    writer: &NlWriter,
) -> Result<RimEvaluatedRequest, RimAdmissionRejected> {
    let (context, stamp) = request.into_parts();
    let mut req = Request::from_enforce_teal_req(context);
    let rejected = |reason| RimAdmissionRejected { stamp, reason };

    if !context_matches_stamp(&req, stamp) {
        return Err(rejected(RimAdmissionReason::ContextMismatch));
    }
    if !is_enforce() {
        return Err(rejected(RimAdmissionReason::NotEnforce));
    }
    let current = policy_snapshot();
    let epoch = current.epoch;
    if epoch != stamp.epoch() {
        return Err(rejected(RimAdmissionReason::EpochOrTransition));
    }
    with_rim_evaluation_gate(writer, epoch, is_enforce, || ()).map_err(rejected)?;

    invalidate_hash_cache_for_request(&req);
    let ctx = verified_request_context(&mut req, &current).await;
    let decision = evaluate(&current.bundle, &ctx);
    let matched_rule = match &decision {
        Decision::Matched(rule) => Some(*rule),
        _ => None,
    };
    // Capture evidence even for a protected endpoint outside policy scope.
    // Evidence hashing is not itself an authorization check.
    ensure_program_hash(&mut req).await;

    let needs_mpa = matched_rule.is_some_and(|r| r.effect == Effect::NeedApproval);
    let outcome = if needs_mpa {
        let mut state = app_state().lock().await;
        // Same AppState -> publication lock order as final management MPA
        // publication. No await or channel send under either lock. Do not
        // consume a grant while a transition is active or mode has changed.
        with_rim_evaluation_gate(writer, epoch, is_enforce, || {
            resolve_rim_decision(decision, epoch, |rule| {
                take_rim_approval(&mut state.fast, rule, epoch, policy_snapshot().epoch)
            })
        })
    } else {
        with_rim_evaluation_gate(writer, epoch, is_enforce, || {
            resolve_rim_decision(decision, epoch, |_| None)
        })
    };
    let outcome = outcome.map_err(rejected)?;

    let audit_policy = ResolvedAuditPolicy::capture(epoch, matched_rule, chrono::Utc::now());
    Ok(RimEvaluatedRequest { stamp, request: req, outcome, audit_policy })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide::request_to_ctx;
    use crate::netlink::rim::{test_rim_request, RimRole};
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;
    use teal_policy_engine::{errors::CompileWarnings, ir::*, types::{Action, AuditLevel, RuleType}};

    const EPOCH: u32 = 9;

    fn request(role: RimRole) -> (Request, RimRequestStamp) {
        let (req, stamp) = test_rim_request(role).into_parts();
        (Request::from_enforce_teal_req(req), stamp)
    }

    fn rule(role: RimRole, effect: Effect, uid: u32) -> CompiledRule {
        CompiledRule {
            id: "rim-test".into(),
            source_file: None,
            description: None,
            rule_type: RuleType::Standard,
            effect,
            max_uses: 100,
            subject: SubjectMatcher {
                uid: Some(uid),
                required_roles: HashSet::new(),
                origin_program: None,
                origin_script: None,
                origin_applet: None,
                login_context: None,
            },
            time_constraints: Vec::new(),
            object: Some(ObjectMatcher {
                path: Some(PathMatcher::Exact(PathBuf::from(role.canonical_path()))),
                ..ObjectMatcher::default()
            }),
            action_match: ActionMatcher::OneOf(HashSet::from([Action::NetConnect])),
            mpa: (effect == Effect::NeedApproval).then_some(MpaMatcher {
                threshold: 1,
                approver_roles: HashSet::from(["security_officer".into()]),
            }),
            audit: AuditCfg::default(),
            pre_approval: CompiledPreApproval { enabled: true, ttl_sec: 60 },
            audit_level: AuditLevel::Standard,
            out_reason: "RIM fixture".into(),
            ticket_profile: TicketProfile::default(),
        }
    }

    fn bundle(rules: Vec<CompiledRule>) -> CompiledBundle {
        let scope = ManagedScopeIndex::from_rules(&rules);
        CompiledBundle {
            policy: CompiledPolicy { rules, scope, ..default_policy() },
            roles: CompiledRolesCore {
                roles: RoleCatalog { known_roles: HashSet::new(), meta: HashMap::new() },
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

    fn grant(id: &str, rule_id: &str, epoch: u32, op: u32) -> ApprovedTicket {
        ApprovedTicket {
            ticket_id: id.into(), rule_id: rule_id.into(), epoch, op_mask: op,
            ..ApprovedTicket::default()
        }
    }

    fn fast(entries: Vec<ApprovedTicket>) -> FastState {
        FastState {
            drafts: HashMap::new(),
            approved: entries.into_iter().map(|t| (t.ticket_id.clone(), t)).collect(),
        }
    }

    #[test]
    fn c6a3b2a_context_requires_original_identity_and_scope() {
        for role in [RimRole::Admin, RimRole::Pam, RimRole::Notify] {
            let (req, stamp) = request(role);
            assert!(context_matches_stamp(&req, stamp));
            let mut bad = req.clone();
            bad.id += 1;
            assert!(!context_matches_stamp(&bad, stamp));
            let mut bad = req.clone();
            bad.request_epoch = Some(EPOCH + 1);
            assert!(!context_matches_stamp(&bad, stamp));
            let mut bad = req.clone();
            bad.is_audit = true;
            assert!(!context_matches_stamp(&bad, stamp));
            let mut bad = req.clone();
            bad.raw_action = "READ".into();
            assert!(!context_matches_stamp(&bad, stamp));
            let mut bad = req.clone();
            bad.raw_target = "/run/teal/./teald.sock".into();
            assert!(!context_matches_stamp(&bad, stamp));
            let mut bad = req.clone();
            bad.flag = 4;
            assert!(!context_matches_stamp(&bad, stamp));
        }
    }

    #[test]
    fn c6a3b2a_policy_effects_and_audit_mapping() {
        for role in [RimRole::Admin, RimRole::Pam, RimRole::Notify] {
            let (req, _) = request(role);
            for (effect, expected, resolved) in [
                (Effect::Allow, RimPolicyOutcome::ExplicitAllow, ResolvedDecisionKind::Allow),
                (Effect::Deny, RimPolicyOutcome::Denied, ResolvedDecisionKind::Deny),
                (Effect::AuditOnly, RimPolicyOutcome::AuditOnly, ResolvedDecisionKind::Deny),
            ] {
                let b = bundle(vec![rule(role, effect, req.uid)]);
                let ctx = request_to_ctx(&req, &b.roles, None);
                let outcome = resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |_| {
                    panic!("non-MPA must not consume a grant")
                });
                assert_eq!(outcome, expected);
                assert_eq!(outcome.resolved_decision(), resolved);
                assert_eq!(outcome.is_explicitly_authorized(), effect == Effect::Allow);
            }

            let b = bundle(vec![]);
            let ctx = request_to_ctx(&req, &b.roles, None);
            let outcome = resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |_| panic!("no rule"));
            assert_eq!(outcome, RimPolicyOutcome::NotManaged);
            assert!(outcome.resolved_decision().is_policy_denial());

            let b = bundle(vec![rule(role, Effect::Allow, req.uid + 1)]);
            let ctx = request_to_ctx(&req, &b.roles, None);
            let outcome = resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |_| panic!("no rule"));
            assert_eq!(outcome, RimPolicyOutcome::NoRuleMatched);
            assert!(!outcome.is_explicitly_authorized());
        }
    }

    #[test]
    fn c6a3b2a_preserves_first_match_and_rejects_zero_epoch() {
        let (req, stamp) = request(RimRole::Admin);
        let b = bundle(vec![
            rule(stamp.role(), Effect::Deny, req.uid),
            rule(stamp.role(), Effect::Allow, req.uid),
        ]);
        let ctx = request_to_ctx(&req, &b.roles, None);
        assert_eq!(
            resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |_| panic!("not MPA")),
            RimPolicyOutcome::Denied,
        );
        let allow = rule(stamp.role(), Effect::Allow, req.uid);
        assert_eq!(
            resolve_rim_decision(Decision::Matched(&allow), 0, |_| panic!("zero epoch")),
            RimPolicyOutcome::Denied,
        );
    }

    #[test]
    fn c6a3b2a_mpa_is_single_use_and_scope_filtered_before_removal() {
        let (req, stamp) = request(RimRole::Admin);
        let b = bundle(vec![rule(stamp.role(), Effect::NeedApproval, req.uid)]);
        let ctx = request_to_ctx(&req, &b.roles, None);
        let matched = &b.policy.rules[0];
        let mut state = fast(vec![
            grant("old", &matched.id, EPOCH - 1, CONNECT_MASK),
            grant("other", "other-rule", EPOCH, CONNECT_MASK),
            grant("read", &matched.id, EPOCH, Action::Read.to_mask()),
            grant("valid", &matched.id, EPOCH, CONNECT_MASK),
        ]);

        let before = state.approved.clone();
        assert!(take_rim_approval(&mut state, matched, EPOCH, EPOCH + 1).is_none());
        assert_eq!(state.approved, before);

        let outcome = resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |r| {
            take_rim_approval(&mut state, r, EPOCH, EPOCH)
        });
        assert!(outcome.is_explicitly_authorized());
        assert_eq!(outcome.approval_ticket_id(), Some("valid"));
        assert_eq!(outcome.resolved_decision(), ResolvedDecisionKind::Approved);
        assert_eq!(state.approved.len(), 3);
        assert!(!state.approved.contains_key("valid"));

        let remaining = state.approved.clone();
        let outcome = resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |r| {
            take_rim_approval(&mut state, r, EPOCH, EPOCH)
        });
        assert_eq!(outcome, RimPolicyOutcome::NeedApproval);
        assert!(outcome.resolved_decision().is_policy_denial());
        assert_eq!(state.approved, remaining);
    }

    #[tokio::test]
    async fn c6a3b2a_gate_rejects_mpa_consumption_during_transition() {
        use crate::netlink::ticket_transition_test_writer;
        let r = rule(RimRole::Admin, Effect::NeedApproval, 1);
        let mut state = fast(vec![grant("valid", &r.id, EPOCH, CONNECT_MASK)]);
        let (writer, mut rx) = ticket_transition_test_writer(EPOCH);
        let before = state.approved.clone();

        assert_eq!(
            with_rim_evaluation_gate(&writer, EPOCH, || false, || {
                take_rim_approval(&mut state, &r, EPOCH, EPOCH)
            }),
            Err(RimAdmissionReason::NotEnforce),
        );
        assert_eq!(state.approved, before);

        let transition = writer.begin_ticket_transition().unwrap();
        assert_eq!(
            with_rim_evaluation_gate(&writer, EPOCH, || true, || {
                take_rim_approval(&mut state, &r, EPOCH, EPOCH)
            }),
            Err(RimAdmissionReason::EpochOrTransition),
        );
        assert_eq!(state.approved, before);
        drop(transition);

        assert_eq!(
            with_rim_evaluation_gate(&writer, EPOCH - 1, || true, || {
                take_rim_approval(&mut state, &r, EPOCH, EPOCH)
            }),
            Err(RimAdmissionReason::EpochOrTransition),
        );
        assert_eq!(state.approved, before);
        assert!(with_rim_evaluation_gate(&writer, EPOCH, || true, || {
            take_rim_approval(&mut state, &r, EPOCH, EPOCH)
        }).unwrap().is_some());
        assert!(state.approved.is_empty());
        // This phase never queues any response or cache installation.
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn c6a3b2a_login_context_and_roles_remain_policy_constraints() {
        let (mut req, stamp) = request(RimRole::Admin);
        req.session_tty = "pts/1".into();
        let mut r = rule(stamp.role(), Effect::Allow, req.uid);
        r.subject.required_roles.insert("administrator".into());
        r.subject.login_context = Some(LoginContextMatcher {
            source_ip_network: None,
            auth_method: None,
            require_interactive_tty: true,
            bind_registered_session: true,
        });
        let mut b = bundle(vec![r]);
        let session = RegisteredSession {
            uid: req.uid,
            source_ip: None,
            auth_method: Some("password".into()),
            pam_service: "login".into(),
            session_kind: LoginSessionKind::Terminal,
            session_tty: "pts/1".into(),
        };
        let ctx = request_to_ctx(&req, &b.roles, Some(session.clone()));
        assert_eq!(resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |_| None),
            RimPolicyOutcome::NoRuleMatched);
        b.roles.assignments.uid_roles.insert(req.uid, HashSet::from(["administrator".into()]));
        let ctx = request_to_ctx(&req, &b.roles, None);
        assert_eq!(resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |_| None),
            RimPolicyOutcome::NoRuleMatched);
        let ctx = request_to_ctx(&req, &b.roles, Some(session));
        assert_eq!(resolve_rim_decision(evaluate(&b, &ctx), EPOCH, |_| None),
            RimPolicyOutcome::ExplicitAllow);
    }

    #[test]
    fn c6a3b2a_invalid_mpa_grant_cannot_authorize() {
        let r = rule(RimRole::Admin, Effect::NeedApproval, 1);
        for ticket in [
            grant("old", &r.id, EPOCH - 1, CONNECT_MASK),
            grant("wrong", "other-rule", EPOCH, CONNECT_MASK),
            grant("read", &r.id, EPOCH, Action::Read.to_mask()),
            grant("", &r.id, EPOCH, CONNECT_MASK),
        ] {
            assert_eq!(
                resolve_rim_decision(Decision::Matched(&r), EPOCH, |_| Some(ticket)),
                RimPolicyOutcome::NeedApproval,
            );
        }
    }
}

// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
use crate::ir::{AccessContext, CompiledBundle, Decision};
use crate::matchers::rule_matches;

pub fn evaluate<'a>(bundle: &'a CompiledBundle, ctx: &AccessContext) -> Decision<'a> {
    if !bundle.policy.scope.is_request_managed(ctx) {
        return Decision::Pass;
    }

    let allowed_ssh_networks = &bundle.roles.allowed_ssh_networks;
    for r in &bundle.policy.rules {
        if rule_matches(r, allowed_ssh_networks, ctx, bundle.policy.system_type) {
            return Decision::Matched(r);
        }
    }

    Decision::NoMatchManaged
}

#[cfg(test)]
mod managed_scope_decision_tests {
    use super::*;
    use crate::errors::CompileWarnings;
    use crate::ir::{
        ActionMatcher, AuditCfg, CompiledDefaults, CompiledPolicy, CompiledPreApproval,
        CompiledPreApprovalDefaults, CompiledRolesCore, CompiledRule, GroupRoleIndex,
        LoginContextMatcher, LoginSessionKind, ManagedScopeIndex, ObjectMatcher, PathMatcher,
        PolicyVersion, RegisteredSession, RoleCatalog, SubjectMatcher, SubjectRoleIndex,
        TicketProfile,
    };
    use crate::types::{Action, AuditLevel, Effect, RuleType, SystemType};
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;

    fn bundle() -> CompiledBundle {
        let rule = CompiledRule {
            id: "protect-teal".to_string(),
            source_file: None,
            description: None,
            rule_type: RuleType::Standard,
            effect: Effect::Deny,
            max_uses: 1,
            subject: SubjectMatcher {
                uid: Some(0),
                required_roles: HashSet::new(),
                origin_program: None,
                origin_script: None,
                origin_applet: None,
                login_context: None,
            },
            time_constraints: Vec::new(),
            object: Some(ObjectMatcher {
                path: Some(PathMatcher::Exact(PathBuf::from("/etc/teal.d/roles.json"))),
                ..ObjectMatcher::default()
            }),
            action_match: ActionMatcher::OneOf(HashSet::from([Action::Write])),
            mpa: None,
            audit: AuditCfg::default(),
            pre_approval: CompiledPreApproval {
                enabled: false,
                ttl_sec: 0,
            },
            audit_level: AuditLevel::Standard,
            out_reason: "test".to_string(),
            ticket_profile: TicketProfile::default(),
        };
        let rules = vec![rule];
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
                group_assignments: GroupRoleIndex {
                    gid_roles: HashMap::new(),
                    group_roles: HashMap::new(),
                },
                defaults: CompiledDefaults {
                    roles_for_unknown_user: HashSet::new(),
                    deny_if_role_unknown: true,
                },
                allowed_ssh_networks: HashMap::new(),
            },
            warnings: CompileWarnings::default(),
        }
    }

    fn context(uid: u32, path: &str, action: Action) -> AccessContext {
        AccessContext {
            uid,
            subject_roles: HashSet::new(),
            origin_program: None,
            origin_script: None,
            origin_applet: None,
            action,
            object_path: PathBuf::from(path),
            object_new_path: None,
            object_kind: None,
            session_tty: String::new(),
            registered_session: None,
        }
    }

    #[test]
    fn outside_scope_is_pass() {
        assert!(matches!(
            evaluate(&bundle(), &context(0, "/tmp/unmanaged", Action::Write)),
            Decision::Pass
        ));
    }

    #[test]
    fn managed_matching_rule_is_matched() {
        let policy = bundle();
        assert!(matches!(
            evaluate(&policy, &context(0, "/etc/teal.d/roles.json", Action::Write)),
            Decision::Matched(r) if r.id == "protect-teal"
        ));
    }

    #[test]
    fn managed_action_without_rule_is_no_match_managed() {
        let policy = bundle();
        assert!(matches!(
            evaluate(&policy, &context(0, "/etc/teal.d/roles.json", Action::Read)),
            Decision::NoMatchManaged
        ));
    }

    #[test]
    fn managed_path_with_different_uid_is_no_match_managed() {
        let policy = bundle();
        assert!(matches!(
            evaluate(
                &policy,
                &context(1003, "/etc/teal.d/roles.json", Action::Write)
            ),
            Decision::NoMatchManaged
        ));
    }

    #[test]
    fn managed_login_rule_requires_registered_gui_on_workstation() {
        let mut policy = bundle();
        policy.policy.rules[0].effect = Effect::Allow;
        policy.policy.rules[0].subject.login_context = Some(LoginContextMatcher {
            source_ip_network: None,
            auth_method: None,
            require_interactive_tty: true,
            bind_registered_session: true,
        });
        policy.policy.system_type = SystemType::Workstation;
        let mut ctx = context(0, "/etc/teal.d/roles.json", Action::Write);
        ctx.session_tty = "/dev/null".into();
        assert!(matches!(evaluate(&policy, &ctx), Decision::NoMatchManaged));
        ctx.registered_session = Some(RegisteredSession {
            uid: 1000,
            source_ip: None,
            auth_method: Some("password".into()),
            pam_service: "lightdm".into(),
            session_kind: LoginSessionKind::Gui,
            session_tty: ":0".into(),
        });
        assert!(
            matches!(evaluate(&policy, &ctx), Decision::Matched(r) if r.effect == Effect::Allow)
        );
        policy.policy.system_type = SystemType::Server;
        assert!(matches!(evaluate(&policy, &ctx), Decision::NoMatchManaged));
        ctx.session_tty = "/dev/pts/0".into();
        assert!(matches!(evaluate(&policy, &ctx), Decision::Matched(_)));
        ctx.registered_session = None;
        assert!(matches!(evaluate(&policy, &ctx), Decision::NoMatchManaged));
    }
}

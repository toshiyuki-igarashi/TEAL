// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::errors::{CompileError, CompileWarnings};
use crate::ir::CompiledRolesCore;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawManagement {
    pub controls: RawMgmtControls,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawMgmtControls {
    pub start: RawMgmtControl,
    pub stop: RawMgmtControl,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_update: Option<RawMgmtControl>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flush: Option<RawMgmtControl>,

    /// Optional, explicitly MPA-protected daemon shutdown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shutdown: Option<RawMgmtControl>,

    /// 未配送通知管理。省略時は管理操作を許可しない (fail-closed)。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<RawMgmtControl>,

    /// Read-only Guard diagnostics. Omission denies access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_verify: Option<RawMgmtControl>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawMgmtControl {
    #[serde(default)]
    pub description: Option<String>,

    /// 起案可能ロール名一覧（スキーマ: initiator_roles）
    pub initiator_roles: Vec<String>,

    pub mpa: RawMgmtMpa,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawMgmtMpa {
    pub enabled: bool,

    /// enabled=true の場合に必須（compile時に検査）
    #[serde(default)]
    pub threshold: Option<u32>,

    /// enabled=true の場合に必須（compile時に検査）
    #[serde(default)]
    pub approver_roles: Option<Vec<String>>,

    /// enabled=true の場合に必須（compile時に検査）
    #[serde(default)]
    pub timeout_minutes: Option<u32>,
}

/// ===== Compiled =====
/// 目的:
/// - role名 -> UID集合 へ解決して高速化
/// - start/stop の設定を正規化（enabled=false でも扱いやすく）
/// - semantic validation を compile 時に集約

#[derive(Debug, Clone)]
pub struct CompiledManagement {
    pub controls: CompiledMgmtControls,
}

#[derive(Debug, Clone)]
pub struct CompiledMgmtControls {
    pub start: CompiledMgmtControl,
    pub stop: CompiledMgmtControl,
    pub policy_update: Option<CompiledMgmtControl>,
    pub flush: Option<CompiledMgmtControl>,
    pub shutdown: Option<CompiledMgmtControl>,
    /// None は notify 管理操作を許可しないことを表す。
    pub notify: Option<CompiledMgmtControl>,
    pub guard_verify: Option<CompiledMgmtControl>,
}

#[derive(Debug, Clone)]
pub struct CompiledMgmtControl {
    pub description: Option<String>,

    /// 起案可能UID集合（initiator_roles を roles 展開した結果）
    pub initiator_uids: HashSet<u32>,

    pub mpa: CompiledMgmtMpa,
}

#[derive(Debug, Clone)]
pub enum CompiledMgmtMpa {
    Disabled,
    Enabled(CompiledMgmtMpaEnabled),
}

#[derive(Debug, Clone)]
pub struct CompiledMgmtMpaEnabled {
    /// 必要承認数
    pub threshold: u32,

    /// 承認に必要な管理ロール集合
    pub approver_roles: HashSet<String>,

    /// Pending の有効期限（分）
    pub timeout_minutes: u32,
}

/// START / STOP を指す管理アクション（teald 側のコマンドと1対1）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MgmtAction {
    Start,
    Stop,
}

type RoleUidResolver<'a> = dyn FnMut(&str, &str) -> Result<HashSet<u32>, CompileError> + 'a;

// role参照の解決：management.roles を優先、無ければ CompiledRoles にフォールバック
fn lookup_uids_in_compiled_roles(roles: &CompiledRolesCore, role_name: &str) -> HashSet<u32> {
    let mut uids = HashSet::new();

    // uid -> roles(HashSet<String>) を全走査して逆引き
    for (uid, role_set) in roles.assignments.uid_roles.iter() {
        if role_set.contains(role_name) {
            uids.insert(*uid);
        }
    }

    uids
}

pub fn compile_management(
    raw: RawManagement,
    roles: &CompiledRolesCore,
) -> Result<(CompiledManagement, CompileWarnings), CompileError> {
    let mut warnings = CompileWarnings::default();

    // ---- helpers ----

    fn validate_role_name(name: &str) -> Result<(), String> {
        // ^[a-zA-Z][a-zA-Z0-9_:\-\.]{0,63}$
        if name.is_empty() {
            return Err("empty".into());
        }
        if name.len() > 64 {
            return Err(format!("too long (len={})", name.len()));
        }
        let bytes = name.as_bytes();
        if !bytes[0].is_ascii_alphabetic() {
            return Err("first char must be ASCII alphabetic".into());
        }
        for &b in bytes.iter() {
            let ok = (b as char).is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
            if !ok {
                return Err(format!("invalid char: 0x{:02x}", b));
            }
        }
        Ok(())
    }

    let mut resolve_role_uids =
        |role_name: &str, context: &str| -> Result<HashSet<u32>, CompileError> {
            // CompiledRoles から逆引き
            let uids = lookup_uids_in_compiled_roles(roles, role_name);
            if !uids.is_empty() {
                return Ok(uids);
            }

            // どこにも存在しない
            Err(CompileError::UnknownRoleReferenced {
                role: role_name.to_string(),
                context: context.to_string(),
            })
        };

    // ---- control(start/stop/policy_update/flush/notify) をコンパイル ----

    fn compile_control(
        which: &str,
        c: RawMgmtControl,
        warnings: &mut CompileWarnings,
        resolve_role_uids: &mut RoleUidResolver<'_>,
    ) -> Result<CompiledMgmtControl, CompileError> {
        let ctx_base = format!("management.controls.{}", which);

        // initiator_roles
        if c.initiator_roles.is_empty() {
            return Err(CompileError::InvalidField(
                "management.controls.*.initiator_roles",
                "initiator_roles must be non-empty".into(),
            ));
        }

        let mut initiator_uids = HashSet::<u32>::new();
        let mut seen_roles = HashSet::<String>::new();

        for role_name in c.initiator_roles.iter() {
            if let Err(reason) = validate_role_name(role_name) {
                return Err(CompileError::InvalidRoleName {
                    name: role_name.clone(),
                    reason: format!("invalid initiator_roles ref: {}", reason),
                });
            }
            if !seen_roles.insert(role_name.clone()) {
                warnings.warn(format!(
                    "{}.initiator_roles: duplicate role '{}' removed",
                    ctx_base, role_name
                ));
                continue;
            }
            initiator_uids.extend(resolve_role_uids(
                role_name,
                &format!("{}.initiator_roles", ctx_base),
            )?);
        }

        if initiator_uids.is_empty() {
            return Err(CompileError::InvalidValue(format!(
                "{}.initiator_roles resolved to empty uid set",
                ctx_base
            )));
        }

        // mpa
        let mpa = compile_mpa(which, &ctx_base, c.mpa, warnings, resolve_role_uids)?;

        Ok(CompiledMgmtControl {
            description: c.description,
            initiator_uids,
            mpa,
        })
    }

    fn compile_mpa(
        which: &str,
        ctx_base: &str,
        mpa: RawMgmtMpa,
        warnings: &mut CompileWarnings,
        resolve_role_uids: &mut RoleUidResolver<'_>,
    ) -> Result<CompiledMgmtMpa, CompileError> {
        let _ = which; // 将来 start/stop で追加制約を入れる場合に使う

        if !mpa.enabled {
            return Ok(CompiledMgmtMpa::Disabled);
        }

        // enabled=true のとき必須
        let threshold = mpa.threshold.ok_or(CompileError::MissingField(
            "management.controls.*.mpa.threshold",
        ))?;

        let approver_roles = mpa
            .approver_roles
            .as_ref()
            .ok_or(CompileError::MissingField(
                "management.controls.*.mpa.approver_roles",
            ))?;

        let timeout_minutes = mpa.timeout_minutes.ok_or(CompileError::MissingField(
            "management.controls.*.mpa.timeout_minutes",
        ))?;

        // 範囲チェック（スキーマに合わせる）
        if !(1..=32).contains(&threshold) {
            return Err(CompileError::InvalidValue(format!(
                "{}.mpa.threshold out of range (1..=32): {}",
                ctx_base, threshold
            )));
        }

        if !(1..=1440).contains(&timeout_minutes) {
            return Err(CompileError::InvalidValue(format!(
                "{}.mpa.timeout_minutes out of range (1..=1440): {}",
                ctx_base, timeout_minutes
            )));
        }

        if approver_roles.is_empty() {
            return Err(CompileError::InvalidField(
                "management.controls.*.mpa.approver_roles",
                "approver_roles must be non-empty when enabled=true".into(),
            ));
        }

        // approver_roles -> approver_uids
        let mut approver_uids = HashSet::<u32>::new();
        let mut seen = HashSet::<String>::new();

        for role_name in approver_roles.iter() {
            if let Err(reason) = validate_role_name(role_name) {
                return Err(CompileError::InvalidRoleName {
                    name: role_name.clone(),
                    reason: format!("invalid approver_roles ref: {}", reason),
                });
            }
            if !seen.insert(role_name.clone()) {
                warnings.warn(format!(
                    "{}.mpa.approver_roles: duplicate role '{}' removed",
                    ctx_base, role_name
                ));
                continue;
            }

            approver_uids.extend(resolve_role_uids(
                role_name,
                &format!("{}.mpa.approver_roles", ctx_base),
            )?);
        }

        if approver_uids.is_empty() {
            return Err(CompileError::InvalidValue(format!(
                "{}.mpa.approver_roles resolved to empty uid set",
                ctx_base
            )));
        }

        // セマンティクス：threshold が満たせない設定はエラー（運用事故防止）
        if threshold as usize > approver_uids.len() {
            return Err(CompileError::InvalidValue(format!(
                "{}.mpa.threshold={} is greater than distinct approver uids={}",
                ctx_base,
                threshold,
                approver_uids.len()
            )));
        }

        let approver_roles: HashSet<String> = mpa
            .approver_roles
            .as_ref()
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default();

        Ok(CompiledMgmtMpa::Enabled(CompiledMgmtMpaEnabled {
            threshold,
            approver_roles,
            timeout_minutes,
        }))
    }

    // 1. 必須項目 (start / stop)
    let start = compile_control(
        "start",
        raw.controls.start,
        &mut warnings,
        &mut resolve_role_uids,
    )?;
    let stop = compile_control(
        "stop",
        raw.controls.stop,
        &mut warnings,
        &mut resolve_role_uids,
    )?;

    // 2. 任意項目 (policy_update)
    let policy_update = match raw.controls.policy_update {
        Some(c) => Some(compile_control(
            "policy_update",
            c,
            &mut warnings,
            &mut resolve_role_uids,
        )?),
        None => None,
    };

    // 3. 任意項目 (flush)
    let flush = match raw.controls.flush {
        Some(c) => Some(compile_control(
            "flush",
            c,
            &mut warnings,
            &mut resolve_role_uids,
        )?),
        None => None,
    };

    // 4. 任意項目 (notify)。従来の管理操作と同じロール解決・MPA 検証を適用。
    let notify = match raw.controls.notify {
        Some(c) => Some(compile_control(
            "notify",
            c,
            &mut warnings,
            &mut resolve_role_uids,
        )?),
        None => None,
    };

    // Read-only diagnostics have no MPA flow. Reject inconsistent settings
    // rather than silently ignoring an enabled MPA policy or granting root access.
    let guard_verify = match raw.controls.guard_verify {
        Some(c) => {
            if c.mpa.enabled {
                return Err(CompileError::InvalidValue(
                    "management.controls.guard_verify.mpa.enabled must be false".into(),
                ));
            }
            let control = compile_control(
                "guard_verify",
                c,
                &mut warnings,
                &mut resolve_role_uids,
            )?;
            if control.initiator_uids.contains(&0) {
                return Err(CompileError::InvalidValue(
                    "management.controls.guard_verify must not authorize UID 0".into(),
                ));
            }
            Some(control)
        }
        None => None,
    };

    // SHUTDOWN is optional for compatibility, but never a single-party action.
    // A valid configuration must be satisfiable for each eligible initiator
    // using distinct, non-root approver UIDs other than that initiator.
    let shutdown = match raw.controls.shutdown {
        Some(c) => {
            if !c.mpa.enabled {
                return Err(CompileError::InvalidValue(
                    "management.controls.shutdown.mpa.enabled must be true".into(),
                ));
            }
            let control = compile_control(
                "shutdown",
                c,
                &mut warnings,
                &mut resolve_role_uids,
            )?;
            if control.initiator_uids.contains(&0) {
                return Err(CompileError::InvalidValue(
                    "management.controls.shutdown must not authorize UID 0".into(),
                ));
            }
            let CompiledMgmtMpa::Enabled(mpa) = &control.mpa else {
                return Err(CompileError::InvalidValue(
                    "management.controls.shutdown requires MPA".into(),
                ));
            };
            let mut approver_uids = HashSet::new();
            for role in &mpa.approver_roles {
                approver_uids.extend(resolve_role_uids(
                    role,
                    "management.controls.shutdown.mpa.approver_roles",
                )?);
            }
            if approver_uids.contains(&0) {
                return Err(CompileError::InvalidValue(
                    "management.controls.shutdown must not authorize UID 0 as approver".into(),
                ));
            }
            for initiator in &control.initiator_uids {
                let independent_count =
                    approver_uids.iter().filter(|uid| *uid != initiator).count();
                if independent_count < mpa.threshold as usize {
                    return Err(CompileError::InvalidValue(format!(
                        "management.controls.shutdown.mpa.threshold cannot be met independently of initiator UID {initiator}"
                    )));
                }
                // MpaState::is_fulfilled also requires ALL configured roles.
                for role in &mpa.approver_roles {
                    let role_uids = resolve_role_uids(
                        role, "management.controls.shutdown.mpa.approver_roles",
                    )?;
                    if !role_uids.iter().any(|uid| uid != initiator) {
                        return Err(CompileError::InvalidValue(format!(
                            "management.controls.shutdown.mpa role {role} cannot be covered independently of initiator UID {initiator}"
                        )));
                    }
                }
            }
            Some(control)
        }
        None => None,
    };

    let compiled = CompiledManagement {
        controls: CompiledMgmtControls {
            start,
            stop,
            policy_update,
            flush,
            shutdown,
            notify,
            guard_verify,
        },
    };

    Ok((compiled, warnings))
}

#[cfg(test)]
mod notify_tests {
    use super::*;
    use crate::ir::{CompiledDefaults, GroupRoleIndex, RoleCatalog, SubjectRoleIndex};
    use serde_json::{json, Value};
    use std::collections::HashMap;

    fn roles() -> CompiledRolesCore {
        let mut assignments = SubjectRoleIndex::default();
        assignments
            .uid_roles
            .insert(1001, HashSet::from(["ops".into()]));
        assignments
            .uid_roles
            .insert(1002, HashSet::from(["security".into()]));
        CompiledRolesCore {
            roles: RoleCatalog {
                known_roles: HashSet::from(["ops".into(), "security".into()]),
                meta: HashMap::new(),
            },
            assignments,
            group_assignments: GroupRoleIndex::default(),
            defaults: CompiledDefaults {
                roles_for_unknown_user: HashSet::new(),
                deny_if_role_unknown: true,
            },
            allowed_ssh_networks: HashMap::new(),
        }
    }

    fn management_json(notify: Option<Value>) -> Value {
        let mut data = json!({
            "controls": {
                "start": {"initiator_roles": ["ops"], "mpa": {"enabled": false}},
                "stop":  {"initiator_roles": ["ops"], "mpa": {"enabled": false}}
            }
        });
        if let Some(notify) = notify {
            data["controls"]["notify"] = notify;
        }
        data
    }

    fn guard_json(control: Option<Value>) -> Value {
        let mut value = management_json(None);
        if let Some(control) = control {
            value["controls"]["guard_verify"] = control;
        }
        value
    }

    fn shutdown_json(control: Option<Value>) -> Value {
        let mut value = management_json(None);
        if let Some(control) = control {
            value["controls"]["shutdown"] = control;
        }
        value
    }

    fn shutdown_control(initiators: &[&str], approvers: &[&str], threshold: u32) -> Value {
        json!({
            "initiator_roles": initiators,
            "mpa": {"enabled": true, "threshold": threshold,
                "approver_roles": approvers, "timeout_minutes": 30}
        })
    }

    #[test]
    fn c5c5f1_shutdown_optional_and_requires_mpa() {
        let raw: RawManagement = serde_json::from_value(shutdown_json(None)).unwrap();
        assert!(raw.controls.shutdown.is_none());
        assert!(serde_json::to_value(&raw).unwrap()["controls"].get("shutdown").is_none());
        let (compiled, _) = compile_management(raw, &roles()).unwrap();
        assert!(compiled.controls.shutdown.is_none());

        let raw = serde_json::from_value(shutdown_json(Some(
            shutdown_control(&["ops"], &["security"], 1)
        ))).unwrap();
        let (compiled, _) = compile_management(raw, &roles()).unwrap();
        let control = compiled.controls.shutdown.unwrap();
        assert_eq!(control.initiator_uids, HashSet::from([1001]));
        let CompiledMgmtMpa::Enabled(mpa) = control.mpa else { panic!("MPA required") };
        assert_eq!(mpa.threshold, 1);
        assert_eq!(mpa.approver_roles, HashSet::from(["security".into()]));
        assert_eq!(mpa.timeout_minutes, 30);
    }

    #[test]
    fn c5c5f1_shutdown_rejects_invalid_or_non_independent_mpa() {
        for control in [
            json!({"initiator_roles": ["ops"], "mpa": {"enabled": false}}),
            shutdown_control(&["ops"], &["ops"], 1),
            shutdown_control(&["ops"], &["ops", "security"], 2),
            shutdown_control(&["ops", "security"], &["security"], 1),
            shutdown_control(&["ops"], &["security"], 0),
            shutdown_control(&["ops"], &["nonexistent"], 1),
        ] {
            let raw = serde_json::from_value(shutdown_json(Some(control))).unwrap();
            assert!(compile_management(raw, &roles()).is_err());
        }

        let mut root_roles = roles();
        root_roles.assignments.uid_roles.insert(0, HashSet::from(["ops".into()]));
        let raw = serde_json::from_value(shutdown_json(Some(
            shutdown_control(&["ops"], &["security"], 1)
        ))).unwrap();
        assert!(compile_management(raw, &root_roles).is_err());
        let raw = serde_json::from_value(shutdown_json(Some(
            shutdown_control(&["security"], &["ops"], 1)
        ))).unwrap();
        assert!(compile_management(raw, &root_roles).is_err());

        // Although the threshold alone is reachable, every required role
        // must be covered by independent approvers.
        let raw: RawManagement = serde_json::from_value(shutdown_json(Some(
            shutdown_control(&["ops", "security"], &["ops", "security"], 1)
        ))).unwrap();
        assert!(compile_management(raw.clone(), &roles()).is_err());

        // Overlap remains legal when independent voters cover every role.
        let mut overlapping = roles();
        overlapping.assignments.uid_roles.insert(1001, HashSet::from(["ops".into(), "security".into()]));
        overlapping.assignments.uid_roles.insert(1002, HashSet::from(["ops".into(), "security".into()]));
        assert!(compile_management(raw, &overlapping).is_ok());
    }

    #[test]
    fn c5c5f1_shutdown_schema_requires_enabled_complete_mpa() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../../schema/management_v1_0.schema.json"
        )).unwrap();
        let validate = |value| crate::schema::validate_against_schema(&value, &schema);
        assert!(validate(shutdown_json(None)).is_ok());
        assert!(validate(shutdown_json(Some(
            shutdown_control(&["ops"], &["security"], 1)
        ))).is_ok());
        for control in [
            json!({"initiator_roles": ["ops"], "mpa": {"enabled": false}}),
            json!({"initiator_roles": ["ops"], "mpa": {"enabled": true}}),
            shutdown_control(&["ops"], &["security"], 0),
            shutdown_control(&["ops"], &[], 1),
        ] {
            assert!(validate(shutdown_json(Some(control))).is_err());
        }
    }

    #[test]
    fn c3a2_guard_verify_optional_and_resolves_own_roles() {
        let raw: RawManagement = serde_json::from_value(guard_json(None)).unwrap();
        assert!(raw.controls.guard_verify.is_none());
        assert!(serde_json::to_value(&raw).unwrap()["controls"].get("guard_verify").is_none());
        let (compiled, _) = compile_management(raw, &roles()).unwrap();
        assert!(compiled.controls.guard_verify.is_none());
        let raw = serde_json::from_value(guard_json(Some(json!({
            "initiator_roles": ["security"], "mpa": {"enabled": false}
        })))).unwrap();
        let (compiled, _) = compile_management(raw, &roles()).unwrap();
        let control = compiled.controls.guard_verify.unwrap();
        assert_eq!(control.initiator_uids, HashSet::from([1002]));
        assert!(matches!(control.mpa, CompiledMgmtMpa::Disabled));
    }

    #[test]
    fn c3a2_guard_verify_rejects_mpa_unknown_role_and_root() {
        for control in [
            json!({"initiator_roles": ["security"], "mpa": {"enabled": true,
                "threshold": 1, "approver_roles": ["ops"], "timeout_minutes": 30}}),
            json!({"initiator_roles": ["nonexistent"], "mpa": {"enabled": false}}),
            json!({"initiator_roles": [], "mpa": {"enabled": false}}),
        ] {
            let raw = serde_json::from_value(guard_json(Some(control))).unwrap();
            assert!(compile_management(raw, &roles()).is_err());
        }
        let mut root_roles = roles();
        root_roles.assignments.uid_roles.insert(0, HashSet::from(["security".into()]));
        let raw = serde_json::from_value(guard_json(Some(json!({
            "initiator_roles": ["security"], "mpa": {"enabled": false}
        })))).unwrap();
        assert!(compile_management(raw, &root_roles).is_err());
    }

    #[test]
    fn c3a2_guard_verify_schema_matches_compiler_contract() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../../schema/management_v1_0.schema.json"
        )).unwrap();
        let validate = |value: Value| crate::schema::validate_against_schema(&value, &schema);
        assert!(validate(guard_json(None)).is_ok());
        assert!(validate(guard_json(Some(json!({
            "initiator_roles": ["security"], "mpa": {"enabled": false}
        })))).is_ok());
        for control in [
            json!({"initiator_roles": ["security"], "mpa": {"enabled": true,
                "threshold": 1, "approver_roles": ["ops"], "timeout_minutes": 30}}),
            json!({"initiator_roles": ["security"]}),
            json!({"initiator_roles": [], "mpa": {"enabled": false}}),
        ] {
            assert!(validate(guard_json(Some(control))).is_err());
        }
    }

    #[test]
    fn old_management_without_notify_remains_valid_and_denies_notify() {
        let raw: RawManagement = serde_json::from_value(management_json(None)).unwrap();
        assert!(raw.controls.notify.is_none());
        let encoded = serde_json::to_value(&raw).unwrap();
        assert!(encoded["controls"].get("notify").is_none());

        let (compiled, _) = compile_management(raw, &roles()).unwrap();
        assert!(compiled.controls.notify.is_none());
    }

    #[test]
    fn notify_resolves_its_own_initiator_roles_not_start_roles() {
        let raw: RawManagement = serde_json::from_value(management_json(Some(json!({
            "description": "Manage undelivered notifications",
            "initiator_roles": ["security"],
            "mpa": {"enabled": false}
        }))))
        .unwrap();
        let (compiled, _) = compile_management(raw, &roles()).unwrap();
        let notify = compiled.controls.notify.unwrap();
        assert_eq!(notify.initiator_uids, HashSet::from([1002]));
        assert!(!notify.initiator_uids.contains(&1001));
        assert!(matches!(notify.mpa, CompiledMgmtMpa::Disabled));
    }

    #[test]
    fn notify_mpa_enabled_compiles_with_existing_control_validation() {
        let raw: RawManagement = serde_json::from_value(management_json(Some(json!({
            "initiator_roles": ["ops"],
            "mpa": {
                "enabled": true,
                "threshold": 1,
                "approver_roles": ["security"],
                "timeout_minutes": 30
            }
        }))))
        .unwrap();
        let (compiled, _) = compile_management(raw, &roles()).unwrap();
        let notify = compiled.controls.notify.unwrap();
        match notify.mpa {
            CompiledMgmtMpa::Enabled(mpa) => {
                assert_eq!(mpa.threshold, 1);
                assert_eq!(mpa.timeout_minutes, 30);
                assert_eq!(mpa.approver_roles, HashSet::from(["security".into()]));
            }
            CompiledMgmtMpa::Disabled => panic!("notify MPA was unexpectedly disabled"),
        }
    }

    #[test]
    fn unknown_notify_initiator_role_fails_compilation() {
        let raw: RawManagement = serde_json::from_value(management_json(Some(json!({
            "initiator_roles": ["nonexistent_role"],
            "mpa": {"enabled": false}
        }))))
        .unwrap();
        assert!(matches!(
            compile_management(raw, &roles()),
            Err(CompileError::UnknownRoleReferenced { .. })
        ));
    }

    #[test]
    fn notify_mpa_threshold_exceeding_available_approvers_is_rejected() {
        let raw: RawManagement = serde_json::from_value(management_json(Some(json!({
            "initiator_roles": ["ops"],
            "mpa": {
                "enabled": true,
                "threshold": 2,
                "approver_roles": ["security"],
                "timeout_minutes": 30
            }
        }))))
        .unwrap();
        assert!(compile_management(raw, &roles()).is_err());
    }

    #[test]
    fn unknown_management_control_remains_rejected() {
        let mut value = management_json(None);
        value["controls"]["unexpected_action"] = json!({
            "initiator_roles": ["ops"],
            "mpa": {"enabled": false}
        });
        assert!(serde_json::from_value::<RawManagement>(value).is_err());
    }
}

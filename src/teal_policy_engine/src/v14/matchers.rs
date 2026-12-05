// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
use chrono::{Datelike, Local, NaiveDateTime, Timelike};
use ipnetwork::IpNetwork;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use crate::ir::{
    AccessContext, ActionMatcher, CompiledRule, LoginContextMatcher, LoginSessionKind, ObjectKind,
    ObjectMatcher, PathMatcher, RegisteredSession, SubjectMatcher, TimeConstraintMatcher,
};
use crate::types::{Action, SystemType};

pub fn rule_matches(
    rule: &CompiledRule,
    allowed_ssh_networks: &HashMap<u32, Vec<IpNetwork>>,
    ctx: &AccessContext,
    system_type: SystemType,
) -> bool {
    // .as_deref() を使うことで、Option<PathBuf> を Option<&Path> に変換できます
    if match_object(
        &rule.object,
        &ctx.object_path,
        ctx.object_new_path.as_deref(),
        ctx.object_kind,
    ) && match_action(&rule.action_match, ctx.action)
    {
        if !match_time_constraints(&rule.time_constraints) {
            return false;
        }

        match_subject(&rule.subject, allowed_ssh_networks, ctx, system_type)
    } else {
        false
    }
}

/// 時間制約は OR 条件。空なら時間制約なし。
/// 曜日・時刻は teald のホストローカル時間で評価する。
/// 週番号は ISO 8601 (月曜開始、1月4日を含む週が第1週)。
fn match_time_constraints(constraints: &[TimeConstraintMatcher]) -> bool {
    if constraints.is_empty() {
        return true;
    }

    match_time_constraints_at(constraints, Local::now().naive_local())
}

/// 指定されたローカル日時での時間制約判定（単体テスト用の純粋関数）。
fn match_time_constraints_at(constraints: &[TimeConstraintMatcher], now: NaiveDateTime) -> bool {
    if constraints.is_empty() {
        return true;
    }

    let minutes = now.hour() * 60 + now.minute();
    let date = now.date();

    constraints.iter().any(|c| {
        let start = c.start_minutes_from_midnight;
        let end = c.end_minutes_from_midnight;

        // 0は不正。start == endは曖昧なので無効とする。
        if c.week_interval == 0 || start >= 24 * 60 || end > 24 * 60 || start == end {
            return false;
        }

        // 第1週を起点に毎N週を許可する (1, 1+N, 1+2N, ...)。
        let matches_start_date = |start_date: chrono::NaiveDate| {
            (c.allowed_days.is_empty() || c.allowed_days.contains(&start_date.weekday()))
                && (start_date.iso_week().week() - 1) % c.week_interval == 0
        };

        if start < end {
            // 同日内: [start, end)
            start <= minutes && minutes < end && matches_start_date(date)
        } else if minutes >= start {
            // 日付跨ぎの開始側（例: 日曜23:00）
            matches_start_date(date)
        } else if minutes < end {
            // 日付跨ぎの終了側（例: 翌月曜01:00）
            // 周期・曜日は『開始日』で判定する（ISO年境界も同様）。
            date.pred_opt().is_some_and(matches_start_date)
        } else {
            false
        }
    })
}

fn match_subject(
    m: &SubjectMatcher,
    allowed_ssh_networks: &HashMap<u32, Vec<IpNetwork>>,
    ctx: &AccessContext,
    system_type: SystemType,
) -> bool {
    // 1) uid match
    if let Some(rule_uid) = m.uid {
        if ctx.uid != rule_uid {
            return false;
        }
    }

    // 2) roles match (OR)
    if !m.required_roles.is_empty()
        && !m
            .required_roles
            .iter()
            .any(|r| ctx.subject_roles.contains(r))
    {
        return false;
    }

    // 3) origin_program match
    if let Some(rule_pm) = m.origin_program.as_ref() {
        let ctx_prog = match ctx.origin_program.as_ref() {
            Some(p) => p,
            None => return false,
        };
        if !pathmatcher_matches(rule_pm, ctx_prog.as_path()) {
            return false;
        }
    }

    // 4) origin_script match
    if let Some(rule_pm) = m.origin_script.as_ref() {
        let ctx_script = match ctx.origin_script.as_ref() {
            Some(p) => p,
            None => return false,
        };
        if !pathmatcher_matches(rule_pm, ctx_script.as_path()) {
            return false;
        }
    }

    // 5) origin_applet match
    if let Some(rule_applet) = m.origin_applet.as_ref() {
        let ctx_applet = match ctx.origin_applet.as_ref() {
            Some(a) => a,
            None => return false,
        };
        if rule_applet != ctx_applet {
            return false;
        }
    }

    // 6) ログインコンテキストのチェック (別関数に委譲)
    if let Some(login_ctx) = &m.login_context {
        if !match_login_context(
            login_ctx,
            allowed_ssh_networks,
            &ctx.session_tty,
            ctx.registered_session.as_ref(),
            system_type,
        ) {
            return false;
        }
    }

    true
}

/// カーネル由来の実行時TTY。短い名前と /dev/ 付きの表記を許容する。
/// PAM_TTY や環境変数からの DISPLAY を実行時TTYの代用にしない。
fn is_cui_terminal(tty: &str) -> bool {
    let tty = tty.strip_prefix("/dev/").unwrap_or(tty);

    let number = tty
        .strip_prefix("pts/")
        .or_else(|| tty.strip_prefix("pts"))
        .or_else(|| tty.strip_prefix("tty"));

    number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// 登録時のサービスと接続元の整合性を確認し、roles.json のUID別CIDRを評価する。
fn is_ssh_source_allowed(
    allowed_ssh_networks: &HashMap<u32, Vec<IpNetwork>>,
    session: &RegisteredSession,
) -> bool {
    match (
        session.pam_service.as_str(),
        session.session_kind,
        session.source_ip.as_deref(),
    ) {
        ("sshd", LoginSessionKind::Terminal, Some(ip)) => {
            let Ok(addr) = ip.parse::<IpAddr>() else {
                return false;
            };
            match allowed_ssh_networks.get(&session.uid) {
                Some(nets) => nets.iter().any(|net| net.contains(addr)),
                None => true, // 制限未設定のUIDは有効なIPなら許容
            }
        }
        ("login", LoginSessionKind::Terminal, None) | ("lightdm", LoginSessionKind::Gui, None) => {
            true
        }
        _ => false,
    }
}

/// 通常ルールと将来のManagement操作で共有するログインコンテキスト評価。
/// registered_session は Audit SID / Login UID を照合済みのファクトに限る。
/// GUI所属は人間による操作そのものの証明ではない。
pub fn match_login_context(
    login_ctx: &LoginContextMatcher,
    allowed_ssh_networks: &HashMap<u32, Vec<IpNetwork>>,
    session_tty: &str,
    registered_session: Option<&RegisteredSession>,
    system_type: SystemType,
) -> bool {
    let cui = is_cui_terminal(session_tty);
    let gui = matches!(system_type, SystemType::Workstation)
        && registered_session.is_some_and(|s| s.session_kind == LoginSessionKind::Gui);

    if login_ctx.require_interactive_tty && !cui && !gui {
        return false;
    }

    // 明示的なファクト要求、またはTTYの代わりにGUI所属を用いる場合は
    // 必ず台帳に紐付ける。TTYだけのルールは従来の独立した条件として維持する。
    let requires_session = login_ctx.bind_registered_session
        || login_ctx.auth_method.is_some()
        || login_ctx.source_ip_network.is_some()
        || (login_ctx.require_interactive_tty && !cui);
    if !requires_session {
        return true;
    }

    // Server / Workstation とも未登録セッションの救済は行わない。
    let Some(session) = registered_session else {
        return false;
    };

    if !is_ssh_source_allowed(allowed_ssh_networks, session) {
        return false;
    }

    if let Some(required_auth) = &login_ctx.auth_method {
        if session.auth_method.as_ref() != Some(required_auth) {
            return false;
        }
    }

    if let Some(network) = &login_ctx.source_ip_network {
        let Some(addr) = session
            .source_ip
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
        else {
            return false;
        };
        if !network.contains(addr) {
            return false;
        }
    }

    true
}

// 例：PathMatcher 側に合わせて実装（あなたの PathMatcher 定義に合わせて調整）
fn pathmatcher_matches(pm: &PathMatcher, path: &Path) -> bool {
    match pm {
        PathMatcher::Exact(p) => path == p.as_path(),
        PathMatcher::Prefix(prefix) => path.starts_with(prefix),
        PathMatcher::Glob { matcher, .. } => matcher.is_match(path),
    }
}

fn match_object(
    om: &Option<ObjectMatcher>,
    object_path: &Path,
    object_new_path: Option<&Path>,
    object_kind: Option<ObjectKind>,
) -> bool {
    // 1. ルールに object 定義がない (subject_only) 場合はパス評価をスキップ
    let matcher = match om {
        Some(m) => m,
        None => return true,
    };

    // 2. path (Source) の評価
    if let Some(ref pm) = matcher.path {
        if !pathmatcher_matches(pm, object_path) {
            return false;
        }
    }

    // 3. new_path (Destination) の評価
    // ルールが new_path を定義している場合、必ず実値が必要
    if let Some(ref pm) = matcher.new_path {
        match object_new_path {
            Some(new_p) => {
                if !pathmatcher_matches(pm, new_p) {
                    return false;
                }
            }
            // ルールは「移動先」を条件にしているのに、
            // 実行時に移動先が指定されていない（例: 普通のREAD操作）場合は不一致とみなす
            None => return false,
        }
    }

    // 4. kind (ObjectKind) の評価
    if let Some(ref rule_kind) = matcher.kind {
        if let Some(ref ctx_kind) = object_kind {
            if ctx_kind != rule_kind {
                return false;
            }
        }
    }

    true
}

fn match_action(m: &ActionMatcher, action: Action) -> bool {
    match m {
        ActionMatcher::Any => true,
        ActionMatcher::OneOf(set) => set.contains(&action),
    }
}

#[cfg(test)]
mod time_constraint_tests {
    use super::*;
    use chrono::{NaiveDate, Weekday};
    use std::collections::HashSet;

    fn at(y: i32, m: u32, d: u32, h: u32, min: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(h, min, 0)
            .unwrap()
    }

    fn monday_morning(interval: u32) -> TimeConstraintMatcher {
        TimeConstraintMatcher {
            allowed_days: HashSet::from([Weekday::Mon]),
            start_minutes_from_midnight: 9 * 60,
            end_minutes_from_midnight: 10 * 60,
            week_interval: interval,
        }
    }

    #[test]
    fn no_constraints() {
        assert!(match_time_constraints_at(&[], at(2026, 11, 2, 9, 0)));
    }

    #[test]
    fn every_two_iso_weeks() {
        let c = monday_morning(2);
        assert!(match_time_constraints_at(
            &[c.clone()],
            at(2026, 11, 2, 9, 0)
        )); // 第45週
        assert!(!match_time_constraints_at(
            &[c.clone()],
            at(2026, 11, 9, 9, 0)
        )); // 第46週
        assert!(match_time_constraints_at(
            &[c.clone()],
            at(2026, 11, 16, 9, 0)
        )); // 第47週
        assert!(!match_time_constraints_at(&[c], at(2026, 11, 16, 10, 0))); // 終了時刻は含まない
    }

    #[test]
    fn iso_week_resets_at_new_iso_year() {
        let c = monday_morning(2);
        assert!(match_time_constraints_at(
            &[c.clone()],
            at(2026, 12, 28, 9, 30)
        )); // 2026-W53
        assert!(match_time_constraints_at(&[c], at(2027, 1, 4, 9, 30))); // 2027-W01
    }

    #[test]
    fn overnight_uses_start_day_week_number() {
        let c = TimeConstraintMatcher {
            allowed_days: HashSet::from([Weekday::Sun]),
            start_minutes_from_midnight: 23 * 60,
            end_minutes_from_midnight: 2 * 60,
            week_interval: 2,
        };
        assert!(match_time_constraints_at(
            &[c.clone()],
            at(2027, 1, 10, 23, 30)
        )); // 2027-W01
        assert!(match_time_constraints_at(
            &[c.clone()],
            at(2027, 1, 11, 1, 0)
        )); // 月曜W02でも許可
        assert!(!match_time_constraints_at(&[c], at(2027, 1, 11, 2, 0)));
    }

    #[test]
    fn invalid_interval_fails_closed() {
        let c = monday_morning(0);
        assert!(!match_time_constraints_at(&[c], at(2026, 11, 2, 9, 30)));
    }
}

#[cfg(test)]
mod login_context_tests {
    use super::*;

    fn session(service: &str, kind: LoginSessionKind, ip: Option<&str>) -> RegisteredSession {
        RegisteredSession {
            uid: 1000,
            source_ip: ip.map(str::to_owned),
            auth_method: Some("password".into()),
            pam_service: service.into(),
            session_kind: kind,
            session_tty: if kind == LoginSessionKind::Gui {
                ":0"
            } else {
                "ssh"
            }
            .into(),
        }
    }

    fn strict() -> LoginContextMatcher {
        LoginContextMatcher {
            source_ip_network: None,
            auth_method: None,
            require_interactive_tty: true,
            bind_registered_session: true,
        }
    }

    #[test]
    fn kernel_tty_names() {
        for tty in [
            "pts0",
            "pts1",
            "pts12",
            "pts/0",
            "pts/1",
            "/dev/pts/0",
            "/dev/pts/1",
            "tty3",
            "/dev/tty3",
        ] {
            assert!(is_cui_terminal(tty), "valid terminal rejected: {tty:?}");
        }

        for tty in [
            "",
            "none",
            "/dev/null",
            ":0",
            "ssh",
            "pts",
            "pts/",
            "ptsabc",
            "pts/abc",
            "pts1abc",
            "tty",
            "ttyfake",
        ] {
            assert!(!is_cui_terminal(tty), "invalid terminal accepted: {tty:?}");
        }
    }

    #[test]
    fn registered_gui_is_interactive_only_on_workstation_without_tty() {
        let gui = session("lightdm", LoginSessionKind::Gui, None);
        let nets = HashMap::new();
        for tty in ["", "/dev/null", ":0"] {
            assert!(match_login_context(
                &strict(),
                &nets,
                tty,
                Some(&gui),
                SystemType::Workstation
            ));
            assert!(!match_login_context(
                &strict(),
                &nets,
                tty,
                Some(&gui),
                SystemType::Server
            ));
        }
        for ty in [SystemType::Server, SystemType::Workstation] {
            assert!(match_login_context(
                &strict(),
                &nets,
                "/dev/pts/0",
                Some(&gui),
                ty
            ));
        }
    }

    #[test]
    fn terminal_requires_actual_tty_when_requested() {
        let ssh = session("sshd", LoginSessionKind::Terminal, Some("192.0.2.10"));
        let local = session("login", LoginSessionKind::Terminal, None);
        for ty in [SystemType::Server, SystemType::Workstation] {
            assert!(match_login_context(
                &strict(),
                &HashMap::new(),
                "pts/1",
                Some(&ssh),
                ty
            ));
            assert!(match_login_context(
                &strict(),
                &HashMap::new(),
                "/dev/tty3",
                Some(&local),
                ty
            ));
            assert!(!match_login_context(
                &strict(),
                &HashMap::new(),
                "/dev/null",
                Some(&ssh),
                ty
            ));
        }
    }

    #[test]
    fn binding_never_rescues_unregistered_sessions() {
        let mut rule = strict();
        for ty in [SystemType::Server, SystemType::Workstation] {
            for tty in ["/dev/pts/0", ":0", "/dev/null", ""] {
                assert!(!match_login_context(&rule, &HashMap::new(), tty, None, ty));
            }
        }
        rule.require_interactive_tty = false;
        assert!(!match_login_context(
            &rule,
            &HashMap::new(),
            "",
            None,
            SystemType::Workstation
        ));
    }

    #[test]
    fn tty_only_and_binding_only_remain_distinct() {
        let mut rule = strict();
        rule.bind_registered_session = false;
        let nets = HashMap::new();
        assert!(match_login_context(
            &rule,
            &nets,
            "pts/0",
            None,
            SystemType::Workstation
        ));
        assert!(!match_login_context(
            &rule,
            &nets,
            ":0",
            None,
            SystemType::Workstation
        ));
        let gui = session("lightdm", LoginSessionKind::Gui, None);
        assert!(match_login_context(
            &rule,
            &nets,
            "",
            Some(&gui),
            SystemType::Workstation
        ));
        rule.bind_registered_session = true;
        rule.require_interactive_tty = false;
        let ssh = session("sshd", LoginSessionKind::Terminal, Some("192.0.2.10"));
        assert!(match_login_context(
            &rule,
            &nets,
            "",
            Some(&ssh),
            SystemType::Server
        ));
    }

    #[test]
    fn roles_and_rule_cidr_and_auth_are_conjunctive() {
        let ssh = session("sshd", LoginSessionKind::Terminal, Some("192.0.2.10"));
        let nets = HashMap::from([(1000, vec!["192.0.2.0/24".parse::<IpNetwork>().unwrap()])]);
        let mut rule = strict();
        rule.auth_method = Some("password".into());
        rule.source_ip_network = Some("192.0.2.0/25".parse().unwrap());
        assert!(match_login_context(
            &rule,
            &nets,
            "pts/0",
            Some(&ssh),
            SystemType::Server
        ));
        let outside = session("sshd", LoginSessionKind::Terminal, Some("192.0.2.200"));
        assert!(!match_login_context(
            &rule,
            &nets,
            "pts/0",
            Some(&outside),
            SystemType::Server
        ));
        let outside = session("sshd", LoginSessionKind::Terminal, Some("198.51.100.10"));
        assert!(!match_login_context(
            &strict(),
            &nets,
            "pts/0",
            Some(&outside),
            SystemType::Server
        ));
        rule.auth_method = Some("publickey".into());
        assert!(!match_login_context(
            &rule,
            &nets,
            "pts/0",
            Some(&ssh),
            SystemType::Server
        ));
        let gui = session("lightdm", LoginSessionKind::Gui, None);
        assert!(match_login_context(
            &strict(),
            &nets,
            "",
            Some(&gui),
            SystemType::Workstation
        ));
        rule.auth_method = None;
        assert!(!match_login_context(
            &rule,
            &nets,
            "",
            Some(&gui),
            SystemType::Workstation
        ));
    }

    #[test]
    fn invalid_source_fails_even_without_uid_cidr() {
        let nets = HashMap::new();
        for ip in [None, Some("invalid")] {
            let ssh = session("sshd", LoginSessionKind::Terminal, ip);
            assert!(!match_login_context(
                &strict(),
                &nets,
                "pts/0",
                Some(&ssh),
                SystemType::Server
            ));
        }
        let invalid = session("systemd-user", LoginSessionKind::Gui, None);
        assert!(!match_login_context(
            &strict(),
            &nets,
            "",
            Some(&invalid),
            SystemType::Workstation
        ));
    }

    #[test]
    fn explicit_facts_cannot_be_silently_ignored_without_bind_flag() {
        let mut rule = strict();
        rule.bind_registered_session = false;
        rule.auth_method = Some("password".into());
        assert!(!match_login_context(
            &rule,
            &HashMap::new(),
            "pts/0",
            None,
            SystemType::Server
        ));
        rule.auth_method = None;
        rule.source_ip_network = Some("192.0.2.0/24".parse().unwrap());
        assert!(!match_login_context(
            &rule,
            &HashMap::new(),
            "pts/0",
            None,
            SystemType::Server
        ));
    }
}

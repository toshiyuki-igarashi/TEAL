// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! RIM_FINAL evidence is an observation, not a policy evaluation, ticket,
//! notification trigger or successful CONNECT. Never enrich from a live PID.

use super::{get_hostname, EvidenceManager};
use super::schema::{AuditLogEntry, AuthInfo, LogType, ObjectInfo, RimCanonicalPathSource,
    RimFinalEvidence, RimRegistrationObservation, SubjectInfo, SyscallContext};
use crate::netlink::rim_final::{RimFinalEvent, RimFinalRoleValue};
use std::sync::OnceLock;
use uuid::Uuid;

/// Cached once for the daemon lifetime. If unavailable, keep the original
/// observation with null boot_id rather than inventing a correlation key.
pub(crate) fn boot_id() -> Option<Uuid> {
    static BOOT_ID: OnceLock<Option<Uuid>> = OnceLock::new();
    *BOOT_ID.get_or_init(|| {
        let result = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(anyhow::Error::from)
            .and_then(|value| Uuid::parse_str(value.trim()).map_err(anyhow::Error::from));
        match result {
            Ok(id) => Some(id),
            Err(error) => {
                eprintln!("[WARN] RIM audit boot identity unavailable: {error}");
                None
            }
        }
    })
}

fn role_path(role: RimFinalRoleValue) -> Option<&'static str> {
    match role {
        RimFinalRoleValue::Admin => Some("/run/teal/teald.sock"),
        RimFinalRoleValue::Pam => Some("/run/teal/teal_pam.sock"),
        RimFinalRoleValue::Notify => Some("/run/teal/teal-notify.sock"),
        RimFinalRoleValue::None | RimFinalRoleValue::Unknown => None,
    }
}

impl EvidenceManager {
    pub(crate) async fn enqueue_rim_final(&self, event: RimFinalEvent) -> anyhow::Result<()> {
        self.send_entry_checked(entry(event, boot_id())?).await
    }
}

fn entry(event: RimFinalEvent, boot_id: Option<Uuid>) -> anyhow::Result<AuditLogEntry> {
    let ts = chrono::DateTime::<chrono::Utc>::from_timestamp(
        (event.event_time_ns / 1_000_000_000) as i64,
        (event.event_time_ns % 1_000_000_000) as u32,
    ).ok_or_else(|| anyhow::anyhow!("invalid RIM_FINAL event timestamp"))?;
    // A known peer role describes the listener; if no peer was observed the
    // requested role may provide a canonical display label only. Never
    // reinterpret an explicitly unknown peer as the requested identity.
    let (path, source, inode) = match event.peer_role {
        Some(role) => match role_path(role) {
            Some(path) => (path, RimCanonicalPathSource::PeerRole, event.peer),
            None => ("unknown", RimCanonicalPathSource::Unavailable, event.peer),
        },
        None => match role_path(event.requested_role) {
            Some(path) => (path, RimCanonicalPathSource::RequestedRole, event.candidate),
            None => ("unknown", RimCanonicalPathSource::Unavailable, event.candidate),
        },
    };
    Ok(AuditLogEntry {
        ver: "1.7".into(),
        id: Uuid::new_v4().to_string(),
        log_type: LogType::RimFinal,
        ts,
        host: get_hostname(),
        epoch: event.terminal.epoch,
        transaction_id: event.request.map(|stamp| stamp.trans_id),
        syscall_context: SyscallContext {
            uid: event.effective_uid,
            // Do not reinterpret kernel identity using a later user mapping.
            user: event.effective_uid.to_string(),
            pid: event.tgid,
            action: "CONNECT".into(),
            subject: SubjectInfo {
                path: "unknown".into(),
                hash: "HASH_NOT_CALCULATED".into(),
                applet: None,
                script_path: None,
                args: None,
                session_tty: None,
            },
            object: ObjectInfo {
                // This is a role-derived display path, not the input path.
                kind: "unix_socket_role".into(),
                path: path.into(),
                inode: inode.map_or(0, |value| value.ino),
                device_id: inode.map_or(0, |value| u64::from(value.dev)),
                new_path: None,
                new_inode: None,
                new_device_id: None,
            },
        },
        environment_context: None,
        auth_info: AuthInfo::RimFinal {
            rim: Box::new(RimFinalEvidence {
                boot_id,
                registration: RimRegistrationObservation::Unverified,
                canonical_path_source: source,
                event,
            }),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::rim_final::{self, Origin, Outcome, Reason, Stage};

    #[test]
    fn c6a3c3c3e1a_final_candidate_uses_bound_epoch_not_terminal_epoch() {
        let mut event = rim_final::test_event();
        let boot = Uuid::new_v4();
        let original_stamp = event.request.unwrap();
        event.terminal.epoch += 1;
        event.outcome = Outcome::Deny;
        event.reason = Reason::RoleMismatch;
        event.peer_role = Some(RimFinalRoleValue::Notify);
        event.stage_errno = Some(-13);
        let record = entry(event, Some(boot)).unwrap();
        let key = record.rim_correlation_candidate().unwrap();
        assert_eq!(key.boot_id, boot);
        assert_eq!(key.request, original_stamp);
        assert_ne!(key.request.epoch, record.epoch);
        let AuthInfo::RimFinal { rim } = &record.auth_info else { panic!("wrong record"); };
        assert_eq!(rim.registration, RimRegistrationObservation::Unverified);
        let mut json = serde_json::to_value(record).unwrap();
        json["transaction_id"] = serde_json::json!(999);
        let inconsistent: AuditLogEntry = serde_json::from_value(json).unwrap();
        assert!(inconsistent.rim_correlation_candidate().is_none());
    }

    #[test]
    fn c6a3c3c3e1a_final_candidate_excludes_unbound_and_inconsistent_observations() {
        use rim_final::Route;
        let boot = Some(Uuid::new_v4());
        let original = rim_final::test_event();
        assert!(entry(original.clone(), None).unwrap().rim_correlation_candidate().is_none());
        assert!(entry(original.clone(), Some(Uuid::nil())).unwrap().rim_correlation_candidate().is_none());
        for case in 0..7 {
            let mut event = original.clone();
            match case {
                0 => { event.request = None; event.origin = Origin::Owner; }
                1 => { event.request = None; event.origin = Origin::NoArmedProof; }
                2 => event.route = Some(Route::Audit),
                3 => event.request.as_mut().unwrap().generation += 1,
                4 => event.request.as_mut().unwrap().role = RimFinalRoleValue::Notify,
                5 => event.terminal.rx_portid += 1,
                _ => event.outcome = Outcome::BypassAudit,
            }
            // Even inconsistent observations read from JSON cannot supply a
            // candidate; evidence itself remains an independent record.
            let record = entry(event, boot).unwrap();
            assert!(record.rim_correlation_candidate().is_none(), "case {case}");
        }
    }

    #[test]
    fn c6a3c3c3e1a_candidate_identity_distinguishes_boot_generation_epoch_id_role() {
        let original = rim_final::test_event();
        let boot = Uuid::new_v4();
        let key = entry(original.clone(), Some(boot)).unwrap().rim_correlation_candidate().unwrap();
        assert_ne!(key, entry(original.clone(), Some(Uuid::new_v4())).unwrap()
            .rim_correlation_candidate().unwrap());
        for change in 0..4 {
            let mut e = original.clone();
            let request = e.request.as_mut().unwrap();
            match change {
                0 => {
                    request.generation += 1;
                    e.selection.generation = request.generation;
                    e.terminal.generation = request.generation;
                }
                1 => request.epoch += 1,
                2 => request.trans_id += 1,
                _ => {
                    request.role = RimFinalRoleValue::Pam;
                    e.requested_role = RimFinalRoleValue::Pam;
                }
            }
            let changed = entry(e, Some(boot)).unwrap().rim_correlation_candidate().unwrap();
            assert_ne!(key, changed);
        }
    }

    #[tokio::test]
    async fn c6a3c3c3e1a_policy_and_final_share_only_unverified_candidate() {
        use super::super::schema::{RimPolicyEvidence, RimPolicyDecision};
        use crate::types::{Request, PendingEntry, ResolvedAuditPolicy, ResolvedResponse,
            CacheQueueOutcome, ResolvedDecisionKind, ResponseQueueOutcome};
        use teal_policy_engine::types::Effect;
        let (context, stamp) = crate::netlink::rim::test_rim_request(
            crate::netlink::rim::RimRole::Admin).into_parts();
        let req = Request::from_enforce_teal_req(context);
        let policy = ResolvedAuditPolicy::capture(stamp.epoch(), None, chrono::Utc::now());
        let pending = PendingEntry::from_resolved_audit(&req, policy, Effect::Allow);
        let boot = Uuid::new_v4();
        let mut event = rim_final::test_event();
        let request = event.request.as_mut().unwrap();
        request.trans_id = stamp.trans_id();
        request.epoch = stamp.epoch();
        request.generation = stamp.generation();
        event.selection.epoch = stamp.epoch();
        event.terminal.epoch = stamp.epoch() + 1;
        event.outcome = Outcome::Deny;
        event.reason = Reason::RuntimeInvalid;
        event.stage_errno = Some(-13);
        let metadata = RimPolicyEvidence {
            boot_id: Some(boot), registration: RimRegistrationObservation::Unverified,
            request: *request, outcome: RimPolicyDecision::ExplicitAllow,
        };
        let (manager, mut queue) = EvidenceManager::isolated_test_manager(2);
        let response = ResolvedResponse {
            policy_decision: ResolvedDecisionKind::Allow, approval_ticket_id: None,
            primary: ResponseQueueOutcome::ApproveQueued, mpa_epoch_rejected: false,
            fallback_deny: None, cache: CacheQueueOutcome::NotRequested,
        };
        // Final can be observed before policy evidence is enqueued. Neither
        // constructor waits for, modifies, or suppresses the other record.
        manager.send_entry_checked(entry(event, Some(boot)).unwrap()).await.unwrap();
        manager.enqueue_resolved_slow_path(LogType::AccessAllowed, Effect::Allow, None,
            &pending, response, Some(metadata.clone())).await.unwrap();
        let final_record = queue.recv().await.unwrap();
        let policy_record = queue.recv().await.unwrap();
        let a = final_record.rim_correlation_candidate().unwrap();
        let b = policy_record.rim_correlation_candidate().unwrap();
        assert_eq!(a, b);
        assert_ne!(policy_record.epoch, final_record.epoch);
        assert_ne!(policy_record.id, final_record.id);
        assert_eq!(policy_record.log_type, LogType::AccessAllowed);
        assert_eq!(final_record.log_type, LogType::RimFinal);
        let AuthInfo::SlowPath { policy_eval, .. } = &policy_record.auth_info
            else { panic!("expected policy record"); };
        assert_eq!(policy_eval.rim_policy.as_ref(), Some(&metadata));
        let AuthInfo::RimFinal { rim } = &final_record.auth_info
            else { panic!("expected final record"); };
        assert_eq!(rim.registration, RimRegistrationObservation::Unverified);
        assert_eq!(rim.event.outcome, Outcome::Deny);
        let mut json = serde_json::to_value(policy_record).unwrap();
        // Legacy record has no stamp; transaction_id alone cannot correlate.
        json["policy_eval"].as_object_mut().unwrap().remove("rim_policy");
        let legacy: AuditLogEntry = serde_json::from_value(json).unwrap();
        assert!(legacy.rim_correlation_candidate().is_none());
    }

    #[test]
    fn c6a3c3c3c_final_record_roundtrip_preserves_observation() {
        let mut original = rim_final::test_event();
        original.terminal.epoch += 1;
        original.outcome = Outcome::Deny;
        original.reason = Reason::RuntimeInvalid;
        original.stage_errno = Some(-13);
        let boot = Uuid::new_v4();
        let record = entry(original.clone(), Some(boot)).unwrap();
        assert_eq!(record.epoch, original.terminal.epoch);
        assert_eq!(record.transaction_id, original.request.map(|stamp| stamp.trans_id));
        assert_eq!(record.ts.timestamp_nanos_opt().unwrap() as u64, original.event_time_ns);
        assert_eq!(record.syscall_context.subject.path, "unknown");
        assert_eq!(record.syscall_context.uid, original.effective_uid);
        assert_eq!(record.syscall_context.pid, original.tgid);
        let json = serde_json::to_value(record).unwrap();
        assert_eq!(json["type"], "RIM_FINAL");
        assert_eq!(json["rim"]["registration"], "UNVERIFIED");
        assert!(json.get("ticket_context").is_none());
        assert!(json.get("policy_eval").is_none());
        assert!(json.get("kernel_rejection").is_none());
        let restored: AuditLogEntry = serde_json::from_value(json.clone()).unwrap();
        assert!(!crate::ai::collector::is_target_for_ai(&restored));
        let AuthInfo::RimFinal { rim } = restored.auth_info else { panic!("wrong record"); };
        assert_eq!(rim.event, original);
        assert_eq!(rim.boot_id, Some(boot));
        for key in ["policy_eval", "mpa_proof", "ticket_context", "kernel_rejection"] {
            let mut ambiguous = json.clone();
            ambiguous[key] = serde_json::json!({});
            assert!(serde_json::from_value::<AuditLogEntry>(ambiguous).is_err());
        }
    }

    #[test]
    fn c6a3c3c3c_missing_request_boot_and_peer_are_not_fabricated() {
        let mut event = rim_final::test_event();
        event.request = None;
        event.origin = Origin::NoArmedProof;
        event.stage = Stage::End;
        event.outcome = Outcome::NotReached;
        event.reason = Reason::Unspecified;
        event.peer_role = None;
        event.peer = None;
        let record = entry(event.clone(), None).unwrap();
        assert_eq!(record.transaction_id, None);
        let AuthInfo::RimFinal { rim } = record.auth_info else { panic!("wrong record"); };
        assert_eq!(rim.event, event);
        assert_eq!(rim.boot_id, None);
        assert_eq!(rim.canonical_path_source, RimCanonicalPathSource::RequestedRole);

        event.peer_role = Some(RimFinalRoleValue::Unknown);
        event.stage = Stage::Commit;
        event.outcome = Outcome::Deny;
        event.reason = Reason::UnknownPeer;
        event.stage_errno = Some(-13);
        let record = entry(event, None).unwrap();
        assert_eq!(record.syscall_context.object.path, "unknown");
        let AuthInfo::RimFinal { rim } = record.auth_info else { panic!("wrong record"); };
        assert_eq!(rim.canonical_path_source, RimCanonicalPathSource::Unavailable);
    }
    #[tokio::test]
    async fn c6a3c3c3c_closed_evidence_queue_rejects_final_handoff() {
        let (manager, rx) = EvidenceManager::isolated_test_manager(1);
        drop(rx);
        assert!(manager.enqueue_rim_final(rim_final::test_event()).await.is_err());
    }

}

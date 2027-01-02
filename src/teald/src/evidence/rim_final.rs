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
fn boot_id() -> Option<Uuid> {
    static BOOT_ID: OnceLock<Option<Uuid>> = OnceLock::new();
    *BOOT_ID.get_or_init(|| {
        let result = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(anyhow::Error::from)
            .and_then(|value| Uuid::parse_str(value.trim()).map_err(anyhow::Error::from));
        match result {
            Ok(id) => Some(id),
            Err(error) => {
                eprintln!("[WARN] RIM_FINAL boot identity unavailable: {error}");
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

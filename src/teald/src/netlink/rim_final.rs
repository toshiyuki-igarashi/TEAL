// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! RIM_FINAL v1 is a kernel observation, not an authorization request,
//! response, reusable proof or ticket. Decoding does not authenticate a
//! daemon generation or prove that a CONNECT syscall succeeded.

use super::{Genlmsghdr, TealAttr, TealCmd};
use anyhow::{Context, Result};
use TealAttr::*;

pub const RIM_FINAL_VERSION: u16 = 1;
pub const INFO_RIM_FINAL: u8 = 3;

macro_rules! wire_enum {
    ($name:ident, $ty:ident, { $($variant:ident = $value:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        #[repr($ty)]
        pub enum $name { $($variant = $value),+ }
        impl $name {
            fn from_wire(value: $ty) -> Result<Self> {
                match value {
                    $($value => Ok(Self::$variant),)+
                    _ => anyhow::bail!("invalid RIM_FINAL {}={value}", stringify!($name)),
                }
            }
        }
    };
}

wire_enum!(RimFinalRoleValue, i32, { Unknown = -1, None = 0, Admin = 1, Pam = 2, Notify = 3 });
wire_enum!(Stage, u8, { Admission = 1, Commit = 2, End = 3 });
wire_enum!(Outcome, u8, { Deny = 1, Allow = 2, BypassAudit = 3, BypassDisabled = 4, NotReached = 5 });
wire_enum!(Reason, u8, {
    Unspecified = 0, RouteDenied = 1, CaptureFailed = 2, RequestBuildFailed = 3,
    RequestAdmissionFailed = 4, RequestPublicationFailed = 5, ResponseDeniedOrUnavailable = 6,
    ResponseInterrupted = 7, ProofArmFailed = 8, OwnerArmFailed = 9, UnknownPeer = 10,
    RuntimeInvalid = 11, RoleMismatch = 12, ProofInvalid = 13, IdentityMismatch = 14,
    ExplicitConsumed = 15, OwnerConsumed = 16,
});
wire_enum!(Origin, u8, { NoArmedProof = 0, Explicit = 1, Owner = 2 });
wire_enum!(Route, u8, { Bypass = 0, Audit = 1, Dedicated = 2, OwnerNotify = 3, Deny = 4 });

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuntimeObservation {
    pub epoch: u32,
    pub generation: u64,
    pub rx_portid: u32,
    pub enforce: bool,
    pub ready: bool,
    pub transitioning: bool,
    pub disabled: bool,
}

impl RuntimeObservation {
    fn new(epoch: u32, generation: u64, rx_portid: u32, flags: u8) -> Result<Self> {
        anyhow::ensure!(flags & !0x0f == 0, "unknown RIM_FINAL runtime flags");
        anyhow::ensure!(generation != 0 && rx_portid != 0, "zero RIM_FINAL registration");
        // Recovery and mode transitions are observations. Do not substitute
        // the current daemon epoch or require ENFORCE/READY for every event.
        Ok(Self {
            epoch, generation, rx_portid, enforce: flags & 1 != 0,
            ready: flags & 2 != 0, transitioning: flags & 4 != 0, disabled: flags & 8 != 0,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InodeObservation {
    pub dev: u32,
    pub ino: u64,
}

/// Observation only; deliberately not a RimRequestStamp (authorization).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RequestObservation {
    pub trans_id: u64,
    pub epoch: u32,
    pub generation: u64,
    pub role: RimFinalRoleValue,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RimFinalEvent {
    pub version: u16,
    pub event_id: u64,
    pub event_time_ns: u64,
    pub stage: Stage,
    pub outcome: Outcome,
    pub reason: Reason,
    pub origin: Origin,
    pub requested_role: RimFinalRoleValue,
    pub peer_role: Option<RimFinalRoleValue>,
    pub route: Option<Route>,
    pub stage_errno: Option<i32>,
    pub capture_errno: Option<i32>,
    pub candidate: Option<InodeObservation>,
    pub peer: Option<InodeObservation>,
    pub selection: RuntimeObservation,
    pub terminal: RuntimeObservation,
    pub request: Option<RequestObservation>,
    pub tgid: u32,
    pub thread_pid: u32,
    pub real_uid: u32,
    pub effective_uid: u32,
}

// (attribute, native-endian scalar width, mandatory). Empty UNSPEC is
// repeatable u64 alignment padding. No other attribute is accepted.
const FIELDS: &[(TealAttr, usize, bool)] = &[
    (InfoEvt, 1, true), (RimFinalVersion, 2, true), (RimFinalEventId, 8, true),
    (EventTimeNs, 8, true), (RimFinalStage, 1, true), (RimFinalOutcome, 1, true),
    (RimFinalReason, 1, true), (RimFinalOrigin, 1, true), (RimFinalRequestedRole, 4, true),
    (Pid, 4, true), (Uid, 4, true), (RimFinalRealUid, 4, true), (RimFinalThreadPid, 4, true),
    (RimFinalSelectionEpoch, 4, true), (RimFinalSelectionGeneration, 8, true),
    (RimFinalSelectionRxPortid, 4, true), (RimFinalSelectionFlags, 1, true),
    (KernelEpoch, 4, true), (RimFinalTerminalGeneration, 8, true),
    (RimFinalTerminalRxPortid, 4, true), (RimFinalTerminalFlags, 1, true),
    (RimFinalPeerRole, 4, false), (RimFinalRoute, 1, false), (RimFinalStageErrno, 4, false),
    (RimFinalCaptureErrno, 4, false), (RimFinalCandidateDev, 4, false), (RimFinalCandidateIno, 8, false),
    (RimFinalPeerDev, 4, false), (RimFinalPeerIno, 8, false),
    (TransId, 8, false), (ReqEpoch, 4, false), (RimGeneration, 8, false), (RimRole, 1, false),
];

/// Any dedicated payload marker selects the strict decoder (including
/// malformed/missing discriminators). Neither legacy INFO nor ordinary REQ
/// may reinterpret a marked event.
pub(super) fn has_final_marker(msg: &Genlmsghdr<TealCmd, TealAttr>) -> bool {
    msg.get_attr_handle().iter().any(|a| {
        let ty = a.nla_type.nla_type;
        let bytes: &[u8] = a.nla_payload.as_ref();
        matches!(ty, RimFinalVersion | RimFinalEventId | RimFinalStage | RimFinalOutcome |
            RimFinalReason | RimFinalOrigin | RimFinalRequestedRole | RimFinalPeerRole |
            RimFinalRoute | RimFinalStageErrno | RimFinalCaptureErrno | RimFinalCandidateDev |
            RimFinalCandidateIno | RimFinalPeerDev | RimFinalPeerIno | RimFinalSelectionEpoch |
            RimFinalSelectionGeneration | RimFinalSelectionRxPortid | RimFinalSelectionFlags |
            RimFinalTerminalGeneration | RimFinalTerminalRxPortid | RimFinalTerminalFlags |
            RimFinalRealUid | RimFinalThreadPid)
            || (ty == InfoEvt && bytes.first() == Some(&INFO_RIM_FINAL))
    })
}

fn pair(dev: Option<u32>, ino: Option<u64>) -> Result<Option<InodeObservation>> {
    match (dev, ino) {
        (None, None) => Ok(None),
        (Some(dev), Some(ino)) => Ok(Some(InodeObservation { dev, ino })),
        _ => anyhow::bail!("partial RIM_FINAL inode identity"),
    }
}

pub fn decode(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<RimFinalEvent> {
    anyhow::ensure!(msg.cmd == TealCmd::Info && msg.version == 1, "wrong RIM_FINAL command/version");
    let handle = msg.get_attr_handle();
    let mut fields: [Option<&[u8]>; FIELDS.len()] = [None; FIELDS.len()];
    for attr in handle.iter() {
        let ty = attr.nla_type.nla_type;
        let bytes: &[u8] = attr.nla_payload.as_ref();
        anyhow::ensure!(!attr.nla_type.nla_nested && !attr.nla_type.nla_network_order,
            "invalid RIM_FINAL attribute flags: {ty:?}");
        if ty == Unspec {
            anyhow::ensure!(bytes.is_empty(), "nonempty RIM_FINAL padding");
            continue;
        }
        let index = FIELDS.iter().position(|(field, _, _)| *field == ty)
            .with_context(|| format!("unexpected RIM_FINAL attribute {ty:?}"))?;
        anyhow::ensure!(fields[index].replace(bytes).is_none(), "duplicate RIM_FINAL attribute {ty:?}");
        anyhow::ensure!(bytes.len() == FIELDS[index].1, "invalid RIM_FINAL attribute width: {ty:?}");
    }
    for (index, (ty, _, required)) in FIELDS.iter().enumerate() {
        anyhow::ensure!(!*required || fields[index].is_some(), "missing RIM_FINAL attribute {ty:?}");
    }
    let field = |ty| fields[FIELDS.iter().position(|(field, _, _)| *field == ty).expect("known field")];
    macro_rules! opt {
        ($field:ident, $ty:ty) => {
            field($field).map(|bytes| <$ty>::from_ne_bytes(bytes.try_into().expect("validated width")))
        };
    }
    macro_rules! req {
        ($field:ident, $ty:ty) => { opt!($field, $ty).context(concat!("missing ", stringify!($field)))? };
    }
    anyhow::ensure!(req!(InfoEvt, u8) == INFO_RIM_FINAL, "wrong RIM_FINAL discriminator");
    let version = req!(RimFinalVersion, u16);
    anyhow::ensure!(version == RIM_FINAL_VERSION, "unsupported RIM_FINAL version {version}");
    let event_id = req!(RimFinalEventId, u64);
    anyhow::ensure!(event_id != 0, "zero RIM_FINAL event ID");
    let stage = Stage::from_wire(req!(RimFinalStage, u8))?;
    let outcome = Outcome::from_wire(req!(RimFinalOutcome, u8))?;
    let reason = Reason::from_wire(req!(RimFinalReason, u8))?;
    let origin = Origin::from_wire(req!(RimFinalOrigin, u8))?;
    let requested_role = RimFinalRoleValue::from_wire(req!(RimFinalRequestedRole, i32))?;
    let peer_role = opt!(RimFinalPeerRole, i32).map(RimFinalRoleValue::from_wire).transpose()?;
    let route = opt!(RimFinalRoute, u8).map(Route::from_wire).transpose()?;
    let stage_errno = opt!(RimFinalStageErrno, i32);
    let capture_errno = opt!(RimFinalCaptureErrno, i32);
    let candidate = pair(opt!(RimFinalCandidateDev, u32), opt!(RimFinalCandidateIno, u64))?;
    let peer = pair(opt!(RimFinalPeerDev, u32), opt!(RimFinalPeerIno, u64))?;
    let selection = RuntimeObservation::new(req!(RimFinalSelectionEpoch, u32),
        req!(RimFinalSelectionGeneration, u64), req!(RimFinalSelectionRxPortid, u32),
        req!(RimFinalSelectionFlags, u8))?;
    let terminal = RuntimeObservation::new(req!(KernelEpoch, u32),
        req!(RimFinalTerminalGeneration, u64), req!(RimFinalTerminalRxPortid, u32),
        req!(RimFinalTerminalFlags, u8))?;
    // Kernel publication requires one registration for selection and
    // terminal. This is not a check against the receiver's current session.
    anyhow::ensure!(selection.generation == terminal.generation &&
        selection.rx_portid == terminal.rx_portid, "RIM_FINAL registration stamps differ");

    let request = match (opt!(TransId, u64), opt!(ReqEpoch, u32),
                         opt!(RimGeneration, u64), opt!(RimRole, u8)) {
        (None, None, None, None) => None,
        (Some(trans_id), Some(epoch), Some(generation), Some(role)) => {
            anyhow::ensure!(trans_id != 0 && epoch != 0 && generation != 0 && (1..=3).contains(&role),
                "invalid RIM_FINAL request stamp");
            Some(RequestObservation { trans_id, epoch, generation, role: RimFinalRoleValue::from_wire(i32::from(role))? })
        }
        _ => anyhow::bail!("partial RIM_FINAL request stamp"),
    };
    anyhow::ensure!(origin != Origin::Owner || request.is_none(), "owner RIM_FINAL has request stamp");
    anyhow::ensure!(origin != Origin::Explicit || request.is_some(), "explicit RIM_FINAL lacks request stamp");
    anyhow::ensure!(capture_errno.is_none_or(|rc| rc < 0), "invalid RIM_FINAL capture errno");
    anyhow::ensure!(peer.is_none() || peer_role.is_some(), "RIM_FINAL peer inode without role");

    // Validate observation shape, not the underlying access decision.
    // PROOF_INVALID can occur at both admission and commit.
    let shape = match (stage, outcome) {
        (Stage::Admission, Outcome::Deny) => route.is_some() && peer_role.is_none()
            && stage_errno.is_some_and(|rc| rc < 0)
            && matches!(reason, Reason::RouteDenied | Reason::CaptureFailed | Reason::RequestBuildFailed |
                Reason::RequestAdmissionFailed | Reason::RequestPublicationFailed |
                Reason::ResponseDeniedOrUnavailable | Reason::ResponseInterrupted |
                Reason::ProofArmFailed | Reason::OwnerArmFailed | Reason::ProofInvalid),
        (Stage::Commit, Outcome::Deny) => peer_role.is_some() && stage_errno.is_some_and(|rc| rc < 0)
            && matches!(reason, Reason::UnknownPeer | Reason::RuntimeInvalid | Reason::RoleMismatch |
                Reason::ProofInvalid | Reason::IdentityMismatch),
        (Stage::Commit, Outcome::Allow) => peer_role.is_some() && stage_errno == Some(0)
            && matches!((origin, reason), (Origin::Explicit, Reason::ExplicitConsumed) |
                (Origin::Owner, Reason::OwnerConsumed) | (Origin::NoArmedProof, Reason::Unspecified)),
        (Stage::Commit, Outcome::BypassAudit | Outcome::BypassDisabled) =>
            peer_role.is_some() && stage_errno == Some(0) && reason == Reason::Unspecified
                && terminal.disabled == (outcome == Outcome::BypassDisabled),
        (Stage::End, Outcome::NotReached) =>
            peer_role.is_none() && stage_errno.is_none() && reason == Reason::Unspecified,
        _ => false,
    };
    anyhow::ensure!(shape, "inconsistent RIM_FINAL stage/outcome/reason/observations");
    Ok(RimFinalEvent {
        version, event_id, event_time_ns: req!(EventTimeNs, u64), stage, outcome, reason,
        origin, requested_role, peer_role, route, stage_errno, capture_errno,
        candidate, peer, selection, terminal, request, tgid: req!(Pid, u32),
        thread_pid: req!(RimFinalThreadPid, u32), real_uid: req!(RimFinalRealUid, u32),
        effective_uid: req!(Uid, u32),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{classify_tracked_message, parse_info_msg, parse_req_msg,
        GenlBuffer, Nlattr, NlmFFlags, Nlmsghdr, NlPayload,
        rx::{Received, RxKind}};

    type Fields = Vec<(TealAttr, Vec<u8>)>;

    // Matches the explicit proof example in teal_lsm.c's encoder KUnit.
    fn fields() -> Fields {
        vec![
            (InfoEvt, vec![3]), (RimFinalVersion, 1u16.to_ne_bytes().to_vec()),
            (RimFinalEventId, (1u64 << 40).to_ne_bytes().to_vec()),
            (EventTimeNs, 123u64.to_ne_bytes().to_vec()),
            (RimFinalStage, vec![2]), (RimFinalOutcome, vec![2]),
            (RimFinalReason, vec![15]), (RimFinalOrigin, vec![1]),
            (RimFinalRequestedRole, 1i32.to_ne_bytes().to_vec()),
            (Pid, 6u32.to_ne_bytes().to_vec()), (Uid, 1001u32.to_ne_bytes().to_vec()),
            (RimFinalRealUid, 1000u32.to_ne_bytes().to_vec()), (RimFinalThreadPid, 8u32.to_ne_bytes().to_vec()),
            (RimFinalSelectionEpoch, 3u32.to_ne_bytes().to_vec()),
            (RimFinalSelectionGeneration, 7u64.to_ne_bytes().to_vec()),
            (RimFinalSelectionRxPortid, 42u32.to_ne_bytes().to_vec()), (RimFinalSelectionFlags, vec![3]),
            (KernelEpoch, 3u32.to_ne_bytes().to_vec()),
            (RimFinalTerminalGeneration, 7u64.to_ne_bytes().to_vec()),
            (RimFinalTerminalRxPortid, 42u32.to_ne_bytes().to_vec()), (RimFinalTerminalFlags, vec![3]),
            (RimFinalPeerRole, 1i32.to_ne_bytes().to_vec()), (RimFinalRoute, vec![2]),
            (RimFinalStageErrno, 0i32.to_ne_bytes().to_vec()),
            (RimFinalCandidateDev, 23u32.to_ne_bytes().to_vec()),
            (RimFinalCandidateIno, 42u64.to_ne_bytes().to_vec()),
            (RimFinalPeerDev, 23u32.to_ne_bytes().to_vec()), (RimFinalPeerIno, 42u64.to_ne_bytes().to_vec()),
            (TransId, 77u64.to_ne_bytes().to_vec()), (ReqEpoch, 3u32.to_ne_bytes().to_vec()),
            (RimGeneration, 7u64.to_ne_bytes().to_vec()), (RimRole, vec![1]),
        ]
    }

    fn message(values: &Fields, cmd: TealCmd, version: u8) -> Genlmsghdr<TealCmd, TealAttr> {
        let mut attrs = GenlBuffer::new();
        for (ty, bytes) in values {
            attrs.push(Nlattr::new(false, false, *ty, bytes.as_slice()).unwrap());
        }
        Genlmsghdr::new(cmd, version, attrs)
    }
    fn parse(values: &Fields) -> Result<RimFinalEvent> {
        decode(&message(values, TealCmd::Info, 1))
    }
    fn set(values: &mut Fields, ty: TealAttr, bytes: Vec<u8>) {
        values.retain(|(key, _)| *key != ty);
        values.push((ty, bytes));
    }
    fn remove(values: &mut Fields, keys: &[TealAttr]) {
        values.retain(|(key, _)| !keys.contains(key));
    }
    fn unbound(values: &mut Fields) {
        remove(values, &[TransId, ReqEpoch, RimGeneration, RimRole]);
    }
    fn no_peer(values: &mut Fields) {
        remove(values, &[RimFinalPeerRole, RimFinalPeerDev, RimFinalPeerIno]);
    }

    #[test]
    fn c6a3c3c3b_explicit_kernel_fixture_and_unordered_padding() {
        let mut f = fields();
        let event = parse(&f).unwrap();
        assert_eq!(event.version, 1);
        assert_eq!(event.event_id, 1u64 << 40);
        assert_eq!(event.event_time_ns, 123);
        assert_eq!((event.tgid, event.thread_pid, event.real_uid, event.effective_uid), (6, 8, 1000, 1001));
        assert_eq!((event.stage, event.outcome, event.reason, event.origin),
            (Stage::Commit, Outcome::Allow, Reason::ExplicitConsumed, Origin::Explicit));
        assert_eq!(event.requested_role, RimFinalRoleValue::Admin);
        assert_eq!(event.peer_role, Some(RimFinalRoleValue::Admin));
        assert_eq!(event.route, Some(Route::Dedicated));
        assert_eq!(event.stage_errno, Some(0));
        assert_eq!(event.capture_errno, None);
        assert_eq!(event.candidate, Some(InodeObservation { dev: 23, ino: 42 }));
        assert_eq!(event.peer, event.candidate);
        assert_eq!(event.request, Some(RequestObservation { trans_id: 77, epoch: 3, generation: 7,
            role: RimFinalRoleValue::Admin }));
        assert_eq!(event.selection, RuntimeObservation { epoch: 3, generation: 7, rx_portid: 42,
            enforce: true, ready: true, transitioning: false, disabled: false });
        assert_eq!(event.terminal, event.selection);
        f.reverse();
        f.extend([(Unspec, vec![]), (Unspec, vec![])]);
        assert_eq!(parse(&f).unwrap(), event);
    }

    #[test]
    fn c6a3c3c3b_owner_and_not_reached_without_synthetic_request() {
        let mut f = fields();
        unbound(&mut f);
        set(&mut f, RimFinalRequestedRole, 3i32.to_ne_bytes().to_vec());
        set(&mut f, RimFinalPeerRole, 3i32.to_ne_bytes().to_vec());
        set(&mut f, RimFinalOrigin, vec![2]);
        set(&mut f, RimFinalRoute, vec![3]);
        set(&mut f, RimFinalReason, vec![16]);
        let event = parse(&f).unwrap();
        assert_eq!(event.request, None);
        assert_eq!(event.origin, Origin::Owner);
        assert_eq!(event.reason, Reason::OwnerConsumed);
        no_peer(&mut f);
        remove(&mut f, &[RimFinalStageErrno]);
        set(&mut f, RimFinalStage, vec![3]);
        set(&mut f, RimFinalOutcome, vec![5]);
        set(&mut f, RimFinalReason, vec![0]);
        let event = parse(&f).unwrap();
        assert_eq!(event.outcome, Outcome::NotReached);
        assert!(event.peer_role.is_none() && event.peer.is_none() && event.stage_errno.is_none());
        assert!(event.candidate.is_some() && event.request.is_none());
    }

    #[test]
    fn c6a3c3c3b_admission_denial_and_late_unknown_peer_are_observations() {
        let mut f = fields();
        unbound(&mut f);
        no_peer(&mut f);
        set(&mut f, RimFinalOrigin, vec![0]);
        set(&mut f, RimFinalStage, vec![1]);
        set(&mut f, RimFinalOutcome, vec![1]);
        set(&mut f, RimFinalReason, vec![13]); // also emitted before commit
        set(&mut f, RimFinalStageErrno, (-13i32).to_ne_bytes().to_vec());
        set(&mut f, KernelEpoch, 4u32.to_ne_bytes().to_vec());
        set(&mut f, RimFinalTerminalFlags, vec![5]);
        let event = parse(&f).unwrap();
        assert_eq!(event.reason, Reason::ProofInvalid);
        assert_eq!((event.selection.epoch, event.terminal.epoch), (3, 4));
        assert!(event.terminal.transitioning && !event.terminal.ready);
        assert_eq!(event.request, None);
        set(&mut f, RimFinalStage, vec![2]);
        set(&mut f, RimFinalReason, vec![10]);
        set(&mut f, RimFinalRequestedRole, 0i32.to_ne_bytes().to_vec());
        set(&mut f, RimFinalPeerRole, (-1i32).to_ne_bytes().to_vec());
        remove(&mut f, &[RimFinalRoute, RimFinalCandidateDev, RimFinalCandidateIno]);
        let event = parse(&f).unwrap();
        assert_eq!(event.requested_role, RimFinalRoleValue::None);
        assert_eq!(event.peer_role, Some(RimFinalRoleValue::Unknown));
        assert_eq!(event.peer, None);
        assert_eq!(event.route, None);
    }

    #[test]
    fn c6a3c3c3b_bound_denial_keeps_stamp_and_capture_failure_keeps_errno() {
        let mut f = fields();
        no_peer(&mut f);
        set(&mut f, RimFinalOrigin, vec![0]);
        set(&mut f, RimFinalStage, vec![1]);
        set(&mut f, RimFinalOutcome, vec![1]);
        set(&mut f, RimFinalReason, vec![6]);
        set(&mut f, RimFinalStageErrno, (-13i32).to_ne_bytes().to_vec());
        let e = parse(&f).unwrap();
        assert_eq!(e.origin, Origin::NoArmedProof);
        assert_eq!(e.request.unwrap().trans_id, 77);
        assert_eq!(e.outcome, Outcome::Deny);
        unbound(&mut f);
        set(&mut f, RimFinalReason, vec![2]);
        set(&mut f, RimFinalCaptureErrno, (-116i32).to_ne_bytes().to_vec());
        let e = parse(&f).unwrap();
        assert_eq!(e.stage_errno, Some(-13));
        assert_eq!(e.capture_errno, Some(-116));
        assert!(e.request.is_none());
        assert!(e.candidate.is_some()); // capture can fail after identity acquisition
    }

    #[test]
    fn c6a3c3c3b_audit_and_disabled_bypass_are_not_allow() {
        let mut f = fields();
        unbound(&mut f);
        set(&mut f, RimFinalOrigin, vec![0]);
        set(&mut f, RimFinalReason, vec![0]);
        set(&mut f, RimFinalOutcome, vec![3]);
        set(&mut f, RimFinalRoute, vec![1]);
        set(&mut f, RimFinalSelectionFlags, vec![2]);
        set(&mut f, RimFinalTerminalFlags, vec![2]);
        let e = parse(&f).unwrap();
        assert_eq!(e.outcome, Outcome::BypassAudit);
        assert!(!e.terminal.enforce);
        set(&mut f, RimFinalOutcome, vec![4]);
        set(&mut f, RimFinalTerminalFlags, vec![8]);
        let e = parse(&f).unwrap();
        assert_eq!(e.outcome, Outcome::BypassDisabled);
        assert!(e.terminal.disabled);
    }

    #[test]
    fn c6a3c3c3b_reject_missing_duplicates_width_and_foreign_attributes() {
        let baseline = fields();
        for &(ty, width, mandatory) in FIELDS {
            if mandatory {
                let mut f = baseline.clone();
                remove(&mut f, &[ty]);
                assert!(parse(&f).is_err(), "missing {ty:?}");
            }
            let mut f = baseline.clone();
            set(&mut f, ty, vec![0; width + 1]);
            assert!(parse(&f).is_err(), "width {ty:?}");
            let mut f = baseline.clone();
            set(&mut f, ty, vec![0; width]);
            f.push((ty, vec![0; width]));
            assert!(parse(&f).is_err(), "duplicate {ty:?}");
        }
        for ty in [TicketId, InfoRimFinalEligible, Epoch, Program, Unspec] {
            let mut f = baseline.clone();
            f.push((ty, vec![1]));
            assert!(parse(&f).is_err(), "extra {ty:?}");
        }
        for (nested, network_order) in [(true, false), (false, true)] {
            let mut attrs = GenlBuffer::new();
            for (ty, bytes) in &baseline {
                attrs.push(Nlattr::new(nested && *ty == RimFinalVersion,
                    network_order && *ty == RimFinalVersion, *ty, bytes.as_slice()).unwrap());
            }
            assert!(decode(&Genlmsghdr::new(TealCmd::Info, 1, attrs)).is_err());
        }
    }

    #[test]
    fn c6a3c3c3b_reject_invalid_enum_version_stamp_and_stage_combinations() {
        for (ty, bytes) in [
            (RimFinalVersion, 2u16.to_ne_bytes().to_vec()), (RimFinalEventId, vec![0;8]),
            (RimFinalStage, vec![0]), (RimFinalOutcome, vec![6]), (RimFinalReason, vec![17]),
            (RimFinalOrigin, vec![3]), (RimFinalRequestedRole, (-2i32).to_ne_bytes().to_vec()),
            (RimFinalPeerRole, 4i32.to_ne_bytes().to_vec()), (RimFinalRoute, vec![5]),
            (RimFinalSelectionFlags, vec![16]), (RimFinalTerminalRxPortid, 43u32.to_ne_bytes().to_vec()),
            (RimFinalTerminalGeneration, 8u64.to_ne_bytes().to_vec()), (RimFinalSelectionGeneration, vec![0;8]),
            (TransId, vec![0;8]), (ReqEpoch, vec![0;4]), (RimGeneration, vec![0;8]), (RimRole, vec![0]),
            (RimFinalCaptureErrno, vec![0;4]), (RimFinalStageErrno, (-13i32).to_ne_bytes().to_vec()),
            (RimFinalOutcome, vec![5]), (RimFinalReason, vec![16]), (RimFinalOrigin, vec![2]),
        ] {
            let mut f = fields();
            set(&mut f, ty, bytes);
            assert!(parse(&f).is_err(), "invalid {ty:?}");
        }
        for ty in [TransId, ReqEpoch, RimGeneration, RimRole, RimFinalCandidateIno,
                   RimFinalPeerDev, RimFinalStageErrno, RimFinalPeerRole] {
            let mut f = fields();
            remove(&mut f, &[ty]);
            assert!(parse(&f).is_err(), "partial {ty:?}");
        }
        assert!(decode(&message(&fields(), TealCmd::Info, 2)).is_err());
        assert!(decode(&message(&fields(), TealCmd::Req, 1)).is_err());
    }

    #[test]
    fn c6a3c3c3b_production_classification_and_no_legacy_fallback() {
        let wrap = |genl| Nlmsghdr::new(None, 32u16, NlmFFlags::new(&[]),
            None, None, NlPayload::Payload(genl));
        let mut f = fields();
        assert!(matches!(classify_tracked_message(wrap(message(&f, TealCmd::Info, 1)), 32),
            Received::RimFinal(e) if *e == parse(&f).unwrap()));
        assert!(matches!(classify_tracked_message(wrap(message(&f, TealCmd::Info, 1)), 33),
            Received::UnexpectedFamily));
        assert!(parse_info_msg(&message(&f, TealCmd::Info, 1)).is_err());
        assert!(parse_req_msg(&message(&f, TealCmd::Req, 1)).is_err());
        unbound(&mut f);
        set(&mut f, ReqEpoch, 3u32.to_ne_bytes().to_vec());
        assert!(matches!(classify_tracked_message(wrap(message(&f, TealCmd::Req, 1)), 32),
            Received::Malformed(RxKind::Request, _)));
        remove(&mut f, &[InfoEvt]);
        assert!(matches!(classify_tracked_message(wrap(message(&f, TealCmd::Info, 1)), 32),
            Received::Malformed(RxKind::Info, _)));
        set(&mut f, InfoEvt, vec![0]);
        assert!(matches!(classify_tracked_message(wrap(message(&f, TealCmd::Info, 1)), 32),
            Received::Malformed(RxKind::Info, _)));
        f.push((InfoEvt, vec![3]));
        assert!(matches!(classify_tracked_message(wrap(message(&f, TealCmd::Info, 1)), 32),
            Received::Malformed(RxKind::Info, _)));
    }

    pub(super) fn fixture() -> RimFinalEvent { parse(&fields()).unwrap() }
}

#[cfg(test)]
pub(crate) fn test_event() -> RimFinalEvent { tests::fixture() }

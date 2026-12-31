// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! Management CONNECT wire format. A decoded request stamp is NOT an
//! approval. Only tracked RX may route it to the dedicated policy worker;
//! ordinary and legacy REQ parsing always reject marked requests.

use super::{GenlBuffer, Genlmsghdr, Nlattr, NlmF, NlmFFlags, Nlmsghdr, NlPayload,
    TealAttr, TealCmd, TealReq};
use anyhow::{Context, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RimRole {
    Admin = 1,
    Pam = 2,
    Notify = 3,
}

impl RimRole {
    fn from_wire(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Admin),
            2 => Ok(Self::Pam),
            3 => Ok(Self::Notify),
            _ => anyhow::bail!("unknown RIM role {value}"),
        }
    }

    pub fn canonical_path(self) -> &'static str {
        match self {
            Self::Admin => "/run/teal/teald.sock",
            Self::Pam => "/run/teal/teal_pam.sock",
            Self::Notify => "/run/teal/teal-notify.sock",
        }
    }
}

/// Immutable values from a validated marked REQ. Never synthesize these
/// from a new policy epoch, INFO_STATUS or a pathname-only request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RimRequestStamp {
    trans_id: u64,
    epoch: u32,
    role: RimRole,
    generation: u64,
}

impl RimRequestStamp {
    pub fn trans_id(self) -> u64 { self.trans_id }
    pub fn epoch(self) -> u32 { self.epoch }
    pub fn role(self) -> RimRole { self.role }
    pub fn generation(self) -> u64 { self.generation }
}

#[derive(Debug)]
pub struct RimRequest {
    context: TealReq,
    stamp: RimRequestStamp,
}

impl RimRequest {
    pub fn into_parts(self) -> (TealReq, RimRequestStamp) {
        (self.context, self.stamp)
    }
}

/// Presence of either attribute selects the dedicated lane. A partial
/// or invalid marker must never be interpreted as an ordinary REQ.
pub(super) fn has_rim_attributes(msg: &Genlmsghdr<TealCmd, TealAttr>) -> bool {
    msg.get_attr_handle().iter().any(|attr| matches!(
        attr.nla_type.nla_type, TealAttr::RimRole | TealAttr::RimGeneration
    ))
}

// Exact C6a3b1a REQ fields. Width 0 denotes a NUL-terminated UTF-8 string.
// Unspec with an empty payload is u64 alignment padding, not a field.
const REQUIRED: &[(TealAttr, usize)] = &[
    (TealAttr::TransId, 8), (TealAttr::ReqEpoch, 4), (TealAttr::Flags, 4),
    (TealAttr::RimRole, 1), (TealAttr::RimGeneration, 8),
    (TealAttr::Pid, 4), (TealAttr::Ppid, 4), (TealAttr::SessionId, 4),
    (TealAttr::AuditSessionId, 4), (TealAttr::LoginUid, 4),
    (TealAttr::Uid, 4), (TealAttr::Gid, 4),
    (TealAttr::ProgDev, 4), (TealAttr::ProgIno, 8),
    (TealAttr::Program, 0), (TealAttr::Action, 0),
    (TealAttr::TargetDev, 4), (TealAttr::TargetIno, 8), (TealAttr::Target, 0),
    (TealAttr::NewTargetDev, 4), (TealAttr::NewTargetIno, 8), (TealAttr::NewTarget, 0),
    (TealAttr::ScriptDev, 4), (TealAttr::ScriptIno, 8), (TealAttr::Script, 0),
    (TealAttr::Applet, 0), (TealAttr::LsmLabel, 0), (TealAttr::ArgsHead, 0),
    (TealAttr::SessionTty, 0),
];

/// Strictly decode the complete marked context before any authorization.
/// This validates wire framing, not the sender or the actual listener.
/// The caller still owns transport authentication and policy evaluation.
pub fn decode_marked_request(msg: &Genlmsghdr<TealCmd, TealAttr>) -> Result<RimRequest> {
    anyhow::ensure!(msg.cmd == TealCmd::Req && msg.version == 1,
        "wrong RIM REQ command/version");
    let mut seen = 0u64;
    let mut role = None;
    let mut generation = None;

    for attr in msg.get_attr_handle().iter() {
        let ty = attr.nla_type.nla_type;
        let bytes: &[u8] = attr.nla_payload.as_ref();
        anyhow::ensure!(!attr.nla_type.nla_nested && !attr.nla_type.nla_network_order,
            "invalid RIM REQ attribute flags: {ty:?}");
        if ty == TealAttr::Unspec {
            anyhow::ensure!(bytes.is_empty(), "nonempty RIM REQ padding");
            continue;
        }
        let index = REQUIRED.iter().position(|(field, _)| *field == ty)
            .with_context(|| format!("unexpected RIM REQ attribute {ty:?}"))?;
        let bit = 1u64 << index;
        anyhow::ensure!(seen & bit == 0, "duplicate RIM REQ attribute {ty:?}");
        seen |= bit;
        let width = REQUIRED[index].1;
        if width == 0 {
            let text = bytes.strip_suffix(&[0])
                .context("RIM REQ string is not NUL terminated")?;
            anyhow::ensure!(!text.contains(&0), "embedded NUL in RIM REQ string");
            std::str::from_utf8(text).context("invalid RIM REQ UTF-8")?;
        } else {
            anyhow::ensure!(bytes.len() == width, "invalid RIM REQ attribute width: {ty:?}");
        }
        match ty {
            TealAttr::RimRole => role = Some(RimRole::from_wire(bytes[0])?),
            TealAttr::RimGeneration => generation = Some(u64::from_ne_bytes(bytes.try_into()?)),
            _ => {}
        }
    }

    anyhow::ensure!(seen == (1u64 << REQUIRED.len()) - 1, "incomplete RIM REQ context");
    let role = role.context("missing RIM role")?;
    let generation = generation.context("missing RIM generation")?;
    let context = super::parse_req_context(msg)?;
    let epoch = context.request_epoch.context("missing RIM REQ epoch")?;
    anyhow::ensure!(context.trans_id != 0 && epoch != 0 && generation != 0,
        "zero RIM request identity");
    // Kernel bit 1 (DELIVERED) is harmless. AUDIT, TRUNC and any unknown
    // flags are incompatible with a synchronous explicit authorization.
    anyhow::ensure!(context.flags & !2u32 == 0, "invalid RIM REQ flags");
    anyhow::ensure!(context.action == "CONNECT" && context.target == role.canonical_path(),
        "RIM role/action/target mismatch");
    let stamp = RimRequestStamp { trans_id: context.trans_id, epoch, role, generation };
    Ok(RimRequest { context, stamp })
}

pub(super) fn build_approve(
    family_id: u16,
    stamp: RimRequestStamp,
) -> Result<Nlmsghdr<u16, Genlmsghdr<TealCmd, TealAttr>>> {
    anyhow::ensure!(stamp.trans_id != 0 && stamp.epoch != 0 && stamp.generation != 0,
        "zero RIM approval identity");
    let mut attrs = GenlBuffer::new();
    attrs.push(Nlattr::new(false, false, TealAttr::TransId, stamp.trans_id.to_ne_bytes().as_ref())?);
    attrs.push(Nlattr::new(false, false, TealAttr::Epoch, stamp.epoch.to_ne_bytes().as_ref())?);
    attrs.push(Nlattr::new(false, false, TealAttr::RimRole, &[stamp.role as u8][..])?);
    attrs.push(Nlattr::new(false, false, TealAttr::RimGeneration, stamp.generation.to_ne_bytes().as_ref())?);
    let genl = Genlmsghdr::new(TealCmd::RimApprove, 1, attrs);
    Ok(Nlmsghdr::new(None, family_id, NlmFFlags::new(&[NlmF::Request]),
        None, None, NlPayload::Payload(genl)))
}

#[cfg(test)]
pub(crate) fn test_rim_request(role: RimRole) -> RimRequest {
    decode_marked_request(&tests::message(&tests::fields(role))).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn fields(role: RimRole) -> Vec<(TealAttr, Vec<u8>)> {
        REQUIRED.iter().map(|&(ty, width)| {
            let bytes = match ty {
                TealAttr::TransId => 101u64.to_ne_bytes().to_vec(),
                TealAttr::ReqEpoch => 9u32.to_ne_bytes().to_vec(),
                TealAttr::RimRole => vec![role as u8],
                TealAttr::RimGeneration => 7u64.to_ne_bytes().to_vec(),
                TealAttr::Action => b"CONNECT\0".to_vec(),
                TealAttr::Target => format!("{}\0", role.canonical_path()).into_bytes(),
                _ if width == 0 => b"-\0".to_vec(),
                _ => vec![0; width],
            };
            (ty, bytes)
        }).collect()
    }

    pub(super) fn message(fields: &[(TealAttr, Vec<u8>)]) -> Genlmsghdr<TealCmd, TealAttr> {
        let mut attrs = GenlBuffer::new();
        for (ty, bytes) in fields {
            attrs.push(Nlattr::new(false, false, *ty, bytes.as_slice()).unwrap());
        }
        Genlmsghdr::new(TealCmd::Req, 1, attrs)
    }

    fn replace(fields: &mut [(TealAttr, Vec<u8>)], ty: TealAttr, bytes: Vec<u8>) {
        fields.iter_mut().find(|(kind, _)| *kind == ty).unwrap().1 = bytes;
    }

    #[test]
    fn c6a3b1b_rim_roundtrip_and_ordinary_rx_isolation() {
        for role in [RimRole::Admin, RimRole::Pam, RimRole::Notify] {
            let mut values = fields(role);
            values.push((TealAttr::Unspec, vec![]));
            values.push((TealAttr::Unspec, vec![]));
            let msg = message(&values);
            assert!(has_rim_attributes(&msg));
            let (context, stamp) = decode_marked_request(&msg).unwrap().into_parts();
            assert_eq!(context.target, role.canonical_path());
            assert_eq!((stamp.trans_id(), stamp.epoch(), stamp.role(), stamp.generation()),
                (101, 9, role, 7));
            assert!(super::super::parse_req_msg(&msg).is_err());

            let packet = build_approve(32, stamp).unwrap();
            let NlPayload::Payload(genl) = packet.nl_payload else { panic!("missing payload") };
            assert_eq!(genl.cmd, TealCmd::RimApprove);
            let expected = [
                (TealAttr::TransId, 101u64.to_ne_bytes().to_vec()),
                (TealAttr::Epoch, 9u32.to_ne_bytes().to_vec()),
                (TealAttr::RimRole, vec![role as u8]),
                (TealAttr::RimGeneration, 7u64.to_ne_bytes().to_vec()),
            ];
            assert_eq!(genl.get_attr_handle().iter().count(), expected.len());
            for (kind, bytes) in expected {
                assert!(genl.get_attr_handle().iter().any(|attr| {
                    attr.nla_type.nla_type == kind && attr.nla_payload.as_ref() == bytes.as_slice()
                }));
            }
        }

        let mut ordinary = fields(RimRole::Admin);
        ordinary.retain(|(ty, _)| !matches!(*ty, TealAttr::RimRole | TealAttr::RimGeneration));
        let msg = message(&ordinary);
        assert!(!has_rim_attributes(&msg));
        assert!(decode_marked_request(&msg).is_err());
        assert!(super::super::parse_req_msg(&msg).is_ok());
    }

    #[test]
    fn c6a3b2b_rim_production_rx_classification_is_fail_closed() {
        use super::super::{classify_tracked_message, rx::{Received, RxKind}};
        let wrap = |genl| Nlmsghdr::new(None, 32u16, NlmFFlags::new(&[]),
            None, None, NlPayload::Payload(genl));
        let mut values = fields(RimRole::Admin);
        let Received::RimRequest(req) = classify_tracked_message(wrap(message(&values)), 32)
            else { panic!("valid marked REQ not routed") };
        let (context, stamp) = req.into_parts();
        assert_eq!(context.target, RimRole::Admin.canonical_path());
        assert_eq!((stamp.trans_id(), stamp.epoch(), stamp.generation()), (101, 9, 7));
        assert!(matches!(classify_tracked_message(wrap(message(&values)), 33),
            Received::UnexpectedFamily));
        values.retain(|(ty, _)| *ty != TealAttr::RimGeneration);
        assert!(matches!(classify_tracked_message(wrap(message(&values)), 32),
            Received::Malformed(RxKind::Request, _)));
        values.retain(|(ty, _)| *ty != TealAttr::RimRole);
        assert!(matches!(classify_tracked_message(wrap(message(&values)), 32),
            Received::Request(_)));
    }

    #[test]
    fn c6a3b1b_rim_missing_duplicate_and_invalid_values() {
        let baseline = fields(RimRole::Admin);
        for index in 0..baseline.len() {
            let mut missing = baseline.clone();
            missing.remove(index);
            assert!(decode_marked_request(&message(&missing)).is_err());
            assert!(super::super::parse_req_msg(&message(&missing)).is_err());
            let mut duplicate = baseline.clone();
            duplicate.push(baseline[index].clone());
            assert!(decode_marked_request(&message(&duplicate)).is_err());
        }
        for (ty, bytes) in [
            (TealAttr::RimRole, vec![0]), (TealAttr::RimRole, vec![4]),
            (TealAttr::RimRole, vec![1, 0]), (TealAttr::RimRole, vec![2]),
            (TealAttr::RimGeneration, 0u64.to_ne_bytes().to_vec()),
            (TealAttr::RimGeneration, vec![7]),
            (TealAttr::TransId, 0u64.to_ne_bytes().to_vec()),
            (TealAttr::ReqEpoch, 0u32.to_ne_bytes().to_vec()),
            (TealAttr::Flags, 1u32.to_ne_bytes().to_vec()),
            (TealAttr::Flags, 4u32.to_ne_bytes().to_vec()),
            (TealAttr::Flags, 8u32.to_ne_bytes().to_vec()),
            (TealAttr::Action, b"READ\0".to_vec()),
            (TealAttr::Target, b"/run/teal/./teald.sock\0".to_vec()),
            (TealAttr::Program, b"bad\0suffix\0".to_vec()),
            (TealAttr::Program, b"no-terminator".to_vec()),
            (TealAttr::Program, vec![0xff, 0]),
        ] {
            let mut bad = baseline.clone();
            replace(&mut bad, ty, bytes);
            let msg = message(&bad);
            assert!(decode_marked_request(&msg).is_err(), "accepted {ty:?}");
            assert!(super::super::parse_req_msg(&msg).is_err());
        }
        let mut extra = baseline.clone();
        extra.push((TealAttr::Epoch, 9u32.to_ne_bytes().to_vec()));
        assert!(decode_marked_request(&message(&extra)).is_err());
    }

    #[tokio::test]
    async fn c6a3b2b_rim_rechecks_mode_after_waiting_for_tx_capacity() {
        use super::super::{ticket_transition_test_writer, NetlinkSendRequest};
        use std::future::Future;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::Poll;
        let (_, stamp) = test_rim_request(RimRole::Admin).into_parts();
        let (writer, mut rx) = ticket_transition_test_writer(9);
        // The fixture has eight slots. Fill them with unrelated responses.
        for id in 1..=8 {
            writer.send_deny(id).await.unwrap();
        }
        let enforce = AtomicBool::new(true);
        let pending = writer.send_rim_approve_with_mode(stamp, || enforce.load(Ordering::Acquire));
        tokio::pin!(pending);
        // Poll once while capacity is unavailable, before changing mode.
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        enforce.store(false, Ordering::Release);
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(1)));
        assert!(!pending.await.unwrap());
        for id in 2..=8 {
            assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(actual) if actual == id));
        }
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(101)));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn c6a3b1b_rim_tx_uses_dedicated_required_lane_and_epoch_gate() {
        use super::super::{ticket_transition_test_writer, NetlinkSendRequest};
        let (_, stamp) = decode_marked_request(&message(&fields(RimRole::Admin)))
            .unwrap().into_parts();
        let (writer, mut rx) = ticket_transition_test_writer(9);
        assert!(writer.send_rim_approve_with_mode(stamp, || true).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(),
            NetlinkSendRequest::RimApprove(s) if s == stamp));
        assert!(!writer.send_rim_approve_with_mode(stamp, || false).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(101)));
        let guard = writer.begin_ticket_transition().unwrap();
        assert!(!writer.send_rim_approve_with_mode(stamp, || true).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(101)));
        drop(guard);
        let (writer, mut rx) = ticket_transition_test_writer(10);
        assert!(!writer.send_rim_approve_with_mode(stamp, || true).await.unwrap());
        assert!(matches!(rx.try_recv().unwrap(), NetlinkSendRequest::Deny(101)));
    }
}

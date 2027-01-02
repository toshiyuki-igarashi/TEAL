// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! REGISTER RX reply identity. Historical observation, not an authorization,
//! READY assertion, or proof that the socket is still registered.

use super::{Genlmsghdr, TealAttr, TealCmd};
use anyhow::Result;
use uuid::Uuid;

/// Immutable registration metadata from the kernel's RX REGISTER reply.
/// Boot identity can be unavailable independently of the registration pair.
/// A legacy kernel which supplies neither extension returns None.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationIdentity {
    generation: u64,
    rx_portid: u32,
    boot_id: Option<Uuid>,
}

impl RegistrationIdentity {
    pub fn generation(self) -> u64 { self.generation }
    pub fn rx_portid(self) -> u32 { self.rx_portid }
    pub fn boot_id(self) -> Option<Uuid> { self.boot_id }
}

/// Only call for the checked family/sequence on the kernel-connected RX
/// socket. The actual local port must come from that socket, not the reply.
/// Missing both extensions is the only backwards-compatible legacy case.
pub(super) fn decode(
    msg: &Genlmsghdr<TealCmd, TealAttr>,
    local_rx_portid: u32,
    boot_id: Option<Uuid>,
) -> Result<Option<RegistrationIdentity>> {
    anyhow::ensure!(msg.cmd == TealCmd::Register && msg.version == 1,
        "wrong REGISTER reply command/version");
    anyhow::ensure!(local_rx_portid != 0, "invalid local RX port ID");

    let mut generation = None;
    let mut rx_portid = None;
    for attr in msg.get_attr_handle().iter() {
        let ty = attr.nla_type.nla_type;
        if !matches!(ty, TealAttr::RegisterGeneration | TealAttr::RegisterRxPortid) {
            // Existing capabilities, pad attributes and future unrelated
            // attributes remain the responsibility of their own decoders.
            continue;
        }
        anyhow::ensure!(!attr.nla_type.nla_nested && !attr.nla_type.nla_network_order,
            "invalid REGISTER identity attribute flags");
        let payload: &[u8] = attr.nla_payload.as_ref();
        match ty {
            TealAttr::RegisterGeneration => {
                anyhow::ensure!(generation.is_none(), "duplicate REGISTER generation");
                let value = u64::from_ne_bytes(payload.try_into()?);
                anyhow::ensure!(value != 0, "zero REGISTER generation");
                generation = Some(value);
            }
            TealAttr::RegisterRxPortid => {
                anyhow::ensure!(rx_portid.is_none(), "duplicate REGISTER RX port ID");
                let value = u32::from_ne_bytes(payload.try_into()?);
                anyhow::ensure!(value != 0, "zero REGISTER RX port ID");
                rx_portid = Some(value);
            }
            _ => unreachable!(),
        }
    }

    match (generation, rx_portid) {
        (None, None) => Ok(None),
        (Some(generation), Some(rx_portid)) => {
            anyhow::ensure!(rx_portid == local_rx_portid,
                "REGISTER RX port ID mismatch: reply={rx_portid}, local={local_rx_portid}");
            Ok(Some(RegistrationIdentity {
                generation, rx_portid, boot_id: boot_id.filter(|id| !id.is_nil()),
            }))
        }
        _ => anyhow::bail!("incomplete REGISTER identity extension"),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use super::super::{GenlBuffer, Nlattr};

    fn reply(fields: &[(TealAttr, Vec<u8>)]) -> Genlmsghdr<TealCmd, TealAttr> {
        let mut attrs = GenlBuffer::new();
        for (ty, bytes) in fields {
            attrs.push(Nlattr::new(false, false, *ty, bytes.as_slice()).unwrap());
        }
        Genlmsghdr::new(TealCmd::Register, 1, attrs)
    }

    fn fields(generation: u64, port: u32) -> Vec<(TealAttr, Vec<u8>)> {
        vec![
            (TealAttr::RegisterRxPortid, port.to_ne_bytes().to_vec()),
            (TealAttr::Unspec, Vec::new()),
            (TealAttr::RegisterGeneration, generation.to_ne_bytes().to_vec()),
            (TealAttr::Epoch, 19u32.to_ne_bytes().to_vec()),
            (TealAttr::ReadyVersion, 8u16.to_ne_bytes().to_vec()),
        ]
    }

    #[test]
    fn c6a3c3c3e1b2_register_identity_wire_and_legacy() {
        assert_eq!(TealAttr::RegisterGeneration, TealAttr::from(122u16));
        assert_eq!(TealAttr::RegisterRxPortid, TealAttr::from(123u16));
        let boot = Uuid::new_v4();
        let f = fields(u64::MAX, 42);
        let identity = decode(&reply(&f), 42, Some(boot)).unwrap().unwrap();
        assert_eq!(identity.generation(), u64::MAX);
        assert_eq!(identity.rx_portid(), 42);
        assert_eq!(identity.boot_id(), Some(boot));
        let legacy = reply(&f[3..]);
        assert_eq!(decode(&legacy, 42, Some(boot)).unwrap(), None);
        assert_eq!(super::super::parse_register_ready_version(&legacy).unwrap(), 8);
        assert_eq!(super::super::parse_register_ready_version(&reply(&f)).unwrap(), 8);
        assert_eq!(super::super::parse_register_epoch(&reply(&f)).unwrap(), 19);
    }

    #[test]
    fn c6a3c3c3e1b2_register_identity_rejects_bad_width_and_zero() {
        for pos in [0, 2] {
            for width in [0, 1, 3, 4, 7, 8, 9] {
                let expected = if pos == 0 { 4 } else { 8 };
                if width == expected { continue; }
                let mut f = fields(7, 42);
                f[pos].1 = vec![1; width];
                assert!(decode(&reply(&f), 42, None).is_err());
            }
        }
        for f in [fields(0, 42), fields(7, 0), fields(8, 43)] {
            assert!(decode(&reply(&f), 42, None).is_err());
        }
        assert!(decode(&reply(&fields(7, 42)), 0, None).is_err());
    }

    #[test]
    fn c6a3c3c3e1b2_register_identity_rejects_partial_duplicate_and_flags() {
        for pos in [0, 2] {
            let mut f = fields(7, 42);
            f.remove(pos);
            assert!(decode(&reply(&f), 42, None).is_err());
            let mut f = fields(7, 42);
            let duplicate = f[pos].clone();
            f.push(duplicate);
            assert!(decode(&reply(&f), 42, None).is_err());
            for (nested, network_order) in [(true, false), (false, true)] {
                let mut attrs = GenlBuffer::new();
                for (i, (ty, bytes)) in f[..5].iter().enumerate() {
                    attrs.push(Nlattr::new(i == pos && nested,
                        i == pos && network_order, *ty, bytes.as_slice()).unwrap());
                }
                let msg = Genlmsghdr::new(TealCmd::Register, 1, attrs);
                assert!(decode(&msg, 42, None).is_err());
            }
        }
    }

    #[test]
    fn c6a3c3c3e1b2_register_identity_requires_command_version_and_real_boot() {
        let f = fields(7, 42);
        let mut msg = reply(&f);
        msg.cmd = TealCmd::Info;
        assert!(decode(&msg, 42, None).is_err());
        msg.cmd = TealCmd::Register;
        msg.version = 2;
        assert!(decode(&msg, 42, None).is_err());
        for missing in [None, Some(Uuid::nil())] {
            let identity = decode(&reply(&f), 42, missing).unwrap().unwrap();
            assert_eq!(identity.boot_id(), None);
            assert_eq!(identity.generation(), 7);
        }
    }

    #[test]
    fn c6a3c3c3e1b2_register_identity_envelope_matches_family_and_sequence() {
        use super::super::{Nlmsghdr, NlPayload, NlmFFlags};
        let packet = |family, seq, legacy| {
            let mut f = fields(7, 42);
            if legacy { drop(f.drain(..3)); }
            f.push((TealAttr::RuntimeMode, 1u32.to_ne_bytes().to_vec()));
            f.push((TealAttr::GuardFormatVersion, 1u16.to_ne_bytes().to_vec()));
            f.push((TealAttr::GuardCommitVersion, 1u16.to_ne_bytes().to_vec()));
            let mut packet = Nlmsghdr::new(None, family, NlmFFlags::new(&[]),
                None, None, NlPayload::Payload(reply(&f)));
            packet.nl_seq = seq;
            packet
        };
        let parsed = |family, seq, legacy| super::super::parse_rx_register_reply(
            packet(family, seq, legacy), 32, 1001, 42, None);
        assert!(parsed(33, 1001, false).unwrap().is_none());
        assert!(parsed(32, 1002, false).unwrap().is_none());
        let modern = parsed(32, 1001, false).unwrap().unwrap();
        assert_eq!(modern.identity.unwrap().generation(), 7);
        assert_eq!(modern.next_epoch, 19);
        assert_eq!(modern.runtime_mode, 1);
        assert_eq!(modern.ready_version, 8);
        assert_eq!(modern.guard_version, 1);
        assert_eq!(modern.commit_version, 1);
        assert!(parsed(32, 1001, true).unwrap().unwrap().identity.is_none());
    }

    #[test]
    fn c6a3c3c3e1b2_writer_identity_survives_transition_and_clone() {
        let (mut writer, _receiver) = super::super::ticket_transition_test_writer(19);
        assert_eq!(writer.registration_identity(), None);
        let identity = test_identity(7, 42, Uuid::new_v4());
        writer.registration_identity = Some(identity);
        let clone = writer.clone();
        let guard = writer.begin_ticket_transition().unwrap();
        assert_eq!(writer.registration_identity(), Some(identity));
        assert_eq!(clone.registration_identity(), Some(identity));
        drop(guard);
        assert_eq!(clone.registration_identity(), Some(identity));
    }

    // Test-only factory for the RX ownership regression.
    pub(in crate::netlink) fn test_identity(generation: u64, port: u32, boot: Uuid)
        -> RegistrationIdentity
    {
        decode(&reply(&fields(generation, port)), port, Some(boot)).unwrap().unwrap()
    }
}

// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! Optional INFO_STATUS v1/v2 read-only query on registered TX.
//! Counter values are boot-lifetime, independently sampled u64 values.
//! Do not infer loss from arithmetic on a single live snapshot.

use super::{build_info_status_packet, tx, NlSocketHandle, NEXT_SEQ};
use anyhow::{Context, Result};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::time::{Duration, Instant};

pub const INFO_STATUS_SCHEMA_V1: u16 = 1;
pub const INFO_STATUS_SCHEMA_V2: u16 = 2;
pub(super) const QUERY_BUDGET: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct KernelInfoCounts {
    pub eligible: u64,
    pub sent_ok: u64,
    pub context_alloc_failed: u64,
    pub no_receiver: u64,
    pub skb_alloc_failed: u64,
    pub encode_failed: u64,
    pub unicast_failed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct KernelInfoStatus {
    pub schema_version: u16,
    pub epoch: u32,
    pub daemon_ready: bool,
    pub rx_portid: u32,
    pub generation: u64,
    /// Kernel monotonic clock, not CLOCK_REALTIME.
    pub begin_ns: u64,
    pub end_ns: u64,
    pub ticket_consumed: KernelInfoCounts,
    pub ticket_expired: KernelInfoCounts,
    pub epoch_mismatch: KernelInfoCounts,
    /// None means the v1 kernel has no RIM_FINAL accounting interface.
    /// Some(zero counts) is a valid v2 observation, not unavailability.
    pub rim_final: Option<KernelInfoCounts>,
}

impl KernelInfoStatus {
    pub(super) fn has_supported_schema(&self) -> bool {
        matches!((self.schema_version, self.rim_final),
            (INFO_STATUS_SCHEMA_V1, None) | (INFO_STATUS_SCHEMA_V2, Some(_)))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InfoStatusError {
    #[error("Kernel INFO_STATUS not supported")]
    Unsupported,
    #[error("Unsupported INFO_STATUS schema version {0}")]
    UnsupportedSchema(u16),
    #[error("Kernel INFO_STATUS rejected: errno={0}")]
    KernelRejected(i32),
}

/// Parse a single complete nlmsg. The caller verifies sockaddr_nl.
fn parse_response(
    buf: &[u8], family_id: u16, seq: u32, expected_rx_portid: u32,
) -> Result<Option<KernelInfoStatus>> {
    anyhow::ensure!(buf.len() >= 16, "short INFO_STATUS header");
    anyhow::ensure!(u32::from_ne_bytes(buf[..4].try_into()?) as usize == buf.len(),
        "invalid INFO_STATUS message length");
    let kind = u16::from_ne_bytes(buf[4..6].try_into()?);
    let flags = u16::from_ne_bytes(buf[6..8].try_into()?);
    let received_seq = u32::from_ne_bytes(buf[8..12].try_into()?);
    if received_seq != seq {
        return Ok(None); // late reply to a prior request
    }
    if kind == 2 { // NLMSG_ERROR
        anyhow::ensure!(buf.len() >= 36, "short INFO_STATUS error");
        let errno = i32::from_ne_bytes(buf[16..20].try_into()?);
        anyhow::ensure!(errno < 0, "unexpected INFO_STATUS ACK or invalid errno");
        anyhow::ensure!(u16::from_ne_bytes(buf[24..26].try_into()?) == family_id
            && u32::from_ne_bytes(buf[28..32].try_into()?) == seq,
            "INFO_STATUS error does not identify the request");
        if errno == -libc::EOPNOTSUPP {
            return Err(InfoStatusError::Unsupported.into());
        }
        return Err(InfoStatusError::KernelRejected(errno).into());
    }
    anyhow::ensure!(kind == family_id && buf.len() >= 20 && flags == 0
        && buf[16] == 16 && buf[17] == 1 && buf[18..20] == [0, 0],
        "unexpected INFO_STATUS reply family/command/version/flags");

    // v1: 28 required scalar fields; v2: 35. Version may occur anywhere
    // in the reply. Keep 89/90 (RIM authorization) and 98+ (RIM_FINAL
    // event payload) out of both schemas. Empty UNSPEC is alignment padding.
    let mut attrs = [None; 98];
    let mut unknown = false;
    let mut offset = 20;
    while offset < buf.len() {
        let tail = &buf[offset..];
        anyhow::ensure!(tail.len() >= 4, "short INFO_STATUS attribute header");
        let len = u16::from_ne_bytes(tail[..2].try_into()?) as usize;
        let key = u16::from_ne_bytes(tail[2..4].try_into()?);
        let aligned = (len + 3) & !3;
        anyhow::ensure!(len >= 4 && aligned <= tail.len(), "invalid INFO_STATUS attribute length/padding");
        anyhow::ensure!(key & 0xc000 == 0, "unexpected INFO_STATUS attribute flags");
        if key == 0 {
            anyhow::ensure!(len == 4, "invalid INFO_STATUS padding attribute");
        } else if matches!(key, 26 | 58 | 63..=88 | 91..=97) {
            anyhow::ensure!(attrs[key as usize].replace(&tail[4..len]).is_none(),
                "duplicate INFO_STATUS attribute {key}");
        } else {
            unknown = true;
        }
        offset += aligned;
    }

    fn get<const N: usize>(attrs: &[Option<&[u8]>; 98], key: usize) -> Result<[u8; N]> {
        attrs[key].with_context(|| format!("missing INFO_STATUS attribute {key}"))?
            .try_into().map_err(|_| anyhow::anyhow!("invalid INFO_STATUS attribute {key} width"))
    }
    let version = u16::from_ne_bytes(get(&attrs, 63)?);
    if !matches!(version, INFO_STATUS_SCHEMA_V1 | INFO_STATUS_SCHEMA_V2) {
        return Err(InfoStatusError::UnsupportedSchema(version).into());
    }
    anyhow::ensure!(!unknown, "unknown INFO_STATUS v{version} attribute");
    if version == INFO_STATUS_SCHEMA_V1 {
        anyhow::ensure!(attrs[91..=97].iter().all(Option::is_none),
            "unexpected RIM_FINAL counter in INFO_STATUS v1");
    }
    let epoch = u32::from_ne_bytes(get(&attrs, 26)?);
    let daemon_ready = match get::<1>(&attrs, 58)?[0] {
        0 => false,
        1 => true,
        other => anyhow::bail!("invalid INFO_STATUS recovery state {other}"),
    };
    let rx_portid = u32::from_ne_bytes(get(&attrs, 64)?);
    let generation = u64::from_ne_bytes(get(&attrs, 65)?);
    let begin_ns = u64::from_ne_bytes(get(&attrs, 66)?);
    let end_ns = u64::from_ne_bytes(get(&attrs, 67)?);
    anyhow::ensure!(!daemon_ready || epoch != 0, "READY INFO_STATUS has zero epoch");
    anyhow::ensure!(rx_portid != 0 && rx_portid == expected_rx_portid && generation != 0,
        "INFO_STATUS registration identity mismatch");
    anyhow::ensure!(begin_ns <= end_ns, "reversed INFO_STATUS snapshot interval");

    let counts = |base| -> Result<KernelInfoCounts> {
        let read = |i| Ok::<u64, anyhow::Error>(u64::from_ne_bytes(get(&attrs, i)?));
        Ok(KernelInfoCounts {
            eligible: read(base)?,
            sent_ok: read(base + 1)?,
            context_alloc_failed: read(base + 2)?,
            no_receiver: read(base + 3)?,
            skb_alloc_failed: read(base + 4)?,
            encode_failed: read(base + 5)?,
            unicast_failed: read(base + 6)?,
        })
    };
    Ok(Some(KernelInfoStatus {
        schema_version: version, epoch, daemon_ready, rx_portid, generation, begin_ns, end_ns,
        ticket_consumed: counts(68)?,
        ticket_expired: counts(75)?,
        epoch_mismatch: counts(82)?,
        rim_final: if version == INFO_STATUS_SCHEMA_V2 { Some(counts(91)?) } else { None },
    }))
}

fn parse_datagram(
    buf: &[u8], family_id: u16, seq: u32, expected_rx_portid: u32,
) -> Result<Option<KernelInfoStatus>> {
    let mut reply = None;
    let mut offset = 0;
    while offset < buf.len() {
        let tail = &buf[offset..];
        anyhow::ensure!(tail.len() >= 16, "truncated INFO_STATUS datagram");
        let len = u32::from_ne_bytes(tail[..4].try_into()?) as usize;
        anyhow::ensure!(len >= 16 && len <= tail.len(), "malformed INFO_STATUS datagram");
        let aligned = len.checked_add(3).context("INFO_STATUS message length overflow")? & !3;
        anyhow::ensure!(aligned <= tail.len(), "truncated INFO_STATUS message padding");
        if let Some(status) = parse_response(&tail[..len], family_id, seq, expected_rx_portid)? {
            anyhow::ensure!(reply.replace(status).is_none(), "duplicate INFO_STATUS reply");
        }
        offset += aligned;
    }
    Ok(reply)
}

fn validate_peer(peer: &libc::sockaddr_nl, len: libc::socklen_t, flags: i32) -> Result<()> {
    anyhow::ensure!(len as usize >= std::mem::size_of::<libc::sockaddr_nl>()
        && peer.nl_family == libc::AF_NETLINK as libc::sa_family_t && peer.nl_pid == 0
        && peer.nl_groups == 0, "INFO_STATUS response is not kernel unicast");
    anyhow::ensure!(flags & libc::MSG_TRUNC == 0, "truncated INFO_STATUS datagram");
    Ok(())
}

fn check_deadline(deadline: Instant, control: Option<&tx::TxControl>) -> Result<()> {
    // A diagnostic timeout is not a shutdown deadline overrun.
    if let Some(c) = control { c.check_deadline()?; }
    anyhow::ensure!(Instant::now() < deadline, "INFO_STATUS query deadline expired");
    Ok(())
}

fn wait_response(
    sock: &NlSocketHandle, seq: u32, family_id: u16, expected_rx_portid: u32,
    deadline: Instant, control: Option<&tx::TxControl>,
) -> Result<KernelInfoStatus> {
    let fd = sock.as_raw_fd();
    let mut buf = [0u8; 65536];
    loop {
        check_deadline(deadline, control)?;
        // Nonblocking recvmsg after short poll; a stale response or
        // EINTR cannot extend the original monotonic deadline.
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let polled = unsafe { libc::poll(&mut pfd, 1, 20) };
        if polled < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted { continue; }
            return Err(e).context("INFO_STATUS poll failed");
        }
        if polled == 0 { continue; }
        check_deadline(deadline, control)?;
        let mut peer: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_name = (&mut peer as *mut libc::sockaddr_nl).cast();
        hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        let n = unsafe { libc::recvmsg(fd, &mut hdr, libc::MSG_DONTWAIT) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) {
                continue;
            }
            return Err(e).context("INFO_STATUS recvmsg failed");
        }
        check_deadline(deadline, control)?;
        anyhow::ensure!(n > 0, "INFO_STATUS socket closed");
        validate_peer(&peer, hdr.msg_namelen, hdr.msg_flags)?;
        if let Some(reply) = parse_datagram(&buf[..n as usize], family_id, seq, expected_rx_portid)? {
            return Ok(reply);
        }
    }
}

pub(super) fn query(
    sock_mutex: &Arc<Mutex<NlSocketHandle>>, family_id: u16, expected_rx_portid: u32,
    deadline: Instant, control: Option<&tx::TxControl>,
) -> Result<KernelInfoStatus> {
    check_deadline(deadline, control)?;
    let mut sock = sock_mutex.lock().map_err(|_| anyhow::anyhow!("TX socket lock poisoned"))?;
    check_deadline(deadline, control)?;
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut packet = build_info_status_packet(family_id);
    packet.nl_seq = seq;
    sock.send(packet).context("INFO_STATUS send failed")?;
    // No immediate retry on loss or rejection. A later diagnostic cycle may
    // obtain a fresh snapshot; the current value is explicitly unavailable.
    wait_response(&sock, seq, family_id, expected_rx_portid, deadline, control)
}

#[cfg(test)]
mod tests {
    use super::*;
    const FAMILY: u16 = 32;
    const SEQ: u32 = 123;
    const PORT: u32 = 900;
    fn attr(buf: &mut Vec<u8>, key: u16, value: &[u8]) {
        buf.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        buf.extend_from_slice(&key.to_ne_bytes());
        buf.extend_from_slice(value);
        while buf.len() % 4 != 0 { buf.push(0); }
    }
    fn packet(omit: Option<u16>, replace: Option<(u16, &[u8])>) -> Vec<u8> {
        packet_version(INFO_STATUS_SCHEMA_V1, omit, replace)
    }
    fn packet_version(version: u16, omit: Option<u16>, replace: Option<(u16, &[u8])>) -> Vec<u8> {
        let mut buf = vec![0; 20];
        buf[4..6].copy_from_slice(&FAMILY.to_ne_bytes());
        buf[8..12].copy_from_slice(&SEQ.to_ne_bytes());
        // nlmsg_pid is the destination, not the sender.
        buf[12..16].copy_from_slice(&PORT.to_ne_bytes());
        buf[16] = 16;
        buf[17] = 1;
        let mut put = |key, bytes: &[u8]| {
            if omit == Some(key) { return; }
            if let Some((k, value)) = replace {
                if k == key { attr(&mut buf, key, value); return; }
            }
            attr(&mut buf, key, bytes);
        };
        put(63, &version.to_ne_bytes());
        put(26, &9u32.to_ne_bytes());
        put(58, &[1]);
        put(64, &PORT.to_ne_bytes());
        put(0, &[]);
        put(65, &7u64.to_ne_bytes());
        put(0, &[]);
        put(66, &100u64.to_ne_bytes());
        put(67, &110u64.to_ne_bytes());
        for key in 68..=88 {
            put(key, &u64::from(key).to_ne_bytes());
        }
        if version == INFO_STATUS_SCHEMA_V2 {
            for key in 91..=97 {
                put(0, &[]);
                put(key, &u64::from(key).to_ne_bytes());
            }
        }
        fix_len(&mut buf);
        buf
    }
    fn fix_len(buf: &mut [u8]) {
        let len = buf.len() as u32;
        buf[..4].copy_from_slice(&len.to_ne_bytes());
    }
    fn parse(buf: &[u8]) -> Result<Option<KernelInfoStatus>> {
        parse_datagram(buf, FAMILY, SEQ, PORT)
    }

    #[test]
    fn c5e4a_request_is_read_only_and_has_no_attributes() {
        let packet = build_info_status_packet(FAMILY);
        assert_eq!(packet.nl_type, FAMILY);
        let super::super::NlPayload::Payload(genl) = packet.nl_payload else {
            panic!("expected INFO_STATUS request");
        };
        assert_eq!(genl.cmd, super::super::TealCmd::InfoStatus);
        assert_eq!(genl.get_attr_handle().iter().count(), 0);
    }

    #[test]
    fn c5e4a_decode_all_v1_fields_and_padding() {
        let s = parse(&packet(None, None)).unwrap().unwrap();
        assert_eq!(s.rim_final, None);
        assert!(s.has_supported_schema());
        assert_eq!((s.schema_version, s.epoch, s.daemon_ready, s.rx_portid, s.generation, s.begin_ns, s.end_ns),
            (1, 9, true, PORT, 7, 100, 110));
        for (c, base) in [(s.ticket_consumed, 68), (s.ticket_expired, 75), (s.epoch_mismatch, 82)] {
            assert_eq!([c.eligible, c.sent_ok, c.context_alloc_failed, c.no_receiver,
                c.skb_alloc_failed, c.encode_failed, c.unicast_failed],
                [base, base+1, base+2, base+3, base+4, base+5, base+6]);
        }
        // Independently sampled counters need not balance. No arithmetic
        // or signed conversion may reject a syntactically valid snapshot.
        assert_eq!(parse(&packet(None, Some((68, &u64::MAX.to_ne_bytes()))))
            .unwrap().unwrap().ticket_consumed.eligible, u64::MAX);
    }

    #[test]
    fn c5e4a_reject_missing_duplicate_invalid_width_and_flags() {
        for key in [26, 58].into_iter().chain(63..=88) {
            assert!(parse(&packet(Some(key), None)).is_err(), "missing {key}");
            assert!(parse(&packet(None, Some((key, &[])))).is_err(), "width {key}");
        }
        let mut duplicate = packet(None, None);
        attr(&mut duplicate, 68, &0u64.to_ne_bytes());
        fix_len(&mut duplicate);
        assert!(parse(&duplicate).is_err());
        let mut bad = packet(None, None);
        attr(&mut bad, 0x4000 | 68, &0u64.to_ne_bytes());
        fix_len(&mut bad);
        assert!(parse(&bad).is_err());
        let mut bad_pad = packet(None, None);
        attr(&mut bad_pad, 0, &[1]);
        fix_len(&mut bad_pad);
        assert!(parse(&bad_pad).is_err());
    }

    #[test]
    fn c5e4a_reject_bad_metadata_and_allow_recovering() {
        for (key, bytes) in [(58, vec![2]), (26, vec![0;4]),
            (64, 901u32.to_ne_bytes().to_vec()), (65, vec![0;8]),
            (67, 99u64.to_ne_bytes().to_vec())] {
            assert!(parse(&packet(None, Some((key, &bytes)))).is_err());
        }
        let recover = packet(None, Some((58, &[0])));
        let mut recover = recover;
        // Epoch attribute follows the 8-byte version attribute.
        recover[32..36].copy_from_slice(&0u32.to_ne_bytes());
        let s = parse(&recover).unwrap().unwrap();
        assert!(!s.daemon_ready && s.epoch == 0);
        let err = parse(&packet(None, Some((63, &3u16.to_ne_bytes())))).unwrap_err();
        assert!(matches!(err.downcast_ref::<InfoStatusError>(), Some(InfoStatusError::UnsupportedSchema(3))));
    }

    #[test]
    fn c6a3c3c3a_v2_decodes_all_classes_and_preserves_v1_values() {
        let v1 = parse(&packet(None, None)).unwrap().unwrap();
        let v2 = parse(&packet_version(INFO_STATUS_SCHEMA_V2, None, None)).unwrap().unwrap();
        assert_eq!(v2.schema_version, 2);
        assert!(v2.has_supported_schema());
        assert_eq!((v2.epoch, v2.daemon_ready, v2.rx_portid, v2.generation, v2.begin_ns, v2.end_ns),
            (v1.epoch, v1.daemon_ready, v1.rx_portid, v1.generation, v1.begin_ns, v1.end_ns));
        assert_eq!(v2.ticket_consumed, v1.ticket_consumed);
        assert_eq!(v2.ticket_expired, v1.ticket_expired);
        assert_eq!(v2.epoch_mismatch, v1.epoch_mismatch);
        let counts = v2.rim_final.unwrap();
        assert_eq!([counts.eligible, counts.sent_ok, counts.context_alloc_failed,
            counts.no_receiver, counts.skb_alloc_failed, counts.encode_failed,
            counts.unicast_failed], [91, 92, 93, 94, 95, 96, 97]);
        let max = parse(&packet_version(2, None, Some((97, &u64::MAX.to_ne_bytes()))))
            .unwrap().unwrap();
        assert_eq!(max.rim_final.unwrap().unicast_failed, u64::MAX);
    }

    #[test]
    fn c6a3c3c3a_unavailable_is_distinct_from_valid_zero() {
        let v1 = parse(&packet(None, None)).unwrap().unwrap();
        let mut v2 = packet_version(2, None, None);
        // Replace all seven payloads while retaining padding and widths.
        let mut offset = 20;
        while offset < v2.len() {
            let len = u16::from_ne_bytes(v2[offset..offset+2].try_into().unwrap()) as usize;
            let key = u16::from_ne_bytes(v2[offset+2..offset+4].try_into().unwrap());
            if (91..=97).contains(&key) {
                v2[offset+4..offset+len].copy_from_slice(&0u64.to_ne_bytes());
            }
            offset += (len + 3) & !3;
        }
        let v2 = parse(&v2).unwrap().unwrap();
        assert!(v1.rim_final.is_none());
        assert_eq!(v2.rim_final.unwrap(), KernelInfoCounts {
            eligible: 0, sent_ok: 0, context_alloc_failed: 0, no_receiver: 0,
            skb_alloc_failed: 0, encode_failed: 0, unicast_failed: 0,
        });
        assert!(serde_json::to_value(v1).unwrap()["rim_final"].is_null());
        assert_eq!(serde_json::to_value(v2).unwrap()["rim_final"]["eligible"], 0);
    }

    #[test]
    fn c6a3c3c3a_v2_rejects_missing_duplicate_width_flags_and_foreign_attrs() {
        for key in [26, 58].into_iter().chain(63..=88).chain(91..=97) {
            assert!(parse(&packet_version(2, Some(key), None)).is_err(), "missing {key}");
            assert!(parse(&packet_version(2, None, Some((key, &[])))).is_err(), "width {key}");
            let mut duplicate = packet_version(2, None, None);
            attr(&mut duplicate, key, &0u64.to_ne_bytes());
            fix_len(&mut duplicate);
            assert!(parse(&duplicate).is_err(), "duplicate {key}");
        }
        for key in [89, 90, 98, 121, 0x4000 | 91, 0x8000 | 97] {
            let mut invalid = packet_version(2, None, None);
            attr(&mut invalid, key, &0u64.to_ne_bytes());
            fix_len(&mut invalid);
            assert!(parse(&invalid).is_err(), "unexpected {key}");
        }
        for width in [1, 2, 4, 7, 9, 16] {
            assert!(parse(&packet_version(2, None, Some((91, &vec![0; width])))).is_err());
        }
        let mut invalid = packet_version(2, None, None);
        attr(&mut invalid, 0, &[1]);
        fix_len(&mut invalid);
        assert!(parse(&invalid).is_err());
        assert!(parse(&invalid[..invalid.len()-1]).is_err());
    }

    #[test]
    fn c6a3c3c3a_schema_is_strict_and_attribute_order_is_independent() {
        for key in 91..=97 {
            let mut v1 = packet(None, None);
            attr(&mut v1, key, &0u64.to_ne_bytes());
            fix_len(&mut v1);
            assert!(parse(&v1).is_err());
        }
        // A version-only update is not a v2 response.
        assert!(parse(&packet(None, Some((63, &2u16.to_ne_bytes())))).is_err());
        for version in [0u16, 3, u16::MAX] {
            let err = parse(&packet(None, Some((63, &version.to_ne_bytes())))).unwrap_err();
            assert!(matches!(err.downcast_ref::<InfoStatusError>(),
                Some(InfoStatusError::UnsupportedSchema(v)) if *v == version));
        }
        let mut reordered = packet_version(2, None, None);
        let version_attr: Vec<_> = reordered.drain(20..28).collect();
        reordered.extend_from_slice(&version_attr);
        assert_eq!(parse(&reordered).unwrap().unwrap(),
            parse(&packet_version(2, None, None)).unwrap().unwrap());
        let mut duplicate = reordered.clone();
        duplicate.extend_from_slice(&reordered);
        assert!(parse(&duplicate).is_err());
    }

    #[test]
    fn c6a3c3c3a_v2_preserves_registration_and_recovery_checks() {
        for (key, bytes) in [(58, vec![2]), (26, vec![0;4]),
            (64, 901u32.to_ne_bytes().to_vec()), (65, vec![0;8]),
            (67, 99u64.to_ne_bytes().to_vec())] {
            assert!(parse(&packet_version(2, None, Some((key, &bytes)))).is_err());
        }
        let mut recover = packet_version(2, None, Some((58, &[0])));
        recover[32..36].copy_from_slice(&0u32.to_ne_bytes());
        let s = parse(&recover).unwrap().unwrap();
        assert!(!s.daemon_ready && s.epoch == 0 && s.rim_final.is_some());
    }

    #[test]
    fn c5e4a_validate_datagram_sequence_family_command_and_truncation() {
        let good = packet(None, None);
        let mut stale = good.clone();
        stale[8..12].copy_from_slice(&(SEQ-1).to_ne_bytes());
        assert!(parse(&stale).unwrap().is_none());
        stale.extend_from_slice(&good);
        assert!(parse(&stale).unwrap().is_some());
        for (index, value) in [(4, 31), (16, 14), (17, 2), (18, 1), (6, 2)] {
            let mut bad = good.clone();
            bad[index] = value;
            assert!(parse(&bad).is_err());
        }
        let mut duplicate = good.clone();
        duplicate.extend_from_slice(&good);
        assert!(parse(&duplicate).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(parse(&trailing).is_err());
        assert!(parse(&good[..good.len()-1]).is_err());
    }

    #[test]
    fn c5e4a_classify_kernel_rejection_without_inventing_zero_snapshot() {
        let error_packet = |errno: i32| {
            let mut b = vec![0; 36];
            fix_len(&mut b);
            b[4..6].copy_from_slice(&2u16.to_ne_bytes());
            b[8..12].copy_from_slice(&SEQ.to_ne_bytes());
            b[16..20].copy_from_slice(&errno.to_ne_bytes());
            b[24..26].copy_from_slice(&FAMILY.to_ne_bytes());
            b[28..32].copy_from_slice(&SEQ.to_ne_bytes());
            b
        };
        let err = parse(&error_packet(-libc::EOPNOTSUPP)).unwrap_err();
        assert!(matches!(err.downcast_ref::<InfoStatusError>(), Some(InfoStatusError::Unsupported)));
        let err = parse(&error_packet(-libc::EPERM)).unwrap_err();
        assert!(matches!(err.downcast_ref::<InfoStatusError>(), Some(InfoStatusError::KernelRejected(n)) if *n == -libc::EPERM));
        assert!(parse(&error_packet(0)).is_err());
    }

    #[test]
    fn c5e4a_validate_kernel_source_and_query_deadline() {
        let mut peer: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        peer.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        assert!(validate_peer(&peer, len, 0).is_ok());
        assert!(validate_peer(&peer, len, libc::MSG_TRUNC).is_err());
        assert!(validate_peer(&peer, 0, 0).is_err());
        peer.nl_pid = 42;
        assert!(validate_peer(&peer, len, 0).is_err());
        assert!(check_deadline(Instant::now()-Duration::from_millis(1), None).is_err());
    }
}

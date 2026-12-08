// SPDX-License-Identifier: MIT
//! Kernel-derived identity of a connected UNIX socket peer.
//! This module does not authorize commands or modify session state.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

// Linux asm-generic/socket.h; verified on the target x86_64 6.8.12 kernel.
const SO_PEERPIDFD: libc::c_int = 77;
const MAX_PROC_BYTES: u64 = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub audit_session_id: u32,
    pub loginuid: u32,
    pub tty_nr: u32,
    pub session_tty: String,
}

/// Retain both the socket-derived pidfd and the original proc directory.
/// A socket can be transferred to another process: this identifies its
/// connecting peer, not necessarily the process writing each message.
#[derive(Debug)]
pub struct PeerProcess {
    pid: i32,
    uid: u32,
    gid: u32,
    pidfd: OwnedFd,
    proc_dir: File,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

impl PeerProcess {
    /// Linux host PID namespace and its genuine procfs are assumed.
    /// No fallback to pidfd_open(pid) or unverified peer-supplied identity.
    pub fn from_socket(socket: &impl AsRawFd) -> io::Result<Self> {
        let fd = socket.as_raw_fd();
        let cred = peer_cred(fd)?;
        if cred.pid <= 0 || cred.uid == u32::MAX || cred.gid == u32::MAX {
            return Err(invalid("invalid socket peer credentials"));
        }
        let pidfd = peer_pidfd(fd)?;
        ensure_alive(&pidfd)?;
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
        let pid: i32 = proc_field(&info, "Pid:")?
            .trim()
            .parse()
            .map_err(|_| invalid("invalid pidfd PID"))?;
        if pid != cred.pid {
            return Err(denied("pidfd PID differs from socket peer PID"));
        }
        let proc_dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/proc/{}", cred.pid))?;
        ensure_alive(&pidfd)?;
        Ok(Self {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
            pidfd,
            proc_dir,
        })
    }

    /// Re-read current identity; use again at authorization/commit boundaries.
    /// All four UID slots must match the connection credential (conservative
    /// management-client requirement). Login UID equality is a separate
    /// authorization condition, not imposed by this acquisition module.
    pub fn read_identity(&self) -> io::Result<PeerIdentity> {
        ensure_alive(&self.pidfd)?;
        let first = self.read_snapshot()?;
        let second = self.read_snapshot()?;
        ensure_alive(&self.pidfd)?;
        if first != second {
            return Err(denied("peer identity changed while reading"));
        }
        Ok(second)
    }

    fn read_snapshot(&self) -> io::Result<PeerIdentity> {
        let sid = parse_audit_id(&read_proc(&self.proc_dir, b"sessionid\0")?)?;
        let loginuid = parse_audit_id(&read_proc(&self.proc_dir, b"loginuid\0")?)?;
        let stat = read_proc(&self.proc_dir, b"stat\0")?;
        let tty_nr = parse_tty_nr(&stat, self.pid)?;
        let status = read_proc(&self.proc_dir, b"status\0")?;
        validate_uids(&status, self.uid)?;
        Ok(PeerIdentity {
            pid: self.pid,
            uid: self.uid,
            gid: self.gid,
            audit_session_id: sid,
            loginuid,
            tty_nr,
            session_tty: tty_name(tty_nr),
        })
    }
}

fn peer_cred(fd: RawFd) -> io::Result<libc::ucred> {
    let mut cred = MaybeUninit::<libc::ucred>::uninit();
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid writable storage and its exact length for SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::ucred>() {
        return Err(invalid("invalid peer credential size"));
    }
    // SAFETY: successful getsockopt returned the complete ucred.
    Ok(unsafe { cred.assume_init() })
}

fn peer_pidfd(fd: RawFd) -> io::Result<OwnedFd> {
    let mut raw: libc::c_int = -1;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: valid writable integer storage, with the complete FD length.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&mut raw as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if raw < 0 {
        return Err(invalid("invalid peer pidfd"));
    }
    // SAFETY: successful SO_PEERPIDFD transfers a new FD to the caller.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    if len as usize != size_of::<libc::c_int>() {
        return Err(invalid("invalid pidfd size"));
    }
    // Linux returns this FD with close-on-exec set. Reject unexpected behavior.
    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::FD_CLOEXEC == 0 {
        return Err(invalid("peer pidfd lacks CLOEXEC"));
    }
    Ok(owned)
}

fn ensure_alive(fd: &OwnedFd) -> io::Result<()> {
    loop {
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: valid pollfd array of one element; zero timeout.
        let rc = unsafe { libc::poll(&mut p, 1, 0) };
        if rc == 0 {
            return Ok(());
        }
        if rc > 0 {
            return Err(denied("peer process exited or pidfd is not usable"));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn read_proc(dir: &File, name: &'static [u8]) -> io::Result<Vec<u8>> {
    // All callers supply fixed, NUL-terminated relative proc entry names.
    // SAFETY: dir is held open and name is a valid C string.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr().cast(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new FD owned by this function.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut data = Vec::new();
    file.take(MAX_PROC_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_PROC_BYTES {
        return Err(invalid("proc entry too large"));
    }
    Ok(data)
}

fn parse_audit_id(bytes: &[u8]) -> io::Result<u32> {
    let value: u32 = std::str::from_utf8(bytes)
        .map_err(|_| invalid("invalid audit ID"))?
        .trim()
        .parse()
        .map_err(|_| invalid("invalid audit ID"))?;
    if value == u32::MAX {
        return Err(denied("audit ID is unset"));
    }
    Ok(value)
}

fn proc_field<'a>(text: &'a str, name: &str) -> io::Result<&'a str> {
    let mut matches = text.lines().filter_map(|line| line.strip_prefix(name));
    let field = matches
        .next()
        .ok_or_else(|| invalid("missing proc field"))?;
    if matches.next().is_some() {
        return Err(invalid("duplicate proc field"));
    }
    Ok(field)
}

fn validate_uids(bytes: &[u8], uid: u32) -> io::Result<()> {
    // Name in /proc/PID/status may contain non-UTF8 bytes. Only parse Uid.
    let mut fields = bytes
        .split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"Uid:"));
    let line = fields.next().ok_or_else(|| invalid("missing UID field"))?;
    if fields.next().is_some() {
        return Err(invalid("duplicate UID field"));
    }
    let text = std::str::from_utf8(line).map_err(|_| invalid("invalid UID field"))?;
    let values = text
        .split_ascii_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("invalid UID field"))?;
    if values.len() != 4 {
        return Err(invalid("invalid UID field count"));
    }
    if values.iter().any(|v| *v != uid) {
        return Err(denied("current peer UID differs from connection UID"));
    }
    Ok(())
}

fn parse_tty_nr(stat: &[u8], expected_pid: i32) -> io::Result<u32> {
    let start = stat
        .iter()
        .position(|b| *b == b'(')
        .ok_or_else(|| invalid("missing stat comm"))?;
    let end = stat
        .iter()
        .rposition(|b| *b == b')')
        .ok_or_else(|| invalid("missing stat comm"))?;
    if end <= start {
        return Err(invalid("invalid stat comm"));
    }
    let pid: i32 = std::str::from_utf8(&stat[..start])
        .map_err(|_| invalid("invalid stat PID"))?
        .trim()
        .parse()
        .map_err(|_| invalid("invalid stat PID"))?;
    if pid != expected_pid {
        return Err(denied("proc stat PID mismatch"));
    }
    let tail = std::str::from_utf8(&stat[end + 1..]).map_err(|_| invalid("invalid stat fields"))?;
    // The tail begins with field 3 (state); tty_nr is field 7.
    let number: i32 = tail
        .split_ascii_whitespace()
        .nth(4)
        .ok_or_else(|| invalid("missing tty_nr"))?
        .parse()
        .map_err(|_| invalid("invalid tty_nr"))?;
    Ok(number as u32)
}

fn tty_name(n: u32) -> String {
    let major = (n >> 8) & 0xfff;
    let minor = (n & 0xff) | ((n >> 12) & 0xfff00);
    match (major, minor) {
        // Linux virtual console devices, not serial TTYs.
        (4, 1..=63) => format!("tty{minor}"),
        // Current Linux Unix98 slave driver uses major 136 and extended minors.
        (136, _) => format!("pts/{minor}"),
        // Includes no controlling TTY. Never infer a TTY from stdin or PAM_TTY.
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn audit_id_parsing() {
        assert_eq!(parse_audit_id(b"3\n").unwrap(), 3);
        assert_eq!(parse_audit_id(b"0").unwrap(), 0);
        for input in [b"4294967295".as_slice(), b"-1", b"", b"abc", b"4294967296"] {
            assert!(parse_audit_id(input).is_err());
        }
    }

    #[test]
    fn stat_comm_with_spaces_parentheses_and_non_utf8() {
        assert_eq!(
            parse_tty_nr(b"988 (a ) \xff b) S 987 988 988 34817 19477", 988).unwrap(),
            34817
        );
        assert!(parse_tty_nr(b"988 (bash) S 987 988 988 34817", 989).is_err());
        assert!(parse_tty_nr(b"988 (bash) S 987", 988).is_err());
        assert!(parse_tty_nr(b"988 bash S 987 988 988 34817", 988).is_err());
    }

    #[test]
    fn tty_device_decoding() {
        assert_eq!(tty_name(34817), "pts/1");
        assert_eq!(tty_name(1027), "tty3");
        assert_eq!(tty_name((136 << 8) | (1 << 20) | 2), "pts/258");
        assert_eq!(tty_name(0), "");
        assert_eq!(tty_name(1088), ""); // serial ttyS0
    }

    #[test]
    fn reject_uid_mismatch_and_malformed_status() {
        assert!(validate_uids(b"Name:\t\xff\nUid:\t1003 1003 1003 1003\n", 1003).is_ok());
        assert!(validate_uids(b"Uid: 1003 0 1003 1003\n", 1003).is_err());
        assert!(validate_uids(b"Uid: 1003 1003 1003\n", 1003).is_err());
        assert!(validate_uids(b"Uid: 1003 1003 1003 1003\nUid: 0 0 0 0\n", 1003).is_err());
        assert!(validate_uids(b"Name: bash\n", 1003).is_err());
    }

    #[test]
    fn socket_peer_pidfd_matches_current_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        assert_eq!(peer.pid, std::process::id() as i32);
        assert_eq!(peer.uid, unsafe { libc::geteuid() });
        ensure_alive(&peer.pidfd).unwrap();
    }

    // Run explicitly from a real PAM login on the target VM, not CI.
    #[test]
    #[ignore = "requires a valid audit login session and interactive TTY"]
    fn current_login_identity() {
        let (a, _b) = UnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        let identity = peer.read_identity().unwrap();
        assert_eq!(identity.uid, identity.loginuid);
        assert!(!identity.session_tty.is_empty());
        let expected = std::env::var("TEAL_TEST_EXPECT_TTY").expect("set TEAL_TEST_EXPECT_TTY");
        assert_eq!(
            identity.session_tty,
            expected.strip_prefix("/dev/").unwrap_or(&expected)
        );
    }
}

// SPDX-License-Identifier: MIT
//! Kernel-derived identity of a connected UNIX socket peer.
//! This module does not authorize commands or modify session state.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use tokio::io::unix::AsyncFd;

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

/// PAM login entry points have a privileged connecting process, not the
/// credentials or controlling TTY of the logged-in user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PamPeerIdentity {
    pub pid: i32,
    pub session_id: u32,
    pub loginuid: u32,
    pub exe: PathBuf,
    uids: [u32; 4],
}

#[cfg(test)]
impl PamPeerIdentity {
    pub(crate) fn for_test(pid: i32, session_id: u32, loginuid: u32) -> Self {
        Self {
            pid,
            session_id,
            loginuid,
            exe: PathBuf::from("/usr/sbin/sshd"),
            uids: [0; 4],
        }
    }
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

/// A socket-derived process lifetime handle. Owns only a duplicate pidfd,
/// not the proc directory. It does not grant or revoke session authorization.
#[derive(Debug)]
pub(crate) struct PeerLifetime {
    pidfd: AsyncFd<OwnedFd>,
}

impl PeerLifetime {
    /// Fail closed if the original process has exited or polling fails.
    pub(crate) fn ensure_alive(&self) -> io::Result<()> {
        ensure_alive(self.pidfd.get_ref())
    }

    /// Linux pidfds become readable when the process exits. Readiness is
    /// terminal: do not read the fd or clear the readiness indication.
    /// An I/O error must also be treated as loss of liveness by the caller.
    pub(crate) async fn wait_for_exit(&self) -> io::Result<()> {
        let _ready = self.pidfd.readable().await?;
        Ok(())
    }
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

    pub(crate) fn connection_uid(&self) -> u32 {
        self.uid
    }

    /// Must be called in a Tokio runtime with I/O enabled, after peer
    /// authentication. Duplicating the existing pidfd preserves identity
    /// even if the numeric PID is later reused. No procfs lookup is needed.
    pub(crate) fn lifetime_handle(&self) -> io::Result<PeerLifetime> {
        ensure_alive(&self.pidfd)?;
        let pidfd = self.pidfd.try_clone()?;
        let handle = PeerLifetime {
            pidfd: AsyncFd::new(pidfd)?,
        };
        handle.ensure_alive()?;
        Ok(handle)
    }

    /// Keep PAM-specific credential checks separate from management checks.
    pub(crate) fn read_pam_identity(&self) -> io::Result<PamPeerIdentity> {
        if self.uid != 0 {
            return Err(denied("PAM connection peer is not root"));
        }
        ensure_alive(&self.pidfd)?;
        let first = self.read_pam_snapshot()?;
        let second = self.read_pam_snapshot()?;
        ensure_alive(&self.pidfd)?;
        if first != second {
            return Err(denied("PAM peer identity changed while reading"));
        }
        Ok(second)
    }

    fn read_pam_snapshot(&self) -> io::Result<PamPeerIdentity> {
        let uids = parse_uids(&read_proc(&self.proc_dir, b"status\0")?)?;
        validate_pam_uids(uids)?;
        Ok(PamPeerIdentity {
            pid: self.pid,
            session_id: parse_audit_id(&read_proc(&self.proc_dir, b"sessionid\0")?)?,
            loginuid: parse_audit_id(&read_proc(&self.proc_dir, b"loginuid\0")?)?,
            exe: read_proc_exe(&self.proc_dir)?,
            uids,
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

/// Read the original proc directory's magic link without resolving its target.
fn read_proc_exe(dir: &File) -> io::Result<PathBuf> {
    let mut bytes = vec![0u8; 4096];
    // SAFETY: fixed NUL-terminated name, open directory and writable buffer.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            b"exe\0".as_ptr().cast(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 || n as usize >= bytes.len() {
        return Err(invalid("empty or truncated peer executable"));
    }
    bytes.truncate(n as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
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

fn parse_uids(bytes: &[u8]) -> io::Result<[u32; 4]> {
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
    values
        .try_into()
        .map_err(|_| invalid("invalid UID field count"))
}

fn validate_pam_uids(uids: [u32; 4]) -> io::Result<()> {
    if uids[1] != 0 {
        return Err(denied("current PAM peer effective UID is not root"));
    }
    Ok(())
}

fn validate_uids(bytes: &[u8], uid: u32) -> io::Result<()> {
    let values = parse_uids(bytes)?;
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

    #[test]
    fn pam_uid_policy_does_not_relax_management_policy() {
        let mixed = b"Uid: 1001 0 0 0\n";
        assert!(validate_pam_uids(parse_uids(mixed).unwrap()).is_ok());
        assert!(validate_uids(mixed, 0).is_err());
        assert!(validate_pam_uids([0, 1001, 0, 0]).is_err());
    }

    #[test]
    fn pinned_proc_exe_matches_current_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        assert_eq!(
            read_proc_exe(&peer.proc_dir).unwrap(),
            std::fs::read_link("/proc/self/exe").unwrap()
        );
    }

    #[test]
    fn non_root_connection_cannot_read_pam_identity() {
        let (a, _b) = UnixStream::pair().unwrap();
        let mut peer = PeerProcess::from_socket(&a).unwrap();
        peer.uid = 1001;
        assert_eq!(
            peer.read_pam_identity().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn lifetime_handle_owns_independent_cloexec_pidfd() {
        let (a, b) = UnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        let handle = peer.lifetime_handle().unwrap();
        let fd = handle.pidfd.get_ref().as_raw_fd();
        assert_ne!(fd, peer.pidfd.as_raw_fd());
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        drop(peer);
        drop(a);
        drop(b);
        handle.ensure_alive().unwrap();
        // A live process must not produce a terminal readiness event.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), handle.wait_for_exit(),)
                .await
                .is_err()
        );
        handle.ensure_alive().unwrap();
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

// Live tests use a separate connecting process, not a socketpair created
// by the parent (whose SO_PEERCRED would identify the parent).
#[cfg(test)]
pub(crate) mod pam_test_support {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    pub(crate) struct TestPeer {
        child: Child,
    }

    impl TestPeer {
        pub(crate) fn connect() -> (Self, UnixStream, PeerProcess) {
            assert_eq!(unsafe { libc::geteuid() }, 0, "run as root in the VM");
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("peer.sock");
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let child = Command::new("python3")
                .arg("-c")
                .arg("import socket, sys\ns = socket.socket(socket.AF_UNIX)\ns.connect(sys.argv[1])\nsys.stdin.buffer.read()")
                .arg(&path)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let mut child = Self { child };
            let deadline = Instant::now() + Duration::from_secs(5);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        assert!(child.child.try_wait().unwrap().is_none());
                        assert!(Instant::now() < deadline, "child connect timeout");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => panic!("accept failed: {err}"),
                }
            };
            let peer = PeerProcess::from_socket(&stream).unwrap();
            assert_eq!(peer.pid, child.child.id() as i32);
            (child, stream, peer)
        }

        pub(crate) fn finish(&mut self) {
            drop(self.child.stdin.take());
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    assert!(status.success(), "child failed: {status}");
                    break;
                }
                assert!(Instant::now() < deadline, "child exit timeout");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    impl Drop for TestPeer {
        fn drop(&mut self) {
            if !matches!(self.child.try_wait(), Ok(Some(_))) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires root, valid audit login, Linux SO_PEERPIDFD and python3; run alone"]
    async fn pam_live_lifetime_handle_exit_and_release() {
        let (mut child, stream, peer) = TestPeer::connect();
        peer.read_pam_identity().unwrap();
        let handle = peer.lifetime_handle().unwrap();
        let fd = handle.pidfd.get_ref().as_raw_fd();
        handle.ensure_alive().unwrap();
        // Poll once while the process is alive, then cancel this wait.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), handle.wait_for_exit())
                .await
                .is_err()
        );
        drop(stream);
        child.finish();
        assert!(peer.lifetime_handle().is_err());
        drop(peer);
        // The duplicate survives the original PeerProcess and detects exit.
        tokio::time::timeout(Duration::from_secs(2), handle.wait_for_exit())
            .await
            .expect("pidfd exit notification timed out")
            .unwrap();
        assert!(handle.ensure_alive().is_err());
        // Terminal readiness remains observable by subsequent waiters.
        tokio::time::timeout(Duration::from_secs(2), handle.wait_for_exit())
            .await
            .expect("terminal pidfd readiness lost")
            .unwrap();
        drop(handle);
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    #[ignore = "requires root, valid audit login, Linux SO_PEERPIDFD and python3; run alone"]
    fn pam_live_peer_exit_and_fd_release() {
        let (mut child, _stream, peer) = TestPeer::connect();
        let first = peer.read_pam_identity().unwrap();
        assert_eq!(first, peer.read_pam_identity().unwrap());
        ensure_alive(&peer.pidfd).unwrap();
        let pidfd = peer.pidfd.as_raw_fd();
        let procfd = peer.proc_dir.as_raw_fd();
        child.finish();
        let err = ensure_alive(&peer.pidfd).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let err = peer.read_pam_identity().unwrap_err();
        assert_eq!(
            err.to_string(),
            "peer process exited or pidfd is not usable"
        );
        drop(peer);
        // Run this test alone, without other threads opening/reusing FDs.
        for fd in [pidfd, procfd] {
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        }
    }
}

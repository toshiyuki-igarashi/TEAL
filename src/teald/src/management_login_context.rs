// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

use crate::bundle::policy_snapshot;
use crate::peer_identity::{PeerIdentity, PeerProcess};
use crate::state::app_state;
use crate::types::AppState;

use teal_policy_engine::ir::{CompiledBundle, LoginContextMatcher};
use teal_policy_engine::matchers::match_login_context;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementLoginError {
    PeerIdentityUnavailable,
    PeerIdentityChanged,
    LoginUidMismatch,
    SessionNotRegistered,
    LoginContextRejected,
    EpochChanged,
    SessionGenerationChanged,
}

#[derive(Debug)]
pub struct ManagementLoginContext {
    pub identity: PeerIdentity,
    pub epoch: u32,
    pub session_generation: Option<u64>,
}

/// Evaluate management-specific login requirements
/// using the existing policy engine.
fn validate_login_context(
    identity: &PeerIdentity,
    state: &AppState,
    bundle: &CompiledBundle,
) -> Result<Option<u64>, ManagementLoginError> {
    if identity.uid != identity.loginuid {
        return Err(ManagementLoginError::LoginUidMismatch);
    }

    let (session, generation) = state
        .check_registered_session_with_generation(
            Some(identity.audit_session_id),
            Some(identity.loginuid),
        )
        .ok_or(ManagementLoginError::SessionNotRegistered)?;

    let matcher = LoginContextMatcher {
        require_interactive_tty: true,
        bind_registered_session: true,
        source_ip_network: None,
        auth_method: None,
    };

    if !match_login_context(
        &matcher,
        &bundle.roles.allowed_ssh_networks,
        &identity.session_tty,
        Some(&session),
        bundle.policy.system_type,
    ) {
        return Err(ManagementLoginError::LoginContextRejected);
    }

    Ok(generation)
}

/// Validate the connected peer against the current
/// registered sessions and policy snapshot.
pub async fn authorize_management_login(
    peer: &PeerProcess,
) -> Result<ManagementLoginContext, ManagementLoginError> {
    let state = app_state().lock().await;
    let snapshot = policy_snapshot();

    let identity = peer
        .read_identity()
        .map_err(|_| ManagementLoginError::PeerIdentityUnavailable)?;

    let session_generation = validate_login_context(&identity, &state, &snapshot.bundle)?;

    if policy_snapshot().epoch != snapshot.epoch {
        return Err(ManagementLoginError::EpochChanged);
    }

    Ok(ManagementLoginContext {
        identity,
        epoch: snapshot.epoch,
        session_generation,
    })
}

/// Retains the authenticated peer and the original
/// policy epoch for management command execution.
#[derive(Debug)]
pub struct ManagementAuthorization {
    peer: PeerProcess,
    context: ManagementLoginContext,
}

impl ManagementAuthorization {
    pub async fn new(peer: PeerProcess) -> Result<Self, ManagementLoginError> {
        let context = authorize_management_login(&peer).await?;

        Ok(Self { peer, context })
    }

    pub fn uid(&self) -> u32 {
        self.context.identity.uid
    }

    pub fn epoch(&self) -> u32 {
        self.context.epoch
    }

    pub fn identity(&self) -> &PeerIdentity {
        &self.context.identity
    }

    /// Revalidate while the caller holds AppState.
    ///
    /// This function must not acquire AppState again.
    pub fn revalidate_locked(&self, state: &AppState) -> Result<(), ManagementLoginError> {
        let snapshot = policy_snapshot();

        revalidate_context(
            &self.context,
            state,
            &snapshot.bundle,
            snapshot.epoch,
            || self.peer.read_identity(),
            || policy_snapshot().epoch,
        )
    }

    /// Revalidate when the caller does not hold AppState.
    pub async fn revalidate(&self) -> Result<(), ManagementLoginError> {
        let state = app_state().lock().await;

        self.revalidate_locked(&state)
    }
}

/// Shared revalidation logic; the caller supplies the snapshot and live readers.
fn revalidate_context(
    context: &ManagementLoginContext,
    state: &AppState,
    bundle: &CompiledBundle,
    snapshot_epoch: u32,
    read_identity: impl FnOnce() -> std::io::Result<PeerIdentity>,
    current_epoch: impl FnOnce() -> u32,
) -> Result<(), ManagementLoginError> {
    if snapshot_epoch != context.epoch {
        return Err(ManagementLoginError::EpochChanged);
    }
    let identity = read_identity().map_err(|_| ManagementLoginError::PeerIdentityUnavailable)?;
    if identity != context.identity {
        return Err(ManagementLoginError::PeerIdentityChanged);
    }
    let generation = validate_login_context(&identity, state, bundle)?;
    if generation != context.session_generation {
        return Err(ManagementLoginError::SessionGenerationChanged);
    }
    if current_epoch() != context.epoch {
        return Err(ManagementLoginError::EpochChanged);
    }
    Ok(())
}

// Append to management_login_context.rs.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{FastState, SlowState, TealDeviceState};
    use std::collections::{HashMap, HashSet};
    use teal_policy_engine::errors::CompileWarnings;
    use teal_policy_engine::ir::{
        default_policy, CompiledDefaults, CompiledRolesCore, GroupRoleIndex, LoginSessionKind,
        RegisteredSession, RoleCatalog, SubjectRoleIndex,
    };
    use teal_policy_engine::types::SystemType;

    const UID: u32 = 1001;
    const SID: u32 = 42;

    fn identity() -> PeerIdentity {
        PeerIdentity {
            pid: 1234,
            uid: UID,
            gid: UID,
            audit_session_id: SID,
            loginuid: UID,
            tty_nr: 34817,
            session_tty: "pts/1".into(),
        }
    }

    fn ssh_session() -> RegisteredSession {
        RegisteredSession {
            uid: UID,
            source_ip: Some("192.0.2.10".into()),
            auth_method: Some("password".into()),
            pam_service: "sshd".into(),
            session_kind: LoginSessionKind::Terminal,
            session_tty: "pts/1".into(),
        }
    }

    fn add_watch(st: &mut AppState, sid: u32, uid: u32) -> u64 {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let peer = PeerProcess::from_socket(&a).unwrap();
        st.slow
            .session_watches
            .insert(
                sid,
                uid,
                std::process::id() as i32,
                std::sync::Arc::new(peer.lifetime_handle().unwrap()),
            )
            .unwrap()
    }

    fn state(session: RegisteredSession) -> AppState {
        let uid = session.uid;
        let monitored = matches!(session.pam_service.as_str(), "sshd" | "login");
        let mut st = AppState {
            fast: FastState {
                drafts: HashMap::new(),
                approved: HashMap::new(),
            },
            slow: SlowState {
                pending_requests: HashMap::new(),
                registered_keys: HashMap::new(),
                pending_ctl: None,
                active_login_sessions: HashMap::from([(SID, session)]),
                session_watches: crate::types::SessionWatchRegistry::from_process_limit().unwrap(),
            },
            dev: TealDeviceState {
                dev_teal_path: "netlink:teal_ctrl".into(),
                device_file: None,
            },
            is_flushed: false,
            authorized_shutdown: None,
            shutdown_selection: None,
        };
        if monitored {
            add_watch(&mut st, SID, uid);
        }
        st
    }

    fn bundle(system_type: SystemType) -> CompiledBundle {
        let mut policy = default_policy();
        policy.system_type = system_type;
        CompiledBundle {
            policy,
            roles: CompiledRolesCore {
                roles: RoleCatalog {
                    known_roles: HashSet::new(),
                    meta: HashMap::new(),
                },
                assignments: SubjectRoleIndex::default(),
                group_assignments: GroupRoleIndex::default(),
                defaults: CompiledDefaults {
                    roles_for_unknown_user: HashSet::new(),
                    deny_if_role_unknown: true,
                },
                allowed_ssh_networks: HashMap::new(),
            },
            warnings: CompileWarnings::default(),
        }
    }

    #[tokio::test]
    async fn registered_ssh_with_tty() {
        assert_eq!(
            validate_login_context(
                &identity(),
                &state(ssh_session()),
                &bundle(SystemType::Server)
            ),
            Ok(Some(1))
        );
    }

    #[tokio::test]
    async fn ssh_without_tty() {
        let mut peer = identity();
        peer.tty_nr = 0;
        peer.session_tty.clear();
        for kind in [SystemType::Server, SystemType::Workstation] {
            assert_eq!(
                validate_login_context(&peer, &state(ssh_session()), &bundle(kind)),
                Err(ManagementLoginError::LoginContextRejected)
            );
        }
    }

    #[tokio::test]
    async fn registered_console() {
        let mut peer = identity();
        peer.tty_nr = 1027;
        peer.session_tty = "tty3".into();
        let mut session = ssh_session();
        session.pam_service = "login".into();
        session.source_ip = None;
        session.session_tty = "tty3".into();
        assert_eq!(
            validate_login_context(&peer, &state(session), &bundle(SystemType::Server)),
            Ok(Some(1))
        );
    }

    #[tokio::test]
    async fn unregistered_session() {
        let mut peer = identity();
        peer.audit_session_id = SID + 1;
        assert_eq!(
            validate_login_context(&peer, &state(ssh_session()), &bundle(SystemType::Server)),
            Err(ManagementLoginError::SessionNotRegistered)
        );
    }

    #[tokio::test]
    async fn peer_uid_mismatch() {
        let mut peer = identity();
        for uid in [0, UID + 1] {
            peer.uid = uid;
            assert_eq!(
                validate_login_context(&peer, &state(ssh_session()), &bundle(SystemType::Server)),
                Err(ManagementLoginError::LoginUidMismatch)
            );
        }
    }

    #[tokio::test]
    async fn registered_uid_mismatch() {
        let mut session = ssh_session();
        session.uid = UID + 1;
        assert_eq!(
            validate_login_context(&identity(), &state(session), &bundle(SystemType::Server)),
            Err(ManagementLoginError::SessionNotRegistered)
        );
    }

    #[tokio::test]
    async fn unset_audit_identity() {
        let mut peer = identity();
        let mut st = state(ssh_session());
        let b = bundle(SystemType::Server);
        peer.audit_session_id = u32::MAX;
        st.slow
            .active_login_sessions
            .insert(u32::MAX, ssh_session());
        assert_eq!(
            validate_login_context(&peer, &st, &b),
            Err(ManagementLoginError::SessionNotRegistered)
        );
        peer.audit_session_id = SID;
        peer.loginuid = u32::MAX;
        assert_eq!(
            validate_login_context(&peer, &st, &b),
            Err(ManagementLoginError::LoginUidMismatch)
        );
        peer.uid = u32::MAX;
        let mut session = ssh_session();
        session.uid = u32::MAX;
        st.slow.active_login_sessions.insert(SID, session);
        assert_eq!(
            validate_login_context(&peer, &st, &b),
            Err(ManagementLoginError::SessionNotRegistered)
        );
    }

    #[tokio::test]
    async fn allowed_ssh_cidr() {
        let mut b = bundle(SystemType::Server);
        b.roles
            .allowed_ssh_networks
            .insert(UID, vec!["192.0.2.0/24".parse().unwrap()]);
        assert_eq!(
            validate_login_context(&identity(), &state(ssh_session()), &b),
            Ok(Some(1))
        );
    }

    #[tokio::test]
    async fn rejected_ssh_cidr() {
        let mut b = bundle(SystemType::Server);
        b.roles
            .allowed_ssh_networks
            .insert(UID, vec!["198.51.100.0/24".parse().unwrap()]);
        assert_eq!(
            validate_login_context(&identity(), &state(ssh_session()), &b),
            Err(ManagementLoginError::LoginContextRejected)
        );
        b.roles.allowed_ssh_networks.insert(UID, vec![]);
        assert_eq!(
            validate_login_context(&identity(), &state(ssh_session()), &b),
            Err(ManagementLoginError::LoginContextRejected)
        );
    }

    #[tokio::test]
    async fn invalid_ssh_source() {
        for source in [None, Some("invalid-ip".into())] {
            let mut session = ssh_session();
            session.source_ip = source;
            assert_eq!(
                validate_login_context(&identity(), &state(session), &bundle(SystemType::Server)),
                Err(ManagementLoginError::LoginContextRejected)
            );
        }
    }

    fn gui() -> (PeerIdentity, AppState) {
        let mut peer = identity();
        peer.tty_nr = 0;
        peer.session_tty.clear();
        let mut session = ssh_session();
        session.pam_service = "lightdm".into();
        session.session_kind = LoginSessionKind::Gui;
        session.source_ip = None;
        session.session_tty = ":0".into();
        (peer, state(session))
    }

    #[tokio::test]
    async fn server_rejects_gui_without_tty() {
        let (peer, st) = gui();
        assert_eq!(
            validate_login_context(&peer, &st, &bundle(SystemType::Server)),
            Err(ManagementLoginError::LoginContextRejected)
        );
    }

    #[tokio::test]
    async fn workstation_accepts_registered_gui_without_tty() {
        let (peer, st) = gui();
        assert_eq!(
            validate_login_context(&peer, &st, &bundle(SystemType::Workstation)),
            Ok(None)
        );
    }

    #[tokio::test]
    async fn logout_revokes_session() {
        let peer = identity();
        let mut st = state(ssh_session());
        let b = bundle(SystemType::Server);
        assert_eq!(validate_login_context(&peer, &st, &b), Ok(Some(1)));
        st.slow.active_login_sessions.remove(&SID);
        assert_eq!(
            validate_login_context(&peer, &st, &b),
            Err(ManagementLoginError::SessionNotRegistered)
        );
    }

    const REVALIDATION_EPOCH: u32 = 7;

    fn context() -> ManagementLoginContext {
        ManagementLoginContext {
            identity: identity(),
            epoch: REVALIDATION_EPOCH,
            session_generation: Some(1),
        }
    }

    #[tokio::test]
    async fn revalidation_unchanged_identity() {
        assert_eq!(
            revalidate_context(
                &context(),
                &state(ssh_session()),
                &bundle(SystemType::Server),
                REVALIDATION_EPOCH,
                || Ok(identity()),
                || REVALIDATION_EPOCH
            ),
            Ok(())
        );
    }

    #[tokio::test]
    async fn revalidation_identity_unavailable() {
        assert_eq!(
            revalidate_context(
                &context(),
                &state(ssh_session()),
                &bundle(SystemType::Server),
                REVALIDATION_EPOCH,
                || Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "peer exited"
                )),
                || REVALIDATION_EPOCH
            ),
            Err(ManagementLoginError::PeerIdentityUnavailable)
        );
    }

    #[tokio::test]
    async fn revalidation_tty_changed() {
        let mut changed = identity();
        changed.tty_nr = 0;
        changed.session_tty.clear();
        assert_eq!(
            revalidate_context(
                &context(),
                &state(ssh_session()),
                &bundle(SystemType::Server),
                REVALIDATION_EPOCH,
                || Ok(changed),
                || REVALIDATION_EPOCH
            ),
            Err(ManagementLoginError::PeerIdentityChanged)
        );
    }

    #[tokio::test]
    async fn revalidation_session_revoked() {
        let mut st = state(ssh_session());
        st.slow.active_login_sessions.remove(&SID);
        assert_eq!(
            revalidate_context(
                &context(),
                &st,
                &bundle(SystemType::Server),
                REVALIDATION_EPOCH,
                || Ok(identity()),
                || REVALIDATION_EPOCH
            ),
            Err(ManagementLoginError::SessionNotRegistered)
        );
    }

    #[tokio::test]
    async fn revalidation_epoch_changed_before_read() {
        assert_eq!(
            revalidate_context(
                &context(),
                &state(ssh_session()),
                &bundle(SystemType::Server),
                REVALIDATION_EPOCH + 1,
                || panic!("must reject before reading peer"),
                || panic!("must reject early")
            ),
            Err(ManagementLoginError::EpochChanged)
        );
    }

    #[tokio::test]
    async fn revalidation_epoch_changed_during_read() {
        assert_eq!(
            revalidate_context(
                &context(),
                &state(ssh_session()),
                &bundle(SystemType::Server),
                REVALIDATION_EPOCH,
                || Ok(identity()),
                || REVALIDATION_EPOCH + 1
            ),
            Err(ManagementLoginError::EpochChanged)
        );
    }

    // Real peer test: requires a PAM login with audit identity, a controlling
    // terminal, SO_PEERPIDFD, and Python 3. The child is not a privileged process.
    #[tokio::test]
    #[ignore = "requires interactive PAM login, Linux SO_PEERPIDFD and python3"]
    async fn revalidation_live_peer_lifecycle() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::process::{Child, Command};
        use std::time::{Duration, Instant};

        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut child = ChildGuard(
            Command::new("python3")
                .arg("-c")
                .arg(
                    r#"import os, socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(15)
    s.connect(sys.argv[1])
    s.sendall(b'R')
    assert s.recv(1) == b'D'
    os.setsid()
    s.sendall(b'D')
    assert s.recv(1) == b'Q'
"#,
                )
                .arg(&path)
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "child connect timeout");
                    assert!(child.0.try_wait().unwrap().is_none(), "child exited early");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut ack = [0];
        stream.read_exact(&mut ack).unwrap();
        assert_eq!(ack, *b"R");
        let peer = PeerProcess::from_socket(&stream).unwrap();
        let initial = peer.read_identity().unwrap();
        assert_eq!(initial.pid, child.0.id() as i32);
        assert_eq!(initial.uid, initial.loginuid);
        assert_ne!(initial.tty_nr, 0, "run from an interactive login");
        assert!(!initial.session_tty.is_empty());
        let mut session = ssh_session();
        session.uid = initial.uid;
        session.session_tty = initial.session_tty.clone();
        let mut st = state(session.clone());
        st.slow
            .session_watches
            .remove_if_matches(SID, session.uid, 1)
            .unwrap();
        let session_generation = Some(add_watch(&mut st, initial.audit_session_id, session.uid));
        st.slow.active_login_sessions.clear();
        st.slow
            .active_login_sessions
            .insert(initial.audit_session_id, session);
        let b = bundle(SystemType::Server);
        let ctx = ManagementLoginContext {
            identity: initial,
            epoch: REVALIDATION_EPOCH,
            session_generation,
        };
        let revalidate = || {
            revalidate_context(
                &ctx,
                &st,
                &b,
                REVALIDATION_EPOCH,
                || peer.read_identity(),
                || REVALIDATION_EPOCH,
            )
        };
        assert_eq!(revalidate(), Ok(()));
        stream.write_all(b"D").unwrap();
        stream.read_exact(&mut ack).unwrap();
        assert_eq!(ack, *b"D");
        let detached = peer.read_identity().unwrap();
        assert_eq!(detached.tty_nr, 0);
        assert!(detached.session_tty.is_empty());
        assert_eq!(revalidate(), Err(ManagementLoginError::PeerIdentityChanged));
        stream.write_all(b"Q").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline, "child exit timeout");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            revalidate(),
            Err(ManagementLoginError::PeerIdentityUnavailable)
        );
    }

    #[tokio::test]
    async fn c5c_missing_mismatched_and_unpublished_watch_rejected() {
        let mut st = state(ssh_session());
        let b = bundle(SystemType::Server);
        assert_eq!(validate_login_context(&identity(), &st, &b), Ok(Some(1)));
        st.slow
            .session_watches
            .remove_if_matches(SID, UID, 1)
            .unwrap();
        assert_eq!(
            validate_login_context(&identity(), &st, &b),
            Err(ManagementLoginError::SessionNotRegistered)
        );
        let wrong = add_watch(&mut st, SID, UID + 1);
        assert!(st.check_registered_session(Some(SID), Some(UID)).is_none());
        st.slow
            .session_watches
            .remove_if_matches(SID, UID + 1, wrong)
            .unwrap();
        add_watch(&mut st, SID, UID);
        st.slow.active_login_sessions.remove(&SID);
        assert!(st.check_registered_session(Some(SID), Some(UID)).is_none());
    }

    #[tokio::test]
    async fn c5c_replacement_generation_rejected() {
        let mut st = state(ssh_session());
        let b = bundle(SystemType::Server);
        let ctx = context();
        let revalidate = |st: &AppState| {
            revalidate_context(
                &ctx,
                st,
                &b,
                REVALIDATION_EPOCH,
                || Ok(identity()),
                || REVALIDATION_EPOCH,
            )
        };
        assert_eq!(revalidate(&st), Ok(()));
        st.slow
            .session_watches
            .remove_if_matches(SID, UID, 1)
            .unwrap();
        assert_eq!(add_watch(&mut st, SID, UID), 2);
        assert_eq!(validate_login_context(&identity(), &st, &b), Ok(Some(2)));
        assert_eq!(
            revalidate(&st),
            Err(ManagementLoginError::SessionGenerationChanged)
        );
    }

    #[tokio::test]
    async fn c5c_unknown_service_rejected() {
        let mut session = ssh_session();
        session.pam_service = "unknown".into();
        let st = state(session);
        assert!(st.check_registered_session(Some(SID), Some(UID)).is_none());
    }

    #[tokio::test]
    #[ignore = "requires root, valid audit login, Linux SO_PEERPIDFD and python3; run alone"]
    async fn pam_live_c5c_dead_watch_rejected_before_removal() {
        use crate::peer_identity::pam_test_support::TestPeer;
        let (mut child, stream, peer) = TestPeer::connect();
        let actual = peer.read_pam_identity().unwrap();
        let mut st = state(ssh_session());
        st.slow
            .session_watches
            .remove_if_matches(SID, UID, 1)
            .unwrap();
        let generation = st
            .slow
            .session_watches
            .insert(
                SID,
                UID,
                actual.pid,
                std::sync::Arc::new(peer.lifetime_handle().unwrap()),
            )
            .unwrap();
        let other_sid = SID + 1;
        st.slow
            .active_login_sessions
            .insert(other_sid, ssh_session());
        add_watch(&mut st, other_sid, UID);
        let b = bundle(SystemType::Server);
        let ctx = ManagementLoginContext {
            session_generation: Some(generation),
            ..context()
        };
        let revalidate = |st: &AppState| {
            revalidate_context(
                &ctx,
                st,
                &b,
                REVALIDATION_EPOCH,
                || Ok(identity()),
                || REVALIDATION_EPOCH,
            )
        };
        assert_eq!(revalidate(&st), Ok(()));
        drop(stream);
        child.finish();
        // No watcher task runs in this test: both entries deliberately remain.
        assert!(st.slow.active_login_sessions.contains_key(&SID));
        assert!(st.slow.session_watches.get(SID).is_some());
        assert!(st.check_registered_session(Some(SID), Some(UID)).is_none());
        assert_eq!(
            validate_login_context(&identity(), &st, &b),
            Err(ManagementLoginError::SessionNotRegistered)
        );
        assert_eq!(
            revalidate(&st),
            Err(ManagementLoginError::SessionNotRegistered)
        );
        assert!(st
            .check_registered_session(Some(other_sid), Some(UID))
            .is_some());
    }
}

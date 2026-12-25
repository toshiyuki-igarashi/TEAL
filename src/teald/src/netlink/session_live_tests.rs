// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5c5: opt-in, exclusive, real-kernel AUDIT transport regression.
//! No policy edit, MODE_SWITCH, authorization response or ticket issuance.
//! This fixture discards audit messages after observing handoff; it is NOT
//! a replacement daemon and must never be run on a production system.

use super::*;
use super::session::{SessionPhase, SessionProgress};
use crate::bundle::{load_bundle_from_dir, DEFAULT_TEAL_DIR};
use std::process::{Command, Stdio};

const PROBE_PATH: &str = "/opt/teal-test/b054-normal.txt";
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(15);
const STEP_TIMEOUT: Duration = Duration::from_secs(5);

fn lab_preconditions() -> Result<()> {
    anyhow::ensure!(matches!(std::env::var("TEAL_C5C5C5_LAB").as_deref(), Ok("1")),
        "operator must explicitly confirm isolated AUDIT maintenance VM");
    anyhow::ensure!(unsafe { libc::geteuid() } == 0, "root required");
    let service = Command::new("systemctl")
        .args(["show", "--property=ActiveState", "--value", "teald.service"])
        .output()?;
    let state = std::str::from_utf8(&service.stdout)?.trim();
    anyhow::ensure!(service.status.success() && matches!(state, "inactive" | "failed"),
        "teald.service must be inactive or failed: {state}");
    let daemon = Command::new("pgrep").args(["-x", "teald"]).output()?;
    anyhow::ensure!(daemon.status.code() == Some(1), "teald process check failed or daemon still running");
    anyhow::ensure!(std::fs::metadata(PROBE_PATH)?.is_file(), "test fixture must exist");
    Ok(())
}

async fn read_probe() -> Result<u32> {
    let mut child = tokio::process::Command::new("/usr/bin/cat")
        .arg(PROBE_PATH)
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().context("missing probe PID")?;
    let status = tokio::time::timeout(STEP_TIMEOUT, child.wait()).await??;
    anyhow::ensure!(status.success(), "AUDIT read failed: {status}");
    Ok(pid)
}

async fn poll_until(
    session: &mut ManagedNetlinkSession,
    predicate: impl Fn(SessionProgress) -> bool,
) -> Result<SessionProgress> {
    let deadline = Instant::now() + SHUTDOWN_BUDGET;
    loop {
        let progress = session.poll();
        anyhow::ensure!(!progress.deadline_exceeded && !progress.unexpected_exit,
            "incomplete shutdown: {progress:?}");
        if predicate(progress) {
            return Ok(progress);
        }
        anyhow::ensure!(Instant::now() < deadline, "poll timed out: {progress:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn cycle(manifest: &GuardManifest, expected_last: Option<u32>) -> Result<u32> {
    let (writer, mut decision, mut audit, mut info, mut session) = init_socket_tracked().await?;
    ensure_ready_supported()?;
    anyhow::ensure!(kernel_runtime_mode()? == 0, "REGISTER did not preserve AUDIT");

    // Drain all three actual receivers throughout the fixture. Only the test
    // path is forwarded to a bounded observation queue. No audit file is
    // written and no request is authorized by this fixture.
    let decision_task = tokio::spawn(async move {
        let mut count = 0u64;
        while decision.recv().await.is_some() {
            count += 1;
        }
        count
    });
    let (probe_tx, mut probes) = mpsc::channel::<Box<TealReq>>(64);
    let audit_task = tokio::spawn(async move {
        let mut reqs = 0u64;
        while let Some(message) = audit.recv().await {
            let TealNetlinkMessage::Req(req) = message else {
                panic!("INFO routed into AUDIT REQ lane");
            };
            reqs += 1;
            if req.target == PROBE_PATH && req.action == "READ" {
                probe_tx.try_send(req).expect("probe observation queue overflow");
            }
        }
        reqs
    });
    let info_task = tokio::spawn(async move {
        let mut infos = 0u64;
        while let Some(message) = info.recv().await {
            assert!(matches!(message, TealNetlinkMessage::Info(_)));
            infos += 1;
        }
        infos
    });

    // The previous real daemon must already have committed this exact
    // Guard. Refuse an empty, stale or changed manifest rather than
    // modifying policy for the sake of the test.
    let before = writer.guard_status().await?;
    let epoch = kernel_next_epoch();
    anyhow::ensure!(
        before.current_epoch == 0 && !before.daemon_ready
            && before.runtime_mode == Some(0)
            && before.guard_state == 1 && before.guard_epoch == before.last_epoch
            && before.active_sha256 == Some(manifest.sha256) && !before.staged
            && before.last_epoch.checked_add(1) == Some(epoch)
            && expected_last.is_none_or(|last| last == before.last_epoch),
        "unexpected REGISTER recovery state: next={epoch}, status={before:?}"
    );
    println!("C5c5c5 REGISTER_RECOVERING last={} next={epoch} mode=AUDIT", before.last_epoch);
    writer.sync_guard_manifest(manifest, before.last_epoch, epoch).await?;
    let ready = writer.daemon_ready_verified(epoch, manifest.sha256, 0).await?;
    anyhow::ensure!(ready.daemon_ready && ready.matches_generation(epoch, 0, manifest.sha256),
        "READY state mismatch: {ready:?}");
    println!("C5c5c5 READY epoch={epoch} digest={:x?}", manifest.sha256);

    let pid = read_probe().await?;
    let req = tokio::time::timeout(STEP_TIMEOUT, async {
        while let Some(req) = probes.recv().await {
            if req.pid == pid {
                return Ok(req);
            }
        }
        anyhow::bail!("audit observation channel closed")
    }).await??;
    anyhow::ensure!(req.request_epoch == Some(epoch) && req.flags & 1 != 0,
        "actual AUDIT REQ has wrong epoch or mode: {req:?}");
    println!("C5c5c5 AUDIT_REQ epoch={epoch} pid={pid}");

    let deadline = Instant::now() + SHUTDOWN_BUDGET;
    session.begin_shutdown(deadline)?;
    let drained = poll_until(&mut session, |p| p.rx.requests.is_drained()).await?;
    anyhow::ensure!(drained.phase == SessionPhase::DrainingProducers
        && drained.rx.requests.is_clean() && !drained.rx.info.closed
        && !drained.tx.work.closed, "REQ boundary mismatch: {drained:?}");
    anyhow::ensure!(session.release().is_err(), "released sockets before workers joined");
    let live = writer.guard_status().await?;
    anyhow::ensure!(live.daemon_ready && live.matches_generation(epoch, 0, manifest.sha256),
        "TX not usable during REQ drain");
    // This read is intentionally after the local boundary. The test
    // requires observation of a discarded REQ, not kernel quiescence.
    read_probe().await?;
    let boundary = poll_until(&mut session, |p| {
        p.rx.requests_after_boundary > drained.rx.requests_after_boundary
    }).await?;
    anyhow::ensure!(boundary.rx.requests.admitted == drained.rx.requests.admitted,
        "REQ admitted after closure");
    println!("C5c5c5 REQ_DRAINED epoch={epoch} admitted={} after_boundary={}",
        boundary.rx.requests.admitted, boundary.rx.requests_after_boundary);

    // EOF of both REQ lanes must be independent of INFO and TX closure.
    let decision_count = tokio::time::timeout(STEP_TIMEOUT, decision_task).await??;
    let reqs = tokio::time::timeout(STEP_TIMEOUT, audit_task).await??;
    anyhow::ensure!(decision_count == 0 && reqs == boundary.rx.requests.completed
        && !info_task.is_finished(), "independent REQ drain mismatch");
    println!("C5c5d2 REQ_LANES_JOINED epoch={epoch} req={reqs} INFO remains open");

    // Model a previously admitted reservation, whose actual dispatch
    // is delayed until after the logical TX admission gate has closed.
    // The ACK receiver may wake before the dispatcher updates its
    // completion counters. Establish idle before the held reservation.
    let idle = poll_until(&mut session, |p| p.tx.work.in_flight() == 0).await?;
    let confirmed_before = idle.tx.confirmed;
    let held = writer.tx.reserve().await?;
    session.close_tx_after_producers_drained()?;
    let closing = session.progress();
    anyhow::ensure!(closing.phase == SessionPhase::DrainingTx
        && closing.tx.work.closed && closing.tx.work.in_flight() == 1
        && !closing.rx.info.closed, "TX reservation/INFO lifetime mismatch: {closing:?}");
    anyhow::ensure!(writer.guard_status().await.is_err(), "new TX work admitted after close");
    let (ack, reply) = oneshot::channel();
    held.send(NetlinkSendRequest::GuardStatus(ack))?;
    let status = tokio::time::timeout(STEP_TIMEOUT, reply).await???;
    anyhow::ensure!(status.daemon_ready && status.matches_generation(epoch, 0, manifest.sha256),
        "previously admitted real TX query did not complete correctly");

    let joined = poll_until(&mut session, |p| p.phase == SessionPhase::ReadyToRelease).await?;
    anyhow::ensure!(joined.tx_joined_ok == Some(true) && joined.rx_joined_ok == Some(true)
        && joined.tx.confirmed == confirmed_before + 1
        && joined.rx.is_clean() && joined.tx.is_clean(),
        "transport did not drain cleanly: {joined:?}");
    println!("C5c5c5 TX_INFO_JOINED epoch={epoch} {joined:?}");

    // Test-only read-only query on the still-owned TX socket. The
    // kernel invalidates the registration if either socket is released;
    // successful READY status proves both survived the worker joins.
    let retained = session.test_guard_status_after_join(writer.family_id)?;
    anyhow::ensure!(retained.daemon_ready
        && retained.matches_generation(epoch, 0, manifest.sha256),
        "kernel registration lost before explicit release: {retained:?}");
    println!("C5c5c5 SOCKETS_RETAINED epoch={epoch}");

    let report = session.release()?;
    anyhow::ensure!(report.is_clean(), "unclean transport release: {report:?}");
    anyhow::ensure!(session.release().is_err(), "duplicate release succeeded");
    drop(writer);
    let infos = tokio::time::timeout(STEP_TIMEOUT, info_task).await??;
    anyhow::ensure!(decision_count == 0 && reqs == report.rx.requests.completed
        && infos == report.rx.info.completed,
        "receiver count mismatch: decision={decision_count}, req={reqs}, info={infos}, report={report:?}");
    println!("C5c5c5 RELEASED epoch={epoch} clean=true req={reqs} info={infos}");
    Ok(epoch)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "exclusive isolated AUDIT VM; root; run this exact test only"]
async fn c5c5c5_live_registered_session_shutdown() -> Result<()> {
    lab_preconditions()?;
    let bundle = load_bundle_from_dir(DEFAULT_TEAL_DIR)?;
    let manifest = compile_guard_manifest(&bundle)?;
    let first = cycle(&manifest, None).await?;
    let second = cycle(&manifest, Some(first)).await?;
    anyhow::ensure!(first.checked_add(1) == Some(second), "re-registration epoch mismatch");
    println!("C5c5c5 PASS first_epoch={first} second_epoch={second}; restart normal teald");
    Ok(())
}

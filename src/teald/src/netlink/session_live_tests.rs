// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

//! C5c5c5/C5c5d4: opt-in, exclusive, real-kernel AUDIT transport regression.
//! No policy edit, MODE_SWITCH, authorization response or ticket issuance.
//! Selected REQs use test-only AuditOnly observations and in-memory Evidence;
//! other REQs are deliberately skipped. Not a replacement daemon.

use super::*;
use super::session::{SessionPhase, SessionProgress};
use crate::bundle::{load_bundle_from_dir, DEFAULT_TEAL_DIR};
use std::process::{Command, Stdio};
use crate::evidence::{schema::{AuditLogEntry, LogType}, EvidenceManager};
use crate::types::TicketAuditStore;
use crate::worker::audit::{AuditOutcome, AuditWorkerLifecycle};
use crate::worker::audit::shutdown_test_support as fixture;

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
    deadline: Instant,
    predicate: impl Fn(SessionProgress) -> bool,
) -> Result<SessionProgress> {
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

async fn cycle(
    manifest: &GuardManifest, expected_last: Option<u32>, check_info: bool,
) -> Result<(u32, Option<info_status::KernelInfoStatus>)> {
    let (writer, mut decision, audit, info, mut session) = init_socket_tracked().await?;
    ensure_ready_supported()?;
    anyhow::ensure!(kernel_runtime_mode()? == 0, "REGISTER did not preserve AUDIT");

    // Actual RX split receivers feed the same Audit lane driver as runtime.
    // Only the probe path becomes a test-only AuditOnly record. Other REQs
    // are fixture skips, not real daemon DRAIN suppression or policy decisions.
    let decision_task = tokio::spawn(async move {
        let mut count = 0u64;
        while decision.recv().await.is_some() {
            count += 1;
        }
        count
    });
    let (manager, mut evidence_rx) = EvidenceManager::isolated_test_manager(64);
    let manager = Arc::new(manager);
    let r = manager.clone();
    let i = manager.clone();
    let store = Arc::new(TicketAuditStore::new());
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let lifecycle = AuditWorkerLifecycle::new();
    let monitor = lifecycle.monitor();
    let audit_task = tokio::spawn(lifecycle.run_with_handlers(audit, info, internal_rx,
        move |msg| {
            let r = r.clone();
            async move {
                let TealNetlinkMessage::Req(req) = msg else { return AuditOutcome::UnexpectedMessage };
                if req.target != PROBE_PATH || req.action != "READ" {
                    return AuditOutcome::DrainSkipped; // fixture-only skip
                }
                if req.flags & 1 == 0 {
                    return AuditOutcome::UnexpectedMessage;
                }
                fixture::observe_req(*req, &r).await
            }
        },
        move |msg, correlation| {
            let (i, store) = (i.clone(), store.clone());
            async move { fixture::observe_info(msg, &store, &i, correlation).await }
        },
        move |event| {
            let manager = manager.clone();
            async move { fixture::observe_internal(event, &manager).await }
        },
    ));
    let (probe_tx, mut probes) = mpsc::channel::<AuditLogEntry>(64);
    let evidence_task = tokio::spawn(async move {
        let mut reqs = 0u64;
        let mut infos = 0u64;
        while let Some(record) = evidence_rx.recv().await {
            match &record.log_type {
                LogType::AccessAllowed => {
                    reqs += 1;
                    assert_eq!(record.syscall_context.object.path, PROBE_PATH);
                    probe_tx.try_send(record).expect("probe evidence observation overflow");
                }
                LogType::TicketConsumed | LogType::TicketExpired => infos += 1,
                _ => panic!("unexpected fixture evidence type"),
            }
        }
        (reqs, infos)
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
    let initial_info = if check_info {
        let status = writer.info_status().await?;
        anyhow::ensure!(!status.daemon_ready && status.epoch == 0
            && status.rx_portid == get_rx_portid(), "INFO_STATUS RECOVERING mismatch: {status:?}");
        println!("C5e4a INFO_STATUS RECOVERING {status:?}");
        Some(status)
    } else { None };
    println!("C5c5c5 REGISTER_RECOVERING last={} next={epoch} mode=AUDIT", before.last_epoch);
    writer.sync_guard_manifest(manifest, before.last_epoch, epoch).await?;
    let ready = writer.daemon_ready_verified(epoch, manifest.sha256, 0).await?;
    anyhow::ensure!(ready.daemon_ready && ready.matches_generation(epoch, 0, manifest.sha256),
        "READY state mismatch: {ready:?}");
    println!("C5c5c5 READY epoch={epoch} digest={:x?}", manifest.sha256);

    let ready_info = if let Some(initial) = initial_info {
        let status = writer.info_status().await?;
        anyhow::ensure!(status.daemon_ready && status.epoch == epoch
            && status.generation == initial.generation && status.rx_portid == initial.rx_portid
            && status.begin_ns >= initial.end_ns,
            "INFO_STATUS READY mismatch: initial={initial:?}, ready={status:?}");
        println!("C5e4a INFO_STATUS READY {status:?}");
        Some(status)
    } else { None };

    let pid = read_probe().await?;
    let req = tokio::time::timeout(STEP_TIMEOUT, async {
        while let Some(req) = probes.recv().await {
            if req.syscall_context.pid == pid {
                return Ok(req);
            }
        }
        anyhow::bail!("audit observation channel closed")
    }).await??;
    anyhow::ensure!(req.epoch == epoch && req.transaction_id.is_some()
        && req.syscall_context.action == "READ",
        "actual AUDIT REQ evidence mismatch: {req:?}");
    let evidence = serde_json::to_value(&req)?;
    anyhow::ensure!(evidence["policy_eval"].get("issued_ticket").is_none(),
        "fixture unexpectedly created a cache record");
    println!("C5c5d4 AUDIT_EVIDENCE_QUEUED epoch={epoch} pid={pid} trans_id={:?}", req.transaction_id);

    let deadline = Instant::now() + SHUTDOWN_BUDGET;
    session.begin_shutdown(deadline)?;
    let drained = poll_until(&mut session, deadline, |p| p.rx.requests.is_drained()).await?;
    anyhow::ensure!(drained.phase == SessionPhase::DrainingProducers
        && drained.rx.requests.is_clean() && !drained.rx.info.closed
        && !drained.tx.work.closed, "REQ boundary mismatch: {drained:?}");
    anyhow::ensure!(session.release().is_err(), "released sockets before workers joined");
    let live = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),
        writer.guard_status()).await??;
    anyhow::ensure!(live.daemon_ready && live.matches_generation(epoch, 0, manifest.sha256),
        "TX not usable during REQ drain");
    let final_info = if let Some(initial) = ready_info {
        let status = writer.info_status().await?;
        anyhow::ensure!(status.daemon_ready && status.epoch == epoch
            && status.generation == initial.generation && status.rx_portid == initial.rx_portid
            && status.begin_ns >= initial.end_ns,
            "INFO_STATUS late query mismatch: initial={initial:?}, later={status:?}");
        println!("C5e4a INFO_STATUS REQ_DRAIN {status:?}");
        Some(status)
    } else { None };
    // This read is intentionally after the local boundary. The test
    // requires observation of a discarded REQ, not kernel quiescence.
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), read_probe()).await??;
    let boundary = poll_until(&mut session, deadline, |p| {
        p.rx.requests_after_boundary > drained.rx.requests_after_boundary
    }).await?;
    anyhow::ensure!(boundary.rx.requests.admitted == drained.rx.requests.admitted,
        "REQ admitted after closure");
    println!("C5c5c5 REQ_DRAINED epoch={epoch} admitted={} after_boundary={}",
        boundary.rx.requests.admitted, boundary.rx.requests_after_boundary);

    // EOF of both REQ lanes must be independent of INFO and TX closure.
    let decision_count = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),
        decision_task).await??;
    // TX cannot close merely because the RX handoffs are terminal.
    // Wait for the actual Audit REQ handlers and their Evidence admissions.
    poll_until(&mut session, deadline, |_| monitor.snapshot().request_producer_drained()).await?;
    let req_progress = monitor.snapshot();
    let reqs = req_progress.requests.work.admitted;
    anyhow::ensure!(decision_count == 0 && reqs == boundary.rx.requests.completed
        && req_progress.requests.handlers_finished_without_known_failure()
        && req_progress.requests.outcomes.evidence_queued > 0
        && !req_progress.info.work.closed && !req_progress.internal.work.closed
        && !audit_task.is_finished(), "independent Audit REQ drain mismatch: {req_progress:?}");
    println!("C5c5d4 AUDIT_REQ_DRAINED epoch={epoch} req={reqs} INFO/Internal open");

    // Model a previously admitted reservation, whose actual dispatch
    // is delayed until after the logical TX admission gate has closed.
    // The ACK receiver may wake before the dispatcher updates its
    // completion counters. Establish idle before the held reservation.
    let idle = poll_until(&mut session, deadline, |p| p.tx.work.in_flight() == 0).await?;
    let confirmed_before = idle.tx.confirmed;
    let held = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),
        writer.tx.reserve()).await??;
    session.close_tx_after_producers_drained()?;
    let closing = session.progress();
    anyhow::ensure!(closing.phase == SessionPhase::DrainingTx
        && closing.tx.work.closed && closing.tx.work.in_flight() == 1
        && !closing.rx.info.closed, "TX reservation/INFO lifetime mismatch: {closing:?}");
    anyhow::ensure!(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),
        writer.guard_status()).await?.is_err(), "new TX work admitted after close");
    let (ack, reply) = oneshot::channel();
    held.send(NetlinkSendRequest::GuardStatus(ack))?;
    let status = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), reply).await???;
    anyhow::ensure!(status.daemon_ready && status.matches_generation(epoch, 0, manifest.sha256),
        "previously admitted real TX query did not complete correctly");

    let joined = poll_until(&mut session, deadline, |p| p.phase == SessionPhase::ReadyToRelease).await?;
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
    // Internal EOF is independent of socket release. All fixture Evidence
    // senders are owned by the audit task; its join closes the memory queue.
    anyhow::ensure!(!audit_task.is_finished(), "internal input closed prematurely");
    drop(internal_tx);
    let audited = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), audit_task).await??;
    let (req_evidence, info_evidence) = tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline), evidence_task).await??;
    anyhow::ensure!(Instant::now() < deadline, "shutdown fixture exceeded shared deadline");
    let infos = audited.info.work.admitted;
    anyhow::ensure!(audited.all_drained()
        && audited.requests.handlers_finished_without_known_failure()
        && audited.info.handlers_finished_without_known_failure()
        && audited.internal.handlers_finished_without_known_failure()
        && audited.internal.work.admitted == 0
        && reqs == report.rx.requests.completed && infos == report.rx.info.completed
        && req_evidence == audited.requests.outcomes.evidence_queued
        && req_evidence + audited.requests.outcomes.drain_skipped == reqs
        && info_evidence == infos && info_evidence == audited.info.outcomes.evidence_queued,
        "audit drain mismatch: transport={report:?}, audit={audited:?}, req_evidence={req_evidence}, info_evidence={info_evidence}");
    println!("C5c5c5 RELEASED epoch={epoch} clean=true req={reqs} info={infos}");
    println!("C5c5d4 AUDIT_JOINED epoch={epoch} req_evidence={req_evidence} info_evidence={info_evidence} fixture_skipped={} clean=true",
        audited.requests.outcomes.drain_skipped);
    Ok((epoch, final_info))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "exclusive isolated AUDIT VM; root; run this exact test only"]
async fn c5c5c5_live_registered_session_shutdown() -> Result<()> {
    lab_preconditions()?;
    let bundle = load_bundle_from_dir(DEFAULT_TEAL_DIR)?;
    let manifest = compile_guard_manifest(&bundle)?;
    let (first, _) = cycle(&manifest, None, false).await?;
    let (second, _) = cycle(&manifest, Some(first), false).await?;
    anyhow::ensure!(first.checked_add(1) == Some(second), "re-registration epoch mismatch");
    println!("C5c5d4 PASS first_epoch={first} second_epoch={second}; restart normal teald");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "exclusive isolated AUDIT VM; root; requires C5e2 kernel"]
async fn c5e4a_live_kernel_info_status() -> Result<()> {
    lab_preconditions()?;
    let bundle = load_bundle_from_dir(DEFAULT_TEAL_DIR)?;
    let manifest = compile_guard_manifest(&bundle)?;
    let (first_epoch, first) = cycle(&manifest, None, true).await?;
    let (second_epoch, second) = cycle(&manifest, Some(first_epoch), true).await?;
    let first = first.context("missing first INFO_STATUS")?;
    let second = second.context("missing second INFO_STATUS")?;
    anyhow::ensure!(first_epoch.checked_add(1) == Some(second_epoch)
        && second.generation > first.generation && second.begin_ns >= first.end_ns,
        "INFO_STATUS registration lifetime mismatch: {first:?} -> {second:?}");
    // These are kernel boot-lifetime counters, not registration counters.
    for (a, b) in [(first.ticket_consumed, second.ticket_consumed),
        (first.ticket_expired, second.ticket_expired), (first.epoch_mismatch, second.epoch_mismatch)] {
        anyhow::ensure!(b.eligible >= a.eligible && b.sent_ok >= a.sent_ok
            && b.context_alloc_failed >= a.context_alloc_failed && b.no_receiver >= a.no_receiver
            && b.skb_alloc_failed >= a.skb_alloc_failed && b.encode_failed >= a.encode_failed
            && b.unicast_failed >= a.unicast_failed, "kernel INFO counters regressed: {a:?} -> {b:?}");
    }
    println!("C5e4a PASS INFO_STATUS across consecutive registrations; restart normal teald");
    Ok(())
}

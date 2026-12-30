# TEAL Operational Guide (PoC Edition)

## 1. Introduction & Objectives

TEAL (Trusted Execution & Authorization Layer) demonstrates post-compromise execution governance for selected critical resources using Linux LSM hooks, user-space policy decisions, explicit multi-party authorization (MPA), Fast Path tickets and audit evidence. This guide describes evaluation, not a production security certification. Coverage depends on the implemented hooks and the installed policy; arbitrary kernel compromise is outside the trust boundary.

## 2. Environment and reference configuration

Complete [the Build Guide](./build-teal-system.md) first. Verify the TEAL kernel, daemon READY, AUDIT mode, an independent recovery console and fresh administrator/approver login sessions. The reference is `examples/teal.d/` in the repository, derived from the Ubuntu 24.04.5 / Linux 6.8.12-teal QEMU guest after Test 17, with later management controls added for C5. It is a starting point for Server deployments, not a universal allowlist.

```text
/etc/teal.d/
├── bundle.json
├── management.json
├── roles.json
├── policies/
│   ├── 00-teal-core.json
│   ├── 10-platform-trust.json
│   ├── 20-audit-evidence.json
│   ├── 30-management-sockets.json
│   ├── 31-enforce-prerequisites.json
│   └── 40-security-notification.json
└── new/  (created by stage-init when needed)
```

`bundle.json` (v1.0) specifies the policy files in load order; `roles.json` (v1.0) defines identity-to-role mappings; `management.json` defines initiators and approval quorums; policy files use v1.4. The optional mailer.json template and systemd units are supplied separately from the nine reference policy JSON files. SMTP credentials are never distributed.

Record the actual TEAL commit and kernel release, installed daemon/CLI builds, service unit and drop-ins, policy bundle and Guard digest before validation. The C5c6 integration tests used the C5b5c kernel and READY protocol v8. The reference configuration is not identical to every later test configuration. An installed binary, a running process and a valid JSON file do not establish that the intended policy is active. Use section 8 to establish the runtime baseline.

| Policy | Purpose |
| --- | --- |
| 00-teal-core | TEAL binaries, service settings, CLI and staging operations |
| 10-platform-trust | PAM, sudo, SSH and boot configuration |
| 20-audit-evidence | Audit, epoch and notification evidence protection |
| 30-management-sockets | Management/PAM/notification socket access rules |
| 31-enforce-prerequisites | Necessary runtime reads and CLI execution; includes some non-session-bound sudo allowances |
| 40-security-notification | Mailer configuration read |

## 3. Adapting the reference policy

Edit a private working copy for first installation; for an existing installation use section 9. Preserve the original reference files for comparison. Do not copy the active tree wholesale into Git, or publish keys, credentials, local recipient addresses or private network information.

### 3.1 Identities and roles

| Reference UID | Role | Purpose |
| --- | --- | --- |
| 0 | system_admin, user | Effective root for OS maintenance |
| 1000 | security_officer, user | MPA approval (VM account toshiyuki) |
| 1001 | admin, user | TEAL administration (VM account tealadmin) |
| 1002 | user | Ordinary user |
| 1003 | not explicitly assigned | VM sysadmin account; OS sudo is separate from TEAL roles |
| 999 | mailer UID selector, not an administrative role | Dedicated notification service |

Use `id -u ACCOUNT`, `id ACCOUNT`, `getent passwd`, and `getent group` to identify the real accounts. Set the UID assignments in roles.json; do not assume Linux account creation order. Avoid duplicate UID entries and keep admin and security_officer separate. Review group assignments, unknown-user defaults and the fail-closed `deny_if_role_unknown` setting. The reference sets this to true, with `roles_for_unknown_user: ["user"]`; do not assume an unassigned account has a particular effective role without testing. Assign ordinary accounts explicitly if required. The mailer UID selector is in 40-security-notification.json, not in the role mapping. Do not add the mailer to administrative groups.

### 3.2 Paths and service configuration

Check actual canonical paths (`readlink -f`), including bash, vim.basic, less, sudo, login, sshd, the systemd executor and SSH socket generator. Compare the installed binary paths with `/usr/local/bin/teal-cli`, `/usr/local/sbin/teald` and `/usr/local/bin/teal-logview`; verify the PAM module path and the kernel/initrd files under `/boot`. Review all UID, origin_program and origin_applet selectors. Replace the two exact boot paths in 10-platform-trust.json if the kernel name differs. Include actual SSH configuration includes, PAM configuration, sudoers drop-ins and service restart dependencies in validation; do not assume all are protected by the example. Review additional protection needed for the target workload.

All six policies use server mode. To evaluate a workstation, consistently change system_type to workstation and adapt GUI-specific rules, including LightDM access to the PAM socket and protected PAM files. Changing system_type alone is insufficient. Keep the reference rule order until changes are reviewed and tested. In particular, the overlapping sudo rules in 10 and 31 must not be interpreted as a global login-context guarantee.

### 3.3 Ownership and permissions

The initial installation commands are in the Build Guide. In this reference installation, the active tree uses root:teal, directories 0750, files 0640, named read/traverse ACLs for the staging editor and teal-review group. Stage-init creates the editor-owned staging tree with teal-review, directory mode 2750 and file mode 0640 plus appropriate ACLs. Reviewers may read but not write the stage. Do not grant write access to the active tree or recursively copy/chmod an installed tree. DAC restrictions and TEAL policy both apply; a DAC permission does not imply TEAL authorization.

## 4. Administrator cryptographic identity

From each actual admin and security_officer login, without sudo:

```bash
teal-cli status
# Only for a new identity with no existing key files:
# teal-cli keygen
teal-cli register
```

The keygen command writes the private and public key files; it is not a presence check. For a new identity only, verify that neither ~/.teal/id_bls nor ~/.teal/id_bls.pub exists (including symlinks), then run keygen before register. If only one file exists or a key must be rotated, recover or replace it through a reviewed identity procedure, not by unconditionally generating a new key. Protect the private key and never commit it. Re-register after daemon restart when necessary. Registration supplies a public key for signed commands; it does not grant roles or replace a verified login. START, STOP, SHUTDOWN, POLICY_UPDATE, FLUSH, TICKET, APPROVE and DENY use signed requests. REGISTER is public-key registration, not the same signed decision protocol. Do not regenerate keys merely because the daemon restarted. A signature, a valid login context and permission for the requested operation are separate checks. Not every CLI command is signed.

## 5. Login context

PAM registration currently supports sshd, login and lightdm. The Build Guide configures pam_loginuid before common-session and installs pam_teal hooks. The daemon checks the PAM peer and Audit Session ID/Login UID. sudo/su and systemd-user do not create or revoke the trusted login record. This is not a cryptographically authenticated session token.

| Rule option | Meaning |
| --- | --- |
| require_interactive_tty | Requires a recognized terminal, or registered GUI context in workstation mode |
| bind_registered_session | Requires a valid registered session; no unregistered fallback |
| Source IP / authentication constraints | Review the current schema and observed values; not an independent proof of SSH authentication mechanism |

Server accepts recognized actual terminal names (console ttyN and SSH ptsN/pts/N). A detached terminal session does not satisfy the interactive requirement. Workstation also accepts a registered GUI session without a TTY. LightDM/XFCE X11 has been evaluated in AUDIT; other desktop stacks and workstation ENFORCE are not yet qualified. If both flags are set, both requirements apply. A session-bound-only rule does not require a TTY. SSH source constraints in roles.json can be expressed as `login_contexts: [{"uid": 1000, "allowed_ssh_sources": ["192.0.2.0/24"]}]` (documentation-only subnet; replace with the actual trusted network). Rule-specific source and authentication constraints must also match when specified. An absent SSH CIDR constraint is not an IP allowlist. Review GUI and local-console behavior separately.

Logout removes registration; daemon restart invalidates old registrations and requires new trusted logins. Already issued Fast Path tickets are intentionally session-independent within their other binding, expiry, usage and epoch conditions; do not equate logout with ticket revocation. Management login-context validation is implemented for daemon management commands: the peer UID must agree with the Login UID, the login must be registered and the interactive context and applicable restrictions must be valid. Only STATUS and NETLINK_STATUS are excluded from this daemon command gate; local CLI operations and kernel/DAC restrictions are separate. A sudo/su identity switch or a detached command is not a substitute for the required login. Reconnect after daemon restart and verify the actual context before requesting or approving operations. PAM/session lifecycle improvements do not constitute a general guarantee against PID, descriptor or namespace-related races; see the implementation-specific validation reports.

## 6. Policy evaluation and authoring

A request outside managed scope returns Pass (NotManaged). Within managed scope, a matching rule determines the effect; no match yields NoMatchManaged/DENY. Managed scope is built from the compiled rules; a WRITE-only rule may therefore cause READ to be denied when there is no matching READ rule. Review compiled rule precedence (exact subject/object matching and ordering within priority groups); do not assume JSON file order alone determines every match. Obsolete default_effect/default_reason fields are unsupported.

| Attribute | Meaning |
| --- | --- |
| version | 1.4 |
| system_type | server or workstation |
| rule_type | standard or subject_only |
| effect | allow, deny, need_approval, audit_only |
| action.ops | Operations defined by the current schema |
| pre_approval | Explicit ticket-related configuration; enabled=false alone does not disable normal ALLOW ticket caching in the current implementation |
| max_uses | Reuse limit for normal cached ALLOW; MPA consumption and cache issuance depend on the operation and authorization path |
| ticket_profile | Review silent_io, inherit and allow_nameless_ipc carefully; avoid enabling broad reuse for sensitive resources |

Normal ALLOW and explicit TICKET are distinct. A rule may permit normal Fast Path caching even if pre_approval.enabled is false; disabling explicit pre-approval is not a general cache-disable switch. Review TTL, use limits and profiles together. Use the schema's operation identifiers in policy JSON, not the shorter labels in audit output:

| Policy JSON action.ops | Typical audit action | Meaning |
| --- | --- | --- |
| READ | READ | Read |
| WRITE | WRITE | Write |
| EXECUTE | EXECUTE | Execute |
| FILE_UNLINK | UNLINK | Remove file name (unlink) |
| FILE_DELETE | DELETE | Remove directory (rmdir) |
| FILE_RENAME | RENAME | Rename, including both source and destination |
| FILE_CHMOD | CHMOD | Change permissions |
| FILE_CHOWN | CHOWN | Change ownership |
| NET_CONNECT | CONNECT | Currently implemented UNIX socket connection checks; full IP/port policy is future work |

Do not substitute UNLINK for DELETE or assume an approved RENAME covers a different destination. These are authorization hook operations, not a complete list of all possible filesystem or network effects.

CONNECT for named UNIX-domain sockets is evaluated through Slow Path, including approved requests. Explicit endpoint rules must not produce reusable CONNECT file tickets. Abstract UNIX IPC caching is restricted to object-independent SubjectOnly ALLOW rules with an explicit SILENT_IO or NAMELESS_IPC profile, no origin script/applet, login-context or time constraints, and a pathless observation; the kernel also verifies the actual abstract UNIX address. Normal file tickets cannot seed CONNECT privileges. SILENT_IO, inheritance and directory preload have their own scopes; do not grant them simply to reduce logging. This is not IP/port policy enforcement or a guarantee against UNIX socket aliasing. Full TEAL-NET endpoint identity and recovery network controls are future work.

Prefer exact resources and verified program identities, minimum operations and carefully scoped subjects. Review prefix/glob matching and rule overlaps. A named program path alone is not a guarantee of executable integrity. Use the current schemas under src/schema and daemon validation; a successful JSON parse or a neutral diff is not a security proof.

## 7. MPA and explicit pre-approval

`need_approval` does not automatically generate a pending approval when an operation is attempted. In ENFORCE, without matching approval, the operation is denied immediately. There is no suspended process waiting for a human indefinitely.

Explicit TICKET requires effect allow or need_approval, pre_approval.enabled=true, a positive TTL, a single action, exact origin_program (and exact origin_script if specified), and an exact object path for a standard rule. SubjectOnly is a separate scope, not a way to obtain arbitrary resource permissions. Other requester/context and approval checks still apply. A multi-action MPA rule is not a single explicit TICKET request; define narrowly scoped, independently reviewable operations when pre-approval is needed.

The intended sequence is:

1. An eligible requester runs `teal-cli ticket RULE_ID` from an authorized account. Check ticket eligibility, role, CLI access and rule constraints first.
2. For an MPA-required draft, an independent security_officer runs `teal-cli list`, reviews the draft ID, target, rule and epoch, and uses `teal-cli approve DRAFT_ID` (or denies it). Check `teal-cli approve --help` against the installed version.
3. The requester performs the approved operation; the daemon checks the approved draft against the actual operation, context and epoch, authorizes within its scope, and may issue a kernel cache ticket only when eligible. For named UNIX CONNECT, approval is consumed through Slow Path rather than a CONNECT cache.
4. Verify expiration, use counts and actual operation outcomes, including an unapproved target or destination and reuse beyond the authorized limit. Do not assume every successful Slow Path operation produces a TICKET_CONSUMED record, or that a TICKET_ISSUED record proves the later operation succeeded. Never treat approval for one rule as blanket permission.

For a non-destructive negative test in the isolated guest, use `sudo /usr/bin/cat /etc/ssh/sshd_config` as the OS operator in ENFORCE; the reference denies the cat READ while permitting sshd and the generator. The Test 17 WRITE attempt without approval was also denied with Rule ID os-sshd-config. No approval was automatically queued. Do not use /etc/shadow as a demo target: it is not part of this reference. The positive MPA WRITE workflow for os-sshd-config (Test 17.10b) is outstanding; in particular the reference separates root's system_admin role from CLI-enabled admin users, so requester eligibility must be designed and validated before attempting that maintenance workflow. Use a disposable resource in an isolated test for positive MPA validation rather than modifying the live SSH configuration. Do not broaden CLI or role privileges merely to force a demo to work.

C5b5 verified positive and negative MPA cases for disposable RENAME, UNLINK, directory DELETE and named UNIX CONNECT targets, including destination isolation and one-use CONNECT approval. These results are operation-specific; they do not qualify the separate SSH configuration WRITE workflow. See [C5b5 verification](./specs.jp/TEAL_開発ドキュメント/C5b5-verification-report.md).

## 8. Management operations

| Command | Reference initiator / authorization | Meaning |
| --- | --- | --- |
| start | admin; no MPA | Enter ENFORCE |
| stop | admin; one security_officer approval | Return to AUDIT, not daemon termination |
| shutdown | admin; one independent non-root security_officer approval | Stop teald after ordered cleanup (requires AUDIT and verified READY) |
| status | Daemon login-context gate not applied; CLI/DAC/LSM restrictions still apply | Inspect state and queue health |
| list | Authorized management login and command access | Inspect pending requests |
| guard-verify | Explicit guard_verify control; admin or security_officer; non-root; no MPA | Verify active Guard against the compiled policy |
| info-health | Same explicit guard_verify control and registered management login; non-root; no MPA | Read cached INFO accounting; no new kernel query |
| stage-init / diff | policy_update initiator for stage creation; local read access for diff | Prepare / review policy; neither applies it |
| policy-update | admin; one security_officer approval | Apply reviewed policy in AUDIT |
| flush | admin; one security_officer approval | Invalidate cached tickets and pending approvals; advance epoch, retain mode |
| notify | admin; no MPA | Notification management/listing; check installed CLI help |

Run commands directly as the assigned user, not through sudo. These are reference settings, not universal privileges. The reference management.json includes the optional guard_verify and shutdown controls explicitly. Existing deployments must review and install any missing controls through section 9, not directly edit the active configuration. GUARD_VERIFY requires an explicitly authorized non-root UID with a verified management login and MPA disabled. SHUTDOWN requires MPA enabled and a feasible quorum independent of the initiator; root must not be an eligible initiator or approver. Policy validation rejects invalid control configurations.

Example STOP: admin runs `teal-cli stop`, officer runs `teal-cli list` and `teal-cli approve stop AUDIT_ID`. FLUSH approval uses `teal-cli approve flush AUDIT_ID`. Verify mode, epoch, queue lengths, drops and pending requests after each operation. FLUSH is not network isolation, session revocation or revocation of already-open file descriptors/connections.

For ordinary operation and after each management transition, use an authorized admin or officer session (Bash; pipefail preserves a guard-verify error even when jq runs):

```bash
set -o pipefail
teal-cli status
teal-cli guard-verify | jq 'del(.manifest.entries)'
teal-cli list
```

Check all of the following before declaring the intended state ready:

- status=ok, intended is_enforce and kernel runtime_mode (0 AUDIT, 1 ENFORCE), is_storming=false and daemon_ready=true.
- current_epoch, guard_epoch, last_epoch and policy_epoch agree with the status epoch; guard_state=READY, staged=false and verified=true.
- kernel active_sha256 equals manifest sha256. Compare expected_entry_count and digest with the reviewed compilation for this deployment; the entries are the daemon's canonical manifest, not a dump of kernel entries. Digest agreement verifies synchronization, not semantic policy correctness.
- Queue lengths settle after workload quiescence, no unexplained increase in drops, and pending requests are consistent with the intended operation. Do not assume a busy system always has empty queues.

A PENDING response is not completion. For approved commands, observe the resulting state and audit records, and investigate a rejected command, an epoch/digest mismatch or an unexpected restart before continuing. A successful START does not replace the pre-deployment review in section 10.

### 8.1. Planned maintenance and authorized teald shutdown

STOP changes ENFORCE to AUDIT while keeping teald running. SHUTDOWN is a separate MPA-authorized operation that terminates teald after ordered cleanup. Use STOP alone when the work only requires an AUDIT policy update (section 9). Use STOP followed by SHUTDOWN when maintenance requires the daemon to be absent, for example before replacing its binary or rebooting the host. Do not request SHUTDOWN in ENFORCE.

#### 8.1.1. Prepare a restricted maintenance environment

Use the same restricted operating environment for planned maintenance and incident recovery.

- Review the exact work and its separate-environment validation results (section 10). Arrange an authorized maintenance window, a known-good configuration and recovery materials.
- Restrict network access using trusted controls independent of teald, before lowering ENFORCE. Permit only the approved maintenance access (e.g. SSH from the designated management network); restrict other ingress and egress according to the maintenance plan. Verify this restriction and retain an independent trusted console. TEAL-NET does not yet provide automatic maintenance or recovery isolation.
- Quiesce ordinary application workloads, scheduled jobs and other nonessential activity where appropriate. Preserve necessary system and management services; do not disable them indiscriminately. Record and check pending operational work and approvals.
- Verify separate, eligible administrator and security officer login contexts, registration and approval availability. Use direct logins, not sudo/su to impersonate a TEAL role. Record the current boot, policy, service PID, mode, Epoch, and Guard digest using section 8; preserve relevant audit records and journal. Arrange independent monitoring for the maintenance window.
- Confirm the installed daemon, CLI, kernel and systemd service are compatible. The shutdown and guard_verify controls must be present in the active management policy. The reference configuration includes both (section 8); if missing, add them using a reviewed policy update, not an edit of the active tree. If the controls are unavailable, normal MPA shutdown is unavailable; this is not permission to bypass it.

Keep these restrictions in place until maintenance is complete and the intended protection has been restored and verified.

#### 8.1.2. Perform the two independent management operations

1. If ENFORCE is active, the TEAL administrator runs:

   ```bash
   teal-cli stop
   teal-cli list
   ```

   From an independent security officer login, review the actual pending STOP request and, if appropriate, approve it with its own audit ID:

   ```bash
   teal-cli list
   teal-cli approve stop STOP_AUDIT_ID
   ```

   Replace STOP_AUDIT_ID with the displayed ID. Verify section 8 again: AUDIT (is_enforce=false, runtime_mode=0), a settled daemon (not startup DRAIN), daemon_ready=true, verified=true, matching epochs and Guard digest, and no outstanding STOP. If already in settled, verified AUDIT, a further STOP is unnecessary.

2. The TEAL administrator requests a separate SHUTDOWN:

   ```bash
   teal-cli shutdown
   teal-cli list
   ```

   Expect PENDING under the reference configuration. The independent security officer checks the pending command, initiator, audit ID and MPA requirements against the agreed maintenance request, then runs:

   ```bash
   teal-cli list
   teal-cli approve shutdown SHUTDOWN_AUDIT_ID
   ```

   Use the actual SHUTDOWN audit ID, not the STOP ID. Capture the pre-shutdown service identity and time as described in the next section before final approval. Never reuse an old or denied approval. If the request is not authorized, the officer can deny it with `teal-cli deny shutdown SHUTDOWN_AUDIT_ID`. Under the reference configuration a single independent non-root security officer is required; a site-specific quorum may require additional approvers.

   ENFORCE, an unverified Guard, a changed epoch or an invalid approval must not be worked around. The final authorization rechecks lifecycle conditions. An approved request (or CLI OK) is not proof that the daemon has stopped or that its evidence has been saved.

#### 8.1.3. Verify actual termination and persistence

The trusted OS operator checks the service and its journal using OS administration privileges, separately from TEAL management authorization. Before requesting SHUTDOWN, record the current service PID, restart count and UTC time so the terminal report can be associated with this invocation. For example:

```bash
sudo systemctl show teald.service -p MainPID -p NRestarts
date -u
```

After approval, wait for the terminal report and check the service outcome:

```bash
sudo journalctl -u teald.service -b --no-pager | grep 'TEAL_SHUTDOWN_'
sudo systemctl show teald.service \
    -p MainPID -p ActiveState -p SubState -p Result \
    -p ExecMainCode -p ExecMainStatus -p NRestarts
pgrep -ax teald
```

Use the current boot, captured PID, time window and audit ID; an earlier successful shutdown in the journal is not proof of this request's completion.

| Check | Expected for completed authorized shutdown |
| --- | --- |
| TEAL_SHUTDOWN_END | result=COMPLETE, cause=AuthorizedManagement, mpa_authorized=true, matching audit_id |
| Finalization | terminal_phase=Complete, all_reports_clean=true, issues=[] |
| Persistence | Evidence final synchronization succeeded; Notification shutdown snapshot saved successfully |
| Exit | exit_code=42, ExecMainStatus=42, Result=success |
| Service | MainPID=0, inactive/dead, no teald process, no automatic restart after this exit |

Inspect the associated worker and downstream reports in the journal. The Supervisor uses one shared 30-second monotonic deadline, not 30 seconds per worker. The example unit has TimeoutStopSec=45s for OS-initiated service stops, with margin beyond the Supervisor deadline. These are configured processing bounds, not a guarantee that every shutdown succeeds within the deadline.

Evidence synchronization and notification snapshot persistence are distinct from processing approval. A saved pending notification may be delivered after startup, but a saved queue is not proof of SMTP receipt. AI may be disabled; when enabled, the AI shutdown report must be checked separately. Clean drain covers accepted work and does not assert delivery of every Netlink message, or processing of all new requests arriving after admission closes.

If completion is missing, INCOMPLETE, or the service restarted unexpectedly, do not proceed with work requiring the daemon to be absent. Keep isolation, inspect the journal and actual service state, and resolve the failure. Neither approval nor an inactive service on its own establishes successful shutdown. A manually launched matching daemon also exits with 42 on completed authorized shutdown, but systemd service properties are only applicable to a systemd-managed invocation.

#### 8.1.4. Maintenance and return to normal operation

Carry out only the reviewed maintenance work after the required state is confirmed. During the planned AUDIT/daemon-absent interval, do not assume ENFORCE Guard protection. Retain the restricted network, console and required monitoring. Do not directly overwrite the active policy to avoid MPA; use section 9 for policy changes and follow the recovery procedure if normal management is unavailable.

After maintenance, start the service from the trusted OS operator login (if it is not already active):

```bash
sudo systemctl start teald.service
sudo systemctl status teald.service --no-pager
sudo journalctl -u teald.service -b --no-pager
```

For an OS reboot, use the approved boot procedure in the Build Guide. If the unit is enabled, it can start automatically at boot; do not start another daemon. Check the intended kernel and active LSM, installed program versions, service definition, daemon READY ACK and Guard synchronization. Wait for startup DRAIN to settle before testing or issuing START.

Distinguish these cases:

| Startup situation | Expected kernel mode |
| --- | --- |
| Fresh OS boot | AUDIT initially; validate before authorized START |
| Daemon restarted after planned SHUTDOWN from AUDIT, same OS boot | AUDIT |
| Daemon reconnects to the same running kernel after ENFORCE loss | Retain ENFORCE; do not implicitly replace a different committed Guard |

A daemon reconnect within the same boot advances the registered epoch; a new OS boot can start a new epoch sequence. Record the boot identity as well as Epoch. Obtain fresh trusted administrator and officer login sessions after teald is READY and re-register existing keys if needed. Perform the checks in section 8. Compare against the known-good or deliberately reviewed configuration for this maintenance, not a fixed test digest.

For return from AUDIT to normal ENFORCE, confirm the tested maintenance results, verify the intended policy and Guard, and use the authorized START workflow. If recovery preserved ENFORCE, verify it rather than automatically issuing START or STOP. In both cases confirm representative legitimate operations, intended rejection of safe negative probes, fresh MPA where required, audit and configured notification/monitoring health. Do not assume pre-shutdown tickets or approvals remain usable. Restore scheduled workloads and normal network access only after the intended protection and operational readiness are confirmed.

#### 8.1.5. Service restart semantics and validation boundary

| Termination | Terminal exit / result | Behavior with the matching systemd unit |
| --- | --- | --- |
| MPA SHUTDOWN, all phases complete | 42 / COMPLETE | Automatic restart suppressed |
| Direct external SIGINT/SIGTERM, complete cleanup | 0 / COMPLETE, not MPA authorized | Automatic restart, subject to service start limits |
| Failed or incomplete Supervisor shutdown | 1 / INCOMPLETE when the terminal report is produced | Automatic restart, subject to service start limits |
| Explicit systemctl stop or OS shutdown | OS-directed termination, not MPA SHUTDOWN | No automatic restart as part of that stop; enabled service may start at next boot |

The example Restart=always is not a mechanism preventing a privileged attacker from stopping or altering the service. SIGINT/SIGTERM observed by the Supervisor produce TEAL_SHUTDOWN_ALERT in the local journal, independently of cleanup success. Independent external monitoring is required to detect unexpected termination, failed restart or missing heartbeat; do not rely on a daemon sending its own final email. Uncatchable termination or host failure may leave no terminal report.

C5c6 verified authorized exit 42 and restart suppression after the Netlink TX lifetime fix, and ENFORCE recovery after external termination after the Guard operation-mask fix. It also verified selective Guard protection and ticket invalidation during daemon absence after orderly SIGTERM cleanup. These tests used the C5b5c kernel and READY v8 with AI disabled; they are not proof of arbitrary crash/power-loss persistence or universal protection. See [C5c6 verification](./specs.jp/TEAL_開発ドキュメント/C5c6-verification-report.md). Validate the actual deployed policy and service before relying on this procedure. Incident recovery and limitations are covered in sections 14–16.

## 9. Updating policy after installation

First validate the exact proposed change in a separate representative environment following section 10. Use an authenticated admin login. The current implementation rejects POLICY_UPDATE in ENFORCE; do not bypass the restriction. Arrange an approved maintenance window, independently restrict network access to trusted maintenance sources, retain an independent recovery console and quiesce ordinary workloads before using MPA STOP to enter AUDIT. TEAL-NET does not currently automate this restriction. Record the known-good policy, installed versions, status, Guard digest and available recovery materials before changing anything.

```bash
teal-cli stage-init
# Edit the required files under /etc/teal.d/new using an allowed editor.
teal-cli diff
teal-cli policy-update
```

Review bundle order, role assignments and changes in both policies and management settings. For a newly created staging policy file, set the same group, mode and access ACL as an existing policy file before requesting update, for example from the staging policies directory:

```bash
REF=00-teal-core.json
NEW=50-local.json   # replace with the file you actually created
chgrp --reference="$REF" "$NEW"
chmod --reference="$REF" "$NEW"
getfacl -a "$REF" | setfacl --set-file=- "$NEW"
```

Add new policy files to the staged bundle explicitly. Do not use `stage-init --force` unless intentionally discarding earlier staging edits. The independent reviewer inspects the staged files and diff, then runs `teal-cli list` and `teal-cli approve policy_update AUDIT_ID STAGED_HASH`, using the actual pending ID and hash. Verify the approval response, epoch advancement, no remaining request for this update, matching epochs, Guard READY and digest agreement, and active file/ACL integrity. Compare the active policy and resulting Guard with the reviewed configuration for this installation. Do not infer success solely from approval or from an unchanged entry count. Known diff limitations include some role/login-context and management changes; inspect JSON differences as well as the CLI classification. The staged directory hash covers non-hidden JSON content, including optional ai.json and mailer.json when present; inspect such files explicitly even if the classified policy diff does not show them. This hash is distinct from the canonical Guard digest and does not cover external credentials or unit files. It neither validates optional subsystem settings nor guarantees their live activation. If the change also requires binary, service or AI startup changes, remain in restricted AUDIT after verifying the policy update, complete the separate MPA SHUTDOWN and maintenance procedure (section 8.1), and defer START until the post-start checks pass. Otherwise repeat validation of affected operations before START, then check ENFORCE and a bounded set of safe positive and negative checks. Keep maintenance restrictions until verification succeeds. If the update is rejected or checks fail, record the outcome, inspect actual state and restore a reviewed known-good configuration through the same authorized staging/update procedure where available; do not overwrite the active tree. If recovery is not possible through normal controls, keep isolation and use the recovery procedure. Do not release the system merely because a policy file was restored.

## 10. AUDIT validation and ENFORCE readiness

Before initial production deployment and before changes to TEAL, policy/roles, the OS/kernel, application or service configuration, prepare a separate environment representative of the intended production configuration. Validate the proposed configuration there before introducing it into production. Use several days to several weeks of representative AUDIT operation as appropriate, judging readiness by workload coverage, not elapsed time. In AUDIT, an ACCESS_ALLOWED event can contain DENY or NEEDAPPROVAL as the evaluated policy decision: TEAL does not enforce that denial in AUDIT. The syscall can still fail for other OS or application reasons. Confirm actual operation results separately, and do not use startup DRAIN as representative AUDIT. Classify intended denials, unintended denials of legitimate operations and unexplained decisions. Do not turn every denial into an allow rule.

| Area | Required representative tests |
| --- | --- |
| Workload | Normal work, batch jobs, storage, application maintenance |
| Login | Fresh SSH, console, supported GUI, sudo, detached/unregistered sessions |
| Scheduled tasks | cron, systemd timers, log rotation, backups and restore |
| Updates | unattended upgrades, manual updates, shared-library updates, daemon-reload/reexec and service restart |
| Management | START/STOP, GUARD_VERIFY, policy review/update, FLUSH, SHUTDOWN, MPA positive and negative paths |
| Recovery | OS and daemon restart, new login, independent console, evidence collection |
| Protection | Authorized and unauthorized READ/WRITE, UNLINK, DELETE, source/destination RENAME and named UNIX CONNECT as applicable; ticket expiration, usage and epoch invalidation; login and role boundaries |
| Evidence | Audit accuracy, notification delivery, queue/drops and load |

For each critical resource and operation in scope, define a positive case (legitimate operation, including approved MPA where required) and a negative case (unapproved, wrong subject/target or otherwise forbidden operation). In AUDIT confirm the evaluated policy decision; in ENFORCE confirm actual success or denial and the corresponding evidence. Confirm that necessary system and application operations remain available. Use disposable test resources and endpoints; avoid destructive tests on production boot, PAM, SSH or business data.

Exercise infrequent operations deliberately in an isolated representative environment. Record commit, OS/kernel, policy hash, epoch, time, actual outcome, rule ID, decision, evidence and pass/fail. Fix legitimate unexpected denials using minimum permissions and review; verify attack/negative cases separately. Before production deployment, run ENFORCE in the test environment and verify both legitimate operations and intended protection. Only then authorize production activation, with an independent review of the exact change and test results. After deployment, repeat safe targeted verification of the actual installed configuration, mode, Guard, management login and monitoring before restoring normal access. Record the tested configuration identity, any exclusions and known limitations; a test on a different policy or kernel is not evidence of readiness. Unresolved serious availability problems, unexplained decisions or unverified critical operations block readiness. No finite test can guarantee all future update behavior; revalidate after changes. Do not leave security updates disabled indefinitely.

### Case study: Test 17 (SSH recovery)

On 2026-12-05 unattended upgrades triggered daemon reload and SSH service restart. SSH configuration READ was denied by the original policy and port 22 stopped accepting new connections. The two narrowly scoped READ rules in 10-platform-trust.json fixed the failure; AUDIT decisions and ENFORCE restart, new SSH/SCP, unauthorized READ and unapproved WRITE denial were verified. Full unattended-upgrade replay and positive approved WRITE remain untested. This is why normal-looking AUDIT operation alone is not a pass.

## 11. Audit logging and optional notifications

### 11.1 Audit records and their interpretation

The primary Evidence file is `/var/log/teal/audit.jsonl`. Each line is a JSON record. Service and kernel journals provide separate evidence of worker failures, transition state and operations for which JSONL evidence may not exist. Use the permitted OS operator and log viewer; protect the originals and all exported copies.

| Record type | Interpretation |
| --- | --- |
| ACCESS_ALLOWED | Slow Path authorization/observation. In AUDIT, the operation may proceed even when the recorded policy decision is DENY or NEEDAPPROVAL. In ENFORCE, inspect the original decision and response admission; not proof that the syscall completed. |
| ACCESS_DENIED | Policy denial with the normal denial response path in ENFORCE, or a denied management operation. Check context and response rather than assuming an attack. |
| INTERACTIVE_DECISION | Interactive authorization/approval evidence; inspect its decision and MPA proof. Not proof that a later operation executed. |
| TICKET_ISSUED | Ticket issuance evidence, including MPA grant issuance; not evidence that the corresponding operation occurred or that a kernel cache entry was installed. |
| TICKET_CONSUMED | Kernel Fast Path ticket-use evidence. Does not establish successful completion of the underlying syscall. |
| TICKET_EXPIRED | Kernel ticket-expiry evidence, not an access operation. Absence of this record alone does not establish a ticket is still valid. |
| NOT_MANAGED | An unmanaged operation in the applicable policy context, not a universal authorization. |
| EPOCH_MISMATCH | Kernel-reported rejection of a stale approval; not an ordinary policy denial. |
| RESPONSE_ERROR | Primary response could not enter the TX queue; inspect any fallback denial separately. |
| MPA_EPOCH_REJECTED | Stale MPA grant rejected by teald; not an ordinary policy denial. |

C5c1–C5c4 preserve the evaluated policy generation, rule attributes, actual request operation, decision time and required MPA threshold/roles in delayed Slow Path evidence. C5c2 corrected the old display discrepancy in which the rule's action set (e.g. WRITE UNLINK) was recorded instead of the actual WRITE. Historical records are not rewritten. Approval requirements and actual approval signatures are separate; a required threshold is not proof that it was met.

For ENFORCE Resolved records, inspect `policy_eval.response` in the original JSON:

| Field | Meaning |
| --- | --- |
| policy_decision | Original evaluated decision kind, including approved or need_approval |
| primary | approve_queued, deny_queued, approve_failed or deny_failed; TX queue admission only |
| fallback_deny | queued or failed, when a fallback was attempted |
| mpa_epoch_rejected | Whether a stale MPA grant was rejected |
| approval_ticket_id | MPA grant evaluated, if present; not necessarily a kernel cache ticket |
| cache | not_requested, not_queued or queued; cache submission outcome, not kernel installation |

The legacy issued_ticket field in Resolved evidence describes cache submission, not confirmed installation. Match kernel INFO with issuance and actual operation evidence. Some approved Slow Path operations, notably destination-specific UNIX CONNECT, need no cached authorization. Older records and AUDIT observations may omit the response field. Do not treat absence as confirmation. Use the observed operation return value, relevant kernel/journal evidence and policy evaluation together.

### 11.1.1 Viewing and correlating evidence

Examples (replace the illustrative time, epoch, ticket and path for the actual incident):

```bash
sudo teal-logview view --since 15m --mode debug
sudo teal-logview view --since 1h --deny-only --mode debug
sudo teal-logview view --since 1h --epoch 34 --ticket T-000000003 --mode debug
sudo teal-logview view --since 1h --path /opt/teal-test/b054-normal.txt --mode debug
sudo journalctl -u teald.service -b --utc --no-pager
```

The path filter is an exact match against the subject, target or rename destination as represented by the viewer. The deny-only filter selects displayed DENY results rather than all anomalies; inspect an unfiltered view for response errors, MPA epoch rejection and missing metadata. Debug is the useful expanded CSV-style view; trace is not implemented in this version. For the full record, use approved access to original JSONL in a protected evidence copy (e.g. jq on the copied file). Do not broaden production DAC or TEAL policy to run arbitrary log readers.

Record hostname, OS boot ID, UTC time range, daemon invocation and Epoch. Epoch and ticket IDs can recur across boots, and a kernel transaction ID is scoped to its running kernel. Correlate within the known boot/time range; do not combine unrelated runs because their numeric epoch or ticket ID agrees. Delayed records may be written after a policy change: do not infer decision order or generation from JSONL line order. Slow Path timestamps describe the captured decision time; Fast Path INFO uses kernel event time. Review the original record when correlating the paths or times.

Fast Path correlation_status=matched indicates metadata correlation, not syscall success. metadata_missing retains kernel evidence without inventing the missing authorization context. A legacy record without correlation_status is not proof of a match. A pathless CONNECT may intentionally have no target path; do not reconstruct one from unrelated records. The viewer may display a dash for unavailable fields.

Use the global file option to inspect a retained, uncompressed JSONL segment, for example `sudo teal-logview --file /var/log/teal/audit.jsonl.1 view --mode debug` if access to that file is qualified. Decompress archived segments into a protected working copy, not the live log. Ticket metadata needed by the viewer's per-file index can be in an earlier segment; preserve and examine the relevant segments in their original append order within the same boot. Do not silently discard malformed records or missing segments. Raw JSONL remains the primary evidence.

### 11.1.2 Persistence, monitoring and retention

An Evidence queue handoff, successful buffered write and synchronization are distinct. The managed writer periodically flushes and synchronizes (configured interval 1 second), synchronizes the old writer before reopening on SIGHUP, and performs a final synchronization on orderly shutdown. The interval is not a guaranteed maximum loss window. At shutdown inspect TEAL_AUDIT_DRAIN, TEAL_EVIDENCE_DRAIN and TEAL_SHUTDOWN_END for the current invocation (section 8.1.3), including failed/abandoned work, write/sync/rotation errors and final_sync_ok. A successful final sync does not erase a recorded earlier failure.

Monitor Netlink drops, queue backlogs, ticket correlation misses, disk space, JSONL write/sync/rotation failures, daemon health and unexpected denials. Preserve audit JSONL, archived segments, kernel and service journals and policy generations for the site's retention period. Automatic boot-aware log separation is not implemented; keep boot/time provenance independently. Missing records, rate-limited kernel diagnostics, silent policy modes and daemon absence limit coverage. See sections 14–16 for incident handling; use monitoring beyond the affected host's administrative trust boundary.

Configure and qualify log rotation as described in Build Guide Appendix B. Do not truncate an active log, force deletion of protected evidence or use STOP as a workaround for routine rotation failure. Check storage usage in both AUDIT and ENFORCE, particularly before upgrades or maintenance. Retain any evidence under investigation independently of routine expiration.

#### INFO event accounting

Run directly as an eligible, registered diagnostic user (not through sudo):

```bash
teal-cli info-health
teal-cli info-health | jq '{sampling_status, sampling_reason, fresh, freshness_reasons, current_epoch, skipped_busy, latest_valid: .latest_valid.finished_at_utc}'
teal-cli info-health | jq '.interval | .ticket_consumed'
teal-cli info-health | jq '.since_baseline'
```

The version-1 INFO_HEALTH report uses periodic Supervisor snapshots (nominally every 10 seconds), not a synchronous kernel query. Read access uses the existing explicit guard_verify control; no new policy control or MPA is required. A command exit status of zero means a report was returned, not that the audit pipeline is healthy. Check sampling_status, fresh and freshness_reasons. Waiting, disabled, stopped, skipped_busy and unavailable are not healthy current samples. A last valid sample older than 20 seconds or from a different current Epoch is marked non-fresh. A valid baseline or rebase can be fresh without any comparable interval. Compare only validated data; null is not zero.

The report contains baseline, latest_valid and last_attempt, a rolling interval and since_baseline difference. The UTC capture label is for operator correlation; age and interval endpoint gaps use monotonic time. Failed attempts do not overwrite the last valid data. Kernel counters are boot-lifetime, Userspace counters are worker-lifetime. The delta fields compare the same boot, daemon instance and registration; Epoch changes alone do not reset accounting. Daemon replacement or detected counter discontinuity requires a fresh baseline.

Distinguish known kernel generation/send failures, local handoff/processing failures, correlation misses and signed unconfirmed delivery differences. These are not disjoint categories; do not sum failures across stages or infer per-event loss from a live non-atomic snapshot. Zero residuals do not prove completeness, and written does not prove fsync. Transport overrun observations may include non-INFO messages. Continue to inspect status, journal, raw evidence and orderly shutdown persistence reports independently. JSON counters are exact integers in the original response; avoid rounding large values in downstream tools.

For routine monitoring, preserve the complete JSON report with the UTC interval, boot identity, daemon invocation and policy generation. Inspect all three INFO subtypes (ticket_consumed, ticket_expired, epoch_mismatch), rather than using just the consumed count. For example:

```bash
teal-cli info-health | jq '{fresh, sampling_status, sampling_reason, freshness_reasons, interval: (.interval | if . == null then null else {start_epoch, end_epoch, ticket_consumed, ticket_expired, epoch_mismatch, malformed, overrun_events} end)}'
```

| Observation | Interpretation and action |
| --- | --- |
| Kernel known failure increases | Inspect context allocation, receiver availability, skb allocation, encoding and unicast results separately; preserve the report and kernel/service journals. |
| RX/Audit/Evidence failure or abandoned increases | Check the affected stage, admission state, queue pressure, storage and worker reports; the same event can appear in more than one counter. |
| Positive or negative receive_unconfirmed / handoff difference | Unconfirmed difference, not a confirmed missing-event count. Check pending_before/after, later valid samples and transport diagnostics; investigate persistent differences after the workload settles. |
| Correlation_missing increases | Ticket metadata enrichment failed; inspect retention and epoch/ID correlation, not automatically an Evidence write failure. |
| fresh=false, unavailable or repeated skipped_busy | The current interval cannot be relied on as fresh health evidence. Inspect last_attempt, latest_valid age, kernel support, TX and transition state. Do not substitute zeros. |
| written increases with write/sync errors or incomplete shutdown | Writing and durability are separate. Check the writer and final synchronization/rotation results and preserve evidence. |

STRICT consumption generates INFO per selected consumption; STANDARD only at the last use, SILENT and reserved ID 0 intentionally do not generate consumption INFO. Expiry and actual Epoch mismatch have separate conditions. REQ/Resolved/PAM and management records are outside this population. Compare finite test windows with their actual matching audit records, allowing for the wider system-wide sampling window. Even matching counters do not prove individual event delivery or syscall completion.

No dedicated INFO-health email alert is introduced by C5e. Use the existing diagnostics (including INFO_HEALTH_BASELINE, INFO_HEALTH_INTERVAL, INFO_HEALTH_UNAVAILABLE and INFO_HEALTH_SKIPPED when emitted), independent monitoring and incident/recovery guidance. Do not weaken authorization, force STOP or suppress audit just to make the statistics look healthy. There is no universal alert threshold from the short C5e workload: choose an operational threshold based on tested workloads and investigate confirmed failures, persistent unexplained residuals and unavailable telemetry.

See the [C5e verification report](specs.jp/TEAL_開発ドキュメント/C5e-verification-report.md) for the measured range, performance comparison, and outstanding kernel fault-injection/KUnit and long-duration saturation tests.

### 11.1.3 Notification architecture and purpose

DENY notifications are security/operational signals, not confirmed attacks. For ordinary ENFORCE Slow Path policy denials, C5c3 requires successful primary DENY queue admission and audit queue admission before ordinary DENY notification submission. Queue admission is not proof of kernel receipt or durable audit storage. Response anomalies and stale MPA rejection are not ordinary policy DENY notifications. Lack of email therefore cannot be used as proof that every access succeeded or that there was no attack.

AI anomaly assessments are advisory and must not independently authorize or deny requests. teald submits notifications through independent bounded queues to the dedicated mailer via `/run/teal/teal-notify.sock`. Delivery failure must not alter the policy decision. See Appendix A for optional AI analysis.

### 11.2 Configuration and identity

Use the optional installation section of the Build Guide. The tested guest uses `mailer.json`, not `notifications.json`. No separate notification configuration file is required by this reference procedure. The supplied mailer template retains the tested JSON structure with example sender/recipient values. Replace those values before installation. `smtp.credentials.provider` is `systemd`; `user` and `password` are credential IDs, not actual login credentials. The tested example uses SMTP port 465 and required TLS. Other SMTP providers need their own validation.

| Field | Reference setting / purpose |
| --- | --- |
| smtp.host | smtp.gmail.com (example) |
| smtp.port | 465 |
| smtp.from / smtp.to_address | Deployment-specific sender / recipient |
| smtp.tls | required |
| smtp.credentials.user / password | smtp_user / smtp_password |
| rate_limit.ai_per_minute | 10 |
| rate_limit.deny_per_minute | 5 |

These are configured rate limits, not a guarantee of delivery or queue retention. The reference has one configured destination; do not assume per-role email routing is implemented. Notification recipients and MPA approvers are distinct concepts. Never commit real credentials or private recipient details.

### 11.3 Service isolation and policy integration

The supplied mailer service runs as `teal-mailer` with no administrative group membership. It uses `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp` and restricted address families. The systemd socket uses `Accept=no`, `SocketMode=0600`, `DirectoryMode=0755`. systemd owns the listener; enable the socket, not the service. These settings do not establish protection against every root-level attack; socket alias protection remains pending RIM work.

The READ rule `allow-mailer-config-read` in `40-security-notification.json` permits only the dedicated UID and `/usr/local/sbin/teal-mailer` to read `/etc/teal.d/mailer.json`, without requiring an interactive session. Adapt the UID to `id -u teal-mailer`. DAC must also permit traversal of `/etc/teal.d` and reading mailer.json. The active directory grants the account `--x` and the file grants `r--`; no default ACL grants access to other files. Verify these ACLs after policy updates, because active-directory replacement previously removed them. The current ACL preservation fix was tested in the reference guest. Do not broaden access to the rest of the policy tree.

If mail delivery is omitted, remove 40-security-notification.json from the working bundle and omit its installation; retain the notification socket-deny rule. Retest this variant. For an existing deployment use the authorized update process; the configuration deployment and credential rotation paths must be validated before ENFORCE.

### 11.4 DENY aggregation and evidence

The current aggregation key is hostname, UID, program, actual action, rule ID (possibly absent), target parent directory **and policy Epoch**. PID and individual target paths are evidence fields, not keys. The first event is submitted immediately; subsequent events in the window are summarized, without double-counting that first event. Quiet windows have no follow-up. A displaced group's pending summary can be flushed early. Mailer rate limiting, retry and queueing can delay actual receipt.

| Transport / aggregation parameter | Current source default |
| --- | --- |
| DENY aggregation window | 300 seconds |
| Maximum active DENY groups | 1,000 |
| Distinct target samples per notification | 10 |
| DENY / AI queue capacities | 896 / 128 |
| AI emergency spool queue | 64 |
| Automatic retry settings | 5 attempts, 600-second elapsed limit |
| Recovery storage limits | 256 MiB total, 4,096 undelivered records |

These are bounded implementation settings (not guaranteed throughput, retention or delivery). Correlate the representative audit event ID, time range, epoch, rule and sampled targets with actual audit evidence. An aggregate is not a list of every affected path. Test 17 verified independent DENY emails; C5b5/C5c6 tested additional authorization and recovery cases. C5c5e includes deterministic lifecycle/failure regression tests, not all production traffic loads.

### 11.5 Verification and troubleshooting

```bash
sudo systemctl status teal-mailer.socket --no-pager
sudo systemctl status teal-mailer.service --no-pager
sudo journalctl -u teal-mailer.service -u teal-mailer.socket --no-pager
sudo getfacl /etc/teal.d /etc/teal.d/mailer.json
```

An inactive service before the first notification is not necessarily a failure: activation is on demand. In an isolated test environment, after AUDIT validation and authorized ENFORCE transition, repeat a known harmless denied READ from Test 17 (root cat of sshd_config) and verify the denial, audit record and recipient email. Do not change the protected file or trigger arbitrary production denials. Check SMTP authentication, credential IDs, socket activation, mailer UID, ACLs and the READ rule if delivery fails. Do not print credentials. Verify notification failure does not disrupt policy decisions, and restore AUDIT after the test with the approved STOP workflow. See Build Guide Appendix E for credential setup and rotation.

### 11.6 Pending and undelivered notification recovery

The default recovery root is `/var/lib/teal/notifications`. On orderly shutdown, accepted pending delivery work, including incomplete DENY aggregation windows, is gathered into the pending snapshot. An interrupted IPC exchange can preserve delivery_uncertain and retry history. In-flight completion, SMTP acceptance and snapshot persistence are different outcomes. Check TEAL_NOTIFICATION_DRAIN, the shutdown snapshot saved message, pending/uncertain counts and TEAL_SHUTDOWN_END for this invocation. Do not wait for every email during an isolated maintenance window. Preserve pending work locally and restore delivery only through an approved network arrangement.

On startup the validated pending snapshot and emergency records are restored with original IDs and retry metadata, then the consumed input files are removed by the recovery code. This is not an exactly-once delivery protocol or a crash-proof outbox. A missing snapshot after startup is not proof of delivery. Permanently undelivered records remain for an explicit administrative decision and are not automatically retried as pending work. Preserve recovery files and journals if restoration fails. Do not edit or delete recovery JSON files directly.

From an eligible registered management login, use the NOTIFY interface:

```bash
teal-cli notify list --limit 50
teal-cli notify list --offset 50 --limit 50
# Replace the illustrative ID with one from the list.
teal-cli notify show 'DENY-EXAMPLE' --json
```

The current reference management control notify permits the admin role with MPA disabled. All four subcommands require eligible management login and the configured initiator UID; there is no implicit root bypass. If MPA is enabled for this control the current implementation rejects these commands rather than offering an approval flow. This is a separate limitation from MPA-protected resource operations. Do not disable MPA on other controls to troubleshoot notification access.

After checking recipient-side evidence, the original ID, delivery history and uncertainty, an authorized operator may explicitly retry or archive a record:

```bash
# Examples only: use the actual reviewed ID, and choose ONE appropriate action.
teal-cli notify retry 'DENY-EXAMPLE' --yes
# Alternatively, administratively resolve without claiming mail delivery:
# teal-cli notify resolve 'DENY-EXAMPLE' --yes
```

Retry may duplicate a message already accepted by SMTP, especially if delivery_uncertain is true. Resolve archives the record as administratively resolved; it does not mean a message was delivered or a security incident was resolved. Record the reason, review the command result and NOTIFY journal evidence, and confirm the resulting state. These commands require a live teald. Use read-only trusted evidence preservation when the daemon is absent. Never use direct spool deletion as a substitute.

### 11.7 Operational acceptance

Before deployment, verify normal audit processing, expected ENFORCE denial and correlated recipient email, aggregate window behavior, retry and manual recovery, queue limits, storage failure handling, and shutdown/restart without network delivery, using harmless test resources in a representative isolated system. Confirm the actual authorization return separately. Check SMTP acceptance versus receipt in the designated mailbox and independent monitoring of failure or absence. Test log rotation, retention and storage headroom. C5c5e verified controlled Evidence/AI/Notification shutdown and failure cases; C5c6 verified integrated shutdown/ENFORCE recovery with AI disabled. Neither qualifies every crash, notification provider or overload scenario.

## 12. Optional: Policy Logical Verification (Alloy-based)

TEAL supports formal logical verification of your JSON policies using the Alloy Analyzer to detect rule conflicts, dead rules, or missing constraints before deploying them into enforcement mode.

### Prerequisites & Toolchain Setup
To use the verification command (`teal-cli verify`), you must have the Alloy toolchain component compiled and configured in your environment.

Please refer to the detailed toolchain construction steps in [System Build Guide](./build-teal-system.md#optional-build-alloy-based-policy-verifier) to download Alloy v6.2.0, generate the required JAR files, and export the `TEAL_ALLOY_JAR` path.

### Execution Example
Once the toolchain setup is verified, you can run the logical verification against your sample policy:

```bash
teal-cli verify --help
# Select an existing policy and matching goals file for the installed verifier.
```

### Technical Caveats on Alloy-Based Policy Verification

While `teal-cli verify` provides mathematically rigorous logical verification via the Alloy Analyzer, users and security architects must be aware of the following boundary limitations inherent in the current Alpha/PoC translation implementation:

1. **Bounded Path Abstraction (Glob/Prefix Limitation):**
   Alloy operates as a bounded model checker based on a finite set of relational atoms. Dynamic string evaluations—such as `prefix:` and `glob:` matching used in the runtime `teald` daemon—are abstracted into static, explicit file/path objects during the Teal-IR translation phase. 
   Consequently, the SAT solver can only discover logical flaws and counter-examples involving **known paths** specified inside the target policy or goals. It cannot dynamically synthesize or evaluate an infinite combinations of arbitrary wildcard string manipulations.

2. **First-Match Ordering Semantics (Rule Shadowing):**
   The TEAL runtime daemon enforces policies using compiled precedence and ordering, where the first matching rule in evaluation order dictates the decision (`Allow` / `Deny` / `Need_Approval`).
   In the current PoC translation layer, if policies are generated as a flat collection of logical relations rather than a strict ordered sequence (`util/ordering`), complex "shadowing rules" (e.g., a loose Allow rule placed below a strict Deny rule) might lead to semantic discrepancies between the mathematical proof and the actual kernel enforcement.

**Recommendation for Architects:**
Formal verification via Alloy should be leveraged to detect **structural rule conflicts, unreachable configurations, and role-graph violations**, rather than relying on it as an absolute guarantee against runtime string-injection evasions.

---

## 13. Generating Policy Drafts from Audit Logs

TEAL can use audit logs to generate candidate policy rules. This is useful during PoC tuning because administrators can observe real system behavior first, then convert repeated or denied patterns into reviewable policy drafts.

A pragmatic workflow for creating policy rules is as follows:

1. Collect audit logs.
2. Generate candidate rules with `teal-logview profile`.
3. Review and minimize generated rules manually.
4. Run schema validation and dry-run checks.
5. Apply the reviewed rules through the normal MPA-protected policy update workflow.

Generated policies are drafts only. A denial is not evidence that permission should be granted. Separate legitimate workload requirements from intended denials and unexplained events; review the actual operation, subject, target, and relevant policy and context. Validate candidate rules in the separate representative environment and apply them through the authorized staging workflow in section 9. Never copy generated drafts directly into the active policy tree.

```bash
# Generate allow-rule candidates from recent denied or unmanaged events
teal-logview profile --since 1h --target allow-draft --deny-only > policy-draft.json

# Generate anti-storm / silent_io candidates from frequent noisy events
teal-logview profile --since 1h --target anti-storm --threshold 1000 --optimize > anti-storm-draft.json

# Optimize / merge redundant rules in a generated draft
teal-logview optimize policy-draft.json --annotate-reason > policy-draft.optimized.json
```

For production use, generated rules should be treated as starting points for policy authoring, not as automatically trusted allow rules. Current profiling excludes explicit missing ticket metadata, RESPONSE_ERROR and MPA_EPOCH_REJECTED; EPOCH_MISMATCH cannot generate an allow draft. These filters are not a substitute for manual review of historical and incomplete evidence. Review only representative, correctly scoped boot/time segments.

---

## 14. Incident response and recovery

TEAL is designed to retain protection for critical operations covered by the committed Kernel Guard when decision service is unavailable in ENFORCE. It does not make teald impossible to stop. Unexpected termination, loss of monitoring and unexplained denials require investigation even if the daemon restarts automatically.

### 14.1. Detect and classify the event

Normal ENFORCE operation should have been qualified in a separate environment (section 10). Treat unexpected policy denials as security or operational anomalies that require investigation; a denial is not proof of an attack. Distinguish intended negative tests, legitimate work rejected after a change, suspected compromise, and failure of the authorization or audit infrastructure.

| Observation | Initial interpretation |
| --- | --- |
| ACCESS_DENIED / unexpected DENY notification in ENFORCE | Review the actual operation, identity, target, rule, context and authorization path; do not automatically add an ALLOW rule |
| TEAL_SHUTDOWN_ALERT, cause=SIGINT or SIGTERM | External termination observed by Supervisor; not MPA-authorized SHUTDOWN |
| TEAL_SHUTDOWN_END, result=INCOMPLETE, or no terminal report | Cleanup or persistence is failed or unconfirmed; inspect current service state and evidence |
| Daemon missing, unexpected PID change, repeated restart or missed health check | Decision service may be unavailable; investigate even if no notification arrived |
| Guard mismatch, epoch inconsistency, daemon_ready=false or stuck transition | Protection/readiness cannot be inferred from service running status; investigate before returning to service |

Use independent monitoring outside the potentially affected host's administrative trust boundary for daemon availability, unexpected restart, missing heartbeat or evidence flow, and notification failure. The example service does not implement an external heartbeat collector. Configure and validate external monitoring for the deployment; report a known maintenance window but continue monitoring. A local structured alert is not proof of remote delivery. Missing email or audit records do not establish that no incident occurred.

### 14.2. Contain and preserve evidence

Use the restricted operating environment in section 8.1 for investigation and recovery as well as planned maintenance.

1. If compromise or loss of protection is suspected, promptly restrict network access using trusted controls independent of the affected host/teald. Allow only the designated maintenance access as required; verify the restriction, retain an independent console, and do not rely on future TEAL-NET functionality.
2. Quiesce affected ordinary workloads and scheduled activity where possible without losing necessary evidence or impairing essential recovery access. Escalate to the responsible security officer and OS operator. Preserve trusted access; do not assume existing sessions from the affected host remain trustworthy.
3. Record the time window, boot identity, service invocation/PID, restart count, daemon and kernel state, known-good policy and software identities. Preserve relevant audit JSONL (including rotated segments where available), service and kernel journal, and notification state in an approved evidence location. Keep the original records and restrict access; they may contain sensitive details. Use an independently collected copy or trusted recovery environment when local integrity is in doubt.
4. Investigate before restarting, modifying policies or deleting state, unless urgent containment or availability requirements justify an immediate action. Document any such action and resulting evidence gap. Do not use STOP merely because normal operations are failing; lowering ENFORCE requires an authorized, isolated maintenance decision. FLUSH is neither network lockdown nor revocation of all open resources.

From a trusted OS operator session or console, collect read-only diagnostics as available:

```bash
date -u
cat /proc/sys/kernel/random/boot_id
uname -r
cat /sys/kernel/security/lsm
sudo systemctl show teald.service \
    -p MainPID -p ActiveState -p SubState -p Result \
    -p ExecMainCode -p ExecMainStatus -p NRestarts
sudo journalctl -u teald.service -b --utc --no-pager
sudo journalctl -k -b --utc --no-pager
```

If the incident occurred in a previous boot, identify and collect the corresponding retained boot journal rather than only the current boot. If teald is reachable, authorized management users perform the status, Guard and pending-request checks in section 8. If it is absent, teal-cli cannot verify the kernel Guard through teald: use the last trusted verification, kernel evidence and later recovery checks, and record present state as unconfirmed where necessary. Local results from a compromised host are not independent proof of integrity.

### 14.3. Understand the Kernel Guard failure boundary

Loss of the registered Netlink session does not itself perform STOP or switch ENFORCE to AUDIT. The kernel closes daemon readiness, invalidates the active decision epoch and old tickets (including cached authorization), and retains the last committed Guard and runtime mode. The disconnect handler also schedules queue/cache cleanup. ENFORCE fallback uses the committed Guard and epoch/transition checks rather than reevaluating the entire user-space policy.

| ENFORCE fallback classification | TEAL decision |
| --- | --- |
| PROTECTED (target and operation covered by committed Guard) | DENY |
| UNPROTECTED (reliably classified outside the Guard scope) | ALLOW by TEAL; ordinary OS controls still apply |
| UNKNOWN (e.g. no valid matching-epoch Guard for classification) | DENY |
| TRANSITION_OR_EPOCH (fallback blocked by transition or epoch change) | DENY |

This table describes the fallback decision path, not all LSM requests or all Linux operations. Do not assume all normal activity will remain available during a transition. Do not assume the same protection in AUDIT. Guard coverage depends on the actual compiled operation/target masks and installed hooks, not on the resource name alone; non-Guard user-space policy restrictions may not be applied while its decision service is absent. An ALLOW from TEAL is not proof of syscall completion.

C5c6 verified, using disposable test resources and the C5b5c kernel with READY v8, denial of protected WRITE and UNLINK for both an ordinary test user and effective UID 0, invalidation of a still-unexpired approved READ ticket, and continued availability of selected nonprotected operations. Following the explicit operation-mask correction, MPA WRITE/UNLINK entries no longer expand to unrelated READ/EXECUTE/CONNECT solely because they contain multiple actions. Recovery of teald, SSH and sudo was verified for that configuration. These results do not qualify every root operation, host configuration or abrupt failure mode.

Kernel journal markers such as teald disconnected, All queues and ticket caches flushed, and GUARD_FAILURE with reason=RECOVERING and a classification/verdict help correlate this state. GUARD_FAILURE diagnostics are rate-limited; they are not a complete per-operation audit trail. Requests while teald is absent may not appear in JSONL or generate DENY email later. Preserve the kernel journal separately and record the monitoring gap.

### 14.4. Recover trusted operation

If software, policy or credentials may have been compromised, first establish integrity from a trusted recovery environment or independent records. Restore verified software and configuration, and resolve credential compromise through the site's approved process. A successful restart on an untrusted host or a matching Guard digest alone does not establish that compromise has been removed.

For an isolated daemon/service failure on an otherwise trusted host:

1. Investigate the cause using the journal and section 16. If systemd already recovered the service, do not start another instance. If inactive, and the underlying failure is resolved, use the trusted OS service manager to start the verified daemon. Refer to section 8.1.4 for the commands and startup checks.
2. On the same running ENFORCE kernel, expect recovery to retain ENFORCE. The startup implementation verifies the previous committed Guard digest and epoch before making the new generation operational. If the configuration or compiled Guard differs, recovery can be rejected; do not try to force replacement or relax Guard solely to pass startup. Investigate differences against the known-good policy, binaries and configuration. Use an approved controlled recovery procedure if normal management cannot proceed.
3. Verify DAEMON_READY, managed worker initialization, expected mode, settled startup state and the new Epoch. Obtain fresh eligible administrator/officer logins and re-register existing keys if necessary. Old registered sessions, pending requests and tickets are not a basis for renewed authorization. Check the active policy and GUARD_VERIFY from section 8.
4. Confirm normal workload access, intended denials on safe probes, fresh MPA when required, and audit/notification/monitoring function (section 10). Confirm root cause and any unverified evidence or operation is addressed according to the incident response plan. Do not automatically issue START or STOP just because teald restarted; check the actual kernel mode.
5. If an OS reboot is required, preserve evidence first where possible; verify the selected kernel, LSM and boot identity after reboot. A fresh boot starts in AUDIT: verify the previously qualified configuration and readiness, then use authorized START before claiming ENFORCE protection. If software or policy changed, perform the separate qualification required by section 10. Use the trusted recovery console and approved boot procedure. Booting a trusted stock kernel can be a last-resort availability measure in an isolated recovery environment; it is not equivalent TEAL protection. Record the loss of protection, and restore the qualified TEAL configuration before resuming normal operation.

Keep isolation and monitoring until the intended protection and normal service are verified again and the responsible operators authorize return to service. If integrity or availability cannot be established, retain isolation and escalate. See [C5c6 verification](./specs.jp/TEAL_開発ドキュメント/C5c6-verification-report.md) for the tested failure/recovery cases and their limitations.

### 14.5. Example: SSH service recovery

For SSH startup or connection failure in the reference Ubuntu environment, retain a trusted console and investigate the service, socket, generator and TEAL policy decisions:

```bash
sudo ss -lntp 'sport = :22'
sudo systemctl status ssh.service ssh.socket --no-pager -l
sudo journalctl -b -u ssh.service -u ssh.socket --no-pager
```

Adapt the port and unit names to the actual installation. Check generator errors even if daemon-reload exits zero. Distinguish an SSH configuration or OS failure from an intended TEAL denial. A legitimate operation blocked by policy requires a narrow, separately validated correction through the authorized policy update procedure (sections 9–10). Do not disable protection to silence the error.

After authorized recovery and correction of the underlying problem, the following may restore the reference Ubuntu socket-activated setup:

```bash
sudo systemctl reset-failed ssh.service ssh.socket
sudo systemctl daemon-reload
sudo systemctl start ssh.socket
sudo systemctl start ssh.service
```

Reset failed state only after investigating the failure. Use the applicable service activation method for the installation, and verify fresh SSH/SCP and eligible management login contexts from trusted sources before closing the recovery console or releasing maintenance restrictions. The earlier Test 17 confirmed targeted SSH recovery, not full unattended-upgrade safety (section 10).

## 15. Known limitations

This guide describes the current PoC and the scope of its tests, not a production security certification. The C3/C4/C5 implementation and regression work addressed several of the earlier open issues. The remaining boundaries must be evaluated separately for each deployment.

| Area | Implemented or verified boundary and remaining work |
| --- | --- |
| Kernel and boot trust | Arbitrary kernel compromise, boot chain compromise and privileged alteration outside the implemented hooks are outside the blanket guarantee. Assess the actual trusted boot and protected boot files separately. |
| Resource identity / RIM | Alias-resistant management UNIX socket identity and broader resource/namespace identity protection remain incomplete. Path/operation rules alone do not cover every alias, replacement, namespace mutation or already-open file descriptor/connection. |
| Management login / PAM | Verified management login context and session lifecycle checks are implemented and regression-tested for defined cases; STATUS and NETLINK_STATUS are daemon-gate exceptions. This does not certify every PAM service, PID/FD race, namespace case, or all root-originated activity. |
| Epoch / policy updates | START/STOP/FLUSH and recovery have epoch-bound transitions and ticket invalidation. POLICY_UPDATE remains rejected in ENFORCE pending the full policy-update decision barrier; use the staged AUDIT workflow. |
| Ticket and audit correlation / INFO accounting | C4 and C5 improved epoch/time correlation and Slow Path metadata; C5e measures INFO generation, transmission, RX, Audit and Evidence outcomes. It does not guarantee lossless delivery, individual syscall tracking or durability. Real kernel fault injection and KUnit execution remain outstanding. Preserve boot identity and do not reconstruct missing evidence as confirmed operations. |
| Shutdown / persistence | Ordered worker drain, Evidence synchronization, Notification persistence and MPA SHUTDOWN were implemented and validated in C5c6. That test used orderly termination and AI disabled. SIGKILL, OOM, power loss, disk failures and every admitted/in-flight boundary are not covered by a general persistence guarantee. |
| Guard / service availability | Selective ENFORCE fallback is verified for tested targets and operations. A privileged attacker may stop or interfere with teald/service recovery. Guard coverage is not full user-space policy enforcement during daemon absence. Independent containment and monitoring remain necessary. |
| Network / TEAL-NET | Named UNIX CONNECT authorization and restricted abstract IPC caching are implemented; full IP/port policy, alias-resistant endpoint identity and automatic maintenance/recovery network restrictions are future work. Use independent network controls. |
| Platform and workload qualification | Workstation ENFORCE, comprehensive unattended-upgrade replay, long-term workload coverage, and the specific approved SSH configuration WRITE test (Test 17.10b) remain unqualified. C5b5 verified other MPA operations; do not generalize those cases. |
| Optional AI and mail | C5c5e covered bounded AI/notification shutdown cases; C5c6 used AI disabled. Provider failures, SMTP acceptance vs final delivery, and deployment-specific credentials, independent monitoring and network restrictions must be validated in the intended environment. |

See the current specifications, [C5b5 verification](./specs.jp/TEAL_開発ドキュメント/C5b5-verification-report.md), [C5c6 verification](./specs.jp/TEAL_開発ドキュメント/C5c6-verification-report.md) and development-backlog.md for the implementation history and pending work. Historical backlog entries may reflect an earlier implementation baseline; use the associated verification reports to establish the current tested scope.

## 16. Troubleshooting

Use the trusted containment and evidence-preservation procedure in section 14 when protection is uncertain or compromise is suspected. Begin with read-only observations; do not loosen DAC/ACL, role, MPA or Guard rules to clear a symptom. The following messages are examples from the implementation or tested environment; wording can differ by version.

| Symptom / message | What to check / next action |
| --- | --- |
| CLI: failed to connect to teald / No such file or directory | Check the service PID/state, startup journal, socket existence and configured paths, kernel/READY compatibility. If absent, CLI Guard verification is unavailable; do not infer AUDIT. |
| Shell: Permission denied executing teal-cli (rc=126) | Check actual UID, file/dir DAC and TEAL execution policy evidence. This is distinct from a daemon rejection after connection. |
| LoginUidMismatch / LoginContextRejected / SessionNotRegistered | Check actual direct login UID, terminal and registered PAM session, source restrictions and daemon restart history. Establish a fresh permitted login; sudo/su does not substitute for it. |
| GUARD_VERIFY control is not configured / not permitted for this UID | Check active management control, non-root permitted role and registered login. Use the approved policy update procedure if a control is absent. |
| Guard mismatch / ENFORCE recovery blocked | Preserve current evidence, verify the prior known-good policy, compiled manifest and runtime state. Do not replace an active Guard implicitly, repeat START/STOP blindly, or bypass the synchronization check. |
| Systemd 203/EXEC / unexpected restart loop | Verify executable installation, service/unit/drop-ins, dependency and kernel/LSM denial evidence. C5c6 found an excessive Guard operation mask that interfered with recovery; the correction was verified, but 203/EXEC has multiple possible causes. Investigate before resetting failure state or attempting another start. |
| SHUTDOWN requires AUDIT mode / kernel AUDIT and READY | Verify actual mode and lifecycle readiness. Use the distinct MPA STOP workflow only in a prepared maintenance environment. |
| MPA rejected / audit_id mismatch / request expired | Review the current pending request, epoch, eligible initiator/approver, independent approval and timeout. Never reuse a denied, expired or previous-generation request. |
| POLICY_UPDATE in ENFORCE is not supported | ENFORCE replacement is intentionally unavailable; validate changes separately and use the authorized AUDIT update procedure. |
| STAGE_INIT: staging already contains files | Review existing staged edits. Use --force only for deliberately authorized discard, not as a routine error recovery step. |
| TICKET_ADD skipped / suspended during epoch transition | Check login context, epoch transition and queue state; an optional cache issuance failure does not by itself prove denial of the original operation. Check actual response and evidence. |
| Unexpected ACCESS_DENIED / EACCES | Inspect the actual request action, subject, target/destination, rule and contextual constraints, and OS permissions. Decide whether it is intended rejection, a legitimate workload issue or anomalous activity; do not blindly allow. |
| Increasing drops, queue backlog or prolonged DRAIN | Check workload, buffer/queue health, audit disk capacity and worker/journal reports. With C5e inspect info-health freshness and per-stage outcomes; transport drops/overruns are not exact INFO loss counts. Keep protection prerequisites and investigate; a wait-settle success alone is insufficient. |
| No notification received / missing evidence | Check daemon and mailer status, evidence/notification reports and independent monitoring; missing delivery is not proof that no DENY occurred. See section 11. |

For build/toolchain failures, check the pinned versions and `make rustavailable` in the Build Guide. Review JSON syntax, schema, ownership and ACLs in a private working copy where possible; a syntax check alone does not establish valid semantics. For diagnosis of a specific denial, filter the audit records to the actual time, boot context, Epoch, path or ticket as applicable (section 11). Validate an operational or policy change in the representative isolated environment before deployment, and use the readiness checks in section 8 to confirm recovery.

## Appendix A. Optional AI Interface

AI analysis is an advisory consumer of audit events, not a policy decision authority. DENY notifications do not require AI. AI-generated assessments must not automatically authorize or deny operations, grant tickets or modify policy. The distribution includes `examples/teal.d/ai.json` separately from the nine reference policy files; keep `enabled: false` unless explicitly evaluating AI. See Build Guide Appendix D for installation.

### A.1 Configuration reference

The runtime configuration path is `/etc/teal.d/ai.json`, as defined by `AI_CONFIG_PATH` in `src/teald/src/ai/mod.rs`.

| Field | Supplied value | Operational meaning |
| --- | --- | --- |
| version | 1.0 | Configuration version |
| enabled | false | Opt-in AI analysis |
| provider | gemini | Selected adapter when enabled |
| ollama.endpoint | http://127.0.0.1:11434 | Local inference endpoint |
| ollama.model | qwen3:1.7b | Local model example |
| groq.model | openai/gpt-oss-20b | Cloud model example |
| gemini.model | gemini-3.8-flash | Cloud model example |
| *.timeout_seconds | 120 | Provider timeout setting |
| collector.window_seconds | 60 | Collection window setting (seconds) |
| collector.max_events | 4096 | Collection event limit setting |
| collector.event_queue_capacity | 8192 | Event queue capacity setting |
| collector.analysis_queue_capacity | 2 | Analysis queue capacity setting |

These values reproduce the supplied configuration. They are not recommended capacity guarantees; the collector batches within the configured window/event limits and forwarding is nonblocking; full or closed queues can omit events or batches from AI analysis. Provider timeout and storage/notification capacity must be qualified for the deployment. The local Ollama integration tests in the Build Guide are the existing documented test path. Cloud model availability, API quotas, accepted model IDs must be verified before enabling a cloud provider.

### A.2 Data boundary and credentials

Prefer a local provider when audit records must stay on the host. A cloud provider can receive sensitive audit-derived information such as paths, process information or identifiers. Review the actual outbound payload, redaction, retention, access control, network policy and organizational authorization before enabling it. Treat audit content and model output as untrusted input; validate structured responses and corroborate findings with representative event IDs. Do not send credentials or private keys to a model. Store cloud API keys outside JSON and Git, using restricted service configuration. The Gemini adapter reads `GEMINI_API_KEY`; the Groq adapter reads `GROQ_API_KEY`. Each rejects missing or empty keys. See Build Guide Appendix D for the optional systemd EnvironmentFile setup. SMTP credentials remain separate.

### A.3 Verification and recovery

Enable AI first in an isolated AUDIT environment. Record provider, model, settings and TEAL commit. Check initialization, READY, actual mode, audit processing, analysis results, queue/backpressure indicators, resource use and notification delivery if configured. Test timeout, provider outage, invalid credentials/configuration, malformed responses and queue saturation separately; verify that authorization and evidence collection remain correct. Do not infer successful AI notification from a DENY email. The available daemon startup source propagates errors from `ai::init_ai()`; invalid AI initialization can therefore prevent daemon startup. Runtime isolation and failure behavior require explicit regression testing, not an unconditional availability guarantee.

To disable AI, restore `enabled: false` through the staged and MPA-approved configuration procedure in section 9. Remain in restricted AUDIT, complete the independent MPA SHUTDOWN (section 8.1), remove unneeded cloud credentials/drop-ins and start the daemon as described in Build Guide Appendix D. Do not use a routine OS service restart as a substitute for SHUTDOWN. Confirm READY, mode, audit flow and new trusted logins; daemon restart invalidates previous PAM registrations. Preserve evidence before recovery. Do not weaken policy to permit model connectivity. C5c5e exercised controlled AI cancellation, queue pressure, persistence and notification handoff failure cases; cloud-provider and full mail delivery qualification for the deployed release remains separate.

### A.4 Analysis evidence and maintenance shutdown

The current AI collector selects eligible Slow Path ALLOW/AUDITONLY evidence, not the full audit stream: Fast Path, kernel rejection, RESPONSE_ERROR and MPA_EPOCH_REJECTED are excluded, as are recognized unmanaged and selected management records. This is not a comprehensive attack detector. Compare any assessment against the original evidence. AI forwards asynchronously after the Evidence write path and can drop input under pressure; lack of an anomaly result does not mean lack of an attack.

Analysis results are stored separately in `/var/log/teal/ai-results.jsonl`; each result includes provider, input window/count and source_event_ids for correlation. The append path synchronizes its data, independently of the audit writer. Review result persistence and AI notification submission separately. Keep both logs protected.

During normal shutdown, stop new provider analysis, cancel unresolved analysis and account for skipped, dropped or cancelled events/batches. Results already acquired are processed for persistence and notification submission within the shared shutdown deadline. Inspect TEAL_AI_DRAIN and its input, collector and analysis reports, including skipped/cancelled work, analysis failures, saved/save_failed and notification outcomes. A clean shutdown may intentionally leave unanalysed events; their audit evidence is not a guarantee of automatic AI replay. Pending notifications are handled by the downstream recovery mechanism in section 11.6. Do not reopen provider connectivity only to finish analysis in a restricted maintenance environment.

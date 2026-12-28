# TEAL server reference configuration (PoC)

This nine-JSON reference configuration is derived from the configuration exported from the Ubuntu 24.04.5 QEMU guest running Linux 6.8.12-teal after Test 17. It contains six policy files and 53 rules. C5 adds explicit guard_verify and shutdown controls to management.json. The historical Test 17 policy hash (not the hash of this revised bundle) is `6f2dc3f9b4765ca8d398717dcb42f56913cc4ad871d73a1444a970e64ad31393` (not independently recomputed here). Historical reference code: `81a1563`; Test 17 documentation: `70a2d17`. These are not the current C5 implementation revision.

**AUDIT first. Not a production-ready universal policy.** Copy the configuration to a private working directory, adapt it, and install following [Build Guide](../../docs/build-teal-system.md). See [Operational Guide](../../docs/operational-guide-poc.md) for policy adaptation, MPA, validation and recovery. Never overwrite an active installation with these files; use the approved policy update workflow.

| Setting | Reference value / adaptation |
|---|---|
| roles.json | root 0 = system_admin; 1000 = security_officer; 1001 = admin; 1002 = user; map actual accounts; sysadmin 1003 used sudo in the guest |
| system_type | server in every policy file; workstation requires additional GUI service permissions and validation |
| 00-teal-core.json | bash, less, vim.basic and installed TEAL executable paths |
| 10-platform-trust.json | actual boot kernel/initrd paths, PAM, sudo, sshd and systemd executable paths |
| 40-security-notification.json | mailer UID 999; adapt to actual UID if enabled |
| management.json | START and NOTIFY without MPA; STOP, POLICY_UPDATE, FLUSH and SHUTDOWN with one security_officer approval; GUARD_VERIFY for non-root admin/officer without MPA |

The six files are loaded in bundle order. Keep the reference order and overlapping rules until their effects have been reviewed and retested. In particular, 31-enforce-prerequisites.json permits some sudo reads without registered login context. Management daemon commands require verified login context except STATUS and NETLINK_STATUS. This does not imply all local CLI commands or OS operations are session-bound. Socket alias protection (RIM), full workstation ENFORCE, full unattended-upgrade regression, and the specific approved SSH configuration WRITE test remain outstanding. The optional mailer.json template is included separately from the nine reference JSON policy files; no notifications.json is needed in the tested configuration. SMTP credentials are not included. If notification delivery is not installed, remove 40-security-notification.json from the working bundle and omit that file when deploying; retain the socket-deny rule. This variant requires its own AUDIT verification. Never commit credentials or private BLS keys.

STOP transitions to AUDIT; it does not terminate teald. For planned maintenance, independently restrict network access and ordinary workloads, perform MPA STOP if necessary, verify Guard and READY, then perform a separate MPA SHUTDOWN and check completed shutdown (exit status 42). Do not use a routine systemd restart as the authorized maintenance path. Kernel Guard provides selective protection during daemon absence, not complete enforcement or network isolation. For return to operation, follow the Operational Guide's readiness, login, AUDIT and ENFORCE checks. The reference unit uses Restart=always and suppresses restart on exit status 42; explicit OS service stop and unexpected daemon termination are not MPA authorization.

## Optional email notifications

Create the dedicated non-login `teal-mailer` account, adapt its UID in `40-security-notification.json`, and edit the example sender and recipient in `mailer.json`. Install the binary and the units in `examples/systemd/` using the Build Guide. Enable only `teal-mailer.socket`; configure the two encrypted systemd credentials on the target host. Grant traversal of `/etc/teal.d` and read permission on `mailer.json` only; do not add the mailer to TEAL administrative groups. The supplied `teald.service` is the basic non-AI unit from the guide. The mailer units match the tested guest. Test 17 confirmed DENY delivery; fresh installation using this package and AI delivery remain unverified.


## Optional AI Interface

`ai.json` reproduces the supplied AI configuration with `enabled: false`. It is a separate template, not a policy file or a bundle entry. Basic TEAL and DENY notifications do not require AI. To enable analysis, follow Build Guide Appendix D and Operational Guide Appendix A. The current loader path is `/etc/teal.d/ai.json`. Cloud adapters use `GEMINI_API_KEY` or `GROQ_API_KEY` and reject missing or empty keys. The cloud model names are examples, not verified current service availability. Do not commit keys. The base teald.service deliberately has no mandatory AI EnvironmentFile. Existing installations change optional JSON through the staged workflow; the directory hash includes these JSON files but does not cover external secrets or validate provider settings. Apply startup-only changes using authorized SHUTDOWN and subsequent verified startup.

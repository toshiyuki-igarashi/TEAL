# Linux 6.8.12 — TEAL AF_UNIX integration

This directory tracks the Linux-core delta rather than a second full
copy of the upstream source. Apply patches only to the verified source
version, not to a different Linux release by replacing its AF_UNIX file.

## 0001: CONNECT invocation scope (C6a3c1b)

- Base `net/unix/af_unix.c` SHA-256:
  `5708c683c7ec6905834936e26dcf99ac1b3f2687683f1c16cb12f6af90a5a98c`
- Patched `net/unix/af_unix.c` SHA-256:
  `928976d33091dee47dea7ec1dba661ed4fe20f54570d76957748b9ade10cd1bf`
- Copy the matching TEAL `kernel/include/linux/teal_rim_scope.h` and
  `kernel/security/teal/teal_lsm.c` into the Linux source tree.
- Review the patch and run `git apply --check` before applying it.
- Recheck the resulting source hash; build both AF_UNIX and TEAL objects,
  then the complete kernel to verify symbol linkage. Do not deploy a
  partially integrated build.

C6a3c1b establishes the invocation ownership and synchronous cleanup
boundary only. It records the original address classification before BPF
rewrite; production CONNECT does not allocate, arm or consume a RIM
proof, issue RIM requests, or change authorization decisions in this
phase. The enforcement stage will integrate the final peer check.

Patch files retain unified-diff context whitespace. The local
`.gitattributes` excludes patch text from ordinary repository whitespace
checks; the applied Linux source delta must still pass its own checks.
Do not use whitespace-fixing options that modify the nested patch.

## 0002: CONNECT invocation-local final commit (C6a3c2c)

Apply only after 0001, in numeric order:

- Base (0001-applied) `net/unix/af_unix.c` SHA-256:
  `928976d33091dee47dea7ec1dba661ed4fe20f54570d76957748b9ade10cd1bf`
- Patched `net/unix/af_unix.c` SHA-256:
  `c33f1bb35b961ad4516807a04c51a26462c7108c38db7f760f816282d4daa213`

Copy the matching TEAL header and LSM source. The three-line addition
passes the actual client, listener and owning invocation to TEAL after
the existing LSM hook succeeds, before the original connection state
updates. The same error path releases the UNIX state locks and performs
normal Linux cleanup. Neither the standard LSM interface nor shared
kernel structures change. TEAL-disabled builds use a no-op inline stub.

The final check nests daemon_state_lock inside the existing listener and
client UNIX state locks. It does not allocate, perform VFS lookup, wait,
send Netlink messages, log or release references. References are released
by the 0001 wrapper after all UNIX state locks are released.

C6a3c2c intentionally leaves the live bridge inactive in the TEAL source.
Enable only with dedicated early authorization, ordinary-route exclusion,
notification-owner handling and compatibility validation in C6a3c3.
This patch alone does not close the management socket alias gap.

## 0003: scoped CONNECT admission return (C6a3c3a)

Apply only after 0001 and 0002, in numeric order:

- Base (0002-applied) `net/unix/af_unix.c` SHA-256:
  `c33f1bb35b961ad4516807a04c51a26462c7108c38db7f760f816282d4daa213`
- Patched `net/unix/af_unix.c` SHA-256:
  `97d2e71cf362a340a5a931f2cbc7a37281a57527094d64e80146d559b75466e8`

The scope-begin bridge now returns an error if scoped admission fails.
The original out path and invocation wrapper perform cleanup, before
BPF rewriting, peer lookup or connection state changes on this error.
The matching header and LSM source are required. Disabled-TEAL builds
return zero. The standard Linux LSM interfaces are unchanged.

When the common source-level activation switch is enabled, the early
TEAL socket_connect hook delegates only canonical management AF_UNIX
STREAM requests to scope admission, independently of mode. Scope
admission selects the AUDIT-only or dedicated ENFORCE lane, never both.
The AUDIT lane cannot become an ordinary ENFORCE request on a race.
Other requests retain the original early hook. Kernel-created sockets
and other ordinary bypass subjects cannot acquire dedicated proofs
in ENFORCE at this stage; authenticated NOTIFY owner handling follows.

C6a3c3a keeps the shared activation switch at zero. Do not enable it
before the remaining owner, lifecycle, diagnostic and compatibility
work has been integrated and verified.

## C6a3c3b: local NOTIFY owner authorization (no new core patch)

Keep 0001, 0002 and 0003 unchanged. Only the TEAL LSM source changes.

In stable ENFORCE, the canonical NOTIFY request from the registered
daemon owner can enter a separate local proof lane. The owner check uses
the existing pinned TGID object and generation under daemon_state_lock,
not a numeric PID, UID, program name or ordinary exemption alone.
No pending request, request ID, RIM_APPROVE response or ticket is
generated. The proof remains invocation-local and must match the actual
listener, role, referred inode, task, client, credentials, epoch and
generation at commit; current owner identity is checked again.
Owner ADMIN/PAM requests cannot use this lane. Kernel clients cannot
acquire either management proof in ENFORCE. A failed local grant never
falls back to ordinary or dedicated authorization. Stable AUDIT retains
non-enforcement.

This is the existing post-registration trust boundary, not new daemon
registration authentication or independent listener-origin attestation.
The fixed-name and filesystem protection assumptions of C6a2 remain.
Final decision reporting is deferred to C6a3c3c. The common activation
switch stays zero until diagnostic, lifecycle and compatibility work is
complete; no deployed behavior is changed by this stage alone.

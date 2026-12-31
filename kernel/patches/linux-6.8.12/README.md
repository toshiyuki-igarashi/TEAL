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

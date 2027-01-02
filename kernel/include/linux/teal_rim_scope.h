// SPDX-License-Identifier: GPL-2.0-only
#ifndef _LINUX_TEAL_RIM_SCOPE_H
#define _LINUX_TEAL_RIM_SCOPE_H

#include <linux/types.h>

struct socket;
struct sock;
struct sockaddr;
struct teal_rim_proof;

#ifdef CONFIG_SECURITY_TEAL
/* Observation values fixed by RIM_FINAL payload v1; not authorization state. */
enum teal_rim_final_stage {
	TEAL_RIM_FINAL_NONE = 0,
	TEAL_RIM_FINAL_ADMISSION = 1,
	TEAL_RIM_FINAL_COMMIT = 2,
	TEAL_RIM_FINAL_END = 3,
};

enum teal_rim_final_outcome {
	TEAL_RIM_FINAL_DENY = 1,
	TEAL_RIM_FINAL_ALLOW = 2,
	TEAL_RIM_FINAL_BYPASS_AUDIT = 3,
	TEAL_RIM_FINAL_BYPASS_DISABLED = 4,
	TEAL_RIM_FINAL_NOT_REACHED = 5,
};

enum teal_rim_final_reason {
	TEAL_RIM_FINAL_UNSPECIFIED = 0,
	TEAL_RIM_FINAL_ROUTE_DENIED = 1,
	TEAL_RIM_FINAL_CAPTURE_FAILED = 2,
	TEAL_RIM_FINAL_REQUEST_BUILD_FAILED = 3,
	TEAL_RIM_FINAL_REQUEST_ADMISSION_FAILED = 4,
	TEAL_RIM_FINAL_REQUEST_PUBLICATION_FAILED = 5,
	TEAL_RIM_FINAL_RESPONSE_DENIED_OR_UNAVAILABLE = 6,
	TEAL_RIM_FINAL_RESPONSE_INTERRUPTED = 7,
	TEAL_RIM_FINAL_PROOF_ARM_FAILED = 8,
	TEAL_RIM_FINAL_OWNER_ARM_FAILED = 9,
	TEAL_RIM_FINAL_UNKNOWN_PEER = 10,
	TEAL_RIM_FINAL_RUNTIME_INVALID = 11,
	TEAL_RIM_FINAL_ROLE_MISMATCH = 12,
	TEAL_RIM_FINAL_PROOF_INVALID = 13,
	TEAL_RIM_FINAL_IDENTITY_MISMATCH = 14,
	TEAL_RIM_FINAL_EXPLICIT_CONSUMED = 15,
	TEAL_RIM_FINAL_OWNER_CONSUMED = 16,
};

enum teal_rim_final_origin {
	TEAL_RIM_FINAL_NO_ARMED_PROOF = 0,
	TEAL_RIM_FINAL_EXPLICIT = 1,
	TEAL_RIM_FINAL_OWNER = 2,
};

struct teal_rim_final_runtime {
	u64 generation;
	u32 epoch;
	u32 rx_portid;
	bool enforce;
	bool ready;
	bool transitioning;
	bool disabled;
};

struct teal_rim_final_inode {
	u64 ino;
	u32 dev; /* same kernel dev_t representation as REQ */
	bool observed;
};

/* Pointer-free, fixed-size snapshot. Only the owning invocation writes
 * it; no reference or authorization may be derived from these fields.
 * Zero means absent only for fields with an explicit validity contract.
 * Event IDs identify observations only, never authorization.
 */
struct teal_rim_final_snapshot {
	struct teal_rim_final_runtime selection, terminal;
	struct teal_rim_final_inode candidate, peer;
	u64 request_id, request_generation;
	u64 event_time_ns, event_id;
	u32 request_epoch;
	u32 pid, tgid, uid, euid;
	int requested_role, peer_role, request_role, route;
	int stage_errno, capture_errno;
	enum teal_rim_final_stage stage;
	enum teal_rim_final_outcome outcome;
	enum teal_rim_final_reason reason;
	enum teal_rim_final_origin origin;
	bool selected, sealed, admission_observed, peer_observed;
};
#endif

/* Zero-initialize once in the AF_UNIX invocation owner. Do not copy.
 * The proof, if attached, is owned exclusively until scope_end().
 * No references to this object may survive the owner returning.
 */
struct teal_rim_connect_scope {
	struct teal_rim_proof *proof;
	int requested_role;
	int capture_status; /* candidate identity result */
	bool begun;
	bool closed;
#ifdef CONFIG_SECURITY_TEAL
	bool publish_audit; /* set only by the production scope entry */
	struct teal_rim_final_snapshot audit;
#endif
};

#ifdef CONFIG_SECURITY_TEAL
int teal_rim_scope_begin(struct teal_rim_connect_scope *scope,
			  const struct socket *sock,
			  const struct sockaddr *address, int addrlen);
/* Called after standard LSM approval with both UNIX state locks held. */
int teal_rim_scope_commit(struct teal_rim_connect_scope *scope,
                          struct sock *client, struct sock *other);
void teal_rim_scope_end(struct teal_rim_connect_scope *scope);
#else
static inline int
teal_rim_scope_begin(struct teal_rim_connect_scope *scope,
		     const struct socket *sock,
		     const struct sockaddr *address, int addrlen)
{
	return 0;
}
static inline int
teal_rim_scope_commit(struct teal_rim_connect_scope *scope,
                      struct sock *client, struct sock *other)
{
	return 0;
}
static inline void teal_rim_scope_end(struct teal_rim_connect_scope *scope)
{
}
#endif

#endif /* _LINUX_TEAL_RIM_SCOPE_H */

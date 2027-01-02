// SPDX-License-Identifier: GPL-2.0-only
#ifndef _LINUX_TEAL_RIM_SCOPE_H
#define _LINUX_TEAL_RIM_SCOPE_H

#include <linux/types.h>

struct socket;
struct sock;
struct sockaddr;
struct teal_rim_proof;

/* Zero-initialize once in the AF_UNIX invocation owner. Do not copy.
 * The proof, if attached, is owned exclusively until scope_end().
 * No references to this object may survive the owner returning.
 */
struct teal_rim_connect_scope {
	struct teal_rim_proof *proof;
	int requested_role;
	int capture_status; /* observation only until RIM enforcement */
	bool begun;
	bool closed;
};

#ifdef CONFIG_SECURITY_TEAL
void teal_rim_scope_begin(struct teal_rim_connect_scope *scope,
			  const struct socket *sock,
			  const struct sockaddr *address, int addrlen);
/* Called after standard LSM approval with both UNIX state locks held. */
int teal_rim_scope_commit(struct teal_rim_connect_scope *scope,
                          struct sock *client, struct sock *other);
void teal_rim_scope_end(struct teal_rim_connect_scope *scope);
#else
static inline void
teal_rim_scope_begin(struct teal_rim_connect_scope *scope,
		     const struct socket *sock,
		     const struct sockaddr *address, int addrlen)
{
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

# TEAL Policy Examples

This guide explains the policy structure and rule-writing patterns in the distributed Server reference configuration. It complements the [Build Guide](build-teal-system.md) (installation) and [Operational Guide](operational-guide-poc.md) (configuration, validation and operation).

The reference is an Alpha/PoC evaluation bundle exported from Ubuntu 24.04.5 / Linux 6.8.12-teal after Test 17. It contains 53 rules. It is not a universal hardening profile. Adapt the identities and paths, review every rule and validate in AUDIT before ENFORCE. Workstation deployments need additional GUI-specific rules and testing.

## Directory layout

```text
examples/teal.d/
├── README.md
├── bundle.json
├── roles.json
├── management.json
├── ai.json                 # optional; disabled by default
├── mailer.json             # optional; placeholder addresses
└── policies/
    ├── 00-teal-core.json
    ├── 10-platform-trust.json
    ├── 20-audit-evidence.json
    ├── 30-management-sockets.json
    ├── 31-enforce-prerequisites.json
    └── 40-security-notification.json
```

The installed configuration is under `/etc/teal.d/`. Optional systemd units are in `examples/systemd/`. See the [reference README](../examples/teal.d/README.md). Neither AI nor mailer configuration belongs in `policy_files`.

| Policy file | Rules | Purpose |
| --- | ---: | --- |
| 00-teal-core.json | 11 | TEAL binaries, service settings, CLI and staged policy editing |
| 10-platform-trust.json | 23 | PAM, SSH, sudo and boot configuration |
| 20-audit-evidence.json | 4 | Audit reading and evidence deletion controls |
| 30-management-sockets.json | 6 | UNIX management, PAM and notification socket rules |
| 31-enforce-prerequisites.json | 8 | Required CLI and OS service accesses |
| 40-security-notification.json | 1 | Dedicated mailer configuration read |

## Policy bundle: `bundle.json`

The reference file is:

```json
{
  "schema_version": "1.0",
  "name": "TEAL QEMU UEFI TPM2 audit-first evaluation bundle",
  "policy_files": [
    "00-teal-core.json",
    "10-platform-trust.json",
    "20-audit-evidence.json",
    "30-management-sockets.json",
    "31-enforce-prerequisites.json",
    "40-security-notification.json"
  ]
}
```

`schema_version` identifies the bundle format; `name` labels the bundle; `policy_files` lists filenames relative to `policies/`, in bundle order. Use filenames, not arbitrary paths. Preserve the tested order. Evaluation uses compiled priority groups and first match within evaluation order; file order alone does not determine every result. If omitting mail delivery, remove the notification policy from the working bundle as described in the Build Guide, retain socket denial and retest that variant.

## Role assignments: `roles.json`

Roles are shared between ordinary policy and management controls. The reference uses the following assignments:

```json
{
  "schema_version": "1.0",
  "roles": [
    {
      "name": "user",
      "description": "Normal user."
    },
    {
      "name": "system_admin",
      "description": "Normal operator who can request privileged actions."
    },
    {
      "name": "admin",
      "description": "Normal operator who can request privileged actions."
    },
    {
      "name": "security_officer",
      "description": "Can approve requests (general approver)."
    }
  ],
  "assignments": [
    {
      "uid": 0,
      "roles": [
        "system_admin",
        "user"
      ]
    },
    {
      "uid": 1000,
      "roles": [
        "security_officer",
        "user"
      ]
    },
    {
      "uid": 1001,
      "roles": [
        "admin",
        "user"
      ]
    },
    {
      "uid": 1002,
      "roles": [
        "user"
      ]
    }
  ],
  "group_assignments": [],
  "defaults": {
    "roles_for_unknown_user": [
      "user"
    ],
    "deny_if_role_unknown": true
  }
}
```

| UID | Role / purpose |
| ---: | --- |
| 0 | system_admin, user; effective root for OS maintenance |
| 1000 | security_officer, user; independent approval |
| 1001 | admin, user; TEAL administration |
| 1002 | user; ordinary user |
| 999 | mailer UID selector in the notification policy, not an administrative assignment |

Map actual users with `id -u`; do not infer identities from account creation order. The reference VM OS operator UID 1003 uses sudo and is not explicitly assigned. Linux groups and TEAL roles serve different purposes. Do not automatically map the sudo group to the TEAL admin role.

`roles` defines named roles, `assignments` maps identities, `group_assignments` maps groups when needed, and `defaults` specifies unknown-user behavior. The reference combines `roles_for_unknown_user: ["user"]` with `deny_if_role_unknown: true`; verify the effective behavior rather than assuming unmapped users can perform managed operations. Use the current roles schema for optional fields and name-based selectors.

## Management policy: `management.json`

The current configuration contains `controls`, not an independent top-level role registry. The reference is:

```json
{
  "controls": {
    "start": {
      "description": "Initiate TEAL core execution engine",
      "initiator_roles": [
        "admin"
      ],
      "mpa": {
        "enabled": false
      }
    },
    "stop": {
      "description": "Terminate TEAL core execution engine protection loop",
      "initiator_roles": [
        "admin"
      ],
      "mpa": {
        "enabled": true,
        "threshold": 1,
        "approver_roles": [
          "security_officer"
        ],
        "timeout_minutes": 30
      }
    },
    "policy_update": {
      "description": "Update TEAL policy rules, control rules",
      "initiator_roles": [
        "admin"
      ],
      "mpa": {
        "enabled": true,
        "threshold": 1,
        "approver_roles": [
          "security_officer"
        ],
        "timeout_minutes": 30
      }
    },
    "notify": {
      "description": "list up TEAL notification",
      "initiator_roles": [
        "admin"
      ],
      "mpa": {
        "enabled": false
      }
    },
    "flush": {
      "description": "Invalidate cached tickets and pending approvals",
      "initiator_roles": [
        "admin"
      ],
      "mpa": {
        "enabled": true,
        "threshold": 1,
        "approver_roles": [
          "security_officer"
        ],
        "timeout_minutes": 30
      }
    }
  }
}
```

| Control | Initiator | MPA | Meaning |
| --- | --- | --- | --- |
| start | admin | No | Enter ENFORCE |
| stop | admin | One security_officer | Enter AUDIT, not daemon shutdown |
| policy_update | admin | One security_officer | Apply reviewed policy in AUDIT |
| notify | admin | No | Notification management; see installed CLI help |
| flush | admin | One security_officer | Invalidate tickets and pending approvals; advance epoch without switching mode |

`initiator_roles` and `mpa.approver_roles` refer to roles.json. `threshold` specifies required approvals, `timeout_minutes` the approval window. Keep independent approvers available. FLUSH is not network isolation, login revocation or revocation of open descriptors. Management login-context enforcement and signed FLUSH initiation remain development tasks.

## Regular policy files

The policy format is v1.4. The following header is taken from the reference core policy (empty rules are illustrative, not a deployment):

```json
{
  "version": "1.4",
  "system_type": "server",
  "ttl_minutes": 10,
  "sweep_minutes": 5,
  "pre_approval_defaults": {
    "ttl_sec_default": 600,
    "ttl_sec_max": 900
  },
  "rules": []
}
```

The bundle should use a consistent `system_type`. `ttl_minutes`, `sweep_minutes` and `pre_approval_defaults` specify cache/maintenance and ticket defaults; consult the current schema and runtime for exact limits. Do not use obsolete `default_effect` or `default_reason` fields.

### Managed scope and matching

A request outside managed scope returns Pass (NotManaged). Inside scope the matching rule determines the effect; no match yields NoMatchManaged (DENY). A rule protecting WRITE can place a resource in managed scope even when there is no READ rule. AUDIT permits actual operations that ENFORCE would deny; inspect the policy decision separately from the access result.

A standard rule combines subject, object and action. Subject may constrain identities, roles, program and login context. Object may use exact paths or supported prefix/glob patterns. Actions use the current schema's operation names. Review compiled precedence and overlap before adding a rule.

| Effect | Meaning |
| --- | --- |
| allow | Permit the matched operation |
| deny | Reject the matched operation in ENFORCE |
| need_approval | Require matching explicit prior authorization; deny unapproved access |
| audit_only | Record without blocking according to current implementation |

## Examples from the reference bundle

All rule excerpts below are copied from the distributed JSON, not additional rules to append.

### Staging edits and trusted login context

Source: `policies/00-teal-core.json`.

```json
{
  "id": "allow-tealadmin-rename-staging",
  "subject": {
    "roles": [
      "admin"
    ],
    "origin_program": "/usr/bin/vim.basic",
    "login_context": {
      "bind_registered_session": true,
      "require_interactive_tty": true
    }
  },
  "object": {
    "path": "prefix:/etc/teal.d/new/",
    "new_path": "prefix:/etc/teal.d/new/"
  },
  "action": {
    "ops": [
      "FILE_RENAME"
    ]
  },
  "effect": "allow",
  "reason": "Allow Vim to rename temporary and backup files within staging"
}
```

Both source and destination are constrained to staging. The admin role, Vim identity and registered interactive login are required. DAC permissions must also allow the operation. This does not authorize edits to the active tree.

### Service READ and sensitive WRITE

Source: `policies/10-platform-trust.json`.

```json
{
  "id": "allow-sshd-read-config",
  "rule_type": "standard",
  "subject": {
    "uid": 0,
    "origin_program": "/usr/sbin/sshd"
  },
  "object": {
    "path": "/etc/ssh/sshd_config"
  },
  "action": {
    "ops": [
      "READ"
    ]
  },
  "effect": "allow",
  "audit_level": "standard",
  "max_uses": 1,
  "pre_approval": {
    "enabled": false
  },
  "reason": "Allow SSH server to read its configuration",
  "ticket_profile": {
    "silent_io": false,
    "inherit": false,
    "allow_nameless_ipc": false
  }
}
```

The root SSH server may read its configuration without an interactive login. The separate generator rule covers systemd reload. Neither grants WRITE.

### MPA-protected SSH configuration

Source: `policies/10-platform-trust.json`.

```json
{
  "id": "os-sshd-config",
  "subject": {
    "roles": [
      "system_admin"
    ]
  },
  "object": {
    "path": "/etc/ssh/sshd_config"
  },
  "action": {
    "ops": [
      "WRITE",
      "FILE_UNLINK"
    ]
  },
  "effect": "need_approval",
  "mpa": {
    "threshold": 1,
    "approver_roles": [
      "security_officer"
    ]
  },
  "reason": "Protect remote access configuration"
}
```

The WRITE/UNLINK rule remains unchanged. Test 17 verified rejection without prior approval; positive approved WRITE and requester eligibility are not yet validated. Do not modify a live SSH configuration for a demo.

### Evidence protection

Source: `policies/20-audit-evidence.json`.

```json
{
  "id": "audit-log-deletion",
  "subject": {
    "roles": [
      "system_admin"
    ]
  },
  "object": {
    "path": "prefix:/var/log/teal/"
  },
  "action": {
    "ops": [
      "FILE_UNLINK"
    ]
  },
  "effect": "need_approval",
  "mpa": {
    "threshold": 1,
    "approver_roles": [
      "security_officer"
    ]
  },
  "reason": "Prevent deletion or replacement of TEAL audit logs; normal appends are intentionally allowed"
}
```

Review log rotation and evidence retention in AUDIT. The rule is not a guarantee against every means of deleting or altering evidence.

### Management socket connection

Source: `policies/30-management-sockets.json`.

```json
{
  "id": "teal-admin-cli-allow",
  "rule_type": "standard",
  "subject": {
    "origin_program": "/usr/local/bin/teal-cli"
  },
  "object": {
    "path": "/run/teal/teald.sock"
  },
  "action": {
    "ops": [
      "NET_CONNECT"
    ]
  },
  "effect": "allow",
  "audit_level": "standard",
  "max_uses": 1,
  "pre_approval": {
    "enabled": false
  },
  "reason": "Permit the designated TEAL CLI to connect to the administration socket",
  "ticket_profile": {
    "silent_io": false,
    "inherit": false,
    "allow_nameless_ipc": false
  }
}
```

The corresponding deny rule rejects other programs connecting to the canonical socket. CLI execution and daemon-side role checks are separate. RIM alias-resistant identity is not yet implemented.

### Normal OS operations

Source: `policies/31-enforce-prerequisites.json`.

```json
{
  "id": "allow-sudo-read-sudoers",
  "rule_type": "standard",
  "subject": {
    "origin_program": "/usr/bin/sudo",
    "origin_applet": "sudo"
  },
  "object": {
    "path": "/etc/sudoers"
  },
  "action": {
    "ops": [
      "READ"
    ]
  },
  "effect": "allow",
  "audit_level": "standard",
  "max_uses": 1,
  "pre_approval": {
    "enabled": false
  },
  "reason": "Permit sudo to read the specified authorization or PAM configuration during normal invocation",
  "ticket_profile": {
    "silent_io": false,
    "inherit": false,
    "allow_nameless_ipc": false
  }
}
```

This reference includes non-session-bound sudo allowances. Do not interpret other session-bound sudo rules as a global login-context requirement. Review overlaps before tightening.

### Mailer service identity

Source: `policies/40-security-notification.json`.

```json
{
  "id": "allow-mailer-config-read",
  "rule_type": "standard",
  "subject": {
    "uid": 999,
    "origin_program": "/usr/local/sbin/teal-mailer"
  },
  "object": {
    "path": "/etc/teal.d/mailer.json"
  },
  "action": {
    "ops": [
      "READ"
    ]
  },
  "effect": "allow",
  "audit_level": "standard",
  "max_uses": 1,
  "pre_approval": {
    "enabled": false
  },
  "reason": "Allow the dedicated TEAL mailer service to read only its own configuration without an interactive PAM session",
  "ticket_profile": {
    "silent_io": false,
    "inherit": false,
    "allow_nameless_ipc": false
  }
}
```

Replace UID 999 with the dedicated account UID. The noninteractive service needs only traversal of the configuration directory and read access to mailer.json via DAC/ACL. See the Build Guide for installation.

## Login context

`require_interactive_tty` and `bind_registered_session` are separate constraints; both apply when both are true. Server mode recognizes actual terminal names; workstation mode also accepts a verified registered GUI session without a TTY. Current registration services are sshd, login and lightdm. sudo/su and systemd-user do not independently register or revoke sessions. SSH source restrictions in roles.json use `login_contexts` and `allowed_ssh_sources`; see the Operational Guide for examples. Authentication metadata is not independent cryptographic proof of the SSH authentication mechanism. Existing tickets remain session-independent within their other binding and expiry conditions. Workstation ENFORCE and full management login-context enforcement remain unverified or pending.

## Fast Path and audit behavior

| Field | Meaning / caution |
| --- | --- |
| pre_approval.enabled | Explicit pre-approval configuration; false alone does not disable ordinary ALLOW ticket caching |
| pre_approval.ttl_sec | Ticket TTL setting; review defaults and compiler limits |
| max_uses | Fast Path uses, excluding initial Slow Path authorization |
| audit_level | Audit behavior; review current schema and evidence requirements |
| ticket_profile.silent_io | Specialized reduced-I/O logging/reuse behavior |
| ticket_profile.inherit | Ticket inheritance option; assess scope and child-process risks |
| ticket_profile.allow_nameless_ipc | Specialized nameless IPC allowance; avoid broad grants |

Use short TTLs and narrow bindings for sensitive operations. Verify expiry, use exhaustion, epoch changes and audit evidence. FLUSH advances epoch and clears transient authorization state. Do not infer that logout invalidates already-issued tickets. The current `pre_approval` semantics and ticket evidence inconsistencies are tracked in the development backlog.

### Subject-only rules and anti-storm tuning

A `subject_only` rule skips object matching. It is not equivalent to allowing only temporary files: broad READ/WRITE grants to a shell, interpreter or build tool can have unintended effects. No new subject-only rule is recommended by this Server reference. Use reviewed audit-derived drafts, narrow permissions and representative negative tests before enabling silent or inherited ticket profiles. See Operational Guide section 13 for `teal-logview profile` and `optimize`. Do not automatically install generated rules.

## Explicit pre-approval

The current implementation denies unapproved `need_approval` operations immediately; it does not automatically generate a pending request or hold the process until a human approves. An eligible requester explicitly uses `teal-cli ticket RULE_ID`, an independent approver reviews the draft and approves using the installed CLI syntax, and the requester then performs the approved operation. The daemon checks context and hydrates a matching ticket where eligible. Check rule ticketability and subject eligibility first. Use a disposable test resource for positive approval tests, rather than relaxing the reference SSH policy. See Operational Guide section 7 for the workflow. Do not interpret a matching MPA rule as proof that every positive approval path is operationally available.

## Suggested evaluation workflow

1. Follow the Build Guide to create accounts, adapt and install the reference, set ACLs and PAM, boot the TEAL kernel and verify daemon READY in AUDIT.
2. Register separate administrator and approver keys from fresh trusted logins.
3. Observe representative normal operations for several days to several weeks, including automatic upgrades, timers, backups, SSH restart and recovery. Deliberately exercise infrequent tasks in isolation.
4. Review actual outcomes and policy decisions. Minimize proposed ALLOW rules and verify intended denials. Use staged MPA policy updates, not direct overwrites.
5. Verify negative and positive authorization cases, ticket limits, evidence and notifications in an isolated environment before approving ENFORCE deployment.
6. Repeat validation after system or policy changes. No finite test guarantees future update compatibility.

Test 17 verified SSH configuration READ allowances, service restart, new SSH/SCP, unauthorized READ and unapproved WRITE rejection and DENY email delivery. Full unattended-upgrade replay, approved WRITE, new installation from the guide, and workstation ENFORCE remain outstanding. Optional AI and notification settings are described in the Operational Guide; AI is advisory and disabled by default.

## Safety notes

The reference is not complete protection of all critical Linux resources. In particular, do not assume `/etc/shadow` is managed by this bundle. Review the actual scope, executable identity, namespace operations and rule precedence. Keep a recovery console, separate roles, restricted ACLs and short ticket lifetimes. Kernel compromise is outside the current trust boundary. RIM and management login-context work remain open. Never commit private keys, credentials or deployment-specific secrets.

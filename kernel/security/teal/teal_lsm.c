// SPDX-License-Identifier: GPL-2.0-only
/*
 * TEAL (Trusted Execution Analysis Layer) LSM
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
#include <linux/sched/mm.h>
#include <linux/lsm_hooks.h>
#include <linux/security.h>
#include <linux/teal_rim_scope.h>
#include <linux/kernel.h>
#include <linux/err.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/wait.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/jiffies.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/namei.h>
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/ioctl.h>
#include <linux/mm.h>
#include <linux/file.h>
#include <linux/timekeeping.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/binfmts.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/inet.h>
#include <linux/un.h>
#include <linux/workqueue.h>
#include <linux/kdev_t.h> // MAJOR(), MINOR() マクロ用
#include <linux/rhashtable.h>
#include <linux/rcupdate.h>
#include <linux/magic.h>
#include <linux/anon_inodes.h>
#include <linux/mount.h>
#include <linux/fs_struct.h>
#include <linux/tty.h>
#include <linux/audit.h>
#include <linux/bitmap.h>
#include <linux/limits.h>
#include <crypto/hash.h>
#if IS_ENABLED(CONFIG_KUNIT)
#include <kunit/test.h>
#endif

#include <net/af_unix.h>
#include <net/genetlink.h>
#include <net/net_namespace.h>
#include <net/netlink.h>
#include <net/sock.h>

// ==========================================
// TEAL Generic Netlink (TLV) 定義
// ==========================================

#define TEAL_GENL_FAMILY_NAME "teal_ctrl"
#define TEAL_GENL_VERSION 1

#define TEAL_PATH_MAX   256   // 運用に合わせて 256/512/1024 など
#define TEAL_TARGET_MAX 256
#define TEAL_ACTION_MAX 16
#define TEAL_SCRIPT_MAX 256
#define TEAL_APPLET_MAX 256
#define TEAL_ARGS_MAX 128

/*
 * 1. コマンド定義 (Message Types)
 */
enum teal_nl_commands {
    TEAL_CMD_UNSPEC = 0,
    TEAL_CMD_REGISTER,      // 1: User -> Kernel: tealdのアタッチ（実効モードは変更しない）
    TEAL_CMD_REQ,           // 2: Kernel -> User: 承認要求 (Slow Path)
    TEAL_CMD_INFO,          // 3: Kernel -> User: 状態通知 (Fast Path)
    TEAL_CMD_APPROVE,       // 4: User -> Kernel: 許可
    TEAL_CMD_DENY,          // 5: User -> Kernel: 拒否
    TEAL_CMD_TICKET_ADD,    // 6: User -> Kernel: キャッシュ登録
    TEAL_CMD_MODE_SWITCH,   // 7: User -> Kernel: AUDIT <-> ENFORCE 切替 (START/STOP)
    TEAL_CMD_POLICY_UPDATE, // 8: User -> Kernel: Epoch同期とキャッシュフラッシュ
    /* Command IDs 9 and 10 are retired; do not reuse. */
    TEAL_CMD_GUARD_BEGIN = 11, // staged Guard transfer; no enforcement yet
    TEAL_CMD_GUARD_ADD = 12,
    TEAL_CMD_GUARD_ABORT = 13,
    TEAL_CMD_GUARD_STATUS = 14,
    TEAL_CMD_DAEMON_READY = 15, /* Epoch/Guard-bound recovery completion */
    TEAL_CMD_INFO_STATUS = 16, /* optional read-only INFO statistics */
    TEAL_CMD_RIM_APPROVE = 17, /* explicit management CONNECT approval */
    __TEAL_CMD_MAX,
};
#define TEAL_CMD_MAX (__TEAL_CMD_MAX - 1)

/* TEAL_CMD_INFO wire subtypes (not enum ticket_event_type values). */
enum teal_info_evt {
    TEAL_INFO_TICKET_CONSUMED = 0,
    TEAL_INFO_TICKET_EXPIRED = 1,
    TEAL_INFO_EPOCH_MISMATCH = 2,
    TEAL_INFO_RIM_FINAL = 3,
    TEAL_INFO_EVT_COUNT,
};

/* C5e2: count selected observations, not all successful operations.
 * The counters are boot-lifetime and never reset on daemon/epoch changes.
 * Counter order is unchanged from INFO_STATUS schema v1; v2 appends
 * a separate RIM_FINAL group.
 */
enum teal_info_counter {
    TEAL_INFO_ELIGIBLE = 0,
    TEAL_INFO_SENT_OK,
    TEAL_INFO_CONTEXT_ALLOC_FAILED,
    TEAL_INFO_NO_RECEIVER,
    TEAL_INFO_SKB_ALLOC_FAILED,
    TEAL_INFO_ENCODE_FAILED,
    TEAL_INFO_UNICAST_FAILED,
    TEAL_INFO_COUNTER_COUNT,
};

#define TEAL_INFO_STATUS_VERSION 2U
#define TEAL_INFO_V1_EVT_COUNT 3
#define TEAL_RIM_FINAL_VERSION 1U

struct teal_info_stats {
    atomic64_t value[TEAL_INFO_COUNTER_COUNT];
};

static struct teal_info_stats teal_info_stats[TEAL_INFO_EVT_COUNT];
static atomic64_t teal_rim_final_sequence = ATOMIC64_INIT(0);

static inline void teal_info_count(struct teal_info_stats *stats,
                                   enum teal_info_evt evt,
                                   enum teal_info_counter counter)
{
    atomic64_inc(&stats[evt].value[counter]);
}

/* Preserve the original send return code, count exactly one terminal
 * outcome at its actual failure stage (not by guessing from errno).
 */
static inline int teal_info_send_result(struct teal_info_stats *stats,
                                        enum teal_info_evt evt,
                                        enum teal_info_counter counter,
                                        int rc)
{
    teal_info_count(stats, evt, counter);
    return rc;
}

static inline enum teal_info_counter teal_info_unicast_result(int rc)
{
    return rc ? TEAL_INFO_UNICAST_FAILED : TEAL_INFO_SENT_OK;
}

static void teal_info_read_counters(
    const struct teal_info_stats stats[TEAL_INFO_EVT_COUNT],
    u64 values[TEAL_INFO_EVT_COUNT][TEAL_INFO_COUNTER_COUNT])
{
    int evt, counter;

    for (evt = 0; evt < TEAL_INFO_EVT_COUNT; evt++)
        for (counter = 0; counter < TEAL_INFO_COUNTER_COUNT; counter++)
            values[evt][counter] = (u64)atomic64_read(
                &stats[evt].value[counter]);
}

/*
 * 2. 属性定義 (Attributes / TLV)
 */
enum teal_nl_attrs {
    TEAL_ATTR_UNSPEC = 0,
    TEAL_ATTR_TRANS_ID,     // u64
    TEAL_ATTR_PID,          // u32
    TEAL_ATTR_PPID,         // u32
    TEAL_ATTR_SESSIONID,    // u32
    TEAL_ATTR_UID,          // u32
    TEAL_ATTR_GID,          // u32
    TEAL_ATTR_PROG_DEV,     // u32
    TEAL_ATTR_PROG_INO,     // u64
    TEAL_ATTR_PROGRAM,      // string
    TEAL_ATTR_ACTION,       // string
    TEAL_ATTR_TARGET_DEV,   // u32
    TEAL_ATTR_TARGET_INO,   // u64
    TEAL_ATTR_TARGET,       // string
    TEAL_ATTR_OP,           // u32: 操作マスク
    TEAL_ATTR_EXPIRES_AT,   // u64: 有効期限
    TEAL_ATTR_SCRIPT_DEV,   // u32
    TEAL_ATTR_SCRIPT_INO,   // u64
    TEAL_ATTR_SCRIPT,       // string
    TEAL_ATTR_APPLET,       // string
    TEAL_ATTR_LSM_LABEL,    // string
    TEAL_ATTR_ARGS_HEAD,    // string
    TEAL_ATTR_FLAGS,        // u32
    TEAL_ATTR_INFO_EVT,     // u8
    TEAL_ATTR_USES_LEFT,    // u32
    TEAL_ATTR_TICKET_ID,    // u64
    TEAL_ATTR_EPOCH,        // u32
    TEAL_ATTR_AUDIT_FLG,    // u32
    TEAL_ATTR_APPLET_HASH,  // u64

    // --- RENAME対応用 ---
    TEAL_ATTR_NEW_TARGET_DEV, // 29
    TEAL_ATTR_NEW_TARGET_INO, // 30
    TEAL_ATTR_NEW_TARGET,     // 31

    // --- ログインコンテキスト（TTY）用 ---
    TEAL_ATTR_SESSION_TTY,    // 32
    TEAL_ATTR_LANE,           // 33: u32 (RX=1, TX=2)

    TEAL_ATTR_AUDIT_SESSIONID,  // 34: u32
    TEAL_ATTR_LOGINUID,         // 35: u32

    TEAL_ATTR_GUARD_TX_ID = 36,       // u64
    TEAL_ATTR_GUARD_BASE_EPOCH = 37,  // u32
    TEAL_ATTR_GUARD_COUNT = 38,       // u32
    TEAL_ATTR_GUARD_SHA256 = 39,      // binary, exactly 32 bytes
    TEAL_ATTR_GUARD_INDEX = 40,       // u32
    TEAL_ATTR_GUARD_OP_MASK = 41,     // u32
    TEAL_ATTR_GUARD_OBJECT_TYPE = 42, // u8
    TEAL_ATTR_GUARD_MATCH_TYPE = 43,  // u8
    TEAL_ATTR_GUARD_TARGET_MASK = 44, // u8
    TEAL_ATTR_GUARD_PATH = 45,        // NUL-terminated UTF-8? path treated as bytes
    TEAL_ATTR_GUARD_FORMAT_VERSION = 46, // u16; first format is 1
    TEAL_ATTR_GUARD_TOTAL_BYTES = 47,    // u32; canonical encoded entries
    TEAL_ATTR_GUARD_REUSE = 48,          // reserved for phase 2
    TEAL_ATTR_GUARD_LAST_EPOCH = 49,     // u32 (STATUS reply)
    TEAL_ATTR_GUARD_EPOCH = 50,          // u32 (STATUS reply)
    TEAL_ATTR_GUARD_STATE = 51,          // u8 (STATUS reply)
    TEAL_ATTR_GUARD_STAGED = 52,         // u8 (STATUS reply)
    TEAL_ATTR_GUARD_RECEIVED = 53,       // u32 (STATUS reply)
    TEAL_ATTR_GUARD_NEXT_EPOCH = 54,     // u32 (STATUS reply)
    TEAL_ATTR_GUARD_ACTIVE_SHA256 = 55, // binary[32] (READY active only)
    TEAL_ATTR_GUARD_COMMIT_VERSION = 56, // u16 REGISTER capability
    TEAL_ATTR_RUNTIME_MODE = 57,        // u32 REGISTER/STATUS mode; MODE_SWITCH expected old mode
    TEAL_ATTR_RECOVERY_STATE = 58,      // u8 STATUS: 0=RECOVERING, 1=READY
    TEAL_ATTR_READY_VERSION = 59,       // u16 REGISTER: v8 requires scoped CONNECT cache (plus v7 INFO)

    TEAL_ATTR_KERNEL_EPOCH = 60, /* u32: epoch at decision commit */
    TEAL_ATTR_EVENT_TIME_NS = 61, /* u64: CLOCK_REALTIME at evidence point */
    TEAL_ATTR_REQ_EPOCH = 62, /* u32: READY epoch at REQ admission, 0 if unavailable */
    TEAL_ATTR_INFO_STATUS_VERSION = 63, /* u16 */
    TEAL_ATTR_INFO_STATUS_RX_PORTID = 64, /* u32 */
    TEAL_ATTR_INFO_STATUS_GENERATION = 65, /* u64 */
    TEAL_ATTR_INFO_STATUS_BEGIN_NS = 66, /* u64 */
    TEAL_ATTR_INFO_STATUS_END_NS = 67, /* u64 */
    TEAL_ATTR_INFO_CONSUMED_ELIGIBLE = 68, /* u64 */
    TEAL_ATTR_INFO_CONSUMED_SENT_OK = 69, /* u64 */
    TEAL_ATTR_INFO_CONSUMED_CONTEXT_ALLOC_FAILED = 70, /* u64 */
    TEAL_ATTR_INFO_CONSUMED_NO_RECEIVER = 71, /* u64 */
    TEAL_ATTR_INFO_CONSUMED_SKB_ALLOC_FAILED = 72, /* u64 */
    TEAL_ATTR_INFO_CONSUMED_ENCODE_FAILED = 73, /* u64 */
    TEAL_ATTR_INFO_CONSUMED_UNICAST_FAILED = 74, /* u64 */
    TEAL_ATTR_INFO_EXPIRED_ELIGIBLE = 75, /* u64 */
    TEAL_ATTR_INFO_EXPIRED_SENT_OK = 76, /* u64 */
    TEAL_ATTR_INFO_EXPIRED_CONTEXT_ALLOC_FAILED = 77, /* u64 */
    TEAL_ATTR_INFO_EXPIRED_NO_RECEIVER = 78, /* u64 */
    TEAL_ATTR_INFO_EXPIRED_SKB_ALLOC_FAILED = 79, /* u64 */
    TEAL_ATTR_INFO_EXPIRED_ENCODE_FAILED = 80, /* u64 */
    TEAL_ATTR_INFO_EXPIRED_UNICAST_FAILED = 81, /* u64 */
    TEAL_ATTR_INFO_MISMATCH_ELIGIBLE = 82, /* u64 */
    TEAL_ATTR_INFO_MISMATCH_SENT_OK = 83, /* u64 */
    TEAL_ATTR_INFO_MISMATCH_CONTEXT_ALLOC_FAILED = 84, /* u64 */
    TEAL_ATTR_INFO_MISMATCH_NO_RECEIVER = 85, /* u64 */
    TEAL_ATTR_INFO_MISMATCH_SKB_ALLOC_FAILED = 86, /* u64 */
    TEAL_ATTR_INFO_MISMATCH_ENCODE_FAILED = 87, /* u64 */
    TEAL_ATTR_INFO_MISMATCH_UNICAST_FAILED = 88, /* u64 */
    TEAL_ATTR_RIM_ROLE = 89, /* u8: ADMIN=1, PAM=2, NOTIFY=3 */
    TEAL_ATTR_RIM_GENERATION = 90, /* u64: request-bound daemon generation */
    __TEAL_ATTR_MAX,
};
#define TEAL_ATTR_MAX (__TEAL_ATTR_MAX - 1)

/* INFO_STATUS v2 reply-only attributes. They are never request attributes;
 * preserve the existing incoming family maxattr/policy and RIM_APPROVE
 * command boundary at attribute 90.
 */
enum teal_info_status_reply_attr {
    TEAL_ATTR_INFO_RIM_FINAL_ELIGIBLE = 91, /* u64 */
    TEAL_ATTR_INFO_RIM_FINAL_SENT_OK = 92, /* u64 */
    TEAL_ATTR_INFO_RIM_FINAL_CONTEXT_ALLOC_FAILED = 93, /* u64 */
    TEAL_ATTR_INFO_RIM_FINAL_NO_RECEIVER = 94, /* u64 */
    TEAL_ATTR_INFO_RIM_FINAL_SKB_ALLOC_FAILED = 95, /* u64 */
    TEAL_ATTR_INFO_RIM_FINAL_ENCODE_FAILED = 96, /* u64 */
    TEAL_ATTR_INFO_RIM_FINAL_UNICAST_FAILED = 97, /* u64 */
};

/* RIM_FINAL outbound-only event attributes, distinct from INFO_STATUS. */
enum teal_rim_final_attr {
    TEAL_ATTR_RIM_FINAL_VERSION = 98, /* u16 */
    TEAL_ATTR_RIM_FINAL_EVENT_ID = 99, /* u64 */
    TEAL_ATTR_RIM_FINAL_STAGE = 100, /* u8 */
    TEAL_ATTR_RIM_FINAL_OUTCOME = 101, /* u8 */
    TEAL_ATTR_RIM_FINAL_REASON = 102, /* u8 */
    TEAL_ATTR_RIM_FINAL_ORIGIN = 103, /* u8 */
    TEAL_ATTR_RIM_FINAL_REQUESTED_ROLE = 104, /* s32 */
    TEAL_ATTR_RIM_FINAL_PEER_ROLE = 105, /* optional s32 */
    TEAL_ATTR_RIM_FINAL_ROUTE = 106, /* optional u8 */
    TEAL_ATTR_RIM_FINAL_STAGE_ERRNO = 107, /* optional s32 */
    TEAL_ATTR_RIM_FINAL_CAPTURE_ERRNO = 108, /* optional s32 */
    TEAL_ATTR_RIM_FINAL_CANDIDATE_DEV = 109, /* optional u32 */
    TEAL_ATTR_RIM_FINAL_CANDIDATE_INO = 110, /* optional u64 */
    TEAL_ATTR_RIM_FINAL_PEER_DEV = 111, /* optional u32 */
    TEAL_ATTR_RIM_FINAL_PEER_INO = 112, /* optional u64 */
    TEAL_ATTR_RIM_FINAL_SELECTION_EPOCH = 113, /* u32 */
    TEAL_ATTR_RIM_FINAL_SELECTION_GENERATION = 114, /* u64 */
    TEAL_ATTR_RIM_FINAL_SELECTION_RX_PORTID = 115, /* u32 */
    TEAL_ATTR_RIM_FINAL_SELECTION_FLAGS = 116, /* u8 */
    TEAL_ATTR_RIM_FINAL_TERMINAL_GENERATION = 117, /* u64 */
    TEAL_ATTR_RIM_FINAL_TERMINAL_RX_PORTID = 118, /* u32 */
    TEAL_ATTR_RIM_FINAL_TERMINAL_FLAGS = 119, /* u8 */
    TEAL_ATTR_RIM_FINAL_REAL_UID = 120, /* u32 */
    TEAL_ATTR_RIM_FINAL_THREAD_PID = 121, /* u32 */
};

/* REGISTER RX reply-only extension. Do not widen incoming policy/maxattr:
 * these observations are not supplied by the registering daemon.
 */
enum teal_register_reply_attr {
    TEAL_ATTR_REGISTER_GENERATION = 122, /* u64 */
    TEAL_ATTR_REGISTER_RX_PORTID = 123, /* u32 */
};

/*
 * 3. 属性のバリデーションポリシー (受信時の安全保証)
 * カーネルがパニックを起こさないよう、受信するデータの型と長さをカーネル側で厳格にチェックします。
 */
static const struct nla_policy teal_nl_policy[TEAL_ATTR_MAX + 1] = {
    [TEAL_ATTR_TRANS_ID]    = { .type = NLA_U64 },
    [TEAL_ATTR_UID]         = { .type = NLA_U32 },
    [TEAL_ATTR_PROG_DEV]    = { .type = NLA_U32 },
    [TEAL_ATTR_PROG_INO]    = { .type = NLA_U64 },
    [TEAL_ATTR_SCRIPT_DEV]  = { .type = NLA_U32 },
    [TEAL_ATTR_SCRIPT_INO]  = { .type = NLA_U64 },
    [TEAL_ATTR_TARGET_DEV]  = { .type = NLA_U32 },
    [TEAL_ATTR_TARGET_INO]  = { .type = NLA_U64 },
    [TEAL_ATTR_OP]          = { .type = NLA_U32 },
    [TEAL_ATTR_EXPIRES_AT]  = { .type = NLA_U64 },
    [TEAL_ATTR_ACTION]      = { .type = NLA_NUL_STRING, .len = TEAL_ACTION_MAX },
    [TEAL_ATTR_APPLET_HASH] = { .type = NLA_U64 },
    [TEAL_ATTR_USES_LEFT]   = { .type = NLA_U32 },
    [TEAL_ATTR_TICKET_ID]   = { .type = NLA_U64 },
    [TEAL_ATTR_EPOCH]       = { .type = NLA_U32 },
    [TEAL_ATTR_AUDIT_FLG]   = { .type = NLA_U32 },
    [TEAL_ATTR_FLAGS]       = { .type = NLA_U32 },

    // --- RENAME対応用 ---
    [TEAL_ATTR_NEW_TARGET_DEV]  = { .type = NLA_U32 },
    [TEAL_ATTR_NEW_TARGET_INO]  = { .type = NLA_U64 },
    [TEAL_ATTR_NEW_TARGET]      = { .type = NLA_NUL_STRING, .len = 256 }, 
    [TEAL_ATTR_LANE]            = { .type = NLA_U32 },
    [TEAL_ATTR_AUDIT_SESSIONID] = { .type = NLA_U32 },
    [TEAL_ATTR_LOGINUID]        = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_TX_ID] = { .type = NLA_U64 },
    [TEAL_ATTR_GUARD_BASE_EPOCH] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_COUNT] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_SHA256] = { .type = NLA_BINARY, .len = 32 },
    [TEAL_ATTR_GUARD_INDEX] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_OP_MASK] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_OBJECT_TYPE] = { .type = NLA_U8 },
    [TEAL_ATTR_GUARD_MATCH_TYPE] = { .type = NLA_U8 },
    [TEAL_ATTR_GUARD_TARGET_MASK] = { .type = NLA_U8 },
    [TEAL_ATTR_GUARD_PATH] = { .type = NLA_NUL_STRING, .len = 4097 },
    [TEAL_ATTR_GUARD_FORMAT_VERSION] = { .type = NLA_U16 },
    [TEAL_ATTR_GUARD_TOTAL_BYTES] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_REUSE] = { .type = NLA_U8 },
    [TEAL_ATTR_GUARD_LAST_EPOCH] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_EPOCH] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_STATE] = { .type = NLA_U8 },
    [TEAL_ATTR_GUARD_STAGED] = { .type = NLA_U8 },
    [TEAL_ATTR_GUARD_RECEIVED] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_NEXT_EPOCH] = { .type = NLA_U32 },
    [TEAL_ATTR_GUARD_ACTIVE_SHA256] = { .type = NLA_BINARY, .len = 32 },
    [TEAL_ATTR_GUARD_COMMIT_VERSION] = { .type = NLA_U16 },
    [TEAL_ATTR_RUNTIME_MODE] = { .type = NLA_U32 },
    [TEAL_ATTR_RECOVERY_STATE] = { .type = NLA_U8 },
    [TEAL_ATTR_READY_VERSION] = { .type = NLA_U16 },
    [TEAL_ATTR_REQ_EPOCH] = { .type = NLA_U32 },
    [TEAL_ATTR_INFO_STATUS_VERSION] = { .type = NLA_U16 },
    [TEAL_ATTR_INFO_STATUS_RX_PORTID] = { .type = NLA_U32 },
    [TEAL_ATTR_INFO_STATUS_GENERATION] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_STATUS_BEGIN_NS] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_STATUS_END_NS] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_CONSUMED_ELIGIBLE] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_CONSUMED_SENT_OK] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_CONSUMED_CONTEXT_ALLOC_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_CONSUMED_NO_RECEIVER] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_CONSUMED_SKB_ALLOC_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_CONSUMED_ENCODE_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_CONSUMED_UNICAST_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_EXPIRED_ELIGIBLE] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_EXPIRED_SENT_OK] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_EXPIRED_CONTEXT_ALLOC_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_EXPIRED_NO_RECEIVER] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_EXPIRED_SKB_ALLOC_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_EXPIRED_ENCODE_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_EXPIRED_UNICAST_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_MISMATCH_ELIGIBLE] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_MISMATCH_SENT_OK] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_MISMATCH_CONTEXT_ALLOC_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_MISMATCH_NO_RECEIVER] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_MISMATCH_SKB_ALLOC_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_MISMATCH_ENCODE_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_INFO_MISMATCH_UNICAST_FAILED] = { .type = NLA_U64 },
    [TEAL_ATTR_RIM_ROLE] = { .type = NLA_U8 },
    [TEAL_ATTR_RIM_GENERATION] = { .type = NLA_U64 },
};

/* C6a3a: classify the fixed management endpoint names. A role describes
 * a name, not permission, process authenticity or an authorized connection.
 */
enum teal_rim_role {
    TEAL_RIM_UNKNOWN = -1,
    TEAL_RIM_NONE = 0,
    TEAL_RIM_ADMIN = 1,
    TEAL_RIM_PAM = 2,
    TEAL_RIM_NOTIFY = 3,
};

static inline bool teal_rim_is_management(enum teal_rim_role role)
{
    return role == TEAL_RIM_ADMIN || role == TEAL_RIM_PAM ||
           role == TEAL_RIM_NOTIFY;
}

struct teal_request {
    u64 id;
    pid_t pid;
    pid_t ppid;
    pid_t sessionid;       // POSIX Session ID

    u32 audit_sessionid;   // Linux Audit Session ID
    u32 loginuid;          // Audit Login UID

    uid_t uid;             // 現在のEUID
    gid_t gid;

    dev_t prog_dev;
    unsigned long prog_ino;

    dev_t target_dev;
    unsigned long target_ino;

    // 移動先のデバイス番号と inode 番号
    dev_t new_target_dev;
    unsigned long new_target_ino;

    dev_t script_dev;
    unsigned long script_ino;

    char program[TEAL_PATH_MAX];        // exec path（ELF or interpreter）
    char action[TEAL_ACTION_MAX];       // "READ"/"WRITE"/"EXEC" etc
    char target[TEAL_TARGET_MAX];       // file path or "-" for EXEC
    char new_target[TEAL_TARGET_MAX];   // 移動先の絶対パス文字列
    char script[TEAL_SCRIPT_MAX];       // shebang script or ""
    char applet[TEAL_APPLET_MAX];       // kernel's comm (task name)
    char args_head[TEAL_ARGS_MAX];      // 引数の要約 (先頭128バイト)

    int decision;
    u32 flags;
    /* Last committed epoch for Guard fallback (including recovery). */
    u32 admission_epoch;
    /* Immutable READY epoch for userspace evaluation, never the send-time epoch. */
    u32 request_epoch;
    bool transition_rejected;
    /* NONE for ordinary requests. Set only by the scoped CONNECT
     * caller, not inferred from user-supplied path text. */
    enum teal_rim_role rim_role;
    u64 rim_generation;
    struct list_head list;
};

/* --- フェーズ2で実装するコールバック関数のプロトタイプ宣言 --- */
static int teal_nl_recv_register(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_approve(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_rim_approve(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_deny(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_ticket_add(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_mode_switch(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_policy_update(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_guard_begin(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_guard_add(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_guard_abort(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_guard_status(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_daemon_ready(struct sk_buff *skb, struct genl_info *info);
static int teal_nl_recv_info_status(struct sk_buff *skb, struct genl_info *info);
static void teal_guard_discard_staging(void);
static int teal_guard_failure_decision(const struct teal_request *req,
                                       const char *reason, int send_rc);
static int teal_genl_send_req(struct teal_request *req);

/*
 * 4. オペレーション定義 (コマンドと実行関数の紐付け)
 */
static const struct genl_ops teal_nl_ops[] = {
    {
        .cmd = TEAL_CMD_REGISTER,
        .validate = GENL_DONT_VALIDATE_STRICT | GENL_DONT_VALIDATE_DUMP,
        .doit = teal_nl_recv_register,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_APPROVE,
        .validate = GENL_DONT_VALIDATE_STRICT | GENL_DONT_VALIDATE_DUMP,
        .doit = teal_nl_recv_approve,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_DENY,
        .validate = GENL_DONT_VALIDATE_STRICT | GENL_DONT_VALIDATE_DUMP,
        .doit = teal_nl_recv_deny,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_TICKET_ADD,
        .validate = GENL_DONT_VALIDATE_STRICT | GENL_DONT_VALIDATE_DUMP,
        .doit = teal_nl_recv_ticket_add,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_MODE_SWITCH,
        .validate = GENL_DONT_VALIDATE_STRICT | GENL_DONT_VALIDATE_DUMP,
        .doit = teal_nl_recv_mode_switch,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_POLICY_UPDATE,
        .validate = GENL_DONT_VALIDATE_STRICT | GENL_DONT_VALIDATE_DUMP,
        .doit = teal_nl_recv_policy_update,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    /* New Guard commands deliberately use strict attribute validation. */
    {
        .cmd = TEAL_CMD_GUARD_BEGIN,
        .doit = teal_nl_recv_guard_begin,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_GUARD_ADD,
        .doit = teal_nl_recv_guard_add,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_GUARD_ABORT,
        .doit = teal_nl_recv_guard_abort,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_GUARD_STATUS,
        .doit = teal_nl_recv_guard_status,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_DAEMON_READY,
        .doit = teal_nl_recv_daemon_ready,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_REQ_EPOCH,
    },
    {
        .cmd = TEAL_CMD_INFO_STATUS,
        .doit = teal_nl_recv_info_status,
        .policy = teal_nl_policy,
    },
    {
        .cmd = TEAL_CMD_RIM_APPROVE,
        .doit = teal_nl_recv_rim_approve,
        .policy = teal_nl_policy,
        .maxattr = TEAL_ATTR_RIM_GENERATION,
    },
};

/*
 * 5. ファミリー定義
 */
static struct genl_family teal_nl_family = {
    .name = TEAL_GENL_FAMILY_NAME,
    .version = TEAL_GENL_VERSION,
    .maxattr = TEAL_ATTR_MAX,
    .policy = teal_nl_policy,
    .module = THIS_MODULE,
    .ops = teal_nl_ops,
    .n_ops = ARRAY_SIZE(teal_nl_ops),
    .resv_start_op = TEAL_CMD_INFO_STATUS,
};

/* tealdのポートID (0は未接続状態) */
static atomic_t teal_daemon_rx_portid = ATOMIC_INIT(0);
static atomic_t teal_daemon_tx_portid = ATOMIC_INIT(0);
static atomic_t teal_daemon_tgid = ATOMIC_INIT(-1);

/*
 * A numeric TGID can be recycled. Pin the actual struct pid for the
 * lifetime of each registered daemon connection. The pointer is valid
 * for lockless LSM readers under RCU; writers use daemon_state_lock.
 * This is identity hardening only, NOT trusted-domain authentication.
 */
struct teal_daemon_owner {
    struct rcu_head rcu;
    struct pid *tgid_pid;
    u64 generation;
};
static struct teal_daemon_owner __rcu *teal_current_daemon_owner;

static void teal_daemon_owner_free_rcu(struct rcu_head *rcu)
{
    struct teal_daemon_owner *owner =
        container_of(rcu, struct teal_daemon_owner, rcu);

    put_pid(owner->tgid_pid);
    kfree(owner);
}

static bool teal_daemon_is_current_owner(void)
{
    struct teal_daemon_owner *owner;
    bool match;

    rcu_read_lock();
    owner = rcu_dereference(teal_current_daemon_owner);
    match = owner && owner->tgid_pid == task_tgid(current);
    rcu_read_unlock();
    return match;
}
/* 0=RECOVERING/disconnected; 1=READY. Independent of AUDIT/ENFORCE.
 * All 0->1 transitions require authorized DAEMON_READY with matching
 * committed epoch/digest. A disconnect or epoch change closes the gate.
 */
static atomic_t teal_daemon_ready = ATOMIC_INIT(0);

/*
 * REGISTER / NETLINK_URELEASE の状態遷移はこのspinlockで直列化する。
 * notifierからも呼ばれるため、spinlock区間ではsleepしない。
 */
static DEFINE_SPINLOCK(teal_daemon_state_lock);

/* Protected by daemon_state_lock. Distinguish an intentional MODE_SWITCH
 * handshake from the existing disconnected/recovery Guard policy. Only a
 * successful READY or actual owner disconnect ends this handshake. */
static bool teal_mode_transition_pending;

/* REGISTERと切断後cleanupを直列化する（sleep可能な処理専用）。 */
static DEFINE_MUTEX(teal_daemon_lifecycle_mutex);
static void teal_daemon_disconnect_workfn(struct work_struct *work);
static DECLARE_WORK(teal_daemon_disconnect_work,
                    teal_daemon_disconnect_workfn);

/*
 * A registered Netlink port ID identifies a socket, not the task using it.
 * In particular, a socket inherited by fork() or passed with SCM_RIGHTS
 * keeps its port ID. Reject control commands issued from a different TGID.
 *
 * This is a narrow *post-registration* sender-binding check. It does NOT
 * authenticate RX REGISTER itself: a privileged fake daemon can still
 * register after a disconnect until the trusted-daemon domain is implemented.
 *
 * Called only by Generic Netlink control handlers, never on the LSM fast path.
 */
static inline int
teal_nl_check_authorized_locked(const struct genl_info *info)
{
    u32 registered_rx, registered_tx;
    int registered_tgid;
    struct teal_daemon_owner *owner;
    bool is_owner;

    if (!info)
        return -EINVAL;

    if (genl_info_net(info) != &init_net)
        return -EPERM;

    /* The caller holds the lock through the authorization decision. */
    lockdep_assert_held(&teal_daemon_state_lock);
    registered_rx = (u32)atomic_read(&teal_daemon_rx_portid);
    registered_tx = (u32)atomic_read(&teal_daemon_tx_portid);
    registered_tgid = atomic_read(&teal_daemon_tgid);
    owner = rcu_dereference_protected(teal_current_daemon_owner,
                          lockdep_is_held(&teal_daemon_state_lock));
    is_owner = owner && owner->tgid_pid == task_tgid(current);

    if (!registered_rx || !registered_tx || registered_tgid <= 0)
        return -ENOTCONN;

    if (info->snd_portid != registered_tx ||
        current->tgid != registered_tgid || !is_owner)
        return -EPERM;

    return 0;
}

static inline int teal_nl_check_authorized(const struct genl_info *info)
{
    unsigned long flags;
    int rc;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    rc = teal_nl_check_authorized_locked(info);
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    return rc;
}

// --- プロトタイプ宣言 ---
void teal_register_decision_maker(int (*callback)(int, void*));
void teal_unregister_decision_maker(void);
int teal_get_current_pid(void);
int teal_get_current_tgid(void);
void teal_get_current_comm(char *buf, size_t len);
int teal_wait_for_approval(const char *action,
                           const char *target_name,
                           u64 target_dev,
                           u64 target_ino,
                           const char *new_target,
                           u64 new_target_dev,
                           u64 new_target_ino,
                           const char *exec_path,
                           const char *script_path,
                           const char *applet,
                           const char *args);
static void teal_gc_worker(struct work_struct *work);

/* event typeの定義　teal_decision_makerで使用する */
enum teal_event_type {
    TEAL_EVENT_READ     = 1,
    TEAL_EVENT_WRITE    = 2,
    TEAL_EVENT_EXECUTE  = 4,
    TEAL_EVENT_DELETE = 8,
    TEAL_EVENT_UNLINK = 16,
    TEAL_EVENT_RENAME = 32,
    TEAL_EVENT_CHMOD = 64,
    TEAL_EVENT_CHOWN = 128,
    TEAL_EVENT_CONNECT  = 256,
};

/**
 * Rust 引き渡しコンテキスト
 */
struct teal_rs_ctx {
    const char *target;
    const char *program;
    const char *script;
    const char *args;
    dev_t target_dev;
    unsigned long target_ino;
};

/**
 * リネームフック専用の Rust 引き渡しコンテキスト
 */
struct teal_rs_rename_ctx {
    const char *program;
    const char *script;
    const char *args;

    // 移動元 (Source) 情報
    const char *old_target;
    dev_t old_target_dev;
    unsigned long old_target_ino;

    // 移動先 (Destination) 情報
    const char *new_target;
    dev_t new_target_dev;
    unsigned long new_target_ino;
};

/**
 * 識別子（デバイス番号とiノード番号）のペア
 */
struct teal_id_pair {
    __u64 dev;
    __u64 ino;
};

/**
 * TICKET_ADD メッセージを格納する構造体
 */
struct teal_ticket_add_payload {
    struct list_head list;
    __u32 uid;
    __u32 op;
    struct teal_id_pair org;
    struct teal_id_pair script;
    __u64 applet_hash;
    struct teal_id_pair obj;      // 移動元 (Source)
    struct teal_id_pair new_obj;  // 移動先 (Destination)
    __u64 expires_at;
    atomic_t uses_left;
    __u64 ticket_id;
    __u32 epoch;
    __u32 audit_flags;
    __u32 flags;

    struct rcu_head rcu;
    // 削除時にハッシュテーブルからも消せるようにするためのポインタ
    void *cache_entry; 

    bool invalidated;
};

// ==========================================
//  キャッシュ用ハッシュテーブルの定義
// ==========================================
struct teal_inode_cache {
    struct rhlist_head node;      // 重複キー対応のリストヘッド
    struct rcu_head rcu;
    struct teal_id_pair obj_key;  // 検索キー (devとino)
    struct teal_ticket_add_payload *ticket; // 元のチケットへのポインタ
};

struct rhltable teal_ticket_ht;

static const struct rhashtable_params teal_cache_params = {
    .key_offset = offsetof(struct teal_inode_cache, obj_key),
    .key_len = sizeof(struct teal_id_pair),
    .head_offset = offsetof(struct teal_inode_cache, node),
    .automatic_shrinking = true,
};

/* チケットを保持するリストのヘッド */
static LIST_HEAD(teal_ticket_list);

/* リスト操作を守るためのスピンロック */
static DEFINE_MUTEX(teal_ticket_update_mutex);

enum ticket_event_type {
    TICKET_CONSUMED = 1,
    TICKET_EXPIRED  = 2,
};

/* ユーザー空間への通知専用構造体 */
struct teal_log_entry {
    struct list_head list;          // 通知待ちリスト用

    enum ticket_event_type type;    // チケットが処理された内容
    u64 ticket_id;              // どのチケットか
    u32 uid;                    // 誰が使ったか
    u32 uses_left_snapshot;     // その時点での残り回数
    u32 epoch;                  // immutable ticket generation
    u64 event_time_ns;          // CLOCK_REALTIME at authorization/GC observation

    unsigned long org_ino;      // Origin (実行プロセス)
    dev_t org_dev;
    unsigned long obj_ino;      // Object (ターゲットファイル)
    dev_t obj_dev;
    unsigned long new_obj_ino;
    dev_t new_obj_dev;
};

// チケットの振る舞いフラグ
#define TEAL_TICKET_FLG_SILENT_IO  0x01
#define TEAL_TICKET_FLG_INHERIT    0x02
#define TEAL_TICKET_FLG_NAMELESS_IPC    0x04
/* 0x08 is reserved; 0x10 is PARENT_MATCH. */
/* Reserved: deprecated session-bound tickets must fail closed on TICKET_ADD. */
#define TEAL_TICKET_FLG_SESSION_BOUND   (1U << 5)
#define TEAL_TICKET_FLG_LOGIN_REQUIRED  (1U << 6)
/* READY v8: explicit object-independent abstract AF_UNIX CONNECT cache.
 * Not a Self-Baking flag and never inferred from an obj==0 cache key. */
#define TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT (1U << 7)

// per-task exec meta（task->security 直置き）
#define TEAL_TASK_META_MAGIC 0x5445414Cull /* 'TEAL' */

struct teal_task_meta {
    unsigned long magic;
    char program[TEAL_PATH_MAX];
    char script[TEAL_SCRIPT_MAX];
    char args_head[TEAL_ARGS_MAX];
    struct teal_id_pair program_id;
    struct teal_id_pair script_id;

    /* 上位32bit: epoch、下位32bit: flags */
    atomic64_t privilege_state;

    /* EXEC確定待ち: bprm_checkでは旧メタデータを変更しない */
    char pending_program[TEAL_PATH_MAX];
    char pending_script[TEAL_SCRIPT_MAX];
    char pending_args[TEAL_ARGS_MAX];
    struct teal_id_pair pending_program_id;
    struct teal_id_pair pending_script_id;
    bool pending_exec_valid;
};

// TEALが必要とするBlobサイズを定義
struct lsm_blob_sizes teal_blob_sizes __ro_after_init = {
    .lbs_task = sizeof(struct teal_task_meta),
};

static inline struct teal_task_meta *
teal_task_meta_of(const struct task_struct *task)
{
    if (!task || !task->security)
        return NULL;

    return (struct teal_task_meta *)
        ((char *)task->security + teal_blob_sizes.lbs_task);
}


// --- Rust連携用ポインタ ---
static int (*teal_decision_maker)(int event_type, void *ctx) = NULL;
/* Userland MODE_SWITCH values, distinct from TEAL_REQ_F_AUDIT.
 * Kernel owns this latch across teald disconnect/re-REGISTER. Only an
 * authenticated MODE_SWITCH changes it. Initial state is AUDIT.
 */
#define TEAL_RUNTIME_AUDIT 0
#define TEAL_RUNTIME_ENFORCE 1
static atomic_t teal_runtime_mode = ATOMIC_INIT(TEAL_RUNTIME_AUDIT);
/* Direct AF_UNIX calls also exist when this built-in LSM is not selected. */
static bool teal_rim_lsm_initialized;
static inline bool teal_is_disabled(void);
static inline bool teal_should_bypass_all(void);

/* One source-level switch for early route delegation, scoped admission
 * and late enforcement. Do not enable before C6a3c3 integration is complete.
 */
#define TEAL_RIM_ENFORCEMENT_ACTIVE 0

void teal_register_decision_maker(int (*callback)(int, void*)) {
    teal_decision_maker = callback;
    printk(KERN_INFO "TEAL-LSM: Decision maker registered.\n");
}
EXPORT_SYMBOL(teal_register_decision_maker);

void teal_unregister_decision_maker(void) {
    teal_decision_maker = NULL;
    printk(KERN_INFO "TEAL-LSM: Decision maker unregistered.\n");
}
EXPORT_SYMBOL(teal_unregister_decision_maker);

int teal_get_current_pid(void) {
    return current->pid;
}
EXPORT_SYMBOL(teal_get_current_pid);

int teal_get_current_tgid(void) {
    return current->tgid;
}
EXPORT_SYMBOL(teal_get_current_tgid);

void teal_get_current_comm(char *buf, size_t len)
{
    if (!buf || len < TASK_COMM_LEN)
        return;

    /* current->comm は TASK_COMM_LEN の NUL 終端文字列 */
    memcpy(buf, current->comm, TASK_COMM_LEN);
    buf[TASK_COMM_LEN - 1] = '\0';

}
EXPORT_SYMBOL(teal_get_current_comm);

/* tealdとの同期が成立した現在のPolicy Epoch */
static atomic_t teal_current_epoch = ATOMIC_INIT(0);
/* 最後に確定したEpoch。切断・REGISTERではリセットしない。
 * teal_ticket_update_mutexで保護する。0は未使用。
 */
static u32 teal_last_epoch;

/* MPA Guard transfer / commit state (Stage 2).
 * These constants are a wire contract shared with teald netlink.rs.
 */
#define TEAL_GUARD_FORMAT_VERSION 1U
#define TEAL_GUARD_MAX_ENTRIES 1024U
#define TEAL_GUARD_MAX_PATH 4096U /* bytes excluding terminating NUL */
#define TEAL_GUARD_MAX_MEMORY (1024U * 1024U)
#define TEAL_GUARD_TTL (30 * HZ)
#define TEAL_GUARD_RECORD_OVERHEAD 9U /* u32 op + 3 u8 + u16 path_len */
#define TEAL_GUARD_OP_BITS 0x1ffU /* READ through CONNECT */
#define TEAL_GUARD_SOURCE 1U
#define TEAL_GUARD_DESTINATION 2U

enum teal_guard_object_type {
    TEAL_GUARD_PATH = 1,
    TEAL_GUARD_NETWORK = 2, /* not supported as an entry in v1 */
    TEAL_GUARD_ANY = 3,
};
enum teal_guard_match_type {
    TEAL_GUARD_EXACT = 1,
    TEAL_GUARD_PREFIX = 2,
    TEAL_GUARD_ALL = 3,
};
enum teal_guard_state {
    TEAL_GUARD_UNINITIALIZED = 0,
    TEAL_GUARD_READY = 1,
    TEAL_GUARD_INVALID = 2,
};
struct teal_mpa_guard_entry {
    u32 op_mask;
    u8 object_type;
    u8 match_type;
    u8 target_mask;
    u16 path_len;
    char *path;
};
struct teal_mpa_guard_snapshot {
    struct rcu_head rcu;
    u32 epoch;
    u32 entry_count;
    u32 state;
    u8 sha256[32];
    struct teal_mpa_guard_entry *entries;
};
struct teal_guard_staging {
    u64 tx_id;
    u64 owner_generation;
    u32 base_epoch;
    u32 next_epoch;
    u32 expected_count;
    u32 received_count;
    u32 total_bytes;
    u32 received_bytes;
    u32 owner_portid;
    u8 expected_sha256[32];
    unsigned long expires_jiffies;
    unsigned long *received_bitmap;
    struct teal_mpa_guard_entry *entries;
};
static DEFINE_MUTEX(teal_guard_update_mutex);
static struct teal_guard_staging *teal_guard_staging;
static struct teal_mpa_guard_snapshot __rcu *teal_guard_active;
static atomic64_t teal_guard_daemon_generation = ATOMIC64_INIT(0);

/* Called by the RX REGISTER path under the lifecycle mutex. Zero is
 * reserved for "no registration"; do not recycle a boot-lifetime identity.
 */
static int teal_register_next_generation(u64 previous, u64 *generation)
{
    if (previous == U64_MAX)
        return -EOVERFLOW;

    *generation = previous + 1;
    return 0;
}

/* Encode only the immutable registration values assigned by RX REGISTER.
 * The caller owns the reply and discards it in its entirety on failure.
 */
static int teal_register_put_reply(struct sk_buff *reply, u32 next_epoch,
                                  u32 runtime_mode, u64 generation,
                                  u32 rx_portid)
{
    if (!next_epoch || !generation || !rx_portid)
        return -EINVAL;

    if (nla_put_u32(reply, TEAL_ATTR_EPOCH, next_epoch) ||
        nla_put_u16(reply, TEAL_ATTR_GUARD_FORMAT_VERSION,
                    TEAL_GUARD_FORMAT_VERSION) ||
        nla_put_u16(reply, TEAL_ATTR_GUARD_COMMIT_VERSION, 1) ||
        nla_put_u32(reply, TEAL_ATTR_RUNTIME_MODE, runtime_mode) ||
        nla_put_u16(reply, TEAL_ATTR_READY_VERSION, 8) ||
        nla_put_u64_64bit(reply, TEAL_ATTR_REGISTER_GENERATION,
                          generation, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(reply, TEAL_ATTR_REGISTER_RX_PORTID, rx_portid))
        return -EMSGSIZE;

    return 0;
}
static void teal_guard_expiry_workfn(struct work_struct *work);
static DECLARE_DELAYED_WORK(teal_guard_expiry_work, teal_guard_expiry_workfn);


// --- 待機キュー & JIT管理 ---
// teal_request.flags definition
#define TEAL_REQ_F_AUDIT      (1U << 0)
#define TEAL_REQ_F_DELIVERED  (1U << 1)
#define TEAL_REQ_F_TRUNC      (1U << 2)   // ★追加

// ==========================================
// TEAL デュアルレーン・データ構造定義
// ==========================================

// --- Control Lane (特急・同期レーン) 用 ---
static LIST_HEAD(teal_ctl_list);                             // ENFORCEモードのREQを入れるリスト
static DEFINE_SPINLOCK(teal_ctl_lock);                       // Controlレーン専用ロック
static DECLARE_WAIT_QUEUE_HEAD(teal_ctl_wait_queue);         // Decision Worker (teald) および カーネルプロセス を待機させるキュー

// --- 共通管理用 ---
static atomic64_t teal_next_id = ATOMIC64_INIT(1);           // 競合を防ぐアトミックなID発番機

static int teal_req_wait_and_detach(struct teal_request *req);
static inline int teal_decision_to_rc(int decision);
static struct teal_request *teal_req_build(const char *action,
                                           const char *target_name,
                                           u64 target_dev,
                                           u64 target_ino,
                                           const char *new_target,
                                           u64 new_target_dev,
                                           u64 new_target_ino,
                                           const char *exec_path,
                                           const char *script_path,
                                           const char *applet,
                                           const char *args);
static int teal_req_enqueue(struct teal_request *req);

// --- 待機ロジック (Rustから呼ばれる) ---
int teal_wait_for_approval(const char *action,
                           const char *target_name,
                           u64 target_dev,
                           u64 target_ino,
                           const char *new_target,
                           u64 new_target_dev,
                           u64 new_target_ino,
                           const char *exec_path,
                           const char *script_path,
                           const char *applet,
                           const char *args)
{
    struct teal_request *req;
    int decision;
    int rc;

    might_sleep();

    /* 防御的プログラミング (サニタイズ) */
    if (IS_ERR_OR_NULL(action))      action = "unknown";
    if (IS_ERR_OR_NULL(target_name)) target_name = "unknown";
    // RENAME以外では空で来るため、安全なデフォルト値 "-" をセット
    if (IS_ERR_OR_NULL(new_target))  new_target = "-"; 
    
    if (IS_ERR_OR_NULL(exec_path))   exec_path = "unknown";
    if (IS_ERR_OR_NULL(script_path)) script_path = "none";
    if (IS_ERR_OR_NULL(applet))      applet = "none";

    /*
     * exec_path : 実行バイナリの絶対パス（例: /bin/sh, /usr/bin/python）
     * script_path : スクリプト実体（例: foo.sh, bar.py）
     * バイナリ直実行の場合は NULL ("none"に置換済み)
     */
    req = teal_req_build(action, target_name, target_dev, target_ino, 
                         new_target, new_target_dev, new_target_ino,
                         exec_path, script_path, applet, args);
    if (!req)
        return -ENOMEM;

    rc = teal_req_enqueue(req);
    if (rc < 0) {
        int decision_rc;

        /* An admission rejected by the mode handshake must not be
         * converted to ALLOW, even if READY is restored before this point. */
        if (req->transition_rejected) {
            pr_warn_ratelimited("TEAL: MODE_TRANSITION admission rejected; verdict=DENY\n");
            kfree(req);
            return -EACCES;
        }
        /* A future scoped request may never turn transport failure
         * into a generic Guard fallback approval. */
        if (req->rim_role != TEAL_RIM_NONE) {
            kfree(req);
            return -EACCES;
        }
        /* AUDIT is non-blocking once admitted. ENFORCE failures use the
         * last complete Guard subject to the final transition check. */
        decision_rc = (req->flags & TEAL_REQ_F_AUDIT) ? 0 :
                      teal_guard_failure_decision(req,
                          rc == -EAGAIN ? "RECOVERING" : "SEND_FAILURE", rc);
        kfree(req);
        return decision_rc;
    }

    /*
     * AUDIT: do not block.
     * teald will read + decide + log, then CONSUME to reclaim.
     */
    if (req->flags & TEAL_REQ_F_AUDIT) {
        kfree(req); // AUDITは待ちリストに入っていないのでここでfree
        return 0;
    }

    decision = teal_req_wait_and_detach(req);
    kfree(req);

    return teal_decision_to_rc(decision);
}
EXPORT_SYMBOL(teal_wait_for_approval);

static inline struct teal_task_meta *teal_task_meta_current(void)
{
    return teal_task_meta_of(current);
}

#define TEAL_BAKE_FLAGS_MASK \
    (TEAL_TICKET_FLG_SILENT_IO | \
     TEAL_TICKET_FLG_NAMELESS_IPC | \
     TEAL_TICKET_FLG_INHERIT)

/* Pure Self-Baking checks. The caller must serialize the state snapshot
 * AND the authorization/inheritance commit with daemon_state_lock.
 * privilege_state: upper 32 bits = authorization epoch, lower 32 = flags.
 */
static u32 teal_baked_flags(u64 state, u32 epoch, bool ready,
                           bool transitioning)
{
    if (!ready || transitioning || !epoch || (u32)(state >> 32) != epoch)
        return 0;

    return (u32)state & TEAL_BAKE_FLAGS_MASK;
}

static u64 teal_baked_inherit_state(u64 state, u32 epoch, bool ready,
                                    bool transitioning)
{
    u32 flags = teal_baked_flags(state, epoch, ready, transitioning);

    return (flags & TEAL_TICKET_FLG_INHERIT) ?
           ((u64)epoch << 32) | flags : 0;
}

/* Invalid candidates leave the existing blob untouched (not re-tagged).
 * Only a valid ticket may create/merge flags for the current epoch.
 */
static u64 teal_baked_merge_state(u64 old_state, u32 ticket_epoch,
                                  u32 ticket_flags, u32 epoch, bool ready,
                                  bool transitioning)
{
    u32 flags = teal_baked_flags(((u64)ticket_epoch << 32) | ticket_flags,
                                 epoch, ready, transitioning);

    if (!flags)
        return old_state;

    flags |= teal_baked_flags(old_state, epoch, ready, transitioning);
    return ((u64)epoch << 32) | flags;
}

/* Final privilege authorization point, not a reusable flag snapshot.
 * Call only after checking the operation's Tier 2 eligibility. As with
 * a normal Fast Path hit, an allow committed before publication may
 * finish afterwards; no old allow may commit after publication.
 */
static inline bool teal_baked_allows(u32 requested_flags)
{
    struct teal_task_meta *meta = teal_task_meta_current();
    unsigned long irqflags;
    bool allowed;

    if (!meta || meta->magic != TEAL_TASK_META_MAGIC)
        return false;

    /* Negative-only shortcut: an empty blob can never grant a privilege. */
    if (!(u32)atomic64_read(&meta->privilege_state))
        return false;

    spin_lock_irqsave(&teal_daemon_state_lock, irqflags);
    allowed = !!(teal_baked_flags(
                    (u64)atomic64_read(&meta->privilege_state),
                    (u32)atomic_read(&teal_current_epoch),
                    atomic_read(&teal_daemon_ready),
                    teal_mode_transition_pending) & requested_flags);
    spin_unlock_irqrestore(&teal_daemon_state_lock, irqflags);
    return allowed;
}

/* Called only after a successful non-EXEC ticket commit, under the same
 * lock (including ticket zero's non-consuming hit). Never acquire it again.
 */
static inline void teal_bake_ticket_flags_locked(
    const struct teal_ticket_add_payload *ticket)
{
    struct teal_task_meta *meta;
    u64 old_state, new_state, prev;

    lockdep_assert_held(&teal_daemon_state_lock);

    if (!ticket || !(ticket->flags & TEAL_BAKE_FLAGS_MASK))
        return;

    meta = teal_task_meta_current();
    if (!meta || meta->magic != TEAL_TASK_META_MAGIC)
        return;

    for (;;) {
        old_state = (u64)atomic64_read(&meta->privilege_state);
        new_state = teal_baked_merge_state(old_state, READ_ONCE(ticket->epoch),
                         ticket->flags, (u32)atomic_read(&teal_current_epoch),
                         atomic_read(&teal_daemon_ready),
                         teal_mode_transition_pending);
        if (new_state == old_state)
            return;

        prev = (u64)atomic64_cmpxchg(&meta->privilege_state,
                                    (s64)old_state, (s64)new_state);
        if (prev == old_state)
            return;
        cpu_relax();
    }
}

static struct teal_request *teal_req_build(const char *action,
                                           const char *target_name,
                                           u64 target_dev,
                                           u64 target_ino,
                                           const char *new_target,
                                           u64 new_target_dev,
                                           u64 new_target_ino,
                                           const char *exec_path,
                                           const char *script_path,
                                           const char *applet,
                                           const char *args)
{
    struct teal_request *req;
    const struct cred *cred;
    kuid_t auid;
    uid_t host_uid;
    struct teal_task_meta *m;
    bool need_prog_recovery = false;

    if (IS_ERR_OR_NULL(target_name) || target_name[0] == '\0')
        return NULL;

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return NULL;

    /* 基本情報のセット */
    cred = current_cred();
    host_uid = from_kuid_munged(&init_user_ns, cred->euid);
    req->pid = current->tgid;

    rcu_read_lock();
    req->ppid = task_tgid_vnr(rcu_dereference(current->real_parent));
    rcu_read_unlock();

    auid = audit_get_loginuid(current);
    req->sessionid = task_session_vnr(current);
    req->audit_sessionid = audit_get_sessionid(current);

    req->loginuid = uid_valid(auid)
        ? from_kuid_munged(&init_user_ns, auid)
        : U32_MAX;

    req->uid = host_uid;
    req->gid = from_kgid_munged(&init_user_ns, cred->egid);

    // ==========================================
    // ★ メタデータの取得と欠落チェック
    // ==========================================
    m = teal_task_meta_current();
    if (m && m->magic == TEAL_TASK_META_MAGIC) {
        req->prog_dev = m->program_id.dev;
        req->prog_ino = m->program_id.ino;
        req->script_dev = m->script_id.dev;
        req->script_ino = m->script_id.ino;

        /* IDが0、またはパスが未設定ならリカバリが必要と判断 */
        if (req->prog_dev == 0 || (exec_path && exec_path[0] == '-'))
            need_prog_recovery = true;
    } else {
        need_prog_recovery = true;
    }

    // ==========================================
    // ★ 保険：実行ファイルから情報を直接解決する
    // ==========================================
    if (need_prog_recovery) {
        struct file *exe = get_task_exe_file(current);
        if (exe) {
            struct inode *inode = file_inode(exe);
            req->prog_dev = inode->i_sb->s_dev;
            req->prog_ino = inode->i_ino;

            /* パス名が "-" または NULL の場合のみ d_path で解決を試みる */
            if (!exec_path || exec_path[0] == '-' || exec_path[0] == '\0') {
                char *tbuf = __getname();
                if (tbuf) {
                    char *p = d_path(&exe->f_path, tbuf, PATH_MAX);
                    if (!IS_ERR(p)) {
                        strscpy(req->program, p, sizeof(req->program));
                        exec_path = req->program; /* 下段のコピー処理で上書きされないようにする */
                    }
                    __putname(tbuf);
                }
            }
            fput(exe);

            /* ついでにタスクメタデータ(キャッシュ)も修復しておくと、次回から高速化される */
            if (m && m->magic == TEAL_TASK_META_MAGIC) {
                m->program_id.dev = req->prog_dev;
                m->program_id.ino = req->prog_ino;
                if (exec_path && exec_path[0] != '-')
                    strscpy(m->program, exec_path, sizeof(m->program));
            }
        }
    }

    /* ターゲット情報とアクションのセット */
    req->target_dev = target_dev;
    req->target_ino = target_ino;
    // 新しいターゲット情報をセット
    req->new_target_dev = new_target_dev;
    req->new_target_ino = new_target_ino;

    strscpy(req->action, !IS_ERR_OR_NULL(action) ? action : "-", sizeof(req->action));
    if (strscpy(req->target, target_name, sizeof(req->target)) < 0)
        req->flags |= TEAL_REQ_F_TRUNC;
    
    // 新しいパス情報を構造体にコピー
    if (!IS_ERR_OR_NULL(new_target) && new_target[0]) {
        if (strscpy(req->new_target, new_target,
                    sizeof(req->new_target)) < 0)
            req->flags |= TEAL_REQ_F_TRUNC;
    } else {
        strscpy(req->new_target, "-", sizeof(req->new_target));
    }

    /* パス情報の最終コピー */
    if (!IS_ERR_OR_NULL(exec_path) && exec_path[0] && exec_path != req->program)
        strscpy(req->program, exec_path, sizeof(req->program));
    else if (!req->program[0])
        strscpy(req->program, "-", sizeof(req->program));

    if (!IS_ERR_OR_NULL(script_path) && script_path[0])
        strscpy(req->script, script_path, sizeof(req->script));
    else
        strscpy(req->script, "-", sizeof(req->script));

    if (!IS_ERR_OR_NULL(applet) && applet[0])
        strscpy(req->applet, applet, sizeof(req->applet));

    // ==========================================
    // ★ 引数 (args_head) のセット
    // ==========================================
    /* 1. 明示的に渡された args を最優先 (bprm_check からの最新引数など) */
    if (!IS_ERR_OR_NULL(args) && args[0] != '\0' && args[0] != '-') {
        strscpy(req->args_head, args, sizeof(req->args_head));
    }
    /* 2. 引数が渡されなかった場合の保険: 既存タスクメタデータから補完 */
    else if (m && m->magic == TEAL_TASK_META_MAGIC && m->args_head[0] != '\0') {
        strscpy(req->args_head, m->args_head, sizeof(req->args_head));
    }
    /* 3. どちらも無ければ "-" */
    else {
        strscpy(req->args_head, "-", sizeof(req->args_head));
    }

    return req;
}

#define TEAL_DECISION_TIMEOUT_HZ    msecs_to_jiffies(3000)  // 3000ms = 3秒
#define TEAL_DECISION_APPROVE       1                       // 0 (ALLOW)
/* Never interpreted as a generic ALLOW by teal_decision_to_rc(). */
#define TEAL_DECISION_RIM_APPROVE   3

static int teal_req_wait_and_detach(struct teal_request *req)
{
    long remaining;
    int decision;
    int rc;

    remaining = wait_event_interruptible_timeout(
        teal_ctl_wait_queue,
        READ_ONCE(req->decision) != 0,
        TEAL_DECISION_TIMEOUT_HZ
    );

    /* Close the request under the same lock as APPROVE/DENY and FLUSH.
     * Prefer a committed decision even if timeout or signal raced it.
     * Once detached, a late reply cannot change the fallback result.
     */
    spin_lock(&teal_ctl_lock);
    decision = req->decision;
    list_del(&req->list);
    spin_unlock(&teal_ctl_lock);

    if (decision)
        return decision;
    if (remaining == 0) {
        if (req->rim_role != TEAL_RIM_NONE)
            return -EACCES;
        rc = teal_guard_failure_decision(req, "TIMEOUT", 0);
        return rc == 0 ? TEAL_DECISION_APPROVE : rc;
    }
    if (remaining < 0)
        return -EINTR;
    return -EIO;
}

/* The C runtime latch is the only source of Mode. Set the request lane
 * exactly once at admission, preserving any previously collected flags.
 * Caller serializes admission with Mode/epoch/READY publication. */
static int teal_req_admission_status(u32 mode, bool ready, bool transitioning,
                                     u32 *flags)
{
    if (transitioning)
        return -EBUSY;
    if (mode == TEAL_RUNTIME_AUDIT) {
        *flags |= TEAL_REQ_F_AUDIT;
        return 0;
    }
    if (mode != TEAL_RUNTIME_ENFORCE)
        return -EINVAL;
    return ready ? 0 : -EAGAIN;
}

/* Caller holds daemon_state_lock. AUDIT is allowed even during recovery,
 * but those observations must not seed tickets after the next READY. */
static u32 teal_req_ready_epoch(u32 last_epoch, u32 current_epoch,
                               bool ready, bool transitioning)
{
    if (!ready || transitioning || !current_epoch || current_epoch != last_epoch)
        return 0;
    return current_epoch;
}

static int teal_rim_admit_locked(struct teal_request *req,
                                 struct teal_rim_connect_scope *scope,
                                 struct sock *client);

static int teal_req_enqueue_scoped(struct teal_request *req,
                                   struct teal_rim_connect_scope *scope,
                                   struct sock *client, bool audit_only)
{
    unsigned long flags;
    u32 mode;
    int rc;
    req->id = atomic64_inc_return(&teal_next_id);

    /* Select Mode and register ENFORCE waiters under the same lock.
     * No Netlink send or allocation under either spinlock.
     * Lock order: daemon_state_lock -> ctl_lock. */
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    req->admission_epoch = teal_last_epoch;
    req->transition_rejected = teal_mode_transition_pending;
    req->request_epoch = teal_req_ready_epoch(req->admission_epoch,
                                  (u32)atomic_read(&teal_current_epoch),
                                  atomic_read(&teal_daemon_ready),
                                  req->transition_rejected);
    mode = (u32)atomic_read(&teal_runtime_mode);
    /* A scoped AUDIT observation is never converted into an ENFORCE
     * request by a mode race. Do not even publish a waiter in that case.
     */
    if (audit_only && (mode != TEAL_RUNTIME_AUDIT || scope || client ||
                       req->rim_role != TEAL_RIM_NONE))
        rc = -EACCES;
    else
        rc = teal_req_admission_status(mode,
                                      atomic_read(&teal_daemon_ready),
                                      req->transition_rejected, &req->flags);
    /* Bind the invocation proof before publishing the pending request.
     * A marked request without its own scope cannot enter either lane.
     */
    if (!rc && (scope || client || req->rim_role != TEAL_RIM_NONE))
        rc = teal_rim_admit_locked(req, scope, client);
    if (rc) {
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
        return rc;
    }
    if (req->flags & TEAL_REQ_F_AUDIT) {
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
        return teal_genl_send_req(req);
    }
    spin_lock(&teal_ctl_lock);
    list_add_tail(&req->list, &teal_ctl_list);
    spin_unlock(&teal_ctl_lock);
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

    rc = teal_genl_send_req(req);
    if (rc < 0) {
        spin_lock(&teal_ctl_lock);
        if (req->decision) {
            /* A reply or flush already committed a decision. Leave the
             * entry for wait_and_detach, not the Guard failure path.
             */
            rc = 0;
        } else {
            list_del(&req->list);
        }
        spin_unlock(&teal_ctl_lock);
    }
    return rc;
}

static int teal_req_enqueue(struct teal_request *req)
{
    return teal_req_enqueue_scoped(req, NULL, NULL, false);
}

static inline int teal_decision_to_rc(int decision)
{
    if (decision == 1)
        return 0;          /* approved */
    if (decision < 0)
        return decision;   /* already errno */
    if (decision == 2)
        return -EACCES;    /* legacy denied */
    if (decision == 0)
        return -EIO;       /* should not happen: still pending */
    return -EIO;           /* unknown positive */
}

static struct workqueue_struct *teal_wq;

/* Pure check: caller must hold daemon_state_lock across the epoch/READY
 * snapshot and the subsequent decision commit.
 */
static int teal_approve_epoch_status(u32 decision_epoch, u32 kernel_epoch,
                                    bool ready)
{
    if (!decision_epoch)
        return -EINVAL;
    if (decision_epoch != kernel_epoch)
        return -ESTALE;
    if (!ready)
        return -EAGAIN;
    return 0;
}

/* Final ticket authorization, not just candidate matching. The caller
 * serializes this check and consumption with epoch/READY publication.
 * A rejected candidate must never consume a use or grant baked flags.
 * Ticket zero remains a non-consuming NotManaged cache entry.
 */
static int teal_ticket_commit_use(struct teal_ticket_add_payload *ticket,
                                  u32 epoch, bool ready, u64 now)
{
    int rc = teal_approve_epoch_status(READ_ONCE(ticket->epoch), epoch,
                                      ready);

    if (rc)
        return rc;
    if (now > ticket->expires_at)
        return -ETIME;
    if (ticket->ticket_id == 0)
        return atomic_read(&ticket->uses_left) != 0 ? 0 : -ENOENT;

    rc = atomic_dec_if_positive(&ticket->uses_left);
    return rc < 0 ? -ENOENT : rc;
}

/* Preserve the existing audit-level contract. ID zero never emits INFO. */
static bool teal_ticket_consumption_logged(const struct teal_ticket_add_payload *ticket,
                                           int uses)
{
    return uses >= 0 && ticket->ticket_id != 0 &&
           (ticket->audit_flags == 2 ||
            (ticket->audit_flags == 0 && uses == 0));
}

/* Flat u64 TLVs: preserve schema-v1 groups at 68..88 and append
 * RIM_FINAL at 91..97. Do not encode counters at request attributes 89/90.
 * UNSPEC is reserved exclusively for alignment padding in this reply.
 */
static int teal_info_put_counters(
    struct sk_buff *reply,
    const u64 values[TEAL_INFO_EVT_COUNT][TEAL_INFO_COUNTER_COUNT])
{
    int evt, counter;

    BUILD_BUG_ON(TEAL_ATTR_INFO_EXPIRED_ELIGIBLE !=
                 TEAL_ATTR_INFO_CONSUMED_ELIGIBLE + TEAL_INFO_COUNTER_COUNT);
    BUILD_BUG_ON(TEAL_ATTR_INFO_MISMATCH_ELIGIBLE !=
                 TEAL_ATTR_INFO_EXPIRED_ELIGIBLE + TEAL_INFO_COUNTER_COUNT);
    BUILD_BUG_ON(TEAL_ATTR_INFO_MISMATCH_UNICAST_FAILED !=
                 TEAL_ATTR_INFO_CONSUMED_ELIGIBLE +
                 TEAL_INFO_V1_EVT_COUNT * TEAL_INFO_COUNTER_COUNT - 1);
    BUILD_BUG_ON(TEAL_INFO_RIM_FINAL != TEAL_INFO_V1_EVT_COUNT);
    BUILD_BUG_ON(TEAL_INFO_EVT_COUNT != TEAL_INFO_V1_EVT_COUNT + 1);
    BUILD_BUG_ON(TEAL_ATTR_INFO_RIM_FINAL_ELIGIBLE !=
                 TEAL_ATTR_RIM_GENERATION + 1);
    BUILD_BUG_ON(TEAL_ATTR_INFO_RIM_FINAL_UNICAST_FAILED !=
                 TEAL_ATTR_INFO_RIM_FINAL_ELIGIBLE + TEAL_INFO_COUNTER_COUNT - 1);
    BUILD_BUG_ON(TEAL_ATTR_RIM_FINAL_VERSION !=
                 TEAL_ATTR_INFO_RIM_FINAL_UNICAST_FAILED + 1);
    for (evt = 0; evt < TEAL_INFO_V1_EVT_COUNT; evt++)
        for (counter = 0; counter < TEAL_INFO_COUNTER_COUNT; counter++)
            if (nla_put_u64_64bit(reply, TEAL_ATTR_INFO_CONSUMED_ELIGIBLE +
                                 evt * TEAL_INFO_COUNTER_COUNT + counter,
                                 values[evt][counter], TEAL_ATTR_UNSPEC))
                return -EMSGSIZE;
    for (counter = 0; counter < TEAL_INFO_COUNTER_COUNT; counter++)
        if (nla_put_u64_64bit(reply, TEAL_ATTR_INFO_RIM_FINAL_ELIGIBLE + counter,
                             values[TEAL_INFO_RIM_FINAL][counter],
                             TEAL_ATTR_UNSPEC))
            return -EMSGSIZE;
    return 0;
}

/* Encode every mandatory v2 field, including zero-valued counters. The
 * caller discards the entire reply on failure. No state/INFO accounting.
 */
static int teal_info_put_status(
    struct sk_buff *reply, u32 epoch, u8 ready, u32 rx_portid,
    u64 generation, u64 begin_ns, u64 end_ns,
    const u64 values[TEAL_INFO_EVT_COUNT][TEAL_INFO_COUNTER_COUNT])
{
    if (nla_put_u16(reply, TEAL_ATTR_INFO_STATUS_VERSION,
                    TEAL_INFO_STATUS_VERSION) ||
        nla_put_u32(reply, TEAL_ATTR_EPOCH, epoch) ||
        nla_put_u8(reply, TEAL_ATTR_RECOVERY_STATE, ready) ||
        nla_put_u32(reply, TEAL_ATTR_INFO_STATUS_RX_PORTID, rx_portid) ||
        nla_put_u64_64bit(reply, TEAL_ATTR_INFO_STATUS_GENERATION,
                         generation, TEAL_ATTR_UNSPEC) ||
        nla_put_u64_64bit(reply, TEAL_ATTR_INFO_STATUS_BEGIN_NS,
                         begin_ns, TEAL_ATTR_UNSPEC) ||
        nla_put_u64_64bit(reply, TEAL_ATTR_INFO_STATUS_END_NS,
                         end_ns, TEAL_ATTR_UNSPEC) ||
        teal_info_put_counters(reply, values))
        return -EMSGSIZE;
    return 0;
}

/* Called only after the existing INFO selection predicate succeeds. */
static struct teal_log_entry *teal_info_alloc_log(enum teal_info_evt evt)
{
    struct teal_log_entry *log;

    teal_info_count(teal_info_stats, evt, TEAL_INFO_ELIGIBLE);
    log = kmalloc(sizeof(*log), GFP_ATOMIC);
    if (!log)
        teal_info_count(teal_info_stats, evt, TEAL_INFO_CONTEXT_ALLOC_FAILED);
    return log;
}

/* ticket is immutable apart from uses_left and kept alive by RCU or the
 * update mutex. Never source the generation from send-time daemon state. */
static void teal_fill_ticket_info(struct teal_log_entry *log,
                                 const struct teal_ticket_add_payload *ticket,
                                 enum ticket_event_type type, u32 uses,
                                 u64 event_time_ns)
{
    log->type = type;
    log->ticket_id = ticket->ticket_id;
    log->epoch = ticket->epoch;
    log->uid = ticket->uid;
    log->uses_left_snapshot = uses;
    log->event_time_ns = event_time_ns;
    log->org_dev = ticket->org.dev;
    log->org_ino = ticket->org.ino;
    log->obj_dev = ticket->obj.dev;
    log->obj_ino = ticket->obj.ino;
    log->new_obj_dev = ticket->new_obj.dev;
    log->new_obj_ino = ticket->new_obj.ino;
}

/* Count every actual pending-request DENY caused by an epoch mismatch,
 * independently of the rate limit on diagnostic logs.
 */
static atomic64_t teal_approve_epoch_mismatch_count = ATOMIC64_INIT(0);

static int teal_genl_send_epoch_mismatch(const struct teal_request *req,
                                         u32 portid, u32 decision_epoch,
                                         u32 kernel_epoch, u64 event_time_ns);
static atomic64_t teal_epoch_mismatch_notify_dropped = ATOMIC64_INIT(0);

static int handle_approve_deny(const struct genl_info *info, u64 id,
                               bool approve, u32 decision_epoch)
{
    struct teal_request *req;
    unsigned long flags;
    u32 kernel_epoch = 0, audit_portid = 0;
    u64 event_time_ns = 0;
    struct teal_request *audit_req = NULL;
    bool committed = false;
    int rc;

    /* Same state lock as epoch publication, READY and disconnect. Hold
     * it through the decision write; ctl_lock protects request lifetime.
     */
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    rc = teal_nl_check_authorized_locked(info);
    if (rc)
        goto out_state;

    rc = -ENOENT;
    spin_lock(&teal_ctl_lock);
    list_for_each_entry(req, &teal_ctl_list, list) {
        if (req->id != id || req->decision != 0)
            continue;

        rc = 0;
        if (approve && req->rim_role != TEAL_RIM_NONE) {
            /* Legacy APPROVE cannot produce an explicit RIM decision. */
            rc = -EACCES;
        } else if (approve) {
            kernel_epoch = (u32)atomic_read(&teal_current_epoch);
            rc = teal_approve_epoch_status(decision_epoch, kernel_epoch,
                                          atomic_read(&teal_daemon_ready));
        }
        WRITE_ONCE(req->decision, approve && !rc ?
                   TEAL_DECISION_APPROVE : -EACCES);
        committed = true;
        if (rc == -ESTALE) {
            /* Copy only on actual mismatch, while req is still owned by
             * the pending list. Never dereference req after unlock/wakeup. */
            audit_portid = (u32)atomic_read(&teal_daemon_rx_portid);
            event_time_ns = ktime_get_real_ns();
            teal_info_count(teal_info_stats, TEAL_INFO_EPOCH_MISMATCH,
                            TEAL_INFO_ELIGIBLE);
            audit_req = kmemdup(req, sizeof(*req), GFP_ATOMIC);
            if (!audit_req)
                teal_info_count(teal_info_stats, TEAL_INFO_EPOCH_MISMATCH,
                                TEAL_INFO_CONTEXT_ALLOC_FAILED);
        }
        break;
    }
    spin_unlock(&teal_ctl_lock);
out_state:
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

    if (committed) {
        wake_up_interruptible(&teal_ctl_wait_queue);
        if (rc == -ESTALE) {
            u64 total = (u64)atomic64_inc_return(
                &teal_approve_epoch_mismatch_count);

            pr_warn_ratelimited("TEAL: EPOCH_MISMATCH trans_id=%llu decision_epoch=%u kernel_epoch=%u verdict=DENY total=%llu\n",
                                (unsigned long long)id, decision_epoch,
                                kernel_epoch, (unsigned long long)total);
            /* Best effort on the existing RX lane; no wait for teald.
             * Failure cannot change the already committed DENY. */
            if (!audit_req || teal_genl_send_epoch_mismatch(audit_req,
                    audit_portid, decision_epoch, kernel_epoch, event_time_ns)) {
                u64 dropped = (u64)atomic64_inc_return(
                    &teal_epoch_mismatch_notify_dropped);
                pr_warn_ratelimited("TEAL: EPOCH_MISMATCH notification lost trans_id=%llu dropped=%llu\n",
                                    (unsigned long long)id,
                                    (unsigned long long)dropped);
            }
            kfree(audit_req);
        } else if (rc == -EINVAL || rc == -EAGAIN) {
            pr_warn_ratelimited("TEAL: %s trans_id=%llu decision_epoch=%u kernel_epoch=%u verdict=DENY\n",
                                rc == -EINVAL ? "EPOCH_INVALID" : "NOT_READY",
                                (unsigned long long)id, decision_epoch,
                                kernel_epoch);
        }
    }
    return rc;
}

/**
 * handle_ticket_add - チケットを検証し、リストに追加する
 * @ticket: create_ticketで生成された構造体へのポインタ
 *
 * Return: 0 (成功), またはエラーコード
 */
static int handle_ticket_add(struct teal_ticket_add_payload *ticket)
{
    struct teal_inode_cache *entry;
    int ret;

    if (!ticket)
        return -EINVAL;

    if (atomic_read(&ticket->uses_left) == 0) {
        kfree(ticket);
        wake_up_all(&teal_ctl_wait_queue);
        return 0;
    }

    /* 1. キャッシュエントリを先に確保 */
    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        kfree(ticket);
        return -ENOMEM;
    }

    entry->obj_key = ticket->obj;
    entry->ticket = ticket;

    /* 2. チケット更新処理の排他制御 */
    mutex_lock(&teal_ticket_update_mutex);

    /* 3. epochの最終確認 */
    if (!atomic_read(&teal_daemon_ready) || ticket->epoch == 0 ||
        ticket->epoch != (u32)atomic_read(&teal_current_epoch)) {
        ret = -ESTALE;
        goto err_unlock;
    }

    /* 4. ハッシュテーブルへの登録 */
    ret = rhltable_insert(&teal_ticket_ht,
                         &entry->node,
                         teal_cache_params);
    if (ret)
        goto err_unlock;

    /* 5. リストへの登録 */
    ticket->cache_entry = entry;
    list_add_tail(&ticket->list, &teal_ticket_list);

    mutex_unlock(&teal_ticket_update_mutex);

    /* 6. 正常に登録できた場合だけ待機プロセスへ通知 */
    wake_up_all(&teal_ctl_wait_queue);

    return 0;

err_unlock:
    mutex_unlock(&teal_ticket_update_mutex);
    kfree(entry);
    kfree(ticket);
    return ret;
}

// ==========================================
// TEAL Generic Netlink: 受信 (User -> Kernel)
// ==========================================

/*
 * 【キュー初期化ヘルパー】
 * teald のアタッチ(起動)時やデタッチ時に、カーネル内に残っている
 * 古いリクエストや未送信ログを安全に破棄する。
 */
static void teal_flush_all_queues_locked(void) {
    struct teal_request *req, *tmp_req;
    struct teal_ticket_add_payload *ticket, *tmp_tick;

    /* 1. 承認待ちリクエスト（Control Lane）の解放 */
    spin_lock(&teal_ctl_lock);
    list_for_each_entry_safe(req, tmp_req, &teal_ctl_list, list) {
        if (req->decision == 0) {
            WRITE_ONCE(req->decision, -EACCES);     // 拒否として解除
        }
    }
    spin_unlock(&teal_ctl_lock);
    
    /* 待機中の全プロセスを一斉に起こす */
    wake_up_all(&teal_ctl_wait_queue);

    /* 2. チケットキャッシュ（Fast Path）の全解放 */
    list_for_each_entry_safe(ticket, tmp_tick, &teal_ticket_list, list) {
        // ハッシュテーブル（索引）からの削除
        if (ticket->cache_entry) {
            struct teal_inode_cache *entry = ticket->cache_entry;
            int ret;

            ret = rhltable_remove(
                &teal_ticket_ht,
                &entry->node,
                teal_cache_params
            );

            if (ret) {
                pr_err_ratelimited(
                    "TEAL: rhltable_remove failed (ret=%d, ticket_id=%llu)\n",
                    ret,
                    (unsigned long long)ticket->ticket_id
                );
                continue;
            }

            kfree_rcu(entry, rcu);
        }

        list_del(&ticket->list);
        kfree_rcu(ticket, rcu);
    }

    pr_info("TEAL: All queues and ticket caches flushed. Falling back to slow path.\n");
}

static void teal_flush_all_queues(void)
{
    mutex_lock(&teal_ticket_update_mutex);
    teal_flush_all_queues_locked();
    mutex_unlock(&teal_ticket_update_mutex);
}

/*
 * コマンド: TEAL_CMD_REGISTER
 * teald が起動した際の一番最初の挨拶。ここでポートIDを登録し、監査ループを回避する。
 */
/*
 * 切断通知では状態を即時無効化し、キャッシュ破棄はworkqueueへ委譲する。
 * 新しいREGISTERが先行した場合はREGISTER側がフラッシュ済みなので、
 * cleanup workerが新セッションのチケットを消さないよう判定する。
 */
/* Guard staging and immutable active snapshots. */
static void teal_guard_free_staging_locked(void)
{
    struct teal_guard_staging *s = teal_guard_staging;
    u32 i;

    if (!s)
        return;
    teal_guard_staging = NULL;
    for (i = 0; i < s->expected_count; i++)
        kfree(s->entries[i].path);
    kfree(s->entries);
    bitmap_free(s->received_bitmap);
    kfree(s);
}

static void teal_guard_discard_staging(void)
{
    mutex_lock(&teal_guard_update_mutex);
    teal_guard_free_staging_locked();
    mutex_unlock(&teal_guard_update_mutex);
}

/* Old snapshots remain readable by timeout readers until their RCU grace
 * period ends. The callback must not sleep; entries and strings are kmalloc.
 */
static void teal_guard_free_active_rcu(struct rcu_head *head)
{
    struct teal_mpa_guard_snapshot *snapshot =
        container_of(head, struct teal_mpa_guard_snapshot, rcu);
    u32 i;

    if (snapshot->entries) {
        for (i = 0; i < snapshot->entry_count; ++i)
            kfree(snapshot->entries[i].path);
    }
    kfree(snapshot->entries);
    kfree(snapshot);
}

/* Canonical Guard digest v1:
 * index-ordered records; each is:
 *    LE32 op_mask | u8 object_type | u8 match_type | u8 target_mask |
 *    LE16 path_length | raw path bytes (NO trailing NUL).
 * An empty Guard is SHA256 of the empty byte string.
 * The format is deliberately independent of C structure padding and endian.
 */
static int teal_guard_digest_entries(const struct teal_mpa_guard_entry *entries,
                                     u32 count, u8 digest[32])
{
    struct crypto_shash *tfm;
    struct shash_desc *desc;
    u8 record[TEAL_GUARD_RECORD_OVERHEAD];
    u32 i;
    int rc;

    tfm = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(tfm))
        return PTR_ERR(tfm);
    desc = kzalloc(sizeof(*desc) + crypto_shash_descsize(tfm), GFP_KERNEL);
    if (!desc) {
        crypto_free_shash(tfm);
        return -ENOMEM;
    }
    desc->tfm = tfm;
    rc = crypto_shash_init(desc);
    for (i = 0; !rc && i < count; i++) {
        const struct teal_mpa_guard_entry *e = &entries[i];
        u16 len = e->path_len;

        record[0] = (u8)e->op_mask;
        record[1] = (u8)(e->op_mask >> 8);
        record[2] = (u8)(e->op_mask >> 16);
        record[3] = (u8)(e->op_mask >> 24);
        record[4] = e->object_type;
        record[5] = e->match_type;
        record[6] = e->target_mask;
        record[7] = (u8)len;
        record[8] = (u8)(len >> 8);
        rc = crypto_shash_update(desc, record, sizeof(record));
        if (!rc && len)
            rc = crypto_shash_update(desc, (const u8 *)e->path, len);
    }
    if (!rc)
        rc = crypto_shash_final(desc, digest);
    kfree(desc);
    crypto_free_shash(tfm);
    return rc;
}

/* Prepare a detached copy for FLUSH or MODE_SWITCH. Never change the live snapshot's
 * epoch or entry storage in place: concurrent RCU readers own that view.
 */
static struct teal_mpa_guard_snapshot *
teal_guard_clone_active(const struct teal_mpa_guard_snapshot *active,
                        u32 next_epoch)
{
    struct teal_mpa_guard_snapshot *copy;
    u32 i;

    copy = kzalloc(sizeof(*copy), GFP_KERNEL);
    if (!copy)
        return ERR_PTR(-ENOMEM);
    copy->epoch = next_epoch;
    copy->entry_count = active->entry_count;
    copy->state = TEAL_GUARD_READY;
    memcpy(copy->sha256, active->sha256, sizeof(copy->sha256));
    if (!copy->entry_count)
        return copy;
    copy->entries = kcalloc(copy->entry_count, sizeof(*copy->entries), GFP_KERNEL);
    if (!copy->entries)
        goto nomem;
    for (i = 0; i < copy->entry_count; i++) {
        copy->entries[i] = active->entries[i];
        copy->entries[i].path = NULL;
        if (active->entries[i].path) {
            copy->entries[i].path = kmemdup_nul(active->entries[i].path,
                                                 active->entries[i].path_len,
                                                 GFP_KERNEL);
            if (!copy->entries[i].path)
                goto nomem;
        }
    }
    return copy;
nomem:
    teal_guard_free_active_rcu(&copy->rcu);
    return ERR_PTR(-ENOMEM);
}

/* Must be called with teal_guard_update_mutex held. */
static void teal_guard_expire_locked(void)
{
    if (teal_guard_staging &&
        time_after_eq(jiffies, teal_guard_staging->expires_jiffies))
        teal_guard_free_staging_locked();
}

/* Ensure 30-second expiry is enforced even without further Netlink traffic. */
static void teal_guard_expiry_workfn(struct work_struct *work)
{
    mutex_lock(&teal_guard_update_mutex);
    teal_guard_expire_locked();
    if (teal_guard_staging)
        mod_delayed_work(system_wq, &teal_guard_expiry_work,
                         teal_guard_staging->expires_jiffies - jiffies);
    mutex_unlock(&teal_guard_update_mutex);
}

/* Exact bytes (not UTF-8 interpretation); reject noncanonical path components. */
static bool teal_guard_valid_path(const char *path, size_t len)
{
    size_t i, start;

    if (!len || len > TEAL_GUARD_MAX_PATH || path[0] != '/')
        return false;
    for (i = 1, start = 1; i <= len; ++i) {
        if (i == len || path[i] == '/') {
            size_t component_len = i - start;

            if (i != len && component_len == 0)
                return false;
            if (component_len == 1 && path[start] == '.')
                return false;
            if (component_len == 2 && path[start] == '.' &&
                path[start + 1] == '.')
                return false;
            start = i + 1;
        }
    }
    return true;
}

/* Timeout-only Guard classification (not used for normal policy decisions).
 * UNKNOWN must never be converted to ALLOW. A snapshot is usable only
 * when its epoch still equals the last committed policy epoch.
 * Staging is deliberately never consulted here.
 */
enum teal_guard_verdict {
    TEAL_GUARD_UNPROTECTED = 0,
    TEAL_GUARD_PROTECTED = 1,
    TEAL_GUARD_UNKNOWN = 2,
};

static atomic64_t teal_guard_failure_allow_count = ATOMIC64_INIT(0);
static atomic64_t teal_guard_failure_deny_count = ATOMIC64_INIT(0);
static atomic64_t teal_guard_failure_unknown_count = ATOMIC64_INIT(0);

static u32 teal_guard_action_op(const char *action)
{
    if (!strcmp(action, "READ")) return TEAL_EVENT_READ;
    if (!strcmp(action, "WRITE")) return TEAL_EVENT_WRITE;
    if (!strcmp(action, "EXEC") || !strcmp(action, "EXECUTE"))
        return TEAL_EVENT_EXECUTE;
    if (!strcmp(action, "DELETE")) return TEAL_EVENT_DELETE;
    if (!strcmp(action, "UNLINK")) return TEAL_EVENT_UNLINK;
    if (!strcmp(action, "RENAME")) return TEAL_EVENT_RENAME;
    if (!strcmp(action, "CHMOD")) return TEAL_EVENT_CHMOD;
    if (!strcmp(action, "CHOWN")) return TEAL_EVENT_CHOWN;
    if (!strcmp(action, "CONNECT")) return TEAL_EVENT_CONNECT;
    /* Do not guess for unknown or composite operation names. */
    return 0;
}

static bool teal_guard_path_matches(const struct teal_mpa_guard_entry *entry,
                                    const char *path)
{
    size_t len = entry->path_len;

    if (!entry->path)
        return false;
    if (entry->match_type == TEAL_GUARD_EXACT)
        return strlen(path) == len && !memcmp(entry->path, path, len);
    if (entry->match_type != TEAL_GUARD_PREFIX)
        return false;
    /* A /dir/ prefix includes the directory /dir itself. */
    if (len > 1 && entry->path[len - 1] == '/' &&
        strlen(path) == len - 1 && !memcmp(entry->path, path, len - 1))
        return true;
    if (strncmp(entry->path, path, len))
        return false;
    /* /backup must not match /backup2; root / matches every path. */
    if (len == 1 && entry->path[0] == '/')
        return true;
    if (entry->path[len - 1] == '/')
        return true;
    return path[len] == '/' || path[len] == '\0';
}

static enum teal_guard_verdict
teal_guard_classify_snapshot(const struct teal_mpa_guard_snapshot *snapshot,
                             const char *action, const char *target,
                             const char *new_target, u32 flags)
{
    bool needs_path;
    u32 op, i;

    if (!snapshot || snapshot->state != TEAL_GUARD_READY)
        return TEAL_GUARD_UNKNOWN;
    op = teal_guard_action_op(action);
    if (!op || (flags & TEAL_REQ_F_TRUNC))
        return TEAL_GUARD_UNKNOWN;

    /* File operations need complete, absolute, canonical paths. CONNECT
     * v1 supports ANY/ALL only, so no network path is required.
     */
    needs_path = op != TEAL_EVENT_CONNECT;
    if (needs_path &&
        (!target || !teal_guard_valid_path(target, strlen(target))))
        return TEAL_GUARD_UNKNOWN;
    if (op == TEAL_EVENT_RENAME &&
        (!new_target || !teal_guard_valid_path(new_target,
                                               strlen(new_target))))
        return TEAL_GUARD_UNKNOWN;

    for (i = 0; i < snapshot->entry_count; i++) {
        const struct teal_mpa_guard_entry *entry = &snapshot->entries[i];

        if (!(entry->op_mask & op))
            continue;
        if (entry->object_type == TEAL_GUARD_ANY &&
            entry->match_type == TEAL_GUARD_ALL)
            return TEAL_GUARD_PROTECTED;
        if (entry->object_type != TEAL_GUARD_PATH || !needs_path)
            return TEAL_GUARD_UNKNOWN;
        if ((entry->target_mask & TEAL_GUARD_SOURCE) &&
            teal_guard_path_matches(entry, target))
            return TEAL_GUARD_PROTECTED;
        if (op == TEAL_EVENT_RENAME &&
            (entry->target_mask & TEAL_GUARD_DESTINATION) &&
            teal_guard_path_matches(entry, new_target))
            return TEAL_GUARD_PROTECTED;
    }
    return TEAL_GUARD_UNPROTECTED;
}

/* A Guard fallback must not cross an epoch publication, or commit while
 * an intentional mode handshake is pending. last_epoch (not current_epoch)
 * preserves the existing Guard fallback for a genuinely disconnected daemon. */
static bool teal_guard_fallback_blocked(bool transitioning, u32 admitted_epoch,
                                        u32 observed_epoch, u32 last_epoch)
{
    return transitioning || admitted_epoch != observed_epoch ||
           observed_epoch != last_epoch;
}

/* 0 means ALLOW, a negative errno is DENY. Classify immutable RCU data
 * outside the state lock, then serialize the fallback commit with updates. */
static int teal_guard_failure_decision(const struct teal_request *req,
                                       const char *reason, int send_rc)
{
    struct teal_mpa_guard_snapshot *snapshot;
    enum teal_guard_verdict verdict;
    u32 last_before, last_after;
    unsigned long flags;
    bool blocked;

    rcu_read_lock();
    last_before = READ_ONCE(teal_last_epoch);
    snapshot = rcu_dereference(teal_guard_active);
    if (!snapshot || snapshot->epoch != last_before) {
        verdict = TEAL_GUARD_UNKNOWN;
    } else {
        verdict = teal_guard_classify_snapshot(snapshot, req->action,
                                               req->target, req->new_target,
                                               req->flags);
    }
    last_after = READ_ONCE(teal_last_epoch);
    if (last_before != last_after)
        verdict = TEAL_GUARD_UNKNOWN;
    rcu_read_unlock();

    /* This is the fallback authorization point, not the RCU lookup. A
     * timeout or send failure from an earlier epoch cannot gain permission
     * after MODE_SWITCH/READY (including an entire completed handshake). */
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    blocked = teal_guard_fallback_blocked(teal_mode_transition_pending,
                    req->admission_epoch, last_before, teal_last_epoch);
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    if (blocked) {
        atomic64_inc(&teal_guard_failure_deny_count);
        pr_warn_ratelimited("TEAL: GUARD_FAILURE reason=%s class=TRANSITION_OR_EPOCH verdict=DENY rc=%d action=%s target=%s\n",
                            reason, send_rc, req->action, req->target);
        return -EACCES;
    }

    if (verdict == TEAL_GUARD_UNPROTECTED) {
        atomic64_inc(&teal_guard_failure_allow_count);
        pr_warn_ratelimited("TEAL: GUARD_FAILURE reason=%s class=UNPROTECTED verdict=ALLOW rc=%d action=%s target=%s\n",
                            reason, send_rc, req->action, req->target);
        return 0;
    }
    atomic64_inc(&teal_guard_failure_deny_count);
    if (verdict == TEAL_GUARD_UNKNOWN)
        atomic64_inc(&teal_guard_failure_unknown_count);
    pr_warn_ratelimited("TEAL: GUARD_FAILURE reason=%s class=%s verdict=DENY rc=%d action=%s target=%s\n",
                        reason,
                        verdict == TEAL_GUARD_PROTECTED ? "PROTECTED" : "UNKNOWN",
                        send_rc, req->action, req->target);
    return -EACCES;
}

/* Validate wire budget before allocating entries or paths. */
static bool teal_guard_begin_limits_valid(u32 count, u32 bytes)
{
    size_t allocation_bound;

    if (count > TEAL_GUARD_MAX_ENTRIES ||
        bytes < count * TEAL_GUARD_RECORD_OVERHEAD ||
        (count == 0 && bytes != 0) || bytes > TEAL_GUARD_MAX_MEMORY)
        return false;
    allocation_bound = sizeof(struct teal_guard_staging) +
        sizeof(struct teal_mpa_guard_snapshot) +
        (size_t)count * sizeof(struct teal_mpa_guard_entry) +
        BITS_TO_LONGS(count) * sizeof(unsigned long) +
        (size_t)bytes + count;
    return allocation_bound <= TEAL_GUARD_MAX_MEMORY;
}

/* Called while the staging mutex is held. Also unit-testable with a fake stage. */
static int teal_guard_check_slot(const struct teal_guard_staging *s,
                                 u32 index, u32 record_bytes)
{
    if (index >= s->expected_count)
        return -ERANGE;
    if (test_bit(index, s->received_bitmap))
        return -EEXIST;
    if (record_bytes > s->total_bytes - s->received_bytes)
        return -E2BIG;
    return 0;
}

/* MODE_SWITCH v5 is a compare-and-commit operation. Same-mode requests
 * must name the current epoch; they never create a new generation. */
struct teal_mode_switch_request {
    u32 old_mode;
    u32 new_mode;
    u32 old_epoch;
    u32 new_epoch;
    u8 sha256[32];
};

static int teal_mode_switch_status(const struct teal_mode_switch_request *req,
                                    u32 mode, u32 current_epoch, u32 last_epoch,
                                    bool ready, bool staged,
                                    const struct teal_mpa_guard_snapshot *active)
{
    if (req->old_mode > TEAL_RUNTIME_ENFORCE ||
        req->new_mode > TEAL_RUNTIME_ENFORCE ||
        !req->old_epoch || !req->new_epoch)
        return -EINVAL;
    if (req->old_mode != mode || req->old_epoch != current_epoch ||
        req->old_epoch != last_epoch)
        return -ESTALE;
    if (req->old_mode == req->new_mode) {
        if (req->new_epoch != req->old_epoch)
            return -EINVAL;
    } else {
        if (req->old_epoch == U32_MAX)
            return -EOVERFLOW;
        if (req->new_epoch != req->old_epoch + 1)
            return -ESTALE;
    }
    if (!ready)
        return -EAGAIN;
    if (staged)
        return -EBUSY;
    if (!active || active->state != TEAL_GUARD_READY ||
        active->epoch != req->old_epoch ||
        memcmp(active->sha256, req->sha256, sizeof(req->sha256)))
        return -ESTALE;
    return 0;
}

/* A pathname (including a relative pathname) requires Slow Path.
 * Only a nonempty, bounded abstract address can use anonymous IPC privileges.
 * No textual placeholder from teal_sockaddr_to_string is used here. */
static bool teal_is_abstract_unix_connect(const struct sockaddr *address,
                                          int addrlen)
{
    const struct sockaddr_un *sun;
    const size_t offset = offsetof(struct sockaddr_un, sun_path);

    if (!address || addrlen < (int)sizeof(address->sa_family) ||
        address->sa_family != AF_UNIX ||
        addrlen <= (int)(offset + 1) ||
        addrlen > (int)sizeof(struct sockaddr_un))
        return false;

    sun = (const struct sockaddr_un *)address;
    return sun->sun_path[0] == '\0';
}

/* Listener names and connect addresses have different length contracts.
 * unix_mkname_bsd may append a NUL to a full-length pathname. In that case
 * the listener's stored length includes one byte beyond sockaddr_un.
 * Never inspect beyond sun_path itself. All management names are shorter.
 */
static enum teal_rim_role
teal_rim_classify_address(const struct sockaddr *address, int addrlen,
                          bool listener)
{
    const struct sockaddr_un *sun;
    const size_t offset = offsetof(struct sockaddr_un, sun_path);
    size_t len;

    if (!address || addrlen <= (int)offset ||
        addrlen > (int)sizeof(struct sockaddr_un) + (listener ? 1 : 0))
        return TEAL_RIM_UNKNOWN;
    if (address->sa_family != AF_UNIX)
        return TEAL_RIM_NONE;

    sun = (const struct sockaddr_un *)address;
    len = (size_t)addrlen - offset;
    if (len > sizeof(sun->sun_path))
        len = sizeof(sun->sun_path);
    if (sun->sun_path[0] != '/')
        return TEAL_RIM_NONE;

    len = strnlen(sun->sun_path, len);
    if (len == sizeof("/run/teal/teald.sock") - 1 &&
        !memcmp(sun->sun_path, "/run/teal/teald.sock", len))
        return TEAL_RIM_ADMIN;
    if (len == sizeof("/run/teal/teal_pam.sock") - 1 &&
        !memcmp(sun->sun_path, "/run/teal/teal_pam.sock", len))
        return TEAL_RIM_PAM;
    if (len == sizeof("/run/teal/teal-notify.sock") - 1 &&
        !memcmp(sun->sun_path, "/run/teal/teal-notify.sock", len))
        return TEAL_RIM_NOTIFY;
    return TEAL_RIM_NONE;
}

/* Preserve the existing early-hook name recognition exactly. This is not
 * a new authorization boundary and still does not resolve the target.
 */
static bool teal_is_management_unix_connect(const struct sockaddr *address,
                                            int addrlen)
{
    return teal_rim_is_management(
        teal_rim_classify_address(address, addrlen, false));
}

struct teal_rim_peer {
    enum teal_rim_role role;
    const struct inode *inode;
};

/* Late-hook helper. Caller must hold the live listener reference
 * and its state lock. It borrows the path's inode; the returned pointer
 * must not escape that lifetime without a separate reference.
 *
 * No allocation, blocking, new VFS lookup or permission decision here.
 * A recognized management role with a missing/invalid inode is kept
 * distinct from an ordinary peer.
 *
 * The invocation-local commit bridge uses this while AF_UNIX owns
 * both state locks. No shared task or socket blob is needed.
 */
static inline struct teal_rim_peer
teal_rim_peer_identity(const struct sock *other)
{
    struct teal_rim_peer peer = { .role = TEAL_RIM_UNKNOWN };
    const struct unix_sock *u;
    const struct unix_address *addr;
    const struct inode *inode;

    if (!other)
        return peer;
    if (other->sk_family != AF_UNIX || other->sk_type != SOCK_STREAM) {
        peer.role = TEAL_RIM_NONE;
        return peer;
    }

    u = unix_sk(other);
    addr = u->addr;
    if (!addr)
        return peer;
    peer.role = teal_rim_classify_address(
        (const struct sockaddr *)addr->name, addr->len, true);
    if (!teal_rim_is_management(peer.role) || !u->path.dentry ||
        !u->path.mnt)
        return peer;

    inode = d_backing_inode(u->path.dentry);
    if (inode && S_ISSOCK(inode->i_mode))
        peer.inode = inode;
    return peer;
}

/* Identity comparison only. Both inode references must be live at the
 * point of comparison. This cannot establish freshness or prove that
 * a request was authorized; those are separate C6a3b/c requirements.
 */
static inline bool teal_rim_identity_matches(enum teal_rim_role expected,
                                             const struct inode *inode,
                                             struct teal_rim_peer peer)
{
    return teal_rim_is_management(expected) && peer.role == expected &&
           inode && peer.inode == inode;
}

/* C6a3a2: request-local proof primitives. The caller must own a distinct
 * live CONNECT invocation scope, including every error return. A task,
 * socket or task_work callback alone is NOT an invocation scope.
 *
 * This phase deliberately does not publish proofs in a task/socket blob
 * or register a hook. A future caller must supply the actual invocation
 * scope independently at consumption, not recover it from the proof.
 * Only the owning execution context may mutate this object.
 */
enum teal_rim_proof_state {
    TEAL_RIM_PROOF_EMPTY = 0,
    TEAL_RIM_PROOF_IDENTIFIED, /* owns identity, no request ID or authority */
    TEAL_RIM_PROOF_PREPARED,
    TEAL_RIM_PROOF_ARMED,       /* explicit RIM_APPROVE */
    TEAL_RIM_PROOF_OWNER_ARMED, /* local registered NOTIFY owner, no request */
    TEAL_RIM_PROOF_SPENT,
};

struct teal_rim_request_stamp {
    u64 request_id;
    u64 generation;
    u32 epoch;
};

struct teal_rim_runtime {
    u64 generation;
    u32 epoch;
    bool enforce;
    bool ready;
    bool transitioning;
    bool current_owner; /* sampled with generation under daemon_state_lock */
};

/* Boot-local IDs never wrap or reuse zero. No allocation or waiting. */
static u64 teal_rim_final_allocate_id(atomic64_t *sequence)
{
    s64 old = atomic64_read(sequence);

    for (;;) {
        s64 next, seen;

        if ((u64)old == U64_MAX)
            return 0;
        next = (s64)((u64)old + 1);
        seen = atomic64_cmpxchg(sequence, old, next);
        if (seen == old)
            return (u64)next;
        old = seen;
    }
}

static void teal_rim_final_account_selection(
    struct teal_rim_final_snapshot *a, struct teal_info_stats *stats,
    atomic64_t *sequence)
{
    teal_info_count(stats, TEAL_INFO_RIM_FINAL, TEAL_INFO_ELIGIBLE);
    a->event_id = teal_rim_final_allocate_id(sequence);
}

static int teal_genl_send_rim_final(const struct teal_rim_final_snapshot *a);

/* Invocation-local observations; only the production entry enables
 * accounting. Selection can occur under UNIX locks: atomics only.
 */
static struct teal_rim_final_runtime
teal_rim_final_runtime(const struct teal_rim_runtime *runtime, u32 portid,
                       bool disabled)
{
    return (struct teal_rim_final_runtime) {
        .generation = runtime->generation, .epoch = runtime->epoch,
        .rx_portid = portid, .enforce = runtime->enforce,
        .ready = runtime->ready, .transitioning = runtime->transitioning,
        .disabled = disabled,
    };
}

static bool teal_rim_final_select(struct teal_rim_connect_scope *scope,
                                  const struct teal_rim_runtime *runtime,
                                  u32 portid, bool disabled,
                                  bool admission, int route)
{
    struct teal_rim_final_snapshot *a;

    if (!scope || !scope->begun || scope->closed || disabled)
        return false;
    a = &scope->audit;
    if (a->selected || a->sealed)
        return false;
    a->selected = true;
    a->requested_role = scope->requested_role;
    a->selection = teal_rim_final_runtime(runtime, portid, disabled);
    a->admission_observed = admission;
    a->route = route; /* meaningful only with admission_observed */
    if (scope->publish_audit)
        teal_rim_final_account_selection(a, teal_info_stats,
                                         &teal_rim_final_sequence);
    return true;
}

static struct teal_rim_final_inode
teal_rim_final_inode(const struct inode *inode)
{
    if (!inode || !inode->i_sb)
        return (struct teal_rim_final_inode) { };
    return (struct teal_rim_final_inode) {
        .ino = inode->i_ino, .dev = inode->i_sb->s_dev, .observed = true,
    };
}

/* Copy once, only after a real successful bind. Keep the stamp even
 * when publication or arm later fails; never recover it from a spent
 * or released proof and never manufacture one for a local owner.
 */
static void teal_rim_final_bound(struct teal_rim_connect_scope *scope,
                                 const struct teal_rim_request_stamp *stamp,
                                 int role)
{
    struct teal_rim_final_snapshot *a = &scope->audit;

    if (!a->selected || a->sealed || a->stage || a->request_id ||
        !stamp->request_id || !stamp->generation || !stamp->epoch ||
        !teal_rim_is_management(role))
        return;
    a->request_id = stamp->request_id;
    a->request_generation = stamp->generation;
    a->request_epoch = stamp->epoch;
    a->request_role = role;
}

/* First terminal observation wins. Time/credentials are collected only
 * for selected scopes. Safe while daemon and UNIX state locks are held.
 * UID uses the initial user namespace; PID and TGID are separate.
 */
static bool teal_rim_final_record(struct teal_rim_connect_scope *scope,
                                  const struct teal_rim_runtime *runtime,
                                  u32 portid, bool disabled,
                                  enum teal_rim_final_stage stage,
                                  enum teal_rim_final_outcome outcome,
                                  enum teal_rim_final_reason reason, int rc)
{
    struct teal_rim_final_snapshot *a;

    if (!scope || scope->closed)
        return false;
    a = &scope->audit;
    if (!a->selected || a->sealed || a->stage)
        return false;
    a->terminal = teal_rim_final_runtime(runtime, portid, disabled);
    a->stage = stage;
    a->outcome = outcome;
    a->reason = reason;
    a->stage_errno = rc;
    a->event_time_ns = ktime_get_real_ns();
    a->pid = current->pid;
    a->tgid = current->tgid;
    a->uid = from_kuid_munged(&init_user_ns, current_uid());
    a->euid = from_kuid_munged(&init_user_ns, current_euid());
    return true;
}

static inline struct teal_rim_runtime teal_rim_runtime_locked(void);

/* No extra lock on ordinary/inactive invocations. The snapshot is
 * finalized before references are lost, then retained as scalars only.
 */
static void teal_rim_final_end(struct teal_rim_connect_scope *scope)
{
    struct teal_rim_final_snapshot *a = &scope->audit;
    struct teal_rim_runtime runtime;
    unsigned long flags;

    if (!a->selected || a->sealed)
        return;
    if (!a->stage) {
        spin_lock_irqsave(&teal_daemon_state_lock, flags);
        runtime = teal_rim_runtime_locked();
        teal_rim_final_record(scope, &runtime,
                   (u32)atomic_read(&teal_daemon_rx_portid),
                   teal_is_disabled(), TEAL_RIM_FINAL_END,
                   TEAL_RIM_FINAL_NOT_REACHED, TEAL_RIM_FINAL_UNSPECIFIED, 0);
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    }
    a->sealed = true;
}

static void teal_rim_final_admission_denied(
    struct teal_rim_connect_scope *scope,
    enum teal_rim_final_reason reason, int rc)
{
    struct teal_rim_runtime runtime;
    unsigned long flags;

    if (!scope->audit.selected || scope->audit.stage || scope->audit.sealed)
        return;
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    runtime = teal_rim_runtime_locked();
    teal_rim_final_record(scope, &runtime,
                (u32)atomic_read(&teal_daemon_rx_portid),
                teal_is_disabled(), TEAL_RIM_FINAL_ADMISSION,
                TEAL_RIM_FINAL_DENY, reason, rc);
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
}

struct teal_rim_proof {
    enum teal_rim_proof_state state;
    const void *scope;
    const struct task_struct *task;
    struct sock *client;
    const struct cred *cred;
    struct inode *inode;
    enum teal_rim_role role;
    struct teal_rim_request_stamp stamp;
};

static inline bool
teal_rim_stamp_valid(const struct teal_rim_request_stamp *stamp)
{
    return stamp->request_id && stamp->generation && stamp->epoch;
}

static inline bool
teal_rim_stamp_equal(const struct teal_rim_request_stamp *a,
                     const struct teal_rim_request_stamp *b)
{
    return a->request_id == b->request_id &&
           a->generation == b->generation && a->epoch == b->epoch;
}

static inline bool
teal_rim_runtime_matches(const struct teal_rim_request_stamp *stamp,
                         const struct teal_rim_runtime *runtime)
{
    return teal_rim_stamp_valid(stamp) && runtime->enforce &&
           runtime->ready && !runtime->transitioning &&
           runtime->epoch == stamp->epoch &&
           runtime->generation == stamp->generation;
}

/* Identity may be collected before request admission, but is not an
 * authorization. In particular request_id must stay zero until a real
 * request is admitted. The capture epoch and generation are immutable.
 */
static inline bool teal_rim_runtime_stable(const struct teal_rim_runtime *r)
{
    return r->enforce && r->ready && !r->transitioning &&
           r->epoch && r->generation;
}

static inline bool
teal_rim_capture_matches(const struct teal_rim_proof *proof,
                         const struct teal_rim_runtime *runtime)
{
    return teal_rim_runtime_stable(runtime) &&
           proof->stamp.epoch == runtime->epoch &&
           proof->stamp.generation == runtime->generation;
}

/* Sleepable only. Start with an empty object and live client/inode
 * references. The synchronous invocation lends current; the proof owns
 * the other three references until scope_end, including on failure.
 */
static inline int
teal_rim_proof_identify(struct teal_rim_proof *proof, const void *scope,
                       struct sock *client, struct inode *inode,
                       enum teal_rim_role role,
                       const struct teal_rim_runtime *runtime)
{
    struct inode *held;

    if (proof->state != TEAL_RIM_PROOF_EMPTY)
        return -EBUSY;
    if (!scope || !client || client->sk_family != AF_UNIX ||
        client->sk_type != SOCK_STREAM || !inode ||
        !S_ISSOCK(inode->i_mode) || !teal_rim_is_management(role))
        return -EINVAL;
    if (!teal_rim_runtime_stable(runtime))
        return -EAGAIN;

    held = igrab(inode);
    if (!held)
        return -ESTALE;
    sock_hold(client);
    proof->scope = scope;
    proof->task = current;
    proof->client = client;
    proof->cred = get_current_cred();
    proof->inode = held;
    proof->role = role;
    proof->stamp.request_id = 0;
    proof->stamp.epoch = runtime->epoch;
    proof->stamp.generation = runtime->generation;
    proof->state = TEAL_RIM_PROOF_IDENTIFIED;
    return 0;
}

/* Request-admission stage: bind once to the actual assigned
 * request stamp under daemon_state_lock. Never synthesize a request ID
 * during pathname lookup. A failed or duplicate bind spends the proof.
 * PREPARED still conveys no permission.
 */
static inline bool
teal_rim_proof_bind(struct teal_rim_proof *proof, const void *scope,
                    const struct teal_rim_request_stamp *stamp,
                    const struct teal_rim_runtime *runtime)
{
    bool identified;

    if (!proof)
        return false;
    identified = proof->state == TEAL_RIM_PROOF_IDENTIFIED;

    if (proof->state != TEAL_RIM_PROOF_EMPTY)
        proof->state = TEAL_RIM_PROOF_SPENT;
    if (!identified || !scope || proof->scope != scope ||
        proof->stamp.request_id || !stamp ||
        !teal_rim_runtime_matches(stamp, runtime) ||
        !teal_rim_capture_matches(proof, runtime))
        return false;
    proof->stamp.request_id = stamp->request_id;
    proof->state = TEAL_RIM_PROOF_PREPARED;
    return true;
}

/* Must run outside the listener/client spinlocks. Invalidate before
 * dropping references, so repeated cleanup is harmless. No deferred
 * work, borrowed task reference or authorization state survives release.
 */
static inline void teal_rim_proof_release(struct teal_rim_proof *proof)
{
    struct inode *inode = proof->inode;
    struct sock *client = proof->client;
    const struct cred *cred = proof->cred;

    memset(proof, 0, sizeof(*proof));
    if (inode)
        iput(inode);
    if (client)
        sock_put(client);
    if (cred)
        put_cred(cred);
}

/* Attach only a successfully identified object. No valid request stamp
 * exists yet; the scope cannot be used as a grant or replaced in-place.
 */
static inline int
teal_rim_scope_identify(struct teal_rim_connect_scope *scope,
                        struct sock *client, struct inode *inode,
                        const struct teal_rim_runtime *runtime)
{
    struct teal_rim_proof *proof;
    int err;

    if (!scope->begun || scope->closed ||
        !teal_rim_is_management(scope->requested_role))
        return -EINVAL;
    if (scope->proof)
        return -EBUSY;

    proof = kzalloc(sizeof(*proof), GFP_KERNEL);
    if (!proof)
        return -ENOMEM;

    err = teal_rim_proof_identify(proof, scope, client, inode,
                                  scope->requested_role, runtime);
    if (err) {
        kfree(proof);
        return err;
    }
    scope->proof = proof;
    if (scope->audit.selected)
        scope->audit.candidate = teal_rim_final_inode(proof->inode);
    return 0;
}

/* The wrapper calls this after the inner AF_UNIX call has returned,
 * including early errors before begin. Never release resources under the
 * UNIX state locks. Close before releasing; repeated end is harmless.
 */
void teal_rim_scope_end(struct teal_rim_connect_scope *scope)
{
    struct teal_rim_proof *proof = scope->proof;

    if (scope->closed)
        return;
    teal_rim_final_end(scope);
    scope->closed = true;
    scope->proof = NULL;
    scope->requested_role = TEAL_RIM_NONE;
    scope->capture_status = -EINVAL;
    if (proof) {
        teal_rim_proof_release(proof);
        kfree(proof);
    }
    /* The core wrapper has released both UNIX state locks. No result
     * of observation publication can change the CONNECT return value. */
    if (scope->publish_audit && scope->audit.selected && scope->audit.sealed)
        teal_genl_send_rim_final(&scope->audit);
}
EXPORT_SYMBOL_GPL(teal_rim_scope_end);

/* The explicit_allow argument MUST originate from the dedicated
 * response validation, never from rc == 0 or an ordinary APPROVE.
 * Failed or duplicate arming permanently spends this invocation's proof.
 * The runtime snapshot and state transition must share the daemon lock.
 */
static inline bool
teal_rim_proof_arm(struct teal_rim_proof *proof, const void *scope,
                   const struct teal_rim_request_stamp *reply,
                   const struct teal_rim_runtime *runtime,
                   bool explicit_allow)
{
    bool prepared = proof->state == TEAL_RIM_PROOF_PREPARED;

    if (proof->state != TEAL_RIM_PROOF_EMPTY)
        proof->state = TEAL_RIM_PROOF_SPENT;
    if (!prepared || !scope || scope != proof->scope ||
        !explicit_allow || !reply ||
        !teal_rim_stamp_equal(&proof->stamp, reply) ||
        !teal_rim_runtime_matches(&proof->stamp, runtime))
        return false;
    proof->state = TEAL_RIM_PROOF_ARMED;
    return true;
}

/* The local owner route is intentionally distinct from a wire response.
 * No request ID is fabricated. Only the registered owner, in the same
 * stable ENFORCE generation/epoch as route selection and identity capture,
 * may arm a NOTIFY proof. This is post-registration identity binding,
 * not a replacement for trusted-daemon registration or listener provenance.
 */
static inline bool
teal_rim_proof_arm_owner(struct teal_rim_proof *proof, const void *scope,
                         const struct teal_rim_runtime *admitted,
                         const struct teal_rim_runtime *runtime)
{
    bool identified = proof->state == TEAL_RIM_PROOF_IDENTIFIED;

    if (proof->state != TEAL_RIM_PROOF_EMPTY)
        proof->state = TEAL_RIM_PROOF_SPENT;
    if (!identified || !scope || proof->scope != scope ||
        proof->role != TEAL_RIM_NOTIFY || proof->stamp.request_id ||
        !admitted->current_owner || !runtime->current_owner ||
        !teal_rim_capture_matches(proof, admitted) ||
        !teal_rim_capture_matches(proof, runtime))
        return false;
    proof->state = TEAL_RIM_PROOF_OWNER_ARMED;
    return true;
}

/* Commit is a constant-size check. Every attempt spends an armed proof,
 * even when a mismatch is detected. No allocation, VFS lookup, reference
 * release or wait is allowed here; release is the caller's obligation.
 * The caller must hold the daemon lock through the runtime snapshot and
 * this commit, as well as the existing live peer/socket guarantees.
 */
static inline bool
teal_rim_proof_consume(struct teal_rim_proof *proof, const void *scope,
                       const struct task_struct *task,
                       const struct sock *client, const struct cred *cred,
                       struct teal_rim_peer peer,
                       const struct teal_rim_runtime *runtime)
{
    bool authorized;

    /* The dedicated and owner proof states have disjoint validation.
     * In particular a zero ID is valid only for a local NOTIFY grant.
     */
    if (proof->state == TEAL_RIM_PROOF_OWNER_ARMED)
        authorized = runtime->current_owner &&
                     proof->role == TEAL_RIM_NOTIFY &&
                     !proof->stamp.request_id &&
                     teal_rim_capture_matches(proof, runtime);
    else
        authorized = proof->state == TEAL_RIM_PROOF_ARMED &&
                     teal_rim_runtime_matches(&proof->stamp, runtime);

    if (proof->state != TEAL_RIM_PROOF_EMPTY)
        proof->state = TEAL_RIM_PROOF_SPENT;
    return authorized && scope && proof->scope == scope &&
           task && proof->task == task &&
           client && proof->client == client &&
           cred && proof->cred == cred &&
           teal_rim_identity_matches(proof->role, proof->inode, peer);
}

/* Sample the existing runtime latch under its publication lock.
 * The late commit nests this lock inside the two UNIX state locks.
 * No daemon-state locked path may acquire UNIX state locks.
 */
static inline struct teal_rim_runtime teal_rim_runtime_locked(void)
{
    const struct teal_daemon_owner *owner;
    struct teal_rim_runtime runtime;

    lockdep_assert_held(&teal_daemon_state_lock);
    owner = rcu_dereference_protected(teal_current_daemon_owner,
                         lockdep_is_held(&teal_daemon_state_lock));
    runtime.generation = owner ? owner->generation : 0;
    runtime.current_owner = owner && !(current->flags & PF_KTHREAD) &&
                            owner->tgid_pid == task_tgid(current);
    runtime.epoch = (u32)atomic_read(&teal_current_epoch);
    runtime.enforce = atomic_read(&teal_runtime_mode) == TEAL_RUNTIME_ENFORCE;
    runtime.ready = atomic_read(&teal_daemon_ready) &&
                    runtime.epoch == teal_last_epoch;
    runtime.transitioning = teal_mode_transition_pending;
    return runtime;
}

/* Fixed names avoid passing a potentially non-NUL-terminated sockaddr
 * to kern_path. Resolve the original name in the caller's namespace,
 * before BPF can rewrite it. The path reference protects the borrowed
 * backing inode until identify has acquired its own reference.
 *
 * This is a candidate identity, not proof of the eventual listener:
 * the final hook must still compare the live peer under its state lock.
 */
static const char *teal_rim_role_path(enum teal_rim_role role)
{
    switch (role) {
    case TEAL_RIM_ADMIN: return "/run/teal/teald.sock";
    case TEAL_RIM_PAM: return "/run/teal/teal_pam.sock";
    case TEAL_RIM_NOTIFY: return "/run/teal/teal-notify.sock";
    default: return NULL;
    }
}

static int teal_rim_scope_capture(struct teal_rim_connect_scope *scope,
                                  struct sock *client)
{
    struct teal_rim_runtime runtime, after;
    unsigned long flags;
    struct path path;
    const char *name = teal_rim_role_path(scope->requested_role);
    int err;

    if (!name || !client || client->sk_family != AF_UNIX ||
        client->sk_type != SOCK_STREAM)
        return -EINVAL;

    if (!READ_ONCE(teal_rim_lsm_initialized) || teal_is_disabled() ||
        !READ_ONCE(teal_decision_maker))
        return -EAGAIN;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    runtime = teal_rim_runtime_locked();
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    if (!teal_rim_runtime_stable(&runtime))
        return -EAGAIN;

    /* No daemon or UNIX socket state lock is held across VFS lookup,
     * allocation or reference acquisition/release. Do not duplicate
     * AF_UNIX's own path_permission check or socket lookup here.
     */
    might_sleep();
    err = kern_path(name, LOOKUP_FOLLOW, &path);
    if (err)
        return err;

    err = teal_rim_scope_identify(scope, client,
                                 d_backing_inode(path.dentry), &runtime);
    path_put(&path);
    if (err)
        return err;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    after = teal_rim_runtime_locked();
    if (!teal_rim_capture_matches(scope->proof, &after) ||
        teal_is_disabled() || !READ_ONCE(teal_decision_maker)) {
        scope->proof->state = TEAL_RIM_PROOF_SPENT;
        err = -ESTALE;
    }
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

    /* Even if stale, the scope remains the sole reference owner.
     * The later authorization stage must reject capture failures.
     */
    return err;
}

/* A fixed, mode-independent route is essential: the early LSM hook
 * runs before the AF_UNIX invocation exists. Never choose the route by
 * a mutable mode/epoch at that hook. Other socket families/types and
 * non-canonical addresses keep their original early authorization.
 */
static enum teal_rim_role
teal_rim_connect_role(const struct socket *sock,
                      const struct sockaddr *address, int addrlen)
{
    if (!sock || sock->type != SOCK_STREAM)
        return TEAL_RIM_NONE;
    if (sock->sk && sock->sk->sk_family != AF_UNIX)
        return TEAL_RIM_NONE;
    return teal_rim_classify_address(address, addrlen, false);
}

static bool teal_rim_defer_connect(bool active, const struct socket *sock,
                                   const struct sockaddr *address, int addrlen)
{
    return active && sock && sock->sk &&
           teal_rim_is_management(teal_rim_connect_role(sock, address,
                                                        addrlen));
}

static int teal_rim_scope_admit(struct teal_rim_connect_scope *scope,
                                struct sock *client);

/* Scope owns all canonical management authorization when activated.
 * A denial terminates the core invocation before BPF/peer lookup.
 * With activation disabled preserve the existing observational capture.
 */
static int teal_rim_scope_begin_impl(struct teal_rim_connect_scope *scope,
                                     const struct socket *sock,
                                     const struct sockaddr *address,
                                     int addrlen, bool active)
{
    if (scope->begun || scope->closed)
        return active ? -EACCES : 0;

    scope->begun = true;
    scope->capture_status = -EOPNOTSUPP;
    scope->requested_role = teal_rim_connect_role(sock, address, addrlen);
    if (!teal_rim_is_management(scope->requested_role))
        return 0;

    if (active)
        return teal_rim_scope_admit(scope, sock->sk);

    scope->capture_status = teal_rim_scope_capture(scope, sock->sk);
    return 0;
}
int teal_rim_scope_begin(struct teal_rim_connect_scope *scope,
                         const struct socket *sock,
                         const struct sockaddr *address, int addrlen)
{
    if (!scope->begun && !scope->closed)
        scope->publish_audit = TEAL_RIM_ENFORCEMENT_ACTIVE;
    return teal_rim_scope_begin_impl(scope, sock, address, addrlen,
                                      TEAL_RIM_ENFORCEMENT_ACTIVE);
}
EXPORT_SYMBOL_GPL(teal_rim_scope_begin);

/* Pure wire-commit validation; caller must authenticate the sender and
 * hold daemon_state_lock and ctl_lock across the check and decision write.
 * Request identity is additionally selected by the pending-list ID.
 */
static int teal_rim_reply_status(const struct teal_request *req,
                                 u8 role, u32 epoch, u64 generation,
                                 const struct teal_rim_runtime *runtime)
{
    if (!teal_rim_is_management(req->rim_role) ||
        req->rim_role != role || !req->id || !epoch || !generation ||
        strcmp(req->action, "CONNECT") ||
        (req->flags & (TEAL_REQ_F_AUDIT | TEAL_REQ_F_TRUNC)))
        return -EINVAL;
    if (epoch != req->request_epoch || epoch != req->admission_epoch ||
        generation != req->rim_generation ||
        epoch != runtime->epoch || generation != runtime->generation)
        return -ESTALE;
    if (!runtime->enforce || !runtime->ready || runtime->transitioning)
        return -EAGAIN;
    return 0;
}

/* Scope ownership stays with the calling AF_UNIX invocation. Neither
 * the pending list nor the Netlink callback retains a proof pointer.
 */
static void teal_rim_scope_spend(struct teal_rim_connect_scope *scope)
{
    if (scope && scope->proof &&
        scope->proof->state != TEAL_RIM_PROOF_EMPTY)
        scope->proof->state = TEAL_RIM_PROOF_SPENT;
}

static bool teal_rim_scope_context_matches(
    const struct teal_rim_connect_scope *scope, const struct sock *client,
    const struct task_struct *task, const struct cred *cred)
{
    const struct teal_rim_proof *proof;

    if (!scope || !scope->begun || scope->closed || scope->capture_status ||
        !client || !task || !cred || !teal_rim_role_path(scope->requested_role))
        return false;
    proof = scope->proof;
    return proof && proof->scope == scope && proof->task == task &&
           proof->client == client && proof->cred == cred &&
           proof->role == scope->requested_role && proof->inode &&
           proof->inode->i_sb && S_ISSOCK(proof->inode->i_mode);
}

static bool teal_rim_request_matches_scope(
    const struct teal_request *req, const struct teal_rim_connect_scope *scope,
    const struct sock *client, const struct task_struct *task,
    const struct cred *cred)
{
    if (!teal_rim_scope_context_matches(scope, client, task, cred))
        return false;
    return req->rim_role == scope->requested_role &&
           !strcmp(req->action, "CONNECT") &&
           !strcmp(req->target, teal_rim_role_path(req->rim_role)) &&
           req->target_dev == scope->proof->inode->i_sb->s_dev &&
           req->target_ino == scope->proof->inode->i_ino &&
           !(req->flags & ~TEAL_REQ_F_DELIVERED);
}

static struct teal_rim_request_stamp
teal_rim_request_stamp(const struct teal_request *req)
{
    return (struct teal_rim_request_stamp) {
        .request_id = req->id, .epoch = req->request_epoch,
        .generation = req->rim_generation,
    };
}

/* Pure admission check; production holds daemon_state_lock through
 * binding and ctl-list publication. The captured generation is never
 * silently replaced by a newer registration.
 */
static int teal_rim_request_bind(
    struct teal_request *req, struct teal_rim_connect_scope *scope,
    struct sock *client, const struct task_struct *task, const struct cred *cred,
    const struct teal_rim_runtime *runtime)
{
    struct teal_rim_request_stamp stamp = {
        .request_id = req->id, .epoch = req->request_epoch,
        .generation = runtime->generation,
    };

    if (!teal_rim_request_matches_scope(req, scope, client, task, cred) ||
        req->decision || req->rim_generation || req->transition_rejected ||
        req->admission_epoch != req->request_epoch ||
        !teal_rim_proof_bind(scope->proof, scope, &stamp, runtime)) {
        teal_rim_scope_spend(scope);
        return -EACCES;
    }
    req->rim_generation = stamp.generation;
    teal_rim_final_bound(scope, &stamp, req->rim_role);
    return 0;
}

static bool teal_rim_available_locked(void)
{
    lockdep_assert_held(&teal_daemon_state_lock);
    return READ_ONCE(teal_rim_lsm_initialized) && !teal_is_disabled() &&
           READ_ONCE(teal_decision_maker) &&
           atomic_read(&teal_daemon_rx_portid) &&
           atomic_read(&teal_daemon_tx_portid);
}

static int teal_rim_admit_locked(struct teal_request *req,
                                 struct teal_rim_connect_scope *scope,
                                 struct sock *client)
{
    struct teal_rim_runtime runtime = teal_rim_runtime_locked();

    /* Recheck owner under the same lock as binding and publication.
     * A concurrent REGISTER must not create a self-authorization wait.
     */
    if (!teal_rim_available_locked() || teal_daemon_is_current_owner()) {
        teal_rim_scope_spend(scope);
        return -EACCES;
    }
    return teal_rim_request_bind(req, scope, client, current,
                                 current_cred(), &runtime);
}

/* Revalidate the registration just before sending. Never intentionally
 * redirect a bound request to a newer daemon. No lock held over unicast;
 * a concurrent disconnect is still possible and cannot arm stale proof.
 */
static int teal_rim_send_target(const struct teal_request *req, u32 *portid)
{
    struct teal_rim_runtime runtime;
    unsigned long flags;
    int rc = -EACCES;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    runtime = teal_rim_runtime_locked();
    if (teal_rim_available_locked() && !READ_ONCE(req->decision) &&
        !teal_rim_reply_status(req, req->rim_role, req->request_epoch,
                               req->rim_generation, &runtime)) {
        *portid = (u32)atomic_read(&teal_daemon_rx_portid);
        rc = 0;
    }
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    return rc;
}

/* After wait_and_detach the synchronous caller exclusively owns req.
 * Only the dedicated authenticated reply's committed decision can arm.
 * A generic ALLOW, timeout, signal, or newer runtime cannot authorize.
 */
static bool teal_rim_request_arm(
    const struct teal_request *req, struct teal_rim_connect_scope *scope,
    struct sock *client, const struct task_struct *task, const struct cred *cred,
    int decision, const struct teal_rim_runtime *runtime)
{
    struct teal_rim_request_stamp stamp = teal_rim_request_stamp(req);

    if (!teal_rim_request_matches_scope(req, scope, client, task, cred) ||
        decision != TEAL_DECISION_RIM_APPROVE || req->decision != decision ||
        teal_rim_reply_status(req, req->rim_role, stamp.epoch,
                               stamp.generation, runtime)) {
        teal_rim_scope_spend(scope);
        return false;
    }
    return teal_rim_proof_arm(scope->proof, scope, &stamp, runtime, true);
}

/* Use the same identity and log context builder for both lanes.
 * The ordinary AUDIT observation keeps the existing zero target dev/ino.
 */
static struct teal_request *teal_rim_build_connect_req(enum teal_rim_role role,
                                                        struct inode *inode)
{
    const char *program = "-", *script = "-", *args = "-";
    struct teal_task_meta *meta = teal_task_meta_current();
    char comm[TASK_COMM_LEN];

    if (meta && meta->magic == TEAL_TASK_META_MAGIC) {
        if (meta->program[0])
            program = meta->program;
        if (meta->script[0])
            script = meta->script;
        if (meta->args_head[0])
            args = meta->args_head;
    }
    teal_get_current_comm(comm, sizeof(comm));
    return teal_req_build("CONNECT", teal_rim_role_path(role),
                          inode ? inode->i_sb->s_dev : 0,
                          inode ? inode->i_ino : 0, "-", 0, 0,
                          program, script, comm, args);
}

/* Sleepable request/response path. A zero return means ARMED only,
 * never permission to proceed without the definitive live-peer check.
 *
 * Only the canonical scoped ENFORCE lane can call this function when
 * the common activation switch is enabled. No generic fallback or
 * second request is permitted. No request escapes this call.
 */
static int
teal_rim_scope_authorize(struct teal_rim_connect_scope *scope,
                         struct sock *client)
{
    struct teal_rim_runtime runtime;
    struct teal_request *req;
    unsigned long flags;
    int rc, decision;

    might_sleep();
    if (!teal_rim_scope_context_matches(scope, client, current, current_cred()) ||
        scope->proof->state != TEAL_RIM_PROOF_IDENTIFIED) {
        teal_rim_scope_spend(scope);
        teal_rim_final_admission_denied(scope, TEAL_RIM_FINAL_PROOF_INVALID,
                                         -EACCES);
        return -EACCES;
    }

    req = teal_rim_build_connect_req(scope->requested_role,
                                     scope->proof->inode);
    if (!req) {
        teal_rim_scope_spend(scope);
        teal_rim_final_admission_denied(scope,
                            TEAL_RIM_FINAL_REQUEST_BUILD_FAILED, -ENOMEM);
        return -ENOMEM;
    }
    req->rim_role = scope->requested_role;
    rc = teal_req_enqueue_scoped(req, scope, client, false);
    if (rc < 0) {
        teal_rim_final_admission_denied(scope, scope->audit.request_id ?
                            TEAL_RIM_FINAL_REQUEST_PUBLICATION_FAILED :
                            TEAL_RIM_FINAL_REQUEST_ADMISSION_FAILED, rc);
        goto out_fail;
    }

    decision = teal_req_wait_and_detach(req);
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    runtime = teal_rim_runtime_locked();
    if (teal_rim_available_locked() &&
        teal_rim_request_arm(req, scope, client, current, current_cred(),
                              decision, &runtime)) {
        rc = 0;
        if (scope->audit.selected)
            scope->audit.origin = TEAL_RIM_FINAL_EXPLICIT;
    } else {
        enum teal_rim_final_reason reason;

        rc = decision == -EINTR ? -EINTR : -EACCES;
        reason = decision == -EINTR ? TEAL_RIM_FINAL_RESPONSE_INTERRUPTED :
                 decision == TEAL_DECISION_RIM_APPROVE ?
                     TEAL_RIM_FINAL_PROOF_ARM_FAILED :
                     TEAL_RIM_FINAL_RESPONSE_DENIED_OR_UNAVAILABLE;
        teal_rim_final_record(scope, &runtime,
                    (u32)atomic_read(&teal_daemon_rx_portid),
                    teal_is_disabled(), TEAL_RIM_FINAL_ADMISSION,
                    TEAL_RIM_FINAL_DENY, reason, rc);
    }
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
out_fail:
    if (rc)
        teal_rim_scope_spend(scope);
    kfree(req);
    return rc;
}

/* Also the RIM_FINAL v1 admission route values. */
enum teal_rim_admission_route {
    TEAL_RIM_ROUTE_BYPASS = 0,
    TEAL_RIM_ROUTE_AUDIT = 1,
    TEAL_RIM_ROUTE_DEDICATED = 2,
    TEAL_RIM_ROUTE_OWNER_NOTIFY = 3,
    TEAL_RIM_ROUTE_DENY = 4,
};

/* Pure lane decision. The ordinary bypass is NOT a RIM grant.
 * A registered owner gets only the local NOTIFY lane, never a synchronous
 * request to itself. Kernel clients cannot obtain that local grant.
 */
static enum teal_rim_admission_route
teal_rim_select_route(const struct teal_rim_runtime *runtime,
                      bool available, bool disabled, bool ordinary_bypass,
                      enum teal_rim_role role, bool kernel_client)
{
    if (disabled)
        return TEAL_RIM_ROUTE_BYPASS;
    if (runtime->transitioning)
        return TEAL_RIM_ROUTE_DENY;
    if (!runtime->enforce)
        return (ordinary_bypass || runtime->current_owner || kernel_client) ?
               TEAL_RIM_ROUTE_BYPASS : TEAL_RIM_ROUTE_AUDIT;
    if (!available || !teal_rim_runtime_stable(runtime) || kernel_client ||
        !teal_rim_is_management(role))
        return TEAL_RIM_ROUTE_DENY;
    if (runtime->current_owner)
        return role == TEAL_RIM_NOTIFY ? TEAL_RIM_ROUTE_OWNER_NOTIFY :
                                        TEAL_RIM_ROUTE_DENY;
    return ordinary_bypass ? TEAL_RIM_ROUTE_DENY : TEAL_RIM_ROUTE_DEDICATED;
}

/* Send a normal one-way observation only if admission still selects
 * AUDIT. No pending waiter, proof, ticket request or Guard fallback.
 * Transport failure after AUDIT admission keeps its nonblocking semantics.
 */
static int teal_rim_audit_connect(struct teal_rim_connect_scope *scope)
{
    struct teal_request *req = teal_rim_build_connect_req(scope->requested_role, NULL);
    int rc;

    if (!req) {
        teal_rim_final_admission_denied(scope,
                            TEAL_RIM_FINAL_REQUEST_BUILD_FAILED, -ENOMEM);
        return -ENOMEM;
    }
    rc = teal_req_enqueue_scoped(req, NULL, NULL, true);
    if (req->flags & TEAL_REQ_F_AUDIT)
        rc = 0;
    if (rc)
        teal_rim_final_admission_denied(scope,
                            TEAL_RIM_FINAL_REQUEST_ADMISSION_FAILED, rc);
    kfree(req);
    return rc;
}

/* Capture is sleepable; local arming is serialized with registration,
 * READY and Epoch publication. No pending request, Netlink send/wait,
 * fake RIM_APPROVE or ticket is created on this path.
 */
static int teal_rim_scope_authorize_owner(
    struct teal_rim_connect_scope *scope, struct sock *client,
    const struct teal_rim_runtime *admitted)
{
    struct teal_rim_runtime runtime;
    unsigned long flags;
    int rc = -EACCES;

    if (!client || client->sk_kern_sock || (current->flags & PF_KTHREAD) ||
        !teal_rim_scope_context_matches(scope, client, current, current_cred()))
        goto fail;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    runtime = teal_rim_runtime_locked();
    if (teal_rim_available_locked() &&
        teal_rim_proof_arm_owner(scope->proof, scope, admitted, &runtime)) {
        rc = 0;
        if (scope->audit.selected)
            scope->audit.origin = TEAL_RIM_FINAL_OWNER;
    } else {
        teal_rim_final_record(scope, &runtime,
                    (u32)atomic_read(&teal_daemon_rx_portid),
                    teal_is_disabled(), TEAL_RIM_FINAL_ADMISSION,
                    TEAL_RIM_FINAL_DENY, TEAL_RIM_FINAL_OWNER_ARM_FAILED, rc);
    }
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
fail:
    if (rc) {
        teal_rim_scope_spend(scope);
        teal_rim_final_admission_denied(scope,
                                      TEAL_RIM_FINAL_OWNER_ARM_FAILED, rc);
    }
    return rc;
}

/* Sleepable; called at most once per owning AF_UNIX invocation.
 * A retry of Linux peer lookup within the invocation cannot issue
 * another request. A later syscall/io_uring attempt has a new scope.
 */
static int teal_rim_scope_admit(struct teal_rim_connect_scope *scope,
                                struct sock *client)
{
    struct teal_rim_runtime runtime;
    enum teal_rim_admission_route route;
    unsigned long flags;
    bool ordinary_bypass, kernel_client, disabled;

    might_sleep();
    if (!client || client->sk_family != AF_UNIX || client->sk_type != SOCK_STREAM) {
        spin_lock_irqsave(&teal_daemon_state_lock, flags);
        runtime = teal_rim_runtime_locked();
        disabled = teal_is_disabled() || !READ_ONCE(teal_rim_lsm_initialized);
        teal_rim_final_select(scope, &runtime,
                    (u32)atomic_read(&teal_daemon_rx_portid), disabled,
                    true, TEAL_RIM_ROUTE_DENY);
        teal_rim_final_record(scope, &runtime,
                    (u32)atomic_read(&teal_daemon_rx_portid), disabled,
                    TEAL_RIM_FINAL_ADMISSION, TEAL_RIM_FINAL_DENY,
                    TEAL_RIM_FINAL_ROUTE_DENIED, -EACCES);
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
        return -EACCES;
    }

    /* May acquire/release executable references; never under daemon lock.
     * Kernel-created sockets and kernel threads cannot enter either
     * management proof lane in ENFORCE.
     */
    kernel_client = client->sk_kern_sock || (current->flags & PF_KTHREAD);
    ordinary_bypass = kernel_client || teal_should_bypass_all();
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    runtime = teal_rim_runtime_locked();
    disabled = teal_is_disabled() || !READ_ONCE(teal_rim_lsm_initialized);
    route = teal_rim_select_route(&runtime, teal_rim_available_locked(),
                 disabled, ordinary_bypass, scope->requested_role, kernel_client);
    teal_rim_final_select(scope, &runtime,
                (u32)atomic_read(&teal_daemon_rx_portid), disabled, true, route);
    if (route == TEAL_RIM_ROUTE_DENY)
        teal_rim_final_record(scope, &runtime,
                    (u32)atomic_read(&teal_daemon_rx_portid), disabled,
                    TEAL_RIM_FINAL_ADMISSION, TEAL_RIM_FINAL_DENY,
                    TEAL_RIM_FINAL_ROUTE_DENIED, -EACCES);
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

    switch (route) {
    case TEAL_RIM_ROUTE_BYPASS:
        return 0;
    case TEAL_RIM_ROUTE_AUDIT:
        return teal_rim_audit_connect(scope);
    case TEAL_RIM_ROUTE_OWNER_NOTIFY:
        scope->capture_status = teal_rim_scope_capture(scope, client);
        if (scope->capture_status) {
            if (scope->audit.selected)
                scope->audit.capture_errno = scope->capture_status;
            teal_rim_final_admission_denied(scope,
                                     TEAL_RIM_FINAL_CAPTURE_FAILED, -EACCES);
            return -EACCES;
        }
        return teal_rim_scope_authorize_owner(scope, client, &runtime);
    case TEAL_RIM_ROUTE_DEDICATED:
        scope->capture_status = teal_rim_scope_capture(scope, client);
        if (scope->capture_status) {
            if (scope->audit.selected)
                scope->audit.capture_errno = scope->capture_status;
            teal_rim_final_admission_denied(scope,
                                     TEAL_RIM_FINAL_CAPTURE_FAILED, -EACCES);
            return -EACCES;
        }
        /* A successful reply only arms the proof. The actual peer is
         * checked by scope_commit before Linux changes socket state.
         */
        return teal_rim_scope_authorize(scope, client);
    default:
        return -EACCES;
    }
}

/* Explicit commit outcomes, distinct from the earlier policy decision.
 * A later diagnostic stage can retain the result in the invocation
 * for reporting after the locks are released. No INFO, allocation,
 * VFS lookup or logging here.
 */
enum teal_rim_commit_result {
    TEAL_RIM_COMMIT_BYPASS,
    TEAL_RIM_COMMIT_ALLOW,
    TEAL_RIM_COMMIT_DENY_UNKNOWN,
    TEAL_RIM_COMMIT_DENY_RUNTIME,
    TEAL_RIM_COMMIT_DENY_ROLE,
    TEAL_RIM_COMMIT_DENY_PROOF,
    TEAL_RIM_COMMIT_DENY_IDENTITY,
};

static bool teal_rim_commit_needed(const struct teal_rim_connect_scope *scope,
                                   struct teal_rim_peer peer)
{
    /* Only a positively identified non-management peer, with no
     * management request or proof, can take the ordinary path.
     */
    return peer.role != TEAL_RIM_NONE ||
           (scope && (teal_rim_is_management(scope->requested_role) ||
                      scope->proof));
}

/* Pure final gate: caller owns the invocation and holds daemon_state_lock
 * plus both UNIX state locks; peer.inode is borrowed from the live peer.
 * Every attempted protected commit invalidates any attached proof.
 * Stable AUDIT and explicit TEAL disable preserve non-enforcement, but
 * cannot preserve a proof. A transition is not a stable AUDIT state.
 */
static enum teal_rim_commit_result
teal_rim_commit_peer(struct teal_rim_connect_scope *scope,
                      const struct task_struct *task,
                      const struct sock *client, const struct cred *cred,
                      struct teal_rim_peer peer,
                      const struct teal_rim_runtime *runtime,
                      bool available, bool disabled)
{
    enum teal_rim_commit_result result;

    if (!teal_rim_commit_needed(scope, peer))
        return TEAL_RIM_COMMIT_BYPASS;

    if (disabled || (!runtime->enforce && !runtime->transitioning))
        result = TEAL_RIM_COMMIT_BYPASS;
    else if (peer.role == TEAL_RIM_UNKNOWN ||
             (teal_rim_is_management(peer.role) && !peer.inode))
        result = TEAL_RIM_COMMIT_DENY_UNKNOWN;
    else if (!available || !teal_rim_runtime_stable(runtime))
        result = TEAL_RIM_COMMIT_DENY_RUNTIME;
    else if (!scope || !teal_rim_is_management(peer.role) ||
             scope->requested_role != peer.role)
        result = TEAL_RIM_COMMIT_DENY_ROLE;
    else if (!teal_rim_scope_context_matches(scope, client, task, cred))
        result = TEAL_RIM_COMMIT_DENY_PROOF;
    else if (scope->proof->state == TEAL_RIM_PROOF_OWNER_ARMED &&
             client->sk_kern_sock)
        result = TEAL_RIM_COMMIT_DENY_PROOF;
    else if (scope->proof->inode != peer.inode)
        result = TEAL_RIM_COMMIT_DENY_IDENTITY;
    else if (teal_rim_proof_consume(scope->proof, scope, task, client, cred,
                                     peer, runtime))
        result = TEAL_RIM_COMMIT_ALLOW;
    else
        result = TEAL_RIM_COMMIT_DENY_PROOF;

    teal_rim_scope_spend(scope);
    return result;
}

static int teal_rim_commit_to_rc(enum teal_rim_commit_result result)
{
    return result == TEAL_RIM_COMMIT_BYPASS ||
           result == TEAL_RIM_COMMIT_ALLOW ? 0 : -EACCES;
}

/* Translate the existing gate result; this has no authority over rc.
 * Late selection covers management listeners and actual unknown-peer
 * denials. An ordinary unknown peer bypass in AUDIT is not selected.
 */
static void teal_rim_final_commit(struct teal_rim_connect_scope *scope,
                                  struct teal_rim_peer peer,
                                  const struct teal_rim_runtime *runtime,
                                  u32 portid, bool disabled,
                                  enum teal_rim_commit_result result)
{
    enum teal_rim_final_outcome outcome = TEAL_RIM_FINAL_DENY;
    enum teal_rim_final_reason reason = TEAL_RIM_FINAL_UNSPECIFIED;

    if (!scope || scope->closed)
        return;
    if (!scope->audit.selected &&
        (teal_rim_is_management(scope->requested_role) ||
         teal_rim_is_management(peer.role) ||
         result == TEAL_RIM_COMMIT_DENY_UNKNOWN))
        teal_rim_final_select(scope, runtime, portid, disabled,
                              false, 0);
    if (!scope->audit.selected || scope->audit.stage || scope->audit.sealed)
        return;

    switch (result) {
    case TEAL_RIM_COMMIT_BYPASS:
        outcome = disabled ? TEAL_RIM_FINAL_BYPASS_DISABLED :
                             TEAL_RIM_FINAL_BYPASS_AUDIT;
        break;
    case TEAL_RIM_COMMIT_ALLOW:
        outcome = TEAL_RIM_FINAL_ALLOW;
        reason = scope->audit.origin == TEAL_RIM_FINAL_OWNER ?
                    TEAL_RIM_FINAL_OWNER_CONSUMED :
                 scope->audit.origin == TEAL_RIM_FINAL_EXPLICIT ?
                    TEAL_RIM_FINAL_EXPLICIT_CONSUMED :
                    TEAL_RIM_FINAL_UNSPECIFIED;
        break;
    case TEAL_RIM_COMMIT_DENY_UNKNOWN:
        reason = TEAL_RIM_FINAL_UNKNOWN_PEER;
        break;
    case TEAL_RIM_COMMIT_DENY_RUNTIME:
        reason = TEAL_RIM_FINAL_RUNTIME_INVALID;
        break;
    case TEAL_RIM_COMMIT_DENY_ROLE:
        reason = TEAL_RIM_FINAL_ROLE_MISMATCH;
        break;
    case TEAL_RIM_COMMIT_DENY_PROOF:
        reason = TEAL_RIM_FINAL_PROOF_INVALID;
        break;
    case TEAL_RIM_COMMIT_DENY_IDENTITY:
        reason = TEAL_RIM_FINAL_IDENTITY_MISMATCH;
        break;
    }
    if (teal_rim_final_record(scope, runtime, portid, disabled,
                          TEAL_RIM_FINAL_COMMIT, outcome, reason,
                          teal_rim_commit_to_rc(result))) {
        scope->audit.peer_observed = true;
        scope->audit.peer_role = peer.role;
        scope->audit.peer = teal_rim_final_inode(peer.inode);
    }
}

/* AF_UNIX holds other then client state locks, as well as a live reference
 * to other, immediately after security_unix_stream_connect succeeds.
 * Take the daemon state lock only for protected/unknown peers or when an
 * invocation has a management candidate. No ctl, ticket or Guard lock.
 * The commit linearizes before a subsequent runtime publication, just
 * like the existing ticket commit. Reference cleanup stays in scope_end.
 */
static int teal_rim_scope_commit_live(struct teal_rim_connect_scope *scope,
                                      struct sock *client, struct sock *other)
{
    struct teal_rim_peer peer;
    struct teal_rim_runtime runtime;
    enum teal_rim_commit_result result;
    unsigned long flags;
    bool available, disabled;

    /* unix_stream_connect also serves SOCK_SEQPACKET; this RIM scope is
     * strictly AF_UNIX STREAM. Preserve other socket types.
     */
    if (!client || !other)
        return -EACCES;
    if (client->sk_family != AF_UNIX || client->sk_type != SOCK_STREAM)
        return 0;

    lockdep_assert_held(&unix_sk(other)->lock);
    lockdep_assert_held(&unix_sk(client)->lock);
    peer = teal_rim_peer_identity(other);
    if (!teal_rim_commit_needed(scope, peer))
        return 0;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    runtime = teal_rim_runtime_locked();
    available = teal_rim_available_locked();
    disabled = teal_is_disabled();
    result = teal_rim_commit_peer(scope, current, client, current_cred(),
                                  peer, &runtime, available, disabled);
    teal_rim_final_commit(scope, peer, &runtime,
                     (u32)atomic_read(&teal_daemon_rx_portid), disabled, result);
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    return teal_rim_commit_to_rc(result);
}

/* C6a3c2c installs the final invocation-local bridge but leaves it dormant.
 * C6a3c3 must enable this as a single change with dedicated early request
 * issuance, ordinary-route exclusion, and the authenticated NOTIFY owner
 * path. This is a source-level staging constant, not a runtime bypass.
 */
int teal_rim_scope_commit(struct teal_rim_connect_scope *scope,
                          struct sock *client, struct sock *other)
{
    if (!TEAL_RIM_ENFORCEMENT_ACTIVE)
        return 0;
    return teal_rim_scope_commit_live(scope, client, other);
}
EXPORT_SYMBOL_GPL(teal_rim_scope_commit);

/* RIM_FINAL v1 flags: ENFORCE=1, READY=2, transition=4, disabled=8. */
static u8 teal_rim_final_flags(const struct teal_rim_final_runtime *r)
{
    return (r->enforce ? 1 : 0) | (r->ready ? 2 : 0) |
           (r->transitioning ? 4 : 0) | (r->disabled ? 8 : 0);
}

static bool teal_rim_final_receiver_matches(
    const struct teal_rim_final_snapshot *a, u64 generation, u32 portid)
{
    return generation && portid &&
           a->selection.generation == generation &&
           a->selection.rx_portid == portid &&
           a->terminal.generation == generation &&
           a->terminal.rx_portid == portid;
}

/* Never serialize partial stamps or inode pairs. UID/PID retain the
 * existing REQ meanings (effective UID and TGID); real UID and thread
 * PID are separate. Role fields use s32: UNKNOWN=-1, NONE=0, 1..3.
 */
static int teal_rim_final_encode(struct sk_buff *skb,
                                 const struct teal_rim_final_snapshot *a)
{
    if (!a->selected || !a->sealed || !a->event_id)
        return -EINVAL;
    if (a->request_id ?
        (!a->request_epoch || !a->request_generation ||
         !teal_rim_is_management(a->request_role) ||
         a->origin == TEAL_RIM_FINAL_OWNER) :
        (a->request_epoch || a->request_generation || a->request_role))
        return -EINVAL;

    if (nla_put_u8(skb, TEAL_ATTR_INFO_EVT, TEAL_INFO_RIM_FINAL) ||
        nla_put_u16(skb, TEAL_ATTR_RIM_FINAL_VERSION, TEAL_RIM_FINAL_VERSION) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_RIM_FINAL_EVENT_ID, a->event_id, TEAL_ATTR_UNSPEC) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_EVENT_TIME_NS, a->event_time_ns, TEAL_ATTR_UNSPEC) ||
        nla_put_u8(skb, TEAL_ATTR_RIM_FINAL_STAGE, a->stage) ||
        nla_put_u8(skb, TEAL_ATTR_RIM_FINAL_OUTCOME, a->outcome) ||
        nla_put_u8(skb, TEAL_ATTR_RIM_FINAL_REASON, a->reason) ||
        nla_put_u8(skb, TEAL_ATTR_RIM_FINAL_ORIGIN, a->origin) ||
        nla_put_s32(skb, TEAL_ATTR_RIM_FINAL_REQUESTED_ROLE, a->requested_role) ||
        nla_put_u32(skb, TEAL_ATTR_PID, a->tgid) ||
        nla_put_u32(skb, TEAL_ATTR_UID, a->euid) ||
        nla_put_u32(skb, TEAL_ATTR_RIM_FINAL_REAL_UID, a->uid) ||
        nla_put_u32(skb, TEAL_ATTR_RIM_FINAL_THREAD_PID, a->pid) ||
        nla_put_u32(skb, TEAL_ATTR_RIM_FINAL_SELECTION_EPOCH, a->selection.epoch) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_RIM_FINAL_SELECTION_GENERATION,
                         a->selection.generation, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(skb, TEAL_ATTR_RIM_FINAL_SELECTION_RX_PORTID, a->selection.rx_portid) ||
        nla_put_u8(skb, TEAL_ATTR_RIM_FINAL_SELECTION_FLAGS, teal_rim_final_flags(&a->selection)) ||
        nla_put_u32(skb, TEAL_ATTR_KERNEL_EPOCH, a->terminal.epoch) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_RIM_FINAL_TERMINAL_GENERATION,
                         a->terminal.generation, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(skb, TEAL_ATTR_RIM_FINAL_TERMINAL_RX_PORTID, a->terminal.rx_portid) ||
        nla_put_u8(skb, TEAL_ATTR_RIM_FINAL_TERMINAL_FLAGS, teal_rim_final_flags(&a->terminal)) ||
        (a->peer_observed &&
         nla_put_s32(skb, TEAL_ATTR_RIM_FINAL_PEER_ROLE, a->peer_role)) ||
        (a->admission_observed &&
         nla_put_u8(skb, TEAL_ATTR_RIM_FINAL_ROUTE, a->route)) ||
        (a->stage != TEAL_RIM_FINAL_END &&
         nla_put_s32(skb, TEAL_ATTR_RIM_FINAL_STAGE_ERRNO, a->stage_errno)) ||
        (a->capture_errno &&
         nla_put_s32(skb, TEAL_ATTR_RIM_FINAL_CAPTURE_ERRNO, a->capture_errno)) ||
        (a->candidate.observed &&
         (nla_put_u32(skb, TEAL_ATTR_RIM_FINAL_CANDIDATE_DEV, a->candidate.dev) ||
          nla_put_u64_64bit(skb, TEAL_ATTR_RIM_FINAL_CANDIDATE_INO,
                           a->candidate.ino, TEAL_ATTR_UNSPEC))) ||
        (a->peer.observed &&
         (nla_put_u32(skb, TEAL_ATTR_RIM_FINAL_PEER_DEV, a->peer.dev) ||
          nla_put_u64_64bit(skb, TEAL_ATTR_RIM_FINAL_PEER_INO,
                           a->peer.ino, TEAL_ATTR_UNSPEC))) ||
        (a->request_id &&
         (nla_put_u64_64bit(skb, TEAL_ATTR_TRANS_ID, a->request_id, TEAL_ATTR_UNSPEC) ||
          nla_put_u32(skb, TEAL_ATTR_REQ_EPOCH, a->request_epoch) ||
          nla_put_u64_64bit(skb, TEAL_ATTR_RIM_GENERATION,
                           a->request_generation, TEAL_ATTR_UNSPEC) ||
          nla_put_u8(skb, TEAL_ATTR_RIM_ROLE, a->request_role))))
        return -EMSGSIZE;
    return 0;
}

#if IS_ENABLED(CONFIG_KUNIT)
static void teal_approve_epoch_status_kunit(struct kunit *test)
{
    KUNIT_EXPECT_EQ(test, teal_approve_epoch_status(5, 5, true), 0);
    KUNIT_EXPECT_EQ(test, teal_approve_epoch_status(5, 6, true), -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_approve_epoch_status(6, 5, true), -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_approve_epoch_status(5, 0, false), -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_approve_epoch_status(0, 5, true), -EINVAL);
    KUNIT_EXPECT_EQ(test, teal_approve_epoch_status(0, 0, false), -EINVAL);
    KUNIT_EXPECT_EQ(test, teal_approve_epoch_status(5, 5, false), -EAGAIN);
    KUNIT_EXPECT_EQ(test, teal_approve_epoch_status(5, 6, false), -ESTALE);
}

static void teal_c3b1_req_admission_kunit(struct kunit *test)
{
    u32 flags = TEAL_REQ_F_TRUNC;

    KUNIT_EXPECT_EQ(test, teal_req_admission_status(TEAL_RUNTIME_AUDIT,
                                                  false, false, &flags), 0);
    KUNIT_EXPECT_EQ(test, flags, (u32)(TEAL_REQ_F_TRUNC | TEAL_REQ_F_AUDIT));
    flags = TEAL_REQ_F_TRUNC;
    KUNIT_EXPECT_EQ(test, teal_req_admission_status(TEAL_RUNTIME_ENFORCE,
                                                  true, false, &flags), 0);
    KUNIT_EXPECT_EQ(test, flags, (u32)TEAL_REQ_F_TRUNC);
    KUNIT_EXPECT_EQ(test, teal_req_admission_status(TEAL_RUNTIME_ENFORCE,
                                                  false, false, &flags), -EAGAIN);
    KUNIT_EXPECT_EQ(test, flags, (u32)TEAL_REQ_F_TRUNC);
    KUNIT_EXPECT_EQ(test, teal_req_admission_status(2, true, false, &flags), -EINVAL);
    KUNIT_EXPECT_EQ(test, flags, (u32)TEAL_REQ_F_TRUNC);
}

static void teal_c3b3b_transition_gate_kunit(struct kunit *test)
{
    u32 flags = TEAL_REQ_F_TRUNC;

    KUNIT_EXPECT_EQ(test, teal_req_admission_status(TEAL_RUNTIME_AUDIT,
                                  false, true, &flags), -EBUSY);
    KUNIT_EXPECT_EQ(test, flags, (u32)TEAL_REQ_F_TRUNC);
    KUNIT_EXPECT_EQ(test, teal_req_admission_status(TEAL_RUNTIME_ENFORCE,
                                  false, true, &flags), -EBUSY);
    KUNIT_EXPECT_EQ(test, teal_req_admission_status(TEAL_RUNTIME_ENFORCE,
                                  true, true, &flags), -EBUSY);
    KUNIT_EXPECT_EQ(test, flags, (u32)TEAL_REQ_F_TRUNC);
    KUNIT_EXPECT_TRUE(test, teal_guard_fallback_blocked(true, 6, 6, 6));
    KUNIT_EXPECT_TRUE(test, teal_guard_fallback_blocked(false, 5, 6, 6));
    KUNIT_EXPECT_TRUE(test, teal_guard_fallback_blocked(false, 5, 5, 6));
    KUNIT_EXPECT_FALSE(test, teal_guard_fallback_blocked(false, 6, 6, 6));
    KUNIT_EXPECT_FALSE(test, teal_guard_fallback_blocked(false, 0, 0, 0));
}

static void teal_c3b2_mode_switch_status_kunit(struct kunit *test)
{
    struct teal_mpa_guard_snapshot active = {
        .epoch = 5,
        .state = TEAL_GUARD_READY,
    };
    struct teal_mode_switch_request req = {
        .old_mode = TEAL_RUNTIME_AUDIT,
        .new_mode = TEAL_RUNTIME_ENFORCE,
        .old_epoch = 5,
        .new_epoch = 6,
    };

    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 5,
                         true, false, &active), 0);
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 1, 5, 5,
                         true, false, &active), -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 6, 6,
                         true, false, &active), -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 6,
                         true, false, &active), -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 5,
                         false, false, &active), -EAGAIN);
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 5,
                         true, true, &active), -EBUSY);
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 5,
                         true, false, NULL), -ESTALE);
    active.epoch = 4;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 5,
                         true, false, &active), -ESTALE);
    active.epoch = 5;
    active.sha256[0] = 1;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 5,
                         true, false, &active), -ESTALE);
    active.sha256[0] = 0;
    req.new_epoch = 7;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 5,
                         true, false, &active), -ESTALE);
    req.new_epoch = 0;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 0, 5, 5,
                         true, false, &active), -EINVAL);
    req.new_epoch = 6;
    req.old_mode = 1;
    req.new_mode = 0;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 1, 5, 5,
                         true, false, &active), 0);
    req.new_mode = 1;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 1, 5, 5,
                         true, false, &active), -EINVAL);
    req.new_epoch = 5;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 1, 5, 5,
                         true, false, &active), 0);
    req.old_epoch = U32_MAX;
    req.new_epoch = U32_MAX;
    active.epoch = U32_MAX;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 1, U32_MAX, U32_MAX,
                         true, false, &active), 0);
    req.new_mode = 0;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 1, U32_MAX, U32_MAX,
                         true, false, &active), -EOVERFLOW);
    req.new_mode = 2;
    KUNIT_EXPECT_EQ(test, teal_mode_switch_status(&req, 1, U32_MAX, U32_MAX,
                         true, false, &active), -EINVAL);
}

static void teal_c3b3a_ticket_commit_use_kunit(struct kunit *test)
{
    struct teal_ticket_add_payload ticket = {
        .epoch = 5,
        .ticket_id = 42,
        .expires_at = 100,
        .uses_left = ATOMIC_INIT(2),
    };

    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 6, true, 99),
                    -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 5, false, 99),
                    -EAGAIN);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 0, false, 99),
                    -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 5, true, 101),
                    -ETIME);
    KUNIT_EXPECT_EQ(test, atomic_read(&ticket.uses_left), 2);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 5, true, 99), 1);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 5, true, 100), 0);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 5, true, 100),
                    -ENOENT);
    KUNIT_EXPECT_EQ(test, atomic_read(&ticket.uses_left), 0);

    ticket.ticket_id = 0;
    atomic_set(&ticket.uses_left, 1);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 6, true, 99),
                    -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 5, false, 99),
                    -EAGAIN);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 5, true, 99), 0);
    KUNIT_EXPECT_EQ(test, atomic_read(&ticket.uses_left), 1);
    atomic_set(&ticket.uses_left, 0);
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 5, true, 99),
                    -ENOENT);
    ticket.epoch = 0;
    KUNIT_EXPECT_EQ(test, teal_ticket_commit_use(&ticket, 0, true, 99),
                    -EINVAL);
}

static void teal_c3c_baked_flags_kunit(struct kunit *test)
{
    const u32 silent = TEAL_TICKET_FLG_SILENT_IO;
    const u32 inherit = TEAL_TICKET_FLG_INHERIT;
    const u32 flags = silent | inherit;
    const u64 state = (5ULL << 32) | flags;

    KUNIT_EXPECT_EQ(test, teal_baked_flags(state, 5, true, false), flags);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(state, 5, false, false), 0U);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(state, 5, true, true), 0U);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(state, 6, false, true), 0U);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(state, 6, true, false), 0U);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(state, 0, false, false), 0U);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(flags, 0, true, false), 0U);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(state | (1ULL << 31),
                                          5, true, false), flags);

    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state(state, 5, true, false),
                    state);
    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state((5ULL << 32) | silent,
                    5, true, false), 0ULL);
    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state(state, 5, false, false),
                    0ULL);
    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state(state, 5, true, true),
                    0ULL);
    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state(state, 6, true, false),
                    0ULL);
    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state(state, 0, false, false),
                    0ULL);
}

static void teal_c3c_baked_merge_kunit(struct kunit *test)
{
    const u32 silent = TEAL_TICKET_FLG_SILENT_IO;
    const u32 ipc = TEAL_TICKET_FLG_NAMELESS_IPC;
    const u32 inherit = TEAL_TICKET_FLG_INHERIT;
    const u64 old = (5ULL << 32) | silent | inherit;

    KUNIT_EXPECT_EQ(test, teal_baked_merge_state(old, 5, ipc, 5,
                    true, false), old | ipc);
    KUNIT_EXPECT_EQ(test, teal_baked_merge_state(old, 5, ipc, 5,
                    false, false), old);
    KUNIT_EXPECT_EQ(test, teal_baked_merge_state(old, 5, ipc, 5,
                    true, true), old);
    KUNIT_EXPECT_EQ(test, teal_baked_merge_state(old, 5, ipc, 6,
                    true, false), old);
    KUNIT_EXPECT_EQ(test, teal_baked_merge_state(old, 6, ipc, 6,
                    false, true), old);
    KUNIT_EXPECT_EQ(test, teal_baked_merge_state(old, 6, ipc, 6,
                    true, false), (6ULL << 32) | ipc);
    KUNIT_EXPECT_EQ(test, teal_baked_merge_state(old, 0, ipc, 0,
                    true, false), old);
    KUNIT_EXPECT_EQ(test, teal_baked_merge_state(old, 6, 1U << 31, 6,
                    true, false), old);
}

/* A child committed before a switch retains only the old epoch tag.
 * It must not regain those privileges after the new READY handshake.
 */
static void teal_c3c_baked_lifecycle_kunit(struct kunit *test)
{
    const u32 flags = TEAL_TICKET_FLG_SILENT_IO | TEAL_TICKET_FLG_INHERIT;
    u64 parent = teal_baked_merge_state(0, 5, flags, 5, true, false);
    u64 child = teal_baked_inherit_state(parent, 5, true, false);

    KUNIT_EXPECT_EQ(test, child, parent);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(child, 5, true, false), flags);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(child, 6, false, true), 0U);
    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state(parent, 6, false, true),
                    0ULL);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(child, 6, true, false), 0U);
    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state(parent, 6, true, false),
                    0ULL);
    parent = teal_baked_merge_state(parent, 6, TEAL_TICKET_FLG_NAMELESS_IPC,
                                    6, true, false);
    KUNIT_EXPECT_EQ(test, teal_baked_flags(parent, 6, true, false),
                    (u32)TEAL_TICKET_FLG_NAMELESS_IPC);
    KUNIT_EXPECT_EQ(test, teal_baked_inherit_state(parent, 6, true, false),
                    0ULL);
}

static void teal_c3f_req_ready_epoch_kunit(struct kunit *test)
{
    KUNIT_EXPECT_EQ(test, teal_req_ready_epoch(37, 37, true, false), 37U);
    KUNIT_EXPECT_EQ(test, teal_req_ready_epoch(38, 38, false, false), 0U);
    KUNIT_EXPECT_EQ(test, teal_req_ready_epoch(38, 38, true, true), 0U);
    KUNIT_EXPECT_EQ(test, teal_req_ready_epoch(37, 0, false, false), 0U);
    KUNIT_EXPECT_EQ(test, teal_req_ready_epoch(37, 38, true, false), 0U);
    KUNIT_EXPECT_EQ(test, teal_req_ready_epoch(0, 0, true, false), 0U);
}

static void teal_c4b_ticket_info_snapshot_kunit(struct kunit *test)
{
    struct teal_ticket_add_payload ticket = {
        .ticket_id = 42, .epoch = 15, .uid = 1001, .audit_flags = 2,
    };
    struct teal_log_entry log = { };

    KUNIT_EXPECT_TRUE(test, teal_ticket_consumption_logged(&ticket, 7));
    KUNIT_EXPECT_FALSE(test, teal_ticket_consumption_logged(&ticket, -ENOENT));
    teal_fill_ticket_info(&log, &ticket, TICKET_CONSUMED, 7, 123456789ULL);
    KUNIT_EXPECT_EQ(test, log.epoch, 15U);
    KUNIT_EXPECT_EQ(test, log.ticket_id, 42ULL);
    KUNIT_EXPECT_EQ(test, log.event_time_ns, 123456789ULL);
    KUNIT_EXPECT_EQ(test, log.uses_left_snapshot, 7U);

    ticket.audit_flags = 0;
    KUNIT_EXPECT_FALSE(test, teal_ticket_consumption_logged(&ticket, 7));
    KUNIT_EXPECT_TRUE(test, teal_ticket_consumption_logged(&ticket, 0));
    ticket.audit_flags = 1;
    KUNIT_EXPECT_FALSE(test, teal_ticket_consumption_logged(&ticket, 0));
    ticket.audit_flags = 2;
    ticket.ticket_id = 0;
    KUNIT_EXPECT_FALSE(test, teal_ticket_consumption_logged(&ticket, 0));

    ticket.ticket_id = 42;
    teal_fill_ticket_info(&log, &ticket, TICKET_EXPIRED, 6, 987654321ULL);
    KUNIT_EXPECT_EQ(test, log.epoch, 15U);
    KUNIT_EXPECT_EQ(test, log.event_time_ns, 987654321ULL);
    KUNIT_EXPECT_EQ(test, log.uses_left_snapshot, 6U);
}

static void teal_c5b5c_abstract_scope_kunit(struct kunit *test)
{
    struct sockaddr_un sun = { .sun_family = AF_UNIX };
    struct sockaddr_in inet = { .sin_family = AF_INET };
    struct sockaddr_in6 inet6 = { .sin6_family = AF_INET6 };
    const int offset = offsetof(struct sockaddr_un, sun_path);
    struct sockaddr *addr = (struct sockaddr *)&sun;

    sun.sun_path[1] = 'x';
    KUNIT_EXPECT_TRUE(test, teal_is_abstract_unix_connect(addr, offset + 2));
    KUNIT_EXPECT_FALSE(test, teal_is_abstract_unix_connect(addr, offset + 1));
    KUNIT_EXPECT_FALSE(test, teal_is_abstract_unix_connect(addr, offset));
    KUNIT_EXPECT_FALSE(test, teal_is_abstract_unix_connect(addr, sizeof(sun) + 1));
    KUNIT_EXPECT_FALSE(test, teal_is_abstract_unix_connect(NULL, sizeof(sun)));
    sun.sun_path[0] = '/';
    KUNIT_EXPECT_FALSE(test, teal_is_abstract_unix_connect(addr, offset + 2));
    sun.sun_path[0] = '.';
    KUNIT_EXPECT_FALSE(test, teal_is_abstract_unix_connect(addr, offset + 2));
    KUNIT_EXPECT_FALSE(test, teal_is_abstract_unix_connect(
                       (struct sockaddr *)&inet, sizeof(inet)));
    KUNIT_EXPECT_FALSE(test, teal_is_abstract_unix_connect(
                       (struct sockaddr *)&inet6, sizeof(inet6)));
}

static void teal_info_accounting_kunit(struct kunit *test)
{
    struct teal_info_stats stats[TEAL_INFO_EVT_COUNT] = {};
    u64 values[TEAL_INFO_EVT_COUNT][TEAL_INFO_COUNTER_COUNT];
    u64 terminal;
    int evt, counter;

    /* Synthetic observations exercise independent 64-bit counters,
     * including an incomplete in-flight observation.
     */
    for (evt = 0; evt < TEAL_INFO_EVT_COUNT; evt++) {
        for (counter = TEAL_INFO_SENT_OK;
             counter < TEAL_INFO_COUNTER_COUNT; counter++) {
            int rc = counter == TEAL_INFO_SENT_OK ? 0 : -ENOMEM;

            teal_info_count(stats, evt, TEAL_INFO_ELIGIBLE);
            KUNIT_EXPECT_EQ(test, teal_info_send_result(stats, evt,
                                                       counter, rc), rc);
        }
        teal_info_count(stats, evt, TEAL_INFO_ELIGIBLE);
    }
    teal_info_read_counters(stats, values);
    for (evt = 0; evt < TEAL_INFO_EVT_COUNT; evt++) {
        terminal = 0;
        for (counter = TEAL_INFO_SENT_OK;
             counter < TEAL_INFO_COUNTER_COUNT; counter++) {
            KUNIT_EXPECT_EQ(test, values[evt][counter], 1ULL);
            terminal += values[evt][counter];
        }
        KUNIT_EXPECT_EQ(test, values[evt][TEAL_INFO_ELIGIBLE],
                        terminal + 1);
        teal_info_send_result(stats, evt, TEAL_INFO_SENT_OK, 0);
    }
    teal_info_read_counters(stats, values);
    for (evt = 0; evt < TEAL_INFO_EVT_COUNT; evt++) {
        terminal = 0;
        for (counter = TEAL_INFO_SENT_OK;
             counter < TEAL_INFO_COUNTER_COUNT; counter++)
            terminal += values[evt][counter];
        KUNIT_EXPECT_EQ(test, values[evt][TEAL_INFO_ELIGIBLE], terminal);
    }
    KUNIT_EXPECT_EQ(test, teal_info_unicast_result(0), TEAL_INFO_SENT_OK);
    KUNIT_EXPECT_EQ(test, teal_info_unicast_result(-ENOMEM),
                    TEAL_INFO_UNICAST_FAILED);
    KUNIT_EXPECT_EQ(test, teal_info_unicast_result(-ESRCH),
                    TEAL_INFO_UNICAST_FAILED);
}

static void teal_info_wire_kunit(struct kunit *test)
{
    u64 values[TEAL_INFO_EVT_COUNT][TEAL_INFO_COUNTER_COUNT];
    struct sk_buff *skb;
    struct nlattr *attr;
    int evt, counter, id, rem, count = 0;
    unsigned int prefix, offset;
    bool seen[98] = {};

    /* Independently pin v1 IDs and the v2 extension to literal values. */
    static const int first[] = { 68, 75, 82, 91 };

    for (evt = 0; evt < TEAL_INFO_EVT_COUNT; evt++)
        for (counter = 0; counter < TEAL_INFO_COUNTER_COUNT; counter++)
            values[evt][counter] = (1ULL << 40) + evt * 100 + counter;
    values[TEAL_INFO_RIM_FINAL][TEAL_INFO_CONTEXT_ALLOC_FAILED] = 0;
    values[TEAL_INFO_RIM_FINAL][TEAL_INFO_UNICAST_FAILED] = U64_MAX;

    skb = alloc_skb(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, skb);
    KUNIT_EXPECT_EQ(test, teal_info_put_counters(skb, values), 0);
    for (evt = 0; evt < TEAL_INFO_EVT_COUNT; evt++) {
        for (counter = 0; counter < TEAL_INFO_COUNTER_COUNT; counter++) {
            id = first[evt] + counter;
            attr = nla_find((const struct nlattr *)skb->data, skb->len, id);
            KUNIT_EXPECT_NOT_NULL(test, attr);
            if (attr) {
                KUNIT_EXPECT_EQ(test, nla_len(attr), (int)sizeof(u64));
                KUNIT_EXPECT_EQ(test, nla_get_u64(attr),
                                values[evt][counter]);
            }
        }
    }
    nla_for_each_attr(attr, (struct nlattr *)skb->data, skb->len, rem) {
        id = nla_type(attr);
        if (id == TEAL_ATTR_UNSPEC) {
            KUNIT_EXPECT_EQ(test, nla_len(attr), 0);
            continue;
        }
        KUNIT_EXPECT_TRUE(test, (id >= 68 && id <= 88) ||
                                (id >= 91 && id <= 97));
        if (id < 0 || id >= ARRAY_SIZE(seen))
            continue;
        KUNIT_EXPECT_FALSE(test, seen[id]);
        seen[id] = true;
        count++;
    }
    KUNIT_EXPECT_EQ(test, rem, 0);
    KUNIT_EXPECT_EQ(test, count, 28);
    KUNIT_EXPECT_NULL(test, nla_find((const struct nlattr *)skb->data,
                         skb->len, TEAL_ATTR_RIM_ROLE));
    KUNIT_EXPECT_NULL(test, nla_find((const struct nlattr *)skb->data,
                         skb->len, TEAL_ATTR_RIM_GENERATION));

    /* Force insufficient space after the old 21 fields have fit.
     * Restrict tailroom to the aligned prefix before the final TLV.
     * Even a partially encoded response must return an error.
     */
    attr = nla_find((const struct nlattr *)skb->data, skb->len, 97);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr) {
        prefix = (unsigned char *)attr - skb->data;
        skb_trim(skb, 0);
        if (skb_tailroom(skb) >= prefix) {
            offset = skb_tailroom(skb) - prefix;
            skb_put(skb, offset);
            KUNIT_EXPECT_EQ(test, teal_info_put_counters(skb, values),
                            -EMSGSIZE);
            KUNIT_EXPECT_NOT_NULL(test, nla_find(
                         (const struct nlattr *)(skb->data + offset),
                         skb->len - offset, 88));
            KUNIT_EXPECT_NULL(test, nla_find(
                         (const struct nlattr *)(skb->data + offset),
                         skb->len - offset, 97));
        }
    }
    kfree_skb(skb);

    skb = alloc_skb(0, GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, skb);
    /* Force the encoder's first TLV to exceed the remaining tailroom. */
    skb_put(skb, skb_tailroom(skb));
    KUNIT_EXPECT_EQ(test, teal_info_put_counters(skb, values), -EMSGSIZE);
    kfree_skb(skb);
}

static void teal_c6a3c3c2c_status_kunit(struct kunit *test)
{
    u64 values[TEAL_INFO_EVT_COUNT][TEAL_INFO_COUNTER_COUNT] = {};
    struct sk_buff *skb;
    struct nlattr *attr;
    int i, rem, id, count = 0;
    bool seen[98] = {};
    static const struct {
        int id, width;
        u64 value;
    } metadata[] = {
        { TEAL_ATTR_INFO_STATUS_VERSION, sizeof(u16), 2 },
        { TEAL_ATTR_EPOCH, sizeof(u32), 17 },
        { TEAL_ATTR_RECOVERY_STATE, sizeof(u8), 0 },
        { TEAL_ATTR_INFO_STATUS_RX_PORTID, sizeof(u32), 123 },
        { TEAL_ATTR_INFO_STATUS_GENERATION, sizeof(u64), 1ULL << 40 },
        { TEAL_ATTR_INFO_STATUS_BEGIN_NS, sizeof(u64), (1ULL << 41) + 1 },
        { TEAL_ATTR_INFO_STATUS_END_NS, sizeof(u64), (1ULL << 41) + 2 },
    };

    skb = alloc_skb(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, skb);
    KUNIT_EXPECT_EQ(test, teal_info_put_status(skb, 17, 0, 123,
                    1ULL << 40, (1ULL << 41) + 1, (1ULL << 41) + 2, values), 0);
    for (i = 0; i < ARRAY_SIZE(metadata); i++) {
        attr = nla_find((const struct nlattr *)skb->data, skb->len,
                          metadata[i].id);
        KUNIT_EXPECT_NOT_NULL(test, attr);
        if (!attr)
            continue;
        KUNIT_EXPECT_EQ(test, nla_len(attr), metadata[i].width);
        if (nla_len(attr) != metadata[i].width)
            continue;
        switch (metadata[i].width) {
        case sizeof(u8):
            KUNIT_EXPECT_EQ(test, (u64)nla_get_u8(attr), metadata[i].value);
            break;
        case sizeof(u16):
            KUNIT_EXPECT_EQ(test, (u64)nla_get_u16(attr), metadata[i].value);
            break;
        case sizeof(u32):
            KUNIT_EXPECT_EQ(test, (u64)nla_get_u32(attr), metadata[i].value);
            break;
        case sizeof(u64):
            KUNIT_EXPECT_EQ(test, nla_get_u64(attr), metadata[i].value);
            break;
        }
    }
    nla_for_each_attr(attr, (struct nlattr *)skb->data, skb->len, rem) {
        id = nla_type(attr);
        if (id == TEAL_ATTR_UNSPEC) {
            KUNIT_EXPECT_EQ(test, nla_len(attr), 0);
            continue;
        }
        KUNIT_EXPECT_TRUE(test, id > 0 && id < ARRAY_SIZE(seen));
        if (id <= 0 || id >= ARRAY_SIZE(seen))
            continue;
        KUNIT_EXPECT_FALSE(test, seen[id]);
        seen[id] = true;
        count++;
        if ((id >= 68 && id <= 88) || (id >= 91 && id <= 97)) {
            KUNIT_EXPECT_EQ(test, nla_len(attr), (int)sizeof(u64));
            if (nla_len(attr) == sizeof(u64))
                KUNIT_EXPECT_EQ(test, nla_get_u64(attr), (u64)0);
        }
    }
    KUNIT_EXPECT_EQ(test, rem, 0);
    KUNIT_EXPECT_EQ(test, count, 35); /* 7 metadata + 28 counters */
    for (i = 68; i <= 97; i++)
        KUNIT_EXPECT_EQ(test, seen[i], i != 89 && i != 90);
    skb_trim(skb, 0);
    skb_put(skb, skb_tailroom(skb));
    KUNIT_EXPECT_EQ(test, teal_info_put_status(skb, 17, 0, 123,
                    1ULL << 40, (1ULL << 41) + 1, (1ULL << 41) + 2, values),
                    -EMSGSIZE);
    kfree_skb(skb);
}

static void teal_c6a3a_role_kunit(struct kunit *test)
{
    const size_t offset = offsetof(struct sockaddr_un, sun_path);
    static const struct {
        const char *name;
        enum teal_rim_role role;
    } cases[] = {
        { "/run/teal/teald.sock", TEAL_RIM_ADMIN },
        { "/run/teal/teal_pam.sock", TEAL_RIM_PAM },
        { "/run/teal/teal-notify.sock", TEAL_RIM_NOTIFY },
        { "/run/teal/./teald.sock", TEAL_RIM_NONE },
        { "/run/teal/../teal/teald.sock", TEAL_RIM_NONE },
        { "/run//teal/teald.sock", TEAL_RIM_NONE },
        { "/run/teal/teald.sock.bak", TEAL_RIM_NONE },
        { "/run/teal/teald.soc", TEAL_RIM_NONE },
        { "/tmp/teald.sock", TEAL_RIM_NONE },
        { "teald.sock", TEAL_RIM_NONE },
    };
    struct sockaddr_un sun = { .sun_family = AF_UNIX };
    struct sockaddr *addr = (struct sockaddr *)&sun;
    size_t i;
    int len;

    for (i = 0; i < ARRAY_SIZE(cases); i++) {
        memset(sun.sun_path, 'x', sizeof(sun.sun_path));
        len = strlen(cases[i].name);
        memcpy(sun.sun_path, cases[i].name, len);
        /* No NUL and a bounded length: the original early semantics. */
        KUNIT_EXPECT_EQ(test, teal_rim_classify_address(
            addr, offset + len, false), cases[i].role);
        sun.sun_path[len] = '\0';
        KUNIT_EXPECT_EQ(test, teal_rim_classify_address(
            addr, offset + len + 1, true), cases[i].role);
        KUNIT_EXPECT_EQ(test, teal_is_management_unix_connect(
            addr, sizeof(sun)), teal_rim_is_management(cases[i].role));
    }

    KUNIT_EXPECT_EQ(test, teal_rim_classify_address(NULL, 0, false),
                    TEAL_RIM_UNKNOWN);
    KUNIT_EXPECT_EQ(test, teal_rim_classify_address(addr, -1, false),
                    TEAL_RIM_UNKNOWN);
    KUNIT_EXPECT_EQ(test, teal_rim_classify_address(addr, offset, false),
                    TEAL_RIM_UNKNOWN);
    memset(sun.sun_path, 'x', sizeof(sun.sun_path));
    sun.sun_path[0] = '/';
    KUNIT_EXPECT_EQ(test, teal_rim_classify_address(
        addr, sizeof(sun) + 1, false), TEAL_RIM_UNKNOWN);
    KUNIT_EXPECT_EQ(test, teal_rim_classify_address(
        addr, sizeof(sun) + 1, true), TEAL_RIM_NONE);
    KUNIT_EXPECT_EQ(test, teal_rim_classify_address(
        addr, sizeof(sun) + 2, true), TEAL_RIM_UNKNOWN);
    sun.sun_path[0] = '\0';
    KUNIT_EXPECT_EQ(test, teal_rim_classify_address(
        addr, sizeof(sun), false), TEAL_RIM_NONE);
    sun.sun_family = AF_INET;
    KUNIT_EXPECT_EQ(test, teal_rim_classify_address(
        addr, sizeof(sun), false), TEAL_RIM_NONE);
}

static void teal_c6a3a_peer_kunit(struct kunit *test)
{
    struct unix_sock *u;
    struct unix_address *addr;
    struct dentry *dentry;
    struct inode *inode, *replacement;
    struct vfsmount *mnt;
    struct teal_rim_peer peer;
    const char name[] = "/run/teal/teald.sock";

    /* Private synthetic objects: no concurrent socket or VFS operations.
     * Do not publish these objects or call VFS/refcount lifecycle helpers.
     */
    u = kunit_kzalloc(test, sizeof(*u), GFP_KERNEL);
    addr = kunit_kzalloc(test, sizeof(*addr) + sizeof(struct sockaddr_un),
                         GFP_KERNEL);
    dentry = kunit_kzalloc(test, sizeof(*dentry), GFP_KERNEL);
    inode = kunit_kzalloc(test, sizeof(*inode), GFP_KERNEL);
    replacement = kunit_kzalloc(test, sizeof(*replacement), GFP_KERNEL);
    mnt = kunit_kzalloc(test, sizeof(*mnt), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, u);
    KUNIT_ASSERT_NOT_NULL(test, addr);
    KUNIT_ASSERT_NOT_NULL(test, dentry);
    KUNIT_ASSERT_NOT_NULL(test, inode);
    KUNIT_ASSERT_NOT_NULL(test, replacement);
    KUNIT_ASSERT_NOT_NULL(test, mnt);

    u->sk.sk_family = AF_UNIX;
    u->sk.sk_type = SOCK_STREAM;
    KUNIT_EXPECT_EQ(test, teal_rim_peer_identity(&u->sk).role,
                    TEAL_RIM_UNKNOWN);
    addr->len = offsetof(struct sockaddr_un, sun_path) + sizeof(name);
    addr->name->sun_family = AF_UNIX;
    memcpy(addr->name->sun_path, name, sizeof(name));
    u->addr = addr;
    peer = teal_rim_peer_identity(&u->sk);
    KUNIT_EXPECT_EQ(test, peer.role, TEAL_RIM_ADMIN);
    KUNIT_EXPECT_PTR_EQ(test, peer.inode, NULL);
    KUNIT_EXPECT_FALSE(test, teal_rim_identity_matches(
        TEAL_RIM_ADMIN, inode, peer));

    u->path.dentry = dentry;
    u->path.mnt = mnt;
    dentry->d_inode = inode;
    inode->i_mode = S_IFREG;
    KUNIT_EXPECT_PTR_EQ(test, teal_rim_peer_identity(&u->sk).inode, NULL);
    inode->i_mode = S_IFSOCK;
    peer = teal_rim_peer_identity(&u->sk);
    KUNIT_EXPECT_PTR_EQ(test, peer.inode, inode);
    KUNIT_EXPECT_TRUE(test, teal_rim_identity_matches(
        TEAL_RIM_ADMIN, inode, peer));
    KUNIT_EXPECT_FALSE(test, teal_rim_identity_matches(
        TEAL_RIM_PAM, inode, peer));
    KUNIT_EXPECT_FALSE(test, teal_rim_identity_matches(
        TEAL_RIM_ADMIN, NULL, peer));

    /* Same numeric inode does not imply the same live object. */
    inode->i_ino = replacement->i_ino = 123;
    replacement->i_mode = S_IFSOCK;
    dentry->d_inode = replacement;
    peer = teal_rim_peer_identity(&u->sk);
    KUNIT_EXPECT_FALSE(test, teal_rim_identity_matches(
        TEAL_RIM_ADMIN, inode, peer));
    KUNIT_EXPECT_TRUE(test, teal_rim_identity_matches(
        TEAL_RIM_ADMIN, replacement, peer));

    addr->name->sun_path[0] = '\0';
    peer = teal_rim_peer_identity(&u->sk);
    KUNIT_EXPECT_EQ(test, peer.role, TEAL_RIM_NONE);
    KUNIT_EXPECT_PTR_EQ(test, peer.inode, NULL);
    KUNIT_EXPECT_FALSE(test, teal_rim_identity_matches(
        TEAL_RIM_NONE, replacement, peer));
    u->sk.sk_type = SOCK_DGRAM;
    KUNIT_EXPECT_EQ(test, teal_rim_peer_identity(&u->sk).role,
                    TEAL_RIM_NONE);
}

static void teal_c6a3a2_proof_kunit(struct kunit *test)
{
    /* These are identity tokens only. No dereference or refcount changes
     * on synthetic objects in the pure arm/consume checks.
     */
    int scope, other_scope;
    struct task_struct *task, *other_task;
    struct sock *client, *other_client;
    struct cred *cred, *other_cred;
    struct inode *inode, *other_inode;
    struct teal_rim_proof base = {
        .state = TEAL_RIM_PROOF_PREPARED,
        .scope = &scope,
        .role = TEAL_RIM_ADMIN,
        .stamp = { .request_id = 101, .generation = 7, .epoch = 9 },
    };
    const struct teal_rim_runtime ready = {
        .generation = 7, .epoch = 9, .enforce = true, .ready = true,
    };
    struct teal_rim_peer target = { .role = TEAL_RIM_ADMIN };
    struct teal_rim_proof proof;
    struct teal_rim_request_stamp reply;
    struct teal_rim_runtime runtime;
    struct teal_rim_peer peer;
    const void *actual_scope;
    const struct task_struct *actual_task;
    const struct sock *actual_client;
    const struct cred *actual_cred;
    int i;

    task = kunit_kzalloc(test, sizeof(*task), GFP_KERNEL);
    other_task = kunit_kzalloc(test, sizeof(*other_task), GFP_KERNEL);
    client = kunit_kzalloc(test, sizeof(*client), GFP_KERNEL);
    other_client = kunit_kzalloc(test, sizeof(*other_client), GFP_KERNEL);
    cred = kunit_kzalloc(test, sizeof(*cred), GFP_KERNEL);
    other_cred = kunit_kzalloc(test, sizeof(*other_cred), GFP_KERNEL);
    inode = kunit_kzalloc(test, sizeof(*inode), GFP_KERNEL);
    other_inode = kunit_kzalloc(test, sizeof(*other_inode), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, task);
    KUNIT_ASSERT_NOT_NULL(test, other_task);
    KUNIT_ASSERT_NOT_NULL(test, client);
    KUNIT_ASSERT_NOT_NULL(test, other_client);
    KUNIT_ASSERT_NOT_NULL(test, cred);
    KUNIT_ASSERT_NOT_NULL(test, other_cred);
    KUNIT_ASSERT_NOT_NULL(test, inode);
    KUNIT_ASSERT_NOT_NULL(test, other_inode);
    base.task = task;
    base.client = client;
    base.cred = cred;
    base.inode = inode;
    target.inode = inode;

    proof = base;
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_consume(&proof, &scope,
        base.task, base.client, base.cred, target, &ready));
    KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_arm(&proof, &scope,
        &base.stamp, &ready, true));

    /* Ordinary approval, wrong scope/request/epoch/generation and
     * invalid runtime all fail, including subsequent correct arming.
     */
    for (i = 0; i < 10; i++) {
        proof = base;
        reply = base.stamp;
        runtime = ready;
        actual_scope = &scope;
        switch (i) {
        case 1: actual_scope = &other_scope; break;
        case 2: reply.request_id++; break;
        case 3: reply.epoch++; break;
        case 4: reply.generation++; break;
        case 5: runtime.ready = false; break;
        case 6: runtime.enforce = false; break;
        case 7: runtime.transitioning = true; break;
        case 8: runtime.epoch++; break;
        case 9: runtime.generation++; break;
        }
        KUNIT_EXPECT_FALSE(test, teal_rim_proof_arm(&proof,
            actual_scope, &reply, &runtime, i != 0));
        KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
        KUNIT_EXPECT_FALSE(test, teal_rim_proof_arm(&proof, &scope,
            &base.stamp, &ready, true));
    }

    proof = base;
    KUNIT_ASSERT_TRUE(test, teal_rim_proof_arm(&proof, &scope,
        &base.stamp, &ready, true));
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_arm(&proof, &scope,
        &base.stamp, &ready, true));
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_consume(&proof, &scope,
        base.task, base.client, base.cred, target, &ready));

    /* Valid commit, then each identity/runtime mismatch. Failed commits
     * must not retain a grant for a subsequent matching invocation.
     */
    for (i = 0; i < 13; i++) {
        proof = base;
        KUNIT_ASSERT_TRUE(test, teal_rim_proof_arm(&proof, &scope,
            &base.stamp, &ready, true));
        runtime = ready;
        peer = target;
        actual_scope = &scope;
        actual_task = base.task;
        actual_client = base.client;
        actual_cred = base.cred;
        switch (i) {
        case 1: actual_scope = &other_scope; break;
        case 2: actual_task = other_task; break;
        case 3: actual_client = other_client; break;
        case 4: actual_cred = other_cred; break;
        case 5: peer.inode = other_inode; break;
        case 6: peer.role = TEAL_RIM_PAM; break;
        case 7: peer.inode = NULL; break;
        case 8: runtime.epoch++; break;
        case 9: runtime.generation++; break;
        case 10: runtime.ready = false; break;
        case 11: runtime.transitioning = true; break;
        case 12: runtime.enforce = false; break;
        }
        KUNIT_EXPECT_EQ(test, teal_rim_proof_consume(&proof, actual_scope,
            actual_task, actual_client, actual_cred, peer, &runtime),
            i == 0);
        KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
        KUNIT_EXPECT_FALSE(test, teal_rim_proof_consume(&proof, &scope,
            base.task, base.client, base.cred, target, &ready));
    }

    reply = base.stamp;
    reply.request_id = 0;
    KUNIT_EXPECT_FALSE(test, teal_rim_stamp_valid(&reply));
    reply = base.stamp;
    reply.generation = 0;
    KUNIT_EXPECT_FALSE(test, teal_rim_stamp_valid(&reply));
    reply = base.stamp;
    reply.epoch = 0;
    KUNIT_EXPECT_FALSE(test, teal_rim_stamp_valid(&reply));

    memset(&proof, 0, sizeof(proof));
    teal_rim_proof_release(&proof);
    teal_rim_proof_release(&proof);
    KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_EMPTY);
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_consume(&proof, &scope,
        base.task, base.client, base.cred, target, &ready));
}

static void teal_c6a3c1_scope_kunit(struct kunit *test)
{
    struct teal_rim_connect_scope a = { }, b = { }, early = { };
    struct socket sock = { .type = SOCK_STREAM };
    struct sockaddr_un addr = { .sun_family = AF_UNIX,
                                .sun_path = "/run/teal/teald.sock" };
    const struct teal_rim_runtime runtime = {
        .epoch = 2, .generation = 3, .enforce = true, .ready = true,
    };

    teal_rim_scope_end(&early);
    teal_rim_scope_begin(&early, &sock, (struct sockaddr *)&addr,
                         sizeof(addr));
    KUNIT_EXPECT_TRUE(test, early.closed);
    KUNIT_EXPECT_FALSE(test, early.begun);
    KUNIT_EXPECT_EQ(test, teal_rim_scope_identify(&early, NULL, NULL, &runtime),
                    -EINVAL);

    teal_rim_scope_begin(&a, &sock, (struct sockaddr *)&addr, sizeof(addr));
    KUNIT_EXPECT_TRUE(test, a.begun);
    KUNIT_EXPECT_EQ(test, a.requested_role, (int)TEAL_RIM_ADMIN);
    strscpy(addr.sun_path, "/run/teal/teal_pam.sock", sizeof(addr.sun_path));
    teal_rim_scope_begin(&a, &sock, (struct sockaddr *)&addr, sizeof(addr));
    teal_rim_scope_begin(&b, &sock, (struct sockaddr *)&addr, sizeof(addr));
    KUNIT_EXPECT_EQ(test, a.requested_role, (int)TEAL_RIM_ADMIN);
    KUNIT_EXPECT_EQ(test, b.requested_role, (int)TEAL_RIM_PAM);
    KUNIT_EXPECT_EQ(test, teal_rim_scope_identify(&a, NULL, NULL, &runtime),
                    -EINVAL);
    KUNIT_EXPECT_PTR_EQ(test, a.proof, NULL);

    /* An owned test proof with no live resource references permits
     * testing exclusive disposal without fabricating refcounted objects.
     */
    a.proof = kzalloc(sizeof(*a.proof), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, a.proof);
    a.proof->scope = &a;
    a.proof->state = TEAL_RIM_PROOF_SPENT;
    KUNIT_EXPECT_EQ(test, teal_rim_scope_identify(&a, NULL, NULL, &runtime),
                    -EBUSY);
    teal_rim_scope_end(&a);
    teal_rim_scope_end(&a);
    KUNIT_EXPECT_TRUE(test, a.closed);
    KUNIT_EXPECT_PTR_EQ(test, a.proof, NULL);
    KUNIT_EXPECT_FALSE(test, b.closed);
    KUNIT_EXPECT_EQ(test, b.requested_role, (int)TEAL_RIM_PAM);
    teal_rim_scope_end(&b);
    KUNIT_EXPECT_TRUE(test, b.closed);
    KUNIT_EXPECT_PTR_EQ(test, b.proof, NULL);
}

static void teal_c6a3c2a_candidate_kunit(struct kunit *test)
{
    struct teal_rim_connect_scope scope = { }, other = { };
    const struct teal_rim_runtime ready = {
        .epoch = 4, .generation = 8, .enforce = true, .ready = true,
    };
    struct teal_rim_request_stamp stamp = {
        .request_id = 12, .epoch = 4, .generation = 8,
    };
    const struct teal_rim_proof candidate = {
        .state = TEAL_RIM_PROOF_IDENTIFIED,
        .scope = &scope,
        .role = TEAL_RIM_ADMIN,
        .stamp = { .epoch = 4, .generation = 8 },
    };
    struct teal_rim_runtime runtime;
    struct teal_rim_request_stamp reply;
    struct teal_rim_proof proof;
    int i;

    KUNIT_EXPECT_STREQ(test, teal_rim_role_path(TEAL_RIM_ADMIN),
                       "/run/teal/teald.sock");
    KUNIT_EXPECT_STREQ(test, teal_rim_role_path(TEAL_RIM_PAM),
                       "/run/teal/teal_pam.sock");
    KUNIT_EXPECT_STREQ(test, teal_rim_role_path(TEAL_RIM_NOTIFY),
                       "/run/teal/teal-notify.sock");
    KUNIT_EXPECT_PTR_EQ(test, teal_rim_role_path(TEAL_RIM_NONE), NULL);
    KUNIT_EXPECT_PTR_EQ(test, teal_rim_role_path(TEAL_RIM_UNKNOWN), NULL);

    proof = candidate;
    KUNIT_EXPECT_FALSE(test, teal_rim_stamp_valid(&proof.stamp));
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_arm(&proof, &scope, &stamp,
                                               &ready, true));
    KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);

    proof = candidate;
    KUNIT_ASSERT_TRUE(test, teal_rim_proof_bind(&proof, &scope, &stamp,
                                                &ready));
    KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_PREPARED);
    KUNIT_EXPECT_TRUE(test, teal_rim_stamp_equal(&proof.stamp, &stamp));
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_bind(&proof, &scope, &stamp,
                                                 &ready));
    KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);

    for (i = 0; i < 8; i++) {
        proof = candidate;
        runtime = ready;
        reply = stamp;
        switch (i) {
        case 1: reply.request_id = 0; break;
        case 2: runtime.epoch++; reply.epoch++; break;
        case 3: runtime.generation++; reply.generation++; break;
        case 4: runtime.enforce = false; break;
        case 5: runtime.ready = false; break;
        case 6: runtime.transitioning = true; break;
        case 7: reply.generation++; break;
        }
        KUNIT_EXPECT_FALSE(test, teal_rim_proof_bind(&proof,
                           i == 0 ? &other : &scope, &reply, &runtime));
        KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
        KUNIT_EXPECT_FALSE(test, teal_rim_proof_bind(&proof, &scope,
                                                     &stamp, &ready));
    }
}

static void teal_c6a3b1_rim_reply_kunit(struct kunit *test)
{
    struct teal_request *req;
    const struct teal_rim_runtime ready = {
        .generation = 7, .epoch = 9, .enforce = true, .ready = true,
    };
    struct teal_rim_runtime runtime;

    req = kunit_kzalloc(test, sizeof(*req), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, req);
    req->id = 101;
    req->rim_role = TEAL_RIM_ADMIN;
    req->request_epoch = req->admission_epoch = 9;
    req->rim_generation = 7;
    strscpy(req->action, "CONNECT", sizeof(req->action));

    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &ready), 0);
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 2, 9, 7, &ready), -EINVAL);
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 0, 7, &ready), -EINVAL);
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 0, &ready), -EINVAL);
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 8, 7, &ready), -ESTALE);
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 8, &ready), -ESTALE);

    runtime = ready;
    runtime.epoch++;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &runtime), -ESTALE);
    runtime = ready;
    runtime.generation++;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &runtime), -ESTALE);
    runtime = ready;
    runtime.ready = false;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &runtime), -EAGAIN);
    runtime = ready;
    runtime.enforce = false;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &runtime), -EAGAIN);
    runtime = ready;
    runtime.transitioning = true;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &runtime), -EAGAIN);

    req->admission_epoch--;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &ready), -ESTALE);
    req->admission_epoch = 9;
    req->flags = TEAL_REQ_F_AUDIT;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &ready), -EINVAL);
    req->flags = TEAL_REQ_F_TRUNC;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &ready), -EINVAL);
    req->flags = 0;
    req->rim_role = TEAL_RIM_NONE;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &ready), -EINVAL);
    req->rim_role = TEAL_RIM_ADMIN;
    strscpy(req->action, "READ", sizeof(req->action));
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &ready), -EINVAL);
    strscpy(req->action, "CONNECT", sizeof(req->action));
    req->id = 0;
    KUNIT_EXPECT_EQ(test, teal_rim_reply_status(req, 1, 9, 7, &ready), -EINVAL);

    KUNIT_EXPECT_EQ(test, teal_decision_to_rc(TEAL_DECISION_APPROVE), 0);
    KUNIT_EXPECT_EQ(test, teal_decision_to_rc(TEAL_DECISION_RIM_APPROVE), -EIO);
}

static void teal_c6a3c2b_rim_request_kunit(struct kunit *test)
{
    struct teal_rim_connect_scope scope = {
        .begun = true, .requested_role = TEAL_RIM_ADMIN,
    };
    const struct teal_rim_runtime ready = {
        .generation = 7, .epoch = 9, .enforce = true, .ready = true,
    };
    struct teal_rim_runtime runtime;
    struct teal_rim_proof proof, candidate;
    struct teal_request *req;
    struct inode *inode;
    struct super_block *sb;
    struct sock *client;
    int i;

    req = kunit_kzalloc(test, sizeof(*req), GFP_KERNEL);
    inode = kunit_kzalloc(test, sizeof(*inode), GFP_KERNEL);
    sb = kunit_kzalloc(test, sizeof(*sb), GFP_KERNEL);
    client = kunit_kzalloc(test, sizeof(*client), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, req);
    KUNIT_ASSERT_NOT_NULL(test, inode);
    KUNIT_ASSERT_NOT_NULL(test, sb);
    KUNIT_ASSERT_NOT_NULL(test, client);
    sb->s_dev = 23;
    inode->i_sb = sb;
    inode->i_ino = 100;
    inode->i_mode = S_IFSOCK;
    candidate = (struct teal_rim_proof) {
        .state = TEAL_RIM_PROOF_IDENTIFIED,
        .scope = &scope, .role = TEAL_RIM_ADMIN,
        .task = current, .cred = current_cred(),
        .client = client, .inode = inode,
        .stamp = { .epoch = 9, .generation = 7 },
    };
    scope.proof = &proof;

    /* Exercise the production bind and arm helpers with a local object;
     * no fake references are released and no live daemon is contacted.
     */
    for (i = 0; i < 16; i++) {
        bool admit, arm;

        proof = candidate;
        memset(req, 0, sizeof(*req));
        req->id = 101;
        req->request_epoch = req->admission_epoch = 9;
        req->rim_role = TEAL_RIM_ADMIN;
        req->target_dev = sb->s_dev;
        req->target_ino = inode->i_ino;
        strscpy(req->target, teal_rim_role_path(TEAL_RIM_ADMIN),
                sizeof(req->target));
        strscpy(req->action, "CONNECT", sizeof(req->action));
        runtime = ready;
        if (i == 1)
            req->id = 0;
        if (i == 2)
            req->target_ino++;
        if (i == 3)
            req->rim_role = TEAL_RIM_PAM;
        if (i == 4)
            req->flags = TEAL_REQ_F_AUDIT;
        if (i == 5)
            runtime.generation++;
        if (i == 6)
            req->admission_epoch--;
        admit = teal_rim_request_bind(req, &scope, client, current,
                                       current_cred(), &runtime) == 0;
        KUNIT_EXPECT_EQ(test, admit, !(i >= 1 && i <= 6));
        if (!admit) {
            KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
            continue;
        }
        KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_PREPARED);
        KUNIT_EXPECT_EQ(test, proof.stamp.request_id, req->id);
        KUNIT_EXPECT_EQ(test, req->rim_generation, ready.generation);
        req->decision = TEAL_DECISION_RIM_APPROVE;
        if (i == 7)
            req->decision = TEAL_DECISION_APPROVE;
        if (i == 8)
            req->decision = -EACCES;
        if (i == 9)
            runtime.epoch++;
        if (i == 10)
            runtime.generation++;
        if (i == 11)
            runtime.ready = false;
        if (i == 12)
            runtime.transitioning = true;
        if (i == 13)
            req->id++;
        if (i == 14)
            runtime.enforce = false;
        arm = teal_rim_request_arm(req, &scope, client, current,
                                    current_cred(),
                                    i == 15 ? -EINTR : req->decision,
                                    &runtime);
        KUNIT_EXPECT_EQ(test, arm, i == 0);
        KUNIT_EXPECT_EQ(test, proof.state, i == 0 ?
                        TEAL_RIM_PROOF_ARMED : TEAL_RIM_PROOF_SPENT);
        KUNIT_EXPECT_FALSE(test, teal_rim_request_arm(req, &scope, client,
                                current, current_cred(), req->decision,
                                &runtime));
        KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
    }
}

static void teal_c6a3c2c_rim_commit_kunit(struct kunit *test)
{
    struct teal_rim_connect_scope scope = { }, *actual_scope;
    const struct teal_rim_runtime ready = {
        .generation = 7, .epoch = 9, .enforce = true, .ready = true,
    };
    struct teal_rim_runtime runtime;
    struct teal_rim_proof proof, candidate;
    struct teal_rim_peer peer;
    struct inode *inode, *replacement;
    struct super_block *sb;
    struct sock *client, *different_client;
    const struct task_struct *actual_task;
    const struct cred *actual_cred;
    bool available, disabled;
    enum teal_rim_commit_result result;
    static const enum teal_rim_commit_result expected[] = {
        TEAL_RIM_COMMIT_ALLOW,         /* 0 */
        TEAL_RIM_COMMIT_DENY_IDENTITY, /* same numeric ID, new inode */
        TEAL_RIM_COMMIT_DENY_ROLE,     /* different managed peer */
        TEAL_RIM_COMMIT_DENY_ROLE,     /* management request -> ordinary */
        TEAL_RIM_COMMIT_DENY_UNKNOWN,  /* missing live inode */
        TEAL_RIM_COMMIT_DENY_UNKNOWN,  /* unknown listener */
        TEAL_RIM_COMMIT_DENY_ROLE,     /* missing invocation */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* missing proof */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* IDENTIFIED only */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* PREPARED only */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* stale epoch */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* stale generation */
        TEAL_RIM_COMMIT_DENY_RUNTIME,  /* READY closed */
        TEAL_RIM_COMMIT_DENY_RUNTIME,  /* transitioning */
        TEAL_RIM_COMMIT_DENY_RUNTIME,  /* daemon unavailable */
        TEAL_RIM_COMMIT_BYPASS,        /* stable AUDIT */
        TEAL_RIM_COMMIT_DENY_RUNTIME,  /* transitioning into AUDIT */
        TEAL_RIM_COMMIT_BYPASS,        /* explicit disable */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* different client */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* different task */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* different cred */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* scope closed */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* capture failed */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* invalid request ID */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* spent proof */
        TEAL_RIM_COMMIT_DENY_PROOF,    /* wrong owning scope */
        TEAL_RIM_COMMIT_DENY_ROLE,     /* alias, no canonical request */
    };
    int role;
    size_t i;

    inode = kunit_kzalloc(test, sizeof(*inode), GFP_KERNEL);
    replacement = kunit_kzalloc(test, sizeof(*replacement), GFP_KERNEL);
    sb = kunit_kzalloc(test, sizeof(*sb), GFP_KERNEL);
    client = kunit_kzalloc(test, sizeof(*client), GFP_KERNEL);
    different_client = kunit_kzalloc(test, sizeof(*different_client), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, inode);
    KUNIT_ASSERT_NOT_NULL(test, replacement);
    KUNIT_ASSERT_NOT_NULL(test, sb);
    KUNIT_ASSERT_NOT_NULL(test, client);
    KUNIT_ASSERT_NOT_NULL(test, different_client);
    inode->i_sb = replacement->i_sb = sb;
    inode->i_ino = replacement->i_ino = 100;
    inode->i_mode = replacement->i_mode = S_IFSOCK;

    /* All three roles, synthetic private objects: no real reference
     * ownership, locks or network operations are exercised by this test.
     */
    for (role = TEAL_RIM_ADMIN; role <= TEAL_RIM_NOTIFY; role++) {
        candidate = (struct teal_rim_proof) {
            .state = TEAL_RIM_PROOF_ARMED, .scope = &scope,
            .role = role, .task = current, .cred = current_cred(),
            .client = client, .inode = inode,
            .stamp = { .request_id = 101, .epoch = 9, .generation = 7 },
        };
        for (i = 0; i < ARRAY_SIZE(expected); i++) {
            scope = (struct teal_rim_connect_scope) {
                .begun = true, .requested_role = role, .proof = &proof,
            };
            actual_scope = &scope;
            proof = candidate;
            peer = (struct teal_rim_peer) { .role = role, .inode = inode };
            runtime = ready;
            available = true;
            disabled = false;
            actual_task = current;
            actual_cred = current_cred();
            switch (i) {
            case 1: peer.inode = replacement; break;
            case 2: peer.role = role == TEAL_RIM_ADMIN ?
                                TEAL_RIM_PAM : TEAL_RIM_ADMIN; break;
            case 3: peer.role = TEAL_RIM_NONE; break;
            case 4: peer.inode = NULL; break;
            case 5: peer.role = TEAL_RIM_UNKNOWN; break;
            case 6: actual_scope = NULL; break;
            case 7: scope.proof = NULL; break;
            case 8: proof.state = TEAL_RIM_PROOF_IDENTIFIED; break;
            case 9: proof.state = TEAL_RIM_PROOF_PREPARED; break;
            case 10: runtime.epoch++; break;
            case 11: runtime.generation++; break;
            case 12: runtime.ready = false; break;
            case 13: runtime.transitioning = true; break;
            case 14: available = false; break;
            case 15: runtime.enforce = false; break;
            case 16: runtime.enforce = false;
                     runtime.transitioning = true; break;
            case 17: disabled = true; break;
            case 18: proof.client = different_client; break;
            case 19: actual_task = NULL; break;
            case 20: actual_cred = NULL; break;
            case 21: scope.closed = true; break;
            case 22: scope.capture_status = -ESTALE; break;
            case 23: proof.stamp.request_id = 0; break;
            case 24: proof.state = TEAL_RIM_PROOF_SPENT; break;
            case 25: proof.scope = &candidate; break;
            case 26: scope.requested_role = TEAL_RIM_NONE;
                     scope.proof = NULL; break;
            }
            result = teal_rim_commit_peer(actual_scope, actual_task,
                       client, actual_cred, peer, &runtime, available, disabled);
            KUNIT_EXPECT_EQ(test, result, expected[i]);
            KUNIT_EXPECT_EQ(test, teal_rim_commit_to_rc(result),
                     i == 0 || i == 15 || i == 17 ? 0 : -EACCES);
            if (actual_scope && scope.proof)
                KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
            if (i == 0)
                KUNIT_EXPECT_EQ(test,
                    teal_rim_commit_peer(&scope, current, client, current_cred(),
                                          peer, &ready, true, false),
                    TEAL_RIM_COMMIT_DENY_PROOF);
        }
    }

    peer = (struct teal_rim_peer) { .role = TEAL_RIM_NONE };
    scope = (struct teal_rim_connect_scope) { .begun = true };
    KUNIT_EXPECT_FALSE(test, teal_rim_commit_needed(&scope, peer));
    runtime = ready;
    runtime.transitioning = true;
    KUNIT_EXPECT_EQ(test, teal_rim_commit_peer(&scope, current, client,
                      current_cred(), peer, &runtime, false, false),
                    TEAL_RIM_COMMIT_BYPASS);
    KUNIT_EXPECT_EQ(test, teal_rim_commit_peer(NULL, current, client,
                      current_cred(), peer, &ready, false, false),
                    TEAL_RIM_COMMIT_BYPASS);

    /* The production bridge in this phase must not enforce anything. */
    KUNIT_EXPECT_EQ(test, teal_rim_scope_commit(NULL, NULL, NULL), 0);
}

static void teal_c6a3c3a_rim_routes_kunit(struct kunit *test)
{
    struct teal_rim_runtime runtime = {
        .generation = 7, .epoch = 9, .enforce = true, .ready = true,
    };
    struct teal_rim_connect_scope scope = { };
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    struct socket sock = { .type = SOCK_STREAM };
    struct sock *sk;
    const char *names[] = {
        "/run/teal/teald.sock", "/run/teal/teal_pam.sock",
        "/run/teal/teal-notify.sock",
    };
    size_t i;

    sk = kunit_kzalloc(test, sizeof(*sk), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, sk);
    sk->sk_family = AF_UNIX;
    sk->sk_type = SOCK_STREAM;
    sock.sk = sk;

    for (i = 0; i < ARRAY_SIZE(names); i++) {
        strscpy(addr.sun_path, names[i], sizeof(addr.sun_path));
        KUNIT_EXPECT_TRUE(test, teal_rim_defer_connect(true, &sock,
                                  (struct sockaddr *)&addr, sizeof(addr)));
        KUNIT_EXPECT_FALSE(test, teal_rim_defer_connect(false, &sock,
                                  (struct sockaddr *)&addr, sizeof(addr)));
    }
    sock.type = SOCK_SEQPACKET;
    KUNIT_EXPECT_FALSE(test, teal_rim_defer_connect(true, &sock,
                              (struct sockaddr *)&addr, sizeof(addr)));
    sock.type = SOCK_STREAM;
    sk->sk_family = AF_INET;
    KUNIT_EXPECT_FALSE(test, teal_rim_defer_connect(true, &sock,
                              (struct sockaddr *)&addr, sizeof(addr)));
    sk->sk_family = AF_UNIX;
    strscpy(addr.sun_path, "/tmp/ordinary.sock", sizeof(addr.sun_path));
    KUNIT_EXPECT_FALSE(test, teal_rim_defer_connect(true, &sock,
                              (struct sockaddr *)&addr, sizeof(addr)));
    memset(addr.sun_path, 0, sizeof(addr.sun_path));
    addr.sun_path[1] = 'a';
    KUNIT_EXPECT_FALSE(test, teal_rim_defer_connect(true, &sock,
                              (struct sockaddr *)&addr, sizeof(addr)));

    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, true, false, false,
                                          TEAL_RIM_ADMIN, false),
                    TEAL_RIM_ROUTE_DEDICATED);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, true, false, true,
                                          TEAL_RIM_ADMIN, false),
                    TEAL_RIM_ROUTE_DENY);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, false, false, false,
                                          TEAL_RIM_ADMIN, false),
                    TEAL_RIM_ROUTE_DENY);
    runtime.ready = false;
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, true, false, false,
                                          TEAL_RIM_ADMIN, false),
                    TEAL_RIM_ROUTE_DENY);
    runtime.enforce = false;
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, false, false, false,
                                          TEAL_RIM_ADMIN, false),
                    TEAL_RIM_ROUTE_AUDIT);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, false, false, true,
                                          TEAL_RIM_ADMIN, false),
                    TEAL_RIM_ROUTE_BYPASS);
    runtime.transitioning = true;
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, true, false, false,
                                          TEAL_RIM_ADMIN, false),
                    TEAL_RIM_ROUTE_DENY);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, true, true, false,
                                          TEAL_RIM_ADMIN, false),
                    TEAL_RIM_ROUTE_BYPASS);

    /* No live request: an ordinary invocation cannot enter the scoped
     * lane even with activation selected. A second begin is rejected.
     */
    KUNIT_EXPECT_EQ(test, teal_rim_scope_begin_impl(&scope, &sock,
                       (struct sockaddr *)&addr, sizeof(addr), true), 0);
    KUNIT_EXPECT_TRUE(test, scope.begun);
    KUNIT_EXPECT_EQ(test, teal_rim_scope_begin_impl(&scope, &sock,
                       (struct sockaddr *)&addr, sizeof(addr), true), -EACCES);
    teal_rim_scope_end(&scope);
}

static void teal_c6a3c3b_owner_notify_kunit(struct kunit *test)
{
    const struct teal_rim_runtime ready = {
        .generation = 7, .epoch = 9, .enforce = true, .ready = true,
        .current_owner = true,
    };
    struct teal_rim_runtime admitted, runtime;
    struct teal_rim_connect_scope scope = { };
    struct teal_rim_proof proof, candidate;
    struct teal_rim_peer peer;
    struct inode *inode, *replacement;
    struct super_block *sb;
    struct sock *client;
    struct teal_rim_request_stamp reply = { 101, 7, 9 };
    int i;

    inode = kunit_kzalloc(test, sizeof(*inode), GFP_KERNEL);
    replacement = kunit_kzalloc(test, sizeof(*replacement), GFP_KERNEL);
    sb = kunit_kzalloc(test, sizeof(*sb), GFP_KERNEL);
    client = kunit_kzalloc(test, sizeof(*client), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, inode);
    KUNIT_ASSERT_NOT_NULL(test, replacement);
    KUNIT_ASSERT_NOT_NULL(test, sb);
    KUNIT_ASSERT_NOT_NULL(test, client);
    inode->i_sb = replacement->i_sb = sb;
    inode->i_ino = replacement->i_ino = 100;
    inode->i_mode = replacement->i_mode = S_IFSOCK;

    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&ready, true, false, true,
                        TEAL_RIM_NOTIFY, false), TEAL_RIM_ROUTE_OWNER_NOTIFY);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&ready, true, false, false,
                        TEAL_RIM_ADMIN, false), TEAL_RIM_ROUTE_DENY);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&ready, true, false, true,
                        TEAL_RIM_PAM, false), TEAL_RIM_ROUTE_DENY);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&ready, true, false, true,
                        TEAL_RIM_NOTIFY, true), TEAL_RIM_ROUTE_DENY);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&ready, false, false, true,
                        TEAL_RIM_NOTIFY, false), TEAL_RIM_ROUTE_DENY);
    runtime = ready;
    runtime.current_owner = false;
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, true, false, false,
                        TEAL_RIM_NOTIFY, false), TEAL_RIM_ROUTE_DEDICATED);
    KUNIT_EXPECT_EQ(test, teal_rim_select_route(&runtime, true, false, true,
                        TEAL_RIM_NOTIFY, false), TEAL_RIM_ROUTE_DENY);

    candidate = (struct teal_rim_proof) {
        .state = TEAL_RIM_PROOF_IDENTIFIED, .scope = &scope,
        .role = TEAL_RIM_NOTIFY, .task = current, .cred = current_cred(),
        .client = client, .inode = inode,
        .stamp = { .epoch = 9, .generation = 7 },
    };
    /* Reject false ownership, registration/mode races and wrong roles
     * before granting a local proof; every failed arm spends it.
     */
    for (i = 0; i < 12; i++) {
        proof = candidate;
        admitted = runtime = ready;
        switch (i) {
        case 1: admitted.current_owner = false; break;
        case 2: runtime.current_owner = false; break;
        case 3: admitted.generation++; break;
        case 4: runtime.generation++; break;
        case 5: admitted.epoch++; break;
        case 6: runtime.epoch++; break;
        case 7: runtime.ready = false; break;
        case 8: runtime.transitioning = true; break;
        case 9: proof.role = TEAL_RIM_ADMIN; break;
        case 10: proof.stamp.request_id = 101; break;
        case 11: proof.state = TEAL_RIM_PROOF_PREPARED; break;
        }
        KUNIT_EXPECT_EQ(test, teal_rim_proof_arm_owner(&proof, &scope,
                                &admitted, &runtime), i == 0);
        KUNIT_EXPECT_EQ(test, proof.state, i == 0 ?
                    TEAL_RIM_PROOF_OWNER_ARMED : TEAL_RIM_PROOF_SPENT);
        KUNIT_EXPECT_FALSE(test, teal_rim_proof_arm_owner(&proof, &scope,
                                    &ready, &ready));
        KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
    }

    /* The ordinary proof machinery cannot rebind or arm a local owner
     * grant, and an unbound candidate is never accepted by the final gate.
     */
    proof = candidate;
    KUNIT_ASSERT_TRUE(test, teal_rim_proof_arm_owner(&proof, &scope,
                                                   &ready, &ready));
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_bind(&proof, &scope, &reply, &ready));
    proof = candidate;
    KUNIT_ASSERT_TRUE(test, teal_rim_proof_arm_owner(&proof, &scope,
                                                   &ready, &ready));
    KUNIT_EXPECT_FALSE(test, teal_rim_proof_arm(&proof, &scope, &reply,
                                               &ready, true));

    for (i = 0; i < 12; i++) {
        runtime = ready;
        proof = candidate;
        scope = (struct teal_rim_connect_scope) {
            .begun = true, .requested_role = TEAL_RIM_NOTIFY, .proof = &proof,
        };
        peer = (struct teal_rim_peer) { TEAL_RIM_NOTIFY, inode };
        KUNIT_ASSERT_TRUE(test, teal_rim_proof_arm_owner(&proof, &scope,
                                                       &ready, &ready));
        switch (i) {
        case 1: runtime.current_owner = false; break;
        case 2: runtime.generation++; break;
        case 3: runtime.epoch++; break;
        case 4: runtime.ready = false; break;
        case 5: runtime.transitioning = true; break;
        case 6: peer.inode = replacement; break;
        case 7: peer.role = TEAL_RIM_PAM; break;
        case 8: proof.stamp.request_id = 101; break;
        case 9: proof.state = TEAL_RIM_PROOF_IDENTIFIED; break;
        case 10: client->sk_kern_sock = true; break;
        case 11: scope.capture_status = -ESTALE; break;
        }
        KUNIT_EXPECT_EQ(test, teal_rim_commit_peer(&scope, current, client,
                            current_cred(), peer, &runtime, true, false) ==
                            TEAL_RIM_COMMIT_ALLOW, i == 0);
        KUNIT_EXPECT_EQ(test, proof.state, TEAL_RIM_PROOF_SPENT);
        KUNIT_EXPECT_NE(test, teal_rim_commit_peer(&scope, current, client,
                            current_cred(), peer, &ready, true, false),
                            TEAL_RIM_COMMIT_ALLOW);
        client->sk_kern_sock = false;
    }
}

static void teal_c6a3c3c2a_final_snapshot_kunit(struct kunit *test)
{
    struct teal_rim_connect_scope scope = { };
    const struct teal_rim_runtime admitted = {
        .generation = 7, .epoch = 9, .enforce = true, .ready = true,
    };
    struct teal_rim_runtime terminal = admitted;
    const struct teal_rim_request_stamp stamp = { 101, 7, 9 };
    const struct teal_rim_request_stamp other_stamp = { 102, 8, 10 };
    struct teal_rim_peer peer = { .role = TEAL_RIM_ADMIN };
    struct inode *inode;
    struct super_block *sb;
    u64 time;
    int i;
    static const struct {
        enum teal_rim_commit_result result;
        enum teal_rim_final_reason reason;
    } denies[] = {
        { TEAL_RIM_COMMIT_DENY_UNKNOWN, TEAL_RIM_FINAL_UNKNOWN_PEER },
        { TEAL_RIM_COMMIT_DENY_RUNTIME, TEAL_RIM_FINAL_RUNTIME_INVALID },
        { TEAL_RIM_COMMIT_DENY_ROLE, TEAL_RIM_FINAL_ROLE_MISMATCH },
        { TEAL_RIM_COMMIT_DENY_PROOF, TEAL_RIM_FINAL_PROOF_INVALID },
        { TEAL_RIM_COMMIT_DENY_IDENTITY, TEAL_RIM_FINAL_IDENTITY_MISMATCH },
    };

    inode = kunit_kzalloc(test, sizeof(*inode), GFP_KERNEL);
    sb = kunit_kzalloc(test, sizeof(*sb), GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, inode);
    KUNIT_ASSERT_NOT_NULL(test, sb);
    sb->s_dev = 23;
    inode->i_sb = sb;
    inode->i_ino = 100;
    peer.inode = inode;

    /* Inactive, pre-begin and ordinary scopes do not yield records. */
    KUNIT_EXPECT_FALSE(test, teal_rim_final_select(&scope, &admitted,
                            10, false, true, TEAL_RIM_ROUTE_DEDICATED));
    teal_rim_scope_end(&scope);
    KUNIT_EXPECT_FALSE(test, scope.audit.selected);
    KUNIT_EXPECT_FALSE(test, scope.audit.sealed);

    scope = (struct teal_rim_connect_scope) { .begun = true };
    peer.role = TEAL_RIM_UNKNOWN;
    teal_rim_final_commit(&scope, peer, &admitted, 10, true,
                          TEAL_RIM_COMMIT_BYPASS);
    KUNIT_EXPECT_FALSE(test, scope.audit.selected);
    terminal.enforce = false;
    teal_rim_final_commit(&scope, peer, &terminal, 10, false,
                          TEAL_RIM_COMMIT_BYPASS);
    KUNIT_EXPECT_FALSE(test, scope.audit.selected);
    teal_rim_final_commit(&scope, peer, &admitted, 10, false,
                          TEAL_RIM_COMMIT_DENY_UNKNOWN);
    KUNIT_EXPECT_TRUE(test, scope.audit.selected);
    KUNIT_EXPECT_FALSE(test, scope.audit.admission_observed);
    KUNIT_EXPECT_EQ(test, scope.audit.reason, TEAL_RIM_FINAL_UNKNOWN_PEER);
    KUNIT_EXPECT_EQ(test, scope.audit.request_id, (u64)0);
    teal_rim_scope_end(&scope);

    /* A successful bind is immutable and survives a failed final gate,
     * runtime changes and repeated completion/cleanup. */
    scope = (struct teal_rim_connect_scope) {
        .begun = true, .requested_role = TEAL_RIM_ADMIN,
    };
    KUNIT_ASSERT_TRUE(test, teal_rim_final_select(&scope, &admitted,
                            10, false, true, TEAL_RIM_ROUTE_DEDICATED));
    teal_rim_final_bound(&scope, &stamp, TEAL_RIM_ADMIN);
    teal_rim_final_bound(&scope, &other_stamp, TEAL_RIM_PAM);
    terminal = admitted;
    terminal.generation++;
    terminal.epoch++;
    peer.role = TEAL_RIM_ADMIN;
    scope.audit.candidate = teal_rim_final_inode(inode);
    scope.audit.origin = TEAL_RIM_FINAL_EXPLICIT;
    teal_rim_final_commit(&scope, peer, &terminal, 11, false,
                          TEAL_RIM_COMMIT_DENY_RUNTIME);
    KUNIT_EXPECT_EQ(test, scope.audit.request_id, stamp.request_id);
    KUNIT_EXPECT_EQ(test, scope.audit.request_generation, stamp.generation);
    KUNIT_EXPECT_EQ(test, scope.audit.request_epoch, stamp.epoch);
    KUNIT_EXPECT_EQ(test, scope.audit.request_role, (int)TEAL_RIM_ADMIN);
    KUNIT_EXPECT_EQ(test, scope.audit.selection.rx_portid, (u32)10);
    KUNIT_EXPECT_EQ(test, scope.audit.selection.generation, admitted.generation);
    KUNIT_EXPECT_EQ(test, scope.audit.terminal.generation, terminal.generation);
    KUNIT_EXPECT_EQ(test, scope.audit.terminal.epoch, terminal.epoch);
    KUNIT_EXPECT_EQ(test, scope.audit.terminal.rx_portid, (u32)11);
    KUNIT_EXPECT_EQ(test, scope.audit.candidate.ino, (u64)100);
    KUNIT_EXPECT_TRUE(test, scope.audit.peer_observed);
    KUNIT_EXPECT_TRUE(test, scope.audit.peer.observed);
    KUNIT_EXPECT_EQ(test, scope.audit.peer.dev, (u32)23);
    KUNIT_EXPECT_EQ(test, scope.audit.stage_errno, -EACCES);
    time = scope.audit.event_time_ns;
    teal_rim_final_commit(&scope, peer, &admitted, 10, false,
                          TEAL_RIM_COMMIT_ALLOW);
    teal_rim_scope_end(&scope);
    teal_rim_scope_end(&scope);
    KUNIT_EXPECT_TRUE(test, scope.audit.sealed);
    KUNIT_EXPECT_EQ(test, scope.audit.outcome, TEAL_RIM_FINAL_DENY);
    KUNIT_EXPECT_EQ(test, scope.audit.event_time_ns, time);

    /* Before-commit errors and NOT_REACHED have no peer observation. */
    scope = (struct teal_rim_connect_scope) {
        .begun = true, .requested_role = TEAL_RIM_ADMIN,
    };
    KUNIT_ASSERT_TRUE(test, teal_rim_final_select(&scope, &admitted,
                            10, false, true, TEAL_RIM_ROUTE_DEDICATED));
    teal_rim_final_bound(&scope, &stamp, TEAL_RIM_ADMIN);
    KUNIT_ASSERT_TRUE(test, teal_rim_final_record(&scope, &admitted, 10,
                   false, TEAL_RIM_FINAL_ADMISSION, TEAL_RIM_FINAL_DENY,
                   TEAL_RIM_FINAL_REQUEST_PUBLICATION_FAILED, -ENOBUFS));
    teal_rim_scope_end(&scope);
    KUNIT_EXPECT_FALSE(test, scope.audit.peer_observed);
    KUNIT_EXPECT_EQ(test, scope.audit.request_id, stamp.request_id);
    KUNIT_EXPECT_EQ(test, scope.audit.stage_errno, -ENOBUFS);

    scope = (struct teal_rim_connect_scope) {
        .begun = true, .requested_role = TEAL_RIM_ADMIN,
    };
    KUNIT_ASSERT_TRUE(test, teal_rim_final_select(&scope, &admitted,
                            10, false, true, TEAL_RIM_ROUTE_DEDICATED));
    teal_rim_scope_end(&scope);
    KUNIT_EXPECT_TRUE(test, scope.audit.sealed);
    KUNIT_EXPECT_EQ(test, scope.audit.stage, TEAL_RIM_FINAL_END);
    KUNIT_EXPECT_EQ(test, scope.audit.outcome, TEAL_RIM_FINAL_NOT_REACHED);
    KUNIT_EXPECT_FALSE(test, scope.audit.peer_observed);

    for (i = 0; i < ARRAY_SIZE(denies); i++) {
        scope = (struct teal_rim_connect_scope) { .begun = true };
        teal_rim_final_commit(&scope, peer, &admitted, 10, false,
                               denies[i].result);
        KUNIT_EXPECT_EQ(test, scope.audit.outcome, TEAL_RIM_FINAL_DENY);
        KUNIT_EXPECT_EQ(test, scope.audit.reason, denies[i].reason);
        teal_rim_scope_end(&scope);
    }

    /* Owner and dedicated origins remain distinct. Owner has no stamp. */
    for (i = 0; i < 4; i++) {
        scope = (struct teal_rim_connect_scope) {
            .begun = true, .requested_role = TEAL_RIM_NOTIFY,
        };
        KUNIT_ASSERT_TRUE(test, teal_rim_final_select(&scope, &admitted,
                             10, false, true, TEAL_RIM_ROUTE_OWNER_NOTIFY));
        scope.audit.origin = TEAL_RIM_FINAL_OWNER;
        terminal = admitted;
        if (i == 2)
            terminal.enforce = false;
        if (i == 1) {
            teal_rim_final_bound(&scope, &stamp, TEAL_RIM_NOTIFY);
            scope.audit.origin = TEAL_RIM_FINAL_EXPLICIT;
        }
        peer.role = TEAL_RIM_NOTIFY;
        teal_rim_final_commit(&scope, peer, &terminal, 10, i == 3,
                      i < 2 ? TEAL_RIM_COMMIT_ALLOW : TEAL_RIM_COMMIT_BYPASS);
        KUNIT_EXPECT_EQ(test, scope.audit.outcome,
                  i < 2 ? TEAL_RIM_FINAL_ALLOW :
                  i == 2 ? TEAL_RIM_FINAL_BYPASS_AUDIT :
                           TEAL_RIM_FINAL_BYPASS_DISABLED);
        KUNIT_EXPECT_EQ(test, scope.audit.reason,
                  i == 0 ? TEAL_RIM_FINAL_OWNER_CONSUMED :
                  i == 1 ? TEAL_RIM_FINAL_EXPLICIT_CONSUMED :
                           TEAL_RIM_FINAL_UNSPECIFIED);
        KUNIT_EXPECT_EQ(test, scope.audit.request_id,
                         i == 1 ? stamp.request_id : (u64)0);
        teal_rim_scope_end(&scope);
    }
}

static void teal_c6a3c3c2b_event_id_kunit(struct kunit *test)
{
    atomic64_t sequence = ATOMIC64_INIT(0);
    struct teal_info_stats stats[TEAL_INFO_EVT_COUNT] = {};
    struct teal_rim_final_snapshot a = {};
    int i;

    teal_rim_final_account_selection(&a, stats, &sequence);
    KUNIT_EXPECT_EQ(test, a.event_id, (u64)1);
    teal_rim_final_account_selection(&a, stats, &sequence);
    KUNIT_EXPECT_EQ(test, a.event_id, (u64)2);
    atomic64_set(&sequence, -2);
    teal_rim_final_account_selection(&a, stats, &sequence);
    KUNIT_EXPECT_EQ(test, a.event_id, (u64)U64_MAX);
    teal_rim_final_account_selection(&a, stats, &sequence);
    KUNIT_EXPECT_EQ(test, a.event_id, (u64)0);
    KUNIT_EXPECT_EQ(test, teal_rim_final_allocate_id(&sequence), (u64)0);
    KUNIT_EXPECT_EQ(test, atomic64_read(
                    &stats[TEAL_INFO_RIM_FINAL].value[TEAL_INFO_ELIGIBLE]),
                    (s64)4);
    for (i = 0; i < TEAL_INFO_V1_EVT_COUNT; i++)
        KUNIT_EXPECT_EQ(test, atomic64_read(
                    &stats[i].value[TEAL_INFO_ELIGIBLE]), (s64)0);
}

static void teal_c6a3c3c2b_wire_kunit(struct kunit *test)
{
    struct teal_rim_final_snapshot a = {
        .selected = true, .sealed = true, .event_id = 1ULL << 40,
        .event_time_ns = 123, .stage = TEAL_RIM_FINAL_COMMIT,
        .outcome = TEAL_RIM_FINAL_ALLOW,
        .reason = TEAL_RIM_FINAL_EXPLICIT_CONSUMED,
        .origin = TEAL_RIM_FINAL_EXPLICIT,
        .requested_role = TEAL_RIM_ADMIN, .peer_role = TEAL_RIM_ADMIN,
        .admission_observed = true, .peer_observed = true,
        .route = TEAL_RIM_ROUTE_DEDICATED,
        .selection = { .epoch = 3, .generation = 7, .rx_portid = 42,
                       .enforce = true, .ready = true },
        .terminal = { .epoch = 3, .generation = 7, .rx_portid = 42,
                      .enforce = true, .ready = true },
        .candidate = { .observed = true, .ino = 42, .dev = 23 },
        .peer = { .observed = true, .ino = 42, .dev = 23 },
        .request_id = 77, .request_epoch = 3, .request_generation = 7,
        .request_role = TEAL_RIM_ADMIN,
        .pid = 8, .tgid = 6, .uid = 1000, .euid = 1001,
    };
    struct sk_buff *skb;
    struct nlattr *attr;

    KUNIT_EXPECT_TRUE(test, teal_rim_final_receiver_matches(&a, 7, 42));
    KUNIT_EXPECT_FALSE(test, teal_rim_final_receiver_matches(&a, 8, 42));
    KUNIT_EXPECT_FALSE(test, teal_rim_final_receiver_matches(&a, 7, 43));
    KUNIT_EXPECT_FALSE(test, teal_rim_final_receiver_matches(&a, 7, 0));
    a.terminal.generation++;
    KUNIT_EXPECT_FALSE(test, teal_rim_final_receiver_matches(&a, 7, 42));
    a.terminal.generation--;

    skb = alloc_skb(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, skb);
    KUNIT_EXPECT_EQ(test, teal_rim_final_encode(skb, &a), 0);
#define RIM_ATTR(id) nla_find((const struct nlattr *)skb->data, skb->len, id)
    attr = RIM_ATTR(TEAL_ATTR_RIM_FINAL_EVENT_ID);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr) {
        KUNIT_EXPECT_EQ(test, nla_len(attr), (int)sizeof(u64));
        KUNIT_EXPECT_EQ(test, nla_get_u64(attr), a.event_id);
    }
    attr = RIM_ATTR(TEAL_ATTR_INFO_EVT);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr)
        KUNIT_EXPECT_EQ(test, nla_get_u8(attr), (u8)TEAL_INFO_RIM_FINAL);
    attr = RIM_ATTR(TEAL_ATTR_RIM_FINAL_VERSION);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr)
        KUNIT_EXPECT_EQ(test, nla_get_u16(attr), (u16)TEAL_RIM_FINAL_VERSION);
    KUNIT_EXPECT_NOT_NULL(test, RIM_ATTR(TEAL_ATTR_TRANS_ID));
    KUNIT_EXPECT_NOT_NULL(test, RIM_ATTR(TEAL_ATTR_REQ_EPOCH));
    KUNIT_EXPECT_NOT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_GENERATION));
    KUNIT_EXPECT_NOT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_ROLE));
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_TICKET_ID));
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_FINAL_CAPTURE_ERRNO));
    skb_trim(skb, 0);

    /* NOT_REACHED owner scope: no request, peer, or stage errno. */
    a.request_id = 0;
    a.request_epoch = 0;
    a.request_generation = 0;
    a.request_role = TEAL_RIM_NONE;
    a.origin = TEAL_RIM_FINAL_OWNER;
    a.requested_role = TEAL_RIM_NOTIFY;
    a.route = TEAL_RIM_ROUTE_OWNER_NOTIFY;
    a.stage = TEAL_RIM_FINAL_END;
    a.outcome = TEAL_RIM_FINAL_NOT_REACHED;
    a.reason = TEAL_RIM_FINAL_UNSPECIFIED;
    a.peer_observed = false;
    a.peer.observed = false;
    KUNIT_EXPECT_EQ(test, teal_rim_final_encode(skb, &a), 0);
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_TRANS_ID));
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_REQ_EPOCH));
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_GENERATION));
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_ROLE));
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_FINAL_PEER_ROLE));
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_FINAL_PEER_INO));
    KUNIT_EXPECT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_FINAL_STAGE_ERRNO));
    KUNIT_EXPECT_NOT_NULL(test, RIM_ATTR(TEAL_ATTR_RIM_FINAL_CANDIDATE_INO));
    skb_trim(skb, 0);
    a.request_id = 1; /* partial stamp must not be emitted */
    KUNIT_EXPECT_EQ(test, teal_rim_final_encode(skb, &a), -EINVAL);
    KUNIT_EXPECT_EQ(test, skb->len, (unsigned int)0);
    a.request_id = 0;
    skb_put(skb, skb_tailroom(skb));
    KUNIT_EXPECT_EQ(test, teal_rim_final_encode(skb, &a), -EMSGSIZE);
    kfree_skb(skb);
#undef RIM_ATTR
}

static void teal_c6a3c3c3e1b1_register_identity_kunit(struct kunit *test)
{
    u64 generation = 0;

    KUNIT_EXPECT_EQ(test, teal_register_next_generation(0, &generation), 0);
    KUNIT_EXPECT_EQ(test, generation, (u64)1);
    KUNIT_EXPECT_EQ(test, teal_register_next_generation(1, &generation), 0);
    KUNIT_EXPECT_EQ(test, generation, (u64)2);
    KUNIT_EXPECT_EQ(test, teal_register_next_generation(U64_MAX - 1,
                                                        &generation), 0);
    KUNIT_EXPECT_EQ(test, generation, (u64)U64_MAX);
    KUNIT_EXPECT_EQ(test, teal_register_next_generation(U64_MAX,
                                             &generation), -EOVERFLOW);
    KUNIT_EXPECT_EQ(test, generation, (u64)U64_MAX);
}

static void teal_c6a3c3c3e1b1_register_wire_kunit(struct kunit *test)
{
    const u64 generation = (1ULL << 40) + 13;
    struct sk_buff *skb;
    struct nlattr *attr;

    KUNIT_EXPECT_EQ(test, (int)TEAL_ATTR_REGISTER_GENERATION, 122);
    KUNIT_EXPECT_EQ(test, (int)TEAL_ATTR_REGISTER_RX_PORTID, 123);
    KUNIT_EXPECT_EQ(test, (int)TEAL_ATTR_MAX, 90);

    skb = alloc_skb(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    KUNIT_ASSERT_NOT_NULL(test, skb);
    KUNIT_EXPECT_EQ(test, teal_register_put_reply(skb, 17, 1, 0, 42),
                    -EINVAL);
    KUNIT_EXPECT_EQ(test, teal_register_put_reply(skb, 17, 1, generation, 0),
                    -EINVAL);
    KUNIT_EXPECT_EQ(test, teal_register_put_reply(skb, 0, 1, generation, 42),
                    -EINVAL);
    KUNIT_EXPECT_EQ(test, skb->len, (unsigned int)0);
    KUNIT_EXPECT_EQ(test, teal_register_put_reply(skb, 17, 1, generation, 42),
                    0);
#define REGISTER_ATTR(id) nla_find((const struct nlattr *)skb->data, skb->len, id)
    attr = REGISTER_ATTR(TEAL_ATTR_REGISTER_GENERATION);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr) {
        KUNIT_EXPECT_EQ(test, nla_len(attr), (int)sizeof(u64));
        KUNIT_EXPECT_EQ(test, nla_get_u64(attr), generation);
    }
    attr = REGISTER_ATTR(TEAL_ATTR_REGISTER_RX_PORTID);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr) {
        KUNIT_EXPECT_EQ(test, nla_len(attr), (int)sizeof(u32));
        KUNIT_EXPECT_EQ(test, nla_get_u32(attr), (u32)42);
    }
    attr = REGISTER_ATTR(TEAL_ATTR_EPOCH);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr)
        KUNIT_EXPECT_EQ(test, nla_get_u32(attr), (u32)17);
    attr = REGISTER_ATTR(TEAL_ATTR_READY_VERSION);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr)
        KUNIT_EXPECT_EQ(test, nla_get_u16(attr), (u16)8);
    attr = REGISTER_ATTR(TEAL_ATTR_RUNTIME_MODE);
    KUNIT_EXPECT_NOT_NULL(test, attr);
    if (attr)
        KUNIT_EXPECT_EQ(test, nla_get_u32(attr), (u32)1);
    KUNIT_EXPECT_NOT_NULL(test, REGISTER_ATTR(TEAL_ATTR_GUARD_FORMAT_VERSION));
    KUNIT_EXPECT_NOT_NULL(test, REGISTER_ATTR(TEAL_ATTR_GUARD_COMMIT_VERSION));
    KUNIT_EXPECT_NULL(test, REGISTER_ATTR(TEAL_ATTR_RIM_GENERATION));
    skb_trim(skb, 0);
    skb_put(skb, skb_tailroom(skb));
    KUNIT_EXPECT_EQ(test, teal_register_put_reply(skb, 17, 1, generation, 42),
                    -EMSGSIZE);
    kfree_skb(skb);
#undef REGISTER_ATTR
}

static struct kunit_case teal_approve_epoch_cases[] = {
    KUNIT_CASE(teal_c6a3c3c3e1b1_register_identity_kunit),
    KUNIT_CASE(teal_c6a3c3c3e1b1_register_wire_kunit),
    KUNIT_CASE(teal_c6a3c3c2b_event_id_kunit),
    KUNIT_CASE(teal_c6a3c3c2b_wire_kunit),
    KUNIT_CASE(teal_c6a3c3c2a_final_snapshot_kunit),
    KUNIT_CASE(teal_c6a3c3b_owner_notify_kunit),
    KUNIT_CASE(teal_c6a3c3a_rim_routes_kunit),
    KUNIT_CASE(teal_c6a3c2c_rim_commit_kunit),
    KUNIT_CASE(teal_c6a3c2b_rim_request_kunit),
    KUNIT_CASE(teal_c6a3c2a_candidate_kunit),
    KUNIT_CASE(teal_c6a3c1_scope_kunit),
    KUNIT_CASE(teal_c6a3b1_rim_reply_kunit),
    KUNIT_CASE(teal_c6a3a2_proof_kunit),
    KUNIT_CASE(teal_c6a3a_role_kunit),
    KUNIT_CASE(teal_c6a3a_peer_kunit),
    KUNIT_CASE(teal_info_accounting_kunit),
    KUNIT_CASE(teal_info_wire_kunit),
    KUNIT_CASE(teal_c6a3c3c2c_status_kunit),
    KUNIT_CASE(teal_c5b5c_abstract_scope_kunit),
    KUNIT_CASE(teal_c4b_ticket_info_snapshot_kunit),
    KUNIT_CASE(teal_approve_epoch_status_kunit),
    KUNIT_CASE(teal_c3f_req_ready_epoch_kunit),
    KUNIT_CASE(teal_c3b1_req_admission_kunit),
    KUNIT_CASE(teal_c3b2_mode_switch_status_kunit),
    KUNIT_CASE(teal_c3b3a_ticket_commit_use_kunit),
    KUNIT_CASE(teal_c3b3b_transition_gate_kunit),
    KUNIT_CASE(teal_c3c_baked_flags_kunit),
    KUNIT_CASE(teal_c3c_baked_merge_kunit),
    KUNIT_CASE(teal_c3c_baked_lifecycle_kunit),
    {}
};
static struct kunit_suite teal_approve_epoch_suite = {
    .name = "teal-approve-epoch",
    .test_cases = teal_approve_epoch_cases,
};
kunit_test_suite(teal_approve_epoch_suite);

static void teal_guard_path_validation_kunit(struct kunit *test)
{
    KUNIT_EXPECT_TRUE(test, teal_guard_valid_path("/etc/hostname", 13));
    KUNIT_EXPECT_TRUE(test, teal_guard_valid_path("/", 1));
    KUNIT_EXPECT_TRUE(test, teal_guard_valid_path("/backup/", 8));
    KUNIT_EXPECT_FALSE(test, teal_guard_valid_path("etc/passwd", 10));
    KUNIT_EXPECT_FALSE(test, teal_guard_valid_path("/a//b", 5));
    KUNIT_EXPECT_FALSE(test, teal_guard_valid_path("/a/../b", 7));
    KUNIT_EXPECT_FALSE(test, teal_guard_valid_path("/a/./b", 6));
}
static void teal_guard_staging_limits_kunit(struct kunit *test)
{
    KUNIT_EXPECT_TRUE(test, teal_guard_begin_limits_valid(0, 0));
    KUNIT_EXPECT_TRUE(test, teal_guard_begin_limits_valid(1, 9));
    KUNIT_EXPECT_FALSE(test, teal_guard_begin_limits_valid(0, 1));
    KUNIT_EXPECT_FALSE(test, teal_guard_begin_limits_valid(1, 8));
    KUNIT_EXPECT_FALSE(test, teal_guard_begin_limits_valid(1025, 1025 * 9));
    KUNIT_EXPECT_FALSE(test, teal_guard_begin_limits_valid(1, 1024 * 1024));
}
static void teal_guard_duplicate_and_budget_kunit(struct kunit *test)
{
    unsigned long bits = 0;
    struct teal_guard_staging stage = {
        .expected_count = 2, .received_count = 1,
        .total_bytes = 30, .received_bytes = 15,
        .received_bitmap = &bits,
    };

    set_bit(0, &bits);
    KUNIT_EXPECT_EQ(test, teal_guard_check_slot(&stage, 0, 9), -EEXIST);
    KUNIT_EXPECT_EQ(test, teal_guard_check_slot(&stage, 2, 9), -ERANGE);
    KUNIT_EXPECT_EQ(test, teal_guard_check_slot(&stage, 1, 16), -E2BIG);
    KUNIT_EXPECT_EQ(test, teal_guard_check_slot(&stage, 1, 15), 0);
}
static void teal_guard_timeout_classification_kunit(struct kunit *test)
{
    struct teal_mpa_guard_entry entries[] = {
        {
            .op_mask = TEAL_EVENT_READ, .object_type = TEAL_GUARD_PATH,
            .match_type = TEAL_GUARD_EXACT, .target_mask = TEAL_GUARD_SOURCE,
            .path_len = 13, .path = "/etc/hostname",
        },
        {
            .op_mask = TEAL_EVENT_RENAME, .object_type = TEAL_GUARD_PATH,
            .match_type = TEAL_GUARD_PREFIX,
            .target_mask = TEAL_GUARD_SOURCE | TEAL_GUARD_DESTINATION,
            .path_len = 7, .path = "/backup",
        },
    };
    struct teal_mpa_guard_snapshot snapshot = {
        .state = TEAL_GUARD_READY,
        .entry_count = ARRAY_SIZE(entries), .entries = entries,
    };

    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "READ", "/etc/hostname", "-", 0),
                    (int)TEAL_GUARD_PROTECTED);
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "READ", "/etc/hosts", "-", 0),
                    (int)TEAL_GUARD_UNPROTECTED);
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "READ", "/etc/hosts", "-", TEAL_REQ_F_TRUNC),
                    (int)TEAL_GUARD_UNKNOWN);
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "READ", "unknown", "-", 0),
                    (int)TEAL_GUARD_UNKNOWN);
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "RENAME", "/tmp/foo", "/backup/foo", 0),
                    (int)TEAL_GUARD_PROTECTED);
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "RENAME", "/tmp/foo", "/backup2/foo", 0),
                    (int)TEAL_GUARD_UNPROTECTED);
    entries[1].path_len = 8;
    entries[1].path = "/backup/";
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "RENAME", "/tmp/foo", "/backup", 0),
                    (int)TEAL_GUARD_PROTECTED);
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "UNKNOWN", "/tmp/foo", "-", 0),
                    (int)TEAL_GUARD_UNKNOWN);
    snapshot.entry_count = 0; /* 0 READY is not NULL/uninitialized. */
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "READ", "/etc/hostname", "-", 0),
                    (int)TEAL_GUARD_UNPROTECTED);
    snapshot.state = TEAL_GUARD_UNINITIALIZED;
    KUNIT_EXPECT_EQ(test, (int)teal_guard_classify_snapshot(&snapshot,
                    "READ", "/etc/hostname", "-", 0),
                    (int)TEAL_GUARD_UNKNOWN);
}

static void teal_guard_digest_kunit(struct kunit *test)
{
    static const u8 expected[32] = {
        0x43, 0xae, 0x21, 0xfe, 0xd6, 0xff, 0x55, 0xfb,
        0x77, 0xae, 0xdc, 0xb3, 0xb4, 0x47, 0x0d, 0x9d,
        0xe9, 0x25, 0xf0, 0x8f, 0x31, 0x52, 0x05, 0x0e,
        0xac, 0xd2, 0x6a, 0xdf, 0x53, 0xc3, 0x37, 0x97
    };
    static const u8 empty_digest[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    struct teal_mpa_guard_entry entry = {
        .op_mask = 1, .object_type = TEAL_GUARD_PATH,
        .match_type = TEAL_GUARD_EXACT, .target_mask = TEAL_GUARD_SOURCE,
        .path_len = 13, .path = "/etc/hostname",
    };
    u8 calculated[32];
    int rc;

    rc = teal_guard_digest_entries(&entry, 1, calculated);
    KUNIT_ASSERT_EQ(test, rc, 0);
    KUNIT_EXPECT_EQ(test, memcmp(expected, calculated, 32), 0);
    rc = teal_guard_digest_entries(NULL, 0, calculated);
    KUNIT_ASSERT_EQ(test, rc, 0);
    KUNIT_EXPECT_EQ(test, memcmp(empty_digest, calculated, 32), 0);
    entry.op_mask = 2;
    rc = teal_guard_digest_entries(&entry, 1, calculated);
    KUNIT_ASSERT_EQ(test, rc, 0);
    KUNIT_EXPECT_NE(test, memcmp(expected, calculated, 32), 0);
}

static struct kunit_case teal_guard_staging_cases[] = {
    KUNIT_CASE(teal_guard_path_validation_kunit),
    KUNIT_CASE(teal_guard_staging_limits_kunit),
    KUNIT_CASE(teal_guard_duplicate_and_budget_kunit),
    KUNIT_CASE(teal_guard_timeout_classification_kunit),
    KUNIT_CASE(teal_guard_digest_kunit),
    {}
};
static struct kunit_suite teal_guard_staging_suite = {
    .name = "teal-guard-staging",
    .test_cases = teal_guard_staging_cases,
};
kunit_test_suite(teal_guard_staging_suite);
#endif

/* BEGIN and ADD use strictly typed attributes; no stringified numeric fields. */
static int teal_nl_recv_guard_begin(struct sk_buff *skb, struct genl_info *info)
{
    struct teal_guard_staging *s;
    u32 base, next, count, bytes;
    u64 tx_id;
    int rc;

    if (!info || !info->attrs[TEAL_ATTR_GUARD_TX_ID] ||
        !info->attrs[TEAL_ATTR_GUARD_BASE_EPOCH] ||
        !info->attrs[TEAL_ATTR_EPOCH] ||
        !info->attrs[TEAL_ATTR_GUARD_COUNT] ||
        !info->attrs[TEAL_ATTR_GUARD_TOTAL_BYTES] ||
        !info->attrs[TEAL_ATTR_GUARD_SHA256] ||
        !info->attrs[TEAL_ATTR_GUARD_FORMAT_VERSION])
        return -EINVAL;
    if (nla_len(info->attrs[TEAL_ATTR_GUARD_SHA256]) != 32 ||
        nla_get_u16(info->attrs[TEAL_ATTR_GUARD_FORMAT_VERSION]) !=
            TEAL_GUARD_FORMAT_VERSION)
        return -EINVAL;

    tx_id = nla_get_u64(info->attrs[TEAL_ATTR_GUARD_TX_ID]);
    base = nla_get_u32(info->attrs[TEAL_ATTR_GUARD_BASE_EPOCH]);
    next = nla_get_u32(info->attrs[TEAL_ATTR_EPOCH]);
    count = nla_get_u32(info->attrs[TEAL_ATTR_GUARD_COUNT]);
    bytes = nla_get_u32(info->attrs[TEAL_ATTR_GUARD_TOTAL_BYTES]);
    if (!tx_id || !teal_guard_begin_limits_valid(count, bytes))
        return -E2BIG;

    mutex_lock(&teal_daemon_lifecycle_mutex);
    mutex_lock(&teal_ticket_update_mutex);
    rc = teal_nl_check_authorized(info);
    if (rc)
        goto out_ticket;
    mutex_lock(&teal_guard_update_mutex);
    teal_guard_expire_locked();
    if (teal_guard_staging) {
        rc = -EBUSY;
        goto out_guard;
    }
    /* Only a candidate for the next committed epoch can be staged. */
    if (teal_last_epoch == U32_MAX || base != teal_last_epoch ||
        next != base + 1 || next == 0) {
        rc = -ESTALE;
        goto out_guard;
    }
    s = kzalloc(sizeof(*s), GFP_KERNEL);
    if (!s) {
        rc = -ENOMEM;
        goto out_guard;
    }
    if (count) {
        s->entries = kcalloc(count, sizeof(*s->entries), GFP_KERNEL);
        s->received_bitmap = bitmap_zalloc(count, GFP_KERNEL);
        if (!s->entries || !s->received_bitmap) {
            kfree(s->entries);
            bitmap_free(s->received_bitmap);
            kfree(s);
            rc = -ENOMEM;
            goto out_guard;
        }
    }
    s->tx_id = tx_id;
    s->base_epoch = base;
    s->next_epoch = next;
    s->expected_count = count;
    s->total_bytes = bytes;
    s->owner_portid = info->snd_portid;
    s->owner_generation = atomic64_read(&teal_guard_daemon_generation);
    s->expires_jiffies = jiffies + TEAL_GUARD_TTL;
    memcpy(s->expected_sha256,
           nla_data(info->attrs[TEAL_ATTR_GUARD_SHA256]), 32);
    teal_guard_staging = s;
    mod_delayed_work(system_wq, &teal_guard_expiry_work,
                     TEAL_GUARD_TTL);
    rc = 0;
out_guard:
    mutex_unlock(&teal_guard_update_mutex);
out_ticket:
    mutex_unlock(&teal_ticket_update_mutex);
    mutex_unlock(&teal_daemon_lifecycle_mutex);
    return rc;
}

static int teal_nl_recv_guard_add(struct sk_buff *skb, struct genl_info *info)
{
    struct teal_guard_staging *s;
    struct teal_mpa_guard_entry *e;
    struct nlattr *path_attr;
    const char *path = NULL;
    size_t len = 0;
    u32 idx, op, record_bytes;
    u8 object_type, match_type, target_mask;
    int rc;

    if (!info || !info->attrs[TEAL_ATTR_GUARD_TX_ID] ||
        !info->attrs[TEAL_ATTR_GUARD_INDEX] ||
        !info->attrs[TEAL_ATTR_GUARD_OP_MASK] ||
        !info->attrs[TEAL_ATTR_GUARD_OBJECT_TYPE] ||
        !info->attrs[TEAL_ATTR_GUARD_MATCH_TYPE] ||
        !info->attrs[TEAL_ATTR_GUARD_TARGET_MASK])
        return -EINVAL;
    idx = nla_get_u32(info->attrs[TEAL_ATTR_GUARD_INDEX]);
    op = nla_get_u32(info->attrs[TEAL_ATTR_GUARD_OP_MASK]);
    object_type = nla_get_u8(info->attrs[TEAL_ATTR_GUARD_OBJECT_TYPE]);
    match_type = nla_get_u8(info->attrs[TEAL_ATTR_GUARD_MATCH_TYPE]);
    target_mask = nla_get_u8(info->attrs[TEAL_ATTR_GUARD_TARGET_MASK]);
    if (!op || (op & ~TEAL_GUARD_OP_BITS) ||
        /* RENAME must protect both sides; other actions use SOURCE. */
        ((op & TEAL_EVENT_RENAME) ?
         target_mask != (TEAL_GUARD_SOURCE | TEAL_GUARD_DESTINATION) :
         target_mask != TEAL_GUARD_SOURCE))
        return -EINVAL;
    path_attr = info->attrs[TEAL_ATTR_GUARD_PATH];
    if (object_type == TEAL_GUARD_PATH &&
        (match_type == TEAL_GUARD_EXACT || match_type == TEAL_GUARD_PREFIX)) {
        if (!path_attr || nla_len(path_attr) < 2)
            return -EINVAL;
        path = nla_data(path_attr);
        len = nla_len(path_attr) - 1;
        if (len > TEAL_GUARD_MAX_PATH || path[len] != '\0' ||
            memchr(path, '\0', len) || !teal_guard_valid_path(path, len))
            return -EINVAL;
    } else if (object_type == TEAL_GUARD_ANY &&
               match_type == TEAL_GUARD_ALL) {
        if (path_attr)
            return -EINVAL;
    } else {
        /* NETWORK entries are not supported in this first format;
         * CONNECT must be compiled as ANY/ALL instead.
         */
        return -EOPNOTSUPP;
    }
    record_bytes = TEAL_GUARD_RECORD_OVERHEAD + len;
    mutex_lock(&teal_daemon_lifecycle_mutex);
    mutex_lock(&teal_ticket_update_mutex);
    rc = teal_nl_check_authorized(info);
    if (rc)
        goto out_ticket;
    mutex_lock(&teal_guard_update_mutex);
    teal_guard_expire_locked();
    s = teal_guard_staging;
    if (!s || s->tx_id != nla_get_u64(info->attrs[TEAL_ATTR_GUARD_TX_ID]) ||
        s->owner_portid != info->snd_portid ||
        s->owner_generation != atomic64_read(&teal_guard_daemon_generation)) {
        rc = -ESTALE;
        goto out_guard;
    }
    if (s->base_epoch != teal_last_epoch) {
        rc = -ESTALE;
        goto out_guard;
    }
    rc = teal_guard_check_slot(s, idx, record_bytes);
    if (rc)
        goto out_guard;
    e = &s->entries[idx];
    if (path) {
        e->path = kmemdup_nul(path, len, GFP_KERNEL);
        if (!e->path) {
            rc = -ENOMEM;
            goto out_guard;
        }
    }
    e->op_mask = op;
    e->object_type = object_type;
    e->match_type = match_type;
    e->target_mask = target_mask;
    e->path_len = len;
    s->received_bytes += record_bytes;
    s->received_count++;
    set_bit(idx, s->received_bitmap);
    rc = 0;
out_guard:
    mutex_unlock(&teal_guard_update_mutex);
out_ticket:
    mutex_unlock(&teal_ticket_update_mutex);
    mutex_unlock(&teal_daemon_lifecycle_mutex);
    return rc;
}

static int teal_nl_recv_guard_abort(struct sk_buff *skb, struct genl_info *info)
{
    int rc;

    if (!info || !info->attrs[TEAL_ATTR_GUARD_TX_ID])
        return -EINVAL;
    mutex_lock(&teal_daemon_lifecycle_mutex);
    rc = teal_nl_check_authorized(info);
    if (rc)
        goto out_lifecycle;
    mutex_lock(&teal_guard_update_mutex);
    teal_guard_expire_locked();
    if (!teal_guard_staging ||
        teal_guard_staging->tx_id != nla_get_u64(info->attrs[TEAL_ATTR_GUARD_TX_ID]) ||
        teal_guard_staging->owner_portid != info->snd_portid ||
        teal_guard_staging->owner_generation != atomic64_read(&teal_guard_daemon_generation))
        rc = -ESTALE;
    else {
        teal_guard_free_staging_locked();
        rc = 0;
    }
    mutex_unlock(&teal_guard_update_mutex);
out_lifecycle:
    mutex_unlock(&teal_daemon_lifecycle_mutex);
    return rc;
}

/* STATUS exposes committed digest separately from staged digest. */
static int teal_nl_recv_guard_status(struct sk_buff *skb, struct genl_info *info)
{
    struct teal_guard_staging *s;
    struct sk_buff *reply;
    struct teal_mpa_guard_snapshot *active;
    void *hdr;
    unsigned long flags;
    u32 current_epoch, last_epoch, guard_epoch, runtime_mode;
    u8 guard_state, daemon_ready;
    int rc;

    mutex_lock(&teal_daemon_lifecycle_mutex);
    mutex_lock(&teal_ticket_update_mutex);
    rc = teal_nl_check_authorized(info);
    if (rc)
        goto out_ticket;
    mutex_lock(&teal_guard_update_mutex);
    teal_guard_expire_locked();
    s = teal_guard_staging;
    active = rcu_dereference_protected(teal_guard_active,
                                       lockdep_is_held(&teal_guard_update_mutex));
    guard_epoch = active ? active->epoch : 0;
    guard_state = active ? active->state : TEAL_GUARD_UNINITIALIZED;
    /* Sample the mutable fields together, including disconnect's updates.
     * The Guard update mutex pins the active snapshot and staging data. */
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    rc = teal_nl_check_authorized_locked(info);
    current_epoch = (u32)atomic_read(&teal_current_epoch);
    last_epoch = teal_last_epoch;
    runtime_mode = (u32)atomic_read(&teal_runtime_mode);
    daemon_ready = (u8)atomic_read(&teal_daemon_ready);
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    if (rc)
        goto out_guard;
    reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    if (!reply) {
        rc = -ENOMEM;
        goto out_guard;
    }
    hdr = genlmsg_put_reply(reply, info, &teal_nl_family, 0,
                            TEAL_CMD_GUARD_STATUS);
    if (!hdr) {
        rc = -EMSGSIZE;
        goto out_free;
    }
    if (nla_put_u32(reply, TEAL_ATTR_EPOCH, current_epoch) ||
        nla_put_u32(reply, TEAL_ATTR_GUARD_LAST_EPOCH, last_epoch) ||
        nla_put_u32(reply, TEAL_ATTR_GUARD_EPOCH, guard_epoch) ||
        nla_put_u8(reply, TEAL_ATTR_GUARD_STATE, guard_state) ||
        nla_put_u8(reply, TEAL_ATTR_GUARD_STAGED, s ? 1 : 0) ||
        nla_put_u32(reply, TEAL_ATTR_RUNTIME_MODE, runtime_mode) ||
        nla_put_u8(reply, TEAL_ATTR_RECOVERY_STATE, daemon_ready) ||
        (active && active->state == TEAL_GUARD_READY &&
         nla_put(reply, TEAL_ATTR_GUARD_ACTIVE_SHA256, 32,
                 active->sha256))) {
        rc = -EMSGSIZE;
        goto out_cancel;
    }
    if (s && (nla_put_u64_64bit(reply, TEAL_ATTR_GUARD_TX_ID,
                                s->tx_id, TEAL_ATTR_UNSPEC) ||
              nla_put_u32(reply, TEAL_ATTR_GUARD_BASE_EPOCH, s->base_epoch) ||
              nla_put_u32(reply, TEAL_ATTR_GUARD_COUNT, s->expected_count) ||
              nla_put_u32(reply, TEAL_ATTR_GUARD_RECEIVED, s->received_count) ||
              nla_put_u32(reply, TEAL_ATTR_GUARD_TOTAL_BYTES, s->total_bytes) ||
              nla_put_u32(reply, TEAL_ATTR_GUARD_NEXT_EPOCH, s->next_epoch) ||
              nla_put(reply, TEAL_ATTR_GUARD_SHA256, 32, s->expected_sha256))) {
        rc = -EMSGSIZE;
        goto out_cancel;
    }
    genlmsg_end(reply, hdr);
    rc = genlmsg_reply(reply, info);
    goto out_guard;
out_cancel:
    genlmsg_cancel(reply, hdr);
out_free:
    nlmsg_free(reply);
out_guard:
    mutex_unlock(&teal_guard_update_mutex);
out_ticket:
    mutex_unlock(&teal_ticket_update_mutex);
    mutex_unlock(&teal_daemon_lifecycle_mutex);
    return rc;
}

/* Optional diagnostics: no READY requirement, no state change, no INFO
 * accounting for the control reply. The request carries no attributes.
 * Snapshot bounds are monotonic; counter reads are individually atomic,
 * not a globally atomic snapshot. Registration metadata is coherent.
 */
static int teal_nl_recv_info_status(struct sk_buff *skb, struct genl_info *info)
{
    u64 values[TEAL_INFO_EVT_COUNT][TEAL_INFO_COUNTER_COUNT];
    struct teal_daemon_owner *owner;
    struct sk_buff *reply;
    unsigned long flags;
    u64 begin_ns, end_ns, generation;
    u32 epoch, rx_portid;
    u8 ready;
    void *hdr;
    int rc;

    if (!info || nlmsg_len(info->nlhdr) != GENL_HDRLEN)
        return -EINVAL;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    rc = teal_nl_check_authorized_locked(info);
    if (rc) {
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
        return rc;
    }
    owner = rcu_dereference_protected(teal_current_daemon_owner,
                         lockdep_is_held(&teal_daemon_state_lock));
    generation = owner->generation;
    epoch = (u32)atomic_read(&teal_current_epoch);
    ready = (u8)atomic_read(&teal_daemon_ready);
    rx_portid = (u32)atomic_read(&teal_daemon_rx_portid);
    begin_ns = ktime_get_ns();
    teal_info_read_counters(teal_info_stats, values);
    end_ns = ktime_get_ns();
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

    reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    if (!reply)
        return -ENOMEM;
    hdr = genlmsg_put_reply(reply, info, &teal_nl_family, 0,
                            TEAL_CMD_INFO_STATUS);
    if (!hdr)
        goto out_free;
    if (teal_info_put_status(reply, epoch, ready, rx_portid,
                              generation, begin_ns, end_ns, values)) {
        genlmsg_cancel(reply, hdr);
        goto out_free;
    }
    genlmsg_end(reply, hdr);
    return genlmsg_reply(reply, info);

out_free:
    nlmsg_free(reply);
    return -EMSGSIZE;
}

/* The new daemon has finished Guard COMMIT and started its workers.
 * A stale/forged ACK cannot complete recovery: the calling TX socket,
 * the committed epoch, and the active Guard digest must all match.
 */
static int teal_nl_recv_daemon_ready(struct sk_buff *skb, struct genl_info *info)
{
    struct teal_mpa_guard_snapshot *active;
    unsigned long flags;
    u32 epoch;
    int rc;

    if (!info || !info->attrs[TEAL_ATTR_EPOCH] ||
        !info->attrs[TEAL_ATTR_GUARD_SHA256] ||
        nla_len(info->attrs[TEAL_ATTR_GUARD_SHA256]) != 32)
        return -EINVAL;
    epoch = nla_get_u32(info->attrs[TEAL_ATTR_EPOCH]);
    if (!epoch)
        return -EINVAL;

    mutex_lock(&teal_daemon_lifecycle_mutex);
    mutex_lock(&teal_ticket_update_mutex);
    mutex_lock(&teal_guard_update_mutex);
    rc = teal_nl_check_authorized(info);
    if (rc)
        goto out_ready;
    active = rcu_dereference_protected(teal_guard_active,
                        lockdep_is_held(&teal_guard_update_mutex));

    /* The disconnect notifier is spinlock-only and can run while the
     * lifecycle mutex is held. Publish READY under that SAME spinlock,
     * otherwise a late READY might overwrite notifier's RECOVERING=0.
     */
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    if (atomic_read(&teal_daemon_rx_portid) == 0 ||
        (u32)atomic_read(&teal_daemon_tx_portid) != info->snd_portid ||
        epoch != teal_last_epoch ||
        epoch != (u32)atomic_read(&teal_current_epoch) ||
        teal_guard_staging || !active ||
        active->state != TEAL_GUARD_READY ||
        active->epoch != epoch ||
        memcmp(active->sha256,
               nla_data(info->attrs[TEAL_ATTR_GUARD_SHA256]), 32)) {
        rc = -ESTALE;
    } else {
        teal_mode_transition_pending = false;
        atomic_set(&teal_daemon_ready, 1);
        rc = 0;
    }
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    if (!rc)
        pr_info("TEAL: DAEMON_READY epoch=%u; normal decision requests enabled\n",
                epoch);
out_ready:
    mutex_unlock(&teal_guard_update_mutex);
    mutex_unlock(&teal_ticket_update_mutex);
    mutex_unlock(&teal_daemon_lifecycle_mutex);
    return rc;
}

/* REGISTERへの通常応答。TEAL_ATTR_EPOCHは次に使用すべきEpoch。 */
static int teal_nl_send_register_reply(struct genl_info *info, u32 next_epoch,
                                       u64 generation, u32 rx_portid)
{
    struct sk_buff *reply;
    void *hdr;
    int ret;

    reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    if (!reply)
        return -ENOMEM;

    hdr = genlmsg_put_reply(reply, info, &teal_nl_family,
                            0, TEAL_CMD_REGISTER);
    if (!hdr) {
        nlmsg_free(reply);
        return -EMSGSIZE;
    }

    ret = teal_register_put_reply(reply, next_epoch,
                    (u32)atomic_read(&teal_runtime_mode), generation, rx_portid);
    if (ret) {
        genlmsg_cancel(reply, hdr);
        nlmsg_free(reply);
        return ret;
    }

    genlmsg_end(reply, hdr);
    return genlmsg_reply(reply, info);
}

static void teal_daemon_disconnect_workfn(struct work_struct *work)
{
    unsigned long flags;
    bool disconnected;

    mutex_lock(&teal_daemon_lifecycle_mutex);
    spin_lock_irqsave(&teal_daemon_state_lock, flags);

    disconnected =
        atomic_read(&teal_daemon_rx_portid) == 0;

    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

    if (disconnected) {
        teal_guard_discard_staging();
        teal_flush_all_queues();
    }

    mutex_unlock(&teal_daemon_lifecycle_mutex);
}

enum teal_nl_lane {
    TEAL_LANE_RX = 1,
    TEAL_LANE_TX = 2,
};

static int teal_nl_recv_register(struct sk_buff *skb,
                                 struct genl_info *info)
{
    unsigned long flags;
    u32 portid, lane, next_epoch = 0;
    u64 registration_generation = 0;
    struct teal_daemon_owner *new_owner = NULL, *old_owner = NULL;
    struct teal_daemon_owner *bound_owner;
    int ret = 0;

    if (!info)
        return -EINVAL;

    if (!info->attrs[TEAL_ATTR_LANE])
        return -EINVAL;

    lane = nla_get_u32(info->attrs[TEAL_ATTR_LANE]);
    if (lane != TEAL_LANE_RX && lane != TEAL_LANE_TX)
        return -EINVAL;

    portid = info->snd_portid;
    if (genl_info_net(info) != &init_net)
        return -EPERM;
    if (!portid)
        return -EINVAL;
    if (!capable(CAP_MAC_ADMIN) && !capable(CAP_SYS_ADMIN))
        return -EPERM;

    mutex_lock(&teal_daemon_lifecycle_mutex);

    if (lane == TEAL_LANE_RX) {

        /* RX REGISTER: 新しいセッションの開始 */
        mutex_lock(&teal_ticket_update_mutex);

        spin_lock_irqsave(&teal_daemon_state_lock, flags);
        if (atomic_read(&teal_daemon_rx_portid) != 0 ||
            atomic_read(&teal_daemon_tx_portid) != 0 ||
            rcu_access_pointer(teal_current_daemon_owner))
            ret = -EBUSY;
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

        if (ret)
            goto out_ticket_unlock;

        if (teal_last_epoch == U32_MAX) {
            ret = -EOVERFLOW;
            goto out_ticket_unlock;
        }

        next_epoch = teal_last_epoch + 1;
        ret = teal_register_next_generation(
                    (u64)atomic64_read(&teal_guard_daemon_generation),
                    &registration_generation);
        if (ret)
            goto out_ticket_unlock;

        /* Allocate before destructive session reset: allocation failure
         * must not disturb an existing committed Guard or epoch.
         */
        new_owner = kzalloc(sizeof(*new_owner), GFP_KERNEL);
        if (!new_owner) {
            ret = -ENOMEM;
            goto out_ticket_unlock;
        }
        new_owner->tgid_pid = get_pid(task_tgid(current));

        /* Staged updates belong to the prior daemon generation only. */
        teal_guard_discard_staging();
        new_owner->generation = registration_generation;
        atomic64_set(&teal_guard_daemon_generation, (s64)registration_generation);
        /* Close READY before invalidating the old Epoch and tickets.
         * All runtime epoch/READY writes use daemon_state_lock.
         */
        spin_lock_irqsave(&teal_daemon_state_lock, flags);
        atomic_set(&teal_daemon_ready, 0);
        atomic_set(&teal_current_epoch, 0);
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
        /* 旧セッションのキャッシュと待機要求を破棄 */
        teal_flush_all_queues_locked();

        spin_lock_irqsave(&teal_daemon_state_lock, flags);
        atomic_set(&teal_daemon_tgid, current->tgid);
        atomic_set(&teal_daemon_rx_portid, portid);
        rcu_assign_pointer(teal_current_daemon_owner, new_owner);
        new_owner = NULL; /* ownership transferred to registered state */
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

out_ticket_unlock:
        mutex_unlock(&teal_ticket_update_mutex);

        if (ret)
            goto out_lifecycle_unlock;

        /* The lifecycle mutex excludes replacement registration. A socket
         * disconnect may still invalidate the owner while replying; never
         * reread the owner or counter to construct a different identity.
         * The receiver must bind this observation to its own RX socket and
         * complete the existing TX REGISTER/READY checks.
         */
        ret = teal_nl_send_register_reply(info, next_epoch,
                                          registration_generation, portid);

        if (ret) {
            spin_lock_irqsave(&teal_daemon_state_lock, flags);
            if ((u32)atomic_read(&teal_daemon_rx_portid) == portid) {
                atomic_set(&teal_daemon_rx_portid, 0);
                atomic_set(&teal_daemon_tx_portid, 0);
                atomic_set(&teal_daemon_tgid, 0);
                old_owner = rcu_dereference_protected(teal_current_daemon_owner,
                           lockdep_is_held(&teal_daemon_state_lock));
                RCU_INIT_POINTER(teal_current_daemon_owner, NULL);
                atomic_set(&teal_current_epoch, 0);
                atomic_set(&teal_daemon_ready, 0);
            }
            spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
            goto out_lifecycle_unlock;
        }

        pr_info("TEAL: RX registered: portid=%u tgid=%d next_epoch=%u\n",
                portid, current->tgid, next_epoch);

    } else {

        /* TX REGISTER: 既存RXセッションへの参加 */
        spin_lock_irqsave(&teal_daemon_state_lock, flags);
        bound_owner = rcu_dereference_protected(teal_current_daemon_owner,
                           lockdep_is_held(&teal_daemon_state_lock));

        if (atomic_read(&teal_daemon_rx_portid) == 0) {
            ret = -ENOTCONN;
        } else if (atomic_read(&teal_daemon_tx_portid) != 0) {
            ret = -EBUSY;
        } else if (atomic_read(&teal_daemon_tgid) != current->tgid ||
                   !bound_owner ||
                   bound_owner->tgid_pid != task_tgid(current)) {
            ret = -EPERM;
        } else if ((u32)atomic_read(&teal_daemon_rx_portid) == portid) {
            ret = -EINVAL;
        } else {
            atomic_set(&teal_daemon_tx_portid, portid);
        }

        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

        if (ret)
            goto out_lifecycle_unlock;

        /*
         * TX REGISTERはEpochを変更せず、
         * チケット・待機キューもフラッシュしない。
         *
         * tealdはNLM_F_ACKを指定して送信する。
         * この関数が0を返すとカーネルからACKが返る。
         */
        pr_info("TEAL: TX registered: portid=%u tgid=%d\n",
                portid, current->tgid);
    }

out_lifecycle_unlock:
    mutex_unlock(&teal_daemon_lifecycle_mutex);
    if (new_owner) {
        put_pid(new_owner->tgid_pid);
        kfree(new_owner);
    }
    if (old_owner)
        call_rcu(&old_owner->rcu, teal_daemon_owner_free_rcu);
    return ret;
}

/* Netlinkソケットの解放通知。ここではsleepしない。 */
static int teal_nl_notifier(struct notifier_block *nb,
                            unsigned long event, void *_ptr)
{
    struct netlink_notify *n = _ptr;
    unsigned long flags;
    bool disconnected = false;
    struct teal_daemon_owner *old_owner = NULL;

    if (event != NETLINK_URELEASE || !n ||
        n->protocol != NETLINK_GENERIC || n->net != &init_net)
        return NOTIFY_DONE;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);

    if (n->portid &&
        (n->portid == (u32)atomic_read(&teal_daemon_rx_portid) ||
         n->portid == (u32)atomic_read(&teal_daemon_tx_portid))) {

        /* RX/TXのどちらかが切断されたらセッション全体を失効 */
        atomic_set(&teal_daemon_rx_portid, 0);
        atomic_set(&teal_daemon_tx_portid, 0);
        atomic_set(&teal_daemon_tgid, 0);
        old_owner = rcu_dereference_protected(teal_current_daemon_owner,
                           lockdep_is_held(&teal_daemon_state_lock));
        RCU_INIT_POINTER(teal_current_daemon_owner, NULL);

        /* An actual disconnect enters the existing failure/restart policy.
         * Do not retain the intentional gate across daemon bootstrap; the
         * old Guard and runtime mode remain intact, old tickets are invalid. */
        teal_mode_transition_pending = false;
        /* Fast-path tickets and normal decision service are both disabled. */
        atomic_set(&teal_daemon_ready, 0);
        /* FAST PATHの旧チケット/Self-Bakingを即時失効 */
        atomic_set(&teal_current_epoch, 0);

        disconnected = true;
    }

    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);

    if (old_owner)
        call_rcu(&old_owner->rcu, teal_daemon_owner_free_rcu);
    if (disconnected) {
        pr_info("TEAL: teald portid=%u disconnected\n", n->portid);
        schedule_work(&teal_daemon_disconnect_work);
    }

    return NOTIFY_DONE;
}

static struct notifier_block teal_nl_nb = {
    .notifier_call = teal_nl_notifier,
};

/*
 * コマンド: TEAL_CMD_APPROVE
 */
static int teal_nl_recv_approve(struct sk_buff *skb, struct genl_info *info)
{
    u64 trans_id;
    u32 decision_epoch = 0;

    if (!info || !info->attrs[TEAL_ATTR_TRANS_ID] ||
        nla_len(info->attrs[TEAL_ATTR_TRANS_ID]) != sizeof(u64))
        return -EINVAL;
    trans_id = nla_get_u64(info->attrs[TEAL_ATTR_TRANS_ID]);

    /* Missing/invalid epoch is never an approval. If a valid ID reached
     * the handler, resolve the pending request as DENY, not as a timeout.
     * Sender authentication takes place at the decision commit.
     */
    if (info->attrs[TEAL_ATTR_EPOCH] &&
        nla_len(info->attrs[TEAL_ATTR_EPOCH]) == sizeof(u32))
        decision_epoch = nla_get_u32(info->attrs[TEAL_ATTR_EPOCH]);

    return handle_approve_deny(info, trans_id, true, decision_epoch);
}

/* Dedicated RIM reply, distinct from ordinary APPROVE. A valid sender
 * can commit only the matching pending management CONNECT request.
 */
static int teal_nl_recv_rim_approve(struct sk_buff *skb, struct genl_info *info)
{
    struct teal_request *req;
    struct teal_rim_runtime runtime;
    unsigned long flags;
    u64 id, generation;
    u32 epoch;
    u8 role;
    bool committed = false;
    int rc;

    if (!info || !info->attrs[TEAL_ATTR_TRANS_ID] ||
        nla_len(info->attrs[TEAL_ATTR_TRANS_ID]) != sizeof(u64) ||
        !info->attrs[TEAL_ATTR_EPOCH] ||
        nla_len(info->attrs[TEAL_ATTR_EPOCH]) != sizeof(u32) ||
        !info->attrs[TEAL_ATTR_RIM_ROLE] ||
        nla_len(info->attrs[TEAL_ATTR_RIM_ROLE]) != sizeof(u8) ||
        !info->attrs[TEAL_ATTR_RIM_GENERATION] ||
        nla_len(info->attrs[TEAL_ATTR_RIM_GENERATION]) != sizeof(u64))
        return -EINVAL;

    id = nla_get_u64(info->attrs[TEAL_ATTR_TRANS_ID]);
    epoch = nla_get_u32(info->attrs[TEAL_ATTR_EPOCH]);
    role = nla_get_u8(info->attrs[TEAL_ATTR_RIM_ROLE]);
    generation = nla_get_u64(info->attrs[TEAL_ATTR_RIM_GENERATION]);
    if (!id)
        return -EINVAL;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    rc = teal_nl_check_authorized_locked(info);
    if (rc)
        goto out_state;
    runtime = teal_rim_runtime_locked();

    rc = -ENOENT;
    spin_lock(&teal_ctl_lock);
    list_for_each_entry(req, &teal_ctl_list, list) {
        if (req->id != id || req->decision != 0)
            continue;
        if (req->rim_role == TEAL_RIM_NONE) {
            rc = -EINVAL;
            break; /* do not change an ordinary request */
        }
        rc = teal_rim_reply_status(req, role, epoch, generation, &runtime);
        WRITE_ONCE(req->decision, rc ? -EACCES : TEAL_DECISION_RIM_APPROVE);
        committed = true;
        break;
    }
    spin_unlock(&teal_ctl_lock);
out_state:
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    if (committed)
        wake_up_interruptible(&teal_ctl_wait_queue);
    return rc;
}

/*
 * コマンド: TEAL_CMD_DENY
 */
static int teal_nl_recv_deny(struct sk_buff *skb, struct genl_info *info)
{
    u64 trans_id;

    if (!info || !info->attrs[TEAL_ATTR_TRANS_ID] ||
        nla_len(info->attrs[TEAL_ATTR_TRANS_ID]) != sizeof(u64))
        return -EINVAL;
    trans_id = nla_get_u64(info->attrs[TEAL_ATTR_TRANS_ID]);

    return handle_approve_deny(info, trans_id, false, 0);
}

/*
 * コマンド: TEAL_CMD_TICKET_ADD
 * 従来の sscanf による文字解析を完全に廃止し、バイナリ属性から直接読み出す。
 */
static int teal_nl_recv_ticket_add(struct sk_buff *skb, struct genl_info *info)
{
    struct teal_ticket_add_payload *ticket;
    int rc;

    /* 送信元認証 */
    rc = teal_nl_check_authorized(info);
    if (rc)
        return rc;

    /* 必須属性がすべて揃っているかチェック */
    if (!info->attrs[TEAL_ATTR_UID] ||
        !info->attrs[TEAL_ATTR_OP] ||
        !info->attrs[TEAL_ATTR_PROG_INO] ||
        !info->attrs[TEAL_ATTR_PROG_DEV] ||
        !info->attrs[TEAL_ATTR_TARGET_INO] ||
        !info->attrs[TEAL_ATTR_TARGET_DEV] ||
        !info->attrs[TEAL_ATTR_EXPIRES_AT] ||
        !info->attrs[TEAL_ATTR_TICKET_ID] ||
        !info->attrs[TEAL_ATTR_EPOCH] ||
        !info->attrs[TEAL_ATTR_SCRIPT_DEV] ||
        !info->attrs[TEAL_ATTR_SCRIPT_INO] ||
        !info->attrs[TEAL_ATTR_APPLET_HASH] ||
        !info->attrs[TEAL_ATTR_USES_LEFT] ||
        !info->attrs[TEAL_ATTR_AUDIT_FLG]
    ) {
        pr_warn("TEAL: TICKET_ADD missing required attributes\n");
        return -EINVAL;
    }

    ticket = kzalloc(sizeof(*ticket), GFP_KERNEL);
    if (!ticket)
        return -ENOMEM;

    /* TLVから値を安全に抽出（コロンやスペースのパースは一切不要！） */
    ticket->uid          = nla_get_u32(info->attrs[TEAL_ATTR_UID]);
    ticket->op           = nla_get_u32(info->attrs[TEAL_ATTR_OP]);
    
    ticket->org.dev      = nla_get_u32(info->attrs[TEAL_ATTR_PROG_DEV]);
    ticket->org.ino      = nla_get_u64(info->attrs[TEAL_ATTR_PROG_INO]);
    
    ticket->script.dev   = nla_get_u32(info->attrs[TEAL_ATTR_SCRIPT_DEV]);
    ticket->script.ino   = nla_get_u64(info->attrs[TEAL_ATTR_SCRIPT_INO]);
    
    ticket->applet_hash  = nla_get_u64(info->attrs[TEAL_ATTR_APPLET_HASH]);
    
    ticket->obj.dev      = nla_get_u32(info->attrs[TEAL_ATTR_TARGET_DEV]);
    ticket->obj.ino      = nla_get_u64(info->attrs[TEAL_ATTR_TARGET_INO]);

    // 移動先の取得
    // リネーム以外の操作では送られてこない（属性がNULLの）可能性があるため、安全にチェックして取得
    if (info->attrs[TEAL_ATTR_NEW_TARGET_DEV]) {
        ticket->new_obj.dev = nla_get_u32(info->attrs[TEAL_ATTR_NEW_TARGET_DEV]);
    } else {
        ticket->new_obj.dev = 0;
    }
    if (info->attrs[TEAL_ATTR_NEW_TARGET_INO]) {
        ticket->new_obj.ino = nla_get_u64(info->attrs[TEAL_ATTR_NEW_TARGET_INO]);
    } else {
        ticket->new_obj.ino = 0;
    }

    ticket->expires_at   = nla_get_u64(info->attrs[TEAL_ATTR_EXPIRES_AT]);
    atomic_set(&ticket->uses_left, nla_get_u32(info->attrs[TEAL_ATTR_USES_LEFT]));
    ticket->ticket_id    = nla_get_u64(info->attrs[TEAL_ATTR_TICKET_ID]);  // 仕様上は u64 だが構造体が u32 の場合キャスト
    ticket->epoch        = nla_get_u32(info->attrs[TEAL_ATTR_EPOCH]);
    ticket->audit_flags  = nla_get_u32(info->attrs[TEAL_ATTR_AUDIT_FLG]);

    if (info->attrs[TEAL_ATTR_FLAGS]) {
        ticket->flags = nla_get_u32(info->attrs[TEAL_ATTR_FLAGS]);
    } else {
        ticket->flags = 0;
    }

    /* Fast Path tickets carry no login-session conditions. Reject obsolete
     * wire flags and unexpected session attributes rather than silently
     * accepting a weaker meaning for a legacy ticket.
     */
    if ((ticket->flags & (TEAL_TICKET_FLG_SESSION_BOUND |
                          TEAL_TICKET_FLG_LOGIN_REQUIRED)) ||
        info->attrs[TEAL_ATTR_AUDIT_SESSIONID] ||
        info->attrs[TEAL_ATTR_LOGINUID]) {
        rc = -EINVAL;
        goto err_free_ticket;
    }

    /* No destination-specific CONNECT can be represented by the legacy
     * inode-keyed cache. Only explicitly scoped abstract IPC is cacheable. */
    if ((ticket->op & TEAL_EVENT_CONNECT) ||
        (ticket->flags & TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT)) {
        if (ticket->op != TEAL_EVENT_CONNECT ||
            !(ticket->flags & TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT) ||
            !(ticket->flags & (TEAL_TICKET_FLG_SILENT_IO |
                               TEAL_TICKET_FLG_NAMELESS_IPC)) ||
            !ticket->ticket_id || ticket->obj.dev || ticket->obj.ino ||
            ticket->new_obj.dev || ticket->new_obj.ino) {
            rc = -EINVAL;
            goto err_free_ticket;
        }
    }

    return handle_ticket_add(ticket);

err_free_ticket:
    kfree(ticket);
    return rc;
}

/*
 * コマンド: TEAL_CMD_MODE_SWITCH
 * teald から START (ENFORCE) / STOP (AUDIT) のモード切り替えを受け取る。
 */
static int teal_nl_recv_mode_switch(struct sk_buff *skb, struct genl_info *info)
{
    struct teal_mode_switch_request req;
    struct teal_mpa_guard_snapshot *active, *next = NULL;
    unsigned long flags;
    int rc;

    rc = teal_nl_check_authorized(info);
    if (rc)
        return rc;
    /* v5: FLAGS=target mode, RUNTIME_MODE=expected old mode,
     * GUARD_BASE_EPOCH=expected old epoch, EPOCH=target epoch,
     * GUARD_SHA256=expected active digest. Legacy mode-only requests
     * must fail rather than silently preserving old permissions. */
    if (!info->attrs[TEAL_ATTR_FLAGS] ||
        nla_len(info->attrs[TEAL_ATTR_FLAGS]) != sizeof(u32) ||
        !info->attrs[TEAL_ATTR_RUNTIME_MODE] ||
        nla_len(info->attrs[TEAL_ATTR_RUNTIME_MODE]) != sizeof(u32) ||
        !info->attrs[TEAL_ATTR_GUARD_BASE_EPOCH] ||
        nla_len(info->attrs[TEAL_ATTR_GUARD_BASE_EPOCH]) != sizeof(u32) ||
        !info->attrs[TEAL_ATTR_EPOCH] ||
        nla_len(info->attrs[TEAL_ATTR_EPOCH]) != sizeof(u32) ||
        !info->attrs[TEAL_ATTR_GUARD_SHA256] ||
        nla_len(info->attrs[TEAL_ATTR_GUARD_SHA256]) != sizeof(req.sha256) ||
        info->attrs[TEAL_ATTR_GUARD_TX_ID] ||
        info->attrs[TEAL_ATTR_GUARD_REUSE])
        return -EINVAL;
    req.old_mode = nla_get_u32(info->attrs[TEAL_ATTR_RUNTIME_MODE]);
    req.new_mode = nla_get_u32(info->attrs[TEAL_ATTR_FLAGS]);
    req.old_epoch = nla_get_u32(info->attrs[TEAL_ATTR_GUARD_BASE_EPOCH]);
    req.new_epoch = nla_get_u32(info->attrs[TEAL_ATTR_EPOCH]);
    memcpy(req.sha256, nla_data(info->attrs[TEAL_ATTR_GUARD_SHA256]),
           sizeof(req.sha256));

    mutex_lock(&teal_daemon_lifecycle_mutex);
    mutex_lock(&teal_ticket_update_mutex);
    mutex_lock(&teal_guard_update_mutex);
    active = rcu_dereference_protected(teal_guard_active,
                             lockdep_is_held(&teal_guard_update_mutex));

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    rc = teal_nl_check_authorized_locked(info);
    if (!rc)
        rc = teal_mode_switch_status(&req,
                 (u32)atomic_read(&teal_runtime_mode),
                 (u32)atomic_read(&teal_current_epoch), teal_last_epoch,
                 atomic_read(&teal_daemon_ready), !!teal_guard_staging, active);
    if (!rc && !READ_ONCE(teal_decision_maker))
        rc = -ENODEV;
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    if (rc || req.old_mode == req.new_mode)
        goto out_unlock;

    /* All allocations precede the irreversible publication. */
    next = teal_guard_clone_active(active, req.new_epoch);
    if (IS_ERR(next)) {
        rc = PTR_ERR(next);
        next = NULL;
        goto out_unlock;
    }

    /* A disconnect can invalidate ownership and READY during allocation.
     * Recheck under the same lock as REQ admission and APPROVE commit. */
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    rc = teal_nl_check_authorized_locked(info);
    if (!rc)
        rc = teal_mode_switch_status(&req,
                 (u32)atomic_read(&teal_runtime_mode),
                 (u32)atomic_read(&teal_current_epoch), teal_last_epoch,
                 atomic_read(&teal_daemon_ready), !!teal_guard_staging, active);
    if (!rc && !READ_ONCE(teal_decision_maker))
        rc = -ENODEV;
    if (!rc) {
        /* Commit the intentional gate with Mode/Epoch. No normal REQ
         * admission or Guard fallback until the new READY handshake.
         * Self-Baking use and inheritance share this commit lock. */
        teal_mode_transition_pending = true;
        atomic_set(&teal_daemon_ready, 0);
        rcu_assign_pointer(teal_guard_active, next);
        WRITE_ONCE(teal_last_epoch, req.new_epoch);
        atomic_set(&teal_current_epoch, req.new_epoch);
        atomic_set(&teal_runtime_mode, req.new_mode);
    }
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    if (rc) {
        teal_guard_free_active_rcu(&next->rcu);
        goto out_unlock;
    }

    teal_flush_all_queues_locked();
    call_rcu(&active->rcu, teal_guard_free_active_rcu);
    pr_info("TEAL: MODE_SWITCH %u -> %u, epoch %u -> %u, Guard REUSE, entries=%u; READY closed\n",
            req.old_mode, req.new_mode, req.old_epoch, req.new_epoch,
            next->entry_count);
out_unlock:
    mutex_unlock(&teal_guard_update_mutex);
    mutex_unlock(&teal_ticket_update_mutex);
    mutex_unlock(&teal_daemon_lifecycle_mutex);
    return rc;
}

/*
 * コマンド: TEAL_CMD_POLICY_UPDATE
 * teald から新しい Epoch を受け取り、カーネル内のチケットキャッシュおよび
 * 保留中リクエストキューを一括フラッシュして Fast Path を初期化する。
 */
/* Atomic Guard + policy epoch COMMIT. Stage 2 wire contract:
 *  - STAGED: EPOCH + GUARD_TX_ID + GUARD_SHA256
 *  - REUSE (flush): EPOCH + GUARD_REUSE=1 + GUARD_SHA256
 *  - LEGACY: EPOCH only, allowed strictly before the first READY Guard,
 *            and never while staging or in ENFORCE mode.
 * A failure leaves last/current epochs, active Guard and ticket caches intact.
 * The publication linearization point is inside teal_daemon_state_lock;
 * lockless readers require (snapshot->epoch == last_epoch), else UNKNOWN.
 */
static int teal_nl_recv_policy_update(struct sk_buff *skb,
                                      struct genl_info *info)
{
    struct teal_mpa_guard_snapshot *old, *next = NULL;
    struct teal_guard_staging *stage;
    unsigned long flags;
    u32 new_epoch, old_epoch, tx_portid;
    u8 calculated[32];
    bool reuse, staged_commit, legacy;
    int rc;

    if (!info || !info->attrs[TEAL_ATTR_EPOCH])
        return -EINVAL;
    reuse = !!info->attrs[TEAL_ATTR_GUARD_REUSE];
    staged_commit = !!info->attrs[TEAL_ATTR_GUARD_TX_ID];
    if (reuse && (nla_get_u8(info->attrs[TEAL_ATTR_GUARD_REUSE]) != 1 ||
                  staged_commit))
        return -EINVAL;
    legacy = !reuse && !staged_commit;
    if (!legacy && (!info->attrs[TEAL_ATTR_GUARD_SHA256] ||
        nla_len(info->attrs[TEAL_ATTR_GUARD_SHA256]) != 32))
        return -EINVAL;
    if (legacy && info->attrs[TEAL_ATTR_GUARD_SHA256])
        return -EINVAL;
    new_epoch = nla_get_u32(info->attrs[TEAL_ATTR_EPOCH]);

    mutex_lock(&teal_daemon_lifecycle_mutex);
    mutex_lock(&teal_ticket_update_mutex);
    mutex_lock(&teal_guard_update_mutex);
    teal_guard_expire_locked();
    rc = teal_nl_check_authorized(info);
    if (rc)
        goto out_unlock;
    if (!new_epoch || teal_last_epoch == U32_MAX ||
        new_epoch != teal_last_epoch + 1) {
        rc = -ESTALE;
        goto out_unlock;
    }
    old = rcu_dereference_protected(teal_guard_active,
                                    lockdep_is_held(&teal_guard_update_mutex));
    stage = teal_guard_staging;
    if (legacy) {
        /* Compatibility for the existing daemon's initial AUDIT sync only.
         * A READY Guard can NEVER be bypassed by an epoch-only update.
         */
        if (old || stage) {
            rc = -EPERM;
            goto out_unlock;
        }
    } else if (reuse) {
        if (!old || old->state != TEAL_GUARD_READY ||
            old->epoch != teal_last_epoch || stage ||
            memcmp(nla_data(info->attrs[TEAL_ATTR_GUARD_SHA256]),
                   old->sha256, 32)) {
            rc = -ESTALE;
            goto out_unlock;
        }
        next = teal_guard_clone_active(old, new_epoch);
        if (IS_ERR(next)) {
            rc = PTR_ERR(next);
            next = NULL;
            goto out_unlock;
        }
    } else {
        if (!stage || stage->tx_id != nla_get_u64(info->attrs[TEAL_ATTR_GUARD_TX_ID]) ||
            stage->owner_portid != info->snd_portid ||
            stage->owner_generation != atomic64_read(&teal_guard_daemon_generation) ||
            stage->base_epoch != teal_last_epoch ||
            stage->next_epoch != new_epoch) {
            rc = -ESTALE;
            goto out_unlock;
        }
        if (stage->received_count != stage->expected_count ||
            stage->received_bytes != stage->total_bytes) {
            rc = -ENODATA;
            goto out_unlock;
        }
        rc = teal_guard_digest_entries(stage->entries,
                                       stage->expected_count, calculated);
        if (rc)
            goto out_unlock;
        if (memcmp(calculated, stage->expected_sha256, 32) ||
            memcmp(calculated, nla_data(info->attrs[TEAL_ATTR_GUARD_SHA256]), 32)) {
            rc = -EBADMSG;
            goto out_unlock;
        }
        next = kzalloc(sizeof(*next), GFP_KERNEL);
        if (!next) {
            rc = -ENOMEM;
            goto out_unlock;
        }
        next->epoch = new_epoch;
        next->entry_count = stage->expected_count;
        next->state = TEAL_GUARD_READY;
        memcpy(next->sha256, calculated, 32);
        /* entries and path allocations transferred ONLY after commit checks. */
    }

    old_epoch = (u32)atomic_read(&teal_current_epoch);
    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    tx_portid = (u32)atomic_read(&teal_daemon_tx_portid);
    if (!tx_portid) {
        rc = -ENOTCONN;
    } else if (genl_info_net(info) != &init_net ||
               info->snd_portid != tx_portid) {
        rc = -EPERM;
    } else {
        /* Every policy Epoch transition requires a new READY handshake. */
        atomic_set(&teal_daemon_ready, 0);
        if (staged_commit) {
            next->entries = stage->entries;
            stage->entries = NULL;
            stage->expected_count = 0; /* staging destructor must not free moved paths */
        }
        /* Readers accepting either epoch before/after this point must see
         * a matching immutable snapshot or classify UNKNOWN (DENY).
         */
        if (!legacy)
            rcu_assign_pointer(teal_guard_active, next);
        WRITE_ONCE(teal_last_epoch, new_epoch);
        atomic_set(&teal_current_epoch, new_epoch);
        rc = 0;
    }
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    if (rc)
        goto out_free_next;

    teal_flush_all_queues_locked();
    if (staged_commit)
        teal_guard_free_staging_locked();
    if (next && old)
        call_rcu(&old->rcu, teal_guard_free_active_rcu);
    pr_info("TEAL: Guard epoch %u -> %u, %s, entries=%u\n",
            old_epoch, new_epoch, legacy ? "legacy AUDIT" :
            reuse ? "REUSE" : "COMMIT", next ? next->entry_count : 0);
    goto out_unlock;

out_free_next:
    if (next)
        teal_guard_free_active_rcu(&next->rcu);
out_unlock:
    mutex_unlock(&teal_guard_update_mutex);
    mutex_unlock(&teal_ticket_update_mutex);
    mutex_unlock(&teal_daemon_lifecycle_mutex);
    return rc;
}

// ==========================================
// TEAL Generic Netlink: 送信 (Kernel -> User)
// ==========================================

static atomic_t teal_nl_seq = ATOMIC_INIT(0); // カーネル発信メッセージのシーケンス番号

/* INFO subtype for actual rejection: no ticket lookup, no current-task TTY
 * lookup (this executes in the daemon's context), no ACK wait. */
static int teal_genl_send_epoch_mismatch(const struct teal_request *req,
                                         u32 portid, u32 decision_epoch,
                                         u32 kernel_epoch, u64 event_time_ns)
{
    struct sk_buff *skb;
    void *hdr;
    int rc;

    if (!portid)
        return teal_info_send_result(teal_info_stats, TEAL_INFO_EPOCH_MISMATCH,
                                     TEAL_INFO_NO_RECEIVER, -ENOTCONN);
    skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_ATOMIC);
    if (!skb)
        return teal_info_send_result(teal_info_stats, TEAL_INFO_EPOCH_MISMATCH,
                                     TEAL_INFO_SKB_ALLOC_FAILED, -ENOMEM);
    hdr = genlmsg_put(skb, 0, atomic_inc_return(&teal_nl_seq),
                      &teal_nl_family, 0, TEAL_CMD_INFO);
    if (!hdr)
        goto fail;
    if (nla_put_u8(skb, TEAL_ATTR_INFO_EVT, TEAL_INFO_EPOCH_MISMATCH) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_TRANS_ID, req->id, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(skb, TEAL_ATTR_EPOCH, decision_epoch) ||
        nla_put_u32(skb, TEAL_ATTR_KERNEL_EPOCH, kernel_epoch) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_EVENT_TIME_NS, event_time_ns, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(skb, TEAL_ATTR_UID, req->uid) ||
        nla_put_u32(skb, TEAL_ATTR_PID, req->pid) ||
        nla_put_string(skb, TEAL_ATTR_PROGRAM, req->program[0] ? req->program : "-") ||
        nla_put_string(skb, TEAL_ATTR_ACTION, req->action[0] ? req->action : "-") ||
        nla_put_string(skb, TEAL_ATTR_TARGET, req->target[0] ? req->target : "-") ||
        nla_put_u32(skb, TEAL_ATTR_TARGET_DEV, req->target_dev) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_TARGET_INO, req->target_ino, TEAL_ATTR_UNSPEC) ||
        nla_put_string(skb, TEAL_ATTR_NEW_TARGET, req->new_target[0] ? req->new_target : "-") ||
        nla_put_u32(skb, TEAL_ATTR_NEW_TARGET_DEV, req->new_target_dev) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_NEW_TARGET_INO, req->new_target_ino, TEAL_ATTR_UNSPEC))
        goto fail;
    genlmsg_end(skb, hdr);
    rc = genlmsg_unicast(&init_net, skb, portid);
    return teal_info_send_result(teal_info_stats, TEAL_INFO_EPOCH_MISMATCH,
                                 teal_info_unicast_result(rc), rc);
fail:
    nlmsg_free(skb);
    return teal_info_send_result(teal_info_stats, TEAL_INFO_EPOCH_MISMATCH,
                                 TEAL_INFO_ENCODE_FAILED, -EMSGSIZE);
}

/*
 * 【送信ヘルパー】REQ (承認依頼 / 監査ログ) メッセージの送信
 * 対象: Slow Path (ENFORCEモードの判定待ち、およびAUDITモードのログ送出)
 */
static int teal_genl_send_req(struct teal_request *req)
{
    struct sk_buff *skb;
    void *hdr;
    u32 portid = (u32)atomic_read(&teal_daemon_rx_portid);
    int rc;

    /* RX/TX両方の登録が必要 */
    if (portid == 0 ||
        atomic_read(&teal_daemon_tx_portid) == 0) {
        pr_debug("TEAL: No daemon registered. Allowing request by default.\n");
        return -ENOTCONN;
    }

    /* メッセージバッファの確保 (最大属性サイズを見積もって NLMSG_DEFAULT_SIZE を使用) */
    skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_ATOMIC);
    if (!skb)
        return -ENOMEM;

    /* Netlinkヘッダの構築 (Command: TEAL_CMD_REQ) */
    hdr = genlmsg_put(skb, 0, atomic_inc_return(&teal_nl_seq), &teal_nl_family, 0, TEAL_CMD_REQ);
    if (!hdr) {
        nlmsg_free(skb);
        return -EMSGSIZE;
    }

    /* The captured epoch and lane are mandatory. Never substitute the
     * current epoch here: sending can race with a mode/policy commit. */
    if (nla_put_u32(skb, TEAL_ATTR_REQ_EPOCH, req->request_epoch) ||
        nla_put_u32(skb, TEAL_ATTR_FLAGS, req->flags) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_TRANS_ID, req->id, TEAL_ATTR_UNSPEC)) {
        genlmsg_cancel(skb, hdr);
        nlmsg_free(skb);
        return -EMSGSIZE;
    }

    if (req->rim_role != TEAL_RIM_NONE &&
        (nla_put_u8(skb, TEAL_ATTR_RIM_ROLE, req->rim_role) ||
         nla_put_u64_64bit(skb, TEAL_ATTR_RIM_GENERATION,
                           req->rim_generation, TEAL_ATTR_UNSPEC))) {
        genlmsg_cancel(skb, hdr);
        nlmsg_free(skb);
        return -EMSGSIZE;
    }

    rc = 0;
    /* TLVデータのパッキング (文字列のエスケープ不要！) */
    rc |= nla_put_u32(skb, TEAL_ATTR_PID, req->pid);
    rc |= nla_put_u32(skb, TEAL_ATTR_PPID, req->ppid);
    rc |= nla_put_u32(skb, TEAL_ATTR_SESSIONID, req->sessionid);
    rc |= nla_put_u32(skb, TEAL_ATTR_AUDIT_SESSIONID, req->audit_sessionid);
    rc |= nla_put_u32(skb, TEAL_ATTR_LOGINUID, req->loginuid);
    rc |= nla_put_u32(skb, TEAL_ATTR_UID, req->uid);
    rc |= nla_put_u32(skb, TEAL_ATTR_GID, req->gid);
    
    rc |= nla_put_u32(skb, TEAL_ATTR_PROG_DEV, req->prog_dev);
    rc |= nla_put_u64_64bit(skb, TEAL_ATTR_PROG_INO, req->prog_ino, TEAL_ATTR_UNSPEC);
    rc |= nla_put_string(skb, TEAL_ATTR_PROGRAM, req->program[0] ? req->program : "-");
    
    rc |= nla_put_u32(skb, TEAL_ATTR_TARGET_DEV, req->target_dev);
    rc |= nla_put_u64_64bit(skb, TEAL_ATTR_TARGET_INO, req->target_ino, TEAL_ATTR_UNSPEC);
    rc |= nla_put_string(skb, TEAL_ATTR_TARGET, req->target[0] ? req->target : "-");

    // RENAME用の移動先コンテキストをパッキング
    rc |= nla_put_u32(skb, TEAL_ATTR_NEW_TARGET_DEV, req->new_target_dev);
    rc |= nla_put_u64_64bit(skb, TEAL_ATTR_NEW_TARGET_INO, req->new_target_ino, TEAL_ATTR_UNSPEC);
    rc |= nla_put_string(skb, TEAL_ATTR_NEW_TARGET, req->new_target[0] ? req->new_target : "-");

    rc |= nla_put_u32(skb, TEAL_ATTR_SCRIPT_DEV, req->script_dev);
    rc |= nla_put_u64_64bit(skb, TEAL_ATTR_SCRIPT_INO, req->script_ino, TEAL_ATTR_UNSPEC);
    rc |= nla_put_string(skb, TEAL_ATTR_SCRIPT, req->script[0] ? req->script : "-");
    
    rc |= nla_put_string(skb, TEAL_ATTR_APPLET, req->applet[0] ? req->applet : "-");
    rc |= nla_put_string(skb, TEAL_ATTR_ACTION, req->action[0] ? req->action : "-");
    
    /* Alpha版のダミー送信 */
    rc |= nla_put_string(skb, TEAL_ATTR_LSM_LABEL, "-");
    rc |= nla_put_string(skb, TEAL_ATTR_ARGS_HEAD, req->args_head[0] ? req->args_head : "");
    

    // ========================================================================
    // カレントプロセスからのTTY情報の安全な抽出とパッキング
    // ========================================================================
    struct tty_struct *tty = get_current_tty();
    if (tty) {
        // tty_name() は文字列(const char *)を直接返す
        const char *t_name = tty_name(tty);

        // 文字列としてNetlinkパケットに詰め込む (安全のためNULLチェックを入れる)
        rc |= nla_put_string(skb, TEAL_ATTR_SESSION_TTY, t_name ? t_name : "");

        // ★超重要: get_current_tty() で取得した参照カウントを必ず減らす！
        tty_kref_put(tty); 
    } else {
        // TTYを持たないバックグラウンドプロセス (cron, デーモン等) の場合は空文字列を送る
        rc |= nla_put_string(skb, TEAL_ATTR_SESSION_TTY, "");
    }
    // ========================================================================

    if (rc && req->rim_role != TEAL_RIM_NONE) {
        genlmsg_cancel(skb, hdr);
        nlmsg_free(skb);
        return -EMSGSIZE;
    }

    genlmsg_end(skb, hdr);

    if (req->rim_role != TEAL_RIM_NONE) {
        rc = teal_rim_send_target(req, &portid);
        if (rc) {
            nlmsg_free(skb);
            return rc;
        }
    }

    /* teald のポートへ直接発射 (Unicast) */
    rc = genlmsg_unicast(&init_net, skb, portid);
    return rc;
}

/*
 * 【送信ヘルパー】INFO のチケット消費・期限切れサブタイプ
 * 対象: Fast Path (CONSUMED / EXPIRED)
 */
static int teal_genl_send_info(struct teal_log_entry *log)
{
    struct sk_buff *skb;
    void *hdr;
    u32 portid = atomic_read(&teal_daemon_rx_portid);
    enum teal_info_evt evt = log->type == TICKET_CONSUMED ?
                             TEAL_INFO_TICKET_CONSUMED :
                             TEAL_INFO_TICKET_EXPIRED;
    int rc;

    if (portid == 0)
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_NO_RECEIVER, -ESRCH);

    /* Fast Path から呼ばれるため、GFP_ATOMIC で高速に確保 */
    skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_ATOMIC);
    if (!skb)
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_SKB_ALLOC_FAILED, -ENOMEM);

    hdr = genlmsg_put(skb, 0, atomic_inc_return(&teal_nl_seq), &teal_nl_family, 0, TEAL_CMD_INFO);
    if (!hdr) {
        nlmsg_free(skb);
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_ENCODE_FAILED, -EMSGSIZE);
    }

    /* v7 INFO: all fields are mandatory; never send a partial observation. */
    if (nla_put_u8(skb, TEAL_ATTR_INFO_EVT, evt) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_TICKET_ID, log->ticket_id, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(skb, TEAL_ATTR_EPOCH, log->epoch) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_EVENT_TIME_NS, log->event_time_ns, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(skb, TEAL_ATTR_UID, log->uid) ||
        nla_put_u32(skb, TEAL_ATTR_USES_LEFT, log->uses_left_snapshot) ||
        nla_put_u32(skb, TEAL_ATTR_PROG_DEV, log->org_dev) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_PROG_INO, log->org_ino, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(skb, TEAL_ATTR_TARGET_DEV, log->obj_dev) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_TARGET_INO, log->obj_ino, TEAL_ATTR_UNSPEC) ||
        nla_put_u32(skb, TEAL_ATTR_NEW_TARGET_DEV, log->new_obj_dev) ||
        nla_put_u64_64bit(skb, TEAL_ATTR_NEW_TARGET_INO, log->new_obj_ino, TEAL_ATTR_UNSPEC)) {
        genlmsg_cancel(skb, hdr);
        nlmsg_free(skb);
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_ENCODE_FAILED, -EMSGSIZE);
    }

    genlmsg_end(skb, hdr);

    rc = genlmsg_unicast(&init_net, skb, portid);
    return teal_info_send_result(teal_info_stats, evt,
                                 teal_info_unicast_result(rc), rc);
}

/* No re-routing to a replacement daemon. The lock is released before
 * allocation/encoding and unicast; a receiver must still verify generation
 * because a registration can change after the final check.
 */
static bool teal_rim_final_receiver_current(
    const struct teal_rim_final_snapshot *a)
{
    unsigned long flags;
    struct teal_rim_runtime runtime;
    bool matches;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    runtime = teal_rim_runtime_locked();
    matches = teal_rim_final_receiver_matches(a, runtime.generation,
                            (u32)atomic_read(&teal_daemon_rx_portid));
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    return matches;
}

static int teal_genl_send_rim_final(const struct teal_rim_final_snapshot *a)
{
    const enum teal_info_evt evt = TEAL_INFO_RIM_FINAL;
    struct sk_buff *skb;
    void *hdr;
    int rc;

    if (!a->event_id)
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_ENCODE_FAILED, -EOVERFLOW);
    if (!teal_rim_final_receiver_current(a))
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_NO_RECEIVER, -ESRCH);
    skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_ATOMIC);
    if (!skb)
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_SKB_ALLOC_FAILED, -ENOMEM);
    hdr = genlmsg_put(skb, 0, atomic_inc_return(&teal_nl_seq),
                      &teal_nl_family, 0, TEAL_CMD_INFO);
    if (!hdr) {
        nlmsg_free(skb);
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_ENCODE_FAILED, -EMSGSIZE);
    }
    rc = teal_rim_final_encode(skb, a);
    if (rc) {
        genlmsg_cancel(skb, hdr);
        nlmsg_free(skb);
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_ENCODE_FAILED, rc);
    }
    genlmsg_end(skb, hdr);
    if (!teal_rim_final_receiver_current(a)) {
        nlmsg_free(skb);
        return teal_info_send_result(teal_info_stats, evt,
                                     TEAL_INFO_NO_RECEIVER, -ESRCH);
    }
    rc = genlmsg_unicast(&init_net, skb, a->selection.rx_portid);
    return teal_info_send_result(teal_info_stats, evt,
                                 teal_info_unicast_result(rc), rc);
}

// --- LSM フック実装 ---

static atomic_t teal_disabled = ATOMIC_INIT(0);

static inline bool teal_is_disabled(void)
{
    return atomic_read(&teal_disabled) != 0;
}

static inline void teal_disable_once(const char *why)
{
    if (atomic_cmpxchg(&teal_disabled, 0, 1) == 0) {
        pr_err("TEAL: disabled for safety: %s\n", why);
        pr_err("TEAL: TEAL is configured as a standalone LSM. "
               "Do not stack with other LSMs that use task->security.\n");
    }
}

// ------------------------------
// bypass 判定
// ------------------------------

static inline bool teal_should_bypass_current(void)
{
    if (teal_daemon_is_current_owner())
        return true;
    if (current->flags & PF_KTHREAD)
        return true;
    return false;
}

static inline bool teal_should_bypass_all(void)
{
    struct file *exe;

    if (teal_is_disabled()) return true;
    if (!READ_ONCE(teal_decision_maker)) {
        return true;
    }
    if (teal_should_bypass_current()) return true;

    // 実行元を持たない特殊コンテキスト（終了処理中など）は保護対象外として許可
    exe = get_task_exe_file(current);
    if (!exe) return true;
    fput(exe);  // チェックするだけなのでスグ返す

    return false;
}

/* Fast Path only checks cached ticket conditions. PAM and login context
 * are evaluated by teald when the first Slow Path request is authorized.
 * No session registry lookup is permitted on a cache hit.
 */
/* Both file and socket ticket checks must enforce the same UID semantics.
 * The REQ sends the effective UID in init_user_ns, not the real UID.
 */
static bool teal_ticket_uid_matches(
    const struct teal_ticket_add_payload *ticket)
{
    if (ticket->uid == U32_MAX ||
        (ticket->flags & TEAL_TICKET_FLG_SILENT_IO))
        return true;

    return ticket->uid ==
        from_kuid_munged(&init_user_ns, current_euid());
}

/* RCU keeps the matched ticket alive. Serialize only the authorization
 * commit (including the optional bake), not lookup or INFO transmission.
 * MODE_SWITCH/POLICY_UPDATE and disconnect share this state lock.
 * A hit committed before publication may finish afterwards; a candidate
 * committed after publication must satisfy the new epoch and READY.
 */
static int teal_commit_matched_ticket(struct teal_ticket_add_payload *ticket,
                                      enum teal_event_type ev, u64 *event_time_ns)
{
    unsigned long flags;
    int uses;

    spin_lock_irqsave(&teal_daemon_state_lock, flags);
    uses = teal_ticket_commit_use(ticket,
                   (u32)atomic_read(&teal_current_epoch),
                   atomic_read(&teal_daemon_ready) &&
                   !teal_mode_transition_pending,
                   ktime_get_real_seconds());
    if (uses >= 0 && ev != TEAL_EVENT_EXECUTE)
        teal_bake_ticket_flags_locked(ticket);
    /* Record commit time only for an observation we would already emit.
     * No clock read on silent/non-terminal standard or reserved ID0 hits. */
    if (teal_ticket_consumption_logged(ticket, uses))
        *event_time_ns = ktime_get_real_ns();
    spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
    return uses;
}

static bool is_ticket_matched(struct teal_ticket_add_payload *ticket, u64 now,
                             struct inode *obj_inode, struct teal_id_pair *org_id,
                             enum teal_event_type ev, struct teal_id_pair *new_id)
{
    u32 current_epoch = (u32)atomic_read(&teal_current_epoch);

    if (!atomic_read(&teal_daemon_ready) || current_epoch == 0 ||
        READ_ONCE(ticket->epoch) != current_epoch) {
        return false;
    }

    // A) 有効期限チェック
    if (now > ticket->expires_at) {
        return false;
    }

    // B) 回数制限チェック (0なら無効)
    if (atomic_read(&ticket->uses_left) == 0) {
        return false;
    }

    // C) Cached ticket subject UID check (no login session revalidation)
    if (!teal_ticket_uid_matches(ticket))
        return false;

    // D) Operation チェック
    if ((ticket->op & ev) == 0) {
        return false;
    }

    // E) Object (ターゲットファイル) の一致確認
    if (ticket->obj.ino != obj_inode->i_ino || 
        ticket->obj.dev != obj_inode->i_sb->s_dev) {
        return false;
    }

    // E-2) evがTEAL_EVENT_RENAMEの時は、移動先の識別子も一致確認を行う
    if (ev == TEAL_EVENT_RENAME) {
        // 呼び出し側から移動先の情報が提供されていない、もしくはチケット側に移動先情報がセットされていない場合は不一致
        if (!new_id || ticket->new_obj.ino == 0 || ticket->new_obj.dev == 0)
            return false;

        if (ticket->new_obj.ino != new_id->ino ||
            ticket->new_obj.dev != new_id->dev)
            return false;
    }

    // F) Origin (実行プロセス) の一致確認
    if (ticket->org.ino != org_id->ino || 
        ticket->org.dev != org_id->dev) {
        return false;
    }

    // G) Script の一致確認
    if (ticket->script.ino != 0 && ticket->script.dev != 0) {
        pr_warn_ratelimited("TEAL: Script support will be implemented in the Beta version.");
        return false; 
    }

    return true;
}

#define TEAL_TICKET_FLG_PARENT_MATCH  (1U << 4) // 親ディレクトリ包括チケットフラグ

/**
 * __check_ticket_for_inode - 特定の1つの inode に対するチケット検索・消費処理
 * @is_parent_check: 親ディレクトリとしての照合かどうかのフラグ
 */
static bool __check_ticket_for_inode(struct inode *target_inode, enum teal_event_type ev,
                                     struct teal_id_pair *new_id, bool is_parent_check)
{
    struct teal_task_meta *meta;
    struct teal_id_pair *org_id;
    struct teal_id_pair key;
    struct rhlist_head *list, *tmp;
    struct teal_inode_cache *entry;
    u64 now;
    bool match = false;

    if (!target_inode) return false;

    meta = teal_task_meta_current();
    if (!meta) return false;
    org_id = &meta->program_id;

    now = ktime_get_real_seconds();

    key.dev = target_inode->i_sb->s_dev;
    key.ino = target_inode->i_ino;

    rcu_read_lock();
    list = rhltable_lookup(&teal_ticket_ht, &key, teal_cache_params);

    rhl_for_each_entry_rcu(entry, tmp, list, node) {
        struct teal_ticket_add_payload *ticket = entry->ticket;

        if (is_parent_check &&
            !(ticket->flags & TEAL_TICKET_FLG_PARENT_MATCH))
            continue;

        if (!is_ticket_matched(ticket, now, target_inode,
                               org_id, ev, new_id))
            continue;

        u64 event_time_ns = 0;
        int current_uses = teal_commit_matched_ticket(ticket, ev, &event_time_ns);

        if (current_uses >= 0) {
            match = true;
            if (ticket->ticket_id == 0)
                break;

            if (teal_ticket_consumption_logged(ticket, current_uses)) {
                struct teal_log_entry *log =
                    teal_info_alloc_log(TEAL_INFO_TICKET_CONSUMED);
                if (log) {
                    teal_fill_ticket_info(log, ticket, TICKET_CONSUMED,
                                          (u32)current_uses, event_time_ns);

                    teal_genl_send_info(log);
                    kfree(log);
                }
            }
            break;
        }
    }
    rcu_read_unlock();

    return match;
}

#define TEAL_MAX_PARENT_TRAVERSE 8  // 遡る親階層の最大深さ（4〜8階層）

/**
 * teal_check_ticket_match - ターゲット自身および親ディレクトリ群（最大8階層）のチケットを検証
 * @obj_inode: アクセス対象ファイルの inode
 * @dentry: 対象ファイルの dentry（親を遡るために使用。NULL の場合は自身のみ照合）
 * @ev: イベントタイプ
 * @new_id: リネーム用 (通常は NULL)
 */
static bool teal_check_ticket_match(struct inode *obj_inode, struct dentry *dentry,
                                    enum teal_event_type ev, struct teal_id_pair *new_id)
{
    // 1. ファイル自身のチケット照合 (最優先・O(1))
    if (__check_ticket_for_inode(obj_inode, ev, new_id, false)) {
        return true;
    }

    // 2. ヒットしなかった場合、親・祖父・曾祖父ディレクトリ...の包括チケット照合
    if (dentry) {
        struct dentry *curr = dentry;
        int depth = 0;

        // ルートに達するか、上限（8階層）に達するまで親を辿る
        while (curr && !IS_ROOT(curr) && depth < TEAL_MAX_PARENT_TRAVERSE) {
            struct dentry *parent = curr->d_parent;
            struct inode *p_inode;

            if (!parent || parent == curr)
                break;

            p_inode = d_inode(parent);
            if (p_inode && p_inode != obj_inode) {
                // 親包括フラグ (TEAL_TICKET_FLG_PARENT_MATCH) を持つチケットと照合
                if (__check_ticket_for_inode(p_inode, ev, new_id, true)) {
                    return true; // 包括許可ヒット！即時 Fast Path 通過
                }
            }

            curr = parent;
            depth++;
        }
    }

    return false;
}

static DECLARE_DELAYED_WORK(teal_gc_work, teal_gc_worker);

// GCワーカー関数の本体
static void teal_gc_worker(struct work_struct *work)
{
    struct teal_ticket_add_payload *ticket, *tmp;
    struct teal_log_entry *log;
    struct teal_log_entry *log_tmp;
    LIST_HEAD(log_list);

    u64 now = ktime_get_real_seconds();
    u32 current_epoch;

    /*
     * TICKET_ADD / POLICY_UPDATE / GC の直列化
     */
    mutex_lock(&teal_ticket_update_mutex);

    current_epoch = (u32)atomic_read(&teal_current_epoch);

    list_for_each_entry_safe(ticket, tmp, &teal_ticket_list, list) {

        bool epoch_mismatch =
            ticket->epoch != current_epoch;

        bool expired =
            now > ticket->expires_at;

        bool consumed =
            atomic_read(&ticket->uses_left) == 0;

        if (!epoch_mismatch && !expired && !consumed)
            continue;

        /*
         * 有効期限切れの場合のみ EXPIRED ログを生成
         */
        if (!epoch_mismatch &&
            expired &&
            !consumed &&
            ticket->ticket_id != 0 &&
            ticket->audit_flags != 1) {

            log = teal_info_alloc_log(TEAL_INFO_TICKET_EXPIRED);

            if (log) {
                memset(log, 0, sizeof(*log));

                teal_fill_ticket_info(log, ticket, TICKET_EXPIRED,
                                      (u32)atomic_read(&ticket->uses_left),
                                      ktime_get_real_ns());

                list_add_tail(&log->list, &log_list);
            }
        }

        /*
         * ハッシュテーブルから削除
         */
        if (ticket->cache_entry) {
            struct teal_inode_cache *entry = ticket->cache_entry;
            int ret;

            ret = rhltable_remove(
                &teal_ticket_ht,
                &entry->node,
                teal_cache_params
            );

            if (ret) {
                pr_err_ratelimited(
                    "TEAL: GC rhltable_remove failed: %d\n",
                    ret
                );
                continue;
            }

            kfree_rcu(entry, rcu);
        }

        list_del(&ticket->list);
        kfree_rcu(ticket, rcu);
    }

    mutex_unlock(&teal_ticket_update_mutex);

    /*
     * Netlink送信はロック解除後に実行
     */
    list_for_each_entry_safe(log, log_tmp, &log_list, list) {
        list_del(&log->list);
        teal_genl_send_info(log);
        kfree(log);
    }

    queue_delayed_work(
        teal_wq,
        &teal_gc_work,
        msecs_to_jiffies(60000)
    );
}

/* bprm_check_securityで候補情報を記録する。実行元の現行値は触らない。 */
static void teal_exec_meta_stage(const char *program, const char *script,
                                 const char *args, dev_t prog_dev,
                                 unsigned long prog_ino)
{
    struct teal_task_meta *m = teal_task_meta_current();

    if (!m || m->magic != TEAL_TASK_META_MAGIC)
        return;

    WRITE_ONCE(m->pending_exec_valid, false);
    strscpy(m->pending_program, program ? program : "-",
            sizeof(m->pending_program));
    strscpy(m->pending_script, script ? script : "-",
            sizeof(m->pending_script));
    strscpy(m->pending_args, args ? args : "-",
            sizeof(m->pending_args));
    m->pending_program_id.dev = prog_dev;
    m->pending_program_id.ino = prog_ino;
    m->pending_script_id.dev = 0;
    m->pending_script_id.ino = 0;
    WRITE_ONCE(m->pending_exec_valid, true);
}

/* 資格情報がcommitされた実行移行時にのみ、旧権限を失効させる。 */
static void teal_bprm_committed_creds(const struct linux_binprm *bprm)
{
    struct teal_task_meta *m = teal_task_meta_current();

    if (!m || m->magic != TEAL_TASK_META_MAGIC)
        return;

    /* execによる別プログラムへのSelf-Baking権限の持ち越しを禁止 */
    atomic64_set(&m->privilege_state, 0);

    if (READ_ONCE(m->pending_exec_valid)) {
        strscpy(m->program, m->pending_program, sizeof(m->program));
        strscpy(m->script, m->pending_script, sizeof(m->script));
        strscpy(m->args_head, m->pending_args, sizeof(m->args_head));
        m->program_id = m->pending_program_id;
        m->script_id = m->pending_script_id;
    } else {
        /* check hookを通らない特殊経路のフェイルセーフ */
        struct inode *inode = bprm && bprm->file ?
                              file_inode(bprm->file) : NULL;
        strscpy(m->program, bprm && bprm->filename ?
                bprm->filename : "-", sizeof(m->program));
        strscpy(m->script, "-", sizeof(m->script));
        strscpy(m->args_head, "-", sizeof(m->args_head));
        m->program_id.dev = inode ? inode->i_sb->s_dev : 0;
        m->program_id.ino = inode ? inode->i_ino : 0;
        m->script_id.dev = 0;
        m->script_id.ino = 0;
    }

    WRITE_ONCE(m->pending_exec_valid, false);
}

static int teal_task_alloc(
    struct task_struct *task,
    unsigned long clone_flags)
{
    struct teal_task_meta *child_m;
    struct teal_task_meta *parent_m;
    u64 inherited_state;
    unsigned long irqflags;

    child_m = teal_task_meta_of(task);
    if (!child_m)
        return -ENOMEM;

    parent_m = teal_task_meta_current();

    /*
     * LSMが割り当てたTEAL領域を初期化
     * task->security自体は変更しない
     */
    memset(child_m, 0, sizeof(*child_m));

    child_m->magic = TEAL_TASK_META_MAGIC;

    strscpy(child_m->program, "-",
            sizeof(child_m->program));
    strscpy(child_m->script, "-",
            sizeof(child_m->script));
    strscpy(child_m->args_head, "-",
            sizeof(child_m->args_head));

    atomic64_set(&child_m->privilege_state, 0);

    /*
     * 親タスクから実行元情報を継承
     */
    if (parent_m &&
        parent_m->magic == TEAL_TASK_META_MAGIC) {

        strscpy(child_m->program,
                parent_m->program,
                sizeof(child_m->program));

        strscpy(child_m->script,
                parent_m->script,
                sizeof(child_m->script));

        strscpy(child_m->args_head,
                parent_m->args_head,
                sizeof(child_m->args_head));

        child_m->program_id = parent_m->program_id;
        child_m->script_id = parent_m->script_id;

        /* Commit inheritance under the same lock as epoch/READY changes.
         * Keep program identity inheritance independent of baked flags.
         */
        if ((u32)atomic64_read(&parent_m->privilege_state) &
            TEAL_TICKET_FLG_INHERIT) {
            spin_lock_irqsave(&teal_daemon_state_lock, irqflags);
            inherited_state = teal_baked_inherit_state(
                (u64)atomic64_read(&parent_m->privilege_state),
                (u32)atomic_read(&teal_current_epoch),
                atomic_read(&teal_daemon_ready),
                teal_mode_transition_pending);
            atomic64_set(&child_m->privilege_state, (s64)inherited_state);
            spin_unlock_irqrestore(&teal_daemon_state_lock, irqflags);
        }
    }

    return 0;
}

static void teal_get_bprm_args_head(struct linux_binprm *bprm, char *out, size_t out_len)
{
    int ret;
    int argc;
    size_t i;

    if (!out || out_len == 0)
        return;

    out[0] = '\0';
    if (!bprm || bprm->argc <= 0 || !bprm->mm) {
        strscpy(out, "-", out_len);
        return;
    }

    /*
     * bprm_check 時点の current->mm は親プロセス (bash 等) のままなので、
     * copy_from_user ではなく、新プロセスの bprm->mm を直接読み出せる access_remote_vm を使う。
     */
    ret = access_remote_vm(bprm->mm, bprm->p, out, out_len - 1, 0);
    if (ret <= 0) {
        strscpy(out, "-", out_len);
        return;
    }

    out[ret] = '\0';

    /*
     * スタック上の引数は "arg0\0arg1\0arg2\0..." と連続して格納されている。
     * argc 個分の境界 '\0' をスペース ' ' に置き換えて 1 つの引数文字列に整形する。
     */
    argc = bprm->argc;
    for (i = 0; i < (size_t)ret - 1; i++) {
        if (out[i] == '\0') {
            argc--;
            if (argc <= 0) {
                /* 全引数の終端に到達（環境変数領域まで巻き込まないようにここで打ち切る） */
                out[i] = '\0';
                break;
            }
            out[i] = ' ';
        }
    }
    out[out_len - 1] = '\0';
}

static int teal_bprm_check(struct linux_binprm *bprm)
{
    int rc = 0;
    char args_buf[TEAL_ARGS_MAX] = "-";
    char *buf = NULL;
    const char *target = "unknown";
    const char *exec_path = "-";
    const char *script_path = "-";
    dev_t prog_dev = 0;
    unsigned long prog_ino = 0;
    struct teal_task_meta *meta;
    struct teal_rs_ctx rctx;

    if (!bprm || !bprm->file)
        return 0;

    /* check時点の実行元を保持してEXEC判定に使う */
    meta = teal_task_meta_current();
    if (meta && meta->magic == TEAL_TASK_META_MAGIC) {
        exec_path = meta->program;
        script_path = meta->script;
    }

    prog_dev = file_inode(bprm->file)->i_sb->s_dev;
    prog_ino = file_inode(bprm->file)->i_ino;

    buf = __getname();
    if (buf) {
        char *p = d_path(&bprm->file->f_path, buf, PATH_MAX);
        if (!IS_ERR(p))
            target = p;
    } else if (bprm->filename) {
        target = bprm->filename;
    }

    teal_get_bprm_args_head(bprm, args_buf, sizeof(args_buf));

    if (!teal_should_bypass_all() &&
        !teal_check_ticket_match(file_inode(bprm->file), NULL,
                                 TEAL_EVENT_EXECUTE, NULL)) {
        rctx.target = target;
        rctx.program = exec_path;
        rctx.script = script_path;
        rctx.args = args_buf;
        rctx.target_dev = prog_dev;
        rctx.target_ino = prog_ino;

        rc = teal_decision_maker(TEAL_EVENT_EXECUTE, (void *)&rctx);
    }

    if (rc == 0) {
        /* 複数回checkされた場合は最後の許可候補で更新する */
        teal_exec_meta_stage(target, "-", args_buf, prog_dev, prog_ino);
    } else if (meta && meta->magic == TEAL_TASK_META_MAGIC) {
        WRITE_ONCE(meta->pending_exec_valid, false);
    }

    if (buf)
        __putname(buf);
    return rc;
}

static inline int teal_event_from_file_open(const struct file *file, enum teal_event_type *out_ev)
{
    if (file->f_mode & FMODE_WRITE) {
        *out_ev = TEAL_EVENT_WRITE;
        return 0;
    }
    if (file->f_mode & FMODE_READ) {
        *out_ev = TEAL_EVENT_READ;
        return 0;
    }
    return -EINVAL;
}

static inline void teal_free_path_buf(char *buf)
{
    if (buf)
        __putname(buf);
}

static inline char *teal_resolve_path_alloc(const struct file *file, char **out_buf)
{
    char *buf = __getname();
    char *p;

    if (!buf)
        return ERR_PTR(-ENOMEM);

    p = d_path(&file->f_path, buf, PATH_MAX);
    if (IS_ERR(p)) {
        __putname(buf);
        return p; 
    }

    *out_buf = buf;
    return p;
}

#include <linux/magic.h>

static int teal_file_open(struct file *file)
{
    int rc = 0;
    enum teal_event_type ev;
    const char *exec_path = "-";
    const char *script_path = "-";
    char *buf = NULL;
    const char *target_path = "unknown";
    
    struct inode *inode;
    dev_t target_dev = 0;
    unsigned long target_ino = 0;

    // ==========================================================
    // 0. 最優先: TEAL全体がバイパスモードなら一切の処理をスキップ
    // ==========================================================
    if (teal_should_bypass_all()) return 0;

    if (!file) return 0;
    inode = file_inode(file);
    if (!inode || !inode->i_sb) return 0;

    // 対象のファイルシステム(マジックナンバー)を取得
    unsigned long magic = inode->i_sb->s_magic;

    // ==========================================================
    // 【Tier 1】全プロセス無条件バイパス (システム維持のため必須)
    // ==========================================================
    if (magic == PIPEFS_MAGIC || magic == ANON_INODE_FS_MAGIC ||
        (S_ISCHR(inode->i_mode) && MAJOR(inode->i_rdev) == 1 && 
         (MINOR(inode->i_rdev) == 3 || MINOR(inode->i_rdev) == 5 || MINOR(inode->i_rdev) == 7))) {
        /* 
         * 1:3 = /dev/null
         * 1:5 = /dev/zero
         * 1:7 = /dev/full
         * これらは情報漏洩やシステム破壊のリスクがないため無条件許可する。
         */
        return 0; 
    }

    // ==========================================================
    // 【Tier 2】SILENT_IO 特権プロセス専用バイパス (v1.9)
    // ==========================================================
    /* Resolve eligibility before the final Self-Baking authorization. */
    if ((magic == TMPFS_MAGIC || magic == SOCKFS_MAGIC ||
         magic == PROC_SUPER_MAGIC || (file->f_flags & O_TMPFILE)) &&
        teal_baked_allows(TEAL_TICKET_FLG_SILENT_IO))
        return 0;

    // ==========================================================
    // 3. 従来のキャッシュ判定 (T-000000000 や 通常の許可キャッシュ)
    // ==========================================================
    if (teal_event_from_file_open(file, &ev) != 0) {
        return 0; 
    }

    // ★ dentry を渡すことで、内部で自身＋最大8階層の親を高速検証
    if (teal_check_ticket_match(inode, file->f_path.dentry, ev, NULL)) {
        return 0; // キャッシュヒットにより即時許可！
    }

    // ==========================================================
    // 4. Slow Path (パスを解決して teald へ送信)
    // ==========================================================
    const char *args = "-";
    struct teal_task_meta *meta = teal_task_meta_current();
    if (meta) {
        if (meta->program[0] != '\0')   exec_path = meta->program;
        if (meta->script[0] != '\0')    script_path = meta->script;
        if (meta->args_head[0] != '\0') args = meta->args_head;
    }

    char *p = teal_resolve_path_alloc(file, &buf); 
    if (!IS_ERR_OR_NULL(p)) {
        target_path = p;
    }

    // 上で inode は取得済みなので再利用
    target_dev = inode->i_sb->s_dev;
    target_ino = inode->i_ino;

    struct teal_rs_ctx rctx = {
        .target     = target_path,
        .program    = exec_path,
        .script     = script_path,
        .args       = args,
        .target_dev = target_dev,
        .target_ino = target_ino,
    };
    
    rc = teal_decision_maker(ev, (void *)&rctx);

    if (buf) {
        teal_free_path_buf(buf);
    }
    
    return rc;
}

static int teal_sockaddr_to_string(const struct sockaddr *sa, int addrlen,
                                   char *out, size_t out_len)
{
    if (!out || out_len == 0)
        return -EINVAL;

    strscpy(out, "-", out_len);

    /* AF_UNIX may be shorter than struct sockaddr (e.g. short paths). */
    if (!sa || addrlen < sizeof(sa->sa_family))
        return -EINVAL;

    switch (sa->sa_family) {
    case AF_UNIX: {
        const struct sockaddr_un *sun = (const struct sockaddr_un *)sa;
        const size_t path_offset = offsetof(struct sockaddr_un, sun_path);
        size_t path_len, len;

        if ((size_t)addrlen <= path_offset ||
            (size_t)addrlen > sizeof(struct sockaddr_un))
            return -EINVAL;

        path_len = (size_t)addrlen - path_offset;

        /* Only filesystem pathname sockets; abstract/unnamed are excluded. */
        if (sun->sun_path[0] == '\0')
            return -EOPNOTSUPP;

        /* addrlen is authoritative; sun_path need not be NUL-terminated. */
        len = strnlen(sun->sun_path, path_len);
        if (!len)
            return -EINVAL;
        if (len >= out_len)
            return -ENAMETOOLONG;

        memcpy(out, sun->sun_path, len);
        out[len] = '\0';
        return 0;
    }
    case AF_INET: {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        char ip[INET_ADDRSTRLEN];

        if (addrlen < (int)sizeof(*sin))
            return -EINVAL;
        snprintf(ip, sizeof(ip), "%pI4", &sin->sin_addr);
        snprintf(out, out_len, "%s:%u", ip, ntohs(sin->sin_port));
        return 0;
    }
    case AF_INET6: {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        char ip[INET6_ADDRSTRLEN];

        if (addrlen < (int)sizeof(*sin6))
            return -EINVAL;
        snprintf(ip, sizeof(ip), "%pI6c", &sin6->sin6_addr);
        snprintf(out, out_len, "[%s]:%u", ip, ntohs(sin6->sin6_port));
        return 0;
    }
    default:
        return -EAFNOSUPPORT;
    }
}

/**
 * ソケット接続(CONNECT)用のキャッシュ検索と自己上書き(Self-Baking)
 */
static bool teal_check_socket_ticket_match(struct socket *sock, struct sockaddr *address, int addrlen, enum teal_event_type ev)
{
    struct teal_task_meta *meta;
    struct teal_id_pair *org_id;
    struct teal_id_pair key;
    struct rhlist_head *list, *tmp;
    struct teal_inode_cache *entry;
    u64 now;
    bool match = false;

    if (!sock || !sock->sk || sock->sk->sk_family != AF_UNIX ||
        !teal_is_abstract_unix_connect(address, addrlen))
        return false;

    meta = teal_task_meta_current();
    if (!meta) return false;
    org_id = &meta->program_id;
    
    now = ktime_get_real_seconds();

    // ==========================================================
    //  キャッシュキーの設定 (abstract UNIX IPC / SubjectOnly用)
    // ==========================================================
    // 現在のアーキテクチャでは、Mozc等のローカルIPCは SubjectOnly ルールとして
    // 評価され、teald は target_dev=0, target_ino=0 でチケットを発行しています。
    // そのため、まずは dev=0, ino=0 をキーとしてキャッシュを探します。
    key.dev = 0;
    key.ino = 0;

    // ==========================================================
    //  O(1) RCU 爆速検索
    // ==========================================================
    rcu_read_lock();
    list = rhltable_lookup(&teal_ticket_ht, &key, teal_cache_params);
    
    rhl_for_each_entry_rcu(entry, tmp, list, node) {

        struct teal_ticket_add_payload *ticket = entry->ticket;
        int current_uses;
        u64 event_time_ns = 0;
        struct teal_log_entry *log;
        u32 current_epoch =
            (u32)atomic_read(&teal_current_epoch);

        if (!atomic_read(&teal_daemon_ready) || current_epoch == 0 ||
            READ_ONCE(ticket->epoch) != current_epoch)
            continue;

        if (!(ticket->flags & TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT))
            continue;

        if (!teal_ticket_uid_matches(ticket))
            continue;

        // ==========================================================
        //  安全なインライン・マッチング (obj_inode を使わない)
        // ==========================================================
        // 1. オペレーション (CONNECT) が許可されているか
        if (!(entry->ticket->op & ev)) continue;
        
        // 2. 有効期限が切れていないか
        if (entry->ticket->expires_at < now) continue;
        
        // 3. 実行元 (Mozcなど) の inode が、チケットの宛先(org)と一致するか
        if (entry->ticket->org.ino != org_id->ino || 
            entry->ticket->org.dev != org_id->dev) continue;

        // ↑ すべての条件をクリアした場合、マッチ成功！

        // ==========================================================
        // 以降は消費(Consume)ロジック
        // ==========================================================
        current_uses = teal_commit_matched_ticket(ticket, ev, &event_time_ns);

        if (current_uses >= 0) {
            match = true;
            if (ticket->ticket_id == 0)
                break;

            if (teal_ticket_consumption_logged(ticket, current_uses)) {
                log = teal_info_alloc_log(TEAL_INFO_TICKET_CONSUMED);
                if (log) {
                    teal_fill_ticket_info(log, ticket, TICKET_CONSUMED,
                                          (u32)current_uses, event_time_ns);

                    teal_genl_send_info(log);
                    kfree(log);
                }
            }
            break; // ループを抜ける
        }
    }
    rcu_read_unlock();

    return match;
}


static int teal_socket_connect(struct socket *sock, struct sockaddr *address, int addrlen)
{
    int rc = 0;
    
    // ★ デフォルトの安全な値を設定
    const char *exec_path = "-";
    const char *script_path = "-";
    const char *args = "-";
    char target[128];
    bool management_socket;

    // ==========================================================
    // 0. 最優先: TEAL全体がバイパスモードなら一切の処理をスキップ
    // ==========================================================
    /* All canonical management STREAM requests are owned by AF_UNIX
     * scope admission once enabled, regardless of current runtime mode.
     * The standard LSM hook remains available to other LSMs.
     */
    if (teal_rim_defer_connect(TEAL_RIM_ENFORCEMENT_ACTIVE, sock,
                               address, addrlen))
        return 0;
    if (teal_should_bypass_all())
        return 0;

    /* Keep these three management endpoints on the Slow Path even when
     * a process has a baked NAMELESS_IPC/SILENT_IO privilege.
     */
    management_socket = teal_is_management_unix_connect(address, addrlen);

    // ==========================================================
    // 【Tier 2】NAMELESS_IPC / SILENT_IO 特権プロセス専用バイパス
    // ==========================================================
    if (!management_socket && sock && sock->sk &&
        sock->sk->sk_family == AF_UNIX &&
        teal_is_abstract_unix_connect(address, addrlen) &&
        teal_baked_allows(TEAL_TICKET_FLG_NAMELESS_IPC |
                          TEAL_TICKET_FLG_SILENT_IO))
        return 0;

    // ==========================================================
    // 3. 明示的な abstract AF_UNIX Ticket のみを照合
    // ==========================================================
    // 名前付きソケットや IP 接続では dev=0/ino=0 を認可に使わない。
    if (!management_socket &&
        teal_is_abstract_unix_connect(address, addrlen) &&
        teal_check_socket_ticket_match(sock, address, addrlen,
                                       TEAL_EVENT_CONNECT)) {
        return 0;
    }

    // ==========================================================
    // 4. Slow Path (パス・アドレスを解決して teald へ送信)
    // ※ ネットワークソケット(IPv4/IPv6)や、特権を持たないプロセスのIPCはここへ落ちる
    // ==========================================================

    // ★ ゼロコピーでの安全な取得
    struct teal_task_meta *meta = teal_task_meta_current();
    if (meta) {
        // NULLチェックを行い、有効ならポインタをコピー
        if (meta->program[0]) exec_path = meta->program;
        if (meta->script[0])  script_path = meta->script;
        if (meta->args_head[0]) args = meta->args_head;
    }

    // ネットワークの宛先はバッファコピーされるため常に安全
    if (teal_sockaddr_to_string(address, addrlen, target, sizeof(target)) != 0) {
        strscpy(target, "-", sizeof(target));
    }

    struct teal_rs_ctx rctx = {
        .target     = target,
        .program    = exec_path,
        .script     = script_path,
        .args       = args,
        .target_dev = 0,
        .target_ino = 0,
    };

    rc = teal_decision_maker(TEAL_EVENT_CONNECT, (void *)&rctx);
    return rc;
}

/**
 * 削除系フックの共通処理（パス解決、サブジェクト抽出、キャッシュ判定、Slow Path転送）
 */
static int teal_handle_path_deletion(const struct path *dir, struct dentry *dentry, enum teal_event_type event_type)
{
    int ret = 0;
    char *page = NULL;
    char *resolved_path = ""; 
    struct path target_path;
    struct teal_rs_ctx ctx;

    // 実行元（サブジェクト）の初期値
    const char *exec_path = "-";
    const char *script_path = "-";
    const char *args = "-";
    struct teal_task_meta *meta;

    // 1. 最優先バイパスチェック
    if (teal_should_bypass_all()) {
        return 0;
    }

    // 2. O(1) Fast Path チェック (チケットキャッシュ判定)
    if (d_is_positive(dentry)) {
        if (teal_check_ticket_match(d_inode(dentry), dentry, event_type, NULL)) {
            return 0;
        }
    }

    // --- ここから下は Slow Path（teald への問い合わせ処理） ---

    // 3. 現在のプロセス(current)の実行元プログラムおよびスクリプト情報を安全に取得
    meta = teal_task_meta_current();
    if (meta) {
        if (meta->program[0])   exec_path = meta->program;
        if (meta->script[0])    script_path = meta->script;
        if (meta->args_head[0]) args = meta->args_head;
    }

    // 4. パス解決用のメモリをヒープから安全に確保
    page = (char *)__get_free_page(GFP_KERNEL);
    if (!page) {
        pr_warn("TEAL: __get_free_page failed in path deletion hook\n");
    }

    // 5. 親のマウント情報と対象のdentryから struct path を再構成
    target_path.mnt = dir->mnt;
    target_path.dentry = dentry;

    // 絶対パスの解決
    if (page) {
        resolved_path = d_path(&target_path, page, PAGE_SIZE);
        if (IS_ERR(resolved_path)) {
            resolved_path = ""; 
        }
    }

    // 6. Rust空間（teal_rs）に引き渡す構造体の完全なパッキング
    memset(&ctx, 0, sizeof(ctx));
    ctx.target = resolved_path;
    ctx.program = exec_path;
    ctx.script = script_path;
    ctx.args = args;

    if (d_is_positive(dentry)) {
        ctx.target_dev = dentry->d_sb->s_dev;
        ctx.target_ino = d_inode(dentry)->i_ino;
    }

    // 7. 登録されたコールバック（Rust側）を呼び出して判定を実行する
    if (teal_decision_maker) {
        ret = teal_decision_maker(event_type, (void *)&ctx);
    }

    // 8. メモリの解放
    if (page) {
        free_page((unsigned long)page);
    }

    return ret;
}

/**
 * ファイル削除フック (unlink)
 */
static int teal_path_unlink(const struct path *dir, struct dentry *dentry)
{
    return teal_handle_path_deletion(dir, dentry, TEAL_EVENT_UNLINK);
}

/**
 * ディレクトリ削除フック (rmdir)
 */
static int teal_path_rmdir(const struct path *dir, struct dentry *dentry)
{
    return teal_handle_path_deletion(dir, dentry, TEAL_EVENT_DELETE);
}

/**
 * リネーム専用の Slow Path 処理（パス解決、両方のメタデータ抽出、teald転送）
 */
static int teal_handle_path_rename_slow(const struct path *old_dir, struct dentry *old_dentry,
                                        const struct path *new_dir, struct dentry *new_dentry)
{
    int ret = 0;
    char *old_page = NULL, *new_page = NULL;
    char *resolved_old = "", *resolved_new = "";
    struct path old_path, new_path;
    struct teal_rs_rename_ctx ctx;

    const char *exec_path = "-";
    const char *script_path = "-";
    const char *args = "-";
    struct teal_task_meta *meta;

    // 1. サブジェクト情報取得
    meta = teal_task_meta_current();
    if (meta) {
        if (meta->program[0])   exec_path = meta->program;
        if (meta->script[0])    script_path = meta->script;
        if (meta->args_head[0]) args = meta->args_head;
    }

    // 2. パス解決用メモリの確保 (2ファイル分必要)
    old_page = (char *)__get_free_page(GFP_KERNEL);
    new_page = (char *)__get_free_page(GFP_KERNEL);

    // 3. struct path の再構成
    old_path.mnt = old_dir->mnt;
    old_path.dentry = old_dentry;
    new_path.mnt = new_dir->mnt;
    new_path.dentry = new_dentry;

    // 4. 絶対パスの解決 (移動元と移動先)
    if (old_page) {
        resolved_old = d_path(&old_path, old_page, PAGE_SIZE);
        if (IS_ERR(resolved_old)) resolved_old = "";
    }
    if (new_page) {
        resolved_new = d_path(&new_path, new_page, PAGE_SIZE);
        if (IS_ERR(resolved_new)) resolved_new = "";
    }

    // 5. 構造体のパッキング
    memset(&ctx, 0, sizeof(ctx));
    ctx.program = exec_path;
    ctx.script = script_path;
    ctx.args = args;

    // 移動元 ID
    if (old_dentry && d_is_positive(old_dentry)) {
        ctx.old_target_dev = old_dentry->d_sb->s_dev;
        ctx.old_target_ino = d_inode(old_dentry)->i_ino;
    }
    ctx.old_target = resolved_old;

    // 移動先 ID
    if (new_dir && new_dir->mnt) {
        ctx.new_target_dev = new_dir->mnt->mnt_sb->s_dev;
        if (new_dentry && d_is_positive(new_dentry)) {
            ctx.new_target_ino = d_inode(new_dentry)->i_ino;
        } else {
            ctx.new_target_ino = 0; // 新規作成リネーム時は 0
        }
    }
    ctx.new_target = resolved_new;

    // 6. 判定実行（リネームイベントとして発射）
    if (teal_decision_maker) {
        ret = teal_decision_maker(TEAL_EVENT_RENAME, (void *)&ctx);
    }

    // 7. メモリ解放
    if (old_page) free_page((unsigned long)old_page);
    if (new_page) free_page((unsigned long)new_page);

    return ret;
}

/**
 * ファイル移動/リネームフック (LSM path_rename 実装)
 */
static int teal_path_rename(const struct path *old_dir, struct dentry *old_dentry,
                            const struct path *new_dir, struct dentry *new_dentry,
                            unsigned int flags)
{
    struct inode *old_inode;
    struct teal_id_pair dst_id = {0};
    
    // 全体バイパスチェック
    if (teal_should_bypass_all()) return 0;

    // 移動元の inode を安全に取得
    if (!old_dentry || !d_is_positive(old_dentry)) return 0;
    old_inode = d_inode(old_dentry);
    if (!old_inode) return 0;

    // ==========================================================
    // 【Tier 1】 Fast Path: チケットキャッシュ判定
    // ==========================================================
    if (new_dir && new_dir->mnt && new_dentry) {
        // 移動先(Destination)のデバイスIDを取得
        dst_id.dev = new_dir->mnt->mnt_sb->s_dev;

        if (d_is_positive(new_dentry)) {
            // ケースA: 上書きリネーム（すでに移動先にファイルが存在する）
            // この場合は移動先の inode 番号が確定しているため、厳密な Fast Path 検証が可能
            dst_id.ino = d_inode(new_dentry)->i_ino;

            // 構築した dst_id を渡してキャッシュマッチング（リネーム先まで厳密に検証）
            if (teal_check_ticket_match(old_inode, NULL, TEAL_EVENT_RENAME, &dst_id)) {
                return 0; // キャッシュヒットにより即時許可
            }
        } else {
            // ケースB: 新規作成リネーム（移動先にまだファイルがない）
            // この時点では移動先 inode が 0 (確定していない) ため、
            // キャッシュを用いた O(1) 判定を安全にスキップして Slow Path（teald）に判断を委ねる
        }
    }

    // ==========================================================
    // 【Tier 2】 Slow Path: キャッシュミスまたは新規リネーム時は teald へ転送
    // ==========================================================
    return teal_handle_path_rename_slow(old_dir, old_dentry, new_dir, new_dentry);
}

/**
 * 属性変更系フックの共通処理（CHMOD / CHOWN 用）
 */
static int teal_handle_attr_change(struct dentry *dentry, enum teal_event_type event_type)
{
    int ret = 0;
    char *page = NULL;
    char *resolved_path = ""; 
    struct path target_path;
    struct teal_rs_ctx ctx;

    // 実行元（サブジェクト）の初期値
    const char *exec_path = "-";
    const char *script_path = "-";
    const char *args = "-";
    struct teal_task_meta *meta;

    // 1. 最優先バイパスチェック
    if (teal_should_bypass_all()) {
        return 0;
    }

    // 2. O(1) Fast Path チェック (チケットキャッシュ判定)
    if (d_is_positive(dentry)) {
        if (teal_check_ticket_match(d_inode(dentry), dentry, event_type, NULL)) {
            return 0;
        }
    }

    // --- ここから下は Slow Path（teald への問い合わせ処理） ---

    // 3. 現在のプロセス(current)の実行元プログラムおよびスクリプト情報を取得
    meta = teal_task_meta_current();
    if (meta) {
        if (meta->program[0])   exec_path = meta->program;
        if (meta->script[0])    script_path = meta->script;
        if (meta->args_head[0]) args = meta->args_head;
    }

    // 4. パス解決用のメモリ確保
    page = (char *)__get_free_page(GFP_KERNEL);
    if (!page) {
        pr_warn("TEAL: __get_free_page failed in inode setattr hook\n");
    }

    // 5. dentry から struct path を構成
    if (current->fs) {
        target_path.mnt = current->fs->root.mnt; 
        target_path.dentry = dentry;

        // 絶対パスの解決
        if (page) {
            resolved_path = d_path(&target_path, page, PAGE_SIZE);
            if (IS_ERR(resolved_path)) {
                pr_warn("TEAL_DEBUG: [ERR] d_path failed with error code %ld\n", PTR_ERR(resolved_path));
                resolved_path = ""; 
            }
        }
    } else {
        pr_warn("TEAL_DEBUG: [ERR] current->fs is NULL. Cannot resolve path.\n");
    }

    // 6. Rust空間（teal_rs）に引き渡す構造体のパッキング
    memset(&ctx, 0, sizeof(ctx));
    ctx.target = resolved_path;
    ctx.program = exec_path;
    ctx.script = script_path;
    ctx.args = args;

    if (d_is_positive(dentry)) {
        ctx.target_dev = dentry->d_sb->s_dev;
        ctx.target_ino = d_inode(dentry)->i_ino;
    }

    // 7. 登録されたコールバック（Rust側）を呼び出して判定
    if (teal_decision_maker) {
        ret = teal_decision_maker(event_type, (void *)&ctx);
    } else {
        ret = 0; // コールバック未登録時はデフォルト許可
    }

    // 8. メモリの解放
    if (page) {
        free_page((unsigned long)page);
    }

    return ret;
}

static int teal_inode_setattr(struct dentry *dentry, struct iattr *attr) {
    int event_type = 0;

    if (!attr) return 0;

    // 権限変更 (Chmod)
    if (attr->ia_valid & ATTR_MODE) {
        event_type |= TEAL_EVENT_CHMOD;
    }
    // 所有者変更 (Chown)
    if (attr->ia_valid & (ATTR_UID | ATTR_GID)) {
        event_type |= TEAL_EVENT_CHOWN;
    }

    // 属性変更がなければ何もせず許可
    if (event_type == 0) {
        return 0;
    }

    // 共通ヘルパー関数を呼び出してロジックを統合
    return teal_handle_attr_change(dentry, event_type);
}

// ------------------------------
// LSM hooks
// ------------------------------

static const struct lsm_id teal_lsmid = {
    .name = "teal",
    .id = LSM_ID_UNDEF,
};

/* ==========================================
 * フックの登録 (モジュール初期化用配列)
 * ========================================== */
static struct security_hook_list teal_hooks[] __ro_after_init = {
    LSM_HOOK_INIT(task_alloc, teal_task_alloc),
    LSM_HOOK_INIT(file_open, teal_file_open),
    LSM_HOOK_INIT(socket_connect, teal_socket_connect),
    LSM_HOOK_INIT(bprm_check_security, teal_bprm_check),
    LSM_HOOK_INIT(bprm_committed_creds, teal_bprm_committed_creds),
    LSM_HOOK_INIT(path_unlink, teal_path_unlink),
    LSM_HOOK_INIT(path_rmdir, teal_path_rmdir),
    LSM_HOOK_INIT(path_rename, teal_path_rename),
    LSM_HOOK_INIT(inode_setattr, teal_inode_setattr),
};

static void teal_task_meta_init_current(void)
{
    struct teal_task_meta *m =
        teal_task_meta_current();

    if (!m)
        return;

    memset(m, 0, sizeof(*m));

    m->magic = TEAL_TASK_META_MAGIC;

    strscpy(m->program, "-",
            sizeof(m->program));
    strscpy(m->script, "-",
            sizeof(m->script));
    strscpy(m->args_head, "-",
            sizeof(m->args_head));

    atomic64_set(&m->privilege_state, 0);
}

static int __init teal_lsm_init(void)
{
    int rc;

    rc = rhltable_init(
        &teal_ticket_ht,
        &teal_cache_params
    );
    if (rc)
        return rc;

    teal_task_meta_init_current();

    security_add_hooks(
        teal_hooks,
        ARRAY_SIZE(teal_hooks),
        &teal_lsmid
    );

    netlink_register_notifier(&teal_nl_nb);
    WRITE_ONCE(teal_rim_lsm_initialized, true);

    return 0;
}

static int __init teal_res_init(void)
{
    int rc;

    teal_wq = alloc_workqueue("teal_cmd_wq", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
    if (!teal_wq)
        return -ENOMEM;

    // --- Generic Netlinkを登録 ---
    rc = genl_register_family(&teal_nl_family);
    if (rc) {
        pr_err("TEAL: genl_register_family failed (rc=%d)\n", rc);
        destroy_workqueue(teal_wq);
        teal_wq = NULL;
        return rc;
    }

    schedule_delayed_work(&teal_gc_work, msecs_to_jiffies(60000));
    pr_info("TEAL: Netlink family '%s' registered. GC worker started.\n", TEAL_GENL_FAMILY_NAME);
    return 0;
}

static void teal_cache_free_cb(void *ptr, void *arg) {
    kfree(ptr);
}

static void __exit teal_exit(void)
{
    WRITE_ONCE(teal_rim_lsm_initialized, false);

    // 1. まず待機中のプロセスをすべて解放する
    // これをしないと、判定待ちの sh や cat が rmmod 後にフリーズします
    teal_flush_all_queues();
    cancel_delayed_work_sync(&teal_guard_expiry_work);
    teal_guard_discard_staging();
    {
        struct teal_mpa_guard_snapshot *active;

        mutex_lock(&teal_guard_update_mutex);
        active = rcu_dereference_protected(teal_guard_active,
                                  lockdep_is_held(&teal_guard_update_mutex));
        RCU_INIT_POINTER(teal_guard_active, NULL);
        if (active)
            call_rcu(&active->rcu, teal_guard_free_active_rcu);
        mutex_unlock(&teal_guard_update_mutex);
    }

    // 2. Netlink 通知の解除
    netlink_unregister_notifier(&teal_nl_nb);
    cancel_work_sync(&teal_daemon_disconnect_work);
    {
        struct teal_daemon_owner *old_owner;
        unsigned long flags;

        spin_lock_irqsave(&teal_daemon_state_lock, flags);
        old_owner = rcu_dereference_protected(teal_current_daemon_owner,
                           lockdep_is_held(&teal_daemon_state_lock));
        RCU_INIT_POINTER(teal_current_daemon_owner, NULL);
        spin_unlock_irqrestore(&teal_daemon_state_lock, flags);
        if (old_owner)
            call_rcu(&old_owner->rcu, teal_daemon_owner_free_rcu);
    }

    cancel_delayed_work_sync(&teal_gc_work);
    
    rhltable_free_and_destroy(&teal_ticket_ht, teal_cache_free_cb, NULL);
    /* RCU freeing callbacks may reference this module until completed. */
    rcu_barrier();
    
    // 3. Netlinkファミリーの登録解除
    genl_unregister_family(&teal_nl_family);
    
    if (teal_wq) {
        destroy_workqueue(teal_wq);
    }
    
    pr_info("TEAL: Module unloaded and all queues flushed.\n");
}

late_initcall(teal_res_init);

module_exit(teal_exit);

DEFINE_LSM(teal) = {
    .name = "teal",
    .blobs = &teal_blob_sizes,
    .init = teal_lsm_init, 
};

MODULE_LICENSE("GPL");

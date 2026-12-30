#ifndef WR_SHARED_H
#define WR_SHARED_H

#include <stdint.h>

#define WR_PATH_MAX 256
#define WR_FAKE_GUEST_PID 1
#define WR_CRED_MAX 4096

#if defined(__aarch64__)
#define WR_KSTAT_UID_OFFSET 24
#define WR_KSTAT_GID_OFFSET 28
#elif defined(__x86_64__)
#define WR_KSTAT_UID_OFFSET 28
#define WR_KSTAT_GID_OFFSET 32
#endif

enum wr_request_type {
    WR_REQ_GETPID = 1,
    WR_REQ_OPENAT = 2,
    WR_REQ_SHUTDOWN = 3,
    WR_REQ_READLINKAT = 4,
    WR_REQ_MKDIRAT = 5,
    WR_REQ_MKNODAT = 6,
    WR_REQ_BIND = 7,
    WR_REQ_CONNECT = 8,
    WR_REQ_NEWFSTATAT = 9,
    WR_REQ_FACCESSAT = 10,
    WR_REQ_LOG = 11,
    WR_REQ_MOUNT = 12,
    WR_REQ_UNLINKAT = 13,
    WR_REQ_RENAMEAT = 14,
    WR_REQ_GETSOCKNAME = 15,
    WR_REQ_GETPEERNAME = 16,
    WR_REQ_GETDENTS64 = 17,
};

enum wr_response_flags {
    WR_RESP_HAS_FD = 1u << 0,
};

struct wr_request {
    uint32_t type;
    int32_t dirfd;
    uint32_t flags;
    uint32_t mode;
    uint32_t path_len;
    char path[WR_PATH_MAX];
    char source[WR_PATH_MAX];
};

struct wr_response {
    int64_t ret;
    uint32_t flags;
    uint32_t reserved;
    char data[WR_PATH_MAX];
};

struct wr_cred_entry {
    int32_t pid;
    uint32_t ruid;
    uint32_t euid;
    uint32_t rgid;
    uint32_t egid;
};

/*
 * One page shared between the supervisor and one stub.  The sequence
 * counters are the only synchronization words: the stub publishes req and
 * bumps request_seq; the supervisor publishes resp and sets response_seq to
 * the request_seq it handled.  The two sides use futex wait/wake around the
 * counters after a short spin.
 */
struct wr_shared {
    uint32_t request_seq;
    uint32_t response_seq;
    uint32_t lock;
    int32_t lock_owner;
    uint32_t lock_depth;
    struct wr_request req;
    struct wr_response resp;
    char binder_dir[WR_PATH_MAX];
    char rootfs[WR_PATH_MAX];
    uint32_t cred_lock;
    struct wr_cred_entry creds[WR_CRED_MAX];
};

#endif /* WR_SHARED_H */

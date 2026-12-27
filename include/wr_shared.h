#ifndef WR_SHARED_H
#define WR_SHARED_H

#include <stdint.h>

#define WR_PATH_MAX 256
#define WR_FAKE_GUEST_PID 1

enum wr_request_type {
    WR_REQ_GETPID = 1,
    WR_REQ_OPENAT = 2,
    WR_REQ_SHUTDOWN = 3,
    WR_REQ_READLINKAT = 4,
    WR_REQ_MKDIRAT = 5,
    WR_REQ_MKNODAT = 6,
    WR_REQ_BIND = 7,
    WR_REQ_CONNECT = 8,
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
};

struct wr_response {
    int64_t ret;
    uint32_t flags;
    uint32_t reserved;
    char data[WR_PATH_MAX];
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
    struct wr_request req;
    struct wr_response resp;
};

#endif /* WR_SHARED_H */

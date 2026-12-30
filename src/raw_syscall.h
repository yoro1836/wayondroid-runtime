#ifndef WR_RAW_SYSCALL_H
#define WR_RAW_SYSCALL_H

#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <linux/futex.h>

#include "wr_shared.h"

#if defined(__aarch64__)
static inline long wr_syscall6(long nr, long a0, long a1, long a2, long a3,
                               long a4, long a5) {
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}
#elif defined(__x86_64__)
static inline long wr_syscall6(long nr, long a0, long a1, long a2, long a3,
                               long a4, long a5) {
    register long rax __asm__("rax") = nr;
    register long rdi __asm__("rdi") = a0;
    register long rsi __asm__("rsi") = a1;
    register long rdx __asm__("rdx") = a2;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile("syscall"
                     : "+a"(rax)
                     : "D"(rdi), "S"(rsi), "d"(rdx), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return rax;
}
#else
#error "wayondroid-runtime needs an aarch64 or x86_64 host for this prototype"
#endif

static inline long wr_syscall0(long nr) {
    return wr_syscall6(nr, 0, 0, 0, 0, 0, 0);
}
static inline long wr_syscall1(long nr, long a0) {
    return wr_syscall6(nr, a0, 0, 0, 0, 0, 0);
}
static inline long wr_syscall2(long nr, long a0, long a1) {
    return wr_syscall6(nr, a0, a1, 0, 0, 0, 0);
}
static inline long wr_syscall3(long nr, long a0, long a1, long a2) {
    return wr_syscall6(nr, a0, a1, a2, 0, 0, 0);
}
static inline long wr_syscall4(long nr, long a0, long a1, long a2, long a3) {
    return wr_syscall6(nr, a0, a1, a2, a3, 0, 0);
}

static inline void wr_cpu_relax(void) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    __asm__ volatile("pause" ::: "memory");
#endif
}

static inline void wr_spin(unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
        wr_cpu_relax();
    }
}

static inline long wr_futex_wait(uint32_t *addr, uint32_t expected) {
    return wr_syscall6(SYS_futex, (long)addr, FUTEX_WAIT, (long)expected, 0, 0, 0);
}

static inline long wr_futex_wait_timeout(uint32_t *addr, uint32_t expected,
                                         const struct timespec *timeout) {
    return wr_syscall6(SYS_futex, (long)addr, FUTEX_WAIT, (long)expected,
                       (long)timeout, 0, 0);
}

static inline long wr_futex_wake(uint32_t *addr) {
    return wr_syscall6(SYS_futex, (long)addr, FUTEX_WAKE, 1, 0, 0, 0);
}

/* Receive one file descriptor sent by the supervisor.  Called from the
 * SIGSYS handler, so it uses only raw syscalls and stack storage. */
static inline int wr_recv_fd_raw(int sock, uint32_t expected_seq) {
    uint32_t seq = 0;
    struct iovec iov;
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    struct msghdr msg;

    iov.iov_base = &seq;
    iov.iov_len = sizeof(seq);
    __builtin_memset(&ctrl, 0, sizeof(ctrl));
    __builtin_memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    for (;;) {
        long res;
        do {
            res = wr_syscall3(SYS_recvmsg, sock, (long)&msg, 0);
        } while (res == -EINTR);
        if (res < 0) {
            return (int)res;
        }

        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        if (cmsg == 0 || cmsg->cmsg_level != SOL_SOCKET ||
            cmsg->cmsg_type != SCM_RIGHTS ||
            cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
            return -1;
        }
        int fd = -1;
        __builtin_memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
        if (seq == expected_seq) {
            return fd;
        }
        /* A process that died before reading its FD can leave a stale
         * message in the shared socket.  Discard it and keep looking. */
        wr_syscall1(SYS_close, fd);
        msg.msg_controllen = sizeof(ctrl.buf);
        __builtin_memset(&ctrl, 0, sizeof(ctrl));
    }
}

static inline int wr_send_fd_raw(int sock, int fd) {
    char byte = 'F';
    struct iovec iov;
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    struct msghdr msg;

    iov.iov_base = &byte;
    iov.iov_len = 1;
    __builtin_memset(&ctrl, 0, sizeof(ctrl));
    __builtin_memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    __builtin_memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));

    long res;
    do {
        res = wr_syscall3(SYS_sendmsg, sock, (long)&msg, 0);
    } while (res == -EINTR);
    return res == 1 ? 0 : -1;
}

static inline void wr_wait_response(struct wr_shared *shm, uint32_t old_response) {
    for (;;) {
        uint32_t current = __atomic_load_n(&shm->response_seq, __ATOMIC_ACQUIRE);
        if (current != old_response) {
            return;
        }
        for (int i = 0; i < 2000; ++i) {
            wr_cpu_relax();
            current = __atomic_load_n(&shm->response_seq, __ATOMIC_ACQUIRE);
            if (current != old_response) {
                return;
            }
        }
        long res = wr_futex_wait(&shm->response_seq, old_response);
        if (res != -EINTR && res != -EAGAIN) {
            /* Unexpected futex failure: fall through and re-check. */
        }
    }
}

static inline void wr_lock_acquire(struct wr_shared *shm) {
    long tid = wr_syscall0(SYS_gettid);
    if (__atomic_load_n(&shm->lock_owner, __ATOMIC_ACQUIRE) == (int32_t)tid) {
        shm->lock_depth++;
        return;
    }
    for (;;) {
        uint32_t expected = 0;
        if (__atomic_compare_exchange_n(&shm->lock, &expected, 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            __atomic_store_n(&shm->lock_owner, (int32_t)tid, __ATOMIC_RELEASE);
            shm->lock_depth = 1;
            return;
        }
        for (int i = 0; i < 2000; ++i) {
            wr_cpu_relax();
            if (__atomic_load_n(&shm->lock, __ATOMIC_ACQUIRE) == 0) {
                break;
            }
        }
        if (__atomic_load_n(&shm->lock, __ATOMIC_ACQUIRE) != 0) {
            long res = wr_futex_wait(&shm->lock, 1);
            if (res != -EINTR && res != -EAGAIN) {
                /* Unexpected futex failure: fall through and re-check. */
            }
        }
    }
}

static inline void wr_lock_release(struct wr_shared *shm) {
    if (shm->lock_depth > 1) {
        shm->lock_depth--;
        return;
    }
    shm->lock_depth = 0;
    __atomic_store_n(&shm->lock_owner, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&shm->lock, 0, __ATOMIC_RELEASE);
    wr_futex_wake(&shm->lock);
}

static inline struct wr_response wr_roundtrip_fd(struct wr_shared *shm,
                                                  const struct wr_request *request,
                                                  int sock, int *out_fd) {
    wr_lock_acquire(shm);
    uint32_t old_response = __atomic_load_n(&shm->response_seq, __ATOMIC_ACQUIRE);
    shm->req = *request;
    uint32_t next = __atomic_load_n(&shm->request_seq, __ATOMIC_RELAXED) + 1;
    __atomic_store_n(&shm->request_seq, next, __ATOMIC_RELEASE);
    wr_futex_wake(&shm->request_seq);
    wr_wait_response(shm, old_response);
    struct wr_response response = shm->resp;
    if (out_fd != NULL) {
        *out_fd = -1;
        if (response.flags & WR_RESP_HAS_FD) {
            *out_fd = wr_recv_fd_raw(sock, next);
        }
    }
    wr_lock_release(shm);
    return response;
}

static inline struct wr_response wr_roundtrip_send_fd(
    struct wr_shared *shm, const struct wr_request *request, int sock, int fd) {
    wr_lock_acquire(shm);
    if (wr_send_fd_raw(sock, fd) != 0) {
        wr_lock_release(shm);
        struct wr_response response;
        __builtin_memset(&response, 0, sizeof(response));
        response.ret = -EIO;
        return response;
    }
    uint32_t old_response = __atomic_load_n(&shm->response_seq, __ATOMIC_ACQUIRE);
    shm->req = *request;
    uint32_t next = __atomic_load_n(&shm->request_seq, __ATOMIC_RELAXED) + 1;
    __atomic_store_n(&shm->request_seq, next, __ATOMIC_RELEASE);
    wr_futex_wake(&shm->request_seq);
    wr_wait_response(shm, old_response);
    struct wr_response response = shm->resp;
    wr_lock_release(shm);
    return response;
}

static inline struct wr_response wr_roundtrip(struct wr_shared *shm,
                                              const struct wr_request *request) {
    uint32_t old_response = __atomic_load_n(&shm->response_seq, __ATOMIC_ACQUIRE);
    shm->req = *request;
    uint32_t next = __atomic_load_n(&shm->request_seq, __ATOMIC_RELAXED) + 1;
    __atomic_store_n(&shm->request_seq, next, __ATOMIC_RELEASE);
    wr_futex_wake(&shm->request_seq);
    wr_wait_response(shm, old_response);
    return shm->resp;
}

static inline void wr_wait_request(struct wr_shared *shm, uint32_t *seen) {
    for (;;) {
        uint32_t current = __atomic_load_n(&shm->request_seq, __ATOMIC_ACQUIRE);
        if (current != *seen) {
            *seen = current;
            return;
        }
        for (int i = 0; i < 2000; ++i) {
            wr_cpu_relax();
            current = __atomic_load_n(&shm->request_seq, __ATOMIC_ACQUIRE);
            if (current != *seen) {
                *seen = current;
                return;
            }
        }
        long res = wr_futex_wait(&shm->request_seq, *seen);
        if (res != -EINTR && res != -EAGAIN) {
            /* Unexpected futex failure: fall through and re-check. */
        }
    }
}

/*
 * Wait for a request, but return 0 after timeout_ns if none arrives.  The
 * supervisor uses this so it can notice a guest process that exited without
 * sending a shutdown request.
 */
static inline int wr_wait_request_timeout(struct wr_shared *shm, uint32_t *seen,
                                          long timeout_ns) {
    struct timespec timeout = {
        .tv_sec = timeout_ns / 1000000000L,
        .tv_nsec = timeout_ns % 1000000000L,
    };
    for (;;) {
        uint32_t current = __atomic_load_n(&shm->request_seq, __ATOMIC_ACQUIRE);
        if (current != *seen) {
            *seen = current;
            return 1;
        }
        for (int i = 0; i < 2000; ++i) {
            wr_cpu_relax();
            current = __atomic_load_n(&shm->request_seq, __ATOMIC_ACQUIRE);
            if (current != *seen) {
                *seen = current;
                return 1;
            }
        }
        long res = wr_futex_wait_timeout(&shm->request_seq, *seen, &timeout);
        if (res == -ETIMEDOUT) {
            current = __atomic_load_n(&shm->request_seq, __ATOMIC_ACQUIRE);
            if (current != *seen) {
                *seen = current;
                return 1;
            }
            return 0;
        }
        if (res != -EINTR && res != -EAGAIN) {
            /* Unexpected futex failure: fall through and re-check. */
        }
    }
}

static inline void wr_publish_response(struct wr_shared *shm, uint32_t request_seq,
                                       const struct wr_response *response) {
    shm->resp = *response;
    __atomic_store_n(&shm->response_seq, request_seq, __ATOMIC_RELEASE);
    wr_futex_wake(&shm->response_seq);
}

#endif /* WR_RAW_SYSCALL_H */

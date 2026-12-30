#ifndef WR_BINDER_COMPAT_H
#define WR_BINDER_COMPAT_H

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <ucontext.h>

#include "binder_wire.h"
#include "raw_syscall.h"
#include "wr_shared.h"

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

#define TAWCROOT_RESERVED_FD_BASE 1000

#define TAWC_RAW(sys, a, b, c, d, e, f) \
    wr_syscall6((long)(sys), (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), (long)(f))

#define TAWC_SYS_connect SYS_connect
#define TAWC_SYS_fcntl SYS_fcntl
#define TAWC_SYS_ftruncate SYS_ftruncate
#define TAWC_SYS_gettid SYS_gettid
#define TAWC_SYS_madvise SYS_madvise
#define TAWC_SYS_memfd_create SYS_memfd_create
#define TAWC_SYS_mmap SYS_mmap
#define TAWC_SYS_munmap SYS_munmap
#define TAWC_SYS_recvmsg SYS_recvmsg
#define TAWC_SYS_sendmsg SYS_sendmsg
#define TAWC_SYS_setsockopt SYS_setsockopt
#define TAWC_SYS_socket SYS_socket
#define TAWC_SYS_tgkill SYS_tgkill
#define TAWC_SYS_close SYS_close

#define TAWC_E2BIG (-E2BIG)
#define TAWC_EBUSY (-EBUSY)
#define TAWC_EFAULT (-EFAULT)
#define TAWC_EINTR (-EINTR)
#define TAWC_EINVAL (-EINVAL)
#define TAWC_EIO (-EIO)
#define TAWC_EMFILE (-EMFILE)
#define TAWC_ENOENT (-ENOENT)
#define TAWC_ENOMEM (-ENOMEM)
#define TAWC_ENOSYS (-ENOSYS)
#define TAWC_EPERM (-EPERM)
#define TAWC_ESRCH (-ESRCH)

long wr_host_pid(void);
long wr_guest_euid(void);

static inline int tawc_starts_with(const char *string, const char *prefix) {
    size_t len = strlen(prefix);
    return strncmp(string, prefix, len) == 0;
}

static inline int tawc_streq(const char *a, const char *b) {
    return strcmp(a, b) == 0;
}

static inline int tawc_str_append(char *buffer, size_t size, size_t *length,
                                  const char *suffix) {
    size_t len = strlen(suffix);
    if (*length + len + 1 > size) {
        return -1;
    }
    memcpy(buffer + *length, suffix, len + 1);
    *length += len;
    return 0;
}

static inline int tawc_copy_from_guest(void *destination, size_t length,
                                       const void *source) {
    memcpy(destination, source, length);
    return 0;
}

static inline int tawc_copy_to_guest(void *destination, const void *source,
                                     size_t length) {
    memcpy(destination, source, length);
    return 0;
}

static inline long tawc_getpid(void) {
    return wr_host_pid();
}

static inline long tawc_mmap(long addr, long length, long prot, long flags,
                             long fd, long offset) {
    return wr_syscall6(SYS_mmap, addr, length, prot, flags, fd, offset);
}

static inline long tawc_munmap(void *address, long length) {
    return wr_syscall6(SYS_munmap, (long)address, length, 0, 0, 0, 0);
}

static inline long tawc_close(int fd) {
    if (fd >= TAWCROOT_RESERVED_FD_BASE) {
        return wr_syscall6(SYS_close_range, fd, fd, 0, 0, 0, 0);
    }
    return wr_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
}

static inline long tawc_proc_fd_path(char *buffer, size_t size, int fd,
                                     const char *suffix) {
    (void)buffer;
    (void)size;
    (void)fd;
    (void)suffix;
    return 0;
}

static inline long tawcroot_identity_euid(void) {
    return wr_guest_euid();
}

static inline long tawcroot_fd_record_reserved(int fd) {
    (void)fd;
    return 0;
}

static inline void tawcroot_fd_forget_reserved(int fd) {
    (void)fd;
}

#endif /* WR_BINDER_COMPAT_H */

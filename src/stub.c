#include "runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include "raw_syscall.h"
#include "wr_shared.h"

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS SECCOMP_RET_KILL
#endif

#if defined(__aarch64__)
#define WR_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__x86_64__)
#define WR_AUDIT_ARCH AUDIT_ARCH_X86_64
#else
#error "wayondroid-runtime needs an aarch64 or x86_64 host for this prototype"
#endif

#define WR_FAKE_GUEST_PID 4242

static struct wr_shared *g_shm;
static int g_sock;

static inline long wr_uc_nr(const ucontext_t *uc) {
#if defined(__aarch64__)
    return (long)uc->uc_mcontext.regs[8];
#else
    return (long)uc->uc_mcontext.gregs[REG_RAX];
#endif
}

static inline long wr_uc_arg(const ucontext_t *uc, int index) {
#if defined(__aarch64__)
    return (long)uc->uc_mcontext.regs[index];
#else
    static const int regs[6] = {REG_RDI, REG_RSI, REG_RDX, REG_R10, REG_R8, REG_R9};
    return (long)uc->uc_mcontext.gregs[regs[index]];
#endif
}

static inline void wr_uc_set_ret(ucontext_t *uc, long value) {
#if defined(__aarch64__)
    uc->uc_mcontext.regs[0] = (unsigned long long)value;
#else
    uc->uc_mcontext.gregs[REG_RAX] = (greg_t)value;
#endif
}

static void wr_sigsys_handler(int sig, siginfo_t *info, void *context) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)context;
    long nr = wr_uc_nr(uc);

    struct wr_request request;
    __builtin_memset(&request, 0, sizeof(request));

    if (nr == SYS_getpid) {
        request.type = WR_REQ_GETPID;
    } else if (nr == SYS_openat) {
        request.type = WR_REQ_OPENAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.flags = (uint32_t)wr_uc_arg(uc, 2);
        request.mode = (uint32_t)wr_uc_arg(uc, 3);

        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 1);
        uint32_t len = 0;
        if (path != NULL) {
            while (len + 1 < WR_PATH_MAX && path[len] != '\0') {
                request.path[len] = path[len];
                ++len;
            }
            request.path[len] = '\0';
            if (len + 1 >= WR_PATH_MAX && path[len] != '\0') {
                wr_uc_set_ret(uc, -ENAMETOOLONG);
                return;
            }
        }
        request.path_len = len;
    } else {
        wr_uc_set_ret(uc, -ENOSYS);
        return;
    }

    struct wr_response response = wr_roundtrip(g_shm, &request);
    long result;
    if (response.flags & WR_RESP_HAS_FD) {
        result = wr_recv_fd_raw(g_sock);
    } else {
        result = (long)response.ret;
    }
    wr_uc_set_ret(uc, result);
}

static void wr_write_all(int fd, const char *buf, size_t len) {
    while (len > 0) {
        long written = wr_syscall3(SYS_write, fd, (long)buf, (long)len);
        if (written <= 0) {
            return;
        }
        buf += written;
        len -= (size_t)written;
    }
}

static void wr_print_str(const char *str) {
    size_t len = 0;
    while (str[len] != '\0') {
        ++len;
    }
    wr_write_all(1, str, len);
}

static void wr_print_long(long value) {
    char buf[32];
    size_t pos = sizeof(buf);
    unsigned long magnitude;
    if (value < 0) {
        magnitude = (unsigned long)(-(value + 1)) + 1;
    } else {
        magnitude = (unsigned long)value;
    }
    do {
        buf[--pos] = (char)('0' + (magnitude % 10));
        magnitude /= 10;
    } while (magnitude != 0);
    if (value < 0) {
        buf[--pos] = '-';
    }
    wr_write_all(1, buf + pos, sizeof(buf) - pos);
}

static int wr_guest_main(void) {
    long pid = wr_syscall0(SYS_getpid);
    wr_print_str("fake_pid=");
    wr_print_long(pid);
    wr_print_str("\n");

    long fd = wr_syscall4(SYS_openat, AT_FDCWD, (long)"/hello.txt", O_RDONLY, 0);
    if (fd < 0) {
        wr_print_str("open_failed=");
        wr_print_long(fd);
        wr_print_str("\n");
        return 1;
    }

    char buf[128];
    long count = wr_syscall3(SYS_read, fd, (long)buf, (long)(sizeof(buf) - 1));
    wr_syscall1(SYS_close, fd);
    if (count < 0) {
        wr_print_str("read_failed=");
        wr_print_long(count);
        wr_print_str("\n");
        return 1;
    }
    buf[count] = '\0';
    wr_print_str("read=");
    wr_write_all(1, buf, (size_t)count);
    wr_print_str("\n");

    static const char expected[] = "hello from guest rootfs";
    int ok = (pid == WR_FAKE_GUEST_PID);
    if (count != (long)(sizeof(expected) - 1)) {
        ok = 0;
    } else {
        for (long i = 0; i < count; ++i) {
            if (buf[i] != expected[i]) {
                ok = 0;
                break;
            }
        }
    }
    return ok ? 0 : 1;
}

static void wr_install_sigsys_handler(void) {
    void *altstack = mmap(NULL, 64 * 1024, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (altstack == MAP_FAILED) {
        perror("mmap altstack");
        _exit(125);
    }

    stack_t stack;
    memset(&stack, 0, sizeof(stack));
    stack.ss_sp = altstack;
    stack.ss_size = 64 * 1024;
    if (sigaltstack(&stack, NULL) != 0) {
        perror("sigaltstack");
        _exit(125);
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = wr_sigsys_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSYS, &action, NULL) != 0) {
        perror("sigaction");
        _exit(125);
    }
}

static void wr_install_filter(void) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WR_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("prctl(PR_SET_NO_NEW_PRIVS)");
        _exit(125);
    }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) != 0) {
        perror("seccomp");
        _exit(125);
    }
}

int wr_stub_main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "wayondroid-stub: missing fd arguments\n");
        return 2;
    }
    int shm_fd = atoi(argv[2]);
    int sock_fd = atoi(argv[3]);

    struct wr_shared *shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE,
                                 MAP_SHARED, shm_fd, 0);
    if (shm == MAP_FAILED) {
        perror("mmap shm");
        return 1;
    }
    g_shm = shm;
    g_sock = sock_fd;

    wr_install_sigsys_handler();
    wr_install_filter();

    int result = wr_guest_main();

    struct wr_request request;
    memset(&request, 0, sizeof(request));
    request.type = WR_REQ_SHUTDOWN;
    (void)wr_roundtrip(shm, &request);

    wr_syscall1(SYS_exit_group, result);
    return result;
}

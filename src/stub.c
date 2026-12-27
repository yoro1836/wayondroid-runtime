#include "runtime.h"

#include <errno.h>
#include <elf.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/auxvec.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include "loader.h"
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

static struct wr_shared *g_shm;
static int g_sock;
static struct wr_aux_info g_aux;
static char **g_envp;

extern char **environ;

struct wr_kernel_sigaction {
    unsigned long handler;
    unsigned long flags;
    unsigned long restorer;
    unsigned long mask;
};

static struct wr_kernel_sigaction g_guest_sigsys_action;
static int g_guest_sigsys_action_valid;

static void wr_print_str(const char *str);

#define WR_MAX_TRACKED_FDS 256
static char g_fd_paths[WR_MAX_TRACKED_FDS][WR_PATH_MAX];
static unsigned char g_fd_path_valid[WR_MAX_TRACKED_FDS];
static char g_guest_exe[WR_PATH_MAX];

static size_t wr_strlen_bounded(const char *str, size_t max_len) {
    size_t len = 0;
    while (len < max_len && str[len] != '\0') {
        ++len;
    }
    return len;
}

static int wr_strcmp(const char *a, const char *b) {
    while (*a != '\0' && *a == *b) {
        ++a;
        ++b;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

static int wr_strncmp(const char *a, const char *b, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (a[i] != b[i]) {
            return (unsigned char)a[i] - (unsigned char)b[i];
        }
        if (a[i] == '\0') {
            return 0;
        }
    }
    return 0;
}

static void wr_set_guest_exe(const char *path) {
    if (path == NULL) {
        g_guest_exe[0] = '\0';
        return;
    }
    size_t len = wr_strlen_bounded(path, sizeof(g_guest_exe) - 1);
    __builtin_memcpy(g_guest_exe, path, len);
    g_guest_exe[len] = '\0';
}

static void wr_clear_fd_paths(void) {
    __builtin_memset(g_fd_path_valid, 0, sizeof(g_fd_path_valid));
}

static void wr_track_fd(int fd, const char *path) {
    if (fd < 0 || fd >= WR_MAX_TRACKED_FDS) {
        return;
    }
    size_t len = wr_strlen_bounded(path, WR_PATH_MAX - 1);
    __builtin_memcpy(g_fd_paths[fd], path, len);
    g_fd_paths[fd][len] = '\0';
    g_fd_path_valid[fd] = 1;
}

static int wr_parse_proc_fd(const char *path, int *fd_out) {
    const char *cursor;
    if (wr_strncmp(path, "/proc/self/fd/", 14) == 0) {
        cursor = path + 14;
    } else if (wr_strncmp(path, "/proc/1/fd/", 11) == 0) {
        cursor = path + 11;
    } else {
        return 0;
    }
    if (*cursor == '\0') {
        return 0;
    }
    int fd = 0;
    while (*cursor != '\0') {
        if (*cursor < '0' || *cursor > '9') {
            return 0;
        }
        fd = fd * 10 + (*cursor - '0');
        if (fd > 100000) {
            return 0;
        }
        ++cursor;
    }
    *fd_out = fd;
    return 1;
}

static int wr_copy_request_path(const char *path, struct wr_request *request) {
    if (path == NULL) {
        request->path[0] = '\0';
        request->path_len = 0;
        return 0;
    }
    uint32_t len = 0;
    while (len + 1 < WR_PATH_MAX && path[len] != '\0') {
        request->path[len] = path[len];
        ++len;
    }
    request->path[len] = '\0';
    request->path_len = len;
    if (len + 1 >= WR_PATH_MAX && path[len] != '\0') {
        return -ENAMETOOLONG;
    }
    return 0;
}

static void wr_capture_aux(void) {
    memset(&g_aux, 0, sizeof(g_aux));
    g_aux.hwcap = getauxval(AT_HWCAP);
    g_aux.hwcap2 = getauxval(AT_HWCAP2);
    g_aux.pagesz = getauxval(AT_PAGESZ);
    if (g_aux.pagesz == 0) {
        g_aux.pagesz = (unsigned long)sysconf(_SC_PAGESIZE);
    }
    g_aux.clktck = getauxval(AT_CLKTCK);
    g_aux.sysinfo_ehdr = getauxval(AT_SYSINFO_EHDR);

    const unsigned char *random_bytes =
        (const unsigned char *)(uintptr_t)getauxval(AT_RANDOM);
    if (random_bytes != NULL) {
        memcpy(g_aux.random, random_bytes, sizeof(g_aux.random));
    } else {
        for (size_t i = 0; i < sizeof(g_aux.random); ++i) {
            g_aux.random[i] = (unsigned char)(0x9e + i * 7);
        }
    }

    const char *platform = (const char *)(uintptr_t)getauxval(AT_PLATFORM);
#if defined(__aarch64__)
    const char *default_platform = "aarch64";
#else
    const char *default_platform = "x86_64";
#endif
    if (platform == NULL) {
        platform = default_platform;
    }
    size_t platform_len = strlen(platform);
    if (platform_len >= sizeof(g_aux.platform)) {
        platform_len = sizeof(g_aux.platform) - 1;
    }
    memcpy(g_aux.platform, platform, platform_len);
    g_aux.platform[platform_len] = '\0';
}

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
    } else if (nr == SYS_getppid) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_mount || nr == SYS_umount2) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_unshare || nr == SYS_setns) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_getuid || nr == SYS_geteuid ||
               nr == SYS_getgid || nr == SYS_getegid) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_fchown || nr == SYS_fchownat) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_fstat) {
        int fd = (int)wr_uc_arg(uc, 0);
        void *buf = (void *)(uintptr_t)wr_uc_arg(uc, 1);
        long result = wr_syscall4(SYS_newfstatat, fd, (long)"", (long)buf,
                                  AT_EMPTY_PATH);
        if (result == 0) {
            *(unsigned int *)((char *)buf + WR_KSTAT_UID_OFFSET) = 0;
            *(unsigned int *)((char *)buf + WR_KSTAT_GID_OFFSET) = 0;
        }
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_openat) {
        request.type = WR_REQ_OPENAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.flags = (uint32_t)wr_uc_arg(uc, 2);
        request.mode = (uint32_t)wr_uc_arg(uc, 3);
        if (wr_copy_request_path(
                (const char *)(uintptr_t)wr_uc_arg(uc, 1), &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_mkdirat) {
        request.type = WR_REQ_MKDIRAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.mode = (uint32_t)wr_uc_arg(uc, 2);
        if (wr_copy_request_path(
                (const char *)(uintptr_t)wr_uc_arg(uc, 1), &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_mknodat) {
        request.type = WR_REQ_MKNODAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.mode = (uint32_t)wr_uc_arg(uc, 2);
        request.flags = (uint32_t)wr_uc_arg(uc, 3);
        if (wr_copy_request_path(
                (const char *)(uintptr_t)wr_uc_arg(uc, 1), &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_newfstatat) {
        request.type = WR_REQ_NEWFSTATAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.flags = (uint32_t)wr_uc_arg(uc, 3);
        if (wr_copy_request_path(
                (const char *)(uintptr_t)wr_uc_arg(uc, 1), &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        struct wr_response response =
            wr_roundtrip_fd(g_shm, &request, g_sock, NULL);
        if (response.ret < 0) {
            wr_uc_set_ret(uc, (long)response.ret);
            return;
        }
        __builtin_memcpy((void *)(uintptr_t)wr_uc_arg(uc, 2), response.data,
                         sizeof(struct stat));
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_faccessat) {
        request.type = WR_REQ_FACCESSAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.mode = (uint32_t)wr_uc_arg(uc, 2);
        request.flags = (uint32_t)wr_uc_arg(uc, 3);
        if (wr_copy_request_path(
                (const char *)(uintptr_t)wr_uc_arg(uc, 1), &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_setgroups) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_bind || nr == SYS_connect) {
        request.type = (nr == SYS_bind) ? WR_REQ_BIND : WR_REQ_CONNECT;
        int sockfd = (int)wr_uc_arg(uc, 0);
        const void *addr = (const void *)(uintptr_t)wr_uc_arg(uc, 1);
        size_t addrlen = (size_t)wr_uc_arg(uc, 2);
        if (addr == NULL || addrlen == 0 || addrlen > WR_PATH_MAX) {
            wr_uc_set_ret(uc, -EINVAL);
            return;
        }
        request.dirfd = sockfd;
        __builtin_memcpy(request.path, addr, addrlen);
        request.path_len = (uint32_t)addrlen;
    } else if (nr == SYS_execve) {
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 0);
        char *const *argv = (char *const *)(uintptr_t)wr_uc_arg(uc, 1);
        char *const *envp = (char *const *)(uintptr_t)wr_uc_arg(uc, 2);
        if (path == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        int argc = 0;
        if (argv != NULL) {
            while (argc < 63 && argv[argc] != NULL) {
                ++argc;
            }
        }
        g_guest_sigsys_action_valid = 0;
        wr_set_guest_exe(path);
        wr_clear_fd_paths();
        if (wr_load_and_run(path, argc, (char **)argv, (char **)envp, &g_aux) != 0) {
            wr_print_str("execve load failed: ");
            wr_print_str(wr_loader_error);
            wr_print_str("\n");
            wr_uc_set_ret(uc, -ENOEXEC);
        }
        return;
    } else if (nr == SYS_readlinkat) {
        int dirfd = (int)wr_uc_arg(uc, 0);
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 1);
        char *buf = (char *)(uintptr_t)wr_uc_arg(uc, 2);
        size_t bufsiz = (size_t)wr_uc_arg(uc, 3);
        if (path == NULL || buf == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }

        int tracked_fd = -1;
        if (wr_parse_proc_fd(path, &tracked_fd) && tracked_fd >= 0 &&
            tracked_fd < WR_MAX_TRACKED_FDS && g_fd_path_valid[tracked_fd]) {
            const char *source = g_fd_paths[tracked_fd];
            size_t len = wr_strlen_bounded(source, WR_PATH_MAX);
            if (len > bufsiz) len = bufsiz;
            __builtin_memcpy(buf, source, len);
            wr_uc_set_ret(uc, (long)len);
            return;
        }
        if (wr_strcmp(path, "/proc/self/exe") == 0 ||
            wr_strcmp(path, "/proc/1/exe") == 0) {
            size_t len = wr_strlen_bounded(g_guest_exe, WR_PATH_MAX);
            if (len > bufsiz) len = bufsiz;
            __builtin_memcpy(buf, g_guest_exe, len);
            wr_uc_set_ret(uc, (long)len);
            return;
        }

        request.type = WR_REQ_READLINKAT;
        request.dirfd = dirfd;
        size_t path_len = wr_strlen_bounded(path, WR_PATH_MAX - 1);
        if (path_len >= WR_PATH_MAX) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        __builtin_memcpy(request.path, path, path_len);
        request.path[path_len] = '\0';
        request.path_len = (uint32_t)path_len;
        struct wr_response response = wr_roundtrip_fd(g_shm, &request, g_sock, NULL);
        if (response.ret < 0) {
            wr_uc_set_ret(uc, (long)response.ret);
            return;
        }
        size_t out_len = (size_t)response.ret;
        if (out_len > bufsiz) out_len = bufsiz;
        if (out_len > WR_PATH_MAX) out_len = WR_PATH_MAX;
        __builtin_memcpy(buf, response.data, out_len);
        wr_uc_set_ret(uc, (long)out_len);
        return;
    } else if (nr == SYS_rt_sigaction) {
        int signum = (int)wr_uc_arg(uc, 0);
        const struct wr_kernel_sigaction *act =
            (const struct wr_kernel_sigaction *)(uintptr_t)wr_uc_arg(uc, 1);
        struct wr_kernel_sigaction *oldact =
            (struct wr_kernel_sigaction *)(uintptr_t)wr_uc_arg(uc, 2);
        if (signum != SIGSYS) {
            wr_uc_set_ret(uc, -ENOSYS);
            return;
        }
        if (act != NULL) {
            __builtin_memcpy(&g_guest_sigsys_action, act,
                             sizeof(g_guest_sigsys_action));
            g_guest_sigsys_action_valid = 1;
        }
        if (oldact != NULL) {
            if (g_guest_sigsys_action_valid) {
                __builtin_memcpy(oldact, &g_guest_sigsys_action,
                                 sizeof(g_guest_sigsys_action));
            } else {
                __builtin_memset(oldact, 0, sizeof(*oldact));
                oldact->handler = (unsigned long)SIG_DFL;
            }
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else {
        wr_uc_set_ret(uc, -ENOSYS);
        return;
    }

    struct wr_response response;
    int received_fd = -1;
    if (request.type == WR_REQ_BIND || request.type == WR_REQ_CONNECT) {
        response = wr_roundtrip_send_fd(g_shm, &request, g_sock, request.dirfd);
    } else {
        response = wr_roundtrip_fd(g_shm, &request, g_sock, &received_fd);
    }
    long result;
    if (received_fd >= 0) {
        result = received_fd;
    } else {
        result = (long)response.ret;
    }
    if (request.type == WR_REQ_OPENAT && result >= 0) {
        wr_track_fd((int)result, request.path);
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
    action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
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
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mount, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_umount2, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unshare, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setns, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_geteuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getegid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mkdirat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mknodat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_newfstatat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_faccessat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setgroups, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchown, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchownat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fstat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_bind, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_connect, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execve, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_readlinkat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigaction, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SIGSYS, 0, 1),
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
    g_envp = environ;
    g_guest_exe[0] = '\0';
    if (argc >= 5) {
        wr_set_guest_exe(argv[4]);
    }
    wr_clear_fd_paths();
    wr_capture_aux();

    wr_install_sigsys_handler();
    wr_install_filter();

    if (argc >= 5) {
        if (wr_load_and_run(argv[4], argc - 4, argv + 4, g_envp, &g_aux) != 0) {
            wr_print_str("guest load failed: ");
            wr_print_str(wr_loader_error);
            wr_print_str("\n");
            wr_syscall1(SYS_exit_group, 1);
        }
    }

    int result = wr_guest_main();

    struct wr_request request;
    memset(&request, 0, sizeof(request));
    request.type = WR_REQ_SHUTDOWN;
    (void)wr_roundtrip(shm, &request);

    wr_syscall1(SYS_exit_group, result);
    return result;
}

#include "runtime.h"

#include <errno.h>
#include <elf.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/auxvec.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/loop.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <ucontext.h>
#include <unistd.h>

#include "loader.h"
#include "binder_shim.h"
#include "raw_syscall.h"
#include "wr_shared.h"

struct wr_dirent64 {
    uint64_t d_ino;
    int64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

#ifndef ASHMEM_GET_SIZE
#define __ASHMEMIOC 0x77
#define ASHMEM_GET_SIZE _IO(__ASHMEMIOC, 4)
#endif

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif

#ifndef SYS_renameat2
#define SYS_renameat2 276
#endif

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS SECCOMP_RET_KILL
#endif

#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP 24
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_SET_KEEPCAPS
#define PR_SET_KEEPCAPS 8
#endif
#ifndef PR_SET_SECUREBITS
#define PR_SET_SECUREBITS 28
#endif

#define WR_BLKFLSBUF 0x1261
#define WR_SO_RCVBUFFORCE 33
#define WR_CHMOD_MAGIC 0x40000000u
#define WR_CAP_VERSION_1 0x19980330u
#define WR_CAP_VERSION_2 0x20071026u
#define WR_CAP_VERSION_3 0x20080522u

struct wr_cap_header {
    uint32_t version;
    int pid;
};

struct wr_cap_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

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
static long *g_host_pid_page;
static long g_root_host_pid;
static char g_guest_exe[WR_PATH_MAX];
static void wr_log_error(const char *prefix, const char *message);
static void wr_cred_register_pid(int32_t pid);

long wr_host_pid(void) {
    if (g_host_pid_page == NULL) {
        return wr_syscall0(SYS_gettid);
    }
    long pid = __atomic_load_n(g_host_pid_page, __ATOMIC_ACQUIRE);
    if (pid == 0) {
        pid = wr_syscall0(SYS_gettid);
        __atomic_store_n(g_host_pid_page, pid, __ATOMIC_RELEASE);
        if (g_shm != NULL) {
            wr_cred_register_pid((int32_t)pid);
        }
    }
    return pid;
}

long wr_fake_pid(void) {
    long host_pid = wr_host_pid();
    return host_pid == g_root_host_pid ? WR_FAKE_GUEST_PID : host_pid;
}

static int wr_rewrite_proc_path(const char *path, char *out, size_t out_size) {
    if (path == NULL) {
        return -EINVAL;
    }
    const char *suffix = NULL;
    long pid = 0;
    if (strcmp(path, "/proc/mounts") == 0) {
        int written = snprintf(out, out_size, "/proc/%ld/mounts", wr_host_pid());
        if (written < 0 || (size_t)written >= out_size) {
            return -ENAMETOOLONG;
        }
        return 0;
    }
    if (strncmp(path, "/proc/self", 10) == 0 &&
        (path[10] == '\0' || path[10] == '/')) {
        suffix = path + 10;
        pid = wr_host_pid();
    } else if (strncmp(path, "/proc/1", 7) == 0 &&
               (path[7] == '\0' || path[7] == '/')) {
        suffix = path + 7;
        pid = g_root_host_pid;
    } else {
        size_t len = strlen(path);
        if (len + 1 > out_size) {
            return -ENAMETOOLONG;
        }
        memcpy(out, path, len + 1);
        return 0;
    }
    if (strstr(g_guest_exe, "prng_seeder") != NULL) {
        char message[160];
        int n = snprintf(message, sizeof(message), "%s -> pid=%ld root=%ld",
                         path, pid, g_root_host_pid);
        if (n > 0) {
            wr_log_error("prng proc: ", message);
        }
    }
    int written = snprintf(out, out_size, "/proc/%ld%s", pid, suffix);
    if (written < 0 || (size_t)written >= out_size) {
        return -ENAMETOOLONG;
    }
    return 0;
}

extern char **environ;

struct wr_kernel_sigaction {
    unsigned long handler;
    unsigned long flags;
    unsigned long restorer;
    unsigned long mask;
};

struct wr_patch_frame {
    uint64_t regs[31];
    uint64_t orig_lr;
    uint64_t pc;
    uint64_t reserved[3];
};

extern void wr_patch_dispatch_asm(void);
void wr_patch_dispatch_c(struct wr_patch_frame *frame);
static void wr_fault_handler(int sig, siginfo_t *info, void *context);

struct wr_tramp_page {
    uintptr_t base;
    uint32_t next;
    uint32_t end;
};

#define WR_TRAMP_PAGES 512
static struct wr_tramp_page g_tramp_pages[WR_TRAMP_PAGES];
static unsigned int g_tramp_page_count;

static struct wr_kernel_sigaction g_guest_sigsys_action;
static int g_guest_sigsys_action_valid;
static struct wr_kernel_sigaction g_host_sigsys_action;
static struct wr_kernel_sigaction g_host_sigsys_oldact;
unsigned long g_host_tpidr;
static char g_guest_cwd[WR_PATH_MAX] = "/";
static char g_inotify_host_path[WR_PATH_MAX + 512];
static long g_guest_uid;
static long g_guest_euid;
static long g_guest_gid;
static long g_guest_egid;
static int g_fault_fd = -1;

long wr_guest_euid(void) {
    return g_guest_euid;
}

static void wr_cred_lock(void) {
    while (__atomic_exchange_n(&g_shm->cred_lock, 1u, __ATOMIC_ACQUIRE) != 0) {
        __asm__ volatile("yield" ::: "memory");
    }
}

static void wr_cred_unlock(void) {
    __atomic_store_n(&g_shm->cred_lock, 0u, __ATOMIC_RELEASE);
}

static struct wr_cred_entry *wr_cred_find_locked(int32_t pid) {
    uint32_t start = (uint32_t)pid % WR_CRED_MAX;
    for (uint32_t i = 0; i < WR_CRED_MAX; ++i) {
        struct wr_cred_entry *entry =
            &g_shm->creds[(start + i) % WR_CRED_MAX];
        if (entry->pid == pid) {
            return entry;
        }
        if (entry->pid == 0) {
            return NULL;
        }
    }
    return NULL;
}

static void wr_cred_store_locked(int32_t pid, uint32_t ruid, uint32_t euid,
                                 uint32_t rgid, uint32_t egid) {
    uint32_t start = (uint32_t)pid % WR_CRED_MAX;
    for (uint32_t i = 0; i < WR_CRED_MAX; ++i) {
        struct wr_cred_entry *entry =
            &g_shm->creds[(start + i) % WR_CRED_MAX];
        if (entry->pid == pid || entry->pid == 0) {
            entry->pid = pid;
            entry->ruid = ruid;
            entry->euid = euid;
            entry->rgid = rgid;
            entry->egid = egid;
            return;
        }
    }
    struct wr_cred_entry *entry = &g_shm->creds[start];
    entry->pid = pid;
    entry->ruid = ruid;
    entry->euid = euid;
    entry->rgid = rgid;
    entry->egid = egid;
}

static void wr_cred_register_pid(int32_t pid) {
    if (g_shm == NULL) {
        return;
    }
    wr_cred_lock();
    wr_cred_store_locked(pid, (uint32_t)g_guest_uid, (uint32_t)g_guest_euid,
                         (uint32_t)g_guest_gid, (uint32_t)g_guest_egid);
    wr_cred_unlock();
}

static void wr_cred_update_current(void) {
    if (g_shm == NULL) {
        return;
    }
    int32_t pid = (int32_t)wr_host_pid();
    wr_cred_lock();
    wr_cred_store_locked(pid, (uint32_t)g_guest_uid, (uint32_t)g_guest_euid,
                         (uint32_t)g_guest_gid, (uint32_t)g_guest_egid);
    wr_cred_unlock();
}

static int wr_cred_lookup(int32_t pid, uint32_t *euid, uint32_t *egid) {
    if (g_shm == NULL) {
        return 0;
    }
    wr_cred_lock();
    struct wr_cred_entry *entry = wr_cred_find_locked(pid);
    int found = 0;
    if (entry != NULL) {
        *euid = entry->euid;
        *egid = entry->egid;
        found = 1;
    }
    wr_cred_unlock();
    return found;
}

#define WR_FAKE_BPF_DIR "/home/ubuntu/wayondroid/fake-bpf"
#define WR_FAKE_BPF_MAX_FDS 256

struct wr_fake_bpf_entry {
    int fd;
    uint32_t id;
    uint32_t type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t map_flags;
    uint32_t kind;
};

static struct wr_fake_bpf_entry g_fake_bpf_entries[WR_FAKE_BPF_MAX_FDS];
static volatile int g_fake_bpf_lock;
static uint32_t g_fake_bpf_next_id = 0x40000000u;

static void wr_fake_bpf_lock(void) {
    while (__atomic_test_and_set(&g_fake_bpf_lock, __ATOMIC_ACQUIRE)) {
        wr_cpu_relax();
    }
}

static void wr_fake_bpf_unlock(void) {
    __atomic_clear(&g_fake_bpf_lock, __ATOMIC_RELEASE);
}

static void wr_fake_bpf_init(void) {
    for (int i = 0; i < WR_FAKE_BPF_MAX_FDS; ++i) {
        g_fake_bpf_entries[i].fd = -1;
    }
}

static struct wr_fake_bpf_entry *wr_fake_bpf_find_locked(int fd) {
    for (int i = 0; i < WR_FAKE_BPF_MAX_FDS; ++i) {
        if (g_fake_bpf_entries[i].fd == fd) {
            return &g_fake_bpf_entries[i];
        }
    }
    return NULL;
}

static void wr_fake_bpf_add(const struct wr_fake_bpf_entry *entry) {
    wr_fake_bpf_lock();
    struct wr_fake_bpf_entry *slot = NULL;
    for (int i = 0; i < WR_FAKE_BPF_MAX_FDS; ++i) {
        if (g_fake_bpf_entries[i].fd == entry->fd) {
            slot = &g_fake_bpf_entries[i];
            break;
        }
        if (g_fake_bpf_entries[i].fd < 0 && slot == NULL) {
            slot = &g_fake_bpf_entries[i];
        }
    }
    if (slot == NULL) {
        slot = &g_fake_bpf_entries[0];
    }
    *slot = *entry;
    wr_fake_bpf_unlock();
}

static void wr_fake_bpf_close(int fd) {
    wr_fake_bpf_lock();
    struct wr_fake_bpf_entry *e = wr_fake_bpf_find_locked(fd);
    if (e != NULL) {
        e->fd = -1;
    }
    wr_fake_bpf_unlock();
}

static uint32_t wr_fake_bpf_hash(const char *path) {
    uint32_t h = 2166136261u;
    if (path != NULL) {
        while (*path != '\0') {
            h ^= (uint8_t)*path++;
            h *= 16777619u;
        }
    }
    h &= 0x7fffffffu;
    return h != 0 ? h : 1;
}

static void wr_fake_bpf_describe(const char *path,
                                 struct wr_fake_bpf_entry *e) {
    e->type = BPF_MAP_TYPE_HASH;
    e->key_size = 4;
    e->value_size = 16;
    e->max_entries = 1;
    e->map_flags = 0;
    e->kind = 0;
    if (path == NULL) {
        return;
    }
    if (strstr(path, "map_bpfMemEvents_") != NULL) {
        e->type = BPF_MAP_TYPE_RINGBUF;
        e->key_size = 0;
        e->value_size = 32;
        e->max_entries = 4096;
        return;
    }
    if (strstr(path, "map_netd_packet_trace_ringbuf") != NULL) {
        e->type = BPF_MAP_TYPE_RINGBUF;
        e->key_size = 0;
        e->value_size = 24;
        e->max_entries = 32 * 1024;
        return;
    }
    if (strstr(path, "map_netd_lock_array_test_map") != NULL) {
        e->type = BPF_MAP_TYPE_ARRAY;
        e->key_size = 4;
        e->value_size = 4;
        e->max_entries = 2;
        return;
    }
    if (strstr(path, "map_netd_lock_hash_test_map") != NULL) {
        e->key_size = 4;
        e->value_size = 4;
        e->max_entries = 2;
        return;
    }
    if (strstr(path, "map_netd_stats_map_") != NULL) {
        e->key_size = 16;
        e->value_size = 32;
        e->max_entries = 5000;
        return;
    }
    if (strstr(path, "map_netd_configuration_map") != NULL) {
        e->key_size = 4;
        e->value_size = 4;
        e->max_entries = 2;
        return;
    }
    if (strstr(path, "map_netd_uid_permission_map") != NULL) {
        e->key_size = 4;
        e->value_size = 1;
        e->max_entries = 4000;
        return;
    }
    if (strstr(path, "map_netd_cookie_tag_map") != NULL) {
        e->key_size = 8;
        e->value_size = 8;
        e->max_entries = 10000;
        return;
    }
    if (strstr(path, "map_netd_uid_owner_map") != NULL) {
        e->key_size = 4;
        e->value_size = 8;
        e->max_entries = 4000;
        return;
    }
    if (strstr(path, "map_netd_uid_counterset_map") != NULL) {
        e->key_size = 4;
        e->value_size = 1;
        e->max_entries = 4000;
        return;
    }
    if (strstr(path, "map_netd_app_uid_stats_map") != NULL) {
        e->key_size = 4;
        e->value_size = 32;
        e->max_entries = 10000;
        return;
    }
    if (strstr(path, "map_netd_iface_index_name_map") != NULL) {
        e->key_size = 4;
        e->value_size = 16;
        e->max_entries = 1000;
        return;
    }
    if (strstr(path, "map_netd_iface_stats_map") != NULL) {
        e->key_size = 4;
        e->value_size = 32;
        e->max_entries = 1000;
        return;
    }
    if (strstr(path, "map_netd_ingress_discard_map") != NULL) {
        e->key_size = 16;
        e->value_size = 8;
        e->max_entries = 100;
        return;
    }
    if (strstr(path, "map_netd_local_net_access_map") != NULL) {
        e->type = BPF_MAP_TYPE_LPM_TRIE;
        e->key_size = 28;
        e->value_size = 1;
        e->max_entries = 100;
        return;
    }
    if (strstr(path, "map_netd_local_net_blocked_uid_map") != NULL ||
        strstr(path, "map_netd_data_saver_enabled_map") != NULL ||
        strstr(path, "map_netd_packet_trace_enabled_map") != NULL) {
        e->key_size = 4;
        e->value_size = 1;
        e->max_entries = 4000;
        return;
    }
    if (strstr(path, "prog_") != NULL) {
        e->type = BPF_PROG_TYPE_SOCKET_FILTER;
        e->key_size = 0;
        e->value_size = 0;
        e->max_entries = 0;
        e->kind = 1;
    }
}

static int wr_fake_bpf_open_file(const char *host, uint32_t flags) {
    struct open_how how;
    __builtin_memset(&how, 0, sizeof(how));
    how.flags = O_RDWR | O_CREAT;
    how.mode = 0644;
    long fd = wr_syscall4(SYS_openat2, AT_FDCWD, (long)host, (long)&how,
                          sizeof(how));
    if (fd < 0) {
        return (int)fd;
    }
    (void)wr_syscall3(SYS_ftruncate, fd, 1 << 20, 0);
    int access = O_RDWR;
    if ((flags & BPF_F_RDONLY) != 0) {
        access = O_RDONLY;
    } else if ((flags & BPF_F_WRONLY) != 0) {
        access = O_WRONLY;
    }
    if (access != O_RDWR) {
        (void)wr_syscall3(SYS_close_range, fd, fd, 0);
        __builtin_memset(&how, 0, sizeof(how));
        how.flags = (uint64_t)access;
        fd = wr_syscall4(SYS_openat2, AT_FDCWD, (long)host, (long)&how,
                         sizeof(how));
    }
    return (int)fd;
}

static void wr_fake_bpf_fill_info(const struct wr_fake_bpf_entry *e,
                                  struct bpf_map_info *info) {
    __builtin_memset(info, 0, sizeof(*info));
    info->type = e->type;
    info->id = e->id;
    info->key_size = e->key_size;
    info->value_size = e->value_size;
    info->max_entries = e->max_entries;
    info->map_flags = e->map_flags;
}

static long wr_fake_bpf(int cmd, union bpf_attr *attr, unsigned int size) {
    (void)size;
    if (attr == NULL) {
        return -EFAULT;
    }
    switch (cmd) {
    case BPF_OBJ_GET: {
        const char *path = (const char *)(uintptr_t)attr->pathname;
        struct wr_fake_bpf_entry e;
        __builtin_memset(&e, 0, sizeof(e));
        wr_fake_bpf_describe(path, &e);
        e.id = wr_fake_bpf_hash(path);
        char host[WR_PATH_MAX];
        snprintf(host, sizeof(host), WR_FAKE_BPF_DIR "/%08x",
                 (unsigned int)e.id);
        int fd = wr_fake_bpf_open_file(host, attr->file_flags);
        if (fd < 0) {
            return fd;
        }
        e.fd = fd;
        wr_fake_bpf_add(&e);
        return fd;
    }
    case BPF_MAP_CREATE: {
        struct wr_fake_bpf_entry e;
        __builtin_memset(&e, 0, sizeof(e));
        wr_fake_bpf_lock();
        e.id = g_fake_bpf_next_id++;
        wr_fake_bpf_unlock();
        if (e.id == 0) {
            e.id = g_fake_bpf_next_id++;
        }
        e.type = attr->map_type;
        e.key_size = attr->key_size;
        e.value_size = attr->value_size;
        e.max_entries = attr->max_entries;
        e.map_flags = attr->map_flags;
        char host[WR_PATH_MAX];
        snprintf(host, sizeof(host), WR_FAKE_BPF_DIR "/map-%08x",
                 (unsigned int)e.id);
        int fd = wr_fake_bpf_open_file(host, 0);
        if (fd < 0) {
            return fd;
        }
        e.fd = fd;
        wr_fake_bpf_add(&e);
        return fd;
    }
    case BPF_PROG_LOAD: {
        struct wr_fake_bpf_entry e;
        __builtin_memset(&e, 0, sizeof(e));
        wr_fake_bpf_lock();
        e.id = g_fake_bpf_next_id++;
        wr_fake_bpf_unlock();
        if (e.id == 0) {
            e.id = g_fake_bpf_next_id++;
        }
        e.type = attr->prog_type;
        e.kind = 1;
        char host[WR_PATH_MAX];
        snprintf(host, sizeof(host), WR_FAKE_BPF_DIR "/prog-%08x",
                 (unsigned int)e.id);
        int fd = wr_fake_bpf_open_file(host, 0);
        if (fd < 0) {
            return fd;
        }
        e.fd = fd;
        wr_fake_bpf_add(&e);
        return fd;
    }
    case BPF_MAP_GET_FD_BY_ID: {
        struct wr_fake_bpf_entry e;
        __builtin_memset(&e, 0, sizeof(e));
        wr_fake_bpf_lock();
        e.id = g_fake_bpf_next_id++;
        wr_fake_bpf_unlock();
        if (e.id == 0) {
            e.id = g_fake_bpf_next_id++;
        }
        e.type = BPF_MAP_TYPE_HASH;
        e.key_size = 4;
        e.value_size = 16;
        e.max_entries = 1;
        char host[WR_PATH_MAX];
        snprintf(host, sizeof(host), WR_FAKE_BPF_DIR "/id-%08x",
                 (unsigned int)e.id);
        int fd = wr_fake_bpf_open_file(host, 0);
        if (fd < 0) {
            return fd;
        }
        e.fd = fd;
        wr_fake_bpf_add(&e);
        return fd;
    }
    case BPF_MAP_LOOKUP_ELEM: {
        uint32_t value_size = 16;
        wr_fake_bpf_lock();
        struct wr_fake_bpf_entry *e =
            wr_fake_bpf_find_locked((int)attr->map_fd);
        if (e != NULL) {
            value_size = e->value_size;
        }
        wr_fake_bpf_unlock();
        if (value_size > 256) {
            value_size = 256;
        }
        if (attr->value != 0) {
            __builtin_memset((void *)(uintptr_t)attr->value, 0, value_size);
        }
        return 0;
    }
    case BPF_MAP_UPDATE_ELEM:
    case BPF_MAP_DELETE_ELEM:
        return 0;
    case BPF_MAP_GET_NEXT_KEY:
        return -ENOENT;
    case BPF_OBJ_GET_INFO_BY_FD: {
        struct bpf_map_info info;
        wr_fake_bpf_lock();
        struct wr_fake_bpf_entry *e =
            wr_fake_bpf_find_locked((int)attr->info.bpf_fd);
        if (e != NULL) {
            wr_fake_bpf_fill_info(e, &info);
        } else {
            struct wr_fake_bpf_entry def;
            __builtin_memset(&def, 0, sizeof(def));
            def.type = BPF_MAP_TYPE_HASH;
            def.id = 1;
            def.key_size = 4;
            def.value_size = 16;
            def.max_entries = 1;
            wr_fake_bpf_fill_info(&def, &info);
        }
        wr_fake_bpf_unlock();
        uint32_t len = attr->info.info_len;
        if (len > sizeof(info)) {
            len = sizeof(info);
        }
        if (attr->info.info != 0) {
            __builtin_memcpy((void *)(uintptr_t)attr->info.info, &info, len);
        }
        attr->info.info_len = len;
        return 0;
    }
    case BPF_MAP_LOOKUP_BATCH:
    case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
        attr->batch.count = 0;
        return -ENOENT;
    case BPF_PROG_QUERY:
        if (attr->query.prog_ids != 0) {
            *(__u32 *)(uintptr_t)attr->query.prog_ids = 1;
        }
        attr->query.prog_cnt = 1;
        return 0;
    default:
        return 0;
    }
}

#define WR_OWNER_ENTRIES 8192
struct wr_owner_entry {
    uint64_t dev;
    uint64_t ino;
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;
    uint8_t used;
    uint8_t mode_valid;
};
static struct wr_owner_entry g_owner_entries[WR_OWNER_ENTRIES];

static void wr_owner_lock(void) {
}

static void wr_owner_unlock(void) {
}

static struct wr_owner_entry *wr_owner_lookup(uint64_t dev, uint64_t ino,
                                              int create) {
    uint64_t h = (dev * 0x9e3779b97f4a7c15ULL) ^ ino;
    h ^= h >> 32;
    unsigned int start = (unsigned int)(h & (WR_OWNER_ENTRIES - 1));
    for (unsigned int i = 0; i < WR_OWNER_ENTRIES; ++i) {
        struct wr_owner_entry *e =
            &g_owner_entries[(start + i) & (WR_OWNER_ENTRIES - 1)];
        if (e->used) {
            if (e->dev == dev && e->ino == ino) {
                return e;
            }
        } else {
            if (!create) {
                return NULL;
            }
            e->used = 1;
            e->dev = dev;
            e->ino = ino;
            e->uid = 0;
            e->gid = 0;
            e->mode = 0;
            e->mode_valid = 0;
            return e;
        }
    }
    return NULL;
}

static void wr_owner_apply(struct stat *st) {
    wr_owner_lock();
    struct wr_owner_entry *e =
        wr_owner_lookup((uint64_t)st->st_dev, (uint64_t)st->st_ino, 0);
    if (e != NULL) {
        st->st_uid = e->uid;
        st->st_gid = e->gid;
    }
    wr_owner_unlock();
}

static void wr_owner_record_statx(const struct statx *stx, long uid, long gid,
                                  long mode, int set_mode) {
    uint64_t dev = makedev(stx->stx_dev_major, stx->stx_dev_minor);
    wr_owner_lock();
    struct wr_owner_entry *e = wr_owner_lookup(dev, stx->stx_ino, 1);
    if (e != NULL) {
        if (uid >= 0) {
            e->uid = (uint32_t)uid;
        } else if (!e->mode_valid && e->uid == 0 && e->gid == 0) {
            e->uid = stx->stx_uid;
        }
        if (gid >= 0) {
            e->gid = (uint32_t)gid;
        } else if (!e->mode_valid && e->uid == stx->stx_uid) {
            e->gid = stx->stx_gid;
        }
        if (!e->mode_valid) {
            e->mode = stx->stx_mode & 07777;
            e->mode_valid = 1;
        }
        if (set_mode) {
            e->mode = (uint32_t)(mode & 07777);
            e->mode_valid = 1;
        }
    }
    wr_owner_unlock();
}

static void wr_sigaction_lock(void) {
}

static void wr_sigaction_unlock(void) {
}

static void wr_print_str(const char *str);

#define WR_MAX_TRACKED_FDS 2048
static char g_fd_paths[WR_MAX_TRACKED_FDS][WR_PATH_MAX];
static unsigned char g_fd_path_valid[WR_MAX_TRACKED_FDS];
static char g_mnt_ns[32] = "mnt:[4026531832]";
static unsigned int g_mnt_ns_counter = 4026531832u;
static char g_fd_ns[WR_MAX_TRACKED_FDS][32];
static unsigned char g_fd_ns_valid[WR_MAX_TRACKED_FDS];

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

static int wr_is_mnt_ns_path(const char *path) {
    if (path == NULL) {
        return 0;
    }
    size_t len = strlen(path);
    return len >= 7 && strcmp(path + len - 7, "/ns/mnt") == 0;
}

static int wr_is_proc_fd_dir(const char *path) {
    if (path == NULL || strncmp(path, "/proc/", 6) != 0) {
        return 0;
    }
    size_t len = strlen(path);
    if (len >= 3 && strcmp(path + len - 3, "/fd") == 0) {
        return 1;
    }
    if (len >= 4 && strcmp(path + len - 4, "/fd/") == 0) {
        return 1;
    }
    return 0;
}

static void wr_track_ns_fd(int fd) {
    if (fd < 0 || fd >= WR_MAX_TRACKED_FDS) {
        return;
    }
    size_t len = wr_strlen_bounded(g_mnt_ns, sizeof(g_fd_ns[fd]) - 1);
    __builtin_memcpy(g_fd_ns[fd], g_mnt_ns, len);
    g_fd_ns[fd][len] = '\0';
    g_fd_ns_valid[fd] = 1;
}

static void wr_close_cloexec_fds(void) {
    for (int fd = 3; fd < 1000; ++fd) {
        long flags = wr_syscall3(SYS_fcntl, fd, F_GETFD, 0);
        if (flags >= 0 && (flags & FD_CLOEXEC)) {
            wr_syscall1(SYS_close, fd);
            if (fd < WR_MAX_TRACKED_FDS) {
                g_fd_path_valid[fd] = 0;
                g_fd_ns_valid[fd] = 0;
            }
        }
    }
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

static long wr_fill_stat(int fd, void *buf) {
    struct statx stx;
    long result = wr_syscall6(SYS_statx, fd, (long)"", AT_EMPTY_PATH,
                              STATX_BASIC_STATS, (long)&stx, 0);
    if (result < 0) {
        return result;
    }
    struct stat st;
    __builtin_memset(&st, 0, sizeof(st));
    st.st_dev = makedev(stx.stx_dev_major, stx.stx_dev_minor);
    st.st_ino = stx.stx_ino;
    st.st_mode = stx.stx_mode;
    st.st_nlink = stx.stx_nlink;
    st.st_uid = 0;
    st.st_gid = 0;
    st.st_rdev = makedev(stx.stx_rdev_major, stx.stx_rdev_minor);
    st.st_size = stx.stx_size;
    st.st_blksize = stx.stx_blksize;
    st.st_blocks = stx.stx_blocks;
    st.st_atim.tv_sec = stx.stx_atime.tv_sec;
    st.st_atim.tv_nsec = stx.stx_atime.tv_nsec;
    st.st_mtim.tv_sec = stx.stx_mtime.tv_sec;
    st.st_mtim.tv_nsec = stx.stx_mtime.tv_nsec;
    st.st_ctim.tv_sec = stx.stx_ctime.tv_sec;
    st.st_ctim.tv_nsec = stx.stx_ctime.tv_nsec;
    wr_owner_apply(&st);
    __builtin_memcpy(buf, &st, sizeof(st));
    return 0;
}

static int wr_copy_request_path(const char *path, struct wr_request *request) {
    if (path == NULL) {
        request->path[0] = '\0';
        request->path_len = 0;
        return 0;
    }
    char rewritten[WR_PATH_MAX];
    if (wr_rewrite_proc_path(path, rewritten, sizeof(rewritten)) < 0) {
        return -ENAMETOOLONG;
    }
    path = rewritten;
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

static int wr_copy_source_path(const char *path, struct wr_request *request) {
    if (path == NULL) {
        request->source[0] = '\0';
        return 0;
    }
    char rewritten[WR_PATH_MAX];
    if (wr_rewrite_proc_path(path, rewritten, sizeof(rewritten)) < 0) {
        return -ENAMETOOLONG;
    }
    path = rewritten;
    size_t len = 0;
    while (len + 1 < WR_PATH_MAX && path[len] != '\0') {
        request->source[len] = path[len];
        ++len;
    }
    request->source[len] = '\0';
    if (len + 1 >= WR_PATH_MAX && path[len] != '\0') {
        return -ENAMETOOLONG;
    }
    return 0;
}

static int wr_resolve_at_path(int dirfd, const char *path, char *out, size_t out_size) {
    if (path == NULL) {
        return -EINVAL;
    }
    if (path[0] == '/') {
        size_t len = wr_strlen_bounded(path, out_size);
        if (len >= out_size) {
            return -ENAMETOOLONG;
        }
        __builtin_memcpy(out, path, len + 1);
        return 0;
    }

    const char *base = g_guest_cwd[0] != '\0' ? g_guest_cwd : "/";
    if (dirfd != AT_FDCWD && dirfd >= 0 && dirfd < WR_MAX_TRACKED_FDS &&
        g_fd_path_valid[dirfd]) {
        base = g_fd_paths[dirfd];
    }
    size_t base_len = wr_strlen_bounded(base, out_size);
    size_t path_len = wr_strlen_bounded(path, out_size);
    int need_slash = base_len > 0 && base[base_len - 1] != '/';
    if (base_len + (need_slash ? 1 : 0) + path_len + 1 > out_size) {
        return -ENAMETOOLONG;
    }
    __builtin_memcpy(out, base, base_len);
    size_t pos = base_len;
    if (need_slash) {
        out[pos++] = '/';
    }
    __builtin_memcpy(out + pos, path, path_len);
    out[pos + path_len] = '\0';
    return 0;
}

static int wr_make_host_path(const char *guest_path, char *host,
                             size_t host_size) {
    if (guest_path == NULL) {
        return -EINVAL;
    }
    size_t root_len = strlen(g_shm->rootfs);
    size_t guest_len = strlen(guest_path);
    if (root_len + guest_len + 1 > host_size) {
        return -ENAMETOOLONG;
    }
    __builtin_memcpy(host, g_shm->rootfs, root_len);
    __builtin_memcpy(host + root_len, guest_path, guest_len + 1);
    return 0;
}

static int wr_tramp_page_init(uintptr_t base) {
    if (g_tramp_page_count >= WR_TRAMP_PAGES) {
        return -1;
    }
    uint32_t *code = (uint32_t *)base;
    code[0] = 0x58000051u; /* ldr x17, [pc, #8] */
    code[1] = 0xD61F0220u; /* br x17 */
    *(uint64_t *)(base + 8) = (uint64_t)(uintptr_t)wr_patch_dispatch_asm;
    struct wr_tramp_page *page = &g_tramp_pages[g_tramp_page_count++];
    page->base = base;
    page->next = 16;
    page->end = 4096;
    __builtin___clear_cache((char *)base, (char *)base + 16);
    return 0;
}

static int wr_tramp_page_usable(const struct wr_tramp_page *page,
                                uintptr_t site) {
    if (page->next + 64 > page->end) {
        return 0;
    }
    int64_t delta = (int64_t)page->base - (int64_t)site;
    return delta >= -(1LL << 27) && delta < (1LL << 27);
}

static struct wr_tramp_page *wr_find_tramp_page(uintptr_t site) {
    for (unsigned int i = 0; i < g_tramp_page_count; ++i) {
        if (wr_tramp_page_usable(&g_tramp_pages[i], site)) {
            return &g_tramp_pages[i];
        }
    }
    return NULL;
}

static uintptr_t wr_try_mmap_page(uintptr_t address) {
    long result = wr_syscall6(SYS_mmap, (long)address, 4096,
                              PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANONYMOUS |
                                  MAP_FIXED_NOREPLACE,
                              -1, 0);
    if (result < 0 || (uintptr_t)result != address) {
        return 0;
    }
    return address;
}

static struct wr_tramp_page *wr_alloc_tramp_page(uintptr_t start,
                                                 uintptr_t end) {
    uintptr_t lo = start & ~(uintptr_t)4095;
    uintptr_t hi = (end + 4095) & ~(uintptr_t)4095;
    for (unsigned int i = 0; i < 4096; ++i) {
        uintptr_t cand = hi + (uintptr_t)i * 4096;
        if (cand - start >= (1ULL << 27)) {
            break;
        }
        if (wr_try_mmap_page(cand) != 0) {
            if (wr_tramp_page_init(cand) == 0) {
                return &g_tramp_pages[g_tramp_page_count - 1];
            }
            (void)wr_syscall2(SYS_munmap, (long)cand, 4096);
            return NULL;
        }
    }
    for (unsigned int i = 1; i < 4096; ++i) {
        if (lo < (uintptr_t)i * 4096) {
            break;
        }
        uintptr_t cand = lo - (uintptr_t)i * 4096;
        if (end - cand >= (1ULL << 27)) {
            break;
        }
        if (wr_try_mmap_page(cand) != 0) {
            if (wr_tramp_page_init(cand) == 0) {
                return &g_tramp_pages[g_tramp_page_count - 1];
            }
            (void)wr_syscall2(SYS_munmap, (long)cand, 4096);
            return NULL;
        }
    }
    return NULL;
}

/*
 * Only patch syscalls that need in-process emulation, or that are frequent
 * enough that a seccomp SIGSYS would cost more than the trampoline. All
 * other syscalls run natively; emulated ones not listed here are handled by
 * the seccomp trap path.
 */
static const uint16_t wr_patch_syscalls[] = {
    SYS_openat,       SYS_close,          SYS_fstat,
    SYS_newfstatat,   SYS_faccessat,      SYS_readlinkat,
    SYS_getdents64,   SYS_execve,         SYS_mmap,
    SYS_mprotect,     SYS_madvise,        SYS_ioctl,
    SYS_getsockopt,   SYS_sendto,         SYS_connect,
    SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_inotify_add_watch,
    SYS_getpid,       SYS_getppid,        SYS_getuid,
    SYS_geteuid,      SYS_getgid,         SYS_getegid,
    SYS_bpf,
};

static int wr_svc_should_patch(uintptr_t site, uintptr_t start) {
    if (site < start + 4) {
        return 0;
    }
    uint32_t prev = *(const uint32_t *)(site - 4);
    uint32_t mask = 0xFFE0001Fu;
    uint32_t mov_x = 0xD2800008u;
    uint32_t mov_w = 0x52800008u;
    if ((prev & mask) != mov_x && (prev & mask) != mov_w) {
        return 0;
    }
    uint32_t imm = (prev >> 5) & 0xFFFFu;
    for (size_t i = 0;
         i < sizeof(wr_patch_syscalls) / sizeof(wr_patch_syscalls[0]); ++i) {
        if (imm == wr_patch_syscalls[i]) {
            return 1;
        }
    }
    return 0;
}

void wr_patch_executable_range(uintptr_t start, uintptr_t end, int prot) {
    if (end <= start || (prot & PROT_EXEC) == 0) {
        return;
    }
    uintptr_t page_start = start & ~(uintptr_t)4095;
    uintptr_t page_end = (end + 4095) & ~(uintptr_t)4095;
    if (wr_syscall3(SYS_mprotect, (long)page_start,
                    (long)(page_end - page_start),
                    PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return;
    }

    for (uintptr_t site = start; site + 4 <= end; site += 4) {
        if (*(const uint32_t *)site != 0xD4000001u) {
            continue;
        }
        if (!wr_svc_should_patch(site, start)) {
            continue;
        }
        struct wr_tramp_page *page = wr_find_tramp_page(site);
        if (page == NULL) {
            page = wr_alloc_tramp_page(start, end);
            if (page == NULL) {
                continue;
            }
        }
        if (page->next + 64 > page->end) {
            continue;
        }
        uintptr_t stub = page->base + page->next;
        int64_t site_delta = (int64_t)stub - (int64_t)site;
        if (site_delta < -(1LL << 27) || site_delta >= (1LL << 27)) {
            continue;
        }
        uint32_t *code = (uint32_t *)stub;
        code[0] = 0xD10083FFu; /* sub sp, sp, #32 */
        code[1] = 0xA90047F0u; /* stp x16, x17, [sp] */
        code[2] = 0xF9000BFEu; /* str x30, [sp, #16] */
        code[3] = 0x580000B0u; /* ldr x16, [pc, #20] */
        code[4] = 0x5800005Eu; /* ldr x30, [pc, #8] */
        int64_t local_delta = (int64_t)page->base - (int64_t)(stub + 20);
        code[5] = 0x14000000u |
                  (uint32_t)((local_delta / 4) & 0x03FFFFFF);
        *(uint64_t *)(stub + 24) = (uint64_t)(site + 4);
        *(uint64_t *)(stub + 32) = (uint64_t)(stub + 40);

        uintptr_t ret = stub + 40;
        uint32_t *rcode = (uint32_t *)ret;
        rcode[0] = 0xF94003F0u; /* ldr x16, [sp] */
        rcode[1] = 0xF94007F1u; /* ldr x17, [sp, #8] */
        rcode[2] = 0xF9400BFEu; /* ldr x30, [sp, #16] */
        rcode[3] = 0x910083FFu; /* add sp, sp, #32 */
        int64_t ret_delta = (int64_t)(site + 4) - (int64_t)(ret + 16);
        rcode[4] = 0x14000000u |
                   (uint32_t)((ret_delta / 4) & 0x03FFFFFF);
        rcode[5] = 0xD503201Fu; /* nop */
        __builtin___clear_cache((char *)stub, (char *)stub + 64);

        uint32_t branch = 0x14000000u |
                          (uint32_t)((site_delta / 4) & 0x03FFFFFF);
        *(volatile uint32_t *)site = branch;
        __builtin___clear_cache((char *)site, (char *)site + 4);
        page->next += 64;
    }

    (void)wr_syscall3(SYS_mprotect, (long)page_start,
                      (long)(page_end - page_start), prot);
}

static int wr_dup_fd_low(int fd) {
    long low = wr_syscall6(SYS_fcntl, fd, F_DUPFD_CLOEXEC, 0, 0, 0, 0);
    return low >= 0 ? (int)low : -1;
}

static uint64_t wr_host_fd_size(int fd) {
    struct statx stx;
    long result = wr_syscall6(SYS_statx, fd, (long)"", AT_EMPTY_PATH,
                              STATX_BASIC_STATS, (long)&stx, 0);
    if (result != 0) {
        return UINT64_MAX;
    }
    return stx.stx_size;
}

static void __attribute__((noreturn)) wr_host_rt_sigreturn(uint64_t sp) {
    register long x8 __asm__("x8") = SYS_rt_sigreturn;
    __asm__ volatile("mov sp, %0\n\tsvc #0"
                     :
                     : "r"(sp), "r"(x8)
                     : "memory");
    __builtin_unreachable();
}

static void wr_log_error(const char *prefix, const char *message) {
    struct wr_request request;
    __builtin_memset(&request, 0, sizeof(request));
    request.type = WR_REQ_LOG;
    size_t len = 0;
    while (prefix != NULL && prefix[len] != '\0' && len + 1 < WR_PATH_MAX) {
        request.path[len] = prefix[len];
        ++len;
    }
    while (message != NULL && *message != '\0' && len + 1 < WR_PATH_MAX) {
        request.path[len++] = *message++;
    }
    request.path[len] = '\0';
    request.path_len = (uint32_t)len;
    (void)wr_roundtrip_fd(g_shm, &request, g_sock, NULL);
}

static void wr_debug_prng_path(const char *tag, const char *path, long ret) {
    (void)tag;
    (void)path;
    (void)ret;
}

static const char *wr_strip_rootfs(const char *path) {
    if (path == NULL || g_shm == NULL) {
        return path;
    }
    size_t rootfs_len = strlen(g_shm->rootfs);
    if (rootfs_len > 0 && strncmp(path, g_shm->rootfs, rootfs_len) == 0 &&
        path[rootfs_len] == '/') {
        return path + rootfs_len;
    }
    return path;
}

static int wr_fd_is_hidden(int fd) {
    if (fd >= 1000) {
        return 1;
    }
    if (fd <= 2) {
        return 0;
    }
    const char *target = NULL;
    char path[WR_PATH_MAX];
    if (fd < WR_MAX_TRACKED_FDS && g_fd_path_valid[fd]) {
        target = g_fd_paths[fd];
    } else {
        struct wr_request request;
        __builtin_memset(&request, 0, sizeof(request));
        request.type = WR_REQ_READLINKAT;
        request.dirfd = AT_FDCWD;
        int n = snprintf(request.path, sizeof(request.path), "/proc/%ld/fd/%d",
                         wr_host_pid(), fd);
        if (n <= 0 || (size_t)n >= sizeof(request.path)) {
            return 0;
        }
        request.path_len = (uint32_t)n;
        struct wr_response response =
            wr_roundtrip_fd(g_shm, &request, g_sock, NULL);
        if (response.ret < 0) {
            return 0;
        }
        size_t len = strlen(response.data);
        if (len >= sizeof(path)) {
            len = sizeof(path) - 1;
        }
        __builtin_memcpy(path, response.data, len);
        path[len] = '\0';
        target = wr_strip_rootfs(path);
    }
    if (target == NULL) {
        return 0;
    }
    if (strncmp(target, "socket:[", 8) == 0) {
        return 0;
    }
    return strcmp(target, "/dev/null") != 0 &&
           strcmp(target, "/dev/urandom") != 0;
}

void wr_shim_logf(const char *tag, long a, long b) {
    char message[128];
    int n = snprintf(message, sizeof(message), "%ld %ld pid=%ld", a, b,
                     (long)wr_fake_pid());
    if (n < 0) {
        return;
    }
    if (n >= (int)sizeof(message)) {
        n = (int)sizeof(message) - 1;
    }
    message[n] = '\0';
    wr_log_error(tag, message);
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

static void wr_reserve_stack_region(void) {
    unsigned long stack_start = 0;
    unsigned long stack_end = 0;
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps != NULL) {
        char line[512];
        while (fgets(line, sizeof(line), maps) != NULL) {
            if (strstr(line, "[stack]") != NULL) {
                if (sscanf(line, "%lx-%lx", &stack_start, &stack_end) == 2) {
                    break;
                }
            }
        }
        fclose(maps);
    }
    if (stack_start == 0 || stack_end <= stack_start) {
        return;
    }
    size_t limit = 8 * 1024 * 1024;
    struct rlimit rl;
    if (getrlimit(RLIMIT_STACK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        limit = (size_t)rl.rlim_cur;
    }
    if (limit == 0 || stack_end <= limit) {
        return;
    }
    uintptr_t base = stack_end - limit;
    if (base >= stack_start) {
        return;
    }
    size_t gap = stack_start - base;
    void *mapped = mmap((void *)base, gap, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    fprintf(stderr, "stack region %p-%p maps %p errno=%d\n", (void *)base,
            (void *)stack_start, mapped, mapped == MAP_FAILED ? errno : 0);
    if (mapped == MAP_FAILED) {
        for (uintptr_t addr = base; addr < stack_start; addr += 4096) {
            (void)mmap((void *)addr, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        }
    }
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

static inline uintptr_t wr_uc_sp(const ucontext_t *uc) {
#if defined(__aarch64__)
    return (uintptr_t)uc->uc_mcontext.sp;
#else
    return (uintptr_t)uc->uc_mcontext.gregs[REG_RSP];
#endif
}

static inline void wr_uc_set_ret(ucontext_t *uc, long value) {
#if defined(__aarch64__)
    uc->uc_mcontext.regs[0] = (unsigned long long)value;
#else
    uc->uc_mcontext.gregs[REG_RAX] = (greg_t)value;
#endif
}

static void wr_reinstall_host_sigsys_handler(void) {
    wr_sigaction_lock();
    (void)wr_syscall4(SYS_rt_sigaction, SIGSYS,
                      (long)&g_host_sigsys_action,
                      (long)&g_host_sigsys_oldact, 8);
    wr_sigaction_unlock();
}

static void *wr_sigsys_reinstall_loop(void *arg) {
    (void)arg;
    for (;;) {
        wr_reinstall_host_sigsys_handler();
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 1000000;
        (void)wr_syscall2(SYS_nanosleep, (long)&ts, 0);
    }
    return NULL;
}

static void wr_start_sigsys_reinstall_thread(void) {
    unsigned long guest_tpidr;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(guest_tpidr));
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(g_host_tpidr));
    pthread_t thread;
    (void)pthread_create(&thread, NULL, wr_sigsys_reinstall_loop, NULL);
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(guest_tpidr));
    __asm__ volatile("isb");
}

static int wr_try_direct_unix_connect(int sockfd, const void *addr,
                                      size_t addrlen, long *result) {
    if (addrlen < sizeof(sa_family_t) || addrlen > sizeof(struct sockaddr_un)) {
        return 0;
    }
    const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
    if (un->sun_family != AF_UNIX) {
        return 0;
    }
    size_t path_len = addrlen - offsetof(struct sockaddr_un, sun_path);
    if (path_len == 0) {
        return 0;
    }
    if (un->sun_path[0] == '\0') {
        *result = wr_syscall6(SYS_connect, sockfd, (long)addr, addrlen, 0, 0, 0);
        return 1;
    }
    while (path_len > 0 && un->sun_path[path_len - 1] == '\0') {
        --path_len;
    }
    if (path_len == 0 || path_len >= sizeof(un->sun_path)) {
        return 0;
    }
    char guest_path[sizeof(un->sun_path)];
    __builtin_memcpy(guest_path, un->sun_path, path_len);
    guest_path[path_len] = '\0';
    if (strncmp(guest_path, "/dev/socket/", 12) != 0) {
        return 0;
    }
    char host_path[WR_PATH_MAX + 512];
    if (wr_make_host_path(guest_path, host_path, sizeof(host_path)) < 0 ||
        strlen(host_path) >= sizeof(un->sun_path)) {
        return 0;
    }
    struct sockaddr_un host_un;
    __builtin_memset(&host_un, 0, sizeof(host_un));
    host_un.sun_family = AF_UNIX;
    __builtin_memcpy(host_un.sun_path, host_path, strlen(host_path) + 1);
    socklen_t host_len =
        (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                    strlen(host_path) + 1);
    *result = wr_syscall6(SYS_connect, sockfd, (long)&host_un, host_len, 0, 0, 0);
    return 1;
}

static int wr_translate_unix_addr(const void *addr, size_t addrlen,
                                  struct sockaddr_un *out,
                                  socklen_t *outlen) {
    if (addrlen < sizeof(sa_family_t) || addrlen > sizeof(struct sockaddr_un)) {
        return 0;
    }
    const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
    if (un->sun_family != AF_UNIX) {
        return 0;
    }
    size_t path_len = addrlen - offsetof(struct sockaddr_un, sun_path);
    if (path_len == 0) {
        return 0;
    }
    if (un->sun_path[0] == '\0') {
        return 0;
    }
    while (path_len > 0 && un->sun_path[path_len - 1] == '\0') {
        --path_len;
    }
    if (path_len == 0 || path_len >= sizeof(un->sun_path)) {
        return 0;
    }
    char guest_path[sizeof(un->sun_path)];
    __builtin_memcpy(guest_path, un->sun_path, path_len);
    guest_path[path_len] = '\0';
    char host_path[WR_PATH_MAX + 512];
    const char *translated = guest_path;
    if (strncmp(guest_path, "/proc/", 6) != 0 &&
        strncmp(guest_path, "/sys/", 5) != 0) {
        if (wr_make_host_path(guest_path, host_path, sizeof(host_path)) < 0) {
            return 0;
        }
        translated = host_path;
    }
    if (strlen(translated) >= sizeof(un->sun_path)) {
        return 0;
    }
    __builtin_memset(out, 0, sizeof(*out));
    out->sun_family = AF_UNIX;
    __builtin_memcpy(out->sun_path, translated, strlen(translated) + 1);
    *outlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                          strlen(translated) + 1);
    return 1;
}

static int wr_is_system_path(const char *path) {
    static const char *const prefixes[] = {
        "/system/", "/system_ext/", "/product/", "/vendor/", "/odm/",
        "/apex/", "/system_dlkm/", "/vendor_dlkm/", "/odm_dlkm/",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
        size_t len = strlen(prefixes[i]);
        if (strncmp(path, prefixes[i], len) == 0) {
            return 1;
        }
    }
    return 0;
}

static void wr_handle_syscall_context(ucontext_t *uc, siginfo_t *info,
                                      int from_patch) {
    if (g_host_pid_page != NULL &&
        __atomic_load_n(g_host_pid_page, __ATOMIC_RELAXED) == 0) {
        (void)wr_host_pid();
    }
    long nr = wr_uc_nr(uc);
    if (info != NULL && info->si_arch != WR_AUDIT_ARCH) {
        char debug[64];
        snprintf(debug, sizeof(debug), "pid=%ld arch=%x nr=%ld",
                 wr_host_pid(), info->si_arch, nr);
        wr_log_error("sigsys arch: ", debug);
    }
    if (0) {
        static int debug_count;
        if (debug_count < 1000) {
            ++debug_count;
            char debug[WR_PATH_MAX + 64];
            snprintf(debug, sizeof(debug), "pid=%ld nr=%ld exe=%s",
                     wr_host_pid(), nr, g_guest_exe);
            wr_log_error("sigsys: ", debug);
        }
    }

    struct wr_request request;
    __builtin_memset(&request, 0, sizeof(request));

    if (nr == SYS_getpid) {
        wr_uc_set_ret(uc, wr_fake_pid());
        return;
    } else if (nr == SYS_getppid) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_mount) {
        request.type = WR_REQ_MOUNT;
        request.flags = (uint32_t)wr_uc_arg(uc, 3);
        if (wr_copy_source_path(
                (const char *)(uintptr_t)wr_uc_arg(uc, 0), &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        if (wr_copy_request_path(
                (const char *)(uintptr_t)wr_uc_arg(uc, 1), &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_umount2) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_unlinkat) {
        request.type = WR_REQ_UNLINKAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.flags = (uint32_t)wr_uc_arg(uc, 2);
        char resolved[WR_PATH_MAX];
        if (wr_resolve_at_path(request.dirfd,
                               (const char *)(uintptr_t)wr_uc_arg(uc, 1),
                               resolved, sizeof(resolved)) < 0 ||
            wr_copy_request_path(resolved, &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_renameat || nr == SYS_renameat2) {
        request.type = WR_REQ_RENAMEAT;
        request.dirfd = AT_FDCWD;
        request.flags = nr == SYS_renameat2 ? (uint32_t)wr_uc_arg(uc, 4) : 0;
        char old_path[WR_PATH_MAX];
        char new_path[WR_PATH_MAX];
        if (wr_resolve_at_path((int)wr_uc_arg(uc, 0),
                               (const char *)(uintptr_t)wr_uc_arg(uc, 1),
                               old_path, sizeof(old_path)) < 0 ||
            wr_resolve_at_path((int)wr_uc_arg(uc, 2),
                               (const char *)(uintptr_t)wr_uc_arg(uc, 3),
                               new_path, sizeof(new_path)) < 0) {
            wr_uc_set_ret(uc, -EINVAL);
            return;
        }
        if (wr_copy_source_path(old_path, &request) < 0 ||
            wr_copy_request_path(new_path, &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_ioctl) {
        long fd = wr_uc_arg(uc, 0);
        long request = wr_uc_arg(uc, 1);
        if (request == ASHMEM_GET_SIZE) {
            long current = wr_syscall3(SYS_lseek, fd, 0, SEEK_CUR);
            long size = wr_syscall3(SYS_lseek, fd, 0, SEEK_END);
            if (current >= 0) {
                (void)wr_syscall3(SYS_lseek, fd, current, SEEK_SET);
            }
            char debug[64];
            snprintf(debug, sizeof(debug), "fd=%ld size=%ld", fd, size);
            wr_log_error("ashmem get size: ", debug);
            wr_uc_set_ret(uc, size);
            return;
        }
        if (fd >= 1000) {
            long result = wr_binder_ioctl((int)fd, (unsigned int)wr_uc_arg(uc, 1),
                                          wr_uc_arg(uc, 2), uc);
            if (from_patch && result == -ENOSYS) {
                int low = wr_dup_fd_low((int)fd);
                if (low >= 0) {
                    result = wr_syscall6(SYS_ioctl, low, request,
                                         wr_uc_arg(uc, 2), 0, 0, 0);
                    (void)wr_syscall6(SYS_close_range, low, low, 0, 0, 0, 0);
                }
            }
            wr_uc_set_ret(uc, result);
            return;
        }
        int loop_request =
            request == LOOP_CTL_ADD || request == LOOP_CTL_GET_FREE ||
            request == LOOP_SET_FD || request == LOOP_SET_STATUS64 ||
            request == LOOP_SET_BLOCK_SIZE || request == LOOP_CLR_FD ||
            request == LOOP_CONFIGURE || request == WR_BLKFLSBUF;
        if (loop_request) {
            wr_uc_set_ret(uc, request == LOOP_CTL_ADD ? 1 : 0);
            return;
        }
        if (from_patch) {
            long result = wr_syscall6(SYS_ioctl, fd, request,
                                      wr_uc_arg(uc, 2), 0, 0, 0);
            wr_uc_set_ret(uc, result);
            return;
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_fchmod || nr == SYS_fchmodat ||
               nr == SYS_fchmodat2) {
        if (nr == SYS_fchmod) {
            int fd = (int)wr_uc_arg(uc, 0);
            long mode = wr_uc_arg(uc, 1);
            (void)wr_syscall6(SYS_fchmod, fd, mode | WR_CHMOD_MAGIC,
                              0, 0, 0, 0);
            struct statx stx;
            long r = wr_syscall6(SYS_statx, fd, (long)"", AT_EMPTY_PATH,
                                 STATX_BASIC_STATS, (long)&stx, 0);
            if (r == 0) {
                wr_owner_record_statx(&stx, -1, -1, mode, 1);
            }
            wr_uc_set_ret(uc, 0);
            return;
        }
        int dirfd = (int)wr_uc_arg(uc, 0);
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 1);
        long mode = wr_uc_arg(uc, 2);
        int flags = (int)wr_uc_arg(uc, 3);
        if (path == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        if (path[0] == '\0' && (flags & AT_EMPTY_PATH)) {
            (void)wr_syscall6(SYS_fchmod, dirfd, mode | WR_CHMOD_MAGIC,
                              0, 0, 0, 0);
            struct statx stx;
            long r = wr_syscall6(SYS_statx, dirfd, (long)"", AT_EMPTY_PATH,
                                 STATX_BASIC_STATS, (long)&stx, 0);
            if (r == 0) {
                wr_owner_record_statx(&stx, -1, -1, mode, 1);
            }
            wr_uc_set_ret(uc, 0);
            return;
        }
        char resolved[WR_PATH_MAX];
        char host[WR_PATH_MAX + 512];
        if (wr_resolve_at_path(dirfd, path, resolved, sizeof(resolved)) < 0 ||
            wr_make_host_path(resolved, host, sizeof(host)) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        if (nr == SYS_fchmodat2 || flags != 0) {
            (void)wr_syscall6(SYS_fchmodat2, AT_FDCWD, (long)host,
                              mode | WR_CHMOD_MAGIC, flags, 0, 0);
        } else {
            (void)wr_syscall6(SYS_fchmodat, AT_FDCWD, (long)host,
                              mode | WR_CHMOD_MAGIC, 0, 0, 0);
        }
        struct statx stx;
        long r = wr_syscall6(SYS_statx, AT_FDCWD, (long)host,
                             (flags & AT_SYMLINK_NOFOLLOW)
                                 ? AT_SYMLINK_NOFOLLOW
                                 : 0,
                             STATX_BASIC_STATS, (long)&stx, 0);
        if (r == 0) {
            wr_owner_record_statx(&stx, -1, -1, mode, 1);
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_inotify_add_watch) {
        int fd = (int)wr_uc_arg(uc, 0);
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 1);
        uint32_t mask = (uint32_t)wr_uc_arg(uc, 2);
        if (path == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        char resolved[WR_PATH_MAX];
        if (wr_resolve_at_path(AT_FDCWD, path, resolved, sizeof(resolved)) < 0 ||
            wr_make_host_path(resolved, g_inotify_host_path,
                              sizeof(g_inotify_host_path)) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        long result = wr_syscall6(SYS_inotify_add_watch, fd,
                                  (long)g_inotify_host_path, mask, 0, 0, 0);
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_capget) {
        struct wr_cap_header *hdr =
            (struct wr_cap_header *)(uintptr_t)wr_uc_arg(uc, 0);
        struct wr_cap_data *data =
            (struct wr_cap_data *)(uintptr_t)wr_uc_arg(uc, 1);
        if (hdr == NULL || data == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        uint32_t fill = 0xffffffffu;
        int count = hdr->version == WR_CAP_VERSION_1 ? 1 : 2;
        for (int i = 0; i < count; ++i) {
            data[i].effective = fill;
            data[i].permitted = fill;
            data[i].inheritable = fill;
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_prctl) {
        long option = wr_uc_arg(uc, 0);
        int fake = option == PR_CAPBSET_DROP || option == PR_CAP_AMBIENT ||
                   option == PR_SET_KEEPCAPS ||
                   option == PR_SET_SECUREBITS || option == PR_SET_SECCOMP;
        if (from_patch && !fake) {
            long result = wr_syscall6(SYS_prctl, option, wr_uc_arg(uc, 1),
                                      wr_uc_arg(uc, 2), wr_uc_arg(uc, 3),
                                      wr_uc_arg(uc, 4), 0);
            wr_uc_set_ret(uc, result);
            return;
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_capset || nr == SYS_prlimit64 || nr == SYS_setrlimit ||
               nr == SYS_setpriority || nr == SYS_seccomp) {
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_mmap) {
        long addr = wr_uc_arg(uc, 0);
        long len = wr_uc_arg(uc, 1);
        long prot = wr_uc_arg(uc, 2);
        long flags = wr_uc_arg(uc, 3);
        int fd = (int)wr_uc_arg(uc, 4);
        long offset = wr_uc_arg(uc, 5);
        long result;
        if (from_patch && !(fd >= 1000 && fd <= 100000)) {
            result = wr_syscall6(SYS_mmap, addr, len, prot, flags, fd,
                                 offset);
        } else {
            result = wr_binder_mmap(fd, (uint64_t)addr, (uint64_t)len,
                                    (int)prot, (int)flags, (uint64_t)offset);
            if (from_patch && result == -ENOSYS) {
                int low = wr_dup_fd_low(fd);
                if (low >= 0) {
                    result = wr_syscall6(SYS_mmap, addr, len, prot, flags,
                                         low, offset);
                    (void)wr_syscall6(SYS_close_range, low, low, 0, 0, 0, 0);
                }
            }
        }
        if (from_patch && result > 0 && (prot & PROT_EXEC) && len > 0) {
            uintptr_t patch_end = (uintptr_t)result + (uintptr_t)len;
            if (!(flags & MAP_ANONYMOUS) && fd >= 0) {
                uint64_t file_size = wr_host_fd_size(fd);
                if (file_size != UINT64_MAX) {
                    uint64_t off = (uint64_t)offset;
                    if (off >= file_size) {
                        patch_end = (uintptr_t)result;
                    } else {
                        uint64_t avail = file_size - off;
                        if (avail < (uint64_t)len) {
                            patch_end =
                                (uintptr_t)result + (uintptr_t)avail;
                        }
                    }
                }
            }
            if (patch_end > (uintptr_t)result) {
                wr_patch_executable_range((uintptr_t)result, patch_end,
                                          (int)prot);
            }
        }
        if (result == -ENOSYS) {
            char debug[WR_PATH_MAX + 32];
            snprintf(debug, sizeof(debug), "fd=%d exe=%s", fd, g_guest_exe);
            wr_log_error("mmap ENOSYS: ", debug);
        }
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_mprotect) {
        long addr = wr_uc_arg(uc, 0);
        long len = wr_uc_arg(uc, 1);
        long prot = wr_uc_arg(uc, 2);
        long result = wr_syscall6(SYS_mprotect, addr, len, prot, 0, 0, 0);
        if (from_patch && result == 0 && (prot & PROT_EXEC) && len > 0) {
            wr_patch_executable_range((uintptr_t)addr,
                                      (uintptr_t)(addr + len), (int)prot);
        }
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_close) {
        int fd = (int)wr_uc_arg(uc, 0);
        wr_binder_close(fd);
        wr_fake_bpf_close(fd);
        if (fd >= 0 && fd < WR_MAX_TRACKED_FDS) {
            g_fd_path_valid[fd] = 0;
            g_fd_ns_valid[fd] = 0;
        }
        long result = wr_syscall6(SYS_close_range, fd, fd, 0, 0, 0, 0);
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_setsockopt) {
        long optname = wr_uc_arg(uc, 2);
        if (from_patch && optname != WR_SO_RCVBUFFORCE) {
            long result = wr_syscall6(SYS_setsockopt, wr_uc_arg(uc, 0),
                                      wr_uc_arg(uc, 1), optname,
                                      wr_uc_arg(uc, 3), wr_uc_arg(uc, 4), 0);
            wr_uc_set_ret(uc, result);
            return;
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_getsockopt) {
        int fd = (int)wr_uc_arg(uc, 0);
        int level = (int)wr_uc_arg(uc, 1);
        int optname = (int)wr_uc_arg(uc, 2);
        void *optval = (void *)(uintptr_t)wr_uc_arg(uc, 3);
        socklen_t *optlen = (socklen_t *)(uintptr_t)wr_uc_arg(uc, 4);
        long result = wr_syscall6(SYS_getsockopt, fd, level, optname,
                                  (long)optval, (long)optlen, 0);
        if (result == 0 && level == SOL_SOCKET && optname == SO_PEERCRED &&
            optval != NULL && optlen != NULL &&
            *optlen >= sizeof(struct ucred)) {
            struct ucred *cred = (struct ucred *)optval;
            uint32_t euid = 0, egid = 0;
            int found = wr_cred_lookup(cred->pid, &euid, &egid);
            if (found) {
                cred->uid = euid;
                cred->gid = egid;
            }
            if ((long)cred->pid == g_root_host_pid) {
                cred->pid = WR_FAKE_GUEST_PID;
            }
        }
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_sendto) {
        int fd = (int)wr_uc_arg(uc, 0);
        const void *buf = (const void *)(uintptr_t)wr_uc_arg(uc, 1);
        size_t len = (size_t)wr_uc_arg(uc, 2);
        int flags = (int)wr_uc_arg(uc, 3);
        const void *dest = (const void *)(uintptr_t)wr_uc_arg(uc, 4);
        size_t addrlen = (size_t)wr_uc_arg(uc, 5);
        struct sockaddr_un translated;
        socklen_t translated_len = 0;
        if (dest != NULL &&
            wr_translate_unix_addr(dest, addrlen, &translated,
                                   &translated_len)) {
            long result = wr_syscall6(SYS_sendto, fd, (long)buf, (long)len,
                                      flags, (long)&translated,
                                      translated_len);
            wr_uc_set_ret(uc, result);
            return;
        }
        long result = wr_syscall6(SYS_sendto, fd, (long)buf, (long)len,
                                  flags, (long)dest, (long)addrlen);
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_unshare || nr == SYS_setns) {
        if (nr == SYS_unshare) {
            if ((wr_uc_arg(uc, 0) & CLONE_NEWNS) != 0) {
                ++g_mnt_ns_counter;
                snprintf(g_mnt_ns, sizeof(g_mnt_ns), "mnt:[%u]",
                         g_mnt_ns_counter);
            }
        } else {
            int fd = (int)wr_uc_arg(uc, 0);
            if (fd >= 0 && fd < WR_MAX_TRACKED_FDS && g_fd_ns_valid[fd]) {
                size_t len = wr_strlen_bounded(g_fd_ns[fd],
                                               sizeof(g_mnt_ns) - 1);
                __builtin_memcpy(g_mnt_ns, g_fd_ns[fd], len);
                g_mnt_ns[len] = '\0';
            }
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_getuid || nr == SYS_geteuid ||
               nr == SYS_getgid || nr == SYS_getegid) {
        long value = nr == SYS_getuid ? g_guest_uid :
                     nr == SYS_geteuid ? g_guest_euid :
                     nr == SYS_getgid ? g_guest_gid : g_guest_egid;
        wr_uc_set_ret(uc, value);
        return;
    } else if (nr == SYS_setuid || nr == SYS_setgid ||
               nr == SYS_setresuid || nr == SYS_setresgid ||
               nr == SYS_setreuid || nr == SYS_setregid) {
        long a = wr_uc_arg(uc, 0);
        long b = wr_uc_arg(uc, 1);
        if (nr == SYS_setuid) {
            if (a != -1) {
                g_guest_uid = a;
                g_guest_euid = a;
            }
        } else if (nr == SYS_setgid) {
            if (a != -1) {
                g_guest_gid = a;
                g_guest_egid = a;
            }
        } else if (nr == SYS_setresuid) {
            if (a != -1) g_guest_uid = a;
            if (b != -1) g_guest_euid = b;
        } else if (nr == SYS_setresgid) {
            if (a != -1) g_guest_gid = a;
            if (b != -1) g_guest_egid = b;
        } else if (nr == SYS_setreuid) {
            if (a != -1) g_guest_uid = a;
            if (b != -1) g_guest_euid = b;
        } else if (nr == SYS_setregid) {
            if (a != -1) g_guest_gid = a;
            if (b != -1) g_guest_egid = b;
        }
        wr_cred_update_current();
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr >= SYS_setxattr && nr <= SYS_fremovexattr) {
        if (nr >= SYS_getxattr && nr <= SYS_fgetxattr) {
            wr_uc_set_ret(uc, -ENODATA);
        } else {
            wr_uc_set_ret(uc, 0);
        }
        return;
    } else if (nr == SYS_fchown) {
        int fd = (int)wr_uc_arg(uc, 0);
        long uid = wr_uc_arg(uc, 1);
        long gid = wr_uc_arg(uc, 2);
        struct statx stx;
        long r = wr_syscall6(SYS_statx, fd, (long)"", AT_EMPTY_PATH,
                             STATX_BASIC_STATS, (long)&stx, 0);
        if (r == 0) {
            wr_owner_record_statx(&stx, uid, gid, 0, 0);
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_fchownat) {
        int dirfd = (int)wr_uc_arg(uc, 0);
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 1);
        long uid = wr_uc_arg(uc, 2);
        long gid = wr_uc_arg(uc, 3);
        int flags = (int)wr_uc_arg(uc, 4);
        if (path == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        if (path[0] == '\0' && (flags & AT_EMPTY_PATH)) {
            struct statx stx;
            long r = wr_syscall6(SYS_statx, dirfd, (long)"", AT_EMPTY_PATH,
                                 STATX_BASIC_STATS, (long)&stx, 0);
            if (r == 0) {
                wr_owner_record_statx(&stx, uid, gid, 0, 0);
            }
            wr_uc_set_ret(uc, 0);
            return;
        }
        char resolved[WR_PATH_MAX];
        char host[WR_PATH_MAX + 512];
        if (wr_resolve_at_path(dirfd, path, resolved, sizeof(resolved)) < 0 ||
            wr_make_host_path(resolved, host, sizeof(host)) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        struct statx stx;
        long r = wr_syscall6(SYS_statx, AT_FDCWD, (long)host,
                             (flags & AT_SYMLINK_NOFOLLOW)
                                 ? AT_SYMLINK_NOFOLLOW
                                 : 0,
                             STATX_BASIC_STATS, (long)&stx, 0);
        if (r == 0) {
            wr_owner_record_statx(&stx, uid, gid, 0, 0);
        }
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_fstat) {
        int fd = (int)wr_uc_arg(uc, 0);
        void *buf = (void *)(uintptr_t)wr_uc_arg(uc, 1);
        wr_uc_set_ret(uc, wr_fill_stat(fd, buf));
        return;
    } else if (nr == SYS_openat) {
        request.type = WR_REQ_OPENAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.flags = (uint32_t)wr_uc_arg(uc, 2);
        request.mode = (uint32_t)wr_uc_arg(uc, 3);
        char resolved[WR_PATH_MAX];
        if (wr_resolve_at_path(request.dirfd,
                               (const char *)(uintptr_t)wr_uc_arg(uc, 1),
                               resolved, sizeof(resolved)) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        const char *open_path = resolved;
        if (strcmp(open_path, "/proc/self/exe") == 0 &&
            g_guest_exe[0] != '\0') {
            open_path = g_guest_exe;
        }
        if (wr_copy_request_path(
                open_path, &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        long binder_fd =
            wr_binder_open(request.dirfd, request.path, (int)request.flags);
        if (binder_fd != -ENOSYS) {
            wr_uc_set_ret(uc, binder_fd);
            return;
        }
    } else if (nr == SYS_mkdirat) {
        request.type = WR_REQ_MKDIRAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.mode = (uint32_t)wr_uc_arg(uc, 2);
        char resolved[WR_PATH_MAX];
        if (wr_resolve_at_path(request.dirfd,
                               (const char *)(uintptr_t)wr_uc_arg(uc, 1),
                               resolved, sizeof(resolved)) < 0 ||
            wr_copy_request_path(resolved, &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_mknodat) {
        request.type = WR_REQ_MKNODAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.mode = (uint32_t)wr_uc_arg(uc, 2);
        request.flags = (uint32_t)wr_uc_arg(uc, 3);
        char resolved[WR_PATH_MAX];
        if (wr_resolve_at_path(request.dirfd,
                               (const char *)(uintptr_t)wr_uc_arg(uc, 1),
                               resolved, sizeof(resolved)) < 0 ||
            wr_copy_request_path(resolved, &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
    } else if (nr == SYS_newfstatat) {
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 1);
        int flags = (int)wr_uc_arg(uc, 3);
        if (path != NULL && path[0] == '\0' && (flags & AT_EMPTY_PATH)) {
            wr_uc_set_ret(uc, wr_fill_stat((int)wr_uc_arg(uc, 0),
                                           (void *)(uintptr_t)wr_uc_arg(uc, 2)));
            return;
        }
        request.type = WR_REQ_NEWFSTATAT;
        request.dirfd = (int32_t)wr_uc_arg(uc, 0);
        request.flags = (uint32_t)wr_uc_arg(uc, 3);
        char resolved[WR_PATH_MAX];
        if (wr_resolve_at_path(request.dirfd,
                               (const char *)(uintptr_t)wr_uc_arg(uc, 1),
                               resolved, sizeof(resolved)) < 0 ||
            wr_copy_request_path(resolved, &request) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        struct wr_response response =
            wr_roundtrip_fd(g_shm, &request, g_sock, NULL);
        if (response.ret < 0) {
            wr_debug_prng_path("prng stat", request.path, response.ret);
            wr_uc_set_ret(uc, (long)response.ret);
            return;
        }
        struct stat statbuf;
        __builtin_memcpy(&statbuf, response.data, sizeof(statbuf));
        statbuf.st_uid = 0;
        statbuf.st_gid = 0;
        wr_owner_apply(&statbuf);
        __builtin_memcpy((void *)(uintptr_t)wr_uc_arg(uc, 2), &statbuf,
                         sizeof(statbuf));
        wr_debug_prng_path("prng stat", request.path, 0);
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_faccessat) {
        int dirfd = (int)wr_uc_arg(uc, 0);
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 1);
        int mode = (int)wr_uc_arg(uc, 2);
        int flags = (int)wr_uc_arg(uc, 3);
        if (path == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        char resolved[WR_PATH_MAX];
        if (wr_resolve_at_path(dirfd, path, resolved, sizeof(resolved)) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        if (wr_is_system_path(resolved)) {
            struct wr_request stat_request;
            __builtin_memset(&stat_request, 0, sizeof(stat_request));
            stat_request.type = WR_REQ_NEWFSTATAT;
            stat_request.flags = (uint32_t)flags;
            if (wr_copy_request_path(resolved, &stat_request) < 0) {
                wr_uc_set_ret(uc, -ENAMETOOLONG);
                return;
            }
            struct wr_response stat_response =
                wr_roundtrip_fd(g_shm, &stat_request, g_sock, NULL);
            if (stat_response.ret < 0) {
                wr_uc_set_ret(uc, (long)stat_response.ret);
                return;
            }
            struct stat st;
            __builtin_memcpy(&st, stat_response.data, sizeof(st));
            st.st_uid = 0;
            st.st_gid = 0;
            wr_owner_apply(&st);
            int granted;
            if (mode == F_OK) {
                granted = 1;
            } else {
                unsigned int bits;
                if ((uint32_t)g_guest_euid == st.st_uid) {
                    bits = (unsigned int)(st.st_mode >> 6) & 7u;
                } else if ((uint32_t)g_guest_egid == st.st_gid) {
                    bits = (unsigned int)(st.st_mode >> 3) & 7u;
                } else {
                    bits = (unsigned int)st.st_mode & 7u;
                }
                if (g_guest_euid == 0) {
                    granted = ((mode & X_OK) == 0) ||
                              ((st.st_mode & 0111) != 0);
                } else {
                    granted = (((mode & R_OK) == 0) ||
                               ((bits & 4u) != 0)) &&
                              (((mode & W_OK) == 0) ||
                               ((bits & 2u) != 0)) &&
                              (((mode & X_OK) == 0) ||
                               ((bits & 1u) != 0));
                }
            }
            wr_uc_set_ret(uc, granted ? 0 : -EACCES);
            return;
        }
        request.type = WR_REQ_FACCESSAT;
        request.dirfd = (int32_t)dirfd;
        request.mode = (uint32_t)mode;
        request.flags = (uint32_t)flags;
        if (wr_copy_request_path(resolved, &request) < 0) {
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
        if (nr == SYS_connect) {
            long direct_result = 0;
            if (wr_try_direct_unix_connect(sockfd, addr, addrlen,
                                           &direct_result)) {
                wr_uc_set_ret(uc, direct_result);
                return;
            }
        }
        request.dirfd = sockfd;
        __builtin_memcpy(request.path, addr, addrlen);
        request.path_len = (uint32_t)addrlen;
        if (nr == SYS_connect &&
            (strstr(g_guest_exe, "keymint") != NULL ||
             strstr(g_guest_exe, "keymaster") != NULL)) {
            if (addrlen > sizeof(sa_family_t) &&
                ((const char *)addr)[sizeof(sa_family_t)] != '\0') {
                char message[WR_PATH_MAX];
                int n = snprintf(message, sizeof(message), "%.*s pid=%ld",
                                 (int)(addrlen - sizeof(sa_family_t)),
                                 (const char *)addr + sizeof(sa_family_t),
                                 (long)wr_fake_pid());
                if (n > 0) {
                    wr_log_error("key connect: ", message);
                }
            }
        }
    } else if (nr == SYS_getsockname || nr == SYS_getpeername) {
        int sockfd = (int)wr_uc_arg(uc, 0);
        void *addr = (void *)(uintptr_t)wr_uc_arg(uc, 1);
        socklen_t *lenp = (socklen_t *)(uintptr_t)wr_uc_arg(uc, 2);
        if (addr == NULL || lenp == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        request.type = nr == SYS_getsockname ? WR_REQ_GETSOCKNAME
                                             : WR_REQ_GETPEERNAME;
        request.dirfd = sockfd;
        struct wr_response response =
            wr_roundtrip_send_fd(g_shm, &request, g_sock, sockfd);
        if (response.ret < 0) {
            wr_uc_set_ret(uc, (long)response.ret);
            return;
        }
        socklen_t actual = (socklen_t)response.ret;
        struct sockaddr_storage storage;
        __builtin_memset(&storage, 0, sizeof(storage));
        if (actual > sizeof(storage)) {
            actual = (socklen_t)sizeof(storage);
        }
        __builtin_memcpy(&storage, response.data, actual);
        if (storage.ss_family == AF_UNIX) {
            struct sockaddr_un *un = (struct sockaddr_un *)&storage;
            const char *rootfs = g_shm->rootfs;
            size_t rootfs_len = strlen(rootfs);
            if (rootfs_len > 0 &&
                strncmp(un->sun_path, rootfs, rootfs_len) == 0 &&
                un->sun_path[rootfs_len] == '/') {
                const char *guest_path = un->sun_path + rootfs_len;
                size_t guest_len = strlen(guest_path);
                __builtin_memmove(un->sun_path, guest_path, guest_len + 1);
                actual = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                                     guest_len + 1);
            }
        }
        socklen_t guest_len = *lenp;
        if (guest_len > actual) {
            guest_len = actual;
        }
        __builtin_memcpy(addr, &storage, guest_len);
        *lenp = actual;
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_getdents64) {
        int fd = (int)wr_uc_arg(uc, 0);
        void *dirp = (void *)(uintptr_t)wr_uc_arg(uc, 1);
        size_t count = (size_t)wr_uc_arg(uc, 2);
        if (dirp == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        int filter = fd >= 0 && fd < WR_MAX_TRACKED_FDS &&
                     g_fd_path_valid[fd] &&
                     wr_is_proc_fd_dir(g_fd_paths[fd]);
        size_t out = 0;
        int attempts = 0;
        for (;;) {
            size_t ask = count > 4096 ? 4096 : count;
            if (ask == 0) {
                wr_uc_set_ret(uc, 0);
                return;
            }
            request.type = WR_REQ_GETDENTS64;
            request.dirfd = fd;
            request.mode = (uint32_t)ask;
            struct wr_response response =
                wr_roundtrip_send_fd(g_shm, &request, g_sock, fd);
            if (response.ret < 0) {
                wr_uc_set_ret(uc, (long)response.ret);
                return;
            }
            size_t got = (size_t)response.ret;
            if (got == 0) {
                break;
            }
            if (!filter) {
                if (got > count) {
                    got = count;
                }
                __builtin_memcpy(dirp, response.data, got);
                wr_uc_set_ret(uc, (long)got);
                return;
            }
            size_t pos = 0;
            while (pos + offsetof(struct wr_dirent64, d_name) + 1 <= got) {
                struct wr_dirent64 *d =
                    (struct wr_dirent64 *)(response.data + pos);
                if (d->d_reclen < offsetof(struct wr_dirent64, d_name) + 1 ||
                    pos + d->d_reclen > got) {
                    break;
                }
                int hidden = 0;
                int value = 0;
                int digits = 0;
                int numeric = 1;
                for (const char *p = d->d_name; *p != '\0'; ++p) {
                    if (*p < '0' || *p > '9') {
                        numeric = 0;
                        break;
                    }
                    value = value * 10 + (*p - '0');
                    ++digits;
                }
                if (numeric && digits > 0 && wr_fd_is_hidden(value)) {
                    hidden = 1;
                }
                if (!hidden) {
                    if (out + d->d_reclen > count) {
                        break;
                    }
                    __builtin_memcpy((char *)dirp + out, d, d->d_reclen);
                    out += d->d_reclen;
                }
                pos += d->d_reclen;
            }
            if (out > 0) {
                break;
            }
            if (++attempts > 64) {
                break;
            }
        }
        wr_uc_set_ret(uc, (long)out);
        return;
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
        wr_binder_set_debug(strstr(path, "keymint") != NULL ||
                            strstr(path, "keymaster") != NULL);
        wr_close_cloexec_fds();
        wr_clear_fd_paths();
        if (wr_load_and_run(path, argc, (char **)argv, (char **)envp, &g_aux,
                            wr_uc_sp(uc)) != 0) {
            char message[WR_PATH_MAX + 64];
            snprintf(message, sizeof(message),
                     "%s: %s (errno=%ld addr=%llx)", path, wr_loader_error,
                     wr_loader_errno,
                     (unsigned long long)wr_loader_addr);
            wr_log_error("execve failed: ", message);
            wr_uc_set_ret(uc, -ENOEXEC);
        }
        return;
    } else if (nr == SYS_execveat) {
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 1);
        wr_uc_set_ret(uc, -ENOSYS);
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
        char resolved[WR_PATH_MAX];
        if (wr_resolve_at_path(dirfd, path, resolved, sizeof(resolved)) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        path = resolved;
        if (wr_is_mnt_ns_path(path)) {
            size_t len = wr_strlen_bounded(g_mnt_ns, sizeof(g_mnt_ns));
            if (len > bufsiz) {
                len = bufsiz;
            }
            __builtin_memcpy(buf, g_mnt_ns, len);
            wr_uc_set_ret(uc, (long)len);
            return;
        }

        int tracked_fd = -1;
        if (wr_parse_proc_fd(path, &tracked_fd) && tracked_fd >= 0 &&
            tracked_fd < WR_MAX_TRACKED_FDS && g_fd_path_valid[tracked_fd]) {
            const char *source = wr_strip_rootfs(g_fd_paths[tracked_fd]);
            size_t len = wr_strlen_bounded(source, WR_PATH_MAX);
            if (len > bufsiz) len = bufsiz;
            __builtin_memcpy(buf, source, len);
            wr_debug_prng_path("prng readlink", path, (long)len);
            wr_uc_set_ret(uc, (long)len);
            return;
        }
        if (wr_strcmp(path, "/proc/self/exe") == 0 ||
            wr_strcmp(path, "/proc/1/exe") == 0) {
            if (strstr(g_guest_exe, "keystore2") != NULL) {
                wr_log_error("keystore exe: ", g_guest_exe);
            }
            const char *exe = wr_strcmp(path, "/proc/1/exe") == 0
                                  ? "/system/bin/init"
                                  : g_guest_exe;
            size_t len = wr_strlen_bounded(exe, WR_PATH_MAX);
            if (len > bufsiz) len = bufsiz;
            __builtin_memcpy(buf, exe, len);
            wr_debug_prng_path("prng readlink", path, (long)len);
            wr_uc_set_ret(uc, (long)len);
            return;
        }

        char proc_path[WR_PATH_MAX];
        if (wr_rewrite_proc_path(path, proc_path, sizeof(proc_path)) < 0) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        path = proc_path;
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
            wr_debug_prng_path("prng readlink", path, response.ret);
            wr_uc_set_ret(uc, (long)response.ret);
            return;
        }
        const char *target = wr_strip_rootfs(response.data);
        size_t out_len = strlen(target);
        if (out_len > bufsiz) out_len = bufsiz;
        if (out_len > WR_PATH_MAX) out_len = WR_PATH_MAX;
        __builtin_memcpy(buf, target, out_len);
        wr_debug_prng_path("prng readlink", path, (long)out_len);
        wr_uc_set_ret(uc, (long)out_len);
        return;
    } else if (nr == SYS_rt_sigaction) {
        int signum = (int)wr_uc_arg(uc, 0);
        const struct wr_kernel_sigaction *act =
            (const struct wr_kernel_sigaction *)(uintptr_t)wr_uc_arg(uc, 1);
        struct wr_kernel_sigaction *oldact =
            (struct wr_kernel_sigaction *)(uintptr_t)wr_uc_arg(uc, 2);
        if (signum == SIGSYS) {
            wr_sigaction_lock();
            if (oldact != NULL) {
                if (g_guest_sigsys_action_valid) {
                    __builtin_memcpy(oldact, &g_guest_sigsys_action,
                                     sizeof(g_guest_sigsys_action));
                } else {
                    __builtin_memset(oldact, 0, sizeof(*oldact));
                    oldact->handler = (unsigned long)SIG_DFL;
                }
            }
            if (act != NULL) {
                __builtin_memcpy(&g_guest_sigsys_action, act,
                                 sizeof(g_guest_sigsys_action));
                g_guest_sigsys_action_valid = 1;
            }
            wr_sigaction_unlock();
            wr_reinstall_host_sigsys_handler();
            wr_uc_set_ret(uc, 0);
            return;
        }
        if (0 && (signum == SIGSEGV || signum == SIGBUS || signum == SIGILL)) {
            char debug[96];
            snprintf(debug, sizeof(debug), "sig=%d act=%d old=%d",
                     signum, act != NULL ? 1 : 0, oldact != NULL ? 1 : 0);
            wr_log_error("fault action: ", debug);
            if (oldact != NULL) {
                __builtin_memset(oldact, 0, sizeof(*oldact));
                oldact->handler = (unsigned long)SIG_DFL;
            }
            wr_uc_set_ret(uc, 0);
            return;
        }
        if (signum <= 0 || signum > 64) {
            wr_uc_set_ret(uc, -EINVAL);
            return;
        }
        struct wr_kernel_sigaction new_act;
        if (act != NULL) {
            __builtin_memcpy(&new_act, act, sizeof(new_act));
            new_act.mask &= ~(1UL << (SIGSYS - 1));
        }
        wr_sigaction_lock();
        long result = wr_syscall4(SYS_rt_sigaction, signum,
                                  act != NULL ? (long)&new_act : 0,
                                  (long)&g_host_sigsys_oldact, 8);
        if (result == 0 && oldact != NULL) {
            __builtin_memcpy(oldact, &g_host_sigsys_oldact,
                             sizeof(*oldact));
        }
        wr_sigaction_unlock();
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_rt_sigprocmask) {
        int how = (int)wr_uc_arg(uc, 0);
        const unsigned long *set =
            (const unsigned long *)(uintptr_t)wr_uc_arg(uc, 1);
        unsigned long *oldset =
            (unsigned long *)(uintptr_t)wr_uc_arg(uc, 2);
        if (how != SIG_BLOCK && how != SIG_UNBLOCK && how != SIG_SETMASK) {
            wr_uc_set_ret(uc, -EINVAL);
            return;
        }
        unsigned long set_mask = 0;
        if (set != NULL) {
            __builtin_memcpy(&set_mask, set, sizeof(set_mask));
            set_mask &= ~((1UL << (SIGSYS - 1)) |
                          (1UL << (SIGSEGV - 1)) |
                          (1UL << (SIGBUS - 1)) |
                          (1UL << (SIGILL - 1)));
        }
        wr_sigaction_lock();
        long result = wr_syscall4(SYS_rt_sigprocmask, how,
                                  set != NULL ? (long)&set_mask : 0,
                                  (long)&g_host_sigsys_oldact, 8);
        if (result == 0 && oldset != NULL) {
            __builtin_memcpy(oldset, &g_host_sigsys_oldact,
                             sizeof(*oldset));
        }
        if (result == 0 && set != NULL) {
            long query = wr_syscall4(SYS_rt_sigprocmask, SIG_SETMASK, 0,
                                     (long)&g_host_sigsys_oldact, 8);
            if (query == 0) {
                sigset_t newset;
                __builtin_memset(&newset, 0, sizeof(newset));
                __builtin_memcpy(&newset, &g_host_sigsys_oldact,
                                 sizeof(unsigned long));
                uc->uc_sigmask = newset;
            }
        }
        wr_sigaction_unlock();
        wr_uc_set_ret(uc, result);
        return;
    } else if (nr == SYS_chdir) {
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 0);
        if (path == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        if (path[0] == '\0') {
            wr_uc_set_ret(uc, -ENOENT);
            return;
        }
        char combined[WR_PATH_MAX];
        if (path[0] == '/') {
            size_t len = wr_strlen_bounded(path, sizeof(combined));
            if (len >= sizeof(combined)) {
                wr_uc_set_ret(uc, -ENAMETOOLONG);
                return;
            }
            __builtin_memcpy(combined, path, len + 1);
        } else {
            size_t base_len = wr_strlen_bounded(g_guest_cwd, sizeof(combined));
            size_t path_len = wr_strlen_bounded(path, sizeof(combined));
            int need_slash = base_len > 0 && g_guest_cwd[base_len - 1] != '/';
            if (base_len + (need_slash ? 1 : 0) + path_len + 1 >
                sizeof(combined)) {
                wr_uc_set_ret(uc, -ENAMETOOLONG);
                return;
            }
            __builtin_memcpy(combined, g_guest_cwd, base_len);
            size_t pos = base_len;
            if (need_slash) {
                combined[pos++] = '/';
            }
            __builtin_memcpy(combined + pos, path, path_len);
            combined[pos + path_len] = '\0';
        }
        size_t len = wr_strlen_bounded(combined, sizeof(g_guest_cwd));
        if (len >= sizeof(g_guest_cwd)) {
            wr_uc_set_ret(uc, -ENAMETOOLONG);
            return;
        }
        __builtin_memcpy(g_guest_cwd, combined, len + 1);
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_statfs) {
        const char *path = (const char *)(uintptr_t)wr_uc_arg(uc, 0);
        void *buf = (void *)(uintptr_t)wr_uc_arg(uc, 1);
        if (path == NULL || buf == NULL) {
            wr_uc_set_ret(uc, -EFAULT);
            return;
        }
        struct statfs st;
        __builtin_memset(&st, 0, sizeof(st));
        st.f_type = 0xEF53;
        st.f_bsize = 4096;
        st.f_frsize = 4096;
        st.f_blocks = 4 * 1024 * 1024;
        st.f_bfree = 2 * 1024 * 1024;
        st.f_bavail = 2 * 1024 * 1024;
        st.f_files = 1000000;
        st.f_ffree = 500000;
        st.f_namelen = 255;
        __builtin_memcpy(buf, &st, sizeof(st));
        wr_uc_set_ret(uc, 0);
        return;
    } else if (nr == SYS_bpf) {
        int cmd = (int)wr_uc_arg(uc, 0);
        union bpf_attr *attr =
            (union bpf_attr *)(uintptr_t)wr_uc_arg(uc, 1);
        unsigned int size = (unsigned int)wr_uc_arg(uc, 2);
        wr_uc_set_ret(uc, wr_fake_bpf(cmd, attr, size));
        return;
    } else if (nr == SYS_rt_sigreturn && from_patch) {
        wr_host_rt_sigreturn((uint64_t)wr_uc_sp(uc));
    } else if (nr == SYS_madvise && from_patch) {
        uintptr_t addr = (uintptr_t)wr_uc_arg(uc, 0);
        size_t len = (size_t)wr_uc_arg(uc, 1);
        int advice = (int)wr_uc_arg(uc, 2);
        uintptr_t guest_sp = (uintptr_t)wr_uc_sp(uc);
        uintptr_t c_sp;
        __asm__ volatile("mov %0, sp" : "=r"(c_sp));
        uintptr_t stack_lo = c_sp & ~(uintptr_t)4095;
        uintptr_t stack_hi = (guest_sp + 4095) & ~(uintptr_t)4095;
        uintptr_t end = addr + len;
        long result = 0;
        if (len == 0) {
            result = 0;
        } else if (end < addr) {
            result = -EINVAL;
        } else if (end <= stack_lo || addr >= stack_hi) {
            result = wr_syscall3(SYS_madvise, (long)addr, (long)len, advice);
        } else {
            if (addr < stack_lo) {
                size_t first_len = stack_lo - addr;
                if (first_len > len) {
                    first_len = len;
                }
                result = wr_syscall3(SYS_madvise, (long)addr,
                                     (long)first_len, advice);
            }
            if (end > stack_hi) {
                uintptr_t second_start = stack_hi;
                if (second_start < addr) {
                    second_start = addr;
                }
                size_t second_len = end - second_start;
                long second = wr_syscall3(SYS_madvise, (long)second_start,
                                          (long)second_len, advice);
                if (result == 0) {
                    result = second;
                }
            }
        }
        wr_uc_set_ret(uc, result);
        return;
    } else if (from_patch) {
        long result = wr_syscall6(nr, wr_uc_arg(uc, 0), wr_uc_arg(uc, 1),
                                  wr_uc_arg(uc, 2), wr_uc_arg(uc, 3),
                                  wr_uc_arg(uc, 4), wr_uc_arg(uc, 5));
        wr_uc_set_ret(uc, result);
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
    if (request.type == WR_REQ_OPENAT) {
        wr_debug_prng_path("prng openat", request.path, result);
    }
    if (request.type == WR_REQ_OPENAT && result >= 0) {
        if (wr_is_mnt_ns_path(request.path)) {
            wr_track_ns_fd((int)result);
        }
        wr_track_fd((int)result, request.path);
    }
    wr_uc_set_ret(uc, result);
}

static void wr_sigsys_handler(int sig, siginfo_t *info, void *context) {
    (void)sig;
    wr_handle_syscall_context((ucontext_t *)context, info, 0);
}

void wr_patch_dispatch_c(struct wr_patch_frame *frame) {
    ucontext_t uc;
    __builtin_memset(&uc, 0, sizeof(uc));
    for (int i = 0; i < 31; ++i) {
        uc.uc_mcontext.regs[i] = frame->regs[i];
    }
    uc.uc_mcontext.sp = (uint64_t)((uintptr_t)frame + 0x350);
    uc.uc_mcontext.pc = frame->pc;

    wr_sigaction_lock();
    {
        unsigned long unblock = (1UL << (SIGSEGV - 1)) |
                                (1UL << (SIGBUS - 1)) |
                                (1UL << (SIGILL - 1));
        (void)wr_syscall4(SYS_rt_sigprocmask, SIG_UNBLOCK,
                          (long)&unblock,
                          (long)&g_host_sigsys_oldact, 8);
    }
    long q = wr_syscall4(SYS_rt_sigprocmask, SIG_SETMASK, 0,
                         (long)&g_host_sigsys_oldact, 8);
    if (q == 0) {
        sigset_t mask;
        __builtin_memset(&mask, 0, sizeof(mask));
        __builtin_memcpy(&mask, &g_host_sigsys_oldact,
                         sizeof(unsigned long));
        uc.uc_sigmask = mask;
    }
    wr_sigaction_unlock();

    wr_handle_syscall_context(&uc, NULL, 1);

    for (int i = 0; i < 31; ++i) {
        frame->regs[i] = uc.uc_mcontext.regs[i];
    }
    frame->pc = uc.uc_mcontext.pc;
}

static void wr_urg_handler(int sig, siginfo_t *info, void *context) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)context;
    char debug[320];
    snprintf(debug, sizeof(debug),
             "tid=%ld pc=%llx lr=%llx sp=%llx "
             "x0=%llx x1=%llx x2=%llx x3=%llx "
             "x19=%llx x20=%llx x21=%llx x22=%llx x29=%llx",
             wr_host_pid(), (unsigned long long)uc->uc_mcontext.pc,
             (unsigned long long)uc->uc_mcontext.regs[30],
             (unsigned long long)uc->uc_mcontext.sp,
             (unsigned long long)uc->uc_mcontext.regs[0],
             (unsigned long long)uc->uc_mcontext.regs[1],
             (unsigned long long)uc->uc_mcontext.regs[2],
             (unsigned long long)uc->uc_mcontext.regs[3],
             (unsigned long long)uc->uc_mcontext.regs[19],
             (unsigned long long)uc->uc_mcontext.regs[20],
             (unsigned long long)uc->uc_mcontext.regs[21],
             (unsigned long long)uc->uc_mcontext.regs[22],
             (unsigned long long)uc->uc_mcontext.regs[29]);
    wr_log_error("spin: ", debug);
    unsigned long fp = (unsigned long)uc->uc_mcontext.regs[29];
    unsigned long sp = (unsigned long)uc->uc_mcontext.sp;
    char frames[256];
    size_t pos = 0;
    frames[0] = '\0';
    for (int i = 0; i < 8; ++i) {
        if (fp == 0 || (fp & 7) != 0 || fp < sp || fp >= sp + 262144) {
            break;
        }
        unsigned long next = *(unsigned long *)fp;
        unsigned long ret = *(unsigned long *)(fp + 8);
        int n = snprintf(frames + pos, sizeof(frames) - pos, "%d:%llx ", i,
                         (unsigned long long)ret);
        if (n <= 0 || (size_t)n >= sizeof(frames) - pos) {
            break;
        }
        pos += (size_t)n;
        if (next <= fp || next >= sp + 262144) {
            break;
        }
        fp = next;
    }
    if (frames[0] != '\0') {
        wr_log_error("spin frames: ", frames);
    }
}

static void wr_fault_handler(int sig, siginfo_t *info, void *context) {
    ucontext_t *uc = (ucontext_t *)context;
    if (g_fault_fd >= 0) {
        static const char marker[] = "FAULT\n";
        (void)wr_syscall3(SYS_write, g_fault_fd, (long)marker,
                          (long)(sizeof(marker) - 1));
    }
    unsigned long guest_tpidr;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(guest_tpidr));
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(g_host_tpidr));
    char debug[320];
    snprintf(debug, sizeof(debug),
             "FAULT sig=%d code=%d addr=%p pc=%llx lr=%llx sp=%llx "
             "x0=%llx x1=%llx x8=%llx x16=%llx x17=%llx x29=%llx",
             sig, info != NULL ? info->si_code : -1,
             info != NULL ? info->si_addr : NULL,
             (unsigned long long)uc->uc_mcontext.pc,
             (unsigned long long)uc->uc_mcontext.regs[30],
             (unsigned long long)uc->uc_mcontext.sp,
             (unsigned long long)uc->uc_mcontext.regs[0],
             (unsigned long long)uc->uc_mcontext.regs[1],
             (unsigned long long)uc->uc_mcontext.regs[8],
             (unsigned long long)uc->uc_mcontext.regs[16],
             (unsigned long long)uc->uc_mcontext.regs[17],
             (unsigned long long)uc->uc_mcontext.regs[29]);
    size_t debug_len = strlen(debug);
    debug[debug_len++] = '\n';
    (void)wr_syscall3(SYS_write, 2, (long)debug, (long)debug_len);
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(guest_tpidr));
    (void)wr_syscall1(SYS_exit_group, 128 + sig);
    for (;;) {
    }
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
    wr_fake_bpf_init();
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
    if (syscall(SYS_rt_sigaction, SIGSYS, NULL, &g_host_sigsys_action, 8) != 0) {
        perror("rt_sigaction query");
        _exit(125);
    }

    struct sigaction urg_action;
    memset(&urg_action, 0, sizeof(urg_action));
    urg_action.sa_sigaction = wr_urg_handler;
    urg_action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&urg_action.sa_mask);
    (void)sigaction(SIGURG, &urg_action, NULL);

    struct sigaction fault_action;
    memset(&fault_action, 0, sizeof(fault_action));
    fault_action.sa_sigaction = wr_fault_handler;
    fault_action.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&fault_action.sa_mask);
    (void)fault_action;
}

static void wr_install_filter(void) {
    uint32_t magic_oldact = (uint32_t)(uintptr_t)&g_host_sigsys_oldact;
    uint32_t magic_oldact_high =
        (uint32_t)(((uintptr_t)&g_host_sigsys_oldact) >> 32);
    uint32_t magic_inotify = (uint32_t)(uintptr_t)&g_inotify_host_path;
    uint32_t magic_inotify_high =
        (uint32_t)(((uintptr_t)&g_inotify_host_path) >> 32);
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WR_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, SYS_setxattr, 0, 2),
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, SYS_fremovexattr, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ASHMEM_GET_SIZE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_seccomp, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mount, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_umount2, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unlinkat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_renameat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_renameat2, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unshare, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setns, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_chdir, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_statfs, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_capset, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_capget, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prlimit64, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setpriority, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setrlimit, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_geteuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getegid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setresuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setresgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setreuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setregid, 0, 1),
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
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmod, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, WR_CHMOD_MAGIC, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmodat, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, WR_CHMOD_MAGIC, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmodat2, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, WR_CHMOD_MAGIC, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fstat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_bind, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getsockname, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpeername, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getdents64, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execve, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execveat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_readlinkat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigaction, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, magic_oldact, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[2]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, magic_oldact_high, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigprocmask, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, magic_oldact, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[2]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, magic_oldact_high, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_inotify_add_watch, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, magic_inotify, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[1]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, magic_inotify_high, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prctl, 0, 11),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_CAPBSET_DROP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_CAP_AMBIENT, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_KEEPCAPS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SECUREBITS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SECCOMP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, 20),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 1000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LOOP_CTL_ADD, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LOOP_CTL_GET_FREE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LOOP_SET_FD, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LOOP_SET_STATUS64, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LOOP_SET_BLOCK_SIZE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LOOP_CLR_FD, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LOOP_CONFIGURE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WR_BLKFLSBUF, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setsockopt, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WR_SO_RCVBUFFORCE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mmap, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[4])),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 1000, 0, 2),
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 100000, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_close, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_bpf, 0, 1),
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
    wr_syscall1(SYS_close, shm_fd);
    long high_sock = wr_syscall3(SYS_fcntl, sock_fd, F_DUPFD, 300000);
    if (high_sock >= 0) {
        wr_syscall1(SYS_close, sock_fd);
        g_sock = (int)high_sock;
    } else {
        g_sock = sock_fd;
    }
    g_envp = environ;
    wr_binder_set_dir(shm->binder_dir);
    {
        void *pid_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (pid_page != MAP_FAILED) {
            madvise(pid_page, 4096, MADV_WIPEONFORK);
            *(long *)pid_page = wr_syscall0(SYS_gettid);
            g_host_pid_page = pid_page;
        }
    }
    g_root_host_pid = wr_host_pid();
    wr_cred_register_pid((int32_t)g_root_host_pid);
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(g_host_tpidr));
    g_guest_exe[0] = '\0';
    if (argc >= 5) {
        wr_set_guest_exe(argv[4]);
    }
    wr_clear_fd_paths();
    wr_capture_aux();
    wr_reserve_stack_region();

    {
        int ffd = open("/home/ubuntu/wayondroid/wr-fault.log",
                       O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (ffd >= 0) {
            int high = fcntl(ffd, F_DUPFD, 300001);
            if (high >= 0) {
                close(ffd);
                ffd = high;
            }
            g_fault_fd = ffd;
        }
    }

    wr_install_sigsys_handler();
    wr_install_filter();

    if (argc >= 5) {
        if (wr_load_and_run(argv[4], argc - 4, argv + 4, g_envp, &g_aux, 0) != 0) {
            char message[160];
            snprintf(message, sizeof(message),
                     "%s (errno=%ld addr=%llx)", wr_loader_error,
                     wr_loader_errno,
                     (unsigned long long)wr_loader_addr);
            wr_print_str("guest load failed: ");
            wr_print_str(message);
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

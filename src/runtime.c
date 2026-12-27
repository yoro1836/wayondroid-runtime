#include "runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "raw_syscall.h"
#include "wr_shared.h"

#define WR_MAX_BINDS 32

struct wr_bind {
    char host[PATH_MAX];
    char guest[PATH_MAX];
    int is_dir;
};

struct wr_runtime {
    char rootfs[PATH_MAX];
    struct wr_bind binds[WR_MAX_BINDS];
    int bind_count;
    pid_t stub_pid;
};

static int send_fd(int sock, int fd) {
    char byte = 'F';
    struct iovec iov;
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    struct msghdr msg;

    memset(&ctrl, 0, sizeof(ctrl));
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = &byte;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));

    ssize_t sent;
    do {
        sent = sendmsg(sock, &msg, 0);
    } while (sent < 0 && errno == EINTR);
    return sent == 1 ? 0 : -1;
}

static int recv_fd(int sock) {
    char byte = 0;
    struct iovec iov;
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    struct msghdr msg;

    memset(&ctrl, 0, sizeof(ctrl));
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = &byte;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    ssize_t received;
    do {
        received = recvmsg(sock, &msg, 0);
    } while (received < 0 && errno == EINTR);
    if (received <= 0) {
        return -1;
    }
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL || cmsg->cmsg_level != SOL_SOCKET ||
        cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
        return -1;
    }
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
    return fd;
}

static int normalize_guest_path(const char *input, char *output, size_t output_size) {
    char absolute[PATH_MAX];
    if (input == NULL) {
        return -EINVAL;
    }
    if (input[0] == '/') {
        if (strlen(input) >= sizeof(absolute)) {
            return -ENAMETOOLONG;
        }
        strcpy(absolute, input);
    } else {
        if (snprintf(absolute, sizeof(absolute), "/%s", input) >= (int)sizeof(absolute)) {
            return -ENAMETOOLONG;
        }
    }

    char stack[PATH_MAX];
    size_t stack_len = 1;
    stack[0] = '/';

    const char *cursor = absolute;
    while (*cursor != '\0') {
        while (*cursor == '/') {
            ++cursor;
        }
        if (*cursor == '\0') {
            break;
        }
        const char *component = cursor;
        while (*cursor != '\0' && *cursor != '/') {
            ++cursor;
        }
        size_t component_len = (size_t)(cursor - component);
        if (component_len == 1 && component[0] == '.') {
            continue;
        }
        if (component_len == 2 && component[0] == '.' && component[1] == '.') {
            if (stack_len > 1) {
                while (stack_len > 1 && stack[stack_len - 1] != '/') {
                    --stack_len;
                }
                if (stack_len > 1) {
                    --stack_len;
                }
                stack[stack_len] = '\0';
            }
            continue;
        }
        if (stack_len + 1 + component_len >= sizeof(stack)) {
            return -ENAMETOOLONG;
        }
        if (stack_len > 1) {
            stack[stack_len++] = '/';
        }
        memcpy(stack + stack_len, component, component_len);
        stack_len += component_len;
        stack[stack_len] = '\0';
    }

    if (stack_len >= output_size) {
        return -ENAMETOOLONG;
    }
    memcpy(output, stack, stack_len + 1);
    return 0;
}

static int add_bind(struct wr_runtime *runtime, const char *host, const char *guest) {
    if (runtime->bind_count >= WR_MAX_BINDS) {
        return -ENOSPC;
    }
    char host_real[PATH_MAX];
    if (realpath(host, host_real) == NULL) {
        return -errno;
    }
    struct stat st;
    if (stat(host_real, &st) != 0) {
        return -errno;
    }
    char guest_norm[PATH_MAX];
    int res = normalize_guest_path(guest, guest_norm, sizeof(guest_norm));
    if (res < 0) {
        return res;
    }
    struct wr_bind *bind = &runtime->binds[runtime->bind_count++];
    strcpy(bind->host, host_real);
    strcpy(bind->guest, guest_norm);
    bind->is_dir = S_ISDIR(st.st_mode);
    return 0;
}

static const struct wr_bind *find_bind(const struct wr_runtime *runtime,
                                       const char *guest) {
    const struct wr_bind *best = NULL;
    size_t best_len = 0;
    for (int i = 0; i < runtime->bind_count; ++i) {
        const struct wr_bind *bind = &runtime->binds[i];
        size_t len = strlen(bind->guest);
        int matches;
        if (bind->is_dir) {
            if (strcmp(bind->guest, "/") == 0) {
                matches = 1;
            } else {
                matches = strncmp(guest, bind->guest, len) == 0 &&
                          (guest[len] == '\0' || guest[len] == '/');
            }
        } else {
            matches = strcmp(guest, bind->guest) == 0;
        }
        if (matches && len >= best_len) {
            best = bind;
            best_len = len;
        }
    }
    return best;
}

static int map_guest_to_host(const struct wr_runtime *runtime, const char *guest,
                             char *host, size_t host_size) {
    const struct wr_bind *bind = find_bind(runtime, guest);
    int written;
    if (bind != NULL) {
        if (!bind->is_dir) {
            written = snprintf(host, host_size, "%s", bind->host);
        } else {
            const char *suffix = guest + strlen(bind->guest);
            if (strcmp(bind->guest, "/") == 0) {
                suffix = guest;
            }
            written = snprintf(host, host_size, "%s%s", bind->host, suffix);
        }
    } else {
        written = snprintf(host, host_size, "%s%s", runtime->rootfs, guest);
    }
    if (written < 0 || (size_t)written >= host_size) {
        return -ENAMETOOLONG;
    }
    return 0;
}

static int rewrite_proc_guest(const struct wr_runtime *runtime, const char *guest,
                              char *output, size_t output_size) {
    if (runtime->stub_pid > 0 && strncmp(guest, "/proc/", 6) == 0) {
        const char *rest = guest + 6;
        const char *suffix = NULL;
        if (strncmp(rest, "self", 4) == 0 &&
            (rest[4] == '\0' || rest[4] == '/')) {
            suffix = rest + 4;
        } else if (strncmp(rest, "1", 1) == 0 &&
                   (rest[1] == '\0' || rest[1] == '/')) {
            suffix = rest + 1;
        }
        if (suffix != NULL) {
            int written = snprintf(output, output_size, "/proc/%d%s",
                                   (int)runtime->stub_pid, suffix);
            return written < 0 || (size_t)written >= output_size ? -ENAMETOOLONG : 0;
        }
    }
    if (strlen(guest) >= output_size) {
        return -ENAMETOOLONG;
    }
    strcpy(output, guest);
    return 0;
}

static int append_component(char *path, size_t path_size, const char *component) {
    size_t len = strlen(path);
    size_t component_len = strlen(component);
    if (len + 1 + component_len >= path_size) {
        return -ENAMETOOLONG;
    }
    if (len > 1) {
        path[len++] = '/';
    }
    memcpy(path + len, component, component_len + 1);
    return 0;
}

static void pop_component(char *path) {
    size_t len = strlen(path);
    if (len <= 1) {
        return;
    }
    while (len > 1 && path[len - 1] != '/') {
        --len;
    }
    if (len > 1) {
        --len;
    }
    path[len] = '\0';
}

static int combine_guest_path(const char *prefix, const char *rest, char *output,
                              size_t output_size) {
    int written;
    if (rest[0] == '\0') {
        written = snprintf(output, output_size, "%s", prefix);
    } else if (strcmp(prefix, "/") == 0) {
        written = snprintf(output, output_size, "/%s", rest);
    } else {
        written = snprintf(output, output_size, "%s/%s", prefix, rest);
    }
    return written < 0 || (size_t)written >= output_size ? -ENAMETOOLONG : 0;
}

/*
 * Resolve a guest path to a guest path with symlinks followed.  Absolute
 * symlink targets are guest-absolute.  Resolution stops when it enters a bind
 * entry: symlinks inside /proc, /sys, /dev, ... are host symlinks and the
 * kernel resolves them against the host view.
 */
static int resolve_guest_path(const struct wr_runtime *runtime, const char *input,
                              char *output, size_t output_size) {
    char normalized[PATH_MAX];
    int res = normalize_guest_path(input, normalized, sizeof(normalized));
    if (res < 0) {
        return res;
    }
    char rewritten[PATH_MAX];
    res = rewrite_proc_guest(runtime, normalized, rewritten, sizeof(rewritten));
    if (res < 0) {
        return res;
    }

    char current[PATH_MAX];
    strcpy(current, "/");
    char rest[PATH_MAX];
    if (strlen(rewritten) >= sizeof(rest)) {
        return -ENAMETOOLONG;
    }
    strcpy(rest, rewritten);

    int symlink_count = 0;
    for (;;) {
        while (*rest == '/') {
            memmove(rest, rest + 1, strlen(rest));
        }
        if (*rest == '\0') {
            break;
        }

        char component[NAME_MAX + 1];
        size_t component_len = 0;
        while (rest[component_len] != '\0' && rest[component_len] != '/') {
            ++component_len;
        }
        if (component_len >= sizeof(component)) {
            return -ENAMETOOLONG;
        }
        memcpy(component, rest, component_len);
        component[component_len] = '\0';

        const char *after = rest + component_len;
        while (*after == '/') {
            ++after;
        }
        memmove(rest, after, strlen(after) + 1);

        if (strcmp(component, ".") == 0) {
            continue;
        }
        if (strcmp(component, "..") == 0) {
            pop_component(current);
            continue;
        }
        res = append_component(current, sizeof(current), component);
        if (res < 0) {
            return res;
        }

        char rewritten_current[PATH_MAX];
        res = rewrite_proc_guest(runtime, current, rewritten_current,
                                 sizeof(rewritten_current));
        if (res < 0) {
            return res;
        }
        strcpy(current, rewritten_current);

        if (find_bind(runtime, current) != NULL) {
            return combine_guest_path(current, rest, output, output_size);
        }

        char host[PATH_MAX];
        res = map_guest_to_host(runtime, current, host, sizeof(host));
        if (res < 0) {
            return res;
        }
        struct stat st;
        if (lstat(host, &st) != 0) {
            return combine_guest_path(current, rest, output, output_size);
        }
        if (S_ISLNK(st.st_mode)) {
            char target[PATH_MAX];
            ssize_t target_len = readlink(host, target, sizeof(target) - 1);
            if (target_len < 0) {
                return combine_guest_path(current, rest, output, output_size);
            }
            target[target_len] = '\0';
            if (++symlink_count > 40) {
                return -ELOOP;
            }
            char new_rest[PATH_MAX * 2];
            int written = snprintf(new_rest, sizeof(new_rest), "%s%s%s", target,
                                   rest[0] != '\0' ? "/" : "", rest);
            if (written < 0 || (size_t)written >= sizeof(new_rest)) {
                return -ENAMETOOLONG;
            }
            if (target[0] == '/') {
                strcpy(current, "/");
            } else {
                pop_component(current);
            }
            char rewritten_rest[PATH_MAX];
            res = rewrite_proc_guest(runtime, new_rest, rewritten_rest,
                                     sizeof(rewritten_rest));
            if (res < 0) {
                return res;
            }
            if (strlen(rewritten_rest) >= sizeof(rest)) {
                return -ENAMETOOLONG;
            }
            strcpy(rest, rewritten_rest);
            continue;
        }
    }

    if (strlen(current) >= output_size) {
        return -ENAMETOOLONG;
    }
    strcpy(output, current);
    return 0;
}

static int translate_path(const struct wr_runtime *runtime, const char *guest_path,
                          char *host_path, size_t host_size) {
    size_t root_len = strlen(runtime->rootfs);
    if (root_len > 0 && strncmp(guest_path, runtime->rootfs, root_len) == 0 &&
        (guest_path[root_len] == '/' || guest_path[root_len] == '\0')) {
        if (strlen(guest_path) >= host_size) {
            return -ENAMETOOLONG;
        }
        strcpy(host_path, guest_path);
        return 0;
    }
    char resolved[PATH_MAX];
    int res = resolve_guest_path(runtime, guest_path, resolved, sizeof(resolved));
    if (res < 0) {
        return res;
    }
    return map_guest_to_host(runtime, resolved, host_path, host_size);
}

static struct wr_response handle_request(const struct wr_runtime *runtime, int sock,
                                         const struct wr_request *request) {
    struct wr_response response;
    memset(&response, 0, sizeof(response));

    switch (request->type) {
    case WR_REQ_GETPID:
        response.ret = WR_FAKE_GUEST_PID;
        break;

    case WR_REQ_OPENAT: {
        char host_path[PATH_MAX];
        int res = translate_path(runtime, request->path, host_path,
                                 sizeof(host_path));
        if (res < 0) {
            response.ret = res;
            break;
        }
        int fd = open(host_path, (int)request->flags, request->mode);
        if (fd < 0) {
            response.ret = -errno;
            break;
        }
        if (send_fd(sock, fd) != 0) {
            response.ret = -errno;
        } else {
            response.ret = 0;
            response.flags = WR_RESP_HAS_FD;
        }
        close(fd);
        break;
    }

    case WR_REQ_SHUTDOWN:
        response.ret = 0;
        break;

    case WR_REQ_READLINKAT: {
        char host_path[PATH_MAX];
        int res = translate_path(runtime, request->path, host_path,
                                 sizeof(host_path));
        if (res < 0) {
            response.ret = res;
            break;
        }
        ssize_t len = readlink(host_path, response.data, sizeof(response.data) - 1);
        if (len < 0) {
            response.ret = -errno;
            break;
        }
        response.data[len] = '\0';
        response.ret = len;
        break;
    }

    case WR_REQ_MKDIRAT: {
        char host_path[PATH_MAX];
        int res = translate_path(runtime, request->path, host_path,
                                 sizeof(host_path));
        if (res < 0) {
            response.ret = res;
            break;
        }
        if (mkdir(host_path, (mode_t)request->mode) != 0) {
            if (errno == EEXIST) {
                struct stat st;
                response.ret = (stat(host_path, &st) == 0 && S_ISDIR(st.st_mode))
                                   ? 0
                                   : -EEXIST;
            } else {
                response.ret = -errno;
            }
        } else {
            response.ret = 0;
        }
        break;
    }

    case WR_REQ_MKNODAT: {
        char host_path[PATH_MAX];
        int res = translate_path(runtime, request->path, host_path,
                                 sizeof(host_path));
        if (res < 0) {
            response.ret = res;
            break;
        }
        if (mknod(host_path, (mode_t)request->mode, (dev_t)request->flags) != 0) {
            if (errno == EEXIST) {
                response.ret = 0;
                break;
            }
            if (errno == EPERM || errno == EACCES) {
                int fd = open(host_path, O_CREAT | O_WRONLY, 0600);
                if (fd < 0) {
                    response.ret = -errno;
                } else {
                    close(fd);
                    response.ret = 0;
                }
            } else {
                response.ret = -errno;
            }
        } else {
            response.ret = 0;
        }
        break;
    }

    case WR_REQ_BIND:
    case WR_REQ_CONNECT: {
        int fd = recv_fd(sock);
        if (fd < 0) {
            response.ret = -EIO;
            break;
        }
        if (request->path_len < sizeof(sa_family_t)) {
            close(fd);
            response.ret = -EINVAL;
            break;
        }
        sa_family_t family;
        memcpy(&family, request->path, sizeof(family));
        int result;
        if (family == AF_UNIX) {
            const char *path = request->path + sizeof(sa_family_t);
            size_t path_len = request->path_len - sizeof(sa_family_t);
            if (path_len > 0 && path[0] != '\0') {
                while (path_len > 0 && path[path_len - 1] == '\0') {
                    --path_len;
                }
                if (path_len >= PATH_MAX) {
                    close(fd);
                    response.ret = -ENAMETOOLONG;
                    break;
                }
                char guest_path[PATH_MAX];
                memcpy(guest_path, path, path_len);
                guest_path[path_len] = '\0';
                char host_path[PATH_MAX];
                int res = translate_path(runtime, guest_path, host_path,
                                         sizeof(host_path));
                if (res < 0) {
                    close(fd);
                    response.ret = res;
                    break;
                }
                struct sockaddr_un addr;
                memset(&addr, 0, sizeof(addr));
                addr.sun_family = AF_UNIX;
                if (strlen(host_path) >= sizeof(addr.sun_path)) {
                    close(fd);
                    response.ret = -ENAMETOOLONG;
                    break;
                }
                strcpy(addr.sun_path, host_path);
                socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                                            strlen(host_path) + 1);
                if (request->type == WR_REQ_BIND) {
                    result = bind(fd, (struct sockaddr *)&addr, len);
                } else {
                    result = connect(fd, (struct sockaddr *)&addr, len);
                }
            } else if (request->type == WR_REQ_BIND) {
                result = bind(fd, (struct sockaddr *)request->path,
                              (socklen_t)request->path_len);
            } else {
                result = connect(fd, (struct sockaddr *)request->path,
                                 (socklen_t)request->path_len);
            }
        } else if (request->type == WR_REQ_BIND) {
            result = bind(fd, (struct sockaddr *)request->path,
                          (socklen_t)request->path_len);
        } else {
            result = connect(fd, (struct sockaddr *)request->path,
                             (socklen_t)request->path_len);
        }
        response.ret = result == 0 ? 0 : -errno;
        close(fd);
        break;
    }

    case WR_REQ_NEWFSTATAT: {
        char host_path[PATH_MAX];
        int res = translate_path(runtime, request->path, host_path,
                                 sizeof(host_path));
        if (res < 0) {
            response.ret = res;
            break;
        }
        struct stat st;
        if (fstatat(AT_FDCWD, host_path, &st, (int)request->flags) != 0) {
            response.ret = -errno;
            break;
        }
        st.st_uid = 0;
        st.st_gid = 0;
        memcpy(response.data, &st, sizeof(st));
        response.ret = 0;
        break;
    }

    case WR_REQ_FACCESSAT: {
        char host_path[PATH_MAX];
        int res = translate_path(runtime, request->path, host_path,
                                 sizeof(host_path));
        if (res < 0) {
            response.ret = res;
            break;
        }
        if (faccessat(AT_FDCWD, host_path, (int)request->mode,
                      (int)request->flags) != 0) {
            response.ret = -errno;
        } else {
            response.ret = 0;
        }
        break;
    }

    default:
        response.ret = -ENOSYS;
        break;
    }
    return response;
}

int wr_runtime_main(int argc, char **argv) {
    const char *bind_args[WR_MAX_BINDS];
    int bind_arg_count = 0;
    int argi = 1;
    while (argi < argc && strcmp(argv[argi], "--bind") == 0) {
        if (argi + 1 >= argc || bind_arg_count >= WR_MAX_BINDS) {
            fprintf(stderr, "usage: %s [--bind HOST:GUEST]... <rootfs-directory> "
                            "<guest-path> [guest-args...]\n", argv[0]);
            return 2;
        }
        bind_args[bind_arg_count++] = argv[argi + 1];
        argi += 2;
    }
    if (argi >= argc) {
        fprintf(stderr, "usage: %s [--bind HOST:GUEST]... <rootfs-directory> "
                        "<guest-path> [guest-args...]\n", argv[0]);
        return 2;
    }
    const char *rootfs_arg = argv[argi++];
    int guest_start = argi;

    struct wr_runtime runtime;
    memset(&runtime, 0, sizeof(runtime));
    if (realpath(rootfs_arg, runtime.rootfs) == NULL) {
        perror("realpath rootfs");
        return 1;
    }

    static const char *const default_binds[][2] = {
        {"/proc", "/proc"},
        {"/sys", "/sys"},
        {"/dev/null", "/dev/null"},
        {"/dev/zero", "/dev/zero"},
        {"/dev/random", "/dev/random"},
        {"/dev/urandom", "/dev/urandom"},
        {"/dev/ptmx", "/dev/ptmx"},
        {"/dev/pts", "/dev/pts"},
    };
    for (size_t i = 0; i < sizeof(default_binds) / sizeof(default_binds[0]); ++i) {
        struct stat st;
        if (stat(default_binds[i][0], &st) == 0) {
            int res = add_bind(&runtime, default_binds[i][0], default_binds[i][1]);
            if (res < 0) {
                fprintf(stderr, "bind %s:%s failed: %s\n", default_binds[i][0],
                        default_binds[i][1], strerror(-res));
                return 1;
            }
        }
    }
    for (int i = 0; i < bind_arg_count; ++i) {
        const char *spec = bind_args[i];
        const char *colon = strchr(spec, ':');
        if (colon == NULL) {
            fprintf(stderr, "invalid bind (expected HOST:GUEST): %s\n", spec);
            return 1;
        }
        char host[PATH_MAX];
        char guest[PATH_MAX];
        size_t host_len = (size_t)(colon - spec);
        if (host_len >= sizeof(host) || strlen(colon + 1) >= sizeof(guest)) {
            fprintf(stderr, "bind path too long: %s\n", spec);
            return 1;
        }
        memcpy(host, spec, host_len);
        host[host_len] = '\0';
        strcpy(guest, colon + 1);
        int res = add_bind(&runtime, host, guest);
        if (res < 0) {
            fprintf(stderr, "bind %s failed: %s\n", spec, strerror(-res));
            return 1;
        }
    }

    signal(SIGPIPE, SIG_IGN);

    int shm_fd = memfd_create("wayondroid-runtime-shm", 0);
    if (shm_fd < 0) {
        perror("memfd_create");
        return 1;
    }
    if (ftruncate(shm_fd, (off_t)sizeof(struct wr_shared)) != 0) {
        perror("ftruncate");
        return 1;
    }
    struct wr_shared *shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE,
                                 MAP_SHARED, shm_fd, 0);
    if (shm == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    memset(shm, 0, sizeof(*shm));

    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
        perror("socketpair");
        return 1;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }
    if (child == 0) {
        close(sockets[0]);
        char shm_arg[32];
        char sock_arg[32];
        snprintf(shm_arg, sizeof(shm_arg), "%d", shm_fd);
        snprintf(sock_arg, sizeof(sock_arg), "%d", sockets[1]);
        int guest_argc = argc - guest_start;
        char **stub_argv =
            calloc((size_t)(4 + guest_argc + 1), sizeof(*stub_argv));
        if (stub_argv == NULL) {
            _exit(127);
        }
        stub_argv[0] = "wayondroid-stub";
        stub_argv[1] = "--stub";
        stub_argv[2] = shm_arg;
        stub_argv[3] = sock_arg;
        for (int i = 0; i < guest_argc; ++i) {
            stub_argv[4 + i] = argv[guest_start + i];
        }
        execv("/proc/self/exe", stub_argv);
        _exit(127);
    }

    runtime.stub_pid = child;
    close(sockets[1]);
    close(shm_fd);

    uint32_t seen = 0;
    int status = 0;
    int child_done = 0;
    for (;;) {
        if (!wr_wait_request_timeout(shm, &seen, 100 * 1000 * 1000L)) {
            pid_t waited = waitpid(child, &status, WNOHANG);
            if (waited == child) {
                child_done = 1;
                break;
            }
            if (waited < 0) {
                perror("waitpid");
                return 1;
            }
            continue;
        }
        struct wr_request request = shm->req;
        struct wr_response response = handle_request(&runtime, sockets[0], &request);
        wr_publish_response(shm, seen, &response);
        if (request.type == WR_REQ_SHUTDOWN) {
            break;
        }
    }

    if (!child_done) {
        if (waitpid(child, &status, 0) < 0) {
            perror("waitpid");
            return 1;
        }
    }
    if (!WIFEXITED(status)) {
        return 1;
    }
    return WEXITSTATUS(status);
}

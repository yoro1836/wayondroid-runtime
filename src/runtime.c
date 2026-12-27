#include "runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "raw_syscall.h"
#include "wr_shared.h"

#define WR_FAKE_GUEST_PID 4242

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

static int translate_path(const char *rootfs, const char *guest_path, char *out,
                          size_t out_size) {
    int written;
    if (guest_path[0] == '/') {
        written = snprintf(out, out_size, "%s%s", rootfs, guest_path);
    } else {
        written = snprintf(out, out_size, "%s/%s", rootfs, guest_path);
    }
    if (written < 0 || (size_t)written >= out_size) {
        return -ENAMETOOLONG;
    }
    return 0;
}

static struct wr_response handle_request(const char *rootfs, int sock,
                                         const struct wr_request *request) {
    struct wr_response response;
    memset(&response, 0, sizeof(response));

    switch (request->type) {
    case WR_REQ_GETPID:
        response.ret = WR_FAKE_GUEST_PID;
        break;

    case WR_REQ_OPENAT: {
        char host_path[PATH_MAX];
        int res = translate_path(rootfs, request->path, host_path, sizeof(host_path));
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

    default:
        response.ret = -ENOSYS;
        break;
    }
    return response;
}

int wr_runtime_main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <rootfs-directory>\n", argv[0]);
        return 2;
    }
    const char *rootfs = argv[1];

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
        int guest_argc = argc > 2 ? argc - 2 : 0;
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
            stub_argv[4 + i] = argv[2 + i];
        }
        execv("/proc/self/exe", stub_argv);
        _exit(127);
    }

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
        struct wr_response response = handle_request(rootfs, sockets[0], &request);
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

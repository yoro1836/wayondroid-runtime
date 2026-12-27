#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv, char **envp) {
    if (argc < 2) {
        printf("guest_hello: before_exec\n");
        fflush(NULL);
        char *new_argv[] = {"/guest_hello", "after-exec", NULL};
        execve("/guest_hello", new_argv, envp);
        printf("guest_hello: execve failed\n");
        return 1;
    }

    printf("guest_hello: pid=%d\n", (int)getpid());
    printf("guest_hello: ppid=%d\n", (int)getppid());
    printf("guest_hello: uid=%d euid=%d gid=%d egid=%d\n", (int)getuid(),
           (int)geteuid(), (int)getgid(), (int)getegid());
    printf("guest_hello: mount=%d\n",
           mount("proc", "/proc", "proc", 0, NULL));
    printf("guest_hello: argc=%d argv0=%s\n", argc,
           argc > 0 ? argv[0] : "(none)");
    if (argc > 1) {
        printf("guest_hello: argv1=%s\n", argv[1]);
    }
    const char *env = getenv("WR_GUEST_TEST");
    printf("guest_hello: env=%s\n", env != NULL ? env : "(unset)");

    int fd = open("/hello.txt", O_RDONLY);
    if (fd < 0) {
        printf("guest_hello: open failed\n");
        return 1;
    }

    char buf[128];
    ssize_t count = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (count < 0) {
        printf("guest_hello: read failed\n");
        return 1;
    }
    buf[count] = '\0';
    printf("guest_hello: read=%s\n", buf);

    struct stat st;
    int stat_result = stat("/hello.txt", &st);
    printf("guest_hello: stat=%d uid=%d gid=%d\n", stat_result,
           stat_result == 0 ? (int)st.st_uid : -1,
           stat_result == 0 ? (int)st.st_gid : -1);
    printf("guest_hello: access=%d\n", access("/hello.txt", R_OK));

    int proc_fd = open("/proc/cmdline", O_RDONLY);
    int proc_ok = 0;
    if (proc_fd >= 0) {
        char proc_buf[8];
        ssize_t proc_count = read(proc_fd, proc_buf, sizeof(proc_buf));
        close(proc_fd);
        proc_ok = proc_count > 0;
    }
    printf("guest_hello: proc=%d\n", proc_ok);

    int link_fd = open("/link_to_hello", O_RDONLY);
    if (link_fd < 0) {
        printf("guest_hello: symlink=open_failed\n");
        return 1;
    }
    char link_buf[128];
    ssize_t link_count = read(link_fd, link_buf, sizeof(link_buf) - 1);
    close(link_fd);
    if (link_count < 0) {
        printf("guest_hello: symlink=read_failed\n");
        return 1;
    }
    link_buf[link_count] = '\0';
    printf("guest_hello: symlink=%s\n", link_buf);
    return 0;
}

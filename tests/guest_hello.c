#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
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
    printf("guest_hello: uid=%d euid=%d gid=%d egid=%d\n", (int)getuid(),
           (int)geteuid(), (int)getgid(), (int)getegid());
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
    return 0;
}

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

static void emit(int fd, const char *text) {
    (void)write(fd, text, strlen(text));
}

int main(int argc, char **argv) {
    int fd = open("/dev/kmsg", O_WRONLY | O_APPEND);
    if (fd >= 0) {
        char line[512];
        snprintf(line, sizeof(line), "ENVDUMP-BEGIN target=%s\n",
                 argc > 1 ? argv[1] : "");
        emit(fd, line);
        for (char **entry = environ; entry != NULL && *entry != NULL; ++entry) {
            snprintf(line, sizeof(line), "ENVDUMP:%s\n", *entry);
            emit(fd, line);
            if (strncmp(*entry, "ANDROID_SOCKET_", 15) == 0) {
                const char *eq = strchr(*entry, '=');
                int sockfd = eq != NULL ? atoi(eq + 1) : -1;
                int valid = sockfd >= 0 && fcntl(sockfd, F_GETFD) >= 0;
                int is_socket = 0;
                if (valid) {
                    struct stat st;
                    if (fstat(sockfd, &st) == 0) {
                        is_socket = S_ISSOCK(st.st_mode);
                    }
                }
                snprintf(line, sizeof(line), "ENVDUMPFD:%s valid=%d sock=%d\n",
                         *entry, valid, is_socket);
                emit(fd, line);
            }
        }
        emit(fd, "ENVDUMP-END\n");
        close(fd);
    }
    if (argc > 1) {
        execve(argv[1], &argv[1], environ);
    }
    return 1;
}

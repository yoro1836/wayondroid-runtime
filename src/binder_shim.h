#ifndef WR_BINDER_SHIM_H
#define WR_BINDER_SHIM_H

#include <stdint.h>
#include <ucontext.h>

long wr_fake_pid(void);

void wr_binder_set_dir(const char *dir);
long wr_binder_open(int dirfd, const char *path, int flags);
long wr_binder_ioctl(int fd, unsigned int cmd, long arg, ucontext_t *uc);
long wr_binder_mmap(int fd, uint64_t addr, uint64_t length, int prot,
                    int flags, uint64_t offset);
void wr_binder_close(int fd);
void wr_binder_set_debug(int on);
void wr_shim_logf(const char *tag, long a, long b);

#endif /* WR_BINDER_SHIM_H */

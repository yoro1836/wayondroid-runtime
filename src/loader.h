#ifndef WR_LOADER_H
#define WR_LOADER_H

#include <stddef.h>

struct wr_aux_info {
    unsigned long hwcap;
    unsigned long hwcap2;
    unsigned long pagesz;
    unsigned long clktck;
    unsigned long sysinfo_ehdr;
    unsigned char random[16];
    char platform[32];
};

extern const char *wr_loader_error;

/*
 * Load an ELF from the guest rootfs and jump to its entry point.  argv[0] is
 * the guest path; envp is the guest environment.  On success this does not
 * return.  On failure it returns -1 and sets wr_loader_error.
 */
int wr_load_and_run(const char *guest_path, int argc, char **argv, char **envp,
                    const struct wr_aux_info *aux);

#endif /* WR_LOADER_H */

#ifndef WR_LOADER_H
#define WR_LOADER_H

#include <stddef.h>
#include <stdint.h>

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
extern long wr_loader_errno;
extern uintptr_t wr_loader_addr;

/*
 * Load an ELF from the guest rootfs and jump to its entry point.  argv[0] is
 * the guest path; envp is the guest environment.  On success this does not
 * return.  On failure it returns -1 and sets wr_loader_error.
 */
int wr_load_and_run(const char *guest_path, int argc, char **argv, char **envp,
                    const struct wr_aux_info *aux, uintptr_t stack_top);

/*
 * Patch all AArch64 svc #0 instructions in an executable guest range so they
 * enter the userspace-kernel syscall trampoline.  The range must currently be
 * mapped and executable.  prot is the protection to restore after patching.
 */
void wr_patch_executable_range(uintptr_t start, uintptr_t end, int prot);

#endif /* WR_LOADER_H */

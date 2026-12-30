#include "loader.h"

#include <elf.h>
#include <fcntl.h>
#include <linux/auxvec.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#include "raw_syscall.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#ifndef AT_SYSINFO_EHDR
#define AT_SYSINFO_EHDR 33
#endif

const char *wr_loader_error = "unknown loader error";
long wr_loader_errno;
uintptr_t wr_loader_addr;

struct wr_loaded_image {
    uintptr_t load_bias;
    uintptr_t entry;
    uintptr_t phdr_addr;
    uint16_t phentsize;
    uint16_t phnum;
    int is_dyn;
};

static void wr_set_error(const char *message) {
    wr_loader_error = message;
}

static size_t wr_strlen(const char *str) {
    size_t len = 0;
    while (str[len] != '\0') {
        ++len;
    }
    return len;
}

static void wr_memcpy(void *dst, const void *src, size_t len) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < len; ++i) {
        d[i] = s[i];
    }
}

static void wr_memset(void *dst, int value, size_t len) {
    unsigned char *d = (unsigned char *)dst;
    for (size_t i = 0; i < len; ++i) {
        d[i] = (unsigned char)value;
    }
}

static int wr_memcmp(const void *a, const void *b, size_t len) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    for (size_t i = 0; i < len; ++i) {
        if (x[i] != y[i]) {
            return (int)x[i] - (int)y[i];
        }
    }
    return 0;
}

static uintptr_t wr_align_down(uintptr_t value, uintptr_t align) {
    return value & ~(align - 1);
}

static uintptr_t wr_align_up(uintptr_t value, uintptr_t align) {
    return (value + align - 1) & ~(align - 1);
}

static long wr_open_guest(const char *path) {
    return wr_syscall4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
}

static long wr_pread_all(int fd, void *buf, size_t len, uint64_t offset) {
    size_t done = 0;
    while (done < len) {
        long got = wr_syscall4(SYS_pread64, fd, (long)((char *)buf + done),
                               (long)(len - done), (long)(offset + done));
        if (got <= 0) {
            return got;
        }
        done += (size_t)got;
    }
    return (long)done;
}

static void *wr_mmap_raw(void *addr, size_t len, int prot, int flags, int fd,
                         uint64_t offset) {
    long result = wr_syscall6(SYS_mmap, (long)addr, (long)len, prot, flags, fd,
                              (long)offset);
    return (void *)result;
}

static int wr_map_segment(int fd, const Elf64_Phdr *phdr, uintptr_t load_bias,
                          uintptr_t page_size, int fixed_flags) {
    uintptr_t seg_start = wr_align_down((uintptr_t)phdr->p_vaddr, page_size);
    uintptr_t seg_end = wr_align_up((uintptr_t)phdr->p_vaddr + phdr->p_memsz, page_size);
    size_t delta = (size_t)((uintptr_t)phdr->p_vaddr - seg_start);

    int prot = 0;
    if (phdr->p_flags & PF_R) prot |= PROT_READ;
    if (phdr->p_flags & PF_W) prot |= PROT_WRITE;
    if (phdr->p_flags & PF_X) prot |= PROT_EXEC;

    if (phdr->p_filesz > 0) {
        if (phdr->p_offset < delta) {
            wr_set_error("PT_LOAD p_offset is not page congruent");
            return -1;
        }
        size_t file_len = (size_t)wr_align_up(delta + phdr->p_filesz, page_size);
        void *mapped = wr_mmap_raw((void *)(load_bias + seg_start), file_len,
                                   PROT_READ | PROT_WRITE, fixed_flags, fd,
                                   phdr->p_offset - delta);
        if ((long)mapped < 0) {
            wr_loader_errno = -(long)mapped;
            wr_loader_addr = load_bias + seg_start;
            wr_set_error("mmap PT_LOAD failed");
            return -1;
        }

        uintptr_t file_end = load_bias + (uintptr_t)phdr->p_vaddr + phdr->p_filesz;
        uintptr_t zero_end = load_bias +
                             wr_align_up((uintptr_t)phdr->p_vaddr + phdr->p_filesz,
                                         page_size);
        if (zero_end > file_end) {
            wr_memset((void *)file_end, 0, (size_t)(zero_end - file_end));
        }

        uintptr_t bss_start = zero_end;
        uintptr_t bss_end = load_bias + seg_end;
        if (bss_end > bss_start) {
            void *bss = wr_mmap_raw((void *)bss_start, (size_t)(bss_end - bss_start),
                                    PROT_READ | PROT_WRITE,
                                    fixed_flags | MAP_ANONYMOUS, -1, 0);
            if ((long)bss < 0) {
                wr_loader_errno = -(long)bss;
                wr_loader_addr = bss_start;
                wr_set_error("mmap PT_LOAD BSS failed");
                return -1;
            }
        }
    } else {
        void *mapped = wr_mmap_raw((void *)(load_bias + seg_start),
                                   (size_t)(seg_end - seg_start),
                                   PROT_READ | PROT_WRITE,
                                   fixed_flags | MAP_ANONYMOUS, -1, 0);
        if ((long)mapped < 0) {
            wr_loader_errno = -(long)mapped;
            wr_loader_addr = load_bias + seg_start;
            wr_set_error("mmap PT_LOAD BSS failed");
            return -1;
        }
    }

    long mprotect_result = wr_syscall3(SYS_mprotect,
                                       (long)(load_bias + seg_start),
                                       (long)(seg_end - seg_start), prot);
    if (mprotect_result != 0) {
        wr_loader_errno = -mprotect_result;
        wr_loader_addr = load_bias + seg_start;
        wr_set_error("mprotect PT_LOAD failed");
        return -1;
    }
    return 0;
}

static int wr_load_elf_image(int fd, uintptr_t page_size,
                             struct wr_loaded_image *image,
                             char *interp_path, size_t interp_path_size) {
    if (interp_path != NULL && interp_path_size > 0) {
        interp_path[0] = '\0';
    }

    Elf64_Ehdr ehdr;
    if (wr_pread_all(fd, &ehdr, sizeof(ehdr), 0) != (long)sizeof(ehdr)) {
        wr_set_error("read ELF header failed");
        return -1;
    }
    if (wr_memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0) {
        wr_set_error("guest binary is not ELF");
        return -1;
    }
    if (ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB) {
        wr_set_error("guest ELF is not little-endian ELF64");
        return -1;
    }
#if defined(__aarch64__)
    if (ehdr.e_machine != EM_AARCH64) {
        wr_set_error("guest ELF is not AArch64");
        return -1;
    }
#elif defined(__x86_64__)
    if (ehdr.e_machine != EM_X86_64) {
        wr_set_error("guest ELF is not x86_64");
        return -1;
    }
#endif
    if (ehdr.e_type != ET_DYN && ehdr.e_type != ET_EXEC) {
        wr_set_error("guest ELF is neither ET_DYN nor ET_EXEC");
        return -1;
    }
    if (ehdr.e_phentsize != sizeof(Elf64_Phdr)) {
        wr_set_error("unexpected ELF program header size");
        return -1;
    }
    if (ehdr.e_phnum == 0 || ehdr.e_phnum > 64) {
        wr_set_error("unsupported ELF program header count");
        return -1;
    }

    Elf64_Phdr phdrs[64];
    size_t phdr_bytes = (size_t)ehdr.e_phnum * sizeof(Elf64_Phdr);
    if (wr_pread_all(fd, phdrs, phdr_bytes, ehdr.e_phoff) !=
        (long)phdr_bytes) {
        wr_set_error("read ELF program headers failed");
        return -1;
    }

    int is_dyn = ehdr.e_type == ET_DYN;
    uintptr_t min_vaddr = UINTPTR_MAX;
    uintptr_t max_vaddr = 0;
    int load_count = 0;
    for (int i = 0; i < ehdr.e_phnum; ++i) {
        if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0) {
            continue;
        }
        uintptr_t start = wr_align_down((uintptr_t)phdrs[i].p_vaddr, page_size);
        uintptr_t end = wr_align_up((uintptr_t)phdrs[i].p_vaddr + phdrs[i].p_memsz,
                                    page_size);
        if (start < min_vaddr) min_vaddr = start;
        if (end > max_vaddr) max_vaddr = end;
        ++load_count;
    }
    if (load_count == 0) {
        wr_set_error("guest ELF has no PT_LOAD");
        return -1;
    }

    uintptr_t load_bias = 0;
    if (is_dyn) {
        size_t span = (size_t)(max_vaddr - min_vaddr);
        void *reserved = wr_mmap_raw(NULL, span, PROT_NONE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((long)reserved < 0) {
            wr_set_error("reserve ELF address space failed");
            return -1;
        }
        load_bias = (uintptr_t)reserved - min_vaddr;
    }

    int fixed_flags = MAP_PRIVATE | (is_dyn ? MAP_FIXED : MAP_FIXED_NOREPLACE);
    for (int i = 0; i < ehdr.e_phnum; ++i) {
        if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0) {
            continue;
        }
        if (wr_map_segment(fd, &phdrs[i], load_bias, page_size,
                           fixed_flags) != 0) {
            return -1;
        }
    }

    for (int i = 0; i < ehdr.e_phnum; ++i) {
        if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0 ||
            (phdrs[i].p_flags & PF_X) == 0) {
            continue;
        }
        uintptr_t seg_start = wr_align_down((uintptr_t)phdrs[i].p_vaddr,
                                            page_size);
        uintptr_t seg_end = wr_align_up(
            (uintptr_t)phdrs[i].p_vaddr + phdrs[i].p_memsz, page_size);
        int prot = PROT_READ | PROT_EXEC;
        if (phdrs[i].p_flags & PF_W) {
            prot |= PROT_WRITE;
        }
        wr_patch_executable_range(load_bias + seg_start,
                                  load_bias + seg_end, prot);
    }

    uintptr_t phdr_addr = 0;
    for (int i = 0; i < ehdr.e_phnum; ++i) {
        if (phdrs[i].p_type != PT_LOAD) {
            continue;
        }
        if (ehdr.e_phoff >= phdrs[i].p_offset &&
            ehdr.e_phoff < phdrs[i].p_offset + phdrs[i].p_filesz) {
            phdr_addr = load_bias + (uintptr_t)phdrs[i].p_vaddr +
                        (uintptr_t)(ehdr.e_phoff - phdrs[i].p_offset);
            break;
        }
    }
    if (phdr_addr == 0) {
        wr_set_error("could not locate ELF program headers in memory");
        return -1;
    }

    if (interp_path != NULL && interp_path_size > 0) {
        for (int i = 0; i < ehdr.e_phnum; ++i) {
            if (phdrs[i].p_type != PT_INTERP) {
                continue;
            }
            if (phdrs[i].p_filesz == 0 ||
                phdrs[i].p_filesz >= interp_path_size) {
                wr_set_error("PT_INTERP path is too long");
                return -1;
            }
            if (wr_pread_all(fd, interp_path, (size_t)phdrs[i].p_filesz,
                             phdrs[i].p_offset) != (long)phdrs[i].p_filesz) {
                wr_set_error("read PT_INTERP failed");
                return -1;
            }
            interp_path[phdrs[i].p_filesz] = '\0';
            break;
        }
    }

    image->load_bias = load_bias;
    image->entry = load_bias + (uintptr_t)ehdr.e_entry;
    image->phdr_addr = phdr_addr;
    image->phentsize = ehdr.e_phentsize;
    image->phnum = ehdr.e_phnum;
    image->is_dyn = is_dyn;
    return 0;
}

static void wr_jump_to_entry(uintptr_t entry, uintptr_t stack_pointer) {
#if defined(__aarch64__)
    __asm__ volatile(
        "mov sp, %0\n\t"
        "mov x0, #0\n\t"
        "br %1\n\t"
        :
        : "r"(stack_pointer), "r"(entry)
        : "memory");
#elif defined(__x86_64__)
    __asm__ volatile(
        "mov %0, %%rsp\n\t"
        "xor %%rdx, %%rdx\n\t"
        "jmp *%1\n\t"
        :
        : "r"(stack_pointer), "r"(entry)
        : "memory");
#else
#error "wayondroid-runtime needs an aarch64 or x86_64 host for this prototype"
#endif
    __builtin_unreachable();
}

int wr_load_and_run(const char *guest_path, int argc, char **argv, char **envp,
                    const struct wr_aux_info *aux, uintptr_t stack_top) {
    char *fallback_argv[2];
    if (argc <= 0 || argv == NULL) {
        fallback_argv[0] = (char *)guest_path;
        fallback_argv[1] = NULL;
        argv = fallback_argv;
        argc = 1;
    }

    uintptr_t page_size = (uintptr_t)aux->pagesz;
    if (page_size == 0) {
        page_size = 4096;
    }

    long fd = wr_open_guest(guest_path);
    if (fd < 0) {
        wr_set_error("open guest binary failed");
        return -1;
    }

    struct wr_loaded_image main_image;
    char interp_path[256];
    if (wr_load_elf_image((int)fd, page_size, &main_image, interp_path,
                          sizeof(interp_path)) != 0) {
        return -1;
    }
    wr_syscall1(SYS_close, fd);

    uintptr_t jump_entry = main_image.entry;
    uintptr_t at_base = 0;
    uintptr_t at_entry = main_image.entry;
    if (interp_path[0] != '\0') {
        long interp_fd = wr_open_guest(interp_path);
        if (interp_fd < 0) {
            wr_set_error("open PT_INTERP failed");
            return -1;
        }
        struct wr_loaded_image interp_image;
        if (wr_load_elf_image((int)interp_fd, page_size, &interp_image, NULL,
                              0) != 0) {
            return -1;
        }
        wr_syscall1(SYS_close, interp_fd);
        jump_entry = interp_image.entry;
        at_base = interp_image.load_bias;
        at_entry = main_image.entry;
    }

    uintptr_t host_sp = stack_top;
    if (host_sp == 0) {
#if defined(__aarch64__)
        __asm__ volatile("mov %0, sp" : "=r"(host_sp));
#else
        __asm__ volatile("mov %0, rsp" : "=r"(host_sp));
#endif
    }
    uintptr_t stack = host_sp - (4u << 20);
    uintptr_t top = host_sp - 4096;

    const char *argv_ptrs[64];
    int argv_count = argc;
    if (argv_count > 63) argv_count = 63;
    for (int i = argv_count - 1; i >= 0; --i) {
        size_t len = wr_strlen(argv[i]);
        top -= len + 1;
        wr_memcpy((void *)top, argv[i], len + 1);
        argv_ptrs[i] = (const char *)top;
    }

    const char *env_ptrs[1024];
    int env_count = 0;
    if (envp != NULL) {
        while (env_count < 1023 && envp[env_count] != NULL) {
            size_t len = wr_strlen(envp[env_count]);
            top -= len + 1;
            wr_memcpy((void *)top, envp[env_count], len + 1);
            env_ptrs[env_count] = (const char *)top;
            ++env_count;
        }
    }

    size_t platform_len = wr_strlen(aux->platform);
    top -= platform_len + 1;
    wr_memcpy((void *)top, aux->platform, platform_len + 1);
    const char *platform_ptr = (const char *)top;

    top -= 16;
    top = wr_align_down(top, 16);
    wr_memcpy((void *)top, aux->random, 16);
    const char *random_ptr = (const char *)top;

    top = wr_align_down(top, 16);

    struct {
        uint64_t type;
        uint64_t value;
    } auxv[32];
    int aux_count = 0;
#define WR_ADD_AUX(t, v)                         \
    do {                                         \
        if (aux_count < 32) {                    \
            auxv[aux_count].type = (uint64_t)(t);  \
            auxv[aux_count].value = (uint64_t)(v); \
            ++aux_count;                         \
        }                                        \
    } while (0)
    WR_ADD_AUX(AT_PHDR, main_image.phdr_addr);
    WR_ADD_AUX(AT_PHENT, main_image.phentsize);
    WR_ADD_AUX(AT_PHNUM, main_image.phnum);
    WR_ADD_AUX(AT_PAGESZ, page_size);
    WR_ADD_AUX(AT_BASE, at_base);
    WR_ADD_AUX(AT_FLAGS, 0);
    WR_ADD_AUX(AT_ENTRY, at_entry);
    WR_ADD_AUX(AT_UID, 0);
    WR_ADD_AUX(AT_EUID, 0);
    WR_ADD_AUX(AT_GID, 0);
    WR_ADD_AUX(AT_EGID, 0);
    WR_ADD_AUX(AT_SECURE, 0);
    WR_ADD_AUX(AT_RANDOM, random_ptr);
    WR_ADD_AUX(AT_HWCAP, aux->hwcap);
    WR_ADD_AUX(AT_HWCAP2, aux->hwcap2);
    WR_ADD_AUX(AT_CLKTCK, aux->clktck);
    WR_ADD_AUX(AT_PLATFORM, platform_ptr);
    WR_ADD_AUX(AT_EXECFN, argv_ptrs[0]);
    if (aux->sysinfo_ehdr != 0) {
        WR_ADD_AUX(AT_SYSINFO_EHDR, aux->sysinfo_ehdr);
    }
#undef WR_ADD_AUX

    size_t words = 1 + (size_t)(argv_count + 1) + (size_t)(env_count + 1) +
                   2 * (size_t)(aux_count + 1);
    uintptr_t sp = wr_align_down(top - words * 8, 16);
    if (sp < (uintptr_t)stack) {
        wr_set_error("guest stack overflow");
        return -1;
    }

    uint64_t *cursor = (uint64_t *)sp;
    *cursor++ = (uint64_t)argv_count;
    for (int i = 0; i < argv_count; ++i) {
        *cursor++ = (uint64_t)(uintptr_t)argv_ptrs[i];
    }
    *cursor++ = 0;
    for (int i = 0; i < env_count; ++i) {
        *cursor++ = (uint64_t)(uintptr_t)env_ptrs[i];
    }
    *cursor++ = 0;
    for (int i = 0; i < aux_count; ++i) {
        *cursor++ = auxv[i].type;
        *cursor++ = auxv[i].value;
    }
    *cursor++ = AT_NULL;
    *cursor++ = 0;

    wr_jump_to_entry(jump_entry, sp);
    return 0;
}

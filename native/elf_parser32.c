#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "elf_parser32.h"

static int pread_exact(int fd, void *buf, size_t n, off_t off)
{
    ssize_t r = pread(fd, buf, n, off);
    return (r == (ssize_t)n) ? 0 : -1;
}

/*
 * Locate a symbol in an ELF32 ARM shared object and translate its virtual
 * address to a file offset.  Returns 0 on success.  *is_thumb is set from
 * bit 0 of st_value (ARM ELF convention for Thumb functions).
 */
int find_symbol_off(const char *lib, const char *symname,
                    uint64_t *file_off, uint64_t *sym_size, int *is_thumb)
{
    int fd = open(lib, O_RDONLY);
    if (fd < 0) {
        printf("open %s failed: %s\n", lib, strerror(errno));
        return -1;
    }

    Elf32_Ehdr eh;
    if (pread_exact(fd, &eh, sizeof(eh), 0) < 0 ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS32) {
        printf("invalid ELF32: %s\n", lib);
        close(fd);
        return -1;
    }

    uint32_t exec_off = 0, exec_vaddr = 0;
    int have_exec = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        Elf32_Phdr ph;
        off_t poff = (off_t)eh.e_phoff + (off_t)i * eh.e_phentsize;
        if (pread_exact(fd, &ph, sizeof(ph), poff) < 0)
            continue;
        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X)) {
            exec_off = ph.p_offset;
            exec_vaddr = ph.p_vaddr;
            have_exec = 1;
            break;
        }
    }
    if (!have_exec || eh.e_shnum == 0 || eh.e_shnum > 4096) {
        printf("no executable PT_LOAD or bad section count in %s\n", lib);
        close(fd);
        return -1;
    }

    Elf32_Shdr *sh = calloc(eh.e_shnum, sizeof(Elf32_Shdr));
    if (!sh) { close(fd); return -1; }
    if (pread_exact(fd, sh, (size_t)eh.e_shnum * sizeof(Elf32_Shdr), eh.e_shoff) < 0) {
        printf("read section headers failed: %s\n", lib);
        free(sh); close(fd); return -1;
    }

    int ret = -1;
    for (int i = 0; i < eh.e_shnum && ret != 0; i++) {
        if (sh[i].sh_type != SHT_DYNSYM || sh[i].sh_link >= eh.e_shnum ||
            sh[i].sh_size == 0)
            continue;

        Elf32_Shdr *strsh = &sh[sh[i].sh_link];
        char *strtab = malloc(strsh->sh_size + 1);
        Elf32_Sym *syms = malloc(sh[i].sh_size);
        if (!strtab || !syms) { free(strtab); free(syms); break; }
        if (pread_exact(fd, strtab, strsh->sh_size, strsh->sh_offset) < 0 ||
            pread_exact(fd, syms, sh[i].sh_size, sh[i].sh_offset) < 0) {
            free(strtab); free(syms);
            continue;
        }
        strtab[strsh->sh_size] = '\0';

        size_t n = sh[i].sh_size / sizeof(Elf32_Sym);
        for (size_t j = 0; j < n; j++) {
            if (syms[j].st_name >= strsh->sh_size)
                continue;
            if (strcmp(strtab + syms[j].st_name, symname) != 0)
                continue;
            uint32_t val = syms[j].st_value;
            *is_thumb = (int)(val & 1u);
            *file_off = (uint64_t)((val & ~1u) - exec_vaddr + exec_off);
            *sym_size = syms[j].st_size;
            ret = 0;
            break;
        }
        free(strtab);
        free(syms);
    }

    free(sh);
    close(fd);
    if (ret != 0)
        printf("symbol %s not found in %s\n", symname, lib);
    return ret;
}

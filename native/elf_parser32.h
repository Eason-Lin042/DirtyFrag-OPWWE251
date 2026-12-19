#pragma once

#include <stdint.h>

/*
 * Locate a symbol in an ELF32 ARM shared object and translate its virtual
 * address to a file offset. Returns 0 on success.
 */
int find_symbol_off(const char *lib, const char *symname,
                    uint64_t *file_off, uint64_t *sym_size, int *is_thumb);

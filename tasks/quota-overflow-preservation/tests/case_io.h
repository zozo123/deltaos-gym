/* The native and kernel runners use the same little-endian binary records as
 * grade.py. Write the return value separately to avoid struct padding. */
#ifndef QUOTA_CASE_IO_H
#define QUOTA_CASE_IO_H

/* In-memory context shared by run_case and the kernel test runner. */
struct quota_case {
    unsigned long long remaining, total, amount;
    int ret;
    unsigned int guard;
};
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "little-endian target required");
_Static_assert(sizeof(int) == 4 && sizeof(unsigned long long) == 8 && sizeof(struct quota_case) == 32,
               "unexpected test context layout");

#ifndef __bpf__
#include <stdint.h>
#include <stdio.h>

struct budget { unsigned long long remaining; unsigned long long total; };
_Static_assert(sizeof(struct budget) == 16, "unexpected budget layout");

/* 1: complete case, 0: clean end of file, -1: read error or partial case. */
static int read_case(FILE *in, uint64_t raw[3]) {
    const size_t size = 3 * sizeof(*raw);
    size_t n = fread(raw, 1, size, in);
    if (ferror(in)) return -1;
    if (!n && feof(in)) return 0;
    return n == size ? 1 : -1;
}

static int write_state(FILE *out, int32_t ret, uint64_t remaining, uint64_t total) {
    uint64_t after[2] = {remaining, total};
    return fwrite(&ret, sizeof ret, 1, out) == 1 && fwrite(after, sizeof after, 1, out) == 1;
}

#endif /* host */
#endif

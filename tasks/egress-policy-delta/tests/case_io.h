#include <stddef.h>
#include <stdio.h>
#include "policy.h"

/* 1: a complete case, 0: clean end of file, -1: malformed input or read error. */
static int read_case(FILE *in, struct egress_case *c) {
    const size_t size = offsetof(struct egress_case, out);
    size_t n = fread(c, 1, size, in);
    if (ferror(in)) return -1;
    if (n == 0 && feof(in)) return 0;
    if (n != size || c->port > 0xffffU) return -1;
    c->out = -1;
    return 1;
}

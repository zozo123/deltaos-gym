// SPDX-License-Identifier: GPL-2.0 OR MIT
/* The BPF object the candidate's charge() ships in.
 *   quota_xdp  charges the 8-byte little-endian amount that follows the Ethernet
 *              header against the budget kept in a BPF array map
 *   run_case   a test-run program: the kernel executes the compiled charge() on
 *              one case passed in its context
 * charge() is made static here so the verifier checks it in context, with the
 * pointer it is really given (a map value or the stack). */
/* Check the candidate against the actual interface in one translation unit.
 * A prior static declaration gives charge internal linkage without rewriting
 * its tokens. Keep header macros out of the preprocessed candidate. */
struct budget;
static int charge(struct budget *, unsigned long long);
#include "candidate.i"

_Static_assert(sizeof(struct budget) == 16 &&
               __builtin_offsetof(struct budget, remaining) == 0 &&
               __builtin_offsetof(struct budget, total) == 8, "wrong budget layout");
_Static_assert(__builtin_types_compatible_p(__typeof__(((struct budget *)0)->remaining), unsigned long long) &&
               __builtin_types_compatible_p(__typeof__(((struct budget *)0)->total), unsigned long long),
               "budget counters must be unsigned long long");

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "case_io.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct budget);
} quota_state SEC(".maps");

SEC("xdp")
int quota_xdp(struct xdp_md *ctx) {
    unsigned char *data = (unsigned char *)(long)ctx->data;
    unsigned char *end = (unsigned char *)(long)ctx->data_end;
    if (data + 22 > end) return XDP_ABORTED;
    __u64 amount = 0;
#pragma unroll
    for (int i = 0; i < 8; i++) amount |= (__u64)data[14 + i] << (8 * i);
    __u32 key = 0;
    struct budget *b = bpf_map_lookup_elem(&quota_state, &key);
    if (!b) return XDP_ABORTED;
    int ret = charge(b, amount);
    return ret == 1 ? XDP_PASS : ret == 0 ? XDP_DROP : XDP_ABORTED;
}

SEC("syscall")
int run_case(struct quota_case *c) {
    struct budget b = {.remaining = c->remaining, .total = c->total};
    c->ret = charge(&b, c->amount);
    c->remaining = b.remaining;
    c->total = b.total;
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";

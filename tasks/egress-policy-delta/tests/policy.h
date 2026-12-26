/* The same declaration is in scope when compiling the policy and its callers. */
#pragma once

int policy_decide(unsigned int, unsigned int, unsigned short, unsigned int, unsigned int);

/* grade.py sends five little-endian 32-bit words and expects a signed word back.
 * The port travels in one word, but the policy takes a 16-bit value. */
#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "The case format requires a little-endian target"
#endif
_Static_assert(__CHAR_BIT__ == 8 && sizeof(unsigned short) == 2 &&
               sizeof(unsigned int) == 4 && sizeof(int) == 4 && sizeof(long) == 8,
               "unexpected policy integer widths");

struct egress_case {
    unsigned int uid, ip, port, proto, prior;
    int out;
};
_Static_assert(sizeof(struct egress_case) == 24 &&
               __builtin_offsetof(struct egress_case, out) == 20,
               "case layout must have no padding");

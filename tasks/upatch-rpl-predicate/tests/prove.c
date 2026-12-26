/* CBMC gives the entry parameter every possible value. No candidate
 * function can supply or restrict the input to the proof. */
#include "rpl.h"

void __CPROVER_assert(_Bool, const char *);

void harness(unsigned char input_n) {
    unsigned int next = (unsigned int)input_n + 1U;
    int want = next > 127U;
    int got = rpl_fix_rejects(input_n);
    __CPROVER_assert(want == (((next * 16U) >> 3) > 255U), "the bound detects an 8-bit length overflow");
    __CPROVER_assert(got == 0 || got == 1, "the answer must be exactly 0 or 1");
    __CPROVER_assert(got == want, "rpl_fix_rejects(n) is 1 exactly when n + 1 > 127");
}

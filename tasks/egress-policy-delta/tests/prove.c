/* CBMC makes each entry argument independent and unconstrained. No input
 * generators are linked from the candidate. Keep witness names disjoint too. */
#include "policy.h"

void __CPROVER_assert(_Bool, const char *);

void harness(unsigned int __case_uid, unsigned int __case_ip, unsigned short __case_port,
             unsigned int __case_proto, unsigned int __case_prior) {
    int want = __case_prior != 0U ||
               (__case_uid == 10042U && __case_ip == 0x0a040209U &&
                __case_port == 443U && __case_proto == 6U);
    int got = policy_decide(__case_uid, __case_ip, __case_port, __case_proto, __case_prior);
    __CPROVER_assert(got == want, "policy_decide equals the contract");
}

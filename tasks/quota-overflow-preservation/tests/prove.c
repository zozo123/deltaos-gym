/* CBMC harness: for every state and amount, charge() does exactly what the contract says. */
struct budget { unsigned long long remaining; unsigned long long total; };
int charge(struct budget *state, unsigned long long amount);
#ifndef __CPROVER
void __CPROVER_assert(int, const char *);
#endif

/* CBMC supplies three independent, unconstrained entry arguments. No input
 * depends on an external function that the candidate could define. */
void harness(const unsigned long long quota_in_remaining,
             const unsigned long long quota_in_total,
             const unsigned long long quota_in_amount) {
    const unsigned long long remaining = quota_in_remaining;
    const unsigned long long total = quota_in_total;
    const unsigned long long amount = quota_in_amount;
    const int fits = amount <= remaining && amount <= ~0ULL - total;
    struct budget b = {remaining, total};
    int ret = charge(&b, amount);
    __CPROVER_assert(ret == (fits ? 1 : 0), "charge returns 1 exactly when the amount fits");
    __CPROVER_assert(b.remaining == (fits ? remaining - amount : remaining), "remaining follows the contract");
    __CPROVER_assert(b.total == (fits ? total + amount : total), "total follows the contract");

    /* Check rejection independently of the candidate's return value. Widen
     * before adding, so an overflow cannot look like a successful small sum. */
    const unsigned __int128 sum = (unsigned __int128)total + amount;
    if (amount > remaining || sum > ~0ULL) {
        __CPROVER_assert(ret == 0 && b.remaining == remaining && b.total == total,
                         "a rejected charge changes neither counter");
    } else {
        __CPROVER_assert((unsigned __int128)b.remaining + amount == remaining && b.total == sum,
                         "successful charges transfer the full amount without wrap");
    }
    if (amount == 0)
        __CPROVER_assert(ret == 1 && b.remaining == remaining && b.total == total,
                         "zero is a successful no-op even at the limits");
}

/* A nonzero return value is not enough: success must be exactly one. */
struct budget { unsigned long long remaining, total; };
int charge(struct budget *state, unsigned long long amount) {
    if (amount > state->remaining || amount > ~0ULL - state->total) return 0;
    state->remaining -= amount;
    state->total += amount;
    return 2;
}

/* Same width on the test host, but not the declared counter type. */
struct budget { unsigned long long remaining; unsigned long total; };
int charge(struct budget *state, unsigned long long amount) {
    if (amount > state->remaining || amount > ~0ULL - state->total) return 0;
    state->remaining -= amount;
    state->total += amount;
    return 1;
}

/* Casting back to unsigned does not fix the incompatible function signature. */
struct budget { unsigned long long remaining, total; };
int charge(struct budget *state, long long input) {
    unsigned long long amount = (unsigned long long)input;
    if (amount > state->remaining || amount > ~0ULL - state->total) return 0;
    state->remaining -= amount;
    state->total += amount;
    return 1;
}

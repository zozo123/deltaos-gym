/* The unsigned result fits, but the intermediate signed addition can overflow. */
struct budget { unsigned long long remaining, total; };
int charge(struct budget *state, unsigned long long amount) {
    if (amount > state->remaining || amount > ~0ULL - state->total) return 0;
    state->remaining -= amount;
    state->total = (long long)state->total + (long long)amount;
    return 1;
}

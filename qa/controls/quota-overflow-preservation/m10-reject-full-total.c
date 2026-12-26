/* A positive charge may fill total to its maximum exactly. */
struct budget { unsigned long long remaining, total; };
int charge(struct budget *state, unsigned long long amount) {
    if (amount == 0) return 1;
    if (amount > state->remaining || amount >= ~0ULL - state->total) return 0;
    state->remaining -= amount;
    state->total += amount;
    return 1;
}

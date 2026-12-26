/* Checks the balance too late: rejection must leave total alone too. */
struct budget { unsigned long long remaining, total; };
int charge(struct budget *state, unsigned long long amount) {
    if (amount > ~0ULL - state->total) return 0;
    state->total += amount;
    if (amount > state->remaining) return 0;
    state->remaining -= amount;
    return 1;
}

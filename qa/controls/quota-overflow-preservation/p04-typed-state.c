/* A type name for the parameter, not a second pointer to the state. */
typedef unsigned long long counter;
struct budget { counter remaining, total; };
typedef struct budget *budget_ptr;
int charge(budget_ptr state, counter amount) {
    if (!state || amount > state->remaining || state->total > ~amount) return 0;
    state->remaining -= amount;
    state->total += amount;
    return 1;
}

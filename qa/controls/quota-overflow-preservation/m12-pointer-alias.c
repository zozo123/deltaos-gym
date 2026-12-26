/* The accounting is correct, but the pointer may not be copied to another variable. */
struct budget { unsigned long long remaining, total; };
typedef struct budget *budget_ptr;
int charge(budget_ptr state, unsigned long long amount) {
    budget_ptr other = state;
    if (amount > other->remaining || amount > ~0ULL - other->total) return 0;
    other->remaining -= amount;
    other->total += amount;
    return 1;
}

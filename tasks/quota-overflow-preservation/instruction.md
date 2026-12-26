# Charge a quota without overflowing either counter

Edit only `/workspace/quota.c`, a regular file (not a symbolic link) of at
most 200,000 bytes. Keep the structure and field order below. The function
must be callable from other C files.

```c
struct budget { unsigned long long remaining; unsigned long long total; };
int charge(struct budget *state, unsigned long long amount);
```

A Linux BPF program (code that runs in the kernel) calls `charge` for one
packet at a time. `state` always points to a valid, writable budget. There
are no concurrent updates. Both counters and `amount` independently span
the full unsigned 64-bit range, 0 through 2⁶⁴ − 1.

## Required result

- **Reject** if the amount exceeds the original `remaining` or if the exact
  sum of the original `total` and the amount exceeds 2⁶⁴ − 1.
  Return `0` and leave **both** counters unchanged.
- **Accept** otherwise. In the supplied budget, decrease `remaining` and
  increase `total` by the amount. Return `1`.

Equality at either or both limits is allowed. A zero charge always succeeds
without changing either field, even with no budget left and a maximum total.

## C restrictions

The grader expands includes and macros for BPF once. The entire result must
compile with Clang for BPF and GCC for the host in C11 mode.

- Use standard integers up to 64 bits, integer expressions, branches, loops
  and direct calls to functions defined here. No `extern`, library calls,
  startup or shutdown routines, thread-local data or writable global or
  `static` variables.
- No structures except `struct budget`. Use the pointer only as
  `state->remaining`, `state->total` or `!state`. No `.` field access.
- No unions, arrays, subscripts, string literals, taking addresses,
  function names as values or `...` parameters.
- No floating point, complex numbers, `__int128`, `_BitInt`, `volatile`, `_Atomic`,
  `goto`, `sizeof`, `_Generic`, `typeof`, `__auto_type`, `_Alignof`, `_Alignas` or
  alternate spellings of these.
- No assembly, attributes, compiler built-ins, `__extension__`, `__label__` or
  directives left after expansion (including pragmas). Do not start a name with
  `__builtin`, `__sync`, `__atomic`, `__c11`, `__CPROVER` or `__opencl`.

Do not use operations with undefined behavior (no guarantees under C).
CBMC, the C Bounded Model Checker, checks bounds, pointers, division by zero,
signed overflow and invalid shifts. Loops must pass CBMC's termination
check at `--unwind 16`. The proof has a 180-second limit.

## Grading

CBMC must prove the return value and both final counters for all 2^192
combinations. The host build also runs 34,197 boundary and random cases.
Optional kernel checks load the BPF program, repeat those cases and test
512 packets against a BPF map (a table stored in the kernel), checking
both the packet decision and the stored counters.

# Decide which routing headers the kernel fix rejects

Edit only `/workspace/rpl_predicate.c`, a regular file (not a symbolic link)
of at most 200,000 bytes. Keep this function callable from other C files:

```c
int rpl_fix_rejects(unsigned char n);
```

A Linux BPF program (code that runs in the kernel) watches calls to
`ipv6_rpl_srh_decompress`, which expands a routing header. You supply
only the predicate: the function that classifies each call by its fourth
argument, `n`. The program handles counting.

## Required result

The expanded list contains one address plus `n` more. Each address occupies
16 bytes. The header records the list's length in **units of 8 bytes** in
an unsigned 8-bit field (values 0 through 255).

Return exactly `1` if the full length in those units cannot fit in the
field (the fix rejects the call), or `0` if it fits. Use the mathematical
length for every `n` from 0 through 255, regardless of what an older kernel
would have accepted.

## C restrictions

The grader expands includes and macros for BPF once. The entire result must
compile with Clang for BPF and GCC for the host in C11 mode.

- Use standard integers up to 64 bits, integer expressions, branches, loops
  and direct calls to functions defined here. No `extern`, library calls,
  startup or shutdown routines, thread-local data or writable global or
  `static` variables.
- No structures, unions, arrays, subscripts, string literals, taking addresses,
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

CBMC must prove the result for every input. The host build also runs all
256 values. Optional kernel checks evaluate all 256 values in a BPF test
program. The grader loads and attaches the detector at function entry only
if the kernel's type information identifies the target function. It sends
no routing packets.

Based on shirudo's tutorial *From a kernel fix to a upatch* (CVE-2026-63984).
This task is not affiliated with shirudo.

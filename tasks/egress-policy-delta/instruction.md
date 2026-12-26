# Add one exception to the outgoing connection policy

Edit only `/workspace/policy.c`, a regular file (not a symbolic link) of at
most 200,000 bytes. Keep this function callable from other C files:

```c
int policy_decide(unsigned int uid, unsigned int dst_ip_host,
                  unsigned short dst_port_host, unsigned int proto,
                  unsigned int previously_allowed);
```

A Linux BPF program (code that runs in the kernel) checks outgoing connections
for a group of processes. Each call describes one connection attempt.

## Required decision

- `previously_allowed` is the old policy's decision: `1` for allowed, `0` for
  denied. Both values are possible for **any** combination of other inputs.
- Preserve every prior allowance: if the flag is `1`, return `1`.
- With the flag at `0`, return `1` only for user ID `10042` connecting to
  the artifact proxy at IPv4 address `10.4.2.9`, port `443`, using TCP
  (protocol number `6`). Return exactly `0` for every other combination.

The address and port are in host byte order: the numbers `0x0a040209` and
`443` for the proxy. The port is unsigned 16-bit. The user ID, address and
protocol number are unsigned 32-bit. All bits count.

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

CBMC must prove the result for all 2^113 inputs. The host build also runs
27,864 fixed and random cases. Optional kernel checks load the BPF program,
repeat those cases and test real `connect()` calls. For real calls only, the
supplied program sets the flag to `1` exactly for user `10042` using UDP
(protocol `17`) to `10.4.2.53` on port `53`.

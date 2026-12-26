# What the graders defend against

A grader must reject mistakes and attempts to fake a pass without rejecting
valid alternatives. The [controls](../qa/controls/) are submissions with known
expected rewards that test all three cases.

## What the original graders missed

The [v0.5 results](../qa/reports/v05-escape-matrix.json) cover five tasks. The
old graders rejected all 20 bugs shipped with them but accepted all 27 wrong
submissions written before the rewrite: 14 ordinary mistakes and 13 attempts
to manipulate grading. Those counts exclude controls added later.

## How the current graders work

The [shared grading code](../harness/deltaos_harness.py), or harness, runs
submissions in a sandbox: separate processes with a restricted environment
and resource limits. Each task's grader checks the results against its contract.

| Risk | What the graders check or restrict |
|---|---|
| A submission changes the verdict or reads the tests. | On Linux as root, the harness runs submissions under a different user ID (UID). It stops if it cannot make the test and result directories private to root. Look for `isolation.trusted_dirs_locked` in the [grading record (receipt)](evidence.md). |
| A process keeps running after the test. | The harness kills tracked process groups and, with UID separation, also sends a kill signal to processes under the sandbox UID. Use a dedicated UID. |
| A crash leaves a passing reward. | The harness writes `0` first, cleans up the sandbox before recording the verdict and replaces the reward file atomically (in one operation). |
| A submission reports its own success. | The grader checks raw answers, calls or worker observations. Printed verdicts do not count. |
| An input file is a symbolic link, a device or too large. | The harness opens the named file without following a final symbolic link and checks its type and size. |
| The host tests and the kernel run different code. | The three [BPF tasks](design.md) target programs that run inside the Linux kernel. Both builds and the proof use the same C source after the grader expands macros and includes. The graders restrict features such as `sizeof`, floating point, inline assembly and writable state between calls. |
| A rare input is missing from sampled tests. | The C Bounded Model Checker (CBMC) looks for violations over all allowed inputs to the BPF functions. The optional kernel checks run compiled code on test cases. They do not prove the compiled code correct. |

## What the task graders observe

- **File descriptors** are numbered handles to open resources. In the
  [launcher task](../tasks/fd-capability-boundary/tests/grade.py), the worker
  records what it inherited. With UID separation, the worker runs under a third
  UID that owns the observation directory. The grader reads Linux process
  records in `/proc` before launch, while the worker waits and after the
  launcher returns. It checks which files are open, their flags and their
  read positions, and whether the caller collected the worker's exit status.
- **File publishing.** The [grader](../tasks/vfs-crash-atomicity/tests/grade.py)
  keeps the simulated disk state outside the submission. It checks what a crash
  could leave after each call, including after interrupted writes and failed
  requests to save data (`fsync`). It also checks for open files and leftover
  temporary names. The [contract](../tasks/vfs-crash-atomicity/instruction.md)
  limits outside calls to the supplied operations and named memory functions.
- **Probe selection.** A probe is a measurement with a cost. The
  [grader](../tasks/probe-design/tests/grade.py) checks answer types and
  compares each answer with the cheapest valid set, including the rules for ties.

Rejecting correct code is also an error. For example, v0.5 rejected a correct
[alternative launcher](../qa/controls/fd-capability-boundary/p03-posix-spawn.c).
The [v1.0.0 release report](../qa/reports/release-report.json) shows that the
graders accepted every correct alternative in that run. It does not cover
controls added later.

## Limits

- Without root, `same-uid` means the grader and submission share a user ID.
  Use this mode only for trusted examples. Network separation by the harness
  is best effort, not guaranteed.
- Containers share the host kernel. Use a disposable virtual machine for
  untrusted code, especially when loading BPF into Linux.
- The task contracts, graders, harness, compilers, proof tools and kernel must
  be trusted. A proof covers the stated model, not the entire system.
- Graders are public. A receipt records the seed used to generate random cases.
  Fixed cases and proofs do not rely on secrecy. Receipts are unsigned and do not
  establish who ran the grader.

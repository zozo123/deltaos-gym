# DeltaOS Gym and shirudo

[shirudo](https://shirudo.dev/) distributes small, signed patches called
**upatches**. They use BPF, a way to run programs inside the Linux kernel.
DeltaOS Gym is independent of shirudo. One task grades a detector's logic.
The gym does not sign packages or deploy them.

These checks answer different questions:

- A signature identifies the signing key. As the
  [upatch documentation](https://docs.shirudo.dev/upatches/learn/concepts.html)
  explains, it does not establish that the program is correct.
- The kernel verifier checks whether a BPF program meets its safety rules.
  A safe program can still make the wrong decision.
- The gym checks a specific decision against a written rule and lists the
  results in a grading record called a [receipt](evidence.md).

## The detector task

The [task](../tasks/upatch-rpl-predicate/instruction.md) follows shirudo's
[tutorial on turning a kernel fix into a detector](https://docs.shirudo.dev/upatches/learn/kernel-fix-tutorial.html).
In this example, the address list in a routing header can be too long for
its length field. The agent edits `rpl_predicate.c`. Its **predicate** is a
yes/no function: return `1` exactly when `n + 1 > 127`, as specified in the
[proof](../tasks/upatch-rpl-predicate/tests/prove.c).

The [detector](../tasks/upatch-rpl-predicate/tests/upatch.bpf.c) counts calls
to `ipv6_rpl_srh_decompress()` and counts matches separately. It does not
block calls. The grader tests all 256 values of `n` directly, without relying
on which values reach the function in live traffic.

## What the grader establishes

The [grader](../tasks/upatch-rpl-predicate/tests/grade.py) builds the detector
(`COMPILED`). The C Bounded Model Checker (CBMC) looks for any input that
violates the rule. The grader also runs all 256 values outside the kernel
and repeats them in reverse order. Each check supplies its own
`PROVED_WITHIN_MODEL` entry.

The optional [kernel checks](../tasks/upatch-rpl-predicate/tests/kernel_check.c)
distinguish loading, attachment and behavior:

- `KERNEL_ACCEPTED`: when the kernel's type information (BTF) lists the target,
  the grader loads the detector and attaches it at function entry (`fentry`).
  If the target is absent, it loads only the test program and marks
  `kernel_detector_attaches` as `NOT_RUN`. Failure to read the type
  information is a grading error, not evidence that the target is absent.
- `TESTED`: a separate BPF test program (`run_case`) evaluates the compiled
  predicate for all 256 inputs inside Linux. The grader sends no routing
  packets and does not test the detector's counters under live traffic.

The [Linux 7.1.4](../qa/reports/release-report.json) and
[Linux 7.0.0-1014-aws](../qa/reports/release-report-linux-7.0.json) reports both record
attachment and the in-kernel tests for the reference solution.

## Check the source before signing

From the repository root, set `receipt` to the path of a trusted grading
receipt for the reference file below. To check a different submission,
pass the actual `rpl_predicate.c` that was graded instead.

```sh
python3 scripts/receipt_gate.py "$receipt" tasks/upatch-rpl-predicate/solution/rpl_predicate.c \
  --require PROVED_WITHIN_MODEL --require KERNEL_ACCEPTED --require TESTED
```

The [gate](../scripts/receipt_gate.py) requires a valid, passing receipt and
rejects degraded runs (a required tool was missing). By default it also
requires a separate non-root user ID for submissions and restricted access
to the test and result directories. It compares file names, sizes and
SHA-256 hashes (fingerprints of the contents) and requires passing
evidence for each requested class.

The gate checks **classes**, not individual claims. If CBMC and attachment
are required, also check that `checks.proof_all_inputs` and
`checks.kernel_detector_attaches` are both `true`. The receipt is unsigned
and covers the submitted source, not a later build or package.

## Possible next steps

Generate tasks from more kernel fixes, ship receipts alongside packages,
and link each receipt to a verifiable record of the kernel used for grading.
A small predicate check could also run as a self-test when a package loads.

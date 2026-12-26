# Design

## An episode

An episode is one attempt at a [task](../tasks/). Each task's `instruction.md`
states the contract: what must change and what must stay the same. The agent
edits one file in `/workspace`. A separate program, the **verifier**, grades
that file, called the **artifact**.

The reward is `1` for a pass and `0` otherwise. Speed does not earn points.
The verifier also writes a [receipt](evidence.md) listing the checks, what they
established and their limits. A pass covers the stated checks, not every
possible use of the code.

## How a task is checked

Three tasks use BPF, a way to run small programs in the Linux kernel. The grader
expands includes and macros once for BPF and checks for **plain integer C**:
integer operations without features such as floating point or inline assembly.
It uses that same text for three checks:

1. Build the BPF program.
2. Use the C Bounded Model Checker (CBMC) to look for an input that violates
   the contract. The proof covers the C model, not the compiled code.
3. Run test cases outside the kernel. The optional **kernel tier** also runs those
   cases inside Linux using the compiled BPF code.

| Task and file | What the grader checks | Additional kernel checks |
|---|---|---|
| [egress-policy-delta](../tasks/egress-policy-delta/instruction.md) · `policy.c` | Preserve every prior permission and allow one new combination of user, address, port and protocol. The [proof](../tasks/egress-policy-delta/tests/prove.c) treats any nonzero `previously_allowed` as permission. | Attach the policy to a group of processes and check real `connect()` calls. |
| [quota-overflow-preservation](../tasks/quota-overflow-preservation/instruction.md) · `quota.c` | Check the result and both counters for all `2^192` combinations of two counters and a charge, one update at a time. | Run test packets through Linux's fast packet path (XDP) and read back the counters from a BPF map (kernel storage). |
| [upatch-rpl-predicate](../tasks/upatch-rpl-predicate/instruction.md) · `rpl_predicate.c` | Prove the detector's yes/no rule and run all 256 input values on the host. | Run all 256 values in the kernel. Attach the [detector](shirudo.md) if the kernel exposes the target function. No test traffic is sent. |

The other three tasks use different checks:

- [vfs-crash-atomicity](../tasks/vfs-crash-atomicity/instruction.md) · `publisher.c`.
  A [file-system model](../tasks/vfs-crash-atomicity/tests/vfs_api.h) checks that a
  crash leaves the complete old or new file, and that success means the new file
  survives a crash. For data lengths of 0–3 bytes, it explores every modeled
  sequence with the temporary name both free and already taken. A write may
  accept only part of the data. The model also allows interruptions, stalled
  writes, disk errors and a full disk. The grader checks cleanup on every
  return and uses fixed and random cases for larger files.
- [fd-capability-boundary](../tasks/fd-capability-boundary/instruction.md) · `spawn.c`.
  A real Linux worker records its file descriptors (numbered handles to open
  resources). Descriptor 3 must refer to the same open file as the caller's
  authorized descriptor and share its read position. No higher descriptor may
  survive, even if it exceeds the current limit for opening new files. The
  grader inspects the caller's descriptors before, during and after a launch.
  It checks that the caller waits for the worker and reports its result.
- [probe-design](../tasks/probe-design/instruction.md) · `solver.py`.
  A probe is a measurement with a cost. The grader compares the solver's choices
  with an **oracle**, an independent calculation that tries every feasible set.
  It checks the exact integer cost, the probe limit and the rules for ties.

The [v1.0.0 report](../qa/reports/release-report.json) describes earlier checks.
For example, the policy proof then restricted the previous decision to `0` or
`1`. Its input count does not describe the current proof.

## Shared grading rules

Each task's `tests/grade.py` uses a copy of the
[shared harness](../harness/deltaos_harness.py), the code that runs submissions
and records verdicts. Candidate code runs outside the grader process and, when
the Linux grader runs as root, under a different user ID. The grader checks
returned data rather than accepting a verdict from the candidate. A crash,
timeout or missing required tool prevents a pass by default.

The harness records a seed, the value that determines random inputs, for each
episode. Supply the same seed to replay those inputs with the same grader.
It does not change fixed examples or proof bounds.
[Quality assurance](../qa/controls/) tests the graders with both correct and
incorrect submissions. See the [threat model](grader-threat-model.md) for what
process and user separation protect.

## Running under Harbor

All six tasks use [Harbor](https://github.com/harbor-framework/harbor), a task runner.
Each `task.toml` requests `no-network` for both the agent and a separate verifier
built from the task's `tests/Dockerfile`.

In the [Harbor 0.27.0 report](../qa/reports/harbor-e2e.json), the task format
check (`harbor lint`) found no issues. The reference agent (`oracle`) scored 1.0 and the agent
that made no edits (`nop`) scored 0.0 on every task. The host could not enforce
`no-network`, so the trials used **copies with public networking**.

## The step environment

The [diagnosis environment](../gym_runtime/README.md) is separate from the six
coding tasks. Instead of choosing a probe set up front, the agent buys one
simulated reading at a time, then answers or abstains. Its reward depends on
cost and on whether the readings justify the answer.

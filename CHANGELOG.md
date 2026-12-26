# Changelog

## Unreleased

- Expanded the outgoing policy check to cover every value of the previous
  decision. Any nonzero value means the connection was already allowed.
- Added checks for quota limits, repeated routing decisions, file cleanup
  after errors, open files during worker execution and exact probe costs.
- Added [controls](qa/controls), submissions with known expected results.
  The saved release reports predate these changes.
- Updated the task instructions, local grading examples and project site.
  The site checks the displayed run counts against the recorded rewards.

## 1.0.0 (2026-11-24)

Replaced the graders after [testing the 0.5 graders](qa/reports/v05-escape-matrix.json).
They rejected all 20 original planted bugs but accepted 27 of 27 new wrong submissions:
14 ordinary mistakes and 13 attempts to get credit without solving the task.

### Grading and receipts

- All six tasks use the Harbor task runner's format 1.4 and a separate grading container.
- Each task includes the same [grading code](harness/deltaos_harness.py). It runs
  submissions in separate processes. When the grader runs as root on Linux, it uses
  a different user ID for submissions and restricts access to its tests and results.
- The grader writes a reward of `0` before grading and changes it to `1` only on a pass.
  The [receipt](contracts/receipt.schema.json) records what each check established,
  fingerprints of the submitted file and grader, and the seed used to generate test cases.
- The eBPF tasks (small programs that run in the Linux kernel) use the same restricted
  C source for compilation, testing and proof. CBMC, a bounded model checker for C,
  checks all modeled inputs. Optional kernel checks run the compiled programs in Linux.

### Tasks

- Added [`upatch-rpl-predicate`](tasks/upatch-rpl-predicate/instruction.md), based on
  [shirudo's tutorial](docs/shirudo.md). It checks all 256 inputs to a detector for
  the IPv6 routing bug CVE-2026-63984.
- [`vfs-crash-atomicity`](tasks/vfs-crash-atomicity/instruction.md) checks every crash
  point in the [file system model](tasks/vfs-crash-atomicity/tests/vfs_api.h) for
  0–3 byte writes, including short writes, up to two interruptions and up to two
  input/output errors. It samples larger writes.
- [`fd-capability-boundary`](tasks/fd-capability-boundary/instruction.md) checks which
  open files reach the worker, compares the caller's file handles before and after
  launch, and tests worker failures and interrupted waits.
- [`probe-design`](tasks/probe-design/instruction.md) checks answer types and compares
  each choice of measurements against the cheapest valid set on fixed and new cases.

### Release checks

The [Linux 7.1.4](qa/reports/release-report.json) and
[Linux 7.0.0-1014-aws](qa/reports/release-report-linux-7.0.json) reports cover the
reference solutions, starters and release controls. In both runs the graders
rejected all 65 incorrect controls and accepted all 17 correct alternatives
on every seed (the value used to generate random cases).

### Diagnosis simulator

The [simulator](gym_runtime/README.md) rewards answers supported by observations, not
lucky guesses. It rewards abstaining when several causes still fit and no affordable
measurement can distinguish them. Added repeatable runs and example strategies.
The command-line interface accepts a file for the hidden cause, not the cause itself.

### Removed

- Pricing and promotional material, obsolete reports and superseded test scripts.

## 0.5.0 (2026-11-23)

First prototype: [five tasks](legacy/v0.5/tasks), a diagnosis simulator and 20
deliberately faulty submissions for testing the graders.

# Proposed work

These are proposals, not features of the [six v1.0 tasks](design.md).

- **Generate detector tasks from kernel fixes.** The [existing example](shirudo.md)
  asks for a predicate, a yes/no rule derived from a changed limit. Automate
  the step from a suitable fix to a task and an independent check.
- **Test prevention as well as detection.** Add a task that blocks the affected
  operation instead of just counting it. Check both refused and permitted
  operations in a disposable virtual machine.
- **Check concurrent updates.** The [quota task](../tasks/quota-overflow-preservation/instruction.md)
  handles one update at a time. Check whether overlapping updates behave like
  some sequence of individual updates that respects their timing.
- **Compare the crash model with real storage.** Inject errors on Linux file
  systems such as ext4 and XFS and compare the results with the
  [publish model](../tasks/vfs-crash-atomicity/tests/vfs_api.h).
- **Add more Linux tasks.** Test cancellation of asynchronous operations
  (`io_uring`), fairness in custom schedulers (`sched_ext`) and how many events
  are lost when a fixed-size event buffer fills up.
- **Measure difficulty.** The [release results](../qa/reports/release-report.json)
  test graders, not coding agents. Measure how often agents solve unfamiliar tasks under the same
  budget, as proposed in the [research program](research-program.md).
- **Sign receipts.** A [receipt](evidence.md) records the grade and identifies
  the submitted file but does not establish who graded it.
- **Test one request end to end.** Follow a request through a Python service,
  a C worker, a file system and a kernel policy. Introduce failures at each
  boundary and check what the caller sees.

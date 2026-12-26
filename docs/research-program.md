# Research program

## Hypothesis

Can agents learn to diagnose a fault, change only the faulty behavior and
preserve everything else? We propose comparing two kinds of training with
the same limits on computing time, feedback and retries:

- ordinary code generation;
- tasks that pair a required change with checks for behavior that must stay
  the same. For example, allow one new destination for a specific user
  without dropping existing permissions or granting any other access.

The prediction is that the second group will solve more **held-out tasks**:
tasks built from templates excluded from training, not just familiar tasks
with new random inputs. The [v1.0.0 report](../qa/reports/release-report.json)
tests graders on supplied submissions. It contains no agent solve rates.

## Research tracks

| Question | Existing tasks |
|---|---|
| Which measurements distinguish possible causes at the lowest cost? | [Probe design](../tasks/probe-design/instruction.md) asks for one set of measurements. The [diagnosis environment](../gym_runtime/README.md) lets the agent choose the next measurement after seeing a result. Both use simulated readings. |
| Can a worker receive only the access it needs? | The [launcher](../tasks/fd-capability-boundary/instruction.md) must pass one authorized open file without leaking other handles or changing the caller's handles. |
| What survives a crash? | The [publish task](../tasks/vfs-crash-atomicity/instruction.md) models writes that accept only part of the data, interruptions and errors. A crash must leave the complete old or new file. |
| Can a policy change preserve earlier decisions and state? | The [connection](../tasks/egress-policy-delta/instruction.md) and [quota](../tasks/quota-overflow-preservation/instruction.md) tasks check decisions and updates. The [detector](shirudo.md) records matches rather than blocking calls. |

A further proposal is to compare implementations across Linux BPF programs
(small programs run by the kernel), loadable kernel modules and Windows.
Matching a few recorded events would not show that they agree on all inputs.

## Proposed experiment

Add one source of feedback at a time and measure its effect:

- Give the agent a compiler and public tests.
- Add measurements from the application and kernel. Track missed events and
   the cost of collecting them.
- Add an independent calculation of the expected result, examples of failures
   and a way to replay them.
- Add feedback from proofs and exhaustive checks where a model exists.

Report the solve rate (fraction of attempts that pass) by task and attempt
number. Count wrong submissions accepted and correct ones rejected. Measure
processor time, elapsed time and how much taking measurements changes the system's
behavior. State which claims have proofs and how often agents correctly
abstain when the measurements cannot settle the question.

Before comparing agents, check each grader with the reference, the unchanged
starter, independent mistakes and correct alternatives. Repeat trials with
different random inputs. Report the budget and number of attempts alongside
each solve rate.

## Claims to test

- **Are the observations sufficient?** If two states look identical to a
  grader but only one satisfies the contract, a grader that always gives the
  same answer for the same observations cannot classify both correctly.
- **Does a pass imply correctness?** Within a specified model, check whether
  every accepted state satisfies the contract. One accepted violation disproves
  the claim.
- **What stayed the same?** Check the new behavior on the intended inputs.
  For protected inputs, compare the old and new results. Say whether the
  comparison covers every modeled input or only a sample.

Stop or revise the experiment if training gives no improvement on held-out
tasks, graders keep accepting wrong answers, measurement costs outweigh the
benefit, or the contract cannot be checked independently.

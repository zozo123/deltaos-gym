# Evidence classes and receipts

A receipt is the record of one grading run. The [shared grading code](../harness/deltaos_harness.py)
starts with `0` in `reward.txt`. It writes `receipt.json` and an identical
`feedback.json`, then replaces `reward.txt` with the final reward. Look in
`/logs/verifier` unless `DELTAOS_LOGS` specifies another directory.
A normal exit does not imply a pass. Check the reward and the verdict.

## How to read a receipt

The [schema](../contracts/receipt.schema.json) defines the receipt format.
On a pass, `passed` is `true` and `reward` is `1`. A pass requires a recorded
submission, a `true` check and passing evidence. No check or evidence entry
may fail. A `NOT_RUN:` message in `checks` marks a skipped check, not a success.

Each `evidence` entry names a `claim`, its `class`, a `status` (`pass`, `fail` or
`not_run`) and a `scope`. Only `pass` supports the claim.

| Class | What passing evidence means | Limit |
|---|---|---|
| `COMPILED` | The file built for the named target. | The program need not have run. |
| `KERNEL_ACCEPTED` | The named Linux kernel loaded a BPF program (code that runs inside the kernel). | The kernel checks safety, not the task contract. Read the claim to see what attached. |
| `TESTED` | The results matched the contract on the cases run. | No claim about untested cases. |
| `MODEL_CHECKED` | The property held for every case in a bounded model, such as the allowed sequences of file-system errors. | The model is not a real disk or an unbounded run. |
| `PROVED_WITHIN_MODEL` | The property held for every input under the stated rules, by proof or complete enumeration. | A proof about C source is not a proof about compiled instructions. |

On a pass, `assurance` is the last class in this table with passing evidence.
No class implies another. For example, this is **one entry**, not a whole receipt,
from the [Linux 7.1.4 release report](../qa/reports/release-report.json)
(`tasks` → `egress-policy-delta` → `reference_evidence`):

```json
{
  "class": "KERNEL_ACCEPTED",
  "claim": "the kernel verifier loads the cgroup/connect4 program",
  "status": "pass",
  "scope": "Linux 7.1.4 x86_64"
}
```

Here `cgroup/connect4` checks outgoing Internet Protocol version 4 (IPv4)
connection requests from a group of processes. The same release run reports
`PROVED_WITHIN_MODEL` for the C function. Separate
`TESTED` entries cover 27,864 cases on the host, those cases in the kernel
and 192 real `connect()` calls. Loading alone establishes none of these.
The [current grader](../tasks/egress-policy-delta/tests/grade.py) covers more
inputs. These counts apply only to the recorded run.

On failure, `reward` is `0` and `assurance` is one of two **verdicts**, not
evidence classes:

- `REFUTED`: the grader rejected the submission. `counterexample` gives the
  reason, which may be a failing input, a build failure or an incomplete proof.
- `UNKNOWN`: the grader could not decide. Check `error` for a missing tool or
  other grading error.

## What was graded

- `task_id` and `episode_id` identify the task and run. The `seed` is the
  value used to generate random cases. To replay them with the same grader,
  set `DELTAOS_SEED` for the verifier,
  or pass `--seed` to [grade_local.py](../scripts/grade_local.py).
- `artifacts` lists file names, byte counts and SHA-256 hashes (fingerprints
  of the file contents). For a single file, `artifact_sha256` is its hash.
- `grader.harness` identifies the shared grading code version. `grader.model`
  names the task's model (the `MODEL` constant in its `tests/grade.py`).
  `grader.sha256` covers the task's `tests/` file names and contents, excluding
  `__pycache__`. `environment` records the kernel, machine, Python and tools.
- `isolation.mode` is `uid-separated` when a Linux grader running as root uses
  a separate user ID for candidate processes. `same-uid` is for trusted inputs
  only. See the [threat model](grader-threat-model.md).
- `degraded: true` means `DELTAOS_ALLOW_DEGRADED=1` let grading continue
  without a required tool. For example, if the C Bounded Model Checker (CBMC)
  is missing, the grader skips `proof_all_inputs`. Leaving optional kernel
  checks off does not make the run degraded.

## Optional kernel checks

The [three BPF tasks](design.md) have an optional set of kernel checks.
Run them only in a disposable virtual machine with the necessary privileges.
The verifier reads `DELTAOS_KERNEL_TIER`:

- `off` (default): do not load candidate BPF.
- `auto`: try a small BPF load first. If unavailable, record skipped checks.
- `required`: fail if the load capability is unavailable.

The local grading script clears inherited `DELTAOS_*` settings. Use `--kernel`
there to require this tier. A required tier does not guarantee every possible
attachment; see the [detector's fallback](shirudo.md).

## Checking a receipt

[validate_receipt.py](../scripts/validate_receipt.py) checks the format and
consistency of the verdict. A valid receipt can record a failure. Save the
output to a regular file: the validator rejects pipes and symbolic links.

From the repository root on Linux, use Bash and Python with `tomllib` for this
trusted example. The temporary `sh` link lets the local runner use Bash for
the task's test script without changing the system shell.

```sh
out=$(mktemp -d)
ln -s /bin/bash "$out/sh"
PATH="$out:$PATH" python3 scripts/grade_local.py probe-design oracle --print > "$out/receipt.json" &&
  python3 scripts/validate_receipt.py "$out/receipt.json"
```

[receipt_gate.py](../scripts/receipt_gate.py) also requires a pass without
degradation, matching file names, sizes and hashes, and passing evidence for
each `--require` class. By default the receipt must record a separate non-root
user ID for submissions and restricted access to the test and result directories.
Receipts are unsigned: neither script authenticates the producer.

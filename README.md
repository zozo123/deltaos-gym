# DeltaOS Gym

Six Linux coding tasks for [Harbor](https://github.com/harbor-framework/harbor), a tool
for evaluating programs that edit code (coding agents). Each task asks you to change
one C or Python file. Its **contract** says what to fix and what must stay the same.

[Project site](https://zozo123.github.io/deltaos-gym/) · [Changelog](CHANGELOG.md) ·
By [Yossi Eliaz](https://github.com/zozo123) · [Collected works](https://zozo123.github.io/)

## Run a task

Run these commands from the repository root on Linux with Docker. The graders compile
and run submitted code. **Use a disposable virtual machine for untrusted submissions.**

Build the [development image](qa/Dockerfile.dev) and grade the reference solution
(`oracle`) for the outgoing network policy. The local runner calls `sh` on scripts
that require Bash's `pipefail` option. The extra build step makes `sh` use Bash
inside this image without changing your system:

```sh
{ cat qa/Dockerfile.dev; printf '\nRUN ln -s /bin/bash /usr/local/bin/sh\n'; } |
  docker build -t deltaos-dev -f - qa
docker run --rm --network none -v "$PWD":/gym:ro -w /gym deltaos-dev \
  python3 scripts/grade_local.py egress-policy-delta oracle --print
```

Check the exit status first. A nonzero status means the runner couldn't confirm
a verdict. On a normal exit, read `reward`: the reference should get `1`.
Replace `oracle` with `starter` to grade the original bug (expected reward `0`), or with a file path
relative to the repository root to grade your own code. For example, copy
[the starter](tasks/egress-policy-delta/environment/policy.c) to `my_policy.c` in the
root, edit it and use `my_policy.c` in place of `oracle`.

With Harbor and Docker installed, you can also run the file replacement task's reference
solution in Harbor, which grades it in a separate container:

```sh
harbor run -p tasks/vfs-crash-atomicity -a oracle
```

## Tasks

Each link opens the instructions. In each task directory, `environment/` contains the
starter, `solution/` the reference and `tests/` the grader.

| Task | Required change | How the grader checks it |
|---|---|---|
| [`egress-policy-delta`](tasks/egress-policy-delta/instruction.md) | Allow one new combination of user, address, port and protocol. Preserve all prior permissions. | Check every input, including every nonzero value of the prior decision. |
| [`quota-overflow-preservation`](tasks/quota-overflow-preservation/instruction.md) | Reject charges over budget or too large for the total. Leave both counters unchanged on rejection. | Check the return value and both counters. |
| [`upatch-rpl-predicate`](tasks/upatch-rpl-predicate/instruction.md) | Flag exactly the inputs that make a routing header too long for its length field. | Check all 256 possible input values. |
| [`vfs-crash-atomicity`](tasks/vfs-crash-atomicity/instruction.md) | Replace a file so a crash leaves the complete old or new contents. | Simulate crashes between file operations, including partial writes and errors. |
| [`fd-capability-boundary`](tasks/fd-capability-boundary/instruction.md) | Give a worker only the authorized extra open file and report whether it succeeded. | Launch real processes and inspect their open file handles (file descriptors). |
| [`probe-design`](tasks/probe-design/instruction.md) | Choose the cheapest measurements (probes) that distinguish possible causes within the budget and probe limit. | Compare each answer with a search of all feasible sets, including tie-breaks. |

The first three tasks use **eBPF** (also called BPF) to run small programs in the
Linux kernel, the core of the operating system. The graders expand C macros and
includes once for BPF. They use that same source for compilation, tests outside the
kernel and proofs. The **C Bounded Model Checker** (CBMC) checks whether any input
can violate the contract within the model's limits. The optional **kernel tier**
also runs the compiled BPF code inside Linux. It's off by default.

The routing task follows a [shirudo](https://shirudo.dev) tutorial. The projects are
[independent](docs/shirudo.md). The separate [diagnosis simulator](gym_runtime/README.md)
lets an agent buy measurements one at a time. A correct guess earns nothing if the
observations still fit another cause.

## Read a grading result

The [shared grader](harness/deltaos_harness.py) writes `reward.txt` and a **receipt**,
`receipt.json`, that records the checks and their results. [`grade_local.py`](scripts/grade_local.py)
uses temporary directories; `--print` shows the full receipt and local runner
details. The `seed` determines any random test cases. Pass its value back with
`--seed` to replay them with the same grader.

- `reward: 1` means the submission passed the required checks. Look for `NOT_RUN`
  in `checks` to see which optional checks were skipped.
- `reward: 0` means the grader rejected the submission (`REFUTED`, see `counterexample`)
  or couldn't reach a verdict (`UNKNOWN`, see `error`).

`assurance` summarizes the result. Read `evidence` for the scope of each claim.
These examples come from the reference solutions in the
[v1.0.0 report on Linux 7.1.4](qa/reports/release-report.json). They describe
that release, **not the expanded checks in this checkout**.

| Evidence class | What the check established |
|---|---|
| `COMPILED` | The outgoing policy built as a BPF program. |
| `PROVED_WITHIN_MODEL` | The policy matched the contract on all `2^113` inputs in the release model. It limited the previous decision to `0` or `1` and loops to 16 iterations. The proof covered C source, not the compiler's output. |
| `KERNEL_ACCEPTED` | The Linux verifier loaded the policy. Loading alone doesn't establish that the policy makes the right decisions. |
| `TESTED` | The policy matched the contract on 27,864 cases on the host and the same cases in the kernel, plus 192 real `connect()` calls with the policy attached. |
| `MODEL_CHECKED` | For file replacement, the release grader checked 382 sequences of operation results and 3,056 crash points for data lengths of 0–3 bytes. It sampled larger writes. It simulated a file system, not a real disk. |

Receipts are unsigned. [`validate_receipt.py`](scripts/validate_receipt.py) checks the
[receipt format](contracts/receipt.schema.json). [`receipt_gate.py`](scripts/receipt_gate.py)
also checks that a passing receipt matches the files you give it, not who wrote the receipt.
See [evidence classes](docs/evidence.md) and [grader limits](docs/grader-threat-model.md).

## Recorded v1.0.0 results

These runs tested the **graders**, not a coding agent. A [control](qa/controls) is a
submission with a known expected result. Both reports used the same six tasks.
The counts below exclude controls added since the release.

- Expected to pass: 6 references and 17 correct alternatives.
- Expected to fail: 6 starters and 65 negative controls (43 mistakes and 22 attempts to
  fool the grader).

Both runs used Linux on x86-64 with the kernel tier required. The grader ran as root
and submitted code ran under a different user ID (`uid-separated`). Without root,
the grader reports `same-uid`; use that mode only for trusted code.

| Linux kernel (report) | Seeds per submission | Correct runs accepted | Wrong runs rejected | Valid receipts |
|---|---:|---:|---:|---:|
| [7.1.4](qa/reports/release-report.json) | 5 | 115/115 | 355/355 | 470/470 |
| [7.0.0-1014-aws](qa/reports/release-report-linux-7.0.json) | 3 | 69/69 | 213/213 | 282/282 |

The [Harbor 0.27.0 report](qa/reports/harbor-e2e.json) records no task format
issues from `harbor lint`.
On all six tasks, `oracle` scored `1.0` and `nop` (the agent that changes nothing)
scored `0.0`. The host couldn't enforce `no-network`, so the trials used **copies with
public networking**. The committed tasks request `no-network` for both agent and grader.

### Why the graders changed

The [v0.5 results](qa/reports/v05-escape-matrix.json) show that the old graders rejected
all 20 original planted bugs but accepted all 27 new wrong submissions tested before
the rewrite. They also accepted 6 of 11 later wrong submissions and rejected 1 of 14
correct alternatives.

For example, the old grader tested a host build that behaved differently from the BPF
build. In a [separate kernel demonstration](qa/reports/kernel-demo-egress.json), Linux
loaded all 13 programs in that sample. One policy that passed v0.5 allowed all 192
connection attempts instead of 2. The [current demo](qa/kernel_demo.py) uses the
current controls and connection cases, not just the sample in that report.

## Run the grader checks

Using the image built above, check one task's reference, starter and controls, then run
the full release checks with the kernel tier off:

```sh
docker run --rm --network none -v "$PWD":/gym:ro -w /gym deltaos-dev \
  python3 scripts/run_controls.py egress-policy-delta
docker run --rm --network none -v "$PWD":/gym:ro -w /gym deltaos-dev \
  python3 scripts/release_qa.py --out /tmp/release.json
```

[`release_qa.py`](scripts/release_qa.py) runs package checks and unit tests, then
grades the references, starters and controls in this checkout. It validates each
receipt and prints a summary.
The command above discards the report with the container. Without `--out`, the script
targets the committed `qa/reports/release-report.json`.

**Only in a disposable virtual machine:** the privileged run loads BPF into the host
kernel. This saves the new report outside the checkout:

```sh
out=$(mktemp -d)
docker run --rm --privileged -v "$PWD":/gym:ro -v "$out":/out -w /gym deltaos-dev \
  python3 scripts/release_qa.py --kernel --seeds 5 --out /out/release.json
echo "$out/release.json"
```

Use `--seeds 3` to match the run count in the [release workflow](.github/workflows/qa.yml).
The workflow targets `qa/reports/ci-report.json`; it doesn't select a particular kernel.

<details>
<summary>Run the legacy and Harbor comparisons on this checkout</summary>

Use a disposable Linux virtual machine with Docker, the image above, Bash and
Python with the `tomllib` module. This runs the [original five graders](legacy/v0.5/tasks)
against the current controls, so totals can differ from the saved comparison:

```sh
out=$(mktemp -d)
sh scripts/legacy_escape_matrix.sh > "$out/v05.tsv" &&
  python3 scripts/escape_matrix_report.py "$out/v05.tsv"
```

To use the recorded Harbor version, install Harbor 0.27.0. The
[trial script](scripts/harbor_e2e.sh) needs a new or empty directory outside
`tasks/`. It keeps the tasks' network restrictions unless you specify
`--public-network` to match the recorded trials on copies of the tasks.

```sh
out=$(mktemp -d)
scripts/harbor_e2e.sh "$out/trials" --public-network
python3 scripts/harbor_summary.py "$out/trials"
```

Both summary scripts print JSON. The [Harbor summary](scripts/harbor_summary.py)
reads the configured network modes from the task copies. It does not check what
the host enforced.

</details>

[Design](docs/design.md) · [Research](docs/research-program.md) · [Roadmap](docs/roadmap.md) ·
Related projects: [ForgeFS](https://github.com/zozo123/forgefs) and
[sandboxed-shell](https://github.com/zozo123/sandboxed-shell)

[MIT license](LICENSE). BPF sources loaded into the kernel carry `GPL-2.0 OR MIT`.

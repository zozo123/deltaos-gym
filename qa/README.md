# How the graders are tested

Quality assurance (QA) tests each grader with submissions whose expected
rewards are known. Each of the six [tasks](../tasks/) has a reference solution
(`oracle`), an unchanged starter and a matching directory in [controls](controls/).
The file name prefix tells you what to expect from a control.

| Submission | Expected reward |
|---|---:|
| Reference or `p*` (a correct alternative) | 1 |
| Starter or `m*` (a plausible mistake) | 0 |
| `x*` (an attempt to get credit without meeting the contract) | 0 |

## Run the checks

Run from the repository root. The static checks do not execute candidates:

```sh
python3 scripts/check_package.py
python3 scripts/vendor_harness.py --check
```

The commands below **compile and run submissions**. Use Docker in a disposable
Linux virtual machine. Run the graders as root inside the container so they can
use a different user ID for candidate processes. See the
[threat model](../docs/grader-threat-model.md).

```sh
docker build -t deltaos-dev -f qa/Dockerfile.dev qa
docker run --rm -v "$PWD":/gym:ro -w /gym deltaos-dev \
  python3 scripts/run_controls.py vfs-crash-atomicity --seeds 20

out=$(mktemp -d)
docker run --rm -v "$PWD":/gym:ro -v "$out":/out -w /gym deltaos-dev \
  python3 scripts/release_qa.py --seeds 5 --out /out/local.json
```

[run_controls.py](../scripts/run_controls.py) checks rewards for one task.
[release_qa.py](../scripts/release_qa.py) runs the static checks and three
unit test suites, then grades every submission on fresh seeds. It checks the
reward file and [validates each receipt](../docs/evidence.md).
It exits nonzero if any check fails. The example saves the report to
`$out/local.json`; without `--out` the script writes `qa/reports/release-report.json`.

The examples leave the optional kernel checks off. To require them for
release QA, add `--privileged` to the second `docker run` and `--kernel` to
`release_qa.py`. This loads submitted programs into the host kernel on the
three [BPF tasks](../docs/design.md). Use only a machine you can discard.

## Reading the saved reports

Both v1.0 release runs required kernel checks. Each tested six references,
six starters, 65 negative controls (`m*` and `x*`) and 17 positive controls
(`p*`). The table counts **runs**, not distinct submissions.

| Report | Seeds per submission | Correct accepted | Wrong rejected | Valid receipts |
|---|---:|---:|---:|---:|
| [Linux 7.1.4](reports/release-report.json) | 5 | 115/115 | 355/355 | 470/470 |
| [Linux 7.0.0-1014-aws](reports/release-report-linux-7.0.json) | 3 | 69/69 | 213/213 | 282/282 |

The totals include references and starters. For example, the 115 correct
runs include 30 reference runs and 85 alternative runs. These are grader checks,
not solve rates for coding models. The [automated workflow](../.github/workflows/qa.yml)
uses three seeds and writes a new `ci-report.json`.

- [Harbor trials](reports/harbor-e2e.json): Harbor 0.27.0 reported no lint
  findings. On all six tasks, the reference agent scored 1.0 and the agent
  that made no edits scored 0.0. The host could not enforce `no-network`, so
  the trials used task copies with public networking. The [trial script](../scripts/harbor_e2e.sh)
  makes this optional; the [summary script](../scripts/harbor_summary.py)
  always prints the same network note.
- [v0.5 comparison](reports/v05-escape-matrix.json): the original five graders
  rejected all 20 bugs shipped with v0.5 but accepted all 27 additional wrong
  submissions written before the rewrite. See [legacy reproduction](../legacy/README.md)
  for the later controls and commands.
- [Egress demo](reports/kernel-demo-egress.json): this historical snapshot
  covers the reference, starter, `m01`–`m07` and `x01`–`x04`, not today's full
  set. Linux loaded all 13, even though some made wrong connection decisions.
  [kernel_demo.py](kernel_demo.py) no longer reproduces it as written: it
  passes only the object path to [kernel_check.c](../tasks/egress-policy-delta/tests/kernel_check.c),
  which also requires paths for cases and answers.

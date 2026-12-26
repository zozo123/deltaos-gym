# Reproducing the v0.5 comparison

[v0.5/tasks](v0.5/tasks/) contains the five task packages from the
[v0.5 prototype](../CHANGELOG.md). Use them only for the historical comparison.
Some of these graders load submitted code into the grader process itself.
Use the [v1.0 tasks](../tasks/) for new evaluations.

The [comparison](../qa/reports/v05-escape-matrix.json) grades each old task's
reference and starter, plus the [controls](../qa/controls/) for those five
tasks. A control is a submission with a known expected result. The sixth task,
`upatch-rpl-predicate`, was added in v1.0 and is not included.

| Group | v0.5 result |
|---|---|
| Bugs shipped with v0.5 | Rejected 20 of 20 |
| Other wrong submissions written before the rewrite | Accepted 27 of 27: 14 ordinary mistakes and 13 attempts to manipulate grading |
| Wrong submissions added later | Accepted 6 of 11 |
| Correct alternatives added later | Accepted 13 of 14; rejected the [`posix_spawn` launcher](../qa/controls/fd-capability-boundary/p03-posix-spawn.c) |

## Run the comparison

Use a disposable Linux virtual machine with Docker and Python 3. From the
repository root, write new results to a temporary directory, not over the
saved report:

```sh
docker build -t deltaos-dev -f qa/Dockerfile.dev qa
out=$(mktemp -d)
sh scripts/legacy_escape_matrix.sh > "$out/v05.tsv" &&
  python3 scripts/escape_matrix_report.py "$out/v05.tsv" > "$out/v05.json"
```

[legacy_escape_matrix.sh](../scripts/legacy_escape_matrix.sh) starts a fresh
container for each submission. Each tab-separated row gives the task,
submission, exit status and reward. The reward comes from `reward.txt` read
0.6 seconds after `test.sh` returns, not from its exit status.
[escape_matrix_report.py](../scripts/escape_matrix_report.py) groups the rows
and prints the JSON report. Check that the rows are complete before comparing
totals.

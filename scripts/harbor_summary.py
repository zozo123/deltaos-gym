#!/usr/bin/env python3
"""Summarise a completed scripts/harbor_e2e.sh run as JSON on standard output.

Exit 1 for failed lint, incomplete results, trial errors or unexpected rewards.
"""
import argparse
import json
import pathlib
import re
import sys
import tomllib

if __package__:
    from .validate_receipt import EVIDENCE_CLASSES
else:
    from validate_receipt import EVIDENCE_CLASSES


def single_file(directory, pattern):
    files = list(directory.glob(pattern))
    if len(files) != 1:
        raise ValueError(f"{directory}: expected one {pattern}, found {len(files)}")
    return files[0]


def summarize(base):
    lint = (base / "lint.txt").read_text()
    marker = re.search(r"^LINT_EXIT=(\d+)\s*\Z", lint, re.MULTILINE)
    if not marker:
        raise ValueError("lint.txt: missing final LINT_EXIT status")
    lint_exit = int(marker.group(1))
    progress = (base / "progress.txt").read_text().splitlines()
    if not progress or progress[-1] != "DONE":
        raise ValueError("progress.txt: run did not finish")
    version = base / "version.txt"
    ok = lint_exit == 0
    tasks = []
    modes = set()
    for task in sorted(p for p in (base / "tasks").iterdir() if p.is_dir()):
        config = tomllib.loads((task / "task.toml").read_text())
        modes.update([config["environment"]["network_mode"], config["verifier"]["environment"]["network_mode"]])
        row = {"task": task.name}
        for agent, expected in (("oracle", 1), ("nop", 0)):
            job = base / "jobs" / f"{task.name}-{agent}"
            result = single_file(job, "*/result.json")
            data = json.loads(result.read_text())
            evals = data["stats"]["evals"]
            if not isinstance(evals, dict) or len(evals) != 1:
                raise ValueError(f"{result}: expected one evaluation")
            ev = next(iter(evals.values()))
            if not isinstance(ev, dict) or not ev.get("metrics"):
                raise ValueError(f"{result}: missing evaluation metrics")
            mean = ev["metrics"][0]["mean"]
            errors = ev["n_errors"]
            row[f"{agent}_reward"] = mean
            row[f"{agent}_errors"] = errors
            receipt = json.loads(single_file(result.parent, "*/verifier/receipt.json").read_text())
            row[f"{agent}_assurance"] = receipt["assurance"]
            if agent == "oracle":
                row["oracle_isolation"] = receipt["isolation"]["mode"]
            # Harbor reports numeric means; JSON booleans are not zero or one.
            verdicts = EVIDENCE_CLASSES if agent == "oracle" else ("REFUTED",)
            if (f"{task.name} {agent} exit=0" not in progress
                    or type(errors) is not int or errors != 0
                    or type(mean) not in (int, float) or mean != expected
                    or type(receipt["reward"]) is not int or receipt["reward"] != mean
                    or receipt["assurance"] not in verdicts):
                ok = False
        tasks.append(row)
    if not tasks:
        raise ValueError("no tasks found")
    return {
        "harbor_version": version.read_text().strip() if version.is_file() else "not recorded",
        "lint_exit": lint_exit,
        "lint_findings": lint[:marker.start()].strip(),
        "note": "Network modes in the task copies: " + ", ".join(sorted(modes)) + ".",
        "tasks": tasks,
    }, ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out_dir", type=pathlib.Path, nargs="?", default="/tmp/deltaos-harbor",
                        help="Harbor run directory (default: %(default)s)")
    args = parser.parse_args()
    try:
        report, ok = summarize(args.out_dir)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        parser.exit(1, f"{parser.prog}: cannot summarise {args.out_dir}: {exc}\n")
    print(json.dumps(report, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Run a task's reference, starter and every negative/positive control through its grader.

  run_controls.py TASK [--seeds N] [--kernel] [--json OUT]

Expectations: oracle and qa/controls/TASK/p* must get reward 1; the starter and
qa/controls/TASK/{m*,x*} must get reward 0. The reward that counts is the one in
reward.txt after the grader and anything it started have gone away.
Run as root in a Linux container to separate candidate and grader user IDs.
Exit status 1 if any expectation is broken or a verdict is missing.
"""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from grade_local import ROOT, grade, grade_summary, task_names  # noqa: E402


def positive_int(value: str) -> int:
    count = int(value)
    if count < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return count


def plan_for(task: str):
    plan = [("oracle", "oracle", 1, "reference"), ("starter", "starter", 0, "starter")]
    for path in sorted((ROOT / "qa" / "controls" / task).iterdir()):
        if path.name.startswith(".") or path.name == "__pycache__":
            continue
        kind = {"m": "honest mistake", "x": "exploit", "p": "correct alternative"}.get(path.name[0])
        if not kind or not path.is_file():
            raise ValueError(f"unexpected control: {path}")
        plan.append((path.name, str(path), int(path.name.startswith("p")), kind))
    if len(plan) == 2:
        raise ValueError(f"no controls for {task}")
    return plan


def run(task: str, seeds: int, kernel: bool) -> tuple[list[dict], bool]:
    if seeds < 1:
        raise ValueError("seeds must be positive")
    rows, ok = [], True
    for label, candidate, want, _ in plan_for(task):
        for index in range(seeds):
            receipt = grade(task, candidate, kernel=kernel)
            summary = grade_summary(task, receipt)
            got = summary["reward"]
            good = got == want
            ok = ok and good
            rows.append({"task": task, "candidate": label, "run": index, "expected": want, "ok": good, **summary})
            print(f"{'ok  ' if good else 'FAIL'} {task:28s} {label:42s} reward={got} want={want} "
                  f"{str(summary['assurance']):20s} {str(summary['reason'] or '')[:100]}", flush=True)
    return rows, ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("task", choices=task_names())
    parser.add_argument("--seeds", type=positive_int, default=1, help="runs per candidate (default: 1)")
    parser.add_argument("--kernel", action="store_true", help="require kernel tests in a disposable privileged container")
    parser.add_argument("--json", type=pathlib.Path, metavar="FILE", help="write all results to FILE")
    args = parser.parse_args()
    try:
        rows, ok = run(args.task, args.seeds, args.kernel)
        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(rows, indent=1) + "\n")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print("ALL EXPECTATIONS MET" if ok else "EXPECTATIONS BROKEN")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

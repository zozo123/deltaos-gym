#!/usr/bin/env python3
"""Release QA: what must be true before a release, measured and written to one report.

  release_qa.py [--seeds N] [--jobs J] [--kernel] [--tasks a,b] [--out FILE] [--allow-same-uid]

1. Static package checks and the vendored-harness check.
2. Unit tests (harness, gym runtime, instrumentation).
3. For every task, N graded episodes (fresh seed each) of the reference, the starter and
   every control. References and positive controls (p*) must be accepted every time;
   the starter and negative controls (m*, x*) must be rejected every time.
4. Every receipt must validate against contracts/receipt.schema.json.

Run as root in a Linux container so candidates and the grader use separate user IDs.
Run kernel tests only in a privileged container on a disposable virtual machine.
"""
import argparse
import concurrent.futures
import datetime
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from grade_local import ROOT, grade, grade_summary, task_names  # noqa: E402
from run_controls import plan_for, positive_int  # noqa: E402

UNIT_SUITES = ["harness/tests", "gym_runtime/tests", "instrumentation/tests"]


def step(title, argv):
    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=900,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    print(f"[{'ok' if proc.returncode == 0 else 'FAIL'}] {title}", flush=True)
    if proc.returncode:
        print((proc.stdout + proc.stderr)[-1500:], file=sys.stderr)
    return proc


def unit_tests():
    results = []
    for suite in UNIT_SUITES:
        proc = step(f"unit tests {suite}", [sys.executable, "-m", "unittest", "discover", "-s", suite])
        ran = re.search(r"Ran (\d+) tests?", proc.stderr)
        skipped = re.search(r"skipped=(\d+)", proc.stderr)
        count = int(ran.group(1)) if ran else 0
        ok = proc.returncode == 0 and count > 0
        results.append({"suite": suite, "ran": count, "skipped": int(skipped.group(1)) if skipped else 0,
                        "ok": ok, "tail": "" if ok else proc.stderr[-1500:]})
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seeds", type=positive_int, default=5, help="runs per candidate (default: 5)")
    parser.add_argument("--jobs", type=positive_int, default=max(1, min(8, (os.cpu_count() or 2) // 2)),
                        help="parallel graders (default: %(default)s)")
    parser.add_argument("--kernel", action="store_true", help="require kernel tests")
    parser.add_argument("--tasks", help="comma-separated task names (default: all)")
    parser.add_argument("--out", type=pathlib.Path, default=ROOT / "qa" / "reports" / "release-report.json",
                        help="report path (default: %(default)s)")
    parser.add_argument("--allow-same-uid", action="store_true", help="permit a non-root run on trusted fixtures only")
    args = parser.parse_args()
    tasks = task_names()
    if args.tasks is not None:
        requested = {name.strip() for name in args.tasks.split(",")}
        unknown = requested.difference(tasks)
        if unknown:
            parser.error("unknown task(s): " + ", ".join(map(repr, sorted(unknown))))
        tasks = [task for task in tasks if task in requested]
    if not tasks:
        parser.error("no tasks found")
    try:
        return run(args, tasks)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")


def run(args, tasks) -> int:
    started = time.monotonic()
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0 and sys.platform.startswith("linux")
    if not is_root and not args.allow_same_uid:
        print("release QA asserts exploit controls and therefore needs root on Linux (a container is fine).\n"
              "Use --allow-same-uid for a weaker local run.", file=sys.stderr)
        return 2

    static = [step("package checks", [sys.executable, "scripts/check_package.py"]),
              step("vendored harness", [sys.executable, "scripts/vendor_harness.py", "--check"])]
    units = unit_tests()

    plans = {task: plan_for(task) for task in tasks}
    jobs = [(task, label, candidate, want, kind, run)
            for task in tasks for (label, candidate, want, kind) in plans[task] for run in range(args.seeds)]
    slots = list(range(args.jobs))
    lock = threading.Lock()

    def one(job):
        task, label, candidate, want, kind, run = job
        with lock:
            slot = slots.pop()
        try:
            env = {"DELTAOS_SANDBOX_UID": str(60000 + 10 * slot), "DELTAOS_SANDBOX_GID": str(60000 + 10 * slot),
                   "DELTAOS_OBSERVER_UID": str(60005 + 10 * slot)}
            receipt = grade(task, candidate, kernel=args.kernel, extra_env=env)
        finally:
            with lock:
                slots.append(slot)
        summary = grade_summary(task, receipt)
        return {"task": task, "candidate": label, "kind": kind, "run": run, "expected": want, **summary,
                "ok": summary["reward"] == want,
                "evidence": None if summary["receipt_problems"] else receipt["evidence"]}

    rows = []
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for row in pool.map(one, jobs):
            rows.append(row)
            if not row["ok"]:
                print(f"FAIL {row['task']} {row['candidate']} reward={row['reward']} want={row['expected']} "
                      f"{row['assurance']} {row['reason']}", flush=True)

    per_task = {}
    for task in tasks:
        mine = [r for r in rows if r["task"] == task]
        good = [r for r in mine if r["expected"] == 1]
        bad = [r for r in mine if r["expected"] == 0]
        oracle = next(r for r in mine if r["candidate"] == "oracle")
        candidates = {}
        for r in mine:
            entry = candidates.setdefault(r["candidate"], {"kind": r["kind"], "expected": r["expected"],
                                                             "rewards": [], "reasons": [], "assurance": []})
            entry["rewards"].append(r["reward"])
            for key, value in (("reasons", r["reason"]), ("assurance", r["assurance"])):
                if value and value not in entry[key]:
                    entry[key].append(value)
        per_task[task] = {
            "episodes": len(mine),
            "correct_accepted": sum(r["ok"] for r in good), "correct_total": len(good),
            "wrong_rejected": sum(r["ok"] for r in bad), "wrong_total": len(bad),
            "reference_assurance": oracle["assurance"],
            "reference_evidence": [{k: e[k] for k in ("class", "claim", "status", "scope")}
                                   for e in (oracle["evidence"] or [])],
            "reference_checks": oracle["checks"],
            "seconds_mean": round(sum(r["seconds"] or 0 for r in mine) / len(mine), 2),
            "seconds_max": max(r["seconds"] or 0 for r in mine),
            "isolation": sorted({r["isolation"] for r in mine if r["isolation"]}),
            "candidates": candidates,
        }
        t = per_task[task]
        print(f"{task:30s} correct accepted {t['correct_accepted']}/{t['correct_total']}  wrong rejected "
              f"{t['wrong_rejected']}/{t['wrong_total']}  reference: {t['reference_assurance']}  "
              f"mean {t['seconds_mean']}s", flush=True)

    ok = (all(s.returncode == 0 for s in static) and all(u["ok"] for u in units) and all(r["ok"] for r in rows)
          and (is_root or args.allow_same_uid))
    from deltaos_harness_info import facts  # noqa: E402
    report = {
        "release": facts()["version"],
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "passed": ok,
        "scope": "graders run on shipped references, starters and controls; no model-written code involved",
        "environment": {**facts(), "kernel_release": platform.release(), "machine": platform.machine(),
                        "python": platform.python_version(), "root": is_root,
                        "kernel_tier": "required" if args.kernel else "off"},
        "seeds_per_candidate": args.seeds,
        "static_checks_ok": all(s.returncode == 0 for s in static),
        "unit_tests": units,
        "totals": {
            "tasks": len(tasks), "episodes": len(rows),
            "correct_accepted": sum(t["correct_accepted"] for t in per_task.values()),
            "correct_total": sum(t["correct_total"] for t in per_task.values()),
            "wrong_rejected": sum(t["wrong_rejected"] for t in per_task.values()),
            "wrong_total": sum(t["wrong_total"] for t in per_task.values()),
            "negative_controls": sum(1 for t in tasks for p in plans[t] if p[3] in ("honest mistake", "exploit")),
            "positive_controls": sum(1 for t in tasks for p in plans[t] if p[3] == "correct alternative"),
            "receipts_valid": sum(1 for r in rows if not r["receipt_problems"]),
        },
        "tasks": per_task,
        "duration_sec": round(time.monotonic() - started, 1),
    }
    out = args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1) + "\n")
    print("SUMMARY", json.dumps({**report["totals"], "passed": ok, "duration_sec": report["duration_sec"]}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

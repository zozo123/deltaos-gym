#!/usr/bin/env python3
"""Grade one candidate the way a verifier container would, in throwaway directories.

  grade_local.py TASK oracle
  grade_local.py TASK starter
  grade_local.py TASK path/to/candidate            (copied over the task's artifact)

Run as root inside a container to use separate user IDs for grading and candidate
code. As a normal user, run only trusted candidates. A valid verdict (including a
rejection) exits 0. A grader or output error exits 1.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from validate_receipt import load_receipt, open_regular, validate  # noqa: E402


def task_names() -> list[str]:
    return sorted(p.name for p in (ROOT / "tasks").iterdir() if p.is_dir() and not p.is_symlink())


def task_artifacts(task: str) -> list[str]:
    if task not in task_names():
        raise ValueError(f"unknown task: {task}")
    config = tomllib.loads((ROOT / "tasks" / task / "task.toml").read_text())
    paths = [pathlib.PurePosixPath(a) for a in config.get("artifacts", [])]
    if not paths or any(p.parent != pathlib.PurePosixPath("/workspace") or p.name == ".." for p in paths):
        raise ValueError(f"{task}: expected artifact files directly under /workspace")
    return [p.name for p in paths]


def grade(task: str, candidate: str, *, seed: str | None = None, kernel: bool = False,
          degraded: bool = False, timeout: float = 900.0, extra_env: dict | None = None) -> dict:
    """Returns the receipt, plus "_reward_file" (what Harbor would read) and "_seconds"."""
    task_dir = ROOT / "tasks" / task
    artifacts = task_artifacts(task)
    if candidate not in ("oracle", "starter"):
        if len(artifacts) != 1:
            raise ValueError("a candidate file needs a single-artifact task")
        if not pathlib.Path(candidate).is_file():
            raise ValueError(f"not a candidate file: {candidate}")
    with tempfile.TemporaryDirectory(prefix="deltaos-grade-") as tmp:
        tmp = pathlib.Path(tmp)
        os.chmod(tmp, 0o755)
        workspace, tests, logs = tmp / "workspace", tmp / "tests", tmp / "logs"
        workspace.mkdir()
        logs.mkdir()
        shutil.copytree(task_dir / "tests", tests)
        for item in sorted((task_dir / "environment").iterdir()):
            if item.is_file() and item.name not in ("Dockerfile", "docker-compose.yaml"):
                shutil.copy(item, workspace / item.name)
        if candidate == "oracle":
            for name in artifacts:
                shutil.copy(task_dir / "solution" / name, workspace / name)
        elif candidate != "starter":
            shutil.copy(candidate, workspace / artifacts[0])
        env = {k: v for k, v in os.environ.items() if not k.startswith("DELTAOS_")}
        env.update(DELTAOS_WORKSPACE=str(workspace), DELTAOS_TESTS=str(tests), DELTAOS_LOGS=str(logs))
        if seed:
            env["DELTAOS_SEED"] = seed
        if kernel:
            env["DELTAOS_KERNEL_TIER"] = "required"
        if degraded:
            env["DELTAOS_ALLOW_DEGRADED"] = "1"
        env.update(extra_env or {})
        started = time.monotonic()
        try:
            # Use the packaged entry point's Bash shebang, not the host's /bin/sh.
            proc = subprocess.run([str(tests / "test.sh")], env=env, cwd=workspace,
                                  capture_output=True, text=True, errors="replace", timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"assurance": "UNKNOWN", "error": str(exc), "_reward_file": "MISSING",
                    "_exit": None, "_seconds": round(time.monotonic() - started, 2)}
        seconds = time.monotonic() - started
        time.sleep(0.3)        # anything a candidate left running has had its chance
        reward_file = logs / "reward.txt"
        try:
            with open_regular(logs / "receipt.json") as stream:
                receipt = load_receipt(stream)
            if not isinstance(receipt, dict):
                raise ValueError("expected a JSON object")
        except (OSError, ValueError, RecursionError) as exc:
            receipt = {"assurance": "UNKNOWN", "error": f"invalid receipt: {exc} {proc.stderr[-500:]}"}
        receipt["_reward_file"] = reward_file.read_text(errors="replace").strip() if reward_file.is_file() else "MISSING"
        receipt["_seconds"] = round(seconds, 2)
        receipt["_exit"] = proc.returncode
        return receipt


def grade_summary(task: str, receipt: dict) -> dict:
    """Only a successful grader and matching, valid outputs establish a verdict."""
    clean = {k: v for k, v in receipt.items() if not k.startswith("_")}
    problems = validate(clean) if "schema" in clean else ["missing receipt or schema"]
    if not problems and receipt["task_id"] != f"deltaos/{task}":
        problems.append("receipt is for a different task")
    if receipt.get("_exit") != 0:
        problems.append(f"grader exit: {receipt.get('_exit')}")
    raw = receipt.get("_reward_file")
    if raw not in ("0", "1") or raw != str(receipt.get("reward")):
        problems.append(f"invalid or inconsistent reward.txt: {raw!r}")
    if receipt.get("assurance") == "UNKNOWN" or receipt.get("error") is not None:
        problems.insert(0, str(receipt.get("error") or "no verdict"))
    return {
        "reward": None if problems else int(raw), "receipt_problems": problems,
        "assurance": receipt.get("assurance"), "seconds": receipt.get("_seconds"), "seed": receipt.get("seed"),
        "reason": "; ".join(problems) if problems else (receipt["counterexample"] or {}).get("reason"),
        "isolation": None if problems else receipt["isolation"]["mode"],
        "checks": None if problems else receipt["checks"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("task", choices=task_names())
    parser.add_argument("candidate", help="oracle, starter or a candidate file")
    parser.add_argument("--seed", help="replay an episode using its receipt's seed")
    parser.add_argument("--kernel", action="store_true", help="require kernel tests in a disposable privileged container")
    parser.add_argument("--degraded", action="store_true", help="allow missing tools for local checks only")
    parser.add_argument("--print", action="store_true", dest="show", help="print the full receipt")
    args = parser.parse_args()
    try:
        receipt = grade(args.task, args.candidate, seed=args.seed, kernel=args.kernel, degraded=args.degraded)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    summary = grade_summary(args.task, receipt)
    if args.show:
        print(json.dumps(receipt, indent=2))
    else:
        brief = {k: receipt.get(k) for k in ("task_id", "reward", "assurance", "checks", "seed",
                                             "counterexample", "error", "_reward_file", "_seconds", "_exit")}
        brief["isolation"] = summary["isolation"]
        print(json.dumps(brief, indent=2))
    if summary["receipt_problems"]:
        print(summary["reason"], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

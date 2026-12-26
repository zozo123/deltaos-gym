"""Unit tests for repository verification, site, and gating scripts."""
from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import build_site
import check_package
import harbor_summary
import validate_receipt


def make_receipt(artifact_path: pathlib.Path) -> dict:
    raw = artifact_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    artifacts = [{"path": artifact_path.name, "sha256": sha, "bytes": len(raw)}]
    return {
        "schema": "deltaos.receipt/1",
        "task_id": "deltaos/probe-design",
        "episode_id": "ep-test-1",
        "reward": 1,
        "passed": True,
        "assurance": "TESTED",
        "evidence": [
            {
                "class": "TESTED",
                "claim": "exact oracle matched",
                "status": "pass",
                "scope": "runner",
            }
        ],
        "checks": {"oracle": True},
        "artifact_sha256": validate_receipt.artifact_digest(artifacts),
        "artifacts": artifacts,
        "seed": "0123456789abcdef",
        "grader": {"name": "deltaos-probe-grader", "harness": "1.0", "model": "exact-oracle", "sha256": "c" * 64},
        "isolation": {
            "mode": "uid-separated",
            "uid": 1000, "candidate_uid": 1000,
            "verifier_uid": 0,
            "trusted_dirs_locked": True,
        },
        "environment": {
            "kernel_release": "6.12.0",
            "machine": "x86_64",
            "python": "3.12.3",
            "gcc": None,
            "clang": None,
            "cbmc": None,
        },
        "degraded": False,
        "counterexample": None,
        "error": None,
        "kernel_profile": None,
        "runtime_ms": 5,
        "trace_uri": None,
        "cases_executed": 1,
    }


class CheckPackageTests(unittest.TestCase):
    def test_committed_tasks_all_pass(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "check_package.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("6 tasks checked.", proc.stdout)

    def test_detects_missing_required_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            task_dir = pathlib.Path(td) / "broken"
            task_dir.mkdir()
            digest = hashlib.sha256((ROOT / "harness" / "deltaos_harness.py").read_bytes()).hexdigest()
            probs = check_package.check_task(task_dir, digest)
            self.assertTrue(any("instruction.md" in p for p in probs), probs)


class ReceiptGateTests(unittest.TestCase):
    def test_accepts_matching_artifact_and_rejects_modified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            art = base / "solver.py"
            art.write_text("print(1)\n", encoding="utf-8")
            rec_path = base / "receipt.json"
            rec_path.write_text(json.dumps(make_receipt(art)), encoding="utf-8")

            ok_proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "receipt_gate.py"), str(rec_path), "--require", "TESTED", str(art)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)

            art.write_text("print(2)\n", encoding="utf-8")
            bad_proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "receipt_gate.py"), str(rec_path), "--require", "TESTED", str(art)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_proc.returncode, 0)


class ValidateReceiptCliTests(unittest.TestCase):
    def test_cli_accepts_valid_and_rejects_invalid_and_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            art = base / "solver.py"
            art.write_text("x = 1\n", encoding="utf-8")
            rec = make_receipt(art)
            rec_path = base / "receipt.json"
            rec_path.write_text(json.dumps(rec), encoding="utf-8")

            p_ok = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "validate_receipt.py"), str(rec_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)

            p_stdin = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "validate_receipt.py"), "/dev/stdin"],
                input=json.dumps(rec),
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_stdin.returncode, 0, p_stdin.stdout + p_stdin.stderr)

            rec["evidence"][0]["claim"] = "   "
            bad_path = base / "bad.json"
            bad_path.write_text(json.dumps(rec), encoding="utf-8")
            p_bad = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "validate_receipt.py"), str(bad_path)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad.returncode, 0)


class BuildSiteTests(unittest.TestCase):
    def test_check_mode_passes_on_committed_site(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "build_site.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_chips_shows_only_passing_classes(self) -> None:
        evidence = [
            {"class": "PROVED_WITHIN_MODEL", "status": "pass"},
            {"class": "TESTED", "status": "fail"},
            {"class": "KERNEL_EXECUTED", "status": "pass"},
        ]
        rendered = build_site.chips(evidence)
        self.assertIn("PROVED WITHIN MODEL", rendered)
        self.assertIn("KERNEL EXECUTED", rendered)
        self.assertNotIn("TESTED", rendered)


class HarborSummaryTests(unittest.TestCase):
    def test_missing_files_raise_clean_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(OSError):
                harbor_summary.summarize(pathlib.Path(td))

    def test_summarizes_valid_trial_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            (base / "lint.txt").write_text("LINT_EXIT=0\n", encoding="utf-8")
            (base / "progress.txt").write_text(
                "probe-design oracle exit=0\nprobe-design nop exit=0\nDONE\n",
                encoding="utf-8",
            )
            task_meta = base / "tasks" / "probe-design"
            task_meta.mkdir(parents=True)
            (task_meta / "task.toml").write_text(
                (ROOT / "tasks" / "probe-design" / "task.toml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            for agent, reward, assurance in (("oracle", 1, "TESTED"), ("nop", 0, "REFUTED")):
                tdir = base / "jobs" / f"probe-design-{agent}" / "trial-1"
                vdir = tdir / "trial-inner" / "verifier"
                vdir.mkdir(parents=True)
                (tdir / "result.json").write_text(
                    json.dumps(
                        {
                            "stats": {
                                "evals": {
                                    "default": {
                                        "metrics": [{"mean": reward}],
                                        "n_errors": 0,
                                    }
                                }
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                (vdir / "receipt.json").write_text(
                    json.dumps(
                        {
                            "reward": reward,
                            "assurance": assurance,
                            "isolation": {"mode": "uid-separated"},
                        }
                    ),
                    encoding="utf-8",
                )
            report, ok = harbor_summary.summarize(base)
            self.assertTrue(ok, report)
            self.assertEqual(report["lint_exit"], 0)
            self.assertEqual(len(report["tasks"]), 1)
            self.assertEqual(report["tasks"][0]["oracle_reward"], 1)
            self.assertEqual(report["tasks"][0]["nop_reward"], 0)


if __name__ == "__main__":
    unittest.main()

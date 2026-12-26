"""Contract and committed-report checks using the Python standard library only."""
from __future__ import annotations

import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

import validate_receipt
from gym_runtime import scenarios as gym_scenarios

RECEIPT_SCHEMA = json.loads((ROOT / "contracts" / "receipt.schema.json").read_text(encoding="utf-8"))
OPENENV_CONTRACT = json.loads((ROOT / "contracts" / "openenv-interface.json").read_text(encoding="utf-8"))


def valid_receipt(
    *,
    reward: int = 1,
    assurance: str = "PROVED_WITHIN_MODEL",
    status: str = "pass",
) -> dict:
    artifacts = [{"path": "policy.c", "sha256": "a" * 64, "bytes": 42}]
    digest = validate_receipt.artifact_digest(artifacts)
    return {
        "schema": "deltaos.receipt/1",
        "task_id": "deltaos/egress-policy-delta",
        "episode_id": "ep-0001",
        "reward": reward,
        "passed": reward == 1,
        "assurance": assurance,
        "evidence": [
            {
                "class": assurance if assurance in validate_receipt.EVIDENCE_CLASSES else "TESTED",
                "claim": "checked over full input domain",
                "status": status,
                "scope": "cbmc model",
            }
        ],
        "checks": {"cbmc": status == "pass"},
        "artifact_sha256": digest,
        "artifacts": artifacts,
        "seed": "0123456789abcdef",
        "grader": {"name": "deltaos-egress-grader", "harness": "1.0", "model": "cbmc", "sha256": "c" * 64},
        "isolation": {
            "mode": "same-uid",
            "candidate_uid": None,
            "verifier_uid": 1000,
            "trusted_dirs_locked": False,
        },
        "environment": {
            "kernel_release": "6.12.0",
            "machine": "x86_64",
            "python": "3.12.3",
            "gcc": "gcc 14.2.0",
            "clang": None,
            "cbmc": None,
        },
        "degraded": False,
        "counterexample": None if reward == 1 else {"reason": "failed_check"},
        "error": None,
        "kernel_profile": None,
        "runtime_ms": 12,
        "trace_uri": None,
        "cases_executed": 10,
    }


class ReceiptContractTests(unittest.TestCase):
    def test_valid_accept_and_refute_receipts(self) -> None:
        self.assertEqual(validate_receipt.validate(valid_receipt()), [])
        self.assertEqual(
            validate_receipt.validate(valid_receipt(reward=0, assurance="REFUTED", status="fail")),
            [],
        )

    def test_rejects_mismatched_artifact_digest(self) -> None:
        r = valid_receipt()
        r["artifact_sha256"] = "b" * 64
        errs = validate_receipt.validate(r)
        self.assertTrue(any("artifact_sha256" in e for e in errs), errs)

    def test_rejects_non_string_tool_version(self) -> None:
        r = valid_receipt()
        r["environment"]["gcc"] = False
        errs = validate_receipt.validate(r)
        self.assertTrue(errs)

    def test_rejects_reward_without_passing_evidence(self) -> None:
        r = valid_receipt(reward=1, assurance="PROVED_WITHIN_MODEL", status="fail")
        errs = validate_receipt.validate(r)
        self.assertTrue(errs)

    def test_committed_release_reports_have_valid_evidence_and_counts(self) -> None:
        reports = sorted((ROOT / "qa" / "reports").glob("release-report*.json"))
        self.assertGreaterEqual(len(reports), 2)
        ev_schema = RECEIPT_SCHEMA["properties"]["evidence"]["items"]
        for path in reports:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertTrue(data["passed"], path.name)
            self.assertEqual(data["totals"]["wrong_rejected"], data["totals"]["wrong_total"], path.name)
            for task_name, task in data["tasks"].items():
                self.assertEqual(task["wrong_rejected"], task["wrong_total"], f"{path.name}:{task_name}")
                for ev in task["reference_evidence"]:
                    self.assertEqual(
                        validate_receipt.problems(ev, ev_schema, f"{path.name}:{task_name}"),
                        [],
                    )


class OpenEnvContractTests(unittest.TestCase):
    def test_openenv_interface_has_required_sections(self) -> None:
        for key in ("transport", "start", "rules", "requests", "responses", "observation"):
            self.assertIn(key, OPENENV_CONTRACT)

    def test_committed_scenarios_validate_cleanly(self) -> None:
        scenarios = sorted((ROOT / "scenarios").glob("*.json"))
        self.assertGreaterEqual(len(scenarios), 2)
        for path in scenarios:
            raw = gym_scenarios.parse_json(path.read_text(encoding="utf-8"))
            sc = gym_scenarios.validate(raw)
            self.assertTrue(sc["hypotheses"])
            self.assertTrue(sc["probes"])


if __name__ == "__main__":
    unittest.main()

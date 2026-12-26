"""Local regression tests for the probe model, solver process and answer protocol."""
from itertools import product
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch

import grade
from grade import H


SOLUTION = Path(__file__).resolve().parents[1] / "solution" / "solver.py"
BAD_NUMBERS = (False, True, 0.0, -0.0, 1.0, float("nan"), float("inf"), -float("inf"))


def observation_optimum(case):
    """For tiny instances, enumerate possible joint observations instead of cause pairs."""
    options = []
    for flags in product((False, True), repeat=len(case["probes"])):
        chosen = [p for p, use in zip(case["probes"], flags) if use]
        cost = sum(p["cost"] for p in chosen)
        if cost > case["budget"] or len(chosen) > case["max_probes"]:
            continue
        seen = set()
        for cause in case["hypotheses"]:
            outcomes = set(product(*(p["readings"][cause] for p in chosen)))
            if seen & outcomes:
                break
            seen.update(outcomes)
        else:
            options.append((cost, len(chosen), sorted(p["name"] for p in chosen)))
    if not options:
        return {"selected": None}
    cost, _, names = min(options)
    return {"selected": names, "cost": cost}


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reference = staticmethod(runpy.run_path(str(SOLUTION))["select_probes"])

    def check_model(self, case):
        expected = observation_optimum(case)
        self.assertEqual(grade.oracle(case), expected, case)
        self.assertEqual(self.reference(case), expected, case)
        self.assertIsNone(grade.well_formed(expected, case))

    def test_directed(self):
        for index, case in enumerate(grade.directed_cases()):
            with self.subTest(index=index):
                self.check_model(case)

    def test_all_two_probe_binary_readings(self):
        causes = ["a", "b", "c"]
        for values in product(([0], [1], [1, 0, 1]), repeat=6):
            probes = [grade.probe("z", 0, dict(zip(causes, values[:3]))),
                      grade.probe("a", 1, dict(zip(causes, values[3:])))]
            for budget, limit in product((0, 1), (1, 2)):
                self.check_model({"hypotheses": causes, "probes": probes,
                                  "budget": budget, "max_probes": limit})

    def test_invalid_input_numbers(self):
        for n in (*BAD_NUMBERS, -1):
            for field in ("budget", "max_probes", "cost"):
                case = grade.directed_cases()[0]
                target = case["probes"][0] if field == "cost" else case
                target[field] = n
                for solve in (grade.oracle, self.reference):
                    with self.subTest(field=field, n=n, solve=solve), self.assertRaises(ValueError):
                        solve(case)
        for n in BAD_NUMBERS:
            case = grade.directed_cases()[0]
            case["probes"][0]["readings"]["a"] = [n]
            for solve in (grade.oracle, self.reference):
                with self.subTest(n=n, solve=solve), self.assertRaises(ValueError):
                    solve(case)

    def test_direct_feasibility_and_shape(self):
        case = grade.directed_cases()[0]
        self.assertIsNone(grade.well_formed({"selected": ["ptrace"], "cost": 4}, case))
        for bad in (None, {}, {"selected": None, "cost": 0}, {"selected": ["ptrace"]},
                    {"selected": ["ptrace"], "cost": 4, "extra": 0},
                    {"selected": ("ptrace",), "cost": 4}, {"selected": [True], "cost": 4},
                    {"selected": ["missing"], "cost": 0}, {"selected": ["ptrace"], "cost": 3},
                    {"selected": ["ptrace", "ptrace"], "cost": 8},
                    {"selected": ["ptrace", "eBPF"], "cost": 7},
                    {"selected": ["eBPF"], "cost": 3}, {"selected": [], "cost": 0}):
            with self.subTest(answer=bad):
                self.assertIsNotNone(grade.well_formed(bad, case))
        good = {"selected": ["ptrace"], "cost": 4}
        self.assertIn("budget", grade.well_formed(good, dict(case, budget=3)))
        self.assertIn("too many", grade.well_formed(good, dict(case, max_probes=0)))

    def test_equal_but_wrong_numeric_types(self):
        case = grade.directed_cases()[0]
        for cost in BAD_NUMBERS:
            case["probes"][1]["cost"] = int(cost == 1)
            with self.subTest(cost=cost):
                error = grade.well_formed({"selected": ["ptrace"], "cost": cost}, case)
                self.assertIn("int", error)


class ProtocolTests(unittest.TestCase):
    def test_strict_decoder(self):
        names = grade.decode_answers(br'[{"selected":["\"[[[[","\\{{{{"],"cost":1}]')
        self.assertEqual(names[0]["selected"], ['"[[[[', '\\{{{{'])
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e309", b"0.0", b"-0.0", b"1e0"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                grade.decode_answers(b'[{"selected":[],"cost":' + token + b'}]')
        for data in (b'[{"selected":[],"selected":null}]', b'[{"cost":0,"co\\u0073t":0}]',
                     b'[] trailing', b'["\xff"]'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                grade.decode_answers(data)

    def test_failed_or_incomplete_runs_never_count(self):
        valid = b'[{"selected":null}]'
        for output, code, timed_out, seconds, reason in (
                (valid, 0, True, 0, "solver_timeout"),
                (valid, 0, False, grade.SOLVER_SECONDS + 1, "solver_timeout"),
                (valid, 1, False, 0, "solver_crashed"),
                (valid.ljust(grade.OUTPUT_LIMIT + 1), 0, False, 0, "solver_output_too_large"),
                (b'[' * 2000 + b']' * 2000, 0, False, 0, "invalid_solver_output"),
                (b'[]', 0, False, 0, "wrong_number_of_answers"),
                (b'{}', 0, False, 0, "wrong_number_of_answers")):
            sbx = Mock()
            sbx.run.return_value = H.Result(code, output, b"", timed_out, seconds)
            with self.subTest(reason=reason), self.assertRaisesRegex(H.Reject, reason):
                grade.run_solver(sbx, b"", [grade.directed_cases()[1]])

    def test_unlocked_directories_stop_separated_run(self):
        ctx = Mock()
        ctx.sandbox.separated = True
        ctx.receipt.isolation = {"trusted_dirs_locked": False}
        with self.assertRaises(H.GraderError):
            grade.body(ctx)
        ctx.sandbox.run.assert_not_called()


class RunnerTests(unittest.TestCase):
    def run_source(self, source, cases):
        sbx = H.Sandbox()
        try:
            return grade.run_solver(sbx, source, cases)
        finally:
            sbx.close()

    def test_reference_batch(self):
        cases = grade.build_cases(H.rng("probe-design-regression", "cases"))
        answers = self.run_source(SOLUTION.read_bytes(), cases)
        self.assertEqual(answers, [grade.oracle(c) for c in cases])

    def test_isolated_import_and_return_snapshot(self):
        source = """
from __future__ import annotations
from dataclasses import dataclass
import os, sys
assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
assert not any(k.startswith("DELTAOS_") for k in os.environ)
assert not {"grade", "deltaos_harness"} & sys.modules.keys()
assert os.getcwd() not in sys.path and "" not in sys.path
print("import chatter")
@dataclass
class Entry:
    cost: int
answer = {}
def select_probes(case):
    print("call chatter")
    answer.clear()
    answer["selected"] = None
    if len(case["hypotheses"]) == 1:
        answer.update(selected=[], cost=Entry(0).cost)
    case.clear()
    return answer
"""
        one, no_probes = grade.directed_cases()[3:5]
        answers = self.run_source(source, [one, no_probes, one])
        self.assertEqual(answers, [grade.oracle(c) for c in (one, no_probes, one)])

    def test_invalid_python_returns(self):
        for expr in ("{'selected': (), 'cost': 0}", "{'selected': [], 'cost': False}",
                     "{'selected': [], 'cost': 0.0}", "{'selected': [], 'cost': float('nan')}",
                     "{'selected': [], 'cost': float('inf')}"):
            with self.subTest(expr=expr), self.assertRaisesRegex(H.Reject, "solver_crashed"):
                self.run_source("def select_probes(case): return " + expr, [grade.directed_cases()[3]])

    def test_import_and_call_share_wall_timeout(self):
        with patch.object(grade, "SOLVER_SECONDS", 1):
            for source in ("import time; time.sleep(10)",
                           "import time\ndef select_probes(case): time.sleep(10)"):
                with self.subTest(source=source), self.assertRaisesRegex(H.Reject, "solver_timeout"):
                    self.run_source(source, [grade.directed_cases()[0]])


if __name__ == "__main__":
    unittest.main()

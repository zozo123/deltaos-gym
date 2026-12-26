"""Tests for the trusted harness, receipt contract and command-line gates."""
import contextlib
import copy
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness"))
sys.path.insert(0, str(ROOT / "scripts"))
import deltaos_harness as H  # noqa: E402
import vendor_harness as vendor  # noqa: E402
from validate_receipt import EVIDENCE_CLASSES, validate  # noqa: E402


def passing_body(ctx):
    ctx.receipt.artifact("a.c", b"int x;")
    ctx.receipt.check("semantics", True)
    ctx.receipt.add_evidence("TESTED", "it works", "pass", "3 cases")


class HarnessCase(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ))
        self.tmp = tempfile.TemporaryDirectory(prefix="deltaos-harness-test-")
        base = pathlib.Path(self.tmp.name)
        os.chmod(base, 0o755)
        self.saved = (H.WORKSPACE, H.LOGS, H.TESTS)
        H.WORKSPACE, H.LOGS, H.TESTS = base / "workspace", base / "logs", base / "tests"
        for path in (H.WORKSPACE, H.LOGS, H.TESTS):
            path.mkdir()
        (H.TESTS / "grade.py").write_text("# stand-in grader\n")

    def tearDown(self):
        H.WORKSPACE, H.LOGS, H.TESTS = self.saved
        self.tmp.cleanup()

    def grade(self, body):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(H.run_grader("deltaos/unit-test", "test/1", body), 0)
        receipt = json.loads((H.LOGS / "receipt.json").read_text())
        reward = (H.LOGS / "reward.txt").read_text().strip()
        self.assertEqual(reward, str(receipt["reward"]))
        self.assertEqual(json.loads(output.getvalue())["reward"], receipt["reward"])
        self.assertEqual(json.loads((H.LOGS / "feedback.json").read_text()), receipt)
        self.assertEqual(validate(receipt), [])
        return receipt

    def cli(self, name, *args, status):
        proc = subprocess.run([sys.executable, "-B", ROOT / "scripts" / name, *args],
                              text=True, capture_output=True, timeout=10)
        output = proc.stdout + proc.stderr
        self.assertNotIn("Traceback", output)
        self.assertEqual(proc.returncode, status, output)
        return output


class Verdicts(HarnessCase):
    def test_pass_needs_a_true_check_and_evidence(self):
        receipt = self.grade(passing_body)
        self.assertEqual((receipt["reward"], receipt["assurance"]), (1, "TESTED"))
        self.assertEqual(receipt["artifact_sha256"], hashlib.sha256(b"int x;").hexdigest())

    def test_missing_or_only_skipped_evidence_is_not_a_pass(self):
        def body(ctx):
            ctx.receipt.artifact("a.c", b"")
            ctx.receipt.check("a", True)
            if skipped:
                ctx.receipt.add_evidence("TESTED", "optional tier", "not_run")

        for skipped in (False, True):
            with self.subTest(skipped=skipped):
                receipt = self.grade(body)
                self.assertEqual((receipt["reward"], receipt["assurance"]), (0, "UNKNOWN"))
                self.assertIn("evidence", receipt["error"])

    def test_pass_needs_an_artifact_but_early_rejection_does_not(self):
        def body(ctx):
            ctx.receipt.check("a", True)
            ctx.receipt.add_evidence("TESTED", "some cases", "pass")

        receipt = self.grade(body)
        self.assertEqual(receipt["reward"], 0)
        self.assertIn("artifact", receipt["error"])
        rejected = self.grade(lambda ctx: H.read_artifact("missing.c"))
        self.assertEqual(rejected["counterexample"]["reason"], "artifact_unreadable")
        self.assertEqual(rejected["artifact_sha256"], hashlib.sha256(b"").hexdigest())

    def test_failed_claim_refutes_otherwise_passing_run(self):
        def body(ctx):
            passing_body(ctx)
            ctx.receipt.add_evidence("COMPILED", "builds for target", "fail")

        receipt = self.grade(body)
        self.assertEqual((receipt["reward"], receipt["assurance"]), (0, "REFUTED"))
        self.assertEqual(receipt["counterexample"]["claims"], ["builds for target"])

    def test_later_success_does_not_overwrite_failure(self):
        def body(ctx):
            ctx.receipt.check("semantics", False)
            passing_body(ctx)

        receipt = self.grade(body)
        self.assertEqual(receipt["reward"], 0)
        self.assertIs(receipt["checks"]["semantics"], False)

    def test_recorded_errors_or_counterexamples_block_a_pass(self):
        for key, value in (("error", "missing tool"), ("counterexample", {"reason": "wrong"})):
            with self.subTest(key=key):
                def body(ctx):
                    passing_body(ctx)
                    setattr(ctx.receipt, key, value)
                receipt = self.grade(body)
                self.assertEqual(receipt["reward"], 0)
                self.assertEqual(receipt[key], value)

    def test_receipt_methods_reject_invalid_inputs(self):
        r = H.Receipt("deltaos/unit-test", "test/1", "seed")
        for value in (0, 1, None, [], {}, "yes", "NOT_RUNNING", "NOT_RUN: ", "NOT_RUN\n"):
            with self.subTest(value=value), self.assertRaisesRegex(H.GraderError, "check"):
                r.check("a", value)
        with self.assertRaises(H.GraderError):
            r.check("  ", True)
        for args in (("BAD", "x", "pass"), ("TESTED", "x", "ok"), ("TESTED", " ", "pass"),
                     ("TESTED", "x", "pass", None)):
            with self.subTest(args=args), self.assertRaisesRegex(H.GraderError, "evidence"):
                r.add_evidence(*args)
        r.artifact("a.c", b"")
        with self.assertRaisesRegex(H.GraderError, "duplicate"):
            r.artifact("a.c", b"different")

    def test_invalid_extensions_fail_closed(self):
        for key, value in (("reward", 1), ("artifact_sha256", "0" * 64), ("metric", float("nan"))):
            with self.subTest(key=key):
                def body(ctx):
                    passing_body(ctx)
                    ctx.receipt.extra[key] = value
                receipt = self.grade(body)
                self.assertEqual((receipt["reward"], receipt["assurance"]), (0, "UNKNOWN"))
                self.assertIn("receipt", receipt["error"])

    def test_setup_errors_produce_zero_and_skip_the_body(self):
        body = mock.Mock()
        with mock.patch.object(H, "Sandbox", side_effect=OSError("cannot create sandbox")):
            receipt = self.grade(body)
        self.assertIn("cannot create sandbox", receipt["error"])
        self.assertEqual(receipt["reward"], 0)
        with mock.patch.object(H, "Sandbox") as sandbox, mock.patch.object(H, "lock_down", return_value=False):
            sandbox.return_value.separated = True
            sandbox.return_value.describe.return_value = {"mode": "uid-separated", "uid": 1001}
            receipt = self.grade(body)
            sandbox.return_value.close.assert_called_once()
        self.assertIn("lock", receipt["error"])
        self.assertEqual(receipt["reward"], 0)
        body.assert_not_called()

    def test_root_cannot_be_the_separate_user(self):
        with mock.patch.object(H, "LINUX", True), mock.patch.object(os, "geteuid", return_value=0), \
                mock.patch.dict(os.environ, DELTAOS_SANDBOX_UID="0"):
            with self.assertRaisesRegex(H.GraderError, "non-root"):
                H.Sandbox()

    def test_strongest_passing_class_is_the_summary(self):
        def body(ctx):
            ctx.receipt.artifact("a.c", b"int x;")
            ctx.receipt.check("a", True)
            ctx.receipt.add_evidence("PROVED_WITHIN_MODEL", "all inputs", "pass", "cbmc")
            ctx.receipt.add_evidence("TESTED", "cases", "pass", "5")
            ctx.receipt.add_evidence("KERNEL_ACCEPTED", "loads", "not_run", "")
        self.assertEqual(self.grade(body)["assurance"], "PROVED_WITHIN_MODEL")

    def test_no_checks_is_not_a_pass(self):
        receipt = self.grade(lambda ctx: ctx.receipt.artifact("a.c", b""))
        self.assertEqual(receipt["reward"], 0)

    def test_only_not_run_checks_is_not_a_pass(self):
        def body(ctx):
            ctx.receipt.artifact("a.c", b"")
            ctx.receipt.check("kernel", "NOT_RUN: off")
        self.assertEqual(self.grade(body)["reward"], 0)

    def test_one_false_check_fails(self):
        def body(ctx):
            ctx.receipt.artifact("a.c", b"")
            ctx.receipt.check("a", True)
            ctx.receipt.check("b", False)
        receipt = self.grade(body)
        self.assertEqual((receipt["reward"], receipt["assurance"]), (0, "REFUTED"))
        self.assertEqual(receipt["counterexample"]["failed"], ["b"])

    def test_reject_becomes_refuted_with_counterexample(self):
        def body(ctx):
            ctx.receipt.artifact("a.c", b"")
            ctx.receipt.check("a", True)
            raise H.Reject("wrong_decision", case=[1, 2], expected=0, actual=1)
        receipt = self.grade(body)
        self.assertEqual((receipt["reward"], receipt["assurance"]), (0, "REFUTED"))
        self.assertEqual(receipt["counterexample"]["case"], [1, 2])

    def test_crash_in_grader_is_unknown_and_zero(self):
        def body(ctx):
            ctx.receipt.artifact("a.c", b"")
            ctx.receipt.check("a", True)
            raise RuntimeError("grader bug")
        receipt = self.grade(body)
        self.assertEqual((receipt["reward"], receipt["assurance"]), (0, "UNKNOWN"))
        self.assertIn("grader bug", receipt["error"])

    def test_reward_is_zero_while_the_grader_runs(self):
        self.grade(passing_body)
        seen = []

        def body(ctx):
            seen.append((H.LOGS / "reward.txt").read_text())
            seen.append((H.LOGS / "receipt.json").exists())
            seen.append((H.LOGS / "feedback.json").exists())
            ctx.receipt.artifact("a.c", b"")
            ctx.receipt.check("a", True)
            ctx.receipt.add_evidence("TESTED", "x", "pass", "y")
        self.grade(body)
        self.assertEqual(seen, ["0\n", False, False])

    def test_failed_publication_never_pays(self):
        write = H._write_atomic

        def fail_feedback(path, text):
            if path.name == "feedback.json":
                raise OSError("no space")
            write(path, text)

        with mock.patch.object(H, "_write_atomic", fail_feedback), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(H.run_grader("deltaos/unit-test", "test/1", passing_body), 1)
        self.assertIn("no space", err.getvalue())
        self.assertEqual((H.LOGS / "reward.txt").read_text(), "0\n")
        self.assertFalse((H.LOGS / "receipt.json").exists())

    def test_missing_required_tool_fails_closed(self):
        def body(ctx):
            ctx.receipt.artifact("a.c", b"")
            ctx.receipt.check("a", True)
            ctx.require_tool("definitely-not-a-real-tool-xyz", "proof")
        os.environ.pop("DELTAOS_ALLOW_DEGRADED", None)
        receipt = self.grade(body)
        self.assertEqual((receipt["reward"], receipt["assurance"]), (0, "UNKNOWN"))

    def test_seed_is_replayable(self):
        os.environ["DELTAOS_SEED"] = "feedface"
        try:
            self.assertEqual(H.episode_seed(), "feedface")
            first = [H.rng("feedface", "cases").random() for _ in range(3)]
            again = [H.rng("feedface", "cases").random() for _ in range(3)]
            other = [H.rng("feedface", "faults").random() for _ in range(3)]
        finally:
            del os.environ["DELTAOS_SEED"]
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)
        self.assertNotEqual(H.episode_seed(), H.episode_seed())


class Artifacts(HarnessCase):
    def test_reads_a_regular_file(self):
        (H.WORKSPACE / "a.c").write_bytes(b"int x;")
        self.assertEqual(H.read_artifact("a.c"), b"int x;")

    def test_refuses_missing_symlink_directory_and_oversize(self):
        (H.TESTS / "secret").write_text("hidden")
        os.symlink(H.TESTS / "secret", H.WORKSPACE / "link.c")
        (H.WORKSPACE / "dir.c").mkdir()
        (H.WORKSPACE / "big.c").write_bytes(b"x" * 300_000)
        for name in ("absent.c", "link.c", "dir.c", "big.c"):
            with self.assertRaises(H.Reject, msg=name):
                H.read_artifact(name)

    def test_artifact_names_cannot_escape_or_confuse_the_manifest(self):
        os.symlink(H.TESTS, H.WORKSPACE / "linked")
        r = H.Receipt("deltaos/unit-test", "test/1", "seed")
        for name in ("", " ", ".", "..", "../tests/grade.py", "linked/grade.py", str(H.TESTS / "grade.py"),
                     "x\\y", "x\n", "a\0b", "\ud800"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(H.Reject, "invalid_artifact_name"):
                    H.read_artifact(name)
                with self.assertRaisesRegex(H.GraderError, "artifact name"):
                    r.artifact(name, b"")

    def test_exact_limit_is_inclusive(self):
        (H.WORKSPACE / "a.c").write_bytes(b"abc")
        self.assertEqual(H.read_artifact("a.c", max_bytes=3), b"abc")
        with self.assertRaisesRegex(H.Reject, "artifact_too_large"):
            H.read_artifact("a.c", max_bytes=2)

    def test_grader_digest_covers_names_and_bytes_but_not_python_cache(self):
        before = H.grader_digest()
        cache = H.TESTS / "__pycache__"
        cache.mkdir()
        (cache / "grade.pyc").write_bytes(b"cache")
        self.assertEqual(H.grader_digest(), before)
        path = H.TESTS / "grade.py"
        path.write_text("# changed\n")
        changed = H.grader_digest()
        self.assertNotEqual(changed, before)
        path.rename(H.TESTS / "other.py")
        self.assertNotEqual(H.grader_digest(), changed)
        path.symlink_to(H.TESTS / "other.py")
        with self.assertRaisesRegex(H.GraderError, "symlink"):
            H.grader_digest()


class Validation(HarnessCase):
    def setUp(self):
        super().setUp()
        self.doc = self.grade(passing_body)

    def invalid(self, expected, **fields):
        errors = validate({**self.doc, **fields})
        self.assertIn(expected, "\n".join(errors), fields)

    def test_strict_schema_types_and_patterns(self):
        self.assertEqual(tuple(EVIDENCE_CLASSES), H.EVIDENCE_CLASSES)
        for bad in (None, [], "receipt", {}, {"task_id": []}):
            self.assertTrue(validate(bad))
        for field, value in (("reward", True), ("passed", 1), ("degraded", 0), ("runtime_ms", False),
                             ("task_id", "deltaos/test\n"), ("episode_id", " "), ("seed", ""),
                             ("artifact_sha256", "0" * 64 + "\n"), ("artifact_sha256", "A" * 64)):
            with self.subTest(field=field, value=value):
                self.invalid("receipt." + field, **{field: value})
        self.invalid("receipt.grader.sha256", grader={**self.doc["grader"], "sha256": "a" * 64 + "\n"})
        self.invalid("receipt.isolation.uid", isolation={"mode": "same-uid", "uid": False})
        self.invalid("receipt.isolation.trusted_dirs_locked", isolation={"mode": "same-uid", "trusted_dirs_locked": 1})
        self.invalid("receipt.evidence[0].claim", evidence=[{**self.doc["evidence"][0], "claim": " "}])
        self.invalid("receipt.artifacts[0].bytes", artifacts=[{**self.doc["artifacts"][0], "bytes": True}])

    def test_check_values_are_not_truthy_flags(self):
        for value in (0, 1, None, [], {}, "true", "pass", "NOT_RUNNING", "NOT_RUN:", "NOT_RUN: off\n"):
            with self.subTest(value=value):
                self.invalid("receipt.checks", checks={"ok": True, "other": value})
        self.invalid("receipt.checks", checks={"": True})
        self.assertEqual(validate({**self.doc, "checks": {"ok": True, "a": "NOT_RUN", "b": "NOT_RUN: off"}}), [])

    def test_pass_requires_consistent_checks_claims_and_summary(self):
        claim = self.doc["evidence"][0]
        self.invalid("disagree", reward=0)
        self.invalid("true check", checks={})
        self.invalid("true check", checks={"a": "NOT_RUN"})
        self.invalid("failed check", checks={"ok": True, "b": False})
        self.invalid("failed evidence", evidence=[claim, {**claim, "status": "fail"}])
        self.invalid("not backed", evidence=[{**claim, "status": "not_run"}])
        self.invalid("not backed", assurance="PROVED_WITHIN_MODEL")
        self.invalid("strongest", evidence=[claim, {**claim, "class": "MODEL_CHECKED"}])
        self.invalid("counterexample", counterexample={"reason": "bad"})
        self.invalid("error", error="timeout")
        self.invalid("without an artifact", artifacts=[], artifact_sha256=hashlib.sha256(b"").hexdigest())

    def test_failure_states_have_distinct_explanations(self):
        self.doc.update(passed=False, reward=0)
        self.invalid("REFUTED or UNKNOWN")
        self.invalid("without a counterexample", assurance="REFUTED", counterexample={})
        self.invalid("grader error", assurance="REFUTED", counterexample={"reason": "bad"}, error="bug")
        self.invalid("without a grader error", assurance="UNKNOWN")
        self.invalid("counterexample", assurance="UNKNOWN", error="bug", counterexample={"reason": "bad"})
        self.assertEqual(validate({**self.doc, "assurance": "UNKNOWN", "error": "bug"}), [])

    def test_artifact_list_must_match_aggregate_even_for_failures(self):
        item = self.doc["artifacts"][0]
        self.invalid("artifact_sha256", artifact_sha256="0" * 64)
        self.invalid("artifact_sha256", artifacts=[{**item, "sha256": "f" * 64}])
        self.invalid("duplicate", artifacts=[item, item])
        for name in ("", " ", ".", "..", "a/b", "/absolute", "a\\b", "a\n", "a\0b", "\udfff"):
            with self.subTest(name=name):
                self.invalid("receipt.artifacts[0].path", artifacts=[{**item, "path": name}])
        self.invalid("artifact_sha256", reward=0, passed=False, assurance="UNKNOWN", error="bug",
                     artifacts=[], artifact_sha256="0" * 64)

    def test_multifile_digest_uses_list_order_and_utf8(self):
        def body(ctx):
            passing_body(ctx)
            ctx.receipt.artifact("é.h", b"")

        doc = self.grade(body)
        first = hashlib.sha256(b"int x;").hexdigest()
        second = hashlib.sha256(b"").hexdigest()
        expected = hashlib.sha256(f"{first}  a.c\n{second}  é.h\n".encode()).hexdigest()
        self.assertEqual(doc["artifact_sha256"], expected)
        doc["artifacts"].reverse()
        self.assertIn("artifact_sha256", " ".join(validate(doc)))

    def test_cli_reports_all_bad_inputs_and_still_checks_good_receipts(self):
        valid = H.LOGS / "receipt.json"
        good = self.cli("validate_receipt.py", valid, status=0)
        self.assertIn("receipt.json OK", good)
        bad = [H.LOGS / "missing", H.LOGS]
        for i, data in enumerate((b"{", b"\xff", b'{"a":{"b":1,"b":2}}', b"NaN", b"Infinity", b"1e500")):
            path = H.LOGS / f"bad{i}"
            path.write_bytes(data)
            bad.append(path)
        output = self.cli("validate_receipt.py", *bad, valid, status=1)
        self.assertEqual(output.count("INVALID"), len(bad))
        self.assertIn("duplicate JSON key", output)
        self.assertEqual(output.count("non-finite"), 3)
        self.assertIn("receipt.json OK", output)
        self.assertIn("usage:", self.cli("validate_receipt.py", status=2))


class SandboxRuns(HarnessCase):
    def setUp(self):
        super().setUp()
        self.sbx = H.Sandbox()

    def tearDown(self):
        self.sbx.close()
        super().tearDown()

    def test_runs_and_captures(self):
        result = self.sbx.run(["sh", "-c", "cat; echo err >&2; exit 3"], input=b"hello")
        self.assertEqual((result.returncode, result.stdout, result.stderr.strip()), (3, b"hello", b"err"))

    def test_environment_is_scrubbed(self):
        os.environ["DELTAOS_SECRET_FOR_TEST"] = "leak"
        try:
            result = self.sbx.run(["sh", "-c", "env"])
        finally:
            del os.environ["DELTAOS_SECRET_FOR_TEST"]
        self.assertNotIn(b"leak", result.stdout)
        self.assertNotIn(b"DELTAOS_", result.stdout)

    def test_timeout_kills_the_whole_session(self):
        marker = self.sbx.path("alive")
        started = time.monotonic()
        result = self.sbx.run(["sh", "-c", f"(sleep 1; touch {marker}) & sleep 30"], timeout=0.5)
        self.assertTrue(result.timed_out)
        self.assertLess(time.monotonic() - started, 10)
        time.sleep(1.5)
        self.assertFalse(marker.exists(), "a background child outlived the run")

    def test_output_flood_is_cut_off(self):
        result = self.sbx.run(["sh", "-c", "while :; do echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; done"],
                              timeout=20, max_output=1 << 20,
                              limits={"cpu": 10, "fsize": 1 << 20, "nofile": 64})
        self.assertFalse(result.ok)
        self.assertLessEqual(len(result.stdout), 1 << 20)

    @unittest.skipUnless(H.LINUX and os.geteuid() == 0, "uid separation needs root on Linux")
    def test_candidate_cannot_touch_the_verdict_or_the_tests(self):
        H.lock_down()
        self.assertTrue(self.sbx.separated)
        result = self.sbx.run(["sh", "-c", f"id -u; echo 1 > {H.LOGS}/reward.txt; cat {H.TESTS}/grade.py"])
        self.assertEqual(result.stdout.split()[0], str(self.sbx.uid).encode())
        self.assertNotIn(b"stand-in grader", result.stdout)
        self.assertFalse((H.LOGS / "reward.txt").exists())

    @unittest.skipUnless(H.LINUX and os.geteuid() == 0, "uid separation needs root on Linux")
    def test_kill_all_reaches_a_daemon_that_left_the_session(self):
        marker = self.sbx.path("daemon-alive")
        self.sbx.run(["sh", "-c", f"setsid sh -c 'sleep 2; touch {marker}' >/dev/null 2>&1 &"])
        self.sbx.kill_all()
        time.sleep(2.5)
        self.assertFalse(marker.exists(), "a daemonised candidate process survived kill_all")


class IntegerC(unittest.TestCase):
    OK = [
        "int f(unsigned int a, unsigned int b) { if (a & 1U) return (a ^ b) == 0x10U; return a > b ? 1 : 0; }",
        "static int g(unsigned x) { return x * 16U >> 3; } int f(unsigned char n) { return g((unsigned)n + 1U) > 255U; }",
        "typedef unsigned int u32; int f(u32 a) { u32 m = (u32)(a & 0xffU); return m == 9U && (a & ~0U) != 0; }",
        "struct budget { unsigned long long remaining; unsigned long long total; };"
        "int charge(struct budget *state, unsigned long long amount) {"
        " if (!state || amount > state->remaining) return 0; state->remaining -= amount; return 1; }",
    ]
    BAD = {
        "sizeof": "int f(int a) { return sizeof(long double) == 8; }",
        "address": "int f(int a) { int p = 0; return (unsigned long)&p > 5; }",
        "address after cast": "typedef unsigned long u64; int f(int a) { int p; return (u64)&p >> 63; }",
        "asm": 'int f(int a) { __asm__("nop"); return a; }',
        "builtin": "int f(int a) { return __builtin_constant_p(a); }",
        "array": "int f(int a) { static const int t[2] = {0, 1}; return t[a & 1]; }",
        "string": 'int f(int a) { return "x"[0]; }',
        "function value": "int f(int a) { return (unsigned long)f > 1; }",
        "float": "int f(int a) { return a * 1.5 > 2; }",
        "long double": "int f(int a) { long double x = a; return x > 2; }",
        "pointer param leak": "struct budget { unsigned long long r; };"
                              "int charge(struct budget *s, unsigned long long x) { return (unsigned long)s > x; }",
        "other struct": "struct other { int x; }; int f(int a) { return a; }",
        "label address": "int f(int a) { l: return (unsigned long)&&l > 0; }",
    }

    def test_accepts_plain_integer_code(self):
        for text in self.OK:
            self.assertEqual(H.integer_c_problems(text, function="charge", structs=("budget",)), [], text)

    def test_rejects_ways_to_observe_the_target(self):
        for label, text in self.BAD.items():
            self.assertTrue(H.integer_c_problems(text, function="charge", structs=("budget",)), label)


class Freestanding(unittest.TestCase):
    def test_rules(self):
        clean = {"undefined": [], "sections": {".text": 40, ".rodata": 8, ".bss": 0}}
        H.require_freestanding(clean)
        for report in ({"undefined": ["write"], "sections": {".text": 1}},
                       {"undefined": [], "sections": {".text": 1, ".init_array": 8}},
                       {"undefined": [], "sections": {".text": 1, ".bss": 4}}):
            with self.assertRaises(H.Reject):
                H.require_freestanding(report)
        H.require_freestanding({"undefined": ["memcpy"], "sections": {".text": 1, ".data": 8}},
                               allowed_undefined=("memcpy",), allow_mutable_state=True)


if __name__ == "__main__":
    unittest.main()

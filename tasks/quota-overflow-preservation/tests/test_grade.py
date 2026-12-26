"""Local regression tests for case selection and the two runner protocols."""
import json
import random
import struct
import subprocess
import unittest

import grade


class QuotaCases(unittest.TestCase):
    def test_limits_and_rejections(self):
        top = (1 << 64) - 1
        self.assertEqual(grade.contract(top, top, 0), (1, top, top))
        for amount in (1, 1 << 31, 1 << 32, 1 << 63, top):
            with self.subTest(amount=amount):
                total = top - amount
                self.assertEqual(grade.contract(amount, total, amount), (1, 0, top))
                for r, t in ((amount - 1, total), (amount, total + 1), (amount - 1, total + 1)):
                    self.assertEqual(grade.contract(r, t, amount), (0, r, t))

    def test_packet_sample_has_fixed_edges_and_fresh_cases(self):
        top = (1 << 64) - 1
        samples = [grade.build_cases(random.Random(seed))[:grade.XDP_CASES] for seed in (1, 2)]
        for sample in samples:
            self.assertIn((top, top, 0), sample)
            for bit in (31, 32, 63):
                self.assertIn((1 << bit, (1 << bit) - 1, 1), sample)
                for amount in ((1 << bit) - 1, 1 << bit, (1 << bit) + 1):
                    for remaining in (amount, amount - 1):
                        for total in (top - amount, top - amount + 1):
                            self.assertIn((remaining, total, amount), sample)
        self.assertGreaterEqual(grade.XDP_CASES - len(grade.PACKET_EDGES), 512)
        self.assertNotEqual(samples[0][-512:], samples[1][-512:])

    def test_wire_format_and_record_lengths(self):
        case = (1 << 63, (1 << 64) - 1, 0x0123456789ABCDEF)
        self.assertEqual(grade.pack_cases([case]), struct.pack("<QQQ", *case))
        answer = struct.pack("<iQQ", -1, *case[:2])
        self.assertEqual(grade.unpack_states(answer, 1), [(-1, *case[:2])])
        for malformed in (b"", answer[:-1], answer + b"\0", answer * 2):
            self.assertIsNone(grade.unpack_states(malformed, 1))


class KernelProtocol(unittest.TestCase):
    def validate(self, code=0, **changes):
        # Unit-test the parser only; this does not load a kernel program.
        record = {"loaded": True, "bytecode_cases": 3, "xdp_cases": 1, **changes}
        probe = subprocess.CompletedProcess([], code, stdout=json.dumps(record), stderr="")
        grade.validate_kernel_result(probe, 3, 1)

    def test_success_requires_both_counts_and_clean_exit(self):
        self.validate()
        for change in (dict(code=1), dict(loaded=1), dict(stage="test_run"), dict(bytecode_cases=2),
                       dict(xdp_cases=0), dict(xdp_cases=True), dict(xdp_cases=None)):
            with self.subTest(change=change), self.assertRaises(grade.H.GraderError):
                self.validate(**change)

    def test_load_failure_rejects(self):
        with self.assertRaises(grade.H.Reject):
            self.validate(loaded=False, stage="verifier")

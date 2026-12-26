import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from instrumentation import proc_lens
from instrumentation.proc_lens import observe

LINUX = sys.platform.startswith("linux")


@unittest.skipUnless(LINUX, "proc_lens reads /proc")
class ProcLensTests(unittest.TestCase):
    def test_self(self):
        obs = observe(os.getpid())
        self.assertEqual(obs["pid"], os.getpid())
        self.assertGreaterEqual(obs["open_fd_count"], 3)
        self.assertEqual(obs["assurance"], "best_effort_procfs_snapshot_not_complete_event_trace")

    def test_cloexec_flag_is_reported(self):
        r, w = os.pipe()
        os.set_inheritable(w, True)
        try:
            fds = {f["fd"]: f for f in observe(os.getpid())["fds"]}
            self.assertTrue(fds[r]["cloexec"])
            self.assertFalse(fds[w]["cloexec"])
        finally:
            os.close(r)
            os.close(w)

    def test_children_are_listed(self):
        pid = os.fork()
        if pid == 0:
            os.read(os.open("/dev/zero", os.O_RDONLY), 1)
            os._exit(0)
        try:
            self.assertIn(pid, observe(os.getpid())["children"])
        finally:
            os.waitpid(pid, 0)

    def test_nonexistent(self):
        obs = observe(2147483640)
        self.assertEqual(obs["open_fd_count"], 0)
        self.assertIsNone(obs["status"])
        self.assertGreaterEqual(len(obs["capture_errors"]), 1)


@unittest.skipUnless(LINUX, "uses Linux descriptor flags and symbolic links")
class ProcFixtureTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        proc = Path(temp.name)
        patcher = mock.patch.object(proc_lens, "_PROC", proc)
        patcher.start()
        self.addCleanup(patcher.stop)

        self.root = proc / "42"
        self.root.mkdir()
        for directory in ("fd", "fdinfo", "task"):
            (self.root / directory).mkdir()
        (self.root / "status").write_text("Name:\ta ) b (c:d)\nState:\tS (sleeping)\nThreads:\t2\n")
        (self.root / "io").write_text("rchar: 123\n")
        (self.root / "schedstat").write_text("10  20 30\n")

    def add_fd(self, fd, info):
        (self.root / "fd" / str(fd)).symlink_to(f"pipe:[{fd}]")
        (self.root / "fdinfo" / str(fd)).write_text(info)

    def test_comm_does_not_shift_status_fields(self):
        status = (self.root / "status").read_text()
        self.assertEqual(proc_lens._pairs(status)["Name"], "a ) b (c:d)")
        obs = observe(42)
        self.assertEqual(obs["status"]["State"], "S (sleeping)")
        self.assertEqual(obs["status"]["Threads"], "2")
        self.assertIsNone(obs["status"]["VmRSS"])
        self.assertEqual(obs["io"]["rchar"], "123")
        self.assertEqual(obs["schedstat"], ["10", "20", "30"])
        self.assertEqual(obs["capture_errors"], [])

    def test_fdinfo_flags_and_position_are_independent(self):
        flags = f"0{os.O_CLOEXEC | os.O_NONBLOCK | os.O_RDWR:o}"
        self.add_fd(10, f"pos:\t19\nflags:\t{flags}\n")
        self.add_fd(2, "flags: 01\n")
        self.add_fd(3, "pos: 42\n")
        (self.root / "fd" / "other").touch()

        obs = observe(42)
        self.assertEqual(obs["open_fd_count"], 3)
        self.assertEqual(obs["fds"], [
            {"fd": 2, "target": "pipe:[2]", "flags_octal": "01", "cloexec": False},
            {"fd": 3, "target": "pipe:[3]", "pos": 42},
            {"fd": 10, "target": "pipe:[10]", "flags_octal": flags, "cloexec": True, "pos": 19},
        ])
        self.assertEqual(obs["capture_errors"], [])

    def test_malformed_fdinfo_retains_target_and_valid_fields(self):
        self.add_fd(3, "flags: 018\npos: 7\n")
        self.add_fd(4, "flags: 00\npos: unknown\n")
        self.add_fd(5, "flags: -1\n")
        obs = observe(42)
        self.assertEqual(obs["open_fd_count"], 3)
        self.assertEqual(obs["fds"], [
            {"fd": 3, "target": "pipe:[3]", "pos": 7},
            {"fd": 4, "target": "pipe:[4]", "flags_octal": "00", "cloexec": False},
            {"fd": 5, "target": "pipe:[5]"},
        ])
        self.assertCountEqual(obs["capture_errors"], [
            {"path": str(self.root / "fdinfo/3"), "error": "InvalidFlags"},
            {"path": str(self.root / "fdinfo/4"), "error": "InvalidPosition"},
            {"path": str(self.root / "fdinfo/5"), "error": "InvalidFlags"},
        ])

    def test_process_vanishes_during_reads(self):
        self.add_fd(5, "flags: 02\n")
        with mock.patch.object(Path, "read_text", side_effect=ProcessLookupError):
            obs = observe(42)
        self.assertIsNone(obs["status"])
        self.assertIsNone(obs["io"])
        self.assertIsNone(obs["schedstat"])
        self.assertEqual(obs["fds"], [{"fd": 5, "target": "pipe:[5]"}])
        self.assertCountEqual(obs["capture_errors"], [
            {"path": str(self.root / name), "error": "ProcessLookupError"}
            for name in ("status", "io", "schedstat", "fdinfo/5")
        ])

    def test_vanished_fd_does_not_hide_other_fds(self):
        self.add_fd(3, "flags: 01\n")
        self.add_fd(4, "flags: 02\n")
        readlink = os.readlink

        def racing_readlink(path):
            if path.name == "3":
                raise ProcessLookupError
            return readlink(path)

        with mock.patch.object(os, "readlink", racing_readlink):
            obs = observe(42)
        self.assertEqual(obs["open_fd_count"], 1)
        self.assertEqual(obs["fds"][0]["fd"], 4)
        self.assertEqual(obs["capture_errors"], [{"fd": "3", "error": "ProcessLookupError"}])

    def test_permission_errors_keep_readable_data(self):
        read_text = Path.read_text

        def restricted_read(path, **kwargs):
            if path.name == "io":
                raise PermissionError
            return read_text(path, **kwargs)

        with mock.patch.object(Path, "read_text", restricted_read), \
                mock.patch.object(Path, "iterdir", side_effect=PermissionError):
            obs = observe(42)
        self.assertEqual(obs["status"]["Threads"], "2")
        self.assertIsNone(obs["io"])
        self.assertEqual(obs["open_fd_count"], 0)
        self.assertEqual(obs["children"], [])
        self.assertCountEqual(obs["capture_errors"], [
            {"path": str(self.root / "io"), "error": "PermissionError"},
            {"fd_directory_error": "PermissionError"},
            {"children_error": "PermissionError"},
        ])

    def test_children_keep_valid_ids_across_tasks(self):
        for tid, text in (("42", "20 3 bad "), ("43", "3 4\n")):
            task = self.root / "task" / tid
            task.mkdir()
            (task / "children").write_text(text)
        obs = observe(42)
        self.assertEqual(obs["children"], [3, 4, 20])
        self.assertEqual(obs["capture_errors"], [
            {"path": str(self.root / "task/42/children"), "error": "InvalidChildPid"},
        ])


class PortabilityTests(unittest.TestCase):
    def test_non_linux_returns_empty_snapshot_without_reading_proc(self):
        with mock.patch.object(proc_lens.platform, "system", return_value="Darwin"), \
                mock.patch.object(Path, "read_text") as read, \
                mock.patch.object(Path, "iterdir") as listdir:
            obs = observe(42)
        read.assert_not_called()
        listdir.assert_not_called()
        self.assertEqual(obs["pid"], 42)
        self.assertIsNone(obs["status"])
        self.assertIsNone(obs["io"])
        self.assertIsNone(obs["schedstat"])
        self.assertEqual(obs["fds"], [])
        self.assertEqual(obs["open_fd_count"], 0)
        self.assertEqual(obs["children"], [])
        self.assertEqual(obs["capture_errors"], [{"error": "UnsupportedPlatform", "platform": "Darwin"}])


class ProcLensCliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, proc_lens.__file__, *args],
            capture_output=True, text=True, timeout=10,
        )

    def test_one_json_line_per_sample(self):
        result = self.run_cli("--pid", "2147483640", "--samples", "2", "--interval-ms", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            obs = json.loads(line)
            self.assertEqual(obs["pid"], 2147483640)
            self.assertIsInstance(obs["clock_ns"], int)
            self.assertEqual(obs["open_fd_count"], 0)
            self.assertTrue(obs["capture_errors"])
            self.assertEqual(obs["assurance"], "best_effort_procfs_snapshot_not_complete_event_trace")

    def test_invalid_args_fail_before_first_sample(self):
        for args, message in (
            (("--samples", "0"), "samples must be 1..1000"),
            (("--samples", "1001"), "samples must be 1..1000"),
            (("--samples", "2", "--interval-ms", "-1"), "interval-ms must be non-negative"),
        ):
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn(message, result.stderr)
                self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()

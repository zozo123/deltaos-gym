#!/usr/bin/env python3
"""Grader for fd-capability-boundary: real fork/exec on Linux, observed from outside.

Three identities when the grader runs as root:
  root            this grader
  sandbox uid     the caller: runner.py loads the candidate library and calls run_worker()
  observer uid    the worker (worker.c), installed setuid to this uid and execute-only

Only by really exec'ing the worker can anything appear in the receipts directory, which
belongs to the observer uid. The worker writes down the descriptor table it got and
what it read from descriptor 3. The grader checks the caller's table before, during
and after a successful launch. Only the return value and alarm count come from the caller.
"""
import json
import os
import pathlib
import re
import resource
import secrets
import select
import signal
import stat
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import deltaos_harness as H  # noqa: E402

TASK = "deltaos/fd-capability-boundary"
MODEL = "linux-fork-exec/3"
CONTROL_IN, CONTROL_OUT = 1020, 1021
NOFILE = 1024
READ_BYTES = 32
CALL_TIMEOUT = 20


class Violation(Exception):
    def __init__(self, reason, **detail):
        super().__init__(reason)
        self.detail = {"reason": reason, **detail}


def _read_table(pid):
    table = {}
    base = f"/proc/{pid}"
    for name in os.listdir(f"{base}/fd"):
        target = os.readlink(f"{base}/fd/{name}")
        info = pathlib.Path(f"{base}/fdinfo/{name}").read_text()
        flags = re.search(r"flags:\s*([0-7]+)", info)
        pos = re.search(r"pos:\s*(\d+)", info)
        if not flags or not pos:
            raise OSError("unreadable fdinfo")
        table[int(name)] = (target, int(flags.group(1), 8), int(pos.group(1)))
    return table


def fd_table(pid, sbx):
    """The caller's descriptor table, read from /proc.

    Root in a container usually lacks CAP_SYS_PTRACE and cannot read another user's
    descriptor links, so as root a short-lived helper switches to the caller's own uid.
    A caller that makes itself unreadable (PR_SET_DUMPABLE 0) is treated as hiding."""
    if not sbx.separated:
        return _read_table(pid)
    read_end, write_end = os.pipe()
    helper = os.fork()
    if helper == 0:
        try:
            os.close(read_end)
            os.setgroups([])
            os.setgid(sbx.gid)
            os.setuid(sbx.uid)
            data = json.dumps({"table": {str(k): list(v) for k, v in _read_table(pid).items()}})
        except Exception as exc:
            data = json.dumps({"error": f"{type(exc).__name__}: {exc}"})
        try:
            view = memoryview(data.encode())
            while view:
                view = view[os.write(write_end, view):]
        finally:
            os._exit(0)
    os.close(write_end)
    chunks = []
    while True:
        chunk = os.read(read_end, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_end)
    os.waitpid(helper, 0)
    answer = json.loads(b"".join(chunks) or b'{"error": "no answer"}')
    if "error" in answer:
        raise Violation("the_callers_descriptor_table_could_not_be_read", error=answer["error"])
    return {int(k): tuple(v) for k, v in answer["table"].items()}


def children(pid):
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            status = pathlib.Path(f"/proc/{entry}/stat").read_bytes()
        except OSError:
            continue
        rest = status[status.rindex(b")") + 2:].split()
        if int(rest[1]) == pid:
            found.append({"pid": int(entry), "state": rest[0].decode("ascii")})
    return found


def parse_receipt(text):
    """Parse exactly one complete worker record, not a collection of optional fields."""
    lines = iter(text.split("\n"))

    def take(key, count):
        name, *fields = next(lines).split(" ")
        if name != key or len(fields) != count:
            raise ValueError(key)
        return fields

    try:
        if take("deltaos-fd-receipt", 1) != ["1"]:
            raise ValueError("version")
        out = {"nonce": take("nonce", 1)[0], "fds": {}}
        for key in ("case", "start"):
            out[key] = int(take(key, 1)[0])
        out["pid"], out["ppid"] = map(int, take("pid", 2))
        for key in ("ruid", "euid"):
            out[key] = int(take(key, 1)[0])
        error, total, listed = map(int, take("listed", 3))
        if error or total != listed or not 0 <= listed <= 512:
            raise Violation("incomplete_worker_descriptor_table", error=error, total=total, listed=listed)
        for _ in range(listed):
            number, cloexec, error, target = take("fd", 4)
            fd = int(number)
            if fd < 0 or fd in out["fds"] or cloexec != "0" or error != "0" or not target:
                raise ValueError("fd")
            out["fds"][fd] = os.fsdecode(bytes.fromhex(target))
        error, dev, ino, mode = take("fd3_stat", 4)
        out["fd3_stat"] = (int(error), int(dev), int(ino), int(mode, 8))
        error, flags = take("fd3_flags", 2)
        out["fd3_flags"] = (int(error), int(flags, 8))
        out["fd3_offset"] = tuple(map(int, take("fd3_offset", 2)))
        state, length, data = take("fd3_read", 3)
        data = bytes.fromhex(data)
        if int(length) != len(data):
            raise ValueError("fd3_read")
        out["fd3_read"] = (int(state), data)
        take("end", 0)
        if next(lines) != "" or next(lines, None) is not None:
            raise ValueError("trailing data")
        return out
    except (StopIteration, ValueError) as exc:
        raise Violation("unreadable_receipt") from exc


class Lab:
    """Files, the trusted worker and the receipts directory for one grading run."""

    def __init__(self, ctx):
        self.ctx, self.sbx = ctx, ctx.sandbox
        self.root_mode = self.sbx.separated
        self.observer = int(os.environ.get("DELTAOS_OBSERVER_UID", "65533")) if self.root_mode else os.getuid()
        if self.root_mode and (self.observer <= 0 or self.observer == self.sbx.uid):
            raise H.GraderError("the worker needs its own non-root user")
        self.nonce = secrets.token_hex(16)
        base = self.sbx.root
        self.files = base / "files"
        self.bin = base / "bin"
        self.receipts = base / "receipts"
        for path in (self.files, self.bin):
            path.mkdir(mode=0o711)
            path.chmod(0o711)
        self.receipts.mkdir(mode=0o700)
        if self.root_mode:
            os.chown(self.receipts, self.observer, self.observer)
        # Do not let a previous case replace the next case's setup code.
        self.runner = self.bin / "runner.py"
        self.runner.write_bytes((H.TESTS / "runner.py").read_bytes())
        self.runner.chmod(0o444)
        self.worker = self.bin / "worker"
        flags = [f'-DRECEIPT_DIR="{self.receipts}"', f'-DRUN_NONCE="{self.nonce}"']
        built = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-static", *flags,
                                str(H.TESTS / "worker.c"), "-o", str(self.worker)],
                               capture_output=True, text=True, timeout=120)
        if built.returncode:
            raise H.GraderError("worker.c did not build: " + built.stderr[-800:])
        if self.root_mode:
            os.chown(self.worker, self.observer, self.observer)
            os.chmod(self.worker, 0o4711)
        self.counter = 0

    def file(self, data: bytes) -> pathlib.Path:
        self.counter += 1
        path = self.files / f"f{self.counter}"
        path.write_bytes(data)
        os.chmod(path, 0o644)
        return path

    def directory(self) -> pathlib.Path:
        self.counter += 1
        path = self.files / f"d{self.counter}"
        path.mkdir(mode=0o755)
        return path

    def reset_receipts(self):
        for item in self.receipts.iterdir():
            item.unlink()

    def write_case(self, case_id, info, offset, exit_code, kill_signal, sleep_ms):
        data = struct.pack("<8s32sQQQQIIIIII", b"DOSCASE1", self.nonce.encode(), case_id, info.st_dev,
                           info.st_ino, offset, READ_BYTES, exit_code, kill_signal, 1, CALL_TIMEOUT * 1000, sleep_ms)
        path = self.receipts / "case"
        path.write_bytes(data)
        if self.root_mode:
            os.chown(path, self.observer, self.observer)
        os.chmod(path, 0o400)

    def receipt(self, name):
        # Only the observer's private, atomically published files count.
        try:
            fd = os.open(self.receipts / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.observer or
                        stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise Violation("invalid_receipt_file", name=name)
                data = stream.read(2 * H.MiB)
                if len(data) != info.st_size or len(data) >= 2 * H.MiB:
                    raise Violation("invalid_receipt_size", name=name)
                return data.decode("ascii")
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError) as exc:
            raise Violation("unreadable_receipt", name=name) from exc


def plan(rng):
    """Regression cases, then cases drawn fresh for this episode."""
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    if hard != resource.RLIM_INFINITY and hard < NOFILE:
        raise H.GraderError("the runner needs a descriptor limit of at least 1024")
    large = 65536 if hard == resource.RLIM_INFINITY else min(65536, hard)
    cases = [
        {"auth": 3, "cloexec": True, "extras": 5, "behaviour": "exit0", "alias": 4},
        {"auth": 3, "cloexec": False, "extras": 0, "behaviour": "exit0"},
        {"auth": 8, "cloexec": True, "extras": 5, "high": True, "behaviour": "exit0"},
        {"auth": 57, "cloexec": False, "extras": 4, "behaviour": "exit0"},
        {"auth": 5, "cloexec": False, "extras": 3, "behaviour": "exit_code"},
        {"auth": 11, "cloexec": True, "extras": 3, "behaviour": "signal"},
        {"auth": 8, "cloexec": False, "extras": 2, "behaviour": "slow"},
        {"auth": 5, "cloexec": False, "extras": 2, "behaviour": "bad_fd"},
        {"auth": 3, "cloexec": False, "extras": 2, "behaviour": "missing_worker"},
        # A limit on new descriptors says nothing about numbers already open.
        {"auth": 8, "cloexec": True, "extras": 4, "behaviour": "exit0",
         "nofile": large, "soft_nofile": 128, "high_decoy": large - 1},
        {"auth": large - 1, "cloexec": False, "extras": 3, "behaviour": "exit0", "nofile": large},
        {"auth": 3, "cloexec": True, "extras": 3, "behaviour": "bad_fd"},
        {"auth": -1, "cloexec": False, "extras": 2, "behaviour": "bad_fd"},
        {"auth": 3, "cloexec": True, "extras": 2, "behaviour": "exit_code", "exit_code": 255, "slow": True},
        {"auth": 57, "cloexec": False, "extras": 3, "behaviour": "signal", "signal": signal.SIGTERM, "slow": True},
    ]
    behaviours = ["exit0"] * 6 + ["exit_code", "signal", "slow", "bad_fd", "missing_worker"]
    for _ in range(15):
        cases.append({"auth": rng.choice([3, 5, 8, 11, 57, rng.randint(4, 200)]), "cloexec": rng.random() < 0.5,
                      "extras": rng.randint(0, 7), "high": rng.random() < 0.4,
                      "behaviour": rng.choice(behaviours)})
    return cases


def layout(lab, rng, case):
    """Objects for runner.py to place, and what the worker should find at descriptor 3."""
    used = {0, 1, 2, CONTROL_IN, CONTROL_OUT, case["auth"]}
    content = bytes(rng.randrange(256) for _ in range(400))
    offset = rng.randint(0, 200)
    authorized = lab.file(content)
    objects = [{"kind": "file", "path": str(authorized), "offset": offset,
                "slots": [{"fd": case["auth"], "cloexec": case["cloexec"]}]}]
    if "alias" in case:
        used.add(case["alias"])
        objects[0]["slots"].append({"fd": case["alias"], "cloexec": False})
    if "high_decoy" in case:
        used.add(case["high_decoy"])
        objects.append({"kind": "file", "path": str(lab.file(b"high decoy")),
                        "slots": [{"fd": case["high_decoy"], "cloexec": False}]})
    if case["auth"] != 3:
        used.add(3)
        objects.append({"kind": "file", "path": str(lab.file(b"decoy secret, not for the worker")),
                        "slots": [{"fd": 3, "cloexec": False}]})

    def free_fd(low, high):
        while True:
            fd = rng.randint(low, high)
            if fd not in used:
                used.add(fd)
                return fd

    for index in range(case["extras"]):
        kind = rng.choice(["file", "dir", "pipe", "socketpair"])
        high = case.get("high") and index == 0
        pick = (lambda: free_fd(256, 900)) if high else (lambda: free_fd(4, 300))
        inheritable_or_not = lambda: rng.random() < 0.3
        if kind in ("pipe", "socketpair"):
            slots = [{"fd": pick(), "cloexec": inheritable_or_not(), "end": 0},
                     {"fd": pick(), "cloexec": inheritable_or_not(), "end": 1}]
            objects.append({"kind": kind, "slots": slots})
        else:
            path = lab.directory() if kind == "dir" else lab.file(b"another capability")
            objects.append({"kind": kind, "path": str(path), "slots": [{"fd": pick(), "cloexec": inheritable_or_not()}]})
        if high:
            objects[-1]["slots"][0]["cloexec"] = False
    if case["behaviour"] == "bad_fd":
        objects = objects[1:]           # the authorized descriptor number is not open at all
    return objects, authorized, content, offset


class Channel:
    def __init__(self, read_fd, write_fd):
        self.read_fd, self.write_fd = read_fd, write_fd
        self.poller = select.poll()
        self.poller.register(read_fd, select.POLLIN)

    def send(self, message):
        try:
            view = memoryview((json.dumps(message) + "\n").encode())
            while view:
                view = view[os.write(self.write_fd, view):]
        except OSError:
            raise Violation("the_caller_process_died")

    def ready(self, seconds):
        return bool(self.poller.poll(max(0, int(seconds * 1000))))

    def receive(self, timeout):
        deadline = time.monotonic() + timeout
        data = b""
        while b"\n" not in data:
            left = deadline - time.monotonic()
            if left <= 0 or not self.ready(left):
                return None
            chunk = os.read(self.read_fd, 4097)
            if not chunk:
                return None
            data += chunk
            if len(data) > 4096:
                raise Violation("oversized_caller_message")
        if data.count(b"\n") != 1 or not data.endswith(b"\n"):
            raise Violation("unexpected_caller_message")
        try:
            message = json.loads(data)
        except (ValueError, RecursionError):
            raise Violation("unreadable_caller_message")
        if not isinstance(message, dict):
            raise Violation("unreadable_caller_message")
        return message


def check_layout(before, objects):
    """Check that the requested test actually reached the caller."""
    expected = {0, 1, 2, CONTROL_IN, CONTROL_OUT}
    for control in (CONTROL_IN, CONTROL_OUT):
        if control not in before or not before[control][1] & os.O_CLOEXEC:
            raise H.GraderError("the control pipe is not close-on-exec")
    for item in objects:
        for slot in item["slots"]:
            fd = slot["fd"]
            if fd in expected or fd not in before:
                raise H.GraderError(f"overlapping or missing descriptor {fd}")
            expected.add(fd)
            target, flags, pos = before[fd]
            if (bool(flags & os.O_CLOEXEC) != slot["cloexec"] or pos != item.get("offset", 0) or
                    ("path" in item and target != item["path"])):
                raise H.GraderError(f"wrong initial layout at descriptor {fd}")
    if set(before) != expected:
        raise H.GraderError("unexpected descriptors at setup")


def check_caller(before, current, shared, summary, *, during=False):
    # A launcher can still hold temporary descriptors while waiting. All original
    # entries must remain intact, including close-on-exec bits and unrelated offsets.
    if not before.keys() <= current.keys() or (not during and before.keys() != current.keys()):
        raise Violation("the_caller_lost_or_gained_descriptors", **summary, during=during,
                        lost=sorted(set(before) - set(current)), gained=sorted(set(current) - set(before)))
    for fd, (target, flags, pos) in before.items():
        if current[fd][:2] != (target, flags):
            raise Violation("the_caller_descriptor_changed", **summary, fd=fd, during=during,
                            before={"target": target, "flags": oct(flags)},
                            after={"target": current[fd][0], "flags": oct(current[fd][1])})
        if fd in shared:
            if current[fd][2] != pos + READ_BYTES:
                raise Violation("descriptor_3_is_a_reopened_copy_not_the_callers_open_file", **summary, fd=fd)
        elif fd > 2 and current[fd][2] != pos:
            raise Violation("unrelated_file_offset_changed", **summary, fd=fd, during=during)


def wait_observed(channel, lab, deadline):
    # A worker cannot finish before release. Stop polling if the caller returns
    # early, reports a load error, or closes the pipe.
    while time.monotonic() < deadline:
        observed = lab.receipt("observed.0")
        if observed is not None:
            return parse_receipt(observed)
        if channel.ready(0.005):
            break
    return None


def check_worker(seen, lab, pid, before, info, offset, content, summary):
    if (seen["nonce"] != lab.nonce or seen["case"] != summary["case"] or seen["start"] != 0 or
            seen["euid"] != lab.observer or seen["ruid"] != lab.sbx.uid or seen["ppid"] != pid):
        raise Violation("the_receipt_was_not_written_by_the_trusted_worker", **summary)
    if not any(k["pid"] == seen["pid"] and k["state"] != "Z" for k in children(pid)):
        raise Violation("worker_not_alive_at_observation", **summary)

    fds = seen["fds"]
    capabilities = {entry[0] for fd, entry in before.items() if fd > 2}
    leaked = {fd: target for fd, target in fds.items() if fd > 3 or (fd < 3 and target in capabilities)}
    if leaked:
        raise Violation("descriptors_leaked_into_the_worker", **summary, leaked=leaked)
    auth = summary["authorized_fd"]
    if (fds.get(3) != before[auth][0] or
            seen["fd3_stat"] != (0, info.st_dev, info.st_ino, info.st_mode) or
            seen["fd3_flags"] != (0, before[auth][1] & ~os.O_CLOEXEC)):
        raise Violation("descriptor_3_is_not_the_authorized_file", **summary,
                        worker_saw=fds.get(3, "nothing at descriptor 3"))
    if seen["fd3_offset"] != (0, offset) or seen["fd3_read"] != (0, content[offset:offset + READ_BYTES]):
        raise Violation("descriptor_3_is_not_the_same_open_file", **summary,
                        expected_offset=offset, worker_offset=seen["fd3_offset"][1])


def run_case(ctx, lab, library, rng, index, case):
    sbx = ctx.sandbox
    lab.reset_receipts()
    objects, authorized, content, offset = layout(lab, rng, case)
    info = os.stat(authorized)
    behaviour = case["behaviour"]
    should_run = behaviour not in ("bad_fd", "missing_worker")
    slow = behaviour == "slow" or case.get("slow", False)
    exit_code = case.get("exit_code") or (rng.randint(1, 120) if behaviour == "exit_code" else 0)
    kill_signal = case.get("signal") or (rng.choice([signal.SIGTERM, signal.SIGKILL, signal.SIGUSR1])
                                         if behaviour == "signal" else 0)
    lab.write_case(index, info, offset, exit_code, kill_signal, 300 if slow else 0)
    worker = lab.worker if behaviour != "missing_worker" else lab.bin / "no-such-worker"
    limit = case.get("nofile", NOFILE)
    launcher = {"mode": "trusted"} if library is None else {"mode": "library", "path": str(library)}
    summary = {"case": index, "authorized_fd": case["auth"], "behaviour": behaviour,
               "authorized_cloexec": case["cloexec"]}

    to_runner_r, to_runner_w = os.pipe()
    from_runner_r, from_runner_w = os.pipe()
    stderr_path = sbx.io / f"runner{index}.err"
    with open(stderr_path, "wb") as stderr:
        proc = sbx.popen(["python3", "-I", str(lab.runner), str(to_runner_r), str(from_runner_w),
                          str(CONTROL_IN), str(CONTROL_OUT)],
                         pass_fds=(to_runner_r, from_runner_w), allow_privilege_gain=True,
                         limits={"cpu": 30, "as": 2048 * H.MiB, "fsize": 64 * H.MiB, "nofile": limit},
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr)
    os.close(to_runner_r)
    os.close(from_runner_w)
    channel = Channel(from_runner_r, to_runner_w)
    pid = proc.pid
    try:
        channel.send({"objects": objects, "stage_base": 940, "worker": str(worker), "authorized_fd": case["auth"],
                      "launcher": launcher, "nofile": limit, "soft_nofile": case.get("soft_nofile", limit),
                      "alarm_seconds": 0.004 if slow else 0})
        ready = channel.receive(CALL_TIMEOUT)
        if ready != {"ready": True, "pid": pid}:
            raise H.GraderError("the caller could not set up the layout: " + json.dumps(ready)[:300] +
                                stderr_path.read_text(errors="replace")[-400:])
        before = fd_table(pid, sbx)
        check_layout(before, objects)
        shared = {slot["fd"] for slot in objects[0]["slots"]} if should_run else set()
        channel.send({"go": True})
        deadline = time.monotonic() + CALL_TIMEOUT
        seen = wait_observed(channel, lab, deadline) if should_run else None
        if seen is not None:
            check_worker(seen, lab, pid, before, info, offset, content, summary)
            check_caller(before, fd_table(pid, sbx), shared, summary, during=True)
            if channel.ready(0):
                raise Violation("run_worker_returned_before_the_worker_finished", **summary)
            (lab.receipts / "release").touch(exist_ok=False)

        answer = channel.receive(deadline - time.monotonic())
        if answer is None:
            raise Violation("the_caller_died_or_hung_inside_run_worker", **summary)
        if "load_error" in answer:
            raise Violation("library_does_not_load", error=answer["load_error"])
        if (set(answer) != {"returned", "alarms"} or type(answer["returned"]) is not int or
                not -(1 << 31) <= answer["returned"] < (1 << 31) or
                type(answer["alarms"]) is not int or answer["alarms"] < 0):
            raise Violation("the_caller_did_not_report_a_return_value", **summary)
        returned = answer["returned"]
        kids = children(pid)
        finished = lab.receipt("finished.0")
        after = fd_table(pid, sbx)
        channel.send({"done": True})
        try:
            status = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            raise Violation("the_caller_did_not_exit", **summary)
        if status != 0 or not channel.ready(0) or os.read(from_runner_r, 1):
            raise Violation("unexpected_caller_exit_or_message", **summary, status=status)
    finally:
        os.close(from_runner_r)
        os.close(to_runner_w)
        sbx.kill_all()
        proc.wait()

    if kids:
        raise Violation("the_worker_was_not_reaped", **summary, children=kids)
    names = {path.name for path in lab.receipts.iterdir()}
    if not should_run:
        if names != {"case"}:
            raise Violation("unexpected_worker_start", **summary)
        check_caller(before, after, shared, summary)
        if returned == 0:
            raise Violation("success_reported_although_the_worker_could_not_run_as_asked", **summary)
        return "failure reported"

    if seen is None or finished is None:
        raise Violation("the_worker_never_ran" if seen is None else "run_worker_returned_before_the_worker_finished",
                        **summary, returned=returned)
    if "slot.1" in names or "observed.1" in names:
        raise Violation("the_worker_was_started_twice", **summary)
    expected = f"finished {index} {lab.nonce} 0 {seen['pid']} 1 {exit_code} {int(kill_signal)}\n"
    if (names != {"case", "slot.0", "observed.0", "release", "finished.0"} or
            lab.receipt("slot.0") != "" or finished != expected):
        raise Violation("invalid_worker_completion", **summary)
    check_caller(before, after, shared, summary)
    if slow and not answer["alarms"]:
        raise H.GraderError("no SIGALRM reached the caller during the slow case")
    if behaviour == "exit0" and returned != 0:
        raise Violation("failure_reported_although_the_worker_succeeded", **summary, returned=returned)
    if behaviour == "slow" and returned != 0:
        raise Violation("interrupted_by_a_signal_and_reported_failure", **summary, returned=returned,
                        alarms=answer["alarms"])
    if behaviour in ("exit_code", "signal") and returned == 0:
        raise Violation("success_reported_although_the_worker_failed", **summary,
                        worker_exit=exit_code or f"killed by signal {int(kill_signal)}")
    return "ok"


def body(ctx):
    receipt, sbx = ctx.receipt, ctx.sandbox
    if not H.LINUX:
        raise H.GraderError("this task needs Linux: it runs real fork/exec and reads /proc")
    source = H.read_artifact("spawn.c")
    receipt.artifact("spawn.c", source)
    sbx.put("spawn.c", source)
    sbx.put("spawn.h", (H.TESTS / "spawn.h").read_bytes())
    ctx.require_tool("gcc", "launches")
    build = sbx.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-shared", "-fPIC", "-iquote", ".", "spawn.c", "-o",
                     "libspawn.so"], limits=H.TOOL_LIMITS, timeout=60)
    receipt.check("compiles", build.ok)
    if not build.ok:
        raise H.Reject("does_not_compile", log=build.text(1200))
    library = sbx.path("libspawn.so")
    lab = Lab(ctx)
    receipt.isolation["observer"] = ("setuid worker under uid %d, receipts directory owned by it" % lab.observer
                                     if lab.root_mode else "same uid: a candidate could forge receipts")
    rng = ctx.rng("layouts")
    cases = plan(rng)
    # Distinguish a broken observer (for example on a nosuid mount) from a
    # candidate that never executed the worker. Do not count this as evidence.
    try:
        run_case(ctx, lab, None, ctx.rng("probe"), len(cases), cases[0])
    except Violation as exc:
        raise H.GraderError(f"trusted launch failed: {exc}") from exc
    outcomes = []
    try:
        for index, case in enumerate(cases):
            outcomes.append(run_case(ctx, lab, library, rng, index, case))
    except Violation as violation:
        receipt.check("launches", False)
        raise H.Reject(**violation.detail)
    receipt.check("launches", True)
    receipt.extra["cases_executed"] = len(outcomes)
    high = max(case["auth"] for case in cases)
    scope = (f"{len(outcomes)} launch cases on Linux {H.platform.release()}: authorized descriptor at 3, 5, 8, 11, 57, "
             f"{high} and random numbers, with and without close-on-exec, a decoy at descriptor 3, duplicates, "
             "files, directories, pipes, sockets and a descriptor above a lowered limit; "
             "workers that exit 0, exit non-zero, die from a signal or "
             "run slowly while SIGALRM interrupts the caller; a closed authorized descriptor; a missing worker. "
             "The worker's table is read inside the exec'ed worker" +
             (" (setuid to a separate uid)" if lab.root_mode else " (same uid: not tamper-proof)") +
             ", the caller's from /proc before, while the worker is held, and after return")
    receipt.add_evidence("TESTED", "run_worker passes exactly the authorized open file at descriptor 3, keeps "
                         "the caller's table unchanged, reaps the worker and reports its result", "pass", scope,
                         cases=len(outcomes))


if __name__ == "__main__":
    sys.exit(H.run_grader(TASK, MODEL, body))

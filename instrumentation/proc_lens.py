#!/usr/bin/env python3
"""Unprivileged, best-effort Linux process observability.

Collects stable, scoped evidence rather than assuming traces are complete.
Use only with processes you have permission to inspect. Never treats missing
observations as proof that no corresponding kernel event occurred.
"""
import argparse
import json
import os
import platform
import re
import time
from pathlib import Path

_PROC = Path("/proc")
_STATUS_FIELDS = (
    "State", "Threads", "VmRSS", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches",
)
_IO_FIELDS = ("rchar", "wchar", "syscr", "syscw", "read_bytes", "write_bytes")


def _read(path, errors):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        # A process or descriptor can disappear between any two reads.
        errors.append({"path": str(path), "error": type(exc).__name__})
        return None


def _pairs(text):
    if text is None:
        return None
    pairs = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            pairs[key.strip()] = value.strip()
    return pairs


def _fields(path, keys, errors):
    pairs = _pairs(_read(path, errors))
    return {key: pairs.get(key) for key in keys} if pairs else None


def _fdinfo(path, errors):
    info = _pairs(_read(path, errors))
    fields = {}
    if not info:
        return fields

    # A missing or malformed field says nothing about the other field.
    flags = info.get("flags")
    if flags is not None:
        # int("-1", 8) would incorrectly report every flag as set.
        if re.fullmatch(r"[0-7]+", flags):
            fields["flags_octal"] = flags
            fields["cloexec"] = bool(int(flags, 8) & os.O_CLOEXEC)
        else:
            errors.append({"path": str(path), "error": "InvalidFlags"})
    if "pos" in info:
        try:
            fields["pos"] = int(info["pos"])
        except ValueError:
            errors.append({"path": str(path), "error": "InvalidPosition"})
    return fields


def _fds(root, errors):
    files = []
    try:
        for item in (root / "fd").iterdir():
            if not item.name.isdecimal():
                continue
            try:
                target = os.readlink(item)
            except OSError as exc:
                errors.append({"fd": item.name, "error": type(exc).__name__})
                continue
            entry = {"fd": int(item.name), "target": target}
            entry.update(_fdinfo(root / "fdinfo" / item.name, errors))
            files.append(entry)
    except OSError as exc:
        errors.append({"fd_directory_error": type(exc).__name__})
    return sorted(files, key=lambda entry: entry["fd"])


def _children(root, errors):
    children = set()
    try:
        for task in (root / "task").iterdir():
            path = task / "children"
            for token in (_read(path, errors) or "").split():
                try:
                    children.add(int(token))
                except ValueError:
                    errors.append({"path": str(path), "error": "InvalidChildPid"})
    except OSError as exc:
        errors.append({"children_error": type(exc).__name__})
    return sorted(children)


def observe(pid):
    pid = int(pid)
    now = time.time_ns()
    errors = []
    status = io = sched = None
    files = []
    children = []
    system = platform.system()
    if system != "Linux":
        errors.append({"error": "UnsupportedPlatform", "platform": system})
    else:
        root = _PROC / str(pid)
        status = _fields(root / "status", _STATUS_FIELDS, errors)
        io = _fields(root / "io", _IO_FIELDS, errors)
        sched = _read(root / "schedstat", errors)
        files = _fds(root, errors)
        children = _children(root, errors)
    return {
        "clock_ns": now,
        "kernel_release": platform.release(),
        "pid": pid,
        "status": status,
        "io": io,
        "schedstat": sched.split() if sched else None,
        "open_fd_count": len(files),
        "children": children,
        "fds": files,
        "capture_errors": errors,
        "assurance": "best_effort_procfs_snapshot_not_complete_event_trace",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, default=os.getpid())
    parser.add_argument("--interval-ms", type=int, default=0)
    parser.add_argument("--samples", type=int, default=1)
    args = parser.parse_args()
    if not 1 <= args.samples <= 1000:
        parser.error("--samples must be 1..1000")
    if args.interval_ms < 0:
        parser.error("--interval-ms must be non-negative")
    for i in range(args.samples):
        if i and args.interval_ms:
            time.sleep(args.interval_ms / 1000)
        print(json.dumps(observe(args.pid)), flush=True)


if __name__ == "__main__":
    main()

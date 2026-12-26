#!/usr/bin/env python3
"""Copy harness/deltaos_harness.py into every tasks/*/tests/ (a verifier image only gets tests/).

  vendor_harness.py           write the copies
  vendor_harness.py --check   exit 1 if any copy differs from the source
"""
import argparse
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "harness" / "deltaos_harness.py"


def targets():
    tasks = ROOT / "tasks"
    if tasks.is_symlink():
        raise ValueError(f"refusing symlink: {tasks}")
    for task in sorted(tasks.iterdir()):
        if task.is_symlink():
            raise ValueError(f"refusing symlink: {task}")
        if task.is_dir():
            tests = task / "tests"
            if tests.is_symlink() or not tests.is_dir():
                raise ValueError(f"expected a tests directory: {tests}")
            target = tests / SOURCE.name
            if target.is_symlink() or (target.exists() and not target.is_file()):
                raise ValueError(f"expected a regular file: {target}")
            yield target


def replace_copy(target, data):
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        tmp = pathlib.Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            tmp.chmod(0o644)
            tmp.replace(target)
        finally:
            tmp.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--check", action="store_true", help="report stale copies without writing")
    args = parser.parse_args()
    try:
        if SOURCE.is_symlink() or not SOURCE.is_file():
            raise ValueError(f"expected a regular file: {SOURCE}")
        wanted = SOURCE.read_bytes()
        if not wanted:
            raise ValueError(f"empty harness: {SOURCE}")
        copies = list(targets())
        if not copies:
            raise ValueError("no tasks found")
        stale = [p for p in copies if not p.exists() or p.read_bytes() != wanted]
        if not args.check:
            for path in stale:
                replace_copy(path, wanted)
    except (OSError, ValueError) as exc:
        print(f"vendor_harness: {exc}", file=sys.stderr)
        return 1
    if args.check and stale:
        print("stale harness copies:", ", ".join(p.relative_to(ROOT).as_posix() for p in stale))
        return 1
    print(("checked" if args.check else "vendored"), len(copies), "copies;",
          len(stale), "stale" if args.check else "updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())

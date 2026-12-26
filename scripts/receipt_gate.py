#!/usr/bin/env python3
"""Refuse to go on unless a receipt really covers the file in front of you.

  receipt_gate.py RECEIPT.json ARTIFACT [ARTIFACT ...] [--require CLASS] ... [--allow-same-uid]

Exit 0 only if the receipt is schema-valid, has reward 1, is not a degraded run, was
produced under user ID (uid) separation with locked directories, lists exactly the
given files with matching sizes and SHA-256 digests, and carries passing evidence
of every required class. Use --allow-same-uid only for trusted local runs.

Meant as the step before a signature, for example:

  python3 scripts/receipt_gate.py receipt.json rpl_predicate.c \
      --require PROVED_WITHIN_MODEL --require KERNEL_ACCEPTED && shirudo build ...

A receipt is plain JSON. This gate checks that it matches the file; it cannot tell you
who wrote the receipt. Produce it yourself, or keep it somewhere you already trust.
"""
import argparse
import hashlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from validate_receipt import EVIDENCE_CLASSES, open_regular, read_receipt  # noqa: E402


def check_files(artifacts, filenames) -> list[str]:
    # Receipt names are unique by validation. Do not lose command-line duplicates
    # (including two different directories with the same file name) in a dict.
    recorded = {a["path"]: a for a in artifacts}
    given = {}
    for path in map(pathlib.Path, filenames):
        if path.name in given:
            return [f"duplicate artifact name {path.name!r}: {given[path.name]} and {path}"]
        given[path.name] = path
    errors = [f"missing artifact {name!r}" for name in sorted(recorded.keys() - given.keys())]
    errors += [f"unexpected artifact {name!r}" for name in sorted(given.keys() - recorded.keys())]
    if errors:
        return errors

    for name, path in given.items():
        expected = recorded[name]
        digest, size = hashlib.sha256(), 0
        try:
            with open_regular(path) as stream:
                while chunk := stream.read(1024 * 1024):
                    size += len(chunk)
                    if size > expected["bytes"]:
                        break
                    digest.update(chunk)
        except (OSError, ValueError) as exc:
            errors.append(f"cannot read artifact {name!r}: {exc}")
            continue
        if size != expected["bytes"]:
            errors.append(f"{name!r}: byte count does not match the receipt (expected {expected['bytes']})")
        elif digest.hexdigest() != expected["sha256"]:
            errors.append(f"{name!r}: SHA-256 digest does not match the receipt")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("receipt")
    parser.add_argument("artifacts", nargs="+")
    parser.add_argument("--require", action="append", default=[], choices=EVIDENCE_CLASSES)
    parser.add_argument("--allow-same-uid", action="store_true")
    args = parser.parse_args()
    receipt, refusals = read_receipt(args.receipt)
    if not refusals:
        if receipt["reward"] != 1:
            refusals.append("the receipt records a failed run")
        if receipt["degraded"]:
            refusals.append("the receipt comes from a degraded run (a required tool was missing)")
        isolation = receipt["isolation"]
        if isolation["mode"] == "uid-separated":
            if not isolation.get("uid") or isolation.get("trusted_dirs_locked") is not True:
                refusals.append("uid separation requires a non-root uid and locked trusted directories")
        elif not args.allow_same_uid:
            refusals.append("the grader did not run under uid separation")
        held = {e["class"] for e in receipt["evidence"] if e["status"] == "pass"}
        for cls in args.require:
            if cls not in held:
                refusals.append(f"no passing {cls} evidence")
    if not refusals:
        refusals = check_files(receipt["artifacts"], args.artifacts)
    for line in refusals:
        print("refused:", line)
    if not refusals:
        print(f"ok: {receipt['task_id']} {receipt['assurance']} {receipt['artifact_sha256'][:16]}")
    return 1 if refusals else 0


if __name__ == "__main__":
    sys.exit(main())

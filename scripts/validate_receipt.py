#!/usr/bin/env python3
"""Validate receipts against contracts/receipt.schema.json with the standard library only.

  validate_receipt.py RECEIPT.json [...]  (use /dev/stdin for a pipeline)

Check the schema, then check the verdict against the evidence and recompute the
artifact digest from the list of files. Use receipt_gate.py to check the files too.
"""
import argparse
import contextlib
import hashlib
import json
import math
import os
import pathlib
import re
import stat
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "contracts" / "receipt.schema.json").read_text())
# Ordered weakest to strongest, as in the one-file harness.
EVIDENCE_CLASSES = SCHEMA["properties"]["evidence"]["items"]["properties"]["class"]["enum"]
TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool,
         "number": (int, float), "null": type(None)}


def _is(value, name: str) -> bool:
    if name in ("integer", "number") and isinstance(value, bool):
        return False
    return isinstance(value, TYPES[name])


def problems(value, schema, where="receipt") -> list[str]:
    found = []
    if "const" in schema and value != schema["const"]:
        found.append(f"{where}: must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        found.append(f"{where}: {value!r} is not one of {schema['enum']}")
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is(value, name) for name in names):
            return found + [f"{where}: expected {' or '.join(names)}"]
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            found.append(f"{where}: does not match {schema['pattern']!r}")
        if len(value) < schema.get("minLength", 0):
            found.append(f"{where}: too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            found.append(f"{where}: too long")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            found.append(f"{where}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            found.append(f"{where}: above {schema['maximum']}")
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                found.append(f"{where}: missing {key}")
        for key, item in value.items():
            if not isinstance(key, str):
                found.append(f"{where}: keys must be strings")
                continue
            if "propertyNames" in schema:
                found += problems(key, schema["propertyNames"], f"{where} key {key!r}")
            if key in schema.get("properties", {}):
                found += problems(item, schema["properties"][key], f"{where}.{key}")
            elif "additionalProperties" in schema:
                found += problems(item, schema["additionalProperties"], f"{where}[{key!r}]")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            found += problems(item, schema["items"], f"{where}[{index}]")
    return found


def artifact_digest(artifacts) -> str:
    """Keep the version 1 encoding, including the empty list on early failures."""
    if len(artifacts) == 1:
        return artifacts[0]["sha256"]
    manifest = hashlib.sha256()
    for item in artifacts:
        manifest.update(f"{item['sha256']}  {item['path']}\n".encode())
    return manifest.hexdigest()


def validate(receipt) -> list[str]:
    found = problems(receipt, SCHEMA)
    if found:
        return found
    artifacts = receipt["artifacts"]
    paths = set()
    for i, item in enumerate(artifacts):
        if item["path"] in paths:
            found.append(f"receipt.artifacts[{i}].path: duplicate file name {item['path']!r}")
        paths.add(item["path"])
    if receipt["artifact_sha256"] != artifact_digest(artifacts):
        found.append("receipt.artifact_sha256: does not match the listed artifacts")
    if receipt["passed"] != (receipt["reward"] == 1):
        found.append("receipt: passed and reward disagree")
    if receipt["passed"]:
        if not artifacts:
            found.append("receipt: passed without an artifact")
        if not any(v is True for v in receipt["checks"].values()):
            found.append("receipt: passed without a true check")
        if any(v is False for v in receipt["checks"].values()):
            found.append("receipt: passed with a failed check")
        if any(e["status"] == "fail" for e in receipt["evidence"]):
            found.append("receipt: passed with failed evidence")
        held = [e["class"] for e in receipt["evidence"] if e["status"] == "pass"]
        if receipt["assurance"] not in held:
            found.append("receipt: assurance is not backed by passing evidence of that class")
        elif receipt["assurance"] != max(held, key=EVIDENCE_CLASSES.index):
            found.append("receipt: assurance must be the strongest passing evidence class")
        if receipt["counterexample"] is not None or receipt["error"] is not None:
            found.append("receipt: passed with a counterexample or an error")
    elif receipt["assurance"] == "REFUTED":
        if not receipt["counterexample"]:
            found.append("receipt: REFUTED without a counterexample")
        if receipt["error"] is not None:
            found.append("receipt: a grader error must be UNKNOWN, not REFUTED")
    elif receipt["assurance"] == "UNKNOWN":
        if receipt["error"] is None:
            found.append("receipt: UNKNOWN without a grader error")
        if receipt["counterexample"] is not None:
            found.append("receipt: UNKNOWN with a counterexample")
    else:
        found.append("receipt: a failed run must be REFUTED or UNKNOWN")
    return found


@contextlib.contextmanager
def open_regular(path):
    """Read the file itself, not a symlink, device or blocking pipe."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path}: not a regular file")
        yield stream


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _finite_number(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError(f"non-finite JSON number {text!r}")
    return number


def load_receipt(stream):
    """Decode a binary receipt stream without discarding duplicate keys or accepting infinities."""
    return json.loads(stream.read().decode("utf-8"), object_pairs_hook=_unique_keys,
                      parse_constant=_finite_number, parse_float=_finite_number)


def read_receipt(name, *, allow_stdin=False):
    """Only the validation CLI accepts a pipe. The gate always requires a regular file."""
    try:
        if allow_stdin and name == "/dev/stdin":
            receipt = load_receipt(sys.stdin.buffer)
        else:
            with open_regular(name) as stream:
                receipt = load_receipt(stream)
        return receipt, validate(receipt)
    except (OSError, ValueError, RecursionError) as exc:
        return None, [f"cannot read receipt: {exc}"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("receipts", nargs="+")
    args = parser.parse_args()
    bad = 0
    for name in args.receipts:
        _, found = read_receipt(name, allow_stdin=True)
        bad += bool(found)
        print(name, "OK" if not found else "INVALID")
        for item in found:
            print("   -", item)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

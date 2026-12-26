#!/usr/bin/env python3
"""Measure how egress candidates handle real connection attempts.

Build and load each candidate, attach it to a new Linux control group and compare
the grader's connect() results with the contract. Print JSON on standard output.
Run as root in a privileged container on a disposable virtual machine only.
"""
import argparse
import ipaddress
import json
import pathlib
import platform
import struct
import subprocess
import sys
import tempfile


def measure(work, checker, flows, want):
    answers = work / "answers.bin"
    probe = subprocess.run([checker, work / "prog.bpf.o", work / "cases.bin", answers],
                           input="".join("%d %d %d %d\n" % f for f in flows),
                           capture_output=True, text=True, timeout=120, check=True)
    try:
        seen = json.loads(probe.stdout)
    except ValueError as exc:
        raise ValueError(f"{work.name}: invalid kernel checker output: {probe.stderr[-500:]}") from exc
    if not isinstance(seen, dict):
        raise ValueError(f"{work.name}: expected a JSON object from the kernel checker")
    if not seen.get("loaded") or not seen.get("attached"):
        return {"loaded": bool(seen.get("loaded")), "stage": seen.get("stage", "attach")}
    got = seen.get("decisions")
    if (seen.get("bytecode_cases") != len(flows) or answers.stat().st_size != 4 * len(flows)
            or not isinstance(got, list) or len(got) != len(flows)
            or any(type(d) is not int or d not in (0, 1) for d in got)):
        raise ValueError(f"{work.name}: incomplete or invalid kernel measurements")
    wrong = [(f, w, g) for f, w, g in zip(flows, want, got, strict=True) if w != g]
    example = None
    if wrong:
        (uid, ip, port, proto), expected, actual = wrong[0]
        example = {"uid": uid, "ip": str(ipaddress.IPv4Address(ip)), "port": port, "proto": proto,
                   "contract": expected, "kernel": actual}
    return {"loaded": True, "connects": len(flows), "allowed": sum(got), "should_allow": sum(want),
            "wrongly_allowed": sum(g == 1 for _, _, g in wrong),
            "wrongly_denied": sum(g == 0 for _, _, g in wrong), "example": example}


def run(root):
    task = root / "tasks/egress-policy-delta"
    tests = task / "tests"
    if not (tests / "grade.py").is_file():
        raise ValueError(f"egress grader not found in {tests}")
    sys.path.insert(0, str(tests))
    import grade

    capable, why = grade.H.bpf_capable()
    if not capable:
        raise ValueError(f"kernel tests unavailable: {why}")
    flows = grade.kernel_flows()
    # The checker also runs the compiled policy on five integers per case.
    cases = [(*flow, int(flow == grade.BASELINE)) for flow in flows]
    case_data = b"".join(struct.pack("<5I", *case) for case in cases)
    want = [grade.contract(*case) for case in cases]
    candidates = [("reference", task / "solution/policy.c"), ("starter", task / "environment/policy.c")]
    candidates += [(p.name, p) for p in sorted((root / "qa/controls/egress-policy-delta").iterdir()) if p.suffix == ".c"]
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        checker = pathlib.Path(tmp) / "kc"
        subprocess.run(["gcc", "-O2", tests / "kernel_check.c", "-o", checker, "-lbpf", "-lelf", "-lz"],
                       check=True, timeout=120)
        for name, path in candidates:
            work = checker.parent / name
            work.mkdir()
            (work / "policy.c").write_bytes(path.read_bytes())
            (work / "bpf_adapter.c").write_bytes((tests / "bpf_adapter.c").read_bytes())
            try:
                subprocess.run(["clang", "-target", "bpf", "-ffreestanding", "-E", "-P", "policy.c", "-o", "candidate.i"],
                               cwd=work, check=True, timeout=60, capture_output=True)
                subprocess.run(["clang", *grade.H.bpf_cflags(), "-c", "bpf_adapter.c", "-o", "prog.bpf.o"],
                               cwd=work, check=True, timeout=120, capture_output=True)
            except subprocess.CalledProcessError as exc:
                print(f"{name}: {exc.stderr.decode(errors='replace')[-500:]}", file=sys.stderr)
                rows.append({"candidate": name, "loaded": False, "stage": "compile"})
                continue
            (work / "cases.bin").write_bytes(case_data)
            rows.append({"candidate": name, **measure(work, checker, flows, want)})
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=pathlib.Path, help="path to the DeltaOS Gym checkout")
    args = parser.parse_args()
    try:
        rows = run(args.root.resolve())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(json.dumps({"kernel_release": platform.release(), "machine": platform.machine(), "rows": rows}, indent=1))
    return 0 if all("connects" in row for row in rows) else 1


if __name__ == "__main__":
    sys.exit(main())

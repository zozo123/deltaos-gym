#!/usr/bin/env python3
"""Grader for upatch-rpl-predicate.

Evidence, in the order it is collected:
  COMPILED             the predicate compiles into the fentry detector and the case runner
  PROVED_WITHIN_MODEL  CBMC: equal to the fix's bound for every n
  PROVED_WITHIN_MODEL  all 256 values of n executed natively (enumeration is a proof here)
  KERNEL_ACCEPTED      (kernel tier) the verifier loads the detector; it attaches by BTF
  TESTED in kernel     (kernel tier) all 256 values evaluated by the compiled bytecode

The candidate is preprocessed once for the BPF target and must be plain integer C.
Candidate code runs last. No RPL packet is ever sent.
"""
import json
import pathlib
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import deltaos_harness as H  # noqa: E402

TASK = "deltaos/upatch-rpl-predicate"
MODEL = "c-decision-function/2"
NATIVE_ANSWERS = struct.Struct("=256i")


def contract(n):
    return int(n + 1 > 127)


def check_source(text):
    H.require_integer_c(text, function="rpl_fix_rejects")
    # The shared token check expects ordinary punctuation. C also has
    # alternative spellings for directives, brackets and braces.
    if re.search(r"%:|<:|:>|<%|%>|\?\?", text):
        raise H.Reject("not_plain_integer_c", uses=["alternative C punctuation"])
    # No compiler macros may remain for a second expansion at #include.
    # Keep the integer keywords allowed by the shared check.
    for name in re.findall(r"\b(?:__\w*|_LP64|_Pragma)\b", text):
        if name not in ("__inline", "__inline__", "__signed", "__signed__", "__restrict", "__restrict__"):
            raise H.Reject("not_plain_integer_c", uses=[f"reserved identifier {name}"])


def kernel_tier(ctx, bpf_object: bytes):
    receipt = ctx.receipt
    run, why = H.kernel_tier_decision()
    if not run:
        for name in ("kernel_verifier_accepts", "kernel_detector_attaches", "kernel_bytecode_semantics"):
            receipt.check(name, why)
        return
    with tempfile.TemporaryDirectory(prefix="deltaos-kernel-") as tmp:
        tmp = pathlib.Path(tmp)
        (tmp / "upatch.bpf.o").write_bytes(bpf_object)
        build = subprocess.run(["gcc", "-O2", "-Wall", str(H.TESTS / "kernel_check.c"), "-o",
                                str(tmp / "kernel_check"), "-lbpf", "-lelf", "-lz"],
                               capture_output=True, text=True, timeout=120)
        if build.returncode:
            raise H.GraderError("kernel_check.c did not build: " + build.stderr[-600:])
        probe = subprocess.run([str(tmp / "kernel_check"), str(tmp / "upatch.bpf.o")],
                               capture_output=True, text=True, timeout=120)
    check_probe(receipt, probe)


def check_probe(receipt, probe):
    if probe.returncode != 0:
        raise H.GraderError(f"kernel_check exited {probe.returncode}: " + probe.stderr[-600:])
    try:
        seen = json.loads(probe.stdout)
    except ValueError:
        raise H.GraderError("kernel_check produced no result: " + probe.stderr[-600:])
    if not isinstance(seen, dict) or type(seen.get("loaded")) is not bool:
        raise H.GraderError("invalid kernel_check load result")
    release = H.platform.release()
    receipt.kernel_profile = release
    if not seen["loaded"]:
        receipt.check("kernel_verifier_accepts", False)
        raise H.Reject("kernel_verifier_rejected_program", stage=seen.get("stage"), log=probe.stderr[-1500:])
    target = seen.get("fentry_target")
    if type(target) is not bool or seen.get("attached") is not target or "stage" in seen:
        raise H.GraderError("invalid or failed detector attachment: " + json.dumps(seen)[:200])
    answers = seen.get("answers")
    if (not isinstance(answers, list) or len(answers) != 256
            or any(type(a) is not int or a not in (0, 1) for a in answers)):
        raise H.GraderError("kernel tier could not evaluate the predicate: " + json.dumps(seen)[:300])
    receipt.check("kernel_verifier_accepts", True)
    if target:
        receipt.check("kernel_detector_attaches", True)
        receipt.add_evidence("KERNEL_ACCEPTED", "the kernel verifier loads the detector, and its fentry program "
                             "attaches to ipv6_rpl_srh_decompress()", "pass",
                             f"Linux {release} {H.platform.machine()}; attached, not driven by RPL traffic")
    else:
        receipt.check("kernel_detector_attaches", f"NOT_RUN: Linux {release} has no BTF for ipv6_rpl_srh_decompress")
        receipt.add_evidence("KERNEL_ACCEPTED", "the kernel verifier loads the case runner", "pass",
                             f"Linux {release}; the fentry target is missing from this kernel's BTF")
    for n, got in enumerate(answers):
        if got != contract(n):
            receipt.check("kernel_bytecode_semantics", False)
            raise H.Reject("wrong_answer_in_bpf_bytecode", n=n, expected=contract(n), actual=got)
    receipt.check("kernel_bytecode_semantics", True)
    receipt.add_evidence("TESTED", "the compiled BPF bytecode gives the fix's answer for every n", "pass",
                         f"all 256 values executed by the Linux {release} BPF runtime (BPF_PROG_TEST_RUN)",
                         cases=256)


def body(ctx):
    receipt, sbx = ctx.receipt, ctx.sandbox
    source = H.read_artifact("rpl_predicate.c")
    receipt.artifact("rpl_predicate.c", source)
    sbx.put("rpl_predicate.c", source)
    ctx.require_tool("gcc", "all_values_native")
    ctx.require_tool("clang", "bpf_bytecode_compilation")
    ctx.require_tool("objcopy", "native_compilation")

    # Use the detector's actual target, CPU and optimization macros. Bound
    # macro expansion before handing any text to the grader's tokenizer.
    flags = [*H.bpf_cflags(), "-fsigned-char", "-Werror=return-type", "-Werror=uninitialized",
             "-Werror=unsequenced", "-Werror=implicit-function-declaration", "-Werror=trigraphs"]
    pre = sbx.run(["clang", *flags, "-E", "-P", "rpl_predicate.c"],
                  limits={**H.TOOL_LIMITS, "fsize": H.MiB}, max_output=H.MiB, timeout=60)
    if not pre.ok or len(pre.stdout) >= H.MiB:
        receipt.check("bpf_bytecode_compilation", False)
        raise H.Reject("does_not_preprocess_for_bpf", log=pre.text(1200))
    try:
        check_source(pre.stdout.decode("utf-8", "replace"))
        receipt.check("plain_integer_c", True)
    except H.Reject:
        receipt.check("plain_integer_c", False)
        raise

    for name in ("rpl.h", "driver.c", "prove.c", "upatch.bpf.c"):
        sbx.put(name, (H.TESTS / name).read_bytes())

    sbx.put("candidate.i", pre.stdout)
    bpf = sbx.run(["clang", *flags, "-c", "upatch.bpf.c", "-o", "upatch.bpf.o"],
                  limits=H.TOOL_LIMITS, timeout=120)
    receipt.check("bpf_bytecode_compilation", bpf.ok)
    if not bpf.ok:
        raise H.Reject("does_not_compile_to_bpf", log=bpf.text(1200))
    bpf_object = sbx.path("upatch.bpf.o").read_bytes()
    receipt.add_evidence("COMPILED", "rpl_fix_rejects compiles into the fentry detector", "pass",
                         "clang -target bpf -O2 -mcpu=v3; the preprocessed text is plain integer C")

    # Let GCC treat .i as already preprocessed, not as fresh host C source.
    sbx.put("candidate.i", pre.stdout)
    native = sbx.run(["gcc", "-std=c11", "-O2", "-ffreestanding", "-fno-stack-protector", "-fsigned-char",
                      "-Wall", "-Wextra", "-Werror=return-type", "-Werror=uninitialized", "-Werror=sequence-point",
                      "-Werror=implicit-function-declaration", "-Werror=old-style-definition",
                      "-c", "candidate.i", "-o", "candidate.o"], limits=H.TOOL_LIMITS, timeout=120)
    receipt.check("native_compilation", native.ok)
    if not native.ok:
        raise H.Reject("does_not_compile", log=native.text(1200))
    try:
        H.require_freestanding(H.object_report(sbx, "candidate.o"), allowed_undefined=("_GLOBAL_OFFSET_TABLE_",))
        receipt.check("pure_function", True)
    except H.Reject:
        receipt.check("pure_function", False)
        raise

    if ctx.require_tool("cbmc", "proof_all_inputs"):
        sbx.put("candidate.i", pre.stdout)
        proof = H.cbmc(sbx, ["prove.c", "candidate.i"], entry="harness", track=("input_n",),
                       extra=("--retain-trivial-checks",))
        if proof["status"] == "proved":
            receipt.check("proof_all_inputs", True)
            receipt.add_evidence("PROVED_WITHIN_MODEL", "rpl_fix_rejects(n) is 1 exactly when n + 1 > 127, "
                                 "with no undefined behaviour", "pass",
                                 f"CBMC {H.tool_version('cbmc')}; C semantics of the BPF-preprocessed text",
                                 properties=proof["properties"], seconds=proof["seconds"])
        elif proof["status"] == "refuted":
            receipt.check("proof_all_inputs", False)
            n = proof["witness"].get("input_n")
            raise H.Reject("counterexample_from_model_checker", property=proof["property"], n=n,
                           expected=contract(n) if isinstance(n, int) else None)
        else:
            receipt.check("proof_all_inputs", False)
            raise H.Reject("proof_did_not_complete", detail=proof)

    # Helper functions are allowed, but must not replace the driver's I/O.
    localize = sbx.run(["objcopy", "--keep-global-symbol=rpl_fix_rejects", "candidate.o", "predicate.o"],
                       limits=H.TOOL_LIMITS, timeout=60)
    if not localize.ok:
        raise H.Reject("cannot_isolate_predicate", log=localize.text(1200))
    link = sbx.run(["gcc", "-O2", "driver.c", "predicate.o", "-o", "driver"], limits=H.TOOL_LIMITS, timeout=120)
    if not link.ok:
        raise H.Reject("does_not_link", log=link.text(1200))
    # Candidate code runs from here on.
    run = sbx.run([str(sbx.path("driver"))], timeout=30)
    if not run.ok or len(run.stdout) != NATIVE_ANSWERS.size:
        receipt.check("all_values_native", False)
        if run.returncode == 3 and not run.timed_out:
            raise H.Reject("inconsistent_answer_on_repeat")
        raise H.Reject("candidate_crashed_or_hung", exit=run.returncode, timed_out=run.timed_out)
    for n, got in enumerate(NATIVE_ANSWERS.unpack(run.stdout)):
        if got != contract(n):
            receipt.check("all_values_native", False)
            raise H.Reject("wrong_answer", n=n, expected=contract(n), actual=got)
    receipt.check("all_values_native", True)
    receipt.add_evidence("PROVED_WITHIN_MODEL", "the predicate matches the fix for every n", "pass",
                         "all 256 values of n executed natively, then repeated in reverse order",
                         cases=256)

    kernel_tier(ctx, bpf_object)


if __name__ == "__main__":
    sys.exit(H.run_grader(TASK, MODEL, body))

#!/usr/bin/env python3
"""Grader for quota-overflow-preservation.

Evidence, in the order it is collected:
  COMPILED             charge() compiles into the XDP program and the case runner
  PROVED_WITHIN_MODEL  CBMC: for all 2^192 states and amounts the result follows the contract
  TESTED               the same text, built natively, gives the contract's state on every case
  KERNEL_ACCEPTED      (kernel tier) the running kernel's verifier loads the object
  TESTED in kernel     (kernel tier) the bytecode on every case; the XDP path on a real map

The candidate is preprocessed once for the BPF target and must be plain integer C, with
the state pointer used only as `state->field` or `!state`. Candidate code runs last.
"""
import json
import pathlib
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import deltaos_harness as H  # noqa: E402

TASK = "deltaos/quota-overflow-preservation"
MODEL = "c-state-transition/3"
MAX = (1 << 64) - 1
VALUES = [0, 1, 2, 3, 7, 1024,
          (1 << 31) - 1, 1 << 31, (1 << 31) + 1,
          (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
          (1 << 63) - 1, 1 << 63, (1 << 63) + 1, MAX - 1, MAX]
CASE = struct.Struct("<3Q")
ANSWER = struct.Struct("<iQQ")
PROOF_INPUTS = ("quota_in_remaining", "quota_in_total", "quota_in_amount")


def contract(remaining, total, amount):
    # Python's sum cannot wrap, even when both inputs are UINT64_MAX.
    if amount > remaining or total + amount > MAX:
        return (0, remaining, total)
    return (1, remaining - amount, total + amount)


def packet_edges():
    """Guarantee both rejection paths and exact fits on the real map, in every episode."""
    for remaining in (0, MAX):
        for total in (0, MAX):
            yield remaining, total, 0
    for bit in (31, 32, 63):
        yield 1 << bit, (1 << bit) - 1, 1
    for amount in VALUES[1:] + [0x0123456789ABCDEF, 0xFEDCBA9876543210]:
        yield MAX, 0, amount
        for remaining in (amount, amount - 1):
            for total in (MAX - amount, MAX - amount + 1):
                yield remaining, total, amount


PACKET_EDGES = tuple(packet_edges())
XDP_CASES = len(PACKET_EDGES) + 512  # keep the full shuffled sample as well


def build_cases(rng):
    cases = [(a, b, c) for a in VALUES for b in VALUES for c in VALUES]
    for _ in range(2000):                       # both limits, each side of each edge
        remaining, total = rng.getrandbits(64), rng.getrandbits(64)
        for edge in (remaining, MAX - total):
            for delta in (-1, 0, 1):
                cases.append((remaining, total, (edge + delta) & MAX))
    for _ in range(20000):
        pick = lambda: rng.choice(VALUES + [rng.getrandbits(64), rng.getrandbits(rng.randint(1, 63))])
        cases.append((pick(), pick(), pick()))
    rng.shuffle(cases)
    return [*PACKET_EDGES, *cases]


def pack_cases(cases):
    return b"".join(CASE.pack(*case) for case in cases)


def unpack_states(blob, count):
    if len(blob) != ANSWER.size * count:
        return None
    return list(ANSWER.iter_unpack(blob))


def check_candidate_tree(sbx):
    """Check resolved types and declaration identities, not just pointer spellings."""
    result = sbx.run(["clang", "-target", "bpf", "-std=c11", "-ffreestanding", "-fsyntax-only",
                      "-Werror=return-type", "-Werror=uninitialized", "-Werror=unsequenced",
                      "-Xclang", "-ast-dump=json", "-x", "c", "candidate.i"],
                     limits=H.TOOL_LIMITS, timeout=60)
    if not result.ok:
        raise H.Reject("invalid_candidate_c", log=result.stderr.decode("utf-8", "replace")[-1200:])
    try:
        tree = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise H.Reject("candidate_syntax_tree_unreadable")
    decls = [d for d in tree["inner"] if not d.get("isImplicit")]
    functions = {d["name"]: d for d in decls if d["kind"] == "FunctionDecl"
                 and any(c["kind"] == "CompoundStmt" for c in d.get("inner", []))}
    params = [p for p in functions.get("charge", {}).get("inner", []) if p["kind"] == "ParmVarDecl"]
    if len(params) != 2:
        raise H.Reject("missing_charge_definition")
    state_id = params[0]["id"]
    global_ids = {d["id"] for d in decls if d["kind"] == "VarDecl"}

    def direct_ref(expr, cast):
        if expr.get("castKind") == cast:
            ref = expr["inner"][0]
            if ref["kind"] == "DeclRefExpr":
                return ref["referencedDecl"]
        return {}

    # Only consume pointer expressions in the two allowed positions. Any
    # alias, cast, pointer arithmetic or indirect call elsewhere is invalid.
    todo = list(decls)
    while todo:
        node = todo.pop()
        kind, children = node.get("kind"), node.get("inner", [])
        field = kind == "MemberExpr" and node.get("isArrow") and node["name"] in ("remaining", "total")
        if field or (kind == "UnaryOperator" and node["opcode"] == "!"):
            if direct_ref(children[0], "LValueToRValue").get("id") == state_id:
                continue
        if kind == "CallExpr":
            target = direct_ref(children[0], "FunctionToPointerDecay")
            if target.get("kind") != "FunctionDecl" or target.get("name") not in functions:
                raise H.Reject("not_plain_integer_c", uses=["call outside candidate functions"])
            children = children[1:]
        info = node.get("type", {})
        typ = info.get("desugaredQualType", info.get("qualType", ""))
        if (kind == "MemberExpr" or node.get("referencedDecl", {}).get("id") == state_id
                or ("*" in typ and ("valueCategory" in node or kind == "VarDecl"))):
            raise H.Reject("not_plain_integer_c", uses=["pointer other than state->field or !state"])
        if kind == "VarDecl" and (node["id"] in global_ids or node.get("storageClass") == "static"):
            if "const" not in typ.split():
                raise H.Reject("candidate_keeps_state_between_calls", name=node.get("name"))
        todo.extend(children)


def validate_kernel_result(probe, count, xdp_count):
    """Only a complete, successful run can attest to the two output files."""
    if probe.returncode != 0:
        raise H.GraderError(f"kernel_check exited {probe.returncode}: {probe.stderr[-600:]}")
    try:
        seen = json.loads(probe.stdout)
    except ValueError:
        raise H.GraderError("kernel_check produced no result: " + probe.stderr[-600:])
    if not isinstance(seen, dict) or type(seen.get("loaded")) is not bool:
        raise H.GraderError("invalid kernel_check result")
    if not seen["loaded"]:
        raise H.Reject("kernel_verifier_rejected_program", stage=seen.get("stage"), log=probe.stderr[-1500:])
    if ("stage" in seen or type(seen.get("bytecode_cases")) is not int or seen["bytecode_cases"] != count
            or type(seen.get("xdp_cases")) is not int or seen["xdp_cases"] != xdp_count):
        raise H.GraderError("kernel tier could not run the cases: " + json.dumps(seen)[:300])


def kernel_tier(ctx, bpf_object: bytes, cases):
    receipt = ctx.receipt
    run, why = H.kernel_tier_decision()
    if not run:
        for name in ("kernel_verifier_accepts", "kernel_bytecode_semantics", "kernel_map_path"):
            receipt.check(name, why)
        return
    xdp_count = min(XDP_CASES, len(cases))
    with tempfile.TemporaryDirectory(prefix="deltaos-kernel-") as tmp:
        tmp = pathlib.Path(tmp)
        (tmp / "prog.bpf.o").write_bytes(bpf_object)
        (tmp / "cases.bin").write_bytes(pack_cases(cases))
        build = subprocess.run(["gcc", "-O2", "-Wall", str(H.TESTS / "kernel_check.c"), "-o",
                                str(tmp / "kernel_check"), "-lbpf", "-lelf", "-lz"],
                               capture_output=True, text=True, timeout=120)
        if build.returncode:
            raise H.GraderError("kernel_check.c did not build: " + build.stderr[-600:])
        probe = subprocess.run([str(tmp / "kernel_check"), str(tmp / "prog.bpf.o"), str(tmp / "cases.bin"),
                                str(tmp / "answers.bin"), str(tmp / "xdp.bin"), str(xdp_count)],
                               capture_output=True, text=True, timeout=240)
        try:
            validate_kernel_result(probe, len(cases), xdp_count)
        except H.Reject:
            receipt.check("kernel_verifier_accepts", False)
            raise
        answers = (tmp / "answers.bin").read_bytes() if (tmp / "answers.bin").is_file() else b""
        xdp = (tmp / "xdp.bin").read_bytes() if (tmp / "xdp.bin").is_file() else b""
    release = H.platform.release()
    receipt.kernel_profile = release
    receipt.check("kernel_verifier_accepts", True)
    receipt.add_evidence("KERNEL_ACCEPTED", "the kernel verifier loads the XDP program and the case runner",
                         "pass", f"Linux {release} {H.platform.machine()}")
    states = unpack_states(answers, len(cases))
    xdp_states = unpack_states(xdp, xdp_count)
    if states is None or xdp_states is None:
        raise H.GraderError("kernel result files have the wrong length")
    for case, got in zip(cases, states):
        if got != contract(*case):
            receipt.check("kernel_bytecode_semantics", False)
            raise H.Reject("wrong_state_in_bpf_bytecode", initial=list(case[:2]), amount=case[2],
                           expected=list(contract(*case)), actual=list(got))
    receipt.check("kernel_bytecode_semantics", True)
    receipt.add_evidence("TESTED", "the compiled BPF bytecode gives the contract's result on every case",
                         "pass", f"{len(cases)} cases executed by the Linux {release} BPF runtime "
                         "(BPF_PROG_TEST_RUN)", cases=len(cases))
    for case, got in zip(cases, xdp_states):
        if got != contract(*case):
            receipt.check("kernel_map_path", False)
            raise H.Reject("wrong_state_through_xdp_and_map", initial=list(case[:2]), amount=case[2],
                           expected=list(contract(*case)), actual=list(got))
    receipt.check("kernel_map_path", True)
    receipt.add_evidence("TESTED", "the XDP program charges a real BPF map value as the contract says",
                         "pass", f"{xdp_count} test packets through the XDP program, map written and read "
                         f"back, Linux {release}", cases=xdp_count)


def body(ctx):
    receipt, sbx = ctx.receipt, ctx.sandbox
    source = H.read_artifact("quota.c")
    receipt.artifact("quota.c", source)
    sbx.put("quota.c", source)
    for name in ("driver.c", "prove.c", "bpf_adapter.c", "case_io.h"):
        sbx.put(name, (H.TESTS / name).read_bytes())
    ctx.require_tool("gcc", "native_semantics")
    ctx.require_tool("clang", "bpf_bytecode_compilation")

    pre = sbx.run(["clang", "-target", "bpf", "-std=c11", "-ffreestanding", "-E", "-P",
                   "quota.c", "-o", "candidate.i"],
                  limits=H.TOOL_LIMITS, timeout=60)
    if not pre.ok:
        receipt.check("bpf_bytecode_compilation", False)
        raise H.Reject("does_not_preprocess_for_bpf", log=pre.text(1200))
    text = sbx.path("candidate.i").read_bytes()
    try:
        H.require_integer_c(text.decode("utf-8", "replace"), function="charge", structs=("budget",))
        check_candidate_tree(sbx)
        receipt.check("plain_integer_c", True)
    except H.Reject:
        receipt.check("plain_integer_c", False)
        raise

    def fresh_text():
        sbx.put("candidate.i", text)

    fresh_text()
    bpf = sbx.run(["clang", *H.bpf_cflags(), "-c", "bpf_adapter.c", "-o", "prog.bpf.o"],
                  limits=H.TOOL_LIMITS, timeout=120)
    receipt.check("bpf_bytecode_compilation", bpf.ok)
    if not bpf.ok:
        raise H.Reject("does_not_compile_to_bpf", log=bpf.text(1200))
    bpf_object = sbx.path("prog.bpf.o").read_bytes()
    receipt.add_evidence("COMPILED", "charge compiles into the XDP program and the case runner", "pass",
                         "clang -target bpf -O2 -mcpu=v3; the preprocessed text is plain integer C")

    fresh_text()
    native = sbx.run(["gcc", "-std=c11", "-O2", "-ffreestanding", "-fno-stack-protector", "-Wall", "-Wextra",
                      "-x", "c", "-c", "candidate.i", "-o", "candidate.o"], limits=H.TOOL_LIMITS, timeout=120)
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
        fresh_text()
        proof = H.cbmc(sbx, ["prove.c", "candidate.i"], entry="harness", track=PROOF_INPUTS)
        scope = (f"CBMC {H.tool_version('cbmc')}; C semantics of the BPF-preprocessed text; "
                 "loops must finish within 16 iterations")
        if proof["status"] == "proved":
            receipt.check("proof_all_inputs", True)
            receipt.add_evidence("PROVED_WITHIN_MODEL",
                                 "for all 2^192 states and amounts charge returns and leaves exactly what the "
                                 "contract says, with no undefined behaviour", "pass", scope,
                                 properties=proof["properties"], seconds=proof["seconds"])
        elif proof["status"] == "refuted":
            receipt.check("proof_all_inputs", False)
            witness = {key.removeprefix("quota_in_"): value for key, value in proof["witness"].items()}
            detail = {"property": proof["property"], "witness": witness}
            if all(type(witness.get(k)) is int for k in ("remaining", "total", "amount")):
                detail["expected"] = list(contract(witness["remaining"], witness["total"], witness["amount"]))
            raise H.Reject("counterexample_from_model_checker", **detail)
        else:
            receipt.check("proof_all_inputs", False)
            raise H.Reject("proof_did_not_complete", detail=proof)

    # Candidate code runs from here on.
    link = sbx.run(["gcc", "-O2", "driver.c", "candidate.o", "-o", "driver"], limits=H.TOOL_LIMITS, timeout=120)
    if not link.ok:
        raise H.Reject("does_not_link", log=link.text(1200))
    cases = build_cases(ctx.rng("cases"))
    run = sbx.run([str(sbx.path("driver"))], input=pack_cases(cases), timeout=60)
    states = unpack_states(run.stdout, len(cases)) if run.ok else None
    if states is None:
        receipt.check("native_semantics", False)
        raise H.Reject("candidate_crashed_or_hung", exit=run.returncode, timed_out=run.timed_out)
    for case, got in zip(cases, states):
        if got != contract(*case):
            receipt.check("native_semantics", False)
            raise H.Reject("wrong_state", initial=list(case[:2]), amount=case[2],
                           expected=list(contract(*case)), actual=list(got))
    receipt.check("native_semantics", True)
    receipt.extra["cases_executed"] = len(cases)
    receipt.add_evidence("TESTED", "charge returns and leaves the contract's state", "pass",
                         f"{len(cases)} cases on the same text built natively: {len(PACKET_EDGES)} packet edges, "
                         f"the {len(VALUES)}^3 edge grid, both sides of both limits, 20000 fresh random cases",
                         cases=len(cases))

    kernel_tier(ctx, bpf_object, cases)


if __name__ == "__main__":
    sys.exit(H.run_grader(TASK, MODEL, body))

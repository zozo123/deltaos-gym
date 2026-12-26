"""Task-specific checks in addition to the shared integer C and object checks."""
import json
import re
import struct

import deltaos_harness as H


def require_policy(sbx, text):
    """Check the candidate alone, without any adapter declarations in scope."""
    H.require_integer_c(text, function="policy_decide")
    # No residual directive spellings or compiler names that could expand when
    # candidate.i is included again. Also reserves the proof's __case_* names.
    if re.search(r"%:|\?\?[=/(')!<>-]|\b(?:__\w*|_LP64|_Pragma)\b", text):
        raise H.Reject("not_plain_integer_c", uses=["reserved identifier or directive"])

    # The token filter cannot distinguish multiplication from a pointer type,
    # or a direct call from a call through a cast. Inspect Clang's syntax tree
    # before optimization can erase a declaration or an unreachable call.
    check = sbx.run(["clang", "-target", "bpf", "-std=c11", "-ffreestanding", "-pedantic-errors",
                     "-Werror=return-type", "-Werror=uninitialized", "-Werror=unsequenced",
                     "-Xclang", "-ast-dump=json", "-fsyntax-only", "-x", "c", "candidate.i"],
                    limits=H.TOOL_LIMITS, timeout=60)
    if not check.ok:
        raise H.Reject("invalid_policy_source", log=check.stderr.decode("utf-8", "replace")[-1200:])
    try:
        tree = json.loads(check.stdout)
    except (ValueError, RecursionError):
        raise H.Reject("policy_syntax_tree_too_large")
    declarations = [d for d in tree["inner"] if not d.get("isImplicit")]
    defined = {d["name"] for d in declarations if d["kind"] == "FunctionDecl"
               and any(child["kind"] == "CompoundStmt" for child in d.get("inner", []))}
    if "policy_decide" not in defined or "harness" in defined:
        raise H.Reject("invalid_policy_entry_point")

    pending = [(d, True) for d in declarations]
    while pending:
        node, global_scope = pending.pop()
        kind = node.get("kind")
        children = node.get("inner", [])
        typ = node.get("type", {})
        name = typ.get("desugaredQualType", typ.get("qualType", ""))
        if "*" in name or "[" in name:
            raise H.Reject("not_plain_integer_c", uses=["pointer or array type"])
        if kind == "VarDecl" and (global_scope or node.get("storageClass") == "static"):
            if "const" not in name.split():
                raise H.Reject("candidate_keeps_state_between_calls", variable=node["name"])
        if kind == "CallExpr":
            # Only the compiler's implicit conversion of a named function to
            # a pointer at a direct call is allowed. Check all arguments too.
            callee, *children = children
            ref = callee["inner"][0].get("referencedDecl", {}) if callee.get("inner") else {}
            if (callee.get("castKind") != "FunctionToPointerDecay" or
                    ref.get("kind") != "FunctionDecl" or ref.get("name") not in defined):
                raise H.Reject("candidate_calls_outside_itself")
        pending.extend((child, False) for child in children)


def require_bpf_object(sbx):
    """Check the actual calls even when the optional kernel tier is off."""
    H.require_freestanding(H.object_report(sbx, "prog.bpf.o"))
    sections = {".text": "functions.bin", "cgroup/connect4": "connect.bin", "syscall": "runner.bin"}
    dump = sbx.run(["llvm-objcopy", *(f"--dump-section={k}={v}" for k, v in sections.items()),
                    "prog.bpf.o", "copy.bpf.o"], limits=H.TOOL_LIMITS)
    if not dump.ok:
        raise H.Reject("cannot_inspect_bpf_programs", log=dump.text(600))

    # BPF call: opcode, source/destination registers, offset, immediate.
    # Source register 1 denotes a local subprogram. The only kernel helper
    # in the adapter is get_current_uid_gid (15), once in the connect hook.
    for section, path in sections.items():
        code = sbx.path(path).read_bytes()
        if not code or len(code) % 8:
            raise H.Reject("invalid_bpf_section", section=section)
        helpers = []
        for op, regs, offset, imm in struct.iter_unpack("<BBhi", code):
            if op == 0x85 and offset == 0 and regs == 0x10:
                continue
            if op == 0x85 and offset == 0 and regs == 0:
                helpers.append(imm)
            elif op in (0x85, 0x8D):
                raise H.Reject("unexpected_bpf_call", section=section)
        if helpers != ([15] if section == "cgroup/connect4" else []):
            raise H.Reject("unexpected_bpf_helpers", section=section, helpers=helpers[:8])

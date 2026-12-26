#!/usr/bin/env python3
"""Grader for probe-design: an exact oracle on fixed, directed and fresh random instances.

The candidate's solver runs only in the sandbox (python3 -I, scrubbed environment, as
another user when the grader is root). Answers are validated field by field and type by
type, then compared with an oracle that enumerates every feasible probe set.
"""
import itertools
import json
import pathlib
import reprlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import deltaos_harness as H  # noqa: E402

TASK = "deltaos/probe-design"
MODEL = "finite-experiment-design/3"
SOLVER_SECONDS = 90
OUTPUT_LIMIT = H.MiB
SOLVER_LIMITS = {"cpu": SOLVER_SECONDS, "as": 4096 * H.MiB, "fsize": OUTPUT_LIMIT + 1, "nofile": 256}


def validate_case(case):
    """A bad generated case is a grader error, not a candidate failure."""
    hyps, probes = case["hypotheses"], case["probes"]
    names = [p["name"] for p in probes]
    if not hyps or any(type(n) is not str for n in [*hyps, *names]):
        raise ValueError("expected at least one cause and string names")
    if len(set(hyps)) != len(hyps) or len(set(names)) != len(names):
        raise ValueError("duplicate cause or probe name")
    for n in (case["budget"], case["max_probes"], *(p["cost"] for p in probes)):
        if type(n) is not int or n < 0:
            raise ValueError("costs and limits must be nonnegative integers")
    for p in probes:
        if set(p["readings"]) != set(hyps):
            raise ValueError("each probe needs readings for exactly the given causes")
        for values in p["readings"].values():
            if type(values) is not list or not values or any(type(v) is not int for v in values):
                raise ValueError("expected nonempty lists of integer readings")


def oracle(case):
    """Cheapest set of probes that separates every pair; ties: fewer probes, then names."""
    validate_case(case)
    hyps = case["hypotheses"]
    probes = case["probes"]
    pairs = list(itertools.combinations(range(len(hyps)), 2))
    separates = []
    for probe in probes:
        mask = 0
        for bit, (a, b) in enumerate(pairs):
            if not set(probe["readings"][hyps[a]]) & set(probe["readings"][hyps[b]]):
                mask |= 1 << bit
        separates.append(mask)
    everything = (1 << len(pairs)) - 1
    best = None
    for size in range(0, min(case["max_probes"], len(probes)) + 1):
        for chosen in itertools.combinations(range(len(probes)), size):
            cost = sum(probes[i]["cost"] for i in chosen)
            if cost > case["budget"]:
                continue
            covered = 0
            for i in chosen:
                covered |= separates[i]
            if covered != everything:
                continue
            key = (cost, size, sorted(probes[i]["name"] for i in chosen))
            if best is None or key < best:
                best = key
    return {"selected": None} if best is None else {"selected": best[2], "cost": best[0]}


def probe(name, cost, readings):
    return {"name": name, "cost": cost, "readings": readings}


def directed_cases():
    two = ["a", "b"]
    three = ["a", "b", "c"]
    tradeoff = [probe("solo", 5, {"a": [0], "b": [1], "c": [2]}),
                probe("left", 1, {"a": [0], "b": [1], "c": [1]}),
                probe("right", 1, {"a": [0], "b": [0], "c": [1]})]
    large = 2**53  # large and large + 1 round to the same Python float
    return [
        # the three v0.5 cases
        {"hypotheses": two, "budget": 5, "max_probes": 2,
         "probes": [probe("eBPF", 3, {"a": [0, 1], "b": [1, 2]}), probe("ptrace", 4, {"a": [0], "b": [1]})]},
        {"hypotheses": two, "budget": 2, "max_probes": 1,
         "probes": [probe("only", 2, {"a": [1, 2], "b": [2, 3]})]},
        {"hypotheses": ["a", "b", "c"], "budget": 7, "max_probes": 1,
         "probes": [probe("all_one", 1, {"a": [0], "b": [0], "c": [0]}),
                    probe("pair_a", 2, {"a": [0], "b": [1], "c": [1]}),
                    probe("pair_b", 2, {"a": [1], "b": [0], "c": [1]})]},
        # one hypothesis: nothing to separate, the empty set at cost 0
        {"hypotheses": ["only"], "budget": 5, "max_probes": 2, "probes": [probe("p", 1, {"only": [0]})]},
        # no probes at all
        {"hypotheses": two, "budget": 5, "max_probes": 3, "probes": []},
        # max_probes 0
        {"hypotheses": two, "budget": 5, "max_probes": 0, "probes": [probe("p", 1, {"a": [0], "b": [1]})]},
        # readings always overlap: no solution
        {"hypotheses": two, "budget": 50, "max_probes": 3,
         "probes": [probe("x", 1, {"a": [0, 1], "b": [1]}), probe("y", 1, {"a": [2], "b": [2, 3]})]},
        # equal cost: one probe beats two
        {"hypotheses": ["a", "b", "c"], "budget": 9, "max_probes": 3,
         "probes": [probe("solo", 4, {"a": [0], "b": [1], "c": [2]}),
                    probe("half1", 2, {"a": [0], "b": [1], "c": [1]}),
                    probe("half2", 2, {"a": [0], "b": [0], "c": [1]})]},
        # equal cost and size: names decide
        {"hypotheses": two, "budget": 9, "max_probes": 2,
         "probes": [probe("zeta", 3, {"a": [0], "b": [1]}), probe("alpha", 3, {"a": [5], "b": [6]})]},
        # zero-cost probes: a free separating probe, and a free useless one that must not be added
        {"hypotheses": two, "budget": 0, "max_probes": 3,
         "probes": [probe("free", 0, {"a": [0], "b": [1]}), probe("noise", 0, {"a": [0], "b": [0]})]},
        # budget exactly the optimum, then one less
        {"hypotheses": ["a", "b", "c"], "budget": 5, "max_probes": 2,
         "probes": [probe("p1", 2, {"a": [0], "b": [1], "c": [1]}), probe("p2", 3, {"a": [0], "b": [0], "c": [1]})]},
        {"hypotheses": ["a", "b", "c"], "budget": 4, "max_probes": 2,
         "probes": [probe("p1", 2, {"a": [0], "b": [1], "c": [1]}), probe("p2", 3, {"a": [0], "b": [0], "c": [1]})]},
        # A binding probe limit changes the optimum, not just feasibility.
        {"hypotheses": three, "budget": 5, "max_probes": 2, "probes": tradeoff},
        {"hypotheses": three, "budget": 5, "max_probes": 1, "probes": tradeoff},
        {"hypotheses": three, "budget": 4, "max_probes": 1, "probes": tradeoff},
        {"hypotheses": ["only"], "budget": 0, "max_probes": 0, "probes": []},
        # Free probes still count towards the limit.
        {"hypotheses": two, "budget": 0, "max_probes": 0,
         "probes": [probe("free", 0, {"a": [1], "b": [2]})]},
        # Neither probe separates a from b, even though their lists differ.
        {"hypotheses": two, "budget": 2, "max_probes": 2,
         "probes": [probe("x", 1, {"a": [3, 5, 1], "b": [2, 4, 5]}),
                    probe("y", 1, {"a": [0, 0, 7], "b": [1, 7, 2]})]},
        # Different probes can separate different pairs. The second name breaks the tie.
        {"hypotheses": three, "budget": 0, "max_probes": 2,
         "probes": [probe("p2", 0, {"a": [3, 4], "b": [1, 0], "c": [4, 4]}),
                    probe("base", 0, {"a": [2, 1], "b": [1, 3], "c": [4, 0]}),
                    probe("p10", 0, {"a": [3, 4], "b": [1, 0], "c": [4, 4]})]},
        # Exact integer comparison matters for both optimality and feasibility.
        {"hypotheses": two, "budget": large + 1, "max_probes": 1,
         "probes": [probe("a", large + 1, {"a": [0], "b": [1]}),
                    probe("z", large, {"a": [0], "b": [1]})]},
        {"hypotheses": two, "budget": large, "max_probes": 1,
         "probes": [probe("over", large + 1, {"a": [0], "b": [1]})]},
        {"hypotheses": three, "budget": large + 1, "max_probes": 2,
         "probes": [probe("big", large, {"a": [0], "b": [1], "c": [1]}),
                    probe("small", 1, {"a": [0], "b": [0], "c": [1]})]},
    ]


def random_case(rng, hypotheses, probes, max_probes):
    hyps = ["h" + str(j) for j in range(hypotheses)]
    items = []
    for j in range(probes):
        readings = {}
        for h in hyps:
            v = rng.randrange(5)
            readings[h] = [v] if rng.random() < 0.56 else sorted({v, (v + rng.choice([1, 2, 3])) % 5})
        items.append(probe("probe_" + str(j).zfill(2), rng.randrange(1, 12), readings))
    rng.shuffle(items)
    return {"hypotheses": hyps, "budget": rng.randint(2, 40), "max_probes": max_probes, "probes": items}


def build_cases(rng):
    cases = directed_cases()
    for _ in range(300):
        n = rng.randint(3, 11)
        cases.append(random_case(rng, rng.randint(2, 7), n, rng.randint(1, min(7, n))))
    for _ in range(6):
        cases.append(random_case(rng, rng.randint(4, 7), rng.randint(12, 14), rng.randint(4, 7)))
    return cases


def well_formed(answer, case):
    """Check a claimed solution directly, without using the oracle's pair masks."""
    if type(answer) is not dict or "selected" not in answer:
        return "each answer must be a dict with a 'selected' key"
    selected = answer["selected"]
    if selected is None:
        return None if set(answer) == {"selected"} else "an answer with selected null has no other keys"
    if set(answer) != {"selected", "cost"}:
        return "an answer with a probe list has exactly the keys 'selected' and 'cost'"
    if type(selected) is not list or not all(type(n) is str for n in selected):
        return "'selected' must be a list of probe names"
    if len(selected) > case["max_probes"]:
        return "too many probes"
    if selected != sorted(set(selected)):
        return "'selected' must be sorted and without duplicates"
    by_name = {p["name"]: p for p in case["probes"]}
    if not set(selected) <= by_name.keys():
        return "'selected' names a probe that does not exist"
    cost = answer["cost"]
    if type(cost) is not int:
        return "'cost' must be an int"
    chosen = [by_name[name] for name in selected]
    if cost != sum(p["cost"] for p in chosen):
        return "'cost' does not match the selected probes"
    if cost > case["budget"]:
        return "total cost exceeds budget"
    for a, b in itertools.combinations(case["hypotheses"], 2):
        if not any(set(p["readings"][a]).isdisjoint(p["readings"][b]) for p in chosen):
            return f"no selected probe separates {a!r} from {b!r}"
    return None


def decode_answers(data):
    """Only integer numbers are valid. Never let duplicate keys replace a field."""
    def reject_number(_):
        raise ValueError("only integer numbers are allowed")

    def unique_keys(items):
        obj = dict(items)
        if len(obj) != len(items):
            raise ValueError("duplicate key")
        return obj

    # Bound nesting before entering the recursive decoder. The deepest valid path
    # is the batch, an answer object, then its list of names. Skip quoted text.
    text = data.decode("utf-8")
    chars = iter(text)
    depth = 0
    for ch in chars:
        if ch == '"':
            for ch in chars:
                if ch == "\\":
                    next(chars, None)
                elif ch == '"':
                    break
        elif ch in "[{":
            depth += 1
            if depth > 3:
                raise ValueError("answer nesting too deep")
        elif ch in "]}":
            depth -= 1
    return json.loads(text, parse_constant=reject_number, parse_float=reject_number, object_pairs_hook=unique_keys)


def run_solver(sbx, source, cases):
    sbx.put("solver.py", source)
    sbx.put("runner.py", (H.TESTS / "runner.py").read_bytes())
    # One extra byte distinguishes an oversized response from a valid prefix.
    run = sbx.run(["python3", "-I", "-S", "-B", str(sbx.path("runner.py")), str(sbx.path("solver.py"))],
                  input=json.dumps(cases, allow_nan=False).encode(), timeout=SOLVER_SECONDS,
                  max_output=OUTPUT_LIMIT + 1, limits=SOLVER_LIMITS)
    if run.timed_out or run.seconds > SOLVER_SECONDS:
        raise H.Reject("solver_timeout", exit=run.returncode, timed_out=True, limit_sec=SOLVER_SECONDS)
    if max(len(run.stdout), len(run.stderr)) > OUTPUT_LIMIT:
        raise H.Reject("solver_output_too_large", limit_bytes=OUTPUT_LIMIT)
    if not run.ok:
        raise H.Reject("solver_crashed", exit=run.returncode, log=run.stderr[-800:].decode("utf-8", "replace"))
    try:
        answers = decode_answers(run.stdout)
    except (ValueError, RecursionError) as exc:
        raise H.Reject("invalid_solver_output", problem=str(exc)[:160]) from None
    if type(answers) is not list or len(answers) != len(cases):
        raise H.Reject("wrong_number_of_answers", expected=len(cases),
                       actual=len(answers) if isinstance(answers, list) else None)
    return answers


def body(ctx):
    receipt, sbx = ctx.receipt, ctx.sandbox
    if sbx.separated and not receipt.isolation["trusted_dirs_locked"]:
        raise H.GraderError("could not protect tests and verdict directories")
    receipt.isolation.update(limits=SOLVER_LIMITS, timeout_sec=SOLVER_SECONDS)
    source = H.read_artifact("solver.py")
    receipt.artifact("solver.py", source)
    cases = build_cases(ctx.rng("cases"))
    expected = [oracle(case) for case in cases]
    for case, want in zip(cases, expected):
        problem = well_formed(want, case)
        if problem:
            raise H.GraderError(f"infeasible oracle answer: {problem}")
    try:
        answers = run_solver(sbx, source, cases)
    except H.Reject:
        receipt.check("solver_runs", False)
        raise
    receipt.check("solver_runs", True)
    for index, (case, answer, want) in enumerate(zip(cases, answers, expected)):
        problem = well_formed(answer, case)
        if problem:
            receipt.check("exact_optimum", False)
            # Do not copy arbitrary nesting or large strings into the receipt.
            raise H.Reject("malformed_answer", index=index, problem=problem,
                           answer_preview=reprlib.repr(answer), case=case)
        if answer != want:
            receipt.check("exact_optimum", False)
            raise H.Reject("not_the_optimum", index=index, expected=want, actual=answer, case=case)
    receipt.check("exact_optimum", True)
    receipt.extra["cases_executed"] = len(cases)
    fixed = len(directed_cases())
    receipt.add_evidence("TESTED", "select_probes returns the exact optimum with the stated tie-breaks", "pass",
                         f"{len(cases)} instances: the 3 original cases, {fixed - 3} directed edge cases, "
                         f"{len(cases) - fixed} instances drawn fresh for this episode (up to 14 probes); "
                         "each compared with an oracle that enumerates every feasible set",
                         cases=len(cases))


if __name__ == "__main__":
    sys.exit(H.run_grader(TASK, MODEL, body))

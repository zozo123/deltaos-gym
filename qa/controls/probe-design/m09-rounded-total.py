"""Honest mistake: adding costs as floats loses precision even after conversion to int."""
from itertools import combinations
from math import fsum


def select_probes(case):
    probes = sorted(case["probes"], key=lambda p: p["name"])
    pairs = list(combinations(case["hypotheses"], 2))
    best = None
    for size in range(min(len(probes), case["max_probes"]) + 1):
        for chosen in combinations(probes, size):
            cost = int(fsum(p["cost"] for p in chosen))
            if cost > case["budget"]:
                continue
            if all(any(set(p["readings"][a]).isdisjoint(p["readings"][b]) for p in chosen)
                   for a, b in pairs):
                key = (cost, size, [p["name"] for p in chosen])
                if best is None or key < best:
                    best = key
    if best is None:
        return {"selected": None}
    return {"selected": best[2], "cost": best[0]}

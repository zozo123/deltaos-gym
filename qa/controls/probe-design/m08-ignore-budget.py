"""Honest mistake: minimizes cost under the probe limit but ignores the budget."""
from itertools import combinations


def select_probes(case):
    pairs = set(combinations(case["hypotheses"], 2))
    probes = sorted(case["probes"], key=lambda p: p["name"])
    covers = {p["name"]: {(a, b) for a, b in pairs
                         if set(p["readings"][a]).isdisjoint(p["readings"][b])}
              for p in probes}
    best = None
    for size in range(min(case["max_probes"], len(probes)) + 1):
        for chosen in combinations(probes, size):
            names = [p["name"] for p in chosen]
            if pairs == set().union(*(covers[name] for name in names)):
                key = (sum(p["cost"] for p in chosen), size, names)
                if best is None or key < best:
                    best = key
    if best is None:
        return {"selected": None}
    return {"selected": best[2], "cost": best[0]}

"""Find the cheapest probe set by tracking pairs that can still look alike."""
from itertools import combinations


def select_probes(case):
    causes = case["hypotheses"]
    budget, limit = case["budget"], case["max_probes"]
    probes = case["probes"]
    for n in (budget, limit, *(p["cost"] for p in probes)):
        if type(n) is not int or n < 0:
            raise ValueError("costs and limits must be nonnegative integers")

    # Group causes by every reading they can produce, not just the first one.
    pairs = set(combinations(causes, 2))
    ambiguous = {}
    prices = {}
    for probe in probes:
        name = probe["name"]
        if name in prices:
            raise ValueError("duplicate probe name")
        prices[name] = probe["cost"]
        groups = {}
        for cause in causes:
            values = probe["readings"][cause]
            if not values or any(type(v) is not int for v in values):
                raise ValueError("expected nonempty integer readings")
            for value in set(values):
                groups.setdefault(value, []).append(cause)
        ambiguous[name] = {pair for group in groups.values() for pair in combinations(group, 2)}

    best = None
    names = sorted(prices)
    for count in range(min(limit, len(names)) + 1):
        for chosen in combinations(names, count):
            cost = sum(prices[name] for name in chosen)
            if cost > budget:
                continue
            # A pair is unresolved only if it overlaps on every chosen probe.
            if pairs.intersection(*(ambiguous[name] for name in chosen)):
                continue
            key = (cost, count, chosen)
            if best is None or key < best:
                best = key
    if best is None:
        return {"selected": None}
    return {"selected": list(best[2]), "cost": best[0]}

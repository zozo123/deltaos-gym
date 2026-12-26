"""Diagnosis scenarios: validation and a seeded generator."""
from __future__ import annotations

import json
import math
import random
from typing import Any


class ScenarioError(ValueError):
    pass


def parse_json(text: str | bytes) -> Any:
    """Decode a scenario or request without silently overwriting keys or accepting infinities."""
    def unique_object(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate JSON object key")
        return obj

    def finite_number(token):
        number = float(token)
        if not math.isfinite(number):
            raise ValueError("JSON numbers must be finite")
        return number

    if isinstance(text, bytes):
        text = text.decode("utf-8")
    return json.loads(text, object_pairs_hook=unique_object, parse_constant=finite_number,
                      parse_float=finite_number)


def seeded_random(seed: int) -> random.Random:
    if type(seed) is not int:
        raise ScenarioError("seed must be an integer")
    return random.Random(seed)


def _reading_key(value: Any):
    """Compare JSON values by content, not object key order or Python's True == 1."""
    if value is None or isinstance(value, str) or type(value) is bool:
        return (type(value), value)
    if type(value) is int or (type(value) is float and math.isfinite(value)):
        return ("number", value)
    if isinstance(value, list):
        return (list, tuple(map(_reading_key, value)))
    if isinstance(value, dict) and all(isinstance(k, str) for k in value):
        return (dict, frozenset((k, _reading_key(v)) for k, v in value.items()))
    raise ScenarioError("readings must contain only JSON values with finite numbers")


def validate(case: Any) -> dict:
    """Raise ScenarioError with a clear message unless `case` is a well-formed scenario."""
    if not isinstance(case, dict):
        raise ScenarioError("a scenario is a JSON object")
    hyps = case.get("hypotheses")
    if not isinstance(hyps, list) or not hyps or not all(isinstance(h, str) and h.strip() for h in hyps):
        raise ScenarioError("'hypotheses' must be a non-empty list of names")
    known = set(hyps)
    if len(known) != len(hyps):
        raise ScenarioError("hypothesis names must be unique")
    budget = case.get("budget")
    if type(budget) is not int or budget < 0:
        raise ScenarioError("'budget' must be a non-negative integer")
    probes = case.get("probes")
    if not isinstance(probes, list):
        raise ScenarioError("'probes' must be a list")
    names = set()
    for probe in probes:
        if not isinstance(probe, dict) or not isinstance(probe.get("name"), str) or not probe["name"].strip():
            raise ScenarioError("every probe needs a name")
        if probe["name"] in names:
            raise ScenarioError(f"probe {probe['name']!r} appears twice")
        names.add(probe["name"])
        if type(probe.get("cost")) is not int or probe["cost"] < 0:
            raise ScenarioError(f"probe {probe['name']!r}: 'cost' must be a non-negative integer")
        readings = probe.get("readings")
        if not isinstance(readings, dict) or set(readings) != known:
            raise ScenarioError(f"probe {probe['name']!r}: 'readings' must have exactly one entry per hypothesis")
        for h, values in readings.items():
            if not isinstance(values, list) or not values:
                raise ScenarioError(f"probe {probe['name']!r}: readings for {h!r} must be a non-empty list")
            for value in values:
                try:
                    _reading_key(value)
                except RecursionError as exc:
                    raise ScenarioError("reading is cyclic or nested too deeply") from exc
    return case


def consistent_hypotheses(case: dict, history: list[dict]) -> list[str]:
    """Hypotheses under which every observed value was possible, in scenario order."""
    if not isinstance(history, list):
        raise ScenarioError("history must be a list")
    probes = {p["name"]: p["readings"] for p in case["probes"]}
    fits = case["hypotheses"][:]
    for item in history:
        if (not isinstance(item, dict) or not isinstance(item.get("probe"), str)
                or item["probe"] not in probes or "value" not in item):
            raise ScenarioError("each history entry needs a known probe and a value")
        readings = probes[item["probe"]]
        key = _reading_key(item["value"])
        fits = [h for h in fits if key in map(_reading_key, readings[h])]
    return fits


def distinct_reading_sets(probe: dict, hypotheses: list[str]) -> int:
    """Count distinct sets of possible readings, ignoring order and duplicates."""
    return len({frozenset(map(_reading_key, probe["readings"][h])) for h in hypotheses})


def informative_probes(case: dict, consistent: list[str], budget_left: int) -> list[str]:
    """Affordable probes whose possible readings differ between some consistent hypotheses."""
    if type(budget_left) is not int or budget_left < 0:
        raise ScenarioError("budget_left must be a non-negative integer")
    known = set(case["hypotheses"])
    if not isinstance(consistent, list) or any(not isinstance(h, str) or h not in known for h in consistent):
        raise ScenarioError("consistent must be a list of known hypotheses")
    return [p["name"] for p in case["probes"]
            if p["cost"] <= budget_left and distinct_reading_sets(p, consistent) > 1]


def generate(seed: int, *, hypotheses: int = 4, probes: int = 5, budget: int | None = None,
             unobservable_pair: bool = False) -> dict:
    """A random scenario. With `unobservable_pair`, two hypotheses read identically on every probe."""
    if type(hypotheses) is not int or hypotheses < 1:
        raise ScenarioError("hypotheses must be a positive integer")
    if type(probes) is not int or probes < 0:
        raise ScenarioError("probes must be a non-negative integer")
    if type(unobservable_pair) is not bool:
        raise ScenarioError("unobservable_pair must be a boolean")
    if unobservable_pair and hypotheses < 2:
        raise ScenarioError("unobservable_pair requires at least two hypotheses")
    rng = seeded_random(seed)
    hyps = [f"cause-{i}" for i in range(hypotheses)]
    items = []
    for j in range(probes):
        readings = {}
        for h in hyps:
            v = rng.randrange(4)
            readings[h] = [v] if rng.random() < 0.6 else sorted({v, (v + 1) % 4})
        if unobservable_pair:
            readings[hyps[1]] = list(readings[hyps[0]])
        items.append({"name": f"probe-{j}", "cost": rng.randint(1, 4), "readings": readings})
    return validate({"hypotheses": hyps, "probes": items,
                     "budget": budget if budget is not None else rng.randint(4, 12)})

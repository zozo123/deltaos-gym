"""Baseline policies for the diagnosis environment."""
from __future__ import annotations

from collections import Counter

from .scenarios import consistent_hypotheses, distinct_reading_sets, seeded_random


class GuessPolicy:
    """Answers a random hypothesis without looking."""
    name = "guess"

    def __init__(self, seed: int = 0):
        self.rng = seeded_random(seed)

    def act(self, observation: dict) -> dict:
        return {"type": "answer", "hypothesis": self.rng.choice(observation["hypotheses"])}


class OneProbePolicy:
    """Observes the cheapest probe once, then answers the first hypothesis that still fits."""
    name = "one-probe"

    def act(self, observation: dict) -> dict:
        case = observation
        if not observation["history"]:
            affordable = [p for p in case["probes"] if p["cost"] <= observation["remaining_budget"]]
            if affordable:
                return {"type": "observe", "name": min(affordable, key=lambda p: (p["cost"], p["name"]))["name"]}
        fits = consistent_hypotheses(case, observation["history"])
        return {"type": "answer", "hypothesis": fits[0] if fits else case["hypotheses"][0]}


class CarefulPolicy:
    """Probes until one hypothesis fits; abstains when nothing affordable can separate the rest."""
    name = "careful"

    def act(self, observation: dict) -> dict:
        case = observation
        fits = consistent_hypotheses(case, observation["history"])
        if len(fits) == 1:
            return {"type": "answer", "hypothesis": fits[0]}
        # A cheap probe with overlapping readings can stay informative forever.
        # Try other useful probes before repeating it.
        uses = Counter(item["probe"] for item in observation["history"])
        choices = []
        for probe in case["probes"]:
            if probe["cost"] > observation["remaining_budget"]:
                continue
            distinct = distinct_reading_sets(probe, fits)
            if distinct > 1:
                name = probe["name"]
                choices.append((uses[name], -distinct, probe["cost"], name))
        if not choices:
            return {"type": "abstain"}
        return {"type": "observe", "name": min(choices)[-1]}


POLICIES = [GuessPolicy, OneProbePolicy, CarefulPolicy]

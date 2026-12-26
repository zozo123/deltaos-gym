"""Mean reward of the baseline policies over seeded episodes.

  python3 -m gym_runtime.evaluate [--episodes N] [SCENARIO.json ...]
"""
from __future__ import annotations

import argparse
import pathlib

from .environment import DeltaOSEnvironment
from .policies import POLICIES, GuessPolicy
from .scenarios import parse_json

ROOT = pathlib.Path(__file__).resolve().parents[1]


def evaluate(case: dict, episodes: int = 400) -> dict:
    """Average each policy's total reward per episode, including non-final steps."""
    if type(episodes) is not int or episodes < 1:
        raise ValueError("episodes must be a positive integer")
    results = {}
    for policy_class in POLICIES:
        env = DeltaOSEnvironment(case, seed=0)
        total, outcomes = 0.0, {}
        policy = GuessPolicy(seed=1) if policy_class is GuessPolicy else policy_class()
        for episode in range(episodes):
            observation, _ = env.reset(seed=episode)
            while True:
                observation, reward, terminated, truncated, info = env.step(policy.act(observation))
                total += reward
                if terminated or truncated:
                    outcomes[info["outcome"]] = outcomes.get(info["outcome"], 0) + 1
                    break
        results[policy_class.name] = {"mean_reward": round(total / episodes, 3), "outcomes": outcomes}
    return results


def main(argv=None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("scenarios", nargs="*")
    parser.add_argument("--episodes", type=int, default=400)
    args = parser.parse_args(argv)
    paths = [pathlib.Path(p) for p in args.scenarios] or sorted((ROOT / "scenarios").glob("*.json"))
    for path in paths:
        try:
            results = evaluate(parse_json(path.read_bytes()), args.episodes)
        except (OSError, ValueError, RecursionError) as exc:
            parser.error(f"{path}: {exc}")
        print(path.name)
        for name, result in results.items():
            print(f"  {name:10s} {result['mean_reward']:+.3f}  {result['outcomes']}")


if __name__ == "__main__":
    main()

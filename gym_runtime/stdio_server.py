"""JSONL bridge to the diagnosis environment, for a training harness in another process.

  python3 -m gym_runtime.stdio_server SCENARIO.json [--seed N] [--cause-file PATH] [--max-steps N]

One JSON object per line in, one per line out:
  {"op": "reset", "seed": 7, "episode_id": "e1"}
  {"op": "step", "action": {"type": "observe", "name": "proc-fd-inventory"}}
  {"op": "step", "action": {"type": "answer", "hypothesis": "fd-leak"}}
  {"op": "state"}
The hidden cause is drawn per episode, or read from --cause-file. It is never taken
from the command line, where other users could see it in the process list.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from .environment import DeltaOSEnvironment
from .scenarios import ScenarioError, parse_json


def handle(env: DeltaOSEnvironment, request) -> dict:
    if not isinstance(request, dict):
        return {"error": "each request is a JSON object"}
    op = request.get("op")
    if op == "reset":
        if "seed" in request and type(request["seed"]) is not int:
            return {"error": "seed must be an integer"}
        # Never pass client-supplied cause settings through to the Python API.
        options = {"episode_id": request["episode_id"]} if "episode_id" in request else {}
        try:
            observation, info = env.reset(seed=request.get("seed"), options=options)
        except ScenarioError as exc:
            return {"error": str(exc)}
        return {"observation": observation, "info": info, "reward": 0.0, "terminated": False, "truncated": False}
    if op == "step":
        if env.done:
            return {"error": "episode is over; send reset"}
        if not isinstance(request.get("action"), dict):
            return {"error": "action must be an object"}
        observation, reward, terminated, truncated, info = env.step(request["action"])
        return {"observation": observation, "reward": reward, "terminated": terminated, "truncated": truncated,
                "info": info}
    if op == "state":
        return env.state()
    return {"error": "unknown op; use reset, step or state"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m gym_runtime.stdio_server")
    parser.add_argument("scenario")
    parser.add_argument("legacy_cause", nargs="?", help=argparse.SUPPRESS)
    parser.add_argument("--seed", type=int)
    parser.add_argument("--cause-file")
    parser.add_argument("--max-steps", type=int)
    args = parser.parse_args(argv)
    if args.legacy_cause is not None:
        parser.error("the hidden cause is not taken from the command line (it shows in ps); use --cause-file")
    try:
        cause = None
        if args.cause_file is not None:
            cause = pathlib.Path(args.cause_file).read_text(encoding="utf-8").strip()
        case = parse_json(pathlib.Path(args.scenario).read_bytes())
        env = DeltaOSEnvironment(case, hidden_cause=cause, seed=args.seed, max_steps=args.max_steps)
    except (OSError, ValueError, RecursionError) as exc:
        parser.error(str(exc))
    # Decode each line separately so a bad UTF-8 byte cannot stop later requests.
    for line in getattr(sys.stdin, "buffer", sys.stdin):
        if not line.strip():
            continue
        try:
            request = parse_json(line)
        except (ValueError, RecursionError):
            response = {"error": "not JSON"}
        else:
            try:
                response = handle(env, request)
            except Exception:
                # Do not expose private state through exception messages.
                response = {"error": "internal error"}
        print(json.dumps(response, allow_nan=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

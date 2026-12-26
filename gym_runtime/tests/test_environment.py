import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from gym_runtime import (DeltaOSEnvironment, ScenarioError, consistent_hypotheses, generate,
                         informative_probes, validate)
from gym_runtime.evaluate import evaluate
from gym_runtime.policies import CarefulPolicy, GuessPolicy, OneProbePolicy
from gym_runtime.stdio_server import handle

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEMO = json.loads((ROOT / "scenarios" / "diagnosis-demo.json").read_text())
HIDDEN = json.loads((ROOT / "scenarios" / "not-observable-demo.json").read_text())
CONTRACT = json.loads((ROOT / "contracts" / "openenv-interface.json").read_text())


def two_causes(a, b, cost=0, budget=0):
    return {"hypotheses": ["a", "b"], "budget": budget,
            "probes": [{"name": "p", "cost": cost, "readings": {"a": [a], "b": [b]}}]}


def run_module(module, *args, data=""):
    return subprocess.run([sys.executable, "-m", "gym_runtime." + module, *args],
                          input=data, capture_output=True, text=isinstance(data, str), cwd=ROOT, timeout=30)


def play(env, actions):
    out = None
    for action in actions:
        out = env.step(action)
    return out


class Rewards(unittest.TestCase):
    def test_justified_correct_answer(self):
        env = DeltaOSEnvironment(DEMO, "fd-leak", seed=1)
        _, reward, terminated, truncated, info = play(env, [
            {"type": "observe", "name": "proc-fd-inventory"},
            {"type": "answer", "hypothesis": "fd-leak"}])
        self.assertEqual(info["outcome"], "justified_correct")
        self.assertEqual(info["consistent_hypotheses"], ["fd-leak"])
        self.assertAlmostEqual(reward, 1 - 0.25 * 2 / 10)
        self.assertTrue(terminated)
        self.assertFalse(truncated)

    def test_lucky_correct_answer_earns_nothing(self):
        env = DeltaOSEnvironment(DEMO, "fd-leak", seed=1)
        _, reward, _, _, info = env.step({"type": "answer", "hypothesis": "fd-leak"})
        self.assertEqual((reward, info["outcome"]), (0.0, "lucky_correct"))

    def test_wrong_answer_costs(self):
        env = DeltaOSEnvironment(DEMO, "fd-leak", seed=1)
        _, reward, _, _, info = env.step({"type": "answer", "hypothesis": "vfs-stall"})
        self.assertEqual((reward, info["outcome"]), (-1.0, "wrong"))

    def test_unknown_hypothesis_is_invalid(self):
        env = DeltaOSEnvironment(DEMO, "fd-leak", seed=1)
        _, reward, _, _, info = env.step({"type": "answer", "hypothesis": "cosmic-ray"})
        self.assertEqual((reward, info["outcome"]), (-1.0, "invalid"))

    def test_abstain_when_nothing_can_tell_the_rest_apart(self):
        env = DeltaOSEnvironment(HIDDEN, "slow-disk", seed=3)
        play(env, [{"type": "observe", "name": "proc-fd-inventory"}])
        _, reward, _, _, info = env.step({"type": "abstain"})
        self.assertEqual(info["consistent_hypotheses"], ["page-cache-thrash", "slow-disk"])
        self.assertEqual((reward, info["outcome"]), (0.5, "abstain_not_observable"))

    def test_premature_abstention_earns_nothing(self):
        env = DeltaOSEnvironment(DEMO, "vfs-stall", seed=3)
        _, reward, _, _, info = env.step({"type": "abstain"})
        self.assertEqual((reward, info["outcome"]), (0.0, "abstain_premature"))

    def test_abstention_counts_the_budget(self):
        case = json.loads(json.dumps(DEMO))
        case["budget"] = 1
        env = DeltaOSEnvironment(case, "vfs-stall", seed=3)
        play(env, [{"type": "observe", "name": "python-asyncio-tasks"}])
        _, reward, _, _, info = env.step({"type": "abstain"})
        self.assertEqual(info["outcome"], "abstain_not_observable")

    def test_step_penalties(self):
        env = DeltaOSEnvironment(DEMO, "vfs-stall", seed=3)
        self.assertEqual(env.step({"type": "observe", "name": "nope"})[1], -0.05)
        self.assertEqual(env.step({"type": "dance"})[1], -0.05)
        self.assertEqual(env.step("not a dict")[1], -0.05)
        play(env, [{"type": "observe", "name": "syscall-latency"}, {"type": "observe", "name": "syscall-latency"}])
        _, reward, _, _, info = env.step({"type": "observe", "name": "syscall-latency"})
        self.assertEqual((reward, info["error"]), (-0.1, "over_budget"))

    def test_truncation(self):
        env = DeltaOSEnvironment(DEMO, "vfs-stall", seed=3, max_steps=3)
        env.step({"type": "dance"})
        env.step({"type": "dance"})
        _, reward, terminated, truncated, info = env.step({"type": "dance"})
        self.assertEqual((reward, terminated, truncated, info["outcome"]), (0.0, False, True, "truncated"))
        with self.assertRaises(RuntimeError):
            env.step({"type": "abstain"})

    def test_limit_keeps_measurement_or_penalty_reason(self):
        env = DeltaOSEnvironment(DEMO, "fd-leak", max_steps=1)
        obs, reward, terminated, truncated, info = env.step({"type": "observe", "name": "proc-fd-inventory"})
        self.assertEqual((reward, terminated, truncated), (0.0, False, True))
        self.assertEqual(info, {"outcome": "truncated", "consistent_hypotheses": ["fd-leak"], "cost_used": 2,
                                "measurement": {"probe": "proc-fd-inventory", "value": "growing"}})
        self.assertEqual(obs["remaining_budget"], 8)
        env.reset()
        self.assertEqual(env.step({})[-1]["error"], "unknown_action")

    def test_answer_at_limit_with_free_or_very_expensive_probe(self):
        for cost, expected in [(0, 1.0), (10**400, 0.75)]:
            with self.subTest(cost=cost):
                env = DeltaOSEnvironment(two_causes(True, 1, cost, cost), "a", max_steps=2)
                env.step({"type": "observe", "name": "p"})
                _, reward, terminated, truncated, info = env.step({"type": "answer", "hypothesis": "a"})
                self.assertEqual((reward, terminated, truncated), (expected, True, False))
                self.assertEqual(info["outcome"], "justified_correct")
                self.assertEqual(info["cost_used"], cost)

    def test_bad_actions_charge_steps_not_budget(self):
        env = DeltaOSEnvironment(two_causes(1, 2, cost=1))
        for action, error, reward in [({"type": []}, "unknown_action", -0.05),
                                      ({"type": "observe", "name": {}}, "unknown_probe", -0.05),
                                      ({"type": "observe", "name": "p"}, "over_budget", -0.1)]:
            obs, actual, terminated, truncated, info = env.step(action)
            self.assertEqual((actual, terminated, truncated, info), (reward, False, False, {"error": error}))
            self.assertEqual((obs["remaining_budget"], obs["history"]), (0, []))
        self.assertEqual(env.state()["step_count"], 3)
        self.assertEqual(env.step({"type": "answer", "hypothesis": []})[-1]["outcome"], "invalid")


class Episodes(unittest.TestCase):
    def test_hidden_cause_is_not_in_the_observation(self):
        env = DeltaOSEnvironment(DEMO, "fd-leak", seed=1)
        observation, _ = env.reset()
        self.assertNotIn("fd-leak", json.dumps({k: v for k, v in observation.items() if k != "hypotheses"
                                                and k != "probes"}))

    def test_reset_restores_budget_and_history(self):
        env = DeltaOSEnvironment(DEMO, "vfs-stall", seed=10)
        env.step({"type": "observe", "name": "vfs-fsync-latency"})
        observation, _ = env.reset()
        self.assertEqual((observation["remaining_budget"], observation["history"]), (10, []))

    def test_seeded_reset_is_reproducible(self):
        env = DeltaOSEnvironment(DEMO, seed=0)
        causes_a = [env.reset(seed=s) and env.hidden for s in range(20)]
        causes_b = [env.reset(seed=s) and env.hidden for s in range(20)]
        self.assertEqual(causes_a, causes_b)
        self.assertGreater(len(set(causes_a)), 1)

    def test_cause_from_options(self):
        env = DeltaOSEnvironment(DEMO, seed=0)
        env.reset(options={"hidden_cause": "vfs-stall"})
        self.assertEqual(env.hidden, "vfs-stall")
        with self.assertRaises(ScenarioError):
            env.reset(options={"hidden_cause": "nope"})

    def test_observations_are_copies(self):
        env = DeltaOSEnvironment(DEMO, "fd-leak", seed=1)
        observation, _ = env.reset()
        observation["probes"][0]["readings"]["fd-leak"].append("tampered")
        observation["history"].append({"probe": "x", "value": "y"})
        fresh = env.state()["observation"]
        self.assertNotIn("tampered", fresh["probes"][0]["readings"]["fd-leak"])
        self.assertEqual(fresh["history"], [])

    def test_constructor_does_not_keep_the_callers_dict(self):
        case = json.loads(json.dumps(DEMO))
        env = DeltaOSEnvironment(case, "fd-leak", seed=1)
        case["probes"].clear()
        self.assertEqual(len(env.state()["observation"]["probes"]), 5)

    def test_bad_configuration(self):
        for value in (0, -1, True, 1.5, "2"):
            with self.subTest(max_steps=value), self.assertRaises(ScenarioError):
                DeltaOSEnvironment(DEMO, max_steps=value)
        for seed in (False, 1.5, "1"):
            with self.subTest(seed=seed), self.assertRaises(ScenarioError):
                DeltaOSEnvironment(DEMO, seed=seed)

    def test_bad_reset_preserves_episode_and_random_stream(self):
        env = DeltaOSEnvironment(DEMO, seed=9)
        env.reset(options={"episode_id": "first"})
        env.step({"type": "observe", "name": "syscall-latency"})
        before = env.state(), env.hidden, env.rng.getstate()
        for options in ([], 0, {"hidden_cause": ""}, {"hidden_cause": "missing"}, {"episode_id": 1}):
            with self.subTest(options=options), self.assertRaises(ScenarioError):
                env.reset(seed=17, options=options)
            self.assertEqual((env.state(), env.hidden, env.rng.getstate()), before)
        with self.assertRaises(ScenarioError):
            env.reset(seed=True)
        self.assertEqual((env.state(), env.hidden, env.rng.getstate()), before)
        env.reset()
        self.assertIsNone(env.state()["episode_id"])

    def test_seed_replays_readings_and_one_episode_override(self):
        env = DeltaOSEnvironment(DEMO, "vfs-stall", seed=5)

        def replay():
            env.reset(seed=0, options={"hidden_cause": "fd-leak"})
            return [env.step({"type": "observe", "name": "syscall-latency"}) for _ in range(2)]

        first = replay()
        env.reset()
        self.assertEqual(env.hidden, "vfs-stall")
        self.assertEqual(replay(), first)

    def test_measurement_cannot_mutate_history_or_readings(self):
        env = DeltaOSEnvironment(two_causes({"nested": [1]}, {"nested": [2]}), "a")
        obs, _, _, _, info = env.step({"type": "observe", "name": "p"})
        info["measurement"]["value"]["nested"].clear()
        obs["history"][0]["value"]["nested"].append(3)
        fresh = env.state()["observation"]
        self.assertEqual(fresh["history"][0]["value"], {"nested": [1]})
        self.assertEqual(fresh["probes"][0]["readings"]["a"], [{"nested": [1]}])
        self.assertEqual(env.step({"type": "answer", "hypothesis": "a"})[-1]["outcome"], "justified_correct")


class Scenarios(unittest.TestCase):
    def test_validation_messages(self):
        bad = [[], {"hypotheses": []}, {"hypotheses": ["a", "a"], "budget": 1, "probes": []},
               {"hypotheses": ["a"], "budget": -1, "probes": []},
               {"hypotheses": ["a", "b"], "budget": 1, "probes": [{"name": "p", "cost": 1, "readings": {"a": [1]}}]},
               {"hypotheses": ["a"], "budget": 1, "probes": [{"name": "p", "cost": -2, "readings": {"a": [1]}}]}]
        for case in bad:
            with self.assertRaises(ScenarioError):
                validate(case)

    def test_consistency_and_informative_probes(self):
        history = [{"probe": "proc-fd-inventory", "value": "stable"}]
        fits = consistent_hypotheses(HIDDEN, history)
        self.assertEqual(fits, ["page-cache-thrash", "slow-disk"])
        self.assertEqual(informative_probes(HIDDEN, fits, 10), [])
        self.assertIn("ebpf-sched-switch", informative_probes(DEMO, DEMO["hypotheses"], 10))

    def test_helpers_reject_malformed_history_and_probe_filters(self):
        for history in (None, [{}], [{"probe": "missing", "value": 0}], [{"probe": "proc-fd-inventory"}]):
            with self.subTest(history=history), self.assertRaises(ScenarioError):
                consistent_hypotheses(DEMO, history)
        for fits, budget in [(["missing"], 1), ([], True), ([], -1)]:
            with self.subTest(fits=fits, budget=budget), self.assertRaises(ScenarioError):
                informative_probes(DEMO, fits, budget)

    def test_generator(self):
        self.assertEqual(generate(5), generate(5))
        case = generate(7, hypotheses=5, probes=6, unobservable_pair=True)
        for probe in case["probes"]:
            self.assertEqual(probe["readings"]["cause-0"], probe["readings"]["cause-1"])

    def test_generator_rejects_bad_counts_and_seeds(self):
        for kwargs in ({"hypotheses": 0}, {"hypotheses": True}, {"probes": -1}, {"probes": 1.5},
                       {"budget": False}, {"unobservable_pair": 1}, {"hypotheses": 1, "unobservable_pair": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ScenarioError):
                generate(0, **kwargs)
        with self.assertRaises(ScenarioError):
            generate(None)
        self.assertEqual(generate(0, hypotheses=1, probes=0, budget=0),
                         {"hypotheses": ["cause-0"], "probes": [], "budget": 0})

    def test_invalid_readings_and_names(self):
        for value in (float("nan"), [float("inf")], {"key": {1}}, {2: "value"}, (1,)):
            with self.subTest(value=value), self.assertRaises(ScenarioError):
                validate(two_causes(value, None))
        probe = two_causes(0, 1)["probes"][0]
        for probes in ([probe, probe], [dict(probe, name=" ")], [dict(probe, cost=True)],
                       [dict(probe, readings={"a": [], "b": [0]})]):
            with self.subTest(probes=probes), self.assertRaises(ScenarioError):
                validate({"hypotheses": ["a", "b"], "budget": 0, "probes": probes})

    def test_consistency_and_policy_use_same_json_equality(self):
        for a, b, same in [({"x": [1], "y": None}, {"y": None, "x": [1.0]}, True),
                           (False, 0, False), ({"x": [1]}, {"x": [True]}, False), ([1, 2], [2, 1], False)]:
            with self.subTest(a=a, b=b):
                case = two_causes(a, b)
                self.assertEqual(informative_probes(case, ["a", "b"], 0), [] if same else ["p"])
                fits = consistent_hypotheses(case, [{"probe": "p", "value": a}])
                self.assertEqual(fits, ["a", "b"] if same else ["a"])
                env = DeltaOSEnvironment(case, "a")
                action = CarefulPolicy().act(env.state()["observation"])
                self.assertEqual(action["type"], "abstain" if same else "observe")
                if same:
                    self.assertEqual(env.step(action)[-1]["outcome"], "abstain_not_observable")


class Policies(unittest.TestCase):
    def test_guess_uses_a_private_seeded_sequence(self):
        obs = DeltaOSEnvironment(DEMO).state()["observation"]
        first, second = GuessPolicy(seed=0), GuessPolicy(seed=0)
        guesses = [first.act(obs) for _ in range(20)]
        self.assertEqual(guesses, [second.act(obs) for _ in range(20)])
        self.assertGreater(len({g["hypothesis"] for g in guesses}), 1)
        for guess in guesses:
            self.assertEqual(guess["type"], "answer")
            self.assertIn(guess["hypothesis"], obs["hypotheses"])
        with self.assertRaises(ScenarioError):
            GuessPolicy(seed=True)

    def test_one_probe_breaks_ties_by_name_then_answers(self):
        policy = OneProbePolicy()
        env = DeltaOSEnvironment(dict(HIDDEN, probes=HIDDEN["probes"][::-1]), "fd-leak")
        action = policy.act(env.state()["observation"])
        self.assertEqual(action, {"type": "observe", "name": "proc-fd-inventory"})
        obs = env.step(action)[0]
        self.assertEqual(policy.act(obs), {"type": "answer", "hypothesis": "fd-leak"})
        obs = DeltaOSEnvironment(two_causes(0, 1, cost=1)).state()["observation"]
        self.assertEqual(policy.act(obs), {"type": "answer", "hypothesis": "a"})
        self.assertEqual(CarefulPolicy().act(obs), {"type": "abstain"})

    def test_careful_tries_an_alternative_to_repeating_a_free_probe(self):
        case = two_causes(0, 1, budget=1)
        case["probes"][0]["readings"]["b"].append(0)
        case["probes"].append({"name": "q", "cost": 1, "readings": {"a": [0], "b": [1]}})
        env = DeltaOSEnvironment(case, "a")
        policy = CarefulPolicy()
        for name in ("p", "q"):
            action = policy.act(env.state()["observation"])
            self.assertEqual(action, {"type": "observe", "name": name})
            env.step(action)
        self.assertEqual(policy.act(env.state()["observation"]), {"type": "answer", "hypothesis": "a"})

    def test_careful_beats_guessing(self):
        for case in (DEMO, HIDDEN, generate(11, hypotheses=5, probes=7, budget=14)):
            table = evaluate(case, episodes=150)
            self.assertGreater(table["careful"]["mean_reward"], table["guess"]["mean_reward"])
            self.assertGreaterEqual(table["careful"]["mean_reward"], table["one-probe"]["mean_reward"])

    def test_abstaining_beats_guessing_when_not_observable(self):
        table = evaluate(HIDDEN, episodes=200)
        self.assertGreater(table["careful"]["outcomes"].get("abstain_not_observable", 0), 0)
        self.assertGreater(table["careful"]["mean_reward"], 0.4)

    def test_careful_never_answers_without_evidence(self):
        env = DeltaOSEnvironment(DEMO, seed=0)
        policy = CarefulPolicy()
        for seed in range(50):
            observation, _ = env.reset(seed=seed)
            while True:
                observation, _, terminated, truncated, info = env.step(policy.act(observation))
                if terminated or truncated:
                    self.assertIn(info["outcome"], ("justified_correct", "abstain_not_observable"))
                    break


class Evaluation(unittest.TestCase):
    def test_seeded_results_and_outcome_counts(self):
        table = evaluate(DEMO, episodes=20)
        self.assertEqual(table, evaluate(DEMO, episodes=20))
        self.assertEqual(set(table), {"guess", "one-probe", "careful"})
        for result in table.values():
            self.assertEqual(sum(result["outcomes"].values()), 20)
        single = generate(1, hypotheses=1, probes=0, budget=0)
        for result in evaluate(single, episodes=3).values():
            self.assertEqual(result, {"mean_reward": 1.0, "outcomes": {"justified_correct": 3}})

    def test_nonfinal_penalties_count_toward_mean(self):
        class BadPolicy:
            name = "bad"

            def act(self, observation):
                return {"type": "unknown"}

        # With no probes, three penalties precede the fourth, truncated step.
        with patch("gym_runtime.evaluate.POLICIES", [BadPolicy]):
            table = evaluate(generate(0, probes=0), episodes=2)
        self.assertEqual(table["bad"], {"mean_reward": -0.15, "outcomes": {"truncated": 2}})

    def test_invalid_episode_count(self):
        for count in (0, -1, True, 2.5, "1"):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "positive integer"):
                evaluate(DEMO, episodes=count)
        proc = run_module("evaluate", "--episodes", "0")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("episodes must be a positive integer", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_command_line_reports_only_the_requested_scenario(self):
        proc = run_module("evaluate", "--episodes", "2", "scenarios/diagnosis-demo.json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([line.split()[0] for line in proc.stdout.splitlines()],
                         ["diagnosis-demo.json", "guess", "one-probe", "careful"])

    def test_both_commands_reject_bad_scenario_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "scenario.json"
            for content in (None, "{", "{}", '{"budget":1,"budget":2,"hypotheses":["a"],"probes":[]}',
                            json.dumps(two_causes(float("nan"), 1))):
                if content is not None:
                    path.write_text(content)
                for module in ("evaluate", "stdio_server"):
                    with self.subTest(content=content, module=module):
                        proc = run_module(module, path)
                        self.assertEqual(proc.returncode, 2)
                        self.assertEqual(proc.stdout, "")
                        self.assertIn("error:", proc.stderr)
                        self.assertNotIn("Traceback", proc.stderr)


class Server(unittest.TestCase):
    def run_server(self, lines, *extra):
        proc = run_module("stdio_server", "scenarios/diagnosis-demo.json", *extra, data="\n".join(lines) + "\n")
        return proc, [json.loads(line) for line in proc.stdout.splitlines()]

    def test_protocol_round_trip(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as cause:
            self.addCleanup(pathlib.Path(cause.name).unlink)
            cause.write("fd-leak\n")
        proc, out = self.run_server([
            json.dumps({"op": "reset", "seed": 4, "episode_id": "e1"}),
            json.dumps({"op": "step", "action": {"type": "observe", "name": "proc-fd-inventory"}}),
            json.dumps({"op": "step", "action": {"type": "answer", "hypothesis": "fd-leak"}}),
            json.dumps({"op": "state"}),
            "not json",
            json.dumps({"op": "fly"}),
            json.dumps({"op": "step", "action": {"type": "abstain"}}),
        ], "--cause-file", cause.name, "--seed", "4")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(out[1]["info"]["measurement"]["value"], "growing")
        self.assertEqual(out[2]["info"]["outcome"], "justified_correct")
        self.assertEqual(out[3]["episode_id"], "e1")
        self.assertTrue(out[3]["done"])
        self.assertIn("error", out[4])
        self.assertIn("error", out[5])
        self.assertIn("error", out[6])
        responses = CONTRACT["responses"]
        for response, op in zip(out, ("reset", "step", "step", "state", "error", "error", "error"), strict=True):
            self.assertEqual(set(response), set(responses[op]))
            if "observation" in response:
                self.assertEqual(set(response["observation"]), set(CONTRACT["observation"]))
        self.assertEqual(set(out[0]["info"]), set(responses["reset"]["info"]))
        self.assertEqual(out[0]["info"]["max_steps"], 24)
        self.assertEqual(out[0]["info"]["status"], "ready")
        self.assertEqual(out[0]["info"]["assurance"], responses["reset"]["info"]["assurance"])
        self.assertEqual(out[2]["info"]["cost_used"], 2)

    def test_malformed_requests_do_not_advance_the_episode(self):
        bad = ["{", "null", "[]", "true", "{}", '{"op":[]}', '{"jsonrpc":"2.0","method":"state","id":1}',
               '{"op":"reset","op":"state"}', '{"op":"state","x":NaN}', '{"op":"state","x":1e9999}',
               '{"op":"reset","seed":true}', '{"op":"reset","seed":null}', '{"op":"reset","seed":1.5}',
               '{"op":"reset","episode_id":null}', '{"op":"reset","episode_id":[]}',
               '{"op":"step"}', '{"op":"step","action":"abstain"}']
        proc, out = self.run_server(['{"op":"reset","seed":0,"episode_id":"first"}',
                                     '{"op":"step","action":{"type":"observe","name":"syscall-latency"}}',
                                     '{"op":"state"}', "", "  ", *bad, '{"op":"state"}', '{"op":"reset"}',
                                     '{"op":"state"}'])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(out), len(bad) + 6)
        for request, reply in zip(bad, out[3:-3], strict=True):
            with self.subTest(request=request):
                self.assertEqual(set(reply), {"error"})
                self.assertIsInstance(reply["error"], str)
        self.assertEqual(out[2], out[-3])
        self.assertEqual(out[2]["step_count"], 1)
        self.assertEqual((out[-1]["step_count"], out[-1]["episode_id"], out[-1]["done"]), (0, None, False))

    def test_bad_bytes_and_excess_nesting_do_not_break_later_lines(self):
        nested = b"[" * 20_000 + b"]" * 20_000
        data = b'{"op":"reset","episode_id":"\xff"}\r\n' + nested + b'\n{"op":"state"}'
        proc = run_module("stdio_server", "scenarios/diagnosis-demo.json", data=data)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        bad_bytes, bad_depth, state = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(bad_bytes, {"error": "not JSON"})
        self.assertEqual(bad_depth, {"error": "not JSON"})
        self.assertEqual(state["step_count"], 0)

    def test_seeded_start_and_reset_replay(self):
        actions = ['{"op":"step","action":{"type":"observe","name":"syscall-latency"}}',
                   '{"op":"step","action":{"type":"answer","hypothesis":"fd-leak"}}']
        proc, out = self.run_server([*actions, '{"op":"reset","seed":1}', *actions], "--seed", "1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(out[:2], out[3:])
        self.assertTrue(out[1]["terminated"])
        self.assertFalse(out[1]["truncated"])

    def test_step_errors_and_truncation_are_not_request_errors(self):
        proc, out = self.run_server(['{"op":"step","action":{}}',
                                     '{"op":"step","action":{"type":"observe"}}',
                                     '{"op":"state"}', '{"op":"step","action":{"type":"abstain"}}',
                                     '{"op":"reset"}', '{"op":"step","action":{"type":"answer"}}'],
                                    "--max-steps", "2")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((out[0]["reward"], out[0]["info"]), (-0.05, {"error": "unknown_action"}))
        self.assertEqual((out[1]["terminated"], out[1]["truncated"]), (False, True))
        self.assertEqual((out[1]["info"]["outcome"], out[1]["info"]["error"]), ("truncated", "unknown_probe"))
        self.assertEqual((out[2]["step_count"], out[2]["done"]), (2, True))
        self.assertIn("error", out[3])
        self.assertEqual((out[5]["reward"], out[5]["info"]["outcome"]), (-1.0, "invalid"))

    def test_client_cannot_override_fixed_cause(self):
        env = DeltaOSEnvironment(DEMO, "fd-leak")
        handle(env, {"op": "reset", "hidden_cause": "vfs-stall", "options": {"hidden_cause": "vfs-stall"}})
        self.assertEqual(env.hidden, "fd-leak")
        self.assertNotIn("hidden_cause", handle(env, {"op": "state"}))

    def test_bad_startup_args_report_errors_only_on_stderr(self):
        with tempfile.TemporaryDirectory() as directory:
            cause = pathlib.Path(directory) / "cause"
            cause.write_text("not-a-real-cause")
            for args in (("--max-steps", "0"), ("--max-steps", "-1"), ("--cause-file", cause),
                         ("--cause-file", cause.with_name("missing"))):
                with self.subTest(args=args):
                    proc, out = self.run_server([], *args)
                    self.assertEqual(proc.returncode, 2)
                    self.assertEqual(out, [])
                    self.assertIn("error:", proc.stderr)
                    self.assertNotIn("not-a-real-cause", proc.stderr)
                    self.assertNotIn("Traceback", proc.stderr)

    def test_cause_on_the_command_line_is_refused(self):
        proc = subprocess.run([sys.executable, "-m", "gym_runtime.stdio_server",
                               str(ROOT / "scenarios" / "diagnosis-demo.json"), "fd-leak"],
                              capture_output=True, text=True, cwd=ROOT, timeout=30)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--cause-file", proc.stderr)


if __name__ == "__main__":
    unittest.main()

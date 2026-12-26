# Step environment for active diagnosis

`DeltaOSEnvironment` uses Gymnasium-style `reset()` and `step()` calls. Each episode
has a hidden cause. The agent can spend its budget on probes (simulated measurements),
then answer or abstain. Different causes can give the same reading. The score depends
on the evidence, not just the answer.

| Episode ends with | Reward | `info["outcome"]` |
|---|---:|---|
| the right answer, and the observations rule out every other cause | `1 - 0.25 * cost_used / budget` | `justified_correct` |
| the right answer, but other causes still fit the observations | `0` | `lucky_correct` |
| a wrong or unknown answer | `-1` | `wrong`, `invalid` |
| abstaining when several causes still fit and no affordable probe can tell them apart | `+0.5` | `abstain_not_observable` |
| abstaining otherwise | `0` | `abstain_premature` |
| the step limit (default `4 * probes + 4`) | `0` | `truncated` |

With a zero budget, a justified answer earns `1`. Before the step limit, unknown
probes or actions cost `-0.05` per step and a probe over budget costs `-0.1`.
The evaluator sums all step rewards before averaging across episodes.

The [line protocol](../contracts/openenv-interface.json) takes one JSON object per
nonblank line on standard input and writes one reply on standard output. Use `op`
to select `reset`, `step` or `state`. A request error leaves the episode unchanged.
An action object counts as a step even if it returns `info.error`. After the episode
ends, send `reset` before stepping again.

A seed is an integer that starts a repeatable random sequence. Reset with the same
seed and take the same actions to replay an episode. Omitting the seed continues
the sequence. Omitting `episode_id` clears the previous identifier.

```sh
PYTHONPATH=. python3 -m unittest discover -s gym_runtime/tests
PYTHONPATH=. python3 -m gym_runtime.evaluate            # baseline policies on scenarios/*.json
echo fd-leak > /tmp/cause
printf '%s\n' '{"op":"reset","seed":1}' \
  '{"op":"step","action":{"type":"observe","name":"proc-fd-inventory"}}' \
  '{"op":"step","action":{"type":"answer","hypothesis":"fd-leak"}}' |
  PYTHONPATH=. python3 -m gym_runtime.stdio_server scenarios/diagnosis-demo.json --cause-file /tmp/cause
```

Baselines, mean reward over 400 seeded episodes (`gym_runtime.evaluate`):

| Policy | `diagnosis-demo` | `not-observable-demo` |
|---|---:|---:|
| guess without looking | -0.775 | -0.635 |
| one probe, then the first cause that fits | -0.234 | -0.046 |
| probe until one cause fits, abstain when nothing can separate the rest | +0.899 | +0.631 |

The server does not send the hidden cause as a response field or accept it in a
request. To fix the cause, put its name in a file and pass only the path with
`--cause-file`. A known seed can make a randomly chosen cause predictable.

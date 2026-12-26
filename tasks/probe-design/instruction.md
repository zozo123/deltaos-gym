# Choose the cheapest probes that distinguish every possible cause

Edit only `/workspace/solver.py`, a regular file (not a symbolic link) of at
most 200,000 bytes. Implement `select_probes(case: dict) -> dict` in Python.

A **hypothesis** is a possible cause of a service failure. A **probe** is a
measurement with a fixed cost. Choose one set of probes before seeing any
readings. You do not run the probes.

## Input

Each call receives one dictionary:

- `hypotheses`: a list of 1–7 distinct strings naming the possible causes.
- `probes`: a list of 0–14 dictionaries in no particular order. Each has:
  - `name`: a unique string.
  - `cost`: an integer from 0 to 11.
  - `readings`: a dictionary mapping each hypothesis name to a list of one
    or two integers, the possible readings for that cause.
- `budget`: the maximum total cost, an integer from 0 to 50.
- `max_probes`: the maximum number of probes, an integer from 0 to 7.
  It can exceed the number available.

## Selection rules

A probe separates two hypotheses **exactly when their lists for that probe
share no value**. Every pair of distinct hypotheses must be separated by at
least one selected probe. Different pairs may use different probes.

Both limits are inclusive. Count each probe and its cost once, even if it
separates many pairs. Free probes count toward `max_probes` and are allowed
even with a zero budget.

Choose the lowest total cost. Break ties by fewer probes, then by the
earliest sorted list of names in Python's case-sensitive order. Compare
lists at the first differing name.

## Return exactly one of these dictionaries

- `{"selected": names, "cost": total}` for the winning set. `names` is a list
  of distinct input probe names in ascending order. `total` is their summed
  cost as a Python `int`, not a `bool` or `float`.
- `{"selected": [], "cost": 0}` for one hypothesis: there are no pairs.
- `{"selected": None}` with no other key if no set qualifies. This includes
  multiple hypotheses with no probes or a zero probe limit.

The grader imports your file once in isolated Python 3.12 and checks each
return value against the exact optimum. Printed text is not an answer.
The whole batch of 318 independent calls has a 90-second limit.

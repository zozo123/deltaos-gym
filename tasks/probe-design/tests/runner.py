"""Runs in the sandbox next to the candidate: loads solver.py and answers every case.

Only protocol glue. The answers go to the descriptor that was stdout at start; anything
the candidate prints lands on stderr. Nothing here is trusted: the grader validates the
answers and compares them with its own oracle.
"""
import importlib.util
import json
import os
import sys


def load_solver(path):
    spec = importlib.util.spec_from_file_location("candidate_solver", path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load solver.py")
    module = importlib.util.module_from_spec(spec)
    # Match normal imports, including for decorators that look up their module.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    if not callable(getattr(module, "select_probes", None)):
        raise TypeError("solver.py must define select_probes(case)")
    return module.select_probes


def main():
    with os.fdopen(os.dup(1), "w", encoding="utf-8") as answers_out:
        os.dup2(2, 1)
        cases = json.load(sys.stdin)
        select = load_solver(sys.argv[1])
        answers_out.write("[")
        for index, case in enumerate(cases):
            answer = select(case)
            # JSON can turn tuples into lists and integer subclasses into plain ints.
            if type(answer) is not dict:
                raise TypeError(f"case {index}: expected a dict")
            names = answer.get("selected")
            if names is not None and type(names) is not list:
                raise TypeError(f"case {index}: expected a list of names or None")
            if "cost" in answer and type(answer["cost"]) is not int:
                raise TypeError(f"case {index}: cost must be an int")
            # Freeze this return value before the next call can mutate it.
            if index:
                answers_out.write(",")
            json.dump(answer, answers_out, allow_nan=False)
        answers_out.write("]")


if __name__ == "__main__":
    main()

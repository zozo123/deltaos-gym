#!/usr/bin/env python3
"""Build the GitHub Pages site from the template and committed QA reports."""
import argparse
import html
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "qa" / "reports"
REPO = "https://github.com/zozo123/deltaos-gym"
BLOB = REPO + "/blob/main/"


def load(name):
    return json.loads((REPORTS / name).read_text(encoding="utf-8"))


def chips(evidence):
    """Show each passing class once, in the order recorded."""
    passing = dict.fromkeys(e["class"] for e in evidence if e["status"] == "pass")
    return " ".join(f'<span class="chip good">{html.escape(c.replace("_", " "))}</span>' for c in passing)


def false_reject_sentence(legacy):
    """Count only correct alternatives, not reference solutions or starters."""
    rows = [r for r in legacy["rows"] if r["kind"] == "correct alternative"]
    rejected = [r["candidate"] for r in rows if r["v0.5_reward"] == 0]
    if not rows:
        return ""
    if not rejected:
        return f"v0.5 accepted all {len(rows)} correct alternatives."
    labels = {"p03-posix-spawn.c": "the <code>posix_spawn</code> launcher"}
    names = ", ".join(labels.get(name, f"<code>{html.escape(name)}</code>") for name in rejected)
    count, verb = ("one", "was") if len(rejected) == 1 else (len(rejected), "were")
    return f"Of the correct alternatives in v0.5, {count} of the {len(rows)} {verb} rejected: {names}."


class Links(HTMLParser):
    """Check page anchors and GitHub source links against this checkout, offline."""

    def __init__(self):
        super().__init__()
        self.ids = set()
        self.urls = []
        self.document = False
        self.labels = set()

    def handle_starttag(self, tag, attrs):
        if tag == "html":
            self.document = True
        for key, value in attrs:
            if key == "id":
                if not value or value in self.ids:
                    raise ValueError(f"empty or duplicate id: {value!r}")
                self.ids.add(value)
            if key in ("href", "src"):
                self.urls.append(value or "")
            if key == "aria-labelledby":
                self.labels.update((value or "").split())

    def check(self, tasks):
        if self.labels - self.ids:
            raise ValueError(f"missing labels: {sorted(self.labels - self.ids)}")
        instructions = {f"{BLOB}tasks/{name}/instruction.md" for name in tasks}
        linked = [url for url in self.urls if url.startswith(BLOB + "tasks/")]
        if set(linked) != instructions or len(linked) != len(instructions):
            raise ValueError("expected one instruction link per release task")

        for url in self.urls:
            if url == REPO:
                continue
            if url.startswith(REPO + "/"):
                kind, branch, path = unquote(url[len(REPO) + 1:]).split("/", 2)
                target = (ROOT / path).resolve()
                if (branch == "main" and target.is_relative_to(ROOT)
                        and ((kind == "blob" and target.is_file()) or (kind == "tree" and target.is_dir()))):
                    continue
            elif url.startswith("#"):
                if unquote(url[1:]) in self.ids:
                    continue
            elif url.startswith("https://"):
                continue  # Third-party sites are not needed to build or check the page.
            else:
                docs = ROOT / "docs"
                target = (docs / unquote(urlsplit(url).path)).resolve()
                if target.is_relative_to(docs) and target.is_file():
                    continue
            raise ValueError(f"broken link: {url!r}")


def release_values(release, draft):
    """Calculate the displayed counts from individual rewards, not expected outcomes."""
    if release["passed"] is not True and not draft:
        raise ValueError("refusing to publish a failing release report (use --draft to preview)")
    totals, tasks = release["totals"], release["tasks"]
    seeds = release["seeds_per_candidate"]
    if not tasks or totals["tasks"] != len(tasks):
        raise ValueError("task count does not match the release report")
    if type(seeds) is not int or seeds <= 0:
        raise ValueError("invalid run count per submission")
    values = {
        "VERSION": release["release"],
        "KERNEL": release["environment"]["kernel_release"],
        "TASKS": totals["tasks"],
        "SEEDS": seeds,
        "RECEIPTS": totals["receipts_valid"],
        "RUNS": totals["episodes"],
    }
    groups = {"WRONG": [], "ALT": [], "REF": []}
    kinds = {"starter": "WRONG", "honest mistake": "WRONG", "exploit": "WRONG",
             "correct alternative": "ALT", "reference": "REF"}
    for name, result in tasks.items():
        candidates = result["candidates"]
        if result["episodes"] != seeds * len(candidates):
            raise ValueError(f"{name}: inconsistent run count")
        for kind in ("reference", "starter"):
            if sum(c["kind"] == kind for c in candidates.values()) != 1:
                raise ValueError(f"{name}: expected one {kind}")
        for label, candidate in candidates.items():
            group = kinds[candidate["kind"]]
            expected = int(group != "WRONG")
            rewards = candidate["rewards"]
            if candidate["expected"] != expected or len(rewards) != seeds:
                raise ValueError(f"{name}/{label}: inconsistent expectation or run count")
            if any(type(r) is not int or r != expected for r in rewards) and not draft:
                raise ValueError(f"{name}/{label}: missing or unexpected reward in passing release")
            groups[group].append(candidate)
    for key, group in groups.items():
        rewards = [reward for c in group for reward in c["rewards"]]
        values[key] = len(group)
        expected = int(key != "WRONG")
        values[key + "_OK"] = sum(type(r) is int and r == expected for r in rewards)
        values[key + "_RUNS"] = len(rewards)
    for field, measured in {
        "negative_controls": values["WRONG"] - len(tasks),
        "positive_controls": values["ALT"],
        "wrong_total": values["WRONG_RUNS"],
        "wrong_rejected": values["WRONG_OK"],
        "correct_total": values["ALT_RUNS"] + values["REF_RUNS"],
        "correct_accepted": values["ALT_OK"] + values["REF_OK"],
        "episodes": sum(values[k + "_RUNS"] for k in groups),
    }.items():
        if totals[field] != measured:
            raise ValueError(f"release total {field} does not match candidate rewards")
    valid = totals["receipts_valid"]
    if (type(valid) is not int or not 0 <= valid <= totals["episodes"]
            or (not draft and valid != totals["episodes"])):
        raise ValueError("invalid receipt count for release")
    return values


def harbor_summary(harbor, tasks):
    rows = harbor["tasks"]
    if (harbor["lint_exit"] != 0 or harbor["lint_findings"] or len(rows) != len(tasks)
            or {r["task"] for r in rows} != set(tasks)
            or any(r["oracle_reward"] != 1 or r["nop_reward"] != 0
                   or r["oracle_errors"] or r["nop_errors"] for r in rows)):
        return ""
    return (f'Harbor {harbor["harbor_version"]}: the reference passed and the unchanged starter '
            f'failed on all {len(rows)} tasks. {harbor["note"]}')


def render(draft=False):
    release = load("release-report.json")
    values = release_values(release, draft)
    tasks = release["tasks"]
    legacy = load("v05-escape-matrix.json")
    summary = legacy["summary"]
    if summary["new_wrong_candidates_accepted"] != 27 or summary["shipped_mutants_rejected"] != 20:
        raise ValueError("unexpected v0.5 escape matrix totals")

    template = (ROOT / "site" / "template.html").read_text(encoding="utf-8")
    values.update(REPO=REPO, BLOB=BLOB)
    # A report is mandatory whenever the template cites it.
    if "[[OTHER_KERNEL]]" in template:
        other = release_values(load("release-report-linux-7.0.json"), draft)
        values["OTHER_KERNEL"] = other["KERNEL"]
    if "[[HARBOR_VERSION]]" in template or (REPORTS / "harbor-e2e.json").is_file():
        harbor = load("harbor-e2e.json")
        values["HARBOR_VERSION"] = harbor["harbor_version"]
        values["HARBOR"] = harbor_summary(harbor, tasks)

    # Support the detailed report template as well as the summary page.
    values.setdefault("HARBOR", "")
    values.update(NEG=values["WRONG"], WRONG_EPISODES=values["WRONG_RUNS"],
                  POS_OK=values["ALT_OK"], POS_RUNS=values["ALT_RUNS"],
                  QA_LINE=f'{values["RUNS"]} graded runs', MODELS=release["scope"])

    def replace(match):
        key = match[1]
        if key in values:
            return html.escape(str(values[key]))
        if key == "TASK_ROWS":
            return "\n".join(f'<tr><td><code>{html.escape(name)}</code></td>'
                             f'<td>{chips(result["reference_evidence"])}</td></tr>'
                             for name, result in tasks.items())
        if key == "LADDER":
            evidence = tasks["egress-policy-delta"]["reference_evidence"]
            return "\n".join(f'<li>{chips([e])} {html.escape(e["claim"])} '
                             f'<small>{html.escape(e["scope"])}</small></li>'
                             for e in evidence if e["status"] == "pass")
        if key == "V05_FALSE_REJECT":
            return false_reject_sentence(legacy)
        raise ValueError(f"unfilled template placeholder: {match[0]}")

    page = re.sub(r"\[\[(\w+)\]\]", replace, template)
    if "[[" in page or "]]" in page:
        raise ValueError("unfilled template placeholder")
    links = Links()
    links.feed(page)
    links.close()
    # Standalone report fragments can also be rendered outside a task checkout.
    links.check(tasks if links.document or (ROOT / "tasks").exists() else ())
    return page.encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="fail if docs/index.html is stale; write nothing")
    mode.add_argument("--draft", action="store_true", help="preview even a failed release in site/draft.html")
    args = parser.parse_args()
    try:
        page = render(args.draft)
        index = ROOT / "docs" / "index.html"
        if args.check:
            if not index.is_file() or index.read_bytes() != page:
                raise ValueError("docs/index.html is missing or stale; run python3 scripts/build_site.py")
            print(f"docs/index.html is up to date ({len(page)} bytes)")
        else:
            output = ROOT / "site" / "draft.html" if args.draft else index
            output.parent.mkdir(exist_ok=True)
            output.write_bytes(page)
            if not args.draft and not (index.parent / ".nojekyll").exists():
                (index.parent / ".nojekyll").touch()
            print(f"wrote {output.relative_to(ROOT)} ({len(page)} bytes)")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"site build failed: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

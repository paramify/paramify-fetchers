#!/usr/bin/env python3
"""Keep framework/ from getting harder to change.

    python tools/quality.py check              # CI: fail on anything new or worse
    python tools/quality.py update             # record improvements; never records a worse number
    python tools/quality.py compare origin/main # before and after, for a pull request
    python tools/quality.py review origin/main  # how much review this branch needs
    python tools/quality.py audit              # which TUI file to read in full next

New code stays inside LIMITS. Code that was over a limit when this check started is
listed in quality_baseline.json with the number it had, and may not pass that number.
To raise a number, edit the file by hand: a reviewer then sees it in the diff.

It counts four things:
  complexity  branches in one function (ruff C901)
  class       lines in one class
  file        lines in one file
  broad       `except Exception` handlers in one file (ruff BLE001, `noqa` or not)
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BASELINE = Path(__file__).with_name("quality_baseline.json")
SCOPE = "framework"
AUDITS = REPO / "framework" / "tui" / "AUDITS.md"
LIMITS = {"complexity": 10, "class": 400, "file": 600, "broad": 0}
WHAT = {
    "complexity": "function complexity",
    "class": "lines in the class",
    "file": "lines in the file",
    "broad": "`except Exception` handlers",
}

Metrics = dict[str, dict[str, int]]


def _names(tree: ast.Module) -> dict[int, str]:
    """The dotted name of each class and function, by the line its `def` or `class` is on."""
    names: dict[int, str] = {}

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = prefix
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                inner = f"{prefix}.{child.name}" if prefix else child.name
                names[child.lineno] = inner
            walk(child, inner)

    walk(tree, "")
    return names


def measure(root: Path) -> Metrics:
    """Every number in `root`/framework, over the limit or not."""
    out: Metrics = {kind: {} for kind in LIMITS}
    names: dict[str, dict[int, str]] = {}
    for path in sorted((root / SCOPE).rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        names[rel] = _names(tree)
        out["file"][rel] = len(text.splitlines())
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                size = (node.end_lineno or node.lineno) - node.lineno + 1
                out["class"][f"{rel}::{names[rel][node.lineno]}"] = size

    ruff = subprocess.run(
        [sys.executable, "-m", "ruff", "check", SCOPE, "--isolated", "--ignore-noqa", "--no-cache", "--select",
         "C901,BLE001", "--config", "lint.mccabe.max-complexity=0", "--output-format", "json"],
        cwd=root, capture_output=True, text=True,
    )
    if ruff.returncode not in (0, 1):  # 1 = found something, which it always does
        raise SystemExit(f"ruff failed:\n{ruff.stderr}")
    for hit in json.loads(ruff.stdout):
        rel = Path(hit["filename"]).resolve().relative_to(root.resolve()).as_posix()
        if hit["code"] == "BLE001":
            out["broad"][rel] = out["broad"].get(rel, 0) + 1
        elif hit["code"] == "C901":
            found = re.search(r"\((\d+) > ", hit["message"])
            if not found:
                raise SystemExit(f"can't read ruff's message: {hit['message']}")
            key = f"{rel}::{names[rel][hit['location']['row']]}"
            # Two functions of one name (a property and its setter): keep the worse.
            out["complexity"][key] = max(out["complexity"].get(key, 0), int(found[1]))
    return out


def over_limit(metrics: Metrics) -> Metrics:
    return {kind: {k: n for k, n in sorted(metrics[kind].items()) if n > limit} for kind, limit in LIMITS.items()}


def recorded(metrics: Metrics) -> Metrics:
    """What the baseline would hold today. Sizes round up to the next 50 lines, so a small fix
    in a large file is not a failure."""
    return {
        kind: {key: -(-n // 50) * 50 if kind in ("class", "file") else n for key, n in entries.items()}
        for kind, entries in over_limit(metrics).items()
    }


def problems(metrics: Metrics, baseline: Metrics) -> list[str]:
    out = []
    for kind, limit in LIMITS.items():
        allowed = baseline.get(kind, {})
        for key, n in over_limit(metrics)[kind].items():
            if n > allowed.get(key, limit):
                why = f"at most {allowed[key]}" if key in allowed else f"the limit is {limit}"
                out.append(f"{key}: {n} {WHAT[kind]} ({why})")
    return out


def tightened(metrics: Metrics, baseline: Metrics) -> Metrics:
    """The baseline with improvements recorded: lower numbers, and no entry that is now inside its limit."""
    now = recorded(metrics)
    return {
        kind: {key: min(n, now[kind][key]) for key, n in sorted(baseline.get(kind, {}).items()) if key in now[kind]}
        for kind in LIMITS
    }


def summary(metrics: Metrics) -> dict[str, int]:
    over = over_limit(metrics)
    return {
        "functions over the complexity limit": len(over["complexity"]),
        "most complex function": max(metrics["complexity"].values(), default=0),
        "classes over the size limit": len(over["class"]),
        "largest class, in lines": max(metrics["class"].values(), default=0),
        "files over the size limit": len(over["file"]),
        "largest file, in lines": max(metrics["file"].values(), default=0),
        "`except Exception` handlers": sum(metrics["broad"].values()),
        "lines in total": sum(metrics["file"].values()),
    }


def _measure_ref(ref: str) -> Metrics:
    tar = subprocess.run(["git", "archive", ref, SCOPE], cwd=REPO, capture_output=True, check=True).stdout
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(fileobj=io.BytesIO(tar)) as archive:
            archive.extractall(tmp, filter="data")
        return measure(Path(tmp))


def compare(ref: str) -> str:
    before, after = summary(_measure_ref(ref)), summary(measure(REPO))
    rows = [f"| {name} | {before[name]:,} | {after[name]:,} | {after[name] - before[name]:+,} |" for name in before]
    return "\n".join([f"| {SCOPE}/ | {ref} | now | change |", "|---|---:|---:|---:|", *rows])


# Uploads, manifest writes, credentials and running fetchers: a mistake here sends the wrong
# thing somewhere, or loses it. The names match framework/tui/README.md.
RISKY = re.compile(
    r"framework/(sync/|paramify/|runner/|api\.py|issue|secret_resolver|common/env|manifest_edit"
    r"|tui/(manifest_forms|paramify_plans)|tui/screens/(upload|pipelines|paramify))")
MAX_CHANGED = 400


def review_advice(numstat: str) -> str:
    """How to review a change, from `git diff --numstat`: its size and the risky files in it."""
    rows = [line.split("\t") for line in numstat.splitlines()]
    changed = {path: int(added) + int(gone) for added, gone, path in rows
               if path.startswith(f"{SCOPE}/") and path.endswith(".py")}
    size, risky = sum(changed.values()), sorted(p for p in changed if RISKY.match(p))
    lines = [f"{size} changed lines of Python in {SCOPE}/."]
    if size > MAX_CHANGED:
        lines.append(f"Over {MAX_CHANGED}: split it, or say how you know that nothing changed.")
    lines += ["Read these line by line:", *(f"  {p} ({changed[p]})" for p in risky)] if risky else [
        "No risky files: the tests and the snapshot difference are enough."]
    return "\n".join(lines)


def audit_order(files: dict[str, int], log: str) -> list[str]:
    """TUI files of 100 lines or more, the next one to read first: never read, then read
    longest ago, and the larger first. `log` is AUDITS.md, with rows `| date | file | ...`."""
    read = {path: date for date, path in re.findall(r"^\| (\d{4}-\d\d-\d\d) \| `([^`]+)`", log, re.M)}
    todo = {p: n for p, n in files.items() if p.startswith(f"{SCOPE}/tui/") and n >= 100}
    return sorted(todo, key=lambda p: (read.get(p, ""), -todo[p]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    sub.add_parser("update")
    sub.add_parser("compare").add_argument("ref")
    sub.add_parser("review").add_argument("ref")
    sub.add_parser("audit")
    args = parser.parse_args(argv)

    if args.command == "compare":
        print(compare(args.ref))
        return 0

    if args.command == "review":
        print(review_advice(subprocess.run(["git", "diff", "--numstat", "--no-renames", f"{args.ref}...HEAD"], cwd=REPO,
                                           capture_output=True, text=True, check=True).stdout))
        return 0

    metrics = measure(REPO)
    if args.command == "audit":
        order = audit_order(metrics["file"], AUDITS.read_text())
        print(f"Read next: {order[0]} ({metrics['file'][order[0]]} lines)\nThen: " + ", ".join(order[1:4]))
        return 0
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else recorded(metrics)
    if args.command == "update":
        baseline = tightened(metrics, baseline)
        BASELINE.write_text(json.dumps(baseline, indent=2) + "\n")
        print(f"Wrote {BASELINE.relative_to(REPO)}.")

    found = problems(metrics, baseline)
    if found:
        print("Harder to change than before:\n")
        print("\n".join(f"  {line}" for line in found))
        print("\nSplit it up, or name the exceptions you expect. If it has to grow, raise its number in\n"
              f"{BASELINE.relative_to(REPO)} by hand and say why in the pull request.")
        return 1
    if tightened(metrics, baseline) != baseline:
        print("Better than the baseline. Record it: python tools/quality.py update")
    print("Nothing in framework/ is over its limit or its recorded number.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Decide how much of CI a change needs. Run by the changes, sdk and tui jobs in ci.yml.

Most pull requests add or fix a fetcher: files under fetchers/, their tests and
their docs. Running two textual versions and both SDK jobs over those re-tests
framework code the change did not touch, and the queue that builds up delays
every other pull request. So a change gets one of two scopes:

  full      everything. Any push (main is always tested in full), and any pull
            request that touches a file outside the list below.
  fetchers  the latest textual, and the azure / oci side of the sdk job only
            when that side of the tree changed.

The Pythons the `test` job runs do not depend on the scope: every pull request
gets the oldest and the deployed Python, each in shards, and a push gets all
five. ci.yml writes those rows out for each event.

The list is an ALLOWLIST. A path nobody thought about lands in `full`, so the
planner can only ever be wrong in the direction of running too much. That is
also why this file, ci.yml, pyproject.toml and requirements.txt need no entry
here: none of them is on the list, so a dependency bump (the case PR #59 slipped
through) always runs every job.

A change to Markdown files alone starts neither scope: ci.yml ignores it, and
ci-docs.yml runs DOCS_TESTS and the secrets scan in its place. That workflow
asks `--docs` whether the change is docs only, since its own path filter also
matches a pull request that changes code and docs together.

Usage, from a checkout with the parent commit present:
    python tools/ci_plan.py --event pull_request     # diffs HEAD^1..HEAD
    python tools/ci_plan.py --event push
    python tools/ci_plan.py --docs --base HEAD^1     # docs_only=true or false
    python tools/ci_plan.py --docs-tests             # the test files, one a line
Prints `key=value` lines and appends them to $GITHUB_OUTPUT when it is set.
Stdlib only, like tools/generate_chart.py: the job has no install step.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

# Trees a fetcher pull request may touch and still get the `fetchers` scope.
FETCHER_SCOPE_DIRS = ("fetchers/", "tests/", "docs/", "examples/", "comparators/", "validators/")

# Under tests/, these belong to the framework or the TUI and need `full`:
# conftest.py is shared by every test, and the rest is the suite the tui job
# runs. Keep in step with that job's pytest step in ci.yml.
FRAMEWORK_TESTS = re.compile(
    r"^tests/(conftest\.py$|test_tui_|__snapshots__/|test_manifest_autosave\.py$|test_target_editor\.py$)"
)

# Shared fetcher code and the category files: any provider's fetchers can read
# these, so a change here runs both SDK jobs.
SHARED_FETCHER_CODE = ("fetchers/_lib/", "fetchers/_categories/")

# Sentinel fetchers live under fetchers/azure/, and `entra` covers the Graph ones.
AZURE = re.compile(r"azure|entra|sentinel", re.IGNORECASE)
OCI = re.compile(r"(^|[/_.-])oci([/_.-]|$)", re.IGNORECASE)


# Every test module whose result can change with a Markdown file: it reads one,
# or checks that one exists. ci-docs.yml runs these. tests/conftest.py stops a
# test in any other module from opening a page, so a new reader must be added.
# test_cli.py opens none: `describe` and `env` look for a platform's README.
DOCS_TESTS = (
    "tests/test_aws_config_inventory.py",
    "tests/test_aws_inspector_findings_report.py",
    "tests/test_azure_change_work_items.py",
    "tests/test_checkov_bicep_fetcher.py",
    "tests/test_cli.py",
    "tests/test_comparators.py",
    "tests/test_crowdstrike_spotlight_vulnerability_report.py",
    "tests/test_datadog_permissions.py",
    "tests/test_docs.py",
    "tests/test_docs_site.py",
    "tests/test_pipeline_contract.py",
    "tests/test_qualys_was_findings_csv.py",
    "tests/test_release_highlights.py",
    "tests/test_release_tool.py",
    "tests/test_splunk_data_fetchers.py",
    "tests/test_splunk_fetchers.py",
    "tests/test_tenable_vuln_scan_csv.py",
)


def docs_only(paths: list[str] | None, head_ref: str = "") -> bool:
    """True if the change is Markdown files alone. An unreadable or empty diff, and the release PR, are not."""
    return bool(paths) and head_ref != RELEASE_BRANCH and all(p.endswith(".md") for p in paths)


def needs_full(path: str) -> bool:
    """True if this one path is outside what a fetcher pull request may touch."""
    if FRAMEWORK_TESTS.match(path):
        return True
    if path.startswith(FETCHER_SCOPE_DIRS):
        return False
    return not path.endswith(".md")


# The weekly release PR always comes from this branch (tools/release.py).
RELEASE_BRANCH = "release/next"


def plan(event: str, paths: list[str] | None, head_ref: str = "") -> dict[str, str]:
    """The scope and the jobs to run. `paths` is None when the diff could not be read.

    `head_ref` is the pull request's source branch. The release-check job runs
    only for the release branch, whatever the scope.
    """
    release = str(head_ref == RELEASE_BRANCH).lower()
    if event != "pull_request" or not paths or any(needs_full(p) for p in paths):
        return {"scope": "full", "azure": "true", "oci": "true", "release": release}
    shared = any(p.startswith(SHARED_FETCHER_CODE) for p in paths)
    return {
        "scope": "fetchers",
        "azure": str(shared or any(AZURE.search(p) for p in paths)).lower(),
        "oci": str(shared or any(OCI.search(p) for p in paths)).lower(),
        "release": release,
    }


def changed_paths(base: str = "HEAD^1") -> list[str] | None:
    """Paths that differ between `base` and HEAD, or None if git cannot say.

    On pull_request the checkout is the merge commit, whose first parent is the
    base branch, so HEAD^1..HEAD is exactly what the pull request brings.
    --no-renames lists both the old and the new path of a moved file.
    """
    try:
        out = subprocess.run(
            ["git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD"],
            check=True, capture_output=True, text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"ci_plan: could not read the diff, running everything: {exc}", file=sys.stderr)
        return None
    return [p for p in out.split("\0") if p]


def _output(lines: list[str]) -> None:
    """Print key=value lines, and hand them to later steps when GitHub runs this."""
    print("\n".join(lines))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--event", help="github.event_name")
    mode.add_argument("--docs", action="store_true", help="say whether the change is Markdown files alone")
    mode.add_argument("--docs-tests", action="store_true", help="list the test files a docs-only change runs")
    parser.add_argument("--base", default="HEAD^1", help="with --docs, the commit to compare HEAD with")
    args = parser.parse_args()

    if args.docs_tests:
        print("\n".join(DOCS_TESTS))
        return 0
    if args.docs:
        only = docs_only(changed_paths(args.base), os.environ.get("GITHUB_HEAD_REF", ""))
        _output([f"docs_only={str(only).lower()}"])
        return 0

    paths = changed_paths() if args.event == "pull_request" else None
    result = plan(args.event, paths, os.environ.get("GITHUB_HEAD_REF", ""))

    if paths:
        widening = [p for p in paths if needs_full(p)]
        print(f"{len(paths)} changed file(s); {len(widening)} outside the fetcher scope", file=sys.stderr)
        for p in widening[:20]:
            print(f"  full because of: {p}", file=sys.stderr)

    lines = [f"{key}={value}" for key, value in result.items()]
    _output(lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())

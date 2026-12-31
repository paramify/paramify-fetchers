"""The permissions table on the Datadog page has every fetcher and agrees with the code and each `app_key` description."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

DATADOG = Path(__file__).resolve().parent.parent / "fetchers" / "datadog"
sys.path.insert(0, str(DATADOG / "_shared"))

import datadog_access  # noqa: E402

FETCHERS = sorted(p.parent.name for p in DATADOG.glob("*/fetcher.yaml"))
USES_THE_MAP = [n for n in FETCHERS if "from datadog_access import" in (DATADOG / n / "fetcher.py").read_text()]
SECTION = (DATADOG / "README.md").read_text().split("### Required permissions\n")[1].split("\n### ")[0]
# From Datadog's list of permissions, which leaves out user_access_read, so the page says "maybe" for that one.
NOT_IN_READ_ONLY = {"api_keys_read", "audit_logs_read", "data_scanner_read", "integrations_read", "monitors_downtime",
                    "org_app_keys_read", "org_management", "user_access_read"}
ROWS = [[c.strip() for c in line.strip("|").split("|")] for line in SECTION.splitlines() if line.startswith("| `")]


def names(text):
    return set(re.findall(r"`([a-z_]+)`", text))


NEEDS = {name.strip("`").removeprefix("datadog_"): names(needs) for name, needs, _, _ in ROWS}
NOT_IN_ROLE = {name.strip("`").removeprefix("datadog_"): names(missing) for name, _, missing, _ in ROWS}


def test_every_fetcher_has_one_row():
    assert sorted(name.strip("`") for name, *_ in ROWS) == [f"datadog_{n}" for n in FETCHERS]


def test_the_third_column_has_what_the_read_only_role_lacks():
    assert NOT_IN_ROLE == {n: needs & NOT_IN_READ_ONLY for n, needs in NEEDS.items()}


@pytest.mark.parametrize("name", FETCHERS)
def test_the_app_key_description_names_the_same_permissions(name):
    secrets = yaml.safe_load((DATADOG / name / "fetcher.yaml").read_text())["secrets"]
    words = set(re.findall(r"[a-z_]+", next(s["description"] for s in secrets if s["name"] == "app_key")))
    assert words & set().union(*NEEDS.values()) == NEEDS[name]


@pytest.mark.parametrize("name", USES_THE_MAP)
def test_the_row_has_the_permissions_the_code_reports(name):
    code = (DATADOG / name / "fetcher.py").read_text()
    constants = {v: k for k, v in vars(datadog_access).items() if k.endswith("_PATH")}
    used = {permission for path, permission in datadog_access.PERMISSIONS.items()
            if f'"{path}"' in code or constants.get(path, path) in code}
    assert used - {datadog_access.NONE_LISTED} == NEEDS[name]
    row = next(needs for fetcher, needs, _, _ in ROWS if fetcher == f"`datadog_{name}`")
    assert (datadog_access.NONE_LISTED in used) == ("Datadog lists no permission" in row)

"""The manifest seen by tool: shared values are found, given to new fetchers, and never forced on a customized one."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from framework import api, tool_setup

ROOT = Path(__file__).resolve().parents[1]
E1, E2 = {"region": "us-east-1"}, {"region": "us-west-2"}


@pytest.fixture(scope="module")
def cat():
    return {c["name"]: c for c in api.catalog(ROOT)["categories"]}


def _by_name(cat, tool):
    return {f["name"]: f for f in cat[tool]["fetchers"]}


def _names(cat, tool, n):
    """`n` evidence fetchers of `tool` that bring no other fetcher with them."""
    return [f["name"] for f in cat[tool]["fetchers"] if f["kind"] != "discovery" and not f.get("depends_on")
            and not any(c["required"] and c["default"] is None for c in f["config"])][:n]


def _tool(m, tool, root=ROOT):
    return next(t for t in api.tool_views(m, root)["tools"] if t.category == tool)


def _entry(m, use):
    return next(e for e in m["run"]["fetchers"] if e["use"] == use)


GH = {"org": "acme", "secrets": {"token": "${env:GITHUB_TOKEN}"}}


def test_a_new_tool_says_in_words_what_it_needs(cat):
    m = api.init_manifest()
    api.add_fetchers(m, _names(cat, "github", 3), ROOT)
    api.add_fetchers(m, _names(cat, "okta", 2), ROOT)
    assert _tool(m, "github").needs == ["organization"]
    assert _tool(m, "okta").needs == ["API token", "Organization URL"]


def test_shared_targets_go_to_every_fetcher_and_to_the_next_one_added(cat):
    m = api.init_manifest()
    names = _names(cat, "github", 4)
    api.add_fetchers(m, names[:3], ROOT)
    assert len(api.set_shared_targets(m, "github", [GH], ROOT)) == 3
    api.add_fetchers(m, names[3:], ROOT)
    assert all(_entry(m, n)["targets"] == [GH] for n in names)
    assert _tool(m, "github").targets == [GH]
    assert api.validate(m, ROOT) == []


def test_a_customized_entry_is_left_alone_and_can_come_back(cat):
    m = api.init_manifest()
    names = _names(cat, "github", 4)
    api.add_fetchers(m, names, ROOT)
    api.set_shared_targets(m, "github", [GH], ROOT)
    own = {**GH, "repositories": "one"}
    _entry(m, names[0])["targets"] = [own]
    new = {**GH, "org": "other"}
    api.set_shared_targets(m, "github", [new], ROOT)
    assert _entry(m, names[0])["targets"] == [own]
    assert all(_entry(m, n)["targets"] == [new] for n in names[1:])
    assert [e.key for e in _tool(m, "github").entries if not e.follows] == [names[0]]
    api.use_shared_targets(m, names[0], "github", ROOT)
    assert _entry(m, names[0])["targets"] == [new]


def test_a_fetcher_takes_only_its_own_fields_and_each_target_once():
    d = {"supports_targets": True, "secrets": [], "target_schema": [{"name": "profile", "required": False}]}
    targets = [{"profile": "a", **E1}, {"profile": "a", **E2}, {"profile": "b", **E1}]
    assert tool_setup.project(targets, d) == [{"profile": "a"}, {"profile": "b"}]


def test_aws_runs_on_the_ambient_login_so_it_needs_nothing(cat):
    m = api.init_manifest()
    names = _names(cat, "aws", 5)
    api.add_fetchers(m, names, ROOT)
    assert _tool(m, "aws").ready
    api.set_shared_targets(m, "aws", [E1, E2], ROOT)
    assert _tool(m, "aws").targets == [E1, E2]
    api.set_shared_targets(m, "aws", [], ROOT)
    assert all("targets" not in e for e in m["run"]["fetchers"])


def test_a_field_only_some_fetchers_need_is_asked_on_those(cat):
    m = api.init_manifest()
    fetchers = _by_name(cat, "gitlab")
    api.add_fetchers(m, list(fetchers), ROOT)
    api.set_shared_targets(m, "gitlab", [{"url": "https://gitlab.example.com", "project_id": "1",
                                          "secrets": {"api_token": "${env:GITLAB_API_TOKEN}"}}], ROOT)
    needs = {e.key: e.needs for e in _tool(m, "gitlab").entries if e.needs}
    assert needs and all("project" not in " ".join(n).lower() for n in needs.values())
    api.set_shared_targets(m, "gitlab", [], ROOT)


def test_a_new_fetcher_reads_the_variable_the_tool_already_uses(cat):
    m = api.init_manifest()
    first, second = _names(cat, "okta", 2)
    api.add_fetchers(m, [first], ROOT)
    api.set_secret(m, first, "api_token", "OKTA_PROD_TOKEN")
    api.add_fetchers(m, [second], ROOT)
    assert _entry(m, second)["secrets"]["api_token"] == "${env:OKTA_PROD_TOKEN}"


def test_two_entries_of_one_fetcher_are_both_shown(cat):
    m = api.init_manifest()
    name = _names(cat, "github", 1)[0]
    api.add_fetchers(m, [name], ROOT)
    m["run"]["fetchers"].append(deepcopy(m["run"]["fetchers"][0]))
    assert [e.key for e in _tool(m, "github").entries] == [name, f"{name}#1"]


def test_a_tool_is_never_ready_when_validate_refuses_it(cat):
    """With every fetcher in the catalog added."""
    m = api.init_manifest()
    api.add_fetchers(m, [f["name"] for c in cat.values() for f in c["fetchers"]], ROOT)
    out = api.tool_views(m, ROOT)
    refused = {e.split(":")[0] for e in api.validate(m, ROOT)}
    clean = {e.key for t in out["tools"] for e in t.entries if not e.needs and not t.needs}
    assert refused and not refused & clean


@pytest.mark.parametrize("target,taken,want", [
    ({"org": "acme"}, [], "GITHUB_TOKEN"),
    ({"org": "acme-gov"}, ["GITHUB_TOKEN"], "GITHUB_TOKEN_ACME_GOV"),
    ({"org": "acme"}, ["GITHUB_TOKEN", "GITHUB_TOKEN_ACME"], "GITHUB_TOKEN_ACME_2"),
    ({}, ["GITHUB_TOKEN"], "GITHUB_TOKEN_2"),
])
def test_a_second_target_gets_its_own_variable(target, taken, want):
    assert tool_setup.env_for_target("GITHUB_TOKEN", target, taken) == want


def test_labels_read_as_words():
    assert [tool_setup.label(n) for n in ("api_token", "org", "project_id")] == ["API token", "Organization",
                                                                                 "Project ID"]
    assert tool_setup.fetcher_label("aws_acm_certificate_status", "aws") == "ACM certificate status"
    assert tool_setup.holds_credential("api_token") and not tool_setup.holds_credential("org_url")

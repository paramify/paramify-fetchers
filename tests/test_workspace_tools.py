"""Which tools a workspace's components point to (framework.workspace_tools), and `paramify tools`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from framework import api, workspace_tools
from framework.cli import app

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def cats():
    return api.catalog(ROOT)["categories"]


@pytest.mark.parametrize("name, tools", [
    # Names as people write them in Paramify.
    ("Amazon GuardDuty", ["aws"]), ("AWS GovCloud", ["aws"]), ("AWS US East/West", ["aws"]),
    ("Amazon Elastic Kubernetes Service (EKS)", ["aws", "k8s"]), ("Kubernetes", ["kubernetes"]),
    ("Azure Container Registry", ["azure"]), ("Microsoft Entra ID", ["azure"]), ("Wiz for Government", ["wiz"]),
    ("KnowBe4 Platform (KSAT + PhishER)", ["knowbe4"]), ("Nessus Pro", ["tenable"]), ("GitHub Actions", ["github"]),
    ("GitLab - SaaS", ["gitlab"]), ("Okta Single Sign-On", ["okta"]), ("okta", ["okta"]),
    ("SentinelOne Singularity Platform High", ["sentinelone"]), ("Jira Service Management", ["jira"]),
    # Another product, or not a tool at all.
    ("Azure DevOps", []), ("Google Workspace", []), ("Google Drive", []), ("Application to Web Storage", []),
    ("SimpleDocs Website", []), ("Shell", []),
])
def test_a_component_points_to_its_tools(cats, name, tools):
    got = workspace_tools.match([name], cats)
    assert sorted(got.found) == tools and got.unmatched == ([] if tools else [name])


def test_only_products_count_as_components():
    element = {"type": "COMPONENT", "subtype": "COM_SAAS", "name": "Okta"}
    names = workspace_tools.component_names({"elements": [
        element, dict(element), {**element, "type": "PARTY", "name": "Acme"}, {**element, "name": None}, "junk",
        {**element, "subtype": "COM_PROCESS", "name": "GitHub Review Process"},
        {**element, "subtype": "COM_FEDRAMP_SYSTEM", "name": "System Security Plan - AWS"}, {**element, "name": "AWS"}]})
    assert names == ["AWS", "Okta"]


def test_every_category_has_a_name_to_match_or_says_it_has_none(cats):
    assert {c["name"] for c in cats if not c["known_as"]} == {"demo", "web"}


def _elements(*names):
    return {"elements": [{"type": "COMPONENT", "subtype": "COM_SAAS", "name": n} for n in names]}


def test_the_command_lists_what_it_found_and_what_has_no_fetchers(monkeypatch):
    monkeypatch.setattr(api, "_workspace_get", lambda path, **kw: _elements("Okta", "Amazon S3", "Amazon RDS", "Slack"))
    out = CliRunner().invoke(app, ["tools"]).output
    assert "Okta" in out and "Amazon RDS, Amazon S3" in out and "No fetchers yet: Slack" in out
    doc = json.loads(CliRunner().invoke(app, ["tools", "--json"]).output)
    assert doc["ok"] and doc["found"]["aws"] == ["Amazon RDS", "Amazon S3"] and doc["unmatched"] == ["Slack"]


def test_a_workspace_that_cannot_be_read_says_why(monkeypatch):
    def refuse(path, **kw):
        raise RuntimeError("Paramify rejected the token (HTTP 401)")

    monkeypatch.setattr(api, "_workspace_get", refuse)
    out = CliRunner().invoke(app, ["tools"])
    assert out.exit_code == 1 and "rejected the token" in out.output

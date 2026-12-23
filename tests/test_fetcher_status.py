"""Beta fetchers: `status: beta` in fetcher.yaml, and the BETA label that
`paramify describe` and the TUI put on such a fetcher wherever it is named.

The registry has no beta fetcher on main yet, so these tests mark demo_hello as
one by wrapping fetcher discovery, the same way the community tests do.
"""

from __future__ import annotations

import dataclasses

import pytest
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from framework import api
from framework.cli import app
from framework.config_loader import _parse_fetcher, discover_fetchers

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from framework.tui import palette  # noqa: E402
from tests.test_tui_community_fetchers import (  # noqa: E402
    REPO_ROOT,
    SCHEMA,
    _manifest,
    _yaml,
)


def test_status_defaults_to_stable_and_reads_beta():
    here = REPO_ROOT / "fetchers" / "demo" / "x"
    assert _parse_fetcher(_yaml(), here).status == "stable"
    assert _parse_fetcher(_yaml(status="beta"), here).status == "beta"


def test_schema_takes_stable_or_beta_only():
    v = Draft202012Validator(SCHEMA)
    assert not list(v.iter_errors(_yaml(status="beta")))
    assert not list(v.iter_errors(_yaml(status="stable")))
    assert list(v.iter_errors(_yaml(status="alpha")))


def test_catalog_carries_the_status():
    cat = api.catalog(REPO_ROOT)
    statuses = {f["status"] for c in cat["categories"] for f in c["fetchers"]}
    assert "stable" in statuses
    assert statuses <= {"stable", "beta"}


@pytest.fixture
def demo_hello_as(monkeypatch):
    """Rewrite demo_hello's descriptor fields (status, source) as discovery returns it."""
    def mark(**fields):
        def discover(root):
            found = discover_fetchers(root)
            found["demo_hello"] = dataclasses.replace(found["demo_hello"], **fields)
            return found
        monkeypatch.setattr(api, "discover_fetchers", discover)
    return mark


def test_describe_marks_a_beta_fetcher(demo_hello_as, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    runner = CliRunner()
    assert "[beta]" not in runner.invoke(app, ["describe", "demo_hello"]).output
    demo_hello_as(status="beta")
    out = runner.invoke(app, ["describe", "demo_hello"])
    assert out.exit_code == 0, out.output
    assert "[beta]" in out.output.splitlines()[0]


def test_tags_follow_the_name_community_then_beta():
    assert palette.fetcher_tags(None).plain == ""
    assert palette.fetcher_tags({"status": "stable"}).plain == ""
    assert palette.fetcher_tags({"status": "beta"}).plain == "   BETA "
    both = palette.fetcher_tags({"source": "community", "status": "beta"}).plain
    assert both.split() == ["COMMUNITY", "BETA"]


def _demo_line(tmp_path, run_tui, on_setup):
    async def body(app, pilot):
        return (await on_setup(app, pilot, "demo"))._rows["fetcher:demo_hello"]

    return run_tui(body, _manifest(tmp_path))


def test_set_up_labels_a_beta_fetcher_and_says_what_it_means(tmp_path, demo_hello_as, run_tui, on_setup):
    demo_hello_as(status="beta")
    row = _demo_line(tmp_path, run_tui, on_setup)
    assert "BETA" in row.text.plain and palette.BETA_NOTE in row.help


def test_an_ordinary_fetcher_has_no_beta_label(tmp_path, run_tui, on_setup):
    row = _demo_line(tmp_path, run_tui, on_setup)
    assert "BETA" not in row.text.plain and palette.BETA_NOTE not in row.help

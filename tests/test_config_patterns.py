"""Pattern-list config fields (type: patterns): parsing, grammar, the runner's hand-off, validate and the CLI."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import sys
from pathlib import Path

import pytest
from dotenv import load_dotenv
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from framework import api, manifest_check, patterns
from framework.cli import app
from framework.config_loader import discover_fetchers, discover_platforms
from framework.contract import (
    ConfigField,
    Fetcher,
    ManifestEntry,
    PlatformConfig,
    PlatformSpec,
    TargetField,
    TargetInstance,
)
from framework.envelope import wrap_outputs
from framework.runner.executor import (
    _apply_config,
    config_patterns,
    config_patterns_unread,
    merged_config,
    run_entry,
    secret_env_vars,
)
from framework.secret_resolver import view_runtime_value

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "azure" / "_shared"))

from scope_exclusions import parse_patterns  # noqa: E402

RESOURCE = ("rg", "location", "id")
runner = CliRunner()


def field(name="exclusions", env="EXCLUSIONS", prefixes=RESOURCE, bare=False) -> ConfigField:
    return ConfigField(name=name, type="patterns", env=env, prefixes=prefixes, bare=bare)


def fetcher(tmp_path, **schema) -> Fetcher:
    return Fetcher(name="t_fetcher", version="0.1.0", description="t", category="testcat", runtime_type="python",
                   runtime_entry="fetcher.py", runtime_timeout=None, output_type="json", output_path="out.json",
                   output_aggregation=None, secrets=[], supports_targets=False, target_schema={}, path=tmp_path,
                   config_schema=schema or {"exclusions": field()}, evidence_set=None)


# --------------------------------------------------------------------------- #
# parse / check / hand-off
# --------------------------------------------------------------------------- #

def test_a_list_holds_patterns_and_pattern_reason_pairs():
    items, problems = patterns.parse(["rg:rg-a", {"pattern": " location:eastus2 ", "reason": " Out of scope "},
                                      {"pattern": "id:/x", "reason": ""}])
    assert problems == []
    assert items == [patterns.Item("rg:rg-a"), patterns.Item("location:eastus2", "Out of scope"),
                     patterns.Item("id:/x")]


@pytest.mark.parametrize("value, problem", [
    ({"pattern": "rg:a"}, "expected a list of patterns, got dict"),
    ([3], "item 1 is int"),
    ([{"pattern": "rg:a", "note": "x"}], "item 1 has note; an item takes only pattern and reason"),
    ([{"reason": "x"}], "item 1 has no pattern"),
    ([{"pattern": "rg:a", "reason": 5}], "item 1's reason is int"),
    (["", "www"], "item 1 is empty"),
])
def test_a_badly_shaped_value_is_refused(value, problem):
    assert any(p.startswith(problem) for p in patterns.problems(value, RESOURCE, False))


@pytest.mark.parametrize("pattern, problem", [
    ("route:qa-*", "has the unknown prefix 'route:'; this field takes rg:, location:, id:"),
    ("eastus2", "needs one of the prefixes rg:, location:, id:"),
    ("rg:", "has nothing after its prefix"),
    ("location:Region East", "has a space or a comma"),
    ("rg:a,rg:b", "has a space or a comma"),
    ("rg:${env:X}", "holds a ${env:} reference; a reference isn't read inside a pattern"),
])
def test_the_grammar_refuses_what_the_fetcher_would_fail_on(pattern, problem):
    [found] = patterns.check([patterns.Item(pattern)], RESOURCE, bare=False)
    assert problem in found


@pytest.mark.parametrize("pattern", ["tag:=Prod", 'tag:""', 'tag:""=x', 'TAG:" "=x'])
def test_a_tag_pattern_without_a_name_is_refused(pattern):
    [found] = patterns.check([patterns.Item(pattern)], RESOURCE + ("tag",), bare=False)
    assert "has no tag name" in found


@pytest.mark.parametrize("pattern", ["tag:Boundary", "tag:Boundary=", "tag:Env*=x", 'tag:"Cost Center"="a=b"'])
def test_a_tag_pattern_with_a_name_passes(pattern):
    assert patterns.check([patterns.Item(pattern)], RESOURCE + ("tag",), bare=False) == []


def test_prefixes_compare_without_case_and_duplicates_are_refused():
    assert patterns.check([patterns.Item("Location:eastus2")], RESOURCE, False) == []
    assert patterns.check([patterns.Item("rg:a"), patterns.Item("RG:A")], RESOURCE, False) == [
        "pattern 'RG:A' is listed twice"]


def test_a_case_sensitive_field_refuses_only_an_exact_repeat():
    items = [patterns.Item("tag:Env=PRD"), patterns.Item("tag:env=prd"), patterns.Item("tag:Env=PRD")]
    assert patterns.check(items, ("tag",), False, case_sensitive=True) == ["pattern 'tag:Env=PRD' is listed twice"]
    assert len(patterns.check(items, ("tag",), False)) == 2
    assert patterns.problems(["www", "WWW"], case_sensitive=True) == []


def test_a_field_with_no_prefixes_refuses_any_prefix():
    assert "this field takes no prefixes" in patterns.check([patterns.Item("route:qa")], (), True)[0]
    assert patterns.check([patterns.Item("www")], (), True) == []


def test_a_literal_field_refuses_wildcards_and_reads_brackets_as_characters():
    literal = [patterns.Item("path:$/A/*"), patterns.Item("path:$/A?"), patterns.Item("path:$/A/[Legacy]")]
    assert patterns.check(literal, ("path",), False, globs=False) == [
        f"pattern {p!r} has a wildcard (* or ?); this field takes literal patterns only" for p in ("path:$/A/*", "path:$/A?")]
    assert patterns.check(literal, ("path",), False) == []
    assert patterns.problems(["path:$/A/*"], ("path",), False, globs=False)
    assert api.grammar_text(("path",), False, globs=False) == "path: patterns without wildcards"


def test_a_whole_reference_has_no_problem_of_its_own():
    assert patterns.problems(" ${env:AZURE_RESOURCE_EXCLUSIONS} ", RESOURCE, False) == []
    assert patterns.reference("${env:AZURE_RESOURCE_EXCLUSIONS}") == "AZURE_RESOURCE_EXCLUSIONS"
    assert patterns.display("${env:AZURE_RESOURCE_EXCLUSIONS}") == "${env:AZURE_RESOURCE_EXCLUSIONS}"
    assert patterns.count("${env:AZURE_RESOURCE_EXCLUSIONS}") == 0


@pytest.mark.parametrize("value, problem", [
    ("rg:a ${env:MORE}", patterns.PARTIAL_REFUSAL),
    ("${env:lower}", "'${env:lower}' is a malformed reference"),
    (["rg:a", "${env:MORE}"], f"item 2 is a ${{env:}} reference; {patterns.MIXED_REFUSAL}"),
    ([{"pattern": "${env:MORE}", "reason": "x"}], f"item 1 is a ${{env:}} reference; {patterns.MIXED_REFUSAL}"),
    (["${env:ONLY}"], f"item 1 is a ${{env:}} reference; {patterns.MIXED_REFUSAL}"),
])
def test_a_reference_that_is_not_the_whole_value_is_refused(value, problem):
    [found] = patterns.problems(value, RESOURCE, False)
    assert found.startswith(problem)


@pytest.mark.parametrize("raw", [
    "rg:a, location:b", "rg:a location:b id:/subscriptions/0/resourceGroups/rg-c", " route: qa-*, Route:legacy ",
    "qa.*,dev.*", "www  *.example.com.",
])
def test_a_string_reads_as_the_fetchers_own_parser_reads_it(raw):
    assert [i.pattern for i in patterns.parse(raw)[0]] == parse_patterns(raw)
    assert parse_patterns(patterns.to_env(raw)) == parse_patterns(raw)


def test_a_list_reaches_the_fetcher_as_one_comma_separated_string():
    value = ["rg:a", {"pattern": "location:b", "reason": "why"}, "route:qa-*"]
    assert patterns.to_env(value) == "rg:a,location:b,route:qa-*"
    assert parse_patterns(patterns.to_env(value)) == ["rg:a", "location:b", "route:qa-*"]
    assert patterns.display(value) == "rg:a, location:b, route:qa-*"
    assert patterns.from_cli("rg:a, location:b") == ["rg:a", "location:b"]


# --------------------------------------------------------------------------- #
# runner
# --------------------------------------------------------------------------- #

def test_the_runner_injects_the_list_and_an_entry_list_replaces_the_platform_list(tmp_path):
    f = fetcher(tmp_path)
    platform = PlatformConfig(config={"exclusions": [{"pattern": "location:a", "reason": "boundary"}, "rg:b"]})
    env: dict = {}
    _apply_config(env, f, None, platform, ManifestEntry(use="x"))
    assert env["EXCLUSIONS"] == "location:a,rg:b"
    env = {}
    _apply_config(env, f, None, platform, ManifestEntry(use="x", config={"exclusions": ["rg:c"]}))
    assert env["EXCLUSIONS"] == "rg:c"
    env = {}
    _apply_config(env, f, None, platform, ManifestEntry(use="x", config={"exclusions": []}))
    assert env["EXCLUSIONS"] == ""


def test_an_invalid_pattern_stops_the_entry_before_the_fetcher_runs(tmp_path):
    with pytest.raises(RuntimeError, match="unknown prefix 'route:'"):
        _apply_config({}, fetcher(tmp_path), None, None, ManifestEntry(use="x", config={"exclusions": ["route:a"]}))


REF = ManifestEntry(use="x", config={"exclusions": "${env:MY_PATTERNS}"})


def test_a_referenced_list_reaches_the_fetcher_as_the_same_string(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_PATTERNS", ' rg:a, location:b  tag:"Cost Center"=Shared ')
    merged = merged_config(fetcher(tmp_path, exclusions=field(prefixes=RESOURCE + ("tag",))), None, None, REF)
    assert merged.errors == {} and merged.referenced == {"exclusions": "${env:MY_PATTERNS}"}
    env: dict = {}
    secrets: set = set()
    _apply_config(env, fetcher(tmp_path, exclusions=field(prefixes=RESOURCE + ("tag",))), None, None, REF, secrets)
    assert env["EXCLUSIONS"] == 'rg:a,location:b,tag:"Cost Center"=Shared'
    assert env["EXCLUSIONS"] == patterns.to_env(["rg:a", "location:b", 'tag:"Cost Center"=Shared'])
    assert secrets == set()  # not masked: the patterns go into the evidence metadata anyway


NO_PATTERNS = [(None, "unset"), ("", "empty"), ("   ", "empty"), (" , ,", "empty"), ("none", "none"),
               (" NONE ", "none"), ("None", "none")]


def hold(monkeypatch, var, held):
    monkeypatch.setenv(var, "x" if held is None else held)  # set first, so the undo removes it either way
    if held is None:
        monkeypatch.delenv(var)


@pytest.mark.parametrize("held, state", NO_PATTERNS)
def test_an_entrys_referenced_list_holding_no_patterns_replaces_the_platform_list_and_the_run_says_so(
        tmp_path, monkeypatch, held, state):
    # A missing CI secret or a compose ${X} left unset arrives as one of these: it runs with no patterns, and the note
    # is how it shows.
    hold(monkeypatch, "MY_PATTERNS", held)
    platform = PlatformConfig(config={"exclusions": ["rg:platform"]})
    merged = merged_config(fetcher(tmp_path), None, platform, REF)
    assert (merged.errors, merged.unset) == ({}, [])
    assert (merged.values["exclusions"], merged.sources["exclusions"]) == ("", "entry")
    assert merged.no_patterns == {"exclusions": ("MY_PATTERNS", state)}
    env: dict = {}
    _apply_config(env, fetcher(tmp_path), None, platform, REF)
    assert env == {"EXCLUSIONS": ""}
    (tmp_path / "fetcher.py").write_text(WRITES_ONE_FILE)
    notes: list = []
    [result] = run_entry(fetcher(tmp_path), REF, tmp_path / "out", None, platform, on_note=notes.append)
    assert result.exit_code == 0 and result.config_patterns is None
    assert notes == [f"exclusions: no patterns (${{env:MY_PATTERNS}} is {state})."]


@pytest.mark.parametrize("held, state", NO_PATTERNS)
def test_a_referenced_platform_list_holding_no_patterns_gives_none_to_the_entries_taking_it(
        tmp_path, monkeypatch, held, state):
    hold(monkeypatch, "PLATFORM_PATTERNS", held)
    platform = PlatformConfig(config={"exclusions": "${env:PLATFORM_PATTERNS}"})
    merged = merged_config(fetcher(tmp_path), None, platform, ManifestEntry(use="x"))
    assert (merged.errors, merged.values["exclusions"], merged.sources["exclusions"]) == ({}, "", "platform")
    (tmp_path / "fetcher.py").write_text(WRITES_ONE_FILE)
    notes: list = []
    [result] = run_entry(fetcher(tmp_path), ManifestEntry(use="x"), tmp_path / "out", None, platform,
                         on_note=notes.append)
    assert result.exit_code == 0 and result.config_patterns is None
    assert notes == [f"exclusions: no patterns (${{env:PLATFORM_PATTERNS}} is {state})."]


def test_the_tui_flags_a_referenced_list_holding_no_patterns(monkeypatch):
    pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")
    from rich.console import Console

    from framework.tui import render

    use = "azure_key_vault_configuration"
    entry = {"use": use, "config": {"resource_exclusions": "${env:KV_EXCLUSIONS}"}}
    m = {"run": {"fetchers": [entry]}}
    for held, state in ((None, "unset"), ("", "unset"), ("none", "unset"), ("rg:a", "set")):
        hold(monkeypatch, "KV_EXCLUSIONS", held)
        view = api.effective_config(m, [use], REPO_ROOT)[use]
        field = next(f for f in view if f["name"] == "resource_exclusions")
        assert (field["reference"], field["reference_state"]) == ("${env:KV_EXCLUSIONS}", state)
    for held, shown in ((None, "unset"), ("none", "none")):
        hold(monkeypatch, "KV_EXCLUSIONS", held)
        console = Console(width=200, record=True)
        console.print(render.entry_detail({"name": use, "secrets": [], "config": []}, entry,
                                          config_view=api.effective_config(m, [use], REPO_ROOT)[use]))
        assert f"${{env:KV_EXCLUSIONS}}  ({shown})  → no patterns" in console.export_text()


@pytest.mark.parametrize("held, state", [(None, "unset"), ("", "empty"), ("none", "none")])
def test_a_reference_holding_no_patterns_shows_as_unset_and_compares_as_an_empty_list(
        tmp_path, monkeypatch, held, state):
    fetchers = {n: dataclasses.replace(fetcher(tmp_path), name=n) for n in ("t_a", "t_b")}
    m = {"run": {"fetchers": [{"use": "t_a", "config": {"exclusions": "${env:MY_PATTERNS}"}},
                              {"use": "t_b", "config": {"exclusions": []}}]}}
    hold(monkeypatch, "MY_PATTERNS", held)
    [ref] = [f for f in api.effective_config(m, ["t_a"], tmp_path, fetchers, {})["t_a"] if f["name"] == "exclusions"]
    assert (ref["reference_state"], ref["no_patterns"], view_runtime_value(ref)) == ("unset", state, "")
    shared = api.shared_config_state(m, ["t_a", "t_b"], "exclusions", tmp_path, fetchers=fetchers, platforms={})
    assert shared["conflict"] is False
    m["run"]["fetchers"][1]["config"]["exclusions"] = ["rg:a"]
    for held, conflict in (("rg:a", False), ("rg:b", True)):
        hold(monkeypatch, "MY_PATTERNS", held)
        shared = api.shared_config_state(m, ["t_a", "t_b"], "exclusions", tmp_path, fetchers=fetchers, platforms={})
        assert shared["conflict"] is conflict


def test_dotenv_empty_or_commented_or_none_means_no_patterns_and_says_which(tmp_path, monkeypatch):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    for var in ("MY_PATTERNS", "OTHER_PATTERNS"):
        monkeypatch.setenv(var, "x")  # so the undo also removes what refresh_env sets below
        monkeypatch.delenv(var)
    (tmp_path / ".env").write_text("MY_PATTERNS=\n# OTHER_PATTERNS=\n")
    api.refresh_env(tmp_path)
    assert "MY_PATTERNS" not in os.environ  # refresh_env still copies no empty value
    assert patterns.read("MY_PATTERNS") == "" and patterns.read("OTHER_PATTERNS") is None
    assert patterns.read("MY_PATTERNS", {}) is None  # an explicit environ is read alone
    assert merged_config(fetcher(tmp_path), None, None, REF).no_patterns == {"exclusions": ("MY_PATTERNS", "empty")}
    other = ManifestEntry(use="x", config={"exclusions": "${env:OTHER_PATTERNS}"})
    assert merged_config(fetcher(tmp_path), None, None, other).no_patterns == {
        "exclusions": ("OTHER_PATTERNS", "unset")}
    (tmp_path / ".env").write_text("MY_PATTERNS=none\n")
    api.refresh_env(tmp_path)
    merged = merged_config(fetcher(tmp_path), None, None, REF)
    assert (merged.errors, merged.values["exclusions"]) == ({}, "")
    assert merged.no_patterns == {"exclusions": ("MY_PATTERNS", "none")}


@pytest.mark.parametrize("cleared, state", [("MY_PATTERNS=\n", "empty"), ("# MY_PATTERNS=\n", "unset"),
                                            (None, "unset")])
def test_a_pattern_variable_cleared_in_dotenv_stops_applying_in_a_long_lived_process(
        tmp_path, monkeypatch, cleared, state):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    hold(monkeypatch, "MY_PATTERNS", None)
    env = tmp_path / ".env"
    env.write_text("MY_PATTERNS=rg:a\n")
    api.refresh_env(tmp_path)
    assert merged_config(fetcher(tmp_path), None, None, REF).values["exclusions"] == "rg:a"
    if cleared is None:
        env.unlink()
    else:
        env.write_text(cleared)
    api.refresh_env(tmp_path)  # the TUI running again
    assert "MY_PATTERNS" not in os.environ and api._FILLED_FROM_DOTENV == {}
    merged = merged_config(fetcher(tmp_path), None, None, REF)
    assert (merged.values["exclusions"], merged.no_patterns) == ("", {"exclusions": ("MY_PATTERNS", state)})


@pytest.mark.parametrize("held, problem", [
    ("route:qa-*", "pattern 'route:qa-*' has the unknown prefix 'route:'"),
    ("rg:a,RG:A", "pattern 'RG:A' is listed twice"),
    ("rg:${env:NESTED}", "pattern 'rg:${env:NESTED}' holds a ${env:} reference"),
    ("${env:NESTED}", "pattern '${env:NESTED}' holds a ${env:} reference"),
])
def test_a_grammar_error_in_the_referenced_value_names_the_variable(tmp_path, monkeypatch, held, problem):
    monkeypatch.setenv("MY_PATTERNS", held)
    error = merged_config(fetcher(tmp_path), None, None, REF).errors["exclusions"]
    assert error.startswith(f"config 'exclusions' from ${{env:MY_PATTERNS}}: {problem}")


def test_a_referenced_list_never_reads_a_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("PARAMIFY_UPLOAD_API_TOKEN", "leak-probe-aaaaaaaa")
    monkeypatch.setenv("MY_TOKEN_LIST", "rg:a")
    for var in ("PARAMIFY_UPLOAD_API_TOKEN", "MY_TOKEN_LIST"):
        entry = ManifestEntry(use="x", config={"exclusions": f"${{env:{var}}}"})
        merged = merged_config(fetcher(tmp_path), None, None, entry, frozenset({"PARAMIFY_UPLOAD_API_TOKEN"}))
        assert merged.errors == {"exclusions": f"config 'exclusions' reads ${{env:{var}}}, which holds a secret; "
                                               "config references can't read secrets"}
        assert merged.referenced == {}


def test_a_list_for_a_field_that_is_not_patterns_fails_validate_and_the_run():
    # A category-wide list reaching a fetcher that declares the key a string.
    fetchers, platforms = discover_fetchers(REPO_ROOT), discover_platforms(REPO_ROOT)
    f = fetchers["azure_alert_rules"]
    string_field = dataclasses.replace(f.config_schema["resource_exclusions"], type="string", prefixes=(), bare=True)
    fetchers["azure_alert_rules"] = dataclasses.replace(
        f, config_schema={**f.config_schema, "resource_exclusions": string_field})
    boundary = [{"pattern": "rg:dev-*", "reason": "Outside the boundary"}]
    m = manifest("azure_alert_rules", "azure_key_vault_configuration", platform={"resource_exclusions": boundary})
    problem = ("config 'resource_exclusions' is a string field of azure_alert_rules, but platforms.azure.config "
               "gives it a list; only a `type: patterns` field takes a list")
    assert api.validate(m, REPO_ROOT, fetchers, platforms) == [f"azure_alert_rules: {problem}"]
    with pytest.raises(RuntimeError, match=re.escape(f"azure_alert_rules: {problem}")):
        _apply_config({}, fetchers["azure_alert_rules"], platforms["azure"],
                      PlatformConfig(config={"resource_exclusions": boundary}), ManifestEntry(use="azure_alert_rules"))


def test_a_map_for_a_field_that_is_not_patterns_is_refused(tmp_path):
    f = fetcher(tmp_path, n=ConfigField(name="n", type="integer", env="N"))
    merged = merged_config(f, None, None, ManifestEntry(use="x", config={"n": {"a": 1}}))
    assert merged.errors == {"n": "config 'n' is an integer field of t_fetcher, but t_fetcher.config gives it a map; "
                                  "only a `type: patterns` field takes a list"}


def test_an_unset_pattern_list_reaches_the_fetcher_empty_so_no_env_file_or_shell_fills_it(tmp_path, monkeypatch):
    monkeypatch.setenv("EXCLUSIONS", "rg:from-the-shell")
    env: dict = {}
    f = fetcher(tmp_path, exclusions=field(), other=ConfigField(name="other", env="OTHER"))
    _apply_config(env, f, None, PlatformConfig(passthrough_env=["EXCLUSIONS"]), ManifestEntry(use="x"))
    assert env == {"EXCLUSIONS": ""}
    # What the fetcher's load_dotenv() does with it: a set variable, even an empty one, isn't overridden.
    monkeypatch.setenv("EXCLUSIONS", env["EXCLUSIONS"])
    (tmp_path / ".env").write_text("EXCLUSIONS=rg:prod-*\n")
    load_dotenv(tmp_path / ".env")
    assert os.environ["EXCLUSIONS"] == ""


def test_a_category_declared_patterns_field_reaches_its_fetchers(tmp_path):
    spec = PlatformSpec(category="testcat", config_schema={"exclusions": field()})
    f = fetcher(tmp_path, other=ConfigField(name="other"))
    env: dict = {}
    _apply_config(env, f, spec, PlatformConfig(config={"exclusions": ["rg:a"]}), ManifestEntry(use="x"))
    assert env["EXCLUSIONS"] == "rg:a"


# --------------------------------------------------------------------------- #
# metadata.config_patterns
# --------------------------------------------------------------------------- #

ENVELOPE_VALIDATOR = Draft202012Validator(json.loads((REPO_ROOT / "framework/schemas/envelope_schema.json").read_text()))
WRITES_ONE_FILE = "import os, json\njson.dump({'ok': True}, open(os.path.join(os.environ['EVIDENCE_DIR'], 'ev.json'), 'w'))\n"


def run_and_wrap(tmp_path, f, entry, platform=None) -> dict:
    (tmp_path / "fetcher.py").write_text(WRITES_ONE_FILE)
    out = tmp_path / f"out-{len(list(tmp_path.glob('out-*')))}"
    [result] = run_entry(f, entry, out, None, platform)
    assert result.exit_code == 0, result.stderr
    wrap_outputs(result, f, "run-1", out)
    envelope = json.loads((out / "ev.json").read_text())
    assert not list(ENVELOPE_VALIDATOR.iter_errors(envelope))
    return envelope


def test_each_pattern_reaches_the_envelope_with_its_reason_and_the_layer_that_set_it(tmp_path):
    f = fetcher(tmp_path)
    platform = PlatformConfig(config={"exclusions": [{"pattern": "location:a", "reason": "boundary"}, "rg:b"]})
    meta = run_and_wrap(tmp_path, f, ManifestEntry(use="x"), platform)["metadata"]
    assert meta["config_patterns"] == {"exclusions": [
        {"pattern": "location:a", "reason": "boundary", "source": "platform"},
        {"pattern": "rg:b", "reason": None, "source": "platform"}]}
    entry = ManifestEntry(use="x", config={"exclusions": "rg:c id:/d"})
    meta = run_and_wrap(tmp_path, f, entry, platform)["metadata"]
    assert meta["config_patterns"] == {"exclusions": [{"pattern": "rg:c", "reason": None, "source": "entry"},
                                                      {"pattern": "id:/d", "reason": None, "source": "entry"}]}


def test_patterns_read_from_a_reference_reach_the_envelope_with_the_source_env(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_PATTERNS", "rg:a, location:b")
    platform = PlatformConfig(config={"exclusions": "${env:MY_PATTERNS}"})
    meta = run_and_wrap(tmp_path, fetcher(tmp_path), ManifestEntry(use="x"), platform)["metadata"]
    assert meta["config_patterns"] == {"exclusions": [{"pattern": "rg:a", "reason": None, "source": "env"},
                                                      {"pattern": "location:b", "reason": None, "source": "env"}]}
    monkeypatch.setenv("MY_PATTERNS", "none")
    assert "config_patterns" not in run_and_wrap(tmp_path, fetcher(tmp_path), ManifestEntry(use="x"), platform)[
        "metadata"]


@pytest.mark.parametrize("held, state", [(None, "unset"), ("", "empty"), (" , ", "empty"), ("none", "none")])
def test_a_reference_holding_no_patterns_is_recorded_in_the_envelope(tmp_path, monkeypatch, held, state):
    hold(monkeypatch, "MY_PATTERNS", held)
    platform = PlatformConfig(config={"exclusions": ["rg:plat"]})  # the entry's own reference still replaces it
    meta = run_and_wrap(tmp_path, fetcher(tmp_path), REF, platform)["metadata"]
    assert "config_patterns" not in meta and meta["config_patterns_unread"] == {"exclusions": state}


def test_a_reference_holding_patterns_adds_no_unread_state(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_PATTERNS", "rg:a")
    meta = run_and_wrap(tmp_path, fetcher(tmp_path), REF)["metadata"]
    assert "config_patterns_unread" not in meta and meta["config_patterns"] == {
        "exclusions": [{"pattern": "rg:a", "reason": None, "source": "env"}]}


TARGET_FETCHER_PY = ("import os, json\njson.dump({'sub': os.environ.get('SUB')}, "
                     "open(os.path.join(os.environ['EVIDENCE_DIR'], 'ev-' + os.environ['SUB'] + '.json'), 'w'))\n")


def test_every_target_records_the_unread_state_whether_run_in_turn_or_at_once(tmp_path, monkeypatch):
    f = dataclasses.replace(fetcher(tmp_path), supports_targets=True,
                            target_schema={"sub": TargetField(name="sub", type="string", env="SUB")})
    (tmp_path / "fetcher.py").write_text(TARGET_FETCHER_PY)
    hold(monkeypatch, "MY_PATTERNS", None)
    entry = dataclasses.replace(REF, targets=[TargetInstance({"sub": "1"}, {}), TargetInstance({"sub": "2"}, {})])
    for concurrency in (1, 2):
        results = run_entry(f, dataclasses.replace(entry, concurrency=concurrency), tmp_path / f"out{concurrency}")
        assert [(r.exit_code, r.config_patterns_unread) for r in results] == [(0, {"exclusions": "unset"})] * 2
    # A fetcher that takes targets, run with none: one ambient invocation.
    ambient = dataclasses.replace(f, target_schema={"sub": TargetField(name="sub", type="string", env="SUB",
                                                                       required=False)})
    (tmp_path / "fetcher.py").write_text("import os\nopen(os.path.join(os.environ['EVIDENCE_DIR'], 'ev.json'), "
                                         "'w').write('{}')\n")
    [result] = run_entry(ambient, REF, tmp_path / "out-ambient")
    assert (result.exit_code, result.target, result.config_patterns_unread) == (0, None, {"exclusions": "unset"})


def test_a_referenced_target_runs_exactly_like_a_literal_one(tmp_path, monkeypatch):
    f = dataclasses.replace(fetcher(tmp_path, other=ConfigField(name="other")), supports_targets=True,
                            target_schema={"sub": TargetField(name="sub", type="string", env="SUB")})
    (tmp_path / "fetcher.py").write_text(TARGET_FETCHER_PY)
    monkeypatch.setenv("SUB_PROD", "1111")
    monkeypatch.delenv("SUB_UNSET", raising=False)
    entry = ManifestEntry(use="x", targets=[TargetInstance({"sub": "${env:SUB_PROD}"}, {}),
                                            TargetInstance({"sub": "2222"}, {}),
                                            TargetInstance({"sub": "${env:SUB_UNSET}"}, {})])
    lines: list = []
    referenced, literal, unset = run_entry(f, entry, tmp_path / "out", on_line=lines.append)
    assert (referenced.exit_code, referenced.target, referenced.outputs) == (0, {"sub": "1111"}, ["ev-1111.json"])
    assert (literal.exit_code, literal.target, literal.outputs) == (0, {"sub": "2222"}, ["ev-2222.json"])
    assert json.loads((tmp_path / "out" / "ev-1111.json").read_text()) == {"sub": "1111"}
    assert unset.exit_code != 0 and unset.error_code == "runner_setup_failed" and unset.target == {
        "sub": "${env:SUB_UNSET}"}
    assert unset.error == ("runner: failed to set up target invocation: t_fetcher: target sub reads "
                           "${env:SUB_UNSET}, which is unset or empty")
    # The same with targets run at once.
    concurrent = run_entry(f, dataclasses.replace(entry, concurrency=3), tmp_path / "out2")
    assert [r.target for r in concurrent] == [{"sub": "1111"}, {"sub": "2222"}, {"sub": "${env:SUB_UNSET}"}]
    assert [r.exit_code == 0 for r in concurrent] == [True, True, False]


@pytest.mark.parametrize("held", ["", "   "])
def test_a_target_reading_an_empty_variable_fails_unlike_a_pattern_list(tmp_path, monkeypatch, held):
    f = dataclasses.replace(fetcher(tmp_path, other=ConfigField(name="other")), supports_targets=True,
                            target_schema={"sub": TargetField(name="sub", type="string", env="SUB")})
    (tmp_path / "fetcher.py").write_text(TARGET_FETCHER_PY)
    monkeypatch.setenv("SUB_EMPTY", held)
    [result] = run_entry(f, ManifestEntry(use="x", targets=[TargetInstance({"sub": "${env:SUB_EMPTY}"}, {})]),
                         tmp_path / "out")
    assert (result.exit_code != 0, result.error_code) == (True, "runner_setup_failed")
    assert result.error.endswith("target sub reads ${env:SUB_EMPTY}, which is unset or empty")


def test_the_run_refuses_a_target_reading_another_entrys_secret(tmp_path, monkeypatch):
    # A scheduled run never calls validate, so the runner's own guard is all that keeps the token out of the target
    # label, the file name and the evidence metadata.
    f = dataclasses.replace(fetcher(tmp_path, other=ConfigField(name="other")), supports_targets=True,
                            target_schema={"sub": TargetField(name="sub", type="string", env="SUB")})
    (tmp_path / "fetcher.py").write_text(TARGET_FETCHER_PY)
    monkeypatch.setenv("GL_SHARED", "glpat-leak-probe-aaaa")
    other = ManifestEntry(use="y", secrets={"token": "${env:GL_SHARED}"})
    entry = ManifestEntry(use="x", targets=[TargetInstance({"sub": "${env:GL_SHARED}"}, {})])
    [result] = run_entry(f, entry, tmp_path / "out", secret_vars=secret_env_vars([], [], [entry, other]))
    assert result.error_code == "runner_setup_failed" and result.target == {"sub": "${env:GL_SHARED}"}
    assert result.error == ("runner: failed to set up target invocation: t_fetcher: target sub reads "
                            "${env:GL_SHARED}, which holds a secret; target references can't read secrets")
    assert not list((tmp_path / "out").glob("ev-*"))


def test_a_run_with_no_patterns_writes_the_envelope_it_always_has(tmp_path):
    f = fetcher(tmp_path, exclusions=field(), other=ConfigField(name="other", env="OTHER"))
    platform = PlatformConfig(config={"exclusions": ["rg:b"], "other": "x"})
    for entry, plat in ((ManifestEntry(use="x"), None), (ManifestEntry(use="x", config={"exclusions": []}), platform)):
        meta = run_and_wrap(tmp_path, f, entry, plat)["metadata"]
        assert list(meta) == ["fetcher_name", "fetcher_version", "category", "run_id", "target", "collected_at",
                              "status", "exit_code", "code_commit", "code_local_commits", "code_dirty"]


def test_only_pattern_lists_the_fetcher_receives_are_recorded(tmp_path):
    f = fetcher(tmp_path, exclusions=field(), unwired=field(name="unwired", env=None), other=ConfigField(name="other"))
    merged = merged_config(f, None, PlatformConfig(config={"unwired": ["rg:a"], "other": "rg:z"}),
                           ManifestEntry(use="x", config={"exclusions": ["route:a"]}))
    assert "exclusions" in merged.errors and config_patterns(merged) is None
    unread = merged_config(f, None, PlatformConfig(config={"unwired": "${env:NOT_SET_ANYWHERE}"}), ManifestEntry(use="x"))
    assert set(unread.no_patterns) == {"unwired"} and config_patterns_unread(unread) is None


def test_every_target_of_a_fanout_entry_carries_the_patterns(tmp_path):
    f = dataclasses.replace(fetcher(tmp_path), supports_targets=True,
                            target_schema={"sub": TargetField(name="sub", type="string", env="SUB")})
    (tmp_path / "fetcher.py").write_text(WRITES_ONE_FILE)
    entry = ManifestEntry(use="x", config={"exclusions": [{"pattern": "rg:a", "reason": "r"}]},
                          targets=[TargetInstance({"sub": "1"}, {}), TargetInstance({"sub": "2"}, {})])
    results = run_entry(f, entry, tmp_path / "out")
    assert [r.config_patterns for r in results] == [{"exclusions": [
        {"pattern": "rg:a", "reason": "r", "source": "entry"}]}] * 2


# --------------------------------------------------------------------------- #
# validate, notes, unknown keys
# --------------------------------------------------------------------------- #

def manifest(*uses, platform=None, entries=None) -> dict:
    m = api.init_manifest()
    for use in uses:
        api.add_entry(m, use)
        for k, v in ((entries or {}).get(use) or {}).items():
            api.set_fetcher_config(m, use, k, v)
    for k, v in (platform or {}).items():
        api.set_platform_config(m, "azure", k, v)
    return m


BOUNDARY = [{"pattern": "location:regioneast", "reason": "Region outside the boundary"},
            "location:regionwest", "rg:rg-out-of-scope"]


def test_a_platform_list_validates_and_the_note_names_who_takes_it():
    m = manifest("azure_key_vault_configuration", "azure_storage_encryption_status", "azure_defender_plans",
                 platform={"resource_exclusions": BOUNDARY},
                 entries={"azure_storage_encryption_status": {"resource_exclusions": ["rg:rg-other"]}})
    assert api.validate(m, REPO_ROOT) == []
    assert api.validate_notes(m, REPO_ROOT) == [
        "platforms.azure.config.resource_exclusions (3 patterns) applies to 1 of 3 azure entries: "
        "azure_key_vault_configuration; replaced by their own list in azure_storage_encryption_status; "
        "not a setting of azure_defender_plans"]


def test_a_pattern_one_fetcher_refuses_fails_validate_for_that_fetcher():
    m = manifest("azure_front_door_origins", "azure_dns_configuration", platform={"scope_exclusions": ["route:qa-*"]})
    assert api.validate(m, REPO_ROOT) == [
        "platforms.azure.config: config 'scope_exclusions': pattern 'route:qa-*' has the unknown prefix 'route:'; "
        "this field takes no prefixes (for azure_dns_configuration)"]


@pytest.mark.parametrize("held, state", NO_PATTERNS)
def test_a_platform_reference_holding_no_patterns_validates_with_a_note_saying_which(monkeypatch, held, state):
    hold(monkeypatch, "AZURE_RESOURCE_EXCLUSIONS", held)
    m = manifest("azure_key_vault_configuration", "azure_alert_rules",
                 platform={"resource_exclusions": "${env:AZURE_RESOURCE_EXCLUSIONS}"})
    assert api.validate(m, REPO_ROOT) == []
    assert api.validate_notes(m, REPO_ROOT) == [
        f"platforms.azure.config.resource_exclusions (no patterns: ${{env:AZURE_RESOURCE_EXCLUSIONS}} is {state}) "
        f"applies to 2 of 2 azure entries: azure_key_vault_configuration, azure_alert_rules"]


def test_a_set_platform_reference_validates_and_an_entry_list_still_replaces_it(monkeypatch):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "location:regioneast,rg:rg-out")
    monkeypatch.setenv("KV_EXCLUSIONS", "rg:kv-only")
    m = manifest("azure_key_vault_configuration", "azure_alert_rules", "azure_storage_encryption_status",
                 platform={"resource_exclusions": "${env:AZURE_RESOURCE_EXCLUSIONS}"},
                 entries={"azure_alert_rules": {"resource_exclusions": ["rg:own"]},
                          "azure_key_vault_configuration": {"resource_exclusions": "${env:KV_EXCLUSIONS}"}})
    assert api.validate(m, REPO_ROOT) == []
    assert api.validate_notes(m, REPO_ROOT) == [
        "platforms.azure.config.resource_exclusions (2 patterns from ${env:AZURE_RESOURCE_EXCLUSIONS}) applies to 1 "
        "of 3 azure entries: azure_storage_encryption_status; replaced by their own list in "
        "azure_key_vault_configuration, azure_alert_rules",
        "azure_key_vault_configuration: config.resource_exclusions (1 pattern from ${env:KV_EXCLUSIONS})"]
    fetchers, platforms = discover_fetchers(REPO_ROOT), discover_platforms(REPO_ROOT)
    parsed = api.manifest_loader.parse_manifest(m)
    got = {e.use: merged_config(fetchers[e.use], platforms["azure"], parsed.platforms["azure"], e).values[
        "resource_exclusions"] for e in parsed.entries}
    assert got == {"azure_key_vault_configuration": "rg:kv-only", "azure_alert_rules": ["rg:own"],
                   "azure_storage_encryption_status": "location:regioneast,rg:rg-out"}
    # Unset, the entry's own reference holds no patterns; the platform list doesn't stand in for it.
    monkeypatch.delenv("KV_EXCLUSIONS")
    assert api.validate(m, REPO_ROOT) == []
    assert api.validate_notes(m, REPO_ROOT)[1] == (
        "azure_key_vault_configuration: config.resource_exclusions (no patterns: ${env:KV_EXCLUSIONS} is unset)")
    parsed = api.manifest_loader.parse_manifest(m)
    kv = next(e for e in parsed.entries if e.use == "azure_key_vault_configuration")
    merged = merged_config(fetchers[kv.use], platforms["azure"], parsed.platforms["azure"], kv)
    assert (merged.values["resource_exclusions"], merged.sources["resource_exclusions"]) == ("", "entry")


@pytest.mark.parametrize("var", ["PRB_API_TOKEN", "SHARED_PLAIN"])
def test_validate_notes_never_read_a_secrets_variable_or_count_what_it_holds(monkeypatch, var):
    # PRB_API_TOKEN looks like a credential; SHARED_PLAIN doesn't, but a manifest secrets: entry maps it.
    monkeypatch.setenv(var, "rg:aaa,rg:bbb,rg:ccc")
    m = manifest("azure_key_vault_configuration", "azure_storage_encryption_status", "okta_authenticators")
    api.set_secret(m, "okta_authenticators", "api_token", "SHARED_PLAIN")
    ref = f"${{env:{var}}}"
    m["run"]["platforms"] = {"azure": {"config": {"resource_exclusions": ref}}}
    next(e for e in m["run"]["fetchers"] if e["use"] == "azure_storage_encryption_status")["config"] = {
        "resource_exclusions": ref}
    read: list = []
    real = patterns.read
    monkeypatch.setattr(patterns, "read", lambda v, environ=None: read.append(v) or real(v, environ))
    assert sum(f"reads {ref}, which holds a secret" in e for e in api.validate(m, REPO_ROOT)) == 2
    notes = [n for n in api.validate_notes(m, REPO_ROOT) if "resource_exclusions" in n]
    assert var not in read
    assert notes == [
        f"platforms.azure.config.resource_exclusions ({ref}, a secret's variable, not read) applies to 1 of 2 azure "
        f"entries: azure_key_vault_configuration; replaced by their own list in azure_storage_encryption_status",
        f"azure_storage_encryption_status: config.resource_exclusions ({ref}, a secret's variable, not read)"]


def test_a_grammar_error_in_a_referenced_platform_list_fails_validate(monkeypatch):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "rg:a route:qa")
    m = manifest("azure_key_vault_configuration", platform={"resource_exclusions": "${env:AZURE_RESOURCE_EXCLUSIONS}"})
    assert api.validate(m, REPO_ROOT) == [
        "platforms.azure.config: config 'resource_exclusions' from ${env:AZURE_RESOURCE_EXCLUSIONS}: pattern "
        "'route:qa' has the unknown prefix 'route:'; this field takes rg:, location:, id:, tag: (for "
        "azure_key_vault_configuration)"]


def test_a_mixed_list_fails_validate():
    m = manifest("azure_key_vault_configuration",
                 entries={"azure_key_vault_configuration": {"resource_exclusions": ["rg:a", "${env:MORE}"]}})
    assert api.validate(m, REPO_ROOT) == [
        f"azure_key_vault_configuration: config 'resource_exclusions': item 2 is a ${{env:}} reference; "
        f"{patterns.MIXED_REFUSAL}"]


TARGET_REF = "${env:AZURE_SUBSCRIPTION_PRODUCTION}"


def test_a_referenced_target_validates_when_set_and_names_the_variable_when_not(monkeypatch):
    m = manifest("azure_key_vault_configuration")
    api.add_target(m, "azure_key_vault_configuration", {"subscription_id": TARGET_REF})
    monkeypatch.delenv("AZURE_SUBSCRIPTION_PRODUCTION", raising=False)
    assert api.validate(m, REPO_ROOT) == [
        "azure_key_vault_configuration target[0]: subscription_id reads ${env:AZURE_SUBSCRIPTION_PRODUCTION}, which "
        "is unset or empty"]
    monkeypatch.setenv("AZURE_SUBSCRIPTION_PRODUCTION", "   ")
    assert len(api.validate(m, REPO_ROOT)) == 1
    monkeypatch.setenv("AZURE_SUBSCRIPTION_PRODUCTION", "00000000-0000-0000-0000-000000000001")
    assert api.validate(m, REPO_ROOT) == []
    assert api.validate_notes(m, REPO_ROOT) == ["target values from ${env:}: AZURE_SUBSCRIPTION_PRODUCTION in 1 target"]


@pytest.mark.parametrize("value, problem", [
    ("sub-${env:X}", "subscription_id: a ${env:} reference must be the whole value, not part of it"),
    ("${env:x}", "subscription_id: '${env:x}' is a malformed reference"),
    ("${env:MY_SECRET_SUB}", "subscription_id reads ${env:MY_SECRET_SUB}, which holds a secret"),
])
def test_a_target_reference_the_runner_refuses_fails_validate(monkeypatch, value, problem):
    monkeypatch.setenv("MY_SECRET_SUB", "0000")
    m = manifest("azure_key_vault_configuration")
    api.add_target(m, "azure_key_vault_configuration", {"subscription_id": value})
    [error] = api.validate(m, REPO_ROOT)
    assert error.startswith(f"azure_key_vault_configuration target[0]: {problem}")
    # A reference validate refuses is its error, not a value the note counts.
    assert not [n for n in api.validate_notes(m, REPO_ROOT) if n.startswith("target values")]


def test_the_example_manifest_validates_and_notes_who_takes_the_platform_list(monkeypatch):
    m = api.read_manifest(REPO_ROOT / "examples" / "azure_scope_exclusions.yaml")
    # The values deploy/.env.example gives its references.
    example = (REPO_ROOT / "deploy" / ".env.example").read_text()
    values = dict(re.findall(r"^# (AZURE_STORAGE_RESOURCE_EXCLUSIONS|AZURE_SUBSCRIPTION_PRODUCTION)=(.+)$", example,
                             re.M))
    assert len(values) == 2
    for var in values:
        monkeypatch.delenv(var, raising=False)
    # Unset, the referenced list holds no patterns and the referenced target fails.
    assert [e.split(" reads ")[1].split(",")[0] for e in api.validate(m, REPO_ROOT)] == [
        "${env:AZURE_SUBSCRIPTION_PRODUCTION}"]
    assert ("azure_storage_encryption_status: config.resource_exclusions (no patterns: "
            "${env:AZURE_STORAGE_RESOURCE_EXCLUSIONS} is unset)") in api.validate_notes(m, REPO_ROOT)
    for var, value in values.items():
        monkeypatch.setenv(var, value)
    assert api.validate(m, REPO_ROOT) == []
    platform_note, entry_note, target_note = api.validate_notes(m, REPO_ROOT)
    assert "replaced by their own list in azure_resource_inventory, azure_storage_encryption_status" in platform_note
    assert "not a setting of azure_defender_plans" in platform_note
    assert entry_note == ("azure_storage_encryption_status: config.resource_exclusions (2 patterns from "
                          "${env:AZURE_STORAGE_RESOURCE_EXCLUSIONS})")
    assert target_note == "target values from ${env:}: AZURE_SUBSCRIPTION_PRODUCTION in 1 target"


def test_unknown_config_keys_fail_validate_with_a_suggestion():
    m = manifest("azure_key_vault_configuration", platform={"resource_exclusion": ["rg:a"]},
                 entries={"azure_key_vault_configuration": {"resource_exclusionz": ["rg:a"]}})
    m["run"]["platforms"]["azurre"] = {"config": {"x": 1}}
    errors = api.validate(m, REPO_ROOT)
    assert "platforms.azure.config: no azure fetcher takes 'resource_exclusion' (did you mean " \
           "'resource_exclusions'?)" in errors
    assert "azure_key_vault_configuration: config 'resource_exclusionz' is not a setting of this fetcher (did you " \
           "mean 'resource_exclusions'?)" in errors
    assert "platforms.azurre: no fetcher category is named azurre (did you mean 'azure'?)" in errors


def test_unknown_config_keys_can_be_notes_instead(monkeypatch):
    monkeypatch.setattr(manifest_check, "UNKNOWN_CONFIG_KEYS_ARE_ERRORS", False)
    m = manifest("azure_key_vault_configuration", platform={"resource_exclusion": ["rg:a"]})
    assert api.validate(m, REPO_ROOT) == []
    assert any("no azure fetcher takes 'resource_exclusion'" in n for n in api.validate_notes(m, REPO_ROOT))


def test_issue_report_keys_are_not_unknown():
    m = manifest("wiz_issues_report", entries={"wiz_issues_report": {"assessment_id": "A-1",
                                                                     "close_cycle": "after_run"}})
    assert not [e for e in api.validate(m, REPO_ROOT) if "not a setting" in e]


# --------------------------------------------------------------------------- #
# add / remove and the fields a target takes
# --------------------------------------------------------------------------- #

def test_category_lists_exclude_fields_whose_prefixes_differ_between_fetchers():
    fetchers, platforms = api.discover_fetchers(REPO_ROOT), api.discover_platforms(REPO_ROOT)
    scope, fields, mixed = api.pattern_fields("azure", fetchers, platforms)
    assert (scope, list(fields), mixed) == ("platform", ["resource_exclusions"], ["scope_exclusions"])
    scope, fields, _ = api.pattern_fields("azure_front_door_origins", fetchers, platforms)
    assert (scope, list(fields)) == ("entry", ["scope_exclusions", "resource_exclusions"])
    # With two pattern lists on one entry, the prefix picks the list.
    assert api.pick_pattern_field(fields, "route:qa-*") == "scope_exclusions"
    assert api.pick_pattern_field(fields, "rg:rg-out") == "resource_exclusions"
    with pytest.raises(LookupError):
        api.pattern_fields("nope", fetchers, platforms)


def test_add_and_remove_keep_order_and_reasons():
    m = api.init_manifest()
    api.set_platform_config(m, "azure", "resource_exclusions", "rg:a location:b")
    assert api.add_pattern(m, "platform", "azure", "resource_exclusions", "id:/c", "why") == ("added", [])
    assert api.add_pattern(m, "platform", "azure", "resource_exclusions", "RG:A") == ("unchanged", [])
    assert api.add_pattern(m, "platform", "azure", "resource_exclusions", "rg:a", "boundary") == ("updated", [])
    held = m["run"]["platforms"]["azure"]["config"]
    assert held["resource_exclusions"] == [{"pattern": "rg:a", "reason": "boundary"}, "location:b",
                                           {"pattern": "id:/c", "reason": "why"}]
    assert api.remove_pattern(m, "platform", "azure", "resource_exclusions", "LOCATION:B") == 1
    assert api.remove_pattern(m, "platform", "azure", "resource_exclusions", "rg:zzz") is None
    assert api.remove_pattern(m, "platform", "azure", "resource_exclusions") == 2
    assert "resource_exclusions" not in held
    assert api.remove_pattern(m, "platform", "azure", "resource_exclusions") is None
    api.set_platform_config(m, "azure", "resource_exclusions", [])
    assert api.remove_pattern(m, "platform", "azure", "resource_exclusions") == 0


def test_a_fetchers_first_pattern_starts_from_its_categorys_list():
    m = api.init_manifest()
    api.add_entry(m, "azure_alert_rules")
    api.set_platform_config(m, "azure", "resource_exclusions", [{"pattern": "rg:a", "reason": "boundary"}, "rg:b"])
    outcome, copied = api.add_pattern(m, "entry", "azure_alert_rules", "resource_exclusions", "rg:x", None, "azure")
    assert (outcome, copied) == ("added", [patterns.Item("rg:a", "boundary"), patterns.Item("rg:b")])
    assert m["run"]["fetchers"][0]["config"]["resource_exclusions"] == [
        {"pattern": "rg:a", "reason": "boundary"}, "rg:b", "rg:x"]
    assert api.add_pattern(m, "entry", "azure_alert_rules", "resource_exclusions", "rg:y", None, "azure") == (
        "added", [])
    m2 = api.init_manifest()
    api.add_entry(m2, "azure_alert_rules")
    api.set_platform_config(m2, "azure", "resource_exclusions", ["rg:a"])
    assert api.add_pattern(m2, "entry", "azure_alert_rules", "resource_exclusions", "RG:A", None, "azure") == (
        "unchanged", [])
    assert "config" not in m2["run"]["fetchers"][0]


def test_grammars_that_differ_only_in_prefix_order_are_one_grammar(tmp_path):
    a = fetcher(tmp_path, exclusions=field(prefixes=("rg", "location")))
    b = fetcher(tmp_path, exclusions=field(prefixes=("location", "rg")))
    b.name = "t_other"
    _, fields, mixed = api.pattern_fields("testcat", {"t_fetcher": a, "t_other": b}, {})
    assert (list(fields), mixed) == (["exclusions"], [])


def test_add_and_remove_refuse_a_field_holding_a_reference():
    m = api.init_manifest()
    api.add_entry(m, "azure_front_door_tls")
    api.set_fetcher_config(m, "azure_front_door_tls", "scope_exclusions", "${env:X}")
    refusal = ("azure_front_door_tls.config.scope_exclusions reads ${env:X}, so its patterns are kept in .env (or the "
               "environment), not the manifest; edit X there, comma-separated. paramify doesn't edit .env")
    with pytest.raises(ValueError, match=re.escape(refusal)):
        api.add_pattern(m, "entry", "azure_front_door_tls", "scope_exclusions", "route:qa")
    for pattern in ("route:qa", None):  # --all too: it would drop every pattern the variable holds
        with pytest.raises(ValueError, match=re.escape(refusal)):
            api.remove_pattern(m, "entry", "azure_front_door_tls", "scope_exclusions", pattern)
    assert m["run"]["fetchers"][0]["config"] == {"scope_exclusions": "${env:X}"}


def test_add_on_a_fetcher_refuses_to_copy_a_referenced_platform_list():
    m = api.init_manifest()
    api.add_entry(m, "azure_alert_rules")
    api.set_platform_config(m, "azure", "resource_exclusions", "${env:AZURE_RESOURCE_EXCLUSIONS}")
    with pytest.raises(ValueError, match=re.escape(
            "azure_alert_rules takes platforms.azure.config.resource_exclusions, which reads "
            "${env:AZURE_RESOURCE_EXCLUSIONS}; a list of its own would replace it")):
        api.add_pattern(m, "entry", "azure_alert_rules", "resource_exclusions", "rg:x", None, "azure")
    assert "config" not in m["run"]["fetchers"][0]
    # An emptied list of its own stays [], so the referenced platform list doesn't come back to it.
    api.set_fetcher_config(m, "azure_alert_rules", "resource_exclusions", ["rg:x"])
    assert api.remove_pattern(m, "entry", "azure_alert_rules", "resource_exclusions", "rg:x", "azure") == 1
    assert m["run"]["fetchers"][0]["config"] == {"resource_exclusions": []}


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

@pytest.fixture
def m_path(monkeypatch, tmp_path):
    monkeypatch.chdir(REPO_ROOT)
    path = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", path])
    for use in ("azure_key_vault_configuration", "azure_front_door_origins"):
        runner.invoke(app, ["manifest", "add", use, "-f", path])
    return path


def cli(*args):
    r = runner.invoke(app, [*args, "--json"])
    return r.exit_code, json.loads(r.output)


def test_exclude_and_unexclude_write_the_manifest(m_path):
    code, out = cli("manifest", "exclude", "azure", "location:regioneast", "--reason", "Outside", "-f", m_path)
    assert (code, out["field"], out["outcome"], out["errors"]) == (0, "resource_exclusions", "added", [])
    assert cli("manifest", "exclude", "azure_front_door_origins", "route:qa-*", "-f", m_path)[0] == 0
    code, out = cli("manifest", "exclude", "azure", "route:qa-*", "-f", m_path)
    assert code == 1 and "set it on each fetcher" in out["errors"][0]
    code, out = cli("manifest", "exclude", "azure", "location:Region East", "-f", m_path)
    assert code == 1 and out["errors"] == [
        "resource_exclusions: pattern 'location:Region East' has a space or a comma; write each pattern as its own "
        "item, with no spaces outside double quotes"]
    shown = cli("manifest", "show", "-f", m_path)[1]
    assert shown["run"]["platforms"]["azure"]["config"]["resource_exclusions"] == [
        {"pattern": "location:regioneast", "reason": "Outside"}]
    assert cli("manifest", "unexclude", "azure_front_door_origins", "route:qa-*", "-f", m_path)[0] == 0
    assert cli("manifest", "unexclude", "azure_front_door_origins", "route:qa-*", "-f", m_path)[0] == 1
    code, out = cli("validate", m_path)
    assert code == 0 and out["notes"][0].startswith("platforms.azure.config.resource_exclusions (1 pattern) applies "
                                                    "to 2 of 2 azure entries: azure_key_vault_configuration, "
                                                    "azure_front_door_origins")


def test_exclude_on_a_fetcher_copies_the_platform_list_and_says_so(m_path):
    cli("manifest", "exclude", "azure", "rg:a", "--reason", "boundary", "-f", m_path)
    cli("manifest", "exclude", "azure", "rg:b", "-f", m_path)
    r = runner.invoke(app, ["manifest", "exclude", "azure_key_vault_configuration", "rg:x", "-f", m_path])
    assert r.exit_code == 0
    assert ("Copied 2 platform patterns from platforms.azure.config.resource_exclusions so "
            "azure_key_vault_configuration keeps them: rg:a, rg:b") in r.output
    shown = cli("manifest", "show", "-f", m_path)[1]
    assert next(e for e in shown["run"]["fetchers"] if e["use"] == "azure_key_vault_configuration")["config"] == {
        "resource_exclusions": [{"pattern": "rg:a", "reason": "boundary"}, "rg:b", "rg:x"]}
    assert cli("manifest", "exclude", "azure_key_vault_configuration", "rg:y", "-f", m_path)[1]["copied"] == []


def test_unexclude_of_a_fetchers_last_pattern_keeps_it_empty_while_its_category_lists_patterns(m_path):
    use = "azure_key_vault_configuration"

    def own():
        return next(e for e in cli("manifest", "show", "-f", m_path)[1]["run"]["fetchers"] if e["use"] == use).get(
            "config") or {}

    # The category has [rg:a]; the fetcher goes [rg:a, rg:b], [rg:b], then [], and rg:a doesn't come back.
    cli("manifest", "exclude", "azure", "rg:a", "-f", m_path)
    cli("manifest", "exclude", use, "rg:b", "-f", m_path)
    cli("manifest", "unexclude", use, "rg:a", "-f", m_path)
    r = runner.invoke(app, ["manifest", "unexclude", use, "rg:b", "-f", m_path])
    assert r.exit_code == 0
    assert (f"{use} keeps resource_exclusions: [], so platforms.azure.config.resource_exclusions still doesn't apply "
            f"to it (rg:a); to take it again, delete resource_exclusions from {use}'s config") in r.output
    assert own() == {"resource_exclusions": []}
    cli("manifest", "set-config", use, "resource_exclusions=rg:x", "-f", m_path)
    code, out = cli("manifest", "unexclude", use, "--field", "resource_exclusions", "--all", "-f", m_path)
    assert (code, out["removed"], out["kept_empty"], own()) == (0, 1, ["resource_exclusions"],
                                                               {"resource_exclusions": []})
    # With no category list to come back, the emptied field goes.
    cli("manifest", "unexclude", "azure", "rg:a", "-f", m_path)
    cli("manifest", "set-config", use, "resource_exclusions=rg:x", "-f", m_path)
    code, out = cli("manifest", "unexclude", use, "rg:x", "-f", m_path)
    assert (code, out["kept_empty"]) == (0, []) and "resource_exclusions" not in own()


def test_exclude_and_unexclude_refuse_a_referenced_list_and_point_to_dotenv(m_path):
    assert cli("manifest", "set-platform-config", "azure", "resource_exclusions=${env:AZ_EXCL}", "-f", m_path)[0] == 0
    assert cli("manifest", "set-config", "azure_front_door_origins", "scope_exclusions=${env:FD_SCOPE}",
               "-f", m_path)[0] == 0
    shown = cli("manifest", "show", "-f", m_path)[1]["run"]
    assert shown["platforms"]["azure"]["config"]["resource_exclusions"] == "${env:AZ_EXCL}"
    for args in (("exclude", "azure", "rg:a"), ("unexclude", "azure", "rg:a"),
                 ("unexclude", "azure", "--field", "resource_exclusions", "--all")):
        code, out = cli("manifest", *args, "-f", m_path)
        assert code == 1 and out["errors"] == [
            "platforms.azure.config.resource_exclusions reads ${env:AZ_EXCL}, so its patterns are kept in .env (or "
            "the environment), not the manifest; edit AZ_EXCL there, comma-separated. paramify doesn't edit .env"]
    code, out = cli("manifest", "exclude", "azure_front_door_origins", "route:qa-*", "-f", m_path)
    assert code == 1 and out["errors"][0].startswith(
        "azure_front_door_origins.config.scope_exclusions reads ${env:FD_SCOPE}")
    # A fetcher inheriting the referenced list: adding would replace it, and there is nothing of its own to remove.
    code, out = cli("manifest", "exclude", "azure_key_vault_configuration", "rg:a", "-f", m_path)
    assert code == 1 and "a list of its own would replace it. Add the pattern to AZ_EXCL in .env" in out["errors"][0]
    code, out = cli("manifest", "unexclude", "azure_key_vault_configuration", "rg:a", "-f", m_path)
    assert code == 1 and out["errors"] == [
        "azure_key_vault_configuration takes platforms.azure.config.resource_exclusions, which reads ${env:AZ_EXCL}; "
        "edit AZ_EXCL in .env. paramify doesn't edit .env"]
    assert cli("manifest", "show", "-f", m_path)[1]["run"] == shown


@pytest.mark.parametrize("args, problem", [
    (["set-config", "azure_front_door_tls", "scope_exclusions=qa ${env:MORE}"], patterns.PARTIAL_REFUSAL),
    (["set-platform-config", "azure", "resource_exclusions=${env:MY_API_KEY}"], "which holds a secret"),
    (["add-target", "azure_key_vault_configuration", "subscription_id=sub-${env:X}"],
     "subscription_id: a ${env:} reference must be the whole value"),
    (["add-target", "azure_key_vault_configuration", "subscription_id=${env:MY_TOKEN}"],
     "subscription_id reads ${env:MY_TOKEN}, which holds a secret; target references can't read secrets"),
])
def test_the_manifest_commands_refuse_a_reference_the_run_would(m_path, args, problem):
    code, out = cli("manifest", *args, "-f", m_path)
    assert code == 1 and problem in out["errors"][0]


def test_validate_reads_a_reference_kept_in_dotenv(monkeypatch, tmp_path):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    for var in ("AZ_EXCL", "AZ_SUB"):
        monkeypatch.setenv(var, "x")
        monkeypatch.delenv(var)
    root = tmp_path / "repo"
    (root / "framework").mkdir(parents=True)
    (root / "framework" / "schemas").symlink_to(REPO_ROOT / "framework" / "schemas")
    monkeypatch.setattr(api, "find_repo_root", lambda *a, **k: root)
    monkeypatch.setattr(api, "discover_fetchers", lambda _root: discover_fetchers(REPO_ROOT))
    monkeypatch.setattr(api, "discover_platforms", lambda _root: discover_platforms(REPO_ROOT))
    m = manifest("azure_key_vault_configuration", platform={"resource_exclusions": "${env:AZ_EXCL}"})
    api.add_target(m, "azure_key_vault_configuration", {"subscription_id": "${env:AZ_SUB}"})
    path = tmp_path / "m.yaml"
    path.write_text(json.dumps(m))  # JSON is YAML
    for line, state in (("AZ_EXCL=", "empty"), ("# AZ_EXCL=", "unset"), ("AZ_EXCL=none", "none")):
        (root / ".env").write_text(f"{line}\nAZ_SUB=0000\n")
        code, out = cli("validate", str(path))
        assert (code, out["errors"]) == (0, [])
        assert out["notes"] == [
            f"platforms.azure.config.resource_exclusions (no patterns: ${{env:AZ_EXCL}} is {state}) applies to 1 of "
            f"1 azure entries: azure_key_vault_configuration",
            "target values from ${env:}: AZ_SUB in 1 target"]
    # A target's variable, unlike a list's, must be set. Filled from .env above, it goes once .env drops it.
    (root / ".env").write_text("AZ_EXCL=rg:a\n# AZ_SUB=\n")
    code, out = cli("validate", str(path))
    assert (code, out["errors"]) == (1, [
        "azure_key_vault_configuration target[0]: subscription_id reads ${env:AZ_SUB}, which is unset or empty"])


def test_every_command_that_validates_reads_a_target_variable_kept_in_dotenv(monkeypatch, tmp_path):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    from framework import update

    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    hold(monkeypatch, "AZ_SUB", None)
    root = tmp_path / "repo"
    (root / "framework").mkdir(parents=True)
    (root / "framework" / "schemas").symlink_to(REPO_ROOT / "framework" / "schemas")
    (root / "manifests").mkdir()
    monkeypatch.setattr(api, "find_repo_root", lambda *a, **k: root)
    for module in (api, manifest_check):
        monkeypatch.setattr(module, "discover_fetchers", lambda _root: discover_fetchers(REPO_ROOT))
        monkeypatch.setattr(module, "discover_platforms", lambda _root: discover_platforms(REPO_ROOT))
    m = manifest("azure_key_vault_configuration")
    api.set_output_dir(m, str(tmp_path / "evidence"))
    api.add_target(m, "azure_key_vault_configuration", {"subscription_id": "${env:AZ_SUB}"})
    path = root / "manifests" / "m.yaml"
    path.write_text(json.dumps(m))  # JSON is YAML
    (root / ".env").write_text("AZ_SUB=00000000-0000-0000-0000-000000000001\n")

    def exported_nowhere():  # so each command has to read .env itself
        os.environ.pop("AZ_SUB", None)
        api._FILLED_FROM_DOTENV.clear()
        assert api.validate(m, root) == [
            "azure_key_vault_configuration target[0]: subscription_id reads ${env:AZ_SUB}, which is unset or empty"]

    exported_nowhere()
    code, out = cli("manifest", "set-target", "azure_key_vault_configuration", "0", "subscription_id=${env:AZ_SUB}",
                    "-f", str(path))
    assert (code, out["errors"]) == (0, [])
    exported_nowhere()
    [summary] = api.list_manifests(root)
    assert (summary["issues"], summary["runnable"]) == (0, True)
    exported_nowhere()
    monkeypatch.setattr(api, "list_manifests", lambda _root: [{"path": str(path)}])  # it reads .env itself
    [mine] = update.user_manifests(root)
    assert mine["errors_now"] == []


EXAMPLE = str(REPO_ROOT / "examples" / "azure_scope_exclusions.yaml")
EXAMPLE_VARS = ("AZURE_STORAGE_RESOURCE_EXCLUSIONS", "AZURE_SUBSCRIPTION_PRODUCTION")


def test_validate_needs_the_examples_values_and_structure_checks_it_without_them(monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    for var in EXAMPLE_VARS:
        monkeypatch.delenv(var, raising=False)
    code, out = cli("validate", EXAMPLE)
    assert (code, out["errors"]) == (1, ["azure_storage_encryption_status target[0]: subscription_id reads "
                                         "${env:AZURE_SUBSCRIPTION_PRODUCTION}, which is unset or empty"])
    monkeypatch.setattr(api, "refresh_env", lambda root: pytest.fail("--structure read .env"))
    code, out = cli("validate", EXAMPLE, "--structure")
    assert (code, out["errors"]) == (0, [])
    assert out["notes"][1:] == [
        "azure_storage_encryption_status: config.resource_exclusions (${env:AZURE_STORAGE_RESOURCE_EXCLUSIONS}, not read)",
        "target values from ${env:}: AZURE_SUBSCRIPTION_PRODUCTION in 1 target"]
    assert "manifest structure valid" in runner.invoke(app, ["validate", EXAMPLE, "--structure"]).output


def test_structure_never_reads_a_variable_and_without_it_validate_is_as_strict_as_before(monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.setenv("AZURE_STORAGE_RESOURCE_EXCLUSIONS", "route:qa-*")  # a value the list's grammar refuses
    monkeypatch.setenv("AZURE_SUBSCRIPTION_PRODUCTION", " ")
    code, out = cli("validate", EXAMPLE)
    assert code == 1 and len(out["errors"]) == 2 and "route:" in out["errors"][0] and "unset or empty" in out["errors"][1]
    assert cli("validate", EXAMPLE, "--structure")[1]["errors"] == []


@pytest.mark.parametrize("target, config, problem", [
    ({"subscription_id": "sub-${env:AZ_SUB}"}, {}, "a ${env:} reference must be the whole value"),
    ({"subscription_id": "${env:az_sub}"}, {}, "is a malformed reference"),
    ({"subscription_id": "${env:MY_API_TOKEN}"}, {}, "which holds a secret; target references can't read secrets"),
    ({"subscription_id": "0000"}, {"resource_exclusions": ["rg:a", "${env:MY_PATTERNS}"]},
     "item 2 is a ${env:} reference"),
    ({"subscription_id": "0000"}, {"resource_exclusions": "${env:MY_API_TOKEN}"},
     "which holds a secret; config references can't read secrets"),
])
def test_structure_still_refuses_what_the_run_would(target, config, problem):
    m = manifest("azure_key_vault_configuration")
    m["run"]["fetchers"][0].update(targets=[target], config=config)
    errors = api.validate(m, REPO_ROOT, structure=True)
    assert len(errors) == 1 and problem in errors[0]


def test_set_platform_config_writes_a_patterns_field_as_a_list(m_path):
    assert cli("manifest", "set-platform-config", "azure", "resource_exclusions=rg:a, location:b", "-f", m_path)[0] == 0
    shown = cli("manifest", "show", "-f", m_path)[1]
    assert shown["run"]["platforms"]["azure"]["config"]["resource_exclusions"] == ["rg:a", "location:b"]


def test_describe_shows_what_a_patterns_field_takes_and_not_its_env_var(monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    out = runner.invoke(app, ["describe", "azure_key_vault_configuration"]).output
    [line] = [ln for ln in out.splitlines() if "- resource_exclusions (patterns" in ln]
    assert "takes=rg:, location:, id: or tag: patterns" in line and "AZURE_RESOURCE_EXCLUSIONS" not in line
    assert "or one ${env:VAR} holding them comma-separated" in line
    [target] = [ln for ln in out.splitlines() if "- subscription_id (string" in ln]
    assert "env=AZURE_SUBSCRIPTION_ID  or ${env:VAR}" in target


def test_the_tui_detail_shows_a_list_as_its_patterns():
    pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")
    from rich.console import Console

    from framework.tui import render

    m = manifest("azure_key_vault_configuration", platform={"resource_exclusions": BOUNDARY})
    view = api.effective_config(m, ["azure_key_vault_configuration"], REPO_ROOT)["azure_key_vault_configuration"]
    console = Console(width=240, record=True)
    console.print(render.entry_detail({"name": "azure_key_vault_configuration", "secrets": [], "config": []},
                                      m["run"]["fetchers"][0], config_view=view))
    shown = console.export_text()
    assert "location:regioneast, location:regionwest, rg:rg-out-of-scope  (platforms.azure)" in shown
    assert "'pattern'" not in shown

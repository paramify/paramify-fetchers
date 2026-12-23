"""Registry gate: every validators/<cat>/<key>.yaml satisfies validator_schema.json,
discovery does not raise, and the manifest-scoping helpers select correctly.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from framework import api
from framework.config_loader import _parse_fetcher, discover_fetchers
from framework.contract import Validator
from framework.validators import (
    available_for,
    default_keys,
    discover_validators,
    manifest_reference_ids,
    manifest_tracked,
    pipeline_conflicts,
    select_validators,
    tracked_for,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
VALIDATORS_ROOT = REPO_ROOT / "validators"
SCHEMA = json.loads((REPO_ROOT / "framework/schemas/validator_schema.json").read_text())


def _validator_yamls() -> list[Path]:
    out: list[Path] = []
    for category_dir in sorted(VALIDATORS_ROOT.iterdir()):
        if not category_dir.is_dir() or category_dir.name.startswith("_"):
            continue
        for p in sorted(category_dir.glob("*.yaml")):
            if not p.name.startswith("_"):
                out.append(p)
    return out


VALIDATOR_YAMLS = _validator_yamls()


def test_registry_not_empty() -> None:
    assert VALIDATOR_YAMLS, "no validator files discovered under validators/"


@pytest.mark.parametrize(
    "yaml_path", VALIDATOR_YAMLS, ids=[str(p.relative_to(REPO_ROOT)) for p in VALIDATOR_YAMLS]
)
def test_validator_matches_schema(yaml_path: Path) -> None:
    validator = Draft202012Validator(SCHEMA)
    data = yaml.safe_load(yaml_path.read_text())
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    msgs = "\n".join(f"  {'/'.join(map(str, e.path)) or '<root>'}: {e.message}" for e in errors)
    assert not errors, f"{yaml_path.name} violates validator_schema.json:\n{msgs}"
    assert data["key"] == yaml_path.stem, "key must equal filename stem"


def test_discovery_does_not_raise_and_dedupes() -> None:
    registry = discover_validators(REPO_ROOT)
    assert "alb_encryption_in_transit" in registry
    assert len(registry) == len(VALIDATOR_YAMLS)


def test_manifest_scoping_selects_by_reference_id() -> None:
    fetchers = discover_fetchers(REPO_ROOT)
    registry = discover_validators(REPO_ROOT)
    # The ALB validator points at EVD-LB-ENC-STATUS, produced by this fetcher.
    manifest = {"run": {"fetchers": [{"use": "aws_load_balancer_encryption_status"}]}}
    refs = manifest_reference_ids(manifest, fetchers)
    assert "EVD-LB-ENC-STATUS" in refs
    selected = select_validators(registry.values(), refs)
    assert any(v.key == "alb_encryption_in_transit" for v in selected)

    # A manifest that produces none of the ALB sets selects nothing ALB-ish.
    empty = select_validators(registry.values(), {"EVD-NOTHING-HERE"})
    assert all(v.key != "alb_encryption_in_transit" for v in empty)


# --- pipeline evidence sets: no validators, no direct delivery ---------------


def fake_inventory_fetcher(ref: str):
    return _parse_fetcher({
        "name": "x_inventory", "version": "0.1.0", "description": "d", "kind": "inventory",
        "runtime": {"type": "python", "entry": "fetcher.py"},
        "output": {"type": "json", "path": "x.json"},
        "secrets": [],
        "evidence_set": {"reference_id": ref, "name": "X"},
        "pipeline": {"type": "inventory", "id_scheme": "x-id"},
    }, REPO_ROOT / "fetchers" / "x" / "inventory")


def manifest_using(name: str) -> dict:
    return {"run": {"output_dir": "./evidence", "fetchers": [{"use": name}]}}


def manifest_with(use: str, paramify: dict) -> dict:
    """An entry whose required secrets and config hold placeholder refs, so that only the rule under test can fail."""
    fetcher = discover_fetchers(REPO_ROOT)[use]
    entry: dict = {"use": use, "paramify": paramify}
    secrets = {s.name: "${env:PLACEHOLDER}" for s in fetcher.secrets if s.required}
    if secrets:
        entry["secrets"] = secrets
    config = {n: "${env:PLACEHOLDER}" for n, f in fetcher.config_schema.items()
              if f.required and f.default is None}
    if config:
        entry["config"] = config
    if fetcher.supports_targets:
        entry["targets"] = [{n: "x" for n, f in fetcher.target_schema.items() if f.required}]
    return {"run": {"output_dir": "./evidence", "fetchers": [entry]}}


def test_no_registry_validator_targets_a_pipeline_set():
    assert pipeline_conflicts(discover_validators(REPO_ROOT).values(), discover_fetchers(REPO_ROOT)) == []


def test_a_validator_on_a_pipeline_set_is_a_conflict():
    v = Validator(key="k", name="K", type="AUTOMATED", statement="s", evidence_sets=["EVD-X-INVENTORY"])
    [msg] = pipeline_conflicts([v], {"x_inventory": fake_inventory_fetcher("EVD-X-INVENTORY")})
    assert "k" in msg and "EVD-X-INVENTORY" in msg and "not associated" in msg


def test_a_per_target_inventory_names_its_pipeline_sets_in_the_manifest():
    fetchers = discover_fetchers(REPO_ROOT)
    m = {"run": {"fetchers": [{"use": "splunk_inventory", "targets": [{"name": "servers"}]}]}}
    v = Validator(key="k", name="K", type="AUTOMATED", statement="s", evidence_sets=["EVD-SPLUNK-INVENTORY-SERVERS"])
    assert pipeline_conflicts([v], fetchers) == []
    assert len(pipeline_conflicts([v], fetchers, m)) == 1


def test_manifest_scope_leaves_out_pipeline_sets():
    fetchers = {"x_inventory": fake_inventory_fetcher("EVD-X-INVENTORY")}
    assert "EVD-X-INVENTORY" not in manifest_reference_ids(manifest_using("x_inventory"), fetchers)
    assert "EVD-X-INVENTORY" in manifest_reference_ids(
        manifest_using("x_inventory"), fetchers, include_pipeline=True)


def test_validate_refuses_direct_delivery_on_a_pipeline_entry():
    errs = api.validate(manifest_with(use="github_repository_inventory", paramify={"delivery": "direct"}), REPO_ROOT)
    assert any("never goes direct" in e for e in errs)


def test_validate_refuses_no_request_direct_on_a_pipeline_entry():
    errs = api.validate(manifest_with(use="github_repository_inventory", paramify={"no_request": "direct"}), REPO_ROOT)
    assert any("never goes direct" in e for e in errs)


def test_validate_notes_manual_approval_on_a_pipeline_entry():
    notes = api.validate_notes(
        manifest_with(use="github_repository_inventory", paramify={"approval": "MANUAL"}), REPO_ROOT)
    assert any("MANUAL" in n and "waits" in n for n in notes)


def test_validate_refuses_a_validator_on_a_pipeline_set(monkeypatch):
    fetchers = {"x_inventory": fake_inventory_fetcher("EVD-X-INVENTORY")}
    v = Validator(key="k", name="K", type="AUTOMATED", statement="s", evidence_sets=["EVD-X-INVENTORY"])
    monkeypatch.setattr("framework.validators.discover_validators", lambda root: {"k": v})
    errs = api.validate(manifest_using("x_inventory"), REPO_ROOT, fetchers=fetchers)
    assert any("not associated" in e for e in errs)


def test_collect_validators_drops_pipeline_sets_from_explicit_reference_ids(monkeypatch):
    syncer = api._load_paramify_validator_syncer(REPO_ROOT)
    v = Validator(key="k", name="K", type="AUTOMATED", statement="s", evidence_sets=["EVD-X-INVENTORY"])
    monkeypatch.setattr("framework.validators.discover_validators", lambda root: {"k": v})
    monkeypatch.setattr("framework.config_loader.discover_fetchers",
                        lambda root: {"x_inventory": fake_inventory_fetcher("EVD-X-INVENTORY")})
    assert syncer.collect_validators(REPO_ROOT, reference_ids=["EVD-X-INVENTORY"]) == []


def _raise_registry(root):
    raise ValueError("duplicate key")


def test_validate_does_not_load_the_registry_without_a_pipeline_entry(monkeypatch):
    monkeypatch.setattr("framework.validators.discover_validators", _raise_registry)
    errs = api.validate(manifest_with(use="cornerstone_incident_response_training", paramify={}), REPO_ROOT)
    assert not any("validator registry" in e for e in errs)


def test_validate_reports_a_broken_registry_as_an_error(monkeypatch):
    monkeypatch.setattr("framework.validators.discover_validators", _raise_registry)
    errs = api.validate(manifest_with(use="github_repository_inventory", paramify={}), REPO_ROOT)
    assert len([e for e in errs if "validator registry" in e]) == 1


# --- a run-level direct is ignored by a pipeline entry (decision-log #1895) ---


def with_run_paramify(manifest: dict, paramify: dict) -> dict:
    manifest["run"]["paramify"] = paramify
    return manifest


def test_validate_ignores_a_run_level_no_request_direct_on_a_pipeline_entry():
    m = with_run_paramify(manifest_with(use="github_repository_inventory", paramify={}),
                          {"delivery": "auto", "no_request": "direct"})
    assert not any("never goes direct" in e for e in api.validate(m, REPO_ROOT))
    notes = api.validate_notes(m, REPO_ROOT)
    assert ("github_repository_inventory: ignores run.paramify no_request: direct; "
            "pipeline files always go in a batch") in notes


def test_validate_ignores_a_run_level_delivery_direct_on_a_pipeline_entry():
    m = with_run_paramify(manifest_with(use="github_repository_inventory", paramify={}), {"delivery": "direct"})
    assert not any("never goes direct" in e for e in api.validate(m, REPO_ROOT))
    assert any("ignores run.paramify delivery: direct" in n for n in api.validate_notes(m, REPO_ROOT))


def test_validate_still_refuses_the_entrys_own_direct_under_a_run_level_one():
    m = with_run_paramify(manifest_with(use="github_repository_inventory", paramify={"no_request": "direct"}),
                          {"no_request": "direct"})
    assert any("never goes direct" in e for e in api.validate(m, REPO_ROOT))
    assert not any("ignores run.paramify" in n for n in api.validate_notes(m, REPO_ROOT))


def test_ordinary_entry_under_a_run_level_direct_has_no_error_and_no_note():
    m = with_run_paramify(manifest_with(use="cornerstone_incident_response_training", paramify={}),
                          {"delivery": "direct", "no_request": "direct"})
    assert not any("direct" in e for e in api.validate(m, REPO_ROOT))
    assert not any("ignores run.paramify" in n for n in api.validate_notes(m, REPO_ROOT))


# --- per-fetcher selection: `validators:` on a manifest entry ---------------


def _v(key: str, ref: str = "EVD-A", source: str = "paramify") -> Validator:
    return Validator(key=key, name=key.upper(), type="AUTOMATED", statement="s",
                     evidence_sets=[ref], source=source)


def test_source_defaults_to_paramify_and_reads_community(tmp_path):
    cat = tmp_path / "validators" / "demo"
    cat.mkdir(parents=True)
    (tmp_path / "framework" / "schemas").mkdir(parents=True)
    (tmp_path / "framework" / "schemas" / "validator_schema.json").write_text(json.dumps(SCHEMA))
    base = {"name": "N", "type": "AUTOMATED", "statement": "s", "evidence_sets": ["EVD-A"],
            "regex": "x", "validation_rules": [{"regexOperation": {"type": "MATCH_COUNT"},
                                                "criteria": "NOT_EQUALS",
                                                "value": {"type": "CUSTOM_TEXT", "customText": "0"}}]}
    (cat / "plain.yaml").write_text(yaml.safe_dump({"key": "plain", **base}))
    (cat / "theirs.yaml").write_text(yaml.safe_dump({"key": "theirs", "source": "community", **base}))
    registry = discover_validators(tmp_path)
    assert registry["plain"].source == "paramify"
    assert registry["theirs"].source == "community"


def test_schema_refuses_an_unknown_source():
    data = {"key": "k", "name": "N", "type": "AUTOMATED", "statement": "s",
            "evidence_sets": ["EVD-A"], "source": "vendor"}
    assert list(Draft202012Validator(SCHEMA).iter_errors(data))


def test_an_entry_without_a_list_tracks_only_paramify_made():
    registry = [_v("p1"), _v("p2"), _v("c1", source="community"), _v("other", ref="EVD-B")]
    assert [v.key for v in tracked_for({"use": "f"}, "EVD-A", registry)] == ["p1", "p2"]


def test_an_entry_with_a_list_tracks_exactly_that_list():
    registry = [_v("p1"), _v("p2"), _v("c1", source="community")]
    entry = {"use": "f", "validators": ["p2", "c1"]}
    assert [v.key for v in tracked_for(entry, "EVD-A", registry)] == ["p2", "c1"]
    # An empty list tracks nothing, and a key for another set is ignored.
    assert tracked_for({"use": "f", "validators": []}, "EVD-A", registry) == []
    assert tracked_for({"use": "f", "validators": ["other"]}, "EVD-A", [*registry, _v("other", "EVD-B")]) == []


def test_available_for_and_default_keys():
    registry = [_v("p1"), _v("c1", source="community"), _v("b", ref="EVD-B")]
    avail = available_for("EVD-A", registry)
    assert [v.key for v in avail] == ["p1", "c1"]
    assert default_keys(avail) == ["p1"]


def _fake_fetcher(name: str, ref: str):
    return _parse_fetcher({
        "name": name, "version": "0.1.0", "description": "d",
        "runtime": {"type": "python", "entry": "fetcher.py"},
        "output": {"type": "json", "path": "x.json"},
        "secrets": [],
        "evidence_set": {"reference_id": ref, "name": "X"},
    }, REPO_ROOT / "fetchers" / "x" / name)


def test_manifest_tracked_is_the_union_of_each_entrys_selection():
    fetchers = {"fa": _fake_fetcher("fa", "EVD-A"), "fb": _fake_fetcher("fb", "EVD-B"),
                "x_inventory": fake_inventory_fetcher("EVD-X-INVENTORY")}
    registry = [_v("a1"), _v("a2"), _v("ac", source="community"),
                _v("b1", ref="EVD-B"), _v("inv", ref="EVD-X-INVENTORY")]
    manifest = {"run": {"fetchers": [
        {"use": "fa", "validators": ["a2", "ac"]},
        {"use": "fb"},
        {"use": "x_inventory"},  # a pipeline set never gets validators
    ]}}
    assert sorted(v.key for v in manifest_tracked(manifest, fetchers, registry)) == ["a2", "ac", "b1"]
    assert sorted(v.key for v in manifest_tracked(manifest, fetchers, registry, {"EVD-B"})) == ["b1"]


def test_collect_validators_follows_the_manifest_selection(tmp_path, monkeypatch):
    syncer = api._load_paramify_validator_syncer(REPO_ROOT)
    registry = {v.key: v for v in [_v("a1"), _v("a2"), _v("ac", source="community")]}
    monkeypatch.setattr("framework.validators.discover_validators", lambda root: registry)
    monkeypatch.setattr("framework.config_loader.discover_fetchers",
                        lambda root: {"fa": _fake_fetcher("fa", "EVD-A")})
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump({"run": {"fetchers": [{"use": "fa", "validators": ["a1", "ac"]}]}}))
    monkeypatch.setattr(api, "read_manifest", lambda p: yaml.safe_load(Path(p).read_text()))

    def keys(**kw):
        return sorted(d["key"] for d in syncer.collect_validators(REPO_ROOT, **kw))

    assert keys(manifest_path=path) == ["a1", "ac"]
    # The TUI's per-fetcher sync passes both; the selection still applies.
    assert keys(manifest_path=path, reference_ids=["EVD-A"]) == ["a1", "ac"]
    # Without a manifest an explicit set list still means every validator for it.
    assert keys(reference_ids=["EVD-A"]) == ["a1", "a2", "ac"]

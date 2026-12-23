"""Per-target evidence sets: a fanout fetcher whose evidence_set.reference_id names
target fields gives each target its own set (EVD-SERVICENOW-{name}).

Covers the template itself, the loader's checks, the envelope the runner writes,
the runner's refusal of a target that can't fill the set, and the manifest-side
readers (validator scoping, scripts sync) that used to assume one set per fetcher.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from framework.config_loader import discover_fetchers
from framework.contract import (
    EvidenceSet,
    Fetcher,
    InvocationResult,
    TargetField,
    TargetInstance,
)
from framework.envelope import build_metadata
from framework.targets import entry_evidence_sets, resolved_target
from framework.validators import manifest_reference_ids

REPO_ROOT = Path(__file__).resolve().parent.parent
ENVELOPE_SCHEMA = json.loads((REPO_ROOT / "framework/schemas/envelope_schema.json").read_text())

PER_TARGET = EvidenceSet(reference_id="EVD-SN-{name}", name="ServiceNow {title|name}", frequency="DAILY")


def make_fetcher(es=PER_TARGET, **ov) -> Fetcher:
    d = dict(
        name="sn", version="0.1.0", description="d", category="servicenow",
        runtime_type="python", runtime_entry="fetcher.py", runtime_timeout=None,
        output_type="json", output_path="out.json", output_aggregation="per_target",
        secrets=[], supports_targets=True,
        target_schema={
            "name": TargetField(name="name", type="string", required=True),
            "title": TargetField(name="title", type="string", required=False),
            "url": TargetField(name="url", type="string", required=True),
        },
        path=Path("."), evidence_set=es,
    )
    d.update(ov)
    return Fetcher(**d)


# ---------- a target's set ----------

@pytest.mark.parametrize("target, ref, name", [
    ({"name": "cases"}, "EVD-SN-CASES", "ServiceNow cases"),
    ({"name": "priority cases"}, "EVD-SN-PRIORITY-CASES", "ServiceNow priority cases"),
    ({"name": "  Sec_Ops / P1  "}, "EVD-SN-SEC-OPS-P1", "ServiceNow Sec_Ops / P1"),
    ({"name": "cases", "title": "Customer Cases"}, "EVD-SN-CASES", "ServiceNow Customer Cases"),
    ({"name": "cases", "title": "  "}, "EVD-SN-CASES", "ServiceNow cases"),
])
def test_a_target_fills_the_set_from_its_fields(target, ref, name):
    es = make_fetcher().evidence_set_for(target)
    assert (es.reference_id, es.name, es.frequency) == (ref, name, "DAILY")


@pytest.mark.parametrize("target", [None, {}, {"name": ""}, {"name": "   "}, {"name": "!!/"}])
def test_a_target_that_cannot_fill_reference_id_has_no_set(target):
    assert make_fetcher().evidence_set_for(target) is None


def test_a_target_schema_default_fills_the_set():
    f = make_fetcher(target_schema={
        "name": TargetField(name="name", type="string", required=True),
        "title": TargetField(name="title", type="string", required=False, default="All Cases"),
    })
    assert f.evidence_set_for({"name": "a"}).name == "ServiceNow All Cases"


def test_a_plain_fetcher_gives_its_one_set_whatever_the_target():
    es = EvidenceSet(reference_id="EVD-X", name="X")
    f = make_fetcher(es=es)
    assert f.evidence_set_for({"name": "a"}) == f.evidence_set_for(None) == es


# ---------- the loader ----------

def _write(tmp_path: Path, **spec_over) -> Path:
    spec = {
        "name": "sn_x", "version": "0.1.0", "description": "Pulls x.", "category": "servicenow",
        "supports_targets": True,
        "runtime": {"type": "python", "entry": "fetcher.py"},
        "output": {"type": "json", "path": "x.json", "aggregation": "per_target"},
        "target_schema": {"name": {"type": "string", "required": True, "env": "X_NAME"},
                          "title": {"type": "string", "required": False, "env": "X_TITLE"}},
        "secrets": [],
        "evidence_set": {"reference_id": "EVD-X-{name}", "name": "X {title|name}"},
    }
    spec.update(spec_over)
    d = tmp_path / "fetchers" / "servicenow" / "x"
    d.mkdir(parents=True)
    (d / "fetcher.yaml").write_text(yaml.safe_dump(spec))
    (d / "fetcher.py").write_text("")
    # The loader reads the schema from the repo it discovers in.
    schemas = tmp_path / "framework" / "schemas"
    schemas.mkdir(parents=True)
    (schemas / "fetcher_schema.json").write_text((REPO_ROOT / "framework/schemas/fetcher_schema.json").read_text())
    return tmp_path


def test_loader_accepts_a_per_target_set(tmp_path):
    f = discover_fetchers(_write(tmp_path))["sn_x"]
    assert f.evidence_set.per_target


def test_loader_accepts_a_per_target_set_on_an_inventory(tmp_path):
    f = discover_fetchers(_write(tmp_path, kind="inventory", pipeline={
        "type": "inventory", "id_scheme": "qualys-host-id"}))["sn_x"]
    assert f.evidence_set.per_target and f.is_pipeline


@pytest.mark.parametrize("over, message", [
    ({"supports_targets": False}, "supports_targets"),
    ({"evidence_set": {"reference_id": "EVD-X-{region}", "name": "X"}}, "region"),
    ({"evidence_set": {"reference_id": "EVD-X-{name}", "name": "X {label}"}}, "label"),
    ({"evidence_set": {"reference_id": "EVD-X-{title}", "name": "X"}}, "required target field"),
])
def test_loader_refuses_a_per_target_set_it_cannot_always_fill(tmp_path, over, message):
    with pytest.raises(ValueError, match=message):
        discover_fetchers(_write(tmp_path, **over))


# ---------- the envelope ----------

def _result(target):
    return InvocationResult(
        fetcher_name="sn", fetcher_version="0.1.0", target=target,
        started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:00:01Z",
        duration_sec=1.0, exit_code=0, stdout="", stderr="", outputs=["out.json"],
    )


def test_envelope_carries_the_targets_own_set_and_is_schema_valid():
    meta = build_metadata(_result({"name": "priority-cases", "url": "https://x"}), make_fetcher(), "run")
    assert meta["evidence_set"]["reference_id"] == "EVD-SN-PRIORITY-CASES"
    assert meta["evidence_set"]["name"] == "ServiceNow priority-cases"
    envelope = {"schema_version": "1.0", "metadata": meta, "payload": {}}
    errors = list(Draft202012Validator(ENVELOPE_SCHEMA).iter_errors(envelope))
    assert not errors, errors


def test_envelope_from_a_target_that_cannot_fill_the_set_carries_no_set():
    meta = build_metadata(_result({"url": "https://x"}), make_fetcher(), "run")
    assert "evidence_set" not in meta


def test_envelope_marks_only_a_per_target_set():
    meta = build_metadata(_result({"name": "a", "url": "u"}), make_fetcher(), "run")
    assert meta["evidence_set"]["per_target"] is True
    plain = build_metadata(_result(None), make_fetcher(es=EvidenceSet(reference_id="EVD-X", name="X")), "run")
    assert plain["evidence_set"]["reference_id"] == "EVD-X" and not plain["evidence_set"].get("per_target")


# ---------- the runner ----------

@pytest.mark.parametrize("values", [
    {"name": "  "},
    {"name": "${env:SN_NAME}"},
    {"name": "cases-${env:SN_NAME}"},
    {"name": "cases", "title": "${env:SN_NAME}"},   # an optional field the set's name uses
])
def test_runner_refuses_a_target_whose_set_is_not_written_in_the_manifest(values):
    target = TargetInstance(values={**values, "url": "u"}, secrets={})
    _, problems = resolved_target(make_fetcher(), target, environ={"SN_NAME": "cases"})
    assert any("EVD-SN-{name}" in p for p in problems)


def test_runner_still_reads_other_target_fields_from_the_environment():
    target = TargetInstance(values={"name": "cases", "url": "${env:SN_URL}"}, secrets={})
    resolved, problems = resolved_target(make_fetcher(), target, environ={"SN_URL": "https://x"})
    assert problems == [] and resolved.values["url"] == "https://x"


# ---------- manifest readers ----------

MANIFEST = {"run": {"fetchers": [
    {"use": "servicenow_scripted_rest", "targets": [
        {"name": "priority-cases", "url": "${env:SN_URL}"},
        {"name": "security-cases", "url": "https://b"},
        {"name": "${env:SN_NAME}", "url": "https://c"},     # refused by the runner: no set
        {"name": "other", "title": "${env:SN_NAME}", "url": "https://e"},  # refused too
        {"name": "Priority Cases", "url": "https://d"},      # the same set as the first
    ]},
    {"use": "servicenow_changes"},
]}}


def test_manifest_reference_ids_list_each_targets_set_without_the_environment(monkeypatch):
    monkeypatch.setenv("SN_NAME", "leaked")
    refs = manifest_reference_ids(MANIFEST, discover_fetchers(REPO_ROOT))
    assert refs == {"EVD-SERVICENOW-PRIORITY-CASES", "EVD-SERVICENOW-SECURITY-CASES", "EVD-SERVICENOW-CHANGES"}


def test_entry_evidence_sets_of_a_per_target_entry_with_no_targets_is_empty():
    fetcher = discover_fetchers(REPO_ROOT)["servicenow_scripted_rest"]
    assert entry_evidence_sets({"use": "servicenow_scripted_rest"}, fetcher) == []


def test_scripts_sync_skips_a_per_target_fetcher():
    path = REPO_ROOT / "uploaders" / "paramify_scripts" / "uploader.py"
    spec = importlib.util.spec_from_file_location("scripts_uploader_per_target", path)
    uploader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(uploader)
    specs = uploader._discover_specs(REPO_ROOT, include={"servicenow_scripted_rest", "servicenow_cases"})
    assert [s["fetcher_name"] for s in specs] == ["servicenow_cases"]


def test_scripts_preflight_counts_only_fetchers_with_one_set(monkeypatch, tmp_path):
    from framework import api

    monkeypatch.chdir(tmp_path)
    count = api.scripts_sync_preflight(REPO_ROOT, include={"servicenow_scripted_rest", "servicenow_cases"},
                                       dry_run=True)["fetcher_count"]
    assert count == 1


# ---------- upload.yaml overrides ----------

def test_a_fetcher_wide_override_does_not_merge_per_target_sets():
    from framework.sync.providers.desired import resolve_evidence_set

    overrides = {"sn": {"reference_id": "EVD-ONE", "name": "One", "frequency": "WEEKLY"}}
    meta = build_metadata(_result({"name": "a", "url": "u"}), make_fetcher(), "run")
    resolved = resolve_evidence_set(meta, overrides)
    assert (resolved["reference_id"], resolved["name"], resolved["frequency"]) == ("EVD-SN-A", "ServiceNow a", "WEEKLY")

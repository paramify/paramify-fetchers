"""datadog_log_pipelines: what each processor does, and whether it runs. No network, made-up data."""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

PIPELINES = "GET /api/v1/logs/config/pipelines"
NEW_FIELDS = ("total_processors", "processors_by_type", "active_attribute_removals", "inactive_attribute_removals",
              "active_fixed_text_writers", "inactive_fixed_text_writers", "attribute_removal_processors",
              "fixed_text_processors")


def proc(kind: str, name: str, on: Any = True, **fields: Any) -> Dict[str, Any]:
    return {"type": kind, "name": name, **({} if on is None else {"is_enabled": on}), **fields}


def pipeline(name: str, on: Any, processors: Any) -> Dict[str, Any]:
    return {"id": name, "type": "pipeline", "name": name, "is_read_only": False, "filter": {"query": "source:app"},
            **({} if on is None else {"is_enabled": on}), "processors": processors}


BODY: List[Dict[str, Any]] = [
    pipeline("app", True, [
        proc("grok-parser", "parse", samples=["SAMPLE-LOG-TEXT"], grok={"match_rules": "RULE-TEXT", "support_rules": ""}),
        proc("lookup-processor", "names", source="id", target="name", lookup_table=["TABLE-TEXT,1"]),
        proc("exclude-attribute", "drop phone", attribute_to_exclude="usr.phone"),
        proc("exclude-attribute", "drop token", False, attribute_to_exclude="token"),
        proc("string-builder-processor", "blank email", target="usr.email", template="[removed]"),
        proc("string-builder-processor", "full name", target="usr.full", template="%{usr.first} %{usr.last}"),
        proc("pipeline", "inner", filter={"query": "env:prod"}, processors=[
            proc("exclude-attribute", "drop ssn", attribute_to_exclude="usr.ssn")]),
        proc("pipeline", "inner off", False, filter={"query": "env:dev"}, processors=[
            proc("exclude-attribute", "drop card", attribute_to_exclude="card")]),
        proc("array-map-processor", "each item", source="a", target="b", processors=[
            proc("string-builder-processor", "blank item", None, target="$targetElem.key", template="x")]),
    ]),
    pipeline("old", False, [proc("exclude-attribute", "drop dob", attribute_to_exclude="dob"),
                            proc("string-builder-processor", "label", target="team", template="")]),
    pipeline("quiet", None, [proc("exclude-attribute", "drop iban", attribute_to_exclude="iban")]),
]


def test_processors_are_read_with_the_nested_ones(run_datadog, assert_summary_documented):
    code, evidence, status, _ = run_datadog("log_pipelines", {PIPELINES: BODY})
    summary = evidence["summary"]
    processors = {p["name"]: p for p in evidence["data"][0]["processors"]}

    assert (code, status) == (0, None)
    assert evidence["data"][0]["processor_count"] == 9  # direct ones only, as before
    assert summary["total_processors"] == 15
    assert summary["processors_by_type"] == {
        "grok-parser": 1, "lookup-processor": 1, "exclude-attribute": 6, "string-builder-processor": 4, "pipeline": 2,
        "array-map-processor": 1}
    assert processors["drop ssn"]["nested_in"] == ["inner"]
    assert processors["drop phone"]["attribute"] == "usr.phone"
    assert processors["parse"]["effect"] is None and processors["full name"]["effect"] is None
    assert_summary_documented("datadog/log_pipelines", summary)


def test_a_removal_counts_as_active_only_when_everything_around_it_is_on(run_datadog):
    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: BODY})
    summary = evidence["summary"]

    assert {r["name"]: r["is_active"] for r in summary["attribute_removal_processors"]} == {
        "drop phone": True, "drop token": False, "drop ssn": True, "drop card": False, "drop dob": False, "drop iban": None}
    assert {r["name"]: r["is_active"] for r in summary["fixed_text_processors"]} == {
        "blank email": True, "blank item": True, "label": False}
    # One removal is in a pipeline that doesn't say whether it is on, so neither removal count is known.
    assert (summary["active_attribute_removals"], summary["inactive_attribute_removals"]) == (None, None)
    assert (summary["active_fixed_text_writers"], summary["inactive_fixed_text_writers"]) == (2, 1)
    assert summary["enabled_state_unknown_pipelines"] == 1

    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: BODY[:2]})
    assert (evidence["summary"]["active_attribute_removals"], evidence["summary"]["inactive_attribute_removals"]) == (2, 3)


@pytest.mark.parametrize("pipeline_on, map_on, own, active", [
    (True, True, None, True), (True, False, None, False), (False, True, None, False), (True, None, None, None),
    (True, True, False, False),
])
def test_a_processor_in_an_array_map_runs_when_the_array_map_does(pipeline_on, map_on, own, active, run_datadog):
    inner = proc("string-builder-processor", "blank", own, target="$targetElem", template="x")
    body = [pipeline("app", pipeline_on, [proc("array-map-processor", "each", map_on, processors=[inner])])]
    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: body})
    assert evidence["data"][0]["processors"][1]["is_active"] is active
    assert evidence["summary"]["active_fixed_text_writers"] == (None if active is None else int(active))


def test_text_that_can_hold_real_logs_is_not_copied(run_datadog):
    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: BODY})
    assert "-TEXT" not in json.dumps(evidence)


def test_a_builder_with_no_template_is_not_a_fixed_text_writer(run_datadog):
    _, evidence, _, _ = run_datadog(
        "log_pipelines", {PIPELINES: [pipeline("odd", True, [proc("string-builder-processor", "no template")])]})
    assert evidence["summary"]["fixed_text_processors"] == []


def test_a_null_filter_keeps_every_pipeline(run_datadog):
    code, evidence, status, _ = run_datadog("log_pipelines", {PIPELINES: [*BODY, {**pipeline("null", True, []), "filter": None}]})
    assert (code, status, evidence["summary"]["total_pipelines"]) == (0, None, 4)
    assert evidence["data"][-1]["filter_query"] is None


def without_processors(record: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in record.items() if k != "processors"}


@pytest.mark.parametrize("bare", [
    without_processors(pipeline("bare", True, [])),
    pipeline("null", True, None),
    pipeline("outer", True, [without_processors(proc("pipeline", "inner"))]),
    pipeline("outer", True, [proc("pipeline", "inner", processors=None)]),
    pipeline("outer", True, [without_processors(proc("array-map-processor", "each"))]),
], ids=["pipeline", "pipeline-null", "nested", "nested-null", "array-map"])
def test_a_pipeline_without_its_processors_makes_the_figures_unknown(bare, run_datadog):
    code, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: [*BODY, bare]})
    assert (code, evidence["data"][-1]["processors"]) == (0, None)
    assert [evidence["summary"][f] for f in NEW_FIELDS] == [None] * 8
    assert evidence["summary"]["total_pipelines"] == 4
    assert evidence["data"][-1]["processor_count"] == (1 if bare.get("processors") else None)


@pytest.mark.parametrize("null", [False, True], ids=["left-out", "null"])
@pytest.mark.parametrize("on, empty", [(False, None), (True, 1), (None, 1)])
def test_a_pipeline_without_its_processors_is_not_called_empty(on, empty, null, run_datadog):
    bare = pipeline("bare", on, None) if null else without_processors(pipeline("bare", on, []))
    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: [pipeline("off", False, []), BODY[1], bare]})
    assert evidence["summary"]["disabled_pipelines_with_zero_processors"] == empty
    assert [p["processor_count"] for p in evidence["summary"]["pipelines_summary"]] == [0, 2, None]


@pytest.mark.parametrize("odd", [None, "SAMPLE-LOG-TEXT", {"type": ["SAMPLE-LOG-TEXT"]}], ids=["null", "text", "odd-type"])
def test_one_odd_processor_fails_the_run_and_keeps_the_pipelines(odd, run_datadog):
    body = [BODY[1], pipeline("odd", True, [proc("grok-parser", "parse"), odd])]
    code, evidence, status, _ = run_datadog("log_pipelines", {PIPELINES: body})
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert (len(evidence["data"][0]["processors"]), evidence["data"][1]["processors"]) == (2, None)
    assert [evidence["summary"][f] for f in NEW_FIELDS] == [None] * 8
    assert (evidence["summary"]["total_pipelines"], evidence["summary"]["enabled_pipelines"]) == (2, 1)
    assert evidence["data"][1]["processor_count"] == 2
    assert "-TEXT" not in str(evidence) + str(status)


def test_the_fields_that_were_there_did_not_change(run_datadog):
    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: BODY})
    record = {k: v for k, v in evidence["data"][1].items() if k != "processors"}
    assert record == {"id": "old", "name": "old", "isEnabled": False, "isReadOnly": False,
                      "filter_query": "source:app", "processor_count": 2}
    assert evidence["summary"]["pipelines_summary"][1] == {
        "name": "old", "isEnabled": False, "processor_count": 2, "filter": "source:app"}

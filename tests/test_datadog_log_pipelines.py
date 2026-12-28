"""datadog_log_pipelines: what each processor does, and whether it runs. No network, made-up data."""

from __future__ import annotations

import json
from typing import Any, Dict, List

PIPELINES = "GET /api/v1/logs/config/pipelines"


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
            proc("string-builder-processor", "blank item", target="$targetElem.key", template="x")]),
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
    assert processors["parse"]["redaction"] is None and processors["full name"]["redaction"] is None
    assert_summary_documented("datadog/log_pipelines", summary)


def test_a_removal_counts_as_active_only_when_everything_around_it_is_on(run_datadog):
    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: BODY})
    summary = evidence["summary"]
    active = {r["name"]: r["is_active"] for r in summary["redacting_processors"]}

    assert active == {
        "drop phone": True, "drop token": False, "blank email": True, "drop ssn": True, "drop card": False,
        "blank item": True, "drop dob": False, "label": False, "drop iban": None}
    assert (summary["active_attribute_removals"], summary["inactive_attribute_removals"]) == (2, 3)
    assert (summary["active_fixed_text_writers"], summary["inactive_fixed_text_writers"]) == (2, 1)


def test_text_that_can_hold_real_logs_is_not_copied(run_datadog):
    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: BODY})
    assert "-TEXT" not in json.dumps(evidence)


def test_null_processors_read_as_none_and_a_builder_with_no_template_is_not_a_mask(run_datadog):
    body = [pipeline("empty", True, None), pipeline("odd", True, [proc("string-builder-processor", "no template")])]
    code, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: body})
    assert (code, evidence["data"][0]["processors"], evidence["data"][0]["processor_count"]) == (0, [], 0)
    assert evidence["summary"]["redacting_processors"] == []


def test_the_fields_that_were_there_did_not_change(run_datadog):
    _, evidence, _, _ = run_datadog("log_pipelines", {PIPELINES: BODY})
    record = {k: v for k, v in evidence["data"][1].items() if k != "processors"}
    assert record == {"id": "old", "name": "old", "isEnabled": False, "isReadOnly": False,
                      "filter_query": "source:app", "processor_count": 2}
    assert evidence["summary"]["pipelines_summary"][1] == {
        "name": "old", "isEnabled": False, "processor_count": 2, "filter": "source:app"}

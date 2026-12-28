"""datadog_sensitive_data_scanner against a fake Datadog. No network, made-up data."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import pytest

CONFIG = "GET /api/v2/sensitive-data-scanner/config"
GROUP, RULE = "sensitive_data_scanner_group", "sensitive_data_scanner_rule"


def group(gid: str, enabled: Optional[bool], rules: List[str], products=("logs",), rates: Optional[Dict[str, int]] = None):
    attrs = {"name": f"group {gid}", "description": "d", "filter": {"query": "env:prod"}, "product_list": list(products),
             "samplings": [{"product": p, "rate": r} for p, r in (rates or {}).items()]}
    if enabled is not None:
        attrs["is_enabled"] = enabled
    return {"id": gid, "type": GROUP, "attributes": attrs,
            "relationships": {"rules": {"data": [{"id": r, "type": RULE} for r in rules]}}}


def rule(rid: str, gid: str, enabled: Optional[bool], replacement: Optional[Dict[str, Any]], library: bool = True):
    attrs: Dict[str, Any] = {
        "name": f"rule {rid}", "pattern": "PATTERN-TEXT", "priority": 1, "namespaces": ["usr"], "excluded_namespaces": ["ok"],
        "included_keyword_configuration": {"keywords": ["KEYWORD-TEXT"], "character_count": 30},
        "suppressions": {"exact_match": ["SUPPRESSED-TEXT"], "starts_with": ["SUPPRESSED-START"], "ends_with": []}}
    if enabled is not None:
        attrs["is_enabled"] = enabled
    if replacement is not None:
        attrs["text_replacement"] = replacement
    relations: Dict[str, Any] = {"group": {"data": {"id": gid, "type": GROUP}}}
    if library:
        relations["standard_pattern"] = {"data": {"id": "std-1", "type": "sensitive_data_scanner_standard_pattern"}}
    return {"id": rid, "type": RULE, "attributes": attrs, "relationships": relations}


def config(*items: Dict[str, Any], named: Optional[List[str]] = None) -> Dict[str, Any]:
    ids = named if named is not None else [i["id"] for i in items if i["type"] == GROUP]
    return {"data": {"id": "cfg", "type": "sensitive_data_scanner_configuration", "attributes": {},
                     "relationships": {"groups": {"data": [{"id": i, "type": GROUP} for i in ids]}}},
            "included": list(items), "meta": {}}


REDACT = {"type": "replacement_string", "replacement_string": "REPLACEMENT-TEXT", "should_save_match": False}
FULL = config(
    group("g1", True, ["r1", "r2", "r3", "r4", "r5"], products=("logs", "apm")),
    group("g2", False, ["r6"], products=("rum",)),
    group("g3", True, [], products=("events",), rates={"events": 10}),
    rule("r1", "g1", True, REDACT),
    rule("r2", "g1", True, {**REDACT, "should_save_match": True}),
    rule("r3", "g1", True, {"type": "none"}, library=False),
    rule("r4", "g1", False, {"type": "hash"}),
    rule("r5", "g1", True, {"type": "partial_replacement_from_end", "number_of_chars": 4}),
    rule("r6", "g2", True, {"type": "hash"}),
)


def test_groups_and_rules_are_summarized(run_datadog, assert_summary_documented):
    code, evidence, status, _ = run_datadog("sensitive_data_scanner", {CONFIG: FULL})
    summary = evidence["summary"]

    assert (code, status, evidence["status"], evidence["record_count"]) == (0, None, "success", 6)
    assert summary["scanner_state"] == "scanning"
    assert (summary["total_groups"], summary["enabled_groups"], summary["disabled_groups"]) == (3, 2, ["group g2"])
    assert summary["enabled_groups_without_active_rules"] == ["group g3"]
    assert summary["groups_scanning_a_sample"] == ["group g3"]
    assert (summary["total_rules"], summary["active_rules"], summary["inactive_rules"]) == (6, 4, 2)
    assert (summary["products_scanned"], summary["products_not_scanned"]) == (["logs", "apm"], ["rum", "events"])
    assert summary["active_rules_by_match_action"] == {
        "redact": 1, "partially_redact": 1, "hash": 0, "mask": 1, "no_change": 1, "unknown": 0}
    assert summary["active_rules_leaving_matches_readable"] == ["rule r3"]
    assert summary["active_rules_saving_matches"] == ["rule r2"]
    assert_summary_documented("datadog/sensitive_data_scanner", summary)


def test_a_rule_is_active_only_when_its_group_is_on(run_datadog):
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: FULL})
    rules = {r["id"]: r for r in evidence["data"]["rules"]}

    assert (rules["r6"]["is_enabled"], rules["r6"]["is_active"]) == (True, False)
    assert (rules["r4"]["is_enabled"], rules["r4"]["is_active"]) == (False, False)
    assert (rules["r3"]["pattern_source"], rules["r3"]["standard_pattern_id"]) == ("custom", None)
    assert (rules["r1"]["pattern_source"], rules["r1"]["standard_pattern_id"]) == ("datadog_library", "std-1")
    assert rules["r5"]["partial_replacement_chars"] == 4
    assert rules["r2"]["should_save_match"] is True


def test_text_that_can_quote_real_data_is_counted_not_copied(run_datadog):
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: FULL})
    written = json.dumps(evidence)

    assert "-TEXT" not in written and "SUPPRESSED" not in written
    first = evidence["data"]["rules"][0]
    assert (first["keyword_count"], first["suppressed_value_count"]) == (1, 2)


def test_a_missing_switch_is_unknown_not_off(run_datadog):
    body = config(group("g1", None, ["r1"]), group("g2", True, ["r2"]), rule("r1", "g1", True, REDACT),
                  rule("r2", "g2", None, REDACT))
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    summary = evidence["summary"]

    assert (summary["groups_with_unknown_state"], summary["rules_with_unknown_state"]) == (1, 2)
    assert (summary["disabled_groups"], summary["active_rules"], summary["inactive_rules"]) == ([], 0, 0)
    assert summary["scanner_state"] == "nothing_active"


def test_an_action_datadog_did_not_give_is_unknown(run_datadog):
    body = config(group("g1", True, ["r1", "r2"]), rule("r1", "g1", True, None), rule("r2", "g1", True, {"type": "tokenize"}))
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    assert evidence["summary"]["active_rules_by_match_action"]["unknown"] == 2


@pytest.mark.parametrize("named_by", ["rule", "group"])
def test_a_rule_finds_its_group_when_only_one_side_names_the_other(named_by, run_datadog):
    only = rule("r1", "g1", True, REDACT)
    if named_by == "group":
        del only["relationships"]["group"]
    owner = group("g1", True, ["r1"] if named_by == "group" else [])
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: config(owner, only)})
    assert evidence["data"]["rules"][0]["group_name"] == "group g1"
    assert evidence["summary"]["active_rules"] == 1


def test_no_scanning_group_reads_as_not_set_up(run_datadog):
    body = config()
    del body["included"]
    code, evidence, status, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    assert (code, status, evidence["status"]) == (0, None, "partial_or_empty")
    assert evidence["summary"]["scanner_state"] == "not_set_up"
    assert evidence["summary"]["products_not_scanned"] == ["logs", "apm", "rum", "events"]


@pytest.mark.parametrize("bad, status_code", [
    ((403, {"errors": ["Forbidden"]}), "not_authorized"),
    ({"errors": ["sent with a 200"]}, None),
    ({"data": None}, None),
    ({**FULL, "included": None}, None),
    (config(rule("r1", "g1", True, REDACT), named=["g1"]), None),
    (config(group("g1", True, ["r1", "r2"]), rule("r1", "g1", True, REDACT)), None),
], ids=["refused", "error-body", "null-data", "no-included", "group-left-out", "rule-left-out"])
def test_a_failed_or_partial_read_is_never_not_set_up(bad, status_code, run_datadog):
    code, evidence, status, _ = run_datadog("sensitive_data_scanner", {CONFIG: bad})
    assert (code, evidence["status"], status.get("code")) == (1, "error", status_code)
    assert "summary" not in evidence and "data" not in evidence

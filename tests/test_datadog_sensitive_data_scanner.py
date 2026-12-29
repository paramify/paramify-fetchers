"""datadog_sensitive_data_scanner against a fake Datadog. No network, made-up data."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import pytest

CONFIG = "GET /api/v2/sensitive-data-scanner/config"
GROUP, RULE = "sensitive_data_scanner_group", "sensitive_data_scanner_rule"


def group(gid: str, enabled: Optional[bool], rules: List[str], products=("logs",), rates: Optional[Dict[str, int]] = None):
    attrs = {"name": f"group {gid}", "description": "d", "filter": {"query": "env:prod"}, "product_list": list(products),
             "samplings": [{"product": p, "rate": r} for p, r in (rates or dict.fromkeys(products, 100)).items()]}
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
        del attrs["pattern"]  # Datadog leaves the pattern out of a rule from its library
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
    group("g3", True, [], products=("events", "rum"), rates={"events": 10, "rum": 100}),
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


GROUP_SWITCH_FIELDS = ("enabled_groups", "disabled_groups", "enabled_groups_without_active_rules", "groups_scanning_a_sample")
RULE_SWITCH_FIELDS = ("active_rules", "inactive_rules", "enabled_groups_without_active_rules", "active_rules_by_match_action",
                      "active_rules_leaving_matches_readable", "active_rules_saving_matches")


def test_a_group_or_rule_without_its_switch_is_unknown_not_off(run_datadog):
    body = config(group("g1", None, ["r1"]), rule("r1", "g1", True, REDACT))
    code, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    summary = evidence["summary"]
    assert (code, summary["scanner_state"]) == (0, "unknown")
    assert (summary["groups_with_unknown_state"], summary["rules_with_unknown_state"]) == (1, 1)
    assert (summary["products_scanned"], summary["products_not_scanned"]) == (None, None)
    assert [summary[f] for f in (*GROUP_SWITCH_FIELDS, *RULE_SWITCH_FIELDS)] == [None] * 10
    assert (summary["total_groups"], summary["total_rules"]) == (1, 1)


def test_an_unknown_rule_leaves_what_is_known_alone(run_datadog):
    body = config(group("g1", True, ["r1", "r2"]), rule("r1", "g1", True, REDACT), rule("r2", "g1", None, REDACT))
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    summary = evidence["summary"]
    assert (summary["scanner_state"], summary["enabled_groups"], summary["disabled_groups"]) == ("scanning", 1, [])
    assert summary["products_scanned"] == ["logs"]  # r2 scans only what r1 already does
    assert summary["products_not_scanned"] == ["apm", "rum", "events"]
    assert [summary[f] for f in RULE_SWITCH_FIELDS] == [None] * 6


def test_a_rule_that_is_off_is_off_whatever_its_group_says(run_datadog):
    body = config(group("g1", None, ["r1"]), rule("r1", "g1", False, REDACT))
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    assert evidence["summary"]["scanner_state"] == "nothing_active"
    assert evidence["summary"]["products_scanned"] == []


@pytest.mark.parametrize("change, scanned, sampled", [
    ({}, ["logs"], []),
    ({"product_list": None}, None, None),
    ({"samplings": None}, ["logs"], None),
    ({"samplings": []}, ["logs"], []),  # what Datadog sends for a group that sets no rate
    ({"product_list": ["logs", "rum"], "samplings": [{"product": "logs", "rate": 100}]}, ["logs", "rum"], []),
    ({"samplings": [{"product": "logs", "rate": None}]}, ["logs"], None),
    ({"samplings": [{"product": "logs", "rate": 99.5}]}, ["logs"], ["group g1"]),
    ({"samplings": [{"product": "logs", "rate": 100}, {"product": "rum", "rate": 5}]}, ["logs"], []),
    ({"product_list": ["logs", "new"], "samplings": [{"product": "logs", "rate": 5}]}, ["logs", "new"], ["group g1"]),
], ids=["all-given", "no-products", "no-rates", "empty-rates", "one-product-without-a-rate", "null-rate", "just-under", "another-product", "new-product"])
def test_products_and_rates_a_group_leaves_out_are_unknown(change, scanned, sampled, run_datadog):
    owner = group("g1", True, ["r1"])
    owner["attributes"].update(change)
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: config(owner, rule("r1", "g1", True, REDACT))})
    assert evidence["summary"]["products_scanned"] == scanned
    assert evidence["summary"]["groups_scanning_a_sample"] == sampled


@pytest.mark.parametrize("field, count, flag, lists", [
    ("suppressions", "suppressed_value_count", "suppressions", {"exact_match": ["a", "b"]}),
    ("included_keyword_configuration", "keyword_count", "keywords", {"keywords": ["a", "b"]}),
])
def test_a_recommended_list_is_named_and_not_counted_as_none(field, count, flag, lists, run_datadog):
    def counted(settings: Any) -> Any:
        only = rule("r1", "g1", True, REDACT)
        only["attributes"][field] = settings
        _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: config(group("g1", True, ["r1"]), only)})
        [record] = evidence["data"]["rules"]
        return record[f"uses_recommended_{flag}"], record[count]

    assert counted({f"use_recommended_{flag}": True, **dict.fromkeys(lists, [])}) == (True, None)
    assert counted({f"use_recommended_{flag}": False, **lists}) == (False, 2)
    assert counted(lists) == (None, 2)
    assert counted(None) == (None, None)


def test_a_rule_with_no_pattern_and_no_library_link_has_an_unknown_source(run_datadog):
    only = rule("r1", "g1", True, REDACT, library=False)
    del only["attributes"]["pattern"]
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: config(group("g1", True, ["r1"]), only)})
    assert evidence["data"]["rules"][0]["pattern_source"] == "unknown"


KEPT = {"type": "replacement_string", "replacement_string": "x"}


@pytest.mark.parametrize("replacement, readable, saved", [
    (None, None, None), ({"type": "tokenize"}, None, None), ({"type": None}, None, None),
    ({**KEPT, "should_save_match": None}, [], None), ({**KEPT, "should_save_match": "yes"}, [], None),
], ids=["no-replacement", "new-type", "null-type", "save-flag-null", "save-flag-odd"])
def test_an_action_datadog_did_not_give_is_unknown(replacement, readable, saved, run_datadog):
    body = config(group("g1", True, ["r1", "r2"]), rule("r1", "g1", True, replacement), rule("r2", "g1", True, REDACT))
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    summary = evidence["summary"]
    assert (summary["active_rules_by_match_action"]["unknown"], summary["active_rules_by_match_action"]["redact"]) == (1, 1)
    assert summary["active_rules_leaving_matches_readable"] == readable
    assert summary["active_rules_saving_matches"] == saved


def test_a_replacement_without_the_save_flag_is_a_redaction(run_datadog):
    _, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: config(group("g1", True, ["r1"]), rule("r1", "g1", True, KEPT))})
    assert evidence["summary"]["active_rules_by_match_action"]["redact"] == 1
    assert evidence["summary"]["active_rules_saving_matches"] == []
    assert evidence["data"]["rules"][0]["should_save_match"] is None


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
    (["PRIVATE-TEXT"], None),
    ({"data": ["PRIVATE-TEXT"]}, None),
], ids=["refused", "error-body", "null-data", "no-included", "list", "list-in-data"])
def test_a_failed_or_partial_read_is_never_not_set_up(bad, status_code, run_datadog):
    code, evidence, status, _ = run_datadog("sensitive_data_scanner", {CONFIG: bad})
    assert (code, evidence["status"], status.get("code")) == (1, "error", status_code)
    assert "summary" not in evidence and "data" not in evidence
    assert "PRIVATE-TEXT" not in str(evidence) + str(status)


@pytest.mark.parametrize("body, groups, rules", [
    (config(rule("r1", "g1", True, REDACT), named=["g1"]), [], ["r1"]),
    (config(group("g1", True, ["r1", "r2"]), rule("r1", "g1", True, REDACT)), ["g1"], ["r1"]),
    ({**FULL, "included": [*FULL["included"], None]}, ["g1", "g2", "g3"], ["r1", "r2", "r3", "r4", "r5", "r6"]),
    (config(group("g1", True, ["r1"]), rule("r1", "g1", True, REDACT), {"type": RULE, "attributes": {}}), ["g1"], ["r1"]),
    (config(group("g1", True, ["r1"]), rule("r1", "g1", True, REDACT), {"type": RULE, "id": "r2", "attributes": ["PRIVATE-TEXT"]}),
     ["g1"], ["r1"]),
    (config(group("g1", True, ["r1", "r2"]), rule("r1", "g1", True, REDACT), {**rule("r2", "g1", True, REDACT), "type": "x"}),
     ["g1"], ["r1"]),
    (config(group("g1", True, ["r1"]), {**group("g2", True, []), "type": "x"}, rule("r1", "g1", True, REDACT), named=["g1", "g2"]),
     ["g1"], ["r1"]),
    (config(group("g1", True, ["r1"]), {**group("g2", True, []), "type": ["x"]}, rule("r1", "g1", True, REDACT)),
     ["g1"], ["r1"]),
    (config(group("g1", True, ["r1"]), {"type": GROUP, "id": "g2", "attributes": ["x"]}, rule("r1", "g1", True, REDACT)),
     ["g1"], ["r1"]),
    (config(group("g1", True, ["r1"]), {"type": GROUP, "id": "g2", "attributes": {"product_list": "logs"}},
            rule("r1", "g1", True, REDACT)), ["g1"], ["r1"]),
], ids=["group-left-out", "rule-left-out", "null-item", "no-id", "odd-rule", "rule-of-another-type", "group-of-another-type",
        "odd-type", "odd-group", "products-as-text"])
def test_a_missing_or_odd_group_or_rule_keeps_the_others_but_no_figures(body, groups, rules, run_datadog):
    code, evidence, status, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert [g["id"] for g in evidence["data"]["groups"]] == groups
    assert [r["id"] for r in evidence["data"]["rules"]] == rules
    assert set(evidence["summary"].values()) == {None}
    assert "PRIVATE-TEXT" not in str(evidence)


def test_a_null_group_link_keeps_the_groups_but_no_figures(run_datadog):
    body = config(group("g1", True, ["r1"]), rule("r1", "g1", True, REDACT))
    body["data"]["relationships"]["groups"]["data"].append(None)
    code, evidence, _, _ = run_datadog("sensitive_data_scanner", {CONFIG: body})
    assert (code, [g["id"] for g in evidence["data"]["groups"]]) == (1, ["g1"])
    assert set(evidence["summary"].values()) == {None}


@pytest.mark.parametrize("sent, scans_only, excluded", [
    ({}, None, None),
    ({"namespaces": None, "excluded_namespaces": None}, None, None),
    ({"namespaces": [], "excluded_namespaces": []}, [], []),
    ({"namespaces": ["usr"]}, ["usr"], None),
], ids=["left-out", "null", "empty", "one-left-out"])
def test_where_a_rule_looks_is_unknown_when_datadog_leaves_it_out(sent, scans_only, excluded, run_datadog):
    where = rule("r1", "g1", True, REDACT)
    del where["attributes"]["namespaces"], where["attributes"]["excluded_namespaces"]
    where["attributes"].update(sent)
    code, evidence, status, _ = run_datadog("sensitive_data_scanner", {CONFIG: config(group("g1", True, ["r1"]), where)})
    [found] = evidence["data"]["rules"]
    assert (code, status) == (0, None)
    assert (found["scans_only"], found["excluded_attributes"]) == (scans_only, excluded)

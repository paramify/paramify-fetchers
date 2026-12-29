#!/usr/bin/env python3
"""Datadog Sensitive Data Scanner: scanning groups and rules, what they scan, and what happens to a match."""

import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import (  # noqa: E402
    PagingError,
    error_result,
    failure_result,
    records_at,
    request_json,
    with_paging_status,
)
from datadog_records import OddRecord, in_shape, read_each, switch, text, texts  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_sensitive_data_scanner")

CONFIG_PATH = "/api/v2/sensitive-data-scanner/config"
PRODUCTS = ("logs", "apm", "rum", "events")
GROUP, RULE = "sensitive_data_scanner_group", "sensitive_data_scanner_rule"
CONFIG_READ = "Datadog read Sensitive Data Scanner configuration"

# text_replacement.type -> the action's name in Datadog's docs
ACTIONS = {
    "none": "no_change",
    "hash": "hash",
    "partial_replacement_from_beginning": "partially_redact",
    "partial_replacement_from_end": "partially_redact",
}


def match_action(replacement: Dict[str, Any]) -> str:
    if replacement.get("type") == "replacement_string":  # Datadog leaves the flag out of a rule that doesn't save the match
        return {True: "mask", False: "redact", None: "unknown"}[switch(replacement.get("should_save_match", False))]
    return ACTIONS.get(str(replacement.get("type")), "unknown")


def both(first: Optional[bool], second: Optional[bool]) -> Optional[bool]:
    """Whether both are on; None when that isn't known."""
    if first is False or second is False:
        return False
    return True if first and second else None


def related_ids(item: Dict[str, Any], name: str) -> List[str]:
    data = ((item.get("relationships") or {}).get(name) or {}).get("data")
    return [str(d.get("id")) for d in (data if isinstance(data, list) else [data] if data else [])]


def value_count(settings: Optional[Dict[str, Any]], lists: Tuple[str, ...], recommended: str) -> Optional[int]:
    """How many values the rule lists. None when it uses Datadog's recommended list, or didn't send its own."""
    if settings is None or settings.get(recommended):
        return None
    return sum(len(settings.get(name) or []) for name in lists)


def samples_only_part(products: Optional[List[str]], samplings: Optional[List[Dict[str, Any]]]) -> Optional[bool]:
    """Whether a product is scanned at under 100%. A product without a rate is scanned in full: sampling is optional."""
    if products is None or samplings is None:
        return None
    given = {s.get("product"): s.get("rate") for s in samplings}
    rates = [given.get(product, 100) for product in products]
    if any(rate is not None and rate < 100 for rate in rates):
        return True
    return None if None in rates else False


def group_record(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    products, samplings = texts(attrs.get("product_list")), attrs.get("samplings")
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "is_enabled": switch(attrs.get("is_enabled")),
        "filter_query": (attrs.get("filter") or {}).get("query"),
        "products": products,
        "sampling_rates": None if samplings is None else {s.get("product"): s.get("rate") for s in samplings},
        "samples_only_part": samples_only_part(products, samplings),
        "rule_ids": related_ids(item, "rules"),
    }


def rule_record(item: Dict[str, Any], groups: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One rule. Its pattern, keywords, suppressed values and replacement text can quote real data, so none is copied."""
    attrs = item.get("attributes") or {}
    replacement = attrs.get("text_replacement") or {}
    suppressions = attrs.get("suppressions")
    keywords = attrs.get("included_keyword_configuration")
    named = related_ids(item, "group")
    group: Dict[str, Any] = next(
        (g for g in groups if g["id"] in named or str(item.get("id")) in g["rule_ids"]), {})
    library = related_ids(item, "standard_pattern")
    enabled = switch(attrs.get("is_enabled"))
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "group_id": group.get("id"),
        "group_name": group.get("name"),
        "is_enabled": enabled,
        "is_active": both(enabled, group.get("is_enabled")),
        "products": group.get("products"),
        "pattern_source": "datadog_library" if library else "custom" if attrs.get("pattern") else "unknown",
        "standard_pattern_id": library[0] if library else None,
        "priority": attrs.get("priority"),
        "match_action": match_action(replacement),
        "replacement_type": replacement.get("type"),
        "should_save_match": replacement.get("should_save_match"),
        "partial_replacement_chars": replacement.get("number_of_chars"),
        "scans_only": texts(attrs.get("namespaces")) or [],
        "excluded_attributes": texts(attrs.get("excluded_namespaces")) or [],
        "uses_recommended_keywords": (keywords or {}).get("use_recommended_keywords"),
        "keyword_count": value_count(keywords, ("keywords",), "use_recommended_keywords"),
        "uses_recommended_suppressions": (suppressions or {}).get("use_recommended_suppressions"),
        "suppressed_value_count": value_count(
            suppressions, ("starts_with", "ends_with", "exact_match"), "use_recommended_suppressions"),
    }


def identified(item: Dict[str, Any]) -> Dict[str, Any]:
    if not item.get("id") or not text(item.get("type")):
        raise OddRecord("a group or rule came without its id or type")
    return item


def read_config(body: Dict[str, Any], failures: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """The groups and rules in the response. One it names but doesn't include is noted as a failure."""
    listed = records_at(((body.get("data") or {}).get("relationships") or {}).get("groups"), "data")
    named = read_each(CONFIG_READ, listed, lambda group: str(group["id"]), failures)
    included = records_at(body, "included") if named or body.get("included") is not None else []
    items = [i for i in read_each(CONFIG_READ, included, identified, failures) if i is not None]
    groups, rules = ([i for i in items if i["type"] == kind] for kind in (GROUP, RULE))
    missing = {i for i in named if i} - {str(g["id"]) for g in groups}
    missing |= {i for g in groups for i in related_ids(g, "rules")} - {str(r["id"]) for r in rules}
    if missing:
        left_out = OddRecord(f"the response names {len(missing)} group(s) or rule(s) it doesn't include")
        failures.append(PagingError(CONFIG_READ, "the records", 1, [], left_out).api_failure())
    group_records = [g for g in read_each(CONFIG_READ, groups, group_record, failures) if g is not None]
    rule_records = read_each(CONFIG_READ, rules, lambda rule: rule_record(rule, group_records), failures)
    return group_records, [r for r in rule_records if r is not None]


def scanned_products(rules: List[Dict[str, Any]]) -> Optional[List[str]]:
    """The products an active rule scans. None when a rule of unknown state or reach could add one."""
    covered = {p for r in rules if r["is_active"] for p in r["products"] or []}
    possible = [r for r in rules if r["is_active"] is not False and (r["is_active"] is None or r["products"] is None)]
    if any(r["products"] is None or set(r["products"]) - covered for r in possible):
        return None
    return [*(p for p in PRODUCTS if p in covered), *sorted(covered - set(PRODUCTS))]


def summarize(groups: List[Dict[str, Any]], rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    active = [r for r in rules if r["is_active"]]
    on = [g for g in groups if g["is_enabled"]]
    unknown_groups = sum(1 for g in groups if g["is_enabled"] is None)
    unknown_rules = sum(1 for r in rules if r["is_active"] is None)
    groups_known, rules_known = not unknown_groups, not unknown_rules
    in_use = {r["group_id"] for r in active}
    actions = Counter(r["match_action"] for r in active)
    actions_known = rules_known and all(r["replacement_type"] in ("replacement_string", *ACTIONS) for r in active)
    scanned = scanned_products(rules)
    return {
        "scanner_state": ("scanning" if active else "unknown" if unknown_rules
                          else "nothing_active" if groups or rules else "not_set_up"),
        "total_groups": len(groups),
        "enabled_groups": len(on) if groups_known else None,
        "disabled_groups": [g["name"] for g in groups if not g["is_enabled"]] if groups_known else None,
        "groups_with_unknown_state": unknown_groups,
        "enabled_groups_without_active_rules": (
            [g["name"] for g in on if g["id"] not in in_use] if groups_known and rules_known else None),
        "groups_scanning_a_sample": (
            [g["name"] for g in on if g["samples_only_part"]]
            if groups_known and all(g["samples_only_part"] is not None for g in on) else None),
        "total_rules": len(rules),
        "active_rules": len(active) if rules_known else None,
        "inactive_rules": len(rules) - len(active) if rules_known else None,
        "rules_with_unknown_state": unknown_rules,
        "products_scanned": scanned,
        "products_not_scanned": None if scanned is None else [p for p in PRODUCTS if p not in scanned],
        "active_rules_by_match_action": {
            a: actions[a] for a in ("redact", "partially_redact", "hash", "mask", "no_change", "unknown")
        } if rules_known else None,
        "active_rules_leaving_matches_readable": (
            [r["name"] for r in active if r["match_action"] == "no_change"] if actions_known else None),
        "active_rules_saving_matches": (
            [r["name"] for r in active if r["match_action"] == "mask"]
            if rules_known and not actions["unknown"] else None),
    }


def get_sensitive_data_scanner() -> Dict[str, Any]:
    try:
        base_url, headers = get_base_url(), get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}{CONFIG_PATH}"

    failures: List[Dict[str, Any]] = []
    try:
        groups, rules = in_shape(lambda body: read_config(body, failures), request_json("GET", endpoint, headers))
    except (requests.exceptions.RequestException, ValueError) as e:
        return failure_result(PagingError(CONFIG_READ, "single request", 0, [], e), endpoint, current_timestamp())

    return with_paging_status({
        "status": "success" if groups else "partial_or_empty",
        "api_endpoint": endpoint,
        "record_count": len(rules),
        "data": {"groups": groups, "rules": rules},
        "summary": summarize(groups, rules),
        "retrieved_at": current_timestamp(),
    }, other_failures=failures)  # any failure nulls every figure: they all come from this one read


def main() -> int:
    return run_fetcher("datadog_sensitive_data_scanner.json", get_sensitive_data_scanner, logger)


if __name__ == "__main__":
    sys.exit(main())

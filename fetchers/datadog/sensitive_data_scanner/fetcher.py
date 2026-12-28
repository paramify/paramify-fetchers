#!/usr/bin/env python3
"""Datadog Sensitive Data Scanner: scanning groups and rules, what they scan, and what happens to a match."""

import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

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
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_sensitive_data_scanner")

CONFIG_PATH = "/api/v2/sensitive-data-scanner/config"
PRODUCTS = ("logs", "apm", "rum", "events")
GROUP, RULE = "sensitive_data_scanner_group", "sensitive_data_scanner_rule"

# text_replacement.type -> the action's name in Datadog's docs
ACTIONS = {
    "none": "no_change",
    "hash": "hash",
    "replacement_string": "redact",
    "partial_replacement_from_beginning": "partially_redact",
    "partial_replacement_from_end": "partially_redact",
}


def match_action(replacement: Dict[str, Any]) -> str:
    if replacement.get("type") == "replacement_string" and replacement.get("should_save_match"):
        return "mask"
    return ACTIONS.get(str(replacement.get("type")), "unknown")


def both(first: Optional[bool], second: Optional[bool]) -> Optional[bool]:
    """Whether both are on; None when that isn't known."""
    if first is False or second is False:
        return False
    return True if first and second else None


def related_ids(item: Dict[str, Any], name: str) -> List[str]:
    data = ((item.get("relationships") or {}).get(name) or {}).get("data")
    return [str(d.get("id")) for d in (data if isinstance(data, list) else [data] if data else [])]


def group_record(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    rates = {s.get("product"): s.get("rate") for s in attrs.get("samplings") or []}
    products = list(attrs.get("product_list") or [])
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "is_enabled": attrs.get("is_enabled"),
        "filter_query": (attrs.get("filter") or {}).get("query"),
        "products": products,
        "sampling_rates": rates,
        "samples_only_part": any(rates[p] is not None and rates[p] < 100 for p in products if p in rates),
        "rule_ids": related_ids(item, "rules"),
    }


def rule_record(item: Dict[str, Any], groups: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One rule. Its pattern, keywords, suppressed values and replacement text can quote real data, so none is copied."""
    attrs = item.get("attributes") or {}
    replacement = attrs.get("text_replacement") or {}
    suppressions = attrs.get("suppressions") or {}
    keywords = attrs.get("included_keyword_configuration") or {}
    named = related_ids(item, "group")
    group: Dict[str, Any] = next(
        (g for g in groups if g["id"] in named or str(item.get("id")) in g["rule_ids"]), {})
    library = related_ids(item, "standard_pattern")
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "group_id": group.get("id"),
        "group_name": group.get("name"),
        "is_enabled": attrs.get("is_enabled"),
        "is_active": both(attrs.get("is_enabled"), group.get("is_enabled")),
        "products": group.get("products"),
        "pattern_source": "datadog_library" if library else "custom",
        "standard_pattern_id": library[0] if library else None,
        "priority": attrs.get("priority"),
        "match_action": match_action(replacement),
        "replacement_type": replacement.get("type"),
        "should_save_match": replacement.get("should_save_match"),
        "partial_replacement_chars": replacement.get("number_of_chars"),
        "scans_only": list(attrs.get("namespaces") or []),
        "excluded_attributes": list(attrs.get("excluded_namespaces") or []),
        "keyword_count": len(keywords.get("keywords") or []),
        "suppressed_value_count": sum(len(suppressions.get(k) or []) for k in ("starts_with", "ends_with", "exact_match")),
    }


def read_config(payload: Any) -> Dict[str, List[Dict[str, Any]]]:
    """The groups and rules in the response. Raises ValueError when it names one it doesn't include."""
    body = payload if isinstance(payload, dict) else {}
    named_groups = [str(g.get("id")) for g in records_at(
        ((body.get("data") or {}).get("relationships") or {}).get("groups"), "data")]
    included = body.get("included") or []
    items = {kind: {str(i.get("id")): i for i in included if i.get("type") == kind} for kind in (GROUP, RULE)}
    named_rules = [r for g in items[GROUP].values() for r in related_ids(g, "rules")]
    missing = [i for i in named_groups if i not in items[GROUP]] + [i for i in named_rules if i not in items[RULE]]
    if missing:
        raise ValueError(f"the response names {len(missing)} group(s) or rule(s) it doesn't include")
    return {"groups": [items[GROUP][i] for i in named_groups], "rules": list(items[RULE].values())}


def summarize(groups: List[Dict[str, Any]], rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    active = [r for r in rules if r["is_active"]]
    covered = {p for r in active for p in r["products"] or []}
    in_use = {r["group_id"] for r in active}
    actions = Counter(r["match_action"] for r in active)
    return {
        "scanner_state": "scanning" if active else "nothing_active" if groups or rules else "not_set_up",
        "total_groups": len(groups),
        "enabled_groups": sum(1 for g in groups if g["is_enabled"]),
        "disabled_groups": [g["name"] for g in groups if g["is_enabled"] is False],
        "groups_with_unknown_state": sum(1 for g in groups if g["is_enabled"] is None),
        "enabled_groups_without_active_rules": [
            g["name"] for g in groups if g["is_enabled"] and g["id"] not in in_use],
        "groups_scanning_a_sample": [g["name"] for g in groups if g["is_enabled"] and g["samples_only_part"]],
        "total_rules": len(rules),
        "active_rules": len(active),
        "inactive_rules": sum(1 for r in rules if r["is_active"] is False),
        "rules_with_unknown_state": sum(1 for r in rules if r["is_active"] is None),
        "products_scanned": [p for p in PRODUCTS if p in covered],
        "products_not_scanned": [p for p in PRODUCTS if p not in covered],
        "active_rules_by_match_action": {
            a: actions[a] for a in ("redact", "partially_redact", "hash", "mask", "no_change", "unknown")},
        "active_rules_leaving_matches_readable": [r["name"] for r in active if r["match_action"] == "no_change"],
        "active_rules_saving_matches": [r["name"] for r in active if r["match_action"] == "mask"],
    }


def get_sensitive_data_scanner() -> Dict[str, Any]:
    try:
        base_url, headers = get_base_url(), get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}{CONFIG_PATH}"

    try:
        config = read_config(request_json("GET", endpoint, headers))
    except (requests.exceptions.RequestException, ValueError) as e:
        error = PagingError("Datadog read Sensitive Data Scanner configuration", "single request", 0, [], e)
        return failure_result(error, endpoint, current_timestamp())

    groups = [group_record(g) for g in config["groups"]]
    rules = [rule_record(r, groups) for r in config["rules"]]
    return with_paging_status({
        "status": "success" if groups else "partial_or_empty",
        "api_endpoint": endpoint,
        "record_count": len(rules),
        "data": {"groups": groups, "rules": rules},
        "summary": summarize(groups, rules),
        "retrieved_at": current_timestamp(),
    })


def main() -> int:
    return run_fetcher("datadog_sensitive_data_scanner.json", get_sensitive_data_scanner, logger)


if __name__ == "__main__":
    sys.exit(main())

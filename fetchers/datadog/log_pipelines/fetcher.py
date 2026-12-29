#!/usr/bin/env python3
"""
DataDog Log Pipelines Retrieval

Purpose: Retrieve log processing pipeline configurations to prove defined event types are ingested and processed.

Inherited rules (shared code; see each module):
- datadog_paging: a failed read is a failure, coded 401 auth_failed, 403
  not_authorized, 429 rate_limited (after 3 retries), connection error or
  timeout target_unreachable, anything else no code. A 200 body with no
  pipeline list is a failed read, never "no pipelines"; an empty list still is.
- datadog_records: one processor in an unexpected shape fails the run as partial;
  the figures that need it are null, and everything else stays.
- fetcher_run / failure_rules: exit 0 only for success or partial_or_empty with
  nothing failed; otherwise exit 1, with that code (if any) in the status file.
"""

import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import requests

# The shared run step (fetcher_run) lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
# Connection settings and request handling shared by the Datadog fetchers live in the category's _shared/.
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
from datadog_records import read_each, text  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402
from fetcher_status import error_text  # noqa: E402

logger = logging.getLogger("datadog_log_pipelines")


def _first_present(mapping: Dict[str, Any], *keys: str) -> Any:
    """The value of the first key that is present, so a real False is kept."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def all_on(states: Iterable[Any]) -> Optional[bool]:
    """False if any switch is off, None if one isn't known, else True."""
    switches = list(states)
    if any(s is False for s in switches):
        return False
    return True if all(s is True for s in switches) else None


def effect_of(processor: Dict[str, Any]) -> Optional[str]:
    """What a processor that can take a value out of a log does, or None for any other processor."""
    if processor.get("type") == "exclude-attribute":
        return "removes_attribute"
    template = processor.get("template")
    if processor.get("type") == "string-builder-processor" and isinstance(template, str) and "%{" not in template:
        return "writes_fixed_text"
    return None


def extract_processors(items: Optional[List[Dict[str, Any]]], switches: List[Any], inside: List[str],
                       in_array_map: bool = False) -> Optional[List[Dict[str, Any]]]:
    """Every processor, nested ones too, or None when a list is missing.

    Named fields only: a grok parser's samples can hold real log lines."""
    if items is None:
        return None
    found: List[Dict[str, Any]] = []
    for item in items:
        kind, own = text(item.get("type")), item.get("is_enabled")
        # Datadog has no switch on a processor inside an array map: it runs when the array map does.
        chain = switches if in_array_map and own is None else [*switches, own]
        found.append({
            "type": kind,
            "name": item.get("name"),
            "is_enabled": own,
            "is_active": all_on(chain),
            "nested_in": list(inside),
            "effect": effect_of(item),
            "attribute": item.get("attribute_to_exclude") or item.get("target"),
        })
        if kind in ("pipeline", "array-map-processor") or item.get("processors"):
            nested = extract_processors(
                item.get("processors"), chain, [*inside, str(item.get("name") or kind)], kind == "array-map-processor")
            if nested is None:
                return None
            found += nested
    return found


def extract_pipeline_fields(pipeline: Dict[str, Any]) -> Dict[str, Any]:
    processors = pipeline.get("processors")
    # The API sends is_enabled / is_read_only; the evidence keeps its camelCase keys for existing validators.
    return {
        "id": pipeline.get("id"),
        "name": pipeline.get("name"),
        "isEnabled": _first_present(pipeline, "is_enabled", "isEnabled"),
        "isReadOnly": _first_present(pipeline, "is_read_only", "isReadOnly"),
        "filter_query": (pipeline.get("filter") or {}).get("query"),
        "processor_count": len(processors) if isinstance(processors, list) else None,
    }


def summarize_processors(pipelines: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The processor figures: null when a pipeline came without its processors, or a switch they need isn't known."""
    keys = ("total_processors", "processors_by_type", "active_attribute_removals", "inactive_attribute_removals",
            "active_fixed_text_writers", "inactive_fixed_text_writers", "attribute_removal_processors",
            "fixed_text_processors")
    if any(p["processors"] is None for p in pipelines):
        return dict.fromkeys(keys)
    pairs = [(p["name"], proc) for p in pipelines for proc in p["processors"]]
    removing, writing = ([{"pipeline": name, **{k: proc[k] for k in ("name", "nested_in", "attribute", "is_active")}}
                          for name, proc in pairs if proc["effect"] == effect]
                         for effect in ("removes_attribute", "writes_fixed_text"))

    def count(listed: List[Dict[str, Any]], active: bool) -> Optional[int]:
        states = [proc["is_active"] for proc in listed]
        return None if None in states else states.count(active)

    return dict(zip(keys, (
        len(pairs),
        dict(Counter(proc["type"] or "unknown" for _, proc in pairs)),
        count(removing, True),
        count(removing, False),
        count(writing, True),
        count(writing, False),
        removing,
        writing,
    ), strict=True))


def pipelines_in(payload: Any) -> List[Dict[str, Any]]:
    """The API returns a bare list; a dict body is read at `data`, or `pipelines` when it has no `data`."""
    if not isinstance(payload, dict):
        return records_at(payload, None)
    return records_at(payload, "pipelines" if "data" not in payload and "pipelines" in payload else "data")


def get_log_pipelines() -> Dict[str, Any]:
    try:
        base_url = get_base_url()
        headers = get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}/api/v1/logs/config/pipelines"

    try:
        pipelines = pipelines_in(request_json("GET", endpoint, headers))
    except (requests.exceptions.RequestException, ValueError) as e:
        error = PagingError("Datadog list log pipelines", "single request", 0, [], e)
        return failure_result(error, endpoint, current_timestamp())

    try:
        extracted = [extract_pipeline_fields(p) for p in pipelines]
        failures: List[Dict[str, Any]] = []
        processors = read_each(
            "Datadog read each pipeline's processors", pipelines,
            lambda p: extract_processors(p.get("processors"), [_first_present(p, "is_enabled", "isEnabled")], []), failures)
        for record, found in zip(extracted, processors, strict=True):
            record["processors"] = found

        enabled = [p for p in extracted if p.get("isEnabled")]
        # is_enabled is optional in the API: a pipeline that doesn't send it is unknown, not disabled.
        disabled = [p for p in extracted if p.get("isEnabled") is False]
        unknown = [p for p in extracted if p.get("isEnabled") is None]
        read_only = [p for p in extracted if p.get("isReadOnly")]
        disabled_counts = [p["processor_count"] for p in disabled]
        disabled_zero_processors = None if None in disabled_counts else disabled_counts.count(0)

        pipelines_summary = [
            {
                "name": p["name"],
                "isEnabled": p["isEnabled"],
                "processor_count": p["processor_count"],
                "filter": p["filter_query"],
            }
            for p in extracted
        ]

        summary: Dict[str, Any] = {
            "total_pipelines": len(extracted),
            "enabled_pipelines": len(enabled),
            "disabled_pipelines": len(disabled),
            "enabled_state_unknown_pipelines": len(unknown),
            "read_only_pipelines": len(read_only),
            "disabled_pipelines_with_zero_processors": disabled_zero_processors,
            "pipelines_summary": pipelines_summary,
            **summarize_processors(extracted),
        }
        return with_paging_status({
            "status": "success" if extracted else "partial_or_empty",
            "api_endpoint": endpoint,
            "record_count": len(extracted),
            "data": extracted,
            "summary": summary,
            "retrieved_at": current_timestamp(),
        }, keep_summary=tuple(summary), other_failures=failures)  # an odd processor nulls only its own figures

    except Exception as e:
        return error_result(error_text(e), current_timestamp())


def main() -> int:
    return run_fetcher("datadog_log_pipelines.json", get_log_pipelines, logger)


if __name__ == "__main__":
    sys.exit(main())

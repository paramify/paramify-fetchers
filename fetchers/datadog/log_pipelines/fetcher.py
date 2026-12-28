#!/usr/bin/env python3
"""
DataDog Log Pipelines Retrieval

Purpose: Retrieve log processing pipeline configurations to prove defined event types are ingested and processed.

Inherited rules (shared code; see each module):
- datadog_paging: a failed read is a failure, coded 401 auth_failed, 403
  not_authorized, 429 rate_limited (after 3 retries), connection error or
  timeout target_unreachable, anything else no code. A 200 body with no
  pipeline list is a failed read, never "no pipelines"; an empty list still is.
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
from fetcher_run import run_fetcher  # noqa: E402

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


def redaction_of(processor: Dict[str, Any]) -> Optional[str]:
    """How a processor can take a value out of a log, or None when it doesn't."""
    if processor.get("type") == "exclude-attribute":
        return "removes_attribute"
    template = processor.get("template")
    if processor.get("type") == "string-builder-processor" and isinstance(template, str) and "%{" not in template:
        return "writes_fixed_text"
    return None


def extract_processors(items: List[Dict[str, Any]], switches: List[Any], inside: List[str]) -> List[Dict[str, Any]]:
    """Every processor, nested ones too. Named fields only: a grok parser's samples can hold real log lines."""
    found: List[Dict[str, Any]] = []
    for item in items:
        chain = [*switches, item.get("is_enabled")]
        found.append({
            "type": item.get("type"),
            "name": item.get("name"),
            "is_enabled": item.get("is_enabled"),
            "is_active": all_on(chain),
            "nested_in": list(inside),
            "redaction": redaction_of(item),
            "attribute": item.get("attribute_to_exclude") or item.get("target"),
        })
        found += extract_processors(item.get("processors") or [], chain, [*inside, str(item.get("name") or item.get("type"))])
    return found


def extract_pipeline_fields(pipeline: Dict[str, Any]) -> Dict[str, Any]:
    processors = pipeline.get("processors") or []
    enabled = _first_present(pipeline, "is_enabled", "isEnabled")
    # The API sends is_enabled / is_read_only; the evidence keeps its camelCase keys for existing validators.
    return {
        "id": pipeline.get("id"),
        "name": pipeline.get("name"),
        "isEnabled": enabled,
        "isReadOnly": _first_present(pipeline, "is_read_only", "isReadOnly"),
        "filter_query": pipeline.get("filter", {}).get("query"),
        "processor_count": len(processors),
        "processors": extract_processors(processors, [enabled], []),
    }


def summarize_processors(pipelines: List[Dict[str, Any]]) -> Dict[str, Any]:
    pairs = [(p["name"], proc) for p in pipelines for proc in p["processors"]]
    redacting = [(name, proc) for name, proc in pairs if proc["redaction"]]

    def count(redaction: str, active: bool) -> int:
        return sum(1 for _, proc in redacting if proc["redaction"] == redaction and proc["is_active"] is active)

    return {
        "total_processors": len(pairs),
        "processors_by_type": dict(Counter(proc["type"] or "unknown" for _, proc in pairs)),
        "active_attribute_removals": count("removes_attribute", True),
        "inactive_attribute_removals": count("removes_attribute", False),
        "active_fixed_text_writers": count("writes_fixed_text", True),
        "inactive_fixed_text_writers": count("writes_fixed_text", False),
        "redacting_processors": [
            {"pipeline": name, **{k: proc[k] for k in ("name", "nested_in", "redaction", "attribute", "is_active")}}
            for name, proc in redacting
        ],
    }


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

        enabled = [p for p in extracted if p.get("isEnabled")]
        # is_enabled is optional in the API: a pipeline that doesn't send it is unknown, not disabled.
        disabled = [p for p in extracted if p.get("isEnabled") is False]
        unknown = [p for p in extracted if p.get("isEnabled") is None]
        read_only = [p for p in extracted if p.get("isReadOnly")]
        disabled_zero_processors = sum(
            1 for p in disabled if p.get("processor_count", 0) == 0
        )

        pipelines_summary = [
            {
                "name": p["name"],
                "isEnabled": p["isEnabled"],
                "processor_count": p["processor_count"],
                "filter": p["filter_query"],
            }
            for p in extracted
        ]

        return with_paging_status({
            "status": "success" if extracted else "partial_or_empty",
            "api_endpoint": endpoint,
            "record_count": len(extracted),
            "data": extracted,
            "summary": {
                "total_pipelines": len(extracted),
                "enabled_pipelines": len(enabled),
                "disabled_pipelines": len(disabled),
                "enabled_state_unknown_pipelines": len(unknown),
                "read_only_pipelines": len(read_only),
                "disabled_pipelines_with_zero_processors": disabled_zero_processors,
                "pipelines_summary": pipelines_summary,
                **summarize_processors(extracted),
            },
            "retrieved_at": current_timestamp(),
        })

    except Exception as e:
        return error_result(str(e), current_timestamp())


def main() -> int:
    return run_fetcher("datadog_log_pipelines.json", get_log_pipelines, logger)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
DataDog Log Pipelines Retrieval

Purpose: Retrieve log processing pipeline configurations to prove defined event types are ingested and processed.
"""

import logging
import sys
from pathlib import Path
from typing import Any, Dict

import requests

# The shared run step (fetcher_run) lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
# Connection settings shared by the Datadog fetchers live in the category's _shared/.
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_log_pipelines")


def extract_pipeline_fields(pipeline: Dict[str, Any]) -> Dict[str, Any]:
    processors = pipeline.get("processors", [])
    return {
        "id": pipeline.get("id"),
        "name": pipeline.get("name"),
        "isEnabled": pipeline.get("isEnabled"),
        "isReadOnly": pipeline.get("isReadOnly"),
        "filter_query": pipeline.get("filter", {}).get("query"),
        "processor_count": len(processors),
    }


def get_log_pipelines() -> Dict[str, Any]:
    base_url = get_base_url()
    headers = get_dd_headers()
    endpoint = f"{base_url}/api/v1/logs/config/pipelines"

    try:
        response = requests.get(endpoint, headers=headers, timeout=30)
        response.raise_for_status()
        pipelines = response.json()

        if not isinstance(pipelines, list):
            pipelines = pipelines.get("data", pipelines.get("pipelines", []))

        extracted = [extract_pipeline_fields(p) for p in pipelines]

        enabled = [p for p in extracted if p.get("isEnabled")]
        disabled = [p for p in extracted if not p.get("isEnabled")]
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

        return {
            "status": "success" if extracted else "partial_or_empty",
            "api_endpoint": endpoint,
            "record_count": len(extracted),
            "data": extracted,
            "summary": {
                "total_pipelines": len(extracted),
                "enabled_pipelines": len(enabled),
                "disabled_pipelines": len(disabled),
                "read_only_pipelines": len(read_only),
                "disabled_pipelines_with_zero_processors": disabled_zero_processors,
                "pipelines_summary": pipelines_summary,
            },
            "retrieved_at": current_timestamp(),
        }

    except RuntimeError as e:
        return {"status": "error", "message": str(e), "retrieved_at": current_timestamp()}
    except Exception as e:
        return {"status": "error", "message": str(e), "retrieved_at": current_timestamp()}


def main() -> int:
    return run_fetcher("datadog_log_pipelines.json", get_log_pipelines, logger)


if __name__ == "__main__":
    sys.exit(main())

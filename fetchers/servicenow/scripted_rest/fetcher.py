#!/usr/bin/env python3
"""One ServiceNow Scripted REST endpoint per target, written as the JSON response."""

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from scripted_rest import Endpoint, LimitOffset, report_failure, run  # noqa: E402


def endpoint_from_env() -> Endpoint:
    """The target's endpoint, from the env vars the runner sets from target_schema.
    Raises ValueError with the reason when the target is not usable."""
    name = os.environ.get("SERVICENOW_TARGET_NAME", "").strip()
    if not name:
        raise ValueError("SERVICENOW_TARGET_NAME is not set")
    page_size = os.environ.get("SERVICENOW_PAGE_SIZE", "").strip()
    records_path = os.environ.get("SERVICENOW_RECORDS_PATH", "").strip()
    paging = None
    if page_size:
        if not page_size.isdigit():
            raise ValueError(f"page_size must be a whole number, not {page_size!r}")
        paging = LimitOffset(limit=int(page_size))
    return Endpoint(
        label=name,
        output=f"servicenow_scripted_rest_{re.sub(r'[^A-Za-z0-9_-]', '_', name)}.json",
        url_env="SERVICENOW_API_URL",
        since_env="SERVICENOW_LAST_RUN",
        since_param="sysparm_last_run",
        paging=paging,
        records_path=tuple(records_path.split(".")) if records_path else (),
    )


def main() -> int:
    try:
        endpoint = endpoint_from_env()
    except ValueError as e:
        report_failure(str(e), "bad_config")
        return 1
    return run(endpoint)


if __name__ == "__main__":
    raise SystemExit(main())

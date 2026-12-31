#!/usr/bin/env python3
"""ServiceNow advisory review tasks: every task on the list endpoint, optionally with each task's journal."""

from __future__ import annotations

import json
import logging
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from fetcher_status import report_failure  # noqa: E402
from scripted_rest import Abort, Endpoint, get_json, settings  # noqa: E402

logger = logging.getLogger("servicenow")

ENDPOINT = Endpoint(
    label="advisory tasks",
    output="servicenow_advisory_tasks.json",
    url_env="SERVICENOW_ADVISORY_TASKS_API_URL",
    since_env="SERVICENOW_ADVISORY_TASKS_UPDATED_SINCE",
    since_param="updated_since",
)
STATE_ENV = "SERVICENOW_ADVISORY_TASKS_STATE"
ACTIVE_ENV = "SERVICENOW_ADVISORY_TASKS_ACTIVE"
SOURCE_ENV = "SERVICENOW_ADVISORY_TASKS_SOURCE"
JOURNAL_ENV = "SERVICENOW_ADVISORY_TASKS_INCLUDE_JOURNAL"

PAGE_SIZE = 500
MAX_PAGES = 1_000
MAX_WALKS = 3


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    try:
        include_journal = _flag(JOURNAL_ENV) or False
        url, auth, filters = settings(ENDPOINT)
        filters.update(_filters())
        session = requests.Session()
        session.auth = auth
        session.headers.update({"Accept": "application/json"})
        tasks, listing = _list(session, url, filters)
        failures = _add_journals(session, url, tasks) if include_journal else []
    except Abort as e:
        report_failure(e.reason, e.code)
        return 1

    evidence = {
        "metadata": {
            "filters": filters,
            "include_journal": include_journal,
            **listing,
            "partial_failure": bool(failures),
            "api_failures": failures,
        },
        "summary": _summary(tasks),
        "tasks": tasks,
    }

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_path = output_dir / ENDPOINT.output
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(evidence, indent=2))
    except OSError as e:
        report_failure(f"could not write evidence file: {e}", "internal_error")
        return 1
    logger.info("Evidence saved to %s", output_path)

    if failures:
        reason = f"{len(failures)} of {len(tasks)} task journal(s) not retrieved - " + "; ".join(
            f"{f['operation']}: {f['message']}" for f in failures[:3]
        )
        report_failure(reason, "partial_failure")
        return 1
    return 0


def _flag(env: str) -> Optional[bool]:
    raw = os.environ.get(env, "").strip().lower()
    if not raw:
        return None
    if raw in ("true", "1", "yes"):
        return True
    if raw in ("false", "0", "no"):
        return False
    raise Abort(f"{env} must be true or false, not {raw!r}", "bad_config")


def _filters() -> dict[str, str]:
    filters = {}
    state = os.environ.get(STATE_ENV, "").strip()
    if state:
        filters["state"] = state
    # The endpoint ignores an invalid `active` and returns every task, so _flag refuses one here.
    active = _flag(ACTIVE_ENV)
    if active is not None:
        filters["active"] = "true" if active else "false"
    source = os.environ.get(SOURCE_ENV, "").strip()
    if source:
        filters["source"] = source
    return filters


def _list(session: requests.Session, url: str, filters: dict[str, Any]) -> tuple[list[dict], dict]:
    """Every task once. The list is in updated_at order, so a task edited during the
    walk moves to the end and shifts another past the offset: walk again when the
    tasks collected do not match the endpoint's total."""
    collected = total = 0
    for _ in range(MAX_WALKS):
        tasks, total, steady, listing = _walk(session, url, filters)
        collected = len(tasks)
        if steady and collected == total:
            return tasks, listing
    raise Abort(
        f"ServiceNow {ENDPOINT.label} endpoint gave {collected} different tasks but reported a total of "
        f"{total}, or the total changed between pages, in each of {MAX_WALKS} attempts; tasks may be missing, "
        "so no evidence was written",
        "partial_failure",
    )


def _walk(session: requests.Session, url: str, filters: dict[str, Any]) -> tuple[list[dict], int, bool, dict]:
    tasks: dict[str, dict] = {}
    totals: set[int] = set()
    watermarks: list[str] = []
    offset = 0
    for page in range(1, MAX_PAGES + 1):
        body = get_json(session, url, {**filters, "limit": PAGE_SIZE, "offset": offset}, ENDPOINT.label)
        meta, page_tasks = _page(body, offset)
        for task in page_tasks:
            tasks[task["sys_id"]] = task
        totals.add(meta["total"])
        if meta.get("high_watermark"):
            watermarks.append(meta["high_watermark"])
        next_offset = meta["next_offset"]
        if next_offset is None:
            return list(tasks.values()), meta["total"], len(totals) == 1, {
                "source_instance": meta.get("source_instance"),
                "generated_at": meta.get("generated_at"),
                # Each page reports only its own watermark.
                "high_watermark": max(watermarks, default=None),
                "list_pages": page,
            }
        if not isinstance(next_offset, int) or next_offset <= offset:
            raise Abort(
                f"ServiceNow {ENDPOINT.label} endpoint returned next_offset {next_offset!r} for offset {offset}, "
                "which does not move forward",
                "bad_config",
            )
        offset = next_offset
    raise Abort(f"ServiceNow {ENDPOINT.label} endpoint still had more after {MAX_PAGES} pages", "internal_error")


def _page(body: Any, offset: int) -> tuple[dict, list[dict]]:
    result = body.get("result") if isinstance(body, dict) else None
    result = result if isinstance(result, dict) else {}
    meta, tasks = result.get("meta"), result.get("tasks")
    if (
        not isinstance(meta, dict)
        or not isinstance(meta.get("total"), int)
        or "next_offset" not in meta
        or not isinstance(tasks, list)
        or not all(isinstance(t, dict) and t.get("sys_id") for t in tasks)
    ):
        raise Abort(
            f"ServiceNow {ENDPOINT.label} endpoint returned an unexpected answer at offset {offset}: it needs "
            "result.meta with total and next_offset, and result.tasks with a sys_id on each task; check the URL",
            "bad_config",
        )
    return meta, tasks


def _add_journals(session: requests.Session, url: str, tasks: list[dict]) -> list[dict]:
    """Set `journal` on each task, null when it could not be read. Returns the failures."""
    failures = []
    for task in tasks:
        task["journal"] = None
        try:
            body = get_json(
                session, f"{url}/{quote(task['sys_id'], safe='')}", {"include": "journal"}, "advisory task journal"
            )
            result = body.get("result") if isinstance(body, dict) else None
            journal = result.get("journal") if isinstance(result, dict) else None
            if not isinstance(journal, list):
                raise Abort("the answer has no result.journal list", "bad_config")
            task["journal"] = journal
        except Abort as e:
            # A bad credential fails every request; stop instead of recording each one.
            if e.code == "auth_failed":
                raise
            failures.append({
                "operation": f"GET journal of {task.get('number') or task['sys_id']}",
                "type": e.code or "error",
                "message": e.reason,
            })
    return failures


def _label(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("label") or value.get("value")
    return str(value) if value else "(none)"


def _summary(tasks: list[dict]) -> dict:
    return {
        "total_tasks": len(tasks),
        "tasks_by_vendor": dict(Counter(_label(t.get("vendor")) for t in tasks)),
        "tasks_by_priority": dict(Counter(_label(t.get("priority")) for t in tasks)),
        "tasks_by_state": dict(Counter(_label(t.get("state")) for t in tasks)),
        "tasks_closed": sum(1 for t in tasks if t.get("closed_at")),
        "tasks_reviewed": sum(1 for t in tasks if t.get("reviewed_on")),
        "tasks_with_disposition": sum(1 for t in tasks if t.get("disposition")),
        "tasks_with_change_request": sum(1 for t in tasks if t.get("change_request")),
        "tasks_with_poam": sum(1 for t in tasks if t.get("paramify_poam_id")),
    }


if __name__ == "__main__":
    raise SystemExit(main())

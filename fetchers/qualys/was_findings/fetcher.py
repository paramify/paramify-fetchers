#!/usr/bin/env python3
"""Collect every in-scope Qualys WAS finding as one JSON in the Search Findings API's own shape."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from qualys_report_client import env_bool  # noqa: E402
from qualys_was import publish, refuse_empty, run  # noqa: E402

OUTPUT = "qualys_was_findings.json"


def write_report(dest: Path, findings: list[dict], allow_empty: bool, read: int = 0) -> None:
    refuse_empty(findings, allow_empty, read)
    body = {"ServiceResponse": {"responseCode": "SUCCESS", "count": len(findings),
                                "hasMoreRecords": "false", "data": findings}}
    publish(dest, json.dumps(body, indent=1, sort_keys=True, ensure_ascii=False) + "\n")


def main() -> int:
    return run(OUTPUT, lambda dest, findings, read, *_: write_report(
        dest, findings, env_bool("QUALYS_ALLOW_EMPTY"), read=read))


if __name__ == "__main__":
    raise SystemExit(main())

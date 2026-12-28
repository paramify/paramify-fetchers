#!/usr/bin/env python3
"""Every row that one search returns, as evidence. The query is the target's `search`."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
from search_job import CAPABILITIES, CONFIG, collect_rows  # noqa: E402
from splunk_client import run  # noqa: E402

NAME = "splunk_search"


def collect(client, config):
    found = collect_rows(client, config)
    if found is None:
        return None
    rows = found["rows"]
    return {
        "metadata": {"search": found["search"]},
        "summary": {"rows": len(rows), "columns": sorted({name for r in rows for name in r})},
        "results": rows,
    }


if __name__ == "__main__":
    sys.exit(run(NAME, collect, CAPABILITIES, CONFIG))

#!/usr/bin/env python3
"""ServiceNow CMDB group summary: CI count by class for one CMDB group."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from scripted_rest import Endpoint, run  # noqa: E402

ENDPOINT = Endpoint(
    label="cmdb_summary",
    output="servicenow_cmdb_summary.json",
    url_env="SERVICENOW_CMDB_SUMMARY_API_URL",
)

if __name__ == "__main__":
    raise SystemExit(run(ENDPOINT))

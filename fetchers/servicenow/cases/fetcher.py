#!/usr/bin/env python3
"""ServiceNow customer service cases, written as the JSON response."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from scripted_rest import Endpoint, run  # noqa: E402

# Default watermark: only cases modified after this datetime are returned.
# Override at runtime by setting SERVICENOW_CASES_LAST_RUN in the environment.
# Format: YYYY-MM-DD HH:MM:SS (requests URL-encodes the space automatically).
LAST_RUN = "2026-12-15 14:30:00"

# Maximum number of cases returned per request.
LIMIT = 100

ENDPOINT = Endpoint(
    label="cases",
    output="servicenow_cases.json",
    url_env="SERVICENOW_CASES_API_URL",
    since_env="SERVICENOW_CASES_LAST_RUN",
    since_param="sysparm_last_run",
    fixed_params=(("limit", LIMIT),),
)

if __name__ == "__main__":
    os.environ.setdefault("SERVICENOW_CASES_LAST_RUN", LAST_RUN)
    raise SystemExit(run(ENDPOINT))

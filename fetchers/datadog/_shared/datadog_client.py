"""Connection settings shared by the Datadog fetchers: the API base URL and keys.

Import it like the other `_shared` modules:

    sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
    from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402

`get_dd_headers` reads DATADOG_API_KEY and DATADOG_APP_KEY and raises
RuntimeError when either is missing; `get_base_url` reads DATADOG_BASE_URL.
"""

import os
from datetime import datetime, timezone
from typing import Dict, Optional


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str, default: Optional[str] = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value == "":
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def get_dd_headers() -> Dict[str, str]:
    return {
        "Content-Type": "application/json",
        "DD-API-KEY": get_env("DATADOG_API_KEY"),
        "DD-APPLICATION-KEY": get_env("DATADOG_APP_KEY"),
    }


def get_base_url() -> str:
    return os.environ.get("DATADOG_BASE_URL", "https://api.ddog-gov.com").rstrip("/")

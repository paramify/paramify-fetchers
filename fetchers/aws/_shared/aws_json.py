"""boto3 answers as the JSON the AWS CLI prints. Shared by aws_common.py and inspector_common.py."""

from __future__ import annotations

import base64
from datetime import date, datetime
from typing import Any


def plain(value: Any) -> Any:
    """`value` with ISO 8601 timestamps and base64 bytes, ready for json.dumps."""
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(value).decode("ascii")
    return value

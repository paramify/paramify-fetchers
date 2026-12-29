#!/usr/bin/env python3
"""The newest asset list under one S3 prefix per target, as inventory records.

A tool that cannot be reached from the runner often exports its asset list to
a bucket. Each target names the prefix, the column that holds each asset's own
ID, and the asset type. Each record keeps the file's own fields and gains
unique_asset_identifier and asset_type, so a Paramify inventory pipeline can
map it.

All or nothing: the pipeline reads the file as the whole estate, so a missing
record reads as an asset that is gone. A record with no ID, a duplicate ID, or
any read failure withholds every record and fails the run.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from fetcher_status import report_failure  # noqa: E402
from s3_files import (  # noqa: E402
    FORMATS,
    Abort,
    S3File,
    env,
    file_part,
    format_of,
    make_client,
    parse_records,
    read_newest,
    target_from_env,
)

NAME = "aws_s3_inventory"
logger = logging.getLogger(NAME)
DEFAULT_MAX_MB = 100


def scalar(value: Any) -> Optional[str]:
    """A field's value as text for an ID or a type, or None when it is empty or not a plain value."""
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text or None


def dig(content: Any, path: str) -> Any:
    for key in [p for p in path.split(".") if p]:
        if not isinstance(content, dict):
            return None
        content = content.get(key)
    return content


def records_from(file: S3File) -> list:
    """The file's records: a list of objects, from the file or from records_path inside it."""
    fmt = env("S3_EXPORT_FORMAT").lower()
    if fmt and fmt not in FORMATS:
        raise Abort(
            f"format must be one of {', '.join(FORMATS)}, not {fmt!r}", "bad_config"
        )
    fmt = format_of(file.key, fmt)
    if not fmt:
        raise Abort(
            f"{file.key} has no .json, .jsonl or .csv extension; set format",
            "bad_config",
        )
    content, _ = parse_records(file, fmt)
    path = env("S3_EXPORT_RECORDS_PATH")
    if path:
        content = dig(content, path)
    if not isinstance(content, list) or any(not isinstance(r, dict) for r in content):
        where = f" at records_path {path}" if path else ""
        raise Abort(
            f"{file.key} holds no list of records{where}; set records_path to the list",
            "bad_config",
        )
    return content


def build(records: list) -> list:
    id_field = env("S3_EXPORT_ID_FIELD")
    type_field = env("S3_EXPORT_ASSET_TYPE_FIELD")
    fixed_type = env("S3_EXPORT_ASSET_TYPE")
    if not id_field:
        raise Abort("S3_EXPORT_ID_FIELD is not set", "bad_config")
    if not (type_field or fixed_type):
        raise Abort("set asset_type, asset_type_field, or both", "bad_config")
    seen: dict = {}
    out = []
    for i, record in enumerate(records, start=1):
        asset_id = scalar(record.get(id_field))
        if asset_id is None:
            raise Abort(
                f"record {i} has no {id_field}; every asset needs its ID",
                "partial_failure",
            )
        if asset_id in seen:
            raise Abort(
                f"records {seen[asset_id]} and {i} have the same {id_field}, {asset_id!r}",
                "partial_failure",
            )
        seen[asset_id] = i
        asset_type = (
            scalar(record.get(type_field)) if type_field else None
        ) or fixed_type
        if not asset_type:
            raise Abort(
                f"record {i} has no {type_field} and no asset_type is set to fall back to",
                "partial_failure",
            )
        out.append(
            {**record, "unique_asset_identifier": asset_id, "asset_type": asset_type}
        )
    return out


def collect(s3: Any = None) -> tuple[dict, Optional[Abort]]:
    """The payload, and the failure when the records were withheld."""
    now = datetime.now(timezone.utc)
    payload: dict = {
        "collected_at": now.isoformat(),
        "record_count": 0,
        "records_included": False,
        "data": [],
    }
    try:
        target = target_from_env(DEFAULT_MAX_MB)
        file = read_newest(s3 or make_client(), target)
        payload["source"] = {**file.source(target), "age_hours": file.age_hours(now)}
        records = records_from(file)
        payload["record_count"] = len(records)
        data = build(records)
        if not data and env("S3_EXPORT_ALLOW_EMPTY").lower() != "true":
            raise Abort(
                f"{file.key} has no records; set allow_empty to true if that can be right",
                "bad_config",
            )
    except Abort as e:
        payload["error"] = str(e)
        return payload, e
    payload["records_included"] = True
    payload["data"] = data
    return payload, None


def main(s3: Any = None) -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    payload, failure = collect(s3)
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_path = output_dir / f"{NAME}_{file_part(env('S3_EXPORT_NAME'))}.json"
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2, default=str))
    except OSError as e:
        report_failure(f"could not write the inventory: {e}", "internal_error")
        return 1
    if failure is not None:
        report_failure(
            f"inventory incomplete, records withheld: {failure}", failure.code
        )
        return 1
    logger.info("Inventory saved to %s (%d records)", output_path, len(payload["data"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

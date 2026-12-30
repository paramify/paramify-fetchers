"""Send the newest scan report under an S3 prefix to Paramify, byte for byte.

The run step of the aws_s3_* issue-report fetchers. The file goes to the
runner's issue-reports/ directory unchanged, because Paramify's intake parses
the scanner's own format. Each fetcher passes a `check` that reads the file
without changing it and returns how many findings or hosts it holds. An empty
report closes every open issue of the assessment, so it fails unless the target
sets allow_empty.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv
from fetcher_status import report_failure
from s3_files import (
    Abort,
    S3File,
    env,
    file_part,
    make_client,
    read_newest,
    target_from_env,
)

DEFAULT_MAX_MB = 256
# A report older than a week is an old scan sent again with today's date, so it fails unless the target sets more.
DEFAULT_MAX_AGE_HOURS = 168


def run_report(
    name: str, extension: str, check: Callable[[S3File], int], s3: Any = None
) -> int:
    logger = logging.getLogger(name)
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    try:
        target = target_from_env(DEFAULT_MAX_MB, DEFAULT_MAX_AGE_HOURS)
        file = read_newest(s3 or make_client(), target)
        count = check(file)
        if count == 0 and env("S3_EXPORT_ALLOW_EMPTY").lower() != "true":
            raise Abort(
                f"{file.key} holds nothing to report; an empty report closes every open issue, "
                "so set allow_empty to true only if that can be right",
                "bad_config",
            )
    except Abort as e:
        report_failure(str(e), e.code)
        return 1

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_path = output_dir / f"{name}_{file_part(target.name)}.{extension}"
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(file.raw)
    except OSError as e:
        report_failure(f"could not write the report: {e}", "internal_error")
        return 1
    logger.info(
        "Report saved to %s (s3://%s/%s, %d bytes, sha256 %s, %d)",
        output_path,
        target.bucket,
        file.key,
        len(file.raw),
        file.sha256,
        count,
    )
    return 0

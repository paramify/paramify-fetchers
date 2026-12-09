#!/usr/bin/env python3
"""AWS AOAG Health: download SQL Server Always On Availability Group state CSVs from S3.

Reads one or more S3 URIs (comma-separated in AOAG_S3_PATHS), downloads each CSV
using the ambient AWS identity, parses it, and writes a combined JSON evidence file.

Output: $EVIDENCE_DIR/aws_aoag_health.json
Required env: AOAG_S3_PATHS (comma-separated s3:// URIs)
Optional env: AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import csv
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

NAME = "aws_aoag_health"
logger = logging.getLogger(NAME)

ERROR_CODES = (
    (r"ExpiredToken|InvalidClientTokenId|UnrecognizedClientException|Unable to locate credentials"
     r"|The security token included in the request is (expired|invalid)|NoCredentialProviders",
     "auth_failed"),
    (r"AccessDenied|not authorized|403 Forbidden",
     "not_authorized"),
    (r"Throttling|ThrottlingException|SlowDown|Rate exceeded",
     "rate_limited"),
    (r"Could not connect|EndpointConnectionError|ConnectTimeoutError|ReadTimeoutError|50[34]",
     "target_unreachable"),
    (r"NoSuchKey|NoSuchBucket|InvalidBucketName|InvalidURI|Invalid S3 URI|ProfileNotFound|NoRegionError",
     "bad_config"),
)


def classify(stderr: str) -> str:
    for pattern, code in ERROR_CODES:
        if re.search(pattern, stderr, re.I):
            return code
    return "partial_failure"


def download(s3_uri: str, dest: Path) -> None:
    env = {**os.environ}
    result = subprocess.run(
        ["aws", "s3", "cp", s3_uri, str(dest)],
        capture_output=True, text=True, env=env,
    )
    if result.returncode != 0:
        raise RuntimeError(f"{s3_uri}: {result.stderr.strip()}", result.stderr)
    logger.info("Downloaded %s", s3_uri)


def parse_csv(path: Path) -> tuple[list[dict], list[str]]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)
        return rows, list(reader.fieldnames or [])


def collect(output_dir: Path) -> None:
    raw_paths = os.environ.get("AOAG_S3_PATHS", "").strip()
    if not raw_paths:
        report_failure("AOAG_S3_PATHS is not set — provide a comma-separated list of S3 URIs", "bad_config")
        raise SystemExit(1)

    s3_uris = [p.strip() for p in raw_paths.split(",") if p.strip()]
    if not all(u.startswith("s3://") for u in s3_uris):
        report_failure("Every path in AOAG_S3_PATHS must be an s3:// URI", "bad_config")
        raise SystemExit(1)

    failures: list[str] = []
    files: list[dict] = []
    total_rows = 0

    with tempfile.TemporaryDirectory(prefix=f"{NAME}_") as tmp:
        for i, uri in enumerate(s3_uris):
            dest = Path(tmp) / f"file_{i}.csv"
            try:
                download(uri, dest)
                rows, columns = parse_csv(dest)
                files.append({"path": uri, "row_count": len(rows), "columns": columns, "rows": rows})
                total_rows += len(rows)
            except RuntimeError as exc:
                args = exc.args
                stderr = args[1] if len(args) > 1 else str(args[0])
                code = classify(stderr)
                msg = f"aws s3 cp {uri} failed ({code}): {stderr[:200]}"
                logger.error(msg)
                failures.append(msg)
                report_failure(msg, code)

    output = {
        "summary": {"total_files": len(files), "total_rows": total_rows},
        "files": files,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    out_path = output_dir / f"{NAME}.json"
    out_path.write_text(json.dumps(output, indent=2))
    logger.info("Evidence saved to %s (%d file(s), %d row(s))", out_path, len(files), total_rows)

    if failures:
        raise SystemExit(1)


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    try:
        collect(Path(os.environ.get("EVIDENCE_DIR", "./evidence")))
    except SystemExit as e:
        return int(e.code or 0)
    except OSError as e:
        report_failure(f"could not write evidence file: {e}", "internal_error")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

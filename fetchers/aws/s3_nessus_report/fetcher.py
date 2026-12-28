#!/usr/bin/env python3
"""The newest .nessus file under one S3 prefix per target, sent unchanged to a vulnerability assessment.

THE ONE RULE: the file is written byte for byte as it is in S3, with the
.nessus extension, because Paramify picks its Nessus parser from the extension.
The fetcher only checks that the file is a whole NessusClientData_v2 document
with at least one host; it never parses or rewrites it.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from s3_files import Abort, S3File  # noqa: E402
from s3_report import run_report  # noqa: E402

NAME = "aws_s3_nessus_report"
REPORT_HOST = re.compile(rb"<ReportHost[\s>]")


def hosts(file: S3File) -> int:
    """How many hosts the file reports. Raises Abort when it is not a whole .nessus document."""
    head, tail = file.raw[:4096], file.raw[-4096:]
    if b"<NessusClientData_v2" not in head:
        raise Abort(
            f"{file.key} is not a .nessus file (no NessusClientData_v2 element at the start)",
            "bad_config",
        )
    if b"</NessusClientData_v2>" not in tail:
        raise Abort(
            f"{file.key} ends before </NessusClientData_v2>; the file is cut off",
            "bad_config",
        )
    return len(REPORT_HOST.findall(file.raw))


def main(s3=None) -> int:
    return run_report(NAME, "nessus", hosts, s3)


if __name__ == "__main__":
    raise SystemExit(main())

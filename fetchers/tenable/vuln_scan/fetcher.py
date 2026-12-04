#!/usr/bin/env python3
"""
Tenable Vulnerability Scan: export one Tenable VM scan run as a .nessus file.

The run selection, export and download are in ../_shared/tenable_export.py,
shared with tenable_vuln_scan_csv.

THE ONE RULE: write the tool's bytes to disk exactly as received. Paramify's
assessment intake parses the .nessus XML natively; any re-serialization here
is a broken import there.
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from tenable_export import (  # noqa: E402
    export_nessus,
    install_sigterm_handler,
    load_settings,
    run_main,
    target_suffix,
)

NAME = "tenable_vuln_scan"
logger = logging.getLogger(NAME)


def collect(output_dir: Path) -> Path:
    settings = load_settings(NAME)
    dest = output_dir / f"{NAME}{target_suffix()}.nessus"
    run = export_nessus(settings, dest)
    logger.info("Report saved to %s from scan %s run %s", dest, settings.scan_id, run["id"])
    return dest


def main() -> int:
    return run_main(collect)


if __name__ == "__main__":
    install_sigterm_handler()
    raise SystemExit(main())

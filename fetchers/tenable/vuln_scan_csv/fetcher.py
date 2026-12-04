#!/usr/bin/env python3
"""
Tenable Vulnerability Scan (CSV): export one Tenable VM scan run and flatten it
to one CSV row per finding.

The run selection, export and download are the same as tenable_vuln_scan
(../_shared/tenable_export.py). The .nessus file goes to a temporary directory,
never to issue-reports/: the runner sends every file there as a report. Only
the CSV is written to EVIDENCE_DIR.

This CSV is built by the fetcher. It is not a Tenable export format, so the
assessment needs a CSV intake preset that matches the columns in the README.
"""
from __future__ import annotations

import csv
import logging
import sys
import tempfile
from pathlib import Path
from typing import Dict, Iterator
from xml.etree.ElementTree import Element, ParseError

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import iterparse

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from tenable_export import (  # noqa: E402
    TenableError,
    export_nessus,
    install_sigterm_handler,
    load_settings,
    run_main,
    target_suffix,
)

NAME = "tenable_vuln_scan_csv"
logger = logging.getLogger(NAME)

CSV_COLUMNS = [
    "finding_id", "title",
    "host", "ip", "fqdn", "os",
    "port", "protocol", "svc_name",
    "plugin_id", "plugin_name",
    "severity", "risk_factor",
    "cvss2_score", "cvss3_score",
    "cve", "synopsis", "description", "solution", "plugin_output",
    "compliance_check_id", "compliance_check_name", "compliance_result",
    "compliance_actual_value", "compliance_policy_value",
]

# Compliance (audit) results are ReportItems too. All the checks of one audit
# share one plugin ID and port 0, so the check ID is what tells them apart.
CM = "{http://www.nessus.org/cm}"

SEVERITY_LABELS = {"0": "Info", "1": "Low", "2": "Medium", "3": "High", "4": "Critical"}


def _host_tag(host: Element, name: str) -> str:
    for tag in host.iterfind("HostProperties/tag"):
        if tag.get("name") == name:
            return (tag.text or "").strip()
    return ""


def _text(item: Element, name: str) -> str:
    return (item.findtext(name) or "").strip()


def finding_rows(nessus_path: Path) -> Iterator[Dict[str, str]]:
    """One row per ReportItem, streamed host by host so a large report is never held whole."""
    for _, host in iterparse(str(nessus_path), events=("end",)):
        if host.tag != "ReportHost":
            continue
        name = host.get("name", "")
        ip, fqdn, os_name = _host_tag(host, "host-ip"), _host_tag(host, "host-fqdn"), _host_tag(host, "operating-system")
        for item in host.iterfind("ReportItem"):
            port, protocol, plugin_id = item.get("port", ""), item.get("protocol", ""), item.get("pluginID", "")
            severity = item.get("severity", "")
            check_id, check_name = _text(item, CM + "compliance-check-id"), _text(item, CM + "compliance-check-name")
            # Host, plugin, port and protocol identify a Nessus finding: the same
            # plugin on two ports of one host is two findings. A compliance check
            # adds its check ID.
            identity = (name, plugin_id, port, protocol) + ((check_id,) if check_id else ())
            yield {
                "finding_id": "|".join(identity),
                "title": check_name or item.get("pluginName", ""),
                "host": name,
                "ip": ip,
                "fqdn": fqdn,
                "os": os_name,
                "port": port,
                "protocol": protocol,
                "svc_name": item.get("svc_name", ""),
                "plugin_id": plugin_id,
                "plugin_name": item.get("pluginName", ""),
                "severity": SEVERITY_LABELS.get(severity, severity),
                "risk_factor": _text(item, "risk_factor"),
                "cvss2_score": _text(item, "cvss_base_score"),
                "cvss3_score": _text(item, "cvss3_base_score"),
                # A plugin can name many CVEs, one <cve> element each.
                "cve": ", ".join(c.text.strip() for c in item.iterfind("cve") if c.text and c.text.strip()),
                "synopsis": _text(item, "synopsis"),
                "description": _text(item, "description"),
                "solution": _text(item, "solution") or _text(item, CM + "compliance-solution"),
                "plugin_output": _text(item, "plugin_output"),
                "compliance_check_id": check_id,
                "compliance_check_name": check_name,
                "compliance_result": _text(item, CM + "compliance-result"),
                "compliance_actual_value": _text(item, CM + "compliance-actual-value"),
                "compliance_policy_value": _text(item, CM + "compliance-policy-value"),
            }
        host.clear()


def nessus_to_csv(nessus_path: Path, dest: Path) -> int:
    """Write the CSV to <dest>.part and rename it when complete. Returns the row count.

    Leaves nothing at dest when the .nessus file cannot be parsed.
    """
    tmp = dest.with_name(dest.name + ".part")
    rows = 0
    try:
        with tmp.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            for row in finding_rows(nessus_path):
                writer.writerow(row)
                rows += 1
        tmp.replace(dest)
    except (ParseError, DefusedXmlException) as e:
        tmp.unlink(missing_ok=True)
        raise TenableError(f"the .nessus export could not be read as XML ({type(e).__name__}: {e})") from None
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return rows


def collect(output_dir: Path) -> Path:
    settings = load_settings(NAME)
    dest = output_dir / f"{NAME}{target_suffix()}.csv"
    with tempfile.TemporaryDirectory(prefix=f"{NAME}_") as tmp:
        nessus = Path(tmp) / "export.nessus"
        run = export_nessus(settings, nessus)
        output_dir.mkdir(parents=True, exist_ok=True)
        rows = nessus_to_csv(nessus, dest)
    if rows == 0 and not settings.allow_empty:
        # A header-only CSV processed with a cycle close resolves every open issue.
        dest.unlink(missing_ok=True)
        raise TenableError(
            f"run {run['id']} of scan {settings.scan_id} has hosts but no findings. "
            "Check the scan's plugins, or set allow_empty=true if no findings is expected")
    logger.info("Report saved to %s (%d rows) from scan %s run %s", dest, rows, settings.scan_id, run["id"])
    return dest


def main() -> int:
    return run_main(collect)


if __name__ == "__main__":
    install_sigterm_handler()
    raise SystemExit(main())

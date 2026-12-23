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
The 25 named columns come first; every other field of the file follows them.
"""
from __future__ import annotations

import csv
import logging
import re
import sys
import tempfile
from pathlib import Path
from typing import BinaryIO, Dict, Iterable, Iterator, List, Sequence, Set, Tuple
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

# Sources already in CSV_COLUMNS get no second column.
MAPPED_ATTRS = {"pluginID", "pluginName", "port", "protocol", "severity", "svc_name"}
MAPPED_CHILDREN = {
    "risk_factor", "cvss_base_score", "cvss3_base_score", "cve", "synopsis", "description", "solution",
    "plugin_output", CM + "compliance-check-id", CM + "compliance-check-name", CM + "compliance-result",
    CM + "compliance-actual-value", CM + "compliance-policy-value",
}
MAPPED_HOST_TAGS = {"host-ip", "host-fqdn", "operating-system"}
HOST_PREFIX = "host_"

# The uploader refuses a larger report: _MAX_REPORT_BYTES in uploaders/paramify_issues/uploader.py.
MAX_REPORT_BYTES = 512 * 1024 * 1024

# A source is (kind, name): ("attr", ReportItem attribute), ("child", ReportItem
# child element tag) or ("host", HostProperties tag name).
Source = Tuple[str, str]


def _host_tag(host: Element, name: str) -> str:
    for tag in host.iterfind("HostProperties/tag"):
        if tag.get("name") == name:
            return (tag.text or "").strip()
    return ""


def _text(item: Element, name: str) -> str:
    return (item.findtext(name) or "").strip()


def _join(values: Iterable[str]) -> str:
    """A repeated element or tag gives one cell, its values joined the way cve is."""
    return ", ".join(v for v in values if v)


def _snake(name: str) -> str:
    """pluginFamily -> plugin_family, cm:compliance-info -> compliance_info, HOST_START -> host_start."""
    name = name.rsplit("}", 1)[-1]
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return re.sub(r"[^0-9A-Za-z]+", "_", name).strip("_").lower() or "field"


def _host_props(host: Element) -> Dict[str, List[str]]:
    props: Dict[str, List[str]] = {}
    for tag in host.iterfind("HostProperties/tag"):
        props.setdefault(tag.get("name", ""), []).append((tag.text or "").strip())
    return props


class _CountingFile:
    """Writes the csv module's text as UTF-8 and counts the bytes, so the size check needs no flush."""

    def __init__(self, fh: BinaryIO):
        self.fh, self.size = fh, 0

    def write(self, text: str) -> int:
        data = text.encode("utf-8")
        self.size += len(data)
        return self.fh.write(data)


def _hosts(nessus_path: Path) -> Iterator[Element]:
    for _, host in iterparse(str(nessus_path), events=("end",)):
        if host.tag == "ReportHost":
            yield host
            host.clear()


def extra_sources(nessus_path: Path) -> Set[Source]:
    """First pass: the name of every field not in CSV_COLUMNS. Holds names only, never rows."""
    found: Set[Source] = set()
    for host in _hosts(nessus_path):
        found.update(("host", n) for n in _host_props(host) if n not in MAPPED_HOST_TAGS)
        for item in host.iterfind("ReportItem"):
            found.update(("attr", a) for a in item.keys() if a not in MAPPED_ATTRS)
            found.update(("child", c.tag) for c in item if c.tag not in MAPPED_CHILDREN)
    return found


def extra_columns(sources: Set[Source]) -> List[Tuple[str, Source]]:
    """ReportItem fields, then host properties, each sorted by column name; a name already taken gets _2, _3."""
    items = sorted((_snake(name), kind != "attr", name, kind) for kind, name in sources if kind != "host")
    hosts = sorted((HOST_PREFIX + _snake(name), False, name, kind) for kind, name in sources if kind == "host")
    taken, columns = set(CSV_COLUMNS), []
    for col, _, name, kind in items + hosts:
        unique, n = col, 1
        while unique in taken:
            n += 1
            unique = f"{col}_{n}"
        taken.add(unique)
        columns.append((unique, (kind, name)))
    return columns


def finding_rows(nessus_path: Path, extras: Sequence[Tuple[str, Source]] = ()) -> Iterator[Dict[str, str]]:
    """One row per ReportItem, streamed host by host; a row holds only the extras its item and host have."""
    attr_cols = {src: col for col, (kind, src) in extras if kind == "attr"}
    child_cols = {src: col for col, (kind, src) in extras if kind == "child"}
    host_cols = {src: col for col, (kind, src) in extras if kind == "host"}
    for host in _hosts(nessus_path):
        name = host.get("name", "")
        ip, fqdn, os_name = _host_tag(host, "host-ip"), _host_tag(host, "host-fqdn"), _host_tag(host, "operating-system")
        host_cells = {host_cols[n]: _join(v) for n, v in _host_props(host).items() if n in host_cols}
        for item in host.iterfind("ReportItem"):
            port, protocol, plugin_id = item.get("port", ""), item.get("protocol", ""), item.get("pluginID", "")
            severity = item.get("severity", "")
            check_id, check_name = _text(item, CM + "compliance-check-id"), _text(item, CM + "compliance-check-name")
            # Host, plugin, port and protocol identify a Nessus finding: the same
            # plugin on two ports of one host is two findings. A compliance check
            # adds its check ID.
            identity = (name, plugin_id, port, protocol) + ((check_id,) if check_id else ())
            row = {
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
            row.update(host_cells)
            for attr, value in item.items():
                if attr in attr_cols:
                    row[attr_cols[attr]] = value
            own: Dict[str, List[str]] = {}
            for child in item:
                if child.tag in child_cols:
                    own.setdefault(child_cols[child.tag], []).append("".join(child.itertext()).strip())
            row.update((col, _join(values)) for col, values in own.items())
            yield row


def nessus_to_csv(nessus_path: Path, dest: Path) -> int:
    """Write the CSV to <dest>.part and rename it when complete. Returns the row count.

    Leaves nothing at dest when the .nessus file cannot be parsed or the CSV passes MAX_REPORT_BYTES.
    """
    tmp = dest.with_name(dest.name + ".part")
    rows = 0
    try:
        # The header comes before the first row, but which fields the file has is
        # known only at its end, so a first pass collects their names.
        extras = extra_columns(extra_sources(nessus_path))
        with tmp.open("wb") as fh:
            out = _CountingFile(fh)
            writer = csv.DictWriter(out, fieldnames=CSV_COLUMNS + [col for col, _ in extras], restval="")
            writer.writeheader()
            for row in finding_rows(nessus_path, extras):
                writer.writerow(row)
                rows += 1
                if out.size > MAX_REPORT_BYTES:
                    raise TenableError(
                        f"the CSV passed the uploader's {MAX_REPORT_BYTES // 1048576} MB limit at finding {rows}, "
                        "so no report was written. Split the scan in Tenable into smaller scans, "
                        "one target each", "bad_config")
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

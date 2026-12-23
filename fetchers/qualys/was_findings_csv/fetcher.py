#!/usr/bin/env python3
"""Write the in-scope Qualys WAS findings as a CSV with the layout of the WAS Detections list download."""

from __future__ import annotations

import logging
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from qualys_client import QualysError  # noqa: E402
from qualys_report_client import env_bool  # noqa: E402
from qualys_was import GET_ONE, Query, WasClient, publish, refuse_empty, run  # noqa: E402

OUTPUT = "qualys_was_findings_csv.csv"
TIMEOUT = 3600  # runtime.timeout in fetcher.yaml; a test keeps them equal

COLUMNS = [
    "Status", "QID", "Finding Type", "Name/Title", "Group", "Last Detected", "Age", "Severity", "Web Application",
    "URL", "QDS", "Time to remediate", "Application Type", "CISA Known Exploits", "CISA KEV Due Date",
    "CISA KEV Added Date", "Comment", "Criticality", "Customer ID", "CVE IDs", "CWE IDs", "First Detection Date",
    "Fixed Date", "Group Title", "ID", "Ignored By", "Ignored Comment", "Ignored Date", "Ignored Reactivate Date",
    "Ignored Reason", "Is Found", "Is Ignored", "Last Tested Date", "OWASP Top Ten", "OWASP API Top Ten", "Parameter",
    "Parameter Type", "Reference Number", "Retest Status", "Serial Number", "Code", "Original Severity",
    "Times Detected", "Type Detected", "Updated", "Update Reason", "UUID", "History ID", "Endpoint ID",
    "Is Custom Vulnerability",
]
VALUES = {
    "Status": "status", "QID": "qid", "Finding Type": "findingType", "Name/Title": "name", "Severity": "severity",
    "URL": "url", "QDS": "detectionScore", "ID": "id", "Ignored Comment": "ignoredComment",
    "Ignored Reason": "ignoredReason", "Parameter": "param", "Times Detected": "timesDetected", "UUID": "uniqueId",
}
DATES = {
    "Last Detected": "lastDetectedDate", "First Detection Date": "firstDetectedDate", "Ignored Date": "ignoredDate",
    "Last Tested Date": "lastTestedDate", "Updated": "updatedDate",
}
# API group code to the download's Group and Group Title.
GROUPS = {
    "INFO": ("Information Disclosure", "INFO"),
    "PATH": ("Path Disclosure", "PATH"),
    "XSS": ("Cross-Site Scripting", "XSS"),
    "SQL": ("SQL Injection", "SQL"),
    "IG_DIAG": ("Scan Diagnostics", "DIAG"),
    "IG_WEAK": ("Security Weaknesses", "WEAK"),
}
# Severity 4 and PROTECTED are left out: no download seen so far has them.
CRITICALITY = {"1": "LOW", "2": "LOW", "3": "MEDIUM", "5": "HIGH"}
IS_FOUND = {"NEW": "true", "ACTIVE": "true", "REOPENED": "true", "FIXED": "false"}
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def text(finding: dict, field: str, required: bool = False) -> str:
    value = finding.get(field)
    if isinstance(value, (dict, list)):
        raise QualysError(f"Qualys finding {finding.get('id')} has a {field} that is not a single value")
    result = "" if value is None else str(value)
    if required and not result.strip():
        raise QualysError(f"Qualys finding {finding.get('id')} has no {field}")
    return result


def date_text(finding: dict, field: str) -> str:
    """The download's date form in UTC, e.g. 04 Jun 2025 01:18 PM GMT."""
    raw = text(finding, field)
    if not raw:
        return ""
    try:
        when = datetime.fromisoformat(raw)
        if when.tzinfo is None:
            raise ValueError
    except ValueError:
        raise QualysError(f"Qualys finding {finding.get('id')} has a {field} that is not a date with a time zone") from None
    return stamp(when)


def stamp(when: datetime) -> str:
    when = when.astimezone(timezone.utc)
    return (f"{when.day:02d} {MONTHS[when.month - 1]} {when.year} {when.hour % 12 or 12:02d}:{when.minute:02d} "
            f"{'PM' if when.hour >= 12 else 'AM'} GMT")


def group_key(finding: dict) -> str:
    """Findings with one key share a group: a Qualys QID has one. Imported findings can all have QID 0."""
    qid = text(finding, "qid")
    if qid in {"", "0"} or text(finding, "findingType") != "QUALYS":
        return f"finding {finding['id']}"
    return f"QID {qid}"


def read_groups(client: WasClient, findings: list[dict]) -> dict[str, str]:
    """The group code of each key, "" when Qualys gives none. The search leaves the group out; reading one finding does not."""
    samples: dict[str, dict] = {}
    for finding in findings:
        samples.setdefault(group_key(finding), finding)
    seconds = len(samples) * client.interval
    if seconds >= TIMEOUT:
        raise QualysError(f"Reading the group of {len(samples)} findings takes at least {seconds} seconds with "
                          f"min_request_interval {client.interval}, and a run is stopped after {TIMEOUT}; select fewer "
                          "findings with statuses, finding_types or webapp_tag_ids, or lower min_request_interval",
                          "bad_config")
    logging.info("Reading the group of %d findings, one for each QID", len(samples))
    groups = {}
    for key, sample in samples.items():
        try:
            data = client.get(f"{GET_ONE}{sample['id']}").get("data")
        except QualysError as exc:
            # A finding the search just returned is not a wrong setting, so a "not found" here is a failed read.
            code = "partial_failure" if exc.code == "bad_config" else exc.code
            raise QualysError(f"The group of {key} could not be read, no report written: {exc}", code) from None
        one = data[0].get("Finding") if isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict) else None
        if not isinstance(one, dict) or any(str(one.get(k)) != str(sample.get(k)) for k in ("id", "qid")):
            raise QualysError(f"Qualys did not return finding {sample['id']} when asked for the group of {key}")
        groups[key] = text(one, "group").strip()
    unknown = sorted({code for code in groups.values() if code and code.replace("-", "_") not in GROUPS})
    if unknown:
        logging.warning("Unknown WAS finding groups, written as their codes: %s", ", ".join(unknown))
    qids = [key for key in groups if key.startswith("QID")]
    if len(qids) > 1 and not any(groups[key] for key in qids):
        raise QualysError(f"Qualys gave no group for any of {len(qids)} QIDs, so ignore rules on Group would miss them")
    without = [key for key, code in groups.items() if not code]
    if without:
        logging.warning("Qualys gives no group for %d of %d QIDs, so Group stays empty: %s", len(without), len(groups),
                        ", ".join(without[:10]))
    return groups


def listed(finding: dict, field: str) -> list:
    value = finding.get(field) or {}
    items = value.get("list") or [] if isinstance(value, dict) else None
    if not isinstance(items, list):
        raise QualysError(f"Qualys finding {finding.get('id')} has a {field} that is not a list")
    return items


def cwe_ids(finding: dict) -> str:
    codes = listed(finding, "cwe")
    if any(not str(code).isdigit() for code in codes):
        raise QualysError(f"Qualys finding {finding.get('id')} has a cwe that is not a number")
    return ",".join(f"CWE-{code}" for code in sorted(map(int, codes)))


def owasp_name(finding: dict) -> str:
    """The name without the "A03: 2025 " in front. Empty for several, because how the download joins them is not known."""
    entries = [item.get("OWASP") if isinstance(item, dict) else None for item in listed(finding, "owasp")]
    if len(entries) != 1 or not isinstance(entries[0], dict):
        return ""
    return re.sub(r"^A\d+: ?\d{4} ", "", text(entries[0], "name"))


def ignored_by(finding: dict) -> str:
    user = finding.get("ignoredBy")
    if not isinstance(user, dict):
        return ""
    first, last, login = (text(user, field) for field in ("firstName", "lastName", "username"))
    return f"{first} {last} ({login})" if first and last and login else ""


def type_detected(finding: dict) -> str:
    kind, potential = text(finding, "type"), text(finding, "potential").lower()
    if kind == "VULNERABILITY":
        return {"true": "POTENTIAL_VULNERABILITY", "false": "CONFIRMED_VULNERABILITY"}.get(potential, "")
    return kind if kind == "INFORMATION_GATHERED" else ""


def row(finding: dict) -> dict[str, str]:
    """Every cell but the group's, which takes another call."""
    text(finding, "name", required=True)
    is_ignored = text(finding, "isIgnored", required=True).lower()
    if is_ignored not in {"true", "false"}:
        raise QualysError(f"Qualys finding {finding['id']} has an isIgnored that is not true or false")
    if not re.fullmatch(r"[1-5]", text(finding, "severity")):
        raise QualysError(f"Qualys finding {finding['id']} has no severity from 1 to 5")
    webapp = finding.get("webApp")
    if not isinstance(webapp, dict) or not str(webapp.get("name") or "").strip():
        raise QualysError(f"Qualys finding {finding['id']} has no web application name")
    cells = {column: text(finding, field) for column, field in VALUES.items()}
    cells.update({column: date_text(finding, field) for column, field in DATES.items()})
    cells["Web Application"] = text(webapp, "name")
    cells["Is Ignored"] = is_ignored
    cells["Fixed Date"] = date_text(finding, "fixedDate") if cells["Status"] == "FIXED" else ""
    cells["Type Detected"] = type_detected(finding)
    cells["Original Severity"] = text(finding, "originalSeverity") or cells["Severity"]
    cells["CWE IDs"], cells["OWASP Top Ten"] = cwe_ids(finding), owasp_name(finding)
    cells["Ignored By"] = ignored_by(finding)
    cells["Criticality"] = CRITICALITY.get(cells["Severity"], "")
    cells["Is Found"] = IS_FOUND.get(cells["Status"], "")
    return cells


def warn_empty(rows: list[dict[str, str]], column: str, source: str) -> None:
    causes = Counter(cells[source] for cells in rows if not cells[column])
    if causes:
        logging.warning("%s is empty for %d finding(s), because the download's value is not known for %s", column,
                        causes.total(), ", ".join(f"{source} {value} ({n})" if value else f"no {source} ({n})" for value, n in sorted(causes.items())))


def refuse_undated_fixes(findings: list[dict]) -> None:
    undated = [str(f["id"]) for f in findings if text(f, "status") == "FIXED" and not text(f, "fixedDate")]
    if undated:
        raise QualysError(f"Qualys gives no fixed date for {len(undated)} fixed findings (first: {undated[0]}), so they "
                          "would look open; take FIXED out of statuses", "bad_config")


def preamble(rows: int, read: int, query: Query, now: datetime) -> list[str]:
    """The 11 lines above the header. The download has 11, and an intake preset starts at line 12."""
    return [
        "Qualys WAS findings",
        "Built from the Qualys API by the Paramify fetcher qualys_was_findings_csv (not a Qualys download)",
        f"Made: {stamp(now)}",
        f"Findings in this file: {rows}",
        f"Findings read from Qualys: {read}",
        f"Statuses: {' '.join(query.statuses)}",
        f"Finding types: {' '.join(query.types)}",
        f"Ignored findings: {'included' if query.include_ignored else 'left out'}",
        f"Web application tag IDs: {' '.join(query.tags) or 'none set'}",
        "Dates are in UTC and end in GMT",
        "The header is on line 12",
    ]


def cell(value: str) -> str:
    # The csv module leaves a lone CR unquoted before Python 3.13.
    return '"' + value.replace('"', '""') + '"' if re.search(r'[",\r\n]', value) else value


def render(rows: list[dict[str, str]], lines: list[str]) -> str:
    table = [COLUMNS, *([cells.get(column, "") for column in COLUMNS] for cells in rows)]
    return "\n".join([*lines, *(",".join(map(cell, cells)) for cells in table)]) + "\n"


def write_report(dest: Path, items: list[dict], read: int, query: Query, client: WasClient) -> None:
    refuse_empty(items, env_bool("QUALYS_ALLOW_EMPTY"), read)
    findings = [item["Finding"] for item in items]
    refuse_undated_fixes(findings)
    rows = [row(finding) for finding in findings]
    warn_empty(rows, "Criticality", "Severity")
    warn_empty(rows, "Is Found", "Status")
    groups = read_groups(client, findings)
    for finding, cells in zip(findings, rows):
        code = groups[group_key(finding)]
        cells["Group"], cells["Group Title"] = GROUPS.get(code.replace("-", "_"), (code, code))
    publish(dest, render(rows, preamble(len(rows), read, query, datetime.now(timezone.utc))))


def main() -> int:
    return run(OUTPUT, write_report)


if __name__ == "__main__":
    raise SystemExit(main())

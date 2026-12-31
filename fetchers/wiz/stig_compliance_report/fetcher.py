#!/usr/bin/env python3
"""
Wiz STIG compliance report: one CSV row per STIG control, per rule, per resource.

Pulls the results for one enabled Wiz security framework (a DISA STIG such
as "Okta IDaaS STIG", or a CIS STIG benchmark) and writes them as a CSV for a
Paramify CONFIGURATION assessment. This is the per-asset checklist shape a ConMon
assessor expects: every rule the framework maps, on every resource it applies to,
with its result.

Two Wiz sources, both read with GraphQL *queries* only:

  cloud  configurationFindings filtered to the framework (cloud configuration
         rules: Okta, AWS, Azure, ... settings)
  host   hostConfigurationRuleAssessments whose rule maps to the framework
         (OS benchmark checks inside VMs and images). Skipped when
         WIZ_STIG_INCLUDE_HOST=false.

READ-ONLY, and why this CSV is ours rather than Wiz's. Wiz's own "Compliance
Assessment" CSV only exists as a saved report, and creating or rerunning a report
is a write to the tenant. This fetcher must never write to Wiz (the shared client
refuses to send a mutation), so it assembles the rows itself from read-only
queries. The columns are fixed and documented in README.md, so the Paramify
intake preset can map them once. Change COLUMNS only with a version bump.

Rows are sorted, so the same Wiz state always produces the same bytes.
"""

from __future__ import annotations

import csv
import io
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from schema_fields import Schema  # type: ignore  # noqa: E402
from wiz_client import (  # type: ignore  # noqa: E402
    WizAuthError,
    WizClient,
    WizConfigError,
    build_client,
    env_int,
    report_failure,
)

logger = logging.getLogger("wiz_stig_compliance_report")

# The file contract. Paramify's intake preset maps these by header name.
COLUMNS = [
    "Record ID",          # finding id + control id: unique per row, stable across runs
    "Framework",
    "Control ID",         # e.g. V-273186
    "Control Title",      # e.g. SRG-APP-000003
    "Rule Type",          # Cloud Configuration | Host Configuration
    "Rule ID",
    "Rule Name",
    "Remediation",        # Wiz's fix instructions for the rule; blank if the tenant does not expose them
    "Result",             # PASS | FAIL | ERROR | NOT_ASSESSED ... (as Wiz reports it)
    "Status",
    "Severity",
    "Resource ID",
    "Resource Name",
    "Resource Type",
    "Cloud Platform",
    "Region",
    "Subscription",
    "Subscription ID",
    "First Seen",
    "Last Analyzed",
    "Finding ID",
    # 0.3.0. Added after the original columns so that a preset made before them still maps.
    # Each one is blank when the tenant does not expose the field.
    "Rule Description",
    "Evidence",             # what Wiz found on the resource, as text; only with WIZ_STIG_INCLUDE_EVIDENCE
    "Internet Accessible",  # True | False, for the resource and not for the single check
    "Business Impact",      # highest of the resource's Wiz projects: HBI | MBI | LBI
    "Wiz Projects",
    "Provider ID",          # the cloud provider's own id for the resource
    "Resource Group",
    "Resource Status",
    "Native Type",
]
# WIZ_STIG_TAG_COLUMNS adds one column per named resource tag after these. The prefix
# keeps a tag such as "Status" apart from the fixed columns.
TAG_COLUMN_PREFIX = "Tag: "
IMPACT_ORDER = ["HBI", "MBI", "LBI"]
EVIDENCE_LIMIT = 4000   # characters
EVIDENCE_LEVELS = 8     # nested checks read below the top one

WIZ_ROW_CAP = 10000  # Wiz stops returning configurationFindings at 10,000 rows per query
# Every result, not just PASS and FAIL: a check that moves from FAIL to ERROR must
# stay in the file, or intake reads its absence as fixed. Cloud findings are read
# with no result filter at all; host assessments one pass per value (the values
# wiz_host_configuration_posture reads).
HOST_RESULTS = ["PASS", "FAIL", "ERROR", "NOT_ASSESSED"]

FRAMEWORKS_QUERY = """
query WizFrameworks($first: Int, $after: String) {
  securityFrameworks(first: $first, after: $after) {
    nodes { id name enabled }
    pageInfo { hasNextPage endCursor }
  }
}
"""

_SUBCATS = "securitySubCategories { externalId title category { framework { id } } }"
_CLOUD_TEMPLATE = """
query WizStigConfigurationFindings($first: Int, $after: String, $filterBy: ConfigurationFindingFilters) {
  configurationFindings(first: $first, after: $after, filterBy: $filterBy) {
    nodes {
      id result severity status firstSeenAt analyzedAt
      rule { id shortId name %s }
      resource { id name type nativeType region cloudPlatform subscription { name externalId } }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""
# Remediation text lives on the rule. Not every tenant/rule type exposes the field,
# so it is probed once per run (see supports_remediation) and dropped if rejected:
# a missing fix-text column must never cost the pass/fail rows.
REMEDIATION_FIELD = "remediationInstructions"
CLOUD_QUERY_WITH_REMEDIATION = _CLOUD_TEMPLATE % (_SUBCATS + " " + REMEDIATION_FIELD)
CLOUD_QUERY = _CLOUD_TEMPLATE % _SUBCATS
# Used for a page only if the full query keeps failing. Rows read this way carry
# no control mapping and are counted in the log, never silently written blank.
CLOUD_FALLBACKS = [_CLOUD_TEMPLATE % ""]

_HOST_TEMPLATE = """
query WizStigHostAssessments($first: Int, $after: String, $filterBy: HostConfigurationRuleAssessmentFilters) {
  hostConfigurationRuleAssessments(first: $first, after: $after, filterBy: $filterBy) {
    nodes { id result severity status firstSeen analyzedAt %s }
    pageInfo { hasNextPage endCursor }
  }
}
"""
HOST_QUERY = _HOST_TEMPLATE % "rule { id name shortName externalId } resource { id name type }"
HOST_FALLBACKS = [_HOST_TEMPLATE % "rule { id name shortName externalId } resource { id name }"]

_HOST_RULES_TEMPLATE = """
query WizStigHostRules($first: Int, $after: String, $filterBy: HostConfigurationRuleFilters) {
  hostConfigurationRules(first: $first, after: $after, filterBy: $filterBy) {
    nodes { id securitySubCategories { externalId title category { framework { id } } } %s }
    pageInfo { hasNextPage endCursor }
  }
}
"""
HOST_RULES_QUERY_WITH_REMEDIATION = _HOST_RULES_TEMPLATE % REMEDIATION_FIELD
HOST_RULES_QUERY = _HOST_RULES_TEMPLATE % ""


def _evidence_spec(levels: int) -> List[Any]:
    spec: List[Any] = ["result", "comment", "current", "expected"]
    return spec + [("subAssessments", _evidence_spec(levels - 1))] if levels else spec


# Fields behind the descriptive columns. They are selected only where the tenant's
# schema has them, and dropped if Wiz still refuses them (see detail_selection): a
# descriptive column must never cost the pass/fail rows.
_PROJECTS = ("projects", ["name", ("riskProfile", ["businessImpact"])])
_TAGS = ("tags", ["key", "value"])
CLOUD_DETAIL = [
    ("rule", ["description"]),
    ("evidence", ["currentValue", "expectedValue"]),
    ("resource", ["isAccessibleFromInternet", "providerId", "resourceGroupId", "status", _TAGS, _PROJECTS]),
]
HOST_DETAIL = [
    ("evidence", [("ovalAssessment", _evidence_spec(EVIDENCE_LEVELS))]),
    ("resource", ["cloudPlatform", "region", ("subscription", ["name", "externalId"]), "isAccessibleFromInternet",
                  "providerUniqueId", ("resourceGroup", ["externalId"]), "status", "nativeType", _TAGS, _PROJECTS]),
]


class StigError(Exception):
    def __init__(self, message: str, code: str = "partial_failure"):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- helpers


def truthy(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw not in {"false", "0", "no", "off"}


def find_framework(frameworks: List[Dict[str, Any]], wanted: str) -> Dict[str, Any]:
    """Resolve by exact id (wf-id-305) or exact name, case-insensitively. Never fuzzy."""
    w = wanted.strip().lower()
    hits = [f for f in frameworks if (f.get("id") or "").lower() == w or (f.get("name") or "").strip().lower() == w]
    if len(hits) != 1:
        close = sorted(f.get("name") or "" for f in frameworks if "stig" in (f.get("name") or "").lower())
        raise StigError(
            f"no single Wiz framework matches {wanted!r}. STIG frameworks visible: {close or 'none'}",
            "bad_config",
        )
    return hits[0]


def controls_for(subcats: Iterable[Dict[str, Any]], framework_id: str) -> List[Tuple[str, str]]:
    """(control id, title) pairs of a rule that belong to this framework, one per control id.

    Record ID is finding id + control id, so a control listed under two titles
    must still be one row: its titles are joined rather than emitted twice.
    """
    titles: Dict[str, set] = {}
    for sub in subcats or []:
        fw = ((sub or {}).get("category") or {}).get("framework") or {}
        if fw.get("id") == framework_id:
            control = (sub.get("externalId") or "").strip()
            titles.setdefault(control, set()).add((sub.get("title") or "").strip())
    return [(control, "; ".join(sorted(t for t in titles[control] if t))) for control in sorted(titles)]


def target_suffix(framework: str) -> str:
    """One filename per target: every target writes into the same issue-reports/ dir."""
    return "_" + re.sub(r"[^A-Za-z0-9._-]+", "_", framework.strip()).strip("_") if framework.strip() else ""


def check(client: WizClient, before: int) -> None:
    """Turn failures the shared client recorded since `before` into a hard stop.

    A partial compliance CSV is worse than none: intake reads a missing row as a
    resolved finding. So any recorded failure fails the whole run.
    """
    failures = client.api_failures[before:]
    if not failures:
        return
    text = "; ".join(f"{f.get('operation')}: {f.get('type')}: {f.get('message')}" for f in failures[:3])
    lowered = text.lower()
    if any(s in lowered for s in ("permission", "unauthorized", "not authorized", "forbidden", "http 403")):
        code = "not_authorized"
    elif "http 429" in lowered or "rate" in lowered:
        code = "rate_limited"
    elif "connectionerror" in lowered:
        code = "target_unreachable"
    else:
        code = "partial_failure"
    raise StigError(f"Wiz read failed, no report written: {text}", code)


def supports_remediation(client: WizClient, operation: str, query: str, root: str,
                         variables: Dict[str, Any]) -> bool:
    """One-row probe: does this tenant accept the remediation field on this query?

    Only a rejection that names the field turns it off; any other error is left
    for the real read to hit and report, so a probe can never hide a failure.
    """
    before = len(client.api_failures)
    client.graphql(operation, query, {**variables, "first": 1, "after": None})
    failures = client.api_failures[before:]
    del client.api_failures[before:]
    rejected = any(REMEDIATION_FIELD.lower() in str(f.get("message", "")).lower() for f in failures)
    if rejected:
        logger.warning("Wiz rejected %s on %s; the Remediation column will be blank", REMEDIATION_FIELD, root)
    return not rejected


def with_detail(query: str, selection: str) -> str:
    """The query with more fields on each node. GraphQL merges a repeated `resource { }`."""
    return query.replace("nodes {", f"nodes {{ {selection}", 1) if selection else query


def without(spec: Sequence[Any], *dropped: str) -> List[Any]:
    """`spec` less the named object fields, on the node itself or one level down."""
    def keep(field: Any) -> bool:
        return isinstance(field, str) or field[0] not in dropped
    return [(name, [f for f in fields if keep(f)]) for name, fields in filter(keep, spec)]


def detail_selection(client: WizClient, schema: Schema, type_name: str, spec: Sequence[Any], operation: str,
                     query: str, variables: Dict[str, Any]) -> str:
    """The part of `spec` this tenant accepts on `query`, or "" for none of it.

    The schema says which fields exist. A one-row probe then catches a field that exists
    but that this service account cannot read, or a selection Wiz finds too deep. Projects
    and evidence are the likely ones, so each is dropped alone, then both, before giving up
    on the rest. Without the probe, every page would fail and be retried at smaller sizes.
    """
    if schema.fields(type_name) is None:
        logger.warning("Wiz did not describe %s; the descriptive columns will be blank", type_name)
        return ""
    attempts: List[Tuple[str, ...]] = [(), ("projects",)]
    if truthy("WIZ_STIG_INCLUDE_EVIDENCE", False):
        attempts += [("evidence",), ("projects", "evidence")]
    else:
        spec = without(spec, "evidence")  # it can quote secrets, so it is not even read unless asked for
    for dropped in attempts:
        selection, missing = schema.selection(type_name, without(spec, *dropped))
        before = len(client.api_failures)
        client.graphql(operation, with_detail(query, selection), {**variables, "first": 1, "after": None})
        failures = client.api_failures[before:]
        del client.api_failures[before:]
        if not failures:
            if missing:
                logger.warning("%s has no %s; those columns will be blank", type_name, ", ".join(missing))
            if dropped:
                logger.warning("%s is read without %s; those columns will be blank", operation, " and ".join(dropped))
            return selection
        logger.warning("Wiz refused the descriptive fields on %s%s: %s", operation,
                       f" without {' and '.join(dropped)}" if dropped else "", failures[0].get("message"))
    return ""


def read_all(client: WizClient, operation: str, query: str, detail: str, variables: Dict[str, Any],
             fallbacks: Sequence[str] = (), max_records: Optional[int] = None) -> Tuple[List[Dict[str, Any]], str]:
    """Every node of a query, and the descriptive fields Wiz accepted. Stops on any failure.

    When anything goes wrong with the descriptive fields, everything is read again without
    them, so a failure that remains is about the results themselves. They are not dropped
    page by page: each page would first be retried at every smaller size, and a large
    tenant would run past the timeout. The caller passes the returned fields to its next
    read, so a refusal is met once.
    """
    before = len(client.api_failures)
    if detail:
        nodes = client.paginate(operation, with_detail(query, detail), operation, variables, max_records=max_records)
        if len(client.api_failures) == before:
            return nodes, detail
        logger.warning("Wiz did not return the descriptive fields on every %s row (%s); reading again without "
                       "them, so their columns will be blank", operation, client.api_failures[before].get("message"))
        del client.api_failures[before:]
    fallback_before = client.fallback_pages
    nodes = client.paginate(operation, query, operation, variables, max_records=max_records,
                            fallback_queries=list(fallbacks))
    check(client, before)
    pages = client.fallback_pages - fallback_before
    if pages:
        logger.warning("%d page(s) of %s could only be read with fewer fields, so some columns are blank on "
                       "their rows", pages, operation)
    return nodes, ""


def tag_columns() -> List[str]:
    """Tag names from WIZ_STIG_TAG_COLUMNS, in order, each once (names compare without case)."""
    names: Dict[str, str] = {}
    for name in os.environ.get("WIZ_STIG_TAG_COLUMNS", "").split(","):
        if name.strip():
            names.setdefault(name.strip().lower(), name.strip())
    return list(names.values())


def evidence_text(evidence: Optional[Dict[str, Any]]) -> str:
    """Wiz's evidence as one line per check: what was checked, found and expected.

    Checks that did not pass come first, so the cut never hides why a rule failed.
    """
    evidence = evidence or {}
    lines: List[str] = []

    def add(result: Any, comment: Any, current: Any, expected: Any) -> None:
        # Wiz repeats a paragraph once per matching object; keep the first of each.
        found = " ".join(dict.fromkeys(p.strip() for p in str(current or "").splitlines() if p.strip()))
        parts = [str(comment or "").strip(), f"Found: {found}" if found else "",
                 f"Expected: {expected}" if expected else ""]
        text = " | ".join(p for p in parts if p)
        if text:
            lines.append(f"[{result}] {text}" if result else text)

    def walk(node: Dict[str, Any]) -> None:
        add(node.get("result"), node.get("comment"), node.get("current"), node.get("expected"))
        for child in node.get("subAssessments") or []:
            walk(child or {})

    walk(evidence.get("ovalAssessment") or {})
    add(None, None, evidence.get("currentValue"), evidence.get("expectedValue"))
    text = "\n".join(sorted(dict.fromkeys(lines), key=lambda line: line.startswith("[PASS]")))
    return text if len(text) <= EVIDENCE_LIMIT else text[:EVIDENCE_LIMIT] + " ... (truncated)"


def detail_values(node: Dict[str, Any], description: Any) -> Dict[str, Any]:
    """The descriptive columns of one cloud finding or host assessment."""
    res = node.get("resource") or {}
    projects = [p for p in res.get("projects") or [] if p]
    impacts = {(p.get("riskProfile") or {}).get("businessImpact") for p in projects}
    tags: Dict[str, set] = {}
    for tag in res.get("tags") or []:
        if not tag:
            continue
        tags.setdefault(str(tag.get("key") or "").strip().lower(), set()).add(str(tag.get("value") or "").strip())
    values = {
        "Rule Description": description,
        "Evidence": evidence_text(node.get("evidence")),
        "Internet Accessible": res.get("isAccessibleFromInternet"),
        "Business Impact": next((i for i in IMPACT_ORDER if i in impacts), None),
        "Wiz Projects": "; ".join(sorted({p["name"] for p in projects if p.get("name")})),
        "Provider ID": res.get("providerUniqueId") or res.get("providerId"),
        "Resource Group": (res.get("resourceGroup") or {}).get("externalId") or res.get("resourceGroupId"),
        "Resource Status": res.get("status"),
        "Native Type": res.get("nativeType"),
    }
    for name in tag_columns():
        values[TAG_COLUMN_PREFIX + name] = "; ".join(sorted(v for v in tags.get(name.lower(), ()) if v))
    return values


# --------------------------------------------------------------------------- collection


def cloud_rows(client: WizClient, schema: Schema, fw: Dict[str, Any]) -> Tuple[List[Dict[str, str]], int]:
    variables = {"filterBy": {"securityFramework": fw["id"]}}
    with_fix = supports_remediation(client, "configurationFindings", CLOUD_QUERY_WITH_REMEDIATION,
                                    "configurationFindings", variables)
    query = CLOUD_QUERY_WITH_REMEDIATION if with_fix else CLOUD_QUERY
    detail = detail_selection(client, schema, "ConfigurationFinding", CLOUD_DETAIL, "configurationFindings",
                              query, variables)
    nodes, _ = read_all(client, "configurationFindings", query, detail, variables, CLOUD_FALLBACKS,
                        env_int("WIZ_MAX_RECORDS", 50000))
    if len(nodes) >= WIZ_ROW_CAP:
        raise StigError(f"{len(nodes)} cloud findings returned; Wiz caps this query at 10,000 rows, so the "
                        "report would be truncated. Scope the framework or tenant down.")
    # A page read with the fallback query has no mappings.
    no_mapping = sum(1 for n in nodes if "securitySubCategories" not in (n.get("rule") or {}))
    if no_mapping:
        raise StigError(f"Wiz could not return STIG control mappings for {no_mapping} cloud findings; refusing to "
                        "write rows without control IDs. Retry, or lower WIZ_PAGE_SIZE.")

    rows: List[Dict[str, str]] = []
    unmapped = 0
    for n in dedupe(nodes):
        rule = n.get("rule") or {}
        res = n.get("resource") or {}
        sub = res.get("subscription") or {}
        pairs = controls_for(rule.get("securitySubCategories"), fw["id"])
        if not pairs:
            unmapped += 1
            continue
        for control_id, title in pairs:
            rows.append(row(fw, control_id, title, "Cloud Configuration", rule.get("shortId") or rule.get("id"),
                            rule.get("name"), rule.get(REMEDIATION_FIELD), n, res.get("id"), res.get("name"),
                            res.get("nativeType") or res.get("type"), res.get("cloudPlatform"),
                            res.get("region"), sub.get("name"), sub.get("externalId"),
                            n.get("firstSeenAt"), n.get("analyzedAt"),
                            detail_values(n, rule.get("description"))))
    if unmapped:
        # Wiz filtered these to the framework, so each one maps to a control of it.
        # Coming back without the mapping means the data is incomplete, and leaving
        # the finding out would read as resolved.
        raise StigError(f"{unmapped} of {len(nodes)} cloud findings came back without a control in "
                        f"{fw['name']!r}; refusing to write a report that leaves them out.")
    return rows, unmapped


def host_rows(client: WizClient, schema: Schema, fw: Dict[str, Any]) -> Tuple[List[Dict[str, str]], int]:
    # One pass per result value, the filter shape wiz_host_configuration_posture
    # uses against the live tenant (a single value, not a list).
    detail = detail_selection(client, schema, "HostConfigurationRuleAssessment", HOST_DETAIL,
                              "hostConfigurationRuleAssessments", HOST_QUERY, {"filterBy": {"result": "FAIL"}})
    nodes: List[Dict[str, Any]] = []
    for result in HOST_RESULTS:
        found, detail = read_all(client, "hostConfigurationRuleAssessments", HOST_QUERY, detail,
                                 {"filterBy": {"result": result}}, HOST_FALLBACKS,
                                 env_int("WIZ_MAX_RECORDS", 50000))
        nodes.extend(found)
    # An assessment whose result changed between two passes is read twice; keep
    # the most recently analyzed copy so its Record ID appears once.
    nodes = dedupe(nodes)

    rule_ids = sorted({(n.get("rule") or {}).get("id") for n in nodes if (n.get("rule") or {}).get("id")})
    mapping: Dict[str, List[Tuple[str, str]]] = {}
    fixes: Dict[str, str] = {}
    descriptions: Dict[str, str] = {}
    returned: set = set()
    chunk = max(1, env_int("WIZ_HOST_RULE_LOOKUP_CHUNK", 20))
    rules_query = HOST_RULES_QUERY
    if rule_ids and supports_remediation(client, "hostConfigurationRules", HOST_RULES_QUERY_WITH_REMEDIATION,
                                         "hostConfigurationRules", {"filterBy": {"id": rule_ids[:1]}}):
        rules_query = HOST_RULES_QUERY_WITH_REMEDIATION
    rule_detail = "description" if "description" in (schema.fields("HostConfigurationRule") or {}) else ""
    for i in range(0, len(rule_ids), chunk):
        rules, rule_detail = read_all(client, "hostConfigurationRules", rules_query, rule_detail,
                                      {"filterBy": {"id": rule_ids[i:i + chunk]}})
        returned.update(r.get("id") for r in rules if r.get("id"))
        for r in rules:
            pairs = controls_for(r.get("securitySubCategories"), fw["id"])
            if pairs and r.get("id"):
                mapping[r["id"]] = pairs
                fixes[r["id"]] = r.get(REMEDIATION_FIELD) or ""
                descriptions[r["id"]] = r.get("description") or ""
    unresolved = [rid for rid in rule_ids if rid not in returned]
    if unresolved:
        # A rule the lookup did not return cannot be told apart from one outside
        # the framework, so its assessments would silently drop out.
        raise StigError(f"Wiz did not return {len(unresolved)} of {len(rule_ids)} host configuration rules "
                        f"(e.g. {unresolved[0]}); cannot tell which framework their assessments belong to.")

    rows: List[Dict[str, str]] = []
    for n in nodes:
        rule = n.get("rule") or {}
        res = n.get("resource") or {}
        sub = res.get("subscription") or {}
        for control_id, title in mapping.get(rule.get("id") or "", []):
            rows.append(row(fw, control_id, title, "Host Configuration",
                            rule.get("externalId") or rule.get("shortName") or rule.get("id"), rule.get("name"),
                            fixes.get(rule.get("id") or ""), n, res.get("id"), res.get("name"), res.get("type"),
                            res.get("cloudPlatform"), res.get("region"), sub.get("name"), sub.get("externalId"),
                            n.get("firstSeen"), n.get("analyzedAt"),
                            detail_values(n, descriptions.get(rule.get("id") or ""))))
    return rows, len(nodes)


def dedupe(nodes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One node per id, keeping the most recently analyzed (the later read on a tie)."""
    keep: Dict[Any, Dict[str, Any]] = {}
    for n in nodes:
        key = n.get("id")
        prior = keep.get(key)
        if prior is None or (n.get("analyzedAt") or "") >= (prior.get("analyzedAt") or ""):
            keep[key] = n
    return list(keep.values())


def row(fw, control_id, title, rule_type, rule_id, rule_name, remediation, node, res_id, res_name, res_type,
        platform, region, sub_name, sub_id, first_seen, analyzed, detail) -> Dict[str, str]:
    values = {
        "Record ID": f"{node.get('id')}:{control_id}",
        "Framework": fw.get("name"),
        "Control ID": control_id,
        "Control Title": title,
        "Rule Type": rule_type,
        "Rule ID": rule_id,
        "Rule Name": rule_name,
        "Remediation": remediation,
        "Result": node.get("result"),
        "Status": node.get("status"),
        "Severity": node.get("severity"),
        "Resource ID": res_id,
        "Resource Name": res_name,
        "Resource Type": res_type,
        "Cloud Platform": platform,
        "Region": region,
        "Subscription": sub_name,
        "Subscription ID": sub_id,
        "First Seen": first_seen,
        "Last Analyzed": analyzed,
        "Finding ID": node.get("id"),
        **detail,
    }
    return {k: "" if v is None else str(v) for k, v in values.items()}


def render_csv(rows: List[Dict[str, str]]) -> bytes:
    rows = sorted(rows, key=lambda r: (r["Control ID"], r["Rule Type"], r["Resource Name"], r["Rule ID"],
                                       r["Record ID"]))
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=COLUMNS + [TAG_COLUMN_PREFIX + t for t in tag_columns()],
                            lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


def collect(client: WizClient, wanted: str, include_host: bool) -> Tuple[bytes, Dict[str, Any]]:
    before = len(client.api_failures)
    frameworks = client.paginate("securityFrameworks", FRAMEWORKS_QUERY, "securityFrameworks")
    check(client, before)
    fw = find_framework(frameworks, wanted)
    if fw.get("enabled") is False:
        raise StigError(f"Wiz framework {fw['name']!r} ({fw['id']}) is not enabled, so Wiz assesses nothing "
                        "against it. Enable it in Wiz (Policies > Frameworks) first.", "bad_config")

    schema = Schema(client)
    rows, unmapped = cloud_rows(client, schema, fw)
    stats: Dict[str, Any] = {"framework": fw, "cloud_rows": len(rows), "cloud_findings_without_control": unmapped}
    if include_host:
        h_rows, scanned = host_rows(client, schema, fw)
        rows.extend(h_rows)
        stats.update(host_rows=len(h_rows), host_assessments_scanned=scanned)

    if not rows:
        # Intake reads an empty report as "no findings" and would resolve every open
        # issue on the assessment. Never hand it one.
        raise StigError(f"Wiz returned no results mapped to {fw['name']!r}; check that its rules "
                        "apply to resources this service account can see (wiz_scan_coverage).")
    ids = [r["Record ID"] for r in rows]
    if len(set(ids)) != len(ids):
        dup = next(i for i in ids if ids.count(i) > 1)
        raise StigError(f"Record ID {dup!r} would appear more than once; intake keys issues on it.")
    return render_csv(rows), stats


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    wanted = os.environ.get("WIZ_STIG_FRAMEWORK", "").strip()
    if not wanted:
        report_failure("WIZ_STIG_FRAMEWORK is not set (a Wiz framework id like wf-id-305, or its exact name)",
                       "bad_config")
        return 1

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_path = output_dir / f"wiz_stig_compliance_report{target_suffix(wanted)}.csv"
    try:
        client = build_client()
        content, stats = collect(client, wanted, truthy("WIZ_STIG_INCLUDE_HOST", True))
    except WizConfigError as e:
        report_failure(str(e), "bad_config")
        return 1
    except WizAuthError as e:
        report_failure(str(e), "auth_failed")
        return 1
    except StigError as e:
        report_failure(str(e), e.code)
        return 1
    except Exception as e:  # noqa: BLE001 - last-resort reason for the operator
        report_failure(f"unexpected error: {type(e).__name__}: {e}", "internal_error")
        return 1

    # Write beside the target and rename, so a failed write never leaves a
    # partial CSV where the runner would record it as this run's report.
    output_dir.mkdir(parents=True, exist_ok=True)
    tmp = output_path.with_name(f".{output_path.name}.part")
    try:
        tmp.write_bytes(content)
        os.replace(tmp, output_path)
    except OSError as e:
        tmp.unlink(missing_ok=True)
        report_failure(f"could not write {output_path.name}: {e}", "internal_error")
        return 1
    fw = stats["framework"]
    logger.info("Report saved to %s (%d rows: %d cloud, %s host) for %s (%s); %d cloud findings had no "
                "control in this framework", output_path, stats["cloud_rows"] + stats.get("host_rows", 0),
                stats["cloud_rows"], stats.get("host_rows", "skipped"), fw["name"], fw["id"],
                stats["cloud_findings_without_control"])
    return 0


if __name__ == "__main__":
    sys.exit(main())

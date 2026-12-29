#!/usr/bin/env python3
"""Security Hub control findings for one standard: passed, failed and suppressed, by account and control."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

NAME = "aws_securityhub_standards_findings"
# standard: (its StandardsId values, how its entries in RelatedRequirements begin)
STANDARDS = {
    # AWS's sample findings spell the FSBP ID both ways, so both are matched.
    "fsbp": (("standards/aws-foundational-security-best-practices/v/1.0.0",
              "standards/aws-foundation-best-practices/v/1.0.0"), None),
    "nist-800-53": (("standards/nist-800-53/v/5.0.0",), "NIST.800-53.r5 "),
    "cis-5.0.0": (("standards/cis-aws-foundations-benchmark/v/5.0.0",), "CIS AWS Foundations Benchmark v5.0.0/"),
    "cis-3.0.0": (("standards/cis-aws-foundations-benchmark/v/3.0.0",), "CIS AWS Foundations Benchmark v3.0.0/"),
    "cis-1.4.0": (("standards/cis-aws-foundations-benchmark/v/1.4.0",), "CIS AWS Foundations Benchmark v1.4.0/"),
    "cis-1.2.0": (("ruleset/cis-aws-foundations-benchmark/v/1.2.0",), "CIS AWS Foundations Benchmark v1.2.0/"),
}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
OUTCOMES = ("passed", "failed", "other", "suppressed")
# The API maximums.
FINDINGS_PAGE = 100
DEFINITIONS_PAGE = 100
MEMBERS_PAGE = 50

ERROR_CODES = (
    (r"ExpiredToken|InvalidClientTokenId|UnrecognizedClientException|SignatureDoesNotMatch|Unable to locate credentials"
     r"|The security token included in the request is (expired|invalid)|NoCredentialsError"
     r"|sso session .* is expired|Your session has expired|Token has expired", "auth_failed"),
    (r"not subscribed to AWS Security Hub|NoRegionError|ProfileNotFound|Invalid region|InvalidInputException",
     "bad_config"),
    (r"AccessDenied|UnauthorizedOperation|not authorized to perform|explicit deny|\(403\)", "not_authorized"),
    (r"Throttling|TooManyRequests|RequestLimitExceeded|LimitExceededException|Rate exceeded|\(429\)", "rate_limited"),
    (r"Could not connect to the endpoint URL|EndpointConnectionError|ConnectTimeoutError|ReadTimeoutError"
     r"|Connection was closed|Name or service not known|\(50[34]\)", "target_unreachable"),
)


class CollectionError(Exception):
    def __init__(self, message, code="partial_failure"):
        super().__init__(message)
        self.code = code


def classify(errors, default="partial_failure"):
    text = "\n".join(errors)
    return next((code for pattern, code in ERROR_CODES if re.search(pattern, text, re.I)), default)


def describe(exc):
    return " ".join(f"{type(exc).__name__}: {exc}".split())[:500]


def iso(value):
    return value.isoformat() if isinstance(value, datetime) else value


class Collector:
    def __init__(self, client=None):
        self.client = client
        self.failures = []  # {operation, type, message}, in collection order

    def fail(self, label, exc=None, message=None):
        self.failures.append({
            "operation": label,
            "type": type(exc).__name__ if exc is not None else "InvalidResponse",
            "message": describe(exc) if exc is not None else message,
        })

    def call(self, operation, label, **params):
        """The response, or None with the failure recorded."""
        try:
            return getattr(self.client, operation)(**params)
        except Exception as exc:
            self.fail(label, exc)
            return None

    def pages(self, operation, label, key, each, **params):
        """Calls each(item) for every item under key; True only if every page was read."""
        seen, page = set(), 1
        while True:
            response = self.call(operation, f"{label} page {page}", **params)
            if response is None:
                return False
            if not isinstance(response.get(key), list):
                self.fail(f"{label} page {page}", message=f"response has no {key} list")
                return False
            for item in response[key]:
                each(item)
            token = response.get("NextToken")
            if not token:
                return True
            if token in seen:
                self.fail(f"{label} page {page}", message="repeated NextToken")
                return False
            seen.add(token)
            params["NextToken"] = token
            page += 1

    def listed(self, operation, label, key, **params):
        items = []
        return items if self.pages(operation, label, key, items.append, **params) else None


def region_scope(collector, region):
    """Whether this Region also holds the findings of the Regions linked to it; None values if unreadable."""
    unknown = {"aggregation_region": None, "region_linking_mode": None, "aggregator_regions": None,
               "reads_linked_regions": None}
    found = collector.listed("list_finding_aggregators", "ListFindingAggregators", "FindingAggregators")
    if found is None:
        return unknown
    if not found:
        return unknown | {"reads_linked_regions": False}
    detail = collector.call("get_finding_aggregator", "GetFindingAggregator",
                            FindingAggregatorArn=found[0].get("FindingAggregatorArn"))
    if detail is None:
        return unknown
    home, mode = detail.get("FindingAggregationRegion"), detail.get("RegionLinkingMode")
    return {"aggregation_region": home, "region_linking_mode": mode, "aggregator_regions": detail.get("Regions") or [],
            "reads_linked_regions": home == region and mode != "NO_REGIONS"}


class Tally:
    """Counts findings as pages arrive, so a large organization's findings are never all held in memory."""

    def __init__(self, standard, definitions):
        self.standards_ids, self.requirement_prefix = STANDARDS[standard]
        self.definitions = definitions
        self.seen = set()
        self.totals = Counter()
        self.by_severity = {outcome: Counter() for outcome in OUTCOMES}
        self.accounts, self.controls, self.suppressed, self.regions = {}, {}, [], set()

    def add(self, finding):
        compliance = finding.get("Compliance") or {}
        standards = {s.get("StandardsId") for s in compliance.get("AssociatedStandards") or []}
        key = finding.get("Id")
        if not standards.intersection(self.standards_ids) or key in self.seen:
            return
        self.seen.add(key)
        control_id = compliance.get("SecurityControlId") or (finding.get("GeneratorId") or "unknown").split("/")[-1]
        definition = self.definitions.get(control_id) or {}
        # Not the finding's own label: a passed finding is INFORMATIONAL whatever its control's severity.
        severity = definition.get("SeverityRating") or "UNKNOWN"
        status = compliance.get("Status")
        if (finding.get("Workflow") or {}).get("Status") == "SUPPRESSED":
            outcome = "suppressed"
        else:
            outcome = {"PASSED": "passed", "FAILED": "failed"}.get(status, "other")
        account = finding.get("AwsAccountId") or "unknown"
        requirements = [r[len(self.requirement_prefix):] for r in compliance.get("RelatedRequirements") or []
                        if r.startswith(self.requirement_prefix)] if self.requirement_prefix else []

        self.totals[outcome] += 1
        self.by_severity[outcome][severity] += 1
        self.accounts.setdefault(account, Counter())[outcome] += 1
        if finding.get("Region"):
            self.regions.add(finding["Region"])
        control = self.controls.setdefault(control_id, {
            "title": definition.get("Title") or finding.get("Title"), "severity": severity, "requirements": set(),
            "counts": Counter(), "failed_accounts": set()})
        control["requirements"].update(requirements)
        control["counts"][outcome] += 1
        if outcome == "failed":
            control["failed_accounts"].add(account)
        if outcome == "suppressed":
            note = finding.get("Note") or {}
            self.suppressed.append({
                "control_id": control_id,
                "requirements": sorted(set(requirements)),
                "title": definition.get("Title") or finding.get("Title"),
                "severity": severity,
                "compliance_status": status,
                "account_id": account,
                "region": finding.get("Region"),
                "resource_ids": [r.get("Id") for r in finding.get("Resources") or []],
                "note": (note.get("Text") or "").strip() or None,
                "note_updated_by": note.get("UpdatedBy"),
                "note_updated_at": iso(note.get("UpdatedAt")),
            })

    def account_rows(self):
        return [{"account_id": a} | {o: self.accounts[a][o] for o in OUTCOMES} for a in sorted(self.accounts)]

    def control_rows(self):
        return [
            {"control_id": key, "requirements": sorted(c["requirements"]), "title": c["title"],
             "severity": c["severity"]}
            | {o: c["counts"][o] for o in OUTCOMES} | {"failed_accounts": sorted(c["failed_accounts"])}
            for key, c in sorted(self.controls.items())
        ]


def summarize(tally, missing, reads_linked_regions, complete):
    """Counts are null when tally is None: not every finding could be read."""
    known = tally is not None
    totals = tally.totals if known else {}
    decided = totals["passed"] + totals["failed"] if known else 0
    return {
        "total_findings": sum(totals.values()) if known else None,
        "accounts_with_findings": len(tally.accounts) if known else None,
        "regions_with_findings": len(tally.regions) if known else None,
        **{f"{o}_findings": totals[o] if known else None for o in OUTCOMES},
        "pass_percentage": round(100 * totals["passed"] / decided, 2) if decided else None,
        **{f"{o}_by_severity": {s: tally.by_severity[o][s] for s in SEVERITIES} if known else None
           for o in ("passed", "failed", "suppressed")},
        "controls_evaluated": len(tally.controls) if known else None,
        "controls_with_failures": sum(1 for c in tally.controls.values() if c["counts"]["failed"]) if known else None,
        "controls_with_suppressions": (
            sum(1 for c in tally.controls.values() if c["counts"]["suppressed"]) if known else None),
        "suppressed_without_note": sum(1 for s in tally.suppressed if not s["note"]) if known else None,
        "accounts_without_findings": len(missing) if missing is not None else None,
        "reads_linked_regions": reads_linked_regions,
        "collection_complete": complete,
    }


def session_and_clients(profile, region):
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise CollectionError(f"boto3 is required for {NAME} (pip install -r requirements.txt)", "bad_config") from exc
    session = boto3.Session(profile_name=profile or None)
    region = region or session.region_name
    if not region:
        raise CollectionError("No region: set region to the Security Hub aggregation (home) Region", "bad_config")
    # GetFindings allows 3 requests a second per account and Region; adaptive mode slows down to that.
    config = Config(region_name=region, retries={"mode": "adaptive", "max_attempts": 10},
                    connect_timeout=30, read_timeout=120)
    return region, session.client("sts", config=config), session.client("securityhub", config=config)


def collect(collector, evidence, standard, region, allow_single_account):
    scope = evidence["scope"]
    hub = collector.call("describe_hub", "DescribeHub")
    generator = (hub or {}).get("ControlFindingGenerator")
    scope["consolidated_control_findings"] = generator == "SECURITY_CONTROL" if generator else None
    scope.update(region_scope(collector, region))
    members = collector.listed("list_members", "ListMembers", "Members", OnlyAssociated=True, MaxResults=MEMBERS_PAGE)
    scope["member_accounts"] = len(members) if members is not None else None

    definitions = collector.listed("list_security_control_definitions", "ListSecurityControlDefinitions",
                                   "SecurityControlDefinitions", MaxResults=DEFINITIONS_PAGE)
    tally = Tally(standard, {d.get("SecurityControlId"): d for d in definitions or []})
    filters = {
        "ComplianceAssociatedStandardsId": [{"Value": v, "Comparison": "EQUALS"} for v in tally.standards_ids],
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    }
    if not collector.pages("get_findings", "GetFindings", "Findings", tally.add, Filters=filters,
                           MaxResults=FINDINGS_PAGE):
        evidence["summary"] = summarize(None, None, scope["reads_linked_regions"], False)
        return
    # ListMembers leaves out the administrator account itself.
    caller = evidence["metadata"]["account_id"]
    missing = None if members is None or not caller else sorted(
        ({m.get("AccountId") for m in members if m.get("AccountId")} | {caller}) - set(tally.accounts))
    evidence.update({
        "accounts_without_findings": missing,
        "accounts": tally.account_rows(),
        "controls": tally.control_rows(),
        "suppressed_findings": sorted(
            tally.suppressed, key=lambda s: (s["control_id"], s["account_id"], s["region"] or "")),
    })
    evidence["summary"] = summarize(tally, missing, scope["reads_linked_regions"], not collector.failures)
    home = scope["aggregation_region"]
    if home and home != region and scope["region_linking_mode"] != "NO_REGIONS":
        evidence["summary"]["collection_complete"] = False
        raise CollectionError(f"Security Hub aggregates findings in {home}, so the findings read in {region} cover that "
                              f"Region only; set region to {home}", "bad_config")
    if not tally.totals:
        evidence["summary"]["collection_complete"] = False
        raise CollectionError(f"Security Hub has no active findings for {standard} in {region}; check that the "
                              "standard is enabled and that this is the administrator account and home Region",
                              "bad_config")
    if members == [] and not allow_single_account:
        evidence["summary"]["collection_complete"] = False
        raise CollectionError(
            f"Account {evidence['metadata']['account_id'] or 'unknown'} administers no Security Hub members in {region}, "
            "so the findings cover that account only; use the Security Hub administrator account, or set "
            "allow_single_account", "bad_config")


def main():
    logging.basicConfig(level=logging.INFO, format=f"%(asctime)s %(levelname)s {NAME} %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%S")
    logging.Formatter.converter = time.gmtime
    load_dotenv()
    profile = os.environ.get("AWS_PROFILE", "")
    region = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION") or ""
    standard = (os.environ.get("SECURITYHUB_STANDARD") or "").strip()

    allow_single_account = (os.environ.get("SECURITYHUB_ALLOW_SINGLE_ACCOUNT") or "").strip().lower() == "true"

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / f"{NAME}_{re.sub(r'[^A-Za-z0-9_-]', '_', standard)}.json"

    evidence = {
        "metadata": {
            "datetime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "profile": profile,
            "region": region,
            "account_id": None,
            "arn": None,
            "partial_failure": False,
            "api_failures": [],
        },
        "scope": {
            "standard": standard,
            "standards_ids": list(STANDARDS[standard][0]) if standard in STANDARDS else [],
            "consolidated_control_findings": None,
            "aggregation_region": None,
            "region_linking_mode": None,
            "aggregator_regions": None,
            "reads_linked_regions": None,
            "member_accounts": None,
            "allow_single_account": allow_single_account,
        },
        "summary": summarize(None, None, None, False),
        "accounts_without_findings": None,
        "accounts": None,
        "controls": None,
        "suppressed_findings": None,
    }
    collector = Collector()
    error = None
    try:
        if standard not in STANDARDS:
            raise CollectionError(f"standard must be one of {', '.join(STANDARDS)}, got {standard!r}", "bad_config")
        region, sts, collector.client = session_and_clients(profile, region)
        evidence["metadata"]["region"] = region
        try:
            identity = sts.get_caller_identity()
            evidence["metadata"]["account_id"] = identity.get("Account")
            evidence["metadata"]["arn"] = identity.get("Arn")
        except Exception as exc:
            collector.fail("GetCallerIdentity", exc)
        collect(collector, evidence, standard, region, allow_single_account)
    except CollectionError as exc:
        error = (str(exc), exc.code)
    except Exception as exc:
        error = (f"Security Hub collection: {describe(exc)}", classify([describe(exc)], default="internal_error"))

    evidence["metadata"]["api_failures"] = collector.failures
    evidence["metadata"]["partial_failure"] = bool(collector.failures or error)
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    logging.info("Evidence saved to %s", output)

    if collector.failures:
        first = collector.failures[0]
        error = (f"{len(collector.failures)} AWS call(s) failed; first: {first['operation']} -- {first['message']}",
                 classify([f["message"] or "" for f in collector.failures]))
    if error:
        report_failure(error[0], error[1])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

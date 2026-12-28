#!/usr/bin/env python3
"""AWS Config rule compliance and non-compliant resources across the accounts and regions of a Config aggregator."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

NAME = "aws_centralized_config_rules"
OUTPUT = f"{NAME}.json"
DETAIL_WORKERS = 8
# The API maximums.
RULE_COMPLIANCE_PAGE = 1000
SUMMARY_PAGE = 1000
DETAILS_PAGE = 100
COMPLIANCE_TYPES = ("COMPLIANT", "NON_COMPLIANT", "INSUFFICIENT_DATA", "NOT_APPLICABLE")
ACCOUNT_ID = re.compile(r"^\d{12}$")

# Same order and patterns as aws_classify_code in _shared/aws.sh: the most
# specific cause wins, whichever call failed first.
ERROR_CODES = (
    (r"ExpiredToken|InvalidClientTokenId|UnrecognizedClientException|SignatureDoesNotMatch|Unable to locate credentials"
     r"|The security token included in the request is (expired|invalid)|NoCredentialProviders|NoCredentialsError"
     r"|sso session .* is expired|Your session has expired|Token has expired", "auth_failed"),
    (r"AccessDenied|UnauthorizedOperation|not authorized to perform|AuthorizationError|explicit deny|\(403\)",
     "not_authorized"),
    (r"Throttling|ThrottlingException|TooManyRequests|RequestLimitExceeded|SlowDown|Rate exceeded|\(429\)",
     "rate_limited"),
    (r"Could not connect to the endpoint URL|EndpointConnectionError|ConnectTimeoutError|ReadTimeoutError"
     r"|Connection was closed|Name or service not known|[Tt]emporary failure in name resolution|\(50[34]\)",
     "target_unreachable"),
    (r"NoSuchConfigurationAggregator|InvalidParameterValue|ValidationError|ValidationException|Invalid region"
     r"|InvalidInput|NoRegionError|ProfileNotFound", "bad_config"),
)


class CollectionError(Exception):
    def __init__(self, message, code="partial_failure"):
        super().__init__(message)
        self.code = code


def classify(errors, default="partial_failure"):
    text = "\n".join(errors)
    for pattern, code in ERROR_CODES:
        if re.search(pattern, text, re.I):
            return code
    return default


def describe(exc):
    """One line of error text, led by the exception type so classify() sees botocore's NoRegionError and the like."""
    return " ".join(f"{type(exc).__name__}: {exc}".split())[:500]


def iso(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


class Collector:
    def __init__(self, client):
        self.client = client
        self.failures = []  # {operation, type, message}, in collection order

    def fail(self, operation, exc=None, message=None, into=None):
        (self.failures if into is None else into).append({
            "operation": operation,
            "type": type(exc).__name__ if exc is not None else "InvalidResponse",
            "message": describe(exc) if exc is not None else message,
        })

    def pages(self, operation, label, key, into=None, **params):
        """Every item under key across pages; True only if every page was read."""
        items, seen, page = [], set(), 1
        while True:
            try:
                response = getattr(self.client, operation)(**params)
            except Exception as exc:
                self.fail(f"{label} page {page}", exc, into=into)
                return items, False
            if not isinstance(response, dict) or not isinstance(response.get(key, []), list):
                self.fail(f"{label} page {page}", message=f"response has no {key} list", into=into)
                return items, False
            items.extend(response.get(key) or [])
            token = response.get("NextToken")
            if not token:
                return items, True
            if token in seen:
                self.fail(f"{label} page {page}", message="repeated NextToken", into=into)
                return items, False
            seen.add(token)
            params["NextToken"] = token
            page += 1

    def aggregators(self, name):
        params = {"ConfigurationAggregatorNames": [name]} if name else {}
        return self.pages("describe_configuration_aggregators", "DescribeConfigurationAggregators",
                          "ConfigurationAggregators", **params)

    def source_statuses(self, aggregator):
        return self.pages("describe_configuration_aggregator_sources_status",
                          "DescribeConfigurationAggregatorSourcesStatus", "AggregatedSourceStatusList",
                          ConfigurationAggregatorName=aggregator)

    def rule_compliance(self, aggregator, account_id):
        params = {"ConfigurationAggregatorName": aggregator, "Limit": RULE_COMPLIANCE_PAGE}
        if account_id:
            params["Filters"] = {"AccountId": account_id}
        return self.pages("describe_aggregate_compliance_by_config_rules", "DescribeAggregateComplianceByConfigRules",
                          "AggregateComplianceByConfigRules", **params)

    def account_summary(self, aggregator, account_id):
        params = {"ConfigurationAggregatorName": aggregator, "GroupByKey": "ACCOUNT_ID", "Limit": SUMMARY_PAGE}
        if account_id:
            params["Filters"] = {"AccountId": account_id}
        return self.pages("get_aggregate_config_rule_compliance_summary", "GetAggregateConfigRuleComplianceSummary",
                          "AggregateComplianceCounts", **params)

    def non_compliant_details(self, aggregator, rule):
        """Resource evaluations of one NON_COMPLIANT rule result, with its own failure list for thread safety."""
        failures = []
        items, _ = self.pages(
            "get_aggregate_compliance_details_by_config_rule",
            f"GetAggregateComplianceDetailsByConfigRule ({rule['config_rule_name']}, {rule['account_id']}, "
            f"{rule['region']})",
            "AggregateEvaluationResults", into=failures,
            ConfigurationAggregatorName=aggregator, ConfigRuleName=rule["config_rule_name"],
            AccountId=rule["account_id"], AwsRegion=rule["region"], ComplianceType="NON_COMPLIANT",
            Limit=DETAILS_PAGE)
        return items, failures


def select_aggregator(found, configured):
    """(aggregator, how it was chosen) or a CollectionError saying why none can be used."""
    if configured:
        match = [a for a in found if a.get("ConfigurationAggregatorName") == configured]
        if not match:
            raise CollectionError(f"Config aggregator {configured!r} not found in this account and region", "bad_config")
        return match[0], "configured"
    names = sorted(a.get("ConfigurationAggregatorName") or "" for a in found)
    if not found:
        raise CollectionError("No Config aggregator in this account and region; set aggregator_name or check "
                              "region and profile", "bad_config")
    if len(found) == 1:
        return found[0], "discovered"
    organization = [a for a in found if a.get("OrganizationAggregationSource")]
    if len(organization) == 1:
        return organization[0], "discovered"
    raise CollectionError(f"Several Config aggregators and no single organization aggregator ({', '.join(names)}); "
                          "set aggregator_name", "bad_config")


def aggregator_scope(aggregator):
    organization = aggregator.get("OrganizationAggregationSource")
    sources = [organization] if organization else aggregator.get("AccountAggregationSources") or []
    account_ids = None if organization else sorted({a for s in sources for a in s.get("AccountIds") or []})
    return {
        "aggregator_type": "organization" if organization else "account",
        "aggregator_account_ids": account_ids,
        "aggregator_all_regions": all(s.get("AllAwsRegions") for s in sources) if sources else False,
        "aggregator_regions": sorted({r for s in sources for r in s.get("AwsRegions") or []}),
    }


def rule_row(item):
    compliance = item.get("Compliance") or {}
    count = compliance.get("ComplianceContributorCount") or {}
    return {
        "config_rule_name": item.get("ConfigRuleName"),
        "account_id": item.get("AccountId"),
        "region": item.get("AwsRegion"),
        "compliance_type": compliance.get("ComplianceType") or "UNKNOWN",
        "non_compliant_resource_count": count.get("CappedCount"),
        "non_compliant_resource_count_cap_exceeded": count.get("CapExceeded"),
    }


def source_row(item):
    return {
        "source_id": item.get("SourceId"),
        "source_type": item.get("SourceType"),
        "region": item.get("AwsRegion"),
        "last_update_status": item.get("LastUpdateStatus"),
        "last_update_time": iso(item.get("LastUpdateTime")),
        "last_error_code": item.get("LastErrorCode"),
        "last_error_message": item.get("LastErrorMessage"),
    }


def relevant_sources(sources, target_account):
    """The sources that feed the reported scope: all of them, or for one account its own and the organization's."""
    if not target_account:
        return sources
    return [s for s in sources if s["source_type"] != "ACCOUNT" or s["source_id"] == target_account]


def resource_row(item):
    qualifier = ((item.get("EvaluationResultIdentifier") or {}).get("EvaluationResultQualifier")) or {}
    return {
        "config_rule_name": qualifier.get("ConfigRuleName"),
        "account_id": item.get("AccountId"),
        "region": item.get("AwsRegion"),
        "resource_type": qualifier.get("ResourceType"),
        "resource_id": qualifier.get("ResourceId"),
        "compliance_type": item.get("ComplianceType"),
        "annotation": item.get("Annotation"),
        "result_recorded_time": iso(item.get("ResultRecordedTime")),
        "config_rule_invoked_time": iso(item.get("ConfigRuleInvokedTime")),
    }


def account_rows(rules, counts):
    """Per account: rule results by compliance from the full rule list, beside AWS's capped summary."""
    by_account = {}
    for rule in rules:
        by_account.setdefault(rule["account_id"], Counter())[rule["compliance_type"]] += 1
    aws = {}
    for item in counts:
        summary = item.get("ComplianceSummary") or {}
        compliant = summary.get("CompliantResourceCount") or {}
        non_compliant = summary.get("NonCompliantResourceCount") or {}
        aws[item.get("GroupName")] = {
            "compliant_rules": compliant.get("CappedCount"),
            "compliant_rules_cap_exceeded": compliant.get("CapExceeded"),
            "non_compliant_rules": non_compliant.get("CappedCount"),
            "non_compliant_rules_cap_exceeded": non_compliant.get("CapExceeded"),
            "summary_timestamp": iso(summary.get("ComplianceSummaryTimestamp")),
        }
    return [
        {
            "account_id": account,
            "rule_results_by_compliance": {t: by_account.get(account, Counter()).get(t, 0) for t in COMPLIANCE_TYPES}
            | {t: n for t, n in by_account.get(account, Counter()).items() if t not in COMPLIANCE_TYPES},
            "aws_summary": aws.get(account),
        }
        for account in sorted(set(by_account) | {a for a in aws if a})
    ]


def summarize(rules, resources, accounts, complete, sources=None, missing_accounts=None):
    by_type = Counter(rule["compliance_type"] for rule in rules)
    breakdown = {t: by_type.get(t, 0) for t in COMPLIANCE_TYPES} | {
        t: n for t, n in by_type.items() if t not in COMPLIANCE_TYPES}
    decided = breakdown["COMPLIANT"] + breakdown["NON_COMPLIANT"]
    return {
        "total_rule_results": len(rules),
        "distinct_rules": len({rule["config_rule_name"] for rule in rules}),
        "accounts_evaluated": len({rule["account_id"] for rule in rules}),
        "regions_evaluated": len({rule["region"] for rule in rules}),
        "rule_results_by_compliance": breakdown,
        "rule_compliance_percentage": round(100 * breakdown["COMPLIANT"] / decided, 2) if decided else None,
        "accounts_with_non_compliant_rules": sum(
            1 for a in accounts if a["rule_results_by_compliance"]["NON_COMPLIANT"]),
        "non_compliant_resources": len(resources),
        "aggregator_sources": len(sources) if sources is not None else None,
        "unhealthy_aggregator_sources": (
            sum(1 for s in sources if s["last_update_status"] != "SUCCEEDED") if sources is not None else None),
        "source_accounts_without_rule_results": len(missing_accounts) if missing_accounts is not None else None,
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
        raise CollectionError("No region: set region to the Region that hosts the Config aggregator", "bad_config")
    # Adaptive: the detail workers share this client, so its rate limiter slows them all when Config throttles.
    config = Config(region_name=region, retries={"mode": "adaptive", "max_attempts": 8},
                    connect_timeout=30, read_timeout=120, max_pool_connections=DETAIL_WORKERS + 2)
    return region, session.client("sts", config=config), session.client("config", config=config)


def collect(collector, evidence, configured, target_account):
    found, ok = collector.aggregators(configured)
    if not ok:
        return
    aggregator, selection = select_aggregator(found, configured)
    name = aggregator.get("ConfigurationAggregatorName")
    scope = evidence["scope"]
    scope.update({
        "aggregator_name": name,
        "aggregator_arn": aggregator.get("ConfigurationAggregatorArn"),
        "aggregator_selection": selection,
    } | aggregator_scope(aggregator))
    if target_account and scope["aggregator_account_ids"] is not None \
            and target_account not in scope["aggregator_account_ids"]:
        raise CollectionError(f"target_account_id {target_account} is not a source of aggregator {name}", "bad_config")

    statuses, statuses_ok = collector.source_statuses(name)
    sources = relevant_sources(
        sorted((source_row(i) for i in statuses),
               key=lambda s: (s["source_type"] or "", s["source_id"] or "", s["region"] or "")),
        target_account) if statuses_ok else None

    items, _ = collector.rule_compliance(name, target_account)
    rules = sorted((rule_row(i) for i in items),
                   key=lambda r: (r["account_id"] or "", r["region"] or "", r["config_rule_name"] or ""))
    counts, _ = collector.account_summary(name, target_account)

    failing = [r for r in rules if r["compliance_type"] == "NON_COMPLIANT"]
    resources = []
    with ThreadPoolExecutor(max_workers=DETAIL_WORKERS) as pool:
        for items, failures in pool.map(lambda r: collector.non_compliant_details(name, r), failing):
            resources.extend(resource_row(i) for i in items)
            collector.failures.extend(failures)

    accounts = account_rows(rules, counts)
    # Only an account aggregator names its accounts; an organization aggregator's gaps show in its source status.
    expected = scope["aggregator_account_ids"]
    if expected is not None and target_account:
        expected = [target_account]
    missing = None if expected is None else sorted(set(expected) - {r["account_id"] for r in rules})

    problems = []
    if sources is not None:
        unhealthy = [s for s in sources if s["last_update_status"] != "SUCCEEDED"]
        if not sources:
            problems.append(f"aggregator {name} reports no source status")
        elif unhealthy:
            first = unhealthy[0]
            problems.append(f"{len(unhealthy)} of {len(sources)} aggregator source(s) not SUCCEEDED; first: "
                            f"{first['source_type']} {first['source_id']} in {first['region']} is "
                            f"{first['last_update_status']}"
                            + (f" ({first['last_error_code']})" if first["last_error_code"] else ""))
    if missing:
        problems.append(f"{len(missing)} source account(s) of aggregator {name} have no rule results: "
                        + ", ".join(missing))

    evidence.update({
        "aggregator_sources": sources,
        "source_accounts_without_rule_results": missing,
        "account_summaries": accounts,
        "rules": rules,
        "insufficient_data_rules": [r for r in rules if r["compliance_type"] == "INSUFFICIENT_DATA"],
        "non_compliant_resources": resources,
    })
    evidence["summary"] = summarize(rules, resources, accounts, not collector.failures and not problems,
                                    sources, missing)
    if not rules and not collector.failures:
        raise CollectionError(f"Aggregator {name} returned no Config rule results"
                              + (f" for account {target_account}" if target_account else ""), "bad_config")
    if problems:
        raise CollectionError("Evidence does not cover every source: " + "; ".join(problems),
                              classify([f["message"] or "" for f in collector.failures]) if collector.failures
                              else "partial_failure")


def main():
    logging.basicConfig(level=logging.INFO, format=f"%(asctime)s %(levelname)s {NAME} %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%S")
    logging.Formatter.converter = time.gmtime
    load_dotenv()
    profile = os.environ.get("AWS_PROFILE", "")
    region = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION") or ""
    configured = (os.environ.get("CENTRAL_CONFIG_RULES_AGGREGATOR") or "").strip()
    target_account = (os.environ.get("CENTRAL_CONFIG_RULES_ACCOUNT_ID") or "").strip()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / OUTPUT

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
            "aggregator_name": configured or None,
            "aggregator_arn": None,
            "aggregator_selection": "configured" if configured else "discovered",
            "aggregator_region": region or None,
            "caller_account_id": None,
            "target_account_id": target_account or None,
            "account_scope": "single_account" if target_account else "all_accounts",
        },
        "summary": summarize([], [], [], False),
        "aggregator_sources": None,
        "source_accounts_without_rule_results": None,
        "account_summaries": [],
        "rules": [],
        "insufficient_data_rules": [],
        "non_compliant_resources": [],
    }
    collector = Collector(None)
    error = None
    try:
        if target_account and not ACCOUNT_ID.match(target_account):
            raise CollectionError(f"target_account_id must be a 12-digit AWS account ID, got {target_account!r}",
                                  "bad_config")
        region, sts, collector.client = session_and_clients(profile, region)
        evidence["metadata"]["region"] = evidence["scope"]["aggregator_region"] = region
        try:
            identity = sts.get_caller_identity()
            evidence["metadata"]["account_id"] = evidence["scope"]["caller_account_id"] = identity.get("Account")
            evidence["metadata"]["arn"] = identity.get("Arn")
        except Exception as exc:
            collector.fail("GetCallerIdentity", exc)
        collect(collector, evidence, configured, target_account)
    except CollectionError as exc:
        error = (str(exc), exc.code)
    except Exception as exc:
        # A code error, not an AWS failure, unless the text says otherwise.
        error = (f"AWS Config collection: {describe(exc)}", classify([describe(exc)], default="internal_error"))

    meta = evidence["metadata"]
    meta["api_failures"] = collector.failures
    meta["partial_failure"] = bool(collector.failures or error)
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    logging.info("Evidence saved to %s", output)

    if error:
        report_failure(error[0], error[1])
        return 1
    if collector.failures:
        first = collector.failures[0]
        report_failure(f"{len(collector.failures)} AWS call(s) failed; first: {first['operation']} -- "
                       f"{first['message']}", classify([f["message"] or "" for f in collector.failures]))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

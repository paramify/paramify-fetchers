#!/usr/bin/env python3
"""Cloud Monitoring uptime checks in one project, with the alerting policies and notification channels that watch each."""

import logging
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    Collector,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    dig,
    first,
    list_all,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_monitoring_uptime_checks")

# Every method called here accepts Monitoring's read-only scope.
SCOPES = ["https://www.googleapis.com/auth/monitoring.read"]

# monitoring.googleapis.com/uptime_check/<metric> in a filter or MQL, monitoring_googleapis_com:uptime_check_<metric> in PromQL.
_UPTIME_METRIC = re.compile(r"(?:monitoring\.googleapis\.com/uptime_check/|monitoring_googleapis_com:uptime_check_)([a-z_]+)")
# The metric that says whether a check passed. The others (latency, certificate expiry) do not report an outage.
AVAILABILITY_METRIC = "check_passed"

# The condition kinds that compare the metric's values, so they can fire when a check fails. An absence condition
# fires when data stops, and a failing check keeps writing check_passed points; a denominator is not what is compared.
ALERTING_KINDS = ("threshold", "mql", "promql")

_OPERATOR = r"\s*(=~|!~|!=|==|=|:)\s*"
_CHECK_ID_CLAUSE = re.compile(r"check_id[\"']?" + _OPERATOR)
_NEGATED = re.compile(r"\bnot\s*\(?\s*[\w.]*$", re.IGNORECASE)
_NOT_OPENS_GROUP = re.compile(r"(?:\bnot|!)\s*$", re.IGNORECASE)
# Tests on anything but the metric type and the check id: resource.type, metric.labels.K, resource.labels.K,
# metadata.*, group.id and project in a filter; metric.K and resource.K in MQL; bare label names inside {} in PromQL.
_DOTTED_TEST = re.compile(r"\b((?:metric|resource|metadata|group)\.[\w.]+|project)" + _OPERATOR)
_BRACES = re.compile(r"\{[^{}]*\}")
_BARE_TEST = re.compile(r"(?<![\w.])(\w+)\s*(=~|!~|!=|=)\s*")
_MQL_FETCH = re.compile(r"\bfetch\s+([a-z][a-z0-9_]*)")
_MQL_ABSENT = re.compile(r"\babsent_for\b")
_PROMQL_ABSENT = re.compile(r"\babsent(?:_over_time)?\s*\(")
# The monitored resource types the time series of a group check or a synthetic monitor are written under.
_GROUP_RESOURCE_TYPES = {"INSTANCE": ["gce_instance", "aws_ec2_instance"], "AWS_ELB_LOAD_BALANCER": ["aws_elb_load_balancer"]}
_QUOTED = re.compile(r"""(["'])(.*?)\1""")
_FUNCTION = re.compile(r"([A-Za-z_.]+)\s*\(")
_FUNCTION_KINDS = {
    "one_of": "equals",
    "starts_with": "prefix",
    "ends_with": "suffix",
    "has_substring": "substring",
    "monitoring.regex.full_match": "regex",
}
PROTOCOLS = ("HTTPS", "HTTP", "TCP", "SYNTHETIC", "UNKNOWN")


# --- pure transforms ---

def duration_seconds(value) -> int | None:
    """Seconds of a REST duration such as "60s", or None when absent or unreadable."""
    match = re.fullmatch(r"(\d+)(?:\.\d+)?s", str(value or ""))
    return int(match.group(1)) if match else None


def _negated(text: str, position: int) -> bool:
    """True when the test at `position` sits under a NOT: right before it, or before a group that holds it."""
    before = _QUOTED.sub(lambda quoted: " " * len(quoted.group(0)), text[:position])
    if _NEGATED.search(before):
        return True
    depth = 0
    for index in range(len(before) - 1, -1, -1):
        if before[index] == ")":
            depth += 1
        elif before[index] == "(":
            if depth:
                depth -= 1
            elif _NOT_OPENS_GROUP.search(before[:index]):
                return True
    return False


def _clause_selectors(text: str, clause: re.Match) -> list[tuple[str, str]]:
    """What one `name operator value` test accepts, as (kind, value). The operator is the clause's last group."""
    operator, rest = clause.group(clause.lastindex), text[clause.end():]
    quoted = _QUOTED.match(rest)
    function = _FUNCTION.match(rest)
    if operator in ("!=", "!~") or _negated(text, clause.start()):
        return [("other", operator)]
    if quoted:
        return [({"=~": "regex", ":": "substring"}.get(operator, "equals"), quoted.group(2))]
    if function and function.group(1) in _FUNCTION_KINDS:
        kind = _FUNCTION_KINDS[function.group(1)]
        arguments = rest[function.end():]
        if kind == "equals":
            arguments = arguments.split(")", 1)[0]
        values = [m.group(2) for m in _QUOTED.finditer(arguments)]
        return [(kind, v) for v in (values if kind == "equals" else values[:1])] or [("other", function.group(1))]
    return [("other", operator)]


def check_id_selectors(text) -> list[tuple[str, str]]:
    """The check_id tests in one filter or query, as (kind, value): equals, regex, prefix, suffix, substring or other.

    `other` is a test this fetcher can't decide, such as a negation.
    """
    text = str(text or "")
    return [selector for clause in _CHECK_ID_CLAUSE.finditer(text) for selector in _clause_selectors(text, clause)]


def scope_tests(text) -> dict[tuple[str, str], list[tuple[str, str]]]:
    """The tests in one filter or query besides the metric type and the check id, as {(scope, name): selectors}.

    The scope is resource_type, resource_label, label (a PromQL label, which may be a metric or a resource label) or
    other (a metric label, metadata, a group or a project, which the check's configuration cannot answer).
    """
    text = str(text or "")
    quoted = [match.span() for match in _QUOTED.finditer(text)]
    tests: dict[tuple[str, str], list[tuple[str, str]]] = {}

    def outside_quotes(position: int) -> bool:
        return not any(start < position < end for start, end in quoted)

    for fetch in _MQL_FETCH.finditer(text):
        if outside_quotes(fetch.start()):
            tests.setdefault(("resource_type", "fetch"), []).append(("equals", fetch.group(1)))
    for clause in _DOTTED_TEST.finditer(text):
        name = clause.group(1)
        if not outside_quotes(clause.start()) or name == "metric.type" or name.rsplit(".", 1)[-1] == "check_id":
            continue
        scope = "resource_type" if name == "resource.type" else "resource_label" if name.startswith("resource.") else "other"
        tests.setdefault((scope, name), []).extend(_clause_selectors(text, clause))
    for braces in _BRACES.finditer(text):
        for clause in _BARE_TEST.finditer(text, braces.start(), braces.end()):
            name = clause.group(1)
            if not outside_quotes(clause.start()) or name in ("check_id", "__name__"):
                continue
            scope = "resource_type" if name == "monitored_resource" else "label"
            tests.setdefault((scope, name), []).extend(_clause_selectors(text, clause))
    return tests


def metric_resource_types(check: dict) -> list[str]:
    """The monitored resource types a check's time series are written under; empty when that is not known."""
    target_type = check.get("target_type")
    if target_type == "resource_group":
        return _GROUP_RESOURCE_TYPES.get(check.get("resource_group_type"), [])
    if target_type == "synthetic_monitor":
        return ["cloud_run_revision"]
    return [target_type] if target_type else []


def scope_verdict(text, check: dict) -> str:
    """Whether the tests besides the check id let this check's time series through: selects, excludes or undecided.

    A resource type is held against the check's, a resource label against the check's monitored resource labels.
    Tests of one name are alternatives. Any other test, or a label the check does not carry, is undecided.
    """
    verdict = "selects"
    for (scope, name), selectors in scope_tests(text).items():
        if scope == "resource_type":
            values = metric_resource_types(check)
        elif scope in ("resource_label", "label"):
            value = (check.get("target_labels") or {}).get(name.rsplit(".", 1)[-1])
            values = [value] if isinstance(value, str) else []
        else:
            values = []
        if not values or any(kind == "other" for kind, _value in selectors):
            verdict = "undecided"
        elif not any(selector_matches(selector, value) for selector in selectors for value in values):
            return "excludes"
    return verdict


def selector_matches(selector: tuple[str, str], check_id: str) -> bool:
    kind, value = selector
    if kind == "equals":
        return value == check_id
    if kind == "prefix":
        return check_id.startswith(value)
    if kind == "suffix":
        return check_id.endswith(value)
    if kind == "substring":
        return value in check_id
    if kind == "regex":
        try:
            return re.fullmatch(value, check_id) is not None
        except re.error:
            return False
    return False


def uptime_condition(text, kind: str = "threshold") -> dict | None:
    """What one condition filter or query says about uptime checks, or None when it names no uptime-check metric."""
    metrics = sorted(set(_UPTIME_METRIC.findall(str(text or ""))))
    if not metrics:
        return None
    selectors = check_id_selectors(text)
    tests = scope_tests(text)
    return {
        "filter": text,
        "kind": kind,
        "uptime_metrics": metrics,
        "names_check_id": bool(selectors),
        "undecided_check_id_test": any(how == "other" for how, _value in selectors),
        "resource_types": sorted({value for (scope, _name), found in tests.items() if scope == "resource_type"
                                  for how, value in found if how == "equals"}),
        "other_label_tests": sorted({name for scope, name in tests if scope != "resource_type"}),
    }


def condition_sources(policy: dict) -> list[tuple[str, str]]:
    """(kind, text) for every metric filter and query of a policy's conditions: threshold, denominator, absent, mql
    or promql. A query that tests for missing data is absent. Log-match and SQL conditions read logs, not metrics."""
    sources = []
    for condition in first(policy, "conditions") or []:
        for kind, path in (
            ("threshold", ("conditionThreshold", "filter")),
            ("denominator", ("conditionThreshold", "denominatorFilter")),
            ("absent", ("conditionAbsent", "filter")),
            ("mql", ("conditionMonitoringQueryLanguage", "query")),
            ("promql", ("conditionPrometheusQueryLanguage", "query")),
        ):
            value = dig(condition, *path)
            if not value:
                continue
            if (kind == "mql" and _MQL_ABSENT.search(str(value))) or (kind == "promql" and _PROMQL_ABSENT.search(str(value))):
                kind = "absent"
            sources.append((kind, value))
    return sources


def condition_texts(policy: dict) -> list[str]:
    """Every metric filter and query of a policy's conditions."""
    return [text for _kind, text in condition_sources(policy)]


def channel_record(channel: dict) -> dict:
    """Normalize one NotificationChannel. Its labels hold addresses and tokens, so they are left out."""
    enabled = first(channel, "enabled")
    status = first(channel, "verificationStatus")
    return {
        "name": basename(first(channel, "name")),
        "resource_name": first(channel, "name"),
        "type": first(channel, "type"),
        "display_name": first(channel, "displayName"),
        "enabled": enabled,
        "verification_status": status,
        "usable": enabled is not False and status != "UNVERIFIED",
    }


def alert_policy_record(policy: dict, channels: list[dict]) -> dict:
    """Normalize one AlertPolicy, keeping only its conditions on uptime-check metrics."""
    # By channel id: a policy may spell the project by number where the channel list spells it by id.
    by_id = {c["name"]: c for c in channels}
    referenced = sorted(basename(name) for name in first(policy, "notificationChannels") or [] if isinstance(name, str) and name)
    found = [by_id[channel_id] for channel_id in referenced if channel_id in by_id]
    conditions = [c for c in (uptime_condition(text, kind) for kind, text in condition_sources(policy)) if c]
    return {
        "name": basename(first(policy, "name")),
        "resource_name": first(policy, "name"),
        "display_name": first(policy, "displayName"),
        "enabled": first(policy, "enabled"),
        "invalid": first(policy, "validity") is not None,
        "combiner": first(policy, "combiner"),
        "severity": first(policy, "severity"),
        "condition_count": len(first(policy, "conditions") or []),
        "uptime_conditions": conditions,
        "watches_uptime": bool(conditions),
        "notification_channels": referenced,
        "notification_channel_count": len(referenced),
        "usable_notification_channel_count": sum(1 for c in found if c["usable"]),
        "notification_channel_types": sorted({c["type"] for c in found if c["type"]}),
    }


def _status_code(code: dict) -> str:
    value = first(code, "statusValue")
    return str(value) if value is not None else str(first(code, "statusClass") or "")


def uptime_check_record(config: dict) -> dict:
    """Normalize one UptimeCheckConfig. Passwords, header values, the request body, matcher content and the query
    string of the path (it can carry a key or a token) are left out."""
    name = first(config, "name")
    http = first(config, "httpCheck")
    path = first(http, "path")
    tcp = first(config, "tcpCheck")
    synthetic = first(config, "syntheticMonitor")
    resource = first(config, "monitoredResource")
    group = first(config, "resourceGroup")
    matchers = first(config, "contentMatchers") or []

    if http is not None:
        protocol = "HTTPS" if first(http, "useSsl") else "HTTP"
    elif tcp is not None:
        protocol = "TCP"
    elif synthetic is not None:
        protocol = "SYNTHETIC"
    else:
        protocol = "UNKNOWN"

    if resource is not None:
        target_type = first(resource, "type")
    elif group is not None:
        target_type = "resource_group"
    elif synthetic is not None:
        target_type = "synthetic_monitor"
    else:
        target_type = None

    if first(http, "authInfo") is not None:
        authentication = "basic"
    elif first(http, "serviceAgentAuthentication") is not None:
        authentication = "service_agent_token"
    else:
        authentication = None

    return {
        "check_id": basename(name),
        "resource_name": name,
        "display_name": first(config, "displayName"),
        "disabled": bool(first(config, "disabled")),
        "target_type": target_type,
        "target_host": dig(resource, "labels", "host"),
        "target_labels": first(resource, "labels") or {},
        "resource_group_id": first(group, "groupId"),
        "resource_group_type": first(group, "resourceType"),
        "synthetic_monitor_function": dig(synthetic, "cloudFunctionV2", "name"),
        "protocol": protocol,
        "path": path.split("?", 1)[0] if isinstance(path, str) else path,
        "path_has_query": isinstance(path, str) and "?" in path,
        "port": first(http, "port") if http is not None else first(tcp, "port"),
        "request_method": first(http, "requestMethod"),
        "validates_ssl": bool(first(http, "validateSsl")) if protocol == "HTTPS" else None,
        "accepted_status_codes": sorted(_status_code(c) for c in first(http, "acceptedResponseStatusCodes") or []),
        "authentication": authentication,
        "header_names": sorted(first(http, "headers") or {}),
        "headers_masked": bool(first(http, "maskHeaders")),
        "has_request_body": bool(first(http, "body")),
        "period": first(config, "period"),
        "period_seconds": duration_seconds(first(config, "period")),
        "timeout": first(config, "timeout"),
        "timeout_seconds": duration_seconds(first(config, "timeout")),
        "selected_regions": sorted(first(config, "selectedRegions") or []),
        "checker_type": first(config, "checkerType"),
        "private": first(config, "checkerType") == "VPC_CHECKERS" or bool(first(config, "isInternal")),
        "has_content_matcher": any(first(m, "content") for m in matchers),
        "content_matcher_types": sorted({first(m, "matcher") for m in matchers if first(m, "matcher")}),
        "log_check_failures": bool(first(config, "logCheckFailures")),
        "user_labels": first(config, "userLabels") or {},
    }


def policies_watching(check: dict, policies: list[dict]) -> list[dict]:
    """The policies with an uptime condition that selects this check: by its id, by a pattern, or by naming no id.

    A condition whose resource type or resource label test leaves the check out does not select it. One that names
    no check id selects it only when every other test it makes can be decided from the check's configuration.
    """
    check_id = check.get("check_id") or ""
    watching = []
    for policy in policies:
        matched: list[tuple[str, list[str], str]] = []
        for condition in policy["uptime_conditions"]:
            scope = scope_verdict(condition["filter"], check)
            if scope == "excludes":
                continue
            selectors = check_id_selectors(condition["filter"])
            if not selectors:
                if scope == "undecided":
                    continue
                how = "all_checks"
            elif any(kind == "equals" and selector_matches((kind, value), check_id) for kind, value in selectors):
                how = "check_id"
            elif any(selector_matches(selector, check_id) for selector in selectors):
                how = "check_id_pattern"
            else:
                continue
            matched.append((how, condition["uptime_metrics"], condition.get("kind", "threshold")))
        if not matched:
            continue
        # How the check is matched is read from the conditions that can fire on a failed check when there are any.
        on_availability = [how for how, metrics, kind in matched if AVAILABILITY_METRIC in metrics and kind in ALERTING_KINDS]
        watches_availability = bool(on_availability)
        hows = on_availability or [how for how, _metrics, _kind in matched]
        watching.append({
            "name": policy["name"],
            "display_name": policy["display_name"],
            "matched_by": next(how for how in ("check_id", "check_id_pattern", "all_checks") if how in hows),
            "uptime_metrics": sorted({m for _how, metrics, _kind in matched for m in metrics}),
            "watches_availability": watches_availability,
            "enabled": policy["enabled"],
            "invalid": policy["invalid"],
            "notification_channel_count": policy["notification_channel_count"],
            "usable_notification_channel_count": policy["usable_notification_channel_count"],
            "alerts": bool(
                watches_availability and policy["enabled"] is True and not policy["invalid"]
                and policy["usable_notification_channel_count"] > 0
            ),
        })
    return sorted(watching, key=lambda p: p["name"] or "")


def alerting_status(check: dict, policies: list[dict] | None) -> dict:
    """The alerting fields of one check record. None when the policies or the channels could not be read."""
    if policies is None:
        return {"alert_policies": None, "alert_policy_count": None, "alerted": None, "alerted_by_check_id": None}
    watching = policies_watching(check, policies)
    return {
        "alert_policies": watching,
        "alert_policy_count": len(watching),
        "alerted": any(p["alerts"] for p in watching),
        "alerted_by_check_id": any(p["alerts"] and p["matched_by"] == "check_id" for p in watching),
    }


def summarize(
    checks: list[dict],
    policies: list[dict] | None,
    *,
    total_alert_policies: int | None = None,
    total_notification_channels: int | None = None,
    api_readable: bool = True,
) -> dict:
    """`checks` carry their alerting_status fields; `policies` are the ones that watch an uptime metric."""
    known = api_readable and policies is not None
    https = [c for c in checks if c["protocol"] == "HTTPS"]
    periods = [c["period_seconds"] for c in checks if c["period_seconds"] is not None]
    alerted = [c for c in checks if c["alerted"]]
    not_alerted = [c for c in checks if not c["alerted"]]
    watched_ids = {p["name"] for c in checks for p in c["alert_policies"] or []}
    return {
        "monitoring_api_readable": api_readable,
        "alert_policies_readable": known,
        "total_uptime_checks": len(checks),
        "disabled_uptime_checks": sum(1 for c in checks if c["disabled"]),
        "checks_by_protocol": {p: sum(1 for c in checks if c["protocol"] == p) for p in PROTOCOLS},
        "private_uptime_checks": sum(1 for c in checks if c["private"]),
        "https_checks_validating_ssl": sum(1 for c in https if c["validates_ssl"]),
        "https_checks_not_validating_ssl": sum(1 for c in https if not c["validates_ssl"]),
        "checks_with_content_matcher": sum(1 for c in checks if c["has_content_matcher"]),
        "longest_period_seconds": max(periods) if periods else None,
        "total_alert_policies": total_alert_policies if known else None,
        "total_notification_channels": total_notification_channels if known else None,
        "uptime_alert_policies": len(policies) if known else None,
        "enabled_uptime_alert_policies": sum(1 for p in policies if p["enabled"] is True) if known else None,
        "uptime_alert_policies_matching_no_check": (
            sum(1 for p in policies if p["name"] not in watched_ids) if known else None
        ),
        "checks_with_alerting": len(alerted) if known else None,
        "checks_without_alerting": len(not_alerted) if known else None,
        "checks_without_alerting_names": (
            sorted(c["display_name"] or c["check_id"] or "" for c in not_alerted) if known else None
        ),
        "alerting_percentage": coverage_percentage(len(alerted), len(checks)) if known else None,
        "checks_alerted_by_check_id": sum(1 for c in checks if c["alerted_by_check_id"]) if known else None,
        "checks_with_no_alert_policy": sum(1 for c in checks if not c["alert_policies"]) if known else None,
    }


# --- collection ---

def collect_monitoring(project, creds, collector: Collector):
    """(uptime checks, alert policies, notification channels) as the API returns them.

    The checks are None when Monitoring could not be listed, and each of the other two is None when its call failed.
    """
    api: dict = {}
    parent = f"projects/{project}"

    def _checks():
        api["projects"] = rest_service("monitoring", "v3", creds).projects()
        configs = api["projects"].uptimeCheckConfigs()
        return list_all(lambda token: configs.list(parent=parent, pageToken=token), "uptimeCheckConfigs")

    checks = collector.guard("monitoring.projects.uptimeCheckConfigs.list", _checks, tolerate=service_disabled)
    if checks is None:
        return None, None, None

    def _policies():
        policies = api["projects"].alertPolicies()
        return list_all(lambda token: policies.list(name=parent, pageToken=token), "alertPolicies")

    def _channels():
        channels = api["projects"].notificationChannels()
        return list_all(lambda token: channels.list(name=parent, pageToken=token), "notificationChannels")

    policies = collector.guard("monitoring.projects.alertPolicies.list", _policies)
    channels = collector.guard("monitoring.projects.notificationChannels.list", _channels)
    return checks, policies, channels


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    raw_checks = raw_policies = raw_channels = None
    if project and creds is not None:
        raw_checks, raw_policies, raw_channels = collect_monitoring(project, creds, collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    # A policy is judged by its channels, so the verdicts need both lists.
    policies = channels = None
    if raw_policies is not None and raw_channels is not None:
        all_channels = [channel_record(c) for c in raw_channels]
        policies = [p for p in (alert_policy_record(p, all_channels) for p in raw_policies) if p["watches_uptime"]]
        policies.sort(key=lambda p: p["resource_name"] or "")
        referenced = {name for p in policies for name in p["notification_channels"]}
        channels = sorted((c for c in all_channels if c["name"] in referenced), key=lambda c: c["resource_name"] or "")

    checks = [uptime_check_record(c) for c in raw_checks or []]
    checks = sorted(({**c, **alerting_status(c, policies)} for c in checks), key=lambda c: c["resource_name"] or "")

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"uptime_checks": checks, "alert_policies": policies or [], "notification_channels": channels or []},
        summary=summarize(
            checks,
            policies,
            total_alert_policies=len(raw_policies or []),
            total_notification_channels=len(raw_channels or []),
            api_readable=raw_checks is not None,
        ),
    )

    filename = f"gcp_monitoring_uptime_checks_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

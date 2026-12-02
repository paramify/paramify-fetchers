#!/usr/bin/env python3
"""Customer-facing availability: Application Insights availability tests and their results, and Standard load balancers' data-path and health-probe availability."""

import html
import logging
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_common import Collector, arm_id_key, resource_group_from_id  # noqa: E402
from azure_rest import bounded_int_config, run_subscription  # noqa: E402
from resource_exclusions import ResourceExclusions  # noqa: E402

NAME = "azure_endpoint_availability"
logger = logging.getLogger(NAME)

WEBTESTS_API = "2022-06-15"
NETWORK_API = "2023-09-01"
METRICS_API = "2023-10-01"
AVAILABILITY_METRIC = "availabilityResults/availabilityPercentage"
DATA_PATH_METRIC = "VipAvailability"
HEALTH_PROBE_METRIC = "DipAvailability"

LOOKBACK_ENV = "AZURE_ENDPOINT_AVAILABILITY_LOOKBACK_DAYS"
TARGET_ENV = "AZURE_AVAILABILITY_TARGET_PERCENTAGE"
DEFAULT_LOOKBACK_DAYS = 7
MAX_LOOKBACK_DAYS = 30
EXPECTED_ENV = "AZURE_EXPECTED_ENDPOINTS"

READ, ERROR, NOT_APPLICABLE = "read", "error", "not_applicable"
LB_METRICS = ("data_path", "health_probe")


# --- pure transforms ---

def component_of(tags: Optional[Dict[str, str]]) -> Optional[str]:
    """The Application Insights component a web test reports to, from its hidden-link tag."""
    for key, value in (tags or {}).items():
        if key.lower().startswith("hidden-link:") and (value or "").lower() == "resource":
            return key.split(":", 1)[1]
    return None


def status_code(value: Any) -> Optional[int]:
    """An HTTP status code from 100 to 599, or None; a test with 0 or no code does not check the status."""
    try:
        code = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return code if 100 <= code <= 599 else None


def validation(props: Dict[str, Any]) -> Dict[str, Any]:
    """What a test checks beyond reachability: standard tests carry ValidationRules; classic ping tests carry rules in their XML.
    A test with IgnoreHttpStatusCode set keeps its expected code in the evidence but does not check the status code."""
    rules = props.get("ValidationRules")
    if isinstance(rules, dict):
        content = ((rules.get("ContentValidation") or {}).get("ContentMatch") or "").strip()
        code = status_code(rules.get("ExpectedHttpStatusCode"))
        ignored = str(rules.get("IgnoreHttpStatusCode", False)).strip().lower() == "true"
        return {"checks_status_code": code is not None and not ignored, "expected_status_code": code,
                "checks_content": bool(content), "checks_ssl": bool(rules.get("SSLCheck"))}
    xml = ((props.get("Configuration") or {}).get("WebTest") or "")
    if xml:
        request = re.search(r'<Request\b[^>]*>', xml)
        attrs = request.group(0) if request else ""
        found = re.search(r'ExpectedHttpStatusCode="(\d+)"', attrs)
        code = status_code(found.group(1) if found else None)
        ignored = re.search(r'IgnoreHttpStatusCode="true"', attrs, re.IGNORECASE) is not None
        return {"checks_status_code": code is not None and not ignored, "expected_status_code": code,
                "checks_content": "ValidationRuleFindText" in xml and bool(re.search(r'Name="FindText" Value="[^"]+"', xml)),
                "checks_ssl": False}
    return {"checks_status_code": False, "expected_status_code": None, "checks_content": False, "checks_ssl": False}


def classic_url(props: Dict[str, Any]) -> Optional[str]:
    """A classic URL ping test keeps its URL in the Url attribute of the Request element of its WebTest XML."""
    xml = ((props.get("Configuration") or {}).get("WebTest") or "")
    found = re.search(r'<Request\b[^>]*\bUrl="([^"]+)"', xml)
    return html.unescape(found.group(1)) if found else None


def test_record(raw: Dict[str, Any]) -> Dict[str, Any]:
    props = raw.get("properties") or {}
    request = props.get("Request") or {}
    return {**validation(props),
        "id": raw.get("id"),
        "name": raw.get("name"),
        "test_name": props.get("Name") or raw.get("name"),
        "resource_group": resource_group_from_id(raw.get("id")),
        "location": raw.get("location"),
        "kind": (props.get("Kind") or raw.get("kind") or "").lower() or None,
        "enabled": bool(props.get("Enabled")),
        "url": request.get("RequestUrl") or classic_url(props),
        "frequency_seconds": props.get("Frequency"),
        "locations": len(props.get("Locations") or []),
        "component_id": component_of(raw.get("tags")),
    }


def load_balancer_record(raw: Dict[str, Any]) -> Dict[str, Any]:
    props = raw.get("properties") or {}
    frontends = props.get("frontendIPConfigurations") or []
    return {
        "id": raw.get("id"),
        "name": raw.get("name"),
        "resource_group": resource_group_from_id(raw.get("id")),
        "location": raw.get("location"),
        "sku": (raw.get("sku") or {}).get("name"),
        "standard": ((raw.get("sku") or {}).get("name") or "").lower() == "standard",
        "public": any((f.get("properties") or {}).get("publicIPAddress") for f in frontends),
        "frontends": len(frontends),
        # Data-path availability is measured on load-balancing rules and health-probe status on probes: a load balancer
        # without them (an outbound-only one, say) reports no data for that metric, which is not a gap in measurement.
        "load_balancing_rules": len(props.get("loadBalancingRules") or []),
        "inbound_nat_rules": len(props.get("inboundNatRules") or []),
        "probes": len(props.get("probes") or []),
    }


def hourly_points(metrics: List[Dict[str, Any]], name: str) -> List[Tuple[str, float]]:
    """(time, average) for every hour with data, across the metric's series."""
    points: Dict[str, List[float]] = {}
    for metric in metrics or []:
        if ((metric.get("name") or {}).get("value") or "").lower() != name.lower():
            continue
        for series in metric.get("timeseries") or []:
            for p in series.get("data") or []:
                if p.get("average") is not None:
                    points.setdefault(p.get("timeStamp"), []).append(float(p["average"]))
    return [(t, sum(v) / len(v)) for t, v in sorted(points.items())]


def judged(points: List[Tuple[str, float]], status: str, target: Optional[float], hours_expected: int = 0) -> Dict[str, Any]:
    """Average over the hours with data, lowest and latest hour, and coverage of the window. Below target is null (unknown)
    unless every hour of the window was measured and a target is set, so a few good hours never stand for a whole window."""
    has = status == READ and bool(points)
    values = [v for _, v in points]
    average = round(sum(values) / len(values), 3) if has else None
    measured = len(points) if status == READ else None
    complete = status == READ and hours_expected > 0 and measured >= hours_expected
    return {"metric_status": status, "hours_expected": hours_expected if status == READ else None, "hours_with_data": measured,
            "hours_missing": max(hours_expected - measured, 0) if status == READ else None,
            "measurement_coverage_percentage": round(100 * min(measured, hours_expected) / hours_expected, 1) if status == READ and hours_expected else None,
            "measurement_complete": complete if status == READ else None,
            "availability_percentage": average, "lowest_hour_percentage": round(min(values), 3) if has else None,
            "latest_hour_percentage": round(values[-1], 3) if has else None,
            "below_target": (average < target) if complete and average is not None and target is not None else None}


DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_url(url: Optional[str]) -> Optional[str]:
    """Scheme and host in lowercase, without the scheme's default port (:443 for https, :80 for http) or a trailing
    slash, so the same endpoint matches however it is written. None unless it is an http or https URL with a host and,
    if it has one, a valid port."""
    try:
        parts = urlsplit((url or "").strip())
        scheme = parts.scheme.lower()
        port = parts.port
    except ValueError:  # an unclosed IPv6 bracket or a port that is not a number from 0 to 65535
        return None
    if scheme not in DEFAULT_PORTS or not parts.netloc:
        return None
    netloc = parts.netloc.lower()
    if port is not None and port == DEFAULT_PORTS[scheme]:
        netloc = netloc.rpartition(":")[0]
    return urlunsplit((scheme, netloc, parts.path.rstrip("/"), parts.query, ""))


def parse_expected_endpoints(value: Optional[str]) -> Tuple[Optional[List[str]], Dict[str, int], List[str]]:
    """`url` or `url@status` entries: the URLs that must be tested and, where given, the HTTP status code a test must
    expect from each (401 for an endpoint that requires credentials, say). None when unset; the third value lists
    the entries that are not in that form, or that give one URL two different codes, or the whole value when it holds
    no entry at all (only commas). Any invalid entry makes the whole setting unusable: see settings_from_env."""
    if value is None or not value.strip():
        return None, {}, []
    urls: Set[str] = set()
    codes: Dict[str, int] = {}
    invalid: List[str] = []
    for entry in (e.strip() for e in value.split(",")):
        if not entry:
            continue
        url, at, code = entry.rpartition("@")
        if not (at and re.fullmatch(r"\d{3}", code)):
            url, code = entry, ""
        normalized = normalize_url(url)
        if normalized is None or (code and status_code(code) is None):
            invalid.append(entry)
            continue
        if code and codes.setdefault(normalized, int(code)) != int(code):
            invalid.append(entry)
            continue
        urls.add(normalized)
    if not urls and not invalid:
        invalid.append(value.strip())
    return sorted(urls), codes, invalid


def expected_endpoint_records(enabled: List[Dict[str, Any]], expected: List[str],
                              codes: Optional[Dict[str, int]] = None) -> List[Dict[str, Any]]:
    """Each expected URL: the enabled in-scope tests that request it, whether one of them was measured in every hour
    of the lookback (null when none was and the results of one could not be read), and, when an expected status code
    is given, whether one of them checks the status code and expects that code."""
    out = []
    for url in expected:
        mine = [t for t in enabled if normalize_url(t["url"]) == url]
        code = (codes or {}).get(url)
        measured = True if any(t["measurement_complete"] for t in mine) else (
            None if any(t["measurement_complete"] is None for t in mine) else False)
        out.append({"url": url, "tested": bool(mine), "tests": sorted(t["test_name"] or t["name"] for t in mine),
                    "fully_measured": measured, "expected_status_code": code,
                    "response_checked": None if code is None else any(
                        t["checks_status_code"] and t.get("expected_status_code") == code for t in mine)})
    return out


def _lowest(values: List[Optional[float]]) -> Optional[float]:
    known = [v for v in values if v is not None]
    return min(known) if known else None


def summarize(tests: List[Dict[str, Any]], balancers: List[Dict[str, Any]], settings: Dict[str, Any],
              tests_listed: bool = True, balancers_listed: bool = True) -> Dict[str, Any]:
    enabled = [t for t in tests if t["enabled"]]
    tests_complete = tests_listed and all(t["metric_status"] == READ for t in enabled)
    expected = settings.get("expected_endpoints")
    endpoints = expected_endpoint_records(enabled, expected or [], settings.get("expected_status_codes"))
    responses = [e for e in endpoints if e["expected_status_code"] is not None]
    standard = [b for b in balancers if b["standard"]]
    lb_complete = balancers_listed and all(b[k]["metric_status"] in (READ, NOT_APPLICABLE) for b in standard for k in LB_METRICS)
    target = settings["target"]

    def t_known(value):
        return value if tests_complete else None

    def applicable(b):
        return [b[k] for k in LB_METRICS if b[k]["metric_status"] != NOT_APPLICABLE]

    # Each test or load balancer is judged against the target only once every hour of the lookback was measured. The
    # below-target counts are over the items that could be judged, and the rest are counted as not judged, so one new
    # or unread item never leaves the verdict on the others unknown.
    tests_judged = [t for t in enabled if t["below_target"] is not None]
    lbs_judged = [b for b in standard if applicable(b) and all(m["below_target"] is not None for m in applicable(b))]

    def t_target(value):
        return value if tests_listed and target is not None else None

    def lb_target(value):
        return value if balancers_listed and target is not None else None

    def _coverage(items):
        known = [c for c in items if c is not None]
        return min(known) if known else None

    def lb_known(value):
        return value if lb_complete else None

    return {
        "availability_tests_enabled": len(enabled) if tests_listed else None,
        "availability_tests_results_unread": sum(1 for t in enabled if t["metric_status"] == ERROR) if tests_listed else None,
        "endpoints_tested": len({t["url"] for t in enabled if t["url"]}) if tests_listed else None,
        "availability_tests_checking_application": sum(1 for t in enabled if t["checks_status_code"] and t["checks_content"]) if tests_listed else None,
        "availability_tests_reachability_only": sum(1 for t in enabled if not (t["checks_status_code"] and t["checks_content"])) if tests_listed else None,
        "availability_tests_with_missing_measurements": t_known(sum(1 for t in enabled if not t["measurement_complete"])),
        "lowest_measurement_coverage_percentage": t_known(_coverage([t["measurement_coverage_percentage"] for t in enabled])),
        "availability_tests_without_data": t_known(sum(1 for t in enabled if t["availability_percentage"] is None)),
        "lowest_availability_percentage": t_known(_lowest([t["availability_percentage"] for t in enabled])),
        "availability_tests_below_target": t_target(sum(1 for t in tests_judged if t["below_target"])),
        "availability_tests_not_judged": t_target(len(enabled) - len(tests_judged)),
        "availability_tests_below_target_latest_hour": t_target(sum(
            1 for t in enabled if t["latest_hour_percentage"] is not None and t["latest_hour_percentage"] < (target or 0))),
        "load_balancers_standard": len(standard) if balancers_listed else None,
        "load_balancers_public": sum(1 for b in balancers if b["public"]) if balancers_listed else None,
        "load_balancers_metrics_unread": sum(1 for b in standard if ERROR in (b["data_path"]["metric_status"], b["health_probe"]["metric_status"]))
        if balancers_listed else None,
        "lowest_data_path_availability": lb_known(_lowest([b["data_path"]["availability_percentage"] for b in standard])),
        "lowest_health_probe_availability": lb_known(_lowest([b["health_probe"]["availability_percentage"] for b in standard])),
        "load_balancers_below_target": lb_target(sum(1 for b in lbs_judged if any(m["below_target"] for m in applicable(b)))),
        "load_balancers_not_judged": lb_target(sum(1 for b in standard if applicable(b)) - len(lbs_judged)),
        "load_balancers_without_measured_traffic": sum(1 for b in standard if not applicable(b)) if balancers_listed else None,
        "load_balancers_with_missing_measurements": lb_known(sum(1 for b in standard if any(not m["measurement_complete"] for m in applicable(b)))),
        "lowest_load_balancer_measurement_coverage_percentage": lb_known(_coverage(
            [b[k]["measurement_coverage_percentage"] for b in standard for k in ("data_path", "health_probe")])),
        "lookback_days": settings["lookback_days"],
        "availability_target_percentage": settings["target"],
        # Missing samples apart from the averages, and whether the window is complete.
        "availability_hours_missing": t_known(sum(t["hours_missing"] or 0 for t in enabled)),
        "expected_endpoints": len(expected) if expected is not None else None,
        "expected_endpoints_untested": (sum(1 for e in endpoints if not e["tested"]) if tests_listed else None) if expected is not None else None,
        "expected_endpoints_untested_names": (sorted(e["url"] for e in endpoints if not e["tested"]) if tests_listed else None)
        if expected is not None else None,
        "expected_endpoints_fully_measured": t_known(sum(1 for e in endpoints if e["fully_measured"])) if expected is not None else None,
        "expected_responses": len(responses) if expected is not None else None,
        "expected_responses_unchecked": (sum(1 for e in responses if not e["response_checked"]) if tests_listed else None)
        if responses else None,
        "expected_responses_unchecked_names": (sorted(f'{e["url"]}@{e["expected_status_code"]}' for e in responses
                                                      if not e["response_checked"]) if tests_listed else None) if responses else None,
        # An unusable expected_endpoints setting leaves the window unknown rather than judged on a smaller population.
        "measurement_window_complete": (t_known(bool(endpoints) and all(e["fully_measured"] for e in endpoints)
                                                if expected is not None
                                                else bool(enabled) and all(t["measurement_complete"] for t in enabled))
                                        if settings.get("expected_endpoints_valid", True) else None),
    }


def settings_from_env(collector: Collector) -> Dict[str, Any]:
    days, _ = bounded_int_config(collector, LOOKBACK_ENV, DEFAULT_LOOKBACK_DAYS, MAX_LOOKBACK_DAYS)
    raw = (os.environ.get(TARGET_ENV) or "").strip()
    target: Optional[float] = None  # unset until the offering adopts an availability objective
    if raw:
        try:
            value = float(raw)
            if not 0 < value <= 100:
                raise ValueError
            target = value
        except ValueError:
            collector.record(f"config {TARGET_ENV}", ValueError(
                f"invalid setting {TARGET_ENV}={raw!r}: expected a number above 0 and up to 100; left unset"))
    # Unset until the offering lists the endpoints that must be tested.
    expected, codes, bad = parse_expected_endpoints(os.environ.get(EXPECTED_ENV))
    if bad:
        collector.record(f"config {EXPECTED_ENV}", ValueError(
            f"invalid setting {EXPECTED_ENV}: {', '.join(bad)} not an http or https URL with a host, optionally followed by "
            "@ and a status code from 100 to 599, with one code per URL; the setting is ignored and the expected-endpoint "
            "counts and measurement_window_complete are null"))
        expected, codes = None, {}
    return {"lookback_days": days, "target": target, "expected_endpoints": expected, "expected_status_codes": codes,
            "expected_endpoints_valid": not bad}


# --- collection ---

def metric_points(client, collector: Collector, resource_id: str, namespace: str, metric: str, window: Tuple[datetime, datetime],
                  label: str, flt: Optional[str] = None) -> Tuple[List[Tuple[str, float]], str]:
    params = {"metricnames": metric, "metricnamespace": namespace, "aggregation": "Average", "interval": "PT1H",
              "timespan": f"{window[0].strftime('%Y-%m-%dT%H:%M:%SZ')}/{window[1].strftime('%Y-%m-%dT%H:%M:%SZ')}"}
    if flt:
        params["$filter"] = flt
    metrics = collector.guard(f"insights.metrics.list({metric}, {label})",
                              lambda: client.list(f"{resource_id}/providers/Microsoft.Insights/metrics", METRICS_API, params), default=None)
    return (hourly_points(metrics or [], metric), ERROR if metrics is None else READ)


def collect(client, subscription_id: str, collector: Collector, exclusions: Optional[ResourceExclusions] = None,
            now: Optional[datetime] = None) -> tuple:
    exclusions = exclusions if exclusions is not None else ResourceExclusions()
    # End at the last complete hour: Azure Monitor publishes each hour a few minutes after it closes.
    now = (now or datetime.now(timezone.utc)).replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    settings = settings_from_env(collector)
    window = (now - timedelta(days=settings["lookback_days"]), now)
    hours = settings["lookback_days"] * 24
    excluded: List[dict] = []

    raw_tests = collector.guard("insights.webtests.list", lambda: client.list(
        f"/subscriptions/{subscription_id}/providers/Microsoft.Insights/webtests", WEBTESTS_API), default=None)
    tests_listed = raw_tests is not None
    tests = sorted((test_record(t) for t in raw_tests or []), key=lambda t: arm_id_key(t["id"]))
    tests, out = exclusions.split(tests, "availability_test")
    excluded += out
    for t in tests:
        if not t["enabled"]:
            t.update(judged([], NOT_APPLICABLE, settings["target"], hours))
        elif not t["component_id"]:
            collector.record(f"insights.webtests.component ({t['name']})", ValueError("the test has no hidden-link tag naming its Application Insights component"))
            t.update(judged([], ERROR, settings["target"], hours))
        else:
            name = (t["test_name"] or "").replace("'", "''")
            points, status = metric_points(client, collector, t["component_id"], "microsoft.insights/components", AVAILABILITY_METRIC,
                                           window, t["name"], f"availabilityResult/name eq '{name}'")
            t.update(judged(points, status, settings["target"], hours))

    raw_lbs = collector.guard("network.loadBalancers.list", lambda: client.list(
        f"/subscriptions/{subscription_id}/providers/Microsoft.Network/loadBalancers", NETWORK_API), default=None)
    balancers_listed = raw_lbs is not None
    balancers = sorted((load_balancer_record(b) for b in raw_lbs or []), key=lambda b: arm_id_key(b["id"]))
    balancers, out = exclusions.split(balancers, "load_balancer")
    excluded += out
    for b in balancers:
        for key, metric in (("data_path", DATA_PATH_METRIC), ("health_probe", HEALTH_PROBE_METRIC)):
            measured = b["load_balancing_rules"] if key == "data_path" else b["probes"]
            if not b["standard"] or not measured:  # Basic SKU emits neither metric; no rules or probes, nothing to measure
                b[key] = judged([], NOT_APPLICABLE, settings["target"], hours)
                continue
            points, status = metric_points(client, collector, b["id"], "Microsoft.Network/loadBalancers", metric, window, b["name"])
            # The metrics report 0-100 per hour; Basic SKU load balancers emit none.
            b[key] = judged(points, status, settings["target"], hours)

    exclusions.record_invalid(collector)
    if not (tests_listed and balancers_listed):
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)
    expected = settings["expected_endpoints"]
    results = {"availability_tests": tests, "load_balancers": balancers,
               # Which test covers each expected endpoint and which endpoint is missing hours; null when the setting is
               # unset or unusable, or the test list could not be read.
               "expected_endpoints": expected_endpoint_records([t for t in tests if t["enabled"]], expected,
                                                               settings["expected_status_codes"])
               if expected is not None and tests_listed else None,
               "window": {"start": window[0].strftime("%Y-%m-%dT%H:%M:%SZ"), "end": window[1].strftime("%Y-%m-%dT%H:%M:%SZ")},
               "excluded": sorted(excluded, key=lambda e: arm_id_key(e.get("id")))}
    summary = {**summarize(tests, balancers, settings, tests_listed, balancers_listed),
               **exclusions.summary(excluded, ("availability_test", "load_balancer"), {
                   "availability_tests": len(tests) if tests_listed else None,
                   "load_balancers": len(balancers) if balancers_listed else None})}
    return results, summary


def collect_subscription(client, subscription_id: str, collector: Collector) -> tuple:
    return collect(client, subscription_id, collector, ResourceExclusions.from_env())


def main() -> int:
    return run_subscription(fetcher=NAME, logger=logger, collect=collect_subscription)


if __name__ == "__main__":
    sys.exit(main())

"""azure_endpoint_availability: web test and load balancer projection, hourly averages against the target, null-not-zero summaries, and a full run against synthetic ARM and metrics responses. No SDK or network."""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
from collections import namedtuple
from pathlib import Path
from urllib.parse import urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))

_spec = importlib.util.spec_from_file_location("azure_endpoint_availability_under_test", AZURE / "endpoint_availability" / "fetcher.py")
ea = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ea)
azure_rest = sys.modules["azure_rest"]

SUB = "/subscriptions/s1"
COMPONENT = f"{SUB}/resourceGroups/rg1/providers/microsoft.insights/components/appi1"
SETTINGS = {"lookback_days": 7, "target": 99.9}


def raw_test(name="home", enabled=True, component=COMPONENT, url="https://app.example.com/health", location="eastus"):
    tags = {f"hidden-link:{component}": "Resource"} if component else {}
    return {"id": f"{SUB}/resourceGroups/rg1/providers/Microsoft.Insights/webtests/{name}-appi1", "name": f"{name}-appi1", "tags": tags,
            "location": location,
            "properties": {"Name": name, "Kind": "standard", "Enabled": enabled, "Frequency": 300,
                           "Locations": [{"Id": "us-va-ash-azr"}, {"Id": "us-tx-sn1-azr"}, {"Id": "us-il-ch1-azr"}],
                           "Request": {"RequestUrl": url}}}


def raw_lb(name="lb1", sku="Standard", public=True, rules=1, probes=1, location="eastus"):
    fe = {"name": "fe", "properties": {"publicIPAddress": {"id": "pip"}} if public else {"privateIPAddress": "10.0.0.4"}}
    return {"id": f"{SUB}/resourceGroups/rg-aks/providers/Microsoft.Network/loadBalancers/{name}", "name": name, "sku": {"name": sku},
            "location": location, "properties": {"frontendIPConfigurations": [fe], "loadBalancingRules": [{"name": f"r{i}"} for i in range(rules)],
                                                 "probes": [{"name": f"p{i}"} for i in range(probes)]}}


def metric(name, *hourly):
    return [{"name": {"value": name}, "timeseries": [{"data": [{"timeStamp": f"2026-11-{16 + h // 24:02d}T{h % 24:02d}:00:00Z", "average": v}
                                                               for h, v in enumerate(hourly)]}]}]


def test_component_comes_from_the_hidden_link_tag():
    assert ea.component_of({f"hidden-link:{COMPONENT}": "Resource", "env": "x"}) == COMPONENT
    assert ea.component_of({"hidden-link:/x": "Other"}) is None and ea.component_of(None) is None


def test_records_read_test_and_load_balancer_settings():
    t = ea.test_record(raw_test())
    assert (t["test_name"], t["kind"], t["enabled"], t["locations"], t["url"], t["component_id"]) == (
        "home", "standard", True, 3, "https://app.example.com/health", COMPONENT)
    b = ea.load_balancer_record(raw_lb(public=False, sku="Basic"))
    assert (b["standard"], b["public"], b["frontends"]) == (False, False, 1)


def test_hourly_points_average_series_and_skip_empty_hours():
    m = metric(ea.AVAILABILITY_METRIC, 100, 99) + [{"name": {"value": ea.AVAILABILITY_METRIC}, "timeseries": [
        {"data": [{"timeStamp": "2026-11-16T00:00:00Z", "average": 90}, {"timeStamp": "2026-11-16T02:00:00Z", "average": None}]}]}]
    assert ea.hourly_points(m, ea.AVAILABILITY_METRIC) == [("2026-11-16T00:00:00Z", 95.0), ("2026-11-16T01:00:00Z", 99.0)]


def test_judgement_is_null_when_unread_or_without_data():
    ok = ea.judged([("a", 100.0), ("b", 99.0)], ea.READ, 99.9, 2)
    assert (ok["availability_percentage"], ok["lowest_hour_percentage"], ok["latest_hour_percentage"], ok["below_target"]) == (99.5, 99.0, 99.0, True)
    assert ea.judged([], ea.READ, 99.9)["availability_percentage"] is None and ea.judged([], ea.READ, 99.9)["hours_with_data"] == 0
    assert ea.judged([("a", 100.0)], ea.ERROR, 99.9)["hours_with_data"] is None


def _test(enabled=True, status=ea.READ, points=(("a", 100.0),), url="https://app.example.com/health"):
    t = ea.test_record(raw_test(enabled=enabled, url=url))
    t.update(ea.judged(list(points), status if enabled else ea.NOT_APPLICABLE, 99.9, len(points)))
    return t


def _lb(sku="Standard", vip=(("a", 100.0),), dip=(("a", 100.0),), status=ea.READ, rules=1, probes=1):
    b = ea.load_balancer_record(raw_lb(sku=sku, rules=rules, probes=probes))
    standard = sku == "Standard"
    b["data_path"] = ea.judged(list(vip), status if standard and rules else ea.NOT_APPLICABLE, 99.9, len(vip))
    b["health_probe"] = ea.judged(list(dip), status if standard and probes else ea.NOT_APPLICABLE, 99.9, len(dip))
    return b


def test_summary_counts_tests_and_load_balancers_against_the_target():
    tests = [_test(points=(("a", 100.0), ("b", 98.0))), _test(url="https://api.example.com/", points=(("a", 100.0),)), _test(enabled=False)]
    lbs = [_lb(dip=(("a", 100.0), ("b", 99.0))), _lb(sku="Basic")]
    s = ea.summarize(tests, lbs, SETTINGS)
    assert (s["availability_tests_enabled"], s["endpoints_tested"], s["lowest_availability_percentage"]) == (2, 2, 99.0)
    assert (s["availability_tests_below_target"], s["availability_tests_below_target_latest_hour"]) == (1, 1)
    assert (s["load_balancers_standard"], s["lowest_data_path_availability"], s["lowest_health_probe_availability"], s["load_balancers_below_target"]) == (1, 100.0, 99.5, 1)


def test_unread_results_leave_verdicts_null_not_zero():
    s = ea.summarize([_test(status=ea.ERROR, points=())], [_lb(status=ea.ERROR, vip=(), dip=())], SETTINGS)
    assert (s["availability_tests_results_unread"], s["lowest_availability_percentage"]) == (1, None)
    # An unread item is not judged; it never counts as meeting the target.
    assert (s["availability_tests_below_target"], s["availability_tests_not_judged"]) == (0, 1)
    assert (s["load_balancers_metrics_unread"], s["lowest_data_path_availability"]) == (1, None)
    assert (s["load_balancers_below_target"], s["load_balancers_not_judged"]) == (0, 1)
    unlisted = ea.summarize([], [], SETTINGS, tests_listed=False, balancers_listed=False)
    assert (unlisted["availability_tests_enabled"], unlisted["endpoints_tested"], unlisted["load_balancers_standard"]) == (None, None, None)


def test_no_tests_reads_as_zero_tested_endpoints_not_unknown():
    s = ea.summarize([], [], SETTINGS)
    assert (s["availability_tests_enabled"], s["endpoints_tested"], s["lowest_availability_percentage"]) == (0, 0, None)


def test_summary_matches_the_instructions(assert_summary_documented):
    s = ea.summarize([_test()], [_lb()], SETTINGS)
    s.update(ea.ResourceExclusions().summary([], ("availability_test", "load_balancer"), {"availability_tests": 1, "load_balancers": 1}))
    assert_summary_documented("azure/endpoint_availability", s)


# --- full run against synthetic ARM and metrics responses ---

class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body, self.reason, self.text, self.headers = status, body, "", json.dumps(body), {}

    def json(self):
        return self._body


class _Arm:
    def __init__(self, tests=None, metrics_status=200):
        self.tests = tests if tests is not None else [raw_test(), raw_test("off", enabled=False)]
        self.metrics_status, self.calls = metrics_status, []
        self.lbs = [raw_lb(), raw_lb("basic", sku="Basic", public=False)]

    def get(self, url, params=None, headers=None, timeout=None, allow_redirects=True):
        path = urlparse(url).path
        self.calls.append((path, dict(params or {})))
        if path.endswith("/providers/Microsoft.Insights/webtests"):
            return _Resp(200, {"value": self.tests})
        if path.endswith("/providers/Microsoft.Network/loadBalancers"):
            return _Resp(200, {"value": self.lbs})
        if path.endswith("/providers/Microsoft.Insights/metrics"):
            if self.metrics_status != 200:
                return _Resp(self.metrics_status, {"error": {"code": "AuthorizationFailed", "message": "no"}})
            name = params["metricnames"]
            # A full day: 24 hourly points (23 at 100 and one at 88 averages 99.5 for the test).
            return _Resp(200, {"value": metric(name, *([100.0] * 23 + [88.0])) if name == ea.AVAILABILITY_METRIC else metric(name, *([100.0] * 24))})
        return _Resp(404, {"error": {"code": "NotFound", "message": path}})


class _Cred:
    def get_token(self, scope):
        return namedtuple("T", "token expires_on")("tok", 9_999_999_999)


@pytest.fixture
def arm(monkeypatch, tmp_path):
    def serve(**kwargs):
        session = _Arm(**kwargs)
        monkeypatch.setattr("requests.Session", lambda: session)
        return session

    monkeypatch.setattr(azure_rest, "pinned_credential", lambda sub: _Cred())
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "repo")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "s1")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    for env in ("AZURE_AUTHORITY_HOST", "AZURE_TENANT_ID", "AZURE_ENVIRONMENT", "AZURE_RESOURCE_EXCLUSIONS", "AZURE_TARGET_SUBSCRIPTION_ONLY",
                ea.LOOKBACK_ENV, ea.TARGET_ENV, ea.EXPECTED_ENV):
        monkeypatch.delenv(env, raising=False)
    return serve


def _evidence(tmp_path):
    [path] = tmp_path.glob("azure_endpoint_availability_s1.json")
    return json.loads(path.read_text())


def test_main_reads_each_enabled_test_and_standard_load_balancer(arm, tmp_path, monkeypatch):
    monkeypatch.setenv(ea.TARGET_ENV, "99.9")
    monkeypatch.setenv(ea.LOOKBACK_ENV, "1")
    session = arm()
    assert ea.main() == 0
    s = _evidence(tmp_path)["summary"]
    assert (s["in_scope_availability_tests"], s["availability_tests_enabled"], s["endpoints_tested"], s["lowest_availability_percentage"]) == (2, 1, 1, 99.5)
    assert (s["availability_tests_below_target"], s["load_balancers_standard"], s["lowest_data_path_availability"], s["load_balancers_below_target"]) == (1, 1, 100.0, 0)
    metric_calls = [p for path, p in session.calls if path.endswith("/metrics")]
    # One call for the enabled test (filtered to its name, on its component) and two for the Standard load balancer only.
    assert [c["metricnames"] for c in metric_calls] == [ea.AVAILABILITY_METRIC, ea.DATA_PATH_METRIC, ea.HEALTH_PROBE_METRIC]
    assert metric_calls[0]["$filter"] == "availabilityResult/name eq 'home'" and metric_calls[0]["interval"] == "PT1H"
    assert any(path.startswith(COMPONENT) for path, _ in session.calls)


def test_unreadable_metrics_fail_the_run_and_leave_verdicts_null(arm, tmp_path):
    arm(metrics_status=403)
    assert ea.main() != 0
    s = _evidence(tmp_path)["summary"]
    assert (s["availability_tests_results_unread"], s["lowest_availability_percentage"], s["load_balancers_metrics_unread"], s["lowest_data_path_availability"]) == (1, None, 1, None)


def test_a_test_without_its_component_link_fails_the_run(arm, tmp_path):
    arm(tests=[raw_test(component=None)])
    assert ea.main() != 0
    assert _evidence(tmp_path)["summary"]["availability_tests_results_unread"] == 1


def test_an_invalid_target_fails_the_run_and_stays_unset(arm, tmp_path, monkeypatch):
    monkeypatch.setenv(ea.TARGET_ENV, "101")
    arm()
    assert ea.main() != 0
    s = _evidence(tmp_path)["summary"]
    assert (s["availability_target_percentage"], s["availability_tests_below_target"]) == (None, None)


def test_without_an_adopted_target_below_target_counts_stay_null():
    s = ea.summarize([_test(points=(("a", 50.0),))], [_lb(dip=(("a", 10.0),))], {"lookback_days": 7, "target": None})
    assert (s["availability_target_percentage"], s["availability_tests_below_target"], s["load_balancers_below_target"]) == (None, None, None)
    assert (s["lowest_availability_percentage"], s["lowest_health_probe_availability"]) == (50.0, 10.0)


# --- measurement coverage and what tests validate ---

def test_a_partial_window_is_unknown_never_healthy():
    few_good_hours = ea.judged([("a", 100.0), ("b", 100.0), ("c", 100.0)], ea.READ, 99.9, 168)
    assert (few_good_hours["availability_percentage"], few_good_hours["hours_missing"], few_good_hours["measurement_coverage_percentage"]) == (100.0, 165, 1.8)
    assert (few_good_hours["measurement_complete"], few_good_hours["below_target"]) == (False, None)


def test_one_incomplete_test_is_not_judged_and_the_others_still_are():
    complete = _test(points=tuple((str(h), 100.0) for h in range(23)) + (("23", 50.0),))
    partial = ea.test_record(raw_test("api", url="https://api.example.com/"))
    partial.update(ea.judged([("a", 100.0)], ea.READ, 99.9, 24))
    s = ea.summarize([complete, partial], [], SETTINGS)
    assert (s["availability_tests_with_missing_measurements"], s["lowest_measurement_coverage_percentage"]) == (1, 4.2)
    assert (s["availability_tests_below_target"], s["availability_tests_not_judged"]) == (1, 1)


def test_status_code_and_content_checks_are_read_from_standard_and_classic_tests():
    standard = {"ValidationRules": {"ExpectedHttpStatusCode": 200, "SSLCheck": True, "ContentValidation": {"ContentMatch": "healthy"}}}
    assert ea.validation(standard) == {"checks_status_code": True, "expected_status_code": 200, "checks_content": True, "checks_ssl": True}
    assert ea.validation({"ValidationRules": {"ExpectedHttpStatusCode": 200}})["checks_content"] is False
    ping = {"Configuration": {"WebTest": '<WebTest><Items><Request ExpectedHttpStatusCode="200" /></Items><ValidationRules><ValidationRule '
                                          'Classname="Microsoft.VisualStudio.TestTools.WebTesting.Rules.ValidationRuleFindText"><RuleParameters>'
                                          '<RuleParameter Name="FindText" Value="OK" /></RuleParameters></ValidationRule></ValidationRules></WebTest>'}}
    assert ea.validation(ping) == {"checks_status_code": True, "expected_status_code": 200, "checks_content": True, "checks_ssl": False}
    assert ea.validation({}) == {"checks_status_code": False, "expected_status_code": None, "checks_content": False, "checks_ssl": False}


def test_application_checks_are_counted_across_enabled_tests():
    works = ea.test_record({**raw_test(), "properties": {**raw_test()["properties"], "ValidationRules": {"ExpectedHttpStatusCode": 200, "ContentValidation": {"ContentMatch": "ok"}}}})
    works.update(ea.judged([("a", 100.0)], ea.READ, 99.9, 1))
    s = ea.summarize([works, _test(url="https://api.example.com/")], [], SETTINGS)
    assert (s["availability_tests_checking_application"], s["availability_tests_reachability_only"]) == (1, 1)


# --- review fixes: location exclusions, load balancers without rules or probes, classic test URLs ---

def test_location_patterns_exclude_tests_and_load_balancers(arm, tmp_path, monkeypatch):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "location:westus2")
    session = arm(tests=[raw_test(), raw_test("west", location="westus2")])
    session.lbs = [raw_lb(), raw_lb("west-lb", location="westus2")]
    assert ea.main() == 0
    s = _evidence(tmp_path)["summary"]
    assert (s["excluded_availability_tests"], s["excluded_load_balancers"], s["resource_exclusion_patterns_unmatched"]) == (1, 1, [])
    assert (s["in_scope_availability_tests"], s["in_scope_load_balancers"]) == (1, 1)


def test_an_outbound_only_load_balancer_does_not_leave_the_verdict_unknown(arm, tmp_path, monkeypatch):
    monkeypatch.setenv(ea.TARGET_ENV, "99.9")
    monkeypatch.setenv(ea.LOOKBACK_ENV, "1")
    session = arm()
    session.lbs = [raw_lb(), raw_lb("outbound", public=True, rules=0, probes=0)]
    assert ea.main() == 0
    s = _evidence(tmp_path)["summary"]
    assert (s["load_balancers_standard"], s["load_balancers_without_measured_traffic"]) == (2, 1)
    assert (s["load_balancers_below_target"], s["load_balancers_not_judged"], s["load_balancers_with_missing_measurements"]) == (0, 0, 0)
    lb_calls = [path for path, _ in session.calls if "/loadBalancers/" in path]
    assert all("/loadBalancers/lb1/" in path for path in lb_calls)  # nothing is asked of the outbound-only load balancer


def test_a_load_balancer_without_probes_is_judged_on_its_data_path_only():
    b = _lb(vip=(("a", 98.0),), dip=(), probes=0)
    assert (b["data_path"]["metric_status"], b["health_probe"]["metric_status"]) == (ea.READ, ea.NOT_APPLICABLE)
    s = ea.summarize([], [b], SETTINGS)
    assert (s["load_balancers_below_target"], s["load_balancers_not_judged"], s["load_balancers_with_missing_measurements"]) == (1, 0, 0)


def test_classic_ping_tests_read_their_url_from_the_webtest_xml():
    xml = ('<WebTest Name="home"><Items><Request Method="GET" Version="1.1" Url="https://app.example.com/?a=1&amp;b=2" '
           'ExpectedHttpStatusCode="200" /></Items></WebTest>')
    raw = {**raw_test(), "properties": {**raw_test()["properties"], "Kind": "ping", "Request": None, "Configuration": {"WebTest": xml}}}
    t = ea.test_record(raw)
    assert t["url"] == "https://app.example.com/?a=1&b=2"
    t.update(ea.judged([("a", 100.0)], ea.READ, 99.9, 1))
    assert ea.summarize([t], [], SETTINGS)["endpoints_tested"] == 1


def test_without_a_target_the_not_judged_counts_stay_null():
    s = ea.summarize([_test()], [_lb()], {"lookback_days": 7, "target": None})
    assert (s["availability_tests_not_judged"], s["load_balancers_not_judged"]) == (None, None)



# --- expected endpoints and a complete window ---

FULL_DAY = tuple((str(h), 100.0) for h in range(24))


def _day_test(url, hours=24, name="t"):
    t = ea.test_record(raw_test(name, url=url))
    t.update(ea.judged(list(FULL_DAY[:hours]), ea.READ, 99.9, 24))
    return t


def _settings(*urls):
    return {**SETTINGS, "lookback_days": 1, "expected_endpoints": sorted(ea.normalize_url(u) for u in urls) if urls else None}


def test_urls_match_regardless_of_scheme_and_host_case_and_a_trailing_slash():
    assert ea.normalize_url("HTTPS://App.Example.com/Health/") == "https://app.example.com/Health"
    assert ea.normalize_url("https://app.example.com/") == ea.normalize_url("https://app.example.com")
    assert ea.normalize_url("ftp://files.example.com") is None and ea.normalize_url("not a url") is None


def test_an_expected_endpoint_without_a_test_is_reported():
    s = ea.summarize([_day_test("https://app.example.com/health")], [],
                     _settings("https://app.example.com/health", "https://api.example.com/"))
    assert (s["expected_endpoints"], s["expected_endpoints_untested"]) == (2, 1)
    assert s["expected_endpoints_untested_names"] == ["https://api.example.com"]
    assert (s["expected_endpoints_fully_measured"], s["measurement_window_complete"]) == (1, False)


def test_missing_hours_are_counted_apart_and_leave_the_window_incomplete():
    s = ea.summarize([_day_test("https://app.example.com/health", hours=20)], [], _settings("https://app.example.com/health"))
    assert (s["availability_hours_missing"], s["expected_endpoints_fully_measured"], s["measurement_window_complete"]) == (4, 0, False)
    assert s["lowest_availability_percentage"] == 100.0  # the average alone would look healthy


def test_every_expected_endpoint_measured_every_hour_is_a_complete_window():
    tests = [_day_test("https://app.example.com/health", name="app"), _day_test("https://api.example.com", name="api")]
    s = ea.summarize(tests, [], _settings("https://APP.example.com/health/", "https://api.example.com/"))
    assert (s["expected_endpoints_untested"], s["expected_endpoints_fully_measured"]) == (0, 2)
    assert (s["availability_hours_missing"], s["measurement_window_complete"]) == (0, True)


def test_without_expected_endpoints_their_counts_are_null_and_the_window_covers_every_enabled_test():
    s = ea.summarize([_day_test("https://app.example.com/health"), _day_test("https://api.example.com", hours=23)], [], _settings())
    assert (s["expected_endpoints"], s["expected_endpoints_untested"], s["expected_endpoints_fully_measured"]) == (None, None, None)
    assert (s["availability_hours_missing"], s["measurement_window_complete"]) == (1, False)
    assert ea.summarize([], [], _settings())["measurement_window_complete"] is False  # nothing tested is not a complete window


def test_unread_results_leave_the_window_unknown():
    unread = ea.test_record(raw_test("app", url="https://app.example.com/health"))
    unread.update(ea.judged([], ea.ERROR, 99.9, 24))
    s = ea.summarize([unread], [], _settings("https://app.example.com/health"))
    assert (s["availability_hours_missing"], s["expected_endpoints_fully_measured"], s["measurement_window_complete"]) == (None, None, None)
    assert s["expected_endpoints_untested"] == 0  # the test exists; only its results are unknown


def test_an_expected_endpoint_that_is_not_a_url_makes_the_whole_setting_unusable(monkeypatch):
    monkeypatch.setenv(ea.EXPECTED_ENV, "https://app.example.com, not-a-url")
    collector = ea.Collector(logging.getLogger("test"))
    settings = ea.settings_from_env(collector)
    # The valid entry is not kept on its own: the population it lists would be smaller than the one meant.
    assert (settings["expected_endpoints"], settings["expected_status_codes"], settings["expected_endpoints_valid"]) == (None, {}, False)
    assert [f["operation"] for f in collector.failures] == [f"config {ea.EXPECTED_ENV}"] and "not-a-url" in collector.failures[0]["message"]


def test_default_ports_are_dropped_when_urls_are_matched():
    assert ea.normalize_url("https://App.example.com:443/health") == "https://app.example.com/health"
    assert ea.normalize_url("http://app.example.com:80/") == "http://app.example.com"
    assert ea.normalize_url("https://app.example.com:8443/") == "https://app.example.com:8443"
    assert ea.normalize_url("http://app.example.com:443") == "http://app.example.com:443"  # 443 is not http's default
    assert ea.normalize_url("https://[2001:db8::1]:443/x") == "https://[2001:db8::1]/x"
    assert ea.normalize_url("https://[::1/health") is None and ea.normalize_url("https://app.example.com:99999") is None
    s = ea.summarize([_day_test("https://app.example.com/health")], [], _settings("https://app.example.com:443/health"))
    assert (s["expected_endpoints_untested"], s["measurement_window_complete"]) == (0, True)


@pytest.mark.parametrize("value", [
    "app.example.com",                                            # invalid only: no scheme
    "https://app.example.com/health, https//api.example.com",     # mixed valid and invalid
    "https://app.example.com/health@200, https://app.example.com/health/@503",  # conflicting codes
    "https://api.example.com/v2@999",                             # a code outside 100 to 599 is not a code
    ",",                                                          # commas only
    " , ,",
    "https://app.example.com/health, https://[::1/health",        # malformed bracket
])
def test_an_unusable_expected_endpoints_setting_leaves_the_counts_and_window_null(arm, tmp_path, monkeypatch, value):
    monkeypatch.setenv(ea.LOOKBACK_ENV, "1")
    monkeypatch.setenv(ea.EXPECTED_ENV, value)
    arm()
    assert ea.main() != 0
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config"
    evidence = _evidence(tmp_path)
    s = evidence["summary"]
    assert (s["expected_endpoints"], s["expected_endpoints_untested"], s["expected_endpoints_untested_names"],
            s["expected_endpoints_fully_measured"]) == (None, None, None, None)
    assert (s["expected_responses"], s["expected_responses_unchecked"], s["measurement_window_complete"]) == (None, None, None)
    assert evidence["results"]["expected_endpoints"] is None
    assert s["availability_tests_with_missing_measurements"] == 0  # the test itself was fully measured


def test_a_valid_setting_lists_each_expected_endpoint_in_the_results(arm, tmp_path, monkeypatch):
    monkeypatch.setenv(ea.LOOKBACK_ENV, "1")
    monkeypatch.setenv(ea.EXPECTED_ENV, "https://app.example.com:443/health/, https://api.example.com@401")
    arm()
    assert ea.main() == 0
    evidence = _evidence(tmp_path)
    assert evidence["results"]["expected_endpoints"] == [
        {"url": "https://api.example.com", "tested": False, "tests": [], "fully_measured": False, "expected_status_code": 401,
         "response_checked": False},
        {"url": "https://app.example.com/health", "tested": True, "tests": ["home"], "fully_measured": True,
         "expected_status_code": None, "response_checked": None}]
    s = evidence["summary"]
    assert (s["expected_endpoints"], s["expected_endpoints_fully_measured"], s["measurement_window_complete"]) == (2, 1, False)


def test_an_endpoint_whose_test_results_were_not_read_is_not_known_to_be_fully_measured():
    unread = ea.test_record(raw_test("app", url="https://app.example.com/health"))
    unread.update(ea.judged([], ea.ERROR, 99.9, 24))
    [record] = ea.expected_endpoint_records([unread], ["https://app.example.com/health"])
    assert (record["tested"], record["fully_measured"]) == (True, None)


def test_an_empty_expected_list_is_never_a_complete_window():
    s = ea.summarize([_day_test("https://app.example.com/health")], [], {**_settings(), "expected_endpoints": []})
    assert s["measurement_window_complete"] is False


# --- expected responses ---

def _coded_test(url, code, name="t", classic=False):
    raw = raw_test(name, url=url)
    if classic:
        raw["properties"].pop("Request")
        raw["properties"]["Configuration"] = {"WebTest": f'<WebTest><Items><Request Url="{url}" ExpectedHttpStatusCode="{code}" /></Items></WebTest>'}
    else:
        raw["properties"]["ValidationRules"] = {"ExpectedHttpStatusCode": code}
    t = ea.test_record(raw)
    t.update(ea.judged(list(FULL_DAY), ea.READ, 99.9, 24))
    return t


def _ignoring_test(url, code, classic=False):
    raw = raw_test("ignores", url=url)
    if classic:
        raw["properties"].pop("Request")
        raw["properties"]["Configuration"] = {"WebTest": f'<WebTest><Items><Request Url="{url}" ExpectedHttpStatusCode="{code}" '
                                                         'IgnoreHttpStatusCode="True" /></Items></WebTest>'}
    else:
        raw["properties"]["ValidationRules"] = {"ExpectedHttpStatusCode": code, "IgnoreHttpStatusCode": True}
    t = ea.test_record(raw)
    t.update(ea.judged(list(FULL_DAY), ea.READ, 99.9, 24))
    return t


def test_the_expected_status_code_is_read_from_standard_and_classic_tests():
    assert _coded_test("https://app.example.com", 200)["expected_status_code"] == 200
    assert _coded_test("https://app.example.com", 401, classic=True)["expected_status_code"] == 401
    zero = _coded_test("https://app.example.com", 0)
    assert (zero["expected_status_code"], zero["checks_status_code"]) == (None, False)  # 0 checks no status


def test_entries_take_an_optional_status_code_after_the_last_at():
    urls, codes, bad = ea.parse_expected_endpoints(
        "https://registry.example.com/v2/@401, https://sso.example.com/realms/r/.well-known/openid-configuration@200, "
        "https://user@app.example.com, https://x.example.com@999, https://y.example.com@200, https://Y.example.com/@404, nope@200")
    assert urls == ["https://registry.example.com/v2", "https://sso.example.com/realms/r/.well-known/openid-configuration",
                    "https://user@app.example.com", "https://y.example.com"]
    assert codes == {"https://registry.example.com/v2": 401, "https://sso.example.com/realms/r/.well-known/openid-configuration": 200,
                     "https://y.example.com": 200}
    assert bad == ["https://x.example.com@999", "https://Y.example.com/@404", "nope@200"]
    assert ea.parse_expected_endpoints("  ") == (None, {}, [])


def _coded_settings(value):
    urls, codes, _ = ea.parse_expected_endpoints(value)
    return {**SETTINGS, "lookback_days": 1, "expected_endpoints": urls, "expected_status_codes": codes}


def test_an_expected_response_no_test_checks_for_is_reported():
    tests = [_coded_test("https://registry.example.com/v2/", 200, name="reg"), _coded_test("https://app.example.com", 200, name="app")]
    s = ea.summarize(tests, [], _coded_settings(
        "https://registry.example.com/v2@401, https://app.example.com@200, https://api.example.com@200, https://docs.example.com"))
    assert (s["expected_endpoints"], s["expected_responses"], s["expected_responses_unchecked"]) == (4, 3, 2)
    assert s["expected_responses_unchecked_names"] == ["https://api.example.com@200", "https://registry.example.com/v2@401"]


def test_a_test_expecting_the_listed_code_checks_the_response():
    tests = [_coded_test("https://registry.example.com/v2/", 401, name="reg"), _coded_test("https://app.example.com", 200, name="app", classic=True)]
    s = ea.summarize(tests, [], _coded_settings("https://registry.example.com/v2@401, https://app.example.com@200"))
    assert (s["expected_responses"], s["expected_responses_unchecked"], s["expected_responses_unchecked_names"]) == (2, 0, [])


@pytest.mark.parametrize("classic", [False, True])
def test_a_401_test_that_checks_the_status_code_passes_the_expected_response(classic):
    t = _coded_test("https://registry.example.com/v2/", 401, name="reg", classic=classic)
    assert (t["checks_status_code"], t["expected_status_code"]) == (True, 401)
    s = ea.summarize([t], [], _coded_settings("https://registry.example.com/v2@401"))
    assert (s["expected_responses"], s["expected_responses_unchecked"], s["measurement_window_complete"]) == (1, 0, True)


@pytest.mark.parametrize("classic", [False, True])
def test_a_test_that_ignores_the_status_code_leaves_the_expected_response_unchecked(classic):
    t = _ignoring_test("https://registry.example.com/v2/", 401, classic=classic)
    # The stored code stays in the evidence, but Azure does not enforce it.
    assert (t["checks_status_code"], t["expected_status_code"]) == (False, 401)
    s = ea.summarize([t], [], _coded_settings("https://registry.example.com/v2@401"))
    assert (s["expected_responses_unchecked"], s["expected_responses_unchecked_names"]) == (1, ["https://registry.example.com/v2@401"])
    assert s["availability_tests_checking_application"] == 0


def test_the_ignore_flag_is_read_from_the_request_element_only():
    xml = ('<WebTest><Items><Request Url="https://app.example.com" ExpectedHttpStatusCode="401" IgnoreHttpStatusCode="False" />'
           '</Items><Other IgnoreHttpStatusCode="true" /></WebTest>')
    assert ea.validation({"Configuration": {"WebTest": xml}})["checks_status_code"] is True
    assert ea.validation({"ValidationRules": {"ExpectedHttpStatusCode": 401, "IgnoreHttpStatusCode": False}})["checks_status_code"] is True


def test_without_expected_responses_their_counts_are_null():
    s = ea.summarize([_coded_test("https://app.example.com", 200)], [], _coded_settings("https://app.example.com"))
    assert (s["expected_responses"], s["expected_responses_unchecked"], s["expected_responses_unchecked_names"]) == (0, None, None)
    s = ea.summarize([], [], _coded_settings(""))
    assert (s["expected_responses"], s["expected_responses_unchecked"]) == (None, None)


def test_unlisted_tests_leave_the_expected_responses_unknown():
    s = ea.summarize([], [], _coded_settings("https://app.example.com@200"), tests_listed=False)
    assert (s["expected_responses"], s["expected_responses_unchecked"], s["expected_responses_unchecked_names"]) == (1, None, None)


def test_two_codes_for_one_url_make_the_setting_unusable(monkeypatch):
    monkeypatch.setenv(ea.EXPECTED_ENV, "https://app.example.com@200, https://app.example.com/@503")
    collector = ea.Collector(logging.getLogger("test"))
    settings = ea.settings_from_env(collector)
    # Neither code is kept: the first is not more likely to be the one meant.
    assert (settings["expected_endpoints"], settings["expected_status_codes"], settings["expected_endpoints_valid"]) == (None, {}, False)
    assert [f["operation"] for f in collector.failures] == [f"config {ea.EXPECTED_ENV}"]
    s = ea.summarize([_coded_test("https://app.example.com", 200)], [], {**SETTINGS, "lookback_days": 1, **settings})
    assert (s["expected_endpoints"], s["expected_responses"], s["measurement_window_complete"]) == (None, None, None)


def test_a_comma_only_or_malformed_bracket_entry_is_invalid():
    assert ea.parse_expected_endpoints(" , , ") == ([], {}, [", ,"])
    assert ea.parse_expected_endpoints("https://[::1/health@200")[2] == ["https://[::1/health@200"]

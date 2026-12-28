"""gcp_monitoring_uptime_checks: which alerting policies watch each uptime check, and main() against a fake Monitoring API."""

from __future__ import annotations

import json

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("monitoring_uptime_checks")

PASSED = 'metric.type="monitoring.googleapis.com/uptime_check/check_passed"'
CERT = 'metric.type="monitoring.googleapis.com/uptime_check/time_until_ssl_cert_expires"'
URL = 'resource.type="uptime_url"'

API_CHECK = {
    "name": "projects/proj-a/uptimeCheckConfigs/api-health-abc123",
    "displayName": "API health",
    "monitoredResource": {"type": "uptime_url", "labels": {"host": "api.example.com", "project_id": "proj-a"}},
    "httpCheck": {
        "useSsl": True,
        "validateSsl": True,
        "path": "/healthz",
        "port": 443,
        "requestMethod": "GET",
        "headers": {"Authorization": "Bearer tok-SECRET-1", "X-Env": "prod"},
        "maskHeaders": True,
        "authInfo": {"username": "probe", "password": "pw-SECRET-2"},
        "acceptedResponseStatusCodes": [{"statusClass": "STATUS_CLASS_2XX"}, {"statusValue": 302}],
    },
    "period": "60s",
    "timeout": "10s",
    "selectedRegions": ["USA_VIRGINIA", "USA_IOWA", "USA_OREGON"],
    "checkerType": "STATIC_IP_CHECKERS",
    "contentMatchers": [{"content": "ok-SECRET-3", "matcher": "CONTAINS_STRING"}],
    "logCheckFailures": True,
    "userLabels": {"team": "platform"},
}
PLAIN_CHECK = {
    "name": "projects/proj-a/uptimeCheckConfigs/web-plain",
    "displayName": "Web (no TLS)",
    "monitoredResource": {"type": "uptime_url", "labels": {"host": "www.example.com"}},
    "httpCheck": {"path": "/", "port": 80, "body": "cGF5bG9hZC1TRUNSRVQtNA==", "requestMethod": "POST"},
    "period": "900s",
    "timeout": "30s",
    "disabled": True,
}
TCP_CHECK = {
    "name": "projects/proj-a/uptimeCheckConfigs/db-port",
    "displayName": "Database port",
    "monitoredResource": {"type": "servicedirectory_service", "labels": {"service_name": "db"}},
    "tcpCheck": {"port": 5432},
    "period": "300s",
    "timeout": "5s",
    "checkerType": "VPC_CHECKERS",
}
SYNTHETIC_CHECK = {
    "name": "projects/proj-a/uptimeCheckConfigs/login-flow",
    "displayName": "Login flow",
    "syntheticMonitor": {"cloudFunctionV2": {"name": "projects/proj-a/locations/us-east4/functions/login-probe"}},
    "period": "600s",
    "timeout": "60s",
}

EMAIL = {
    "name": "projects/proj-a/notificationChannels/111",
    "type": "email",
    "displayName": "On-call",
    "enabled": True,
    "verificationStatus": "VERIFIED",
    "labels": {"email_address": "oncall-SECRET-5@example.com"},
}
PAGER = {"name": "projects/proj-a/notificationChannels/222", "type": "pagerduty", "displayName": "Pager"}
OFF_CHANNEL = {"name": "projects/proj-a/notificationChannels/333", "type": "slack", "enabled": False}
UNVERIFIED = {"name": "projects/proj-a/notificationChannels/444", "type": "sms", "enabled": True,
              "verificationStatus": "UNVERIFIED"}
CHANNELS = [EMAIL, PAGER, OFF_CHANNEL, UNVERIFIED]


def policy(policy_id: str, *filters: str, channels=("111",), enabled=True, **extra) -> dict:
    """An AlertPolicy with one threshold condition per filter. Channels are named by project number, as the API may."""
    body = {
        "name": f"projects/proj-a/alertPolicies/{policy_id}",
        "displayName": f"Policy {policy_id}",
        "combiner": "OR",
        "conditions": [{"displayName": f"c{i}", "conditionThreshold": {"filter": f, "comparison": "COMPARISON_GT",
                                                                       "thresholdValue": 1, "duration": "60s"}}
                       for i, f in enumerate(filters)],
        "notificationChannels": [f"projects/123456789012/notificationChannels/{c}" for c in channels],
        **extra,
    }
    if enabled is not None:
        body["enabled"] = enabled
    return body


API_POLICY = policy("p-api", f'{PASSED} AND metric.label.check_id="api-health-abc123" AND {URL}', severity="CRITICAL")
ALL_CHECKS_POLICY = policy("p-all", f"{PASSED} AND {URL}", channels=("222",))
CPU_POLICY = policy("p-cpu", 'metric.type="compute.googleapis.com/instance/cpu/utilization" AND resource.type="gce_instance"')


def build(checks, policies, channels=CHANNELS):
    """Check, policy and channel records as main() builds them."""
    channel_records = [fetcher.channel_record(c) for c in channels]
    policy_records = None
    if policies is not None:
        policy_records = [p for p in (fetcher.alert_policy_record(p, channel_records) for p in policies) if p["watches_uptime"]]
    check_records = [fetcher.uptime_check_record(c) for c in checks]
    return [{**c, **fetcher.alerting_status(c, policy_records)} for c in check_records], policy_records


def one(check, *policies, channels=CHANNELS) -> dict:
    return build([check], list(policies), channels)[0][0]


# --- pure transforms (no SDK) ---

def test_an_https_check_reports_its_target_schedule_and_regions():
    record = fetcher.uptime_check_record(API_CHECK)
    assert (record["check_id"], record["display_name"]) == ("api-health-abc123", "API health")
    assert (record["target_type"], record["target_host"]) == ("uptime_url", "api.example.com")
    assert (record["protocol"], record["path"], record["port"], record["request_method"]) == ("HTTPS", "/healthz", 443, "GET")
    assert record["validates_ssl"] is True
    assert (record["period"], record["period_seconds"], record["timeout"], record["timeout_seconds"]) == ("60s", 60, "10s", 10)
    assert record["selected_regions"] == ["USA_IOWA", "USA_OREGON", "USA_VIRGINIA"]
    assert (record["checker_type"], record["private"], record["disabled"]) == ("STATIC_IP_CHECKERS", False, False)
    assert record["has_content_matcher"] is True and record["content_matcher_types"] == ["CONTAINS_STRING"]
    assert record["accepted_status_codes"] == ["302", "STATUS_CLASS_2XX"]
    assert record["log_check_failures"] is True and record["user_labels"] == {"team": "platform"}


def test_no_password_header_value_body_or_matcher_content_is_written():
    records = [fetcher.uptime_check_record(c) for c in (API_CHECK, PLAIN_CHECK)]
    written = json.dumps(records + [fetcher.channel_record(EMAIL)])
    assert "SECRET" not in written and "probe" not in written and "cGF5bG9hZC" not in written
    api, plain = records
    assert api["header_names"] == ["Authorization", "X-Env"] and api["headers_masked"] is True
    assert api["authentication"] == "basic" and api["has_request_body"] is False
    assert plain["has_request_body"] is True and plain["authentication"] is None and plain["header_names"] == []


def test_a_plain_http_check_has_no_certificate_verdict_and_absent_fields_are_not_guessed():
    record = fetcher.uptime_check_record(PLAIN_CHECK)
    assert (record["protocol"], record["validates_ssl"], record["disabled"]) == ("HTTP", None, True)
    assert record["selected_regions"] == [] and record["checker_type"] is None and record["private"] is False
    assert record["has_content_matcher"] is False and record["content_matcher_types"] == []
    no_validation = fetcher.uptime_check_record({**API_CHECK, "httpCheck": {"useSsl": True}})
    assert (no_validation["protocol"], no_validation["validates_ssl"], no_validation["path"]) == ("HTTPS", False, None)
    empty_matcher = fetcher.uptime_check_record({**API_CHECK, "contentMatchers": [{"content": ""}]})
    assert empty_matcher["has_content_matcher"] is False


def test_tcp_private_group_and_synthetic_targets():
    tcp = fetcher.uptime_check_record(TCP_CHECK)
    assert (tcp["protocol"], tcp["port"], tcp["target_type"], tcp["private"]) == ("TCP", 5432, "servicedirectory_service", True)
    assert tcp["target_labels"] == {"service_name": "db"} and tcp["target_host"] is None
    synthetic = fetcher.uptime_check_record(SYNTHETIC_CHECK)
    assert (synthetic["protocol"], synthetic["target_type"]) == ("SYNTHETIC", "synthetic_monitor")
    assert synthetic["synthetic_monitor_function"] == "projects/proj-a/locations/us-east4/functions/login-probe"
    group = fetcher.uptime_check_record({"name": "projects/p/uptimeCheckConfigs/g", "tcpCheck": {"port": 22},
                                         "resourceGroup": {"groupId": "42", "resourceType": "INSTANCE"}, "isInternal": True})
    assert (group["target_type"], group["resource_group_id"], group["resource_group_type"]) == ("resource_group", "42", "INSTANCE")
    assert group["private"] is True
    assert fetcher.uptime_check_record({"name": "projects/p/uptimeCheckConfigs/x"})["protocol"] == "UNKNOWN"


def test_check_id_tests_are_read_from_filters_mql_and_promql():
    selectors = fetcher.check_id_selectors
    assert selectors('metric.label.check_id="a-1" AND resource.type="uptime_url"') == [("equals", "a-1")]
    assert selectors('metric.labels.check_id = "a-1"') == [("equals", "a-1")]
    assert selectors('metric.labels.check_id = one_of("a-1", "b-2") AND x="y"') == [("equals", "a-1"), ("equals", "b-2")]
    assert selectors('metric.labels.check_id = starts_with("prod-")') == [("prefix", "prod-")]
    assert selectors('metric.labels.check_id = ends_with("-api")') == [("suffix", "-api")]
    assert selectors('metric.labels.check_id = has_substring("api")') == [("substring", "api")]
    assert selectors('metric.labels.check_id = monitoring.regex.full_match("(a|b)-.*")') == [("regex", "(a|b)-.*")]
    assert selectors("fetch uptime_url | filter (metric.check_id == 'a-1')") == [("equals", "a-1")]
    assert selectors("fetch uptime_url | filter metric.check_id =~ 'a-.*'") == [("regex", "a-.*")]
    assert selectors('avg_over_time(m{check_id="a-1"}[5m]) < 1') == [("equals", "a-1")]
    assert selectors('m{check_id=~"a-1|b-2"}') == [("regex", "a-1|b-2")]
    # Tests this fetcher does not decide, and text that only mentions the label.
    assert selectors('metric.label.check_id!="a-1"') == [("other", "!=")]
    assert selectors('NOT metric.label.check_id="a-1"') == [("other", "=")]
    assert selectors('metric.labels.check_id = mystery("a")') == [("other", "=")]
    assert selectors("fetch uptime_url | group_by [metric.check_id]") == []
    assert selectors('resource.type="uptime_url"') == [] and selectors(None) == []


def test_a_selector_matches_whole_ids_only():
    matches = fetcher.selector_matches
    assert matches(("equals", "api"), "api") and not matches(("equals", "api"), "api-v2")
    assert matches(("prefix", "prod-"), "prod-api") and not matches(("prefix", "prod-"), "nonprod-api")
    assert matches(("suffix", "-api"), "prod-api") and matches(("substring", "d-a"), "prod-api")
    assert matches(("regex", "a-1|b-2"), "b-2") and not matches(("regex", "a-1|b-2"), "b-22")
    assert not matches(("regex", "(unclosed"), "x") and not matches(("other", "!="), "x")


def test_only_conditions_on_uptime_metrics_count_as_uptime_conditions():
    assert fetcher.uptime_condition(f"{PASSED} AND {URL}") == {
        "filter": f"{PASSED} AND {URL}", "kind": "threshold", "uptime_metrics": ["check_passed"], "names_check_id": False,
        "undecided_check_id_test": False, "resource_types": ["uptime_url"], "other_label_tests": []}
    promql = 'monitoring_googleapis_com:uptime_check_check_passed{check_id="a-1"} < 1'
    assert fetcher.uptime_condition(promql)["uptime_metrics"] == ["check_passed"]
    assert fetcher.uptime_condition(f'{CERT} AND metric.label.check_id!="a"')["undecided_check_id_test"] is True
    assert fetcher.uptime_condition(CPU_POLICY["conditions"][0]["conditionThreshold"]["filter"]) is None
    # A log filter or a host named like the metric family is not an uptime condition.
    assert fetcher.uptime_condition('resource.label.host="uptime_check_host"') is None


def test_every_kind_of_metric_condition_is_read_and_log_conditions_are_not():
    conditions = [
        {"conditionThreshold": {"filter": "t", "denominatorFilter": "d"}},
        {"conditionAbsent": {"filter": "a"}},
        {"conditionMonitoringQueryLanguage": {"query": "m"}},
        {"conditionPrometheusQueryLanguage": {"query": "p"}},
        {"conditionMatchedLog": {"filter": "log"}},
        {"conditionSql": {"query": "sql"}},
    ]
    assert fetcher.condition_texts({"conditions": conditions}) == ["t", "d", "a", "m", "p"]
    assert fetcher.condition_texts({}) == []


def test_a_channel_is_usable_unless_disabled_or_unverified():
    records = {c["name"]: c for c in map(fetcher.channel_record, CHANNELS)}
    assert [records[i]["usable"] for i in ("111", "222", "333", "444")] == [True, True, False, False]
    assert (records["222"]["enabled"], records["222"]["verification_status"]) == (None, None)
    assert records["111"] == {"name": "111", "resource_name": "projects/proj-a/notificationChannels/111", "type": "email",
                              "display_name": "On-call", "enabled": True, "verification_status": "VERIFIED", "usable": True}


def test_a_policy_record_keeps_its_uptime_conditions_and_counts_working_channels():
    channels = [fetcher.channel_record(c) for c in CHANNELS]
    mixed = policy("p", f'{PASSED} AND metric.label.check_id="a"', "metric.type=\"other\"", channels=("111", "333", "999"))
    record = fetcher.alert_policy_record(mixed, channels)
    assert (record["name"], record["display_name"], record["enabled"], record["invalid"]) == ("p", "Policy p", True, False)
    assert record["condition_count"] == 2 and len(record["uptime_conditions"]) == 1 and record["watches_uptime"] is True
    assert record["notification_channels"] == ["111", "333", "999"]
    assert (record["notification_channel_count"], record["usable_notification_channel_count"]) == (3, 1)
    assert record["notification_channel_types"] == ["email", "slack"]
    assert fetcher.alert_policy_record(CPU_POLICY, channels)["watches_uptime"] is False
    invalid = fetcher.alert_policy_record({**API_POLICY, "validity": {"code": 9, "message": "bad filter"}}, channels)
    assert invalid["invalid"] is True
    assert fetcher.alert_policy_record(policy("p", PASSED, enabled=None), channels)["enabled"] is None


def test_a_check_named_by_an_enabled_policy_with_a_working_channel_is_alerted():
    check = one(API_CHECK, API_POLICY, CPU_POLICY)
    assert (check["alert_policy_count"], check["alerted"], check["alerted_by_check_id"]) == (1, True, True)
    assert check["alert_policies"] == [{
        "name": "p-api", "display_name": "Policy p-api", "matched_by": "check_id", "uptime_metrics": ["check_passed"],
        "watches_availability": True, "enabled": True, "invalid": False, "notification_channel_count": 1,
        "usable_notification_channel_count": 1, "alerts": True,
    }]
    # The same policy does not watch another check.
    other = one(TCP_CHECK, API_POLICY)
    assert (other["alert_policy_count"], other["alerted"], other["alert_policies"]) == (0, False, [])


def test_a_policy_that_names_no_check_watches_every_check_of_its_resource_type_but_not_by_id():
    check = one(PLAIN_CHECK, ALL_CHECKS_POLICY)
    assert check["alert_policies"][0]["matched_by"] == "all_checks"
    assert (check["alerted"], check["alerted_by_check_id"]) == (True, False)


def test_a_policy_matching_by_pattern_is_reported_as_a_pattern():
    pattern = policy("p-pat", f'{PASSED} AND metric.labels.check_id = starts_with("api-")')
    check = one(API_CHECK, pattern)
    assert (check["alert_policies"][0]["matched_by"], check["alerted"], check["alerted_by_check_id"]) == ("check_id_pattern", True, False)
    assert one(TCP_CHECK, pattern)["alert_policies"] == []


def test_a_policy_that_cannot_notify_or_is_off_does_not_count_as_alerting():
    cases = {
        "disabled policy": policy("p", f'{PASSED} AND metric.label.check_id="api-health-abc123"', enabled=False),
        "enabled state not reported": policy("p", f'{PASSED} AND metric.label.check_id="api-health-abc123"', enabled=None),
        "no channel": policy("p", f'{PASSED} AND metric.label.check_id="api-health-abc123"', channels=()),
        "disabled channel": policy("p", f'{PASSED} AND metric.label.check_id="api-health-abc123"', channels=("333",)),
        "unverified channel": policy("p", f'{PASSED} AND metric.label.check_id="api-health-abc123"', channels=("444",)),
        "channel that no longer exists": policy("p", f'{PASSED} AND metric.label.check_id="api-health-abc123"', channels=("999",)),
        "invalid policy": policy("p", f'{PASSED} AND metric.label.check_id="api-health-abc123"',
                                 validity={"code": 3, "message": "invalid"}),
        "certificate expiry only": policy("p", f'{CERT} AND metric.label.check_id="api-health-abc123"'),
    }
    for why, bad in cases.items():
        check = one(API_CHECK, bad)
        assert check["alert_policy_count"] == 1, why
        assert check["alerted"] is False and check["alert_policies"][0]["alerts"] is False, why


def test_how_a_check_is_matched_is_read_from_the_availability_condition():
    # check_passed for every check, certificate expiry for this one by id: it is alerted, but not by its id.
    both = policy("p", f"{PASSED} AND {URL}", f'{CERT} AND metric.label.check_id="api-health-abc123"')
    entry = one(API_CHECK, both)["alert_policies"][0]
    assert entry["matched_by"] == "all_checks" and entry["uptime_metrics"] == ["check_passed", "time_until_ssl_cert_expires"]
    assert one(API_CHECK, both)["alerted_by_check_id"] is False
    # For a check the id condition does not name, only the availability condition applies.
    assert one(PLAIN_CHECK, both)["alert_policies"][0]["uptime_metrics"] == ["check_passed"]


def test_a_check_id_is_not_found_inside_a_host_name_or_a_longer_id():
    host_only = policy("p", f'{PASSED} AND metric.label.check_id="other" AND resource.label.host="db-port.example.com"')
    assert one(TCP_CHECK, host_only)["alert_policies"] == []
    longer = policy("p", f'{PASSED} AND metric.label.check_id="db-port-2"')
    assert one(TCP_CHECK, longer)["alert_policies"] == []
    negated = policy("p", f'{PASSED} AND metric.label.check_id!="db-port"')
    assert one(TCP_CHECK, negated)["alert_policies"] == []


def test_unread_policies_leave_the_alerting_verdict_unknown():
    checks, policies = build([API_CHECK], None)
    assert policies is None
    assert (checks[0]["alert_policies"], checks[0]["alert_policy_count"], checks[0]["alerted"]) == (None, None, None)
    summary = fetcher.summarize(checks, None)
    assert summary["alert_policies_readable"] is False and summary["total_uptime_checks"] == 1
    for unknown in ("total_alert_policies", "total_notification_channels", "uptime_alert_policies", "checks_with_alerting",
                    "checks_without_alerting", "checks_without_alerting_names", "alerting_percentage",
                    "checks_alerted_by_check_id", "checks_with_no_alert_policy", "enabled_uptime_alert_policies",
                    "uptime_alert_policies_matching_no_check"):
        assert summary[unknown] is None, unknown


def test_summary_counts_and_is_documented(assert_summary_documented):
    stale = policy("p-stale", f'{PASSED} AND metric.label.check_id="deleted-check"', enabled=False)
    checks, policies = build([API_CHECK, PLAIN_CHECK, TCP_CHECK, SYNTHETIC_CHECK], [API_POLICY, CPU_POLICY, stale])
    summary = fetcher.summarize(checks, policies, total_alert_policies=3, total_notification_channels=4)
    assert summary == {
        "monitoring_api_readable": True,
        "alert_policies_readable": True,
        "total_uptime_checks": 4,
        "disabled_uptime_checks": 1,
        "checks_by_protocol": {"HTTPS": 1, "HTTP": 1, "TCP": 1, "SYNTHETIC": 1, "UNKNOWN": 0},
        "private_uptime_checks": 1,
        "https_checks_validating_ssl": 1,
        "https_checks_not_validating_ssl": 0,
        "checks_with_content_matcher": 1,
        "longest_period_seconds": 900,
        "total_alert_policies": 3,
        "total_notification_channels": 4,
        "uptime_alert_policies": 2,
        "enabled_uptime_alert_policies": 1,
        "uptime_alert_policies_matching_no_check": 1,
        "checks_with_alerting": 1,
        "checks_without_alerting": 3,
        "checks_without_alerting_names": ["Database port", "Login flow", "Web (no TLS)"],
        "alerting_percentage": 25,
        "checks_alerted_by_check_id": 1,
        "checks_with_no_alert_policy": 3,
    }
    assert_summary_documented("gcp/monitoring_uptime_checks", summary)


def test_summary_of_a_project_with_no_checks_claims_no_coverage():
    summary = fetcher.summarize([], [], total_alert_policies=0, total_notification_channels=0)
    assert (summary["total_uptime_checks"], summary["checks_with_alerting"], summary["alerting_percentage"]) == (0, 0, 0)
    assert summary["longest_period_seconds"] is None and summary["checks_without_alerting_names"] == []
    unread = fetcher.summarize([], None, api_readable=False)
    assert (unread["monitoring_api_readable"], unread["alert_policies_readable"]) == (False, False)
    assert unread["checks_with_alerting"] is None


# --- what a condition's filter really selects (review r3) ---

GCE_CHECK = {
    "name": "projects/proj-a/uptimeCheckConfigs/vm-ssh",
    "displayName": "VM ssh",
    "monitoredResource": {"type": "gce_instance", "labels": {"instance_id": "42", "zone": "us-east4-a", "project_id": "proj-a"}},
    "tcpCheck": {"port": 22},
    "period": "60s",
    "timeout": "10s",
}


def test_a_policy_for_one_resource_type_does_not_watch_checks_of_another_type():
    # Google requires a threshold filter to name the resource type, so this is the documented "every check" form.
    assert one(API_CHECK, ALL_CHECKS_POLICY)["alerted"] is True
    for other_type in (TCP_CHECK, GCE_CHECK, SYNTHETIC_CHECK):
        check = one(other_type, ALL_CHECKS_POLICY)
        assert (check["alerted"], check["alert_policies"]) == (False, []), other_type["displayName"]
    # The type a check reports under: its monitored resource, a Cloud Run revision for a synthetic monitor.
    vm_policy = policy("p-vm", f'{PASSED} AND resource.type="gce_instance"')
    assert one(GCE_CHECK, vm_policy)["alerted"] is True and one(API_CHECK, vm_policy)["alerted"] is False
    synthetic_policy = policy("p-syn", f'{PASSED} AND resource.type = "cloud_run_revision"')
    assert one(SYNTHETIC_CHECK, synthetic_policy)["alert_policies"][0]["matched_by"] == "all_checks"
    group = {"name": "projects/p/uptimeCheckConfigs/g", "tcpCheck": {"port": 22},
             "resourceGroup": {"groupId": "42", "resourceType": "INSTANCE"}}
    assert one(group, vm_policy)["alerted"] is True and one(group, ALL_CHECKS_POLICY)["alerted"] is False
    # A check named by id under the wrong resource type is not watched either: the filter selects no time series.
    wrong_type = policy("p", f'{PASSED} AND metric.label.check_id="vm-ssh" AND {URL}')
    assert one(GCE_CHECK, wrong_type)["alert_policies"] == []


def test_a_policy_narrowed_to_another_host_does_not_watch_this_check():
    other_host = policy("p", f'{PASSED} AND {URL} AND resource.label.host="www.example.com"')
    assert one(API_CHECK, other_host)["alert_policies"] == []
    own_host = policy("p", f'{PASSED} AND {URL} AND resource.labels.host = one_of("api.example.com", "x.example.com")')
    assert one(API_CHECK, own_host)["alert_policies"][0]["matched_by"] == "all_checks"
    assert one(API_CHECK, own_host)["alerted"] is True
    either = policy("p", f'{PASSED} AND {URL} AND (resource.label.host="www.example.com" OR resource.label.host="api.example.com")')
    assert one(API_CHECK, either)["alerted"] is True


def test_a_condition_with_no_check_id_and_a_test_that_cannot_be_decided_watches_nothing():
    cases = {
        "metric label": f'{PASSED} AND {URL} AND metric.label.checker_location="usa-iowa"',
        "resource label the check does not have": f'{PASSED} AND resource.type="gce_instance" AND resource.label.cluster="c"',
        "negated resource type": f'{PASSED} AND resource.type!="gce_instance"',
        "metadata": f'{PASSED} AND {URL} AND metadata.user_labels.env="prod"',
        "group": f'{PASSED} AND {URL} AND group.id="77"',
    }
    for why, text in cases.items():
        narrowed = policy("p", text)
        for check in (API_CHECK, GCE_CHECK):
            record = one(check, narrowed)
            assert (record["alerted"], record["alert_policies"]) == (False, []), why
    # The policy record says what was not evaluated, and the summary counts the policy as matching no check.
    checks, policies = build([API_CHECK], [policy("p", cases["metric label"])])
    assert policies[0]["uptime_conditions"][0]["other_label_tests"] == ["metric.label.checker_location"]
    assert fetcher.summarize(checks, policies)["uptime_alert_policies_matching_no_check"] == 1
    # A check named by its id stays watched: the id decides, whatever else the filter tests.
    named = policy("p", f'{PASSED} AND metric.label.check_id="api-health-abc123" AND metric.label.checker_location="usa-iowa"')
    assert one(API_CHECK, named)["alerted_by_check_id"] is True


def test_mql_and_promql_conditions_are_held_to_the_resource_type_and_labels_they_name():
    def language_policy(kind, query):
        body = policy("p", PASSED)
        body["conditions"] = [{kind: {"query": query}}]
        return body

    metric = "monitoring.googleapis.com/uptime_check/check_passed"
    mql_vm = language_policy("conditionMonitoringQueryLanguage",
                             f"fetch gce_instance | metric '{metric}' | group_by [], [v: count_true(not(value.check_passed))] | condition v > 1")
    assert one(GCE_CHECK, mql_vm)["alerted"] is True and one(API_CHECK, mql_vm)["alert_policies"] == []
    mql_host = language_policy("conditionMonitoringQueryLanguage",
                               f"fetch uptime_url::{metric} | filter (resource.host == 'www.example.com') | condition val() < 1")
    assert one(API_CHECK, mql_host)["alert_policies"] == []
    promql = "monitoring_googleapis_com:uptime_check_check_passed"
    prom_all = language_policy("conditionPrometheusQueryLanguage", f'avg_over_time({promql}{{monitored_resource="uptime_url"}}[5m]) < 1')
    assert one(API_CHECK, prom_all)["alerted"] is True and one(GCE_CHECK, prom_all)["alert_policies"] == []
    prom_host = language_policy("conditionPrometheusQueryLanguage", f'{promql}{{host="www.example.com"}} == 0')
    assert one(API_CHECK, prom_host)["alert_policies"] == []
    prom_own_host = language_policy("conditionPrometheusQueryLanguage", f'{promql}{{host=~"api.*"}} == 0')
    assert one(API_CHECK, prom_own_host)["alerted"] is True
    prom_unknown = language_policy("conditionPrometheusQueryLanguage", f'{promql}{{checker_location="usa-iowa"}} == 0')
    assert one(API_CHECK, prom_unknown)["alert_policies"] == []


def test_a_condition_that_fires_on_missing_data_is_not_an_alert_on_a_failing_check():
    # A failing check still writes check_passed points (false), so an absence condition stays quiet.
    by_id = f'{PASSED} AND metric.label.check_id="api-health-abc123" AND {URL}'
    absent = policy("p", by_id)
    absent["conditions"] = [{"conditionAbsent": {"filter": by_id, "duration": "300s"}}]
    entry = one(API_CHECK, absent)["alert_policies"][0]
    assert (entry["watches_availability"], entry["alerts"]) == (False, False)
    assert one(API_CHECK, absent)["alerted"] is False
    # check_passed only in the denominator of a ratio: the numerator is what is compared with the threshold.
    ratio = policy("p", 'metric.type="custom.googleapis.com/errors" AND resource.type="global"')
    ratio["conditions"][0]["conditionThreshold"]["denominatorFilter"] = by_id
    assert one(API_CHECK, ratio)["alerted"] is False
    mql_absent = policy("p", PASSED)
    mql_absent["conditions"] = [{"conditionMonitoringQueryLanguage": {
        "query": "fetch uptime_url::monitoring.googleapis.com/uptime_check/check_passed | absent_for 10m"}}]
    assert one(API_CHECK, mql_absent)["alerted"] is False
    prom_absent = policy("p", PASSED)
    prom_absent["conditions"] = [{"conditionPrometheusQueryLanguage": {
        "query": 'absent(monitoring_googleapis_com:uptime_check_check_passed{check_id="api-health-abc123"})'}}]
    assert one(API_CHECK, prom_absent)["alerted"] is False
    kinds = [c["kind"] for p in (absent, ratio, mql_absent, prom_absent)
             for c in fetcher.alert_policy_record(p, [])["uptime_conditions"]]
    assert kinds == ["absent", "denominator", "absent", "absent"]
    assert fetcher.alert_policy_record(API_POLICY, [])["uptime_conditions"][0]["kind"] == "threshold"


def test_a_check_id_inside_a_negated_group_is_not_read_as_a_match():
    grouped = policy("p", f'{PASSED} AND NOT (resource.type="uptime_url" AND metric.label.check_id="api-health-abc123")')
    assert one(API_CHECK, grouped)["alert_policies"] == []
    mql = policy("p", PASSED)
    mql["conditions"] = [{"conditionMonitoringQueryLanguage": {"query": (
        "fetch uptime_url::monitoring.googleapis.com/uptime_check/check_passed"
        " | filter not (resource.host == 'x' && metric.check_id == 'api-health-abc123')")}}]
    assert one(API_CHECK, mql)["alert_policies"] == []
    assert fetcher.check_id_selectors('metric.type="m" AND NOT (resource.type="x" AND metric.label.check_id="a")') == [("other", "=")]
    # A label key written in quotes is still the check id test, not a filter that names no check.
    assert fetcher.check_id_selectors('metric.labels."check_id"="a-1"') == [("equals", "a-1")]
    quoted_key = policy("p", f'{PASSED} AND {URL} AND metric.labels."check_id"="web-plain"')
    assert one(API_CHECK, quoted_key)["alert_policies"] == [] and one(PLAIN_CHECK, quoted_key)["alerted_by_check_id"] is True
    # A name that merely ends in "not" does not negate.
    assert fetcher.check_id_selectors('resource.label.knot="x" AND metric.label.check_id="a"') == [("equals", "a")]


def test_a_query_string_in_the_path_is_not_written():
    record = fetcher.uptime_check_record({**API_CHECK, "httpCheck": {"useSsl": True, "path": "/healthz?token=tok-SECRET-9&v=2"}})
    assert (record["path"], record["path_has_query"]) == ("/healthz", True)
    assert "SECRET" not in json.dumps(record)
    plain = fetcher.uptime_check_record(API_CHECK)
    assert (plain["path"], plain["path_has_query"]) == ("/healthz", False)
    assert fetcher.uptime_check_record(TCP_CHECK)["path_has_query"] is False


def test_malformed_policies_and_checks_do_not_stop_the_run():
    record = fetcher.alert_policy_record({"notificationChannels": [None, 7, "projects/p/notificationChannels/111"],
                                          "conditions": [None, {"conditionThreshold": None}, {"conditionThreshold": {"filter": 5}}]},
                                         [fetcher.channel_record(EMAIL)])
    assert record["notification_channels"] == ["111"] and record["usable_notification_channel_count"] == 1
    assert record["uptime_conditions"] == []
    check = fetcher.uptime_check_record({"name": "projects/p/uptimeCheckConfigs/x", "monitoredResource": {"type": "uptime_url"},
                                         "httpCheck": {"path": 5, "acceptedResponseStatusCodes": [None]}, "contentMatchers": [None]})
    assert fetcher.alerting_status(check, [fetcher.alert_policy_record(ALL_CHECKS_POLICY, [])])["alert_policy_count"] == 1


# --- main() through the discovery client (needs the gcp extra) ---

CHECKS_URL = r"/v3/projects/proj-a/uptimeCheckConfigs"
POLICIES_URL = r"/v3/projects/proj-a/alertPolicies"
CHANNELS_URL = r"/v3/projects/proj-a/notificationChannels"


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for check in (API_CHECK, PLAIN_CHECK, TCP_CHECK, SYNTHETIC_CHECK,
                  {"name": "n", "resourceGroup": {"groupId": "42", "resourceType": "INSTANCE"}, "isInternal": True,
                   "httpCheck": {"serviceAgentAuthentication": {"type": "OIDC_TOKEN"}}}):
        assert unknown_fields("monitoring", "v3", "UptimeCheckConfig", check) == []
    for one_policy in (API_POLICY, ALL_CHECKS_POLICY, CPU_POLICY, {**API_POLICY, "validity": {"code": 9, "message": "m"}}):
        assert unknown_fields("monitoring", "v3", "AlertPolicy", one_policy) == []
    assert unknown_fields("monitoring", "v3", "AlertPolicy", {"conditions": [
        {"conditionThreshold": {"filter": "t", "denominatorFilter": "d"}},
        {"conditionAbsent": {"filter": "a"}},
        {"conditionMonitoringQueryLanguage": {"query": "m"}},
        {"conditionPrometheusQueryLanguage": {"query": "p"}},
        {"conditionMatchedLog": {"filter": "log"}},
        {"conditionSql": {"query": "sql"}},
    ]}) == []
    for channel in CHANNELS:
        assert unknown_fields("monitoring", "v3", "NotificationChannel", channel) == []
    assert unknown_fields("monitoring", "v3", "ListUptimeCheckConfigsResponse",
                          {"uptimeCheckConfigs": [TCP_CHECK], "nextPageToken": "t", "totalSize": 1}) == []
    assert unknown_fields("monitoring", "v3", "ListAlertPoliciesResponse", {"alertPolicies": [CPU_POLICY], "nextPageToken": "t"}) == []
    assert unknown_fields("monitoring", "v3", "ListNotificationChannelsResponse",
                          {"notificationChannels": [PAGER], "nextPageToken": "t"}) == []


def route_happy_path(gcp_fake):
    gcp_fake.on(CHECKS_URL, {"uptimeCheckConfigs": [TCP_CHECK, API_CHECK], "nextPageToken": "page2"},
                {"uptimeCheckConfigs": [PLAIN_CHECK]})
    gcp_fake.on(POLICIES_URL, {"alertPolicies": [CPU_POLICY, ALL_CHECKS_POLICY], "nextPageToken": "page2"},
                {"alertPolicies": [API_POLICY]})
    gcp_fake.on(CHANNELS_URL, {"notificationChannels": CHANNELS})


def test_main_reads_every_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path, assert_summary_documented):
    route_happy_path(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert gcp_fake.method_ids == [
        "monitoring.projects.uptimeCheckConfigs.list", "monitoring.projects.uptimeCheckConfigs.list",
        "monitoring.projects.alertPolicies.list", "monitoring.projects.alertPolicies.list",
        "monitoring.projects.notificationChannels.list",
    ]
    assert "pageToken=page2" in gcp_fake.calls[1] and "pageToken=page2" in gcp_fake.calls[3]

    results = evidence["results"]
    assert [c["check_id"] for c in results["uptime_checks"]] == ["api-health-abc123", "db-port", "web-plain"]
    # The CPU policy is not an uptime policy, and only the channels the uptime policies name are written.
    assert [p["name"] for p in results["alert_policies"]] == ["p-all", "p-api"]
    assert [c["name"] for c in results["notification_channels"]] == ["111", "222"]
    api, tcp, plain = results["uptime_checks"]
    assert [p["name"] for p in api["alert_policies"]] == ["p-all", "p-api"] and api["alerted_by_check_id"] is True
    assert [p["matched_by"] for p in plain["alert_policies"]] == ["all_checks"] and plain["alerted"] is True
    # p-all reads resource type uptime_url, so it does not watch the Service Directory check.
    assert (tcp["alert_policies"], tcp["alerted"]) == ([], False)
    assert "SECRET" not in json.dumps(evidence)

    summary = evidence["summary"]
    assert (summary["total_uptime_checks"], summary["checks_with_alerting"], summary["checks_without_alerting"]) == (3, 2, 1)
    assert summary["checks_without_alerting_names"] == ["Database port"]
    assert (summary["total_alert_policies"], summary["uptime_alert_policies"], summary["total_notification_channels"]) == (3, 2, 4)
    assert summary["checks_alerted_by_check_id"] == 1 and summary["disabled_uptime_checks"] == 1
    assert_summary_documented("gcp/monitoring_uptime_checks", summary)

    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_monitoring_uptime_checks_proj-a.json").exists()
    gcp_fake.assert_clean()
    assert gcp_fake.scopes_asked == [["https://www.googleapis.com/auth/monitoring.read"]]


def test_checks_with_no_policy_at_all_are_counted_as_unwatched(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CHECKS_URL, {"uptimeCheckConfigs": [API_CHECK, TCP_CHECK]})
    gcp_fake.on(POLICIES_URL, {})
    gcp_fake.on(CHANNELS_URL, {})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    summary = evidence["summary"]
    assert (summary["checks_with_alerting"], summary["checks_without_alerting"], summary["checks_with_no_alert_policy"]) == (0, 2, 2)
    assert summary["checks_without_alerting_names"] == ["API health", "Database port"]
    assert summary["alert_policies_readable"] is True and summary["alerting_percentage"] == 0
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/uptimeCheckConfigs", service_disabled("monitoring.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["monitoring_api_readable"] is False and summary["total_uptime_checks"] == 0
    assert summary["alert_policies_readable"] is False and summary["checks_with_alerting"] is None
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["monitoring.projects.uptimeCheckConfigs.list"]
    assert len(gcp_fake.calls) == 1


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/uptimeCheckConfigs", permission_denied("monitoring.uptimeCheckConfigs.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "monitoring.projects.uptimeCheckConfigs.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["monitoring.projects.uptimeCheckConfigs.list"]
    assert evidence["summary"]["monitoring_api_readable"] is False


def test_a_check_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CHECKS_URL, {"uptimeCheckConfigs": [API_CHECK], "nextPageToken": "page2"},
                permission_denied("monitoring.uptimeCheckConfigs.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["uptime_checks"] == [] and evidence["summary"]["monitoring_api_readable"] is False


def test_policies_that_fail_part_way_leave_every_check_unjudged(gcp_fake, monkeypatch, tmp_path):
    # The first policy page holds the policy that watches the check. A verdict from that page alone would read as whole.
    gcp_fake.on(CHECKS_URL, {"uptimeCheckConfigs": [API_CHECK, TCP_CHECK]})
    gcp_fake.on(POLICIES_URL, {"alertPolicies": [API_POLICY], "nextPageToken": "page2"},
                permission_denied("monitoring.alertPolicies.list"))
    gcp_fake.on(CHANNELS_URL, {"notificationChannels": CHANNELS})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["monitoring.projects.alertPolicies.list"]
    assert evidence["results"]["alert_policies"] == [] and evidence["results"]["notification_channels"] == []
    assert [c["alerted"] for c in evidence["results"]["uptime_checks"]] == [None, None]
    summary = evidence["summary"]
    assert summary["monitoring_api_readable"] is True and summary["total_uptime_checks"] == 2
    assert summary["alert_policies_readable"] is False
    assert summary["checks_with_alerting"] is None and summary["checks_without_alerting"] is None


def test_denied_channels_leave_every_check_unjudged(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CHECKS_URL, {"uptimeCheckConfigs": [API_CHECK]})
    gcp_fake.on(POLICIES_URL, {"alertPolicies": [API_POLICY]})
    gcp_fake.on(CHANNELS_URL, permission_denied("monitoring.notificationChannels.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["monitoring.projects.notificationChannels.list"]
    assert evidence["results"]["uptime_checks"][0]["alerted"] is None
    assert evidence["summary"]["alert_policies_readable"] is False and evidence["summary"]["total_alert_policies"] is None

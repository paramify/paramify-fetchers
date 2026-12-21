"""aws_cloudwatch_detections shows which detections sit on the audit trail and where their alerts go.

The fetcher follows each CloudTrail trail to its CloudWatch Logs log group, reads the
group's metric filters, then finds the alarms on those filters' metrics and the anomaly
detectors on the group. Each test runs the real fetcher against a fake `aws`. The cases
that matter: a trail with no log group is a fact, not a failure; a call that fails
leaves its field null rather than empty and fails the run; and alarms are read in the
log group's own region, not the run's.
"""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY, IDENTITY_RULE, run_fetcher

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

FETCHER = "cloudwatch_detections"
ACCOUNT = IDENTITY["Account"]
WEST = "us-gov-west-1"
EAST = "us-gov-east-1"
DENIED = "An error occurred (AccessDeniedException) when calling the {} operation: User is not authorized"
NOT_FOUND = ("An error occurred (ResourceNotFoundException) when calling the DescribeMetricFilters "
             "operation: The specified log group does not exist.")
TOPIC = f"arn:aws-us-gov:sns:{WEST}:{ACCOUNT}:example-security-alerts"


def _trail(name, region=WEST, log_group=None, account=ACCOUNT, org=False):
    trail = {"Name": name, "TrailARN": f"arn:aws-us-gov:cloudtrail:{region}:{account}:trail/{name}",
             "HomeRegion": region, "IsMultiRegionTrail": True, "IsOrganizationTrail": org}
    if log_group:
        trail["CloudWatchLogsLogGroupArn"] = _group_arn(log_group, region, account) + ":*"
        trail["CloudWatchLogsRoleArn"] = f"arn:aws-us-gov:iam::{account}:role/example-cloudtrail-to-logs"
    return trail


def _group_arn(name, region=WEST, account=ACCOUNT):
    return f"arn:aws-us-gov:logs:{region}:{account}:log-group:{name}"


def _filter(name, metric, namespace="CloudTrailMetrics", pattern='{ $.errorCode = "AccessDenied" }'):
    return {"filterName": name, "filterPattern": pattern, "logGroupName": "x",
            "metricTransformations": [{"metricName": metric, "metricNamespace": namespace, "metricValue": "1"}]}


def _alarm(name, metric, namespace="CloudTrailMetrics", actions=(TOPIC,), enabled=True, region=WEST):
    return {"AlarmName": name, "AlarmArn": f"arn:aws-us-gov:cloudwatch:{region}:{ACCOUNT}:alarm:{name}",
            "StateValue": "OK", "MetricName": metric, "Namespace": namespace, "Statistic": "Sum",
            "Period": 300, "EvaluationPeriods": 1, "Threshold": 1.0,
            "ComparisonOperator": "GreaterThanOrEqualToThreshold", "ActionsEnabled": enabled,
            "AlarmActions": list(actions), "OKActions": [], "InsufficientDataActions": []}


def _composite(name, rule, actions=(TOPIC,)):
    return {"AlarmName": name, "AlarmArn": f"arn:aws-us-gov:cloudwatch:{WEST}:{ACCOUNT}:alarm:{name}",
            "StateValue": "OK", "AlarmRule": rule, "ActionsEnabled": True,
            "AlarmActions": list(actions), "OKActions": [], "InsufficientDataActions": []}


def _detector(name, groups, region=WEST):
    return {"detectorName": name,
            "anomalyDetectorArn": f"arn:aws-us-gov:logs:{region}:{ACCOUNT}:anomaly-detector:{name}",
            "logGroupArnList": [_group_arn(g, region) for g in groups],
            "evaluationFrequency": "FIVE_MIN", "anomalyDetectorStatus": "ANALYZING", "anomalyVisibilityTime": 21}


def _rules(trails, *, filters=None, alarms=None, composites=None, detectors=None, extra=()):
    """filters: {group: [filter] | "denied" | "missing"}; alarms/composites/detectors: {region: [...] | "denied"}."""
    rules = [IDENTITY_RULE,
             {"match": ["cloudtrail list-trails"],
              "body": {"Trails": [{"Name": t["Name"], "TrailARN": t["TrailARN"], "HomeRegion": t["HomeRegion"]}
                                  for t in trails]}}]
    for t in trails:
        rules.append({"match": [f"cloudtrail get-trail --name {t['TrailARN']}"], "body": {"Trail": t}})
    for group, body in (filters or {}).items():
        match = ["logs describe-metric-filters", f"--log-group-name {group} "]
        if body == "denied":
            rules.append({"match": match, "error": DENIED.format("DescribeMetricFilters")})
        elif body == "missing":
            rules.append({"match": match, "error": NOT_FOUND})
        else:
            rules.append({"match": match, "body": {"metricFilters": body}})
    regions = set(alarms or {}) | set(composites or {}) | set(detectors or {})
    for region in regions:
        a, c = (alarms or {}).get(region, []), (composites or {}).get(region, [])
        match = ["cloudwatch describe-alarms", f"--region {region}"]
        if a == "denied":
            rules.append({"match": match, "error": DENIED.format("DescribeAlarms")})
        else:
            rules.append({"match": match, "body": {"MetricAlarms": a, "CompositeAlarms": c}})
        d = (detectors or {}).get(region, [])
        match = ["logs list-log-anomaly-detectors", f"--region {region}"]
        if d == "denied":
            rules.append({"match": match, "error": DENIED.format("ListLogAnomalyDetectors")})
        else:
            rules.append({"match": match, "body": {"anomalyDetectors": d}})
    return list(extra) + rules


def _group(run, name):
    (record,) = [g for g in run.evidence["results"]["log_groups"] if g["log_group_name"] == name]
    return record


def _filters(run, group):
    return {f["filter_name"]: f for f in _group(run, group)["metric_filters"]}


AUDIT = "example-cloudtrail-logs"


def _normal(tmp_path, **kwargs):
    trails = [_trail("example-audit", log_group=AUDIT), _trail("example-s3-only")]
    return run_fetcher(FETCHER, tmp_path, _rules(
        trails,
        filters={AUDIT: [_filter("root-login", "RootLogin"), _filter("console-no-mfa", "ConsoleNoMfa")]},
        alarms={WEST: [_alarm("root-login-alarm", "RootLogin"), _alarm("unrelated", "CPUUtilization", "AWS/EC2")]},
        composites={WEST: [_composite("security-rollup", 'ALARM("root-login-alarm") OR ALARM(other)'),
                           _composite("unrelated-rollup", "ALARM(unrelated)")]},
        detectors={WEST: [_detector("audit-anomalies", [AUDIT]), _detector("app-anomalies", ["example-app"])]},
    ), **kwargs)


def test_detections_on_the_trail_log_group_and_where_alerts_go(tmp_path):
    run = _normal(tmp_path)
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.path.name == "aws_cloudwatch_detections_ambient.json", "one file per profile, no region"
    group = _group(run, AUDIT)
    assert group["status"] == "read"
    assert group["region"] == WEST
    assert group["log_group_arn"] == _group_arn(AUDIT)
    assert group["delivered_by_trails"] == [_trail("example-audit")["TrailARN"]]
    assert group["anomaly_detector_names"] == ["audit-anomalies"]
    filters = _filters(run, AUDIT)
    assert filters["root-login"]["alarm_names"] == ["root-login-alarm"]
    assert filters["root-login"]["filter_pattern"] == '{ $.errorCode = "AccessDenied" }'
    assert filters["root-login"]["metric_transformations"] == [{
        "metric_namespace": "CloudTrailMetrics", "metric_name": "RootLogin", "metric_value": "1",
        "default_value": None, "unit": None, "dimensions": None}]
    assert filters["console-no-mfa"]["alarm_names"] == []

    alarms = {a["alarm_name"]: a for a in run.evidence["results"]["alarms"]}
    assert set(alarms) == {"root-login-alarm", "security-rollup"}, "unrelated alarms are left out"
    metric = alarms["root-login-alarm"]
    assert metric["alarm_actions"] == [TOPIC] and metric["actions_enabled"] is True
    assert metric["threshold"] == 1.0 and metric["comparison_operator"] == "GreaterThanOrEqualToThreshold"
    assert metric["state_value"] == "OK"
    assert metric["matched_metric_filters"] == [
        {"log_group_name": AUDIT, "account_id": ACCOUNT, "filter_name": "root-login"}]
    assert alarms["security-rollup"]["matched_alarms"] == ["root-login-alarm"]

    (detector,) = run.evidence["results"]["anomaly_detectors"]
    assert detector["detector_name"] == "audit-anomalies"
    assert detector["status"] == "ANALYZING" and detector["evaluation_frequency"] == "FIVE_MIN"
    assert run.evidence["results"]["metric_filters_without_alarm"] == [
        {"log_group_name": AUDIT, "region": WEST, "filter_name": "console-no-mfa"}]
    assert run.evidence["results"]["trails_without_cloudwatch_logs"] == [{
        "trail_name": "example-s3-only", "trail_arn": _trail("example-s3-only")["TrailARN"], "home_region": WEST}]
    assert run.summary == {
        "trails": 2, "trails_delivering_to_cloudwatch_logs": 1, "trails_without_cloudwatch_logs": 1,
        "log_groups": 1, "log_groups_not_found": 0, "log_groups_in_other_account": 0,
        "metric_filters": 2, "metric_filters_with_alarm": 1, "metric_filters_without_alarm": 1,
        "alarms": 2, "alarms_with_actions": 2, "anomaly_detectors": 1}
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []


def test_an_account_with_no_trails_is_empty_not_failed(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules([]))
    assert run.proc.returncode == 0, run.proc.stderr
    results = run.evidence["results"]
    assert results["trails"] == [] and results["log_groups"] == []
    assert results["alarms"] == [] and results["anomaly_detectors"] == []
    assert results["trails_without_cloudwatch_logs"] == []
    assert run.summary["trails"] == 0 and run.summary["metric_filters"] == 0 and run.summary["alarms"] == 0
    assert not run.called("describe-metric-filters") and not run.called("describe-alarms")


def test_a_trail_without_cloudwatch_logs_is_a_fact_not_a_failure(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules([_trail("example-s3-only")]))
    assert run.proc.returncode == 0, run.proc.stderr
    (trail,) = run.evidence["results"]["trails"]
    assert trail["delivers_to_cloudwatch_logs"] is False and trail["read"] is True
    assert trail["cloudwatch_logs_log_group_arn"] is None
    assert run.summary["trails_without_cloudwatch_logs"] == 1
    assert run.summary["log_groups"] == 0 and run.summary["metric_filters"] == 0
    assert run.metadata["partial_failure"] is False


def test_a_log_group_with_no_filters_has_an_empty_list(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-audit", log_group=AUDIT)], filters={AUDIT: []}, alarms={WEST: []}, detectors={WEST: []}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert _group(run, AUDIT)["metric_filters"] == []
    assert _group(run, AUDIT)["anomaly_detector_names"] == []
    assert run.summary["metric_filters"] == 0 and run.summary["metric_filters_without_alarm"] == 0


def test_denied_alarms_leave_the_alarm_fields_null_and_fail_the_run(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-audit", log_group=AUDIT)],
        filters={AUDIT: [_filter("root-login", "RootLogin")]},
        alarms={WEST: "denied"}, detectors={WEST: [_detector("audit-anomalies", [AUDIT])]}))
    assert run.proc.returncode == 1
    results = run.evidence["results"]
    assert results["alarms"] is None
    assert results["metric_filters_without_alarm"] is None
    assert _filters(run, AUDIT)["root-login"]["alarm_names"] is None, "unread is not 'no alarm'"
    assert run.summary["metric_filters"] == 1, "the filters were read"
    assert run.summary["metric_filters_with_alarm"] is None
    assert run.summary["alarms"] is None and run.summary["alarms_with_actions"] is None
    assert run.summary["anomaly_detectors"] == 1
    assert run.metadata["api_failures"][0]["operation"] == "cloudwatch:DescribeAlarms"
    assert run.metadata["api_failures"][0]["type"] == "not_authorized"
    assert run.status["code"] == "not_authorized"


def test_denied_metric_filters_leave_the_group_null_and_fail_the_run(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-audit", log_group=AUDIT)], filters={AUDIT: "denied"},
        alarms={WEST: [_alarm("root-login-alarm", "RootLogin")]}, detectors={WEST: []}))
    assert run.proc.returncode == 1
    group = _group(run, AUDIT)
    assert group["status"] == "failed" and group["metric_filters"] is None
    assert run.summary["metric_filters"] is None and run.summary["alarms"] is None
    assert run.summary["metric_filters_without_alarm"] is None
    assert run.summary["log_groups"] == 1
    results = run.evidence["results"]
    assert results["alarms"] is None, "the alarms cannot be matched to filters that were not read"
    assert results["metric_filters_without_alarm"] is None
    assert run.metadata["api_failures"][0]["operation"] == "logs:DescribeMetricFilters"
    assert run.status["code"] == "not_authorized"


def test_denied_anomaly_detectors_are_null(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-audit", log_group=AUDIT)], filters={AUDIT: []}, alarms={WEST: []},
        detectors={WEST: "denied"}))
    assert run.proc.returncode == 1
    assert run.evidence["results"]["anomaly_detectors"] is None
    assert _group(run, AUDIT)["anomaly_detector_names"] is None
    assert run.summary["anomaly_detectors"] is None
    assert run.summary["metric_filters"] == 0, "the other evidence is still written"


def test_denied_list_trails_fails_rather_than_reporting_no_trails(tmp_path):
    rules = [IDENTITY_RULE, {"match": ["cloudtrail list-trails"], "error": DENIED.format("ListTrails")}]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["results"]["trails"] is None
    assert run.evidence["results"]["trails_without_cloudwatch_logs"] is None
    assert run.summary["trails"] is None and run.summary["log_groups"] is None
    results = run.evidence["results"]
    assert results["log_groups"] is None, "unread is not 'no log groups'"
    assert results["alarms"] is None and results["anomaly_detectors"] is None
    assert results["metric_filters_without_alarm"] is None
    assert run.summary["metric_filters"] is None and run.summary["alarms"] is None
    assert run.summary["anomaly_detectors"] is None
    assert run.status["code"] == "not_authorized"


def test_an_unreadable_trail_is_recorded_and_fails_the_run(tmp_path):
    trail = _trail("example-audit", log_group=AUDIT)
    rules = [{"match": ["cloudtrail get-trail"], "error": DENIED.format("GetTrail")}] + _rules([trail])
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    (record,) = run.evidence["results"]["trails"]
    assert record["read"] is False and record["delivers_to_cloudwatch_logs"] is None
    assert run.summary["trails"] is None
    results = run.evidence["results"]
    assert results["trails_without_cloudwatch_logs"] is None and results["log_groups"] is None
    assert results["alarms"] is None and results["anomaly_detectors"] is None
    assert results["metric_filters_without_alarm"] is None


def test_every_page_is_read(tmp_path):
    page_one = [_filter("root-login", "RootLogin")]
    page_two = [_filter("console-no-mfa", "ConsoleNoMfa")]
    extra = [
        {"match": ["logs describe-metric-filters", "--starting-token tok-f"], "body": {"metricFilters": page_two}},
        {"match": ["logs describe-metric-filters"], "body": {"metricFilters": page_one, "NextToken": "tok-f"}},
        {"match": ["cloudwatch describe-alarms", "--starting-token tok-a"],
         "body": {"MetricAlarms": [_alarm("no-mfa-alarm", "ConsoleNoMfa")], "CompositeAlarms": []}},
        {"match": ["cloudwatch describe-alarms"],
         "body": {"MetricAlarms": [_alarm("root-login-alarm", "RootLogin")], "CompositeAlarms": [],
                  "NextToken": "tok-a"}},
        {"match": ["cloudtrail list-trails", "--starting-token tok-t"],
         "body": {"Trails": [{"Name": "example-second", "TrailARN": _trail("example-second")["TrailARN"],
                              "HomeRegion": WEST}]}},
        {"match": ["cloudtrail list-trails"],
         "body": {"Trails": [{"Name": "example-audit", "TrailARN": _trail("example-audit")["TrailARN"],
                              "HomeRegion": WEST}], "NextToken": "tok-t"}},
    ]
    rules = _rules([_trail("example-audit", log_group=AUDIT), _trail("example-second")],
                   detectors={WEST: []}, extra=extra)
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["trails"] == 2
    filters = _filters(run, AUDIT)
    assert filters["root-login"]["alarm_names"] == ["root-login-alarm"]
    assert filters["console-no-mfa"]["alarm_names"] == ["no-mfa-alarm"]
    assert run.summary["metric_filters"] == 2 and run.summary["metric_filters_with_alarm"] == 2
    assert run.called("--starting-token tok-f") and run.called("--starting-token tok-a")


def test_a_repeated_page_token_fails_rather_than_looping(tmp_path):
    extra = [{"match": ["logs describe-metric-filters"],
              "body": {"metricFilters": [_filter("root-login", "RootLogin")], "NextToken": "same"}}]
    run = run_fetcher(FETCHER, tmp_path, _rules([_trail("example-audit", log_group=AUDIT)],
                                                alarms={WEST: []}, extra=extra))
    assert run.proc.returncode == 1
    assert _group(run, AUDIT)["metric_filters"] is None


def test_alarms_are_read_in_the_log_groups_region(tmp_path):
    """The run is in us-gov-west-1; the trail and its log group are homed in us-gov-east-1."""
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-audit", region=EAST, log_group=AUDIT)],
        filters={AUDIT: [_filter("root-login", "RootLogin")]},
        alarms={EAST: [_alarm("root-login-alarm", "RootLogin", region=EAST)]},
        detectors={EAST: []}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert _group(run, AUDIT)["region"] == EAST
    assert _filters(run, AUDIT)["root-login"]["alarm_names"] == ["root-login-alarm"]
    assert run.called(f"describe-metric-filters --log-group-name {AUDIT} --region {EAST}")
    assert run.called(f"describe-alarms --alarm-types MetricAlarm CompositeAlarm --region {EAST}")
    assert not run.called(f"describe-alarms --alarm-types MetricAlarm CompositeAlarm --region {WEST}")


def test_a_metric_math_alarm_counts_and_an_alarm_without_actions_is_counted_apart(tmp_path):
    math = _alarm("math-alarm", None, None, actions=())
    math.pop("MetricName"), math.pop("Namespace")
    math["Metrics"] = [{"Id": "m1", "MetricStat": {"Metric": {"Namespace": "CloudTrailMetrics",
                                                              "MetricName": "RootLogin"}}},
                       {"Id": "e1", "Expression": "m1 * 2"}]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-audit", log_group=AUDIT)], filters={AUDIT: [_filter("root-login", "RootLogin")]},
        alarms={WEST: [math, _alarm("disabled", "RootLogin", enabled=False)]}, detectors={WEST: []}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert _filters(run, AUDIT)["root-login"]["alarm_names"] == ["math-alarm", "disabled"]
    assert run.summary["alarms"] == 2
    assert run.summary["alarms_with_actions"] == 0, "one has no action, the other has actions disabled"


def test_a_missing_log_group_and_an_other_account_group_are_facts(tmp_path):
    trails = [_trail("example-audit", log_group="example-deleted"),
              _trail("example-org", log_group="example-org-logs", account="222222222222", org=True)]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        trails, filters={"example-deleted": "missing"}, alarms={WEST: []}, detectors={WEST: []}))
    assert run.proc.returncode == 0, run.proc.stderr
    deleted, org = _group(run, "example-deleted"), _group(run, "example-org-logs")
    assert deleted["status"] == "not_found" and deleted["metric_filters"] == []
    assert org["status"] == "other_account" and org["metric_filters"] is None
    assert run.summary["log_groups_not_found"] == 1 and run.summary["log_groups_in_other_account"] == 1
    assert not run.called("--log-group-name example-org-logs")
    for count in ("metric_filters", "metric_filters_with_alarm", "metric_filters_without_alarm",
                  "alarms", "alarms_with_actions", "anomaly_detectors"):
        assert run.summary[count] is None, f"{count}: the other account's group was not read"
    results = run.evidence["results"]
    assert results["alarms"] is None and results["anomaly_detectors"] is None
    assert results["metric_filters_without_alarm"] is None
    assert len(results["log_groups"]) == 2, "the groups themselves are still listed"


def test_a_member_account_with_only_an_organization_trail_reads_nothing_and_says_so(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-org", log_group="cloudtrail", account=OTHER, org=True)]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["log_groups"] == 1 and run.summary["log_groups_in_other_account"] == 1
    assert run.summary["metric_filters"] is None and run.summary["alarms"] is None
    assert run.summary["anomaly_detectors"] is None
    results = run.evidence["results"]
    assert results["alarms"] is None and results["anomaly_detectors"] is None
    assert results["metric_filters_without_alarm"] is None


def test_extra_log_groups_by_arn(tmp_path):
    env = {"CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS": f" {_group_arn('example-siem')} , {_group_arn(AUDIT)} "}
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-audit", log_group=AUDIT)],
        filters={AUDIT: [], "example-siem": [_filter("guardduty", "GuardDutyHigh")]},
        alarms={WEST: [_alarm("guardduty-alarm", "GuardDutyHigh")]}, detectors={WEST: []}), env=env)
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["log_groups"] == 2, "a group named by a trail and the setting is one group"
    assert _group(run, AUDIT)["from_config"] is True
    assert _group(run, AUDIT)["delivered_by_trails"] == [_trail("example-audit")["TrailARN"]]
    siem = _group(run, "example-siem")
    assert siem["from_config"] is True and siem["region"] == WEST and siem["delivered_by_trails"] == []
    assert _filters(run, "example-siem")["guardduty"]["alarm_names"] == ["guardduty-alarm"]
    assert run.metadata["extra_log_groups"] == [_group_arn("example-siem"), _group_arn(AUDIT)]


@pytest.mark.parametrize("region", ["", WEST])
def test_an_extra_log_group_needs_its_arn(tmp_path, region):
    """A name would be read in the target's region, but the file name has no region: two targets would clash."""
    run = run_fetcher(FETCHER, tmp_path, _rules([]), region=region, expect_evidence=False,
                      env={"CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS": f"example-siem, {_group_arn(AUDIT)}"})
    assert run.proc.returncode == 1
    assert run.status["code"] == "bad_config"
    assert not run.calls


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    assert_summary_documented("aws/cloudwatch_detections", _normal(tmp_path).summary)


OTHER = "222222222222"


def _groups(run, name):
    return {g["account_id"]: g for g in run.evidence["results"]["log_groups"] if g["log_group_name"] == name}


@pytest.mark.parametrize("org_first", [True, False], ids=["org-trail-first", "local-trail-first"])
def test_a_local_group_with_the_name_of_an_other_account_group_is_still_read(tmp_path, org_first):
    """A member account sees an organization trail and has its own trail; both groups are named `cloudtrail`."""
    org = _trail("example-org", log_group="cloudtrail", account=OTHER, org=True)
    local = _trail("example-local", log_group="cloudtrail")
    trails = [org, local] if org_first else [local, org]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        trails, filters={"cloudtrail": [_filter("root-login", "RootLogin")]},
        alarms={WEST: [_alarm("root-login-alarm", "RootLogin")]},
        detectors={WEST: [_detector("audit-anomalies", ["cloudtrail"])]}))
    assert run.proc.returncode == 0, run.proc.stderr
    groups = _groups(run, "cloudtrail")
    assert set(groups) == {ACCOUNT, OTHER}, "one record per account, not one per region and name"
    mine, theirs = groups[ACCOUNT], groups[OTHER]
    assert mine["status"] == "read" and mine["delivered_by_trails"] == [local["TrailARN"]]
    assert theirs["status"] == "other_account" and theirs["delivered_by_trails"] == [org["TrailARN"]]
    assert [f["alarm_names"] for f in mine["metric_filters"]] == [["root-login-alarm"]]
    assert mine["anomaly_detector_names"] == ["audit-anomalies"]
    assert theirs["metric_filters"] is None and theirs["anomaly_detector_names"] is None
    assert run.summary["log_groups"] == 2 and run.summary["log_groups_in_other_account"] == 1
    assert run.summary["metric_filters"] is None, "the other account's group was not read"
    assert sum("describe-metric-filters --log-group-name cloudtrail " in c for c in run.calls) == 1


def test_a_composite_alarm_rule_with_parentheses_in_a_quoted_name(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_trail("example-audit", log_group=AUDIT)], filters={AUDIT: [_filter("root-login", "RootLogin")]},
        alarms={WEST: [_alarm("root-login (prod)", "RootLogin", actions=())]},
        composites={WEST: [_composite("security-rollup", 'ALARM("root-login (prod)") OR ALARM(other)')]},
        detectors={WEST: []}))
    assert run.proc.returncode == 0, run.proc.stderr
    alarms = {a["alarm_name"]: a for a in run.evidence["results"]["alarms"]}
    assert alarms["security-rollup"]["matched_alarms"] == ["root-login (prod)"]
    assert run.summary["alarms_with_actions"] == 1, "the composite sends to SNS"

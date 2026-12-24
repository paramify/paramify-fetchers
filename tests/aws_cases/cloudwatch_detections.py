from tests.aws_fake import IDENTITY
from tests.aws_parity import case, on

ACCOUNT, OTHER = IDENTITY["Account"], "444455556666"
WEST, EAST = "us-gov-west-1", "us-gov-east-1"
LIST, TRAIL, FILTERS, ALARMS, DETECTORS = (
    ("cloudtrail", "list_trails"), ("cloudtrail", "get_trail"), ("logs", "describe_metric_filters"),
    ("cloudwatch", "describe_alarms"), ("logs", "list_log_anomaly_detectors"))
SETTING = "CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS"


def group_arn(name: str, region: str = WEST, account: str = ACCOUNT) -> str:
    return f"arn:aws-us-gov:logs:{region}:{account}:log-group:{name}"


def trail_arn(name: str, region: str = WEST) -> str:
    return f"arn:aws-us-gov:cloudtrail:{region}:{ACCOUNT}:trail/{name}"


def listed(*names: str, region: str = WEST) -> dict:
    return {"Trails": [{"TrailARN": trail_arn(n, region), "Name": n, "HomeRegion": region} for n in names]}


def trail(name: str, group: str | None = None, region: str = WEST, **extra) -> dict:
    body = {"Name": name, "TrailARN": trail_arn(name, region), "HomeRegion": region, **extra}
    if group is not None:
        body["CloudWatchLogsLogGroupArn"] = group
    return on(*TRAIL, {"Trail": body}, when={"Name": trail_arn(name, region)})


def metric_filter(name: str, *metrics: str, **extra) -> dict:
    return {"filterName": name, "filterPattern": "{ $.x = 1 }", "logGroupName": "x", "metricTransformations": [
        {"metricName": m, "metricNamespace": "Trail", "metricValue": "1", **extra} for m in metrics]}


def filters(group: str, *pages: list, **extra) -> dict:
    return on(*FILTERS, *({"metricFilters": page} for page in pages), when={"logGroupName": group}, **extra)


def alarm_arn(name: str) -> str:
    return f"arn:aws-us-gov:cloudwatch:{WEST}:{ACCOUNT}:alarm:{name}"


def alarm(name: str, metric: str = "", namespace: str = "Trail", **extra) -> dict:
    return {"AlarmName": name, "AlarmArn": alarm_arn(name), **({"MetricName": metric, "Namespace": namespace} if metric else {}),
            **extra}


def alarms(*pages: tuple[list, list], region: str = "", **extra) -> dict:
    return on(*ALARMS, *({"MetricAlarms": m, "CompositeAlarms": c} for m, c in pages), region=region, **extra)


def detectors(*pages: list, region: str = "", **extra) -> dict:
    return on(*DETECTORS, *({"anomalyDetectors": page} for page in pages), region=region, **extra)


def detector(name: str, *arns: str) -> dict:
    return {"detectorName": name, "logGroupArnList": list(arns)}


FULL_ALARM = alarm(
    "root", "Root", StateValue="OK", StateUpdatedTimestamp="2026-11-01T00:00:00+00:00", Statistic="Sum", Period=300,
    EvaluationPeriods=1, DatapointsToAlarm=1, Threshold=0.5, ComparisonOperator="GreaterThanOrEqualToThreshold",
    TreatMissingData="notBreaching", ActionsEnabled=True, AlarmActions=["arn:sns"], OKActions=["arn:ok"],
    InsufficientDataActions=["arn:none"], Dimensions=[{"Name": "d", "Value": "v"}])
MATH = alarm("math", Metrics=[
    {"Id": "e1", "Expression": "m1*2"}, {"Id": "m2", "MetricStat": {"Metric": {"Namespace": "AWS/EC2", "MetricName": "CPU"},
                                                                    "Period": 60, "Stat": "Sum"}},
    {"Id": "m1", "MetricStat": {"Metric": {"Namespace": "Trail", "MetricName": "Root"}, "Period": 60, "Stat": "Sum"}}],
             ThresholdMetricId="e1", ActionsEnabled=True, AlarmActions=[])
METRIC_ALARMS = [
    FULL_ALARM, MATH, alarm("off (prod)", "NoMfa", ActionsEnabled=False, AlarmActions=["arn:sns"], ExtendedStatistic="p99"),
    alarm("other-namespace", "Root", "AWS/EC2"), alarm("other-metric", "Unknown"), alarm("a-second", "Root")]
COMPOSITES = [
    alarm("by-name", AlarmRule='ALARM("off (prod)") OR ALARM(other)', ActionsEnabled=True, AlarmActions=["arn:sns"],
          StateValue="ALARM", StateUpdatedTimestamp="2026-11-01T00:00:00+00:00"),
    alarm("by-arn", AlarmRule=f"NOT OK ( {alarm_arn('root')} ) AND INSUFFICIENT_DATA(math)"),
    alarm("of-a-composite", AlarmRule="ALARM(by-name)"), alarm("other", AlarmRule="ALARM(other-metric) AND TRUE"), alarm("no-rule")]
AUDIT = [metric_filter("z-root", "Root"), metric_filter("no-alarm", "Quiet", defaultValue=0.5, unit="Count", dimensions={"a": "$.b"})]
AUDIT_2 = [metric_filter("mfa", "NoMfa", "Extra"), {"filterName": "bare"}]
DETECTOR = {
    "detectorName": "anomalies", "anomalyDetectorArn": "arn:detector", "logGroupArnList": [group_arn("audit"), "not-an-arn"],
    "evaluationFrequency": "FIVE_MIN", "filterPattern": "x", "anomalyDetectorStatus": "ANALYZING", "anomalyVisibilityTime": 21}
ONE = [on(*LIST, listed("audit")), trail("audit", group_arn("audit") + ":*")]
QUIET = [alarms(([], [])), detectors([])]
MATCHED = [alarms((METRIC_ALARMS[:2], COMPOSITES[:1]), (METRIC_ALARMS[2:], COMPOSITES[1:])),
           detectors([DETECTOR], [detector("a-second", group_arn("audit") + ":*"), detector("app", group_arn("app")),
                                  detector("elsewhere", group_arn("audit", EAST)), {"detectorName": "bare"}])]
CASES = {
    "empty": case(on(*LIST, {"Trails": []})),
    "populated": case(
        on(*LIST, listed("z-audit", "s3-only"), listed("audit-copy")),
        trail("z-audit", group_arn("audit") + ":*", IsMultiRegionTrail=True, IsOrganizationTrail=False,
              CloudWatchLogsRoleArn="arn:role"),
        trail("s3-only", IsMultiRegionTrail=False, IsOrganizationTrail=True, CloudWatchLogsRoleArn=""),
        trail("audit-copy", group_arn("audit")), filters("audit", AUDIT, AUDIT_2), *MATCHED),
    "empty_group_arn": case(on(*LIST, listed("a", "b")), trail("a", ""), trail("b")),
    "two_regions": case(
        on(*LIST, {"Trails": listed("west")["Trails"] + listed("east", region=EAST)["Trails"]}),
        trail("west", group_arn("audit") + ":*"), trail("east", group_arn("audit", EAST) + ":*", region=EAST),
        filters("audit", [metric_filter("root", "Root")], region=WEST), filters("audit", [metric_filter("mfa", "NoMfa")], region=EAST),
        alarms((METRIC_ALARMS, COMPOSITES), region=WEST), alarms((METRIC_ALARMS, COMPOSITES), region=EAST),
        detectors([detector("west", group_arn("audit"))], region=WEST),
        detectors([detector("east", group_arn("audit", EAST)), detector("ghost", group_arn("audit"))], region=EAST)),
    "one_region_fails": case(
        on(*LIST, {"Trails": listed("west")["Trails"] + listed("east", region=EAST)["Trails"]}),
        trail("west", group_arn("audit") + ":*"), trail("east", group_arn("audit", EAST) + ":*", region=EAST),
        filters("audit", AUDIT), alarms((METRIC_ALARMS, COMPOSITES), region=WEST), on(*ALARMS, error="AccessDenied", region=EAST),
        detectors([detector("west", group_arn("audit"))], region=WEST), on(*DETECTORS, error="ThrottlingException", region=EAST)),
    "extra_groups": case(
        *ONE, filters("audit", AUDIT), filters("siem", [metric_filter("siem", "NoMfa")]), filters("gone", error="ResourceNotFoundException"),
        *MATCHED, env={SETTING: f" {group_arn('siem')} ,,{group_arn('audit')}, {group_arn('gone')}:*"}),
    "groups_out_of_order": case(on(*LIST, listed("z", "a")), trail("z", group_arn("z") + ":*"), trail("a", group_arn("a") + ":*"),
                                filters("z", AUDIT), filters("a", AUDIT), *MATCHED),
    "extra_groups_only": case(on(*LIST, {"Trails": []}), filters("siem", []), *QUIET, env={SETTING: group_arn("siem")}),
    "extra_group_is_not_a_log_group": case(*ONE, filters("audit", AUDIT), *MATCHED, env={SETTING: "arn:aws:s3:::bucket"}),
    # The bash stops before it asks for the identity; run_fetcher always asks first.
    "extra_group_without_arn": case(env={SETTING: f"siem,{group_arn('audit')}"}, same_requests=False),
    "groups_in_other_accounts": case(
        on(*LIST, listed("org", "local", "old")), trail("org", group_arn("audit", account=OTHER) + ":*", IsOrganizationTrail=True),
        trail("local", group_arn("audit") + ":*"), trail("old", group_arn("deleted") + ":*"), filters("audit", AUDIT),
        filters("deleted", error="ResourceNotFoundException"), alarms((METRIC_ALARMS, COMPOSITES)),
        detectors([detector("both", group_arn("audit", account=OTHER), group_arn("audit")),
                   detector("theirs", group_arn("audit", account=OTHER)), detector("deleted", group_arn("deleted"))])),
    "only_a_deleted_group": case(*ONE, filters("audit", error="ResourceNotFoundException")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, listed("org")),
                        trail("org", group_arn("audit", account=OTHER) + ":*"), filters("audit", AUDIT), *QUIET),
    "trails_denied": case(on(*LIST, error="AccessDenied"), filters("siem", AUDIT), *MATCHED, env={SETTING: group_arn("siem")}),
    "trails_second_page_fails": case(on(*LIST, listed("audit"), error="ThrottlingException", on_page=1)),
    "one_trail_denied": case(
        on(*LIST, listed("denied", "audit", "plain")), on(*TRAIL, error="AccessDenied", when={"Name": trail_arn("denied")}),
        trail("audit", group_arn("audit") + ":*"), trail("plain"), filters("audit", AUDIT), *MATCHED),
    "filters_denied": case(
        on(*LIST, listed("audit", "second")), trail("audit", group_arn("audit") + ":*"), trail("second", group_arn("second") + ":*"),
        filters("audit", error="AccessDenied"), filters("second", AUDIT), *MATCHED),
    "filters_second_page_fails": case(*ONE, filters("audit", AUDIT, error="ThrottlingException", on_page=1), *MATCHED),
    "alarms_denied": case(*ONE, filters("audit", AUDIT), on(*ALARMS, error="AccessDenied"), MATCHED[1]),
    "detectors_denied": case(*ONE, filters("audit", AUDIT), MATCHED[0], on(*DETECTORS, error="AccessDenied")),
    "no_region": case(region=""),
}

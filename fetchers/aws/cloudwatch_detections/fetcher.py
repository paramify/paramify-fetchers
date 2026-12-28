#!/usr/bin/env python3
"""AWS CloudWatch detections on the CloudTrail log groups.

The log groups that CloudTrail trails deliver to, each group's metric filters, the
CloudWatch alarms on those filters' metrics and the anomaly detectors that cover
the groups. A value that could not be read is null, never [] or 0.

Output: $EVIDENCE_DIR/aws_cloudwatch_detections_<profile>.json
Optional env: CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS, comma-separated log group ARNs to read as well.
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Row = Dict[str, Any]
LOG_GROUP_ARN = re.compile(r"^arn:[^:]+:logs:(?P<region>[^:]+):(?P<account>[^:]*):log-group:(?P<name>.+?)(:\*)?$")
# A quoted alarm name runs to the closing quote, so it can hold spaces and parentheses.
ALARM_IN_RULE = re.compile(r'(?:ALARM|OK|INSUFFICIENT_DATA)\s*\(\s*(?:"([^"]*)"|([^\s()"]+))\s*\)')


def extra_log_groups() -> List[str]:
    """An extra log group must be an ARN. The ARN gives the region and the account, so the
    evidence does not depend on the target's region, and one file per profile stays true."""
    names = (name.strip(" ") for name in os.environ.get("CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS", "").split(","))
    arns = [name for name in names if name]
    if not all(arn.startswith("arn:") for arn in arns):
        raise aws.Stop("extra_log_groups names a log group without its ARN; give each log group as an ARN")
    return arns


def sort_key(*values: Optional[str]) -> List[Tuple[bool, str]]:
    """null sorts before text."""
    return [(value is not None, value or "") for value in values]


def read_trails(run: aws.Run) -> Optional[List[Row]]:
    """Every trail, or None when they could not be listed. list-trails returns the trails of
    every region; get-trail by ARN reads a trail from any region, and from a member account
    for an organization trail. A trail that get-trail could not read has `read` false."""
    listed = run.call("cloudtrail", "list_trails")
    if listed is None:
        return None
    records = []
    for listing in listed.get("Trails") or []:
        arn = listing.get("TrailARN")
        if arn is None:
            continue
        answer = run.call("cloudtrail", "get_trail", Name=arn, label=f"aws cloudtrail get-trail ({arn}) failed")
        read = answer is not None
        trail = listing if answer is None else answer.get("Trail") or {}
        group = trail.get("CloudWatchLogsLogGroupArn") or None
        records.append({
            "trail_name": trail.get("Name"),
            "trail_arn": trail.get("TrailARN"),
            "home_region": trail.get("HomeRegion"),
            "read": read,
            "delivers_to_cloudwatch_logs": group is not None if read else None,
            "cloudwatch_logs_log_group_arn": group,
            "cloudwatch_logs_role_arn": trail.get("CloudWatchLogsRoleArn") or None,
            "is_multi_region": trail.get("IsMultiRegionTrail") or False if read else None,
            "is_organization_trail": trail.get("IsOrganizationTrail") or False if read else None,
        })
    return records


def log_groups(trails: List[Row], extras: List[str]) -> List[Row]:
    """One record per log group, from the trails and from extra_log_groups. A group is keyed
    by region, account and name, so two trails that deliver to one group give one record,
    and an organization trail's group never hides a local group with the same name."""
    sources = [(trail["cloudwatch_logs_log_group_arn"], trail["trail_arn"]) for trail in trails
               if trail["cloudwatch_logs_log_group_arn"]]
    groups: Dict[Tuple[str, ...], Row] = {}
    for arn, trail_arn in [*sources, *((arn, None) for arn in extras)]:
        match = LOG_GROUP_ARN.search(arn)
        key = (match["region"], match["account"], match["name"]) if match else (arn,)
        group = groups.setdefault(key, {
            "log_group_name": match["name"] if match else None,
            "log_group_arn": re.sub(r":\*$", "", arn) if match else arn,
            "region": match["region"] if match else None,
            "account_id": match["account"] if match else None,
            "delivered_by_trails": [],
            "from_config": False,
        })
        if trail_arn is None:
            group["from_config"] = True
        elif trail_arn not in group["delivered_by_trails"]:
            group["delivered_by_trails"].append(trail_arn)
    for group in groups.values():
        group["delivered_by_trails"].sort()
    return [groups[key] for key in sorted(groups)]


def filter_record(metric_filter: Row) -> Row:
    return {
        "filter_name": metric_filter.get("filterName"),
        "filter_pattern": metric_filter.get("filterPattern"),
        "metric_transformations": [{
            "metric_namespace": metric.get("metricNamespace"),
            "metric_name": metric.get("metricName"),
            "metric_value": metric.get("metricValue"),
            "default_value": metric.get("defaultValue"),
            "unit": metric.get("unit"),
            "dimensions": metric.get("dimensions"),
        } for metric in metric_filter.get("metricTransformations") or []],
    }


def read_filters(run: aws.Run, group: Row) -> None:
    """Add the group's `status` and `metric_filters`."""
    name, region, account = group["log_group_name"], group["region"], group["account_id"]
    group["status"], group["metric_filters"] = "failed", None
    if not name or not region:
        # The space at the end has always been in this evidence.
        message = f"not a log group ARN: {group['log_group_arn']} "
        run.fail("the log group ARN could not be read", operation="logs:DescribeMetricFilters",
                 kind=aws.classify([message]), message=message)
        return
    if run.account_id != "unknown" and account not in ("unknown", run.account_id):
        # An organization trail seen from a member account delivers to the management
        # account's log group, which this identity cannot read.
        group["status"] = "other_account"
        return
    answer = run.call("logs", "describe_metric_filters", region=region, logGroupName=name, label=False)
    if answer is not None:
        group["status"] = "read"
        group["metric_filters"] = sorted((filter_record(f) for f in answer.get("metricFilters") or []),
                                         key=lambda f: sort_key(f["filter_name"]))
    elif "ResourceNotFoundException" in run.error:
        group["status"], group["metric_filters"] = "not_found", []
    else:
        run.fail(f"aws logs describe-metric-filters ({name}, {region}) failed")


def group_id(group: Row) -> Tuple[Optional[str], ...]:
    return group["region"], group["account_id"], group["log_group_name"]


def alarm_actions(alarm: Row) -> Row:
    return {
        "actions_enabled": alarm.get("ActionsEnabled"),
        "alarm_actions": alarm.get("AlarmActions") or [],
        "ok_actions": alarm.get("OKActions") or [],
        "insufficient_data_actions": alarm.get("InsufficientDataActions") or [],
    }


def metric_alarm_records(alarms: List[Row], region: str, groups: List[Row]) -> List[Row]:
    """The metric alarms on a metric that a filter of these groups writes. The groups are all in `region`."""
    filters = [(group, f, {(m["metric_namespace"], m["metric_name"]) for m in f["metric_transformations"]})
               for group in groups if group["status"] == "read"
               for f in group["metric_filters"]]
    records = []
    for alarm in alarms:
        # The metrics of a metric math alarm count too.
        sources = [alarm, *((query.get("MetricStat") or {}).get("Metric") or {} for query in alarm.get("Metrics") or [])]
        metrics = {(m.get("Namespace"), m["MetricName"]) for m in sources if m.get("MetricName") is not None}
        hits = [{"log_group_name": group["log_group_name"], "account_id": group["account_id"],
                 "filter_name": f["filter_name"]} for group, f, written in filters if written & metrics]
        if not hits:
            continue
        statistic = alarm.get("Statistic")
        records.append({
            "alarm_name": alarm.get("AlarmName"),
            "alarm_arn": alarm.get("AlarmArn"),
            "alarm_type": "MetricAlarm",
            "region": region,
            "state_value": alarm.get("StateValue"),
            "state_updated_timestamp": alarm.get("StateUpdatedTimestamp"),
            "metric_namespace": alarm.get("Namespace"),
            "metric_name": alarm.get("MetricName"),
            "dimensions": alarm.get("Dimensions") or [],
            "metrics": alarm.get("Metrics") or [],
            "statistic": alarm.get("ExtendedStatistic") if statistic is None else statistic,
            "period": alarm.get("Period"),
            "evaluation_periods": alarm.get("EvaluationPeriods"),
            "datapoints_to_alarm": alarm.get("DatapointsToAlarm"),
            "threshold": alarm.get("Threshold"),
            "threshold_metric_id": alarm.get("ThresholdMetricId"),
            "comparison_operator": alarm.get("ComparisonOperator"),
            "treat_missing_data": alarm.get("TreatMissingData"),
            **alarm_actions(alarm),
            "matched_metric_filters": hits,
        })
    return records


def composite_alarm_records(alarms: List[Row], region: str, metric_alarms: List[Row]) -> List[Row]:
    """The composite alarms whose rule names one of these metric alarms."""
    records = []
    for alarm in alarms:
        named = {match[2] if match[1] is None else match[1]
                 for match in ALARM_IN_RULE.finditer(alarm.get("AlarmRule") or "")}
        hits = [m["alarm_name"] for m in metric_alarms if m["alarm_name"] in named or m["alarm_arn"] in named]
        if hits:
            records.append({
                "alarm_name": alarm.get("AlarmName"),
                "alarm_arn": alarm.get("AlarmArn"),
                "alarm_type": "CompositeAlarm",
                "region": region,
                "state_value": alarm.get("StateValue"),
                "state_updated_timestamp": alarm.get("StateUpdatedTimestamp"),
                "alarm_rule": alarm.get("AlarmRule"),
                **alarm_actions(alarm),
                "matched_alarms": hits,
            })
    return records


def add_detectors(detectors: List[Row], region: str, groups: List[Row]) -> List[Row]:
    """The anomaly detectors that cover one of the groups, all in `region`; each group gets their names."""
    records = []
    for detector in detectors:
        arns = detector.get("logGroupArnList") or []
        covers = {(m["region"], m["account"], m["name"]) for m in map(LOG_GROUP_ARN.search, arns) if m}
        covered = [group for group in groups if group["status"] != "other_account" and group_id(group) in covers]
        if not covered:
            continue
        records.append({
            "detector_name": detector.get("detectorName"),
            "detector_arn": detector.get("anomalyDetectorArn"),
            "region": region,
            "status": detector.get("anomalyDetectorStatus"),
            "evaluation_frequency": detector.get("evaluationFrequency"),
            "filter_pattern": detector.get("filterPattern"),
            "anomaly_visibility_time_days": detector.get("anomalyVisibilityTime"),
            "log_group_arns": arns,
            "covered_log_groups": [group["log_group_name"] for group in covered],
        })
        for group in covered:
            if group["status"] != "not_found":
                group["anomaly_detector_names"].append(detector.get("detectorName"))
    return records


def add_alarm_names(group: Row, metric_alarms: Optional[List[Row]]) -> None:
    for metric_filter in group["metric_filters"] or []:
        target = {"log_group_name": group["log_group_name"], "account_id": group["account_id"],
                  "filter_name": metric_filter["filter_name"]}
        metric_filter["alarm_names"] = None if metric_alarms is None else [
            alarm["alarm_name"] for alarm in metric_alarms
            if target in alarm["matched_metric_filters"]]


def collect(run: aws.Run) -> None:
    extras = extra_log_groups()
    trails = read_trails(run)
    groups = log_groups(trails or [], extras)
    for group in groups:
        read_filters(run, group)
        # null: another account's group, or no region to ask in.
        unknown = group["status"] == "other_account" or group["region"] is None
        group["anomaly_detector_names"] = None if unknown else []

    # Alarms and anomaly detectors are regional: read each in the region of the log groups.
    alarms: List[Row] = []
    detectors: List[Row] = []
    alarms_complete = detectors_complete = True
    regions: Set[str] = {group["region"] for group in groups if group["region"] and group["status"] in ("read", "failed")}
    for region in sorted(regions):
        here = [group for group in groups if group["region"] == region]
        answer = run.call("cloudwatch", "describe_alarms", region=region, AlarmTypes=["MetricAlarm", "CompositeAlarm"],
                          label=f"aws cloudwatch describe-alarms ({region}) failed")
        metric_alarms = None if answer is None else metric_alarm_records(answer.get("MetricAlarms") or [], region, here)
        for group in here:
            add_alarm_names(group, metric_alarms)
        if answer is None or metric_alarms is None:
            alarms_complete = False
        else:
            alarms += metric_alarms
            alarms += composite_alarm_records(answer.get("CompositeAlarms") or [], region, metric_alarms)

        answer = run.call("logs", "list_log_anomaly_detectors", region=region,
                          label=f"aws logs list-log-anomaly-detectors ({region}) failed")
        if answer is None:
            detectors_complete = False
            for group in here:
                if group["status"] != "not_found":
                    group["anomaly_detector_names"] = None
        else:
            detectors += add_detectors(answer.get("anomalyDetectors") or [], region, here)

    run.evidence = document(run, extras, trails, groups, alarms, detectors, alarms_complete, detectors_complete)


def document(run: aws.Run, extras: List[str], trails: Optional[List[Row]], groups: List[Row], alarms: List[Row],
             detectors: List[Row], alarms_complete: bool, detectors_complete: bool) -> Row:
    """The evidence. Each list uses the same check as its summary count: both are null when
    a call they need failed. results.trails needs only list-trails."""
    trails_known = trails is not None and all(trail["read"] for trail in trails)
    # A group in another account is not read, so the counts that need its filters or its
    # detectors are null, as for a failed group.
    filters_known = trails_known and all(group["status"] in ("read", "not_found") for group in groups)
    alarms_known = filters_known and alarms_complete
    detectors_known = trails_known and detectors_complete and all(
        group["status"] != "other_account" and group["region"] is not None for group in groups)

    delivering = [trail for trail in trails or [] if trail["delivers_to_cloudwatch_logs"]]
    undelivered = [{key: trail[key] for key in ("trail_name", "trail_arn", "home_region")}
                   for trail in trails or [] if not trail["delivers_to_cloudwatch_logs"]]
    filters = [(group, f) for group in groups for f in group["metric_filters"] or []]
    without_alarm = [{"log_group_name": group["log_group_name"], "region": group["region"],
                      "filter_name": f["filter_name"]} for group, f in filters if f["alarm_names"] == []]
    acting = [alarm for alarm in alarms if alarm["actions_enabled"] is True and alarm["alarm_actions"]]
    statuses = [group["status"] for group in groups]

    def by_arn(rows: List[Row]) -> List[Row]:
        return sorted(rows, key=lambda row: sort_key(row["trail_arn"]))

    def by_region(rows: List[Row], *keys: str) -> List[Row]:
        return sorted(rows, key=lambda row: sort_key(row["region"], *(row[key] for key in keys)))

    return {
        "metadata": {**run.metadata, "extra_log_groups": extras, **run.failed_calls()},
        "summary": {
            "trails": len(trails or []) if trails_known else None,
            "trails_delivering_to_cloudwatch_logs": len(delivering) if trails_known else None,
            "trails_without_cloudwatch_logs": len(undelivered) if trails_known else None,
            "log_groups": len(groups) if trails_known else None,
            "log_groups_not_found": statuses.count("not_found") if trails_known else None,
            "log_groups_in_other_account": statuses.count("other_account") if trails_known else None,
            "metric_filters": len(filters) if filters_known else None,
            "metric_filters_with_alarm": sum(bool(f["alarm_names"]) for _, f in filters) if alarms_known else None,
            "metric_filters_without_alarm": len(without_alarm) if alarms_known else None,
            "alarms": len(alarms) if alarms_known else None,
            "alarms_with_actions": len(acting) if alarms_known else None,
            "anomaly_detectors": len(detectors) if detectors_known else None,
        },
        "results": {
            # A trail that get-trail could not read is in it with read false.
            "trails": None if trails is None else by_arn(trails),
            "trails_without_cloudwatch_logs": by_arn(undelivered) if trails_known else None,
            "log_groups": by_region(groups, "log_group_name", "account_id") if trails_known else None,
            "alarms": by_region(alarms, "alarm_name") if alarms_known else None,
            "anomaly_detectors": by_region(detectors, "detector_name") if detectors_known else None,
            "metric_filters_without_alarm": without_alarm if alarms_known else None,
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_cloudwatch_detections", collect, results=[], regional=False,
                             check=extra_log_groups))

#!/usr/bin/env python3
"""AWS CloudTrail trails.

Each trail's configuration, logging status and event selectors, and a summary.
An account with no trails is valid evidence.

Output: $EVIDENCE_DIR/aws_cloudtrail_configuration_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

SELECTOR_FIELDS = ("event_selectors", "advanced_event_selectors", "management_read_write_type",
                   "excluded_management_event_sources", "data_event_resource_types")


def values_of(selector: Dict[str, Any], field: str, operator: str) -> List[str]:
    """What an advanced selector compares `field` with."""
    return [value for condition in selector.get("FieldSelectors") or [] if condition.get("Field") == field
            for value in condition.get(operator) or []]


def read_write(selector: Dict[str, Any]) -> str:
    wanted = set(values_of(selector, "readOnly", "Equals"))
    return "ReadOnly" if wanted == {"true"} else "WriteOnly" if wanted == {"false"} else "All"


def selector_record(answer: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """What a trail records, from its get-event-selectors answer. None in, all null
    out: the selectors were not read.

    A basic selector records the events that match it, and a trail records the
    events of all its selectors, so a ReadOnly and a WriteOnly selector together
    record All management events.
    """
    if answer is None:
        return dict.fromkeys(SELECTOR_FIELDS)
    basic, advanced = answer.get("EventSelectors") or [], answer.get("AdvancedEventSelectors") or []
    basic_management = [s for s in basic if s.get("IncludeManagementEvents") is not False]
    advanced_management = [s for s in advanced if "Management" in values_of(s, "eventCategory", "Equals")]
    advanced_data = [s for s in advanced if "Data" in values_of(s, "eventCategory", "Equals")]
    types = {s.get("ReadWriteType", "All") for s in basic_management} | {read_write(s) for s in advanced_management}
    excluded = {source for s in basic_management for source in s.get("ExcludeManagementEventSources") or []}
    excluded |= {source for s in advanced_management for source in values_of(s, "eventSource", "NotEquals")}
    data_types = {resource["Type"] for s in basic for resource in s.get("DataResources") or []}
    data_types |= {kind for s in advanced_data for kind in values_of(s, "resources.type", "Equals")}
    return {
        "event_selectors": basic,
        "advanced_event_selectors": advanced,
        "management_read_write_type": "None" if not types else types.pop() if len(types) == 1 else "All",
        "excluded_management_event_sources": sorted(excluded),
        "data_event_resource_types": sorted(data_types),
    }


def trail_summary(name: str, arn: str, trail: Dict[str, Any], status: Dict[str, Any],
                  read_write_type: Optional[str]) -> Dict[str, Any]:
    return {
        "trail_name": name,
        "trail_arn": arn,
        "is_logging": status.get("IsLogging", False),
        "is_multi_region": trail.get("IsMultiRegionTrail", False),
        "s3_bucket": trail.get("S3BucketName", "N/A"),
        "include_global_service_events": trail.get("IncludeGlobalServiceEvents", False),
        "has_cloudwatch_logs": bool(trail.get("CloudWatchLogsLogGroupArn")),
        "cloudwatch_logs_arn": trail.get("CloudWatchLogsLogGroupArn", "N/A"),
        "kms_key_id": trail.get("KmsKeyId", "N/A"),
        "is_organization_trail": trail.get("IsOrganizationTrail", False),
        "log_file_validation_enabled": trail.get("LogFileValidationEnabled", False),
        "read_write_type": read_write_type or "Unknown",
    }


def summarize(trail_count: Optional[int], trails: Dict[str, Dict[str, Any]], complete: bool) -> Dict[str, Any]:
    """`trail_count` is None when the list was not read. `complete` is false when that or
    a trail was not read: the counts are then null. One trail that logs is enough for HEALTHY."""
    logging = sum(trail["is_logging"] for trail in trails.values())
    if logging:
        health, issues = "HEALTHY", []
    elif not complete:
        health, issues = "UNKNOWN", ["trails_not_read"]
    else:
        health, issues = "REQUIRES_ATTENTION", ["no_trails_logging" if trail_count else "no_trails_configured"]
    return {
        "trail_count": trail_count,
        "enabled_trails": logging if complete else None,
        "multi_region_trails": sum(trail["is_multi_region"] for trail in trails.values()) if complete else None,
        "health_status": health,
        "issues": issues,
        "trails": None if trail_count is None else trails,
    }


def collect(run: aws.Run) -> None:
    listed = run.call("cloudtrail", "list_trails")
    trails = [[trail.get("Name"), trail.get("TrailARN")] for trail in (listed or {}).get("Trails") or []]
    details: Dict[str, Any] = {}
    statuses: Dict[str, Any] = {}
    summaries: Dict[str, Dict[str, Any]] = {}
    selectors: List[Dict[str, Any]] = []
    complete = listed is not None
    for name, arn in trails:
        # list-trails returns the trails of every region. By name, these calls find
        # a trail only in its home region; by ARN, from any region, and from a
        # member account for an organization trail.
        record = selector_record(run.call("cloudtrail", "get_event_selectors", TrailName=arn,
                                          label=f"aws cloudtrail get-event-selectors failed for {name}"))
        selectors.append({"trail_name": name, "trail_arn": arn, **record})
        answer = run.call("cloudtrail", "get_trail", Name=arn, label=f"aws cloudtrail get-trail failed for {name}")
        if answer is None:
            complete = False
            continue
        status = run.call("cloudtrail", "get_trail_status", Name=arn,
                          label=f"aws cloudtrail get-trail-status failed for {name}")
        if status is None:
            complete = False
            continue
        details[name], statuses[name] = answer.get("Trail"), status
        summaries[name] = trail_summary(name, arn, answer.get("Trail") or {}, status, record["management_read_write_type"])

    run.evidence = {
        "metadata": {**run.metadata, **run.failed_calls()},
        "results": {
            # null: the list was refused. trail_details and trail_status leave out a trail that could not be read.
            "trails": None if listed is None else trails,
            "trail_details": None if listed is None else details,
            "trail_status": None if listed is None else statuses,
            "summary": summarize(None if listed is None else len(trails), summaries, complete),
            "trail_event_selectors": None if listed is None else selectors,
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_cloudtrail_configuration", collect,
                             results={"trails": [], "trail_details": {}, "trail_status": {}, "summary": {}}))

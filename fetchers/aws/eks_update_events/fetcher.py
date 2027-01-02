#!/usr/bin/env python3
"""AWS EKS update events.

Cluster, node group and add-on updates from CloudTrail event history: what was
changed, to which version, when and by whom.

The source IP address and the principal's ARN are read but never kept.

Output: $EVIDENCE_DIR/aws_eks_update_events_<target>.json
Optional env: EKS_EVENTS_LOOKBACK_DAYS (default 35, at most 90); EKS_EVENTS_CLUSTER_NAMES, comma-separated,
keeps only those clusters; EKS_EVENTS_MAX_PAGES (default 40), the most pages of 50 events to read per event name.
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

EVENT_NAMES = ("UpdateClusterVersion", "UpdateNodegroupVersion", "UpdateNodegroupConfig",
               "CreateAddon", "UpdateAddon", "DeleteAddon")
PAGE = 50


def whole_number(variable: str, default: str) -> str:
    text = os.environ.get(variable) or default
    if not re.fullmatch("[0-9]+", text):
        raise aws.Stop(f"{variable} must be a whole number, got '{text}'")
    return text


def lookup(run: aws.Run, name: str, start: str, max_pages: str) -> Tuple[List[Dict[str, Any]], str]:
    """The events of one name, and "truncated" when the page cap cut them short or
    "unread" when a call failed. Paged here, not by run.call: LookupEvents allows two requests a second, and the pause
    between pages is what holds the rate to that."""
    events: List[Dict[str, Any]] = []
    token, page = None, 0
    while True:
        answer = run.call("cloudtrail", "lookup_events", label=f"aws cloudtrail lookup-events ({name}) failed",
                          LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
                          StartTime=start, EndTime=run.datetime,
                          PaginationConfig={"PageSize": PAGE, "MaxItems": PAGE, "StartingToken": token})
        if answer is None:
            return events, "unread"
        events += answer.get("Events") or []
        token = answer.get("NextToken")
        if not token:
            return events, ""
        page += 1
        if page >= int(max_pages):
            # A window cut short and a quiet one look the same downstream, so this fails the run.
            run.fail(f"aws cloudtrail lookup-events ({name}) hit the {max_pages}-page cap; the window is incomplete")
            return events, "truncated"
        time.sleep(0.5)


def first(*values: Any) -> Any:
    """The first value that is there; "" counts as there."""
    return next((v for v in values if v is not None and v is not False), None)


def principal(identity: Dict[str, Any]) -> Optional[str]:
    """The role and session name, or the user name: the full ARN carries the account."""
    issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    arn_name = (identity.get("arn") or "").split("/")[-1]
    if first(issuer.get("userName")) is not None:
        name = f"{issuer['userName']}/{arn_name}"
    else:
        name = first(identity.get("userName"), arn_name)
    return None if name == "/" else name.removesuffix("/") or None


def source_type(address: Optional[str]) -> Optional[str]:
    if not address:
        return None
    return "aws-internal" if address == "AWS Internal" or address.endswith(".amazonaws.com") else "public"


def event_row(event: Dict[str, Any]) -> Dict[str, Any]:
    # CloudTrailEvent is JSON in a string: which cluster, which version and who are only there.
    try:
        detail = json.loads(event.get("CloudTrailEvent") or "{}") or {}
    except ValueError:
        detail = {}
    asked = detail.get("requestParameters") or {}
    identity = detail.get("userIdentity") or {}
    return {
        "event_id": first(event.get("EventId"), detail.get("eventID")),
        "event_time": first(detail.get("eventTime"), event.get("EventTime")),
        "event_name": first(event.get("EventName"), detail.get("eventName")),
        "cluster": first(asked.get("clusterName"), asked.get("name")),
        "nodegroup": first(asked.get("nodegroupName")),
        "addon": first(asked.get("addonName")),
        "requested_version": first(asked.get("version"), asked.get("addonVersion"), asked.get("releaseVersion")),
        "requested_release_version": first(asked.get("releaseVersion")),
        "principal": principal(identity),
        "principal_type": first(identity.get("type")),
        "source_ip_type": source_type(detail.get("sourceIPAddress")),
    }


def collect(run: aws.Run) -> None:
    setting = whole_number("EKS_EVENTS_LOOKBACK_DAYS", "35")
    lookback = int(setting)
    if not 1 <= lookback <= 90:
        raise aws.Stop("EKS_EVENTS_LOOKBACK_DAYS must be 1 to 90; CloudTrail event history reaches back 90 days, "
                       f"got '{setting}'")
    max_pages = whole_number("EKS_EVENTS_MAX_PAGES", "40")
    wanted = [name.strip(" ") for name in os.environ.get("EKS_EVENTS_CLUSTER_NAMES", "").split(",") if name.strip(" ")]
    start = (run.now - timedelta(days=lookback)).strftime("%Y-%m-%dT%H:%M:%SZ")

    rows: List[Dict[str, Any]] = []
    gaps: Dict[str, str] = {}
    for name in EVENT_NAMES:
        events, gaps[name] = lookup(run, name, start, max_pages)
        rows += [event_row(event) for event in events]
    truncated, unread = ([name for name, gap in gaps.items() if gap == kind] for kind in ("truncated", "unread"))
    kept = [row for row in rows if not wanted or (row["cluster"] or "") in wanted]
    by_name = {name: None if name in unread else sum(row["event_name"] == name for row in kept) for name in EVENT_NAMES}

    run.evidence = {
        "metadata": {**run.metadata, "window_start": start, "window_end": run.datetime, "lookback_days": lookback,
                     "cluster_names": wanted, **run.failed_calls()},
        "summary": {
            "lookback_days": lookback,
            "window_start": start,
            "window_end": run.datetime,
            "events": None if unread else len(kept),
            "events_by_name": by_name,
            "clusters": None if unread else len({row["cluster"] for row in kept if row["cluster"] is not None}),
            "filtered_out": None if unread else len(rows) - len(kept),
            "truncated_event_names": None if unread and not truncated else sorted(truncated),
        },
        # Newest first, and of two at the same time the one read last.
        "results": None if unread and not kept else sorted(kept, key=lambda row: row["event_time"] or "")[::-1],
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_eks_update_events", collect, results=[]))

#!/usr/bin/env python3
"""AWS Config setup.

The configuration recorders, their status and the delivery channels, with a
summary of what is recorded and whether it is healthy. Empty lists are valid
evidence that AWS Config is not set up in the region.

Output: $EVIDENCE_DIR/aws_config_monitoring_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Rows = List[Dict[str, Any]]


def text(flag: Any) -> str:
    """The summary holds its flags and counts as text."""
    return "true" if flag else "false"


def summarize(statuses: Rows, recorders: Rows, channels: Rows) -> Dict[str, Any]:
    """AWS allows one recorder and one channel in a region: the first of each list."""
    status, recorder, channel = ((rows or [{}])[0] for rows in (statuses, recorders, channels))
    group = recorder.get("recordingGroup") or {}
    recording = status.get("recording") is True
    return {
        "basic_status": {
            "recording_enabled": text(recording),
            "delivery_channels_configured": str(len(channels)),
        },
        "configuration_details": {
            "recorder_count": str(len(recorders)),
            "all_resources_recorded": text(group.get("allSupported")),
            "global_resources_included": text(group.get("includeGlobalResourceTypes")),
        },
        "status_details": {
            "last_status": status.get("lastStatus", "N/A"),
            "last_error": status.get("lastErrorCode", "NONE"),
        },
        "delivery_details": {
            "s3_bucket": channel.get("s3BucketName", "N/A"),
            "sns_topic": channel.get("snsTopicARN", "N/A"),
            "delivery_frequency": (channel.get("configSnapshotDeliveryProperties") or {}).get("deliveryFrequency", "N/A"),
        },
        "health_assessment": {
            "status": "HEALTHY" if recording and channels else "REQUIRES_ATTENTION",
            "issues": ([] if recording else ["recording_disabled"]) + ([] if channels else ["no_delivery_channel"]),
        },
    }


def collect(run: aws.Run) -> None:
    # The labels keep the CLI's name for the service.
    status = run.call("config", "describe_configuration_recorder_status",
                      label="aws configservice describe-configuration-recorder-status failed") or {}
    recorder = run.call("config", "describe_configuration_recorders",
                        label="aws configservice describe-configuration-recorders failed") or {}
    channel = run.call("config", "describe_delivery_channels",
                       label="aws configservice describe-delivery-channels failed") or {}
    statuses = status.get("ConfigurationRecordersStatus") or []
    recorders = recorder.get("ConfigurationRecorders") or []
    channels = channel.get("DeliveryChannels") or []
    run.results = {
        "configuration_recorders": recorders,
        "recorder_status": statuses,
        "delivery_channels": channels,
        "summary": summarize(statuses, recorders, channels),
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_config_monitoring", collect, results={
        "configuration_recorders": [], "recorder_status": [], "delivery_channels": [], "summary": {}}))

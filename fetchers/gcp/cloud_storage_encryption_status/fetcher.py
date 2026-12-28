#!/usr/bin/env python3
"""
KSI-SVC-SIN / KSI-RPL-ABO: GCP Cloud Storage Encryption at Rest

For each Cloud Storage bucket in one project, reports whether the default
encryption uses a customer-managed key (CMEK) or the Google-managed key, and the
data-protection posture (uniform bucket-level access, versioning, retention:
whether the retention policy is locked, the lifecycle rules, soft delete, holds).
Cloud Storage is always encrypted at rest by default, so "encrypted: true" can
never fail — the fact that varies is CMEK vs Google-managed and which KMS key.
"""

import json
import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    Collector,
    build_payload,
    coverage_percentage,
    credentials,
    dig,
    first,
    resolve_project,
    sanitize_for_filename,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_cloud_storage_encryption_status")

_SECONDS_PER_DAY = 24 * 3600

# The lifecycle action that removes objects; the others move or tidy them.
_DELETE_ACTION = "Delete"

# objectRetention.mode when per-object retention (Object Retention Lock) can be set in the bucket.
_OBJECT_RETENTION_ENABLED = "Enabled"

# Every lifecycle condition the API defines: evidence name, API name, and how its value is read
# ("list" is sorted, "int64" arrives as a string). All are copied, so a rule never reads as wider than it is.
_LIFECYCLE_CONDITIONS = (
    ("age_days", "age", "plain"),
    ("created_before", "createdBefore", "plain"),
    ("custom_time_before", "customTimeBefore", "plain"),
    ("days_since_custom_time", "daysSinceCustomTime", "plain"),
    ("days_since_noncurrent_time", "daysSinceNoncurrentTime", "plain"),
    ("is_live", "isLive", "plain"),
    ("matches_pattern", "matchesPattern", "plain"),
    ("matches_prefix", "matchesPrefix", "list"),
    ("matches_storage_class", "matchesStorageClass", "list"),
    ("matches_suffix", "matchesSuffix", "list"),
    ("noncurrent_time_before", "noncurrentTimeBefore", "plain"),
    ("num_newer_versions", "numNewerVersions", "plain"),
    ("size_above_bytes", "sizeAboveBytes", "int64"),
    ("size_below_bytes", "sizeBelowBytes", "int64"),
)


# --- pure transforms ---

def whole_number(value) -> int | None:
    """An int64 the JSON API sends as a string ("2592000"), or a number, as an int; None when absent or odd."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def lifecycle_rule_record(rule: dict) -> dict:
    """Normalize one lifecycle rule: its action and every condition, None (or an empty list) where a condition is not set."""
    action = dig(rule, "action") or {}
    condition = dig(rule, "condition") or {}
    record = {
        # Delete, SetStorageClass or AbortIncompleteMultipartUpload.
        "action_type": first(action, "type"),
        "storage_class": first(action, "storageClass"),
    }
    set_conditions = []
    for name, api_name, kind in _LIFECYCLE_CONDITIONS:
        value = condition.get(api_name)
        if kind == "list":
            value = sorted(value or [])
        elif kind == "int64":
            value = whole_number(value)
        # `is None`, not falsiness: an age of 0 and isLive false are conditions that are set.
        if value is not None and value != []:
            set_conditions.append(name)
        record[name] = value
    record["conditions_set"] = set_conditions
    # Conditions this code does not know: named, so a newer rule is not read as unconditional.
    known = {api_name for _name, api_name, _kind in _LIFECYCLE_CONDITIONS}
    record["other_conditions"] = sorted(k for k in condition if k not in known)
    return record


def retention_record(bucket: dict) -> dict:
    """The retention, lifecycle, soft delete and hold fields of one bucket (JSON API shape)."""
    policy = dig(bucket, "retentionPolicy") or dig(bucket, "retention_policy") or {}
    period = whole_number(policy.get("retentionPeriod"))
    rules = sorted(
        (lifecycle_rule_record(r) for r in (dig(bucket, "lifecycle", "rule") or [])),
        key=lambda r: json.dumps(r, sort_keys=True),
    )
    delete_rules = [r for r in rules if r["action_type"] == _DELETE_ACTION]
    delete_ages = sorted(r["age_days"] for r in delete_rules if r["age_days"] is not None)
    soft_delete = dig(bucket, "softDeletePolicy") or {}
    soft_delete_seconds = whole_number(soft_delete.get("retentionDurationSeconds"))
    object_retention_mode = dig(bucket, "objectRetention", "mode")
    return {
        # False for an unlocked policy and for no policy: read with has_retention_policy,
        # which needs a retention period, so a lock flag with no period is not a locked policy.
        "retention_policy_locked": bool(policy.get("isLocked")) and policy.get("retentionPeriod") is not None,
        "retention_policy_effective_time": policy.get("effectiveTime"),
        "retention_period_days": period // _SECONDS_PER_DAY if period is not None else None,
        "lifecycle_rules": rules,
        "lifecycle_rule_count": len(rules),
        "lifecycle_action_types": sorted({r["action_type"] for r in rules if r["action_type"]}),
        "has_delete_lifecycle_rule": bool(delete_rules),
        "delete_lifecycle_rule_count": len(delete_rules),
        # The age condition, in days, of each Delete rule that has one.
        "delete_rule_age_days": delete_ages,
        "minimum_delete_age_days": delete_ages[0] if delete_ages else None,
        # None when the bucket reports no soft delete policy; 0 when soft delete is turned off.
        "soft_delete_retention_seconds": soft_delete_seconds,
        "soft_delete_enabled": bool(soft_delete_seconds),
        "soft_delete_effective_time": soft_delete.get("effectiveTime"),
        "default_event_based_hold": bool(first(bucket, "defaultEventBasedHold")),
        "object_retention_mode": object_retention_mode,
        "object_retention_enabled": object_retention_mode == _OBJECT_RETENTION_ENABLED,
        "storage_class": first(bucket, "storageClass"),
        "labels": first(bucket, "labels") or {},
    }


def bucket_record(bucket: dict) -> dict:
    """Normalize one bucket resource dict into an evidence record.

    CMEK is the PRESENCE of encryption.defaultKmsKeyName. Handles both the real
    GCS JSON API shape (nested encryption / iamConfiguration / versioning /
    retentionPolicy, camelCase) and the flattened `gcloud storage buckets
    describe` shape (default_kms_key, uniform_bucket_level_access, snake_case),
    so the transform is robust to whichever the collector hands in.
    """
    kms = dig(bucket, "encryption", "defaultKmsKeyName") or first(bucket, "default_kms_key")

    ubla = dig(bucket, "iamConfiguration", "uniformBucketLevelAccess", "enabled")
    if ubla is None:
        ubla = first(bucket, "uniform_bucket_level_access", "uniformBucketLevelAccess")

    versioning = dig(bucket, "versioning", "enabled")
    if versioning is None:
        versioning = first(bucket, "versioning_enabled")

    retention_period = dig(bucket, "retentionPolicy", "retentionPeriod") or dig(
        bucket, "retention_policy", "retentionPeriod"
    )

    pap = dig(bucket, "iamConfiguration", "publicAccessPrevention") or first(
        bucket, "public_access_prevention"
    )

    return {
        "name": first(bucket, "name"),
        "location": first(bucket, "location"),
        "location_type": first(bucket, "locationType", "location_type"),
        "cmek": kms is not None,
        "kms_key_name": kms,
        "uniform_bucket_level_access": bool(ubla),
        "versioning_enabled": bool(versioning),
        "has_retention_policy": retention_period is not None,
        "retention_period_seconds": retention_period,
        "public_access_prevention": pap,
        **retention_record(bucket),
    }


def _locked(bucket: dict) -> bool:
    return bool(bucket["has_retention_policy"] and bucket.get("retention_policy_locked"))


def summarize(buckets: list[dict], *, api_readable: bool = True) -> dict:
    cmek = sum(1 for b in buckets if b["cmek"])
    return {
        # False when the bucket list could not be read: the counts below are then 0 because
        # nothing was read, not because the project has no such buckets.
        "storage_api_readable": api_readable,
        "total_buckets": len(buckets),
        "cmek_buckets": cmek,
        "google_managed_buckets": len(buckets) - cmek,
        "cmek_percentage": coverage_percentage(cmek, len(buckets)),
        "uniform_access_buckets": sum(1 for b in buckets if b["uniform_bucket_level_access"]),
        "versioned_buckets": sum(1 for b in buckets if b["versioning_enabled"]),
        # --- retention ---
        "buckets_with_retention_policy": sum(1 for b in buckets if b["has_retention_policy"]),
        "buckets_with_locked_retention_policy": sum(1 for b in buckets if _locked(b)),
        "buckets_with_unlocked_retention_policy": sum(
            1 for b in buckets if b["has_retention_policy"] and not _locked(b)
        ),
        "buckets_without_retention_policy": sum(1 for b in buckets if not b["has_retention_policy"]),
        "buckets_with_lifecycle_rules": sum(1 for b in buckets if b.get("lifecycle_rule_count")),
        "buckets_with_delete_lifecycle_rule": sum(1 for b in buckets if b.get("has_delete_lifecycle_rule")),
        "buckets_without_delete_lifecycle_rule": sum(
            1 for b in buckets if not b.get("has_delete_lifecycle_rule")
        ),
        "buckets_with_locked_retention_policy_and_delete_rule": sum(
            1 for b in buckets if _locked(b) and b.get("has_delete_lifecycle_rule")
        ),
        "buckets_with_soft_delete": sum(1 for b in buckets if b.get("soft_delete_enabled")),
        "buckets_with_default_event_based_hold": sum(1 for b in buckets if b.get("default_event_based_hold")),
        "buckets_with_object_retention": sum(1 for b in buckets if b.get("object_retention_enabled")),
    }


# --- collection ---

def collect_buckets(project, creds, collector: Collector) -> list[dict] | None:
    """Every bucket in the project, or None when the list could not be read."""
    from google.cloud import storage

    def _list():
        client = storage.Client(project=project, credentials=creds)
        # list_buckets() returns full bucket resources (encryption block included),
        # so no per-bucket GET is required. _properties is the raw REST dict.
        return [bucket_record(b._properties) for b in client.list_buckets()]

    records = collector.guard("storage.buckets.list", _list, default=None)
    if records is None:
        return None
    return sorted(records, key=lambda r: r.get("name") or "")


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
    creds = collector.guard("google.auth.default (credentials)", credentials)

    buckets: list[dict] | None = None
    if project and creds is not None:
        buckets = collect_buckets(project, creds, collector)
    elif not project:
        collector.record("resolve_project", RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"))

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"buckets": buckets or []},
        summary=summarize(buckets or [], api_readable=buckets is not None),
    )

    filename = f"gcp_cloud_storage_encryption_status_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

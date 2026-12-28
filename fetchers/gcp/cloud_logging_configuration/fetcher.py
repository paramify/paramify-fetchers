#!/usr/bin/env python3
"""
KSI-MLA-OSM / KSI-MLA-OSM: GCP Cloud Logging Configuration

The GCP analogue of the AWS cloudtrail_configuration evidence set. For one
project: every log sink defined on the project or inherited from its folders and
organization (destination, filter, whether it exports everything, whether it is
disabled), every log bucket (retention days, locked, CMEK, lifecycle state), the
project-level log-router CMEK and storage settings, and the log-based metrics
paired with the alert policies that fire on them — the GCP shape of a metric
filter with an alarm on it. Each alert policy also carries the notification
channels it sends to (type, display name, enabled, verified, a masked recipient),
so an alert can be followed to whoever receives it. Channel labels hold
addresses, tokens and passwords: only the allow-listed ones are read, masked.

Ported from Prowler's GCP logging and monitoring services (Apache-2.0).
"""

import logging
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    Collector,
    access_denied,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    dig_any,
    resolve_project,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_cloud_logging_configuration")

# Logging and Resource Manager accept cloud-platform.read-only; Monitoring's read scope is monitoring.read.
SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only", "https://www.googleapis.com/auth/monitoring.read"]

# At most 10 folder levels between a project and its org — a platform bound, not a guess.
_MAX_ANCESTRY_DEPTH = 10

# Destination prefixes the log router supports, longest-lived first.
_DESTINATION_TYPES = (
    ("logging.googleapis.com", "log_bucket"),
    ("storage.googleapis.com", "cloud_storage"),
    ("bigquery.googleapis.com", "bigquery"),
    ("pubsub.googleapis.com", "pubsub"),
)

# The only notification-channel labels read, in the order tried, with how each is
# shown. Every other label (service_key, auth_token, password, username and any
# label added later) is dropped: only its key name reaches the evidence.
_CHANNEL_TARGET_LABELS = (
    ("email_address", "email_domain"),
    ("number", "phone_last_4"),
    ("url", "url_host"),
    ("channel_name", "slack_channel"),
    ("topic", "pubsub_topic"),
    ("space", "chat_space"),
)

# The allow-listed labels whose value is an address, a number or a URL: masked wherever they are written.
_MASKED_KINDS = frozenset({"email_domain", "phone_last_4", "url_host"})
# A label value shorter than this is not looked for in free text: it is too short to be a credential, and
# cutting every "ir" or "1" out of a display name would only damage it.
_MIN_SECRET_CHARS = 6
_REDACTED = "[redacted]"

# What free text (display name, description, user label) is searched for. A person types these fields, so they
# can repeat what the labels hold: the address, the number, the webhook URL, a key.
_TEXT_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s<>\"']+")
_TEXT_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
# A run of digits and phone punctuation. One holding 8 digits or more is taken as a phone number.
_TEXT_DIGIT_RUN = re.compile(r"\+?\d[\d ().\-]*\d")
_TEXT_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
# One unbroken run of 20 letters and digits or more, holding both: a key or a token, not a word. A name
# built from short parts (prod-sec-alerts-pagerduty-p1) is not one.
_TEXT_LONG_WORD = re.compile(r"[A-Za-z0-9]{20,}")

# The metric type of a log-based metric, as an alert policy's filter or query names it.
_LOG_METRIC_PREFIX = "logging.googleapis.com/user/"
# Characters a log-based metric name is continued by. The name ends where one of these does not follow.
_METRIC_NAME_CHAR = re.compile(r"[A-Za-z0-9_.\-/%]")

_HOST_CHARS = re.compile(r"[A-Za-z0-9.\-:]+")
_HOST_NAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?")

# NotificationChannel.verification_status: only UNVERIFIED means the channel cannot
# deliver. Unspecified is a type that needs no verification, or predates it.
_UNVERIFIED = "UNVERIFIED"
_VERIFIED = "VERIFIED"

# What an audit-log filter has to name to watch IAM policy changes. SetIamPolicy is
# the method; the two deltas are the audit-configuration and role-binding parts of
# the change it logs (protoPayload.serviceData.policyDelta).
_CHANGE_SIGNALS = (
    ("set_iam_policy", "setiampolicy"),
    ("audit_config_deltas", "auditconfigdeltas"),
    ("binding_deltas", "bindingdeltas"),
)


# --- pure transforms ---

def destination_type(destination: str | None) -> str | None:
    """Which sink destination service a sink writes to."""
    for prefix, kind in _DESTINATION_TYPES:
        if (destination or "").startswith(prefix):
            return kind
    return "other" if destination else None


def exports_all_logs(sink_filter: str | None) -> bool:
    """True when the sink's filter excludes nothing.

    Prowler spells the same condition as `filter == "all"`, because its discovery
    response defaults a missing filter to that literal. Both are accepted.
    """
    normalized = (sink_filter or "").strip().lower()
    return normalized in ("", "all")


def filters_on_audit_logs(sink_filter: str | None) -> bool:
    """True when the filter names a Cloud Audit log stream at all.

    An observation, not a coverage verdict — the filter can still narrow the stream
    with AND/NOT/severity. Sink filters may URL-encode the path, so %2F is normalized.
    """
    normalized = (sink_filter or "").replace("%2F", "/").replace("%2f", "/").lower()
    return "cloudaudit.googleapis.com/" in normalized


def location_of(resource_name: str | None) -> str | None:
    """The `locations/<loc>` segment of a log-bucket resource path."""
    parts = (resource_name or "").split("/")
    if "locations" in parts:
        index = parts.index("locations") + 1
        if index < len(parts):
            return parts[index]
    return None


def sink_record(sink: dict, scope: str = "project") -> dict:
    """Normalize one log sink into an evidence record.

    `scope` is where the sink is defined: "project", or the ancestor resource
    ("organizations/123", "folders/456").
    """
    sink_filter = dig_any(sink, "filter") or None
    return {
        "name": basename(dig_any(sink, "name")),
        "scope": scope,
        "destination": dig_any(sink, "destination") or None,
        "destination_type": destination_type(dig_any(sink, "destination")),
        "filter": sink_filter,
        "exports_all_logs": exports_all_logs(sink_filter),
        "filters_on_audit_logs": filters_on_audit_logs(sink_filter),
        "disabled": bool(dig_any(sink, "disabled")),
        "include_children": bool(dig_any(sink, "include_children")),
        "writer_identity": dig_any(sink, "writer_identity") or None,
        "exclusions": sorted(
            dig_any(exclusion, "name") or "" for exclusion in (dig_any(sink, "exclusions") or [])
        ),
        "description": dig_any(sink, "description") or None,
    }


def bucket_record(bucket: dict) -> dict:
    """Normalize one log bucket into an evidence record.

    `cmek` is the PRESENCE of cmek_settings.kms_key_name (absent ⇒ the Google-managed
    default); `locked` means retention cannot be shortened nor the bucket deleted.
    """
    kms = dig_any(bucket, "cmek_settings", "kms_key_name") or None
    name = dig_any(bucket, "name")
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "retention_days": dig_any(bucket, "retention_days"),
        "locked": bool(dig_any(bucket, "locked")),
        "lifecycle_state": dig_any(bucket, "lifecycle_state") or None,
        "analytics_enabled": bool(dig_any(bucket, "analytics_enabled")),
        "cmek": kms is not None,
        "kms_key_name": kms,
        "restricted_field_count": len(dig_any(bucket, "restricted_fields") or []),
        "index_config_count": len(dig_any(bucket, "index_configs") or []),
        "description": dig_any(bucket, "description") or None,
    }


def masked_email(value) -> str | None:
    """`*@domain` for an email address: the mailbox name is personal, the domain shows where mail goes."""
    _local, at, rest = str(value or "").strip().rpartition("@")
    # Only the host name that follows the @: whatever trails it (a path, a second value) is not part of an address.
    domain = _HOST_NAME.match(rest)
    return f"*@{domain.group(0).lower()}" if at and domain else None


def masked_phone(value) -> str | None:
    """`***1234`: the last four digits of a phone number, fewer when the number is short."""
    digits = "".join(ch for ch in str(value or "") if ch.isdigit())
    if not digits:
        return None
    return "***" + digits[-4:] if len(digits) > 7 else "***"


def url_host(value) -> str | None:
    """The host of a URL. The path and query of a webhook URL can carry its token, and userinfo a password."""
    try:
        host = urlsplit(str(value or "").strip()).hostname or ""
    except ValueError:
        return None
    # urlsplit ends the host only at / ? #. Keep the leading run of host-name characters (: for IPv6) and no more.
    match = _HOST_CHARS.match(host)
    return match.group(0) if match else None


def channel_target(labels: dict | None) -> tuple[str | None, str | None]:
    """(masked recipient, how it was masked) from a channel's labels, allow-listed keys only."""
    labels = labels or {}
    for key, kind in _CHANNEL_TARGET_LABELS:
        value = labels.get(key)
        if not value:
            continue
        if kind == "email_domain":
            target = masked_email(value)
        elif kind == "phone_last_4":
            target = masked_phone(value)
        elif kind == "url_host":
            target = url_host(value)
        else:
            target = str(value)
        return target, (kind if target else None)
    return None, None


def _label_replacements(labels: dict | None) -> list[tuple[str, str]]:
    """(label value, what to write in its place) for every label value that must not be read in free text.

    The labels shown as they are (Slack channel, Pub/Sub topic, Chat space) are left out. An address, a
    number and a URL are replaced by their masked form, and every other label value, known or not, by a marker.
    """
    kinds = dict(_CHANNEL_TARGET_LABELS)
    pairs = []
    for key, value in (labels or {}).items():
        text = str(value or "").strip()
        kind = kinds.get(key)
        if len(text) < _MIN_SECRET_CHARS or (kind is not None and kind not in _MASKED_KINDS):
            continue
        masked, _kind = channel_target({key: text}) if kind else (None, None)
        pairs.append((text, masked or _REDACTED))
    # Longest first, so a value that contains another is replaced whole.
    return sorted(pairs, key=lambda pair: (-len(pair[0]), pair[0]))


def _masked_digit_run(match: re.Match) -> str:
    run = match.group(0)
    if _TEXT_DATE.fullmatch(run) or sum(ch.isdigit() for ch in run) < 8:
        return run
    return masked_phone(run) or run


def _masked_long_word(match: re.Match) -> str:
    word = match.group(0)
    return _REDACTED if any(c.isdigit() for c in word) and any(c.isalpha() for c in word) else word


def scrubbed(text, labels: dict | None) -> str | None:
    """Free text of a channel with whatever looks like a recipient or a credential masked.

    In this order: any URL, down to its host; any label value of the same channel that is not shown as it is;
    any email address, down to its domain; any phone number, down to its last four digits; any long key-like
    word. None when nothing is left.
    """
    # URLs first: a URL is cut down to its host whole, before anything inside it is replaced.
    out = _TEXT_URL.sub(lambda m: url_host(m.group(0)) or _REDACTED, str(text or ""))
    for value, replacement in _label_replacements(labels):
        out = re.sub(re.escape(value), lambda _m, r=replacement: r, out, flags=re.IGNORECASE)
    out = _TEXT_EMAIL.sub(lambda m: f"*@{m.group(1).lower()}", out)
    out = _TEXT_DIGIT_RUN.sub(_masked_digit_run, out)
    out = _TEXT_LONG_WORD.sub(_masked_long_word, out)
    return out.strip() or None


def channel_record(channel: dict) -> dict:
    """Normalize one monitoring notification channel into an evidence record.

    `deliverable` is the API's own rule: an enabled channel works unless its
    verification status is UNVERIFIED. Label values are never copied (see
    _CHANNEL_TARGET_LABELS); `label_keys` names what the channel carries. The
    free text a person typed (display name, description, user labels) goes
    through `scrubbed`, because people repeat the address or the key there.
    """
    name = dig_any(channel, "name")
    labels = dig_any(channel, "labels") or {}
    status = dig_any(channel, "verification_status") or None
    enabled = bool(dig_any(channel, "enabled"))
    target, target_kind = channel_target(labels)
    return {
        "name": basename(name),
        "resource_name": name or None,
        # proto-plus spells the `type` field `type_`; REST spells it `type`.
        "type": channel.get("type_") or channel.get("type") or None,
        "display_name": scrubbed(dig_any(channel, "display_name"), labels),
        "description": scrubbed(dig_any(channel, "description"), labels),
        "enabled": enabled,
        "verification_status": status,
        "verified": status == _VERIFIED,
        "deliverable": enabled and status != _UNVERIFIED,
        "target": target,
        "target_kind": target_kind,
        "label_keys": sorted(str(k) for k in labels),
        "user_labels": {
            str(key): scrubbed(value, labels)
            for key, value in sorted((dig_any(channel, "user_labels") or {}).items())
        },
    }


def change_signals(filters: list[str]) -> list[str]:
    """Which IAM-policy-change terms the filters name, in any letter case.

    "Names" and no more: a filter can name SetIamPolicy and still narrow it to one
    resource, or negate it. The filter text stays beside this in the record.
    """
    text = " ".join(f or "" for f in filters).lower()
    return [signal for signal, needle in _CHANGE_SIGNALS if needle in text]


def alert_policy_record(policy: dict) -> dict:
    """Normalize one monitoring alert policy into an evidence record.

    The filter (or query) ties a policy to a log-based metric and hides under one of
    five condition shapes: Prowler's four, plus the PromQL condition it predates.
    """
    filters = []
    log_match_filters = []
    for condition in dig_any(policy, "conditions") or []:
        for shape, key in (
            ("condition_threshold", "filter"),
            ("condition_absent", "filter"),
            ("condition_matched_log", "filter"),
            ("condition_monitoring_query_language", "query"),
            ("condition_prometheus_query_language", "query"),
        ):
            value = dig_any(condition, shape, key)
            if value:
                filters.append(value)
                if shape == "condition_matched_log":
                    log_match_filters.append(value)
    return {
        "name": basename(dig_any(policy, "name")),
        "display_name": dig_any(policy, "display_name") or None,
        "enabled": bool(dig_any(policy, "enabled")),
        "condition_filters": filters,
        "condition_count": len(dig_any(policy, "conditions") or []),
        "notification_channel_count": len(dig_any(policy, "notification_channels") or []),
        "severity": dig_any(policy, "severity") or None,
        # A log-match condition alerts on the log entry itself, with no log-based metric between.
        "log_match_filters": log_match_filters,
        "notification_channel_names": sorted(dig_any(policy, "notification_channels") or []),
    }


def _channel_project(resource_name: str | None) -> str | None:
    """The project part of projects/<id or number>/notificationChannels/<channel id>."""
    parts = (resource_name or "").split("/")
    return parts[1] if len(parts) == 4 and parts[0] == "projects" and parts[2] == "notificationChannels" else None


def _same_project_other_spelling(left: str | None, right: str | None) -> bool:
    """True when one name spells its project by id and the other by number.

    That is the only way two different names can be one channel. Two different ids, or two different
    numbers, are two projects, and a channel id that happens to exist in both is not the same channel.
    """
    a, b = _channel_project(left), _channel_project(right)
    return bool(a and b) and a.isdigit() != b.isdigit()


def policy_channels(policy: dict, channels: list[dict]) -> list[dict]:
    """The channels a policy names, each resolved against the project's channel list.

    A policy may spell the project by id where the channel list spells it by number
    (or the reverse), so a name that does not match whole is matched on its channel
    id, and only in that case. One that matches nothing (deleted, never listed, or
    in another project) stays, as unresolved.
    """
    by_name = {c["resource_name"]: c for c in channels}
    by_id = {c["name"]: c for c in channels}
    resolved = []
    for name in policy.get("notification_channel_names") or []:
        channel = by_name.get(name)
        if channel is None:
            candidate = by_id.get(basename(name))
            if candidate and _same_project_other_spelling(name, candidate["resource_name"]):
                channel = candidate
        resolved.append({
            "name": basename(name),
            "resolved": channel is not None,
            "type": channel["type"] if channel else None,
            "display_name": channel["display_name"] if channel else None,
            "enabled": channel["enabled"] if channel else None,
            "verification_status": channel["verification_status"] if channel else None,
            "verified": channel["verified"] if channel else None,
            "deliverable": channel["deliverable"] if channel else None,
            "target": channel["target"] if channel else None,
            "target_kind": channel["target_kind"] if channel else None,
        })
    return sorted(resolved, key=lambda c: (c["type"] or "", c["display_name"] or "", c["name"] or ""))


def notification_delivery(
    channel_names: list[str], resolved: list[dict], channels_readable: bool, policy_enabled: bool = True
) -> str:
    """Whether a policy's notifications can reach a channel.

    no_channels: the policy names none. policy_disabled: it names some, and is itself
    switched off, so it sends nothing. unknown: it names some, and the channel list
    could not be read. deliverable: at least one named channel is enabled and not
    UNVERIFIED. not_deliverable: every named channel is disabled, unverified or gone.
    """
    if not channel_names:
        return "no_channels"
    if not policy_enabled:
        return "policy_disabled"
    if not channels_readable:
        return "unknown"
    return "deliverable" if any(c["deliverable"] for c in resolved) else "not_deliverable"


def names_log_metric(condition_filter: str | None, metric_name: str | None) -> bool:
    """True when the filter or query names this log-based metric by its whole metric type.

    logging.googleapis.com/user/<name>, with the name ending there: `audit` is not named
    by a filter on .../user/audit-bucket-changes, which the 0.1 rule (the name appears
    anywhere in the filter) takes for a match.
    """
    if not condition_filter or not metric_name:
        return False
    needle = _LOG_METRIC_PREFIX + str(metric_name)
    start = condition_filter.find(needle)
    while start >= 0:
        following = condition_filter[start + len(needle):start + len(needle) + 1]
        if not following or not _METRIC_NAME_CHAR.match(following):
            return True
        start = condition_filter.find(needle, start + 1)
    return False


def alerts_on_metric(policy: dict, metric_name: str | None) -> bool:
    """True when one of the policy's conditions names the log-based metric (see names_log_metric)."""
    return any(names_log_metric(f, metric_name) for f in policy["condition_filters"])


def with_delivery(
    policy: dict, channels: list[dict] | None, metrics: list[dict]
) -> dict:
    """An alert policy record plus where it delivers and what it watches.

    `channels` is None when the channel list could not be read. A log-based metric
    is linked by its whole metric type, the rule metric_record uses for
    enabled_alerting_policies, so both sides agree.
    """
    readable = channels is not None
    resolved = policy_channels(policy, channels or []) if readable else []
    linked = [m for m in metrics if alerts_on_metric(policy, m["name"])]
    watched = list(policy.get("log_match_filters") or []) + [
        m["filter"] for m in linked if m["filter"] and not m["disabled"]
    ]
    signals = change_signals(watched)
    return {
        **policy,
        "notification_channels": resolved,
        "deliverable_channel_count": sum(1 for c in resolved if c["deliverable"]),
        "notification_delivery": notification_delivery(
            policy.get("notification_channel_names") or [], resolved, readable, bool(policy.get("enabled"))
        ),
        "log_metrics": sorted(m["name"] for m in linked),
        "watched_log_filters": watched,
        "change_signals": signals,
        "watches_set_iam_policy": "set_iam_policy" in signals,
        "watches_audit_config_deltas": "audit_config_deltas" in signals,
        "watches_binding_deltas": "binding_deltas" in signals,
    }


def with_alert_policies(channel: dict, alert_policies: list[dict]) -> dict:
    """A channel record plus the alert policies that name it."""
    using = sorted(
        p["display_name"] or p["name"] or ""
        for p in alert_policies
        if any(c["resolved"] and c["name"] == channel["name"] for c in p.get("notification_channels") or [])
    )
    return {**channel, "alert_policies": using, "alert_policy_count": len(using)}


def metric_record(metric: dict, alert_policies: list[dict] | None = None) -> dict:
    """Normalize one log-based metric, linked to the policies that alert on it."""
    name = dig_any(metric, "name")
    matching = [
        p for p in (alert_policies or [])
        if any(name and name in f for f in p["condition_filters"])
    ]
    alerting = sorted(p["display_name"] or p["name"] or "" for p in matching)
    # The 0.1 rule above also matches a longer metric name that contains this one. The enabled view does not.
    enabled_alerting = sorted(
        p["display_name"] or p["name"] or ""
        for p in matching
        if p["enabled"] and alerts_on_metric(p, name)
    )
    return {
        "name": name,
        "metric_type": dig_any(metric, "metric_descriptor", "type") or None,
        "filter": dig_any(metric, "filter") or None,
        # Set only on a bucket-scoped metric: counts that bucket, not the project stream.
        "bucket_name": dig_any(metric, "bucket_name") or None,
        "disabled": bool(dig_any(metric, "disabled")),
        "alerted": bool(alerting),
        "alerting_policies": alerting,
        # `alerted` counts a disabled policy too, and any policy whose filter merely contains the
        # name; these two do not.
        "alerted_by_enabled_policy": bool(enabled_alerting),
        "enabled_alerting_policies": enabled_alerting,
        "description": dig_any(metric, "description") or None,
    }


def project_captures_all_logs(sinks: list[dict]) -> bool:
    """True when some enabled sink exports every log entry for this project.

    Prowler's `logging_sink_created` rule: a project-scope sink counts directly, an
    ancestor sink only with include_children.
    """
    for sink in sinks:
        if sink["disabled"] or not sink["exports_all_logs"]:
            continue
        if sink["scope"] == "project" or sink["include_children"]:
            return True
    return False


def summarize(
    sinks: list[dict],
    buckets: list[dict],
    metrics: list[dict],
    alert_policies: list[dict],
    settings: dict,
    channels: list[dict] | None = None,
) -> dict:
    """`channels` is None when the notification channel list could not be read."""
    cmek_buckets = sum(1 for b in buckets if b["cmek"])
    retentions = [b["retention_days"] for b in buckets if b["retention_days"]]
    channel_list = channels or []
    by_type: dict[str, int] = {}
    for channel in channel_list:
        kind = channel["type"] or "unknown"
        by_type[kind] = by_type.get(kind, 0) + 1
    enabled_policies = [p for p in alert_policies if p["enabled"]]

    def delivery(policies: list[dict], state: str) -> int:
        return sum(1 for p in policies if p.get("notification_delivery") == state)

    def watching(signal: str, deliverable_only: bool = False) -> int:
        return sum(
            1 for p in enabled_policies
            if p.get(f"watches_{signal}")
            and (not deliverable_only or p.get("notification_delivery") == "deliverable")
        )

    return {
        "total_sinks": len(sinks),
        "project_sinks": sum(1 for s in sinks if s["scope"] == "project"),
        "ancestor_sinks": sum(1 for s in sinks if s["scope"] != "project"),
        "enabled_sinks": sum(1 for s in sinks if not s["disabled"]),
        "sinks_exporting_all_logs": sum(1 for s in sinks if s["exports_all_logs"]),
        "sinks_filtering_audit_logs": sum(1 for s in sinks if s["filters_on_audit_logs"]),
        "all_logs_captured_by_a_sink": project_captures_all_logs(sinks),
        "total_log_buckets": len(buckets),
        "locked_log_buckets": sum(1 for b in buckets if b["locked"]),
        "cmek_log_buckets": cmek_buckets,
        "cmek_log_bucket_percentage": coverage_percentage(cmek_buckets, len(buckets)),
        "shortest_retention_days": min(retentions) if retentions else None,
        "longest_retention_days": max(retentions) if retentions else None,
        "log_router_cmek_key": settings.get("kms_key_name"),
        "log_router_storage_location": settings.get("storage_location"),
        "default_sink_disabled": settings.get("disable_default_sink"),
        "total_log_metrics": len(metrics),
        "alerted_log_metrics": sum(1 for m in metrics if m["alerted"]),
        "total_alert_policies": len(alert_policies),
        "enabled_alert_policies": sum(1 for p in alert_policies if p["enabled"]),
        # --- who an alert reaches ---
        # False when the channel list failed: zero channels must not read as "none exist".
        "notification_channels_readable": channels is not None,
        "total_notification_channels": len(channel_list),
        "enabled_notification_channels": sum(1 for c in channel_list if c["enabled"]),
        "unverified_notification_channels": sum(
            1 for c in channel_list if c["verification_status"] == _UNVERIFIED
        ),
        "deliverable_notification_channels": sum(1 for c in channel_list if c["deliverable"]),
        "notification_channels_by_type": dict(sorted(by_type.items())),
        "unused_notification_channels": sum(
            1 for c in channel_list if not c.get("alert_policy_count")
        ),
        "alert_policies_without_channels": delivery(alert_policies, "no_channels"),
        "enabled_alert_policies_without_channels": delivery(enabled_policies, "no_channels"),
        "enabled_alert_policies_with_only_undeliverable_channels": delivery(
            enabled_policies, "not_deliverable"
        ),
        "enabled_alert_policies_with_deliverable_channel": delivery(enabled_policies, "deliverable"),
        "enabled_alert_policies_with_unknown_delivery": delivery(enabled_policies, "unknown"),
        # --- alerts on IAM policy and audit configuration changes ---
        "alerted_log_metrics_by_enabled_policy": sum(
            1 for m in metrics if m.get("alerted_by_enabled_policy")
        ),
        "enabled_alert_policies_watching_set_iam_policy": watching("set_iam_policy"),
        "enabled_alert_policies_watching_audit_config_deltas": watching("audit_config_deltas"),
        "enabled_alert_policies_watching_binding_deltas": watching("binding_deltas"),
        "deliverable_alert_policies_watching_set_iam_policy": watching("set_iam_policy", True),
        "deliverable_alert_policies_watching_audit_config_deltas": watching(
            "audit_config_deltas", True
        ),
        "deliverable_alert_policies_watching_binding_deltas": watching("binding_deltas", True),
    }


def settings_record(settings: dict | None) -> dict:
    """Project-level log-router settings: CMEK, storage location, default sink."""
    settings = settings or {}
    return {
        "kms_key_name": dig_any(settings, "kms_key_name") or None,
        "kms_service_account": dig_any(settings, "kms_service_account_id") or None,
        "storage_location": dig_any(settings, "storage_location") or None,
        "disable_default_sink": bool(dig_any(settings, "disable_default_sink")),
    }


# --- collection ---

def _config_client(creds):
    from google.cloud import logging_v2

    return logging_v2.services.config_service_v2.ConfigServiceV2Client(credentials=creds)


def _outside_project_scope(exc: BaseException) -> bool:
    """`guard(tolerate=...)` predicate for the reads that sit above the project.

    Ancestry and ancestor-sink reads sit outside a project-scoped read-only role's
    grant, and Resource Manager may not be enabled at all. Project-level evidence is
    complete either way, so these land in metadata.skipped_calls, not a failed run.
    """
    return access_denied(exc) or service_disabled(exc)


def collect_ancestry(project, creds, collector: Collector) -> list[str]:
    """The project's ancestors, nearest first (e.g. folders/1, organizations/2)."""
    from google.cloud import resourcemanager_v3

    def _parent_of_project():
        client = resourcemanager_v3.ProjectsClient(credentials=creds)
        return client.get_project(name=f"projects/{project}").parent or ""

    parent = collector.guard(
        "cloudresourcemanager.projects.get (ancestry)",
        _parent_of_project,
        default="",
        tolerate=_outside_project_scope,
    )

    ancestors: list[str] = []
    while parent and len(ancestors) < _MAX_ANCESTRY_DEPTH:
        ancestors.append(parent)
        if parent.startswith("organizations/"):
            break

        def _parent_of_folder(folder=parent):
            client = resourcemanager_v3.FoldersClient(credentials=creds)
            return client.get_folder(name=folder).parent or ""

        parent = collector.guard(
            f"cloudresourcemanager.folders.get ({parent})",
            _parent_of_folder,
            default="",
            tolerate=_outside_project_scope,
        )
    return ancestors


def collect_sinks(project, creds, collector: Collector, ancestors: list[str]) -> list[dict]:
    """Sinks defined on the project, plus any defined on its ancestors."""
    from google.cloud import logging_v2

    def _lister(parent, scope):
        def _call():
            client = _config_client(creds)
            # The GAPIC pager iterates every page; no manual page-token loop.
            return [
                sink_record(logging_v2.types.LogSink.to_dict(s, use_integers_for_enums=False), scope)
                for s in client.list_sinks(parent=parent)
            ]

        return _call

    records = collector.guard(
        "logging.sinks.list", _lister(f"projects/{project}", "project"), default=[]
    )
    for ancestor in ancestors:
        records += collector.guard(
            f"logging.sinks.list ({ancestor})",
            _lister(ancestor, ancestor),
            default=[],
            tolerate=_outside_project_scope,
        )
    return sorted(records, key=lambda r: (r.get("scope") or "", r.get("name") or ""))


def collect_buckets(project, creds, collector: Collector) -> list[dict]:
    from google.cloud import logging_v2

    def _list():
        client = _config_client(creds)
        # locations/- covers every log bucket location (global, regional) at once.
        return [
            bucket_record(logging_v2.types.LogBucket.to_dict(b, use_integers_for_enums=False))
            for b in client.list_buckets(parent=f"projects/{project}/locations/-")
        ]

    records = collector.guard("logging.buckets.list", _list, default=[])
    return sorted(records, key=lambda r: (r.get("location") or "", r.get("name") or ""))


def collect_settings(project, creds, collector: Collector) -> dict:
    from google.cloud import logging_v2

    def _get():
        client = _config_client(creds)
        return logging_v2.types.Settings.to_dict(
            client.get_settings(name=f"projects/{project}"), use_integers_for_enums=False
        )

    return settings_record(collector.guard("logging.settings.get", _get, default={}))


def collect_alert_policies(project, creds, collector: Collector) -> list[dict]:
    from google.cloud import monitoring_v3

    def _list():
        client = monitoring_v3.AlertPolicyServiceClient(credentials=creds)
        return [
            alert_policy_record(
                monitoring_v3.AlertPolicy.to_dict(p, use_integers_for_enums=False)
            )
            for p in client.list_alert_policies(name=f"projects/{project}")
        ]

    records = collector.guard("monitoring.alertPolicies.list", _list, default=[])
    return sorted(records, key=lambda r: r.get("display_name") or r.get("name") or "")


def collect_notification_channels(project, creds, collector: Collector) -> list[dict] | None:
    """Every notification channel of the project, or None when the list could not be read."""
    from google.cloud import monitoring_v3

    def _list():
        client = monitoring_v3.NotificationChannelServiceClient(credentials=creds)
        # The pager reads every page before anything is kept, so a failure part way leaves nothing.
        return [
            channel_record(
                monitoring_v3.NotificationChannel.to_dict(c, use_integers_for_enums=False)
            )
            for c in client.list_notification_channels(name=f"projects/{project}")
        ]

    records = collector.guard("monitoring.notificationChannels.list", _list)
    if records is None:
        return None
    return sorted(records, key=lambda r: (r["type"] or "", r["display_name"] or "", r["name"] or ""))


def collect_metrics(project, creds, collector: Collector, alert_policies: list[dict]) -> list[dict]:
    from google.cloud import logging_v2

    def _list():
        client = logging_v2.services.metrics_service_v2.MetricsServiceV2Client(credentials=creds)
        return [
            metric_record(
                logging_v2.types.LogMetric.to_dict(m, use_integers_for_enums=False),
                alert_policies,
            )
            for m in client.list_log_metrics(parent=f"projects/{project}")
        ]

    records = collector.guard("logging.metrics.list", _list, default=[])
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
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    sinks: list[dict] = []
    buckets: list[dict] = []
    metrics: list[dict] = []
    alert_policies: list[dict] = []
    channels: list[dict] | None = None
    settings = settings_record({})
    ancestors: list[str] = []
    if project and creds is not None:
        ancestors = collect_ancestry(project, creds, collector)
        sinks = collect_sinks(project, creds, collector, ancestors)
        buckets = collect_buckets(project, creds, collector)
        settings = collect_settings(project, creds, collector)
        # Metrics are matched against the alert policies, so policies come first.
        alert_policies = collect_alert_policies(project, creds, collector)
        metrics = collect_metrics(project, creds, collector, alert_policies)
        channels = collect_notification_channels(project, creds, collector)
    elif not project:
        collector.record("resolve_project", RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"))

    alert_policies = [with_delivery(p, channels, metrics) for p in alert_policies]
    if channels is not None:
        channels = [with_alert_policies(c, alert_policies) for c in channels]

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={
            "ancestry": ancestors,
            "sinks": sinks,
            "log_buckets": buckets,
            "log_router_settings": settings,
            "log_metrics": metrics,
            "alert_policies": alert_policies,
            "notification_channels": channels or [],
        },
        summary=summarize(sinks, buckets, metrics, alert_policies, settings, channels),
    )

    filename = f"gcp_cloud_logging_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

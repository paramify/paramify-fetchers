#!/usr/bin/env python3
"""Sensitive Data Protection scheduled scans in one project: what they target, when they ran and what they found."""

import logging
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    access_denied,
    basename,
    build_payload,
    credentials,
    dig,
    first,
    list_all,
    not_found,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_sensitive_data_protection_configuration")

# The DLP API accepts cloud-platform only; it has no read-only scope.
SCOPES = [CLOUD_PLATFORM_SCOPE]

# The DLP API has no method that lists its locations and documents no all-locations wildcard, so this is the list on
# https://cloud.google.com/sensitive-data-protection/docs/locations (read 2026-12-28). GCP_DLP_LOCATIONS replaces it.
# One of these that the API rejects for a project is skipped and named in the evidence (see location_rejected); one
# the operator chose is not.
DLP_LOCATIONS = (
    "global", "us", "europe", "asia", "in",
    "africa-south1",
    "asia-east1", "asia-east2", "asia-northeast1", "asia-northeast2", "asia-northeast3", "asia-south1", "asia-south2",
    "asia-southeast1", "asia-southeast2", "asia-southeast3", "australia-southeast1", "australia-southeast2",
    "europe-central2", "europe-north1", "europe-north2", "europe-southwest1", "europe-west1", "europe-west2",
    "europe-west3", "europe-west4", "europe-west6", "europe-west8", "europe-west9", "europe-west10", "europe-west12",
    "me-central1", "me-central2", "me-west1",
    "northamerica-northeast1", "northamerica-northeast2", "northamerica-south1",
    "southamerica-east1", "southamerica-west1",
    "us-central1", "us-east1", "us-east4", "us-east5", "us-south1", "us-west1", "us-west2", "us-west3", "us-west4",
)
DEFAULT_JOB_LOOKBACK_DAYS = 90
# Newest first, per location. Reading stops after the page that reaches the cap, and the summary says so.
MAX_JOBS_PER_LOCATION = 200
MAX_PROFILES_PER_LOCATION = 500
PAGE_SIZE = 100
MAX_ERRORS_PER_RECORD = 5

ACTIVE_STATUSES = ("HEALTHY", "RUNNING")       # a job trigger is HEALTHY, a discovery configuration RUNNING
_LOCATION_WORD = re.compile(r"location|region", re.IGNORECASE)
_URL = re.compile(r"https?://\S+")
IN_PROGRESS_JOB_STATES = ("PENDING", "RUNNING", "ACTIVE")
_TARGET_KINDS = {
    "bigQueryTarget": "bigquery",
    "cloudSqlTarget": "cloud_sql",
    "cloudStorageTarget": "cloud_storage",
    "secretsTarget": "secrets",
    "otherCloudTarget": "other_cloud",
    "vertexDatasetTarget": "vertex_dataset",
}
_TEMPLATE_NAME = re.compile(r"^(projects|organizations)/[^/]+(/locations/[^/]+)?/inspectTemplates/[^/]+$")


# --- pure transforms ---

_TIMESTAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$")


def parse_time(value) -> datetime | None:
    """An RFC 3339 timestamp as Google writes it (up to nanoseconds), or None. Strings do not sort by time, since
    `...:00Z` and `...:00.5Z` compare the wrong way round."""
    match = _TIMESTAMP.match(str(value or ""))
    if not match:
        return None
    whole, fraction, zone = match.groups()
    parsed = datetime.fromisoformat(whole + ("+00:00" if zone == "Z" else zone))
    return parsed + timedelta(microseconds=int((fraction or "0")[:6].ljust(6, "0")))


def latest(values) -> str | None:
    """The latest of some timestamps, as it was written."""
    dated = [(parse_time(v), v) for v in values if parse_time(v) is not None]
    return max(dated)[1] if dated else None


def location_of(name) -> str:
    """Location in a DLP resource name; a name with no location part is in `global`."""
    parts = str(name or "").split("/")
    return parts[parts.index("locations") + 1] if "locations" in parts[:-1] else "global"


def _count(value) -> int | None:
    """An int64 the API writes as a string, or None when it is left out."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _one_line(text, limit: int = 300) -> str:
    collapsed = " ".join(str(text or "").split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1] + "…"


def error_fields(errors) -> dict:
    """Count, latest time and the first few messages of a resource's error list. A message is the service's own
    text about a failed run, never inspected content."""
    errors = errors or []
    return {
        "error_count": len(errors),
        "latest_error_time": latest(t for e in errors for t in e.get("timestamps") or []),
        "errors": [
            {"code": dig(e, "details", "code"), "message": _one_line(dig(e, "details", "message")),
             "extra_info": e.get("extraInfo")}
            for e in errors[:MAX_ERRORS_PER_RECORD]
        ],
    }


def _info_type_names(items, *path) -> list[str]:
    """Sorted infoType names from a list of InfoType objects, or of objects that hold one under `path`."""
    names = {dig(item, *path, "name") for item in items or []}
    return sorted(n for n in names if n)


def inspect_config_fields(config) -> dict:
    """The infoType names an InspectConfig asks for. Dictionary words, regular expressions and hotword rules of a
    custom infoType are detection content and are left out: only its name is kept."""
    config = config or {}
    return {
        "info_types": _info_type_names(config.get("infoTypes")),
        "custom_info_types": _info_type_names(config.get("customInfoTypes"), "infoType"),
        "min_likelihood": config.get("minLikelihood"),
    }


def storage_fields(storage) -> dict:
    """Which kind of data store a StorageConfig points at, and where."""
    storage = storage or {}
    kind, target = None, None
    if "cloudStorageOptions" in storage:
        file_set = storage["cloudStorageOptions"].get("fileSet") or {}
        bucket = dig(file_set, "regexFileSet", "bucketName")
        kind, target = "cloud_storage", file_set.get("url") or (f"gs://{bucket}" if bucket else None)
    elif "bigQueryOptions" in storage:
        table = storage["bigQueryOptions"].get("tableReference") or {}
        kind, target = "bigquery", _dotted(table.get("projectId"), table.get("datasetId"), table.get("tableId"))
    elif "datastoreOptions" in storage:
        options = storage["datastoreOptions"]
        parts = [dig(options, "partitionId", "projectId"), dig(options, "partitionId", "namespaceId"),
                 dig(options, "kind", "name")]
        kind, target = "datastore", "/".join(p for p in parts if p) or None
    elif "hybridOptions" in storage:
        kind = "hybrid"
    return {
        "storage_type": kind,
        "storage_target": target,
        "scans_only_new_content": bool(dig(storage, "timespanConfig", "enableAutoPopulationOfTimespanConfig")),
    }


def _dotted(*parts) -> str | None:
    """`project.dataset.table` from the parts that are set."""
    return ".".join(p for p in parts if p) or None


def _findings_output(actions) -> str | None:
    for action in actions or []:
        output = dig(action, "saveFindings", "outputConfig") or {}
        table = output.get("table") or {}
        if table:
            return f"bigquery:{_dotted(table.get('projectId'), table.get('datasetId'), table.get('tableId'))}"
        if dig(output, "storagePath", "path"):
            return output["storagePath"]["path"]
    return None


def _seconds(duration) -> int | None:
    match = re.fullmatch(r"(\d+)(?:\.\d+)?s", str(duration or ""))
    return int(match.group(1)) if match else None


def job_trigger_record(trigger: dict) -> dict:
    """One JobTrigger: a scheduled (or, for hybrid jobs, manual) inspection of one data store."""
    name = first(trigger, "name")
    job = first(trigger, "inspectJob") or {}
    schedules = [t["schedule"] for t in first(trigger, "triggers") or [] if "schedule" in t]
    period = next((s.get("recurrencePeriodDuration") for s in schedules if s.get("recurrencePeriodDuration")), None)
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "display_name": first(trigger, "displayName"),
        "status": first(trigger, "status"),
        "scheduled": bool(schedules),
        "manual": any("manual" in t for t in first(trigger, "triggers") or []),
        "recurrence_period": period,
        "recurrence_seconds": _seconds(period),
        **storage_fields(job.get("storageConfig")),
        **inspect_config_fields(job.get("inspectConfig")),
        "inspect_template_name": job.get("inspectTemplateName"),
        "actions": sorted({kind for action in job.get("actions") or [] for kind in action}),
        "findings_output": _findings_output(job.get("actions")),
        "create_time": first(trigger, "createTime"),
        "update_time": first(trigger, "updateTime"),
        "last_run_time": first(trigger, "lastRunTime"),
        **error_fields(first(trigger, "errors")),
    }


def _flatten(value, path: str = "") -> list[str]:
    """`path=value` for every leaf of a nested filter, so its patterns read on one line each."""
    if isinstance(value, dict):
        return [term for key in sorted(value) for term in _flatten(value[key], f"{path}.{key}" if path else key)]
    if isinstance(value, list):
        return [term for i, item in enumerate(value) for term in _flatten(item, f"{path}[{i}]")]
    return [f"{path}={value}"]


def discovery_target_record(target: dict) -> dict:
    """One target of a discovery configuration: a kind of data store, which of them, and how often to re-profile."""
    key = next((k for k in _TARGET_KINDS if k in (target or {})), None)
    body = (target or {}).get(key) or {}
    selector = body.get("filter") or {}
    if any(k in selector for k in ("others", "otherTables")):
        scope = "all_other"
    elif any(k in selector for k in ("collection", "tables")):
        scope = "collection"
    elif selector:
        scope = "single_resource"
    else:
        scope = None
    cadence = body.get("generationCadence") or body.get("cadence") or {}
    return {
        "data_store_type": _TARGET_KINDS.get(key, "unknown"),
        "disabled": "disabled" in body,
        "scope": scope,
        "filter_terms": _flatten(selector),
        "refresh_frequency": cadence.get("refreshFrequency"),
        "schema_change_frequency": dig(cadence, "schemaModifiedCadence", "frequency"),
        "data_change_frequency": dig(cadence, "tableModifiedCadence", "frequency"),
        "template_change_frequency": dig(cadence, "inspectTemplateModifiedCadence", "frequency"),
    }


def discovery_config_record(config: dict) -> dict:
    """One DiscoveryConfig: the standing scan that profiles data stores for sensitive data."""
    name = first(config, "name")
    targets = [discovery_target_record(t) for t in first(config, "targets") or []]
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "display_name": first(config, "displayName"),
        "status": first(config, "status"),
        "inspect_templates": sorted(first(config, "inspectTemplates") or []),
        "targets": targets,
        "data_store_types": sorted({t["data_store_type"] for t in targets if not t["disabled"]}),
        "actions": sorted({kind for action in first(config, "actions") or [] for kind in action}),
        "create_time": first(config, "createTime"),
        "update_time": first(config, "updateTime"),
        "last_run_time": first(config, "lastRunTime"),
        **error_fields(first(config, "errors")),
    }


def dlp_job_record(job: dict) -> dict:
    """One inspection job. The result holds counts by infoType name; a job never returns the matched data here."""
    name = first(job, "name")
    result = dig(job, "inspectDetails", "result") or {}
    storage = storage_fields(dig(job, "inspectDetails", "requestedOptions", "jobConfig", "storageConfig"))
    findings: dict[str, int] = {}
    for stat in result.get("infoTypeStats") or []:
        info_type = dig(stat, "infoType", "name") or "UNNAMED"
        findings[info_type] = findings.get(info_type, 0) + (_count(stat.get("count")) or 0)
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "type": first(job, "type"),
        "state": first(job, "state"),
        "job_trigger_name": first(job, "jobTriggerName"),
        "create_time": first(job, "createTime"),
        "start_time": first(job, "startTime"),
        "end_time": first(job, "endTime"),
        "storage_type": storage["storage_type"],
        "storage_target": storage["storage_target"],
        "processed_bytes": _count(result.get("processedBytes")),
        "total_estimated_bytes": _count(result.get("totalEstimatedBytes")),
        "rows_processed": _count(result.get("numRowsProcessed")),
        "findings_by_info_type": dict(sorted(findings.items())),
        "total_findings": sum(findings.values()),
        **error_fields(first(job, "errors")),
    }


def data_profile_record(profile: dict, kind: str) -> dict:
    """One table or file store data profile: which infoTypes discovery saw in a data store and where it is. The
    copy of the scan configuration and the sample findings table are left out."""
    name = first(profile, "name")
    if kind == "table":
        table = _dotted(profile.get("datasetProjectId"), profile.get("datasetId"), profile.get("tableId"))
        resource = first(profile, "fullResource") or table
        info_types = sorted(set(_info_type_names(profile.get("predictedInfoTypes"), "infoType"))
                            | set(_info_type_names(profile.get("otherInfoTypes"), "infoType")))
        owner, data_location = profile.get("datasetProjectId"), profile.get("datasetLocation")
    else:
        resource = first(profile, "fileStorePath", "fullResource")
        info_types = _info_type_names(profile.get("fileStoreInfoTypeSummaries"), "infoType")
        owner, data_location = profile.get("projectId"), profile.get("fileStoreLocation")
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "kind": kind,
        "data_source_type": dig(profile, "dataSourceType", "dataSource"),
        "resource": resource,
        "resource_project": owner,
        "data_location": data_location,
        "info_types": info_types,
        "sensitivity": dig(profile, "sensitivityScore", "score"),
        "data_risk": dig(profile, "dataRiskLevel", "score"),
        "resource_visibility": first(profile, "resourceVisibility"),
        "state": first(profile, "state"),
        "profile_last_generated": first(profile, "profileLastGenerated"),
        # The API leaves the code out when it is 0, which is OK.
        "status_code": dig(profile, "profileStatus", "status", "code") or 0,
        "status_message": _one_line(dig(profile, "profileStatus", "status", "message")) or None,
        "discovery_config_name": dig(profile, "configSnapshot", "discoveryConfig", "name"),
    }


def connection_record(connection: dict) -> dict:
    """One connection discovery uses to reach a Cloud SQL instance. The password lives in Secret Manager and only
    its reference is kept; the database username is left out."""
    name = first(connection, "name")
    sql = first(connection, "cloudSql") or {}
    secret = dig(sql, "usernamePassword", "passwordSecretVersionName")
    return {
        "name": basename(name),
        "resource_name": name,
        "location": location_of(name),
        "state": first(connection, "state"),
        "cloud_sql_instance": sql.get("connectionName"),
        "database_engine": sql.get("databaseEngine"),
        "authentication": "iam" if "cloudSqlIam" in sql else "username_password" if "usernamePassword" in sql else None,
        "password_secret_version": secret,
        **error_fields(first(connection, "errors")),
    }


def inspect_template_record(name: str, template: dict | None) -> dict:
    """One inspection template a scan names, or a record that it could not be read."""
    if template is None:
        return {"resource_name": name, "readable": False, "display_name": None, "info_types": [],
                "custom_info_types": [], "min_likelihood": None, "update_time": None}
    return {
        "resource_name": first(template, "name") or name,
        "readable": True,
        "display_name": first(template, "displayName"),
        **inspect_config_fields(first(template, "inspectConfig")),
        "update_time": first(template, "updateTime"),
    }


def template_names(triggers: list[dict], configs: list[dict]) -> list[str]:
    names = {t["inspect_template_name"] for t in triggers if t["inspect_template_name"]}
    names |= {n for c in configs for n in c["inspect_templates"]}
    return sorted(names)


def _trigger_key(name) -> tuple[str, str | None]:
    """Location and id of a job trigger name. The project part is left out: one list spells it by id, another by number."""
    return location_of(name), basename(name)


def trigger_job_fields(trigger: dict, jobs: list[dict]) -> dict:
    """The jobs read that one trigger started, and the state of the newest. A trigger can be HEALTHY while every job
    it starts fails: its own errors are about starting a job, not about what the job met."""
    key = _trigger_key(trigger["resource_name"])
    own = [j for j in jobs if j["job_trigger_name"] and _trigger_key(j["job_trigger_name"]) == key]
    dated = [j for j in own if parse_time(j["create_time"]) is not None]
    newest = max(dated, key=lambda j: (parse_time(j["create_time"]), j["resource_name"] or "")) if dated else None
    return {
        "jobs_read": len(own),
        "latest_job_state": newest["state"] if newest else None,
        "latest_job_create_time": newest["create_time"] if newest else None,
    }


def is_healthy(scan: dict) -> bool:
    """A scheduled scan that is active, has run, has no error recorded, and whose newest job read did not fail."""
    return bool(
        scan["status"] in ACTIVE_STATUSES and scan["last_run_time"] and not scan["error_count"]
        and scan.get("latest_job_state") != "FAILED"
    )


def location_rejected(exc: BaseException) -> bool:
    """True when the API answers that it does not serve a location: a 400 or 404 whose message names the location.

    The request URL always holds the word locations, so only the message is read. Never seen live: if Google words
    the refusal another way, the run fails as it would for any other error.
    """
    status = getattr(exc, "status_code", None)
    if status not in (400, 404):
        return False
    message = getattr(exc, "reason", None) or _URL.sub(" ", str(exc))
    return bool(_LOCATION_WORD.search(str(message)))


def jobs_in_window(jobs: list[dict], window_start: datetime) -> list[dict]:
    """Jobs created at or after `window_start`; one with no readable creation time is kept."""
    return [j for j in jobs if (parse_time(j["create_time"]) or window_start) >= window_start]


def summarize(triggers: list[dict], configs: list[dict], jobs: list[dict], profiles: list[dict],
              templates: list[dict], connections: list[dict], *, api_readable: bool = True, locations_read: int = 0,
              locations_not_available: list[str] | None = None,
              job_lookback_days: int = DEFAULT_JOB_LOOKBACK_DAYS, job_cap_reached: bool = False,
              profile_cap_reached: bool = False) -> dict:
    """`triggers` carry their trigger_job_fields when main() builds them; without them no job state is held against a trigger."""
    scheduled = [t for t in triggers if t["scheduled"]] + configs
    active = [s for s in scheduled if s["status"] in ACTIVE_STATUSES]
    by_template = {t["resource_name"]: t for t in templates}

    store_types = {t["storage_type"] for t in active if t.get("storage_type")}
    store_types |= {kind for c in active for kind in c.get("data_store_types") or []}
    info_types: set[str] = set()
    for scan in active:
        info_types |= set(scan.get("info_types") or []) | set(scan.get("custom_info_types") or [])
        for name in [scan.get("inspect_template_name")] + list(scan.get("inspect_templates") or []):
            template = by_template.get(name) or {}
            info_types |= set(template.get("info_types") or []) | set(template.get("custom_info_types") or [])

    findings: dict[str, int] = {}
    by_target: dict[str, int] = {}
    for job in jobs:
        for name, count in job["findings_by_info_type"].items():
            findings[name] = findings.get(name, 0) + count
        if job["total_findings"]:
            target = job["storage_target"] or "unknown"
            by_target[target] = by_target.get(target, 0) + job["total_findings"]
    profiled: dict[str, int] = {}
    by_location: dict[str, int] = {}
    types_by_location: dict[str, set[str]] = {}
    for profile in profiles:
        for name in profile["info_types"]:
            profiled[name] = profiled.get(name, 0) + 1
        where = profile["data_location"] or "unknown"
        by_location[where] = by_location.get(where, 0) + 1
        types_by_location.setdefault(where, set()).update(profile["info_types"])

    return {
        "dlp_api_readable": api_readable,
        "locations_read": locations_read,
        "locations_not_available": sorted(locations_not_available or []),
        "total_job_triggers": len(triggers),
        "scheduled_job_triggers": sum(1 for t in triggers if t["scheduled"]),
        "total_discovery_configs": len(configs),
        "scheduled_scans": len(scheduled),
        "healthy_scheduled_scans": sum(1 for s in scheduled if is_healthy(s)),
        "paused_scheduled_scans": sum(1 for s in scheduled if s["status"] == "PAUSED"),
        "cancelled_scheduled_scans": sum(1 for s in scheduled if s["status"] == "CANCELLED"),
        "scheduled_scans_with_errors": sum(1 for s in scheduled if s["error_count"]),
        "scheduled_scans_latest_job_failed": sum(1 for s in scheduled if s.get("latest_job_state") == "FAILED"),
        "scheduled_scans_never_run": sum(1 for s in scheduled if not s["last_run_time"]),
        "most_recent_scan_run_time": latest(s["last_run_time"] for s in scheduled),
        "data_store_types_covered": sorted(store_types),
        "info_types_scanned": sorted(info_types),
        "cloud_sql_connections": len(connections),
        "available_cloud_sql_connections": sum(1 for c in connections if c["state"] == "AVAILABLE"),
        "inspect_templates_read": sum(1 for t in templates if t["readable"]),
        "inspect_templates_not_readable": sum(1 for t in templates if not t["readable"]),
        "job_lookback_days": job_lookback_days,
        "jobs_read": len(jobs),
        "job_cap_reached": job_cap_reached,
        "jobs_done": sum(1 for j in jobs if j["state"] == "DONE"),
        "jobs_failed": sum(1 for j in jobs if j["state"] == "FAILED"),
        "jobs_canceled": sum(1 for j in jobs if j["state"] == "CANCELED"),
        "jobs_in_progress": sum(1 for j in jobs if j["state"] in IN_PROGRESS_JOB_STATES),
        "most_recent_job_end_time": latest(j["end_time"] for j in jobs if j["state"] == "DONE"),
        "total_findings": sum(findings.values()),
        "findings_by_info_type": dict(sorted(findings.items())),
        "findings_by_storage_target": dict(sorted(by_target.items())),
        "data_profiles_read": len(profiles),
        "profile_cap_reached": profile_cap_reached,
        "data_profiles_with_errors": sum(1 for p in profiles if p["status_code"]),
        "high_sensitivity_data_profiles": sum(1 for p in profiles if p["sensitivity"] == "SENSITIVITY_HIGH"),
        "most_recent_profile_time": latest(p["profile_last_generated"] for p in profiles),
        "data_profiles_by_info_type": dict(sorted(profiled.items())),
        "data_profiles_by_data_location": dict(sorted(by_location.items())),
        "info_types_by_data_location": {where: sorted(names) for where, names in sorted(types_by_location.items())},
    }


def configured_locations(raw) -> list[str]:
    """The locations to read: GCP_DLP_LOCATIONS when set, else every location Google documents."""
    chosen = [part.strip() for part in str(raw or "").replace(",", " ").split()]
    return list(dict.fromkeys(chosen)) or list(DLP_LOCATIONS)


def lookback_days(raw) -> int:
    try:
        days = int(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_JOB_LOOKBACK_DAYS
    return days if days > 0 else DEFAULT_JOB_LOOKBACK_DAYS


# --- collection ---

class UnexpectedOrder(RuntimeError):
    """A list that was asked newest first came back in another order."""


def _whole_second(moment: datetime | None) -> datetime | None:
    return moment.replace(microsecond=0) if moment is not None else None


def list_newest(request_for_page, items_key: str, cap: int, past_window=None, order_time=None) -> tuple[list[dict], bool]:
    """A newest-first list, read until `cap` items are in or a page ends on an item `past_window` accepts.

    Returns the items and whether the cap cut the reading short. Stopping early is only right when the newest items
    come first, so with `order_time` (the time of an item, or None) a list of more than one page that is not in
    that order raises UnexpectedOrder instead of leaving the newest items unread. Times are compared by the second.
    """
    state = {"count": 0, "capped": False, "previous": None}

    def check_order(page: list[dict], more: bool) -> None:
        if order_time is None or not (more or state["previous"] is not None):
            return
        for item in page:
            moment = _whole_second(order_time(item))
            if moment is None:
                continue
            if state["previous"] is not None and moment > state["previous"]:
                raise UnexpectedOrder(
                    f"the {items_key} list is not newest first ({moment.isoformat()} comes after "
                    f"{state['previous'].isoformat()}), so reading it stops too early")
            state["previous"] = moment

    class _Page:
        def __init__(self, request):
            self._request = request

        def execute(self, **kwargs):
            response = dict(self._request.execute(**kwargs) or {})
            page = response.get(items_key) or []
            state["count"] += len(page)
            check_order(page, bool(response.get("nextPageToken")))
            if response.get("nextPageToken"):
                if past_window is not None and page and past_window(page[-1]):
                    del response["nextPageToken"]
                elif state["count"] >= cap:
                    state["capped"] = True
                    del response["nextPageToken"]
            return response

    return list_all(lambda token: _Page(request_for_page(token)), items_key), state["capped"]


def _unique(records: list[dict]) -> list[dict]:
    """Sorted by resource name, each once, in case one location's list also returns another's resources."""
    return sorted({r["resource_name"]: r for r in records}.values(), key=lambda r: r["resource_name"] or "")


def collect_scans(project, creds, locations: list[str], window_start: datetime, collector: Collector,
                  skip_rejected_locations: bool = False) -> dict | None:
    """Job triggers, discovery configurations, connections, recent jobs and data profiles of every location, or None
    when the DLP API is not enabled or a list failed. One guard per kind of resource, so a list that fails in any
    location leaves nothing of that kind behind.

    The trigger list is read first and tells which locations the API serves. With `skip_rejected_locations` (the
    built-in list is in use) a location other than global that it rejects is recorded as skipped and left out of the
    other lists; without it, or for any other error, the list fails.
    """
    api = None
    served: list[str] = []
    rejected: list[str] = []
    prefix = "dlp.projects.locations"

    def _locations():
        nonlocal api
        api = api or rest_service("dlp", "v2", creds).projects().locations()
        return api

    def _parent(location):
        return f"projects/{project}/locations/{location}"

    def _triggers():
        records = []
        for loc in locations:
            try:
                found = list_all(
                    lambda token, loc=loc: _locations().jobTriggers().list(parent=_parent(loc), pageToken=token),
                    "jobTriggers")
            except Exception as exc:  # noqa: BLE001 — sorted below: a location the API does not serve, or a failure
                if not (skip_rejected_locations and loc != "global" and location_rejected(exc)):
                    raise
                collector.skip(f"{prefix}.jobTriggers.list ({loc})", exc)
                rejected.append(loc)
                continue
            served.append(loc)
            records += [job_trigger_record(t) for t in found]
        return records

    def _configs():
        return [discovery_config_record(c) for loc in served for c in list_all(
            lambda token, loc=loc: _locations().discoveryConfigs().list(parent=_parent(loc), pageToken=token),
            "discoveryConfigs")]

    def _connections():
        return [connection_record(c) for loc in served for c in list_all(
            lambda token, loc=loc: _locations().connections().list(parent=_parent(loc), pageToken=token), "connections")]

    def _jobs():
        records, capped = [], False
        for loc in served:
            found, cut = list_newest(
                lambda token, loc=loc: _locations().dlpJobs().list(
                    parent=_parent(loc), type="INSPECT_JOB", orderBy="create_time desc", pageSize=PAGE_SIZE,
                    pageToken=token),
                "jobs", MAX_JOBS_PER_LOCATION,
                past_window=lambda job: (parse_time(job.get("createTime")) or window_start) < window_start,
                order_time=lambda job: parse_time(job.get("createTime")),
            )
            records += [dlp_job_record(j) for j in found]
            capped = capped or cut
        return jobs_in_window(records, window_start), capped

    def _profiles(collection, kind):
        records, capped = [], False
        for loc in served:
            found, cut = list_newest(
                lambda token, loc=loc: getattr(_locations(), collection)().list(
                    parent=_parent(loc), orderBy="profile_last_generated desc", pageSize=PAGE_SIZE, pageToken=token),
                collection, MAX_PROFILES_PER_LOCATION,
            )
            records += [data_profile_record(p, kind) for p in found]
            capped = capped or cut
        return records, capped

    triggers = collector.guard(f"{prefix}.jobTriggers.list", _triggers, tolerate=service_disabled)
    if triggers is None:
        return None
    configs = collector.guard(f"{prefix}.discoveryConfigs.list", _configs)
    connections = collector.guard(f"{prefix}.connections.list", _connections)
    jobs = collector.guard(f"{prefix}.dlpJobs.list", _jobs)
    tables = collector.guard(f"{prefix}.tableDataProfiles.list", lambda: _profiles("tableDataProfiles", "table"))
    file_stores = collector.guard(f"{prefix}.fileStoreDataProfiles.list",
                                  lambda: _profiles("fileStoreDataProfiles", "file_store"))
    if configs is None or connections is None or jobs is None or tables is None or file_stores is None:
        return None
    job_records = _unique(jobs[0])
    return {
        "locations": served,
        "locations_not_available": rejected,
        "triggers": [{**t, **trigger_job_fields(t, job_records)} for t in _unique(triggers)],
        "configs": _unique(configs),
        "connections": _unique(connections),
        "jobs": job_records,
        "job_cap_reached": jobs[1],
        "profiles": _unique(tables[0] + file_stores[0]),
        "profile_cap_reached": tables[1] or file_stores[1],
    }


def collect_templates(project, creds, names: list[str], collector: Collector) -> list[dict]:
    """Each inspection template the scans name. One that was deleted, or that sits outside the project where this
    role cannot read, is recorded as not readable; a denial inside the project is a failure."""
    dlp = None
    records = []
    for name in names:
        match = _TEMPLATE_NAME.match(name)
        if not match:
            records.append(inspect_template_record(name, None))
            continue
        scope, has_location = match.group(1), bool(match.group(2))
        inside = name.startswith(f"projects/{project}/")

        def _get(name=name, scope=scope, has_location=has_location):
            nonlocal dlp
            dlp = dlp or rest_service("dlp", "v2", creds)
            parent = dlp.projects() if scope == "projects" else dlp.organizations()
            templates = parent.locations().inspectTemplates() if has_location else parent.inspectTemplates()
            return templates.get(name=name).execute(num_retries=gcp_common.API_RETRIES)

        method = f"dlp.{scope}.{'locations.' if has_location else ''}inspectTemplates.get"
        template = collector.guard(
            f"{method} ({name})", _get,
            tolerate=lambda exc, inside=inside: not_found(exc) or (not inside and access_denied(exc)),
        )
        records.append(inspect_template_record(name, template))
    return records


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)
    chosen = os.environ.get("GCP_DLP_LOCATIONS")
    locations = configured_locations(chosen)
    built_in_locations = not str(chosen or "").replace(",", " ").split()
    days = lookback_days(os.environ.get("GCP_DLP_JOB_LOOKBACK_DAYS"))
    window_start = datetime.now(timezone.utc) - timedelta(days=days)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    found: dict | None = None
    templates: list[dict] = []
    if project and creds is not None:
        found = collect_scans(project, creds, locations, window_start, collector,
                              skip_rejected_locations=built_in_locations)
        if found is not None:
            templates = collect_templates(project, creds, template_names(found["triggers"], found["configs"]), collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    read = found or {"locations": [], "locations_not_available": [], "triggers": [], "configs": [], "connections": [],
                     "jobs": [], "profiles": [], "job_cap_reached": False, "profile_cap_reached": False}
    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={
            "locations": read["locations"],
            "locations_not_available": read["locations_not_available"],
            "job_triggers": read["triggers"],
            "discovery_configs": read["configs"],
            "inspect_templates": templates,
            "cloud_sql_connections": read["connections"],
            "jobs": read["jobs"],
            "data_profiles": read["profiles"],
        },
        summary=summarize(
            read["triggers"], read["configs"], read["jobs"], read["profiles"], templates, read["connections"],
            api_readable=found is not None,
            locations_read=len(read["locations"]),
            locations_not_available=read["locations_not_available"],
            job_lookback_days=days,
            job_cap_reached=read["job_cap_reached"],
            profile_cap_reached=read["profile_cap_reached"],
        ),
    )

    filename = f"gcp_sensitive_data_protection_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

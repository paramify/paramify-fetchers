#!/usr/bin/env python3
"""
DataDog Log Archives Retrieval

Purpose: Retrieve long-term log archive configurations to prove logs are durably stored.

Inherited rules (shared code; see each module):
- datadog_paging: a failed read is a failure, coded 401 auth_failed, 403
  not_authorized, 429 rate_limited (after 3 retries), connection error or
  timeout target_unreachable, anything else no code. A 200 body with no `data`
  list is a failed read, never "no archives"; an empty list still is.
- datadog_records: one record in an unexpected shape fails the run as partial;
  the figures that need it are null, and everything else stays.
- fetcher_run / failure_rules: exit 0 only for success or partial_or_empty with
  nothing failed; otherwise exit 1, with that code (if any) in the status file.
"""

import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

# The shared run step (fetcher_run) lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
# Connection settings and request handling shared by the Datadog fetchers live in the category's _shared/.
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import (  # noqa: E402
    PagingError,
    error_result,
    failure_result,
    records_at,
    request_failure,
    request_json,
    with_paging_status,
)
from datadog_records import read_each, switch, text, texts  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402
from fetcher_status import error_text  # noqa: E402

logger = logging.getLogger("datadog_log_archives")


# The v2 archive states (GET /api/v2/logs/config/archives). WORKING and
# WORKING_AUTH_LEGACY mean Datadog is writing to the destination; FAILING and
# UNKNOWN do not.
WORKING_ARCHIVE_STATES = frozenset({"WORKING", "WORKING_AUTH_LEGACY"})


CUSTOM_DESTINATIONS_PATH = "/api/v2/logs/config/custom-destinations"

# docs.datadoghq.com/getting_started/site: where each Datadog site is
SITE_LOCATIONS = {
    "datadoghq.com": "US",
    "us3.datadoghq.com": "US",
    "us5.datadoghq.com": "US",
    "datadoghq.eu": "EU (Germany)",
    "ddog-gov.com": "US",
    "us2.ddog-gov.com": "US",
    "ap1.datadoghq.com": "Japan",
    "ap2.datadoghq.com": "Australia",
    "uk1.datadoghq.com": "UK",
}
GOVERNMENT_SITES = frozenset({"ddog-gov.com", "us2.ddog-gov.com"})
CUSTOM_DESTINATIONS_READ = "Datadog list custom log destinations"
CUSTOM_DESTINATIONS_PERMISSION = "logs_read_config or logs_read_data"
CLOUD_ENCRYPTED = ("azure", "gcs")  # Datadog has no encryption setting for these
ENCRYPTION_TYPES = ("SSE_KMS", "SSE_S3", "NO_OVERRIDE", "not_stated", "set_in_the_cloud_provider")
ACCESS_TYPES = ("aws_role", "aws_access_key", "azure_app", "gcp_service_account", "unknown")


def _first_present(mapping: Dict[str, Any], *keys: str) -> Any:
    """The value of the first key that is present, so a real False is kept."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def host_of(address: Any) -> Optional[str]:
    """The host in an address, or None when it can't be told: in a malformed one, a user name or token can sit in its place."""
    try:
        parts = urlparse(address)
        return None if "@" in parts.path + parts.query + parts.fragment else parts.hostname
    except (AttributeError, TypeError, ValueError):
        return None


def datadog_site(base_url: str) -> Dict[str, Any]:
    """The Datadog site the base URL names, and where it is. The location is None for a host Datadog doesn't list."""
    host = (host_of(base_url) or "").removeprefix("api.")
    return {
        "datadog_site": host or None,
        "datadog_site_location": SITE_LOCATIONS.get(host),
        "datadog_site_is_government": host in GOVERNMENT_SITES if host in SITE_LOCATIONS else None,
    }


def access_type(integration: Dict[str, Any]) -> str:
    """How Datadog signs in to the storage. Only the kind is kept, never the access key id."""
    if integration.get("role_name"):
        return "aws_role"
    if integration.get("access_key_id"):
        return "aws_access_key"
    if integration.get("client_id"):
        return "azure_app"
    return "gcp_service_account" if integration.get("client_email") else "unknown"


PROTECTION_FIELDS = ("encryption_type", "encryption_key", "access_type", "storage_class", "region",
                     "rehydration_max_scan_size_in_gb", "rehydration_limit_set", "rehydration_tags")


def protection_fields(archive: Dict[str, Any]) -> Dict[str, Any]:
    attrs = archive.get("attributes") or archive
    destination = attrs.get("destination") or {}
    encryption = destination.get("encryption") or {}
    limit = attrs.get("rehydration_max_scan_size_in_gb")
    return {
        "encryption_type": ("set_in_the_cloud_provider" if destination.get("type") in CLOUD_ENCRYPTED
                            else text(encryption.get("type")) or "not_stated"),
        "encryption_key": encryption.get("key"),
        "access_type": access_type(destination.get("integration") or {}),
        "storage_class": destination.get("storage_class"),
        "region": destination.get("region"),
        "rehydration_max_scan_size_in_gb": limit,
        "rehydration_limit_set": limit is not None if "rehydration_max_scan_size_in_gb" in attrs else None,
        "rehydration_tags": texts(attrs.get("rehydration_tags")),
    }


def extract_custom_destination(item: Dict[str, Any]) -> Dict[str, Any]:
    """One place logs are forwarded to. Only the host is kept: the rest of an endpoint can hold a token."""
    attrs = item.get("attributes") or {}
    target = attrs.get("forwarder_destination") or {}
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "enabled": switch(attrs.get("enabled")),
        "query": attrs.get("query"),
        "type": target.get("type"),
        "endpoint_host": host_of(target.get("endpoint") or target.get("data_collection_endpoint") or ""),
        "auth_type": (target.get("auth") or {}).get("type"),
        "forward_tags": attrs.get("forward_tags"),
    }


def summarize_destinations(destinations: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    if destinations is None:
        return dict.fromkeys(("total_custom_destinations", "enabled_custom_destinations", "enabled_custom_destination_hosts"))
    enabled = [d for d in destinations if d["enabled"]]
    known = all(d["enabled"] is not None for d in destinations)
    return {
        "total_custom_destinations": len(destinations),
        "enabled_custom_destinations": len(enabled) if known else None,
        "enabled_custom_destination_hosts": sorted({d["endpoint_host"] or "unknown" for d in enabled}) if known else None,
    }


def extract_archive_fields(archive: Dict[str, Any]) -> Dict[str, Any]:
    attrs = archive.get("attributes") or archive
    destination = attrs.get("destination") or {}
    dest_type = destination.get("type") or "unknown"

    # Extract storage location without leaking full paths. S3 and GCS archives
    # name a bucket; Azure archives name a container (required) in a storage
    # account (storage_account, also required).
    storage_account = destination.get("storage_account") or destination.get("storageAccount")
    storage_location = (
        destination.get("bucket")
        or destination.get("container")
        or storage_account
        or ""
    )

    return {
        "id": archive.get("id"),
        "name": attrs.get("name"),
        "state": attrs.get("state"),
        "destination_type": dest_type,
        "storage_location": storage_location,
        "storage_account": storage_account,
        "destination_path": destination.get("path"),
        # The API field is include_tags; the camelCase key is kept for existing
        # validators.
        "includeTags": _first_present(attrs, "include_tags", "includeTags"),
        "query": attrs.get("query"),
    }


def answer_message(archives: int, destinations: int) -> str:
    """What Datadog answered, in words: with none set up, the status alone (partial_or_empty) reads like a gap."""
    found = " and ".join(f"{count or 'no'} {name}{'' if count == 1 else 's'}" for count, name in (
        (archives, "log archive"), (destinations, "custom destination")))
    return (f"Datadog answered both reads and listed {found}. "
            "It leaves out, without a sign, an archive restricted to roles this account doesn't have.")


def is_archive_working(archive: Dict[str, Any]) -> bool:
    return str(archive.get("state") or "").upper() in WORKING_ARCHIVE_STATES


def get_log_archives() -> Dict[str, Any]:
    try:
        base_url = get_base_url()
        headers = get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}/api/v2/logs/config/archives"

    try:
        archives_raw = records_at(request_json("GET", endpoint, headers), "data")
    except (requests.exceptions.RequestException, ValueError) as e:
        error = PagingError("Datadog list log archives", "single request", 0, [], e)
        return failure_result(error, endpoint, current_timestamp())

    destinations: Optional[List[Dict[str, Any]]] = None
    destinations_whole = False
    destinations_read = "failed"
    failures: List[Dict[str, Any]] = []
    try:
        listed = records_at(request_json("GET", f"{base_url}{CUSTOM_DESTINATIONS_PATH}", headers), "data")
        records = read_each(CUSTOM_DESTINATIONS_READ, listed, extract_custom_destination, failures)
        destinations_whole = None not in records
        readable = [r for r in records if r is not None]
        destinations = readable if destinations_whole else readable or None
        destinations_read = "read" if destinations_whole else "failed"
    except (requests.exceptions.RequestException, ValueError) as e:
        failure = request_failure(CUSTOM_DESTINATIONS_READ, e)
        if failure["status_code"] == 403:
            destinations_read = "not_permitted"
            failure["permission"] = CUSTOM_DESTINATIONS_PERMISSION
        failures.append(failure)

    try:
        extracted = [extract_archive_fields(a) for a in archives_raw]
        protection = read_each("Datadog read each archive's protection", archives_raw, protection_fields, failures)
        protection_whole = None not in protection
        for record, fields in zip(extracted, protection, strict=True):
            record.update(dict.fromkeys(PROTECTION_FIELDS) if fields is None else fields)

        enabled = [a for a in extracted if is_archive_working(a)]
        dest_type_counts: Dict[str, int] = dict(Counter(
            a.get("destination_type", "unknown") for a in extracted
        ))

        archives_summary = [
            {
                "name": a["name"],
                "state": a["state"],
                "destination_type": a["destination_type"],
                "bucket": a["storage_location"],
                "destination_path": a.get("destination_path"),
            }
            for a in extracted
        ]

        summary: Dict[str, Any] = {
            "total_archives": len(extracted),
            # Archives Datadog is writing to (state WORKING or
            # WORKING_AUTH_LEGACY). The v2 API has no ENABLED state.
            "enabled_archives": len(enabled),
            "archives_by_state": dict(Counter(a.get("state") or "UNKNOWN" for a in extracted)),
            "archives_by_destination_type": dest_type_counts,
            "archives_summary": archives_summary,
            "archives_by_encryption": {
                **dict.fromkeys(ENCRYPTION_TYPES, 0), **Counter(a["encryption_type"] for a in extracted),
            } if protection_whole else None,
            "archives_by_access_type": {
                **dict.fromkeys(ACCESS_TYPES, 0), **Counter(a["access_type"] for a in extracted),
            } if protection_whole else None,
            "archives_without_rehydration_limit": (
                [a["name"] for a in extracted if not a["rehydration_limit_set"]]
                if all(a["rehydration_limit_set"] is not None for a in extracted) else None),
            "custom_destinations_read": destinations_read,
            **summarize_destinations(destinations if destinations_whole else None),
            **datadog_site(base_url),
        }
        return with_paging_status({
            "status": "success" if extracted else "partial_or_empty",
            "message": answer_message(len(extracted), len(destinations or [])),
            "api_endpoint": endpoint,
            "api_endpoints_additional": [f"{base_url}{CUSTOM_DESTINATIONS_PATH}"],
            "record_count": len(extracted),
            "data": extracted,
            "custom_destinations": destinations,
            "summary": summary,
            "retrieved_at": current_timestamp(),
        }, keep_summary=tuple(summary), other_failures=failures)  # a figure that depends on a failed read is already null

    except Exception as e:
        return error_result(error_text(e), current_timestamp())


def main() -> int:
    return run_fetcher("datadog_log_archives.json", get_log_archives, logger)


if __name__ == "__main__":
    sys.exit(main())

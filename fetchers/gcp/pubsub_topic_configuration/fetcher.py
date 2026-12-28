#!/usr/bin/env python3
"""Pub/Sub topics in one project, with the Cloud KMS key and storage regions of each."""

import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    first,
    list_all,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_pubsub_topic_configuration")

# Pub/Sub has no read-only scope: topics.list accepts cloud-platform or pubsub, and both can write.
SCOPES = [CLOUD_PLATFORM_SCOPE]


# --- pure transforms ---

def kms_key_parts(key_name) -> dict:
    """Project and location of a `projects/*/locations/*/keyRings/*/cryptoKeys/*` name, or None for each."""
    parts = str(key_name or "").split("/")
    well_formed = len(parts) == 8 and parts[0::2] == ["projects", "locations", "keyRings", "cryptoKeys"]
    return {
        "kms_key_project": parts[1] if well_formed else None,
        "kms_key_location": parts[3] if well_formed else None,
    }


def topic_record(topic: dict) -> dict:
    """Normalize one Topic resource. CMEK is a kmsKeyName that names a key; without one Google-managed encryption applies."""
    kms = first(topic, "kmsKeyName") or None
    policy = first(topic, "messageStoragePolicy") or {}
    regions = sorted(first(policy, "allowedPersistenceRegions") or [])
    return {
        "name": basename(first(topic, "name")),
        "resource_name": first(topic, "name"),
        "cmek": kms is not None,
        "kms_key_name": kms,
        **kms_key_parts(kms),
        "has_storage_policy": bool(regions),
        "allowed_persistence_regions": regions,
        "enforce_in_transit": bool(first(policy, "enforceInTransit")),
        "message_retention_duration": first(topic, "messageRetentionDuration"),
        "state": first(topic, "state"),
        "labels": first(topic, "labels") or {},
    }


def summarize(topics: list[dict], *, api_readable: bool = True) -> dict:
    cmek = sum(1 for t in topics if t["cmek"])
    return {
        "pubsub_api_readable": api_readable,
        "total_topics": len(topics),
        "cmek_topics": cmek,
        "google_managed_topics": len(topics) - cmek,
        "cmek_percentage": coverage_percentage(cmek, len(topics)),
        "kms_keys_in_use": sorted({t["kms_key_name"] for t in topics if t["kms_key_name"]}),
        "topics_with_storage_policy": sum(1 for t in topics if t["has_storage_policy"]),
        "allowed_persistence_regions": sorted({r for t in topics for r in t["allowed_persistence_regions"]}),
    }


# --- collection ---

def collect_topics(project, creds, collector: Collector) -> list[dict] | None:
    """Every topic in the project, or None when Pub/Sub could not be listed."""

    def _list():
        topics = rest_service("pubsub", "v1", creds).projects().topics()
        parent = f"projects/{project}"
        return [topic_record(t) for t in list_all(lambda token: topics.list(project=parent, pageToken=token), "topics")]

    records = collector.guard("pubsub.projects.topics.list", _list, tolerate=service_disabled)
    if records is None:
        return None
    return sorted(records, key=lambda r: r.get("resource_name") or "")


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

    topics: list[dict] | None = None
    if project and creds is not None:
        topics = collect_topics(project, creds, collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"topics": topics or []},
        summary=summarize(topics or [], api_readable=topics is not None),
    )

    filename = f"gcp_pubsub_topic_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

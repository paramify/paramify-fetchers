#!/usr/bin/env python3
"""AWS ElastiCache encryption at rest and in transit.

For each cache cluster and replication group in the account and region: the
at-rest, in-transit and auth-token flags, with a coverage percentage. A list
that could not be read is null, and so are the totals then.

Output: $EVIDENCE_DIR/aws_elasticache_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def rows(resources: List[Dict[str, Any]], id_field: str, field: str, key: str) -> List[Dict[str, Any]]:
    """One row per resource, with its own `field` recorded as `key`."""
    return [{
        "id": resource.get(id_field, "None"),
        key: resource.get(field, "None"),
        "at_rest_encryption_enabled": resource.get("AtRestEncryptionEnabled", False),
        "transit_encryption_enabled": resource.get("TransitEncryptionEnabled", False),
        "auth_token_enabled": resource.get("AuthTokenEnabled", False),
        **({"replication_group_id": resource.get("ReplicationGroupId")} if id_field == "CacheClusterId" else {}),
    } for resource in resources if resource.get(id_field) != ""]


def collect(run: aws.Run) -> None:
    # Memcached clusters and Redis nodes, then the Redis replication groups.
    clusters = run.call("elasticache", "describe_cache_clusters")
    groups = run.call("elasticache", "describe_replication_groups")
    cluster_rows = rows((clusters or {}).get("CacheClusters", []), "CacheClusterId", "Engine", "engine")
    group_rows = rows((groups or {}).get("ReplicationGroups", []), "ReplicationGroupId", "Status", "status")
    # The nodes of a replication group have its settings, so only the group counts.
    listed = {row["id"] for row in group_rows}
    counted = group_rows + [row for row in cluster_rows if row["replication_group_id"] not in listed]
    # A resource counts as encrypted only when both at-rest and in-transit are enabled.
    encrypted = sum(row["at_rest_encryption_enabled"] and row["transit_encryption_enabled"] for row in counted)
    summary = {
        "total_resources": len(counted),
        "encrypted_resources": encrypted,
        "encryption_percentage": encrypted * 100 // len(counted) if counted else 0,
    }
    run.results["cache_clusters"] = None if clusters is None else cluster_rows
    run.results["replication_groups"] = None if groups is None else group_rows
    run.results["summary"] = dict.fromkeys(summary) if clusters is None or groups is None else summary


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_elasticache_encryption_status", collect, results={"cache_clusters": [], "replication_groups": []}))

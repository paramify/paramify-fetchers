#!/usr/bin/env python3
"""AWS ElastiCache encryption at rest and in transit.

For each cache cluster and replication group in the account and region: the
at-rest, in-transit and auth-token flags, with a coverage percentage.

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
    } for resource in resources if resource.get(id_field) != ""]


def collect(run: aws.Run) -> None:
    # Memcached clusters and Redis nodes, then the Redis replication groups.
    clusters = run.call("elasticache", "describe_cache_clusters") or {}
    groups = run.call("elasticache", "describe_replication_groups") or {}
    cluster_rows = rows(clusters.get("CacheClusters", []), "CacheClusterId", "Engine", "engine")
    group_rows = rows(groups.get("ReplicationGroups", []), "ReplicationGroupId", "Status", "status")
    total = len(cluster_rows) + len(group_rows)
    # A resource counts as encrypted only when both at-rest and in-transit are enabled.
    encrypted = sum(row["at_rest_encryption_enabled"] and row["transit_encryption_enabled"]
                    for row in cluster_rows + group_rows)
    run.results["cache_clusters"] = cluster_rows
    run.results["replication_groups"] = group_rows
    run.results["summary"] = {
        "total_resources": total,
        "encrypted_resources": encrypted,
        "encryption_percentage": encrypted * 100 // total if total else 0,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_elasticache_encryption_status", collect, results={"cache_clusters": [], "replication_groups": []}))

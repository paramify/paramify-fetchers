#!/usr/bin/env python3
"""AWS RDS connection security.

How connections to RDS databases are secured and authenticated: the TLS settings
of each parameter group in use, IAM database authentication on each instance and
cluster, and the available CA certificates.

Output: $EVIDENCE_DIR/aws_rds_tls_configuration_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# MySQL enforces TLS with require_secure_transport, PostgreSQL and SQL Server with rds.force_ssl.
TLS_PARAMETERS = ("ssl_min_protocol_version", "ssl_max_protocol_version", "rds.force_ssl", "require_secure_transport")


def group_name(instance: Dict[str, Any]) -> str:
    """The instance's first parameter group; "null" when it has none, as this evidence always has."""
    groups = instance.get("DBParameterGroups") or [{}]
    return groups[0].get("DBParameterGroupName") or "null"


UNREAD = ("force_ssl", "force_ssl_source", "require_secure_transport", "require_secure_transport_source", "ssl_enforced",
          "ssl_min_protocol_version", "ssl_min_source", "ssl_max_protocol_version", "raw_parameters")


def parameter_group(name: str, answer: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """`answer` is None when the parameters were not read: every value is then null."""
    if answer is None:
        return {"parameter_group_name": name, **dict.fromkeys(UNREAD)}
    raw = [{"name": p["ParameterName"], "value": p.get("ParameterValue"), "source": p.get("Source"),
            "apply_method": p.get("ApplyMethod"), "allowed_values": p.get("AllowedValues")}
           for p in answer.get("Parameters") or [] if p.get("ParameterName") in TLS_PARAMETERS]

    def read(parameter: str, field: str, unset: str = "unknown") -> str:
        """Empty when the group has no such parameter, `unset` when it has one with no value."""
        found = next((p for p in raw if p["name"] == parameter), None)
        if found is None:
            return ""
        return unset if found[field] is None else found[field]

    force_ssl = read("rds.force_ssl", "value") == "1"
    secure_transport = read("require_secure_transport", "value").lower() in ("on", "1", "true")
    return {
        "parameter_group_name": name,
        "force_ssl": force_ssl,
        "force_ssl_source": read("rds.force_ssl", "source"),
        "require_secure_transport": secure_transport,
        "require_secure_transport_source": read("require_secure_transport", "source"),
        "ssl_enforced": force_ssl or secure_transport,
        "ssl_min_protocol_version": read("ssl_min_protocol_version", "value"),
        "ssl_min_source": read("ssl_min_protocol_version", "source"),
        "ssl_max_protocol_version": read("ssl_max_protocol_version", "value", unset="") or "unrestricted",
        "raw_parameters": raw,
    }


def instance_record(instance: Dict[str, Any], groups: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    def text(source: Dict[str, Any], key: str) -> str:
        """A field that AWS did not send reads as the text "null" in these fields."""
        return "null" if source.get(key) is None else source[key]

    name = group_name(instance)
    return {
        "instance_id": text(instance, "DBInstanceIdentifier"),
        "engine": text(instance, "Engine"),
        "engine_version": text(instance, "EngineVersion"),
        "ca_certificate": text(instance, "CACertificateIdentifier"),
        "parameter_group": name,
        "parameter_group_sync_status": text((instance.get("DBParameterGroups") or [{}])[0], "ParameterApplyStatus"),
        "instance_status": text(instance, "DBInstanceStatus"),
        "tls_configuration": groups[name],
        # In these two, null means that AWS returned no value.
        "db_cluster_identifier": instance.get("DBClusterIdentifier"),
        "iam_database_authentication_enabled": instance.get("IAMDatabaseAuthenticationEnabled"),
    }


def collect(run: aws.Run) -> None:
    listed = run.call("rds", "describe_db_instances")
    raw_instances = (listed or {}).get("DBInstances") or []
    # An Aurora or Multi-AZ DB cluster has its own IAM database authentication
    # setting. null, not [], when the clusters could not be read.
    answer = run.call("rds", "describe_db_clusters")
    clusters = None if answer is None else [{
        "cluster_id": c.get("DBClusterIdentifier"),
        "engine": c.get("Engine"),
        "engine_version": c.get("EngineVersion"),
        "cluster_status": c.get("Status"),
        "iam_database_authentication_enabled": c.get("IAMDatabaseAuthenticationEnabled"),
    } for c in answer.get("DBClusters") or []]
    # An instance with no parameter group enforces nothing: there is none to ask for.
    groups = {name: parameter_group(name, {} if name == "null" else run.call(
                  "rds", "describe_db_parameters", DBParameterGroupName=name,
                  label=f"aws rds describe-db-parameters failed for {name}"))
              for name in sorted({group_name(i) for i in raw_instances})}
    certificates = run.call("rds", "describe_certificates") or {}
    instances = [instance_record(i, groups) for i in raw_instances]

    def with_tls(key: str, value: Any) -> Optional[int]:
        """null when a parameter group was not read."""
        if any(i["tls_configuration"]["raw_parameters"] is None for i in instances):
            return None
        return sum(i["tls_configuration"][key] == value for i in instances)

    def with_iam(rows: List[Dict[str, Any]]) -> int:
        return sum(r["iam_database_authentication_enabled"] is True for r in rows)

    run.results = {
        "instances": instances,
        "parameter_groups": list(groups.values()),
        "ca_certificates": [{"id": c.get("CertificateIdentifier"), "type": c.get("CertificateType"),
                             "valid_from": c.get("ValidFrom"), "valid_till": c.get("ValidTill")}
                            for c in certificates.get("Certificates") or []],
        "clusters": clusters,
        "summary": {
            "total_instances": len(instances),
            "force_ssl_enabled": with_tls("force_ssl", True),
            "require_secure_transport_enabled": with_tls("require_secure_transport", True),
            "ssl_enforced": with_tls("ssl_enforced", True),
            "tls_1_2_minimum_enforced": with_tls("ssl_min_protocol_version", "TLSv1.2"),
            "parameter_groups_in_sync": sum(i["parameter_group_sync_status"] == "in-sync" for i in instances),
            "iam_database_authentication_enabled_instances": None if listed is None else with_iam(instances),
            "total_clusters": None if clusters is None else len(clusters),
            "iam_database_authentication_enabled_clusters": None if clusters is None else with_iam(clusters),
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_rds_tls_configuration", collect, results={}))

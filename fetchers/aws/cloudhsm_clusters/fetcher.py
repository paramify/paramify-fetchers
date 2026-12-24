#!/usr/bin/env python3
"""AWS CloudHSM clusters.

Each CloudHSM cluster in the region with its state, mode, network and backup
settings, its HSMs and its newest backups. The certificates and the PRECO
password are never kept.

service_status is "available" (the clusters were read), "unsupported" (AWS does
not offer CloudHSM in the region, which is not a failure) or "read_failed".

Output: $EVIDENCE_DIR/aws_cloudhsm_clusters_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Record = Dict[str, Any]
# Most backups kept for each cluster, newest first. Every backup is still counted.
BACKUPS_PER_CLUSTER = 10
CERTIFICATES = {
    "cluster_csr": "ClusterCsr",
    "hsm_certificate": "HsmCertificate",
    "aws_hardware_certificate": "AwsHardwareCertificate",
    "manufacturer_hardware_certificate": "ManufacturerHardwareCertificate",
    "cluster_certificate": "ClusterCertificate",
}
# The standard, FIPS (cloudhsmv2-fips) and dual-stack (api.aws) endpoints.
NO_ENDPOINT = re.compile(r"Could not connect to the endpoint URL.*"
                         r"https://cloudhsmv2(?:-fips)?\.([a-z0-9-]+)\.(?:amazonaws\.com|api\.aws)")


def cluster_record(cluster: Record) -> Record:
    retention = cluster.get("BackupRetentionPolicy")
    certificates = cluster.get("Certificates") or {}
    hsms = cluster.get("Hsms") or []
    return {
        "cluster_id": cluster.get("ClusterId"),
        "state": cluster.get("State"),
        "state_message": cluster.get("StateMessage"),
        "hsm_type": cluster.get("HsmType"),
        "mode": cluster.get("Mode"),
        "vpc_id": cluster.get("VpcId"),
        "subnet_mapping": cluster.get("SubnetMapping"),
        "security_group": cluster.get("SecurityGroup"),
        "network_type": cluster.get("NetworkType"),
        "create_timestamp": cluster.get("CreateTimestamp"),
        "backup_policy": cluster.get("BackupPolicy"),
        "backup_retention_policy": None if retention is None else {
            "type": retention.get("Type"), "value": retention.get("Value")},
        "source_backup_id": cluster.get("SourceBackupId"),
        "certificates_present": {name: bool(certificates.get(key)) for name, key in CERTIFICATES.items()},
        "hsms": [{
            "hsm_id": hsm.get("HsmId"),
            "availability_zone": hsm.get("AvailabilityZone"),
            "subnet_id": hsm.get("SubnetId"),
            "eni_id": hsm.get("EniId"),
            "eni_ip": hsm.get("EniIp"),
            "eni_ipv6": hsm.get("EniIpV6"),
            "state": hsm.get("State"),
            "state_message": hsm.get("StateMessage"),
        } for hsm in hsms],
        # Only a working HSM counts for the zones, so a cluster with one working HSM
        # never reads as spread across zones.
        "hsm_availability_zones": sorted({hsm["AvailabilityZone"] for hsm in hsms
                                          if hsm.get("State") == "ACTIVE" and hsm.get("AvailabilityZone") is not None}),
    }


def newest_last(backup: Record) -> Tuple[int, str]:
    """By instant, not by text: the times can have different offsets."""
    created = aws.epoch(backup["create_timestamp"])
    return -1 if created is None else created, backup["backup_id"]


def backups_record(backups: List[Record]) -> Record:
    rows = [{
        "backup_id": backup.get("BackupId"),
        "backup_state": backup.get("BackupState"),
        "create_timestamp": backup.get("CreateTimestamp"),
        "never_expires": backup.get("NeverExpires"),
        "delete_timestamp": backup.get("DeleteTimestamp"),
    } for backup in backups]
    return {
        "total": len(rows),
        "ready": sum(row["backup_state"] == "READY" for row in rows),
        "latest": sorted(rows, key=newest_last)[::-1][:BACKUPS_PER_CLUSTER],
    }


def not_offered_in(run: aws.Run, region: str) -> bool:
    """True when AWS's published availability (a public SSM parameter, as
    aws_discovery_beta reads it) does not list `region` for CloudHSM. False when it
    does, or could not be read. AWS does not document whether the service is listed as
    cloudhsmv2 or cloudhsm, so both lists are read, and a region in either is offered."""
    read_any = False
    for name in ("cloudhsmv2", "cloudhsm"):
        answer = run.call("ssm", "get_parameters_by_path", label=False,
                          Path=f"/aws/service/global-infrastructure/services/{name}/regions") or {}
        regions = [parameter.get("Value") for parameter in answer.get("Parameters") or []]
        if region in regions:
            return False
        read_any = read_any or bool(regions)
    return read_any


def read_list(run: aws.Run, operation: str, key: str, named: str, **params: Any) -> Optional[List[Record]]:
    """Every item, or None when they could not be read. An answer without the list is not an empty list."""
    command = f"aws cloudhsmv2 {operation.replace('_', '-')}"
    answer = run.call("cloudhsmv2", operation, label=f"{command} failed", named=named, **params)
    if answer is not None and key not in answer:
        run.fail(f"{command} returned a page that is not a JSON object")
        return None
    return None if answer is None else answer[key]


def collect(run: aws.Run) -> None:
    status, detail = "available", None
    failures, errors = len(run.failures), list(run.errors)
    clusters = read_list(run, "describe_clusters", "Clusters", "cloudhsm:DescribeClusters")
    if clusters is None:
        status = "read_failed"
        # Where AWS does not offer CloudHSM, nothing answers at the endpoint. A network
        # failure gives the same text, so the published availability decides. A connect
        # timeout does not match: it stays a failure.
        error, with_error = run.error, list(run.errors)
        endpoint = NO_ENDPOINT.search(error)
        if endpoint and not_offered_in(run, endpoint[1]):
            run.logger.info("AWS does not offer CloudHSM in %s; recording it as unsupported", endpoint[1])
            status, detail, clusters = "unsupported", error, []
            del run.failures[failures:], run.api_failures[failures:]
            run.errors[:] = errors
        else:
            # The lookup is not the cause, so its errors do not take part in the failure code.
            run.errors[:] = with_error

    results: Optional[List[Record]] = None
    if clusters is not None:
        results = sorted((cluster_record(cluster) for cluster in clusters), key=lambda c: c["cluster_id"])
    if results:
        # One call for the backups of every cluster, not one for each cluster.
        backups = read_list(run, "describe_backups", "Backups", "cloudhsm:DescribeBackups",
                            Filters={"clusterIds": [c["cluster_id"] for c in results]})
        for cluster in results:
            cluster["backups"] = None if backups is None else backups_record(
                [backup for backup in backups if backup.get("ClusterId") == cluster["cluster_id"]])

    run.evidence = {
        "metadata": {**run.metadata, **run.failed_calls()},
        "service_status": status,
        "service_status_detail": detail,
        "backups_per_cluster_limit": BACKUPS_PER_CLUSTER,
        "summary": {
            "clusters": None if results is None else len(results),
            "hsms": None if results is None else sum(len(c["hsms"]) for c in results),
            "clusters_with_hsms_in_multiple_azs":
                None if results is None else sum(len(c["hsm_availability_zones"]) >= 2 for c in results),
        },
        "results": results,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_cloudhsm_clusters", collect, results=None))

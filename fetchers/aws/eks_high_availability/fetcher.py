#!/usr/bin/env python3
"""AWS EKS high availability.

For each EKS cluster in the account and region: one record per node group, with
the cluster, the availability zones of its subnets and the node group. A cluster
without subnets has one record of the cluster alone.

Kept as this evidence has always been: ClusterName holds the name of
the node group in a node group's record, and a cluster that has subnets but no
managed node group (Fargate only, for example) has no record.

Output: $EVIDENCE_DIR/aws_eks_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def subnet_zones(run: aws.Run, cluster: str, subnet_ids: List[str]) -> Optional[List[List[Any]]]:
    answer = run.call("ec2", "describe_subnets", SubnetIds=subnet_ids,
                      label=f"aws ec2 describe-subnets ({cluster}) failed")
    subnets = [] if answer is None else answer.get("Subnets")
    return None if subnets is None else [
        [subnet.get(key) for key in ("SubnetId", "AvailabilityZone", "SubnetArn")] for subnet in subnets]


def collect(run: aws.Run) -> None:
    listed = run.call("eks", "list_clusters") or {}
    for name in listed.get("clusters") or []:
        described = run.call("eks", "describe_cluster", name=name, label=f"aws eks describe-cluster ({name}) failed")
        if described is None:
            continue
        cluster = described.get("cluster")
        subnet_ids = ((cluster or {}).get("resourcesVpcConfig") or {}).get("subnetIds") or []
        if not subnet_ids:
            run.results.append({"Type": "EKS_Cluster", "ClusterName": name, "ClusterInfo": cluster})
            continue
        subnets = subnet_zones(run, name, subnet_ids)
        groups = run.call("eks", "list_nodegroups", clusterName=name,
                          label=f"aws eks list-nodegroups ({name}) failed") or {}
        for group in groups.get("nodegroups") or []:
            answer = run.call("eks", "describe_nodegroup", clusterName=name, nodegroupName=group,
                              label=f"aws eks describe-nodegroup ({name}/{group}) failed")
            run.results.append({"Type": "EKS_Cluster", "ClusterName": group, "ClusterInfo": cluster,
                                "SubnetDetails": subnets,
                                "NodeGroupInfo": {} if answer is None else answer.get("nodegroup")})


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_eks_high_availability", collect, results=[]))

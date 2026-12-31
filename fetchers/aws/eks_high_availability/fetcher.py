#!/usr/bin/env python3
"""AWS EKS high availability.

For each EKS cluster in the account and region: one record per node group, with
the cluster, the availability zones of its subnets and the node group. A cluster
without a managed node group (Fargate, Auto Mode or self-managed nodes) has one
record, with an empty NodeGroupInfo. A null SubnetDetails or NodeGroupInfo was not read.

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
    return None if answer is None else [
        [subnet.get(key) for key in ("SubnetId", "AvailabilityZone", "SubnetArn")] for subnet in answer.get("Subnets") or []]


def collect(run: aws.Run) -> None:
    names = aws.listed(run.call("eks", "list_clusters"), "clusters")
    if names is None:
        run.results = None
    for name in names or []:
        described = run.call("eks", "describe_cluster", name=name, label=f"aws eks describe-cluster ({name}) failed")
        cluster = (described or {}).get("cluster")
        subnet_ids = ((cluster or {}).get("resourcesVpcConfig") or {}).get("subnetIds") or []
        if not subnet_ids:
            run.results.append({"Type": "EKS_Cluster", "ClusterName": name, "ClusterInfo": cluster})
            continue
        subnets = subnet_zones(run, name, subnet_ids)
        groups = run.call("eks", "list_nodegroups", clusterName=name,
                          label=f"aws eks list-nodegroups ({name}) failed")
        record = {"Type": "EKS_Cluster", "ClusterName": name, "ClusterInfo": cluster, "SubnetDetails": subnets}
        group_names = aws.listed(groups, "nodegroups") or []
        if not group_names:
            run.results.append({**record, "NodeGroupName": None, "NodeGroupInfo": None if groups is None else {}})
        for group in group_names:
            answer = run.call("eks", "describe_nodegroup", clusterName=name, nodegroupName=group,
                              label=f"aws eks describe-nodegroup ({name}/{group}) failed")
            run.results.append({**record, "NodeGroupName": group,
                                "NodeGroupInfo": None if answer is None else answer.get("nodegroup")})


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_eks_high_availability", collect, results=[]))

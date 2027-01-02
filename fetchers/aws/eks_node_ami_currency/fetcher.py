#!/usr/bin/env python3
"""AWS EKS node AMI currency.

Each EKS managed node group's AMI release against the latest release that AWS
publishes for its AMI type and Kubernetes version, and the days since that
release was published.

Output: $EVIDENCE_DIR/aws_eks_node_ami_currency_<target>.json
Optional env: EKS_AMI_MAX_DAYS_BEHIND (default 30), the days allowed before past_threshold;
EKS_AMI_PARAMETER_PATHS, a JSON object of amiType to SSM parameter path, laid over the built-in paths.
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# Public SSM parameters, by amiType. Configurable, because these paths are not
# guaranteed to exist in every partition.
_BOTTLEROCKET = "/aws/service/bottlerocket/aws-k8s-{kubernetes_version}"
_EKS_AMI = "/aws/service/eks/optimized-ami/{kubernetes_version}"
PARAMETER_PATHS = {
    "BOTTLEROCKET_x86_64": f"{_BOTTLEROCKET}/x86_64/latest/image_version",
    "BOTTLEROCKET_ARM_64": f"{_BOTTLEROCKET}/arm64/latest/image_version",
    "BOTTLEROCKET_x86_64_FIPS": f"{_BOTTLEROCKET}-fips/x86_64/latest/image_version",
    "BOTTLEROCKET_ARM_64_FIPS": f"{_BOTTLEROCKET}-fips/arm64/latest/image_version",
    "BOTTLEROCKET_x86_64_NVIDIA": f"{_BOTTLEROCKET}-nvidia/x86_64/latest/image_version",
    "BOTTLEROCKET_ARM_64_NVIDIA": f"{_BOTTLEROCKET}-nvidia/arm64/latest/image_version",
    "AL2023_x86_64_STANDARD": f"{_EKS_AMI}/amazon-linux-2023/x86_64/standard/recommended/release_version",
    "AL2023_ARM_64_STANDARD": f"{_EKS_AMI}/amazon-linux-2023/arm64/standard/recommended/release_version",
    "AL2023_x86_64_NVIDIA": f"{_EKS_AMI}/amazon-linux-2023/x86_64/nvidia/recommended/release_version",
    "AL2023_x86_64_NEURON": f"{_EKS_AMI}/amazon-linux-2023/x86_64/neuron/recommended/release_version",
    "AL2_x86_64": f"{_EKS_AMI}/amazon-linux-2/recommended/release_version",
    "AL2_ARM_64": f"{_EKS_AMI}/amazon-linux-2-arm64/recommended/release_version",
    "AL2_x86_64_GPU": f"{_EKS_AMI}/amazon-linux-2-gpu/recommended/release_version",
}


def configured_paths() -> Dict[str, Any]:
    try:
        paths = json.loads(os.environ.get("EKS_AMI_PARAMETER_PATHS") or "{}")
    except ValueError:
        paths = None
    if not isinstance(paths, dict):
        raise aws.Stop("EKS_AMI_PARAMETER_PATHS must be a JSON object mapping an amiType to an SSM parameter path")
    return paths


def parameter_name(paths: Dict[str, Any], ami_type: Optional[str], kubernetes: Optional[str]) -> Optional[str]:
    path = paths.get(ami_type or "")
    if ami_type is None or kubernetes is None or path is None or path is False:
        return None
    if not isinstance(path, str):
        raise aws.Stop(f"EKS_AMI_PARAMETER_PATHS must map {ami_type} to an SSM parameter path, got {path!r}")
    return path.replace("{kubernetes_version}", kubernetes, 1)


def is_at_least(release: str, other: str) -> bool:
    """Releases carry two shapes. Bottlerocket's 1.37.0-6a2d0e4e ends in a build hash,
    so two builds of one release are equal; AL2023's 1.32.0-20250301 ends in a date
    stamp, which is the whole point. So the dotted part always counts, and the
    suffix only when both are dates: a build hash can be all digits too."""
    def split(text: str) -> Tuple[List[Tuple[int, int, str]], Optional[int]]:
        dotted, *suffix = text.split("-")
        # A part that is not a number sorts after every number.
        key = [(0, int(p), "") if re.fullmatch("[0-9]+", p) else (1, 0, p) for p in dotted.split(".")]
        return key, int(suffix[0]) if suffix and re.fullmatch("20[0-9]{6}", suffix[0]) else None

    (ours, our_suffix), (theirs, their_suffix) = split(release), split(other)
    if ours != theirs:
        return ours > theirs
    return our_suffix is None or their_suffix is None or our_suffix >= their_suffix


def node_groups(run: aws.Run, paths: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], bool]:
    """The node groups, and whether the list has those of every cluster."""
    groups = []
    clusters = aws.listed(run.call("eks", "list_clusters"), "clusters")
    complete = clusters is not None
    for cluster in clusters or []:
        listed = run.call("eks", "list_nodegroups", clusterName=cluster,
                          label=f"aws eks list-nodegroups ({cluster}) failed")
        complete = complete and listed is not None
        for name in aws.listed(listed, "nodegroups") or []:
            answer = run.call("eks", "describe_nodegroup", clusterName=cluster, nodegroupName=name,
                              label=f"aws eks describe-nodegroup ({cluster}/{name}) failed") or {}
            group = answer.get("nodegroup") or {}
            groups.append({"cluster": cluster, "nodegroup": name, "detail": group,
                           "parameter": parameter_name(paths, group.get("amiType"), group.get("version"))})
    return groups, complete


def currency(observed: Optional[str], published: Dict[str, Any], now: int, max_days: int) -> Tuple[Optional[int], str]:
    """The days behind the published release, and the status."""
    latest = published.get("Value")
    if latest is None or observed is None:
        return None, "unavailable"
    if is_at_least(observed, latest):
        return 0, "current"
    since = aws.epoch(published.get("LastModifiedDate"))
    if since is None:
        return None, "unavailable"
    days = (now - since) // 86400
    return days, "behind" if days <= max_days else "past_threshold"


def collect(run: aws.Run) -> None:
    setting = os.environ.get("EKS_AMI_MAX_DAYS_BEHIND") or "30"
    if not re.fullmatch("[0-9]+", setting):
        raise aws.Stop(f"EKS_AMI_MAX_DAYS_BEHIND must be a whole number, got '{setting}'")
    max_days = int(setting)
    groups, complete = node_groups(run, {**PARAMETER_PATHS, **configured_paths()})

    # One read per parameter: node groups often share an AMI type and Kubernetes version.
    published: Dict[str, Dict[str, Any]] = {}
    not_found = []
    for name in sorted({g["parameter"] for g in groups if g["parameter"]}):
        answer = run.call("ssm", "get_parameter", Name=name, label=f"aws ssm get-parameter ({name}) failed")
        published[name] = (answer or {}).get("Parameter") or {}
        if "ParameterNotFound" in run.error:
            not_found.append(name)

    results = []
    for group in groups:
        detail, name = group["detail"], group["parameter"]
        reference = published.get(name or "", {})
        days_behind, status = currency(detail.get("releaseVersion"), reference, int(run.now.timestamp()), max_days)
        results.append({
            "resource": f"{group['cluster']}/{group['nodegroup']}",
            "cluster": group["cluster"],
            "nodegroup": group["nodegroup"],
            "ami_type": detail.get("amiType"),
            "kubernetes_version": detail.get("version"),
            "observed": detail.get("releaseVersion"),
            "latest_available": reference.get("Value"),
            "available_since": reference.get("LastModifiedDate"),
            "days_behind": days_behind,
            "reference_source": "ssm:GetParameter" if name is None else name,
            "reference_retrieved_at": run.datetime,
            "nodegroup_status": detail.get("status"),
            "last_modified_at": detail.get("modifiedAt"),
            "status": status,
        })

    def count(status: str) -> int:
        return sum(r["status"] == status for r in results)

    counts = {
        "node_groups": len(results),
        "current": count("current"),
        "behind": count("behind"),
        "past_threshold": count("past_threshold"),
        "unavailable": count("unavailable"),
        "node_groups_past_threshold": [r["resource"] for r in results if r["status"] == "past_threshold"],
        "ami_types_without_a_parameter_path": sorted({
            g["detail"]["amiType"] for g in groups if g["parameter"] is None and g["detail"].get("amiType")}),
        "parameters_not_found": not_found,
    }
    run.evidence = {
        "metadata": {**run.metadata, **run.failed_calls()},
        "summary": {"max_days_behind": max_days, **(counts if complete else dict.fromkeys(counts))},
        "results": sorted(results, key=lambda r: r["resource"]) if complete or results else None,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_eks_node_ami_currency", collect, results=[]))

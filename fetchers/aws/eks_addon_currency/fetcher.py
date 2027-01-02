#!/usr/bin/env python3
"""AWS EKS add-on currency.

Each EKS managed add-on's version against the versions AWS offers for its
cluster's Kubernetes version: the default one and the newest one.

Output: $EVIDENCE_DIR/aws_eks_addon_currency_<target>.json
Optional env: EKS_ADDON_POLICY, the version to hold add-ons to: default (AWS's default version) or latest;
EKS_EXCLUDE_ADDONS, comma-separated, keeps those rows out of the summary counts.
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Part = Tuple[int, int, str]


def version_key(version: str) -> Tuple[List[Part], Part]:
    """Orders versions by the numbers of the semantic version, then the eksbuild
    number: as text, v1.14.7-eksbuild.4 sorts after v1.14.7-eksbuild.35."""
    def part(text: str) -> Part:
        """A part that is not a number sorts after every number."""
        return (0, int(text), "") if re.fullmatch("[0-9]+", text) else (1, 0, text)

    semantic, *build = version.removeprefix("v").split("-eksbuild.")
    return [part(p) for p in semantic.split(".")], part(build[0] if build else "0")


def newest(versions: List[str]) -> Optional[str]:
    return max(versions, key=version_key, default=None)


def installed_addons(run: aws.Run) -> Tuple[List[Dict[str, Any]], bool]:
    """The add-ons, and whether the list has those of every cluster."""
    installed = []
    clusters = aws.listed(run.call("eks", "list_clusters"), "clusters")
    complete = clusters is not None
    for cluster in clusters or []:
        described = run.call("eks", "describe_cluster", name=cluster,
                             label=f"aws eks describe-cluster ({cluster}) failed") or {}
        listed = run.call("eks", "list_addons", clusterName=cluster, label=f"aws eks list-addons ({cluster}) failed")
        complete = complete and listed is not None
        for name in aws.listed(listed, "addons") or []:
            answer = run.call("eks", "describe_addon", clusterName=cluster, addonName=name,
                              label=f"aws eks describe-addon ({cluster}/{name}) failed") or {}
            addon = answer.get("addon") or {}
            installed.append({
                "cluster": cluster,
                "addon": name,
                "kubernetes_version": (described.get("cluster") or {}).get("version") or None,
                "observed": addon.get("addonVersion"),
                "addon_status": addon.get("status"),
                "last_modified_at": addon.get("modifiedAt"),
            })
    return installed, complete


def offered_versions(run: aws.Run, kubernetes: str, addon: str) -> Tuple[Optional[str], Optional[str]]:
    """The newest version and the default one that AWS offers; None for each that is not known."""
    answer = run.call("eks", "describe_addon_versions", kubernetesVersion=kubernetes, addonName=addon,
                      label=f"aws eks describe-addon-versions ({kubernetes}/{addon}) failed") or {}
    versions = [v for a in answer.get("addons") or [] for v in a.get("addonVersions") or []]
    default = [v["addonVersion"] for v in versions
               if any(c.get("defaultVersion") is True for c in v.get("compatibilities") or [])]
    return newest([v["addonVersion"] for v in versions]), newest(default)


def status_of(observed: Optional[str], latest: Optional[str], meets: Optional[bool]) -> str:
    if observed is None or meets is None:
        return "unavailable"
    if not meets:
        return "past_threshold"
    return "behind" if latest is not None and version_key(observed) < version_key(latest) else "current"


def summarize(results: List[Dict[str, Any]], policy: str) -> Dict[str, Any]:
    scope = [r for r in results if not r["excluded"]]

    def count(status: str) -> int:
        return sum(r["status"] == status for r in scope)

    return {
        "policy": policy,
        "addons": len(scope),
        "meets_policy": sum(r["meets_policy"] is True for r in scope),
        "current": count("current"),
        "behind": count("behind"),
        "past_threshold": count("past_threshold"),
        "unavailable": count("unavailable"),
        "addons_past_threshold": [r["resource"] for r in scope if r["status"] == "past_threshold"],
        "excluded_addons": [r["resource"] for r in results if r["excluded"]],
    }


def collect(run: aws.Run) -> None:
    policy = os.environ.get("EKS_ADDON_POLICY") or "default"
    if policy not in ("default", "latest"):
        raise aws.Stop(f"EKS_ADDON_POLICY must be 'default' or 'latest', got '{policy}'")
    excluded = [name.strip(" ") for name in os.environ.get("EKS_EXCLUDE_ADDONS", "").split(",") if name.strip(" ")]

    installed, complete = installed_addons(run)
    # One lookup per add-on and Kubernetes version: clusters on the same version share the answer.
    pairs = {(i["addon"], i["kubernetes_version"]) for i in installed if i["kubernetes_version"]}
    offered = {(addon, kubernetes): offered_versions(run, kubernetes, addon) for addon, kubernetes in sorted(pairs)}

    results = []
    for item in installed:
        observed = item["observed"]
        latest, default = offered.get((item["addon"], item["kubernetes_version"]), (None, None))
        reference = latest if policy == "latest" else default
        meets = None if reference is None or observed is None else version_key(observed) >= version_key(reference)
        results.append({
            "resource": f"{item['cluster']}/{item['addon']}",
            "cluster": item["cluster"],
            "addon": item["addon"],
            "kubernetes_version": item["kubernetes_version"],
            "observed": observed,
            "latest_available": latest,
            "default_version": default,
            # EKS publishes no release date for an add-on version.
            "available_since": None,
            "days_behind": None,
            "reference_source": "eks:DescribeAddonVersions",
            "reference_retrieved_at": run.datetime,
            "policy": policy,
            "meets_policy": meets,
            "addon_status": item["addon_status"],
            "last_modified_at": item["last_modified_at"],
            "status": status_of(observed, latest, meets),
            "excluded": item["addon"] in excluded,
        })
    summary = summarize(results, policy)
    run.evidence = {
        "metadata": {**run.metadata, "policy": policy, **run.failed_calls()},
        "summary": summary if complete else {**dict.fromkeys(summary), "policy": policy},
        "results": sorted(results, key=lambda r: r["resource"]) if complete or results else None,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_eks_addon_currency", collect, results=[]))

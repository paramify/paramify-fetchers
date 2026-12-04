#!/usr/bin/env python3
"""Read-only resource collection for the Istio coverage audit."""

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402


def kubectl(context, *args):
    command = ["kubectl"]
    if context:
        command += ["--context", context]
    result = subprocess.run(
        command + ["--request-timeout=20s", *args],
        capture_output=True, text=True, timeout=60, check=False,
    )
    if result.returncode:
        raise RuntimeError(f"kubectl {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def project(item):
    """Retain policy specs without managedFields or arbitrary annotations."""
    return {"name": item["metadata"]["name"],
            "namespace": item["metadata"].get("namespace"),
            "spec": item.get("spec", {})}


def collect(context, settings):
    data = {}
    errors = []
    resources = {
        "peer_authentications": "peerauthentications.security.istio.io",
        "gateways": "gateways.networking.istio.io",
        "destination_rules": "destinationrules.networking.istio.io",
        "authorization_policies": "authorizationpolicies.security.istio.io",
        "namespaces": "namespaces", "pods": "pods", "daemonsets": "daemonsets",
    }
    for key, resource in resources.items():
        try:
            items = json.loads(kubectl(context, "get", resource, "-A", "-o", "json"))["items"]
            if key == "namespaces":
                data[key] = [{"name": i["metadata"]["name"], "labels": i["metadata"].get("labels", {})} for i in items]
            elif key == "pods":
                data[key] = [{"name": i["metadata"]["name"], "namespace": i["metadata"]["namespace"],
                              "labels": i["metadata"].get("labels", {}),
                              "owner_references": i["metadata"].get("ownerReferences", []),
                              "phase": i.get("status", {}).get("phase"),
                              "ambient_redirection": i["metadata"].get("annotations", {}).get("ambient.istio.io/redirection"),
                              "has_istio_proxy": any(c["name"] == "istio-proxy" for c in i["spec"]["containers"]),
                              "host_network": i["spec"].get("hostNetwork", False)} for i in items]
            elif key == "daemonsets":
                data[key] = [{"name": i["metadata"]["name"], "namespace": i["metadata"]["namespace"],
                              "desired": i.get("status", {}).get("desiredNumberScheduled", 0),
                              "ready": i.get("status", {}).get("numberReady", 0),
                              "updated": i.get("status", {}).get("updatedNumberScheduled", 0)} for i in items]
            else:
                data[key] = [project(i) for i in items]
        except (RuntimeError, subprocess.TimeoutExpired, OSError, ValueError, KeyError) as exc:
            data[key] = []
            errors.append(f"{resource}: {exc}")
    try:
        cm = json.loads(kubectl(context, "get", "configmap", settings["mesh_configmap"],
                                "-n", settings["istio_namespace"], "-o", "json"))
        data["mesh_config"] = yaml.safe_load(cm["data"]["mesh"])
        if not isinstance(data["mesh_config"], dict):
            raise ValueError("Istio mesh ConfigMap does not contain a mapping")
    except (RuntimeError, subprocess.TimeoutExpired, OSError, ValueError, KeyError, yaml.YAMLError) as exc:
        data["mesh_config"] = {}
        errors.append(f"mesh ConfigMap: {exc}")
    return {"metadata": {"context": context, "datetime": datetime.now(timezone.utc).isoformat(),
                         "settings": settings}, "resources": data,
            "collection_errors": errors}

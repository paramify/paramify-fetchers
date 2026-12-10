"""Read scoped Kubernetes runtime population evidence from an explicit cluster."""

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from kubernetes import config
from kubernetes.client.exceptions import ApiException

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

OUTPUT = "kubernetes_uds_runtime_snapshot.json"
TIMEOUT = (10, 60)
GROUP_PREFIX = "/apis/"
WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job",
                  "CronJob", "ReplicaSet", "ReplicationController"}
SPEC_KINDS = {"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
              "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration",
              "PeerAuthentication", "AuthorizationPolicy", "DestinationRule",
              "Gateway", "GatewayClass", "NetworkPolicy", "HorizontalPodAutoscaler",
              "CSIDriver", "CSINode", "VolumeAttachment", "CustomResourceDefinition"}
# API presence does not authorize additional reads. This allowlist has no Secret access.
PEPR_MODULES = "peprmodules.pepr.dev"
PEPR_STORES = "peprstores.pepr.dev"
CRDS = "customresourcedefinitions.apiextensions.k8s.io"
NATIVE_EMPTY_LISTS = {
    "replicationcontrollers": ("/api/v1/replicationcontrollers", "v1", "ReplicationControllerList"),
    "restores.velero.io": ("/apis/velero.io/v1/restores", "velero.io/v1", "RestoreList"),
}
RESOURCES = (
    "nodes", "namespaces", "pods", "deployments.apps", "statefulsets.apps",
    "daemonsets.apps", "replicasets.apps", "replicationcontrollers", "jobs.batch",
    "cronjobs.batch", CRDS,
    "storageclasses.storage.k8s.io", "persistentvolumes", "persistentvolumeclaims",
    "csidrivers.storage.k8s.io", "csinodes.storage.k8s.io",
    "volumeattachments.storage.k8s.io", "horizontalpodautoscalers.autoscaling",
    "apiservices.apiregistration.k8s.io", "networkpolicies.networking.k8s.io",
    "validatingadmissionpolicies.admissionregistration.k8s.io",
    "validatingadmissionpolicybindings.admissionregistration.k8s.io",
    "validatingwebhookconfigurations.admissionregistration.k8s.io",
    "mutatingwebhookconfigurations.admissionregistration.k8s.io",
    "peerauthentications.security.istio.io", "authorizationpolicies.security.istio.io",
    "destinationrules.networking.istio.io", "gateways.networking.istio.io",
    "gateways.gateway.networking.k8s.io", "gatewayclasses.gateway.networking.k8s.io",
    "packages.uds.dev", "exemptions.uds.dev", PEPR_MODULES,
    "backups.velero.io", "restores.velero.io", "schedules.velero.io",
    "backupstoragelocations.velero.io", "volumesnapshotlocations.velero.io",
)
IDENTITY_FIELDS = ("name", "namespace", "uid", "resourceVersion", "generation",
                   "creationTimestamp", "deletionTimestamp", "ownerReferences")
POD_FIELDS = ("nodeName", "serviceAccountName", "hostNetwork", "hostPID", "hostIPC",
              "securityContext", "nodeSelector", "runtimeClassName")
CONTAINER_FIELDS = ("name", "image", "securityContext", "resources", "ports")
CONTAINER_STATUS_FIELDS = ("name", "image", "imageID", "containerID", "ready",
                           "restartCount", "started")


def pick(obj, keys):
    return {k: obj[k] for k in keys if k in obj}


def project(item):
    """Retain review fields without workload env, args, tokens or arbitrary annotations."""
    kind = item["kind"]
    metadata = item["metadata"]
    result = {"apiVersion": item["apiVersion"], "kind": kind,
              "metadata": pick(metadata, IDENTITY_FIELDS)}
    result["metadata"]["labels"] = {k: v for k, v in metadata.get("labels", {}).items()
        if k in {"app", "k8s-app", "agentpool"} or k.startswith((
            "app.kubernetes.io/", "kubernetes.azure.com/", "kubernetes.io/",
            "node.kubernetes.io/", "topology.kubernetes.io/", "istio.io/"))}
    spec, status = item.get("spec", {}), item.get("status", {})
    if kind in WORKLOAD_KINDS:
        template = (spec.get("jobTemplate", {}).get("spec", {}).get("template", {})
                    if kind == "CronJob" else spec.get("template", {}))
        pod = spec if kind == "Pod" else template.get("spec", {})
        result["workload"] = pick(pod, POD_FIELDS)
        for key in ("containers", "initContainers", "ephemeralContainers"):
            result["workload"][key] = [pick(c, CONTAINER_FIELDS) for c in pod.get(key, [])]
        result["workload"]["volume_claims"] = [v["persistentVolumeClaim"]
            for v in pod.get("volumes", []) if "persistentVolumeClaim" in v]
        result["template_metadata"] = {"labels": template.get("metadata", {}).get("labels", {}),
            "annotations": {k: v for k, v in template.get("metadata", {}).get("annotations", {}).items()
                if k in {"sidecar.istio.io/inject", "ambient.istio.io/redirection"}}}
        result["container_statuses"] = [dict(pick(c, CONTAINER_STATUS_FIELDS), source=key)
            for key in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses")
            for c in status.get(key, [])]
        result["status"] = pick(status, ("phase", "observedGeneration", "replicas", "readyReplicas",
            "availableReplicas", "desiredNumberScheduled", "currentNumberScheduled", "numberReady",
            "updatedNumberScheduled", "numberAvailable", "active", "succeeded", "failed"))
    elif kind == "Node":
        result["spec"] = pick(spec, ("providerID", "unschedulable", "taints"))
        result["status"] = pick(status, ("nodeInfo", "capacity", "allocatable", "conditions"))
    elif kind in {"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"}:
        result["webhooks"] = item.get("webhooks")
    elif kind in SPEC_KINDS:
        result.update(spec=spec, status=status)
    elif kind == "StorageClass":
        result.update(pick(item, ("provisioner", "reclaimPolicy", "volumeBindingMode", "allowVolumeExpansion")))
    elif kind in {"PersistentVolume", "PersistentVolumeClaim"}:
        result["spec"] = pick(spec, ("storageClassName", "volumeName", "capacity", "accessModes", "volumeMode",
            "persistentVolumeReclaimPolicy", "claimRef"))
        result["spec"]["csi"] = pick(spec.get("csi", {}), ("driver", "volumeHandle", "fsType", "readOnly"))
        result["status"] = pick(status, ("phase", "capacity", "accessModes"))
    elif kind == "APIService":
        result["spec"] = pick(spec, ("group", "version", "service", "insecureSkipTLSVerify"))
        result["status"] = status
    # Package/Exemption/Pepr and Velero objects intentionally metadata-only. Their
    # service-specific specs/status/configuration need the owning batch's reader.
    return result


def parse_list(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        raise ValueError("Kubernetes list lacks items array")
    if payload.get("metadata", {}).get("continue"):
        raise ValueError("Unconsumed Kubernetes continuation token")
    seen = set()
    for item in payload["items"]:
        if (not isinstance(item, dict) or not item.get("apiVersion") or not item.get("kind")
                or not isinstance(item.get("metadata"), dict)
                or not all(item["metadata"].get(k) for k in ("uid", "name", "resourceVersion"))):
            raise ValueError("Resource identity is missing")
        identity = item["metadata"]["uid"]
        if identity in seen:
            raise ValueError("Duplicate resource UID in list")
        seen.add(identity)
    return [project(item) for item in payload["items"]]


def expected_empty_lists(raw):
    entries = json.loads(raw)
    if (not isinstance(entries, dict) or not entries.keys() <= NATIVE_EMPTY_LISTS.keys()
            or not all(isinstance(reason, str) and reason.strip() for reason in entries.values())):
        raise ValueError("Expected empty lists require a reason for each supported resource")
    return entries


def error_reason(exc):
    if isinstance(exc, ApiException):
        return f"Kubernetes API read failed (HTTP {exc.status})"
    if isinstance(exc, (ValueError, RuntimeError)):
        return str(exc)
    return "Kubernetes API response has an invalid resource shape"


def get(api, path):
    try:
        request = api.param_serialize("GET", path, auth_settings=["BearerToken"],
                                      header_params={"Accept": "application/json"})
        response = api.call_api(*request, _request_timeout=TIMEOUT)
        body = response.read()
        if not 200 <= response.status < 300:
            raise ApiException(status=response.status)
    except ApiException:
        raise
    except Exception as exc:
        raise RuntimeError("Kubernetes API request did not complete") from exc
    try:
        decoded = json.loads(body)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Kubernetes API response is not JSON") from exc
    if not isinstance(decoded, dict):
        raise ValueError("Kubernetes API response is not a JSON object")
    return decoded


def discover(api):
    # Query only groups represented in the allowlist. Each resource URL is fixed
    # by that group and resource name, and uses the version the server advertises.
    needed = set(RESOURCES) | {PEPR_STORES}
    wanted_groups = {resource.partition(".")[2] for resource in needed}
    versions = {"": "v1"}
    for group in get(api, "/apis").get("groups", []):
        name = group.get("name")
        if name not in wanted_groups or not name:
            continue
        chosen = (group.get("preferredVersion") or {}).get("version")
        if not isinstance(chosen, str) or not re.fullmatch(r"v[0-9]+(?:(?:alpha|beta)[0-9]+)?", chosen):
            raise ValueError("Kubernetes returned an invalid preferred API version")
        versions[name] = chosen

    installed = {}
    for group, version in versions.items():
        # The two absence-capable resources require specific native List types.
        # Velero v1 is the fixed schema for the exact Restore receipt.
        if group == "velero.io":
            version = "v1"
        group_version = f"{group}/{version}" if group else version
        prefix = f"{GROUP_PREFIX}{group_version}" if group else f"/api/{version}"
        discovery = get(api, prefix)
        if discovery.get("groupVersion") != group_version or not isinstance(discovery.get("resources"), list):
            raise ValueError("Kubernetes discovery does not identify the requested API version")
        for entry in discovery["resources"]:
            resource = entry.get("name")
            qualified = f"{resource}.{group}" if group else resource
            if qualified in needed and "list" in entry.get("verbs", []):
                kind = entry.get("kind")
                if not isinstance(kind, str) or not kind:
                    raise ValueError("Kubernetes discovery omitted a required resource kind")
                installed[qualified] = (f"{prefix}/{resource}", group_version, f"{kind}List")
    return installed


def read_list(api, resource, discovered):
    path, version, kind = NATIVE_EMPTY_LISTS.get(resource, discovered)
    result = get(api, path)
    metadata = result.get("metadata")
    if (result.get("apiVersion") != version or result.get("kind") != kind
            or not isinstance(metadata, dict) or not isinstance(result.get("items"), list)):
        raise ValueError("Kubernetes native List shape or identity is invalid")
    resource_version = metadata.get("resourceVersion")
    if not isinstance(resource_version, str) or not resource_version.strip() or metadata.get("continue"):
        raise ValueError("Kubernetes native List lacks a resource version or is truncated")
    item_kind = kind.removesuffix("List")
    for row in result["items"]:
        if (not isinstance(row, dict) or row.get("apiVersion", version) != version
                or row.get("kind", item_kind) != item_kind):
            raise ValueError("Kubernetes native List contains an unexpected resource kind")
        row.setdefault("apiVersion", version)
        row.setdefault("kind", item_kind)
    return result


def pepr_api_observation(installed, crds):
    store_definition = next((item for item in crds if item["metadata"]["name"] == PEPR_STORES), {})
    spec = store_definition.get("spec") or {}
    established = any(row.get("type") == "Established" and row.get("status") == "True"
                      for row in (store_definition.get("status") or {}).get("conditions") or [])
    store_confirmed = (
        PEPR_STORES in installed and spec.get("group") == "pepr.dev"
        and (spec.get("names") or {}).get("kind") == "PeprStore"
        and any(version.get("name") == "v1" and version.get("served") is True
                for version in spec.get("versions") or [])
        and established
    )
    return {
        "module_resource_listable": PEPR_MODULES in installed,
        "store_api_confirmed": store_confirmed,
        "store_objects_collected": False,
    }


def collect(api, context, expected_uid, justified_empty):
    if not context.strip() or not expected_uid.strip():
        raise ValueError("Require explicit context and cluster UID before collection")
    started = datetime.now(timezone.utc).isoformat()
    identity = get(api, "/api/v1/namespaces/kube-system")
    actual_uid = identity.get("metadata", {}).get("uid")
    if actual_uid != expected_uid:
        raise ValueError("cluster UID mismatch; population not queried")
    installed = discover(api)
    resources, errors = {}, []
    # Pepr modules are packaged as Kubernetes workloads. The PeprStore CRD
    # describes a separate data store; never substitute a read of store values.
    requested = tuple(name for name in RESOURCES if name != PEPR_MODULES or name in installed)
    for resource in requested:
        observed = datetime.now(timezone.utc).isoformat()
        if resource not in installed:
            resources[resource] = {"state": "NOT_SERVED", "items": [], "observed_at": observed}
            errors.append(f"{resource}: not advertised as listable by discovery")
            continue
        try:
            response = read_list(api, resource, installed[resource])
            items = parse_list(response)
            empty_reason = justified_empty.get(resource) if not items else None
            state = "OBSERVED" if items else "EMPTY_JUSTIFIED" if empty_reason else "EMPTY_UNJUSTIFIED"
            resources[resource] = {"state": state,
                "items": items, "count": len(items), "observed_at": observed,
                "list_resource_version": response.get("metadata", {}).get("resourceVersion")}
            if empty_reason:
                resources[resource]["empty_reason"] = empty_reason
            if not items and not empty_reason:
                errors.append(f"{resource}: empty population requires scoped justification")
        except (AttributeError, KeyError, TypeError, ValueError, ApiException, RuntimeError) as exc:
            reason = error_reason(exc)
            resources[resource] = {"state": "ERROR", "items": [], "observed_at": observed, "error": reason}
            errors.append(f"{resource}: {reason}")
    pepr = pepr_api_observation(installed, resources[CRDS]["items"])
    if not pepr["module_resource_listable"] and not pepr["store_api_confirmed"]:
        errors.append("Pepr API unresolved: no module resource or established PeprStore v1 API confirmed")
    return {"schema_version": "1.0", "metadata": {"context": context, "cluster_uid": actual_uid,
        "started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
        "expected_empty_lists": justified_empty,
        "partial_failure": bool(errors), "api_failures": [{"operation": "runtime discovery or list", "message": error}
                                                           for error in errors]},
        "resources": resources, "collection_errors": errors,
        "discovery_observations": {"pepr": pepr},
        "summary": {"requested_lists_complete": not errors, "requested_resource_types": len(requested)},
        "limitations": ["Sequential list observations, not an atomic cross-resource snapshot.",
            "Only the explicit resource scope is observed; RBAC visibility/expected population remains unverified.",
            "Justified empty lists describe this observation only. Missing, denied and unexpected empty lists remain unresolved.",
            "Pepr API discovery and workload metadata do not establish Pepr policy behavior or the contents of its store.",
            "No metrics values, CNI/CSI execution, CEL evaluation, effective authorization, traffic, TLS handshake or persistent operation proof.",
            "Projected metadata excludes workload environment/arguments and Secret/ConfigMap reads; arbitrary custom resources are metadata-only."]}


def main():
    try:
        context = os.environ.get("KUBERNETES_CONTEXT", "").strip()
        uid = os.environ.get("K8S_SNAPSHOT_CLUSTER_UID", "").strip()
        if not context or not uid:
            raise ValueError("Require explicit context and cluster UID before collection")
        scope = expected_empty_lists(os.environ.get("K8S_SNAPSHOT_EXPECTED_EMPTY_LISTS", "{}"))
        with config.new_client_from_config(context=context, persist_config=False) as api:
            payload = collect(api, context, uid, scope)
    except (ValueError, config.ConfigException, ApiException, RuntimeError) as exc:
        reason = ("Could not open the configured Kubernetes context"
                  if isinstance(exc, config.ConfigException) else error_reason(exc))
        payload = {
            "schema_version": "1.0",
            "metadata": {"partial_failure": True, "api_failures": [{"operation": "runtime initialization", "message": reason}]},
            "resources": {}, "summary": {"requested_lists_complete": False},
            "collection_errors": [reason],
        }
    output = Path(os.environ.get("EVIDENCE_DIR", "./evidence")) / OUTPUT
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if payload["collection_errors"]:
        report_failure("; ".join(payload["collection_errors"]), "partial_failure")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

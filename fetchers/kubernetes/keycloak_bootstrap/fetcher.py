"""Read Kubernetes bootstrap wiring and rollout evidence for one Keycloak StatefulSet."""

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

OUTPUT = "kubernetes_keycloak_bootstrap.json"
TIMEOUT = (10, 60)
PULLABLE_IMAGE = re.compile(r"(?:[a-z][a-z0-9+.-]*://)?([^@\s]+)@(sha256:[a-f0-9]{64})")


class IncompleteRead(RuntimeError):
    """The configured target or the complete selected population could not be established."""


@dataclass(frozen=True)
class Target:
    namespace: str
    statefulset: str
    cluster_uid: str
    init_container: str
    realm_secret: str
    app_container: str = "keycloak"
    data_path: str = "/opt/keycloak/data"
    expected_template_image: str = ""
    expected_runtime_image: str = ""

    def __post_init__(self):
        if not all((self.namespace, self.statefulset, self.cluster_uid, self.init_container, self.realm_secret)):
            raise ValueError("Namespace, StatefulSet, cluster UID, init container and realm Secret reference are required")
        if bool(self.expected_template_image) != bool(self.expected_runtime_image):
            raise ValueError("Expected template and runtime images must be configured together")
        if self.expected_runtime_image:
            runtime = PULLABLE_IMAGE.fullmatch(self.expected_runtime_image)
            if not runtime or runtime[1] != image_repository(runtime[1]) or "://" in self.expected_runtime_image:
                raise ValueError("Expected runtime image must be a repository-qualified sha256 digest")


def image_repository(image):
    reference = image.partition("@")[0]
    prefix, sep, last = reference.rpartition("/")
    return prefix + sep + last.partition(":")[0]


def image_matches(configured_image, pod_image, image_id, target):
    if not (configured_image and pod_image and image_id):
        return False
    if target.expected_runtime_image:
        runtime = PULLABLE_IMAGE.fullmatch(image_id)
        pod_digest = pod_image.partition("@")[2]
        return (
            configured_image == target.expected_template_image
            and runtime is not None
            and f"{runtime[1]}@{runtime[2]}" == target.expected_runtime_image
            and image_repository(pod_image) == runtime[1]
            and (not pod_digest or pod_digest == runtime[2])
        )
    return pod_image == configured_image


def single_named(items, name):
    matches = [item for item in items if item.get("name") == name]
    return matches[0] if len(matches) == 1 else {}


def container_facts(spec, target):
    initializers = spec.get("initContainers") or []
    init = single_named(initializers, target.init_container)
    app = single_named(spec.get("containers") or [], target.app_container)

    def references_realm_secret(container):
        return any((env.get("secretRef") or {}).get("name") == target.realm_secret
                   for env in container.get("envFrom") or [])

    def data_volumes(container):
        return {
            (mount["name"], mount.get("subPath"), mount.get("subPathExpr"))
            for mount in container.get("volumeMounts") or []
            if mount.get("name") and mount.get("mountPath") == target.data_path
        }

    return {
        "init_container_count": sum(item.get("name") == target.init_container for item in initializers),
        "config_image": init.get("image"),
        "init_reads_realm_env": references_realm_secret(init),
        "keycloak_reads_realm_env": references_realm_secret(app),
        "shared_realm_data_mount": bool(data_volumes(init) & data_volumes(app)),
    }


def bootstrap_facts(statefulset, pods, target):
    metadata = statefulset.get("metadata") or {}
    spec = statefulset.get("spec") or {}
    status = statefulset.get("status") or {}
    facts = {
        "statefulset": {key: metadata.get(key) for key in ("name", "namespace", "uid", "generation")},
        "desired_replicas": spec.get("replicas"),
        "observed_generation": status.get("observedGeneration"),
        "ready_replicas": status.get("readyReplicas"),
        "updated_replicas": status.get("updatedReplicas"),
        "current_revision": status.get("currentRevision"),
        "update_revision": status.get("updateRevision"),
        "template": container_facts((spec.get("template") or {}).get("spec") or {}, target),
        "pods": [],
    }
    for pod in pods:
        meta = pod.get("metadata") or {}
        pod_status = pod.get("status") or {}
        init = single_named(pod_status.get("initContainerStatuses") or [], target.init_container)
        facts["pods"].append({
            "name": meta.get("name"),
            "uid": meta.get("uid"),
            "owned_by_statefulset": bool(metadata.get("uid")) and any(
                owner.get("kind") == "StatefulSet" and owner.get("uid") == metadata["uid"]
                and owner.get("controller") is True for owner in meta.get("ownerReferences") or []
            ),
            "revision": (meta.get("labels") or {}).get("controller-revision-hash"),
            "deleting": bool(meta.get("deletionTimestamp")),
            "ready": any(c.get("type") == "Ready" and c.get("status") == "True"
                         for c in pod_status.get("conditions") or []),
            "init_exit_code": ((init.get("state") or {}).get("terminated") or {}).get("exitCode"),
            "init_image_id": init.get("imageID"),
            "config": container_facts(pod.get("spec") or {}, target),
        })
    return facts


def wired(config):
    return (
        config["init_container_count"] == 1 and bool(config["config_image"])
        and config["init_reads_realm_env"] and config["keycloak_reads_realm_env"]
        and config["shared_realm_data_mount"]
    )


def summarize(facts, target):
    pods = facts["pods"]
    template = facts["template"]
    replicas = facts["desired_replicas"]
    generation = facts["statefulset"]["generation"]
    observed = facts["observed_generation"]
    revision = facts["current_revision"]
    pod_uids = {pod["uid"] for pod in pods if pod["uid"]}
    converged = (
        type(replicas) is int and replicas > 0 and type(generation) is int and generation > 0
        and type(observed) is int and observed >= generation and bool(revision)
        and revision == facts["update_revision"] and type(facts["ready_replicas"]) is int
        and type(facts["updated_replicas"]) is int and facts["ready_replicas"] == facts["updated_replicas"] == replicas
        and len(pod_uids) == len(pods) == replicas
    )
    incomplete = 0
    for pod in pods:
        pod["init_image_matches"] = image_matches(
            template["config_image"], pod["config"]["config_image"], pod["init_image_id"], target
        )
        if not (
            pod["owned_by_statefulset"] and pod["ready"] and not pod["deleting"]
            and type(pod["init_exit_code"]) is int and pod["init_exit_code"] == 0
            and bool(revision) and pod["revision"] == revision and wired(pod["config"])
            and pod["init_image_matches"]
        ):
            incomplete += 1
    return {
        "template_wired": wired(template),
        "rollout_converged": converged,
        "pod_count": len(pods),
        "incomplete_pod_count": incomplete,
    }


def collect(apps, core, serialize, target):
    identity = serialize(core.read_namespace("kube-system", _request_timeout=TIMEOUT))
    if (identity.get("metadata") or {}).get("uid") != target.cluster_uid:
        raise IncompleteRead("Kubernetes cluster UID differs from the configured target")
    statefulset = serialize(apps.read_namespaced_stateful_set(
        target.statefulset, target.namespace, _request_timeout=TIMEOUT
    ))
    metadata = statefulset.get("metadata") or {}
    if (metadata.get("namespace"), metadata.get("name")) != (target.namespace, target.statefulset):
        raise IncompleteRead("Kubernetes returned a different StatefulSet")
    selector = (statefulset.get("spec") or {}).get("selector") or {}
    labels = selector.get("matchLabels") or {}
    if not labels or selector.get("matchExpressions"):
        raise IncompleteRead("StatefulSet must have a nonempty matchLabels-only selector")
    pod_list = serialize(core.list_namespaced_pod(
        target.namespace, label_selector=",".join(f"{key}={value}" for key, value in sorted(labels.items())),
        _request_timeout=TIMEOUT,
    ))
    pods = pod_list.get("items")
    if not isinstance(pods, list) or (pod_list.get("metadata") or {}).get("continue"):
        raise IncompleteRead("Kubernetes did not return the complete selected Pod list")
    if any((pod.get("metadata") or {}).get("namespace") != target.namespace for pod in pods):
        raise IncompleteRead("Kubernetes returned a Pod from a different namespace")
    facts = bootstrap_facts(statefulset, pods, target)
    return {"results": facts, "summary": summarize(facts, target)}


def open_client(context, client, config):
    try:
        return config.new_client_from_config(context=context, persist_config=False)
    except config.ConfigException:
        if context:
            raise
        configuration = client.Configuration()
        config.load_incluster_config(client_configuration=configuration)
        return client.ApiClient(configuration)


def main():
    from kubernetes import client, config
    from kubernetes.client.exceptions import ApiException

    metadata = {"api_failures": []}

    def failed(operation, reason, code):
        report_failure(reason, code)
        metadata["api_failures"].append({"operation": operation, "type": code, "message": reason})
        return {"results": None, "summary": None}

    context = os.environ.get("KUBERNETES_CONTEXT", "").strip() or None
    try:
        target = Target(
            namespace=os.environ.get("KEYCLOAK_NAMESPACE", ""),
            statefulset=os.environ.get("KEYCLOAK_STATEFULSET", ""),
            cluster_uid=os.environ.get("KEYCLOAK_CLUSTER_UID", ""),
            init_container=os.environ.get("KEYCLOAK_INIT_CONTAINER", ""),
            realm_secret=os.environ.get("KEYCLOAK_REALM_SECRET", ""),
            app_container=os.environ.get("KEYCLOAK_APP_CONTAINER", "keycloak"),
            data_path=os.environ.get("KEYCLOAK_DATA_PATH", "/opt/keycloak/data"),
            expected_template_image=os.environ.get("KEYCLOAK_EXPECTED_TEMPLATE_IMAGE", ""),
            expected_runtime_image=os.environ.get("KEYCLOAK_EXPECTED_RUNTIME_IMAGE", ""),
        )
    except ValueError as exc:
        payload = failed("target config", str(exc), "bad_config")
    else:
        try:
            with open_client(context, client, config) as api:
                payload = collect(client.AppsV1Api(api), client.CoreV1Api(api), api.sanitize_for_serialization, target)
        except config.ConfigException:
            payload = failed("kubernetes config", "Could not load the Kubernetes credentials", "bad_config")
        except ApiException as exc:
            code = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}.get(exc.status, "partial_failure")
            payload = failed("bootstrap read", f"A required Kubernetes API read failed (HTTP {exc.status})", code)
        except IncompleteRead as exc:
            payload = failed("bootstrap read", str(exc), "partial_failure")
        except Exception:
            payload = failed("bootstrap read", "Could not collect the Kubernetes bootstrap evidence", "partial_failure")
        metadata["source"] = {
            "context": context, "cluster_uid": target.cluster_uid, "namespace": target.namespace,
            "statefulset": target.statefulset,
            "expected_template_image": target.expected_template_image or None,
            "expected_runtime_image": target.expected_runtime_image or None,
        }
    metadata["partial_failure"] = bool(metadata["api_failures"])
    output = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output.mkdir(parents=True, exist_ok=True)
    (output / OUTPUT).write_text(json.dumps({"metadata": metadata, **payload}, indent=2) + "\n", encoding="utf-8")
    return int(metadata["partial_failure"])


if __name__ == "__main__":
    raise SystemExit(main())

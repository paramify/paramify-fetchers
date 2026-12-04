"""Offline source contract tests. No cluster credentials or traffic."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

PATH = Path(__file__).resolve().parents[1] / "fetchers/kubernetes/uds_runtime_snapshot/fetcher.py"


def load():
    assert PATH.exists(), "The explicit-context runtime snapshot source is missing"
    spec = importlib.util.spec_from_file_location("runtime_snapshot", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def item(kind="Pod", name="app", namespace="app"):
    return {"apiVersion": "v1", "kind": kind,
            "metadata": {"name": name, "namespace": namespace, "uid": "object-uid",
                         "resourceVersion": "4", "labels": {"app": "service"}}}


def test_workload_projection_retains_digest_node_and_owners_without_secrets():
    f = load()
    pod = item()
    pod["metadata"].update(annotations={"secret": "do-not-retain"},
                           managedFields=[{"secret": "do-not-retain"}],
                           ownerReferences=[{"uid": "controller", "kind": "ReplicaSet", "name": "rs"}])
    pod["spec"] = {"nodeName": "node-1", "serviceAccountName": "app-reader",
                   "containers": [{"name": "app", "image": "repo/app:mutable",
                                   "env": [{"name": "SECRET", "value": "do-not-retain"}],
                                   "command": ["do-not-retain"], "securityContext": {"runAsNonRoot": True}}]}
    pod["status"] = {"phase": "Running", "containerStatuses": [
        {"name": "app", "imageID": "repo/app@sha256:" + "a" * 64, "ready": True}]}
    result = f.project(pod)
    assert result["workload"]["nodeName"] == "node-1"
    assert result["workload"]["containers"][0]["image"] == "repo/app:mutable"
    assert result["container_statuses"][0]["imageID"].endswith("a" * 64)
    assert result["metadata"]["ownerReferences"][0]["uid"] == "controller"
    assert "do-not-retain" not in json.dumps(result)


def test_node_and_daemonset_dependency_population():
    f = load()
    node = item("Node", "node-1", "")
    node["metadata"]["labels"] = {"kubernetes.azure.com/agentpool": "system"}
    node["spec"] = {"providerID": "azure:///subscriptions/sub/vmss/instance"}
    node["status"] = {"nodeInfo": {"kernelVersion": "6.test", "osImage": "Azure Linux"}}
    assert f.project(node)["status"]["nodeInfo"]["kernelVersion"] == "6.test"
    ds = item("DaemonSet")
    ds["spec"] = {"template": {"spec": {"containers": [{"name": "cni", "image": "cni@sha256:abc"}]}}}
    ds["status"] = {"desiredNumberScheduled": 5, "numberReady": 4}
    assert f.project(ds)["status"]["numberReady"] == 4
    assert f.project(ds)["workload"]["containers"][0]["name"] == "cni"


def test_policy_spec_status_and_unsafe_binding_are_preserved_without_success_claim():
    f = load()
    policy = item("ValidatingAdmissionPolicy")
    policy["spec"] = {"failurePolicy": "Ignore", "validations": [{"expression": "true"}]}
    policy["status"] = {"observedGeneration": 2, "typeChecking": {"expressionWarnings": [{"warning": "x"}]}}
    binding = item("ValidatingAdmissionPolicyBinding")
    binding["spec"] = {"policyName": "other", "validationActions": ["Warn"]}
    assert f.project(policy)["spec"] == policy["spec"]
    assert f.project(policy)["status"] == policy["status"]
    assert f.project(binding)["spec"]["validationActions"] == ["Warn"]


def test_webhook_top_level_configuration_is_retained():
    f = load()
    webhook = item("ValidatingWebhookConfiguration")
    webhook["webhooks"] = [{"name": "policy.example", "failurePolicy": "Ignore",
        "namespaceSelector": {"matchLabels": {"excluded": "true"}},
        "clientConfig": {"service": {"namespace": "pepr-system", "name": "pepr"}},
        "rules": [{"operations": ["CREATE"], "apiGroups": [""], "resources": ["pods"]}]}]
    assert f.project(webhook)["webhooks"] == webhook["webhooks"]


@pytest.mark.parametrize("payload", [{}, {"items": {}}, {"items": [], "metadata": {"continue": "next"}},
    {"items": [item(), item()]}, {"items": [{"kind": "Pod", "metadata": {"name": "x"}}]}])
def test_missing_truncated_duplicate_or_unidentified_lists_do_not_pass(payload):
    f = load()
    with pytest.raises(ValueError):
        f.parse_list(payload)


class Fixture:
    GROUP_VERSIONS = {"admissionregistration.k8s.io": "v1", "velero.io": "v1"}

    def __init__(self, fetcher, *, uid="example-cluster", deny=(), wrong_version=False):
        self.fetcher = fetcher
        self.uid = uid
        self.deny = set(deny)
        self.wrong_version = wrong_version
        self.calls = []
        self.discovery = {}
        self.lists = {}
        for qualified in set(fetcher.RESOURCES) - {fetcher.PEPR_MODULES} | {fetcher.PEPR_STORES}:
            name, _, group = qualified.partition(".")
            version = self.GROUP_VERSIONS.get(group, "v1")
            group_version = f"{group}/{version}" if group else version
            prefix = f"/apis/{group_version}" if group else f"/api/{version}"
            kind = {"replicationcontrollers": "ReplicationController", "restores": "Restore",
                    "customresourcedefinitions": "CustomResourceDefinition",
                    "peprstores": "PeprStore"}.get(name, "Object")
            self.discovery.setdefault(prefix, {"groupVersion": group_version, "resources": []})
            self.discovery[prefix]["resources"].append({"name": name, "kind": kind, "verbs": ["get", "list"]})
            if qualified == fetcher.PEPR_STORES:
                continue
            row = item(kind, name)
            row["apiVersion"] = group_version
            if qualified == fetcher.CRDS:
                row["metadata"]["name"] = fetcher.PEPR_STORES
                row.update(spec={"group": "pepr.dev", "names": {"kind": "PeprStore"},
                                 "versions": [{"name": "v1", "served": True}]},
                           status={"conditions": [{"type": "Established", "status": "True"}]})
            self.lists[f"{prefix}/{name}"] = {"apiVersion": group_version, "kind": f"{kind}List",
                "metadata": {"resourceVersion": "7"},
                "items": [] if qualified in fetcher.NATIVE_EMPTY_LISTS else [row]}

    def param_serialize(self, method, path, *, auth_settings, header_params):
        assert method == "GET"
        assert auth_settings == ["BearerToken"]
        assert header_params == {"Accept": "application/json"}
        return method, path

    def call_api(self, method, path, *, _request_timeout):
        assert method == "GET"
        assert _request_timeout == (10, 60)
        return SimpleNamespace(status=200, read=lambda: json.dumps(self.response(path)).encode("utf-8"))

    def response(self, path):
        from kubernetes.client.exceptions import ApiException

        self.calls.append(path)
        if path == "/api/v1/namespaces/kube-system":
            return {"metadata": {"uid": self.uid}}
        if path == "/apis":
            groups = {key.removeprefix("/apis/").split("/")[0]: row["groupVersion"].split("/")[-1]
                      for key, row in self.discovery.items() if key.startswith("/apis/")}
            return {"groups": [{"name": name, "preferredVersion": {"version": version}} for name, version in groups.items()]}
        if path in self.deny:
            raise ApiException(status=403, reason="fixture")
        if path in self.discovery:
            return self.discovery[path]
        if self.wrong_version and path.endswith("/restores"):
            return {**self.lists[path], "metadata": {"resourceVersion": ""}}
        return self.lists[path]


def policy():
    return {"replicationcontrollers": "legacy controller unused",
            "restores.velero.io": "restore population can be zero"}


@pytest.mark.parametrize("context,uid", [("", "example-cluster"), ("explicit-context", ""), ("", "")])
def test_blank_context_or_identity_cannot_read_the_cluster(context, uid):
    f = load()
    api = Fixture(f)
    with pytest.raises(ValueError, match="explicit context and cluster UID"):
        f.collect(api, context, uid, policy())
    assert not api.calls


def test_wrong_cluster_identity_stops_before_discovery():
    f = load()
    api = Fixture(f, uid="unexpected")
    with pytest.raises(ValueError, match="cluster UID mismatch"):
        f.collect(api, "explicit-context", "example-cluster", policy())
    assert api.calls == ["/api/v1/namespaces/kube-system"]


def test_scoped_zeroes_and_pepr_discovery_preserve_existing_evidence_contract(assert_summary_documented):
    f = load()
    api = Fixture(f)
    result = f.collect(api, "explicit-context", "example-cluster", policy())
    assert result["summary"] == {"requested_lists_complete": True, "requested_resource_types": 37}
    assert_summary_documented("kubernetes/uds_runtime_snapshot", result["summary"])
    assert not result["metadata"]["partial_failure"]
    assert result["metadata"]["api_failures"] == result["collection_errors"] == []
    assert result["discovery_observations"]["pepr"] == {
        "module_resource_listable": False, "store_api_confirmed": True, "store_objects_collected": False,
    }
    assert not any(path.endswith(("/peprstores", "/secrets", "/configmaps")) for path in api.calls)
    for name, reason in policy().items():
        observed = result["resources"][name]
        assert observed["state"] == "EMPTY_JUSTIFIED"
        assert observed["count"] == 0
        assert observed["list_resource_version"] == "7"
        assert observed["empty_reason"] == reason


def test_denied_or_unproved_lists_remain_incomplete():
    f = load()
    api = Fixture(f, deny={"/api/v1/pods"}, wrong_version=True)
    result = f.collect(api, "explicit-context", "example-cluster", {})
    assert result["metadata"]["partial_failure"]
    assert result["resources"]["nodes"]["state"] == "OBSERVED"
    assert result["resources"]["pods"]["state"] == "ERROR"
    assert result["resources"]["replicationcontrollers"]["state"] == "EMPTY_UNJUSTIFIED"
    assert result["resources"]["restores.velero.io"]["state"] == "ERROR"
    assert not result["summary"]["requested_lists_complete"]


def test_broken_pepr_discovery_does_not_read_store_objects_or_pass():
    f = load()
    api = Fixture(f)
    api.discovery["/apis/pepr.dev/v1"]["resources"] = []
    result = f.collect(api, "explicit-context", "example-cluster", policy())
    assert not result["summary"]["requested_lists_complete"]
    assert not result["discovery_observations"]["pepr"]["store_api_confirmed"]
    assert "/apis/pepr.dev/v1/peprstores" not in api.calls


@pytest.mark.parametrize("raw", ['["pods"]', '{"pods":"no pods"}', '{"replicationcontrollers":""}'])
def test_no_arbitrary_or_unjustified_empty_list_exceptions(raw):
    with pytest.raises(ValueError):
        load().expected_empty_lists(raw)

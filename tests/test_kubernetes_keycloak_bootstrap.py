"""Regression tests for the Keycloak Kubernetes bootstrap collector."""

import copy
import importlib.util
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

path = Path(__file__).resolve().parents[1] / "fetchers/kubernetes/keycloak_bootstrap/fetcher.py"
spec = importlib.util.spec_from_file_location("keycloak_bootstrap_fetcher", path)
bootstrap = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = bootstrap
spec.loader.exec_module(bootstrap)

TEMPLATE = "registry.example.test/keycloak/realm-init:1.0"
MIRROR = "mirror.example.test/keycloak/realm-init"
DIGEST = "sha256:" + "a" * 64
TARGET = bootstrap.Target("keycloak", "keycloak", "cluster-uid", "realm-init", "realm-config")
MIRRORED = replace(TARGET, expected_template_image=TEMPLATE, expected_runtime_image=f"{MIRROR}@{DIGEST}")


def pod_spec(image):
    wiring = {
        "envFrom": [{"secretRef": {"name": "realm-config"}}],
        "volumeMounts": [{"name": "realm-data", "mountPath": "/opt/keycloak/data"}],
    }
    return {
        "initContainers": [{"name": "realm-init", "image": image, **copy.deepcopy(wiring)}],
        "containers": [{"name": "keycloak", **copy.deepcopy(wiring)}],
    }


@pytest.fixture
def response():
    statefulset = {
        "metadata": {"name": "keycloak", "namespace": "keycloak", "uid": "statefulset-uid", "generation": 4},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "keycloak"}},
            "template": {"spec": pod_spec(TEMPLATE)},
        },
        "status": {
            "observedGeneration": 4, "readyReplicas": 2, "updatedReplicas": 2,
            "currentRevision": "rev-4", "updateRevision": "rev-4",
        },
    }
    pods = [
        {
            "metadata": {
                "namespace": "keycloak", "name": f"keycloak-{index}", "uid": f"uid-{index}",
                "labels": {"controller-revision-hash": "rev-4"},
                "ownerReferences": [{"kind": "StatefulSet", "uid": "statefulset-uid", "controller": True}],
            },
            "spec": pod_spec(f"{MIRROR}:1.0-admitted"),
            "status": {
                "conditions": [{"type": "Ready", "status": "True"}],
                "initContainerStatuses": [{
                    "name": "realm-init", "imageID": f"docker-pullable://{MIRROR}@{DIGEST}",
                    "state": {"terminated": {"exitCode": 0}},
                }],
            },
        }
        for index in range(2)
    ]
    return statefulset, pods


def summary(response, target=MIRRORED):
    return bootstrap.summarize(bootstrap.bootstrap_facts(*response, target), target)


def test_mirrored_init_passes_only_under_expected_release_policy(response, assert_summary_documented):
    assert summary(response, TARGET)["incomplete_pod_count"] == 2
    result = summary(response)
    assert result == {
        "template_wired": True, "rollout_converged": True, "pod_count": 2, "incomplete_pod_count": 0,
    }
    assert_summary_documented("kubernetes/keycloak_bootstrap", result)


def test_no_admission_rewrite_passes_with_exact_template_image(response):
    for pod in response[1]:
        pod["spec"]["initContainers"][0]["image"] = TEMPLATE
    assert summary(response, TARGET)["incomplete_pod_count"] == 0


@pytest.mark.parametrize("image_id", [
    f"{MIRROR}@sha256:" + "b" * 64,
    f"other.example.test/keycloak/realm-init@{DIGEST}",
    f"{MIRROR}@{DIGEST}-extra",
    DIGEST,
    None,
])
def test_each_pod_must_report_exact_expected_runtime_digest(response, image_id):
    response[1][0]["status"]["initContainerStatuses"][0]["imageID"] = image_id
    assert summary(response)["incomplete_pod_count"] == 1


def test_expected_template_and_approved_mirror_are_both_enforced(response):
    response[1][0]["spec"]["initContainers"][0]["image"] = "different.example.test/realm-init:1.0"
    assert summary(response)["incomplete_pod_count"] == 1
    response[0]["spec"]["template"]["spec"]["initContainers"][0]["image"] = TEMPLATE.replace("1.0", "2.0")
    assert summary(response)["incomplete_pod_count"] == 2


def test_explicit_pod_digest_must_match_runtime_digest(response):
    response[1][0]["spec"]["initContainers"][0]["image"] = f"{MIRROR}@sha256:" + "b" * 64
    assert summary(response)["incomplete_pod_count"] == 1


@pytest.mark.parametrize("change", [
    lambda p: p["metadata"]["ownerReferences"][0].update(uid="other-owner"),
    lambda p: p["metadata"]["labels"].update({"controller-revision-hash": "older"}),
    lambda p: p["metadata"].update(deletionTimestamp="2026-01-01"),
    lambda p: p["status"]["conditions"].clear(),
    lambda p: p["status"]["initContainerStatuses"][0]["state"]["terminated"].update(exitCode=1),
    lambda p: p["spec"]["containers"][0]["envFrom"].clear(),
    lambda p: p["spec"]["containers"][0]["volumeMounts"][0].update(subPath="different"),
])
def test_image_match_does_not_waive_bootstrap_checks(response, change):
    change(response[1][0])
    assert summary(response)["incomplete_pod_count"] == 1


def test_population_must_cover_all_replicas(response):
    response[1][1]["metadata"]["uid"] = response[1][0]["metadata"]["uid"]
    assert not summary(response)["rollout_converged"]
    response[1].clear()
    assert not summary(response)["rollout_converged"]


def test_partial_or_unqualified_image_policy_is_rejected():
    with pytest.raises(ValueError, match="configured together"):
        replace(TARGET, expected_template_image=TEMPLATE)
    with pytest.raises(ValueError, match="repository-qualified"):
        replace(TARGET, expected_template_image=TEMPLATE, expected_runtime_image=DIGEST)


def test_only_the_expected_cluster_statefulset_and_pods_are_read(response):
    apps = Mock(spec=["read_namespaced_stateful_set"])
    core = Mock(spec=["read_namespace", "list_namespaced_pod"])
    apps.read_namespaced_stateful_set.return_value = response[0]
    core.read_namespace.return_value = {"metadata": {"uid": TARGET.cluster_uid}}
    core.list_namespaced_pod.return_value = {"items": response[1]}
    result = bootstrap.collect(apps, core, lambda item: item, MIRRORED)
    assert set(result) == {"results", "summary"}
    assert result["summary"]["incomplete_pod_count"] == 0
    core.read_namespace.assert_called_once_with("kube-system", _request_timeout=bootstrap.TIMEOUT)
    apps.read_namespaced_stateful_set.assert_called_once_with(
        "keycloak", "keycloak", _request_timeout=bootstrap.TIMEOUT
    )
    core.list_namespaced_pod.assert_called_once_with(
        "keycloak", label_selector="app=keycloak", _request_timeout=bootstrap.TIMEOUT
    )


def test_wrong_cluster_stops_before_workload_api_calls():
    apps, core = Mock(), Mock()
    core.read_namespace.return_value = {"metadata": {"uid": "wrong-cluster"}}
    with pytest.raises(bootstrap.IncompleteRead, match="cluster UID"):
        bootstrap.collect(apps, core, lambda item: item, MIRRORED)
    assert apps.mock_calls == []
    core.list_namespaced_pod.assert_not_called()


def test_continued_pod_list_is_incomplete(response):
    apps, core = Mock(), Mock()
    apps.read_namespaced_stateful_set.return_value = response[0]
    core.read_namespace.return_value = {"metadata": {"uid": TARGET.cluster_uid}}
    core.list_namespaced_pod.return_value = {"metadata": {"continue": "more"}, "items": response[1]}
    with pytest.raises(bootstrap.IncompleteRead, match="complete selected Pod list"):
        bootstrap.collect(apps, core, lambda item: item, MIRRORED)


class ConfigError(Exception):
    pass


@pytest.mark.parametrize("context", ["selected-context", None])
def test_auth_uses_kubeconfig_if_available(context):
    client = Mock()
    config = Mock(ConfigException=ConfigError)
    assert bootstrap.open_client(context, client, config) is config.new_client_from_config.return_value
    config.new_client_from_config.assert_called_once_with(context=context, persist_config=False)
    config.load_incluster_config.assert_not_called()


def test_auth_falls_back_to_service_account_without_an_explicit_context():
    client = Mock()
    config = Mock(ConfigException=ConfigError)
    config.new_client_from_config.side_effect = ConfigError
    assert bootstrap.open_client(None, client, config) is client.ApiClient.return_value
    config.load_incluster_config.assert_called_once_with(client_configuration=client.Configuration.return_value)
    client.ApiClient.assert_called_once_with(client.Configuration.return_value)


def test_invalid_explicit_context_does_not_fall_back_to_a_different_identity():
    client = Mock()
    config = Mock(ConfigException=ConfigError)
    config.new_client_from_config.side_effect = ConfigError
    with pytest.raises(ConfigError):
        bootstrap.open_client("missing-context", client, config)
    config.load_incluster_config.assert_not_called()

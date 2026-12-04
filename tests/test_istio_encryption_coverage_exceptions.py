"""Exercise the same observation and exception paths used by Istio collection."""

import importlib.util
import json
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "fetchers/istio/encryption_coverage/fetcher.py"
SPEC = importlib.util.spec_from_file_location("istio_encryption_coverage", SOURCE)
fetcher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetcher)


def owner(kind, name, uid):
    return {"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": uid, "controller": True}


@pytest.fixture
def scenario():
    controlled = {"namespace": "bootstrap", "labels": {"app": "bootstrap-agent"}, "host_network": False}
    resources = {
        "mesh_config": {"rootNamespace": "istio-system"},
        "peer_authentications": [
            {"namespace": "istio-system", "name": "default", "spec": {"mtls": {"mode": "STRICT"}}},
            {"namespace": "bootstrap", "name": "webhook", "spec": {
                "mtls": {"mode": "STRICT"}, "selector": {"matchLabels": {"app": "bootstrap-agent"}},
                "portLevelMtls": {"8443": {"mode": "PERMISSIVE"}},
            }},
        ],
        "namespaces": [{"name": "bootstrap", "labels": {}}],
        "pods": [{**controlled, "name": "bootstrap-agent-a-pod", "phase": "Running",
                  "ambient_redirection": None, "has_istio_proxy": False,
                  "owner_references": [owner("ReplicaSet", "bootstrap-agent-a", "rs-uid")]}],
        "workload_controllers": [
            {**controlled, "kind": "Deployment", "name": "bootstrap-agent", "uid": "deployment-uid"},
            {**controlled, "kind": "ReplicaSet", "name": "bootstrap-agent-a",
             "uid": "rs-uid", "owner_references": [owner("Deployment", "bootstrap-agent", "deployment-uid")]},
        ],
        "gateways": [],
    }
    config = json.dumps({
        "workload_exceptions": [{"namespace": "bootstrap", "deployment": "bootstrap-agent",
                                 "labels": {"app": "bootstrap-agent"}}],
        "port_exceptions": [{"namespace": "bootstrap", "policy": "webhook", "port": 8443,
                             "selector": {"app": "bootstrap-agent"}}],
    })
    return resources, config


def results(resources, config, errors=()):
    payload = {**fetcher.audit(resources), "resources": resources, "collection_errors": list(errors)}
    return payload, fetcher.exceptions.assess(payload, fetcher.exceptions.parse_policy(config))


def test_exact_exceptions_preserve_actual_observations(scenario, assert_summary_documented):
    payload, assessed = results(*scenario)
    assert payload["summary"]["all_expected_namespaces_enrolled"] is False
    assert payload["summary"]["all_expected_namespaces_strict"] is False
    assert assessed["exception_aware_enrollment_passed"] is True
    assert assessed["exception_aware_ports_passed"] is True
    assert len(assessed["exception_assessment"]["matched_enrollment"]) == 4
    assert len(assessed["exception_assessment"]["matched_ports"]) == 1
    assert_summary_documented("istio/encryption_coverage", assessed)


@pytest.mark.parametrize("field,replacement", [
    ("host_network", True),
    ("owner_references", [owner("ReplicaSet", "unrelated", "rs-uid")]),
    ("labels", {"app": "unrelated"}),
])
def test_unapproved_workload_fails(scenario, field, replacement):
    resources, config = scenario
    resources["pods"][0][field] = replacement
    assert results(resources, config)[1]["exception_aware_enrollment_passed"] is False


@pytest.mark.parametrize("owner_index", [0, 1], ids=["deployment", "replicaset"])
@pytest.mark.parametrize("uid", [None, "replacement-uid"])
def test_workload_exception_requires_current_controller_uid(scenario, owner_index, uid):
    resources, config = scenario
    resources["workload_controllers"][owner_index]["uid"] = uid
    assert results(resources, config)[1]["exception_aware_enrollment_passed"] is False


@pytest.mark.parametrize("mesh_mode", [None, "PERMISSIVE"])
def test_namespace_strict_override_does_not_replace_strict_mesh_baseline(scenario, mesh_mode):
    resources, config = scenario
    if mesh_mode is None:
        resources["peer_authentications"].pop(0)
    else:
        resources["peer_authentications"][0]["spec"]["mtls"]["mode"] = mesh_mode
    resources["peer_authentications"].append({
        "namespace": "bootstrap", "name": "default", "spec": {"mtls": {"mode": "STRICT"}},
    })
    payload, assessed = results(resources, config)
    assert any(row["check"] == "namespace_default" and row["passed"] for row in payload["mtls_checks"])
    assert assessed["exception_aware_enrollment_passed"] is False


def test_collects_controller_uids_and_writes_results_after_raw_observations(scenario, monkeypatch, tmp_path):
    resources, config = scenario
    controllers = {row["kind"]: row for row in resources.pop("workload_controllers")}
    monkeypatch.setattr(fetcher.source, "collect", lambda *_: {"resources": resources, "collection_errors": []})

    def kubectl(_context, command, *args):
        if command == "config":
            return "test-context"
        if command == "api-resources":
            return ""
        kind = {"deployments": "Deployment", "replicasets": "ReplicaSet"}.get(args[0])
        items = []
        if kind:
            row = controllers[kind]
            items.append({
                "kind": kind,
                "metadata": {"name": row["name"], "namespace": row["namespace"], "uid": row["uid"],
                             "ownerReferences": row.get("owner_references", [])},
                "spec": {"template": {"metadata": {"labels": row["labels"]}}},
            })
        return json.dumps({"items": items})

    monkeypatch.setattr(fetcher.source, "kubectl", kubectl)
    monkeypatch.setenv("ISTIO_COVERAGE_EXCEPTIONS", config)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    assert fetcher.main() == 0
    payload = json.loads((tmp_path / "k8s_istio_encryption_coverage_uds.json").read_text())
    assert [row["uid"] for row in payload["resources"]["workload_controllers"]] == ["deployment-uid", "rs-uid"]
    assert list(payload)[-2:] == ["exception_aware_enrollment_passed", "exception_aware_ports_passed"]
    assert payload["exception_aware_enrollment_passed"] is True
    assert payload["exception_aware_ports_passed"] is True


@pytest.mark.parametrize("field,replacement", [
    ("selector", {"matchLabels": {"app": "other"}}),
    ("mtls", {"mode": "PERMISSIVE"}),
    ("portLevelMtls", {"8443": {"mode": "DISABLE"}}),
    ("portLevelMtls", {"8443": {"mode": "PERMISSIVE"}, "9443": {"mode": "PERMISSIVE"}}),
])
def test_unapproved_port_fails(scenario, field, replacement):
    resources, config = scenario
    resources["peer_authentications"][1]["spec"][field] = replacement
    assert results(resources, config)[1]["exception_aware_ports_passed"] is False


def test_no_implicit_exceptions_or_partial_pass(scenario):
    for _, evaluation in (results(scenario[0], None), results(*scenario, errors=["denied"])):
        assert evaluation["exception_aware_enrollment_passed"] is False
        assert evaluation["exception_aware_ports_passed"] is False


def test_bad_configuration_fails_before_reads(monkeypatch):
    monkeypatch.setenv("ISTIO_COVERAGE_EXCEPTIONS", "{}")
    monkeypatch.setattr(fetcher.source, "kubectl", lambda *_: pytest.fail("unexpected Kubernetes read"))
    assert fetcher.main() == 1


def test_unrecognized_gateway_controller_remains_unverified(scenario):
    resources, _ = scenario
    resources["gateway_classes"] = [{"name": "edge", "spec": {"controllerName": "istio.io"}}]
    resources["gateway_api_gateways"] = [
        {"namespace": "bootstrap", "name": "edge", "spec": {"gatewayClassName": "edge"}},
    ]
    reported = fetcher.audit(resources)
    assert not reported["scope"]["gateway_exclusions"]
    assert reported["gateway_checks"][0]["tls13"] is False

"""Admission evidence derived from names in a single same-run snapshot."""

import importlib.util
import json
from pathlib import Path

import pytest


PATH = Path(__file__).resolve().parents[1] / "comparators/kubernetes/uds_admission_presence/fetcher.py"
SPEC = importlib.util.spec_from_file_location("uds_admission_presence", PATH)
admission = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(admission)
from comparator_inputs import COMPLETE, FAILED, ConfigError, Input, InputFile, Inputs, build_payload  # noqa: E402


NAMES = ["example-mesh-policy", "example-storage-policy"]
POLICIES, BINDINGS = admission.RESOURCES


def observation(kind, names, *, version="12"):
    return {
        "state": "OBSERVED" if names else "EMPTY_UNJUSTIFIED",
        "count": len(names),
        "list_resource_version": version,
        "items": [{"kind": kind, "metadata": {"name": name}, "spec": {"validationActions": ["Warn"]}} for name in names],
    }


def snapshot(*, policies=NAMES, bindings=NAMES):
    return {
        "resources": {
            POLICIES: observation(admission.RESOURCES[POLICIES], policies),
            BINDINGS: observation(admission.RESOURCES[BINDINGS], bindings),
        },
    }


def inputs(*payloads, state=COMPLETE):
    return Inputs({admission.INPUT: Input(
        admission.INPUT, state, files=[InputFile(Path("snapshot.json"), None, {}, payload) for payload in payloads],
    )})


@pytest.fixture(autouse=True)
def configure_names(monkeypatch):
    monkeypatch.setenv("KUBERNETES_EXPECTED_ADMISSION_NAMES", json.dumps(NAMES))


def test_exact_counts_and_output_contract(assert_summary_documented):
    observed = inputs(snapshot(policies=NAMES + ["other-policy"], bindings=NAMES + ["other-binding"]))
    results, summary = admission.check(observed)
    assert len(results) == summary["expected_resources"] == summary["matching_resources"] == 4
    assert summary["required_admission_policies_present"]
    assert_summary_documented("kubernetes/uds_admission_presence", build_payload(observed, results, summary)["summary"])


@pytest.mark.parametrize("resource", [POLICIES, BINDINGS])
def test_same_count_with_a_wrong_name_cannot_pass(resource):
    payload = snapshot()
    payload["resources"][resource] = observation(admission.RESOURCES[resource], [NAMES[0], "other"])
    results, summary = admission.check(inputs(payload))
    assert summary == {
        "required_admission_policies_present": False, "expected_resources": 4, "matching_resources": 3,
    }
    assert [row for row in results if not row["present"]] == [
        {"kind": admission.RESOURCES[resource], "name": NAMES[1], "present": False},
    ]


def test_failed_unrelated_read_preserves_name_counts_and_input_failure():
    observed = inputs(snapshot(), state=FAILED)
    results, summary = admission.check(observed)
    payload = build_payload(observed, results, summary)
    assert payload["summary"]["matching_resources"] == 4
    assert payload["summary"]["inputs_complete"] is False
    assert payload["metadata"]["partial_failure"] is True


@pytest.mark.parametrize("state", ["ERROR", "NOT_SERVED"])
def test_unavailable_admission_list_is_still_unknown(state):
    payload = snapshot()
    payload["resources"][BINDINGS] = {"state": state, "items": []}
    results, summary = admission.check(inputs(payload, state=FAILED))
    assert results == [] and summary == dict.fromkeys(admission.SUMMARY_KEYS)


def test_verified_empty_is_a_real_deficit():
    results, summary = admission.check(inputs(snapshot(bindings=[]), state=FAILED))
    assert len(results) == 4
    assert summary["matching_resources"] == 2
    assert not summary["required_admission_policies_present"]


@pytest.mark.parametrize("observation_update", [
    {"list_resource_version": ""},
    {"count": 3},
    {"items": [{"kind": "Pod", "metadata": {"name": NAMES[0]}}], "count": 1},
])
def test_malformed_list_fails_with_no_count(observation_update):
    payload = snapshot()
    payload["resources"][BINDINGS].update(observation_update)
    with pytest.raises(ValueError, match="ValidatingAdmissionPolicyBinding"):
        admission.check(inputs(payload))


@pytest.mark.parametrize("raw", ["", "[]", "{}", '["same", "same"]', '[" "]', "[123]"])
def test_invalid_expected_names_fail_with_no_summary(raw, monkeypatch):
    monkeypatch.setenv("KUBERNETES_EXPECTED_ADMISSION_NAMES", raw)
    with pytest.raises(ConfigError) as failure:
        admission.check(inputs(snapshot()))
    assert failure.value.summary == dict.fromkeys(admission.SUMMARY_KEYS)


def test_multiple_cluster_snapshots_require_separate_runs():
    with pytest.raises(ConfigError, match="one cluster snapshot"):
        admission.check(inputs(snapshot(), snapshot()))

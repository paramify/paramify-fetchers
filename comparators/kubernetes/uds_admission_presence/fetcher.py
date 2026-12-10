"""Check declared admission policy and binding names from a same-run snapshot."""

import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from comparator_inputs import ConfigError, run  # noqa: E402

INPUT = "kubernetes_uds_runtime_snapshot"
OUTPUT = "kubernetes_uds_admission_presence.json"
RESOURCES = {
    "validatingadmissionpolicies.admissionregistration.k8s.io": "ValidatingAdmissionPolicy",
    "validatingadmissionpolicybindings.admissionregistration.k8s.io": "ValidatingAdmissionPolicyBinding",
}
SUMMARY_KEYS = ("required_admission_policies_present", "expected_resources", "matching_resources")


def expected_names(raw):
    message = "expected_names must be a nonempty JSON array of unique Kubernetes names"
    try:
        names = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(message, [], dict.fromkeys(SUMMARY_KEYS)) from exc
    if (not isinstance(names, list) or not names
            or not all(isinstance(name, str) and name and name == name.strip() for name in names)
            or len(set(names)) != len(names)):
        raise ConfigError(message, [], dict.fromkeys(SUMMARY_KEYS))
    return names


def observed_names(observation, kind):
    items = observation.get("items")
    version = observation.get("list_resource_version")
    count = observation.get("count")
    if (not isinstance(items, list) or type(count) is not int or count != len(items)
            or not isinstance(version, str) or not version.strip()
            or observation.get("state") != ("OBSERVED" if items else "EMPTY_UNJUSTIFIED")):
        raise ValueError(f"Unavailable or incomplete list for {kind}")

    names = set()
    for item in items:
        name = item.get("metadata", {}).get("name")
        if item.get("kind") != kind or not isinstance(name, str) or not name or name in names:
            raise ValueError(f"Unexpected kind or repeated or missing name in {kind} list")
        names.add(name)
    return names


def check(inputs):
    payloads = inputs[INPUT].payloads
    if len(payloads) != 1:
        raise ConfigError("Run the admission comparison with one cluster snapshot", [], dict.fromkeys(SUMMARY_KEYS))
    expected = expected_names(os.environ.get("KUBERNETES_EXPECTED_ADMISSION_NAMES", ""))
    resources = payloads[0].get("resources", {})
    if not inputs.complete and any(
            resources.get(resource, {}).get("state") in (None, "ERROR", "NOT_SERVED")
            for resource in RESOURCES):
        return [], dict.fromkeys(SUMMARY_KEYS)

    results = []
    for resource, kind in RESOURCES.items():
        present = observed_names(resources.get(resource, {}), kind)
        results.extend({"kind": kind, "name": name, "present": name in present} for name in expected)
    matched = sum(result["present"] for result in results)
    return results, {
        "required_admission_policies_present": matched == len(results),
        "expected_resources": len(results),
        "matching_resources": matched,
    }


if __name__ == "__main__":
    raise SystemExit(run(check, output=OUTPUT, summary_keys=SUMMARY_KEYS))

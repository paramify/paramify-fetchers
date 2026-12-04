"""Evaluate exact, customer-supplied exceptions against observed Istio facts."""

import json
import re


def labels(value):
    return isinstance(value, dict) and bool(value) and all(
        isinstance(key, str) and bool(key) and isinstance(item, str)
        for key, item in value.items()
    )


def parse_policy(text):
    if text is None:
        return {}, {}
    policy = json.loads(text)
    if not isinstance(policy, dict) or set(policy) != {"workload_exceptions", "port_exceptions"}:
        raise ValueError("Exception policy requires workload_exceptions and port_exceptions")
    workloads, ports = {}, {}
    for key in policy:
        if not isinstance(policy[key], list):
            raise ValueError(f"{key} must be a list")
    for entry in policy["workload_exceptions"]:
        if (not isinstance(entry, dict) or set(entry) != {"namespace", "deployment", "labels"}
                or not all(isinstance(entry[key], str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", entry[key])
                           for key in ("namespace", "deployment"))
                or not labels(entry["labels"]) or entry["namespace"] in workloads):
            raise ValueError("Each workload exception needs a distinct exact namespace, deployment and labels")
        workloads[entry["namespace"]] = entry
    for entry in policy["port_exceptions"]:
        if (not isinstance(entry, dict) or set(entry) != {"namespace", "policy", "port", "selector"}
                or not all(isinstance(entry[key], str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", entry[key])
                           for key in ("namespace", "policy"))
                or type(entry["port"]) is not int or not 1 <= entry["port"] <= 65535
                or not labels(entry["selector"])):
            raise ValueError("Each port exception needs an exact namespace, policy, port and selector")
        identity = (entry["namespace"], entry["policy"])
        if identity in ports:
            raise ValueError("A policy can have only one port exception")
        ports[identity] = entry
    return workloads, ports


def controlled_by(subject, controller):
    uid = controller.get("uid")
    if not isinstance(uid, str) or not uid:
        return False
    owners = [owner for owner in subject.get("owner_references", []) if owner.get("controller") is True]
    return len(owners) == 1 and all(owners[0].get(key) == value for key, value in (
        ("apiVersion", "apps/v1"), ("kind", controller["kind"]), ("name", controller["name"]), ("uid", uid),
    ))


def workload_subjects(payload, configured):
    """Build exact approved subject identities from the observed owner chain."""
    if payload["scope"]["mesh_default_mtls_mode"] != "STRICT":
        return set()
    resources = payload["resources"]
    controllers = resources["workload_controllers"]
    strict_namespaces = {
        row["namespace"] for row in payload["mtls_checks"]
        if row["check"] == "namespace_default" and row["mode"] == "STRICT" and row["passed"] is True
    }
    allowed = set()
    for namespace, entry in configured.items():
        deployment = entry["deployment"]

        def matches(subject):
            return (subject["namespace"] == namespace and subject.get("host_network") is False
                    and all(subject.get("labels", {}).get(key) == value for key, value in entry["labels"].items()))

        roots = [row for row in controllers if row["kind"] == "Deployment" and row["name"] == deployment
                 and matches(row) and not any(owner.get("controller") is True
                                             for owner in row.get("owner_references", []))]
        if len(roots) != 1 or not roots[0].get("uid") or namespace not in strict_namespaces:
            continue
        allowed.update({(namespace, "Namespace", namespace, "namespace_enrollment"),
                        (namespace, "Deployment", deployment, "workload_enrollment")})
        replicasets = [row for row in controllers if row["kind"] == "ReplicaSet" and matches(row)
                       and row.get("uid") and controlled_by(row, roots[0])]
        allowed.update((namespace, "ReplicaSet", row["name"], "workload_enrollment") for row in replicasets)
        for pod in resources["pods"]:
            if matches(pod) and any(controlled_by(pod, row) for row in replicasets):
                allowed.add((namespace, "Pod", pod["name"], "mesh_capture"))
    return allowed


def assess(payload, policy):
    """Preserve raw findings and add pass/fail for unapproved observations."""
    workloads, ports = policy
    resources = payload["resources"]
    complete = not payload["collection_errors"] and bool(payload["summary"]["expected_namespaces"])
    allowed = workload_subjects(payload, workloads) if complete else set()
    enrollment = payload["enrollment_checks"]
    enrollment_failures = [row for row in enrollment if row.get("passed") is not True]
    matched_enrollment = [
        row for row in enrollment_failures if row.get("passed") is False and row.get("host_network") is False
        and (row["namespace"], row["kind"], row["name"], row["check"]) in allowed
    ]
    policies = {(row["namespace"], row["name"]): row["spec"] for row in resources["peer_authentications"]}
    mtls = payload["mtls_checks"]
    port_failures = [row for row in mtls if row["check"] == "port_mode" and row.get("passed") is not True]
    matched_ports = []
    for row in port_failures:
        identity = (row["namespace"], row["policy"])
        exception = ports.get(identity)
        if complete and exception is not None and row.get("passed") is False and row["mode"] == "PERMISSIVE":
            port = str(exception["port"])
            expected = {
                "mtls": {"mode": "STRICT"},
                "portLevelMtls": {port: {"mode": "PERMISSIVE"}},
                "selector": {"matchLabels": exception["selector"]},
            }
            if row["port"] == port and policies.get(identity) == expected:
                matched_ports.append(row)
    return {
        "exception_assessment": {
            "configured_workloads": list(workloads.values()),
            "configured_ports": list(ports.values()),
            "matched_enrollment": matched_enrollment,
            "matched_ports": matched_ports,
            "unapproved_enrollment": [row for row in enrollment_failures if row not in matched_enrollment],
            "unapproved_ports": [row for row in port_failures if row not in matched_ports],
        },
        # Keep these flags last so text Validators can locate them at the end of the native envelope.
        "exception_aware_enrollment_passed": complete and bool(enrollment)
        and len(enrollment_failures) == len(matched_enrollment),
        "exception_aware_ports_passed": complete and any(row["check"] == "namespace_default" for row in mtls)
        and len(port_failures) == len(matched_ports),
    }

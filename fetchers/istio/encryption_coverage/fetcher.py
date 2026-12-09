#!/usr/bin/env python3
"""Conservative configuration coverage audit, without active traffic probes."""

import importlib.util
import json
import os
import sys
from pathlib import Path

# Load the local read-only collector and minimal resource projections.
SOURCE = Path(__file__).resolve().with_name("_collector.py")
SPEC = importlib.util.spec_from_file_location("istio_coverage_collector", SOURCE)
source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(source)
report_failure = source.report_failure
EXCEPTION_SPEC = importlib.util.spec_from_file_location("istio_coverage_exceptions", SOURCE.with_name("_exceptions.py"))
exceptions = importlib.util.module_from_spec(EXCEPTION_SPEC)
EXCEPTION_SPEC.loader.exec_module(exceptions)


def enrollment_fact(namespace, kind, name, passed, check, workload=None):
    """Flat scalar observations allow regex validators to inspect each subject."""
    workload = workload or {}
    owners = [o for o in workload.get("owner_references", []) if o.get("controller") is True]
    owner = owners[0] if len(owners) == 1 else {}
    return {
        "namespace": namespace, "kind": kind, "name": name, "check": check,
        "app": workload.get("labels", {}).get("app", ""),
        "owner_api_version": owner.get("apiVersion", ""),
        "owner_kind": owner.get("kind", ""), "owner_name": owner.get("name", ""),
        "owner_controller": owner.get("controller", False),
        "host_network": bool(workload.get("host_network", False)), "passed": bool(passed),
    }


def inherited_mode(policy, inherited):
    mode = policy["spec"].get("mtls", {}).get("mode", "UNSET")
    return inherited if mode == "UNSET" else mode


def mesh_default_mode(policies, root):
    defaults = [p for p in policies if p["namespace"] == root and not p["spec"].get("selector")]
    return inherited_mode(defaults[0], "PERMISSIVE") if len(defaults) == 1 else "UNKNOWN"


def namespace_posture(namespace, policies, root, mesh_mode):
    """Report unconditional defaults, policy modes, and all weakening port overrides."""
    mode = mesh_mode
    local = [p for p in policies if p["namespace"] == namespace]
    ns_defaults = [p for p in local if not p["spec"].get("selector")]
    if namespace != root and ns_defaults:
        mode = inherited_mode(ns_defaults[0], mode) if len(ns_defaults) == 1 else "UNKNOWN"
    reasons = []
    facts = []

    def record(check, effective, policy=None, port=""):
        policy = policy or {"name": "", "spec": {}}
        spec = policy["spec"]
        selector = spec.get("selector", {}).get("matchLabels", {})
        facts.append({
            "namespace": namespace, "policy": policy["name"], "check": check,
            "port": str(port), "mode": effective,
            "policy_default_mode": spec.get("mtls", {}).get("mode", "UNSET"),
            "selector_app": selector.get("app", ""), "selector_label_count": len(selector),
            "passed": effective == "STRICT",
        })

    record("namespace_default", mode)
    if mode != "STRICT":
        reasons.append(f"Namespace default is {mode}, not STRICT")
    for policy in local:
        effective = inherited_mode(policy, mode)
        record("policy_mode", effective, policy)
        if effective != "STRICT":
            reasons.append(f"{policy['name']}: policy mode {effective}")
        for port, settings in policy["spec"].get("portLevelMtls", {}).items():
            port_mode = settings.get("mode", "UNSET")
            port_mode = effective if port_mode == "UNSET" else port_mode
            record("port_mode", port_mode, policy, port)
            if port_mode != "STRICT":
                reasons.append(f"{policy['name']}: port {port} is {port_mode}")
    return {"namespace": namespace, "default_mode": mode, "strict": not reasons,
            "gaps": reasons, "mtls_checks": facts}


def covers(secure, plain):
    """Conservative containment of Istio namespace/hostname wildcard patterns."""
    def split(value):
        return value.split("/", 1) if "/" in value else ["*", value]
    secure_ns, secure_host = split(secure)
    plain_ns, plain_host = split(plain)
    if secure_ns != "*" and secure_ns != plain_ns:
        return False
    if secure_host == "*" or secure_host == plain_host:
        return True
    if secure_host.startswith("*."):
        suffix = secure_host[1:]
        return plain_host.endswith(suffix)
    return False


def gateway_posture(gateway):
    servers = gateway["spec"].get("servers", [])
    https = [s for s in servers if s.get("port", {}).get("protocol") == "HTTPS"]
    tls_gaps = []
    redirect_gaps = []
    if not https:
        tls_gaps.append("No HTTPS listener")
        redirect_gaps.append("No HTTPS listener to receive redirects")
    if not gateway["spec"].get("selector"):
        tls_gaps.append("No explicit gateway workload selector")
    secure_hosts = [host for s in https if s.get("port", {}).get("number") == 443
                    for host in s.get("hosts", [])]
    for index, server in enumerate(servers):
        port = server.get("port", {})
        tls = server.get("tls", {})
        protocol = port.get("protocol")
        label = f"Listener {port.get('name', index)}"
        if protocol == "HTTPS":
            if (tls.get("minProtocolVersion") != "TLSV1_3"
                    or tls.get("mode") not in {"SIMPLE", "MUTUAL", "OPTIONAL_MUTUAL"}
                    or not (tls.get("credentialName") or
                            (tls.get("serverCertificate") and tls.get("privateKey")))
                    or not server.get("hosts")):
                tls_gaps.append(f"{label}: requires TLSV1_3, terminating TLS, certificate configuration, and hosts")
        elif protocol in {"HTTP", "HTTP2"}:
            if tls.get("httpsRedirect") is not True:
                redirect_gaps.append(f"{label}: HTTP does not redirect to HTTPS")
            if not server.get("hosts") or any(
                    not any(covers(secure, host) for secure in secure_hosts)
                    for host in server.get("hosts", [])):
                redirect_gaps.append(f"{label}: hosts lack matching HTTPS listener on port 443")
        else:
            # TCP/TLS passthrough cannot prove TLS protocol minimum from this object.
            tls_gaps.append(f"{label}: unsupported protocol {protocol}; encryption cannot be established")
    return {"namespace": gateway["namespace"], "name": gateway["name"],
            "tls13": not tls_gaps, "http_redirects": not redirect_gaps,
            "tls_gaps": tls_gaps, "redirect_gaps": redirect_gaps}


def audit(resources, required=(), excluded=(), required_gateways=(), root_fallback="istio-system"):
    root = resources["mesh_config"].get("rootNamespace") or root_fallback
    policies = resources["peer_authentications"]
    mesh_mode = mesh_default_mode(policies, root)
    excluded = set(excluded) | {root, "kube-system", "kube-public", "kube-node-lease"}
    ns_objects = {n["name"]: n for n in resources["namespaces"]}
    running = [p for p in resources["pods"] if p["phase"] == "Running"]
    controllers = resources.get("workload_controllers", [])
    mesh_labeled = {name for name, ns in ns_objects.items() if (
        ns["labels"].get("istio.io/dataplane-mode") == "ambient"
        or ns["labels"].get("istio-injection") == "enabled"
        or (ns["labels"].get("istio.io/rev") and ns["labels"].get("istio-injection") != "disabled"))}
    discovered = mesh_labeled | {p["namespace"] for p in running} | {c["namespace"] for c in controllers}
    expected = (discovered - excluded) | set(required)
    namespace_checks = []
    for name in sorted(expected):
        check = namespace_posture(name, policies, root, mesh_mode)
        labels = ns_objects.get(name, {}).get("labels", {})
        labeled = name in mesh_labeled
        ns_pods = [p for p in running if p["namespace"] == name]
        ns_controllers = [c for c in controllers if c["namespace"] == name]
        enrollment_gaps = []
        enrollment_checks = [enrollment_fact(name, "Namespace", name, name in ns_objects, "namespace_exists")]
        if name not in ns_objects:
            check["gaps"].append("Required namespace does not exist")
            check["strict"] = False
            check["mtls_checks"].append({"namespace": name, "policy": "", "check": "namespace_exists",
                                         "port": "", "mode": "UNKNOWN", "policy_default_mode": "UNSET",
                                         "selector_app": "", "selector_label_count": 0, "passed": False})
            enrollment_gaps.append("Required namespace does not exist")
        templates_enrolled = bool(ns_controllers) and all(
            c.get("has_istio_proxy") or c.get("labels", {}).get("istio.io/rev")
            or c.get("labels", {}).get("sidecar.istio.io/inject") == "true"
            or c.get("annotations", {}).get("sidecar.istio.io/inject") == "true"
            for c in ns_controllers)
        namespace_enrolled = labeled or templates_enrolled or (bool(ns_pods) and not ns_controllers)
        enrollment_checks.append(enrollment_fact(name, "Namespace", name, namespace_enrolled, "namespace_enrollment"))
        if not namespace_enrolled:
            enrollment_gaps.append("No namespace mesh enrollment label (future/controller workloads uncovered)")
        for pod in ns_pods:
            captured = not pod.get("host_network") and (pod["ambient_redirection"] == "enabled" or pod["has_istio_proxy"])
            enrollment_checks.append(enrollment_fact(name, "Pod", pod["name"], captured, "mesh_capture", pod))
            if not captured:
                enrollment_gaps.append(f"Pod {pod['name']}: not captured by mesh or uses host networking")
        for controller in ns_controllers:
            annotations = controller.get("annotations", {})
            template_labels = controller.get("labels", {})
            sidecar_disabled = (annotations.get("sidecar.istio.io/inject") == "false"
                                or template_labels.get("sidecar.istio.io/inject") == "false")
            capture_disabled = ((sidecar_disabled and labels.get("istio.io/dataplane-mode") != "ambient")
                                or template_labels.get("istio.io/dataplane-mode") == "none")
            template_enrolled = (labeled or controller.get("has_istio_proxy")
                                 or template_labels.get("istio.io/rev")
                                 or template_labels.get("sidecar.istio.io/inject") == "true"
                                 or annotations.get("sidecar.istio.io/inject") == "true")
            captured = not controller.get("host_network") and (controller.get("has_istio_proxy") or not capture_disabled)
            enrollment_checks.append(enrollment_fact(name, controller["kind"], controller["name"],
                                                       template_enrolled and captured, "workload_enrollment", controller))
            if not template_enrolled:
                enrollment_gaps.append(f"{controller['kind']}/{controller['name']}: no mesh enrollment")
            if not captured:
                enrollment_gaps.append(f"{controller['kind']}/{controller['name']}: template opts out of mesh or uses host networking")
        check.update(enrolled=not enrollment_gaps, enrollment_gaps=enrollment_gaps,
                     enrollment_checks=enrollment_checks,
                     enrollment_labels={k: v for k, v in labels.items() if k.startswith("istio")},
                     running_pods=len(ns_pods))
        namespace_checks.append(check)
    enrollment_facts = [fact for n in namespace_checks for fact in n.pop("enrollment_checks")]
    mtls_facts = [fact for n in namespace_checks for fact in n.pop("mtls_checks")]
    gateway_checks = [gateway_posture(g) for g in resources["gateways"]]
    known_gateways = {(g["namespace"], g["name"]) for g in resources["gateways"]
                     + resources.get("gateway_api_gateways", [])}
    for identifier in required_gateways:
        parts = identifier.split("/")
        if len(parts) != 2 or not all(parts):
            raise ValueError("Required gateway identifiers must be namespace/name")
        if tuple(parts) not in known_gateways:
            reason = "Required gateway configuration does not exist"
            gateway_checks.append({"namespace": parts[0], "name": parts[1], "tls13": False,
                                   "http_redirects": False, "tls_gaps": [reason], "redirect_gaps": [reason]})
    exclusions = []
    classes = {g["name"]: g["spec"].get("controllerName", "") for g in resources.get("gateway_classes", [])}
    for gateway in resources.get("gateway_api_gateways", []):
        class_name = gateway["spec"].get("gatewayClassName")
        controller = classes.get(class_name)
        controller_domain, separator, controller_name = (controller or "").partition("/")
        if separator and controller_name and controller_domain != "istio.io":
            exclusions.append({"gateway": gateway, "reason": "GatewayClass belongs to another controller"})
            continue
        listeners = gateway["spec"].get("listeners", [])
        if (controller == "istio.io/mesh-controller" and listeners
                and all(listener.get("protocol") == "HBONE" for listener in listeners)):
            exclusions.append({"gateway": gateway, "reason": "Internal HBONE waypoint, not an HTTPS ingress gateway"})
            continue
        reason = "Gateway API TLS minimum/route redirects are not verified by this collector"
        gateway_checks.append({"namespace": gateway["namespace"], "name": gateway["name"],
                               "tls13": False, "http_redirects": False,
                               "tls_gaps": [reason], "redirect_gaps": [reason]})
    return {
        "summary": {
            "all_expected_namespaces_strict": bool(namespace_checks) and all(n["strict"] for n in namespace_checks),
            "all_expected_namespaces_enrolled": bool(namespace_checks) and all(n["enrolled"] for n in namespace_checks),
            "all_gateways_tls13": bool(gateway_checks) and all(g["tls13"] for g in gateway_checks),
            "all_gateways_http_redirects": bool(gateway_checks) and all(g["http_redirects"] for g in gateway_checks),
            "expected_namespaces": len(namespace_checks), "audited_gateways": len(gateway_checks),
        },
        "namespace_checks": namespace_checks, "gateway_checks": gateway_checks,
        "enrollment_checks": enrollment_facts,
        "mtls_checks": mtls_facts,
        "scope": {"required_namespaces": sorted(required), "required_gateways": sorted(required_gateways),
                  "excluded_namespaces": sorted(excluded),
                  "excluded_discovered_namespaces": sorted(discovered & excluded - set(required)),
                  "gateway_exclusions": exclusions, "mesh_root_namespace": root,
                  "mesh_default_mtls_mode": mesh_mode},
    }


def collect(context, settings, required, excluded, required_gateways=()):
    payload = source.collect(context, settings)
    resources = payload["resources"]
    errors = payload["collection_errors"]
    resources["workload_controllers"] = []
    for kind in ("deployments", "statefulsets", "daemonsets", "jobs", "cronjobs", "replicasets", "replicationcontrollers"):
        try:
            items = json.loads(source.kubectl(context, "get", kind, "-A", "-o", "json"))["items"]
            for item in items:
                spec = item["spec"]["jobTemplate"]["spec"] if kind == "cronjobs" else item["spec"]
                template = spec["template"]
                meta = template.get("metadata", {})
                resources["workload_controllers"].append({
                    "name": item["metadata"]["name"], "namespace": item["metadata"]["namespace"],
                    "uid": item["metadata"].get("uid"),
                    "kind": item["kind"], "labels": meta.get("labels", {}),
                    "owner_references": item["metadata"].get("ownerReferences", []),
                    "annotations": {k: v for k, v in meta.get("annotations", {}).items()
                                    if k == "sidecar.istio.io/inject"},
                    "has_istio_proxy": any(c.get("name") == "istio-proxy"
                                           for c in template.get("spec", {}).get("containers", [])),
                    "host_network": template.get("spec", {}).get("hostNetwork", False)})
        except (RuntimeError, OSError, ValueError, KeyError, source.subprocess.TimeoutExpired) as exc:
            errors.append(f"{kind}: {exc}")
    try:
        installed = source.kubectl(context, "api-resources", "--api-group=gateway.networking.k8s.io", "-o", "name").splitlines()
        for key, resource in (("gateway_classes", "gatewayclasses"), ("gateway_api_gateways", "gateways")):
            full = f"{resource}.gateway.networking.k8s.io"
            resources[key] = [source.project(i) for i in json.loads(
                source.kubectl(context, "get", full, "-A", "-o", "json"))["items"]] if full in installed else []
    except (RuntimeError, OSError, ValueError, KeyError, source.subprocess.TimeoutExpired) as exc:
        errors.append(f"Gateway API discovery/collection: {exc}")
    coverage = audit(resources, required, excluded, required_gateways,
                     root_fallback=settings.get("root_namespace") or settings["istio_namespace"])
    if errors:
        for key, value in coverage["summary"].items():
            if isinstance(value, bool):
                coverage["summary"][key] = None
    payload.update(coverage)
    payload["limitations"] = [
        "Configuration coverage only: no TLS handshake, certificate validation, or plaintext rejection probes.",
        "Defaults audit application namespaces with running pods, controllers, or mesh labels; explicit required namespaces extend discovery. System exclusions are recorded.",
        "Raw summary flags and per-subject checks are unconditional. Exception results are separate. Webhook HTTPS and certificate validity are not verified.",
        "Every weakening PeerAuthentication override fails namespace coverage, including dormant selectors; ambiguous defaults fail conservatively.",
        "Kubernetes Gateway API ingress configurations are reported as unverified gaps; internal Istio HBONE waypoints and other known controllers are recorded as exclusions.",
        "No claim for egress encryption, UDP, or local application-to-proxy hops."]
    return payload


def main():
    try:
        policy = exceptions.parse_policy(os.environ.get("ISTIO_COVERAGE_EXCEPTIONS"))
        context = (os.environ.get("ISTIO_KUBE_CONTEXT") or "").strip()
        if not context:
            context = source.kubectl(None, "config", "current-context").strip()
        if not context:
            raise ValueError("No kubeconfig context selected")
        settings = {
            "istio_namespace": (os.environ.get("ISTIO_CONTROL_PLANE_NAMESPACE") or "").strip() or "istio-system",
            "mesh_configmap": (os.environ.get("ISTIO_MESH_CONFIGMAP") or "").strip() or "istio",
            "root_namespace": (os.environ.get("ISTIO_ROOT_NAMESPACE") or "").strip() or None,
        }
        payload = collect(context, settings, [], [])
        assessment = exceptions.assess(payload, policy)
        summary = payload.pop("summary")
        summary.update(assessment.pop("summary"))
        payload.update(assessment)
        # Keep the observed summary last so text Validators can bind to the payload boundary.
        payload["summary"] = summary
        output = Path(os.environ.get("EVIDENCE_DIR", "./evidence")) / "istio_encryption_coverage.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, indent=2) + "\n")
        if payload["collection_errors"]:
            report_failure("; ".join(payload["collection_errors"]), "partial_failure")
            return 1
    except Exception as exc:
        report_failure(str(exc))
        return 1
    print(f"Evidence saved to {output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

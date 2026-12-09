"""Conservative configuration evidence for Kubernetes and Istio ingress isolation."""

from collections import defaultdict
from ipaddress import ip_network


def dry_run(policy):
    value = ((policy.get("metadata") or {}).get("annotations") or {}).get("istio.io/dry-run")
    return str(value) in ("1", "t", "T", "true", "TRUE", "True")


def _ref(resource):
    return f"{resource['metadata']['namespace']}/{resource['metadata']['name']}"


def _by_namespace(items):
    grouped = defaultdict(list)
    for item in items:
        grouped[item["metadata"]["namespace"]].append(item)
    return grouped


def _matches(selector, labels):
    if any(labels.get(key) != value for key, value in selector.get("matchLabels", {}).items()):
        return False
    for expr in selector.get("matchExpressions", []):
        key, op = expr["key"], expr["operator"]
        values = expr.get("values", [])
        if not {"In": key in labels and labels.get(key) in values,
                "NotIn": labels.get(key) not in values,
                "Exists": key in labels,
                "DoesNotExist": key not in labels}.get(op, False):
            return False
    return True


def _all_namespaces(selector):
    return not selector.get("matchLabels") and all(
        e["key"] == "kubernetes.io/metadata.name" and e["operator"] == "Exists"
        for e in selector.get("matchExpressions", [])
    )


def _any_cidr(value):
    return ip_network(value, strict=False).prefixlen == 0


def _any_kubernetes_source(rule):
    peers = rule.get("from") or [{}]
    return any(not peer or ("ipBlock" in peer and _any_cidr(peer["ipBlock"]["cidr"]))
               or ("namespaceSelector" in peer and _all_namespaces(peer["namespaceSelector"])
                   and not peer.get("podSelector", {}).get("matchLabels")
                   and not peer.get("podSelector", {}).get("matchExpressions"))
               for peer in peers)


def _any_kubernetes_port(rule):
    return any("port" not in port for port in rule.get("ports") or [{}])


def _scoped_istio_source(source):
    for key in ("namespaces", "principals", "serviceAccounts"):
        values = source.get(key) or []
        if values and all(value and "*" not in value for value in values):
            return True
    ips = source.get("ipBlocks") or []
    return bool(ips and all(not _any_cidr(ip) for ip in ips))


def _any_istio_source(rule):
    return any(not _scoped_istio_source(entry.get("source") or {}) for entry in rule.get("from") or [{}])


def _policy_spec(policy):
    return policy.get("spec") or {}


def _targets_workload(spec):
    return not (spec.get("targetRef") or spec.get("targetRefs") or spec.get("provider"))


def _namespace_wide(selector):
    return not any(selector.values())


def _kubernetes_ingress(policy):
    # The Kubernetes API defaults policyTypes to include Ingress if omitted.
    return "Ingress" in policy["spec"].get("policyTypes", ["Ingress"])


def _mesh_enrollment(pod):
    meta, spec = pod["metadata"], pod.get("spec") or {}
    annotations = meta.get("annotations") or {}
    if annotations.get("ambient.istio.io/redirection") == "enabled":
        return "ambient"
    if annotations.get("sidecar.istio.io/status") and any(
            container["name"] == "istio-proxy"
            for container in (spec.get("containers") or []) + (spec.get("initContainers") or [])):
        return "sidecar"
    return None


def _denies_other_mesh_sources(deny_rules, ingress, mode):
    # A finite, source-restricted Kubernetes allowlist handles plaintext peers.
    # A complementary DENY must cover every admitted application port and every
    # authenticated mesh source outside its exact principal exemptions.
    ports = set()
    for rule in ingress:
        if _any_kubernetes_source(rule) or not rule.get("ports"):
            return False
        for port in rule["ports"]:
            value = port.get("port")
            if not isinstance(value, int) or port.get("endPort") or port.get("protocol", "TCP") != "TCP":
                return False
            ports.add(str(value))
    if mode == "ambient":
        ports.discard("15008")  # ztunnel's HBONE transport, not an application port
    if not ports:
        return False
    covered = set()
    for rule in deny_rules:
        sources = rule.get("from") or []
        if set(rule) - {"from", "to"} or len(sources) != 1 or set(sources[0]) != {"source"}:
            continue
        source = sources[0]["source"]
        if (set(source) - {"principals", "notPrincipals"} or source.get("principals") != ["*"]
                or any(not principal or "*" in principal for principal in source.get("notPrincipals", []))):
            continue
        if not rule.get("to"):
            return True
        for entry in rule["to"]:
            operation = entry.get("operation") or {}
            if set(entry) == {"operation"} and set(operation) == {"ports"}:
                covered.update(operation["ports"])
    return ports <= covered


def assess_ingress(namespaces, pods, network_policies, authorization_policies, root):
    """Observe pod and namespace ingress boundaries. A missing read is handled by the caller."""
    live_pods = _by_namespace(
        pod for pod in pods if (pod.get("status") or {}).get("phase") not in ("Succeeded", "Failed")
    )
    k8s = _by_namespace(policy for policy in network_policies if _kubernetes_ingress(policy))
    istio = _by_namespace(policy for policy in authorization_policies if not dry_run(policy))
    rows, broad_kube, broad_istio = [], set(), set()
    for namespace in sorted(namespaces):
        kube = k8s[namespace]
        mesh = istio[root] + istio[namespace] if namespace != root else istio[root]
        allows = [policy for policy in mesh if policy["spec"].get("action", "ALLOW") == "ALLOW"]
        work = live_pods[namespace]
        broad_kube.update(_ref(p) for p in kube
                          if any(_any_kubernetes_source(rule) for rule in _policy_spec(p).get("ingress", [])))
        broad_istio.update(_ref(p) for p in allows
                           if any(_any_istio_source(rule) for rule in _policy_spec(p).get("rules", [])))
        # A broad Service/waypoint allow may reopen traffic upstream of a
        # workload selector. Keep it as an unresolved boundary, including on
        # an empty namespace, instead of inferring the target from pod labels.
        unknown_target = any(
            not _targets_workload(_policy_spec(p)) and
            any(_any_istio_source(rule) for rule in _policy_spec(p).get("rules", []))
            for p in allows
        )
        gaps = []
        for pod in work or [None]:
            labels = pod["metadata"].get("labels", {}) if pod else {}
            kube_rules = [p for p in kube if (_matches(_policy_spec(p).get("podSelector", {}), labels) if pod
                          else _namespace_wide(_policy_spec(p).get("podSelector", {})))]
            ingress = [rule for p in kube_rules for rule in _policy_spec(p).get("ingress", [])]
            relevant = [_policy_spec(p) for p in mesh if _targets_workload(_policy_spec(p)) and (
                _matches(_policy_spec(p).get("selector", {}), labels) if pod
                else _namespace_wide(_policy_spec(p).get("selector", {}))
            )]
            matching_allows = [p for p in relevant if (p.get("action") or "ALLOW") == "ALLOW"]
            matching_denies = [rule for p in relevant if p.get("action") == "DENY" for rule in p.get("rules", [])]
            open_istio = any(_any_istio_source(rule) for p in matching_allows for rule in p.get("rules", []))
            mode = _mesh_enrollment(pod) if pod else None
            reasons = []
            if pod and (not mode or (pod.get("spec") or {}).get("hostNetwork")):
                reasons.append("pod_mesh_enforcement_unverified")
            if not kube_rules:
                reasons.append("no_kubernetes_ingress_policy")
            if any(_any_kubernetes_source(rule) and _any_kubernetes_port(rule) for rule in ingress):
                reasons.append("unrestricted_kubernetes_ingress")
            if unknown_target:
                reasons.append("broad_istio_target_boundary_unverified")
            if open_istio:
                reasons.append("unrestricted_istio_source")
            elif not matching_allows and not (pod and _denies_other_mesh_sources(matching_denies, ingress, mode)):
                reasons.append("no_scoped_istio_workload_boundary")
            if reasons:
                gaps.append({"pod": pod["metadata"]["name"] if pod else None, "reasons": reasons})
        rows.append({"namespace": namespace, "active_pods": len(work), "gaps": gaps})
    return rows, sorted(broad_kube), sorted(broad_istio)

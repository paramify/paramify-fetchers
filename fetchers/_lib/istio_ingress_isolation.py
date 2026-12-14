"""Conservative configuration evidence for Kubernetes and Istio ingress isolation."""

from collections import defaultdict
from ipaddress import ip_network


GATEWAY_GROUP = "gateway.networking.k8s.io"
GATEWAY_NAME = f"{GATEWAY_GROUP}/gateway-name"
GATEWAY_CLASS = f"{GATEWAY_GROUP}/gateway-class-name"


def needs_waypoint_reads(pods, policies):
    return any(pod["metadata"].get("labels", {}).get(GATEWAY_CLASS) == "istio-waypoint" for pod in pods) or any(
        ref.get("group") == GATEWAY_GROUP and ref.get("kind") == "Gateway"
        for policy in policies for ref in _targets(_policy_spec(policy))
    )


def _targets(spec):
    return spec.get("targetRefs") or ([spec["targetRef"]] if spec.get("targetRef") else [])


def _namespace_name(resource):
    meta = resource["metadata"]
    return meta["namespace"], meta["name"]


def _owner(resource, group, kind, *, controller=True):
    refs = [ref for ref in resource["metadata"].get("ownerReferences") or []
            if ref.get("kind") == kind and ref.get("apiVersion", "").split("/")[0] == group
            and (not controller or ref.get("controller") is True) and ref.get("uid")]
    return refs[0]["uid"] if len(refs) == 1 else None


def _current_conditions(status, generation, types):
    return generation is not None and set(types) <= {
        cond["type"] for cond in status.get("conditions", [])
        if cond.get("status") == "True" and cond.get("observedGeneration") == generation
    }


def _programmed_gateway(gateway):
    spec, status = gateway.get("spec") or {}, gateway.get("status") or {}
    generation = gateway["metadata"].get("generation")
    listeners = {item["name"] for item in spec.get("listeners", []) if item.get("protocol") == "HBONE"}
    return (
        spec.get("gatewayClassName") == "istio-waypoint"
        and _current_conditions(status, generation, ("Accepted", "Programmed"))
        and any(item["name"] in listeners and _current_conditions(item, generation, ("Programmed", "ResolvedRefs"))
                for item in status.get("listeners", []))
    )


def _waypoint_pods(pods, services, gateways, deployments, replicasets):
    # Require controller UID linkage and matching generated Service selectors.
    # Gateway ownership on an Istio-generated Deployment need not be controller=true.
    selected = {_namespace_name(gw): gw for gw in gateways if _programmed_gateway(gw)}
    bindings = {(labels.get("istio.io/use-waypoint-namespace") or service["metadata"]["namespace"],
                 labels["istio.io/use-waypoint"])
                for service in services if (labels := service["metadata"].get("labels") or {}).get("istio.io/use-waypoint")
                and (service.get("spec") or {}).get("selector")}
    services_by_gateway = defaultdict(list)
    for service in services:
        namespace, _ = _namespace_name(service)
        key = namespace, service["metadata"].get("labels", {}).get(GATEWAY_NAME)
        gateway = selected.get(key)
        if not gateway or key not in bindings:
            continue
        uid = gateway["metadata"].get("uid")
        spec = service.get("spec") or {}
        if (uid and _owner(service, GATEWAY_GROUP, "Gateway", controller=False) == uid
                and spec.get("selector") and any(port.get("port") == 15008 for port in spec.get("ports", []))):
            services_by_gateway[key].append(spec["selector"])
    ds = {item["metadata"]["uid"]: item for item in deployments if item["metadata"].get("uid")}
    rs = {item["metadata"]["uid"]: item for item in replicasets if item["metadata"].get("uid")}
    result = {}
    for pod in pods:
        meta, spec, status = pod["metadata"], pod.get("spec") or {}, pod.get("status") or {}
        labels = meta.get("labels") or {}
        key = (meta["namespace"], labels.get(GATEWAY_NAME))
        if not services_by_gateway[key] or not any(
                _matches({"matchLabels": selector}, labels) for selector in services_by_gateway[key]):
            continue
        if (labels.get(GATEWAY_CLASS) != "istio-waypoint" or meta.get("deletionTimestamp")
                or status.get("phase") != "Running" or not any(
                    cond.get("type") == "Ready" and cond.get("status") == "True" for cond in status.get("conditions", []))
                or not any(c.get("name") == "istio-proxy" for c in spec.get("containers", []))):
            continue
        replica = rs.get(_owner(pod, "apps", "ReplicaSet"))
        dep = ds.get(_owner(replica, "apps", "Deployment")) if replica else None
        if not dep or dep["metadata"]["namespace"] != meta["namespace"] or replica["metadata"]["namespace"] != meta["namespace"]:
            continue
        if (_owner(dep, GATEWAY_GROUP, "Gateway", controller=False) != selected[key]["metadata"]["uid"]
                or dep["metadata"].get("generation") is None
                or (dep.get("status") or {}).get("observedGeneration") != dep["metadata"]["generation"]):
            continue
        identity = dep["spec"]["template"]["spec"].get("serviceAccountName")
        if identity and spec.get("serviceAccountName") == identity:
            result[_namespace_name(pod)] = key
    return result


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


def _exact(value):
    return isinstance(value, str) and bool(value) and "*" not in value


def _deny_ports(deny_rules):
    covered = set()
    for rule in deny_rules:
        sources = rule.get("from") or []
        if set(rule) - {"from", "to"} or len(sources) != 1 or set(sources[0]) != {"source"}:
            continue
        source = sources[0]["source"]
        if (set(source) - {"principals", "notPrincipals"} or source.get("principals") != ["*"]
                or not all(_exact(principal) for principal in source.get("notPrincipals", []))):
            continue
        if not rule.get("to"):
            return None  # All application ports.
        for entry in rule["to"]:
            operation = entry.get("operation") or {}
            if set(entry) == {"operation"} and set(operation) == {"ports"}:
                covered.update(operation["ports"])
    return covered


def _may_admit_tcp(rule, port):
    return any(
        item.get("protocol", "TCP") == "TCP" and (
            not isinstance(item.get("port"), int)
            or item["port"] <= port <= item.get("endPort", item["port"])
        ) for item in rule.get("ports") or [{}]
    )


def _scoped_identityless_peer(peer):
    # Use positive identities rather than broad CIDRs or complementary
    # namespace selectors that could open the whole port when combined.
    block = peer.get("ipBlock")
    if block:
        network = ip_network(block["cidr"], strict=False)
        return network.prefixlen == network.max_prefixlen
    pods = peer.get("podSelector") or {}
    namespaces = peer.get("namespaceSelector")
    if namespaces is None:
        return bool("podSelector" in peer)
    name = (namespaces.get("matchLabels") or {}).get("kubernetes.io/metadata.name")
    return bool(name and pods.get("matchLabels"))


def _scoped_identityless_ports(rule, deny_ports, ingress):
    # The exception applies only to requests without a mesh principal. Each
    # affected TCP port must have a finite set of Kubernetes sources and an
    # enforced Istio DENY for authenticated peers outside the explicit list.
    sources = [entry.get("source") or {} for entry in rule.get("from") or [{}]]
    if not all(_scoped_istio_source(source) or source == {"notPrincipals": ["*"]} for source in sources):
        return set()
    operations = [entry.get("operation") or {} for entry in rule.get("to") or [{}]]
    if not all(op.get("ports") and all(str(port).isdigit() and 1 <= int(port) <= 65535 for port in op["ports"])
               for op in operations):
        return set()
    ports = {str(port) for op in operations for port in op["ports"]}
    if deny_ports is not None and not ports <= deny_ports:
        return set()
    for port in ports:
        admitting = [rule for rule in ingress if _may_admit_tcp(rule, int(port))]
        if not admitting or any(not _scoped_identityless_peer(peer)
                                for rule in admitting for peer in rule.get("from") or [{}]):
            return set()
    return ports


def _denies_other_mesh_sources(deny_ports, ingress, mode):
    # For a DENY-only boundary, unbounded admitting rules are indeterminate.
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
        ports.discard("15008")
    return bool(ports and (deny_ports is None or ports <= deny_ports))


def _authenticated_gateway_rule(rule):
    # Gateway ingress is supported only when an ALLOW requires explicit
    # authenticated identities. Other source predicates may further narrow it.
    return all(any((values := (entry.get("source") or {}).get(key)) and all(_exact(value) for value in values)
                   for key in ("principals", "serviceAccounts"))
               for entry in rule.get("from") or [{}])


def _gateway_target(spec, key, namespace):
    return namespace == key[0] and any(
        ref.get("group") == GATEWAY_GROUP and ref.get("kind") == "Gateway" and ref.get("name") == key[1]
        for ref in _targets(spec)
    )


def assess_ingress(namespaces, pods, network_policies, authorization_policies, root, *,
                   waypoint_resources=None):
    """Observe pod and namespace ingress boundaries. A missing read is handled by the caller."""
    live_pods = _by_namespace(
        pod for pod in pods if (pod.get("status") or {}).get("phase") not in ("Succeeded", "Failed")
    )
    waypoint_pods = _waypoint_pods(pods, **waypoint_resources) if waypoint_resources is not None else {}
    known_waypoints = set(waypoint_pods.values())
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
        # A broad unbound target may reopen upstream traffic. Preserve the
        # finding until its Gateway and workload mapping are verified.
        unknown_targets = [
            p for p in allows if not _targets_workload(_policy_spec(p))
            and not any(_gateway_target(p["spec"], key, p["metadata"]["namespace"]) for key in known_waypoints)
            and any(_any_istio_source(rule) for rule in p["spec"].get("rules", []))
        ]
        broad_istio.update(_ref(p) for p in unknown_targets)
        gaps, identityless = [], []
        assessed = set()
        for pod in work or [None]:
            labels = pod["metadata"].get("labels", {}) if pod else {}
            kube_rules = [p for p in kube if (_matches(_policy_spec(p).get("podSelector", {}), labels) if pod
                          else _namespace_wide(_policy_spec(p).get("podSelector", {})))]
            ingress = [rule for p in kube_rules for rule in _policy_spec(p).get("ingress", [])]
            waypoint = waypoint_pods.get(_namespace_name(pod)) if pod else None
            relevant = [p for p in mesh if (
                (waypoint is not None and _gateway_target(p["spec"], waypoint, p["metadata"]["namespace"]))
                or (_targets_workload(p["spec"]) and (
                    _matches(p["spec"].get("selector", {}), labels) if pod
                    else _namespace_wide(p["spec"].get("selector", {}))
                ))
            )]
            matching_allows = [p for p in relevant if (p["spec"].get("action") or "ALLOW") == "ALLOW"]
            assessed.update(_ref(p) for p in matching_allows)
            deny_ports = _deny_ports([rule for p in relevant if p["spec"].get("action") == "DENY"
                                      and (waypoint is None or _gateway_target(p["spec"], waypoint,
                                                                              p["metadata"]["namespace"]))
                                      for rule in p["spec"].get("rules", [])])
            mode = "waypoint" if waypoint else (_mesh_enrollment(pod) if pod else None)
            open_allows = set()
            for policy in matching_allows:
                spec, ref = policy["spec"], _ref(policy)
                for rule in spec.get("rules", []):
                    if waypoint and _gateway_target(spec, waypoint, policy["metadata"]["namespace"]):
                        if not _authenticated_gateway_rule(rule):
                            open_allows.add(ref)
                    elif _any_istio_source(rule):
                        ports = (_scoped_identityless_ports(rule, deny_ports, ingress)
                                 if mode in ("ambient", "sidecar") else set())
                        if ports:
                            identityless.append({"pod": pod["metadata"]["name"], "policy": ref,
                                                 "ports": sorted(ports, key=int)})
                        else:
                            open_allows.add(ref)
            broad_istio.update(open_allows)
            waypoint_allows = any(_gateway_target(p["spec"], waypoint, p["metadata"]["namespace"])
                                  for p in matching_allows) if waypoint else False
            reasons = []
            if pod and (not mode or (pod.get("spec") or {}).get("hostNetwork")):
                reasons.append("pod_mesh_enforcement_unverified")
            if not kube_rules:
                reasons.append("no_kubernetes_ingress_policy")
            if any(_any_kubernetes_source(rule) and _any_kubernetes_port(rule) for rule in ingress):
                reasons.append("unrestricted_kubernetes_ingress")
            if unknown_targets:
                reasons.append("broad_istio_target_boundary_unverified")
            if open_allows:
                reasons.append("unrestricted_istio_source")
            elif (waypoint and not waypoint_allows) or (
                    not matching_allows and not (pod and _denies_other_mesh_sources(deny_ports, ingress, mode))):
                reasons.append("no_scoped_istio_workload_boundary")
            if reasons:
                gaps.append({"pod": pod["metadata"]["name"] if pod else None, "reasons": reasons})
        broad_istio.update(_ref(p) for p in allows if _ref(p) not in assessed
                           and any(_any_istio_source(rule) for rule in p["spec"].get("rules", [])))
        row = {"namespace": namespace, "active_pods": len(work), "gaps": gaps}
        if identityless:
            row["identityless_istio_ingress"] = identityless
        rows.append(row)
    return rows, sorted(broad_kube), sorted(broad_istio)

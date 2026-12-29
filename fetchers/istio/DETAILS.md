# Istio fetchers: details

To set up the access, see the [Istio page](README.md). For sign-in with `kubelogin` on AKS or with EKS, see [Sign-in methods](../kubernetes/DETAILS.md#sign-in-methods) on the Kubernetes page. The same rules apply here.

## A smaller role for istio_mesh_security

If you use only `istio_mesh_security`, replace the rules of the ClusterRole with these:

```yaml
rules:
- apiGroups: [""]
  resources: [namespaces]
  verbs: [list]
- apiGroups: [security.istio.io]
  resources: [peerauthentications, authorizationpolicies]
  verbs: [list]
- apiGroups: [networking.istio.io]
  resources: [gateways, virtualservices, destinationrules]
  verbs: [list]
```

Then add this rule to the Role in the control-plane namespace. The fetcher reads the istiod Deployment there:

```yaml
- apiGroups: [apps]
  resources: [deployments]
  verbs: [list]
```

## More than one Istio revision

`istio_mesh_security` reads every istiod Deployment in the control-plane namespace. `workload_cert_ttl` is the longest lifetime among them. Each run reads one mesh configuration, the one in `mesh_configmap`.

## Approved exceptions

Some workloads cannot join the mesh, and some ports cannot use strict mTLS. If you approved such exceptions, give them to `istio_encryption_coverage` as JSON in `coverage_exceptions` (`ISTIO_COVERAGE_EXCEPTIONS`):

```json
{
  "workload_exceptions": [
    {"namespace": "payments", "deployment": "legacy-gateway", "labels": {"app": "legacy-gateway"}, "reason": "Vendor image"}
  ],
  "port_exceptions": [
    {"namespace": "payments", "policy": "default", "port": 9090, "selector": {"app": "metrics"}, "reason": "Scrape port"}
  ]
}
```

- Give both lists. A list can be empty.
- All the values must match exactly. `reason` is optional.
- A workload exception is for one Deployment without host networking. It applies only if mTLS is `STRICT` for the mesh and for the namespace.
- A port exception applies only to a `PERMISSIVE` port in a policy that is `STRICT`.
- The findings stay in the evidence. The exceptions give additional counts: `matched_` and `unapproved_`.

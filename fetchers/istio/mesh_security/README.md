# Combined ingress default deny

The validator checks whether traffic is denied by default across the
Kubernetes and Istio layers. An explicit empty Istio ALLOW policy is one way
to establish a mesh boundary. A source-scoped Istio ALLOW can establish that
same boundary because unmatched requests are denied whenever an enforced ALLOW
applies to the workload. Kubernetes NetworkPolicies provide the network
boundary, including for approved callers outside the mesh.

The fetcher also recognizes the complementary pattern used by an admission
webhook with a non-mesh caller. Kubernetes must confine ingress to specific
sources and finite TCP ports. An enforced Istio DENY must cover every allowed
application port for authenticated mesh identities outside the explicit
principal exemptions. For ambient pods, the HBONE transport port is treated
separately from application ports. A partial DENY or an unrestricted allow
cannot qualify.

Set `evaluate_ingress_isolation: true` and grant the reader cluster-wide `list`
for Pods and Kubernetes NetworkPolicies. Existing installations can enable the
new reads when their reader is ready. When the mesh contains waypoint pods or
Gateway-targeted policies, also grant cluster-wide `list` on Services,
Gateway API Gateways, Deployments, and ReplicaSets. The legacy Istio-only
observations remain available. The combined validator needs fresh evidence with the new flag.

| Observation | How the check treats it |
| --- | --- |
| No active pods | Lists the namespace as empty. It needs namespace-wide ingress isolation in both layers before it counts as covered. An entirely empty mesh cannot pass. |
| Broad network rule on explicit ports | Keeps the rule visible. The affected pod can qualify if an enforced Istio ALLOW independently limits sources. |
| Unrestricted network ingress or unbounded Istio ALLOW source | Keeps the finding open. A Gateway-targeted allow qualifies only for a current, Programmed HBONE Gateway with a Service binding, verified workload ownership and Ready pods. The Gateway policy must require explicit authenticated identities. Broad Service-targeted rules remain findings. |
| Port-specific allow for callers without a mesh principal | Requires Kubernetes peers scoped to pod selectors in a named namespace, pods in the same namespace, or exact host IPs at every relevant TCP port and an enforced Istio DENY for other mesh callers. The namespace result records the application ports under `identityless_istio_ingress`. |
| Dry-run policy, unmatched selector, host-network pod, or missing mesh enrollment | Never counted as an enforced boundary. An affected pod is listed with its gap. |
| Required API read fails | Reports an unknown combined result. A successful empty list and an unavailable read are distinct. |

The per-namespace counts and reasons are in `results.combined_ingress_isolation`.
These are configuration observations. Validate actual allowed and denied
traffic separately. Egress is assessed independently.

Sources: [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/),
[Istio AuthorizationPolicy](https://istio.io/latest/docs/reference/config/security/authorization-policy/),
and [Istio Ambient layer 4 policy](https://istio.io/latest/docs/ambient/usage/l4-policy/).

# Kubernetes fetchers (any cluster)

Read workloads through a cluster's own Kubernetes API, for any conformant cluster (AKS, EKS, GKE and others). They use
GET and LIST only.

How this differs from `fetchers/k8s/`: those fetchers reach EKS through AWS credentials and the aws CLI. These need no
cloud credentials, only access to the Kubernetes API.

## Access

The fetcher reads the kubeconfig in `KUBECONFIG` (or `~/.kube/config`), with the context in `KUBERNETES_CONTEXT` when
set. With no kubeconfig, inside a pod, it uses the pod's service account. On AKS with Microsoft Entra ID, a kubeconfig
that signs in through `kubelogin` works unchanged; set `AAD_LOGIN_METHOD` and the matching `AZURE_*` variables for a
non-interactive sign-in.

`KUBERNETES_EXCLUDED_NAMESPACES` (default `kube-system,kube-public,kube-node-lease`) leaves out the cluster's own
workloads; set it to an empty value to include every namespace.

For `kubernetes_workload_resilience`, give the identity this read-only access and nothing else. It reads no secrets,
can't exec into pods and writes nothing. Change the subject to your user, group or service account.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: workload-resilience-reader}
rules:
- apiGroups: [apps]
  resources: [deployments, replicasets, statefulsets]
  verbs: [list]
- apiGroups: [policy]
  resources: [poddisruptionbudgets]
  verbs: [list]
- apiGroups: [autoscaling]
  resources: [horizontalpodautoscalers]
  verbs: [list]
- apiGroups: [""]
  resources: [pods, nodes]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: workload-resilience-reader}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: workload-resilience-reader}
subjects: [{kind: User, name: workload-reader, apiGroup: rbac.authorization.k8s.io}]
```

A refused call names the permission it needs, so a run with missing access says exactly what to add.

## Keycloak Kubernetes bootstrap

`kubernetes_keycloak_bootstrap` takes an explicit kubeconfig `context` in its
config and the `cluster_uid`, `namespace`, `statefulset`, `init_container`
and `realm_secret` name in each target. Grant `get` on the `kube-system`
Namespace and the named StatefulSet, and `list` on Pods in the target
namespace. The fetcher checks the named Secret reference in container specs
without reading the Secret. The StatefulSet must use a nonempty
`matchLabels` selector.

For registry mirroring, set `expected_template_image` to the exact init
image in the StatefulSet, and `expected_runtime_image` to the approved
runtime repository and platform manifest digest, for example
`mirror.example.test/keycloak/realm-init@sha256:<64 hex digits>`. Obtain
that digest from a trusted release before configuring the target. The
admitted Pod image must use that repository, and the runtime image ID
must match the approved repository and digest. With neither setting
configured, the fetcher checks exact image-reference equality.

The `kubernetes_keycloak_bootstrap_complete` Validator requires a wired
template, a converged rollout and a nonempty selected Pod population with
zero incomplete bootstraps. In the manifest, opt into this community
Validator in the fetcher's `validators` list.

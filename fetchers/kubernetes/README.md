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

`kubernetes_keycloak_bootstrap` uses the Kubernetes authentication described
above. Set `cluster_uid`, `namespace`, `statefulset`, `init_container` and
`realm_secret` in each target. The fetcher verifies the expected cluster UID
before reading the workload, including when no kubeconfig context is set.
Grant `get` on the `kube-system` Namespace and the named StatefulSet, and
`list` on Pods in the target namespace. The fetcher checks the named Secret reference in container specs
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

## Kubernetes workload images

For `kubernetes_workload_images`, the identity needs only `list` on pods:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: workload-images-reader}
rules:
- apiGroups: [""]
  resources: [pods]
  verbs: [list]
```

Set `KUBERNETES_APPROVED_IMAGE_SOURCES` to the glob patterns of the image sources your workloads may use. A pattern
is matched against the registry and repository with the tag and digest removed, with Docker's defaults filled in
(`nginx` is `docker.io/library/nginx`). A registry mirror that rewrites references keeps the original path under its
own host, so `*/hardened.example/*` matches `hardened.example/app` pulled through any mirror. It reads image references
only, not the images: it shows where each image comes from and which digest each node pulled, not what an image
contains.

## UDS admission policy and binding presence

Add `kubernetes_uds_admission_presence` to a run with one
`kubernetes_uds_runtime_snapshot` target. Set the comparator's
`expected_names` to a JSON array containing the declared policy names, such as
`'["example-storage-policy"]'`. Each name must occur as a
ValidatingAdmissionPolicy and a ValidatingAdmissionPolicyBinding. The
comparator counts those names from the same-run snapshot and produces a
separate admission evidence file. It uses no Kubernetes connection.

If either admission list is denied, missing, or truncated, the result has
unknown counts. If both lists are readable and a different snapshot read
fails, the result can still show the observed names, with collection health
failed. Presence alone leaves CEL behavior, binding actions and runtime
enforcement unevaluated.

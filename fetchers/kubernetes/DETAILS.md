# Kubernetes fetchers: details

To set up the access, see the [Kubernetes page](README.md).

## Sign-in methods

The fetchers use the file in `KUBECONFIG`, or `~/.kube/config` if `KUBECONFIG` is not set. If there is no file, they use the service account of the pod.

A kubeconfig can start a sign-in program, such as `kubelogin` on AKS. The program must be in your `PATH`. The runner gives it only `HOME`, `PATH` and the variables in [`_categories/kubernetes.yaml`](../_categories/kubernetes.yaml).

- **AKS with no person:** set `AAD_LOGIN_METHOD` and the matching `AZURE_` variables.
- **EKS:** the runner does not pass `AWS_PROFILE` or AWS keys to these fetchers. Make the kubeconfig with `aws eks update-kubeconfig --profile NAME`, which writes the profile name in the file.

## Run in the cluster

In a pod, a kubeconfig is not necessary. Make sure that `KUBECONFIG` and `KUBERNETES_CONTEXT` are not set, and give the pod the `paramify-evidence` service account. Kubernetes renews the token of the pod. The [Docker image](../../deploy/README.md) has the `kubernetes` package.

## Approved image sources

`approved_image_sources` (`KUBERNETES_APPROVED_IMAGE_SOURCES`) is a list of patterns with commas between them. The fetcher compares each pattern with the registry and the repository. It ignores the tag and the digest, and it completes short names: `nginx` becomes `docker.io/library/nginx`.

A mirror that keeps the original path matches a pattern such as `*/hardened.example/*`.

```bash
paramify manifest set-config kubernetes_workload_images approved_image_sources='registry.example.com/*' -f kubernetes
```

## Keycloak bootstrap

`kubernetes_keycloak_bootstrap` examines one Keycloak StatefulSet. It never reads the Secret, only its name in the container definition.

Give the account these permissions. Change `keycloak` to your namespace and StatefulSet:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: paramify-cluster-id}
rules:
- apiGroups: [""]
  resources: [namespaces]
  resourceNames: [kube-system]
  verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: paramify-cluster-id}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: paramify-cluster-id}
subjects: [{kind: ServiceAccount, name: paramify-evidence, namespace: paramify-evidence}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: paramify-keycloak, namespace: keycloak}
rules:
- apiGroups: [apps]
  resources: [statefulsets]
  resourceNames: [keycloak]
  verbs: [get]
- apiGroups: [""]
  resources: [pods]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: paramify-keycloak, namespace: keycloak}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: paramify-keycloak}
subjects: [{kind: ServiceAccount, name: paramify-evidence, namespace: paramify-evidence}]
```

Then add one target for each StatefulSet:

```bash
paramify manifest add kubernetes_keycloak_bootstrap -f kubernetes
paramify manifest add-target kubernetes_keycloak_bootstrap cluster_uid=CLUSTER_UID \
  namespace=keycloak statefulset=keycloak init_container=INIT_CONTAINER realm_secret=SECRET_NAME -f kubernetes
```

- `cluster_uid` is the answer of `kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'`. The fetcher compares it first, so it cannot read the wrong cluster.
- `init_container` is the init container that configures the realm. `realm_secret` is the name of the Secret that it uses.
- The StatefulSet must select its pods with `matchLabels` only.
- `app_container` and `data_path` are optional. The defaults are `keycloak` and `/opt/keycloak/data`.

**If you use a registry mirror**, set these two together:

- `expected_template_image`: the exact init image in the StatefulSet.
- `expected_runtime_image`: the approved repository and digest, for example `mirror.example.test/keycloak/realm-init@sha256:DIGEST`. Get the digest from a trusted release, not from the cluster.

Without these two, the fetcher compares the image names exactly.

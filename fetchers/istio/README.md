# Collect compliance evidence from Istio

These fetchers read the security settings of an Istio service mesh. They use the API of the Kubernetes cluster that the mesh runs in. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Istio.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Is traffic between services encrypted, limited by policy and certified? | `istio_mesh_security` | `EVD-ISTIO-MESH-SECURITY` | SVC-SIN, CNA-MAT, CNA-ULN, IAM-ELP, SVC-VCM |
| Which namespaces, workloads and gateways are not covered by the encryption? | `istio_encryption_coverage` | `EVD-ISTIO-ENCRYPTION-COVERAGE` | SVC-SIN |

The evidence shows the configuration. It does not test the traffic itself. For what each fetcher collects, see the [full list](REFERENCE.md).

## Before you start

- **Istio 1.22 or later.** The fetchers read the `v1` Istio APIs, which [Istio added in 1.22](https://istio.io/latest/news/releases/1.22.x/announcing-1.22/).
- **A cluster administrator.** This is often not you, so the next section is written for them.
- **A kubeconfig file** for the cluster. AKS, EKS, GKE and other standard clusters all work.
- **A network path to the API server** of the cluster.
- **`kubectl`**, for `istio_encryption_coverage`. [Install kubectl](https://kubernetes.io/docs/tasks/tools/).
- **One more package.** Install it in the folder of the fetchers:

```bash
cd ~/paramify-fetchers
.venv/bin/pip install -e '.[all,kubernetes]'
```

## Create access

> **For the Kubernetes administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a kubeconfig that can only list the workloads and the Istio settings in this cluster. The fetchers do not change anything. They do not read Secrets.

### 1. Make the account

Save this as `paramify-istio.yaml`. Then run `kubectl apply -f paramify-istio.yaml`.

```yaml
apiVersion: v1
kind: Namespace
metadata: {name: paramify-evidence}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: paramify-evidence, namespace: paramify-evidence}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: paramify-istio}
rules:
- apiGroups: [""]
  resources: [namespaces, pods, replicationcontrollers]
  verbs: [list]
- apiGroups: [apps]
  resources: [deployments, statefulsets, daemonsets, replicasets]
  verbs: [list]
- apiGroups: [batch]
  resources: [jobs, cronjobs]
  verbs: [list]
- apiGroups: [security.istio.io]
  resources: [peerauthentications, authorizationpolicies]
  verbs: [list]
- apiGroups: [networking.istio.io]
  resources: [gateways, virtualservices, destinationrules]
  verbs: [list]
- apiGroups: [gateway.networking.k8s.io]
  resources: [gatewayclasses, gateways]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: paramify-istio}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: paramify-istio}
subjects: [{kind: ServiceAccount, name: paramify-evidence, namespace: paramify-evidence}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: paramify-istio, namespace: istio-system}
rules:
- apiGroups: [""]
  resources: [configmaps]
  resourceNames: [istio, istio-ca-root-cert]
  verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: paramify-istio, namespace: istio-system}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: paramify-istio}
subjects: [{kind: ServiceAccount, name: paramify-evidence, namespace: paramify-evidence}]
```

- If Istio does not run in `istio-system`, change that name.
- If you installed Istio with a revision, change `istio` in `resourceNames` to `istio-REVISION`.
- If the person already signs in to the cluster with a company account, set the subjects to that user or group. Then go to [Test the access](#test-the-access).

For only `istio_mesh_security`, a smaller role is sufficient. See [the details](DETAILS.md#a-smaller-role-for-istio_mesh_security).

### 2. Make the kubeconfig and send it back

Do [step 2 and step 3](../kubernetes/README.md#2-make-the-kubeconfig) of the Kubernetes page. The account name is the same.

## Test the access

Put the file in a private folder, for example `~/.kube/paramify.kubeconfig`. Then run:

```bash
chmod 600 ~/.kube/paramify.kubeconfig
kubectl get peerauthentications.security.istio.io --all-namespaces --kubeconfig ~/.kube/paramify.kubeconfig
```

You see a list, or `No resources found`. These are messages that you can see here or in a run:

| Message | Cause and fix |
|---|---|
| `kubernetes config failed: ModuleNotFoundError` | The extra package is missing. See [Before you start](#before-you-start). |
| `kubernetes config failed: ConfigException` or `current-context is not set` | The kubeconfig file is not found, or it has no current context. Use the full path in `KUBECONFIG`. |
| `HTTP 401` or `the server has asked for the client to provide credentials` | The token is wrong or expired. Make a new one. |
| `HTTP 403` or `is forbidden` | The account does not have a permission. The text, or `metadata.api_failures` in the evidence file, names it. |
| `HTTP 404` or `the server doesn't have a resource type "peerauthentications"` | The cluster has no Istio, or Istio is older than 1.22. |
| `connection refused` or `'NewConnectionError' object is not subscriptable` | The computer cannot reach the API server. Do a check of the network. |

## Add it and run it

Put the full path of the file in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

```text
KUBECONFIG=/Users/you/.kube/paramify.kubeconfig
```

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `istio`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new istio     # skip this if you have the manifest
paramify manifest add istio_mesh_security -f istio
paramify manifest add istio_encryption_coverage -f istio
paramify run manifests/istio.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

The defaults are correct for a standard installation. The TUI has no screen for these settings. To change one, use a command, for example `paramify manifest set-platform-config istio mesh_configmap=istio-1-30 -f istio`:

| Setting | Default | Change it when |
|---|---|---|
| `context` | The current context | Your kubeconfig has more than one cluster |
| `control_plane_namespace` | `istio-system` | Istio runs in a different namespace |
| `mesh_configmap` | `istio` | You installed Istio with a revision. Use `istio-REVISION`. |
| `root_namespace` | From the mesh configuration | Usually never. The fetchers use it only when the mesh configuration does not give one. |

- **One cluster for each run.** To read a second cluster, change `KUBECONFIG` or `context` and run again.
- **A missing permission fails the run.** The fetcher still writes the evidence that it could read.
- **Approved exceptions.** `istio_encryption_coverage` can compare its findings with a list of exceptions that you approve. See [the details](DETAILS.md#approved-exceptions).
- **In a pod.** `istio_mesh_security` can use the service account of the pod. `istio_encryption_coverage` needs a kubeconfig file, also in a pod.

## Change the token

Make a new kubeconfig. See [Change the token](../kubernetes/README.md#change-the-token) on the Kubernetes page.

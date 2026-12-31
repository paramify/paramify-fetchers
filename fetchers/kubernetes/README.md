# Collect compliance evidence from Kubernetes (any cluster)

These fetchers read the workloads of one Kubernetes cluster through its own API. They work with AKS, GKE, EKS and other standard clusters. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Kubernetes.

> **Two Kubernetes pages.** Use this one for AKS, GKE and other clusters. For clusters in Amazon EKS, start with [Kubernetes on AWS (EKS)](../k8s/README.md): it reads all the EKS clusters in a region with only an AWS login. The two have different fetchers, and the ones on this page also work with EKS.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Can each workload survive the loss of a pod, a node or a zone? | `kubernetes_workload_resilience` | `EVD-KUBERNETES-WORKLOAD-RESILIENCE` | CNA-OFA |
| Where do the container images come from, and which digest did each node pull? | `kubernetes_workload_images` | `EVD-KUBERNETES-WORKLOAD-IMAGES` | None |
| Does a named Keycloak installation load its realm from the approved image and Secret? | `kubernetes_keycloak_bootstrap` | `EVD-KUBERNETES-KEYCLOAK-BOOTSTRAP` | IAM-AAM |

`kubernetes_keycloak_bootstrap` is only for people who run Keycloak in Kubernetes. For the settings in Keycloak itself, see the [Keycloak page](../keycloak/README.md). For what each fetcher collects, see the [full list](REFERENCE.md).

## Before you start

- **A cluster administrator.** This is often not you, so the next section is written for them.
- **A kubeconfig file** for the cluster. The administrator can make one in the next section.
- **A network path to the API server** of the cluster.
- **One more package.** Install it in the folder of the fetchers:

```bash
cd ~/paramify-fetchers
.venv/bin/pip install -e '.[all,kubernetes]'
```

## Create access

> **For the Kubernetes administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a kubeconfig that can only list the workloads in this cluster. The fetchers do not change anything. They do not read Secrets or ConfigMaps.

### 1. Make the role

Save this as `paramify-evidence.yaml`. Then run `kubectl apply -f paramify-evidence.yaml`.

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
metadata: {name: paramify-workloads}
rules:
- apiGroups: [""]
  resources: [pods, nodes, persistentvolumeclaims]
  verbs: [list]
- apiGroups: [apps]
  resources: [deployments, replicasets, statefulsets]
  verbs: [list]
- apiGroups: [policy]
  resources: [poddisruptionbudgets]
  verbs: [list]
- apiGroups: [autoscaling]
  resources: [horizontalpodautoscalers]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: paramify-workloads}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: paramify-workloads}
subjects: [{kind: ServiceAccount, name: paramify-evidence, namespace: paramify-evidence}]
```

`kubernetes_workload_images` needs only `list` on `pods`. `kubernetes_keycloak_bootstrap` needs a small extra role. See [the details](DETAILS.md#keycloak-bootstrap).

**If the person already signs in to the cluster** with a company account (for example, through `kubelogin` on AKS or the `gke-gcloud-auth-plugin` on GKE), use that account. In the last line, set the subject to that user or group. Then go to [Test the access](#test-the-access).

### 2. Make the kubeconfig

These commands use your current kubectl context. They write a new file, `paramify.kubeconfig`, that has only the new account:

```bash
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl get configmap kube-root-ca.crt -n paramify-evidence -o jsonpath='{.data.ca\.crt}' > ca.crt
TOKEN=$(kubectl create token paramify-evidence -n paramify-evidence --duration=720h)
kubectl config set-cluster prod --server="$SERVER" --certificate-authority=ca.crt --embed-certs --kubeconfig=paramify.kubeconfig
kubectl config set-credentials paramify-evidence --token="$TOKEN" --kubeconfig=paramify.kubeconfig
kubectl config set-context prod --cluster=prod --user=paramify-evidence --kubeconfig=paramify.kubeconfig
kubectl config use-context prod --kubeconfig=paramify.kubeconfig
```

The token stops working after 720 hours (30 days). The cluster can give a shorter or a longer time. For a schedule with no person, run the fetchers in the cluster. See [the details](DETAILS.md#run-in-the-cluster).

### 3. Send back the file

Send `paramify.kubeconfig` through your password manager, not in email or chat. It contains the token. Then delete your copy.

## Test the access

Put the file in a private folder, for example `~/.kube/paramify.kubeconfig`. Then run:

```bash
chmod 600 ~/.kube/paramify.kubeconfig
kubectl auth can-i list pods --all-namespaces --kubeconfig ~/.kube/paramify.kubeconfig
```

The answer must be `yes`. If you do not have `kubectl`, go to the next section and run a fetcher.

These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `kubernetes config failed: ModuleNotFoundError` | The extra package is missing. See [Before you start](#before-you-start). |
| `kubernetes config failed: ConfigException` | The kubeconfig file is not found, or `KUBERNETES_CONTEXT` is not in the file. Use the full path in `KUBECONFIG`. |
| `HTTP 401` | The token is wrong or expired. Make a new one. |
| `HTTP 403` | The account does not have a permission. In the evidence file, `metadata.api_failures` names it. |
| `MaxRetryError` | The computer cannot reach the API server. Do a check of the network. |
| `Kubernetes cluster UID differs from the configured target` | The target is for a different cluster. Do a check of `cluster_uid`. |

## Add it and run it

Put the path in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials). Use the full path of the file.

```text
KUBECONFIG=/Users/you/.kube/paramify.kubeconfig
```

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `kubernetes_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new kubernetes     # skip this if you have the manifest
paramify manifest add kubernetes_workload_resilience -f kubernetes
paramify manifest add kubernetes_workload_images -f kubernetes
paramify run manifests/kubernetes.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

These settings are optional. The first two are for all the fetchers on this page. The TUI has no screen for them, so use a command, for example `paramify manifest set-platform-config kubernetes context=prod -f kubernetes`.

| Setting | What it does |
|---|---|
| `context` | The kubeconfig context to use. Without it, the fetchers use the current context of the file. |
| `excluded_namespaces` | Namespaces to leave out, with commas between them. The default is `kube-system,kube-public,kube-node-lease`. |

The other settings belong to one fetcher. In the TUI, select the fetcher in the manifest list and press `e`:

| Fetcher | Setting | What it does |
|---|---|---|
| `kubernetes_workload_resilience` | `zone_label` | The node label that gives the zone |
| `kubernetes_workload_images` | `approved_image_sources` | Patterns for the image sources that you approve. See [the details](DETAILS.md#approved-image-sources). |

- **One cluster for each run.** To read a second cluster, change `KUBECONFIG` or `context` and run again.
- **A missing permission fails the run.** The fetcher still writes the evidence that it could read. The missing fields are `null`.
- **Images are not scanned.** `kubernetes_workload_images` reads only the names and digests.

## Change the token

1. Do [step 2](#2-make-the-kubeconfig) again to make a new file, and replace the old one.
2. Run one fetcher.

The old token works until its time ends. To stop it immediately, the administrator deletes the `paramify-evidence` service account and makes it again with step 1.

# Collect compliance evidence from Trivy

These fetchers read the reports that [Trivy Operator](https://aquasecurity.github.io/trivy-operator/latest/) writes in a Kubernetes cluster. They show if everything that runs is scanned, what the cluster benchmarks found, and which vulnerabilities are open. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Trivy.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Is everything that runs scanned, and recently? | `trivy_scan_coverage` | `EVD-TRIVY-SCAN-COVERAGE` | SCR-MON, MLA-EVC |
| Which NSA, CIS and Pod Security controls does the cluster fail? | `trivy_cluster_compliance` | `EVD-TRIVY-CLUSTER-COMPLIANCE` | MLA-EVC |
| Which vulnerabilities are in the images that run now or in a CronJob? | `trivy_vulnerability_report` | None. It sends a CSV to an [assessment](vulnerability_report/README.md) | None |

Start with `trivy_scan_coverage`. The other results mean little for a workload that is not scanned.

These fetchers need Trivy Operator. They do not read the results of the `trivy` command in a CI pipeline.

## Before you start

- **Trivy Operator in the cluster.** The fetchers do not install it and do not start scans.
- **A cluster administrator.** This is often not you, so the next section is written for them.
- **A network path to the API server** of the cluster.
- **One more package.** Install it in the folder of the fetchers:

```bash
cd ~/paramify-fetchers
.venv/bin/pip install -e '.[all,kubernetes]'
```

## Create access

> **For the Kubernetes administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a kubeconfig that can only list pods, jobs, CronJobs and the reports of Trivy Operator. The fetchers do not change anything. They do not read Secrets, and they do not read the exposed-secret reports of Trivy.

### 1. Make the role

Save this as `paramify-trivy.yaml`. Then run `kubectl apply -f paramify-trivy.yaml`.

```yaml
apiVersion: v1
kind: Namespace
metadata: {name: paramify-evidence}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: paramify-trivy, namespace: paramify-evidence}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: paramify-trivy-reports}
rules:
- apiGroups: [""]
  resources: [pods]
  verbs: [list]
- apiGroups: [batch]
  resources: [jobs, cronjobs]
  verbs: [list]
- apiGroups: [aquasecurity.github.io]
  resources: [vulnerabilityreports, configauditreports, clustercompliancereports, infraassessmentreports, clusterinfraassessmentreports]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: paramify-trivy-reports}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: paramify-trivy-reports}
subjects: [{kind: ServiceAccount, name: paramify-trivy, namespace: paramify-evidence}]
```

| Permission | Reason |
|---|---|
| `pods` | To know which images run, and on how many nodes |
| `jobs` | To find the CronJob that started a pod. Trivy keeps its reports on the CronJob |
| `cronjobs` | To include the containers of a CronJob between its runs |
| `vulnerabilityreports`, `configauditreports` | The scan results of each workload |
| The other three | The benchmark results, and how many nodes and control plane components Trivy examined |

**If the person already signs in to the cluster** with a company account, set the subject in the last line to that user or group. Then go to [Test the access](#test-the-access).

### 2. Make the kubeconfig

These commands use your current kubectl context. They write a new file, `paramify-trivy.kubeconfig`, that has only the new account:

```bash
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl get configmap kube-root-ca.crt -n paramify-evidence -o jsonpath='{.data.ca\.crt}' > ca.crt
TOKEN=$(kubectl create token paramify-trivy -n paramify-evidence --duration=720h)
kubectl config set-cluster prod --server="$SERVER" --certificate-authority=ca.crt --embed-certs --kubeconfig=paramify-trivy.kubeconfig
kubectl config set-credentials paramify-trivy --token="$TOKEN" --kubeconfig=paramify-trivy.kubeconfig
kubectl config set-context prod --cluster=prod --user=paramify-trivy --kubeconfig=paramify-trivy.kubeconfig
kubectl config use-context prod --kubeconfig=paramify-trivy.kubeconfig
```

The token stops working after 720 hours (30 days). The cluster can give a shorter time. For a schedule with no person, run the fetchers in a pod with the `paramify-trivy` service account. Then a kubeconfig is not necessary.

### 3. Send back the file

Send `paramify-trivy.kubeconfig` through your password manager, not in email or chat. It contains the token. Then delete your copy.

## Test the access

Put the file in a private folder, for example `~/.kube/paramify-trivy.kubeconfig`. Then run:

```bash
chmod 600 ~/.kube/paramify-trivy.kubeconfig
kubectl get vulnerabilityreports --all-namespaces --kubeconfig ~/.kube/paramify-trivy.kubeconfig
```

The answer is a list of reports.

| Message | Cause and fix |
|---|---|
| `kubernetes config failed: ModuleNotFoundError` | The extra package is missing. See [Before you start](#before-you-start). |
| `kubernetes config failed: ConfigException` | The kubeconfig file is not found, or `context` is not in the file. Use the full path in `KUBECONFIG`. |
| `HTTP 401` | The token is wrong or expired. Make a new one. |
| `HTTP 403: needs: list …` | The account does not have that permission. Do [step 1](#1-make-the-role) again. |
| `HTTP 404: … is Trivy Operator installed` | The cluster does not have the report types of Trivy Operator. |
| `MaxRetryError` | The computer cannot reach the API server. Do a check of the network. |

## Add it and run it

Put the path in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials). Use the full path of the file.

```text
KUBECONFIG=/Users/you/.kube/paramify-trivy.kubeconfig
```

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `trivy_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new trivy     # skip this if you have the manifest
paramify manifest add trivy_scan_coverage -f trivy
paramify manifest add trivy_cluster_compliance -f trivy
paramify run manifests/trivy.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify). For `trivy_vulnerability_report`, see [its page](vulnerability_report/README.md).

## Settings and limits

These settings are for all the fetchers on this page. Set them with a command, for example `paramify manifest set-platform-config trivy max_report_age_hours=48 -f trivy`.

| Setting | What it does |
|---|---|
| `max_report_age_hours` | The oldest that a vulnerability or compliance report can be under your policy. Without it, the evidence gives the ages but does not compare them. |
| `excluded_namespaces` | Namespaces to leave out, with commas between them. The default is `kube-system,kube-public,kube-node-lease`. `trivy_cluster_compliance` ignores it. |
| `context` | The kubeconfig context to use. Without it, the fetchers use the current context of the file. |

- **No report can have two causes.** Trivy Operator deletes a vulnerability report after 24 hours, unless you changed that, and then scans again. For a short time the container has no report. The evidence cannot tell this from a container that Trivy never scanned. If a container is missing in two runs, look at the operator.
- **An old configuration audit is normal.** Trivy does not repeat an audit while the workload and the checks stay the same. It also does not repeat a node assessment. The evidence gives their age but does not compare it with your limit.
- **An old report is not coverage.** When a workload changes its image, the report for the previous image does not count.
- **"Without failures" does not mean "passed".** In a benchmark, Trivy counts failures. If it cannot see a component, which can happen with the control plane of a managed cluster, it counts zero. Read `control_plane_assessments`, `node_assessments` and `nodes_with_pods` with the result.
- **A benchmark counts from the configuration audits.** Without an audit, Trivy writes zero failures for each control. The evidence then gives null and not zero. If you stop the audits (`configAuditScannerEnabled: false`), Trivy keeps the old audits and counts from them. Read `oldest_config_audit_age_hours`. A workload that you add after that has no audit, so the benchmarks do not show its failures. `workloads_without_config_audit` in `trivy_scan_coverage` gives its name.
- **Manual controls are separate.** Trivy adds them to its own pass count. The evidence gives them as `controls_manual`.
- **The operator's own settings can hide findings.** Its `trivy.severity`, `trivy.ignoreUnfixed` and `skipInitContainers` settings leave results out, and the reports do not say so. `trivy.severity` also removes failures from the benchmarks.
- **Record failed checks only.** With `reportRecordFailedChecksOnly: false`, Trivy counts passed checks as failures in the benchmarks.
- **A match by tag is weaker.** If a report or a pod has no digest, the tag decides. A tag such as `latest` can move to a new image. Read `containers_matched_by_tag_only`.
- **A report does not show the age of the vulnerability database** that Trivy used.
- **A multi-architecture image has one digest for all its architectures.** Trivy can scan a different architecture from the one that the node runs.
- **Tested with containerd only.** A different container runtime can give an image digest that is not the one in Trivy's report. The container then reads as `other_image`.
- **One cluster for each run.** To read a second cluster, change `KUBECONFIG` or `context` and run again.

## Change the token

1. Do [step 2](#2-make-the-kubeconfig) again to make a new file, and replace the old one.
2. Run one fetcher.

The old token works until its time ends. To stop it immediately, the administrator deletes the `paramify-trivy` service account and makes it again with step 1.

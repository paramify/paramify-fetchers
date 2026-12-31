# Collect compliance evidence from Velero

These fetchers read the records that [Velero](https://velero.io) keeps in a Kubernetes cluster, on any cloud. They show if every namespace and volume is backed up, if the backups work, and when somebody last did a restore. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Velero.

**On this page:** [What you get](#what-you-get) · [Which Velero fetcher to use](#which-velero-fetcher-to-use) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Is every namespace and volume in a schedule and in a recent backup? | `velero_backup_coverage` | `EVD-VELERO-BACKUP-COVERAGE` | RPL-ABO |
| Did the backups work, and can Velero reach their storage? | `velero_backup_results` | `EVD-VELERO-BACKUP-RESULTS` | RPL-ABO |
| When did somebody last do a restore, and did it work? | `velero_restore_tests` | `EVD-VELERO-RESTORE-TESTS` | RPL-TRC |

For every setting, see the [full list](REFERENCE.md).

## Which Velero fetcher to use

`azure_velero_backups`, on the [Azure page](../azure/README.md), also gives evidence about Velero. It reads the backup files in Azure Blob Storage, and not the cluster.

| Your situation | Use |
|---|---|
| Velero on AWS, Google Cloud, your own servers or a different cloud | The fetchers on this page |
| Velero on Azure, and you can get access to the cluster | The fetchers on this page. They see the schedules, the paused schedules, and the namespaces and volumes that no backup holds. The backup files do not show these |
| Velero on Azure, and you cannot get access to the cluster | `azure_velero_backups` |
| You must also show that the Azure storage is geo-replicated or encrypted with your key | `azure_velero_backups`, together with this page |

## Before you start

- **Velero in the cluster.** The fetchers do not install it. They do not start backups or restores.
- **A cluster administrator.** This is often not you, so the next section is written for them.
- **A network path to the API server** of the cluster.
- **One more package.** Install it in the folder of the fetchers:

```bash
cd ~/paramify-fetchers
.venv/bin/pip install -e '.[all,kubernetes]'
```

## Create access

> **For the Kubernetes administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a kubeconfig that can only list namespaces, volume claims and the records of Velero. The fetchers do not change anything. They do not read Secrets, and they do not read what is in the backups.

### 1. Make the role

Save this as `paramify-velero.yaml`. If Velero does not run in the namespace `velero`, change the three lines that say `namespace: velero`. Then run `kubectl apply -f paramify-velero.yaml`.

```yaml
apiVersion: v1
kind: Namespace
metadata: {name: paramify-evidence}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: paramify-velero, namespace: paramify-evidence}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: paramify-velero-scope}
rules:
- apiGroups: [""]
  resources: [namespaces, persistentvolumeclaims]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: paramify-velero-scope}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: paramify-velero-scope}
subjects: [{kind: ServiceAccount, name: paramify-velero, namespace: paramify-evidence}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: paramify-velero-records
  namespace: velero
rules:
- apiGroups: [velero.io]
  resources: [backupstoragelocations, schedules, backups, restores, podvolumebackups, podvolumerestores, datauploads, datadownloads]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: paramify-velero-records
  namespace: velero
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: paramify-velero-records}
subjects: [{kind: ServiceAccount, name: paramify-velero, namespace: paramify-evidence}]
```

| Permission | Reason |
|---|---|
| `namespaces`, `persistentvolumeclaims` | To know what must be backed up. Only `velero_backup_coverage` uses these |
| `schedules`, `backups`, `restores`, `backupstoragelocations` | The plans, the results and the storage |
| `podvolumebackups`, `datauploads` | To know which volumes a backup copied |
| `podvolumerestores`, `datadownloads` | To know if a restore wrote volume data back |

**If the person already signs in to the cluster** with a company account, set the subject of the two bindings to that user or group. Then go to [Test the access](#test-the-access).

### 2. Make the kubeconfig

These commands use your current kubectl context. They write a new file, `paramify-velero.kubeconfig`, that has only the new account:

```bash
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl get configmap kube-root-ca.crt -n paramify-evidence -o jsonpath='{.data.ca\.crt}' > ca.crt
TOKEN=$(kubectl create token paramify-velero -n paramify-evidence --duration=720h)
kubectl config set-cluster prod --server="$SERVER" --certificate-authority=ca.crt --embed-certs --kubeconfig=paramify-velero.kubeconfig
kubectl config set-credentials paramify-velero --token="$TOKEN" --kubeconfig=paramify-velero.kubeconfig
kubectl config set-context prod --cluster=prod --user=paramify-velero --kubeconfig=paramify-velero.kubeconfig
kubectl config use-context prod --kubeconfig=paramify-velero.kubeconfig
```

The token stops working after 720 hours (30 days). The cluster can give a shorter time. For a schedule with no person, run the fetchers in a pod with the `paramify-velero` service account. Then a kubeconfig is not necessary.

### 3. Send back two things

- **The file `paramify-velero.kubeconfig`.** Send it through your password manager, not in email or chat. It contains the token. Then delete your copy.
- **The namespace of Velero**, if it is not `velero`.

## Test the access

Put the file in a private folder, for example `~/.kube/paramify-velero.kubeconfig`. Then run:

```bash
chmod 600 ~/.kube/paramify-velero.kubeconfig
kubectl get backups.velero.io --namespace velero --kubeconfig ~/.kube/paramify-velero.kubeconfig
```

The answer is a list of backups.

| Message | Cause and fix |
|---|---|
| `kubernetes config failed: ModuleNotFoundError` | The extra package is missing. See [Before you start](#before-you-start). |
| `kubernetes config failed: ConfigException` | The kubeconfig file is not found, or `context` is not in the file. Use the full path in `KUBECONFIG`. |
| `HTTP 401` | The token is wrong or expired. Make a new one. |
| `HTTP 403: needs: list …` | The account does not have that permission, or `velero_namespace` is not the namespace in the role. Do [step 1](#1-make-the-role) again. |
| `HTTP 404: … is Velero installed` | The cluster does not have the record types of Velero. |
| `find Velero failed: … has no backup storage location` | Velero runs in a different namespace. Set `velero_namespace`. |
| `MaxRetryError` | The computer cannot reach the API server. Do a check of the network. |

## Add it and run it

Put the path in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials). Use the full path of the file.

```text
KUBECONFIG=/Users/you/.kube/paramify-velero.kubeconfig
```

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `velero_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new velero     # skip this if you have the manifest
paramify manifest add velero_backup_coverage -f velero
paramify manifest add velero_backup_results -f velero
paramify manifest add velero_restore_tests -f velero
paramify run manifests/velero.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

| Setting | Fetcher | What it does |
|---|---|---|
| `max_backup_age_hours` | `velero_backup_coverage` | The oldest that the newest backup can be: your recovery point objective, plus the time that a backup takes. Without it, the evidence gives the ages but does not compare them. |
| `excluded_namespaces` | `velero_backup_coverage` | Namespaces that do not need a backup, with commas between them. The default is `kube-system,kube-public,kube-node-lease`. The evidence lists them. |
| `restore_test_interval_days` | `velero_restore_tests` | How many days your policy allows between restore tests. |
| `velero_namespace` | All | The namespace of Velero. The default is `velero`. |
| `context` | All | The kubeconfig context to use. Without it, the fetchers use the current context of the file. |

**Backups**

- **A backup of a namespace can leave its volumes out.** Velero then still calls the backup `Completed`. Read `volumes_without_data_copy` with the namespace results.
- **Snapshots that stay with the cloud provider read as unknown.** Velero records how many it made, but not of which volumes. See `volumes_data_copy_unknown`. File copies and moved snapshots do not have this limit.
- **A backup that Velero copied from storage does not count as coverage.** A different cluster can use the same storage. After you rebuild a cluster, the coverage starts again with the first new backup.
- **A backup with a filter is not a full backup.** A filter is a label selector, a list of included or excluded resource types, or a resource policy. Even one excluded type, such as `events`, is a filter. A namespace that has only such backups is in `namespaces_with_filtered_backups_only`, and it does not meet `max_backup_age_hours`. The fetchers do not read the resource policy.
- **A label can leave a namespace out.** If a namespace has the label `velero.io/exclude-from-backup=true`, no schedule can select it. It is in `namespaces_excluded_by_label` and `namespaces_not_scheduled`. If it does not need a backup, add it to `excluded_namespaces`.
- **The same label can leave one object out.** A volume with the label has no copy in the evidence. For other objects, the fetchers do not look for the label.
- **A backup counts even if Velero cannot reach its storage now.** Read `completed_backups_out_of_reach` in the backup results.
- **Velero can also have a volume policy for all backups**, in its server settings. The fetchers do not read it, but a volume that it leaves out has no copy in the evidence.
- **Deleted records are gone.** When a backup expires, Velero deletes its record. The evidence does not show old failures.
- **Patterns in namespace names**, such as `team-*`, work in Velero 1.18 and later. The fetchers read a pattern in the same way for each version.

**Restores**

- **"No restore on record" does not prove that nobody did a restore.** Velero deletes the restores of a backup together with the backup. If you keep backups for 30 days, you cannot show a restore test from 60 days ago. Collect this evidence more often than your backups expire, or soon after each test.
- **A restore in a different cluster** is on record only in that cluster. If you test there, run the fetcher there.
- **`Completed` does not mean that something was restored.** Velero does not replace an object that is already in the cluster. For a good test, restore into a new namespace, with a volume. Then `restores_completed_with_volume_data` shows that data came back.
- **A restore with a filter does not count as a restore test.** It can bring back only a small part. See `restores_completed_with_filters`. A restore of only some namespaces counts, but the fetcher does not judge if these namespaces are sufficient. Read `included_namespaces`.
- **The records do not say why somebody did a restore**, or if they examined the application after it.

**Storage**

- **Encryption and object lock are settings of the storage service.** Velero shows only its own encryption setting, if there is one. For the storage itself, use the fetchers of your cloud.
- **`Available` can be old.** If Velero stops, the last result stays. Read `oldest_location_check_hours` with it.

**General**

- **One cluster for each run.** To read a second cluster, change `KUBECONFIG` or `context` and run again.
- **Tested with Velero 1.19**, with an S3 store, file copies, and CSI snapshots with and without data movement. The snapshot plugins of the cloud providers, and Velero 1.18 and earlier, were not tested.

## Change the token

1. Do [step 2](#2-make-the-kubeconfig) again to make a new file, and replace the old one.
2. Run one fetcher.

The old token works until its time ends. To stop it immediately, the administrator deletes the `paramify-velero` service account and makes it again with step 1.

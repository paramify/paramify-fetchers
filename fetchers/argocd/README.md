# Collect compliance evidence from Argo CD

These fetchers read the applications, projects, deployment history and accounts of one Argo CD instance, through its REST API. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Argo CD.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings](#settings) · [Change the token](#change-the-token) · [Known limits](#known-limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Does each application match Git, and is drift corrected? | `argocd_application_sync` | `EVD-ARGOCD-APPLICATION-SYNC` | SVC-ACM, CNA-EIS, CMT-RMV |
| What can each project deploy, and to which places? | `argocd_project_restrictions` | `EVD-ARGOCD-PROJECT-RESTRICTIONS` | IAM-ELP |
| What was deployed, when, and by whom? | `argocd_deployment_history` | `EVD-ARGOCD-DEPLOYMENT-HISTORY` | CMT-LMC, CMT-RMV |
| Who can sign in, with which rights, and do API keys expire? | `argocd_access_control` | `EVD-ARGOCD-ACCESS-CONTROL` | IAM-ELP, IAM-SNU |

Start with `argocd_application_sync`. Some teams use manual sync on purpose. The evidence shows this as a fact, and counts drift separately.

The history and access evidence contains account names, because it must show who did something. It does not contain API keys, manifests or Helm values.

## Before you start

- **An Argo CD administrator** to create the account. This is often not you, so the next section is written for that person.
- **A Kubernetes administrator** for the cluster that runs Argo CD, but only for `argocd_access_control`. The Argo CD API does not return the access policy.
- **Network access** from the computer that runs the fetchers to the address of Argo CD, usually port 443.

The fetchers were tested on Argo CD 3.6.7.

## Create access

> **For the Argo CD administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an API key of a local account that can only read. The fetchers do not change anything in Argo CD.

### 1. Create a local account

In the ConfigMap `argocd-cm`, add this line below `data`. With `apiKey` only, nobody can sign in to the web page with this account:

```yaml
accounts.paramify-evidence: apiKey
```

Argo CD docs: [Local users](https://argo-cd.readthedocs.io/en/stable/operator-manual/user-management/#local-usersaccounts).

### 2. Let it read

In the ConfigMap `argocd-rbac-cm`, add these lines to `policy.csv`:

```text
p, role:paramify-evidence, applications, get, */*, allow
p, role:paramify-evidence, projects, get, *, allow
p, role:paramify-evidence, clusters, get, *, allow
p, role:paramify-evidence, repositories, get, *, allow
p, role:paramify-evidence, accounts, get, *, allow
g, paramify-evidence, role:paramify-evidence
```

| Permission | Necessary for |
|---|---|
| `applications`, `projects` | All the fetchers except `argocd_access_control` |
| `clusters` | The same fetchers. They compare the list with the number of applications that Argo CD counts. |
| `repositories` | `argocd_application_sync`, to know if a revision is a branch or a tag |
| `accounts` | `argocd_access_control` |

The built-in `role:readonly` also works, but it can read more, for example pod logs.

Do not limit the account to some projects. Argo CD then hides the other applications without an error. The fetchers find this and fail.

### 3. Create the API key

```bash
argocd account generate-token --account paramify-evidence --expires-in 2160h
```

This key stops after 90 days.

Argo CD lets a local account create more keys for itself, even when no rule allows it. Whoever has this key can do that, so protect it. `argocd_access_control` lists all the keys of the account.

### 4. For access control: let it read two ConfigMaps

Do this step only for `argocd_access_control`. Give this Role to the Kubernetes identity that runs the fetchers. It cannot read a Secret. If Argo CD is not in the namespace `argocd`, change the namespace.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: paramify-evidence
  namespace: argocd
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["argocd-cm", "argocd-rbac-cm"]
    verbs: ["get"]
```

### 5. Send back the values

- the address of Argo CD, for example `https://argocd.example.com`
- the API key, through your password manager, not in email or chat
- the certificate file of your certificate authority, if Argo CD uses a private one
- a kubeconfig for the identity in step 4, also through your password manager

## Test the token

First run this line by itself. Paste the API key and press `enter`. The screen shows nothing:

```bash
read -rs ARGOCD_TOKEN
```

Then run this, with your address:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$ARGOCD_TOKEN" | curl -s -K - \
  -H 'Content-Type: application/json' 'https://argocd.example.com/api/v1/account/can-i/applications/get/*/*'
```

`{"value":"yes"}` means that the key is correct and can read all the applications.

A run shows a short message. The cause is also in the evidence file, in `metadata.api_failures`:

| Message | Cause and fix |
|---|---|
| `Argo CD refused the token` | The key is wrong, too old or deleted. Create a new one. |
| `the account needs applications, get on every object` | The policy does not have the line, or limits it to a project. Do step 2. |
| `Argo CD manages more applications than this account can see` | A `deny` rule hides some applications. Remove it for this account. |
| `the application controller has not reported on` | The controller does not run, or the cluster has the annotation `argocd.argoproj.io/skip-reconcile`. Without a recent count, the fetchers cannot check the list. |
| `the built-in admin account is not in the list` | A `deny` rule hides some accounts. Remove it for this account. |
| `does not show whether sign-in is required` | A proxy in front of Argo CD answered. Use an address that goes directly to Argo CD. |
| `SSLError` | The certificate is from a private authority. Set `ca_bundle`. |
| `answered with a redirect` | The address is wrong. Use the address that the browser shows, with `https`. |
| `no usable Kubernetes credentials were found` | Set `KUBECONFIG` to the kubeconfig file, and check `kubernetes_context`. |
| `the identity needs get on both ConfigMaps` | Do step 4. |
| `argocd-cm does not match this Argo CD` | The kubeconfig is for a different cluster or namespace. Set `kubernetes_context` or `namespace`. If only `accounts` is different, a `deny` rule can also hide an account. |

## Add it and run it

The address goes in the manifest. The TUI has no screen for it, so start with these commands:

```bash
paramify manifest new argocd     # skip this if you have the manifest
paramify manifest set-platform-config argocd base_url=https://argocd.example.com -f argocd
```

Put the API key in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

```text
ARGOCD_TOKEN=
```

**In the TUI**

1. Open `paramify tui` and open the manifest `argocd`.
2. Press `/`, type `argocd_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest add argocd_application_sync -f argocd
paramify manifest set-secret argocd_application_sync token ARGOCD_TOKEN -f argocd
paramify run manifests/argocd.yaml
```

For each other fetcher, repeat the `add` line and the `set-secret` line with its name.

`argocd_access_control` reads the cluster of your current kubeconfig context. If you cannot get Kubernetes access, leave that part out:

```bash
paramify manifest set-config argocd_access_control read_configmaps=false -f argocd
```

The evidence then says that the access policy was not collected, and that the list of accounts is not proven complete.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings

These settings are optional. Set the first one for the platform, as you did for `base_url`. For the others, select the fetcher in the manifest list and press `e`.

| Fetcher | Setting | What it does |
|---|---|---|
| All | `ca_bundle` | Path to the certificate file of a private certificate authority |
| `argocd_application_sync` | `max_comparison_age_minutes` | Your maximum time since Argo CD compared an application with Git. Without it, the fetcher shows the time but does not judge it. |
| `argocd_access_control` | `max_api_key_age_days` | Your maximum age for an API key. Without it, the fetcher shows the age but does not judge it. |
| `argocd_access_control` | `kubernetes_context` | The kubeconfig context of the cluster that runs Argo CD |
| `argocd_access_control` | `namespace` | The namespace of Argo CD. The default is `argocd`. |

For one more Argo CD instance, make a second manifest.

## Change the token

1. The administrator creates a new key with the command in step 3.
2. Put the new key in `.env`, and run one fetcher.
3. The administrator deletes the old key with `argocd account delete-token --account paramify-evidence ID`.

## Known limits

- **The history is a window.** Argo CD keeps the last 10 successful syncs of each application. It does not keep failed syncs, partial syncs or self-heal corrections. Collect often, or keep the Argo CD events in your log system.
- **`Synced` has exceptions.** Argo CD ignores the differences that you tell it to ignore. After someone syncs files from their own computer, it compares with those files and not with Git. The evidence counts both cases.
- **A sync window or a pause stops self-heal.** The evidence counts these applications, and does not count them as self-healing.
- **A cluster can be hidden.** If `deny` rules hide a cluster and its applications, the fetchers do not see the count of that cluster, and do not notice it.
- **A project can be hidden.** If a `deny` rule hides a project that no application uses, the fetcher does not notice it.
- **The ConfigMaps are matched to Argo CD** by the accounts, the namespace, `url` and `installationID`. If your instances have the same accounts and none has a `url`, set `url` in `argocd-cm`. If not, the fetcher cannot tell them apart.
- **ApplicationSets** are not collected. The evidence shows only the applications that they make.
- **Repositories that skip the TLS or SSH host check** (`insecure`) are not collected.
- **The setting `oidc.tls.insecure.skip.verify`**, which turns off the certificate check for single sign-on, is not collected.
- **Resource exclusions** (`resource.exclusions`) are not collected. Argo CD ignores these resource kinds, so it shows no drift for them.
- **Resources outside Argo CD** are not in this evidence.

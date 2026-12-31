# Collect compliance evidence from Azure

These fetchers read the configuration of your Azure subscriptions, Microsoft Entra ID, Microsoft Sentinel and Azure DevOps. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Azure. For Azure DevOps, see the [Azure DevOps page](AZURE_DEVOPS.md).

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the secret](#change-the-secret)

## What you get

There are more than 100 Azure fetchers. Start with a few for the KSIs that you need. This table shows good first choices:

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Do all users have MFA? | `azure_entra_mfa_status` | `EVD-AZURE-ENTRA-MFA` | IAM-APM |
| Which Conditional Access policies are on, and who is excluded? | `azure_entra_conditional_access_policies` | `EVD-AZURE-ENTRA-CA-POLICIES` | IAM-JIT, IAM-ELP, IAM-SUS, IAM-APM |
| Who holds an administrator role in Entra ID? | `azure_entra_privileged_roles` | `EVD-AZURE-ENTRA-PRIV-ROLES` | IAM-ELP |
| Who holds Owner, Contributor and other roles in a subscription? | `azure_rbac_role_assignments` | `EVD-AZURE-RBAC-ASSIGNMENTS` | IAM-ELP, CNA-DFP, IAM-JIT, MLA-ALA |
| Can the internet reach administrator ports? | `azure_network_security_groups` | `EVD-AZURE-NSG` | CNA-RNT, CNA-MAT, CNA-ULN, CNA-DFP |
| Whose key encrypts the storage accounts, and are any public? | `azure_storage_encryption_status` | `EVD-AZURE-STORAGE-ENC` | SVC-SIN, SVC-ASM, CNA-RNT, CNA-OFA, RPL-ABO, PIY-GIV |
| Are the SQL databases encrypted? | `azure_sql_encryption_status` | `EVD-AZURE-SQL-ENC` | SVC-SIN |
| Are the key vaults protected from deletion and from the internet? | `azure_key_vault_configuration` | `EVD-AZURE-KEYVAULT-CFG` | IAM-ELP, CNA-MAT, CNA-RNT, SVC-SIN, MLA-LET |
| Are the virtual machines hardened? | `azure_vm_hardening_status` | `EVD-AZURE-VM-HARDENING` | CNA-MAT, SVC-VRI, IAM-APM, SVC-SIN |
| Is the Activity Log exported? | `azure_diagnostic_settings` | `EVD-AZURE-DIAG-SETTINGS` | MLA-LET, MLA-OSM, CMT-LMC |
| Which Defender for Cloud plans are on? | `azure_defender_plans` | `EVD-AZURE-DEFENDER` | CNA-EIS, SVC-EIS, MLA-RVL |
| Are the backups set up, and do they run? | `azure_backup_recovery_status` | `EVD-AZURE-BACKUP-RECOVERY` | RPL-ABO, RPL-RRO, RPL-TRC |

To see them all, open the [full list](REFERENCE.md), or open `paramify tui`, press `/` and type `azure`. To start from a KSI, see [Find the fetchers for a KSI](../../docs/ksi_mapping_guide.md).

## Before you start

- **An Azure and Entra administrator.** They must be able to register an app, give admin consent, and give roles on the subscriptions. This is often not you, so the next section is written for that person.
- **The subscription IDs** that are in scope, and your **tenant ID**.
- **The Azure packages.** The usual install does not include them. Add them one time:

  ```bash
  cd ~/paramify-fetchers
  .venv/bin/pip install -e '.[all,azure]'
  ```

## Create access

> **For the Azure administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a read-only identity for your subscriptions and Entra ID. The fetchers do not change anything in Azure.

Choose where the fetchers run:

| Where | Use | Stored secret? |
|---|---|---|
| A person's computer, or a server outside Azure | [An app registration](#1-make-the-identity) | Yes |
| A server or container in Azure | [A managed identity](#in-azure-a-managed-identity) | No |
| A computer, only to try the subscription fetchers | [Your own login](#to-try-it-your-own-login) | No |

### 1. Make the identity

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID → App registrations** and select **New registration**.
2. Name it `paramify-evidence`, select accounts in this organization only, and register it.
3. On the overview page, copy the **Application (client) ID** and the **Directory (tenant) ID**.
4. Go to **Certificates & secrets → Client secrets** and select **New client secret**. Choose an end date and select **Add**. Copy the **Value**. You see it only once.

Microsoft docs: [Register an app and create a service principal](https://learn.microsoft.com/en-us/entra/identity-platform/howto-create-service-principal-portal)

### 2. Give it Reader on the subscriptions

On each subscription in scope, go to **Access control (IAM) → Add role assignment**. Select the role **Reader**, and select the app as the member.

Reader covers most of the fetchers for subscriptions, Defender for Cloud and Microsoft Sentinel. It does not permit changes, and it cannot read stored files or the values of secrets. It does let the app query the logs in Log Analytics.

Some fetchers need one more thing. Skip the ones that you do not use:

| Fetcher | Also needs |
|---|---|
| `azure_aks_workload_security` | Azure Kubernetes Service Cluster User Role and Azure Kubernetes Service RBAC Reader on each cluster, and a network path to the cluster |
| `azure_velero_backups` | Storage Blob Data Reader on each Velero backup container |
| `azure_security_spend` | Cost Management Reader on the subscription |
| `azure_entra_diagnostic_settings` | The Entra role Security Reader. Set it in Entra ID, not on the subscription. |
| `azure_key_vault_key_rotation` | Optional: Key Vault Reader on each vault, to read the dates of certificates |

For optional extras and narrower roles, see the [access list for each fetcher](REFERENCE.md#access).

### 3. Give it permission to read Entra ID

Do this for the `azure_entra_` fetchers, `azure_residual_resources` and `azure_attack_simulation_training`. Two do not need it: `azure_entra_diagnostic_settings` needs the role in step 2, and `azure_entra_sign_in_logs` reads the logs in Log Analytics with the Reader role. On the app, go to **API permissions → Add a permission → Microsoft Graph → Application permissions**. Select the permissions, then select **Grant admin consent**.

| Permission | Necessary for |
|---|---|
| `Directory.Read.All` | Users, groups, role members and names, in most of the Entra fetchers |
| `Policy.Read.All` | Conditional Access, sign-in methods, emergency accounts |
| `AuditLog.Read.All` | MFA status, sign-ins, dormant accounts, emergency accounts |
| `Application.Read.All` | App registrations and service principals |
| `Organization.Read.All` | The tenant name in the evidence, and the certificate authorities that the tenant trusts |
| `RoleManagement.Read.Directory` | Privileged Identity Management (PIM) |
| `IdentityRiskyUser.Read.All` and `SecurityAlert.Read.All` | Risky users |
| `AccessReview.Read.All` | Access reviews |
| `AttackSimulation.Read.All` | Phishing simulations |
| `Member.Read.Hidden` | Optional: members of groups with hidden membership |
| `PublicKeyInfrastructure.Read.All` | Optional: certificate authorities in the newer trust store |

Give only the rows that you need. We compared this list with the fetchers and with Microsoft's documentation for each call.

Some data also needs a Microsoft license. Sign-in activity needs Entra ID P1. PIM, access reviews and risky users need Entra ID P2.

Microsoft docs: [Configure permissions and give admin consent](https://learn.microsoft.com/en-us/graph/auth-v2-service)

### 4. Send back three things

- **The tenant ID** and **the client ID**. These are not secret.
- **The client secret**, and its end date. Share it through your password manager, not by email or chat.

Also send the subscription IDs that have the Reader role.

### 5. Save the values

The person who collects puts these in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

| Variable | Value |
|---|---|
| `AZURE_TENANT_ID` | The tenant ID |
| `AZURE_CLIENT_ID` | The client ID |
| `AZURE_CLIENT_SECRET` | The client secret |

Set all three. All the Azure fetchers use them.

### In Azure: a managed identity

Attach a managed identity to the virtual machine, App Service or container, and give it the same roles. The fetchers find it automatically. On AKS, use workload identity.

- The admin center has no screen that gives Graph permissions to a managed identity. Use [the Azure CLI or PowerShell](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-assign-app-role-managed-identity).
- For a user-assigned identity, set `AZURE_CLIENT_ID` to its client ID.
- Do not leave a person's `az login` on that computer. Some fetchers try it first.

### To try it: your own login

Install [the Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli), then sign in:

```bash
az login
```

This is good for a first test of the subscription fetchers. For the Entra fetchers, use the app registration: some of them get a `403` with a person's login, whatever roles the person has.

## Test the access

After you make a manifest in the next section, run this command:

```bash
paramify doctor manifests/azure.yaml --probe
```

Under **Credentials (live)**, it shows who is signed in and one subscription that the identity can read. It does not test Entra ID or Azure DevOps, and it works only with the public Azure cloud.

| Result | Cause and fix |
|---|---|
| A subscription name | The sign-in and the Reader role work. |
| `none visible` | The sign-in works, but the identity has no role on a subscription. Do [step 2](#2-give-it-reader-on-the-subscriptions). |
| An error with a link to `defaultazurecredential/troubleshoot` | No sign-in works. Make sure that the three variables are set and correct. |

These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `EnvironmentCredential authentication unavailable` | The three variables are not all set, and there is no other sign-in. |
| `Unable to get authority configuration` | The tenant ID is wrong. |
| `could not identify the tenant` | An Entra fetcher could not sign in, or `Organization.Read.All` is missing. |
| `403`, `Forbidden` or `not_authorized` | A role or a Graph permission is missing. The message names the call. Find the fetcher in the [access list](REFERENCE.md#access). |

If `azure_entra_mfa_status` gets a `403` for the registration report, also add the Graph permission `Reports.Read.All`. Microsoft's documentation does not list it as necessary.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `azure`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter the **subscription_id**. For an `azure_entra_` fetcher, enter the **tenant_id** if the form has that field. In **environment**, you can enter a label, for example `prod`. Select **Save**.
5. Add one target for each subscription. Then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new azure     # skip this if you have the manifest
paramify manifest add azure_network_security_groups -f azure
paramify manifest add-target azure_network_security_groups subscription_id=YOUR-SUBSCRIPTION-ID environment=prod -f azure
paramify manifest add azure_entra_mfa_status -f azure
paramify manifest add-target azure_entra_mfa_status tenant_id=YOUR-TENANT-ID -f azure
paramify run manifests/azure.yaml
```

To add many fetchers at one time, copy an example to the `manifests` folder and change the IDs: [identity](../../examples/azure_identity_and_access.yaml), [storage and network](../../examples/azure_data_at_rest.yaml), [databases](../../examples/azure_database_posture.yaml), [virtual machines and containers](../../examples/azure_compute_posture.yaml), [web apps](../../examples/azure_appservice_posture.yaml), or [keys and monitoring](../../examples/azure_keys_and_monitoring.yaml).

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **Always set the subscription.** Without a target, a fetcher reads only the first enabled subscription that the identity can see.
- **A service that you do not use** is not a failure. The evidence says `not_registered` for it.
- **Percentages.** Before you read `0` as a finding, look at the total beside it. The value is also 0 when there is nothing to count.
- **Azure Government.** Set `AZURE_AUTHORITY_HOST` to `https://login.microsoftonline.us`. DoD tenants are not supported.
- **To leave resources out**, or to judge only some, see the settings in the [full list](REFERENCE.md#settings).

For more than one tenant, limits to one subscription, and how sign-in is chosen, see [the details](DETAILS.md).

## Change the secret

1. In **Certificates & secrets**, add a new client secret to the same app. Do not delete the old one yet.
2. Change `AZURE_CLIENT_SECRET`.
3. [Test the access](#test-the-access).
4. Delete the old secret in Entra ID.

# Azure DevOps

These six fetchers read an Azure DevOps organization: pipelines, work items, users, permissions, service connections and auditing. They only read. For Azure subscriptions and Entra ID, see the [Azure page](README.md).

They work with Azure DevOps Services (`https://dev.azure.com/your-org`), not with Azure DevOps Server.

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Do pipelines test and scan code before they deploy it? | `azure_devops_pipelines` | `EVD-AZURE-DEVOPS-PIPELINES` | CMT-RMV, CMT-VTD, SVC-VRI |
| Were changes approved, and is security work overdue? | `azure_devops_work_items` | `EVD-AZURE-DEVOPS-WORK-ITEMS` | CMT-LMC, PIY-RES, CMT-RVP, PIY-RSD |
| Who has access, and who is inactive? | `azure_devops_identities` | `EVD-AZURE-DEVOPS-IDENTITIES` | IAM-AAM, IAM-JIT |
| Who can bypass branch policies or change permissions? | `azure_devops_permissions` | `EVD-AZURE-DEVOPS-PERMISSIONS` | IAM-ELP |
| How do pipelines sign in to other systems? | `azure_devops_service_connections` | `EVD-AZURE-DEVOPS-SERVICE-CONNECTIONS` | SVC-ASM |
| Is auditing on, and where do the audit logs go? | `azure_devops_audit_streams` | `EVD-AZURE-DEVOPS-AUDIT-STREAMS` | MLA-LET |

## Create access

> **For the Azure DevOps administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a personal access token (PAT) for your organization. The fetchers do not change anything, but Azure DevOps has no read-only scope for some data. Those rows are marked.

A token can never do more than the user who made it. Use an account that can read all the projects in scope. If it can't see any project, the fetchers that read projects fail.

1. In Azure DevOps, open your **user settings** and select **Personal access tokens**.
2. Select **New Token**. Name it `paramify-evidence`, select the organization, and set an end date.
3. Select only the scopes for the fetchers that you use:

   | Fetcher | Scopes |
   |---|---|
   | `azure_devops_pipelines` | Read: Build, Code, Test Management, Project and Team, Release. Also Environment (Read & manage): no read-only scope exists. |
   | `azure_devops_work_items` | Read: Work Items, Code, Project and Team |
   | `azure_devops_identities` | Read: Graph, Member Entitlement Management |
   | `azure_devops_permissions` | Read: Identity, Code, Project and Team. Also Security (Manage): no read-only scope exists. |
   | `azure_devops_service_connections` | Read: Service Connections, Variable Groups, Secure Files, Build, Project and Team |
   | `azure_devops_audit_streams` | Read Audit Log. The user also needs the permissions View audit log and Manage audit streams. |

4. Select **Create** and copy the token. You see it only once.
5. Send back the token, its end date and the web address of the organization. Share the token through your password manager, not by email or chat.

Microsoft docs: [Use personal access tokens](https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate)

**Without a token.** The fetchers can also use the [Azure sign-in](README.md#create-access), if you add that identity to the organization. See the [access list](REFERENCE.md#access) for what it needs. Azure DevOps hides service connections that the identity has no role on, and gives no error. For `azure_devops_service_connections`, make sure that the evidence lists all of them.

## Add it and run it

Save the token as `AZURE_DEVOPS_PAT` in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials). Install the Azure packages, as the [Azure page](README.md#before-you-start) shows.

**In the TUI**

1. Press `/`, type `azure_devops`, press `enter`, and select a fetcher. Press `a` to add it.
2. Press `tab` until the manifest list is active, and select the fetcher.
3. Press `t`, then `a`. Enter the **organization_url**. Leave **pat** as `AZURE_DEVOPS_PAT`. In **projects**, you can name some projects, if the fetcher has this field. Select **Save**, then press `esc`.
4. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest add azure_devops_work_items -f azure
paramify manifest add-target azure_devops_work_items organization_url=https://dev.azure.com/your-org --secret pat=AZURE_DEVOPS_PAT -f azure
paramify run manifests/azure.yaml
```

To read approvals from your own work item fields, see these examples: [change approvals](../../examples/azure_devops_change_approvals.yaml) and [an approval field](../../examples/azure_devops_approval_field.yaml).

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Change the token

Make a new token with the same scopes, change `AZURE_DEVOPS_PAT`, and run one fetcher. Then revoke the old token.

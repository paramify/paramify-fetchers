# Collect compliance evidence from Jira

These fetchers read your Jira Cloud site: finding, change and incident tickets, projects, administrators and the audit log. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Jira.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Are findings tracked to closure, with an owner and a due date? | `jira_remediation_items` | `EVD-JIRA-REMEDIATION-ITEMS` | RPL-TRC |
| Were changes approved and tested before they were deployed? | `jira_change_requests` | `EVD-JIRA-CHANGE-REQUESTS` | CMT-LMC |
| Were incidents reported in time, with a post-mortem? | `jira_incident_postmortems` | `EVD-JIRA-INCIDENT-POSTMORTEMS` | INR-AAR, INR-RPI |
| Which projects, service desks and recent issues are on the site? | `jira_site_inventory` | `EVD-JIRA-SITE-INVENTORY` | CMT-LMC, INR-RPI |
| Who changed the configuration of Jira? | `jira_audit_records` | `EVD-JIRA-AUDIT-RECORDS` | CMT-LMC |
| Who are the administrators, and who has privileged project access? | `jira_access_roles` | `EVD-JIRA-ACCESS-ROLES` | IAM-ELP |

The last two need an account that is a Jira administrator. This page calls them the **administrator fetchers**. The other four need only a normal account.

For every setting, see the [full list](REFERENCE.md).

## Before you start

- **Jira Cloud.** The fetchers do not work with Jira Data Center or Server.
- **A Jira administrator** to create the account and its token. This is often not you, so the next section is written for that person.
- **The projects** that hold your finding, change and incident tickets.
- **Network access** from the computer that runs the fetchers to `api.atlassian.com` on port 443.

## Create access

> **For the Jira administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an account and an API token that can only read. The fetchers do not change anything in Jira.

### 1. Create the account

Use a service account, or a separate user account that only the fetchers use. Give it:

- Access to the Jira app.
- The **Browse projects** permission in each project to collect.

> **Caution:** Jira gives no error for a project that the account cannot see. That project is not in the evidence. If the account cannot see your post-mortem project, incidents show as having no post-mortem.

### 2. Create the token

For a service account:

1. In [Atlassian Administration](https://admin.atlassian.com), select **Directory → Service accounts**, and select the account.
2. Select **Create credentials → API token**. Enter a name and an expiration date of 365 days or less.
3. Select the scopes below. Then select **Create** and copy the token. You see it only once.

For a user account, sign in as that user. Open [API tokens](https://id.atlassian.com/manage-profile/security/api-tokens) and select **Create API token with scopes**. Then select the **Jira** app and the same scopes.

```text
read:application-role:jira
read:avatar:jira
read:field-configuration:jira
read:field.default-value:jira
read:field.option:jira
read:field:jira
read:group:jira
read:issue-details:jira
read:issue-meta:jira
read:issue-security-level:jira
read:issue-status:jira
read:issue-type-hierarchy:jira
read:issue-type:jira
read:issue.changelog:jira
read:issue.vote:jira
read:issue:jira
read:priority:jira
read:project-category:jira
read:project-version:jira
read:project.component:jira
read:project.property:jira
read:project:jira
read:status:jira
read:user:jira
```

If you use Jira Service Management, also add `read:servicedesk:jira-service-management`.

Do not create a token without scopes. It can do everything that the account can do.

Atlassian docs: [Service account tokens](https://support.atlassian.com/user-management/docs/manage-api-tokens-for-service-accounts/) · [User account tokens](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/)

### 3. Decide about the administrator fetchers

`jira_audit_records` and `jira_access_roles` need the **Administer Jira** global permission. Jira has no smaller permission for this data. If your policy does not permit it, omit these two fetchers.

If your policy permits it, create a second account with **Administer Jira**. Give its token only these scopes:

```text
read:application-role:jira
read:audit-log:jira
read:avatar:jira
read:field:jira
read:group:jira
read:issue-type-hierarchy:jira
read:issue-type:jira
read:permission-scheme:jira
read:permission:jira
read:project-category:jira
read:project-role:jira
read:project-version:jira
read:project.component:jira
read:project.property:jira
read:project:jira
read:user:jira
```

Do not add `manage:jira-configuration`, because it can also write.

### 4. Send back four things

- **The email address** of the account. For the second account, send its email address also.
- **The token**, or both tokens, and the expiration dates. Share tokens through your password manager, not by email or chat.
- **The cloud ID.** Open `https://your-site.atlassian.net/_edge/tenant_info` in a browser and copy the value of `cloudId`.
- **The projects** that the account can see.

## Test the token

A token with scopes works only at `api.atlassian.com`, not at the address of your site. Your Jira address for the fetchers is:

```text
https://api.atlassian.com/ex/jira/YOUR-CLOUD-ID
```

Save the token in your terminal. Run this line by itself, paste the token and press `enter`. The token does not show on the screen.

```bash
read -rs JIRA_API_TOKEN
```

Then ask Jira who you are. Use your own email address and cloud ID.

```bash
curl -sS -u "account@example.com:$JIRA_API_TOKEN" \
  "https://api.atlassian.com/ex/jira/YOUR-CLOUD-ID/rest/api/3/myself"
```

| Result | Cause and fix |
|---|---|
| `accountId` and the name of the account | The token works. |
| `{"code":401,"message":"Unauthorized"}` | The email address or the token is wrong, or the token expired. |
| `Unauthorized; scope does not match` | The token does not have all the scopes. This is also the result if you use the address of your site. |
| `"status":404` and `Not Found` | The cloud ID is wrong. |

## Add it and run it

Save the email address as `JIRA_EMAIL` and the token as `JIRA_API_TOKEN` in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

**First, set the Jira address**

The TUI cannot set the address, because all the Jira fetchers share it. Create the manifest and set the address with commands, one time:

```bash
paramify manifest new jira     # skip this if you have the manifest
paramify manifest set-platform-config jira base_url=https://api.atlassian.com/ex/jira/YOUR-CLOUD-ID -f jira
```

**In the TUI**

1. Open `paramify tui` and open the manifest.
2. Press `/`, type `jira`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher. Press `e` for its settings.
4. In **jql**, enter the search that finds your tickets. See [Choose the tickets](#choose-the-tickets). `jira_site_inventory` and the administrator fetchers do not need one.
5. For an administrator fetcher, change the variable names under **secrets** to `JIRA_ADMIN_EMAIL` and `JIRA_ADMIN_API_TOKEN`. Put the values for the second account in `.env`.
6. Select **Save**. Then press `2`, and `ctrl+r` to run.

**With commands**

```bash
paramify manifest add jira_remediation_items -f jira
paramify manifest set-secret jira_remediation_items email JIRA_EMAIL -f jira
paramify manifest set-secret jira_remediation_items api_token JIRA_API_TOKEN -f jira
paramify manifest set-config jira_remediation_items 'jql=project = OPS AND labels = finding' -f jira
paramify run manifests/jira.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

### Choose the tickets

Three fetchers need a Jira search (JQL). Test the search in Jira first. Include closed tickets, because closure is part of the evidence.

| Fetcher | Example |
|---|---|
| `jira_remediation_items` | `project = OPS AND labels = finding` |
| `jira_change_requests` | `project = CCB` |
| `jira_incident_postmortems` | `project = IR AND issuetype = Incident` |

### Match your field names

`jira_change_requests` and `jira_incident_postmortems` read custom fields, for example the approver of a change. Each site has different names for these fields. Thus the first run usually fails, and the evidence lists the unknown names in `field_problems`.

Enter your names in **field_names**. An empty value stops the checks that use that field.

```bash
paramify manifest set-config jira_change_requests \
  'field_names={"approver": "Approved by", "deployed_at": "Release date", "risk": ""}' -f jira
```

For all the fields and their default names, see [Field names](DETAILS.md#field-names).

## Settings and limits

- **projects** (`jira_site_inventory`): collect only these projects.
- **lookback_days**: how many days of issues (`jira_site_inventory`) or audit records (`jira_audit_records`) to collect. The default is 90.
- **due_date_field** (`jira_remediation_items`): the name of your field, if you do not use Jira's **Due date**.
- **approved_statuses** and **deployed_statuses** (`jira_change_requests`): use these if a status shows the approval or the deployment.
- **Organization administrators are not included.** Jira does not list them. Export them from Atlassian Administration. The audit log of your Atlassian organization is also not included.

For how each check works, see [the details](DETAILS.md).

## Change the token

1. Create a new token with the same scopes. Do not delete the old one yet.
2. [Test the new token](#test-the-token).
3. Change the value of `JIRA_API_TOKEN` and run one fetcher.
4. Delete the old token.

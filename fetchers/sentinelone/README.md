# Collect compliance evidence from SentinelOne

These fetchers read a SentinelOne console: agents, policies, sites, users, detection rules and activity. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to SentinelOne.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which devices have the agent, and when was each last scanned? | `sentinelone_agents` | `EVD-S1-AGENT` | PIY-GIV, CNA-EIS |
| Do the policies block threats, and do agents upgrade automatically? | `sentinelone_policies` | `EVD-S1-POLICY` | CNA-EIS |
| Which sites and groups exist, and which groups use the policy of their site? | `sentinelone_sites` | `EVD-S1-SITE` | None |
| Which users exist, do they have 2FA, and who is an administrator? | `sentinelone_user_config` | `EVD-S1-USER` | IAM-APM, IAM-ELP |
| Which custom detection rules exist, and when did each last give an alert? | `sentinelone_cloud_detection_rules` | `EVD-S1-CLOUD-RULE` | MLA-RVL |
| What security activity did the console record, and which alerts wait too long for a review? | `sentinelone_activities` | `EVD-S1-ACTIVITY` | MLA-RVL |
| Which assets does SentinelOne know about, and are they healthy? | `sentinelone_xdr_assets` | `EVD-S1-XDR-ASSET` | PIY-GIV |

For every fetcher, see the [full list](REFERENCE.md).

## Before you start

- **A SentinelOne administrator** who can create service users. This is often not you, so the next section is written for that person.
- **The address of your console**, for example `https://your-org.sentinelone.net`. The computer that runs the fetchers must be able to reach it.

## Create access

> **For the SentinelOne administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need the API token of a service user that can only read. The fetchers do not change anything in SentinelOne.

The service user needs the **Viewer** role at **Account** scope. For `sentinelone_cloud_detection_rules`, the role must also have the **Skylight Query API** view permission. Without it, that fetcher fails.

> **Caution:** Do not use Site scope. With a narrower scope, SentinelOne gives no error. It returns only what the user can see, so the evidence is not complete.

### 1. Create the service user

1. In the SentinelOne console, open **Settings → Users → Service Users**.
2. Select **Actions → Create New Service User**.
3. Name it `paramify-evidence`, set an expiration date, and select **Next**.
4. Select the account, and the role **Viewer**. If you have more than one account, select each one that is in scope.
5. Select **Create User**, and copy the API token. SentinelOne shows it only once.

SentinelOne's own documentation needs a sign-in to the console. These steps agree with the public guide of [Databricks](https://docs.databricks.com/aws/en/ingestion/lakeflow-connect/sentinel-one-activity-logs-source-setup) for the same type of token.

### 2. Send back two things

- **The API token**, and its expiration date. Share it through your password manager, not by email or chat.
- **The address of the console**. This is not a secret.

## Test the token

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs S1_TEST_TOKEN
```

It waits. Paste the token and press `enter`. The token does not show on the screen. Then run this command, with the address of your console:

```bash
curl -sS -w "\n%{http_code}\n" -H "Authorization: ApiToken $S1_TEST_TOKEN" \
  "https://your-org.sentinelone.net/web/api/v2.1/sites?limit=1"
```

The last line is the result:

| Result | Cause and fix |
|---|---|
| `200` | The token works. Find `totalItems` in the text above it, and make sure that it is the number of your sites. If it is too small, the scope is too narrow. |
| `401` | The token is wrong or expired. |
| `403` | The service user does not have the Viewer role. |
| `Could not resolve host` | The address of the console is wrong. |

In a run, some fetchers give only the message `1 API failures during collection`. To find the cause, look in the evidence file, under `api_failures`, or do this test.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `sentinelone`, press `enter`, and select a fetcher. Press `a` to add it. Do this for each fetcher. They have no targets.
3. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   SENTINELONE_API_TOKEN=your-token
   SENTINELONE_API_URL=https://your-org.sentinelone.net
   ```
4. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new sentinelone     # skip this if you have the manifest
paramify manifest add sentinelone_agents -f sentinelone
paramify manifest set-secret sentinelone_agents api_token SENTINELONE_API_TOKEN -f sentinelone
paramify manifest set-secret sentinelone_agents api_url SENTINELONE_API_URL -f sentinelone
paramify env -m manifests/sentinelone.yaml --write     # then enter the values in .env
paramify run manifests/sentinelone.yaml
```

Do the `add` and the two `set-secret` commands again for each fetcher.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

There is one setting. `sentinelone_activities` shows an alert as overdue when nobody starts a review in 7 days. To change the number of days, press `e` on the fetcher in the TUI and change **review_window_days**, or run this command:

```bash
paramify manifest set-config sentinelone_activities review_window_days=14 -f sentinelone
```

An alert that is in progress is not overdue. The setting does not change which alerts are in the evidence.

These limits are important when you read the evidence:

- **An empty result can pass.** Five fetchers pass when SentinelOne returns no records: agents, activities, detection rules, users and XDR assets. The file then says `No records found`, or for activities, it has zero counts. Make sure that this is correct before you use it as evidence. The fetchers for policies and sites fail instead.
- **Selected activity only.** `sentinelone_activities` reads 32 types of activity, not all of them. It also reads the threats and the cloud detection alerts that are not resolved. If the token cannot read one of these, the run fails and the alert counts are `null`.
- **An upload can fail with `403`.** The name of an alert can be a file path. A firewall in front of the upload can refuse a path such as `/bin/sh` or `../`. Allow it there.
- **Data sources.** `sentinelone_cloud_detection_rules` also asks the Singularity Data Lake which data sources sent data in the last hour. If this fails, the run fails as partial: the rules are kept, and `data_sources` has an error message in place of the list. An `HTTP 403` usually means that the role does not have the **Skylight Query API** view permission. An empty list with no error usually means that the scope of the token is wrong. The run passes with a notice, and `data_sources_query` shows the scope and the hour that the query covered.
- **A large console.** `sentinelone_policies` reads the policy of every group, so it can take some minutes. It stops after 30 minutes.
- **Personal data.** The user evidence has the names and email addresses of the console users.

## Change the token

SentinelOne cannot extend a token. An expired token makes every SentinelOne fetcher fail, so change it before its expiration date:

1. In **Settings → Users → Service Users**, select the service user, and generate a new API token from **Actions**. If you cannot, [create a new service user](#1-create-the-service-user).
2. Put the new value in `.env` or in your secret manager.
3. [Test the token](#test-the-token).

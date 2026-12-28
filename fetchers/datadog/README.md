# Datadog

These fetchers read monitoring, logging, security and incident data from Datadog. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Datadog.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the keys](#test-the-keys) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the keys](#change-the-keys)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which security detection rules did we make, and are they on? | `datadog_siem_detection_rules` | `EVD-DD-SIEM-RULES` | MLA-OSM, MLA-RVL |
| Which security signals did Datadog raise, and did someone look at them? | `datadog_siem_signals` | `EVD-DD-SIEM-SIGNALS` | MLA-RVL |
| Is Cloud SIEM active, and who gets its notifications? | `datadog_siem_configuration` | `EVD-DD-SIEM-CONFIG` | MLA-OSM |
| Which monitors send alerts? | `datadog_monitors_list` | `EVD-DD-MONITORS` | MLA-RVL |
| Which logs does Datadog process? | `datadog_log_pipelines` | `EVD-DD-LOG-PIPELINES` | MLA-LET |
| How long does Datadog keep our logs? | `datadog_log_indexes` | `EVD-DD-LOG-INDEXES` | MLA-LET |
| Do we keep a long-term copy of our logs? | `datadog_log_archives` | `EVD-DD-LOG-ARCHIVES` | MLA-OSM |
| Which hosts does Datadog see? | `datadog_agent_hosts` | `EVD-DD-AGENT-HOSTS` | PIY-GIV |
| Do the Datadog Agent checks pass on each host? | `datadog_infra_agent_checks` | `EVD-DD-INFRA-CHECKS` | MLA-EVC |
| Which containers does Datadog see? | `datadog_containers` | `EVD-DD-CONTAINERS` | PIY-GIV |
| Which services do we have, and who owns them? | `datadog_apm_services` | `EVD-DD-APM-SERVICES` | PIY-GIV |
| Which incidents did we have, and how were they resolved? | `datadog_incidents_list` | `EVD-DD-INCIDENTS-LIST` | INR-RPI |
| What happened during each incident? | `datadog_incident_timelines` | `EVD-DD-INCIDENT-TIMELINES` | INR-AAR |

You do not need all of them. Choose the fetchers for the Datadog products that you use.

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A Datadog administrator** to create the access. This is often not you, so the next section is written for that person.
- **Your Datadog site.** Look at the address where you sign in. The fetchers use **US1-FED** (Datadog for Government) if you do not set another site.
- **Network access** from the computer that runs the fetchers to the API address of your site, on port 443:

| You sign in at | Site | `DATADOG_BASE_URL` |
|---|---|---|
| `app.ddog-gov.com` | US1-FED | `https://api.ddog-gov.com` (default) |
| `us2.ddog-gov.com` | US2-FED | `https://api.us2.ddog-gov.com` |
| `app.datadoghq.com` | US1 | `https://api.datadoghq.com` |
| `us3.datadoghq.com` | US3 | `https://api.us3.datadoghq.com` |
| `us5.datadoghq.com` | US5 | `https://api.us5.datadoghq.com` |
| `app.datadoghq.eu` | EU1 | `https://api.datadoghq.eu` |
| `ap1.datadoghq.com` | AP1 | `https://api.ap1.datadoghq.com` |
| `ap2.datadoghq.com` | AP2 | `https://api.ap2.datadoghq.com` |
| `uk1.datadoghq.com` | UK1 | `https://api.uk1.datadoghq.com` |

If your company has its own address, your site is at the top of **My Preferences** in Datadog.

## Create access

> **For the Datadog administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an API key and an application key for a service account that can only read. The fetchers do not change anything in Datadog.

### 1. Create a service account

1. In Datadog, go to **Organization Settings → Service Accounts** and select **New Service Account**.
2. Name it `paramify-evidence`, and enter an email address.
3. In **Assign Roles**, select **Datadog Read Only Role**. Select **Create Service Account**.

This role is sufficient, with one exception. `datadog_siem_configuration` also reads the webhooks that get security notifications. That needs **Integrations Read**, which the role does not have. If your detection rules notify a webhook, make a custom role with only **Integrations Read** and add it to the account.

For the permission of each fetcher, see [Permissions](DETAILS.md#permissions).

### 2. Create the two keys

1. Select the new service account. Under its application keys, select **New Key**. Name it `paramify-evidence`, and select **Create Key**. Copy the key now, because you cannot see it again.
2. Go to **Organization Settings → API Keys** and select **New Key**. Name it `paramify-evidence`, and select **Create API key**. Copy the key.

The API key identifies your organization. The application key has the permissions of the service account.

Datadog docs: [Service accounts](https://docs.datadoghq.com/account_management/org_settings/service_accounts/), [API and application keys](https://docs.datadoghq.com/account_management/api-app-keys/)

### 3. Send back three things

- **The API key and the application key.** Share them through your password manager, not by email or chat.
- **The site**, from the table above. This is not a secret.

## Test the keys

Do this on the computer that runs the fetchers. Run these two commands, one at a time:

```bash
read -rs DD_TEST_API_KEY
```

```bash
read -rs DD_TEST_APP_KEY
```

Each one waits. Paste the key and press `enter`. The key does not show on the screen. Then run this command. If your site is not US1-FED, change the address.

```bash
curl -sS -w " %{http_code}\n" -H "DD-API-KEY: $DD_TEST_API_KEY" -H "DD-APPLICATION-KEY: $DD_TEST_APP_KEY" \
  "https://api.ddog-gov.com/api/v2/validate_keys"
```

| Result | Cause and fix |
|---|---|
| `200` | Both keys work on this site. |
| `401` or `403` | One of the keys is wrong, or the keys are for another site. |
| `Could not resolve host` | The address is wrong. |

This test does not check the permissions. A fetcher that does not have a permission fails with `403`.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `datadog`, press `enter`, and select a fetcher. Press `a` to add it. Do this again for each one.
3. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials). Add the line for the site yourself, if you do not use US1-FED:

   ```text
   DATADOG_API_KEY=your-api-key
   DATADOG_APP_KEY=your-application-key
   DATADOG_BASE_URL=https://api.datadoghq.com
   ```
4. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new monitoring     # skip this if you have the manifest
paramify manifest add datadog_monitors_list -f monitoring
paramify manifest set-secret datadog_monitors_list api_key DATADOG_API_KEY -f monitoring
paramify manifest set-secret datadog_monitors_list app_key DATADOG_APP_KEY -f monitoring
paramify env -m manifests/monitoring.yaml --write     # then enter the values in .env
paramify run manifests/monitoring.yaml
```

For another fetcher, use the same three `manifest` commands with its name.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

Put these settings in `.env`:

| Variable | Default | For |
|---|---|---|
| `DATADOG_SIGNALS_LOOKBACK_DAYS` | 30 | `datadog_siem_signals`: the number of days to read |
| `DATADOG_INCIDENTS_LOOKBACK_DAYS` | 90 | `datadog_incidents_list` and `datadog_incident_timelines`: the number of days to read |

- **Log retention for audit logs.** Datadog does not mark which log indexes hold audit logs. So `datadog_log_indexes` includes all indexes in the retention numbers. To count only some of them, name them:

  ```bash
  paramify manifest set-config datadog_log_indexes audit_indexes="audit,security" -f monitoring
  ```
- **Detection rules:** the evidence contains only the rules that your organization made, not Datadog's default rules.
- **Hosts:** Datadog lists the hosts that it saw in the last three hours.
- **Cloud SIEM:** if it is not active, the evidence says so and the run passes. If the fetcher cannot check this, the run fails.
- **`datadog_incident_timelines`** uses an address that Datadog does not document. If it fails with `404` or `403`, use `datadog_incidents_list`.
- **Sensitive text.** Monitor messages, detection rules and incident timelines contain text that people wrote. Read it before you upload it.

### When a run fails

| Message contains | Cause and fix |
|---|---|
| `401 Client Error` | A key is wrong, or the site is wrong. [Test the keys](#test-the-keys). |
| `403 Client Error` | A permission is missing, or your organization does not have that product. See [Permissions](DETAILS.md#permissions). |
| `partial_failure` | Some data is missing. The summary numbers are `null`. Run it again. |
| An upload fails with `403` | A firewall can refuse text such as `<script`. Look for it in the monitor messages, rules or timelines. |

## Change the keys

1. Create a second key of the same type: [the two keys](#2-create-the-two-keys). Do not revoke the old one yet.
2. Change it in `.env` or in your secret manager.
3. [Test the new keys](#test-the-keys).
4. Revoke the old key in Datadog.

Datadog keys do not expire, so decide how often you change them. If someone disables the service account, its application key can stop working.

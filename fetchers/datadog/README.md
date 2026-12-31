# Collect compliance evidence from Datadog

These fetchers read monitoring, logging, security and incident data from Datadog. They also show how your Datadog organization itself is secured. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Datadog.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the keys](#test-the-keys) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the keys](#change-the-keys)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which security detection rules did we make, and are they on? | `datadog_siem_detection_rules` | `EVD-DD-SIEM-RULES` | MLA-OSM, MLA-RVL |
| Which security signals did Datadog raise, and did someone look at them? | `datadog_siem_signals` | `EVD-DD-SIEM-SIGNALS` | MLA-RVL |
| Is Cloud SIEM active, and who gets its notifications? | `datadog_siem_configuration` | `EVD-DD-SIEM-CONFIG` | MLA-OSM |
| Which monitors send alerts, and who gets them? | `datadog_monitors_list` | `EVD-DD-MONITORS` | MLA-RVL |
| Which sources send logs, and did one of them stop? | `datadog_log_sources` | `EVD-DD-LOG-SOURCES` | MLA-LET, MLA-OSM |
| How does Datadog process our logs, and what does it remove from them? | `datadog_log_pipelines` | `EVD-DD-LOG-PIPELINES` | MLA-LET, SVC-SIN |
| How long does Datadog keep our logs, and which logs does it leave out? | `datadog_log_indexes` | `EVD-DD-LOG-INDEXES` | MLA-LET, MLA-OSM |
| Do we keep a long-term copy of our logs, and is it encrypted? | `datadog_log_archives` | `EVD-DD-LOG-ARCHIVES` | MLA-OSM, SVC-SIN |
| Does Datadog find and hide sensitive data? | `datadog_sensitive_data_scanner` | `EVD-DD-SENSITIVE-DATA-SCANNER` | SVC-SIN |
| Which hosts does Datadog see? | `datadog_agent_hosts` | `EVD-DD-AGENT-HOSTS` | PIY-GIV |
| Do the Datadog Agent checks pass on each host? | `datadog_infra_agent_checks` | `EVD-DD-INFRA-CHECKS` | MLA-EVC |
| Which containers does Datadog see? | `datadog_containers` | `EVD-DD-CONTAINERS` | PIY-GIV |
| Which services do we have, and who owns them? | `datadog_apm_services` | `EVD-DD-APM-SERVICES` | PIY-GIV |
| Which incidents did we have, and how were they resolved? | `datadog_incidents_list` | `EVD-DD-INCIDENTS-LIST` | INR-RPI |
| What happened during each incident? | `datadog_incident_timelines` | `EVD-DD-INCIDENT-TIMELINES` | INR-AAR |
| Is our Datadog organization set up as Datadog recommends? | `datadog_org_security_settings` | `EVD-DD-ORG-SECURITY-SETTINGS` | CNA-IBP, MLA-LET, SVC-ACM, SVC-SIN |
| Who can use Datadog, and who has privileged access? | `datadog_users_roles` | `EVD-DD-USERS-ROLES` | IAM-ELP |
| Who owns each Datadog key, what can it do, and is it still used? | `datadog_api_app_keys` | `EVD-DD-API-APP-KEYS` | IAM-ELP, IAM-SNU, SVC-ASM |
| Does Datadog record who signed in and who changed something? | `datadog_audit_trail` | `EVD-DD-AUDIT-TRAIL` | MLA-LET, MLA-OSM |

You do not need all of them. Choose the fetchers for the Datadog products that you use.

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A Datadog administrator** to create the access. This is often not you, so the next section is written for that person.
- **Your IP allowlist**, if you use the one in Datadog. Add the address of the computer that runs the fetchers. If you do not, Datadog refuses every read.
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

### Required permissions

Find the row of each fetcher that you use. The names and roles are from Datadog's [API reference](https://docs.datadoghq.com/api/latest/) and [list of permissions](https://docs.datadoghq.com/account_management/rbac/permissions/#permissions-list).

| Fetcher | Permissions that it needs | Not in the Datadog Read Only Role | Without them |
|---|---|---|---|
| `datadog_siem_detection_rules` | `security_monitoring_rules_read`, `security_monitoring_filters_read` | None, the role is enough | The run fails. |
| `datadog_siem_signals` | `security_monitoring_signals_read`, `security_monitoring_filters_read` | None, the role is enough | The run fails. |
| `datadog_siem_configuration` | `security_monitoring_rules_read`, `security_monitoring_filters_read`, `security_monitoring_suppressions_read`, `security_monitoring_notification_profiles_read`. Also `integrations_read`, only if your detection rules notify a webhook | `integrations_read` | The run fails. |
| `datadog_monitors_list` | `monitors_read`. Optional: `monitors_downtime` | `monitors_downtime` | Without `monitors_read`, the run fails. Without `monitors_downtime`, the run passes, but it does not show which monitors are muted. |
| `datadog_log_sources` | `logs_read_data`, `logs_read_index_data`, `logs_read_config`, `integrations_read`. The last one is not confirmed: Datadog lists no permission for the list of integrations | `integrations_read` | The run fails. For `integrations_read`, only if Datadog refuses the list. |
| `datadog_log_pipelines` | `logs_read_config` | None, the role is enough | The run fails. |
| `datadog_log_indexes` | `logs_read_config` | None, the role is enough | The run fails. |
| `datadog_log_archives` | `logs_read_archives`, and `logs_read_config` or `logs_read_data` | None, the role is enough | The run fails. |
| `datadog_sensitive_data_scanner` | `data_scanner_read` | `data_scanner_read` | The run fails. |
| `datadog_agent_hosts` | `hosts_read` | None, the role is enough | The run fails. |
| `datadog_infra_agent_checks` | `hosts_read` | None, the role is enough | The run fails. |
| `datadog_containers` | Datadog lists no permission for the containers | None that Datadog lists | If Datadog refuses the read, the run fails. |
| `datadog_apm_services` | `apm_service_catalog_read` | None, the role is enough | The run fails. |
| `datadog_incidents_list` | `incident_read` | None, the role is enough | The run fails. |
| `datadog_incident_timelines` | `incident_read`. Datadog lists no permission for the timelines, because it does not document their address | None that Datadog lists | The run fails. |
| `datadog_org_security_settings` | `user_access_read`, `audit_logs_read`. Optional: `org_management`. Datadog lists no permission for the list of organization settings (`/api/v2/org_configs`) | `audit_logs_read`, `org_management`. Maybe `user_access_read`: Datadog does not say which role has it | The run fails. To run it without `org_management`, [change a setting](#organization-settings). |
| `datadog_users_roles` | `user_access_read` | Maybe `user_access_read`: Datadog does not say which role has it | The run fails. |
| `datadog_api_app_keys` | `api_keys_read`, `org_app_keys_read`, `user_access_read` | `api_keys_read`, `org_app_keys_read`. Maybe `user_access_read`: Datadog does not say which role has it | The run fails. |
| `datadog_audit_trail` | `audit_logs_read` | `audit_logs_read` | The run fails. |

Only the permissions marked as optional can be left out. If you cannot give one of the others, do not use that fetcher. When Datadog refuses a read, the run fails on purpose. If it passed, the missing data could look like a good result.

> **Caution:** three of these permissions let the account do more than the fetchers do.
>
> - `monitors_downtime` also lets the account mute monitors. Leave it out if the account must only read.
> - `org_management` also lets the account change organization settings. Datadog has no read-only permission for them. Leave it out if the account must only read, and [change the setting](#organization-settings).
> - `api_keys_read` also lets the account see the value of an API key. Datadog has no permission that only lists the keys. The fetcher reads only the lists, which do not contain the values. Leave it out if you do not use `datadog_api_app_keys`.

### 1. Create a service account

1. In Datadog, go to **Organization Settings → Service Accounts** and select **New Service Account**.
2. Name it `paramify-evidence`, and enter an email address.
3. In **Assign Roles**, select **Datadog Read Only Role**. Select **Create Service Account**.

If the [table](#required-permissions) names a permission that this role does not have, make a custom role with only the permissions that you need, and add it to the account. Do not give the account a higher standard role.

### 2. Create the two keys

1. Select the new service account. Under its application keys, select **New Key**. Name it `paramify-evidence`, and select **Create Key**. Copy the key now, because you cannot see it again.
2. Go to **Organization Settings → API Keys** and select **New Key**. Name it `paramify-evidence`, and select **Create API key**. Copy the key.

The API key identifies your organization. The application key has the permissions of the service account.

If you give the application key scopes, it can do only what the scopes name, also when the role permits more. Then add a scope for each permission in the [table](#required-permissions) that your fetchers need. Where the table says that Datadog lists no permission, Datadog does not say which scope to add. If it refuses one of those reads, use a key without scopes. The role still limits the key.

Datadog docs: [Service accounts](https://docs.datadoghq.com/account_management/org_settings/service_accounts/), [API and application keys](https://docs.datadoghq.com/account_management/api-app-keys/)

### 3. Send back three things

- **The API key and the application key.** Share them through your password manager, not by email or chat.
- **The site**, from [the list of sites](#before-you-start). This is not a secret.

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

This test does not check the permissions or the scopes. A fetcher that does not have a permission fails with `403`.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `datadog`, press `enter`, and select a fetcher. Press `a` to add it. Do this again for each one.
3. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials). If you do not use US1-FED, also remove the `#` before `DATADOG_BASE_URL` and enter the address of [your site](#before-you-start):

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
paramify manifest set-secret datadog_monitors_list base_url DATADOG_BASE_URL -f monitoring     # not for US1-FED
paramify env -m manifests/monitoring.yaml --write     # then enter the values in .env
paramify run manifests/monitoring.yaml
```

For another fetcher, use the same `manifest` commands with its name.

> **Important:** if your site is not US1-FED, do the `base_url` command for each fetcher. Without it, a value in your environment or secret manager has no effect, and the fetcher sends your keys to the US1-FED address. Then remove the `#` before `DATADOG_BASE_URL` in `.env` and enter the address. If your site is US1-FED, do not do this command. `paramify doctor` reports a connected variable that has no value.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

### The number of days to read

| Fetcher | Variable | Default |
|---|---|---|
| `datadog_siem_signals` | `DATADOG_SIGNALS_LOOKBACK_DAYS` | 30 |
| `datadog_incidents_list`, `datadog_incident_timelines` | `DATADOG_INCIDENTS_LOOKBACK_DAYS` | 90 |

The TUI connects these variables to the fetchers. With commands, connect each one that you change. If you do not, the fetcher uses the default and shows no message:

```bash
paramify manifest set-secret datadog_siem_signals signals_lookback_days DATADOG_SIGNALS_LOOKBACK_DAYS -f monitoring
paramify manifest set-secret datadog_incidents_list incidents_lookback_days DATADOG_INCIDENTS_LOOKBACK_DAYS -f monitoring
paramify manifest set-secret datadog_incident_timelines incidents_lookback_days DATADOG_INCIDENTS_LOOKBACK_DAYS -f monitoring
```

Then set the variable in `.env` or in your secret manager, for example `DATADOG_SIGNALS_LOOKBACK_DAYS=90`.

`datadog_audit_trail` reads the events of the last 30 days. This number is a setting in the manifest, from 1 to 90:

```bash
paramify manifest set-config datadog_audit_trail audit_lookback_days=90 -f monitoring
```

### Log sources

`datadog_log_sources` counts the logs of the last 7 days, and shows a source as quiet after 24 hours without a log. Give it the names of the sources that must send logs. Then the evidence shows which ones are missing:

```bash
paramify manifest set-config datadog_log_sources expected_sources="cloudtrail,nginx" -f monitoring
```

It counts only the logs that the account can see in the indexes. Datadog gives no message when a restriction hides some logs, so give the account access to all logs. To change the number of days, set `lookback_days` in the same way, from 1 to 90. For the other limits, see [Log sources](DETAILS.md#log-sources).

### Organization settings

`datadog_org_security_settings` uses the `org_management` permission for three things: the SAML and widget sharing settings, the IP allowlist and the domain allowlist. To run it without this permission, do this command:

```bash
paramify manifest set-config datadog_org_security_settings read_org_management=false -f monitoring
```

Then the run passes, and the evidence says what it left out. The SAML, widget sharing and IP allowlist values are `null`. The domain allowlist is still there, because Datadog also gives it in another list. If you do not do this command and the permission is missing, the run fails.

The fetcher always needs `user_access_read` and `audit_logs_read`. The Datadog Read Only Role does not have `audit_logs_read`, so this command alone is not sufficient for an account with only that role.

Datadog has the two allowlists only on some plans:

- **IP allowlist:** if your organization has none, Datadog answers `404`. The run passes, `ip_allowlist_read` is `none_for_this_organization`, and the other IP allowlist values are `null`. This is not the same as an allowlist that is turned off.
- **Domain allowlist:** Datadog does not document what it answers if your organization has none. If the run fails on it, the same command skips it.

### Settings that hold your own policy

Datadog does not know what your policy allows. Give your policy in these settings, so that each run uses the same one:

| Setting | Fetcher | What to enter | If you do not set it |
|---|---|---|---|
| `max_admin_users` | `datadog_org_security_settings` | The largest number of users that can have the Datadog Admin Role | The evidence gives the number and does not judge it. |
| `approved_privileged_users` | `datadog_users_roles` | The people and service accounts that can have privileged access | The evidence lists these accounts and does not judge them. |
| `approved_keys` | `datadog_api_app_keys` | The names or IDs of the keys that you allow | The evidence lists the keys and does not judge them. |
| `max_key_age_days` | `datadog_api_app_keys` | The number of days after which you change a key | 90 days |

```bash
paramify manifest set-config datadog_org_security_settings max_admin_users=5 -f monitoring
paramify manifest set-config datadog_users_roles approved_privileged_users="admin1@example.com,admin2@example.com" -f monitoring
paramify manifest set-config datadog_api_app_keys approved_keys="ci-deploy,agents-prod" -f monitoring
paramify manifest set-config datadog_api_app_keys max_key_age_days=180 -f monitoring
```

> **Important:** never enter the value of a key in `approved_keys`. If an entry looks like one, the run stops before it reads from Datadog.

A key name approves every key that has this name. To approve only one of them, use its ID. To keep the names out of the manifest, see [Keep identifying values out of the manifest](../../docs/config_injection_guide.md#6-keep-identifying-values-out-of-the-manifest). For the permissions that count as privileged, see [Users and roles](DETAILS.md#users-and-roles).

### Limits

- **Log retention for audit logs.** Datadog does not mark which log indexes hold audit logs. So `datadog_log_indexes` includes all indexes in the retention numbers. To count only some of them, name them:

  ```bash
  paramify manifest set-config datadog_log_indexes audit_indexes="audit,security" -f monitoring
  ```
- **Archives:** Datadog leaves out an archive that is restricted to other roles, and gives no message. Give the account a role that can read all of them.
- **Detection rules:** the evidence contains only the rules that your organization made, not Datadog's default rules.
- **Hosts:** Datadog lists the hosts that it saw in the last three hours.
- **Cloud SIEM:** if it is not active, the evidence says so and the run passes. If the fetcher cannot check this, the run fails.
- **MFA:** `datadog_users_roles` shows only Datadog's own MFA. It is `false` for a person who signs in only through SSO, because the identity provider has the MFA. So `false` alone is not a problem.
- **SSO setup and password policy:** Datadog's API does not give them. The evidence says `not_readable`.
- **Audit Trail:** Datadog keeps the events for 3 to 90 days, as your organization chose. The evidence contains only the events that Datadog still has.
- **Validators:** there are 26 for Datadog, and none is on until you choose it. Three of them need a [policy setting](#settings-that-hold-your-own-policy). For the list, see [Validators](DETAILS.md#validators).
- **`datadog_incident_timelines`** uses an address that Datadog does not document. If it fails with `404` or `403`, use `datadog_incidents_list`.
- **Sensitive text.** Monitor messages, detection rules and incident timelines contain text that people wrote. Read it before you upload it.

### When a run fails

| Message contains | Cause and fix |
|---|---|
| `401 Client Error` | A key is wrong, or the site is wrong. Look at the address in the message. If it is `api.ddog-gov.com` and that is not your site, do the [`base_url` command](#add-it-and-run-it). If the address is correct, [test the keys](#test-the-keys). |
| `403 Client Error` | The role does not have a permission, the application key has [scopes](#2-create-the-two-keys) that do not name it, or your organization does not have that product. Some messages start with the name of the permission. For the others, see [Required permissions](#required-permissions). |
| `partial_failure` | Some data is missing. The summary numbers are `null`. Run it again. |
| An upload fails with `403` | A firewall can refuse text such as `<script`. Look for it in the monitor messages, rules or timelines. |

## Change the keys

1. Create a second key of the same type: [the two keys](#2-create-the-two-keys). Do not revoke the old one yet.
2. Change it in `.env` or in your secret manager.
3. [Test the new keys](#test-the-keys).
4. Revoke the old key in Datadog.

Datadog keys do not expire, so decide how often you change them. If someone disables the service account, its application key can stop working.

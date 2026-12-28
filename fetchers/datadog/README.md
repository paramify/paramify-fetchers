# Datadog

Datadog fetchers pull security monitoring, logging, infrastructure, APM, and incident evidence from the Datadog API. They cover Cloud SIEM detection rules and signals, SIEM operational configuration, log sources, pipelines, indexes, and archives, the Sensitive Data Scanner, monitors, infrastructure host and container inventory, agent check results, APM service catalog, and incident records with timelines — providing broad coverage across KSIs for monitoring/logging, infrastructure, incident response, and availability. A second group covers how the Datadog organization itself is secured: its security settings, its keys and tokens, its people and roles, and its audit trail.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `DATADOG_API_KEY` | Yes | Datadog API key (identifies the organization) |
| `DATADOG_APP_KEY` | Yes | Datadog application key (identifies the service account) |
| `DATADOG_BASE_URL` | No | API base URL (default: `https://api.ddog-gov.com`; use `https://api.datadoghq.com` for commercial) |
| `DATADOG_SIGNALS_LOOKBACK_DAYS` | No | Lookback window for SIEM signals (default: `30`) |
| `DATADOG_INCIDENTS_LOOKBACK_DAYS` | No | Lookback window for incident records (default: `90`) |
| `DATADOG_AUDIT_INDEXES` | No | `datadog_log_indexes` config `audit_indexes`: the log indexes that hold audit logs, comma- or space-separated (default: every index) |
| `DATADOG_LOG_SOURCES_LOOKBACK_DAYS` | No | `datadog_log_sources` config `lookback_days`: days of logs to count, 1 to 90 (default: `7`) |
| `DATADOG_LOG_SOURCES_QUIET_HOURS` | No | `datadog_log_sources` config `quiet_hours`: hours without a log after which a source is quiet (default: `24`) |
| `DATADOG_EXPECTED_LOG_SOURCES` | No | `datadog_log_sources` config `expected_sources`: sources that should be sending, comma- or space-separated (default: none, so none is judged missing) |
| `DATADOG_READ_ORG_MANAGEMENT` | No | `datadog_org_security_settings` config `read_org_management`: set `false` to skip the reads that need `org_management` (default: `true`) |
| `DATADOG_MAX_ADMIN_USERS` | No | `datadog_org_security_settings` config `max_admin_users`: the most Datadog Admin Role users your policy allows (default: none, so the count is reported and not judged) |
| `DATADOG_CHANGES_DAYS` | No | `datadog_org_security_settings` and `datadog_users_roles` config `changes_days`: how far back "changed recently" looks (default: `30`) |
| `DATADOG_MAX_KEY_AGE_DAYS` | No | `datadog_api_app_keys` config `max_key_age_days`: the age past which a key counts as too old (default: `90`) |
| `DATADOG_KEY_UNUSED_DAYS` | No | `datadog_api_app_keys` config `key_unused_days`: days without use before a key counts as unused (default: `30`, the longest Datadog can always answer for) |
| `DATADOG_APPROVED_KEYS` | No | `datadog_api_app_keys` config `approved_keys`: the names or ids of the keys your policy allows, comma-separated, never a key's value (default: none, so keys are listed and not judged) |
| `DATADOG_APPROVED_PRIVILEGED_USERS` | No | `datadog_users_roles` config `approved_privileged_users`: who may hold a privileged permission, comma-separated (default: none, so privileged accounts are listed and not judged) |
| `DATADOG_PRIVILEGED_PERMISSIONS` | No | `datadog_users_roles` config `privileged_permissions`: the permission names that make a role privileged, in place of the default list |
| `DATADOG_USER_INACTIVE_DAYS` | No | `datadog_users_roles` config `user_inactive_days`: days without a sign-in before a person counts as inactive (default: `90`) |
| `DATADOG_AUDIT_LOOKBACK_DAYS` | No | `datadog_audit_trail` config `audit_lookback_days`: days of audit events to read, 1 to 90 (default: `30`) |
| `DATADOG_AUDIT_EVENT_NAMES` | No | `datadog_audit_trail` config `audit_event_names`: the Datadog event names to read, in place of the default list |
| `DATADOG_AUDIT_EVENTS_LISTED` | No | `datadog_audit_trail` config `audit_events_listed`: the most events listed one by one in each category; all are counted (default: `500`) |

## Creating a service account and API credentials

Datadog requires two separate credentials: an **API Key** (identifies the organization) and an **Application Key** (identifies the user or service account making the request). Use a dedicated service account — not a personal account — so credentials survive personnel changes.

### 1. Create a service account

1. Log in to the Datadog console.
2. Navigate to **Organization Settings → Service Accounts**.
3. Click **New Service Account**.
4. Name it `paramify-evidence-fetchers`.
5. Assign the **Datadog Read Only** role — all fetchers are read-only. Some fetchers need permissions that this role doesn't have ([below](#required-permissions)).
6. Click **Create**.

### 2. Generate an application key

1. On the service account page, click **New Key**.
2. Name it `paramify-evidence-fetchers-appkey`.
3. Copy the application key value immediately — it is only shown once.
4. Store it in your secrets manager as `DATADOG_APP_KEY`.

### 3. Generate an API key

1. Navigate to **Organization Settings → API Keys**.
2. Click **New Key**.
3. Name it `paramify-evidence-fetchers-apikey`.
4. Copy the API key value.
5. Store it in your secrets manager as `DATADOG_API_KEY`.

## Required permissions

The service account's roles must include these permissions, for the fetchers you run:

| Datadog Product | Required Permission |
|---|---|
| Cloud SIEM | `security_monitoring_rules_read`, `security_monitoring_signals_read`, `security_monitoring_filters_read` (or `logs_read_index_data`) for the Cloud SIEM state check |
| Cloud SIEM configuration (`datadog_siem_configuration`) | `security_monitoring_suppressions_read`, `security_monitoring_notification_profiles_read`, `integrations_read` |
| Log Management | `logs_read_config`, `logs_read_data`, `logs_read_index_data`, `logs_read_archives` |
| Log sources (`datadog_log_sources`) | `logs_read_data`, `logs_read_index_data`, `logs_read_config`, `integrations_read` |
| Sensitive Data Scanner (`datadog_sensitive_data_scanner`) | `data_scanner_read` |
| Infrastructure | `metrics_read`, `hosts_read` |
| APM | `apm_read` |
| Monitors | `monitors_read` |
| Incidents | `incident_read` *(only if using Datadog Incident Management)* |
| Organization settings (`datadog_org_security_settings`) | `user_access_read`, `audit_logs_read`, `org_management` |
| Keys and tokens (`datadog_api_app_keys`) | `api_keys_read`, `org_app_keys_read`, `user_access_read` |
| Users and roles (`datadog_users_roles`) | `user_access_read` |
| Audit Trail (`datadog_audit_trail`) | `audit_logs_read` |

The built-in **Datadog Read Only** role covers these, except the ones below. Datadog's [permission reference](https://docs.datadoghq.com/account_management/rbac/permissions/) places each of them in a higher built-in role, except `user_access_read`, which is only in Datadog's API reference. Don't assign that role: create a custom role that holds only the permissions your fetchers need, and give it to the service account next to Datadog Read Only.

| Permission | Lowest built-in role that has it | Fetchers |
|---|---|---|
| `integrations_read` | Datadog Standard | `datadog_log_sources`, `datadog_siem_configuration` |
| `data_scanner_read` | Datadog Admin | `datadog_sensitive_data_scanner` |
| `monitors_downtime` *(optional)* | Datadog Standard | `datadog_monitors_list`, to say which monitors are muted. It also lets the account mute monitors, so it is more than read access. Without it the run succeeds, the mute figures are `null`, and `metadata.not_readable` names the permission. |
| `api_keys_read` | Datadog Standard | `datadog_api_app_keys` |
| `org_app_keys_read` | Datadog Standard | `datadog_api_app_keys` |
| `audit_logs_read` | Datadog Admin | `datadog_audit_trail`, `datadog_org_security_settings` |
| `org_management` *(optional, see below)* | Datadog Admin | `datadog_org_security_settings` |
| `user_access_read` | Not documented | `datadog_api_app_keys`, `datadog_org_security_settings`, `datadog_users_roles` |

Verify in **Organization Settings → Roles** that the service account's roles include these permissions before running fetchers.

- `api_keys_read` also lets its holder retrieve the value of any API key. Datadog has no permission that only lists them. `datadog_api_app_keys` calls the list routes only, which don't return values, and a test holds it to that.
- `org_management` can also change organization settings. Datadog has no read-only form of it. To run without it, set `read_org_management` to `false`: the SAML flags, widget sharing and the IP allowlist then read null and are listed in `summary.settings_not_read`, the domain allowlist comes from the organization settings list instead (`domain_allowlist_read_from` says so), the message says why, every other figure is complete, and the run succeeds. `datadog_audit_trail` still counts changes to the SAML setup and both allowlists, with `audit_logs_read` alone. Nothing counts changes to widget sharing. With the setting left on, a refused read fails the run.
- Datadog offers the IP allowlist to Pro+ and Enterprise plans on request, and the domain allowlist to Enterprise plans. Its docs don't say what it answers on another plan. Until a run on such a plan shows it, any error on these two reads, a 404 included, fails the run. `read_org_management: false` skips them.

## Wiring into a manifest

All Datadog fetchers share the same three secrets (`api_key`, `app_key`, `base_url`). Two fetchers also take a lookback config secret.

**SIEM**

```bash
paramify manifest add datadog_siem_detection_rules
paramify manifest set-secret datadog_siem_detection_rules api_key DATADOG_API_KEY
paramify manifest set-secret datadog_siem_detection_rules app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_siem_detection_rules base_url DATADOG_BASE_URL

paramify manifest add datadog_siem_signals
paramify manifest set-secret datadog_siem_signals api_key DATADOG_API_KEY
paramify manifest set-secret datadog_siem_signals app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_siem_signals base_url DATADOG_BASE_URL
paramify manifest set-secret datadog_siem_signals signals_lookback_days DATADOG_SIGNALS_LOOKBACK_DAYS

paramify manifest add datadog_siem_configuration
paramify manifest set-secret datadog_siem_configuration api_key DATADOG_API_KEY
paramify manifest set-secret datadog_siem_configuration app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_siem_configuration base_url DATADOG_BASE_URL
```

**Logging**

```bash
paramify manifest add datadog_log_pipelines
paramify manifest set-secret datadog_log_pipelines api_key DATADOG_API_KEY
paramify manifest set-secret datadog_log_pipelines app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_log_pipelines base_url DATADOG_BASE_URL

paramify manifest add datadog_log_indexes
paramify manifest set-secret datadog_log_indexes api_key DATADOG_API_KEY
paramify manifest set-secret datadog_log_indexes app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_log_indexes base_url DATADOG_BASE_URL
# Optional: name the indexes that hold audit logs (see "Audit indexes" below)
paramify manifest set-config datadog_log_indexes audit_indexes="audit,security"

paramify manifest add datadog_log_archives
paramify manifest set-secret datadog_log_archives api_key DATADOG_API_KEY
paramify manifest set-secret datadog_log_archives app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_log_archives base_url DATADOG_BASE_URL
```

**Log sources**

```bash
paramify manifest add datadog_log_sources
paramify manifest set-secret datadog_log_sources api_key DATADOG_API_KEY
paramify manifest set-secret datadog_log_sources app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_log_sources base_url DATADOG_BASE_URL
# Optional: a longer window, and the sources that should be sending (see "Log sources" below)
paramify manifest set-config datadog_log_sources lookback_days=14 expected_sources="cloudtrail,nginx"
```

**Sensitive Data Scanner**

```bash
paramify manifest add datadog_sensitive_data_scanner
paramify manifest set-secret datadog_sensitive_data_scanner api_key DATADOG_API_KEY
paramify manifest set-secret datadog_sensitive_data_scanner app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_sensitive_data_scanner base_url DATADOG_BASE_URL
```

**Infrastructure**

```bash
paramify manifest add datadog_monitors_list
paramify manifest set-secret datadog_monitors_list api_key DATADOG_API_KEY
paramify manifest set-secret datadog_monitors_list app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_monitors_list base_url DATADOG_BASE_URL

paramify manifest add datadog_agent_hosts
paramify manifest set-secret datadog_agent_hosts api_key DATADOG_API_KEY
paramify manifest set-secret datadog_agent_hosts app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_agent_hosts base_url DATADOG_BASE_URL

paramify manifest add datadog_containers
paramify manifest set-secret datadog_containers api_key DATADOG_API_KEY
paramify manifest set-secret datadog_containers app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_containers base_url DATADOG_BASE_URL

paramify manifest add datadog_infra_agent_checks
paramify manifest set-secret datadog_infra_agent_checks api_key DATADOG_API_KEY
paramify manifest set-secret datadog_infra_agent_checks app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_infra_agent_checks base_url DATADOG_BASE_URL
```

**APM**

```bash
paramify manifest add datadog_apm_services
paramify manifest set-secret datadog_apm_services api_key DATADOG_API_KEY
paramify manifest set-secret datadog_apm_services app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_apm_services base_url DATADOG_BASE_URL
```

**Incidents**

```bash
paramify manifest add datadog_incidents_list
paramify manifest set-secret datadog_incidents_list api_key DATADOG_API_KEY
paramify manifest set-secret datadog_incidents_list app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_incidents_list base_url DATADOG_BASE_URL
paramify manifest set-secret datadog_incidents_list incidents_lookback_days DATADOG_INCIDENTS_LOOKBACK_DAYS

paramify manifest add datadog_incident_timelines
paramify manifest set-secret datadog_incident_timelines api_key DATADOG_API_KEY
paramify manifest set-secret datadog_incident_timelines app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_incident_timelines base_url DATADOG_BASE_URL
paramify manifest set-secret datadog_incident_timelines incidents_lookback_days DATADOG_INCIDENTS_LOOKBACK_DAYS
```

**Organization security**

```bash
paramify manifest add datadog_org_security_settings
paramify manifest set-secret datadog_org_security_settings api_key DATADOG_API_KEY
paramify manifest set-secret datadog_org_security_settings app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_org_security_settings base_url DATADOG_BASE_URL
# Optional: judge the number of admins, and skip the reads that need org_management
paramify manifest set-config datadog_org_security_settings max_admin_users=5
paramify manifest set-config datadog_org_security_settings read_org_management=false

paramify manifest add datadog_api_app_keys
paramify manifest set-secret datadog_api_app_keys api_key DATADOG_API_KEY
paramify manifest set-secret datadog_api_app_keys app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_api_app_keys base_url DATADOG_BASE_URL
# Optional: your own rotation period, and the keys your policy allows (names or ids, never a value)
paramify manifest set-config datadog_api_app_keys max_key_age_days=180
paramify manifest set-config datadog_api_app_keys approved_keys="ci-deploy,agents-prod"

paramify manifest add datadog_users_roles
paramify manifest set-secret datadog_users_roles api_key DATADOG_API_KEY
paramify manifest set-secret datadog_users_roles app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_users_roles base_url DATADOG_BASE_URL
# Optional: who may hold a privileged permission (${env:VAR} keeps the names out of the manifest)
paramify manifest set-config datadog_users_roles approved_privileged_users="admin1@example.com,admin2@example.com"

paramify manifest add datadog_audit_trail
paramify manifest set-secret datadog_audit_trail api_key DATADOG_API_KEY
paramify manifest set-secret datadog_audit_trail app_key DATADOG_APP_KEY
paramify manifest set-secret datadog_audit_trail base_url DATADOG_BASE_URL
```

Use `paramify catalog` to see all available Datadog fetchers.

### Settings that hold your own policy

Datadog can't say what your policy allows. These settings do. Put them in the manifest with `set-config`, so that every run is judged by the same policy. The runner doesn't pass on an exported variable that the manifest doesn't name.

| Setting | Fetcher | What to put in it | When it's empty |
|---|---|---|---|
| `approved_keys` | `datadog_api_app_keys` | Names or ids of the keys you allow, comma-separated | Keys are listed, not judged: each `*_not_approved` figure is null |
| `max_key_age_days` | `datadog_api_app_keys` | Your rotation period, in days | 90 days is used |
| `approved_privileged_users` | `datadog_users_roles` | Who may hold a privileged permission, comma-separated | Privileged accounts are listed, not judged: `privileged_not_approved` is null |
| `max_admin_users` | `datadog_org_security_settings` | The most Datadog Admin Role users you allow | The number is reported, and `limit_admin_role` reads `not_judged` |
| `expected_sources` | `datadog_log_sources` | The log sources that should be sending, comma- or space-separated | No source is judged missing: `expected_sources_missing` is null |

An approved key name covers every key that has it. `keys_each_approved_entry_covers` says how many. Use the id to approve only one of them, or a key whose name has a comma in it. An entry that looks like a key's value stops the run before any call, and the error gives only its place in the list.

## Smoke test

```bash
curl -s \
  -H "DD-API-KEY: $DATADOG_API_KEY" \
  -H "DD-APPLICATION-KEY: $DATADOG_APP_KEY" \
  "$DATADOG_BASE_URL/api/v1/validate" | python3 -m json.tool
```

Expected response:

```json
{"valid": true}
```

If `valid` is `false` or you receive a 403, the credentials are invalid or the service account role is missing required permissions.

## Rotating credentials

### Application key rotation

1. Navigate to **Organization Settings → Service Accounts → paramify-evidence-fetchers**.
2. Click the existing key and select **Revoke**.
3. Click **New Key** and name it with today's date for traceability.
4. Copy the new value and update `DATADOG_APP_KEY` in your secrets manager.
5. Run the smoke test to confirm.

### API key rotation

1. Navigate to **Organization Settings → API Keys**.
2. Locate `paramify-evidence-fetchers-apikey` and click **Revoke**.
3. Click **New Key** and name it with today's date.
4. Copy the new value and update `DATADOG_API_KEY` in your secrets manager.
5. Run the smoke test to confirm.

## Fetcher reference

| Fetcher | What it collects | Evidence set ID |
|---|---|---|
| `datadog_siem_detection_rules` | Custom SIEM detection rules — enabled state, type, severity, detection method, queries and cases, last updated | `EVD-DD-SIEM-RULES` |
| `datadog_siem_signals` | Security signals generated by detection rules within the lookback window — severity, triage state, rule | `EVD-DD-SIEM-SIGNALS` |
| `datadog_siem_configuration` | Whether Cloud SIEM is active, suppression rules, signal notification rules and detection rule notification targets, and the webhooks those targets name (domains only) | `EVD-DD-SIEM-CONFIG` |
| `datadog_log_sources` | Installed integrations, and each log source's log count and last log in a window | `EVD-DD-LOG-SOURCES` |
| `datadog_sensitive_data_scanner` | Sensitive Data Scanner groups and rules for logs, APM, RUM and events — on or off, products scanned, and whether a match is redacted, hashed, masked or left readable | `EVD-DD-SENSITIVE-DATA-SCANNER` |
| `datadog_log_pipelines` | Log processing pipelines, their filter queries, and each processor (nested ones too), with the ones that remove or overwrite values | `EVD-DD-LOG-PIPELINES` |
| `datadog_log_indexes` | Log index retention settings, per-index filter queries and exclusion filters, with audit-index retention | `EVD-DD-LOG-INDEXES` |
| `datadog_log_archives` | Long-term log archives (S3, Azure, GCS) with state, encryption, sign-in and rehydration limit; custom destinations logs are forwarded to; the Datadog site | `EVD-DD-LOG-ARCHIVES` |
| `datadog_monitors_list` | Monitors — type, query, status, thresholds, who each one alerts, which are drafts, muted or alert nobody; notification rules and policies | `EVD-DD-MONITORS` |
| `datadog_agent_hosts` | Real-time host inventory — platform, cloud provider, agent version, mute state | `EVD-DD-AGENT-HOSTS` |
| `datadog_containers` | Real-time container inventory — image digest, state, namespace, environment | `EVD-DD-CONTAINERS` |
| `datadog_infra_agent_checks` | Agent check results across the host fleet — status per check per host | `EVD-DD-INFRA-CHECKS` |
| `datadog_apm_services` | APM service catalog — language, team, ownership, contact types | `EVD-DD-APM-SERVICES` |
| `datadog_incidents_list` | Incident records within the lookback window — severity, state, commander, resolution time | `EVD-DD-INCIDENTS-LIST` |
| `datadog_incident_timelines` | Per-incident timeline entries — cell type, timestamps, author, content | `EVD-DD-INCIDENT-TIMELINES` |
| `datadog_org_security_settings` | Organization settings (MFA enforcement, session limits, sharing, Audit Trail, tokens), IP and domain allowlists, SAML flags, and what Datadog's secure configuration guide says | `EVD-DD-ORG-SECURITY-SETTINGS` |
| `datadog_api_app_keys` | API keys, application keys and access tokens — owner and whether the owner is still active, scopes, age, last use, expiry; never a value | `EVD-DD-API-APP-KEYS` |
| `datadog_users_roles` | People and service accounts — status, MFA, last sign-in, roles — each role's permissions and members, SAML role mappings, and who is privileged | `EVD-DD-USERS-ROLES` |
| `datadog_audit_trail` | Whether Audit Trail is recording, and who signed in or changed access, keys, organization settings or configuration, counted by event type | `EVD-DD-AUDIT-TRAIL` |

## Validators

`validators/datadog/` has checks for eight of these evidence sets. They are community validators, so a manifest entry tracks one only when you list it under the entry's `validators:` ([choosing validators](../../docs/run_manifest_guide.md#choose-the-validators-each-fetcher-tracks)). Pick the ones that match your policy: each one's `statement` says what it checks and what it doesn't.

| Fetcher | Validators |
|---|---|
| `datadog_org_security_settings` | `datadog_org_no_recommendation_differs`, `datadog_org_audit_trail_enabled`, `datadog_org_public_dashboards_off`, `datadog_org_no_setting_changed` |
| `datadog_users_roles` | `datadog_users_privileged_all_approved`, `datadog_users_none_inactive`, `datadog_users_no_privileged_service_accounts`, `datadog_users_privileged_permissions_known` |
| `datadog_api_app_keys` | `datadog_keys_all_have_current_owner`, `datadog_keys_none_over_max_age`, `datadog_keys_application_keys_all_scoped`, `datadog_keys_all_approved` |
| `datadog_audit_trail` | `datadog_audit_trail_event_in_last_day`, `datadog_audit_trail_records_sign_ins`, `datadog_audit_trail_settings_unchanged` |
| `datadog_log_pipelines` | `datadog_log_pipelines_all_enabled`, `datadog_log_pipelines_attribute_removal_runs` |
| `datadog_log_indexes` | `datadog_log_indexes_no_catch_all_exclusion`, `datadog_log_indexes_no_filter_drops_every_match`, `datadog_log_indexes_audit_retention_90_days` |
| `datadog_log_archives` | `datadog_log_archives_all_written`, `datadog_log_archives_no_custom_destinations_on`, `datadog_log_archives_site_in_us` |
| `datadog_monitors_list` | `datadog_monitors_all_have_alert_target`, `datadog_monitors_none_muted_without_end`, `datadog_monitors_none_draft` |

- **Three fail until you fill in a [policy setting](#settings-that-hold-your-own-policy):** `datadog_org_no_recommendation_differs` needs `max_admin_users`, `datadog_users_privileged_all_approved` needs `approved_privileged_users`, and `datadog_keys_all_approved` needs `approved_keys`.
- **Two fail after any change, approved or not,** until it is older than the window: `datadog_org_no_setting_changed` and `datadog_audit_trail_settings_unchanged`.
- **`datadog_log_pipelines_attribute_removal_runs` fits only if you mask in log pipelines,** not in the Datadog Agent or with the Sensitive Data Scanner.
- **Name `collection_succeeded` in the list too.** It fails a failed or partial run, which these don't check, and an entry with a list tracks only what the list names. It covers every Datadog evidence set except `EVD-DD-SENSITIVE-DATA-SCANNER`.

## Audit indexes

Datadog has no field that marks a log index as an audit index. So
`datadog_log_indexes` does not guess from the filter query. Every index
appears in `summary.indexes_summary` with its retention. The audit figures
(`min_retention_days_audit_indexes`, `audit_indexes_below_90_days`) cover:

- every index, when you do not set `audit_indexes` (`audit_index_selection: all_indexes`).
- only the named indexes, when you set it (`audit_index_selection: configured`).
  A name with no matching index goes in `audit_indexes_not_found`.

Each index record has an `is_audit_index` flag, so the evidence shows which
indexes the figures count.

## Log sources

`datadog_log_sources` counts indexed logs by their `source`, over the last `lookback_days` days. Read its figures with these limits in mind:

- It counts what the indexes hold in the Standard Tier. Logs that an exclusion filter dropped, logs that go only to an archive and logs held only in the Flex Tier are not counted. An index that keeps logs for less than the window is named in `indexes_not_fully_counted`.
- An organization that doesn't use Log Management is a normal answer: the run succeeds with `log_management_state: no_logs_in_window`, and the message says that the evidence shows no log coverage.
- Datadog leaves out logs that a [restriction query](https://docs.datadoghq.com/logs/guide/logs-rbac-permissions/) hides from the service account, without saying so. Give the account unrestricted read access to logs, or the counts are too low.
- A query that timed out, came back with a warning, or listed 1,000 sources (the most Datadog pages) is a failed read: the counts are `null` and the run exits 1. So is one whose pages repeat a source.
- The totals and the hourly counts are two requests, because Datadog refuses both in one. If only the hourly read fails, the totals stand, the last-log and quiet figures are `null`, and the run exits 1. If it works but a source's hourly counts are missing, fall short of its total or can't be shown to be an hour apart, those figures are `null` and the run succeeds. Logs that arrive between the two requests can put the hourly counts above the total; that is normal.
- An integration that is `able_to_collect_logs` is one that Datadog's catalog labels that way. It doesn't show that log collection is on: look for the source in the log sources.

## Shared code

Code more than one Datadog fetcher runs lives in `_shared/`; each module's docstring says what it does and how to import it.

- `datadog_client.py`: the base URL and API keys (`get_base_url`, `get_dd_headers`). `agent_hosts`, `containers`, `log_archives`, `log_indexes`, `log_pipelines`, `log_sources`, `monitors_list`, `sensitive_data_scanner` and the four organization security fetchers use it; the other fetchers still carry their own copies, to move when they are next changed.
- `datadog_paging.py`: paging, 429 retries, and what a failed page means (see the paging note below).
- `datadog_records.py`: reads records one by one, so that one that can't be read fails the run without losing the others. `log_archives`, `log_indexes`, `log_pipelines`, `log_sources`, `monitors_list` and `sensitive_data_scanner` use it.
- `datadog_access.py`: the reads, failure list, settings and dates of the organization security fetchers (`org_security_settings`, `api_app_keys`, `users_roles` and `audit_trail`).
- `datadog_incidents.py`, `datadog_siem_state.py`: helpers for the incident and SIEM fetchers.

`agent_hosts`, `containers`, `log_archives`, `log_indexes`, `log_pipelines`, `log_sources`, `monitors_list`, `sensitive_data_scanner` and the organization security fetchers also finish through `fetchers/_lib/fetcher_run.py`, which writes the evidence file and sets the exit code by `fetchers/_lib/failure_rules.py`. Each of those fetchers lists its shared code in its evidence set's instructions (`Shared code:`).

When you change a Datadog fetcher or this shared code, show what the change does to the evidence with
`python tools/evidence_diff.py --base origin/main datadog/<name>`. A refactor should print no change; see
`CONTRIBUTING.md` for how to read the output.

## Notes

- `datadog_org_security_settings` compares settings only with [Datadog's secure configuration guide](https://docs.datadoghq.com/account_management/guide/secure-configuration/), one record per recommendation: `meets`, `differs`, `not_judged` (read, but the guide gives no figure to compare it with, or the value doesn't settle it) or `not_readable`. SSO setup and the password policy are always `not_readable`, because Datadog keeps them out of its API. `summary.security_settings` holds the settings about sign-in, sessions, invitations, sharing, audit and tokens. They come from `GET /api/v2/org_configs`, which needs no permission. Datadog documents none of their names, so `data.security_settings` keeps Datadog's own description beside each value, with what it does and doesn't show. MFA enforcement is about sign-ins with an email and password only: `false` reads `differs`, unless every organization is known to require SAML, and `true` reads `not_judged`, because it can also mean that an admin may set the policy. Audit Trail reads `differs` when its setting is `false`, and `meets` when it is `true` and there is an event from the last 24 hours. It reads `not_judged` when the setting is `true` without such an event, and whenever Datadog doesn't list the setting, because the events can't show that Audit Trail is still on. `recommendations_that_differ` is `null` while the admin role, custom roles, Audit Trail or MFA can't be read.
- `datadog_api_app_keys` can say a key was unused only as far back as Datadog shows: 30 days, or 90 with Audit Trail on. With `key_unused_days` above 30, a key with no last use shown is counted in `*_use_unknown`, not as unused. A key whose answer leaves out the last use is counted there too. A key that comes back without saying whose it is is counted in `*_owner_not_given`, and the owner figures read null.
- `datadog_users_roles` calls a role privileged when it holds a permission in `summary.privileged_permission_rule`, whatever the role is called. The default list leaves out seven permissions that Datadog's Standard Role has, because they would mark everyone with that role: `api_keys_read`, `logs_modify_indexes`, `logs_write_exclusion_filters`, `rum_retention_filters_write`, `security_monitoring_rules_write`, `security_monitoring_suppressions_write` and `security_monitoring_cws_agent_rules_write`. `privileged_permissions` replaces the whole list, so to count one of them, name it together with the default ones you want to keep. A person's `mfa_enabled` is Datadog's own MFA, for sign-in with an email and password: it reads `false` for people who sign in only through SSO, so `false` is not a finding by itself, and `active_users_without_mfa` is not a number of unprotected people. In `approved_privileged_users`, name a service account by its id or handle, not its email, because it can share one with a person or another service account. The figures name it the same way.
- `datadog_audit_trail` never says that Audit Trail is off. It reads events, not the setting, which `datadog_org_security_settings` has as `security_settings.audit_trail_enabled`. So `audit_trail_recording` is `true` (an event in the last 24 hours) or `null`. Recording isn't the same as enabled: with Audit Trail disabled, Datadog keeps events for 7 days. `event_older_than_7_days_at` holds a time only when it was enabled. Unless `events_held_for_whole_window` is true, events from the start of the window may be gone, so a count of 0 covers only the days Datadog still holds. `setting_changes` counts changes to the SAML setup, the allowed sign-in methods, both allowlists, the Sensitive Data Scanner and security rules: that someone changed them, not what they are now. `saml_role_mappings` counts mappings to roles and to teams, because the event doesn't say which. `user_mfa` can hold events from another organization that shares a person's login. A suppression that mutes a security rule and a security filter are separate events: they are in the event list, not in `security_rules`. Sign-ins are counted without their method or MFA, because Datadog doesn't document the field that holds the method. Events are cut down to who, what, when and which action as they are read: the message, URL, request, and old and new values are never kept, because a request path or body can hold a key. A page that Datadog marks as timed out or possibly partial counts as a failed page.
- If your organization's IP allowlist is on, add the network the fetchers run from, or Datadog refuses every read.
- Datadog GovCloud (`ddog-gov.com`) and commercial (`datadoghq.com`) are separate tenants with separate credentials. The fetchers default to GovCloud. Set `DATADOG_BASE_URL=https://api.datadoghq.com` for commercial tenants.
- Application keys are scoped to the creating service account. If the service account is deleted, the application key is invalidated immediately. Always use a dedicated service account, not a personal account.
- Datadog does not enforce API or application key expiration by default. Establish a rotation schedule (90 days is a common baseline) and track it outside the platform.
- The SIEM fetchers (`datadog_siem_configuration`, `datadog_siem_detection_rules` and `datadog_siem_signals`) report Cloud SIEM as not active only when Datadog says so: the content pack states endpoint (in preview) returns `onboarding` content packs. A 403 or 404 alone is never read as "not active", because a missing permission answers the same way. In `datadog_siem_detection_rules` and `datadog_siem_signals`, a 403 or 404 on the first page triggers that check. If the check does not report `onboarding`, the run fails. `datadog_siem_configuration` always runs the check. If it fails, `siem_enabled` is `null` and the run continues, and a 403 or 404 on any other read fails the run. All three need `security_monitoring_filters_read` (or `logs_read_index_data`) for the check. `datadog_siem_configuration` also needs `security_monitoring_suppressions_read`, `security_monitoring_notification_profiles_read` and `integrations_read`.
- The `incident_timelines` and `incidents_list` fetchers require Datadog Incident Management to be enabled on the tenant. A failed incidents read (for example a 403 or 404) fails the run. It is never read as "no incidents". The incidents date filter that the fetchers send is not documented, so they also drop each incident created before the lookback window.
- Every fetcher that pages writes `metadata.partial_failure` and `metadata.api_failures`. If a later page or a per-item read fails, the status is `partial_failure` and the run exits 1. So does a host list that ends with fewer hosts than the `total_matching` count the hosts API reports (`datadog_agent_hosts`, `datadog_infra_agent_checks`). So does a later page whose record list (`data`, `host_list`, or the monitors body) is missing or null; on the first page that fails the run. Only an empty list reads as none found. `datadog_log_indexes` and `datadog_log_pipelines` make one read each, `datadog_log_archives` two, and they follow the same rule: a response without its list (`data`, `indexes`, or the pipelines body) fails the run, and their evidence carries `metadata.api_failures` too. If `datadog_log_archives` can't read the custom destinations, only their figures are `null`; the archive figures stay, and the run exits 1. Both hosts fetchers read the hosts sorted by name, so the order holds between pages, and keep a host read twice only once (by `id`, or `aws_id` for an EC2 host, or else its `name`) before they compare the count: a repeat can't hide a host the walk skipped. A list still longer than the count after that means hosts joined during the walk, and reads as complete. The records read stay in `data`, but the summary figures counted from them are `null`, because they are only a lower bound. A 429 is retried up to three times, after the wait in the `X-RateLimit-Reset` header (at most 60 seconds).
- `datadog_monitors_list` reads the active downtimes, notification rules and policies beside the monitors. If one of those reads fails, the figures that depend on it are `null`, the monitor figures stay, and the run exits 1. A refused (403) downtime read is the one exception: it is a named gap, and the run succeeds. A downtime or notification rule list that takes more than one page is read again until two reads agree (at most three), because a list that changes between two pages skips a record without a sign.
- Some evidence keeps text that users write in Datadog: monitor `query` and `message` (`datadog_monitors_list`), timeline cell `content` (`datadog_incident_timelines`), and rule queries (`datadog_siem_detection_rules`). The fetchers do not change this text. Some upload firewalls refuse a file that contains strings such as `<script`, `../` or `/bin/sh`, often with a bare 403. If an upload of this evidence fails with a 403, look for such strings in that text.

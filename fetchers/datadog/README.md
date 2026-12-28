# Datadog

Datadog fetchers pull security monitoring, logging, infrastructure, APM, and incident evidence from the Datadog API. They cover Cloud SIEM detection rules and signals, SIEM operational configuration, log pipelines, indexes, and archives, infrastructure host and container inventory, agent check results, APM service catalog, and incident records with timelines — providing broad coverage across KSIs for monitoring/logging, infrastructure, incident response, and availability. A second group covers how the Datadog organization itself is secured: its security settings, its keys and tokens, its people and roles, and its audit trail.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `DATADOG_API_KEY` | Yes | Datadog API key (identifies the organization) |
| `DATADOG_APP_KEY` | Yes | Datadog application key (identifies the service account) |
| `DATADOG_BASE_URL` | No | API base URL (default: `https://api.ddog-gov.com`; use `https://api.datadoghq.com` for commercial) |
| `DATADOG_SIGNALS_LOOKBACK_DAYS` | No | Lookback window for SIEM signals (default: `30`) |
| `DATADOG_INCIDENTS_LOOKBACK_DAYS` | No | Lookback window for incident records (default: `90`) |
| `DATADOG_AUDIT_INDEXES` | No | `datadog_log_indexes` config `audit_indexes`: the log indexes that hold audit logs, comma- or space-separated (default: every index) |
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
5. Assign the **Datadog Read Only** role — all fetchers are read-only. The [organization security fetchers](#organization-security-fetchers) need a second role.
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

The service account role must include read access to:

| Datadog Product | Required Permission |
|---|---|
| Cloud SIEM | `security_monitoring_rules_read`, `security_monitoring_signals_read`, `security_monitoring_filters_read` (or `logs_read_index_data`) for the Cloud SIEM state check |
| Cloud SIEM configuration (`datadog_siem_configuration`) | `security_monitoring_suppressions_read`, `security_monitoring_notification_profiles_read`, `integrations_read` |
| Log Management | `logs_read_data`, `logs_read_index_data`, `logs_read_archives` |
| Infrastructure | `metrics_read`, `hosts_read` |
| APM | `apm_read` |
| Monitors | `monitors_read` |
| Incidents | `incident_read` *(only if using Datadog Incident Management)* |

The built-in **Datadog Read Only** role covers all of these. Verify in **Organization Settings → Roles** that the role includes these scopes before running fetchers.

### Organization security fetchers

These read settings that Datadog keeps from the Read Only role. Create a custom role with the permissions below, for the fetchers you run, and give it to the service account beside **Datadog Read Only**.

| Fetcher | Permissions | Which managed role has them |
|---|---|---|
| `datadog_org_security_settings` | `user_access_read`, `audit_logs_read`, `org_management` | `audit_logs_read` and `org_management`: Admin only |
| `datadog_api_app_keys` | `api_keys_read`, `org_app_keys_read`, `user_access_read` | `api_keys_read` and `org_app_keys_read`: Standard and Admin |
| `datadog_users_roles` | `user_access_read` | see below |
| `datadog_audit_trail` | `audit_logs_read` | Admin only |

- `user_access_read` is in Datadog's API reference but not in its [list of role permissions](https://docs.datadoghq.com/account_management/rbac/permissions/), which doesn't say which managed role has it.
- `api_keys_read` also lets its holder retrieve the value of any API key. Datadog has no permission that only lists them. `datadog_api_app_keys` calls the list routes only, which don't return values, and a test holds it to that.
- `org_management` can also change organization settings. Datadog has no read-only form of it. To run without it, set `read_org_management` to `false`: the SAML flags, widget sharing, the IP allowlist and the domain allowlist then read null and are listed in `summary.settings_not_read`, the message says why, every other figure is complete, and the run succeeds. `datadog_audit_trail` still counts changes to the SAML setup and both allowlists, with `audit_logs_read` alone. Nothing counts changes to widget sharing. With the setting left on, a refused read fails the run.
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
| `datadog_log_pipelines` | Log processing pipeline configurations and filter queries | `EVD-DD-LOG-PIPELINES` |
| `datadog_log_indexes` | Log index retention settings and per-index filter queries, with audit-index retention | `EVD-DD-LOG-INDEXES` |
| `datadog_log_archives` | Long-term log archive destinations (S3, Azure, GCS) and state | `EVD-DD-LOG-ARCHIVES` |
| `datadog_monitors_list` | Monitor configurations — type, query, status, thresholds, notification targets | `EVD-DD-MONITORS` |
| `datadog_agent_hosts` | Real-time host inventory — platform, cloud provider, agent version, mute state | `EVD-DD-AGENT-HOSTS` |
| `datadog_containers` | Real-time container inventory — image digest, state, namespace, environment | `EVD-DD-CONTAINERS` |
| `datadog_infra_agent_checks` | Agent check results across the host fleet — status per check per host | `EVD-DD-INFRA-CHECKS` |
| `datadog_apm_services` | APM service catalog — language, team, ownership, contact types | `EVD-DD-APM-SERVICES` |
| `datadog_incidents_list` | Incident records within the lookback window — severity, state, commander, resolution time | `EVD-DD-INCIDENTS-LIST` |
| `datadog_incident_timelines` | Per-incident timeline entries — cell type, timestamps, author, content | `EVD-DD-INCIDENT-TIMELINES` |
| `datadog_org_security_settings` | Organization settings, IP and domain allowlists, SAML flags, each beside what Datadog's secure configuration guide says | `EVD-DD-ORG-SECURITY-SETTINGS` |
| `datadog_api_app_keys` | API keys, application keys and access tokens — owner and whether the owner is still active, scopes, age, last use, expiry; never a value | `EVD-DD-API-APP-KEYS` |
| `datadog_users_roles` | People and service accounts — status, MFA, last sign-in, roles — each role's permissions and members, SAML role mappings, and who is privileged | `EVD-DD-USERS-ROLES` |
| `datadog_audit_trail` | Whether Audit Trail is recording, and who signed in or changed access, keys, organization settings or configuration, counted by event type | `EVD-DD-AUDIT-TRAIL` |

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

## Shared code

Code more than one Datadog fetcher runs lives in `_shared/`; each module's docstring says what it does and how to import it.

- `datadog_client.py`: the base URL and API keys (`get_base_url`, `get_dd_headers`). `agent_hosts`, `containers`, `log_archives`, `log_indexes`, `log_pipelines` and `monitors_list` use it; the other fetchers still carry their own copies, to move when they are next changed.
- `datadog_paging.py`: paging, 429 retries, and what a failed page means (see the paging note below).
- `datadog_access.py`: the reads, failure list, settings and dates of the organization security fetchers.
- `datadog_incidents.py`, `datadog_siem_state.py`: helpers for the incident and SIEM fetchers.

`agent_hosts`, `containers`, `log_archives`, `log_indexes`, `log_pipelines` and `monitors_list` also finish through `fetchers/_lib/fetcher_run.py`, which writes the evidence file and sets the exit code by `fetchers/_lib/failure_rules.py`. Each of those fetchers lists its shared code in its evidence set's instructions (`Shared code:`).

When you change a Datadog fetcher or this shared code, show what the change does to the evidence with
`python tools/evidence_diff.py --base origin/main datadog/<name>`. A refactor should print no change; see
`CONTRIBUTING.md` for how to read the output.

## Notes

- `datadog_org_security_settings` compares settings only with [Datadog's secure configuration guide](https://docs.datadoghq.com/account_management/guide/secure-configuration/), one record per recommendation: `meets`, `differs`, `not_judged` (read, but the guide gives no figure to compare it with) or `not_readable`. SSO setup, MFA enforcement and the password policy are always `not_readable`, because Datadog keeps them out of its API. Audit Trail reads `meets` only when Datadog recorded an event in the last 24 hours and still holds one older than 7 days, which it does only with Audit Trail enabled. Otherwise it reads `not_judged`, never "off".
- `datadog_api_app_keys` can say a key was unused only as far back as Datadog shows: 30 days, or 90 with Audit Trail on. With `key_unused_days` above 30, a key with no last use shown is counted in `*_use_unknown`, not as unused. A key whose answer leaves out the last use is counted there too. A key that comes back without saying whose it is is counted in `*_owner_not_given`, and the owner figures read null.
- `datadog_users_roles` calls a role privileged when it holds a permission in `summary.privileged_permission_rule`, whatever the role is called. A person's `mfa_enabled` is Datadog's own MFA, for sign-in with an email and password: it reads `false` for people who sign in only through SSO, so `false` is not a finding by itself. In `approved_privileged_users`, name a service account by its id or handle, not its email, because it can share one with a person or another service account. The figures name it the same way.
- `datadog_audit_trail` never says that Audit Trail is off. The API has no setting for it, so `audit_trail_recording` is `true` (an event in the last 24 hours) or `null`. Recording isn't the same as enabled: with Audit Trail disabled, Datadog keeps events for 7 days. `event_older_than_7_days_at` holds a time only when it was enabled. Unless `events_held_for_whole_window` is true, events from the start of the window may be gone, so a count of 0 covers only the days Datadog still holds. `setting_changes` counts changes to the SAML setup, the allowed sign-in methods, both allowlists, the Sensitive Data Scanner and security rules: that someone changed them, not what they are now. `saml_role_mappings` counts mappings to roles and to teams, because the event doesn't say which. `user_mfa` can hold events from another organization that shares a person's login. A suppression that mutes a security rule and a security filter are separate events: they are in the event list, not in `security_rules`. Sign-ins are counted without their method or MFA, because Datadog doesn't document the field that holds the method. Events are cut down to who, what, when and which action as they are read: the message, URL, request, and old and new values are never kept, because a request path or body can hold a key. A page that Datadog marks as timed out or possibly partial counts as a failed page.
- If your organization's IP allowlist is on, add the network the fetchers run from, or Datadog refuses every read.
- Datadog GovCloud (`ddog-gov.com`) and commercial (`datadoghq.com`) are separate tenants with separate credentials. The fetchers default to GovCloud. Set `DATADOG_BASE_URL=https://api.datadoghq.com` for commercial tenants.
- Application keys are scoped to the creating service account. If the service account is deleted, the application key is invalidated immediately. Always use a dedicated service account, not a personal account.
- Datadog does not enforce API or application key expiration by default. Establish a rotation schedule (90 days is a common baseline) and track it outside the platform.
- The SIEM fetchers (`datadog_siem_configuration`, `datadog_siem_detection_rules` and `datadog_siem_signals`) report Cloud SIEM as not active only when Datadog says so: the content pack states endpoint (in preview) returns `onboarding` content packs. A 403 or 404 alone is never read as "not active", because a missing permission answers the same way. In `datadog_siem_detection_rules` and `datadog_siem_signals`, a 403 or 404 on the first page triggers that check. If the check does not report `onboarding`, the run fails. `datadog_siem_configuration` always runs the check. If it fails, `siem_enabled` is `null` and the run continues, and a 403 or 404 on any other read fails the run. All three need `security_monitoring_filters_read` (or `logs_read_index_data`) for the check. `datadog_siem_configuration` also needs `security_monitoring_suppressions_read`, `security_monitoring_notification_profiles_read` and `integrations_read`.
- The `incident_timelines` and `incidents_list` fetchers require Datadog Incident Management to be enabled on the tenant. A failed incidents read (for example a 403 or 404) fails the run. It is never read as "no incidents". The incidents date filter that the fetchers send is not documented, so they also drop each incident created before the lookback window.
- Every fetcher that pages writes `metadata.partial_failure` and `metadata.api_failures`. If a later page or a per-item read fails, the status is `partial_failure` and the run exits 1. So does a host list that ends with fewer hosts than the `total_matching` count the hosts API reports (`datadog_agent_hosts`, `datadog_infra_agent_checks`). So does a later page whose record list (`data`, `host_list`, or the monitors body) is missing or null; on the first page that fails the run. Only an empty list reads as none found. `datadog_log_archives`, `datadog_log_indexes` and `datadog_log_pipelines` make one read each and follow the same rule: a response without its list (`data`, `indexes`, or the pipelines body) fails the run, and their evidence carries `metadata.api_failures` too. Both hosts fetchers read the hosts sorted by name, so the order holds between pages, and keep a host read twice only once (by `id`, or `aws_id` for an EC2 host, or else its `name`) before they compare the count: a repeat can't hide a host the walk skipped. A list still longer than the count after that means hosts joined during the walk, and reads as complete. The records read stay in `data`, but the summary figures counted from them are `null`, because they are only a lower bound. A 429 is retried up to three times, after the wait in the `X-RateLimit-Reset` header (at most 60 seconds).
- Some evidence keeps text that users write in Datadog: monitor `query` and `message` (`datadog_monitors_list`), timeline cell `content` (`datadog_incident_timelines`), and rule queries (`datadog_siem_detection_rules`). The fetchers do not change this text. Some upload firewalls refuse a file that contains strings such as `<script`, `../` or `/bin/sh`, often with a bare 403. If an upload of this evidence fails with a 403, look for such strings in that text.

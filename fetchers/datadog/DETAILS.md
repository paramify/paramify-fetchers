# Datadog fetchers: details

For a person who examines a result or changes a fetcher. To set up Datadog, see the [Datadog page](README.md).

## Permissions

The names come from Datadog's API specification. **Datadog Read Only Role** has all of them except `integrations_read`, `data_scanner_read`, `monitors_downtime`, `api_keys_read`, `org_app_keys_read`, `audit_logs_read` and `org_management`. Datadog does not document which role has `user_access_read`.

| Fetcher | Permission |
|---|---|
| `datadog_siem_detection_rules` | `security_monitoring_rules_read`, `security_monitoring_filters_read` |
| `datadog_siem_signals` | `security_monitoring_signals_read`, `security_monitoring_filters_read` |
| `datadog_siem_configuration` | `security_monitoring_rules_read`, `security_monitoring_filters_read`, `security_monitoring_suppressions_read`, `security_monitoring_notification_profiles_read`, and `integrations_read` if a rule notifies a webhook |
| `datadog_monitors_list` | `monitors_read`, and `monitors_downtime` to show which monitors are muted (optional) |
| `datadog_log_sources` | `logs_read_data`, `logs_read_index_data`, `logs_read_config`, `integrations_read` |
| `datadog_log_pipelines`, `datadog_log_indexes` | `logs_read_config` |
| `datadog_log_archives` | `logs_read_archives`, and `logs_read_config` or `logs_read_data` for the custom destinations |
| `datadog_sensitive_data_scanner` | `data_scanner_read`. It also lets the account see scan results. The fetcher does not read them. |
| `datadog_agent_hosts`, `datadog_infra_agent_checks` | `hosts_read` |
| `datadog_containers` | No specific permission |
| `datadog_apm_services` | `apm_service_catalog_read` |
| `datadog_incidents_list`, `datadog_incident_timelines` | `incident_read` |
| `datadog_org_security_settings` | `user_access_read` for the roles, `audit_logs_read` for the audit events, and `org_management` for the organization record and the two allowlists, unless `read_org_management` is `false`. For the list of organization settings, Datadog names no permission. |
| `datadog_users_roles` | `user_access_read` |
| `datadog_api_app_keys` | `api_keys_read`, `org_app_keys_read`, `user_access_read`. The first one also lets the account get the value of a key. The fetcher uses only the addresses that list keys, and a test makes sure of it. |
| `datadog_audit_trail` | `audit_logs_read` |

`security_monitoring_filters_read` is for the check that Cloud SIEM is active. `logs_read_index_data` also works for that check.

**Application keys with scopes.** Datadog gives such a key only the permissions that its scopes name, and only if the role has them too. Two reads have no permission in Datadog's API specification: the containers and the list of organization settings (`/api/v2/org_configs`). Datadog does not document if a key with scopes can do them. A role without `org_management` can read the list of organization settings. So if Datadog refuses that list with a `403`, look at the scopes of the key first.

## Is Cloud SIEM active?

The fetchers say "not active" only when Datadog says it. Datadog's list of content packs then has the type `onboarding`. This part of the Datadog API is in preview. A `403` or `404` alone never means "not active", because a missing permission gives the same answer.

- `datadog_siem_detection_rules` and `datadog_siem_signals` do this check only after a `403` or `404` on the first page. If the check does not say `onboarding`, the run fails.
- `datadog_siem_configuration` always does the check. If the check fails, `siem_enabled` is `null` and the run continues. A `403` or `404` on another read fails the run.

## Audit indexes

`datadog_log_indexes` shows each index with its retention. `is_audit_index` shows which indexes are in the audit numbers.

| `audit_index_selection` | Meaning |
|---|---|
| `all_indexes` | You did not set `audit_indexes`. All indexes count. |
| `configured` | Only the named indexes count. A name that does not exist is in `audit_indexes_not_found`. |

The retention numbers are for the Standard Tier. An index that is only in the Flex Tier counts as 0 days, so it is in `indexes_below_90_days`. `flex_retention_days` in `indexes_summary` shows how long both tiers keep its logs. If an index gives no retention, the numbers that need it are `null`.

## Log sources

`datadog_log_sources` counts the logs in the indexes for each `source`.

- **Logs that it does not count:** logs that an exclusion filter removed, logs that go only to an archive, and logs that are only in the Flex Tier. `indexes_not_fully_counted` names an index that keeps logs for less time than the lookback period.
- **No Log Management:** the run passes with `log_management_state: no_logs_in_window`. The message says that the evidence shows no logs.
- **A failed count:** a query that timed out, gave a warning, repeated a source, or gave 1,000 sources (the maximum). The counts are `null` and the run fails.
- **Two requests:** one for the totals and one for each hour. If only the hourly request fails, the totals stay, the last log and quiet numbers are `null`, and the run fails. Then a source that only the hourly counts show is not added. If the hourly counts of one source are not complete, only its numbers are `null` and the run passes. The hourly counts can be more than the total, because logs arrive between the two requests.
- **`able_to_collect_logs`** means that Datadog's catalog says the integration can collect logs. It does not show that log collection is on.

## Organization settings

`datadog_org_security_settings` compares the settings only with [Datadog's secure configuration guide](https://docs.datadoghq.com/account_management/guide/secure-configuration/). It writes one record for each recommendation:

| Result | Meaning |
|---|---|
| `meets` | The value is what the guide asks for. |
| `differs` | The value is not what the guide asks for. |
| `not_judged` | The fetcher read the value, but the guide gives no number to compare it with, or the value does not settle it. |
| `not_readable` | Datadog's API does not give the value, or the read failed. SSO setup and the password policy always have this result. |

- **`security_settings`** has the settings for sign-in, sessions, invitations, sharing, Audit Trail and tokens. Datadog does not document their names. So `data.security_settings` has Datadog's own description beside each value, with what the value shows and does not show.
- **MFA enforcement** is only about people who sign in with an email address and a password. `false` gives `differs`, unless every organization is known to require SAML. `true` gives `not_judged`, because it can also mean that an administrator is allowed to require MFA.
- **Audit Trail** gives `differs` when its setting is `false`. It gives `meets` when the setting is `true` and there is an event from the last 24 hours. It gives `not_judged` when the setting is `true` without such an event, or when Datadog does not list the setting. Events alone do not show that Audit Trail is still on.
- **`recommendations_that_differ`** is `null` if the administrator role, the custom roles, Audit Trail or MFA cannot be read.
- **Without `org_management`**, `summary.settings_not_read` names what is missing, and `domain_allowlist_read_from` says where the domain allowlist came from. `datadog_audit_trail` still counts the changes to the SAML setup and to both allowlists. Nothing counts the changes to widget sharing.

## Users and roles

- **A role is privileged** when it has a permission from the list in `summary.privileged_permission_rule`. The name of the role does not matter.
- **Seven permissions are not in the default list**, because the Datadog Standard Role has them and everyone with that role would be privileged: `api_keys_read`, `logs_modify_indexes`, `logs_write_exclusion_filters`, `rum_retention_filters_write`, `security_monitoring_rules_write`, `security_monitoring_suppressions_write` and `security_monitoring_cws_agent_rules_write`.
- **The `privileged_permissions` setting** replaces the full list. To add one permission, name it together with the default ones that you want to keep.
- **`active_users_without_mfa`** includes the people who sign in only through SSO. It is not the number of people without protection.
- **In `approved_privileged_users`**, name a service account by its ID or handle, not by its email address. A service account can have the same email address as a person. The summary names it in the same way.

## Keys and tokens

- **Last use:** Datadog shows it only for the last 30 days, or 90 days if Audit Trail is on. If `key_unused_days` is more than 30, a key without a last use counts in `*_use_unknown`, not as unused. A key also counts there if Datadog leaves out its last use.
- **Owner:** a key that comes back without its owner counts in `*_owner_not_given`. The owner numbers are then `null`.
- **Approved keys:** `keys_each_approved_entry_covers` says how many keys each entry approves. If a key has a comma in its name, use its ID. If an entry looks like the value of a key, the error gives only its place in the list.

## Audit Trail

- **It never says that Audit Trail is off.** The fetcher reads the events, not the setting. `audit_trail_recording` is `true` (an event in the last 24 hours) or `null`. For the setting, see `security_settings.audit_trail_enabled` in `datadog_org_security_settings`.
- **Recording does not mean enabled.** Without Audit Trail, Datadog keeps the events for 7 days. `event_older_than_7_days_at` has a time only if Audit Trail was enabled.
- **A count of 0** is about the full period only if `events_held_for_whole_window` is `true`. If not, the older events can be gone.
- **`setting_changes`** says that someone changed a setting, not what the setting is now. It covers the SAML setup, the permitted sign-in methods, both allowlists, Audit Trail, the Sensitive Data Scanner and security rules. `saml_role_mappings` includes the mappings to teams. `user_mfa` can include events from another organization where the person has the same login.
- **Security rules:** a suppression that mutes a rule, and a change to a security filter, are different events. They are in the list of events, not in `security_rules`.
- **Sign-ins** do not show the method or MFA, because Datadog does not document the field for it.
- **What it keeps:** who, what, when and which action. It never keeps the message, URL, request, or old and new values, because they can contain a key.
- **An incomplete page:** if Datadog says that a page timed out or can be partial, the read failed.

## Validators

`validators/datadog/` has checks for eight of the evidence sets. They are community validators, so a manifest uses one only when you [choose it](../../docs/run_manifest_guide.md#choose-the-validators-each-fetcher-tracks). Choose the ones that agree with your policy. The `statement` of each one says what it checks and what it does not check.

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

- **Three fail until you enter a [policy setting](README.md#settings-that-hold-your-own-policy):** `datadog_org_no_recommendation_differs` needs `max_admin_users`, `datadog_users_privileged_all_approved` needs `approved_privileged_users`, and `datadog_keys_all_approved` needs `approved_keys`.
- **Two fail after any change, approved or not,** until the change is older than the period: `datadog_org_no_setting_changed` and `datadog_audit_trail_settings_unchanged`.
- **`datadog_log_pipelines_attribute_removal_runs`** is only for an organization that hides data in log pipelines, not in the Datadog Agent or with the Sensitive Data Scanner.
- **Also choose `collection_succeeded`.** It fails a run that failed or is partial. The others do not check this. When you choose validators for a fetcher, only those are used. It covers every Datadog evidence set except `EVD-DD-SENSITIVE-DATA-SCANNER`.

## Incomplete data

- If a later page fails, the status is `partial_failure` and the run fails. The records that the fetcher read stay in `data`. The summary numbers that depend on them are `null`.
- An answer without its list is a failure. Only an empty list means "none found".
- `datadog_log_archives` reads the archives and the custom destinations. If the second read fails, only the numbers for the destinations are `null`, and the run fails. `custom_destinations_read` shows if the account did not have permission.
- `datadog_monitors_list` reads the monitors in the order of their ids. If a page is not in that order, the run fails. It also reads downtimes, notification rules and policies. If one of these fails, the numbers that depend on it are `null`, and the run fails. A `403` for the downtimes is the exception: the run passes, and `metadata.not_readable` names the permission. If the downtimes or the notification rules have more than one page, the fetcher reads them again until two reads agree, up to three times.
- In `datadog_org_security_settings`, `datadog_users_roles`, `datadog_api_app_keys` and `datadog_audit_trail`, a read that Datadog refuses fails the run. After a `403`, the message starts with the permissions that the refused reads need, and `metadata.api_failures` has the permission of each one. Only `read_org_management` leaves out reads. A value that Datadog leaves out of its answer is unknown (`null`), not 0.
- The two host fetchers compare the number of hosts with the total from Datadog. If hosts are missing, the run fails.
- After a `429` (too many requests), a fetcher waits and tries again, up to three times. It waits for the time that Datadog gives, but not more than 60 seconds.
- The date filter for incidents is not documented. So the fetchers also remove each incident from before the lookback period.

## Shared code

The code that more than one fetcher uses is in `_shared/`. The start of each file explains it.

- `datadog_client.py`: the address and the keys. Some fetchers still have their own copy.
- `datadog_paging.py`: pages, waiting after a `429`, and failed pages.
- `datadog_records.py`: reads the records one at a time. A record that cannot be read fails the run, but the others stay.
- `datadog_access.py`: the reads, the list of failed reads, the settings and the dates of `org_security_settings`, `users_roles`, `api_app_keys` and `audit_trail`.
- `datadog_incidents.py` and `datadog_siem_state.py`: help for the incident and Cloud SIEM fetchers.

`agent_hosts`, `api_app_keys`, `audit_trail`, `containers`, `log_archives`, `log_indexes`, `log_pipelines`, `log_sources`, `monitors_list`, `org_security_settings`, `sensitive_data_scanner` and `users_roles` also use `fetchers/_lib/fetcher_run.py`. It writes the evidence file and sets the exit code.

To see what a change does to the evidence, run `python tools/evidence_diff.py --base origin/main datadog/<name>`. `CONTRIBUTING.md` explains the output.

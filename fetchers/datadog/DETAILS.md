# Datadog fetchers: details

For a person who examines a result or changes a fetcher. To set up Datadog, see the [Datadog page](README.md).

## Permissions

The names come from Datadog's API specification. **Datadog Read Only Role** has all of them except `integrations_read`, `data_scanner_read` and `monitors_downtime`.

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

`security_monitoring_filters_read` is for the check that Cloud SIEM is active. `logs_read_index_data` also works for that check.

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

## Incomplete data

- If a later page fails, the status is `partial_failure` and the run fails. The records that the fetcher read stay in `data`. The summary numbers that depend on them are `null`.
- An answer without its list is a failure. Only an empty list means "none found".
- `datadog_log_archives` reads the archives and the custom destinations. If the second read fails, only the numbers for the destinations are `null`, and the run fails. `custom_destinations_read` shows if the account did not have permission.
- `datadog_monitors_list` reads the monitors in the order of their ids. If a page is not in that order, the run fails. It also reads downtimes, notification rules and policies. If one of these fails, the numbers that depend on it are `null`, and the run fails. A `403` for the downtimes is the exception: the run passes, and `metadata.not_readable` names the permission. If the downtimes or the notification rules have more than one page, the fetcher reads them again until two reads agree, up to three times.
- The two host fetchers compare the number of hosts with the total from Datadog. If hosts are missing, the run fails.
- After a `429` (too many requests), a fetcher waits and tries again, up to three times. It waits for the time that Datadog gives, but not more than 60 seconds.
- The date filter for incidents is not documented. So the fetchers also remove each incident from before the lookback period.

## Shared code

The code that more than one fetcher uses is in `_shared/`. The start of each file explains it.

- `datadog_client.py`: the address and the keys. Some fetchers still have their own copy.
- `datadog_paging.py`: pages, waiting after a `429`, and failed pages.
- `datadog_records.py`: reads the records one at a time. A record that cannot be read fails the run, but the others stay.
- `datadog_incidents.py` and `datadog_siem_state.py`: help for the incident and Cloud SIEM fetchers.

`agent_hosts`, `containers`, `log_archives`, `log_indexes`, `log_pipelines`, `log_sources`, `monitors_list` and `sensitive_data_scanner` also use `fetchers/_lib/fetcher_run.py`. It writes the evidence file and sets the exit code.

To see what a change does to the evidence, run `python tools/evidence_diff.py --base origin/main datadog/<name>`. `CONTRIBUTING.md` explains the output.

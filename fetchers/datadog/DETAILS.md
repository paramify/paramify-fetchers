# Datadog fetchers: details

For a person who examines a result or changes a fetcher. To set up Datadog, see the [Datadog page](README.md).

## Permissions

The names come from Datadog's API specification. **Datadog Read Only Role** has all of them except `integrations_read`.

| Fetcher | Permission |
|---|---|
| `datadog_siem_detection_rules` | `security_monitoring_rules_read`, `security_monitoring_filters_read` |
| `datadog_siem_signals` | `security_monitoring_signals_read`, `security_monitoring_filters_read` |
| `datadog_siem_configuration` | `security_monitoring_rules_read`, `security_monitoring_filters_read`, `security_monitoring_suppressions_read`, `security_monitoring_notification_profiles_read`, and `integrations_read` if a rule notifies a webhook |
| `datadog_monitors_list` | `monitors_read` |
| `datadog_log_pipelines`, `datadog_log_indexes` | `logs_read_config` |
| `datadog_log_archives` | `logs_read_archives` |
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

## Incomplete data

- If a later page fails, the status is `partial_failure` and the run fails. The records that the fetcher read stay in `data`. The summary numbers that depend on them are `null`.
- An answer without its list is a failure. Only an empty list means "none found".
- The two host fetchers compare the number of hosts with the total from Datadog. If hosts are missing, the run fails.
- After a `429` (too many requests), a fetcher waits and tries again, up to three times. It waits for the time that Datadog gives, but not more than 60 seconds.
- The date filter for incidents is not documented. So the fetchers also remove each incident from before the lookback period.

## Shared code

The code that more than one fetcher uses is in `_shared/`. The start of each file explains it.

- `datadog_client.py`: the address and the keys. Some fetchers still have their own copy.
- `datadog_paging.py`: pages, waiting after a `429`, and failed pages.
- `datadog_incidents.py` and `datadog_siem_state.py`: help for the incident and Cloud SIEM fetchers.

`agent_hosts`, `containers`, `log_archives`, `log_indexes`, `log_pipelines` and `monitors_list` also use `fetchers/_lib/fetcher_run.py`. It writes the evidence file and sets the exit code.

To see what a change does to the evidence, run `python tools/evidence_diff.py --base origin/main datadog/<name>`. `CONTRIBUTING.md` explains the output.

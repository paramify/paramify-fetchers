# Paramify fetchers: details

For a person who examines a report. To set up the fetchers, see the [Paramify page](README.md).

## How the three reports work together

The three reports use one definition of "accepted" and one way to read the issues ([`ver_common.py`](_shared/ver_common.py)). So they cannot disagree. The accepted report and the detail report divide the issues between them. The historical report has both parts in one file.

| Rule | How the fetchers use it |
|---|---|
| Accepted by a decision | A deviation of the type `OPERATIONAL_REQUIREMENT`, `VENDOR_DEPENDENCY`, `RISK_ADJUSTMENT` or `ACCEPTED_VULNERABILITY` with the status `ACCEPTED` |
| Accepted by age (VER-TFR-MAV) | Open for 192 days or more after the evaluation date. This does not apply to a false positive or to a fully mitigated issue. |
| Closed | Never accepted, even if the issue still has an accepted deviation. It is `Remediated`, or `False Positive` if it has that accepted deviation. |
| No evaluation date | A date before the year 2000 counts as no date. Paramify records some issues with 1970. |
| Fully mitigated | An open issue with the PAIN rating `N0` |
| Overdue | An open issue after its due date. A false positive is never overdue. A fully mitigated issue is overdue only if it is in CISA's Known Exploited Vulnerabilities catalog, or if the fetcher could not check that. |

The fetchers make one request for the open and accepted issues, and one for the issues that closed in the report period. They read all pages of each answer. If an issue is fully mitigated, they make one more request for the Known Exploited Vulnerabilities. Milestones and deviations are in the first two answers.

`_summary` is not a part of the FedRAMP format. It has counts of the lists in the same file. `_summary.collection` tells if the read was successful.

## Settings on three levels

| Level | Settings | Why |
|---|---|---|
| Target (one for each program) | `project_id`, `program_name` | They are different for each program |
| Platform | `cert_package_uri`, `api_base_url`, `http_timeout` | One value for the workspace |
| Fetcher | `report_from`, `report_to` | They belong to the report |

`paramify programs target` stores `report_from` on the platform level, so that all three reports use it. A value on the fetcher replaces it for that report.

Each program gets its own file. The file name has the program name and the first part of its ID, because two programs can have the same name.

`http_timeout` is 300 seconds. The answer with all issues can be large and slow.

## Dates

All dates in a report have the same format: UTC, with seconds and a `Z`, for example `2026-07-30T09:00:00Z`. The fetchers change other time zones to UTC. If `report_to` is a date without a time, the report includes that full day. A date that the fetcher cannot read stays as it is. `tests/test_ver_timestamps.py` tests these rules.

## Validator results

- **The last upload** is more than one file when a run has many targets. The fetcher uses the newest artifact of each file name, if it belongs to the last batch or is still inside the collection frequency of the evidence set. The result for a validator is the worst result of these files.
- **Links:** an artifact that is a link counts only for the validators that Paramify lists on it.
- **Workspace:** this fetcher reads the full workspace, not one program.
- **Its own evidence set** is not included, so that an old FAIL cannot keep itself alive. It finds this set by the reference ID `EVD-PARAMIFY-TAGGED-VALIDATOR-RESULTS`. If you change that ID in Paramify, the protection does not work.
- **A validator that someone deletes during the run** makes the run fail. Run it again.
- **Pages:** if Paramify returns results in pages with numbers, the fetcher reads all of them. If it sees another type of pages, the run fails, so that a part of the workspace never looks like all of it.

## Sign-ins and authentication changes

- **Changes with the type `WORKSPACE`** can be authentication changes or other changes, such as creating an API key. The log does not say which, so the fetcher lists and counts them apart.
- **Old and new values** are kept only for `AUTHENTICATION_SETTINGS`. The settings for Okta, SAML, SCIM and the workspace can hold credentials, so the fetcher keeps only the number of values.
- **Names and email addresses** of the people who signed in are in `users`, one time for each person. A sign-in has only the ID. If the log gives no ID, the sign-in has the name.
- **No sign-in in the period** makes `unattributed_entries` null, so an empty log never passes the validator.

## Trust Center

- **Files are not kept.** The fetcher downloads each published document, and records its size and SHA-256 hash.
- **The program is read first.** Paramify answers 404 for an unknown program and for a document that is not published. Without this first read, a wrong program ID looks like a program that published nothing.

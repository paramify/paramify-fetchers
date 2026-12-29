# Cornerstone fetchers: details

For a person who examines the evidence. To set up Cornerstone, see the [Cornerstone page](README.md).

## What the fetchers read

| Step | View | Columns |
|---|---|---|
| Find the courses | `vw_rpt_training` | `object_id`, `lo_title`, `lo_type`, `lo_version`, `lo_active`, `lo_status`, `lo_create_dt`, `lo_modified_dt`, `training_version_effective_dt`, `is_latest_training_version`, `course_code`, `lo_training_ref` |
| Read all registrations for those courses | `vw_rpt_transcript` | The user number, the course, the registration number, the status, the dates, `user_lo_pct_complete`, `user_lo_pass`, `is_removed`, `archived`, `exempt_dt`, `is_assigned`, `is_required` |
| Read who must take the training, if you set a filter | `vw_rpt_user` | `user_id` only |

The column names are from Cornerstone's *Training and Transcript RTDW Technical Specification*.

A fetcher reads a view completely, or it fails. First it asks for the number of rows. Then it reads all pages and removes repeated rows. If it has fewer rows than the first number, the run fails. It also fails if it reaches the `max_pages` setting.

## Results for each user and course

| Field | Meaning |
|---|---|
| `status` | The state of the latest registration. See the next table. |
| `last_completed_at` | The date of the latest completion that the user passed, in all registrations. So last year's completion still counts while this year's assignment is open. |
| `last_exempt_at` | The date of the latest exemption. An exemption gets old in the same way as a completion. |
| `current` | True if the user completed the course, or got an exemption, in the last `retraining_interval_days`. An overdue assignment makes it false. |
| `needs_retraining` | The opposite of `current`. |
| `latest_registration` | The dates, `days_overdue`, and Cornerstone's own status number (`cornerstone_status_id`), so that you can check the status. |

| Status | Meaning |
|---|---|
| `completed` | The user completed the course and did not fail it |
| `exempt` | The user has an exemption |
| `overdue` | The due date passed and the user did not complete the course |
| `in_progress` | The user started the course |
| `not_started` | The user has the course but did not start it |
| `failed` | The user completed the course, but `user_lo_pass` is false or the status number is in `failed_status_ids` |
| `withdrawn` | The status number is in `withdrawn_status_ids` |
| `not_assigned` | The user is in the filter but has no transcript record |

The fetchers leave out removed registrations and rows without a user number. They count them in `removed_registrations_excluded` and `rows_without_user_id_excluded`.

## Summary

For each course, the evidence has the number of users in each status, `completion_rate_pct` and `max_days_overdue`. The rate is the number of `current` users divided by all users in the filter. The rate is `null` without a filter.

`null` means "not measured". `0` means that the fetcher measured, and the result was zero.

No fetcher decides if a completion rate is good enough. A validator in Paramify does that.

## Limits

- `tests/test_cornerstone_fetchers.py` tests the collection without a portal. Nobody has done a run with a real portal yet.
- The numbers for "withdrawn" and "failed" are different in each portal. So they are settings: `withdrawn_status_ids` and `failed_status_ids`.
- Cornerstone allows 400 requests each minute by default. All the tools that use the Reporting API share this limit.
- Cornerstone recommends its newer Data Exporter API, and says that it will retire parts of the Reporting API over time. The fetchers do not use the newer API yet.

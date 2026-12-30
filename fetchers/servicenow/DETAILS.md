# ServiceNow fetchers: details

For the person who makes the ServiceNow resources, and for a person who investigates a result. To set up ServiceNow, see the [ServiceNow page](README.md).

## What each resource must return

| Fetcher | Request | The answer |
|---|---|---|
| `servicenow_scripted_rest` | `GET` the address. With `page_size`, also `limit` and `offset`. | Any JSON. With pages, a list at `records_path` in each page. |
| `servicenow_cases` | `GET` with `limit=100` | JSON with a list of cases. If a list has 100 or more items, the run fails, because cases can be missing. |
| `servicenow_changes` | `GET` | Any JSON |
| `servicenow_cmdb_summary` | `GET` | JSON. The validators read `result.total` and `result.group.membership_partial`. |
| `servicenow_after_action_reports` | `GET` | The fetcher saves the answer without a check |
| `servicenow_rro` | `GET` the targets address and the reviews address | JSON from both |
| `servicenow_advisory_tasks` | `GET` with `limit=500` and `offset`. With `include_journal`, also `GET <address>/<sys_id>?include=journal` for each task | See [Advisory tasks](#advisory-tasks) |
| `servicenow_change_attachments` | `GET` the address, then `GET <address>/<attachmentId>/content` for each file | See [Change attachments](#change-attachments) |

If you set `last_run`, the fetcher sends it as `sysparm_last_run`. `servicenow_rro` and `servicenow_cmdb_summary` do not have this setting. `servicenow_advisory_tasks` has `updated_since`. No fetcher remembers the date of its last run.

### Change attachments

- The list of attachments is `result`, `result.evidence`, `result.attachments` or `result.records`. Each record needs an `attachmentId`, and a `sizeBytes` to check the size.
- For more pages, the answer has `result.hasMore` as true and a new `result.nextSince`. The fetcher sends that value as `sysparm_last_run`.
- For each file, the evidence has the SHA-256 hash of the exact file, its size, and if its text is readable.
- With `include_text`, the evidence has up to 100,000 characters for each file and 2,000,000 in total.
- A file above `max_attachment_bytes` gets the status `skipped_too_large`. It does not fail the run.
- If some files fail, the fetcher writes the evidence and the run fails with `partial_failure`. A `401` on a file stops the run, and the fetcher writes no evidence.

### Advisory tasks

- Each page has `result.tasks`, with a `sys_id` on each task, and `result.meta` with `total` and `next_offset`. The fetcher asks for pages until `next_offset` is null.
- The fetcher keeps each `sys_id` once and compares the number of tasks with `total`. A task that changes during the run can move another task out of the pages. The fetcher then starts again, up to three times in all. If the numbers still do not agree, the run fails with `partial_failure` and writes no evidence.
- `metadata.high_watermark` is the latest one from all the pages. To get only newer tasks, put it in `updated_since`. The evidence then has only those tasks.
- With `include_journal`, a task has a `journal` list. If some journals fail, the fetcher writes the evidence with `journal` as null for those tasks, and the run fails with `partial_failure`. A `401` stops the run, and the fetcher writes no evidence.

## Targets of `servicenow_scripted_rest`

- Each target has its own evidence set, `EVD-SERVICENOW-<NAME>`, and its own file. Two targets must have different names.
- Write `name` and `title` in the manifest, not as `${env:VAR}`. The `url` can be `${env:VAR}`.
- `title` is used only when the evidence set is created.
- A target with the name `cases` or `changes` uses the same evidence set as `servicenow_cases` or `servicenow_changes`. So you can move to this fetcher and keep the history.
- For a second service account, add the fetcher to the manifest a second time with other variables for `username` and `password`.
- The scripts sync does not attach the script of this fetcher to its evidence sets. A `reference_id` or `name` for this fetcher in `upload.yaml` has no effect, because it would put all targets in one set.

## When a run fails

This table is for `servicenow_scripted_rest`, `servicenow_cases`, `servicenow_changes`, `servicenow_cmdb_summary`, and the lists of `servicenow_change_attachments` and `servicenow_advisory_tasks`. They write no evidence after a failure. They try again after `429`, after a `5xx` error, and after a lost connection.

| Cause | Code |
|---|---|
| A credential or address is empty, or the address does not start with `https://` | `bad_config` |
| `401` | `auth_failed` |
| `403` | `not_authorized` |
| `429` | `rate_limited` |
| `5xx`, or no connection | `target_unreachable` |
| A redirect. The fetcher does not follow it, so that the password does not go to another address. | `bad_config` |
| Another `4xx`, or an answer that is not JSON | `bad_config` |
| `result.status` is not `success` | None |
| `servicenow_cases`: 100 or more cases | `partial_failure` |
| `servicenow_cases`: no list in the answer | `bad_config` |

`servicenow_after_action_reports` is different. It follows redirects, does not try again, and saves any answer with the status `200`.

## Add a fetcher for a new resource

Usually you do not need a new fetcher. Add a target to `servicenow_scripted_rest`. Make a fetcher only if the evidence set must be a fixed part of the catalog, for example for a KSI or a validator.

1. Copy `changes/` to a new directory, for example `incidents/`.
2. In `fetcher.yaml`, change `name`, `description`, `output.path`, the
   `api_url` secret's `env`, the `last_run` config's `env` and the
   `evidence_set` block.
3. In `fetcher.py`, change the `Endpoint`:

   ```python
   ENDPOINT = Endpoint(
       label="incidents",                       # used in failure messages
       output="servicenow_incidents.json",      # same as output.path
       url_env="SERVICENOW_INCIDENTS_API_URL",  # same as the api_url secret
       since_env="SERVICENOW_INCIDENTS_LAST_RUN",
       since_param="sysparm_last_run",          # the endpoint's watermark parameter
   )
   ```

   Leave out `since_env` and `since_param` if the endpoint has no watermark.

4. If the endpoint pages, declare the paging and where the records are:

   ```python
   ENDPOINT = Endpoint(
       ...,
       paging=LimitOffset(limit=500),           # at or below the endpoint's maximum
       records_path=("result", "records"),
   )
   ```

   The engine asks for pages until it gets a page shorter than `limit`. If any
   page fails, the run fails. The output is then
   `{"record_count": ..., "page_count": ..., "records": [...]}` and not the
   response body. Set `limit` at or below the maximum that the endpoint
   documents: an endpoint that silently lowers a larger value returns a short
   first page, and the engine stops there.

5. Add the fetcher's name to `FETCHERS` in `tests/test_servicenow_fetchers.py`.
   The tests then check that the `Endpoint` and `fetcher.yaml` agree.

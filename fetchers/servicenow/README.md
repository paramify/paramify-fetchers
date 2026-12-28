# ServiceNow Fetchers

These fetchers pull evidence from ServiceNow Scripted REST APIs. They use basic
auth with a service-account credential.

Each fetcher takes the **full endpoint URL**, path included. The path is not
assembled from a base URL, because these are scoped-application APIs and the
scope prefix differs per instance.

**For a new endpoint, use `servicenow_scripted_rest`.** It reads one endpoint
for each target, and each target has its own evidence set. Ten endpoints are
ten targets in the manifest, not ten fetchers. See
[`servicenow_scripted_rest`](#servicenow_scripted_rest-one-target-for-each-endpoint).

The cases, changes, CMDB summary and scripted REST fetchers use one shared engine,
`_shared/scripted_rest.py`. The engine does the request and the checks.

---

## `servicenow_scripted_rest`: one target for each endpoint

Each target is one endpoint. The target's `name` sets its evidence set,
`EVD-SERVICENOW-<NAME>`, and its evidence file,
`servicenow_scripted_rest_<name>.json`.

```yaml
run:
  fetchers:
  - use: servicenow_scripted_rest
    secrets:
      username: ${env:SERVICENOW_USERNAME}
      password: ${env:SERVICENOW_PASSWORD}
    targets:
    - name: priority-cases                     # EVD-SERVICENOW-PRIORITY-CASES
      title: Priority Cases                    # set name: ServiceNow Priority Cases
      url: ${env:SERVICENOW_PRIORITY_CASES_URL}
    - name: security-cases                     # EVD-SERVICENOW-SECURITY-CASES
      url: https://<instance>.service-now.com/api/x_acme/paramify_evidence/security_cases
    - name: changes                            # EVD-SERVICENOW-CHANGES
      url: ${env:SERVICENOW_CHANGES_API_URL}
      page_size: 500
      records_path: result.records
```

| Target field | Required | Description |
|---|---|---|
| `name` | Yes | Short, permanent name for the endpoint. It sets the evidence set and the file name. **If you change it, the evidence goes to a new evidence set.** Two targets must have different names. Write it in the manifest, not as `${env:VAR}`. |
| `url` | Yes | Full `https://` URL of the endpoint. Write it as `${env:VAR}` to keep it out of the manifest. |
| `title` | No | Display name of the evidence set, after "ServiceNow ". Defaults to `name`. Used only when the set is created. Write it in the manifest, not as `${env:VAR}`. |
| `last_run` | No | Watermark (`YYYY-MM-DD HH:MM:SS`), sent as `sysparm_last_run`. Omit for a full pull. |
| `page_size` | No | For an endpoint that pages with `limit` and `offset`: the page size, at or below the endpoint's maximum. Needs `records_path`. |
| `records_path` | No | For a paged endpoint: the dotted path to the list of records in each page, for example `result.records`. |

A target named `cases` or `changes` uses the same evidence set as
`servicenow_cases` or `servicenow_changes`. To move from those fetchers, replace
the entry with a target of that name. The evidence set and its history stay
the same.

The scripts sync (`paramify upload --scripts`) does not attach the fetcher's
script to these evidence sets. Each set comes from the manifest's targets, and
the scripts sync does not read them. A fetcher-wide `reference_id` or `name`
override in `upload.yaml` is ignored for these sets, because it would put all
targets in one set.

If an endpoint uses a different service account, add a second
`servicenow_scripted_rest` entry with its own `username` and `password`.

---

## Credentials and environment variables

### Shared

| Variable | Required | Description |
|---|---|---|
| `SERVICENOW_USERNAME` | Yes | Service-account username. Shared by all fetchers. |
| `SERVICENOW_PASSWORD` | Yes | Service-account password. Shared by all fetchers. |

### `servicenow_cases`

| Variable | Required | Description |
|---|---|---|
| `SERVICENOW_CASES_API_URL` | Yes | Full URL of the cases endpoint, e.g. `https://<instance>.example.com/api/sn_customerservice/paramify_evidence/cases` |

| Config key | Required | Description |
|---|---|---|
| `last_run` | No | Watermark timestamp in `YYYY-MM-DD HH:MM:SS` format, sent as `sysparm_last_run`. When set, the API returns only cases modified since that time. Omit for a full pull. |

The fetcher makes one request, with `limit=100`. When 100 or more cases come
back, the list may be cut off, so the run fails and writes no evidence. Then do
one of these:

- Set `last_run` to a more recent time, so that fewer than 100 cases come back.
  Cases last modified before that time are then not in the evidence.
- If your endpoint pages with `limit` and `offset`, use a
  `servicenow_scripted_rest` target named `cases` with `page_size` and
  `records_path`. It uses the same evidence set.

### `servicenow_changes`

| Variable | Required | Description |
|---|---|---|
| `SERVICENOW_CHANGES_API_URL` | Yes | Full URL of the changes endpoint, e.g. `https://<instance>.example.com/api/<scope>/paramify_itsm/changes` |

| Config key | Required | Description |
|---|---|---|
| `last_run` | No | Watermark timestamp in `YYYY-MM-DD HH:MM:SS` format, sent as `sysparm_last_run`. When set, the API returns only changes modified since that time. Omit for a full pull. |

### `servicenow_after_action_reports`

| Variable | Required | Description |
|---|---|---|
| `SERVICENOW_AFTER_ACTION_REPORTS_API_URL` | Yes | Full URL of the after action reports endpoint, e.g. `https://<instance>.example.com/api/<scope>/paramify_itsm/after_action_reports` |

| Config key | Required | Description |
|---|---|---|
| `last_run` | No | Watermark timestamp in `YYYY-MM-DD HH:MM:SS` format, sent as `sysparm_last_run`. When set, the API returns only reports modified since that time. Omit for a full pull. |

### `servicenow_change_attachments`

| Variable | Required | Description |
|---|---|---|
| `SERVICENOW_CHANGE_ATTACHMENTS_API_URL` | Yes | Full URL of the change attachments endpoint, e.g. `https://<instance>.example.com/api/<scope>/paramify_itsm/change_attachments` |

| Config key | Required | Description |
|---|---|---|
| `last_run` | No | Watermark timestamp in `YYYY-MM-DD HH:MM:SS` format, sent as `sysparm_last_run` on the list call. Omit for a full pull. |
| `include_text` | No | Default `false`. Write each attachment's text into the evidence: a Word `.docx`'s paragraphs or a UTF-8 file, up to 100,000 characters each and 2,000,000 in all. Leave it off unless the text is needed: change records can carry configuration exports, logs and personal data. |
| `max_attachment_bytes` | No | Default `104857600` (100 MiB). A larger attachment is recorded as `skipped_too_large` and not read. |

### `servicenow_cmdb_summary`

| Variable | Required | Description |
|---|---|---|
| `SERVICENOW_CMDB_SUMMARY_API_URL` | Yes | Full URL of the CMDB group summary endpoint, e.g. `https://<instance>.service-now.com/api/<scope>/cmdb_export/groups/default/summary` |

`last_run` is manifest **config**, not a secret — a timestamp is not a
credential, and declaring it as an optional secret made it impossible to omit
(the runner honors `required: false` on a secret only when the manifest leaves
the key out, but the TUI wires every declared secret to a `${env:VAR}`
reference). It also reads from the env var `SERVICENOW_<FETCHER>_LAST_RUN` when
the runner injects it.

No fetcher persists a watermark of its own, so an incremental pull is only
as correct as the value you pass it. Evidence is normally a point-in-time full
set; a delta yields partial evidence that a completeness validator cannot
meaningfully assert against.

---

## Output files

| Fetcher | Output file |
|---|---|
| `servicenow_scripted_rest` | `$EVIDENCE_DIR/servicenow_scripted_rest_<name>.json`, one for each target |
| `servicenow_cases` | `$EVIDENCE_DIR/servicenow_cases.json` |
| `servicenow_changes` | `$EVIDENCE_DIR/servicenow_changes.json` |
| `servicenow_after_action_reports` | `$EVIDENCE_DIR/servicenow_after_action_reports.json` |
| `servicenow_cmdb_summary` | `$EVIDENCE_DIR/servicenow_cmdb_summary.json` |
| `servicenow_change_attachments` | `$EVIDENCE_DIR/servicenow_change_attachments.json` |

`servicenow_scripted_rest`, `servicenow_cases`, `servicenow_changes` and `servicenow_cmdb_summary` write the
JSON response from the API without changing its content. The runner wraps each file in an evidence envelope.

A run of one of these four, or the list call of `servicenow_change_attachments`, fails and writes no evidence
file when:

| Condition | Failure code |
|---|---|
| A credential or the URL is not set, or the URL is not `https://` | `bad_config` |
| HTTP 401 | `auth_failed` |
| HTTP 403 | `not_authorized` |
| HTTP 429, after retries | `rate_limited` |
| HTTP 5xx or no connection, after retries | `target_unreachable` |
| A redirect, usually to a single sign-on page. The fetcher does not follow it. | `bad_config` |
| Other HTTP 4xx, for example a wrong URL | `bad_config` |
| A 200 response that is not JSON, for example a login or hibernation page | `bad_config` |
| A 200 response with `result.status` other than `success` | none |
| `servicenow_scripted_rest` only: no target `name`, or `page_size` and `records_path` not set together | `bad_config` |
| `servicenow_cases` only: 100 or more cases came back, so the list may be cut off | `partial_failure` |
| `servicenow_cases` only: the response holds no list, so the cases cannot be counted | `bad_config` |
| The evidence file cannot be written | `internal_error` |

`servicenow_change_attachments` lists the attachments, following `result.hasMore` with
`sysparm_last_run` set to `result.nextSince`, then reads each one's file from
`<api_url>/<attachmentId>/content`. Beyond the table above, the list call fails with `bad_config` when the reply
holds no attachment list (`result` as a list, or `result.evidence`, `result.attachments` or `result.records`), or
when `hasMore` is true but `nextSince` does not move on.

Each file is read in chunks and hashed exactly as received, nothing decoded. For each attachment the evidence holds
its SHA-256 hash, its size against the record's `sizeBytes`, whether its text is readable, and the path it was read
from relative to `api_url` (the URL itself is a secret and is not written). Its text is written only with
`include_text`. An attachment over `max_attachment_bytes` is recorded as `skipped_too_large`, counted in the
summary, and does not fail the run.

A content call that fails is recorded on that attachment; the run still writes its evidence and exits 1 with
`partial_failure`. When every attachment failed the same way it exits with that code instead: `not_authorized` when
every content call got HTTP 403, `bad_config` when no record had an `attachmentId`. An HTTP 401 on a content call
fails the whole run and writes no evidence.

`servicenow_after_action_reports` writes the raw JSON response without any
transformation. It does not use the shared engine, so the table above does not
apply to it.

---

## Manifest

```yaml
run:
  output_dir: ./evidence
  fetchers:
  - use: servicenow_cases
    secrets:
      username: ${env:SERVICENOW_USERNAME}
      password: ${env:SERVICENOW_PASSWORD}
      api_url: ${env:SERVICENOW_CASES_API_URL}
  - use: servicenow_changes
    secrets:
      username: ${env:SERVICENOW_USERNAME}
      password: ${env:SERVICENOW_PASSWORD}
      api_url: ${env:SERVICENOW_CHANGES_API_URL}
    # optional — omit for a full pull
    # config:
    #   last_run: '2026-08-01 00:00:00'
  - use: servicenow_after_action_reports
    secrets:
      username: ${env:SERVICENOW_USERNAME}
      password: ${env:SERVICENOW_PASSWORD}
      api_url: ${env:SERVICENOW_AFTER_ACTION_REPORTS_API_URL}
  - use: servicenow_cmdb_summary
    secrets:
      username: ${env:SERVICENOW_USERNAME}
      password: ${env:SERVICENOW_PASSWORD}
      api_url: ${env:SERVICENOW_CMDB_SUMMARY_API_URL}
  - use: servicenow_change_attachments
    secrets:
      username: ${env:SERVICENOW_USERNAME}
      password: ${env:SERVICENOW_PASSWORD}
      api_url: ${env:SERVICENOW_CHANGE_ATTACHMENTS_API_URL}
```

The framework is secret-source-agnostic: populate the runner's environment by
whatever mechanism you already use — a shell export, a secret manager, a CI
secret block, a Kubernetes secret mount, or a `.env` file.

Each fetcher entry maps its own `username` and `password`. If an endpoint uses a
different service account, point that entry at different variables, for
example `username: ${env:SERVICENOW_RECOVERY_USERNAME}`.

---

## Add an endpoint

For most endpoints, do not add a fetcher. Add a target to
`servicenow_scripted_rest` (see above). Add a fetcher only when the endpoint
needs a fixed evidence set that ships with the catalog, for example for a KSI
mapping or a validator:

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

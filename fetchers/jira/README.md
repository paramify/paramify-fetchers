# Jira Fetchers

Six fetchers read a Jira Cloud site over the REST API v3 with an Atlassian
account email + API token (basic auth):

| Fetcher | Evidence | Collector needs |
|---|---|---|
| `jira_site_inventory` | Site, projects, schemes, service desks, recent issue activity | Browse Projects |
| `jira_remediation_items` | JQL-selected findings tickets with owner, due date, full status history | Browse Projects |
| `jira_audit_records` | Site audit log: who changed what configuration, when, from where | Administer Jira |
| `jira_access_roles` | Admin groups and members, product access, per-project privileged grants and role members | Administer Jira |
| `jira_change_requests` | Change, internal connection and exception tickets: CCB approval, deployment, tests, security review, exception expiry and review | Browse Projects |
| `jira_incident_postmortems` | Incidents: severity, category, minutes to report, phase history, linked post-mortems and action items | Browse Projects |

The two admin fetchers make only read calls, but Jira offers no lower permission
for the audit log, application roles or other projects' role members. Run them
under a separate collector account so the everyday fetchers keep a Browse-only
token.

---

## Credentials and configuration

Declared once on the category ([`_categories/jira.yaml`](../_categories/jira.yaml)):

| Variable | Kind | Required | Description |
|---|---|---|---|
| `JIRA_BASE_URL` | config `base_url` | Yes | `https://<site>.atlassian.net`, `https://<site>.jira.com` or `https://<site>.atlassian-us-gov-mod.net` (classic token), or `https://api.atlassian.com/ex/jira/<cloudId>` (scoped token). Any other host, and a URL with a path, port, query or userinfo, is refused as `bad_config`; redirects are not followed |
| `JIRA_EMAIL` | secret `email` | Yes | Email of the Atlassian account the token belongs to |
| `JIRA_API_TOKEN` | secret `api_token` | Yes | API token from [id.atlassian.com → Security → API tokens](https://id.atlassian.com/manage-profile/security/api-tokens) |

Use a dedicated service account. It needs **Browse Projects** on every project
you want in the evidence — projects it cannot see are simply absent, not
reported as errors — and, for Jira Service Management sites, agent access to the
service desks to be listed. `jira_site_inventory`, `jira_remediation_items`,
`jira_change_requests` and `jira_incident_postmortems` need no Jira
administrator permission; `jira_audit_records` and `jira_access_roles` need
**Administer Jira**, so run them under a separate admin collector account
(override `secrets:` for those two in the manifest).

### Without Jira admin access

The **Administer Jira** requirement is on the account, not the token. Jira
checks it on the server for the audit log (`GET /rest/api/3/auditing/record`),
application roles and other projects' role members, and no token scope can
replace it. If your policy does not give a service account Jira admin, leave
`jira_audit_records` and `jira_access_roles` out of the manifest. The other four
fetchers run with Browse Projects and the read scopes below, with no admin
access. The evidence those two would have collected (the Jira audit log, Jira
admin group membership and privileged project grants) then has to come from
another source, for example your identity provider's group membership or an
audit log export from Atlassian Administration.

### Read-only scoped token (recommended)

A classic API token can do anything its account can, which for the admin
collector includes changing Jira's configuration. Create a **scoped** token
instead (id.atlassian.com → Security → API tokens → *Create API token with
scopes* → app **Jira**) with only these granular read scopes. Do not add the
classic `manage:jira-configuration` scope: it can write.

| Needed by | Scopes |
|---|---|
| every fetcher (`/myself`) | `read:user:jira`, `read:group:jira`, `read:application-role:jira`, `read:avatar:jira` |
| `jira_remediation_items` | `read:issue-details:jira`, `read:field:jira`, `read:field.default-value:jira`, `read:field.option:jira`, `read:issue-meta:jira`, `read:issue.changelog:jira`, `read:status:jira` (for `GET /rest/api/3/status`) |
| `jira_audit_records` | `read:audit-log:jira` |
| `jira_access_roles` | `read:field:jira`, `read:project:jira`, `read:project-role:jira`, `read:permission-scheme:jira`, `read:permission:jira`, `read:project-category:jira`, `read:issue-type:jira`, `read:issue-type-hierarchy:jira`, `read:project.property:jira`, `read:project-version:jira`, `read:project.component:jira` |
| `jira_change_requests` | the `jira_remediation_items` scopes, plus `read:field-configuration:jira`, `read:project:jira`, `read:project-category:jira` |
| `jira_incident_postmortems` | the `jira_change_requests` scopes, plus `read:issue:jira`, `read:issue-security-level:jira`, `read:issue.vote:jira` (for `POST /rest/api/3/issue/bulkfetch`) |
| `jira_site_inventory` | the `jira_remediation_items` scopes, plus `read:project:jira`, `read:issue-type:jira`, `read:priority:jira` (for `GET /rest/api/3/priority/search`; without it the priorities section fails and the run is partial), and `read:issue-status:jira` (for `GET /rest/api/3/project/{id}/statuses`, which runs when `JIRA_PROJECTS` is set; without it each project's statuses fail with `401 scope does not match` and the run is partial). On a Jira Service Management site the service desk list also needs a JSM read scope (not yet tested with a scoped token) |

A scoped token only works through the API gateway. Find the site's `cloudId` at
`https://<site>.atlassian.net/_edge/tenant_info` and set
`JIRA_BASE_URL=https://api.atlassian.com/ex/jira/<cloudId>`. The email is still
required. Scopes limit what the token can do; they do not grant permissions, so
the admin collector account still needs Administer Jira.

#### `401 Unauthorized; scope does not match`

Jira gives this answer in two cases:

- **`JIRA_BASE_URL` is the site URL** (`https://<site>.atlassian.net`) and the
  token is scoped. Every call fails, and adding scopes does not help. Switch
  `JIRA_BASE_URL` to the gateway URL above. A fetcher run stops at the first call
  with `bad_config` and gives the `tenant_info` link to use.
- **Through the gateway:** the token lacks a scope that call needs. The run
  records the call as `not_authorized`. Add the scope from the table above. Do
  not add `manage:jira-configuration` to fix it. If *every* call fails through
  the gateway, check the four scopes `GET /rest/api/3/myself` needs first
  (`read:application-role:jira`, `read:group:jira`, `read:user:jira`,
  `read:avatar:jira`). Each fetcher calls it first, and a token made only for
  browsing projects usually lacks them.

To test a scoped token by hand, call the gateway, not the site, starting with `/myself`:

```sh
curl -sS -u "$JIRA_EMAIL:$JIRA_API_TOKEN" -H 'Accept: application/json' \
  "https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3/myself"
```

### `jira_site_inventory`

| Config key | Env | Default | Description |
|---|---|---|---|
| `lookback_days` | `JIRA_LOOKBACK_DAYS` | `90` | Collect issues updated in the last N days |
| `jql` | `JIRA_ISSUE_JQL` | — | Explicit JQL; overrides `lookback_days` |
| `projects` | `JIRA_PROJECTS` | none | Comma-separated project keys or exact names (case-insensitive). Limits projects, issue types, statuses, service desks and issues to these projects; see below |
| `out_of_scope_service_desks` | `JIRA_OUT_OF_SCOPE_SERVICE_DESKS` | none | Keys or exact names of service desk projects that exist and are deliberately not collected. Listed under `service_management.declared_out_of_scope` as stated in configuration, each with `visible_to_collector` |
| `max_issues` | `JIRA_MAX_ISSUES` | `2000` | Issue cap; `metadata.issues_truncated` records whether it was hit |

### `jira_remediation_items`

| Config key | Env | Default | Description |
|---|---|---|---|
| `jql` | `JIRA_REMEDIATION_JQL` | (required) | JQL selecting the findings tickets, closed ones included |
| `due_date_field` | `JIRA_REMEDIATION_DUE_DATE_FIELD` | (none) | Field holding the due date when the project does not use the built-in Due date: a field name or `customfield_` ids separated by commas. Empty reads the built-in Due date |
| `risk_accepted_statuses` | `JIRA_REMEDIATION_RISK_ACCEPTED_STATUSES` | (none) | Status names that mean the risk was accepted, not fixed; those tickets are flagged `risk_accepted` and counted apart |
| `risk_accepted_resolutions` | `JIRA_REMEDIATION_RISK_ACCEPTED_RESOLUTIONS` | (none) | Resolution names that mean the same, for projects that record it as a resolution |
| `max_items` | `JIRA_REMEDIATION_MAX_ITEMS` | `2000` | Ticket cap; `metadata.items_truncated` records whether it was hit |

With `due_date_field` set, the field is resolved through `GET /rest/api/3/field`
and replaces the built-in Due date for `overdue`, `open_without_due_date` and
`closed_after_due_date`. When it cannot be resolved (no such field, or several
share the name: see `metadata.field_candidates`) the run is partial,
`metadata.due_date_known` is false and the due-date counts are null. A due
value that is not a date is kept as written and counted in
`open_due_date_unparseable`. With a risk-accepted status or resolution set, the
summary adds `risk_accepted`, `closed_risk_accepted` and
`closed_excluding_risk_accepted`; they are null when neither is set.
`metadata.risk_accepted_values_unmatched` lists configured values seen on no
collected ticket, which is how a mistyped value shows up.

Calls `GET /rest/api/3/status` (the done-category statuses), `POST
/rest/api/3/search/jql` and `POST /rest/api/3/changelog/bulkfetch` (status
field, full history, de-duplicated by history id). Summary: open, closed, open
overdue, open unassigned, open without due date, closed after due date, closed
without close time, closed close time unknown, days to close. A done ticket with
no `resolutiondate` whose close time cannot be taken from the history (the
history or the status catalog could not be read) has `closed_at_source:
unknown`, never a guessed date.

### `jira_audit_records`

| Config key | Env | Default | Description |
|---|---|---|---|
| `lookback_days` | `JIRA_AUDIT_LOOKBACK_DAYS` | `90` | Window of audit records to collect |
| `filter` | `JIRA_AUDIT_FILTER` | (none) | Optional API text filter |
| `max_records` | `JIRA_AUDIT_MAX_RECORDS` | `20000` | Record cap; `metadata.records_truncated` records whether it was hit |

Calls `GET /rest/api/3/auditing/record` (offset/limit 1000, from/to). Issue edits
are not in this log, and organization-level (admin.atlassian.com) audit is not
collected. Atlassian does not publish the audit `category` values, so a record
counts as a sensitive change when its category name contains a key word
(permission, user, group, workflow, security, scheme, project, field, screen,
system, global, application, role); whatever matched nothing is listed in
`summary.unclassified_categories` so the list can be checked against a real
site. Category names come back in the collector account's language, so a
non-English collector matches nothing and shows everything as unclassified.
Changed values are kept only for sensitive records, shortened to 200
characters with `<` and `>` escaped; other records keep the field name only.

### `jira_access_roles`

| Config key | Env | Default | Description |
|---|---|---|---|
| `project_keys` | `JIRA_PROJECT_KEYS` | all visible | Comma-separated project keys to scan |
| `admin_groups` | `JIRA_ADMIN_GROUPS` | (none) | Extra group names to treat as administrative |
| `all_roles` | `JIRA_ACCESS_ALL_ROLES` | `false` | Read every project role (2 + R calls per project) instead of only the roles named in a privileged grant |
| `max_projects` | `JIRA_ACCESS_MAX_PROJECTS` | `200` | Project cap; hitting it fails the run as partial |

Calls `GET /rest/api/3/group/bulk` (accessType site-admin and admin),
`/group/member`, `/applicationrole`, `/project/search`, and per project
`/project/{key}/permissionscheme?expand=all` and `/project/{key}/role/{id}` for
each role named in a privileged grant (the role index only with
`JIRA_ACCESS_ALL_ROLES`). Privileged permissions are administer project, delete
issues/comments/attachments/worklogs, edit all comments, set issue security and
modify reporter; grants of those to `anyone` or an application role are flagged
as `broad_privileged_grants`, and grants to holder types the fetcher cannot
resolve to accounts (`reporter`, `assignee`, user or group custom fields) are
listed per project as `unresolved_privileged_grants` so the counts are never
silently low. Two kinds of administrator are not included because no Jira Cloud
REST endpoint lists them: organization admins (Atlassian Administration) and the
holders of the Jira global permissions `ADMINISTER` and `SYSTEM_ADMIN`. The
site-admin and admin groups are the closest readable signal, so an assessor who
needs the full admin population should also export it from Atlassian
Administration.

### `jira_change_requests`

| Config key | Env | Default | Description |
|---|---|---|---|
| `jql` | `JIRA_CHANGE_JQL` | (required) | JQL selecting the change, internal connection and exception tickets |
| `field_names` | `JIRA_CHANGE_FIELDS` | see yaml | JSON mapping roles (`approver`, `approved_at`, `change_type`, `risk`, `security_review`, `test_results`, `deployed_at`, `exception_expiry`, `last_reviewed`) to the site's field names |
| `approved_statuses` | `JIRA_CHANGE_APPROVED_STATUSES` | (none) | Statuses that mean CCB-approved, when approval is a workflow step |
| `preapproved_change_types` | `JIRA_CHANGE_PREAPPROVED_TYPES` | `Standard` | Change types that need no CCB approval |
| `deployed_statuses` | `JIRA_CHANGE_DEPLOYED_STATUSES` | (none) | Statuses that mean deployed, for workflows that deploy before closing. Deployment is then the first move into one of them, not reaching a done status |
| `emergency_values` | `JIRA_CHANGE_EMERGENCY_VALUES` | (none) | Values of the optional `emergency` field role that mean an emergency change; set both together |
| `emergency_approval_exempt` | `JIRA_CHANGE_EMERGENCY_APPROVAL_EXEMPT` | (off) | `true` where the process lets an emergency change be deployed before approval: its approval findings go under `exempted`, not `findings` |
| `notification_issue_types` | `JIRA_CHANGE_NOTIFICATION_ISSUE_TYPES` | (none) | Issue types of the notification tickets linked to a change. When set they are read and replace the comments-and-watchers check |
| `notification_required_change_types` | `JIRA_CHANGE_NOTIFICATION_REQUIRED_TYPES` | (none) | Change types that need a notification; a deployed one with none linked is `notification_missing` |
| `exception_issue_types` | `JIRA_EXCEPTION_ISSUE_TYPES` | `Configuration Exception` | Issue types treated as exceptions |
| `connection_issue_types` | `JIRA_CONNECTION_ISSUE_TYPES` | `Internal Connection` | Issue types treated as internal connection requests |
| `exception_review_days` | `JIRA_EXCEPTION_REVIEW_DAYS` | `365` | Open exceptions not reviewed within this window are flagged |
| `max_items` | `JIRA_CHANGE_MAX_ITEMS` | `2000` | Ticket cap; hitting it fails the run as partial |

Custom field names differ per site, so the fetcher looks them up by name with
`GET /rest/api/3/field` (case-insensitive). A name that matches no field, or
several fields, is listed in `metadata.field_problems` and fails the run as
`partial_failure`, because the findings that depend on that field would be wrong.
For an ambiguous name, `metadata.field_candidates` lists every matching field id;
pin the right one by setting that role to its `customfield_` id in
`JIRA_CHANGE_FIELDS`. Sites with Jira Service Management often have their own
"Change type" and "Change risk" fields, so pin those two by id. Team-managed
projects each create their own copy of a custom field, so a role may be pinned to
several ids (`"change_type": "customfield_10043,customfield_10120"` or a JSON
list); a ticket is read from whichever of them holds a value. Comment bodies are
not collected, only the count.

With `deployed_statuses` set, a ticket closed without entering one of those
statuses is not a deployed change; it is counted in
`changes_closed_without_deployment`. A configured name that is no status on the
site fails the run as partial (`metadata.deployed_statuses_not_on_site`),
because every change would otherwise read as not deployed with no finding. A
ticket whose history could not be read, and whose current status does not say,
has `deployed: null` and `deployment_unknown` under `unknown`.

With the `emergency` role and `emergency_values` set, each ticket carries
`emergency` and `summary.emergency` repeats the approval counts for emergency
changes only (total, deployed, with approval, approved before or after
deployment, without approval, their findings and keys). The findings themselves
are the same for every change unless `emergency_approval_exempt` is on: then
`deployed_without_approval` and `approved_after_deploy` on an emergency change
are listed under the ticket's `exempted`, counted in `summary.exempted`, and
still counted in `summary.emergency`. `metadata.emergency_values_unmatched` lists
configured values that no collected ticket holds.

`approved_by` names who approved: the approver field's value, or for a
status-based approval whoever moved the ticket into the approved status.

With `notification_issue_types` set, the linked tickets of those types are read
(`POST /rest/api/3/issue/bulkfetch`, and their status history) and listed on
each change under `notifications`: status, `sent` (done and not cancelled),
`sent_at` (the `notification_sent` field role, else the first move into a done
status, else the resolution date, see `sent_at_source`), and with the
`notification_due` field role `due`, `overdue` and `sent_late`. Both roles name
fields on the notification ticket and are off unless named in
`JIRA_CHANGE_FIELDS`. The comments-and-watchers finding
(`deployed_without_notification_trail`) is then not produced. Findings:
`notification_missing` (needs `notification_required_change_types`),
`notification_overdue` and `notification_sent_late` (need `notification_due`).
A linked ticket that could not be read is `notifications_not_read` under
`unknown` and makes the run partial; a link whose issue type Jira did not give
is `notification_link_type_unknown`, never `notification_missing`.
`summary.notifications` counts each notification ticket once. The collector
needs Browse Projects on the project that holds the notification tickets.

The default names are the ones used while building the fetcher, not a Jira
standard, so on a new site the first run usually fails with `field_problems`
until `JIRA_CHANGE_FIELDS` names that site's fields. That is deliberate: the
mapping has to be confirmed per site before any finding means anything.

Setting a role to an empty value turns its checks off. Every finding that can no
longer be produced is listed in `metadata.checks_disabled`, so an evidence file
never looks clean about a check that did not run. A setting that depends on a
turned-off field is refused as `bad_config` rather than silently passing or
failing every ticket: no approval source at all (`approver` or `approved_at` off
with no `JIRA_CHANGE_APPROVED_STATUSES`), and for incidents
`JIRA_POSTMORTEM_REQUIRED_SEVERITIES` with `severity` off,
`JIRA_INCIDENT_REQUIRED_PHASES` with `phase` off, or
`JIRA_INCIDENT_CATEGORY_TARGETS` / `JIRA_INCIDENT_REPORT_MINUTES` with
`category` or `detected_at` off, an `initial_report_due` field together with
`JIRA_INCIDENT_REPORT_MINUTES` or with `reported_at` off, `next_update_due` or
`final_report_due` without `last_report_sent`, a `reportable` field without
`JIRA_INCIDENT_REPORTABLE_VALUES` (or the reverse), and an issue type listed in
both `JIRA_POSTMORTEM_ISSUE_TYPES` and `JIRA_ACTION_ITEM_ISSUE_TYPES`.

When a change has no deployed-at field, its deployment time is the first move
into any done-category status (the status list is read once from
`GET /rest/api/3/status`, so a renamed status or a Deployed-then-Closed workflow
is still recognised), so a ticket that was deployed, approved later, and then
reopened and closed again is still reported as approved after deployment;
`last_done_at` and `reopened` show the later move. Pinned `customfield_` ids are
checked against the site's field list, so a mistyped id fails the run instead of
reading an always-empty field.

The same field rules apply to `JIRA_INCIDENT_FIELDS` below.

### Unknown is not a finding, and null is not zero

A refused or failed read is never reported as evidence that something is
missing. Each ticket carries `findings` (what the data shows) and `unknown`
(checks that could not run because a read failed): `approval_unknown` when a
status-based approval's history could not be read, `phases_unknown`,
`postmortem_not_visible`, `action_items_not_visible`, and a remediation
ticket's `closed_at_source: unknown`. `bulk_changelogs` reports which issues'
history it failed to read, so only those tickets are affected.

Summary counts are `null`, not `0`, for a section whose fetch failed, did not
finish or hit its cap: the whole summary when the ticket search or the audit
window was not fully read, `summary.action_items` when any post-mortem or
action item was not read, and in `jira_access_roles` the admin section or the
project section separately (a failed role, role-index, admin-group listing or
group-membership read nulls only the section that used it). An unexpected
response shape stops the collection with `internal_error` and nulls every
count, since the run did not finish.

Changelog times from `POST /rest/api/3/changelog/bulkfetch` arrive as epoch
milliseconds (UTC) while issue fields arrive in the collector's profile
timezone, so a history time is rendered in that timezone (the IANA zone from
`GET /rest/api/3/myself`, which follows DST; failing that, the fixed offset the
ticket's own `created` carries) before it is compared with a date-only field
such as a due date or an approval date. A done ticket's close time, when it has
no `resolutiondate`, is its last entry into the done category by status id (the
status list from `GET /rest/api/3/status`), so a Resolved-then-Closed sweep or a
renamed status does not move it.

### `jira_incident_postmortems`

| Config key | Env | Default | Description |
|---|---|---|---|
| `jql` | `JIRA_INCIDENT_JQL` | (required) | JQL selecting the incident tickets |
| `field_names` | `JIRA_INCIDENT_FIELDS` | see yaml | JSON mapping roles (`severity`, `category`, `detected_at`, `reported_at`, `phase`) to field names. Optional roles, off unless named: `reportable`, `initial_report_due`, `next_update_due`, `final_report_due`, `last_report_sent`, `postmortem`. `phase` may be the built-in `Status` field |
| `reportable_values` | `JIRA_INCIDENT_REPORTABLE_VALUES` | (none) | Values of the `reportable` field that mean the incident must be reported; reporting checks then run only on those incidents |
| `action_item_issue_types` | `JIRA_ACTION_ITEM_ISSUE_TYPES` | (none) | Issue types that count as action items when linked straight to an incident |
| `report_minutes` | `JIRA_INCIDENT_REPORT_MINUTES` | `60` | Detection-to-report window |
| `category_targets` | `JIRA_INCIDENT_CATEGORY_TARGETS` | (none) | JSON of per-category notification targets in minutes, matched by name or prefix |
| `postmortem_issue_types` | `JIRA_POSTMORTEM_ISSUE_TYPES` | `Post-mortem` | Linked issue types that count as post-mortems; their sub-tasks are the action items. The collector needs Browse Projects on the post-mortem project too: Jira removes links to issues the caller cannot see, so a hidden post-mortem looks like no post-mortem |
| `postmortem_required_severities` | `JIRA_POSTMORTEM_REQUIRED_SEVERITIES` | (all) | Severities whose resolved incidents need a post-mortem |
| `max_items` | `JIRA_INCIDENT_MAX_ITEMS` | `1000` | Incident cap; hitting it fails the run as partial |

---

## What `jira_site_inventory` collects

| Section | Source |
|---|---|
| `site` | `GET /rest/api/3/serverInfo` |
| `collector` | `GET /rest/api/3/myself` — the account the evidence was collected as |
| `projects` | `GET /rest/api/3/project/search?expand=lead,insight,issueTypes` — type, lead, issue types, total issue count, last update |
| `issue_types`, `priorities`, `statuses` | `GET /rest/api/3/issuetype`, `/priority/search`, `/status` |
| `service_management` | `GET /rest/servicedeskapi/servicedesk`, called only when a `service_desk` project is among the projects the account can see (the `JIRA_PROJECTS` selection does not hide it: service desks outside the selection are counted in `service_desks_left_out`). With none visible it is recorded as `available: false` with `basis: no_service_desk_project_visible`, not a failure; a service desk the account cannot browse is not visible, so that is not proof the site has none. Service desks named in `JIRA_OUT_OF_SCOPE_SERVICE_DESKS` appear under `declared_out_of_scope` (`source: configuration`), and when one of them is not visible and no service desk is, `available` is null with `basis: declared_not_visible` |
| `issues` | `POST /rest/api/3/search/jql` — key, summary, project, type, status, priority, assignee, reporter, created/updated/resolved, hours to resolve, labels |
| `summary` | Rollups: projects by type, issues by project/type/status category/priority, open vs resolved, open-and-unassigned, resolution time overall and per priority, and separate `change_issues` / `incident_issues` rollups |

Change and incident tickets are picked out by issue-type name — the Jira Service
Management defaults (`Change`, `Normal/Standard/Emergency Change`, `Incident`,
`Major Incident`, …). A site that names them differently still has every issue
in `issues`; narrow `jql` to the relevant projects to shape the evidence.

With `projects` set, the inventory covers only the named projects. The other
projects are left out and only counted (`metadata.projects_left_out`); issue
types are the ones those projects list, statuses come from
`GET /rest/api/3/project/{id}/statuses` for each of them (instead of the
site-wide `/status`), and service desks are those of the named projects.
Priorities stay site-wide (`metadata.priorities_scope: site`). The issue query
becomes `project in (<ids>) AND (<jql or lookback>)`, so a `jql` that names
other projects can narrow the result but never widen it; `metadata.jql` is the
query that ran (null when the run stopped before any query). A value is matched
as a project key first and as a name only when it is no project's key, and
`metadata.projects_selected` lists the keys that were matched. A name that matches no project the account can see fails the
run as `bad_config` before any issue is read, and if the project list cannot be
read in full nothing else is collected.

## Output

`$EVIDENCE_DIR/jira_site_inventory.json`. When any call fails, the file is still
written with `metadata.partial_failure: true` and `metadata.api_failures[]`, and
the run exits non-zero with the reason in the envelope's `metadata.error`.

Every Jira fetcher writes `metadata.complete`, `metadata.partial_failure` (its
opposite, which is what a validator reads) and `metadata.incomplete_reason`. A
run is partial when a call failed, a cap was hit, a field did not resolve, or a
linked issue could not be read. HTTP 429 and 5xx answers are retried up to four
times (honouring `Retry-After`, otherwise 2, 4, 8 and 16 seconds); a request
that raises (timeout, connection reset) is retried twice, since each attempt can
take the full 60 second timeout and a run has a fixed time budget. A request that
still gets no answer is recorded as one failed call and the run continues, except
a host that never answers before the first successful call.

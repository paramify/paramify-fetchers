# Jira fetchers: details

For a person who investigates a result, or changes a fetcher. To set up Jira, see the [Jira page](README.md). For the settings, see the [full list](REFERENCE.md).

## Scopes for each fetcher

These lists come from the scopes that Atlassian publishes for each call. Atlassian publishes none for the priority list, but without `read:priority:jira` the priorities section of `jira_site_inventory` fails.

| Fetcher | Scopes |
|---|---|
| `jira_remediation_items` | `read:application-role:jira`, `read:avatar:jira`, `read:field-configuration:jira`, `read:field.default-value:jira`, `read:field.option:jira`, `read:field:jira`, `read:group:jira`, `read:issue-details:jira`, `read:issue-meta:jira`, `read:issue.changelog:jira`, `read:project-category:jira`, `read:project:jira`, `read:status:jira`, `read:user:jira` |
| `jira_change_requests` | `read:application-role:jira`, `read:avatar:jira`, `read:field-configuration:jira`, `read:field.default-value:jira`, `read:field.option:jira`, `read:field:jira`, `read:group:jira`, `read:issue-details:jira`, `read:issue-meta:jira`, `read:issue-security-level:jira`, `read:issue.changelog:jira`, `read:issue.vote:jira`, `read:issue:jira`, `read:project-category:jira`, `read:project:jira`, `read:status:jira`, `read:user:jira` |
| `jira_incident_postmortems` | `read:application-role:jira`, `read:avatar:jira`, `read:field-configuration:jira`, `read:field.default-value:jira`, `read:field.option:jira`, `read:field:jira`, `read:group:jira`, `read:issue-details:jira`, `read:issue-meta:jira`, `read:issue-security-level:jira`, `read:issue.changelog:jira`, `read:issue.vote:jira`, `read:issue:jira`, `read:project-category:jira`, `read:project:jira`, `read:status:jira`, `read:user:jira` |
| `jira_site_inventory` | `read:application-role:jira`, `read:avatar:jira`, `read:field.default-value:jira`, `read:field.option:jira`, `read:field:jira`, `read:group:jira`, `read:issue-details:jira`, `read:issue-status:jira`, `read:issue-type-hierarchy:jira`, `read:issue-type:jira`, `read:priority:jira`, `read:project-category:jira`, `read:project-version:jira`, `read:project.component:jira`, `read:project.property:jira`, `read:project:jira`, `read:status:jira`, `read:user:jira` |
| `jira_audit_records` | `read:application-role:jira`, `read:audit-log:jira`, `read:avatar:jira`, `read:group:jira`, `read:user:jira` |
| `jira_access_roles` | `read:application-role:jira`, `read:avatar:jira`, `read:field:jira`, `read:group:jira`, `read:issue-type-hierarchy:jira`, `read:issue-type:jira`, `read:permission-scheme:jira`, `read:permission:jira`, `read:project-category:jira`, `read:project-role:jira`, `read:project-version:jira`, `read:project.component:jira`, `read:project.property:jira`, `read:project:jira`, `read:user:jira` |

Without a scope that a call needs, Jira answers `401` with `scope does not match`. Through the gateway, the run records that call as `not_authorized`. At the address of the site, every call with a scoped token fails, and the run stops with `bad_config`.

A token without scopes works at the address of the site, for example `https://your-site.atlassian.net`. The addresses `https://<site>.jira.com` and `https://<site>.atlassian-us-gov-mod.net` also work. For a scoped token on an `atlassian-us-gov-mod.net` site, the gateway is `https://api.atlassian-us-gov-mod.com/ex/jira/<cloudId>`. The fetchers refuse any other host, and any URL with another path.

## Field names

JSON object overriding the Jira field names looked up for each role. Keys: change_type, risk, approver, approved_at, security_review, test_results, deployed_at, exception_expiry, last_reviewed, and the optional emergency (no default name: off unless named, and then JIRA_CHANGE_EMERGENCY_VALUES must be set too), notification_due and notification_sent (fields on the linked notification tickets: when the notification is due and when it was sent; off unless named, and they need notification_issue_types). Defaults: "Change Type", "Change Risk", "CCB Approver", "CCB Approval Date", "Security Impact Analysis", "Test Results", "Deployed At", "Exception Expiry", "Last Reviewed" (the names used while building the fetcher, so a new site usually needs its own). A value may also be a field id such as customfield_10045, or several ids (comma-separated or a JSON list) when team-managed projects each have their own copy of the field. An empty value turns that role's checks off; metadata.checks_disabled lists the findings that can then no longer be produced. Names that match no field, or several fields, are listed in metadata.field_problems and fail the run as partial; for several, metadata.field_candidates lists the ids to choose from. Turning off approver or approved_at with no approved_statuses is refused as bad_config.

For `jira_incident_postmortems`: JSON object overriding the Jira field names for each role. Keys: severity, category, detected_at, reported_at, phase. Defaults: "Severity", "Incident Category", "Detected At", "Reported At", "Incident Phase" (the names used while building the fetcher, so a new site usually needs its own). A value may be a field id such as customfield_10054, or several ids (comma-separated or a JSON list) when team-managed projects each have their own copy of the field. An empty value turns that role's checks off; metadata.checks_disabled lists the findings that can then no longer be produced, and a setting that depends on the turned-off field (required severities, required phases, category targets, report window) is refused as bad_config. Names that match no field, or several fields, are listed in metadata.field_problems and fail the run as partial; for several, metadata.field_candidates lists the ids to choose from. Without a reported-at field the ticket's created time is used and counted in summary.reported_time_from_ticket_created. Optional keys, off unless named here: reportable (with reportable_values, limits the reporting checks to incidents holding one of those values), initial_report_due (the initial report is then judged against this due time instead of report_minutes, using only the reported_at field's own value, never the created time; setting report_minutes as well is refused as bad_config), next_update_due and final_report_due (both need last_report_sent), last_report_sent, and postmortem (a text field on the incident that holds the post-mortem; only whether it is filled in is recorded, never its text). phase may name the built-in Status field when the workflow statuses are the response phases.

## `jira_remediation_items`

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

## `jira_audit_records`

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

## `jira_access_roles`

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

## `jira_change_requests`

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

## Unknown is not a finding, and null is not zero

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

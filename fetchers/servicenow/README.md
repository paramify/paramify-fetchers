# Collect compliance evidence from ServiceNow

These fetchers read cases, changes, reports and other records from ServiceNow. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to ServiceNow.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the password](#change-the-password)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| What records does an address in our ServiceNow give? (For anything that is not below) | `servicenow_scripted_rest` | `EVD-SERVICENOW-{name}` | None |
| Which customer cases do we have? | `servicenow_cases` | `EVD-SERVICENOW-CASES` | None |
| Which changes did we make? | `servicenow_changes` | `EVD-SERVICENOW-CHANGES` | None |
| Can someone open the files on our change records? | `servicenow_change_attachments` | `EVD-SERVICENOW-CHANGE-ATTACHMENTS` | None |
| Do we review the security advisories from our vendors? | `servicenow_advisory_tasks` | `EVD-SERVICENOW-ADVISORY-TASKS` | SCR-MIT, SCR-MON |
| What did we learn after each incident? | `servicenow_after_action_reports` | `EVD-SERVICENOW-AFTER-ACTION-REPORTS` | INR-AAR |
| How many items are in our CMDB, and of which types? | `servicenow_cmdb_summary` | `EVD-SERVICENOW-CMDB-SUMMARY` | PIY-GIV |
| What are our recovery targets, and did we review and test them? | `servicenow_rro` | `EVD-SERVICENOW-RRO` | RPL-RRO, RPL-TRC |

`servicenow_scripted_rest` can read many addresses. Each one gets its own evidence set, with the name that you choose. Use it for each new address.

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A ServiceNow administrator** to create the access. This is often not you, so the next section is written for that person.
- **An address for each type of record.** The fetchers do not read ServiceNow tables. They read a [Scripted REST API](https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/c_CustomWebServices.html), which is a small program that your administrator makes in ServiceNow. It decides which records and fields you get. Without it, the fetchers cannot work.
- **Network access** from the computer that runs the fetchers to your ServiceNow address, for example `your-company.service-now.com`, on port 443.

## Create access

> **For the ServiceNow administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a service account, and one Scripted REST API resource for each type of record. The fetchers send only `GET` requests, with basic authentication.

### 1. Make the resources

For each type of record, make a Scripted REST API resource, or use one that you have. It must:

- Answer a `GET` request with JSON, at an `https://` address.
- Return only the records and fields that are necessary as evidence.
- Have **Requires authentication** on. We also recommend **Requires ACL authorization**, with a role that only the service account has.
- Return `"status": "success"` if the answer has a `result.status` field. The fetchers read any other value as a failure.

Some fetchers need more from the answer. See [What each resource must return](DETAILS.md#what-each-resource-must-return).

### 2. Create a service account

1. Create a user, for example `paramify-evidence`, with a strong password.
2. Select **Web service access only**, so that nobody can sign in to the ServiceNow pages with it. Newer releases can call this **Internal Integration User**.
3. Give it only the role that the resources need.

Newer ServiceNow releases can block basic authentication. An account with **Web service access only** or with the role `snc_basic_auth_api_access` can be allowed. If the test below gives `401` with a correct password, look at this first.

ServiceNow docs: [Scripted REST APIs](https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/c_CustomWebServices.html), [Basic authentication restriction](https://www.servicenow.com/docs/r/platform-security/authentication/basic-auth-restriction.html)

### 3. Send back three things

- **The username and the password.** Share the password through your password manager, not by email or chat.
- **The full address of each resource**, for example `https://your-company.service-now.com/api/x_acme/paramify_evidence/changes`.
- **For each resource, if it returns the records in pages**, and the largest page size.

## Test the access

Do this on the computer that runs the fetchers. Put in your username and one address:

```bash
curl -sS -o /dev/null -w "%{http_code} %{content_type}\n" -H "Accept: application/json" \
  -u "paramify-evidence" "https://your-company.service-now.com/api/x_acme/paramify_evidence/changes"
```

It asks for the password, which does not show on the screen. Test each address.

| Result | Cause and fix |
|---|---|
| `200 application/json` | The access works. |
| `200 text/html` | This is a web page, not data. The address is wrong, or the ServiceNow instance is asleep. |
| `302` | ServiceNow sends the account to a sign-in page. Check the address, and that the account can use basic authentication. |
| `401` | The username or the password is wrong, or ServiceNow [blocks basic authentication](#2-create-a-service-account). |
| `403` | The account does not have the role for this resource. |
| `404` or `400` | The address is wrong. |

## Add it and run it

These steps use `servicenow_scripted_rest`. In this fetcher, each address is a target.

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `servicenow_scripted`, press `enter`, and select the fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter:
   - **name**: a short name, for example `priority-cases`. The evidence set is then `EVD-SERVICENOW-PRIORITY-CASES`. Do not change it later, because the evidence then goes to a new set.
   - **url**: the full address.
   - **title**: the name to show in Paramify, for example `Priority Cases`.
5. Select **Save**. Add the other addresses, then press `esc`.
6. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   SERVICENOW_USERNAME=paramify-evidence
   SERVICENOW_PASSWORD=your-password
   ```
7. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new servicenow     # skip this if you have the manifest
paramify manifest add servicenow_scripted_rest -f servicenow
paramify manifest set-secret servicenow_scripted_rest username SERVICENOW_USERNAME -f servicenow
paramify manifest set-secret servicenow_scripted_rest password SERVICENOW_PASSWORD -f servicenow
paramify manifest add-target servicenow_scripted_rest name=priority-cases "title=Priority Cases" url=https://your-company.service-now.com/api/x_acme/paramify_evidence/priority_cases -f servicenow
paramify env -m manifests/servicenow.yaml --write     # then enter the values in .env
paramify run manifests/servicenow.yaml
```

### The other fetchers

The other seven fetchers have a fixed evidence set and no targets. Add them in the same way. Put the address in `.env`:

| Fetcher | Variable for the address |
|---|---|
| `servicenow_cases` | `SERVICENOW_CASES_API_URL` |
| `servicenow_changes` | `SERVICENOW_CHANGES_API_URL` |
| `servicenow_change_attachments` | `SERVICENOW_CHANGE_ATTACHMENTS_API_URL` |
| `servicenow_advisory_tasks` | `SERVICENOW_ADVISORY_TASKS_API_URL` |
| `servicenow_after_action_reports` | `SERVICENOW_AFTER_ACTION_REPORTS_API_URL` |
| `servicenow_cmdb_summary` | `SERVICENOW_CMDB_SUMMARY_API_URL` |
| `servicenow_rro` | `SERVICENOW_RRO_TARGETS_API_URL` and `SERVICENOW_RRO_REVIEWS_API_URL` |

With commands, also connect the address. For example:

```bash
paramify manifest add servicenow_changes -f servicenow
paramify manifest set-secret servicenow_changes username SERVICENOW_USERNAME -f servicenow
paramify manifest set-secret servicenow_changes password SERVICENOW_PASSWORD -f servicenow
paramify manifest set-secret servicenow_changes api_url SERVICENOW_CHANGES_API_URL -f servicenow
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **Records in pages.** If a resource uses `limit` and `offset`, set two more fields on the target: `page_size` and `records_path`, for example `500` and `result.records`. Do not set `page_size` above the maximum of the resource, or records can be missing.
- **All records or only new ones.** `last_run` gets only the records that changed after a date, for example `2026-08-01 00:00:00`. The evidence is then not complete, so we recommend that you leave it empty.
- **`servicenow_cases` stops at 100 cases.** The run then fails and writes no evidence. Use a `servicenow_scripted_rest` target with the name `cases` and pages. It uses the same evidence set.
- **`servicenow_change_attachments`** reads each file but does not put its text in the evidence. `include_text` adds the text, which can include personal data and passwords. Files above 100 MiB are not read.
- **`servicenow_after_action_reports`** does not check that the answer is data. If ServiceNow returns a web page, the run passes. Open the file before you upload it.
- **`servicenow_advisory_tasks`** gets every task. `updated_since`, `state`, `active` and `source` select fewer tasks, so the evidence is then not complete. `include_journal` adds the work notes and comments, which can include personal data.
- **Personal data.** The fetchers save what the resource returns, without changes.

### When a run fails

| Message | Cause and fix |
|---|---|
| `ServiceNow rejected the credential (HTTP 401)`, `denied access to … (HTTP 403)`, `redirected (HTTP 302)` | [Test the access](#test-the-access). |
| `did not return JSON` | The address gives a web page. Check the address. |
| `must be an https:// URL` | Enter the full address with `https://`. |
| `endpoint returned 100 cases` | See `servicenow_cases` above. |

For all the failures, see [the details](DETAILS.md#when-a-run-fails).

## Change the password

1. Set a new password for the service account in ServiceNow. The old one stops working, so do this when no run is active.
2. Change `SERVICENOW_PASSWORD` in `.env` or in your secret manager.
3. [Test the access](#test-the-access).

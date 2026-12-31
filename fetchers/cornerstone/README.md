# Collect compliance evidence from Cornerstone

These fetchers read who completed which security training in Cornerstone Learning (Cornerstone OnDemand). They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Cornerstone.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the credentials](#test-the-credentials) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the client secret](#change-the-client-secret)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Did every employee complete the security awareness training? | `cornerstone_security_awareness_training` | `EVD-CORNERSTONE-SECURITY-AWARENESS-TRAINING` | CED-RAT |
| Did people in high-risk roles complete their training? | `cornerstone_role_based_training` | `EVD-CORNERSTONE-ROLE-BASED-TRAINING` | CED-RAT |
| Did engineers complete the secure development training? | `cornerstone_secure_development_training` | `EVD-CORNERSTONE-SECURE-DEVELOPMENT-TRAINING` | CED-RAT |
| Did incident response and disaster recovery staff complete their training? | `cornerstone_incident_response_training` | `EVD-CORNERSTONE-INCIDENT-RESPONSE-TRAINING` | CED-RAT |

All four fetchers work in the same way. You name the courses, and you say who must take them. The evidence identifies people only by their Cornerstone user number. It has no names and no email addresses.

> **Caution:** nobody has used these fetchers with a real Cornerstone portal yet. Compare the first result with a report in Cornerstone before you upload it. If something does not work, [tell us](https://github.com/paramify/paramify-fetchers/issues).

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A Cornerstone administrator** to create the access. This is often not you, so the next section is written for that person.
- **The Cornerstone Reporting API.** It is free for pilot and stage portals. For a production portal, your organization must buy it, so ask early.
- **Network access** from the computer that runs the fetchers to your portal address, for example `your-company.csod.com`, on port 443.

## Create access

> **For the Cornerstone administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an OAuth 2.0 application that can read two or three views of the Reporting API. The fetchers do not change anything in Cornerstone.

### 1. Turn on the Reporting API

1. In Cornerstone, go to **Admin → Tools → Edge → Marketplace** and open **Reporting API**.
2. For a pilot or stage portal, select **Install**, accept the terms, and select **Configure Now**. For a production portal, select **Purchase Inquiry**. Cornerstone then contacts you.
3. Go to **Admin → Tools → Edge → API Management** and make sure that **Reporting API** is on.

### 2. Create a user for the application

Create a user, for example `paramify-evidence`, with only the **Reporting API - Read Only** security permission. The application works as this user, so the user must stay active.

### 3. Register the application

You need the **Edge APIs - Manage** security permission for this step.

1. Go to **Admin → Tools → Edge → API Management → Manage OAuth 2.0 Applications** and select **Register New Application**.
2. Enter a name, for example `paramify-evidence`, and the user ID from step 2.
3. In the scopes, select **Reporting API** and then only these views:

   | View | Why |
   |---|---|
   | `vw_rpt_training` | To find the courses |
   | `vw_rpt_transcript` | To read who completed them |
   | `vw_rpt_user` | To count the people who must take the training. We recommend it. |
4. Select **Register Application**. Copy the client ID and the client secret. Cornerstone shows the secret only once.

Cornerstone cannot limit a view to some fields or departments. So the secret gives access to all the rows in these views, which include personal data. Protect it.

Cornerstone docs: [Configuration](https://csod.dev/guides/reporting/configuration.html), [Authentication](https://csod.dev/guides/getting-started/authentication.html)

### 4. Send back five things

- **The client ID and the client secret.** Share the secret through your password manager, not by email or chat.
- **The portal address**, for example `https://your-company.csod.com`.
- **The exact names of the courses** for each kind of training.
- **The filter for active employees.** See [Who must take the training](#who-must-take-the-training).

## Test the credentials

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs CSOD_TEST_SECRET
```

It waits. Paste the client secret and press `enter`. The secret does not show on the screen. Then put in your client ID and your portal address, and run this command:

```bash
printf '{"clientId":"%s","clientSecret":"%s","grantType":"client_credentials","scope":"vw_rpt_training:read vw_rpt_transcript:read vw_rpt_user:read"}' \
  "your-client-id" "$CSOD_TEST_SECRET" |
  curl -sS -o /dev/null -w "%{http_code}\n" -H "Content-Type: application/json" -d @- \
  "https://your-company.csod.com/services/api/oauth2/token"
```

| Result | Cause and fix |
|---|---|
| `200` | The client ID and the secret work. |
| `400` | The client ID or the secret is wrong. If both are correct, make sure that the application has all three views. |
| `Could not resolve host` | The portal address is wrong. |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `cornerstone`, press `enter`, and select a fetcher. Press `a` to add it. Do this again for each one.
3. Press `tab` until the manifest list is active, select the fetcher, and press `e`. Enter the `courses`, and press `ctrl+s`. Do this for each fetcher.
4. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   CSOD_CLIENT_ID=your-client-id
   CSOD_CLIENT_SECRET=your-client-secret
   ```
5. Set the portal address and the filter one time for all four fetchers. Use the two `set-platform-config` commands below.
6. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new training     # skip this if you have the manifest
paramify manifest set-platform-config cornerstone portal_url=https://your-company.csod.com -f training
paramify manifest set-platform-config cornerstone "user_population_filter=user_status_id eq 1" -f training
paramify manifest add cornerstone_security_awareness_training -f training
paramify manifest set-secret cornerstone_security_awareness_training client_id CSOD_CLIENT_ID -f training
paramify manifest set-secret cornerstone_security_awareness_training client_secret CSOD_CLIENT_SECRET -f training
paramify manifest set-config cornerstone_security_awareness_training "courses=2026 Annual Security Awareness Training" -f training
paramify env -m manifests/training.yaml --write     # then enter the values in .env
paramify run manifests/training.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

### Courses

Set `courses` for each fetcher. Enter the exact title, the Training Reference Number, the Course Code or the training object ID.

- Use a comma between two courses that are both necessary.
- Use `|` between two courses when one of them is sufficient. This helps when the course changes each year: `2025 Security Awareness|2026 Security Awareness`.

A name that matches nothing does not fail the run. Its results are `null`, which means "not measured". Look at `config_resolution` in the evidence.

### Who must take the training

Without a filter, the fetchers see only the people who have the course in their transcript. They cannot see a person who never got the course. Then `completion_rate_pct` is `null`.

- `user_population_filter` is for all four fetchers. Use it for all active employees.
- `population_filter` is for one fetcher, and replaces the first one. Use it for engineers, or for high-risk roles.

A filter is a condition on `vw_rpt_user`, for example `user_status_id eq 1`. The number for "active" can be different in your portal, so ask the administrator. The columns are in Cornerstone's [user specification](https://media.csod.dev/Devportal/Reporting/DataExporter_API/Documentation/User_RTDW_Technical_Spec.pdf).

### Other settings

| Setting | Default | What it does |
|---|---|---|
| `retraining_interval_days` | 365 | After this number of days, a person must do the training again |
| `content_review_interval_days` | 365 | Marks a course that did not change in this number of days |

For the settings for withdrawn and failed attempts, pages and speed, see the [full list](REFERENCE.md). For the meaning of each field, see [the details](DETAILS.md).

### When a run fails

| Message | Cause and fix |
|---|---|
| `token request to … returned HTTP 400` | See [Test the credentials](#test-the-credentials). |
| `vw_rpt_training count: HTTP 401` | The user does not have **Reporting API - Read Only**, or the application does not have that view. |
| `CSOD_PORTAL_URL host must be <corpname>.csod.com` | Enter the portal address without a path, and not a custom address. |

## Change the client secret

1. Tell the people who run the fetchers. The old secret can stop immediately.
2. In **Manage OAuth 2.0 Applications**, open the application and select **Regenerate**. Copy the new secret.
3. Change `CSOD_CLIENT_SECRET` in `.env` or in your secret manager.
4. [Test the new secret](#test-the-credentials).

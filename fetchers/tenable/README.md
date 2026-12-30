# Collect vulnerability findings from Tenable

These fetchers get vulnerability findings from Tenable Vulnerability Management and send them to a Paramify assessment, where they become issues. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Tenable.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the keys](#test-the-keys) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the keys](#change-the-keys)

## What you get

These fetchers make scan reports, not evidence. A report goes to an **assessment** in Paramify, not to an evidence set. Choose one fetcher for each assessment:

| What you want | Fetcher | What it sends |
|---|---|---|
| The results of one scan, exactly as Tenable made them. **Start here.** | `tenable_vuln_scan` | A `.nessus` file |
| The results of one scan, for an assessment that reads CSV | [`tenable_vuln_scan_csv`](vuln_scan_csv/README.md) (beta) | A CSV file, one row for each finding |
| All open findings on all your assets, from all scans | `tenable_vuln_export` (beta) | A CSV file, one row for each finding |

For a CSV, the assessment needs an intake preset that maps its columns. For every setting, see the [full list](REFERENCE.md).

## Before you start

- **A Tenable administrator** to create the access. This is often not you, so the next section is written for that person.
- **An assessment in Paramify** of the type vulnerability.
- **Network access** from the computer that runs the fetchers to `fedcloud.tenable.com` (FedRAMP) or `cloud.tenable.com` (commercial), on port 443.

Tenable Security Center (Tenable.sc) is a different product. These fetchers do not support it.

## Create access

> **For the Tenable administrator.** Someone in your organization wants to send vulnerability findings to [Paramify](../../README.md). They need API keys for a separate Tenable user. The fetchers do not change anything in Tenable, and they do not start scans.

### Required permissions

| Fetcher | Role | Also |
|---|---|---|
| `tenable_vuln_scan`, `tenable_vuln_scan_csv` | A custom role that can only read and export scans. **Scan Operator** also works, but it can create and run scans. | **Can View** on each scan to send |
| `tenable_vuln_export` | **Basic** | **Can View** on all the assets to send |

These come from Tenable's documentation for each API request. We did not test the custom role on a live account.

> **Caution:** `tenable_vuln_export` gives no error when the user cannot see an asset. The findings of that asset are only missing. Paramify can then close open issues that are still real. Give access to all the assets that are in scope.

### 1. Create the user

Create a user for the fetchers, for example `svc-paramify@your-org.com`. Give it the role from the table, and make sure that API access is on for the user.

For a custom role, select the privileges to read and to export scans in Vulnerability Management. Also select:

- **Read** for **General Settings**, **License** and **My Account**. Without these three, the user cannot sign in.
- **Edit** for **My Account**. With only **Read**, the user can see the API keys page, but cannot generate the keys in step 3.

Tenable docs: [Create a custom role](https://docs.tenable.com/vulnerability-management/Content/Settings/access-control/CreateACustomRole.htm), [Privileges of a custom role](https://docs.tenable.com/vulnerability-management/Content/Settings/access-control/custom-role-privilege-application.htm)

### 2. Share the scans

For each scan to send, open its permissions and give the user **Can View**.

Tenable docs: [Permissions](https://developer.tenable.com/docs/permissions)

### 3. Create the keys

1. Sign in as the new user and open **My Account**.
2. Open the **API Keys** tab and click **Generate**.
3. Read the warning, then click **Generate** again. This replaces any keys that the user has.
4. Copy the access key and the secret key. Tenable does not show them again.

Tenable docs: [Generate API keys](https://docs.tenable.com/vulnerability-management/Content/Settings/my-account/GenerateAPIKey.htm)

### 4. Send back three things

- **The access key and the secret key.** Share them through your password manager, not by email or chat.
- **The platform**: FedRAMP (`fedcloud.tenable.com`) or commercial (`cloud.tenable.com`). This is not a secret.
- **The name** of each scan. This is not a secret.

## Test the keys

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs TENABLE_TEST_ACCESS
```

It waits. Paste the access key and press `enter`. The key does not show on the screen. Do the same for the secret key:

```bash
read -rs TENABLE_TEST_SECRET
```

To find the ID of each scan, run this command. It lists the scans that the user can see, with the ID first. For the commercial platform, use `cloud.tenable.com`. The command needs [jq](https://jqlang.org/download/).

```bash
curl -sS -H "X-ApiKeys: accessKey=$TENABLE_TEST_ACCESS; secretKey=$TENABLE_TEST_SECRET" \
  "https://fedcloud.tenable.com/scans" | jq -r '.scans[]? | "\(.id)  \(.name)"'
```

If your scan is not in the list, the user does not have **Can View** on it. If there is no list, a key is wrong.

Then test one scan. Use its ID in place of `12345`:

```bash
curl -sS -o /dev/null -w "%{http_code}\n" \
  -H "X-ApiKeys: accessKey=$TENABLE_TEST_ACCESS; secretKey=$TENABLE_TEST_SECRET" \
  "https://fedcloud.tenable.com/scans/12345/history"
```

| Result | Cause and fix |
|---|---|
| `200` | The keys work, and the user can see the scan. |
| `401` | A key is wrong or replaced, or the platform is wrong. A commercial key does not work on `fedcloud.tenable.com`. |
| `403` | The user does not have the role, or does not have **Can View** on this scan. |
| `404` | The scan ID is wrong. |

This does not test the export permission. The first run tests it. For `tenable_vuln_export`, only `401` tells you something here, because its user needs no access to scans.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `tenable`, press `enter`, and select `tenable_vuln_scan`. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter the **scan_id**. Select **Save**, then press `esc`. Do this for each scan. `tenable_vuln_export` has no targets, so omit this step for it.
5. For the commercial platform, press `e`, set **api_base_url** to `https://cloud.tenable.com`, and press `ctrl+s`.
6. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   TENABLE_ACCESS_KEY=your-access-key
   TENABLE_SECRET_KEY=your-secret-key
   ```
7. Open the TUI again and select the fetcher in the manifest list. Press `A` and choose the assessment. This needs your Paramify key. Do it before you run.
8. Choose how the cycle closes. Read the caution below first.
9. Press `2`, then `ctrl+r` to run.
10. Press `6` for the **Pipelines** tab, then `i` to send the report.

**With commands**

```bash
paramify manifest new scans     # skip this if you have the manifest
paramify manifest add tenable_vuln_scan -f scans
paramify manifest set-secret tenable_vuln_scan access_key TENABLE_ACCESS_KEY -f scans
paramify manifest set-secret tenable_vuln_scan secret_key TENABLE_SECRET_KEY -f scans
paramify manifest add-target tenable_vuln_scan scan_id=12345 -f scans
paramify manifest set-config tenable_vuln_scan api_base_url=https://cloud.tenable.com -f scans     # commercial only
paramify env -m manifests/scans.yaml --write     # then enter the values in .env
paramify assessments select tenable_vuln_scan -f manifests/scans.yaml
paramify run manifests/scans.yaml
paramify issues upload -f manifests/scans.yaml --dry-run     # shows what it will do
paramify issues upload -f manifests/scans.yaml
```

> **Caution:** When a cycle closes, Paramify closes each open issue that is not in the reports of that cycle. Choose `after_run` only if one run has all the scans of the assessment. If not, choose `never` and close the cycle yourself. See [Point it at an assessment](../../docs/pipelines_guide.md#2-point-it-at-an-assessment).

## Settings and limits

| Setting | What to know |
|---|---|
| `api_base_url` | The default is the FedRAMP platform. |
| `max_scan_age_days` | A scan older than 35 days fails, so that you do not send old results again. For a weekly scan, set a smaller number. |
| `allow_empty` | A report with no hosts fails, because it can close every open issue. Set `true` only if an empty scan is correct. |

- `tenable_vuln_scan` sends the newest completed run of the scan. Assets that are not in the scan are not in the report. That does not mean that they have no vulnerabilities.
- An agent scan with a triggered launch has no scan history in Tenable, so the two scan fetchers cannot read it. Use `tenable_vuln_export`.
- Paramify does not accept a report larger than 512 MB.

For the details of each scan fetcher, see [`tenable_vuln_scan`](vuln_scan/README.md) and [`tenable_vuln_scan_csv`](vuln_scan_csv/README.md).

## Change the keys

A user has only one pair of keys. New keys stop the old ones immediately.

1. Choose a time when no run is in progress.
2. [Generate new keys](#3-create-the-keys) as the same user.
3. Put the new values in `.env` or in your secret manager.
4. [Test the new keys](#test-the-keys).

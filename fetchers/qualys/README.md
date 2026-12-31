# Collect compliance evidence from Qualys

These fetchers read your scan results from Qualys. They show if you scan every server, how old the open vulnerabilities are, and how fast you fix them. They only read. They do not start a scan.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Qualys.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the user](#test-the-user) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the password](#change-the-password)

## What you get

These fetchers make evidence. Start with them:

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Is every server scanned, and with a login? | `qualys_scan_coverage` | `EVD-QUALYS-SCAN-COVERAGE` | CNA-EIS, SVC-EIS |
| Do scans run on a schedule? | `qualys_scan_schedules` | `EVD-QUALYS-SCAN-SCHEDULES` | CNA-EIS |
| Which vulnerabilities are open, and which are past due? | `qualys_vulnerability_findings` | `EVD-QUALYS-VULNERABILITY-FINDINGS` | SVC-EIS, SCR-MON |
| Did you fix vulnerabilities on time? | `qualys_vulnerability_remediation` | `EVD-QUALYS-VULNERABILITY-REMEDIATION` | SVC-EIS |
| Which servers does Qualys know? | `qualys_host_inventory` | `EVD-QUALYS-HOST-INVENTORY` | PIY-GIV |

`qualys_host_inventory` also needs [a pipeline in Paramify](host_inventory/README.md).

Four more fetchers make issues in a Paramify assessment, not evidence. They need more setup, so read their pages first:

- [`qualys_vmdr_vulnerability_findings`](vmdr_vulnerability_findings/README.md): each vulnerability on each server
- [`qualys_stig_compliance_report`](stig_compliance_report/README.md): each result of a STIG policy
- [`qualys_was_findings`](was_findings/README.md) and [`qualys_was_findings_csv`](was_findings_csv/README.md): web application findings. Use only one of them.

For every setting, see the [full list](REFERENCE.md).

## Before you start

- **A Qualys Manager** to create the user. This is often not you, so the next section is written for that person.
- **Network access** from the computer that runs the fetchers to your Qualys API server, port 443. The table in [step 4](#4-find-your-api-server) gives the address.

## Create access

> **For the Qualys Manager.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a Qualys user that can only read. The fetchers do not change anything in Qualys.

### 1. Create a user

In Qualys, create a new user for the fetchers:

- **Role:** Reader.
- **Access:** API on. GUI is not necessary.
- **Asset groups:** All. A Reader sees only the servers in its asset groups, so a smaller group makes the evidence incomplete.
- **Sign-in:** a Qualys password, not single sign-on (SSO). SSO users cannot use this API.

If your subscription limits users by tag, also give the user the tags of all the servers that are in scope.

### 2. Permit API access in the second place

Qualys has two settings for API access. In the **Administration** utility, make sure that the role of the user has the permission **API Access**. See [User roles FAQ](https://docs.qualys.com/en/admin/portal/latest/platform/user_roles_faq.htm).

For the web application fetchers, also add the tags of the web applications to the scope of the user. A new Reader sees no web applications. See [Manage users](https://docs.qualys.com/en/tas/latest/get_started/managing_users.htm).

### 3. Activate the user

A new user does not work until its registration is complete.

- **With GUI access:** sign in to Qualys one time as the user, and complete the form.
- **With API access only:** run this command with the user name and the address of your API server. It accepts the Qualys license agreement for the user. It asks for the password.

  ```bash
  curl -u <user name> -H "X-Requested-With: curl" https://qualysapi.qualys.com/msp/acceptEULA.php
  ```

Qualys docs: [User registration](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/user_registration.htm), [Accept the EULA](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/accept_eula.htm)

The password can have an end date. Qualys Support can turn on [Password never expires](https://docs.qualys.com/en/vmdr/latest/setup/win_security.htm) for API users.

### 4. Find your API server

In Qualys, open **Help > About**. Use the API server, which starts with `qualysapi.`, not the address that you see in the browser.

| Platform | `api_url` |
|---|---|
| US1 | `https://qualysapi.qualys.com` |
| US2 | `https://qualysapi.qg2.apps.qualys.com` |
| US3 | `https://qualysapi.qg3.apps.qualys.com` |
| US4 | `https://qualysapi.qg4.apps.qualys.com` |
| GOV1 | `https://qualysapi.gov1.qualys.us` |
| EU1 | `https://qualysapi.qualys.eu` |
| EU2 | `https://qualysapi.qg2.apps.qualys.eu` |
| EU3 | `https://qualysapi.qg3.apps.qualys.it` |
| IN1 | `https://qualysapi.qg1.apps.qualys.in` |
| CA1 | `https://qualysapi.qg1.apps.qualys.ca` |
| AE1 | `https://qualysapi.qg1.apps.qualys.ae` |
| UK1 | `https://qualysapi.qg1.apps.qualys.co.uk` |
| AU1 | `https://qualysapi.qg1.apps.qualys.com.au` |
| KSA1 | `https://qualysapi.qg1.apps.qualysksa.com` |

The list comes from [Qualys](https://www.qualys.com/platform-identification/). For FedRAMP, Qualys lists US1, US2 and US3 as Moderate, and GOV1 as High.

### 5. Send back three things

- **The API server address** and **the user name**.
- **The password.** Share it through your password manager, not by email or chat.

The person who collects puts the last two in `.env` as `QUALYS_USERNAME` and `QUALYS_PASSWORD`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

## Test the user

Run this with your user name and API server. It asks for the password.

```bash
curl -u <user name> -H "X-Requested-With: curl" "https://qualysapi.qualys.com/api/2.0/fo/asset/group/?action=list"
```

If the result is a list of asset groups that includes `All`, the user works. If not, look at the code:

| Result | Cause and fix |
|---|---|
| `2000` | The user name or password is wrong, the server is for a different platform, or the user signs in with SSO. |
| `2002` | The user is not active. |
| `2003` | The registration is not complete. Do [step 3](#3-activate-the-user). |
| `2012` | Your Qualys subscription does not include this API. |
| `Qualys refused access` (in a run) | The user does not have API access in one of the two places. |
| `is the Qualys web UI` or `is not a Qualys platform API server` (in a run) | The address is wrong. See [step 4](#4-find-your-api-server). The fetcher did not send the password. |

## Add it and run it

The TUI does not show the setting for the API server, so set it one time with a command:

```bash
paramify manifest new qualys     # skip this if you have the manifest
paramify manifest set-platform-config qualys api_url=https://qualysapi.qualys.com -f qualys
```

**In the TUI**

1. Open `paramify tui` and open the manifest.
2. Press `/`, type `qualys`, press `enter`, and select a fetcher. Press `a` to add it. Do this for each one that you want.
3. Press `2`, then `ctrl+r` to run.

**With commands**

Use the first three lines for each fetcher:

```bash
paramify manifest add qualys_scan_coverage -f qualys
paramify manifest set-secret qualys_scan_coverage username QUALYS_USERNAME -f qualys
paramify manifest set-secret qualys_scan_coverage password QUALYS_PASSWORD -f qualys
paramify run manifests/qualys.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

Set these with `paramify manifest set-platform-config qualys`, as for `api_url`. They apply to all the Qualys fetchers.

- **`remediation_days`**: how many days you have to fix each severity. The default is `5:30,4:30,3:90,2:180,1:180`. This is an old FedRAMP custom, not a rule. Set the values of your own policy.
- **`scan_window_days`**: how old a scan can be. The default is 31. Set the scan frequency of your policy.
- **`exclude_tags`**: tags of servers that are out of scope, for example `staging,lab`. The evidence records it. The web application fetchers fail when it is set. [Their page](was_findings/README.md#calls) shows the fix.
- **The scope of the user.** Look at `scope_all` in the evidence. If it is `false`, the user does not see the asset group All, so the evidence can be incomplete.
- **API limits.** Qualys limits how many calls your subscription can make in an hour. If other tools use the API, run the fetchers at a different time.

For how ages are counted, private platforms and API versions, see [the details](DETAILS.md).

## Change the password

Change it in Qualys, then in `.env`, and do the [test](#test-the-user).

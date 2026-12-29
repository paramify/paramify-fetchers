# Paramify

These fetchers read your own Paramify workspace. Three of them make the FedRAMP vulnerability reports from your issues. One checks the results of your validators. One lists the sign-ins and the changes to authentication settings. One checks what your Trust Center shares. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Paramify.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the key](#test-the-key) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the key](#change-the-key)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which vulnerabilities did we accept, and why? (FedRAMP report VER-RPT-AVI) | `paramify_accepted_vulnerabilities` | `EVD-PARAMIFY-VER-RPT-AVI` | SVC-EIS |
| What are the details of all other vulnerabilities, and which are overdue? (VER-RPT-VDT) | `paramify_vulnerability_detail_report` | `EVD-PARAMIFY-VER-RPT-VDT` | SVC-EIS |
| What is the state of all vulnerabilities today? (VER-TFR-MRH) | `paramify_historical_ver_activity` | `EVD-PARAMIFY-VER-TFR-MRH` | SVC-EIS |
| Does a validator with a chosen tag fail? | `paramify_validator_results` | `EVD-PARAMIFY-TAGGED-VALIDATOR-RESULTS` | PIY-RIS |
| Who signed in to Paramify, and who changed its authentication settings? | `paramify_authentication_activity` | `EVD-PARAMIFY-AUTHENTICATION-ACTIVITY` | MLA-LET |
| Are the documents that we must share published to our Trust Center? | `paramify_trust_center_deliverables` | `EVD-PARAMIFY-TRUST-CENTER-DELIVERABLES` | None |

The three reports are for FedRAMP's [Consolidated Rules for 2026](https://github.com/FedRAMP/rules/blob/main/fedramp-consolidated-rules.json). You get one report for each program. An issue is in the accepted report or in the detail report, but never in both.

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A Paramify account that can create API keys**, or a person who can create a key for you.
- **For the three reports:** issues in your Paramify program, and the public address (URL) of your FedRAMP Certification Package Overview. The reports contain this address, so use a link that opens without signing in, such as the public download link from your Trust Center. The log gives a warning if it is a cloud storage address.
- **For the validator results:** a [custom tag](../../docs/validators_guide.md) on the validators that you want to check, for example `Security`.
- **For the Trust Center:** a list of the documents that each program must share. They must come from Document Robot.
- **Network access** from the computer that runs the fetchers to `app.paramify.com`, or to your own Paramify address, on port 443.

## Create access

> **For the Paramify administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an API key with "View" permissions only. The fetchers do not change anything in Paramify.

### 1. Create the key

1. In Paramify, select the gear icon, then **API Keys**, then **+ API Key**.
2. Name it `paramify-evidence-read`, and set an expiration time.
3. Select the permissions for the fetchers that you use:

   | To use | Permissions |
   |---|---|
   | The three vulnerability reports | View Issues, View Programs |
   | `paramify_validator_results` | View Evidences, View Validators, View Custom Tags |
   | `paramify_authentication_activity` | View Audit Logs |
   | `paramify_trust_center_deliverables` | View Programs, View Trust Center |
4. Select **Create**, and copy the key. Paramify does not show it again.

Use a different key from the one that uploads evidence. That key can write.

Paramify docs: [Create a Paramify API Key](https://support.paramify.com/hc/en-us/articles/43292803890451-Create-a-Paramify-API-Key)

### 2. Send back the key

Share it through your password manager, not by email or chat.

## Test the key

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs PARAMIFY_TEST_KEY
```

It waits. Paste the key and press `enter`. The key does not show on the screen. Then run this command:

```bash
for p in projects custom-tags validators evidence; do
  curl -sS -o /dev/null -w "$p %{http_code}\n" -H "Authorization: Bearer $PARAMIFY_TEST_KEY" \
    "https://app.paramify.com/api/v0/$p"
done
```

For the three reports, you need `projects`. For the validator results, you need the other three. For the Trust Center, you need `projects`. This test does not check View Issues or View Trust Center, because they need a program. It also does not check View Audit Logs.

| Result | Cause and fix |
|---|---|
| `200` | The key works. |
| `401` | The key is wrong, it expired, or it is for a different Paramify address. |
| `403` | The key does not have the permission. [Compare the permissions](#1-create-the-key). |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `paramify_`, press `enter`, and select a fetcher. Press `a` to add it. Do this again for each one.
3. For `paramify_validator_results`, press `tab` until the manifest list is active, select the fetcher, and press `e`. Enter the tag in `validator_tag`, and press `ctrl+s`. For `paramify_trust_center_deliverables`, do the same with `expected_deliverables`, for example `cpo,ocr,vdr`.
4. Press `E`, then `enter`, to add the variable name to `.env`. Close the TUI and [enter the value](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   PARAMIFY_API_TOKEN=your-key
   ```
5. For the three reports and the Trust Center, choose the programs. Run this command and answer the questions:

   ```bash
   paramify programs target -f fedramp     # the name of your manifest
   ```

   It asks for the programs, the address of the Certification Package Overview, and the first day of the report period.
6. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

The three reports:

```bash
paramify manifest new fedramp     # skip this if you have the manifest
paramify manifest add paramify_accepted_vulnerabilities -f fedramp
paramify manifest set-secret paramify_accepted_vulnerabilities api_token PARAMIFY_API_TOKEN -f fedramp
paramify manifest add paramify_vulnerability_detail_report -f fedramp
paramify manifest set-secret paramify_vulnerability_detail_report api_token PARAMIFY_API_TOKEN -f fedramp
paramify manifest add paramify_historical_ver_activity -f fedramp
paramify manifest set-secret paramify_historical_ver_activity api_token PARAMIFY_API_TOKEN -f fedramp
paramify env -m manifests/fedramp.yaml --write     # then enter the value in .env
paramify programs target -f fedramp                # choose the programs
paramify run manifests/fedramp.yaml
```

The validator results:

```bash
paramify manifest add paramify_validator_results -f fedramp
paramify manifest set-secret paramify_validator_results api_token PARAMIFY_API_TOKEN -f fedramp
paramify manifest set-config paramify_validator_results validator_tag=Security -f fedramp
```

The sign-ins and authentication changes:

```bash
paramify manifest add paramify_authentication_activity -f fedramp
paramify manifest set-secret paramify_authentication_activity api_token PARAMIFY_API_TOKEN -f fedramp
```

The Trust Center:

```bash
paramify manifest add paramify_trust_center_deliverables -f fedramp
paramify manifest set-secret paramify_trust_center_deliverables api_token PARAMIFY_API_TOKEN -f fedramp
paramify manifest set-config paramify_trust_center_deliverables expected_deliverables=cpo,ocr,vdr -f fedramp
paramify programs target -f fedramp                # choose the programs
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

### Another Paramify address

If you do not use `app.paramify.com`, set the address for the fetchers:

```bash
paramify manifest set-platform-config paramify api_base_url=https://your-company.paramify.com/api/v0 -f fedramp
```

The fetchers do not use `PARAMIFY_API_BASE_URL` from `.env`. The other `paramify` commands do, so set both.

### The vulnerability reports

- **Which issues are in a report:** all open issues and accepted vulnerabilities, and issues whose status changed in the report period, such as closed issues.
- **What "accepted" means:** the issue has an accepted deviation (operational requirement, vendor dependency, risk adjustment or accepted vulnerability), or it is open for 192 days or more after its evaluation. A closed issue is never accepted. It is in the detail report as `Remediated`.
- **An issue without an evaluation date** never becomes accepted by age. The log gives a warning with the number of these issues.
- **The report period** starts at `report_from`. It ends at the time of the run, unless you set `report_to`. To change the first day, run `paramify programs target` again.
- **An empty report is good only if the run passed.** After a failed read, the lists are also empty. Look at `_summary.collection` in the file.

For the exact rules, see [the details](DETAILS.md).

### The validator results

- The results come from the last upload. Paramify evaluates evidence after the upload, so this evidence is one run late.
- The run fails if `validator_tag` is empty, or if no tag in the workspace has that name.
- An old PASS still counts as a PASS. The evidence shows the number of old results in `stale_results`.

### The sign-ins and authentication changes

- **It shows activity, not the settings.** Paramify's API does not return the current session timeout, sign-in methods or IP restrictions.
- **Failed sign-ins** and the sign-in method are not in the log.
- **The period** is the last 30 days. To change it, set `lookback_days`. If nobody signed in during the period, the validator fails.

### The Trust Center

- **`expected_deliverables`** is the list of documents that the validator requires. The choices are `oscal`, `cpo`, `ocr`, `avi`, `ver`, `vdr`, `ksi-automation-coverage-report`, `sdr` and `mini-sdr`. The fetcher also records the documents that are not on your list.
- **Only documents from Document Robot count.** The API does not return files and links that you add by hand.
- **It does not show** if a document is public, who has access, or when someone published it.

For more about both, see [the details](DETAILS.md).

### When a run fails

| Message | Cause and fix |
|---|---|
| `401 Client Error: Unauthorized` or `the Paramify API key was rejected` | The key is wrong, it expired, or it is for a [different address](#another-paramify-address). |
| `Paramify rejected the token (HTTP 401)` from `paramify programs` | The same causes. |
| `supports_targets but no targets[] in manifest` | Run `paramify programs target` to choose the programs. |

## Change the key

1. [Create a second key](#1-create-the-key). Do not delete the old one yet.
2. Change `PARAMIFY_API_TOKEN` in `.env` or in your secret manager.
3. [Test the new key](#test-the-key).
4. In **API Keys**, open the menu of the old key and select **Delete**.

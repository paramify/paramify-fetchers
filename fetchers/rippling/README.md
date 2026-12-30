# Collect compliance evidence from Rippling

These fetchers read the list of employees from Rippling. Compare it with the accounts in your other systems, to show that people who left have no access. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Rippling.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Who works here now? | `rippling_current_employees` | `EVD-RIPPLING-CURRENT-EMPLOYEES` | IAM-AAM |
| Who works here now, and who left? | `rippling_all_employees` | `EVD-RIPPLING-ALL-EMPLOYEES` | IAM-AAM |
| Which computers and phones does the company manage? | `rippling_devices` | `EVD-RIPPLING-DEVICES` | PIY-GIV |

> **Caution:** these fetchers use Rippling's older API (`api.rippling.com`). Rippling now calls it legacy.
> - The two employee fetchers work only if your token can use that API. [Test the token](#test-the-token) before you go on.
> - Do not use `rippling_devices` now. On 28 December 2026, neither of its two web addresses worked: Rippling answered `404` and `403`.

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A Rippling administrator** to create the token. This is often not you, so the next section is written for that person.
- **Access to the Rippling API.** Rippling sells it as an addition to your subscription. Ask your Rippling account manager if you do not have it.
- **Network access** from the computer that runs the fetchers to `api.rippling.com`, on port 443.

## Create access

> **For the Rippling administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an API token that can read the list of employees, current and former. The fetchers do not change anything in Rippling.

### 1. Choose the owner of the token

A token can never read more than its owner. Rippling also stops the token when its owner leaves, or when nobody uses it for more than 30 days. For this reason, choose a person who will stay in the role, and run the fetchers at least one time each month.

The owner needs the permission **Create and manage API Tokens**, and permission to see all employees.

### 2. Create the token

1. In Rippling, open **Developer → API credentials** and click **New API token**.
2. Name it `paramify-evidence`.
3. Select only read scopes for employee data. Do not select a scope with `read-write` in its name.
4. Save, and copy the token. Rippling does not show it again.

Rippling sends an email to its administrators about the new token. This is normal.

Rippling docs: [API tokens and permissions](https://developer.rippling.com/documentation/rest-api/essentials/api-tokens)

Rippling documents its scopes only for the newer API, where `workers.read` is the scope for employees. We could not confirm which scopes the older API accepts.

### 3. Send back one thing

- **The token.** Share it through your password manager, not by email or chat.

## Test the token

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs RIPPLING_TEST_TOKEN
```

It waits. Paste the token and press `enter`. The token does not show on the screen. Then run:

```bash
curl -sS -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $RIPPLING_TEST_TOKEN" \
  "https://api.rippling.com/platform/api/employees?limit=1"
```

| Result | Cause and fix |
|---|---|
| `200` | The token works for the two employee fetchers. |
| `401` | The token is wrong, revoked or unused for more than 30 days, or it does not work with the older API. |
| `403` | The token does not have the scope, or its owner cannot see employees. |

If a new token gives `401` or `403`, ask Rippling support if your company can use `api.rippling.com/platform/api`.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `rippling`, press `enter`, and select `rippling_all_employees`. Press `a` to add it.
3. Press `E`, then `enter`, to add the variable name to `.env`. Close the TUI and [enter the value](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   RIPPLING_API_TOKEN=your-token
   ```
4. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new hr     # skip this if you have the manifest
paramify manifest add rippling_all_employees -f hr
paramify manifest set-secret rippling_all_employees api_token RIPPLING_API_TOKEN -f hr
paramify env -m manifests/hr.yaml --write     # then enter the value in .env
paramify run manifests/hr.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **Personal data.** The evidence contains each employee record as Rippling sends it. Look at the file before you upload it, and make sure that your organization permits it.
- **No targets.** One token reads one company.
- **If a page of results fails**, the run fails. The file then has only the employees that were read before the failure.
- `base_url` changes the web address. `rippling_current_employees` can read the roster from `https://rest.ripplingapis.com`: it collects the members of the supergroup named in `everyone_group` (default `Everyone`). `source` is `auto` by default; set `supergroups` or `platform` to force one. The other Rippling fetchers fail on that address.

## Change the token

1. [Create a second token](#2-create-the-token). Do not revoke the old one yet.
2. Change `RIPPLING_API_TOKEN` in `.env` or in your secret manager.
3. [Test the new token](#test-the-token).
4. In **Developer → API credentials**, revoke the old token.

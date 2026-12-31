# Collect compliance evidence from Okta

These fetchers read your Okta sign-in policies, administrators, accounts and security settings. They show how your organization controls identity and access. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md), which uses Okta as its example. This page covers only what is specific to Okta.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings](#settings) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Do users have phishing-resistant MFA, such as security keys? | `okta_phishing_resistant_mfa` | `EVD-OKTA-KSI-IAM-01` | IAM-APM |
| Do sign-on policies require it instead of a password? | `okta_passwordless_authentication` | `EVD-OKTA-KSI-IAM-02` | IAM-APM |
| How do service accounts and API tokens sign in? | `okta_non_user_accounts_authentication` | `EVD-OKTA-KSI-IAM-03` | IAM-SNU |
| Is access given only when it is necessary? | `okta_just_in_time_authorization` | `EVD-OKTA-KSI-IAM-04` | IAM-JIT |
| Who has administrator access? | `okta_least_privilege` | `EVD-OKTA-KSI-IAM-05` | IAM-ELP |
| Does Okta detect suspicious activity and respond to it? | `okta_suspicious_activity_management` | `EVD-OKTA-KSI-IAM-06` | IAM-SUS |
| Are accounts created and removed automatically? | `okta_automated_account_management` | `EVD-OKTA-KSI-IAM-07` | IAM-AAM |
| How are security keys and enrollment policies set up? | `okta_authenticators` | `EVD-OKTA-AUTHENTICATORS` | IAM-APM |

All eight use the same token. For every setting, see the [full list](REFERENCE.md).

## Before you start

- **An Okta super administrator** to create the access. This is often not you, so the next section is written for that person.
- **The `curl` and `jq` commands**, which `okta_authenticators` uses. `paramify doctor` checks for them with every Okta fetcher. macOS and most Linux systems have `curl`. Install [jq](https://jqlang.org/download/) if `paramify doctor` says that it is missing.
- **Network access** from the computer that runs the fetchers to your Okta address, on port 443.

## Create access

> **For the Okta administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an Okta API token that can only read. The fetchers do not change anything in Okta. An Okta token has the permissions of the user who creates it, so the steps make a separate user first.

### Required permissions

The token must read users and their factors, groups, applications, policies, authenticators, the System Log, administrator role assignments, and the API token list.

| Role for the user | What it gives |
|---|---|
| **Read-only Administrator** (standard role) | Users, groups, applications, sign-on policies and the System Log |
| **A custom role** with the permissions below | The administrator role assignments and the full API token list, which the standard role does not give |

Okta lets one user have a standard role and a custom role at the same time. We made this combination from Okta's documentation and did not test it on a live organization. Okta does not document which role can read authenticators. If a fetcher gets a `403`, the message names the read that failed. For the source of each permission, see [the details](DETAILS.md#what-okta-documents-about-the-permissions).

**Super Administrator also works, but do not use it if you can avoid it.** A token with that role can change anything in Okta.

### 1. Create the user

Create a user for the fetchers, for example `svc-paramify@your-org.com`. You must be able to sign in as this user to create the token.

### 2. Create the custom role

1. Go to **Security → Administrators**, then the **Roles** tab.
2. Click **Create new role**. Enter the name `Paramify evidence`.
3. Select these permissions:
   - **View roles, resources, and admin assignments**
   - **View users and their details**
   - **View applications and their details**
   - **View API tokens**
4. Click **Save role**.

Okta docs: [Create a role](https://help.okta.com/en-us/content/topics/security/custom-admin-role/create-role.htm), [Role permissions](https://help.okta.com/en-us/content/topics/security/custom-admin-role/about-role-permissions.htm)

### 3. Create the resource set

A custom role needs a list of what it applies to.

1. On the same page, open the **Resources** tab and click **Create new resource set**.
2. Enter the name `Paramify evidence`.
3. Click **Add resource**. Add all users, all applications, and **All identity and access management resources**. Click **Save selection** after each one.
4. Click **Create**.

Okta docs: [Create a resource set](https://help.okta.com/en-us/content/topics/security/custom-admin-role/create-resource-set.htm)

### 4. Give both roles to the user

1. On the same page, open the **Admins** tab and click **Add administrator**.
2. In **Admin**, enter the user from step 1.
3. Add the **Read-only Administrator** role.
4. Add the `Paramify evidence` role with the `Paramify evidence` resource set.
5. Click **Save changes**.

Okta docs: [Create an admin role assignment](https://help.okta.com/en-us/content/topics/security/custom-admin-role/create-admin-role-assignment-by-admin.htm)

### 5. Create the token

1. Sign in to the Admin Console as the new user.
2. Go to **Security → API**, then the **Tokens** tab. Click **Create token**.
3. Enter the name `paramify-evidence-fetchers`.
4. In **API calls made with this token must originate from**, select the network zone of the computer that runs the fetchers. If you do not know it, select **Any IP**.
5. Click **Create token**, then **Copy to clipboard**. Okta does not show the token again.

Okta docs: [Manage Okta API tokens](https://help.okta.com/en-us/content/topics/security/api.htm)

### 6. Send back two things

- **The token.** Share it through your password manager, not by email or chat.
- **The Okta address**, for example `https://your-org.okta.com`. This is not a secret. Do not send the `-admin` address of the Admin Console.

## Test the token

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs OKTA_TEST_TOKEN
```

It waits. Paste the token and press `enter`. The token does not show on the screen. Then run this command, with your own Okta address:

```bash
curl -sS -o /dev/null -w "%{http_code}\n" -H "Authorization: SSWS $OKTA_TEST_TOKEN" \
  "https://your-org.okta.com/api/v1/users?limit=1"
```

| Result | Cause and fix |
|---|---|
| `200` | The token works. |
| `401` | The token is wrong, revoked or expired. Okta revokes a token that nobody uses for 30 days. |
| `403` | The user lacks a role. Also check that the network zone of the token includes this computer. |
| `404` | The address is wrong. |
| `Could not resolve host` | The address is wrong, or this computer has no network access to it. |

This tests only one read. The first run tests the others.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `okta`, press `enter`, and select a fetcher. Press `a` to add it. Do this for each fetcher that you want.
3. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   OKTA_API_TOKEN=your-okta-token
   OKTA_ORG_URL=https://your-org.okta.com
   ```
4. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new okta     # skip this if you have the manifest
paramify manifest add okta_phishing_resistant_mfa -f okta
paramify manifest set-secret okta_phishing_resistant_mfa api_token OKTA_API_TOKEN -f okta
paramify manifest set-secret okta_phishing_resistant_mfa org_url OKTA_ORG_URL -f okta
paramify env -m manifests/okta.yaml --write     # then enter the values in .env
paramify run manifests/okta.yaml
```

For each other fetcher, repeat the `add` line and the two `set-secret` lines with its name.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

If a fetcher shows `partial_failure`, it wrote the evidence but could not read everything. The message names what it could not read. A value that it could not read is `null`, not 0. Correct the permission and run again before you upload. [The details](DETAILS.md) describe each case.

## Settings

Most organizations need no settings.

### Account allowlists

The fetchers find service accounts and Super Administrators automatically. Set a list only when they miss one, for example a Super Administrator role that a person has directly and not through a group.

| Setting | Fetcher | What to enter |
|---|---|---|
| `known_super_admins` | `okta_least_privilege` | Logins to count as Super Administrators, with commas between them |
| `known_service_accounts` | `okta_non_user_accounts_authentication` | Logins to count as service accounts, with commas between them |

In the TUI, press `tab` until the manifest list is active, select the fetcher and press `e`. Press `ctrl+s` to save. Run the manifest again after a change. With a command:

```bash
paramify manifest set-config okta_least_privilege known_super_admins="ada@example.com,grace@example.com" -f okta
```

That export is for running a fetcher script on its own. `paramify run` does not
pass the shell's environment through. Set the list on the manifest entry, as a
literal or as `${env:OKTA_KNOWN_SUPER_ADMINS}`:

```yaml
- use: okta_least_privilege
  config:
    known_super_admins: ${env:OKTA_KNOWN_SUPER_ADMINS}
```

They are tenant-specific, so keep them in your manifest or environment rather than
committing them. For a service account, it is better to set `userType` to `Service` on the user in Okta. Then you need no list here.

### Large organizations

A fetcher reads up to 100 pages of each list. If there are more, it fails and names the `max_pages` setting. `okta_passwordless_authentication` also has settings for its speed and time limit. See [Settings for large organizations](DETAILS.md#settings-for-large-organizations).

## Change the token

1. Create a second token as the same user. Do not revoke the old one yet.
2. Put the new value in `.env` or in your secret manager.
3. [Test the new token](#test-the-token).
4. Revoke the old token.

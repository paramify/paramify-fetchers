# Collect compliance evidence from Keycloak

These fetchers read the settings, users and events of one Keycloak realm, through the Keycloak Admin REST API. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Keycloak.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the client](#test-the-client) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the secret](#change-the-secret)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Does the realm enforce session limits, lockout, password rules and strong sign-in? | `keycloak_realm_security` | `EVD-KEYCLOAK-REALM-SECURITY` | IAM-APM, IAM-SUS, IAM-ELP, MLA-LET |
| Are sign-ins and admin changes recorded? | `keycloak_admin_events` | `EVD-KEYCLOAK-ADMIN-EVENTS` | MLA-LET, IAM-SUS, IAM-AAM |
| Who has an account, who is privileged and who has no second factor? | `keycloak_users_and_roles` | `EVD-KEYCLOAK-USERS-AND-ROLES` | None |
| Which service accounts exist, how old are their secrets and what can they do? | `keycloak_service_accounts` | `EVD-KEYCLOAK-SERVICE-ACCOUNTS` | None |

The user evidence contains usernames, groups and roles. It does not contain names or passwords. It contains email addresses only if you use them as usernames. For what each fetcher collects, see the [full list](REFERENCE.md). If Keycloak runs in Kubernetes, there is also a [fetcher for its deployment](../kubernetes/DETAILS.md#keycloak-bootstrap).

## Before you start

- **A Keycloak administrator** for the realm. This is often not you, so the next section is written for them.
- **The name of the realm** to read, and the address of Keycloak, for example `https://keycloak.example.com`. If your sign-in page has `/auth` after the host name, include it.
- **A network path to the admin API.** Many companies block the `/admin` path from the internet. Then run the fetchers inside the network.

## Create access

> **For the Keycloak administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a client in the realm that can only view it. The fetchers do not change anything in Keycloak.

### 1. Create the client

1. In the admin console, select the realm to read.
2. Go to **Clients** and select **Create client**.
3. Keep the type **OpenID Connect**. For the client ID, enter `paramify-evidence`. Select **Next**.
4. Turn on **Client authentication** and the service account roles option. Turn off all the other flows.
5. Save the client.

Keycloak docs: [Using a service account](https://www.keycloak.org/docs/latest/server_admin/index.html#_service_accounts).

### 2. Give it the view roles

1. Open the client and go to the **Service account roles** tab.
2. Select **Assign role**, and filter by clients.
3. Assign these roles from the `realm-management` client:

| Role | Necessary for |
|---|---|
| `view-realm` | `keycloak_realm_security` |
| `view-identity-providers` | `keycloak_realm_security` |
| `view-events` | `keycloak_realm_security`, `keycloak_admin_events`, `keycloak_users_and_roles` |
| `view-users` | `keycloak_users_and_roles`, `keycloak_service_accounts` |
| `view-clients` | `keycloak_users_and_roles`, `keycloak_service_accounts` |

Do not assign a role that starts with `manage-`.

4. Go to **Client scopes**, open `paramify-evidence-dedicated`, and select the **Scope** tab. If **Full scope allowed** is off, assign the same roles there also. Without this, the token does not contain the roles.

### 3. Keycloak 26.8.2 and later: add the admin API scope

From version 26.8.2, Keycloak refuses admin API calls from a client that does not have the `kc-admin-api` scope. On the **Client scopes** tab of the client, add `kc-admin-api` as a **Default** scope. Older versions do not have this scope, so skip this step for them.

Keycloak docs: [Admin REST API now enforces an audience check](https://www.keycloak.org/docs/latest/upgrading/index.html#admin-rest-api-now-enforces-an-audience-check).

### 4. Send back the values

Go to the **Credentials** tab and copy the client secret. Send these:

- the address of Keycloak and the name of the realm
- the client ID
- the client secret, through your password manager, not in email or chat

To keep the client in the `master` realm, see [the details](DETAILS.md#a-client-in-the-master-realm).

## Test the client

First run this line by itself. Paste the client secret and press `enter`. The screen shows nothing:

```bash
read -rs KEYCLOAK_CLIENT_SECRET
```

Then run this, with your address, realm and client ID:

```bash
printf %s "$KEYCLOAK_CLIENT_SECRET" | curl -s -o /dev/null -w '%{http_code}\n' \
  -d grant_type=client_credentials -d client_id=paramify-evidence --data-urlencode client_secret@- \
  https://keycloak.example.com/realms/REALM/protocol/openid-connect/token
```

`200` means that the client ID and the secret are correct. To test the roles, run the fetchers.

A run shows a short message. The cause is in the evidence file, in `metadata.api_failures`:

| Message | Text in the evidence file | Cause and fix |
|---|---|---|
| `authenticate failed` | `token request answered 401` | The client ID or the secret is wrong. |
| `authenticate failed` | `token endpoint answered 404` | The address or the realm is wrong. Try the address with `/auth`. |
| `authenticate failed` | `had no access token` | The address is a different website, for example a proxy. |
| `authenticate failed` | `token request failed` | The computer cannot reach Keycloak. |
| `HTTP 401` | `Keycloak refused the token` | The client does not have the `kc-admin-api` scope. Do step 3. |
| `HTTP 403` or `Reduced realm view` | `needs the role …` | The text names the missing role. Do step 2. |

## Add it and run it

The address and the realm go in the manifest. The TUI has no screen for these two settings, so start with these commands:

```bash
paramify manifest new keycloak     # skip this if you have the manifest
paramify manifest set-platform-config keycloak base_url=https://keycloak.example.com -f keycloak
paramify manifest set-platform-config keycloak realm=REALM -f keycloak
```

Put the client ID and the secret in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

```text
KEYCLOAK_CLIENT_ID=paramify-evidence
KEYCLOAK_CLIENT_SECRET=
```

**In the TUI**

1. Open `paramify tui` and open the manifest `keycloak`.
2. Press `/`, type `keycloak_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest add keycloak_realm_security -f keycloak
paramify manifest set-secret keycloak_realm_security client_id KEYCLOAK_CLIENT_ID -f keycloak
paramify manifest set-secret keycloak_realm_security client_secret KEYCLOAK_CLIENT_SECRET -f keycloak
paramify run manifests/keycloak.yaml
```

For each other fetcher, repeat the `add` line and the two `set-secret` lines with its name.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

These settings are optional. In the TUI, select the fetcher in the manifest list and press `e`.

| Fetcher | Setting | What it does |
|---|---|---|
| `keycloak_realm_security` | `max_idle_timeout_minutes` | Your maximum idle time for a session. Without it, the fetcher shows the time but does not judge it. |
| `keycloak_admin_events` | `lookback_days` | Days of events to read, from 1 to 90. The default is 7. |
| `keycloak_users_and_roles` | `inactive_days` | Days without a sign-in that make an account inactive. The default is 90. |
| `keycloak_users_and_roles` | `privileged_roles` | Realm roles that you treat as privileged, with commas between them. The Keycloak admin roles always count. |
| `keycloak_service_accounts` | `max_secret_age_days` | Your maximum age for a client secret. Without it, the fetcher shows the age but does not judge it. |
| `keycloak_service_accounts` | `owner_attribute` | The client attribute that names the owner |

- **One realm for each run.** For a second realm, make a second manifest.
- **Events must be stored.** Keycloak stores sign-in and admin events only if **Save events** is on, in **Realm settings** > **Events**. Without stored events, the evidence cannot show sign-ins or inactive accounts.
- **The `master` realm.** `keycloak_users_and_roles` cannot read it.

## Change the secret

1. The administrator opens the client, goes to the **Credentials** tab and selects **Regenerate**. The old secret stops working, unless secret rotation is on for the realm.
2. Put the new secret in `.env`, and run one fetcher.

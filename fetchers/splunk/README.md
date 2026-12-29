# Collect compliance evidence from Splunk

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Splunk.

**On this page:** [What you get](#evidence-about-splunk) · [Before you start](#before-you-start) · [Create access](#setting-up-access-for-the-evidence-fetchers) · [Test the token](#5-test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings](#targets-and-settings) · [Change the token](#change-the-token) · [Limits](#known-limitations)

There are two reasons to read from Splunk, and each has its own kind of fetcher:

| Kind | What it answers | What it reads | Result in Paramify | Status |
|---|---|---|---|---|
| **Evidence about Splunk** | Is Splunk set up and working correctly? | Splunk's own configuration and internal logs | Control evidence | Seven fetchers, below |
| **Data from Splunk** | What assets, vulnerabilities or events does Splunk hold? | Indexes, lookup tables and saved searches | Inventory, issues or control evidence | Three fetchers: [Pulling data from Splunk](../../docs/splunk_data_guide.md) |

**The access steps on this page are only for the first kind.** They give a broad role, which includes `admin_all_objects`. Data from Splunk needs much less, so do not use this role for it. See [its access steps](../../docs/splunk_data_guide.md#1-give-the-fetchers-access).

To write a Splunk fetcher, see [Writing a Splunk fetcher](../../docs/splunk_fetchers_guide.md).

---

## Evidence about Splunk

Seven fetchers read a Splunk Enterprise deployment's management API (port
8089) with a bearer token. Each answers one question and writes one evidence
set. Every fetcher fans out per deployment: a target is one search head or
standalone instance with its own URL and token.

| Fetcher | Question it answers | Evidence set | KSIs |
|---|---|---|---|
| `splunk_index_retention` | How long is each log kept, and is it tamper-evident? | `EVD-SPLUNK-INDEX-RETENTION` | MLA-OSM |
| `splunk_index_activity` | Is every index still receiving data? | `EVD-SPLUNK-INDEX-ACTIVITY` | MLA-OSM |
| `splunk_log_source_freshness` | Are the hosts and forwarders that send logs still sending? | `EVD-SPLUNK-LOG-SOURCE-FRESHNESS` | MLA-OSM, MLA-LET |
| `splunk_data_inputs` | What is Splunk set up to collect, and what actually arrives? | `EVD-SPLUNK-DATA-INPUTS` | MLA-LET |
| `splunk_alert_rules` | What does Splunk alert on, who hears about it, and did it fire? | `EVD-SPLUNK-ALERT-RULES` | MLA-OSM, MLA-RVL |
| `splunk_alert_delivery` | When an alert fired, did the notification go out? | `EVD-SPLUNK-ALERT-DELIVERY` | MLA-RVL |
| `splunk_role_index_access` | Who can read, or delete, which logs? | `EVD-SPLUNK-ROLE-INDEX-ACCESS` | MLA-ALA |

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **Splunk Enterprise.** Splunk Cloud is [not yet supported](#known-limitations).
- **A Splunk administrator** to create the access. This is often not you, so the next section is written for that person.
- **Network access** from the computer that runs the fetchers to the Splunk management port, usually 8089. This is not the port of the web page.

---

## Setting up access for the evidence fetchers

> **For the Splunk administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a Splunk token for a separate user with its own role. The fetchers send only read requests and searches. The role is broad, because Splunk shows some settings only to a user with `admin_all_objects`. [The collection role](#the-collection-role) gives the reason for each capability.

The steps below use Splunk Web on Splunk Enterprise 10.4. You need an admin account. Do them in this order, because the user needs the role and the token needs the user.

### 1. Make sure that token authentication is on

1. In Splunk Web, open **Settings → Tokens**.
2. If the page says that token authentication is disabled, click **Enable Token Authentication**. You do not need to restart Splunk.
3. Click **Token Settings** to see the default expiration.

Splunk Enterprise 10.4 has token authentication on by default, but an admin can turn it off.

<img src="../../docs/img/splunk/01-token-settings.png" width="420" alt="Token Settings dialog: Token Authentication is on and Default Expiration is +30d">

Splunk docs: [Enable or disable token authentication](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.4/authenticate-into-the-splunk-platform-with-tokens/enable-or-disable-token-authentication)

### 2. Create the role

1. Open **Settings → Roles** and click **New Role**.
2. Enter the name `paramify_evidence`.
3. On the **Inheritance** tab, select `user`. This gives the role `search`, `list_inputs`, `rest_properties_get` and all non-internal indexes.
4. On the **Capabilities** tab, select `admin_all_objects`, `list_all_roles` and `list_all_users`.
5. On the **Indexes** tab, select **Included** for `_* (All internal indexes)`.
6. Click **Create Role**.

To check step 4, click **Capability name** and select **Native**. The list then shows only the capabilities that you added:

<img src="../../docs/img/splunk/02-role-capabilities.png" width="640" alt="New Role, Capabilities tab, Native filter: admin_all_objects, list_all_roles and list_all_users are selected">

On the **Indexes** tab, the gray check mark on `*` comes from the `user` role:

<img src="../../docs/img/splunk/03-role-indexes.png" width="640" alt="New Role, Indexes tab: Included is selected and gray for all non-internal indexes, and selected for all internal indexes">

If your `user` role is not the stock one, make sure that it still gives these capabilities and indexes. [The collection role](#the-collection-role) explains why each one is necessary and gives the same role as `authorize.conf`.

Splunk docs: [Create and manage roles with Splunk Web](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.4/manage-splunk-platform-users-and-roles/create-and-manage-roles-with-splunk-web), [Define roles with capabilities](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.4/manage-splunk-platform-users-and-roles/define-roles-on-the-splunk-platform-with-capabilities)

### 3. Create the collection user

1. Open **Settings → Users** and click **New User**.
2. Enter a name, for example `svc_paramify`, and a strong password. The fetchers do not use the password.
3. Under **Assign roles**, move `paramify_evidence` to **Selected item(s)** and move `user` out of it.
4. Click **Create**.

<img src="../../docs/img/splunk/04-new-user.png" width="640" alt="Assign roles: paramify_evidence is the only role in Selected items">

Splunk docs: [Create and manage users with Splunk Web](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.4/manage-splunk-platform-users-and-roles/create-and-manage-users-with-splunk-web)

### 4. Create the token

1. Open **Settings → Tokens** and click **New Token**.
2. For **User**, enter `svc_paramify`. The field starts with your own account.
3. For **Audience**, enter the purpose of the token, for example `paramify-evidence`.
4. For **Expiration**, enter a relative time, for example `+90d`. If you leave it empty, the token gets the default expiration, which is 30 days on a stock install.
5. Click **Create**.
6. Copy the token before you close the window. Splunk does not show it again.
7. Send back three things: the token, the management URL, for example `https://splunk.example.com:8089`, and the date when the token expires. Share the token through your password manager, not by email or chat.

<img src="../../docs/img/splunk/05-new-token.png" width="380" alt="New Token dialog: user svc_paramify, audience paramify-evidence, expiration +90d">

You cannot extend a token. [Create a new one](#change-the-token) before the old one expires, or collection stops.

Splunk docs: [Create authentication tokens](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.4/authenticate-into-the-splunk-platform-with-tokens/create-authentication-tokens), [Manage or delete authentication tokens](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.4/authenticate-into-the-splunk-platform-with-tokens/manage-or-delete-authentication-tokens)

### 5. Test the token

Run this command from the machine that runs the fetchers:

```bash
export SPLUNK_TOKEN=<the token>
curl -H "Authorization: Bearer $SPLUNK_TOKEN" \
  "https://splunk.example.com:8089/services/authentication/current-context?output_mode=json"
```

The response shows `"username":"svc_paramify"` and the role `paramify_evidence`. If it does not:

| Result | Cause |
|---|---|
| `call not properly authenticated` | The token is wrong, expired or deleted, or token authentication is off. See [Troubleshoot token authentication](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.4/authenticate-into-the-splunk-platform-with-tokens/troubleshoot-token-authentication). |
| A certificate error | Port 8089 uses a certificate that this machine does not trust. Set `ca_bundle` on the target. To test only, add `-k` to the command. |
| No connection | A firewall blocks port 8089, or the URL uses the web port (8000). |

---

## Add it and run it

Each Splunk fetcher needs a target: the Splunk deployment that it reads. A target is one search head or one standalone instance.

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `splunk`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter:
   - **name**: a short label, for example `prod`. It becomes part of the file name.
   - **base_url**: the management URL, for example `https://splunk.example.com:8089`.
   - **token**: keep `SPLUNK_TOKEN`. This is the name of the variable, not the token.
5. Select **Save**, then press `esc`.
6. Press `E`, then `enter`, to add `SPLUNK_TOKEN` to `.env`. Close the TUI and [enter the value](../../docs/getting_started.md#5-enter-the-credentials).
7. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new splunk     # skip this if you have the manifest
paramify manifest add splunk_index_retention -f splunk
paramify manifest add-target splunk_index_retention name=prod \
  base_url=https://splunk.example.com:8089 --secret token=SPLUNK_TOKEN -f splunk
paramify env -m manifests/splunk.yaml --write     # then enter the value in .env
paramify run manifests/splunk.yaml
```

To run all seven fetchers, copy [`examples/splunk_run.yaml`](../../examples/splunk_run.yaml) to the `manifests` folder and change the URL. For a second deployment, add a second target with a different variable name for its token, for example `SPLUNK_TOKEN_DEV`.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Targets and settings

| Target field | Env var | Required | Description |
|---|---|---|---|
| `name` | `SPLUNK_TARGET_NAME` | Yes | Label for the deployment; used in the evidence filename. |
| `base_url` | `SPLUNK_BASE_URL` | Yes | Management URL, e.g. `https://splunk.example.com:8089`. Port 8089, not the 8000 web UI. See Splunk's [REST API basics](https://help.splunk.com/en/splunk-enterprise/leverage-rest-apis/rest-api-user-manual/10.4/rest-api-user-manual/basic-concepts-about-the-splunk-platform-rest-api). |
| `verify_ssl` | `SPLUNK_VERIFY_SSL` | No | Default `true`. Set `false` only for a self-signed test instance. |
| `ca_bundle` | `SPLUNK_CA_BUNDLE` | No | CA bundle for a certificate from a private CA. Overrides `verify_ssl`. |

The token is a per-target secret, `SPLUNK_TOKEN`. Every evidence file records
`metadata.tls_verified`.

| Setting | Env var | Default | Used by |
|---|---|---|---|
| `max_silence_minutes` | `SPLUNK_MAX_SILENCE_MINUTES` | 60 | index activity, log source freshness, data inputs |
| `forwarder_lookback_days` | `SPLUNK_FORWARDER_LOOKBACK_DAYS` | 30 | log source freshness |
| `lookback_days` | `SPLUNK_ALERT_LOOKBACK_DAYS` | 30 | alert rules |
| `lookback_days` | `SPLUNK_DELIVERY_LOOKBACK_DAYS` | 30 | alert delivery |
| `dormant_days` | `SPLUNK_DORMANT_DAYS` | 90 | role index access |

Every setting a fetcher used is recorded in its `metadata`. The lookbacks read
`_internal`, which keeps 30 days by default.

### Change the token

You cannot extend a Splunk token. Before it expires:

1. [Create a new token](#4-create-the-token) for the same user.
2. Put the new value in `.env` or in your secret manager.
3. [Test the new token](#5-test-the-token).
4. Delete the old token in **Settings → Tokens**.

---

## The collection role

Splunk filters lists by capability and reports the filtered count as the
total, so a token that lacks a capability gets a list that looks complete and
isn't. Every fetcher checks the token's capabilities before collecting and
fails, naming what is missing.

| Fetcher | Capabilities it checks | Index access it needs |
|---|---|---|
| `splunk_index_retention` | `search`, `rest_properties_get` | none beyond `search` |
| `splunk_index_activity` | `search`, `rest_properties_get` | every enabled index |
| `splunk_log_source_freshness` | `search`, `rest_properties_get` | every enabled index |
| `splunk_data_inputs` | `search`, `list_inputs`, `rest_properties_get` | every enabled index |
| `splunk_alert_rules` | `search`, `admin_all_objects` | `_audit`, `_internal` |
| `splunk_alert_delivery` | `search`, `rest_properties_get` | `_internal` |
| `splunk_role_index_access` | `search`, `list_all_roles`, `list_all_users`, `rest_properties_get` | `*` and `_*`, nothing disallowed |

What each kind of token saw on a Splunk Enterprise 10.4.3 instance with 4
users, 26 roles, 176 saved searches and 20 indexes. In every case Splunk
reported the filtered count as `paging.total`:

| Token | Users | Roles | Saved searches | Indexes |
|---|---|---|---|---|
| A role with no capabilities | 1 (itself) | 1 | 127 | 20 |
| Stock `admin` | 4 | 12 | 176 | 20 |
| The role below | 4 | 26 | 176 | 20 |

**Stock `admin` is not enough.** It holds `admin_all_objects`,
`rest_properties_get`, `list_inputs` and `search`, but not `list_all_roles`,
so it cannot see Splunk's 14 internal `_spl_*` roles. `splunk_role_index_access`
refuses it; the other six fetchers run with it. Give the collection user a
custom role. To create it from a file and not in Splunk Web, add this to
[`authorize.conf`](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configuration-file-reference/10.4.5-configuration-file-reference/authorize.conf) and restart Splunk:

```ini
[role_paramify_evidence]
importRoles = user
srchIndexesAllowed = *;_*
admin_all_objects = enabled
list_all_roles = enabled
list_all_users = enabled
list_inputs = enabled
rest_properties_get = enabled
```

`admin_all_objects` is the only way to see saved searches that only admin may
read, which includes every Monitoring Console alert on a stock install. It is
a broad grant, so limit the token with an expiry. The fetchers only send read
requests and searches.

Stock `admin` lists every user without `list_all_users`, so that requirement is
stricter than Splunk needs for an admin-derived role. It stays, because a
token without it and without admin rights sees only its own user.

---

## Known limitations

- Proven on Splunk Enterprise 10.4.3 standalone only. Distributed deployments
  are untested.
- **A search returns 50,000 rows at most, with no error.** This is Splunk's default
  `maxresultrows` in [`limits.conf`](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configuration-file-reference/10.4.5-configuration-file-reference/limits.conf). `search()` does not detect it.
  `splunk_data_inputs` and the host list in `splunk_log_source_freshness` compare their
  row counts with a second search, so they fail instead. The other searches have no such check.
  `splunk_alert_delivery` is the most exposed, because it reads one row for each alert that fired.
- Splunk Cloud is not yet supported. Its
  [REST API serves the search tier only](https://help.splunk.com/en/splunk-cloud-platform/leverage-rest-apis/rest-api-tutorials/9.3.2411/rest-api-tutorials/access-requirements-and-limitations-for-the-splunk-cloud-platform-rest-api),
  and officially only access control, knowledge objects, KV store, metrics,
  federated search and search. The index list, `indexes.conf` and data inputs
  that these fetchers read come from Splunk's
  [Admin Config Service](https://help.splunk.com/en/splunk-cloud-platform/administer/admin-config-service-manual/10.6/administer-splunk-cloud-platform-using-the-admin-config-service-acs-api/manage-indexes-in-splunk-cloud-platform)
  on Cloud instead.
- An alert that is running while `splunk_alert_delivery` collects can show up
  in `summary.attempts_unmatched`, because Splunk logs the delivery before it
  logs the scheduled run it belongs to. The next collection matches it.
- `splunk_index_activity` fails on a distributed deployment unless the search
  head defines the indexers' indexes.
- `splunk_data_inputs` sees only the queried instance's `inputs.conf`. Inputs
  on forwarders appear only as streams in `received[]`.
- Splunk records nothing after an alert is delivered and keeps no record of
  access reviews. None of this evidence shows that an alert was read or a
  grant was reviewed.

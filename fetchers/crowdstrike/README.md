# Collect compliance evidence from CrowdStrike Falcon

These fetchers read a CrowdStrike Falcon tenant: hosts, policies, alerts and vulnerabilities. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to CrowdStrike Falcon.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the client](#test-the-client) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the secret](#change-the-secret)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which hosts run the Falcon sensor, and when was each last seen? | `crowdstrike_hosts` | `EVD-CS-HOSTS` | PIY-GIV |
| Which protections are on, and which hosts get them? | `crowdstrike_prevention_policies` | `EVD-CS-PREVENTION-POLICIES` | CNA-EIS |
| Does the host firewall limit traffic in and out? | `crowdstrike_firewall_policies` | `EVD-CS-FIREWALL-POLICIES` | CNA-RNT, CNA-MAT |
| Which alerts did Falcon raise, and how fast were they resolved? | `crowdstrike_detections` | `EVD-CS-DETECTIONS` | MLA-RVL |
| Which vulnerabilities are open on hosts? | `crowdstrike_spotlight_vulnerabilities` | `EVD-CS-SPOTLIGHT-VULNS` | SVC-EIS |
| Which monitored files changed? | `crowdstrike_filevantage` | `EVD-CS-FILEVANTAGE` | CMT-LMC |
| How far do hosts meet CrowdStrike's security baseline? | `crowdstrike_zero_trust_assessment` | `EVD-CS-ZERO-TRUST-ASSESSMENT` | CNA-IBP |
| Which hosts must go to the Paramify inventory? | `crowdstrike_host_inventory` | `EVD-CS-HOST-INVENTORY` | PIY-GIV |
| Which vulnerabilities must go to an assessment? | `crowdstrike_spotlight_vulnerability_report` | None | None |

For every fetcher and setting, see the [full list](REFERENCE.md).

The last two send data to a Paramify pipeline, so they need more setup than this page has. Continue with the page of [the host inventory](host_inventory/README.md) or [the vulnerability report](spotlight_vulnerability_report/README.md).

## Before you start

- **A Falcon Administrator**, or a person with a custom role that can manage API clients. This is often not you, so the next section is written for that person.
- **The Falcon modules that you want evidence from.** Spotlight, Zero Trust Assessment and FileVantage have separate licenses. Without the license, the fetcher fails. Do not add it.

## Create access

> **For the CrowdStrike administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an API client that can only read. The fetchers do not change anything in Falcon.

### 1. Create the API client

1. In the Falcon console, open **Support and resources → API clients and keys**.
2. Select **Create API client** and name it `paramify-evidence`.
3. Select **Read** for the [scopes](#required-scopes) of the fetchers that you will run. Do not select **Write** for any scope.
4. Select **Create**. Copy the **Client ID**, the **Secret** and the **Base URL**. Falcon shows the secret only once.

If your tenant has an IP allowlist, add the address of the computer that runs the fetchers.

CrowdStrike's own guide needs a sign-in. These steps agree with the public guides of [Okta](https://help.okta.com/ispm/en-us/content/topics/ispm/connect-crowdstrike-falcon.htm) and [WatchGuard](https://www.watchguard.com/help/docs/help-center/en-US/Content/Integration-Guides/ThreatSync_Open/TS-Open_CrowdStrike-Falcon.html).

### Required scopes

| Scope (Read) | Fetchers |
|---|---|
| **Hosts** | `crowdstrike_hosts`, `crowdstrike_host_inventory` |
| **Prevention policies** | `crowdstrike_prevention_policies` |
| **Firewall management** | `crowdstrike_firewall_policies` |
| **Alerts** | `crowdstrike_detections` |
| **Vulnerabilities** | `crowdstrike_spotlight_vulnerabilities`, `crowdstrike_spotlight_vulnerability_report` |
| **Falcon FileVantage** | `crowdstrike_filevantage` |
| **Zero Trust Assessment** | `crowdstrike_zero_trust_assessment` |

CrowdStrike docs: [API reference](https://developer.crowdstrike.com/api-reference/collections/hosts/), which gives the scope of each request.

### 2. Send back two things

- **The client ID and the secret.** Share them through your password manager, not by email or chat.
- **The base URL.** This is not a secret.

## Find your region

The fetchers need the region of your tenant. Find it from the base URL:

| Base URL | Region |
|---|---|
| `https://api.crowdstrike.com` | `us-1` (the default) |
| `https://api.us-2.crowdstrike.com` | `us-2` |
| `https://api.us-3.crowdstrike.com` | `us-3` |
| `https://api.eu-1.crowdstrike.com` | `eu-1` |
| `https://api.laggar.gcw.crowdstrike.com` | `us-gov-1` |
| `https://api.us-gov-2.crowdstrike.mil` | `us-gov-2` |

The evidence records the region in its `cloud` section, so an assessor can see that it came from GovCloud.

## Test the client

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs CS_TEST_ID
```

It waits. Paste the client ID and press `enter`. It does not show on the screen. Do the same for the secret:

```bash
read -rs CS_TEST_SECRET
```

Then run these commands, with your base URL. They get a token and ask for one host:

```bash
CS_URL=https://api.crowdstrike.com
CS_TOKEN=$(curl -sS "$CS_URL/oauth2/token" --data-urlencode "client_id=$CS_TEST_ID" \
  --data-urlencode "client_secret=$CS_TEST_SECRET" | sed -n 's/.*"access_token": *"\([^"]*\)".*/\1/p')
curl -sS -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $CS_TOKEN" \
  "$CS_URL/devices/queries/devices-scroll/v1?limit=1"
```

| Result | Cause and fix |
|---|---|
| `200` | The client works, and it can read hosts. |
| `401` | The client ID, the secret or the base URL is wrong. |
| `403` | The client works, but it does not have the **Hosts** scope, or your address is not in the IP allowlist. |

This tests only the **Hosts** scope. The first run tests the others. These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `401 Client Error: Unauthorized` | The client ID or the secret is wrong, or `cloud_region` is not your region. |
| `403 Client Error: Forbidden` | The client does not have the [scope](#required-scopes) of that fetcher, or your tenant does not have the module. |
| `Unknown CROWDSTRIKE_CLOUD_REGION` | Enter a region from [the table](#find-your-region). |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `crowdstrike`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Unless your region is `us-1`, press `e`, enter the **cloud_region**, and press `ctrl+s`. Do this for each fetcher.
5. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   CROWDSTRIKE_CLIENT_ID=your-client-id
   CROWDSTRIKE_CLIENT_SECRET=your-secret
   ```
6. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new crowdstrike     # skip this if you have the manifest
paramify manifest set-platform-config crowdstrike cloud_region=us-gov-1 -f crowdstrike
paramify manifest add crowdstrike_hosts -f crowdstrike
paramify manifest set-secret crowdstrike_hosts client_id CROWDSTRIKE_CLIENT_ID -f crowdstrike
paramify manifest set-secret crowdstrike_hosts client_secret CROWDSTRIKE_CLIENT_SECRET -f crowdstrike
paramify env -m manifests/crowdstrike.yaml --write     # then enter the values in .env
paramify run manifests/crowdstrike.yaml
```

`set-platform-config` sets the region for all the CrowdStrike fetchers. Do the `add` and the two `set-secret` commands again for each fetcher. To start with five fetchers, copy [the example](../../examples/crowdstrike_run.yaml) to the `manifests` folder.

> **Caution:** Set the region in the manifest. If you only export `CROWDSTRIKE_CLOUD_REGION` in the terminal, the fetchers do not get it, and they use `us-1`.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

| Setting | What to know |
|---|---|
| `host_filter` | For the two host fetchers. The default is all hosts. For servers only, enter `product_type_desc:'Server'`. See [more examples](DETAILS.md#limit-the-hosts). |
| `lookback_days` | For `crowdstrike_detections` and `crowdstrike_filevantage`. The default is 30 days. |
| `stale_host_days` | For `crowdstrike_hosts`. A host that Falcon did not see for 30 days counts as stale. |

- **Hosts without the sensor.** Falcon lists only hosts that have its sensor. To show that every host has it, compare the list with another inventory.
- **An empty result can pass.** The file then has the status `partial_or_empty`. Make sure that it is correct before you use it as evidence.
- **Firewall rules, not traffic.** `crowdstrike_firewall_policies` shows the rules and whether they are enforced. It does not show traffic that was blocked.
- **Tested with sample data only.** This is true of the fetchers for prevention policies, firewall policies, FileVantage and Zero Trust. Compare the first result with the Falcon console.

For how the fetchers were tested, and how to run them without a Falcon tenant, see [the details](DETAILS.md).

## Change the secret

A new secret stops the old one, so choose a time when no run is in progress.

1. In **Support and resources → API clients and keys**, find the client and reset its secret. Copy the new secret.
2. Put it in `.env` or in your secret manager.
3. [Test the client](#test-the-client).

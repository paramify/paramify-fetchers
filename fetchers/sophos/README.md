# Collect compliance evidence from Sophos

These fetchers read endpoint protection data from Sophos Central, which Sophos now also calls Sophos Fusion. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Sophos.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the credential](#test-the-credential) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the credential](#change-the-credential)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Is each computer and server protected, and is tamper protection on? | `sophos_endpoint_protection` | `EVD-SOPHOS-ENDPOINT-PROTECTION` | CNA-RVP, SVC-EIS |
| When did each agent last contact Sophos? | `sophos_endpoint_check_in` | `EVD-SOPHOS-ENDPOINT-CHECK-IN` | None |
| When did each agent last update, and is its protection package current? | `sophos_agent_updates` | `EVD-SOPHOS-AGENT-UPDATES` | CNA-IBP |
| Are scheduled and real-time scans on in each policy? | `sophos_threat_protection_policies` | `EVD-SOPHOS-THREAT-PROTECTION-POLICIES` | SVC-EIS, CNA-RVP |
| Which computers and servers does Sophos manage? | `sophos_endpoint_inventory` | `EVD-SOPHOS-ENDPOINT-INVENTORY` | PIY-GIV |

For every fetcher and setting, see the [full list](REFERENCE.md). For what each fetcher counts, and what it does not prove, open its folder.

## Before you start

- **A Sophos Super Admin** to create the credential. No other role can. This is often not you, so the next section is written for that person.
- **Network access** to `id.sophos.com` and to `*.central.sophos.com` on port 443. One of these is the address of your data region, and the fetchers find it for you.

## Create access

> **For the Sophos administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an API credential that can only read. The fetchers do not change anything in Sophos. They do not read tamper protection passwords.

### 1. Create the credential

1. In Sophos, select the **Global Settings** icon.
2. Go to **Access Control** and select **API Credentials**. In some versions, this is **API Credentials Management**.
3. Select **Add Credential** and name it `paramify-evidence`.
4. Select the role **Service Principal Read-Only**.
5. Select **Add**. Copy the **Client ID** and the **Client Secret**. You can see the secret only once.

Sophos docs: [API credentials](https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/GlobalSettings/AccessControl/APICredentials/)

### 2. Send back two things

- **The client ID and the client secret.** Share them through your password manager, not by email or chat.
- **The expiry date.** Sophos gives no warning. It removes the credential when it expires.

If you made the credential at the partner or organization level, also send the **tenant ID** of each tenant in scope. This is not a secret.

## Test the credential

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs SOPHOS_TEST_ID
```

It waits. Paste the client ID and press `enter`. It does not show on the screen. Do the same for the client secret:

```bash
read -rs SOPHOS_TEST_SECRET
```

Then run this command:

```bash
curl -sS -o /dev/null -w "%{http_code}\n" "https://id.sophos.com/api/v2/oauth2/token" \
  -d grant_type=client_credentials -d scope=token \
  --data-urlencode "client_id=$SOPHOS_TEST_ID" --data-urlencode "client_secret=$SOPHOS_TEST_SECRET"
```

| Result | Cause and fix |
|---|---|
| `200` | The credential works. |
| `400` or `401` | The client ID or the secret is wrong, or the credential expired. |

This does not test the role. The first run tests it. These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `Sophos rejected the API credential` | The client ID or the secret is wrong, or the credential expired. |
| `is not allowed this read (HTTP 403)` | The credential does not have the role Service Principal Read-Only. |
| `set tenant_id on the target` | The credential is at the partner or organization level. Enter the **tenant_id** in the target. |
| `the credential belongs to tenant` | The **tenant_id** in the target is wrong. For a credential of one tenant, leave it empty. |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `sophos`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Leave the two variable names as they are. Enter the **tenant_id** only for a partner or organization credential. Select **Save**, then press `esc`.
5. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   SOPHOS_CLIENT_ID=your-client-id
   SOPHOS_CLIENT_SECRET=your-client-secret
   ```
6. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new sophos     # skip this if you have the manifest
paramify manifest add sophos_endpoint_protection -f sophos
paramify manifest add-target sophos_endpoint_protection --secret client_id=SOPHOS_CLIENT_ID --secret client_secret=SOPHOS_CLIENT_SECRET -f sophos
paramify env -m manifests/sophos.yaml --write     # then enter the values in .env
paramify run manifests/sophos.yaml
```

Do the `add` and the `add-target` commands again for each fetcher.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **More than one tenant.** Each target is one tenant. Give each target its own variable names, for example `SOPHOS_EU_CLIENT_ID`.
- **No proof that a scan ran.** Sophos has no scan history for an endpoint. `sophos_threat_protection_policies` shows that scans are set up.
- **Devices without the agent.** Sophos lists only devices that have its agent. To show that every device has it, compare the inventory with another inventory.
- **Missing facts.** If Sophos leaves out a fact, the evidence says `null`, never `false`, and the run fails. The `unread_facts` field names the fact.
- **A slow run.** Sophos permits 100 requests in a minute. The fetchers wait and try again, so a run can take some minutes.

For how the fetchers page, try again and protect the credential, see [the details](DETAILS.md).

## Change the credential

1. [Create a new credential](#1-create-the-credential). Do not delete the old one yet.
2. Put the new values in `.env` or in your secret manager.
3. [Test the credential](#test-the-credential).
4. In Sophos, delete the old credential.

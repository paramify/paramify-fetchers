# Collect compliance evidence from KnowBe4

These fetchers read who completed which security training in KnowBe4. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to KnowBe4.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Did every user complete the security awareness training? | `knowbe4_security_awareness_training` | `EVD-SECURITY-AWARENESS-TRAINING` | CED-RAT |
| Did people in high-risk roles complete their training? | `knowbe4_high_risk_training` | `EVD-HIGH-RISK-TRAINING` | CED-RAT |
| Did developers complete their training? | `knowbe4_developer_specific_training` | `EVD-DEVELOPER-SPECIFIC-TRAINING` | CED-RAT |
| How many people completed each training module? | `knowbe4_module_based_summary` | `EVD-MODULE-BASED-SUMMARY` | CED-RAT |

The first three measure the campaigns and groups that you name. `knowbe4_discovery_beta` lists those names for you. It makes no evidence. See [Discovery](../../docs/discovery.md).

> **Caution:** KnowBe4 planned to retire a part of its API, the `page` parameter, in November 2026. The four evidence fetchers still use it. `knowbe4_discovery_beta` does not. We could not test the effect without an account. Before you upload the first result, compare the number of users in the file with the number in KnowBe4.

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A KnowBe4 administrator** to create the token. This is often not you, so the next section is written for that person.
- **A KnowBe4 subscription with API access**: Platinum, Diamond, SAT Foundation or SAT Advanced.
- **The `curl` and `jq` commands** on the computer that runs the fetchers. [Install jq](https://jqlang.org/download/).
- **Network access** from that computer to the API address of your region, on port 443:

| You sign in at | Region | API address |
|---|---|---|
| `training.knowbe4.com` | `us` | `us.api.knowbe4.com` |
| `eu.knowbe4.com` | `eu` | `eu.api.knowbe4.com` |
| `ca.knowbe4.com` | `ca` | `ca.api.knowbe4.com` |
| `uk.knowbe4.com` | `uk` | `uk.api.knowbe4.com` |
| `de.knowbe4.com` | `de` | `de.api.knowbe4.com` |

## Create access

> **For the KnowBe4 administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a token for the Reporting API, which can only read. The fetchers do not change anything in KnowBe4.

### 1. Create the token

1. In KnowBe4, select your email address at the top right, then **Account Settings**.
2. Go to **Account Integrations → API** and turn on the **Reporting API**.
3. Open the **Reporting API** tab and select the button to create a token.
4. Name it `paramify-evidence`, and make sure that it is enabled. Select **Create Token**.
5. Copy the token. You cannot see all of it again.

The token can read the training and phishing data of all users. KnowBe4 has no smaller permission to choose.

KnowBe4 docs: [Reporting API overview](https://support.knowbe4.com/hc/en-us/articles/115016090908-Reporting-API-Overview)

### 2. Send back two things

- **The token.** Share it through your password manager, not by email or chat.
- **The region** from the table above. This is not a secret.

## Test the token

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs KNOWBE4_TEST_TOKEN
```

It waits. Paste the token and press `enter`. The token does not show on the screen. Then run this command. If your region is not `us`, change the address.

```bash
curl -sS -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $KNOWBE4_TEST_TOKEN" \
  "https://us.api.knowbe4.com/v1/account"
```

| Result | Cause and fix |
|---|---|
| `200` | The token works. |
| `401` | The token is wrong or disabled, or the region is wrong. |
| `429` | Too many requests. See [Settings and limits](#settings-and-limits). |
| `Could not resolve host` | The region in the address is wrong. |

## Add it and run it

First, find the exact names of your campaigns and groups. Then add the fetchers that use them.

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `knowbe4`, press `enter`, and select a fetcher. Press `a` to add it. Start with `knowbe4_discovery_beta`.
3. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   KNOWBE4_API_KEY=your-token
   KNOWBE4_REGION=us
   ```
4. Open the TUI again. Press `2`, then `ctrl+r` to run. The names are in `discovery/knowbe4_discovery_beta.json`, in the folder of the run.
5. Add the other fetchers in the same way. For each one, press `tab` until the manifest list is active, select the fetcher, and press `e`. Enter the names, and press `ctrl+s`.
6. Run again.

**With commands**

```bash
paramify manifest new training     # skip this if you have the manifest
paramify manifest add knowbe4_discovery_beta -f training
paramify manifest set-secret knowbe4_discovery_beta api_key KNOWBE4_API_KEY -f training
paramify manifest set-secret knowbe4_discovery_beta region KNOWBE4_REGION -f training
paramify env -m manifests/training.yaml --write     # then enter the values in .env
paramify run manifests/training.yaml
```

Then add the fetchers that you need. For example:

```bash
paramify manifest add knowbe4_security_awareness_training -f training
paramify manifest set-secret knowbe4_security_awareness_training api_key KNOWBE4_API_KEY -f training
paramify manifest set-secret knowbe4_security_awareness_training region KNOWBE4_REGION -f training
paramify manifest set-config knowbe4_security_awareness_training "security_awareness_campaigns=2026 Annual Security Awareness Training" -f training
paramify run manifests/training.yaml
```

For all the evidence fetchers in one file, see [this example](../../examples/knowbe4_run.yaml).

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

| Fetcher | Setting | What to enter |
|---|---|---|
| `knowbe4_security_awareness_training` | `security_awareness_campaigns` | The campaigns that all users must complete |
| | `retraining_interval_days` | Optional. After this number of days, a user must do the training again. The default is 365. |
| `knowbe4_high_risk_training` | `high_risk_groups` | The groups to measure |
| | `role_specific_campaigns` | The campaigns that they must complete |
| `knowbe4_developer_specific_training` | `developer_groups` | The groups to measure |
| | `developer_campaigns` | The campaigns that they must complete |

- **Names must be exact.** Use a comma between names. A name that contains a comma does not work.
- **A wrong name does not fail the run.** The result is then `null`, which means "not measured". A `0` means that nobody completed the training. Look at `config_resolution` in the evidence before you use it. See [the details](DETAILS.md).
- **More than one campaign.** A user counts as complete only when each of their assignments in the named campaigns has the status **Passed**. An assignment that KnowBe4 calls **Completed** does not count.
- **KnowBe4 limits requests**: 4 each second, 50 each minute, and each day 2,000 plus one for each licensed user. The fetchers wait between requests, and try a refused request again, 4 times at most. If a run fails with `HTTP 429` in a large account, run one fetcher at a time.
- **Personal data.** The evidence contains the email address of each user.

`encountered 3 API failure(s) during collection` means that some requests failed. The message then gives each request and its result, for example `HTTP 401`. The codes have the same meaning as in [Test the token](#test-the-token).

## Change the token

1. [Create a second token](#1-create-the-token). Do not delete the old one yet.
2. Change `KNOWBE4_API_KEY` in `.env` or in your secret manager.
3. [Test the new token](#test-the-token).
4. Delete the old token in KnowBe4.

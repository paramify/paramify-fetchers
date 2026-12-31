# Collect compliance evidence from Slack

This fetcher shows which alerts reached a Slack channel, when each one arrived, and which tool sent it. It only reads.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Slack.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Do alerts from our monitoring tools reach the channel where people watch for them? | `slack_channel_alerts` | `EVD-SLACK-CHANNEL-ALERTS` | MLA-OSM |

You choose the channels. Each one gives its own evidence file, and all the files go to the same evidence set.

The fetcher counts a message as an alert when an app, a bot or a webhook posted it, or when it is an email that was sent to the channel. For each alert, the evidence has the time, the sender, the first line and a link. Messages that people post themselves are counted, but not copied.

> **Caution:** The first line of anything that an app, a workflow or an email posts is copied, **also when a person wrote it**. This includes a message that a person posts through an app, a workflow form, and the subject of an email, or its first line if it has no subject. The sender is the name that the app posts under, which can be a person's name. For an email, it is only the domain. A mention of a person becomes `@someone`.

This fetcher is new and is marked BETA. It has not run against a live workspace yet. Compare the first evidence file with the channel.

## Before you start

- **A person who can install apps in your Slack workspace.** This is often not you, so the next section is written for that person.
- **A member of each private channel**, to add the app to it.
- **Network access** from the computer that runs the fetcher to `slack.com`, on port 443. For GovSlack, use `slack-gov.com`.

## Create access

> **For the Slack administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a bot token that can only read. The app cannot post, and it can read only the channels that you add it to.

### 1. Create the app

1. Go to [api.slack.com/apps](https://api.slack.com/apps) and create an app from a manifest. Select your workspace.
2. Paste this manifest, then create the app:

   ```yaml
   display_information:
     name: Paramify Evidence
   features:
     bot_user:
       display_name: Paramify Evidence
   oauth_config:
     scopes:
       bot:
         - channels:read
         - channels:history
         - groups:read
         - groups:history
   ```

| Scope | Why |
|---|---|
| `channels:read` | The name and details of a public channel |
| `channels:history` | The messages in a public channel |
| `groups:read`, `groups:history` | The same for a private channel. Remove them if all your alert channels are public. |

Make the app in your own workspace, for your own use. Slack allows other apps that are not in its Marketplace only [one read each minute](https://docs.slack.dev/apis/web-api/rate-limits/).

### 2. Install it

Install the app to the workspace. Then copy the **Bot User OAuth Token**, which starts with `xoxb-`.

### 3. Add it to each channel

In each alert channel, send `/invite @Paramify Evidence`.

### 4. Send back two things

- **The token.** Share it through your password manager, not by email or chat.
- **The ID of each channel**, for example `C0123456789`. In Slack, open the channel's details. The ID is at the bottom of the **About** tab.

## Test the token

Do this on the computer that runs the fetcher. First, run this command by itself:

```bash
read -rs SLACK_TEST_TOKEN
```

It waits. Paste the token and press `enter`. The token does not show on the screen. Then run this command, with your own channel ID:

```bash
curl -sS -H "Authorization: Bearer $SLACK_TEST_TOKEN" \
  "https://slack.com/api/conversations.history?channel=C0123456789&limit=1" | cut -c1-80
```

| Result | Cause and fix |
|---|---|
| `"ok":true` | The token works for this channel. |
| `invalid_auth`, `token_revoked` | The token is wrong, or somebody removed the app. |
| `not_in_channel` | Add the app to the channel. |
| `channel_not_found` | The ID is wrong, or the channel is private and the app is not in it. |
| `missing_scope` | Add the scope that the message names, then install the app again. |

## Add it and run it

Each channel is a target.

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `slack`, press `enter`, and select the fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter the **channel_id**. The other two fields are optional.
5. Select **Save**. Add the other channels, then press `esc`.
6. Press `E`, then `enter`, to add the variable name to `.env`. Close the TUI and [enter the value](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   SLACK_BOT_TOKEN=your-bot-token
   ```
7. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new slack     # skip this if you have the manifest
paramify manifest add slack_channel_alerts -f slack
paramify manifest set-secret slack_channel_alerts bot_token SLACK_BOT_TOKEN -f slack
paramify manifest add-target slack_channel_alerts channel_id=C0123456789 -f slack
paramify manifest add-target slack_channel_alerts channel_id=C0987654321 lookback_days=120 "match_words=Triggered, ALARM" -f slack
paramify env -m manifests/slack.yaml --write     # then enter the value in .env
paramify run manifests/slack.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **`match_words`.** Leave it out at first, so every message from a tool counts. Set it when tools also post other things in the channel, or when you must show a specific type of alert. The evidence then has the number of alerts for each word, and lists the words that no message had. A word must match as a whole word. Capital letters make no difference.
- **`lookback_days`.** The default is 30. If a channel gets an alert only a few times each year, use a longer period. No alert in the period is not a failure of the run: the evidence shows `alerts_received` as 0.
- **The first line of an alert can be sensitive.** It can name a system, a customer or a vulnerability. Read the evidence before you share it.
- **Apps that post for a person, and workflows,** count as apps, because Slack marks them in the same way. Their first line is copied. Use `match_words` to leave them out.
- **Replies in threads are not read.** Neither are messages that somebody deleted, or that your workspace's retention setting removed.
- **An alert in the channel does not show that a person read it.** That needs its own evidence.
- **A validator that you can turn on.** `slack_channel_alert_received` passes when at least one alert arrived in the period. It checks every channel's file, so do not use it with a channel that can be quiet for the full period. Any message from an app, a workflow or an email counts, unless you set `match_words`.
- **GovSlack.** Set the address first: `paramify manifest set-platform-config slack api_url=https://slack-gov.com/api -f slack`.

## Change the token

1. In the app's settings, install the app to the workspace again, or make a new app with the same steps.
2. Put the new token in `.env` or in your secret manager.
3. [Test the token](#test-the-token).
4. Revoke the old token, or delete the old app.

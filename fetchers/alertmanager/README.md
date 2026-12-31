# Collect compliance evidence from Alertmanager

This fetcher reads the routes, receivers, alerts, silences and notification counts of one Prometheus Alertmanager. It only reads.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Alertmanager.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the address](#test-the-address) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Do alerts go to a real receiver, and do the notifications fail? | `alertmanager_alert_delivery` | `EVD-ALERTMANAGER-ALERT-DELIVERY` | INR-RIR, MLA-OSM |

The evidence never contains the settings of a receiver, such as a webhook address or an API key. It keeps only the name and the type. For what the fetcher collects, see the [full list](REFERENCE.md).

The counts show the notifications that Alertmanager started and the ones that failed. They do not show that a person received one.

## Before you start

- **The person who runs Alertmanager.** This is often not you, so the next section is written for them.
- **A network path to Alertmanager.** It is often only reachable inside its cluster. Then run the fetcher there, or use an address that the administrator gives you.

## Create access

> **For the Alertmanager administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an address of Alertmanager that they can read. The fetcher does not change alerts or silences.

Alertmanager has no user roles and no read-only accounts. A person who can reach its API can also make silences. So a limit on the network, or on a proxy, is the only control.

1. Choose an address, for example `http://alertmanager-operated.monitoring:9093` inside a cluster, or a proxy in front of it. Include the path if you use `--web.route-prefix` or a path in `--web.external-url`.
2. If you use a proxy, let it pass `GET` calls to these four paths, and nothing else:
   - `/api/v2/status`
   - `/api/v2/alerts`
   - `/api/v2/silences`
   - `/metrics`
3. If the proxy needs a sign-in, make a bearer token for this use.
4. Send back the address. Send the token through your password manager, not in email or chat.

> **Caution:** The fetcher cannot use a username and a password. If Alertmanager itself has [basic authentication](https://prometheus.io/docs/alerting/latest/https/), put a proxy in front of it that accepts a bearer token. Do not put a password in the address, because the address is written in the evidence.

## Test the address

If you do not have a token, run:

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://alertmanager.example.com/api/v2/status
curl -s https://alertmanager.example.com/metrics | grep -m1 alertmanager_build_info
```

The first answer must be `200`. The second must show a line that starts with `alertmanager_build_info` or with `#`. With a token, run the fetcher to test it.

These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `status failed: ConnectionError` | The computer cannot reach the address. |
| `status failed: HTTP 401` or `HTTP 403` | The token is missing or wrong, or Alertmanager needs a username and a password. |
| `status failed: HTTP 404` | The path is wrong. Add the route prefix to the address. |
| `status failed: HTTP 302` | A proxy sends you to a sign-in page. Use a token that the proxy accepts. |
| `status failed: ValueError` | The answer is a web page, not Alertmanager. Do a check of the address. |
| `metrics failed: …` | The proxy does not pass `/metrics`. |

## Add it and run it

The address goes in the manifest. The TUI has no screen for this setting, so start with these commands:

```bash
paramify manifest new alertmanager     # skip this if you have the manifest
paramify manifest set-platform-config alertmanager base_url=https://alertmanager.example.com -f alertmanager
```

If you have a token, put it in `.env` as `ALERTMANAGER_TOKEN`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

**In the TUI**

1. Open `paramify tui` and open the manifest `alertmanager`.
2. Press `/`, type `alertmanager`, press `enter`, and select the fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

If you have no token, ignore the message that `ALERTMANAGER_TOKEN` is missing. The run works without it.

**With commands**

```bash
paramify manifest add alertmanager_alert_delivery -f alertmanager
paramify manifest set-secret alertmanager_alert_delivery token ALERTMANAGER_TOKEN -f alertmanager     # only with a token
paramify run manifests/alertmanager.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **One Alertmanager for each run.** In a cluster of Alertmanagers, choose one member. They share alerts and silences, but each one counts only its own notifications.
- **When the counts start.** Usually, they start when Alertmanager starts. A restart sets them to zero. The evidence gives the start time in `counters_since`.
- **Counts for each receiver.** Usually, the counts are for each type, for example `slack`. To get them for each receiver, the administrator starts Alertmanager with `--enable-feature=receiver-name-in-metrics`. Then each reload of the configuration also sets them to zero.

## Change the token

Make a new token in the proxy, put it in `.env`, and run the fetcher. Then delete the old token.

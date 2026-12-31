# Collect compliance evidence from Loki

This fetcher asks Grafana Loki if each log source that you expect still arrives. It only reads, and it never copies the text of a log line into the evidence.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Loki.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the address](#test-the-address) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Does each log source that you expect arrive in Loki, and how recently? | `loki_log_ingestion` | `EVD-LOKI-LOG-INGESTION` | None |

For each source, the evidence has the number of lines and streams, and the time of the newest line. It does not show that a person reads the logs. For what the fetcher collects, see the [full list](REFERENCE.md).

## Before you start

- **The person who runs Loki.** This is often not you, so the next section is written for them.
- **A list of the log sources that you must keep**, for example the application, the firewall and the sign-in system. Your logging policy can help.
- **A network path to Loki.** It is often only reachable inside its cluster. Then run the fetcher there, or use an address that the administrator gives you.

## Create access

> **For the Loki administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an address of Loki that they can query. The fetcher does not change anything.

Loki [has no sign-in of its own](https://grafana.com/docs/loki/latest/operations/authentication/), so there are no roles to assign. The proxy in front of Loki controls the access.

1. Choose an address, for example `http://loki-gateway.logging.svc.cluster.local` inside a cluster, or a proxy in front of it.
2. If you use a proxy, let it pass `GET` calls to these paths:
   - `/loki/api/v1/query`
   - `/loki/api/v1/query_range`
   - `/loki/api/v1/series`
   - `/loki/api/v1/labels` (only for the test below)
3. If the proxy needs a sign-in, make a bearer token. The fetcher cannot use a username and a password.
4. If Loki has [more than one tenant](https://grafana.com/docs/loki/latest/operations/multi-tenancy/) (`auth_enabled: true`), find the ID of the tenant to read.
5. For each log source on the list, find a selector. This is a filter on the labels, for example `{namespace="falco"}`. You can test it in Grafana, in **Explore**.

Send back the address, the tenant ID and the selectors. Send the token through your password manager, not in email or chat.

## Test the address

If you do not have a token, run this with your address. Remove the `-H` part if you have no tenant ID:

```bash
curl -s -H 'X-Scope-OrgID: TENANT_ID' https://loki.example.com/loki/api/v1/labels
```

You see `"status":"success"` and the names of the labels. With a token, run the fetcher to test it.

These are messages that you can see in a run. The full text is in the evidence file, in `metadata.api_failures`:

| Message | Cause and fix |
|---|---|
| `HTTP 401` with the text `no org id` | Loki needs a tenant ID. Set `tenant_id`. |
| `HTTP 401` or `HTTP 403` | The token is missing or wrong. |
| `HTTP 400` | Loki does not accept a selector. The text gives the reason. |
| `HTTP 404` | The path is wrong, or the proxy does not pass it. |
| `ConnectionError` | The computer cannot reach the address. |
| `ValueError` with `response was not JSON` | The address is a different website, for example a sign-in page. |
| `config LOKI_EXPECTED_SOURCES failed` | An entry in the list of sources has an error. See [Settings and limits](#settings-and-limits). |

## Add it and run it

The address goes in the manifest. The TUI has no screen for the address or the tenant ID, so start with these commands:

```bash
paramify manifest new loki     # skip this if you have the manifest
paramify manifest set-platform-config loki base_url=https://loki.example.com -f loki
paramify manifest set-platform-config loki tenant_id=TENANT_ID -f loki     # only with tenants
```

If you have a token, put it in `.env` as `LOKI_TOKEN`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

**In the TUI**

1. Open `paramify tui` and open the manifest `loki`.
2. Press `/`, type `loki`, press `enter`, and select the fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `e`. In **expected_sources**, enter your list, for example `app={app="web"}; falco={namespace="falco"}`. In **max_age_minutes**, enter the maximum age. Select **Save**.
5. Press `2`, then `ctrl+r` to run.

If you have no token, ignore the message that `LOKI_TOKEN` is missing. The run works without it.

**With commands**

```bash
paramify manifest add loki_log_ingestion -f loki
paramify manifest set-config loki_log_ingestion expected_sources='app={app="web"}; falco={namespace="falco"}' -f loki
paramify manifest set-config loki_log_ingestion max_age_minutes=60 -f loki
paramify manifest set-secret loki_log_ingestion token LOKI_TOKEN -f loki     # only with a token
paramify run manifests/loki.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

| Setting | Default | What it does |
|---|---|---|
| `expected_sources` | None, necessary | The list of sources: `name={selector}`, with a semicolon between them |
| `max_age_minutes` | None | The maximum age of the newest line. Without it, the evidence shows the age but does not judge it, and `sources_stale` is empty. |
| `window_minutes` | 60 | A source with no line in this time is not arriving. From 1 to 1440. |
| `search_hours` | 24 | How far back to look for the newest line. From 1 to 720. |
| `quiet_sources` | None | Sources that can be silent. See below. |

- **Names.** Use letters, numbers, `.`, `_` and `-`. Use each name one time.
- **Filters.** After a selector, you can add line filters, for example `|= "health check"`. Other Loki functions are not possible. An entry cannot contain a semicolon.
- **One Loki, and one tenant, for each run.**

### Sources that are often silent

Some tools write a log line only when something happens. For these, silence is correct, but it can also mean that the collection is broken. To see the difference, add a second source that always writes, such as a regular health line from the same tool. Then connect the two:

```text
expected_sources: falco={namespace="falco"}; falco_heartbeat={namespace="falco"} |= "TEXT OF THE HEALTH LINE"
quiet_sources: falco:falco_heartbeat
```

The fetcher then judges `falco` by its heartbeat. If a quiet source has no heartbeat, `all_expected_sources_ingesting` is empty, because the answer is unknown.

## Change the token

Make a new token in the proxy, put it in `.env`, and run the fetcher. Then delete the old token.

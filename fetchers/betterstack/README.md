# Collect compliance evidence from Better Stack

This fetcher reads your public Better Stack status page. It shows how available your service was, and which incidents you published. It only reads.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Better Stack.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the page](#test-the-page) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| How available was each part of the service, and which incidents were published? | `betterstack_public_status_page` | `EVD-BETTERSTACK-PUBLIC-STATUS-PAGE` | CNA-OFA |

For every setting, see the [full list](REFERENCE.md).

## Before you start

- **A public status page** that Better Stack hosts, for example `https://status.example.com`.
- **Network access** from the computer that runs the fetchers to that page, on port 443.

## Create access

You do not need an account, a token or an administrator. The fetcher reads what any visitor can see.

A status page that needs a password or a sign-in does not work.

## Test the page

Add `/index.json` to the address of your status page, and open it in a private browser window. For example, open `https://status.example.com/index.json`.

| Result | Cause and fix |
|---|---|
| A page of text that starts with `{"data"` | The page works. |
| A sign-in or password page | The status page is not public. Make it public in Better Stack. |
| `404`, or an ordinary web page | The address is wrong, or Better Stack does not host this page. |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `betterstack`, press `enter`, and select the fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter:
   - **name**: a short label, for example `main`. It becomes part of the file name.
   - **status_page_url**: the address of the page, for example `https://status.example.com`.
5. Select **Save**, then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new public     # skip this if you have the manifest
paramify manifest add betterstack_public_status_page -f public
paramify manifest add-target betterstack_public_status_page name=main status_page_url=https://status.example.com -f public
paramify run manifests/public.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- For more than one status page, add one target for each, with different names.
- The availability is the number that Better Stack shows on the page. It counts only full downtime. It does not count degraded service or maintenance. The daily history of each component is also in the evidence.
- The evidence shows what you published. It does not show how Better Stack monitors the service, or how often.

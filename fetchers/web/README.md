# Web

These fetchers read public web pages. They show that you publish a policy, legal terms, or a way to report a vulnerability. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to public web pages.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the page](#test-the-page) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| What did this public page say, and when? | `web_page_text` | `EVD-WEB-PAGE-TEXT` | None set |
| Can people report a vulnerability to you, and is the policy published? | `web_vulnerability_disclosure` | `EVD-WEB-VULNERABILITY-DISCLOSURE` | None set |

No KSI is set, because it depends on the page that you choose. For every setting, see the [full list](REFERENCE.md).

## Before you start

- **The address of the page.** For `web_vulnerability_disclosure`, this is your site's `security.txt` file, usually `https://example.com/.well-known/security.txt`. It is a standard file that tells people how to report a vulnerability ([securitytxt.org](https://securitytxt.org/)).
- **Network access** from the computer that runs the fetchers to that page.

## Create access

You do not need an account, a token or an administrator. The fetchers read what any visitor can see.

A page that needs a sign-in does not work.

## Test the page

Open the address in a private browser window. If you see the text without a sign-in, the page is public.

A page can look correct in a browser and still fail, because the fetcher does not run JavaScript. The run shows this:

| Message | Cause and fix |
|---|---|
| `returned HTTP 404` | The address is wrong. For `security.txt`, your site does not publish the file. Ask the web team to add it. |
| `returned HTTP 403` | The site blocks automated visitors. Ask the web team to allow this computer. |
| The page has no text | The page makes its text with JavaScript. Use another page or a plain HTML version. |
| `failed TLS verification` | The certificate of the site is wrong or expired, or a proxy in your network replaces it. |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `web_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter:
   - **name**: a short label, for example `terms`. It becomes part of the file name.
   - **url** for `web_page_text`, or **security_txt_url** for `web_vulnerability_disclosure`: the address of the page.
5. Select **Save**, then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new public     # skip this if you have the manifest
paramify manifest add web_page_text -f public
paramify manifest add-target web_page_text name=terms url=https://www.example.com/legal/terms -f public
paramify manifest add web_vulnerability_disclosure -f public
paramify manifest add-target web_vulnerability_disclosure name=main security_txt_url=https://www.example.com -f public
paramify run manifests/public.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- Add one target for each page, with different names.
- `web_page_text` reads HTML, JSON and plain text up to 5 MB. It does not read a PDF.
- To see if a page changed between two runs, compare `text_sha256` in the evidence.
- `web_page_text` shows what the page said at that time. It does not show that a customer signed that version.
- `web_vulnerability_disclosure` also reads the policy and the encryption key that `security.txt` links to. A missing or expired field does not fail the run. Read the evidence to find it.
- `web_vulnerability_disclosure` does not show that a person reads the reports.

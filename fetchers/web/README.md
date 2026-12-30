# Collect compliance evidence from public web pages

Two of these fetchers read public web pages. They show that you publish a policy, legal terms, or a way to report a vulnerability. The third one asks Qualys SSL Labs to scan the encryption (TLS) of your public hosts.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to public web pages and hosts.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the page](#test-the-page) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| What did this public page say, and when? | `web_page_text` | `EVD-WEB-PAGE-TEXT` | None set |
| Can people report a vulnerability to you, and is the policy published? | `web_vulnerability_disclosure` | `EVD-WEB-VULNERABILITY-DISCLOSURE` | None set |
| Is the encryption of your public hosts strong? | `web_tls_scan` | `EVD-WEB-TLS-SCAN` | SVC-SIN |

The two page fetchers have no KSI, because it depends on the page that you choose. For every setting, see the [full list](REFERENCE.md).

## Before you start

- **The address of the page.** For `web_vulnerability_disclosure`, this is your site's `security.txt` file, usually `https://example.com/.well-known/security.txt`. It is a standard file that tells people how to report a vulnerability ([securitytxt.org](https://securitytxt.org/)).
- **Network access** from the computer that runs the fetchers to that page. For `web_tls_scan`, it is to `api.ssllabs.com`.
- **For `web_tls_scan`: the host names, and permission from their owner to scan them.** Qualys must be able to reach each host from the internet. Read [the Qualys terms](tls_scan/README.md#qualys-ssl-labs-terms-of-use) first. They do not allow commercial use without permission from Qualys, and Qualys gets the host names, your email address and the results.

## Create access

**For the two page fetchers,** you do not need an account, a token or an administrator. They read what any visitor can see. A page that needs a sign-in does not work.

**For `web_tls_scan`,** register an email address with Qualys SSL Labs one time. It is not a password. Use a work address, because Qualys does not accept services such as Gmail, Yahoo or Hotmail. Change the four values, then run:

```bash
curl https://api.ssllabs.com/api/v4/register --header 'Content-Type: application/json' \
  --data '{"firstName": "Pat", "lastName": "Lee", "email": "pat@your-org.com", "organization": "Your Org"}'
```

Qualys docs: [Register for the API](https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md)

## Test the page

Open the address in a private browser window. If you see the text without a sign-in, the page is public.

A page can look correct in a browser and still fail, because the fetcher does not run JavaScript. The run shows this:

| Message | Cause and fix |
|---|---|
| `returned HTTP 404` | The address is wrong. For `security.txt`, your site does not publish the file. Ask the web team to add it. |
| `returned HTTP 403` | The site blocks automated visitors. Ask the web team to allow this computer. |
| The page has no text | The page makes its text with JavaScript. Use another page or a plain HTML version. |
| `failed TLS verification` | The certificate of the site is wrong or expired, or a proxy in your network replaces it. |

For `web_tls_scan`, open `https://api.ssllabs.com/api/v4/info` in a browser. If you see text that starts with `{`, you can connect to the service. This does not test your email address. The first run tests it.

## Add it and run it

**In the TUI: the page fetchers**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `web_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter:
   - **name**: a short label, for example `terms`. It becomes part of the file name.
   - **url** for `web_page_text`, or **security_txt_url** for `web_vulnerability_disclosure`: the address of the page.
5. Select **Save**, then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**In the TUI: `web_tls_scan`**

1. Add it as in steps 1 to 3 above. It has no targets.
2. Press `e` to edit it. In **hosts**, enter the host names with a comma between them, for example `app.example.com,www.example.com`. Press `ctrl+s` to save.
3. Press `E`, then `enter`, to add `WEB_TLS_SCAN_EMAIL` to `.env`. Close the TUI and [enter the email address](../../docs/getting_started.md#5-enter-the-credentials) that you registered.
4. Open the TUI again. Press `2`, then `ctrl+r` to run. A scan of one host can take some minutes.

**With commands**

```bash
paramify manifest new public     # skip this if you have the manifest
paramify manifest add web_page_text -f public
paramify manifest add-target web_page_text name=terms url=https://www.example.com/legal/terms -f public
paramify manifest add web_vulnerability_disclosure -f public
paramify manifest add-target web_vulnerability_disclosure name=main security_txt_url=https://www.example.com -f public
paramify manifest add web_tls_scan -f public
paramify manifest set-secret web_tls_scan email WEB_TLS_SCAN_EMAIL -f public
paramify manifest set-config web_tls_scan "hosts=app.example.com,www.example.com" -f public
paramify env -m public --write   # then enter the email address in .env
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
- `web_tls_scan` scans one host at a time and stops after about 28 minutes. If you have many hosts, a run can fail before it scans all of them. Use a shorter list.
- `web_tls_scan` fails when it cannot scan a host or one of its addresses. A low grade does not fail the run. Read `all_hosts_pass` in the evidence.
- For more about `web_tls_scan`, see [its page](tls_scan/README.md).

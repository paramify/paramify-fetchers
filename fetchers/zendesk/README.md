# Collect compliance evidence from Zendesk

This fetcher reads one section of your public Zendesk Help Center. It shows that you publish guidance for customers, such as a secure configuration guide, and how recent it is. It only reads.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Zendesk.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the page](#test-the-page) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which articles does this section publish, when did they change, and can anyone read them? | `zendesk_help_center_section` | `EVD-ZENDESK-HELP-CENTER-SECTION` | None set |

No KSI is set, because it depends on the section that you choose. For every setting, see the [full list](REFERENCE.md).

## Before you start

- **A public Help Center section** with the articles that you want as evidence.
- **Network access** from the computer that runs the fetchers to your Help Center, on port 443.

## Create access

You do not need an account, a token or an administrator. The fetcher reads what any visitor can see. It does not read tickets or customer data.

An article that only signed-in users can see is not in the evidence. To include it, change who can see it in Zendesk.

## Test the page

1. Open your Help Center in a private browser window, and do not sign in.
2. Open the section. Make sure that you see all the articles that you expect.
3. Copy the address. It has `/sections/` and a number in it, for example `https://support.example.com/hc/en-us/sections/123456789-Secure-Configuration`.

| Problem | Cause and fix |
|---|---|
| Zendesk asks you to sign in | The section or the Help Center is not public. |
| An article is missing | It is a draft, or only signed-in users can see it. |
| The address has `/categories/` or `/articles/` in it | This is not a section. Open the section that has the article. |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `zendesk`, press `enter`, and select the fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter:
   - **name**: a short label, for example `secure-config`. It becomes part of the file name.
   - **section_url**: the address that you copied.
5. Select **Save**, then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new public     # skip this if you have the manifest
paramify manifest add zendesk_help_center_section -f public
paramify manifest add-target zendesk_help_center_section name=secure-config \
  section_url=https://support.example.com/hc/en-us/sections/123456789-Secure-Configuration -f public
paramify run manifests/public.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- Add one target for each section, with different names.
- In the evidence, `all_articles_public` is `true` when every article opens without a sign-in. It is `null` when the section is empty, or when a bot check stopped the fetcher from opening a page. `null` does not mean that an article is private.
- An empty section does not fail the run. It gives `article_count: 0`.
- The evidence shows that the guidance is published. It does not show that the guidance is correct or complete.

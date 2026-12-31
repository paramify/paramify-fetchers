# Writing a platform page

Each platform has one page, `fetchers/<platform>/README.md`. It takes a customer from nothing to a first run. Every page has the same sections in the same order, so a person who knows one page can use them all.

**The reader** is a GRC professional who can paste a command, but does not write code. This person is often not the administrator of the platform. For good examples, see [Okta](../fetchers/okta/README.md) (one token), [AWS](../fetchers/aws/README.md) (more than one way to sign in) and [Splunk](../fetchers/splunk/README.md) (targets).

## The sections

| Section | What it must do |
|---|---|
| **What you get** | Give each fetcher as a question that it answers, with its evidence set and KSIs. For a large platform, give good first choices. |
| **Before you start** | Say who must help, which tools to install, and what network access is necessary. |
| **Create access** | Start with a note to the administrator, because the reader sends them this section. Give the smallest permissions that work, and the reason for each one. Number the steps. Say what to send back, and how to send a secret safely. |
| **Test the …** | Give one command that proves the credential, and a table of errors with their causes. |
| **Add it and run it** | Give the TUI steps first, then the same steps with commands. |
| **Settings** | Give only the settings that a person must think about. Then link to `REFERENCE.md` for the full list. |

After these, add a section about how to change the credential, and the known limits. Put details for developers, and long descriptions of failures, on a separate page.

## The template

Copy this into a new page. Replace each `<…>`.

```markdown
# Collect compliance evidence from <Platform>

<What these fetchers read, and what that shows.> They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to <Platform>.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings](#settings) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| <Question?> | `<platform>_<name>` | `EVD-<…>` | <IAM-ELP> |

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **<The administrator role>** to create the access. This is often not you, so the next section is written for that person.
- **Network access** from the computer that runs the fetchers to <address and port>.

## Create access

> **For the <Platform> administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need <the credential> that can only read. The fetchers do not change anything in <Platform>.

### 1. <First step>

### <Last step>. Send back <n> things

- **The token.** Share it through your password manager, not by email or chat.

## Test the token

| Result | Cause and fix |
|---|---|

## Add it and run it

**In the TUI**

**With commands**

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings

## Change the token
```

## What CI checks

`tests/test_docs.py` fails when:

- a link to a file or a heading in this repository does not resolve
- a platform has no page, or the **On this page** line does not link to each section in order. The headings can have other names.
- a table row gives a fetcher the wrong evidence set or KSIs
- a platform page, or a guide in `docs/`, is not in the [documentation index](README.md). Add a line for it.

`tests/docs_page_baseline.txt` lists the pages from before this standard. When you bring a page up to the standard, remove its line. Do not add a line.

CI cannot check if the steps are correct. Do them on a real account, or say in the pull request which steps you did not do.

## The full list of fetchers and settings

`fetchers/<platform>/REFERENCE.md` is generated from the `fetcher.yaml` and category files. Do not edit it. The [weekly release](releasing_guide.md) updates it, so a fetcher pull request does not have to. CI does not fail when the file is behind, or when a new platform does not have one yet. To see the result of a change now, run:

```bash
python tools/gen_platform_reference.py
```

# Get started: from install to evidence in Paramify

This guide takes you from a new computer to your first evidence in Paramify. You do not need to know Python or YAML. You type a few commands, then you work in a terminal screen with menus.

You do these steps:

1. [Install the fetchers](#1-install)
2. [Try the demo](#2-try-the-demo)
3. [Get your credentials](#3-get-your-credentials)
4. [Choose your fetchers](#4-choose-your-fetchers)
5. [Enter the credentials](#5-enter-the-credentials)
6. [Collect the evidence](#6-collect-the-evidence)
7. [Upload to Paramify](#7-upload-to-paramify)
8. [Run it on a schedule](#8-run-it-on-a-schedule)

To use only commands, do steps 1 to 3, then go to [The same steps with commands](#the-same-steps-with-commands).

The examples use Okta. The steps are the same for the other platforms, but some also need [targets](#fetchers-that-need-targets).

**You need:**

- A Mac or Linux computer. On Windows, use [WSL](https://learn.microsoft.com/en-us/windows/wsl/install).
- git, and Python 3.11 or later. If one is missing, the install script tells you how to get it.
- A Paramify account that can create API keys, or a person who can create a key for you.
- For each platform, a person who can create read-only access. This is often the platform's administrator, not you.

## Words to know

| Word | What it means |
|---|---|
| **Fetcher** | A small script that asks one platform one question, for example "Which users have phishing-resistant MFA?" It only reads. It does not change the platform. |
| **Evidence set** | The place in Paramify that holds one kind of evidence. Each evidence fetcher sends its results to one evidence set. |
| **Manifest** | Your list of fetchers to run, with their settings. It is a file in the `manifests` folder. The TUI writes it for you. |
| **Target** | One thing that a fetcher reads, for example one GitLab project or one AWS account. Some fetchers need a list of targets. |
| **Environment variable** | A named value that a program reads when it starts, for example `OKTA_API_TOKEN`. The fetchers get their credentials this way, so a manifest never contains a password or token. |
| **TUI** | The terminal screen that you open with `paramify tui`. |

## 1. Install

Open a terminal. On a Mac, this is the **Terminal** app. Paste this command and press `enter`:

```bash
curl -fsSL https://raw.githubusercontent.com/paramify/paramify-fetchers/main/install.sh | bash
```

The script puts the fetchers in a `paramify-fetchers` folder in your home folder. It takes a minute or two. It can ask two questions:

- **Add ~/.local/bin to your PATH?** Answer yes. Then the `paramify` command works in each new terminal.
- **Open the paramify TUI now?** Answer no for now.

Open a new terminal window, then go to the folder. Do this each time that you open a terminal to work with the fetchers:

```bash
cd ~/paramify-fetchers
```

If the install stops with an error, see [Install troubleshooting](install_guide.md#troubleshooting).

## 2. Try the demo

The demo makes sample evidence. It needs no credentials and sends nothing to Paramify.

```bash
paramify run examples/demo.yaml
paramify evidence evidence/run-*/demo_hello.json
```

The first command shows `[OK]` for `demo_hello`. It also notes that no Paramify API token is set. That is correct for now. The second command shows the evidence file. It works only if you ran the demo one time. If both work, your install is correct.

## 3. Get your credentials

You need one credential for each platform, and one for Paramify.

**For the platform:** open its page from [Supported services](../README.md#supported-services). For Okta, this is the [Okta page](../fetchers/okta/README.md). The page tells which access to create and which permissions it needs. If you are not the administrator of the platform, send the link to that person. Ask them to create read-only access, and to share the credential through your password manager. Do not send credentials by email or chat.

**For Paramify:** in Paramify, open **Settings** → **API Keys** and create a key. To follow this guide, give it these permissions:

| Permission | Why |
|---|---|
| View Evidences, Write Evidences | To upload the evidence |
| View Scripts, View Validators, View Solution Capabilities | To show the full status on the **Paramify** tab |
| View Stacks | To choose a stack by name, if your workspace uses stacks |

Copy the key immediately, because Paramify does not show it again. For more, see [Create a Paramify API Key](https://support.paramify.com/hc/en-us/articles/43292803890451-Create-a-Paramify-API-Key) and the [full permission list](../uploaders/paramify_evidence/README.md#paramify-api-key).

## 4. Choose your fetchers

Open the TUI:

```bash
paramify tui
```

Make a manifest:

1. Press `n`.
2. Type a name, for example `okta`. Then press `ctrl+s`.
3. The TUI asks for a Paramify stack. Press `enter` to continue without one. You can set it later.

The **Fetchers** tab opens. Add a fetcher:

1. Press `/` and type part of a name, for example `okta`.
2. Press `enter` to go to the list. Use `↑` and `↓` to select a fetcher. The right side shows what it collects, the credentials that it needs, and the evidence set that it sends to.
3. Press `a` to add the fetcher. It shows in the manifest at the bottom of the screen.

Start with one fetcher. When it works, add the others in the same way.

![The Fetchers tab: the catalog on the left, the selected Okta fetcher's details on the right, and the manifest below with one fetcher that needs two variables](img/getting_started/01-fetchers.png)

To find the fetchers for a specific KSI, see [Find the fetchers for a KSI](ksi_mapping_guide.md).

### Fetchers that need targets

If the **status** column says that the fetcher needs targets, press `tab` until the manifest list is active. Select the fetcher, then press `t`. Press `a` to add each target. The page of the platform tells what to enter.

## 5. Enter the credentials

The TUI lists the variables that have no value. It never shows or asks for the values. You type them in a file named `.env`, which stays on your computer.

1. Press `E` (capital E). The view shows each variable that your fetchers need.
2. Press `enter` on **Add blank lines to .env**. Then press `esc`.
3. Press `q` to close the TUI.
4. Open the file. On a Mac:

   ```bash
   open -e .env
   ```

   On Linux, use `nano .env`.
5. Find each name below in the file. Type its value directly after the `=`, with no spaces or quotes. Do not change the other lines. If you have no Paramify key yet, leave that line empty. Then save the file.

   ```text
   PARAMIFY_UPLOAD_API_TOKEN=your-paramify-key
   OKTA_API_TOKEN=your-okta-token
   OKTA_ORG_URL=https://your-org.okta.com
   ```

![The environment view: OKTA_API_TOKEN and OKTA_ORG_URL are needed to run, and PARAMIFY_UPLOAD_API_TOKEN is needed to upload](img/getting_started/02-environment.png)

If you do not use `app.paramify.com`, also set `PARAMIFY_API_BASE_URL` to the address of your Paramify, for example `https://your-instance.paramify.com/api/v0`.

Now check the setup:

```bash
paramify doctor manifests/okta.yaml
```

Each line that starts with ❌ is something to fix, for example a missing tool or an empty variable. There is one exception: without a Paramify key, you can still collect evidence, but you cannot upload it.

> **Caution:** The `.env` file contains your credentials. Do not share it, and do not copy it to a shared folder. It is for work on your own computer. For scheduled runs, use a [secret manager](#8-run-it-on-a-schedule).

## 6. Collect the evidence

Open the TUI again with `paramify tui`. Select your manifest and press `enter`.

1. Press `2` for the **Run** tab, then `ctrl+r`. Each fetcher shows `OK` when it completes.
2. Press `3` for the **Evidence** tab. The newest run is first.
3. Press `enter` to go to the files of the run, then `enter` again to open a file. Press `esc` to close it.

Read the evidence before you upload it. Make sure that it is from the correct account, and that it contains nothing that you do not want in Paramify. Ask if the numbers are possible. For example, zero administrators is not a real answer. It means that the fetcher could not see them. Until you upload, the files stay in the `evidence` folder on your computer.

If a fetcher fails, the log on the **Run** tab gives the reason. A `401` or `403` usually means that the credential is wrong or that it lacks a permission. Compare it with the page of the platform.

## 7. Upload to Paramify

> **Caution:** By default, Paramify approves the evidence when you upload it, and no person reviews it. To make a person review it first, set the [approval mode](uploader_guide.md#approval-mode) to `MANUAL` before you collect. On the **Fetchers** tab, select the fetcher in the manifest list and press `e`. Press `ctrl+s` to save. There is no command for this setting. Without the TUI, add it to the manifest file as the linked guide shows.

1. Press `5` for the **Paramify** tab.
2. Press `u`. This key works only when `PARAMIFY_UPLOAD_API_TOKEN` has a value. The TUI shows a plan: each file, and the evidence set that it goes to. It has changed nothing yet.
3. Read the plan and the address in the question at the bottom. Then select **Yes** to upload.

If an evidence set does not exist, the upload makes it. If you upload the same run again, nothing is sent twice.

To see the result, open the evidence set in Paramify. The reference ID, for example `EVD-OKTA-KSI-IAM-01`, is in the **sends to** column of the **Fetchers** tab.

If the plan says that an evidence set has several channels, set the **stack** on the **Fetchers** tab. Then collect and upload again. For other problems, see [Upload troubleshooting](uploader_guide.md#troubleshooting).

**Next, in Paramify:** link the evidence set to the solution capabilities that it supports. You can also [add validators](validators_guide.md), which test each new upload.

## 8. Run it on a schedule

When the evidence is correct, let it run by itself. This step is usually for the person who operates your servers. Send them these three things:

- Your manifest, for example `manifests/okta.yaml`. It contains no credentials.
- The list of variables to put in their secret manager. This command prints it, without the values:

  ```bash
  paramify env -m manifests/okta.yaml --json
  ```
- The [deployment guide](../deploy/README.md). It shows how to run the fetchers in a container on a schedule.

Also set **frequency** on the **Fetchers** tab to how often the manifest runs. Then Paramify knows when to expect new evidence. This setting does not start a run by itself.

## The same steps with commands

The TUI and the commands do the same work. Use the commands for scripts, or if you prefer them. After you add a fetcher, `not yet runnable` is normal. It lists what you must still set.

| Step | TUI | Command |
|---|---|---|
| Make a manifest | `n` | `paramify manifest new okta` |
| See the fetchers | `/` | `paramify catalog` |
| See what one fetcher needs | Select it | `paramify describe okta_phishing_resistant_mfa` |
| Add a fetcher | `a` | `paramify manifest add okta_phishing_resistant_mfa -f okta` |
| Connect its credentials. Do this for each fetcher. | Automatic | `paramify manifest set-secret okta_phishing_resistant_mfa api_token OKTA_API_TOKEN -f okta`<br>`paramify manifest set-secret okta_phishing_resistant_mfa org_url OKTA_ORG_URL -f okta` |
| Change a setting | `e` | `paramify manifest set-config <fetcher> <setting>=<value> -f okta` |
| Choose the stack | **stack** | `paramify manifest set-stack manifests/okta.yaml <stack>` |
| Add the variables to `.env` | `E` | `paramify env -m manifests/okta.yaml --write` |
| Collect | `2`, then `ctrl+r` | `paramify run manifests/okta.yaml` |
| List the runs | `3` | `paramify runs` |
| Read an evidence file | `enter` | `paramify evidence evidence/run-<run>/okta_phishing_resistant_mfa.json`, with a run from the list |
| Preview the upload. This needs your Paramify key. | `5`, then `u` | `paramify upload -f manifests/okta.yaml --plan` |
| Upload | Select **Yes** | `paramify upload -f manifests/okta.yaml` |

## Read next

- [The terminal UI](tui_guide.md): each tab and its keys
- [The `paramify` CLI](cli_guide.md): each command
- [Upload a run](uploader_guide.md): stacks, channels, approval and frequency
- [All documentation](README.md)

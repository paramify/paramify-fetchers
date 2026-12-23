# Using the terminal UI with `paramify tui`

The TUI does the same work as the `paramify` CLI, from one screen. You can find
fetchers, build a manifest, run it, read the evidence, choose validators, and
send the results to Paramify. The TUI and the CLI use the same code
(`framework.api`), so they give the same results.

This guide explains each tab and its keys. For each task in full, read the
guide for that task. This guide links to them.

## Start the TUI

```bash
paramify tui                                # open the welcome screen
paramify tui --manifest manifests/prod.yaml # open this manifest directly
paramify tui --at ~/paramify-fetchers       # use the repo at this path
paramify tui --practice                     # start with a practice run
paramify tui --theme light                  # use the light colors
TEXTUAL_ANIMATIONS=none paramify tui        # turn the motion off
```

The TUI reads the `.env` at the repo root, as `paramify run` and
`paramify upload` do. A variable that you export wins over the `.env` value.

The TUI does not connect to Paramify when it starts. It reads your workspace
only when you ask for it: on the **Paramify** tab, in the **Validators** view,
with **Find my tools with a Paramify API token**, or in a list of workspace
items.

## The welcome screen

The welcome screen lists the manifests in the repo: the `.yaml` files in
`manifests/`, and `manifest.yaml` at the repo root. It also checks the repo,
the fetcher catalog, the manifests and the uploader.

A new clone has no manifests. Press `enter` to make one. Press `t` to try the
TUI first (see [The practice run](#the-practice-run)).

| Key | What it does |
|---|---|
| `enter` | Open the selected manifest, or make one if there are none |
| `n` | Make a new manifest |
| `t` | Try it with sample data |
| `d` | Delete the selected manifest (it asks first) |
| `q` | Quit |

`n` asks for the manifest name. If you have an API token, it then asks for the
Paramify stack that its uploads go to. Press `esc` to skip the stack. You can
set it later on the **Set up** tab, under **Upload settings**.

## The practice run

The practice run shows the full process without an account. It uses the same
screens, with the data of a company that does not exist. A panel below the header
tells you what to do next. The eight steps are: add a tool, pick what to
collect, save a credential, run, correct a failure, send the scripts, add the
validators, and upload. One validator fails on purpose, to show what a finding
looks like.

| Key | What it does |
|---|---|
| `g` | Do the step for you. At the end, set up your own manifest |
| `q` | Leave the practice run |

The practice run does not read your `.env`, your manifests or your environment
variables, and it does not connect to a network. It works in a temporary folder
and deletes it at the end. Account checks, updates and scan reports are not part
of it.

## How to move

You need few keys. They do the same thing on every tab.

| Key | What it does |
|---|---|
| `↑` `↓` `←` `→` | Move |
| `enter` | Open or change the line that you are on |
| `space` | Tick or untick a line |
| `esc` | Go back, or leave a text field |
| `ctrl+r` | Run the manifest, from any tab |
| `1` to `4` | Go to a tab: Set up, Run, Results, Paramify |
| `[` `]` | Change the view on the **Results** and **Paramify** tabs |
| `/` | Browse all fetchers, or find one by tool, name or description. On the **Paramify** tab, filter the rows. |
| `?` | List all the actions that work where you are |
| `q` | Quit |

Some actions also have a letter key. You do not have to learn these keys: press
`?` to see each action with its key. When a text field has focus, it takes all
typed letters, so press `esc` first.

## 1 · Set up

The left side lists the tools that you use. A green dot means that the tool is
ready to run. The right side is the page of the selected tool.

Each change saves the manifest immediately. The TUI also adds a line to `.env`
for each variable that the manifest needs. It does not change a line that has a
value.

There are three ways to choose what to collect: pick your tools, let Paramify
find them, or browse all the fetchers.

### Add a tool

Select **Add a tool**, tick the tools that you use, and press `enter`.

If your system is in Paramify, select **Find my tools with a Paramify API
token**. The TUI reads the components in your workspace and ticks the tools
that have fetchers. It also shows how many components have no fetchers yet. The
CLI equivalent is `paramify tools`.

### Browse all fetchers

Select **Browse all fetchers**, or press `/` on any tab except **Paramify**. The
left side lists every fetcher, by tool. The right side shows the details of the
selected fetcher:

- what it collects, and what it needs
- the evidence set and the FedRAMP 20x KSIs
- how it collects, which includes the permissions that it uses
- its settings, and sample evidence.

Type a tool, a name or a word from the description to filter the list. Press
`↓` to go back to the list, and `space` to tick or untick a fetcher. Press `→`
to scroll the details. Press `enter` to go to the page of the fetcher. If the
fetcher is not ticked, `enter` also ticks it.

To read about one fetcher on the page of a tool, press `i`. The CLI equivalent
is `paramify describe`.

### Sign in

Select a credential and paste it. The field hides a secret value. The TUI saves
the value in `.env` at the repo root, and the manifest keeps only the name of
the variable. If the variable already has a value, the TUI asks before it
replaces the value.

A variable that you export in your shell wins over `.env`. If the two values
are different, the TUI tells you.

### What to read

Enter an account, organization or project one time. Every fetcher of the tool
uses it. To read more than one, add another line.

To use a different value for one fetcher, select the fetcher and change the
value on its page. The page then shows **only here**. To go back, select **Use
the tool's values again**.

### What to collect

Tick the fetchers that you want. A fetcher that needs one more value shows what
it needs.

For AWS, the TUI can find what applies to your account. Select **Check what you
use in AWS**. The check takes about a minute, only reads, and keeps nothing.
Then:

- **3 in use**: the account has three resources that this fetcher reads.
- **couldn't check**: your sign-in cannot read this resource type. The fetcher
  is ticked, because the account may use it.
- **nothing here**: the account has none. The fetcher is at the end of the list
  and is not ticked. You can tick it.
- No text: the fetcher reads the account itself, for example its password
  policy. It always applies.

If you ticked fetchers before the check, the check does not tick or untick
anything. It adds a line that ticks the others for you. The CLI equivalent is
`paramify applies aws`.

### The page of one fetcher

Press `enter` on a ticked fetcher to open its page. It shows the values, the
evidence set, and the upload settings for this fetcher only. For a scan-report
fetcher, select **Paramify assessment** to choose where its report goes
([pipelines guide](pipelines_guide.md#2-point-it-at-an-assessment)). For a
pipeline fetcher, select **Show the pipeline preset**
([pipeline fetchers guide](pipeline_fetchers_guide.md)).

### Upload settings

**Upload settings** is the last line on the left. It holds the settings of the
whole manifest:

| Setting | What it sets | Read more |
|---|---|---|
| **API token** | The Paramify API token, and the address if you do not use `app.paramify.com` | [API key permissions](../uploaders/paramify_evidence/README.md) |
| **Stack** | The Paramify stack that uploads go to | [Choose the stack](uploader_guide.md#choose-the-stack-in-the-manifest) |
| **Owner** | The owner whose channel uploads use, when a stack has one channel for each owner | [Owner](uploader_guide.md#owner) |
| **How often** | How often Paramify expects new evidence. It does not schedule runs. | [Frequency](uploader_guide.md#set-the-collection-frequency) |
| **Evidence folder** | The directory that runs write to | [Run manifest guide](run_manifest_guide.md#1-start-a-manifest) |

## 2 · Run

Press `ctrl+r` on any tab to run the manifest. The tab lists the results by
tool, with the failures first.

- If a tool still needs a value, the run does not start. The tab names each
  tool and what it needs. Press `enter` on a tool to go to its page, or select
  **Run what's ready** to run the others.
- After the run, select **Upload** to send the results to Paramify. If there is
  no API token, the TUI asks for it.
- To run only the failures again, select **Run the failed ones again**. This
  makes a new run directory, which has its own upload line.

The TUI cannot stop a run. Each fetcher stops at its timeout.

### Find why a fetcher failed

Press `enter` on a result. The window says what happened and how to fix it, and
shows the error. From there you can run the fetcher again, change its settings,
ask Claude about it, or read its full log.

The `_run_metadata.json` file in the run directory has the same error for each
fetcher. The runner removes the secret values from it.

## 3 · Results

This tab has two views: **Evidence** and **Validators**.

### Evidence

The left side lists the runs in the evidence folder, with the newest first. The
right side lists the files of the selected run, by tool. Press `enter` on a file
to open it.

An evidence file opens with its envelope: the metadata, the evidence set and
the payload. For each field, see the [envelope guide](envelope_guide.md). A scan
report opens as a preview of its rows.

### Validators β

This view sets which validators each fetcher tracks. The left list shows the
fetchers in the manifest. The right list shows the validators for the selected
fetcher, in a Paramify section and a community section. Each validator shows its
latest result in Paramify.

Press `space` to track or untrack a validator, `enter` to open the validator
window, and `a` to set the fetcher back to its default validators.

By default, an entry tracks every Paramify-made validator for its evidence set.
Your first change writes the exact list to the entry's `validators:`. If you
untrack a validator, the status counts stop including it. The TUI does not
remove it from Paramify. Read
[choosing validators](run_manifest_guide.md#choose-the-validators-each-fetcher-tracks).

### The validator window

The validator window shows:

- the validator's latest result in Paramify
- a test of the validator on your latest run
- the regex, the rules, the evidence sets and the file

| Key | What it does |
|---|---|
| `t` | Test the validator on your latest run again |
| `a` | Ask Claude why the validator fails, and for a fix (see below) |
| `c` | Copy the report that Ask Claude sends: the validator, the evidence it read, and the result |
| `w` | Write Claude's fix to the validator file (it asks first) |
| `space` | Track or untrack the validator |
| `esc` or `q` | Close the window. While Claude works, `esc` stops Claude. |

> **Note:** `a` has two meanings. In the view, `a` sets the defaults. In the
> window, `a` asks Claude.

The test runs the regex with Node, because Paramify runs validators as
JavaScript. If Node is not installed, the window tells you to install it
(`brew install node`).

**Ask Claude** needs the `claude` command (Claude Code) on your `PATH`. Before
the first request in a session, the window shows what it will send and asks
you. The TUI tests Claude's fix on your run before it shows the fix. `w`
appears only for a fix that passes on every file. To turn off Ask Claude, set
`PARAMIFY_ASK_CLAUDE=0`. Without Claude Code, use `c` and paste the report into
a different tool.

After `w`, send the fix to Paramify with `v` on the **Paramify** tab.

## 4 · Paramify

The **Paramify** tab shows what Paramify has for each evidence fetcher in the
manifest. It needs `PARAMIFY_API_TOKEN` or `PARAMIFY_UPLOAD_API_TOKEN`. For
the permissions that each feature needs, see the
[API key permissions](../uploaders/paramify_evidence/README.md).

The tab has three views. Press `[` and `]` to change the view.

- **By fetcher:** one row for each fetcher, with its evidence set, script,
  validators, linked capabilities, artifacts, and if it is ready. Below the
  grid, the selected fetcher's evidence set and the capabilities that its
  validators prove.
- **By capability:** the solution capabilities, and the validator and evidence
  pairs that prove each one.
- **Scan reports:** see [Scan reports](#scan-reports-β).

Press `enter` to list the actions. If there is no API token, `enter` asks for
it.

| Action | Key |
|---|---|
| Upload the newest run that has evidence | `u` |
| Sync the fetcher scripts to their evidence sets | `s` |
| Sync the validators: make, pair and update them | `v` |
| Hide the fetchers that are ready, or show them again | `w` |
| Read the workspace again | `r` |

`u`, `s` and `v` each show a plan first, and change nothing until you confirm.
Only one of them can run at a time. Read
[upload a run](uploader_guide.md) and
[sync scripts and validators](uploader_guide.md#5-sync-scripts-and-validators-optional).

Paramify links validator and evidence pairs to capabilities. You make these
links in the Paramify app. The TUI shows them, but it does not make them.

### Scan reports β

This view sends scan reports into Paramify's assessment pipelines. It lists the
manifest's scan-report fetchers and the reports from the newest run. Press
`enter` to list the actions:

| Action | Key |
|---|---|
| Send the scan reports to their assessments' pipelines, and process them (it asks first) | `i` |
| Show the recent pipeline jobs. Press `enter` on a failed or queued job to retry or cancel it. | `j` |
| Close the current cycle of an assessment (it asks first) | `C` |
| Read the runs again | `r` |

> **Caution:** A closed cycle cannot open again. When a cycle closes, Paramify
> closes each open issue that the cycle did not see.

To choose the assessment for a scan-report fetcher, open the fetcher's page on
the **Set up** tab. Read the [pipelines guide](pipelines_guide.md).

## Updates

When a newer version is on your branch, the header shows a notice, for example
`↑ 2 new commits on main · press U`. Press `U` to open the update screen. It
shows the same plan as `paramify update`: the change in version, whether your
manifests still pass, which of your fetchers change, and what breaks.

Select **Apply** to update. If the update breaks something in your clone, the
TUI asks a second time. After the update, restart the TUI. Read the
[versioning guide](versioning_guide.md#update-with-paramify-update).

`u` also opens the update screen, except on the **Paramify** tab, where `u`
uploads.

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| A key does nothing | A text field has focus. Press `esc`, then press the key again. |
| The run does not start | A tool needs a value. The **Run** tab names it. Press `enter` on the tool. |
| **Check what you use in AWS** says that your login has expired | Sign in again with the command that it shows, then select the check again. |
| A saved credential has no effect | Your shell exports the same variable with a different value. Unset it, then start the TUI again. |
| The **Paramify** tab shows no data | There is no API token. Press `enter` to paste it. |
| The validator test says Node is not installed | Install Node (`brew install node`), then press `t`. |
| `a` in the validator window says Claude is not installed | Install Claude Code, or press `c` to copy the report. |
| After an update, the TUI shows old behavior | Restart the TUI. |

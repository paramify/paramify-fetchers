# TUI: set up by tool

Goal: a new user gets from an empty checkout to the first evidence quickly, without reading a guide.

## Why

A walkthrough on 2026-12-23 (clean install, one tool) found these dead ends:

- Enter in a form field did nothing.
- An empty manifest said "ready to run".
- Fetchers were added one at a time. After an add, nothing said what to do next.
- The entry form started with the names of environment variables, not with the values the user has.
- Targets were behind two keys, in a dialog on a dialog. Each fetcher needed the same target again.
- Tokens had to be typed into `.env` in another program.
- `ctrl+r` did nothing outside the Run tab.
- A failed run showed a cut-off reason. Enter on the row did nothing.

## What the user sees

Four tabs: **Set up**, **Run**, **Results**, **Paramify**.

**Set up** lists the user's tools on the left, each with "ready" or what it still needs. The right side is
one page for the selected tool: its credentials, what to read (accounts, organizations, projects) and
what to collect (a ticked list of fetchers).

- A credential is typed into a masked field and saved to `.env`. The value is never shown again, logged,
  or put in the manifest. The manifest keeps `${env:NAME}`.
- What to read is entered once for the tool. It goes to every ticked fetcher that takes those fields.
- A fetcher can have its own values. The page shows "only here" and can go back to the tool's values.
- `.env` gets its lines when a fetcher is added. Nothing already there changes.
- **Add a tool** can read a Paramify workspace and tick the tools it finds there, or the user picks by hand.
- **What to collect** starts with what applies. For a tool with a discovery fetcher, the list says what is
  in use. Otherwise the user picks. Adding a tool never ticks its whole category without a reason on screen.

**Run** groups results by tool. A failure gives the reason, a likely fix, and Run again.

**Results** holds Evidence and Validators. **Paramify** holds uploads, sets, and pipelines.

## Keys

arrows move, `enter` opens, `space` ticks, `esc` goes back, `ctrl+r` runs from anywhere, `/` searches,
`?` lists the actions that work here. The other letter keys keep working but are listed only under `?`.

## Rules

1. The manifest format does not change. CLI, containers and existing manifests work as before.
2. `.env`: names are only appended. An empty line may be filled. A value that is there is replaced only
   when the user types a new one into that field and confirms.
3. A value exported in the shell wins over `.env`, so the page says so when it hides a saved one.
4. Shared targets are worked out from the manifest each time. There is no second place that stores them.
5. A shared edit changes only the entries that follow the shared values. An entry with its own values stays.
6. Security services (GuardDuty, CloudTrail and similar) stay ticked when they are off: that is a finding.
7. The TUI talks only to `framework.api`.

## Approaches

- **A: one page with better forms.** Smallest change. Keeps one-fetcher-at-a-time setup, which is the slow part.
- **B: organized by tool (picked by Tate from mockups).** Matches how credentials and targets really work:
  outside AWS and Azure add-ons each tool has one set of credentials, and about 87% of fetchers share
  their tool's usual target fields.
- **C: a step-by-step wizard.** Good once, in the way afterwards.

## Not in scope

Telling "nothing there" apart from "failed" inside all 400+ fetchers; discovery for tools other than AWS,
KnowBe4 and Azure; storing secrets anywhere but `.env`.

## Order

1. Set up by tool. 2. Find my tools from Paramify. 3. Run tab. 4. Tick what applies. 5. Results and Paramify tabs.

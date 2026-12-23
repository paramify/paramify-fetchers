# Run tab: plan

**Goal:** Someone who has never seen the repo can start a run, understand a failure and send the evidence, with arrows and enter.

**Spec:** `docs/superpowers/specs/2026-12-23-tui-setup-by-tool-design.md` (project 3)

## Decisions

- One list, no buttons and no log panel. Actions ("Run everything", "Run the failed ones again", "Upload to Paramify") are lines in it.
- Before a run: each tool is ready, or says what it needs. Enter on a tool goes to it in Set up. ctrl+r with something missing doesn't start: it puts the cursor on "Run what's ready". This replaces the environment view (`E`); `paramify env` stays.
- Results are grouped by tool. When the run ends, failures come first in their tool and the cursor is on the first one, or on Upload when all is well.
- Enter on a result opens its card: what happened, the likely fix, the error as written, then Run again, Change its settings, Ask Claude, Full log.
- Running some again makes a new run folder. The page keeps every result on screen and offers an upload for each run folder, so no evidence is left behind unseen.
- `api.run` events also carry `entry` (the entry key), so a fetcher listed twice has two lines.

## Tasks

- [x] `entry` on run events; `EntryView.blocked`; `framework/run_failures.py` (from the z2e prototype). Tests.
- [x] `components/rows.py` (RowList and Row, shared with Set up); `run_state.py` (events to rows, no Textual); `run.py`; `run_result.py`. Tests.
- [x] `components/claude.py`: the Ask Claude stream, shared by the validator window and the result card.
- [x] Remove `EnvironmentModal` and what only it used.

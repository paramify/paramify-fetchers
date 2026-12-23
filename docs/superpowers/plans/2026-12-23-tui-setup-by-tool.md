# TUI Set Up By Tool Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Replace the Fetchers tab with a Set up tab organized by tool, then build find-my-tools, the Run tab, preselection and the Results/Paramify tabs on it.

**Architecture:** `framework/tool_setup.py` turns a manifest plus the catalog into one view per tool and writes shared edits back through the existing `api` mutators. `framework/envgen.py` gains one function that sets a value. The TUI pages under `framework/tui/screens/setup/` only draw that view.

**Tech Stack:** Python 3.11+, Textual 8, pytest.

**Spec:** `docs/superpowers/specs/2026-12-23-tui-setup-by-tool-design.md`

## Global Constraints

- The manifest format does not change; the TUI talks only to `framework.api`.
- Never print, log, notify or snapshot a credential value.
- `.env`: append names, fill empty lines, replace a value only with `replace=True`.
- Local commits only. No push, no PR.

## Review Focus

- A token with `#`, `$`, quotes, spaces or a trailing newline reads back exactly as typed.
- A saved token hidden by an exported one: the page says the shell's value is used.
- Two entries of one fetcher (`x`, `x#1`) are both kept and both editable.
- Entries whose targets differ: a shared edit leaves them alone.
- A `.env` that cannot be written: the value is not lost silently and the UI stays up.

### Task 1: Set a value in `.env`
Files: `framework/envgen.py`, `framework/api.py`, `tests/test_env_values.py`
Produces: `envgen.with_value(text, name, value, replace=False) -> str` (raises `ValueSet` when a different value is there); `api.save_secret(root, name, value, replace=False) -> dict` with `{"name", "path", "shell_wins"}`.
- [ ] Tests: round trip of awkward values through `envgen.assigned`; fills `NAME=` in place; uncomments `# NAME=`; appends; refuses to replace; CRLF kept; other lines byte-identical; new file is mode 0600; `os.environ` refreshed.
- [ ] Implement, run, commit.

### Task 2: The tool view
Files: `framework/tool_setup.py`, `framework/api.py`, `tests/test_tool_setup.py`
Produces: `view(manifest, category, fetchers, platforms, env_set) -> ToolView`; `add_fetchers(m, names, fetchers, platforms) -> list[str]`; `remove_fetchers(m, names)`; `set_shared_targets(m, category, targets, fetchers)`; `follow_shared(m, entry_key, ...)`; `project(values, descriptor) -> dict`.
- [ ] Tests: shared targets are projected and de-duplicated; a customized entry stays; a new fetcher gets the shared targets and secret names; needs list for GitHub/Okta/AWS; optional secrets are not needs.
- [ ] Implement, run, commit.

### Task 3: Split `manifest.py`, no behaviour change
Files: `framework/tui/screens/manifest.py` into `setup/entry_form.py`, `setup/upload_settings.py`, `setup/assessments.py`.
- [ ] Existing TUI tests pass unchanged; commit.

### Task 4: Set up tab
Files: `framework/tui/screens/setup/{page,tool_page,add_tool}.py`, `components/actions.py` (`?` menu), `modals.py` (enter in forms), `workspace.py`, styles, tests.
- [ ] Tests drive the real app: add a tool, type a token, add a target, tick fetchers, see "ready"; value never appears on screen; `ctrl+r` from Set up; `?` lists and runs actions.
- [ ] Remove `FetchersPage`, `CatalogPanel` and what only they used; port their tests; commit.

### Task 5: Small fixes from the walkthrough
`doctor` limited to a manifest's tools, `validators sync --pair-existing`, `botocore[crt]`, WSL and `--only` docs.

### Tasks 6-9
Find my tools; Run tab; preselection; Results and Paramify tabs. Each gets its own plan file when the task before it is done.

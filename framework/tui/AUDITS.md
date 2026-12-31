# Files read in full

Pull request reviews see changes, not whole files. So one TUI file at a time is
read from top to bottom. `python tools/quality.py audit` names the next one.

1. Read the whole file. Look for a screen that says something untrue, an error
   that nobody sees, and a write to the wrong place.
2. Reproduce each problem before you fix it. Fix what is serious.
3. Add a row here, newest last. List the small things you left.

| Date | File | Fixed | Left |
|---|---|---|---|
| 2026-12-28 | `framework/tui/screens/run.py` | #820: two entries of one fetcher shared a row; rows stayed on RUNNING after a run died; the bar could hide one failure | nothing |
| 2026-12-28 | `framework/tui/screens/pipelines.py` | #821: close cycle offered assessments the manifest never sends to and missed per-target ones; the banner stayed on "Closing…" after a failed close | two entries of one fetcher have the same name in the fetcher list |

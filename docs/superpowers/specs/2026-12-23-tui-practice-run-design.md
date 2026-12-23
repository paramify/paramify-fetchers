# Practice run in the TUI

**Why.** A new client should be able to see the whole loop (tool, credential, run, failure, scripts, validators, upload) before they have a
single credential.

**What.** The welcome screen offers "Try it with sample data" (`t`); `paramify tui --practice` starts it too. It never
starts by itself. The real screens run on a made-up company, and a panel under the header says what to do next. The panel
reads the real state, so a step is done when it is really done. `g` does the current step for you, `q` leaves. The end
offers **Set up mine**, which opens the new-manifest form.

**Approaches.** (A) A coach over the real screens. (B) A separate wizard. (C) A recorded tour. A was picked: people practise
on the screens they will use, and there is no second flow to maintain.

**How.**

- It is a separate process with its own environment (an allowlist, so no credential of yours is in it), started in a
  temporary workspace that the parent deletes. Nothing has to be restored afterwards, even after a crash.
- The workspace has the real catalog, but every fetcher script is replaced by a stub that writes made-up evidence. The
  real runner runs the stubs, so what the Run and Results tabs show is not simulated.
- Okta refuses the first token it sees and takes any other one. That is the failure to fix.
- Scripts and validators come before the upload: the scripts sync makes the evidence sets, and Paramify checks a file when
  it arrives. Okta has two made-up validators. One passes, and one finds the account without MFA, to show that a failed
  check is a finding and not a failed run.
- `pretend.py` answers for Paramify. What the practice run has no answer for says so. `tests/test_tui_practice.py` fails when the TUI
  uses an api function that nobody has decided about.
- As a last guard the process refuses every network connection.

**Not in it.** The account check, updates, scan reports, stacks and owners.

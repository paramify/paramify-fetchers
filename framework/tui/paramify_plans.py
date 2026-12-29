"""What a sync from the Paramify page would change, in the words the user confirms.

Plain functions from a preview's results to a question, so a test needs no
running app. The widget is screens/paramify.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from rich.text import Text

from framework.tui import palette
from framework.tui.words import agree, plural


@dataclass(frozen=True)
class Plan:
    """A question to confirm, or with nothing to change, the line that says so."""

    question: str | None = None
    done: Text = field(default_factory=Text)


def _first(keys: list) -> str:
    shown = ", ".join(keys[:3])
    return shown + (f" and {len(keys) - 3} more" if len(keys) > 3 else "")


def scripts_plan(counts: dict, failures: int, url: str) -> Plan:
    """`counts` is how many scripts to create and update, and how many drifted;
    `failures` is how many the preview could not plan."""
    create, update, drift = counts.get("create", 0), counts.get("update", 0), counts.get("drift", 0)
    if not create and not update:
        if failures:
            return Plan(done=Text(f"Scripts: the preview failed for {plural(failures, 'script')}, "
                                  "so nothing was synced.", style=palette.FAIL))
        return Plan(done=Text("Scripts: nothing to sync" + (f" ({drift} changed in Paramify, kept)" if drift else "") + ".",
                              style=palette.OK))
    kept = (f"\n\n{plural(drift, 'script')} changed in Paramify {agree(drift, 'stays as it is', 'stay as they are')}. "
            "`paramify scripts sync --force` overwrites them.") if drift else ""
    failed = (f"\n\nThe preview failed for {plural(failures, 'script')}; "
              "the log under the grid says why.") if failures else ""
    return Plan(question=f"Sync {plural(create + update, 'script')} to {url} "
                         f"({create} new, {update} updated) and pair each one with its evidence set?{kept}{failed}")


def _validator_steps(create: list, pair: list, update: list) -> list[str]:
    """One line for each kind of change the sync would make."""
    steps = []
    if create:
        steps.append(f"• Create {plural(len(create), 'validator')} and pair "
                     f"{agree(len(create), 'it', 'each one')} with {agree(len(create), 'its', 'their')} "
                     f"evidence sets: {_first(create)}.")
    if pair:
        pair_sets = sum(len(r["would_pair"]) for r in pair)
        steps.append(f"• Pair {plural(len(pair), 'validator')} already in Paramify with "
                     f"{plural(pair_sets, 'more evidence set')}: {_first([r['key'] for r in pair])}.")
    if update:
        steps.append(f"• Update {plural(len(update), 'validator')} to match your files: {_first(update)}. "
                     f"This replaces any edits made to {agree(len(update), 'it', 'them')} in Paramify.")
    return steps


def validators_plan(results: list, fetchers: list, url: str) -> Plan:
    """`results` are the preview's validators; `fetchers` are the status rows, which
    say which evidence sets don't exist yet."""
    failures = sum(r.get("outcome") == "error" for r in results)
    create = [r["key"] for r in results if r.get("outcome") == "would_create"]
    update = [r["key"] for r in results if r.get("outcome") == "would_update"]
    pair = [r for r in results if r.get("would_pair")]
    good = sum(1 for r in results if r.get("outcome") == "would_skip_exists" and not r.get("would_pair"))
    missing = sum(1 for r in fetchers if r["evidence_set"].get("exists") is False)
    does = agree(missing, "doesn't", "don't")
    set_first = (f"{plural(missing, 'evidence set')} {does} exist yet: press s "
                 f"first to create {agree(missing, 'it', 'them')}, then v pairs the validators with "
                 f"{agree(missing, 'it', 'them')}.") if missing else ""
    if not (create or update or pair):
        if failures:
            return Plan(done=Text(f"Validators: the preview failed for {plural(failures, 'validator')}, so nothing "
                            f"was changed ({good} in Paramify already).", style=palette.FAIL))
        text = f"Validators: all {good} are in Paramify, paired, and match your files."
        if set_first:
            text = f"Validators: {set_first}"
        return Plan(done=Text(text, style=palette.WARN if set_first else palette.OK))

    steps = _validator_steps(create, pair, update)
    notes = []
    if good:
        notes.append(f"{good} already {agree(good, 'matches and is', 'match and are')} paired.")
    if set_first:
        notes.append(set_first)
    if failures:
        notes.append(f"The preview failed for {plural(failures, 'validator')}; the log under the grid says why.")
    message = f"In {url}:\n\n" + "\n".join(steps)
    if notes:
        message += "\n\n" + " ".join(notes)
    return Plan(question=message + "\n\nGo ahead?")

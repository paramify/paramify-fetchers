"""Rich renderers for the JSON-able descriptors returned by framework.api.

These turn a `_fetcher_descriptor` dict (see framework/api.py) into Rich
renderables for display in a Textual `Static`. Kept separate from the screens so
later phases (the manifest editor) can reuse the same field rendering.
"""

import re
from typing import List, Optional

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

from framework.issue_reports import (
    ASSESSMENT_ID_FIELD,
    ASSESSMENT_NAME_FIELD,
    CLOSE_AFTER_RUN,
    CLOSE_CYCLE_FIELD,
    CLOSE_NEVER,
)
from framework.secret_resolver import (
    view_runtime_value,
)
from framework.tui import kinds, palette

# --------------------------------------------------------------------------- #
# Kind and destination: what a fetcher produces and where it goes. The two
# kinds part ways at exactly this point (docs/issue_report_fetchers_guide.md), so
# every view of a fetcher states both before anything else about it.
# --------------------------------------------------------------------------- #

def _config_values(config_view: Optional[List[dict]]) -> dict:
    return {c["name"]: c.get("value") for c in config_view or [] if c.get("value") not in (None, "")}


def _close_policy(config_view: Optional[List[dict]]) -> Optional[str]:
    # A referenced policy counts once it resolves to a known one; the view itself shows the reference.
    policy = view_runtime_value(next((c for c in config_view or [] if c["name"] == CLOSE_CYCLE_FIELD), None))
    return policy if policy in (CLOSE_AFTER_RUN, CLOSE_NEVER) else None


def destination_cell(descriptor: Optional[dict], config_view: Optional[List[dict]]) -> Text:
    """Where one manifest entry's output goes, in a table cell's width.

    Evidence goes where the fetcher says, so the cell is quiet. A scan report goes
    where the manifest says, and is sent nowhere until that is set — the one case
    worth a warning colour.
    """
    if kinds.kind_of(descriptor) == kinds.SCAN_REPORT:
        values = _config_values(config_view)
        aid = values.get(ASSESSMENT_ID_FIELD)
        if not aid:
            return Text("no assessment chosen", style=palette.WARN)
        cell = Text(str(values.get(ASSESSMENT_NAME_FIELD) or aid), style=palette.FG)
        policy = _close_policy(config_view)
        if policy:
            cell.append(f" · {policy}", style="dim")
        else:
            cell.append(" · close unset", style=palette.WARN)
        return cell
    es = (descriptor or {}).get("evidence_set")
    if es:
        cell = Text(es["reference_id"], style="dim")
        if (descriptor or {}).get("pipeline"):
            cell.append(" · pipeline", style="dim")
        return cell
    return Text("no evidence set", style=palette.WARN)


# --------------------------------------------------------------------------- #
# Manifest-entry detail: a fetcher's contract overlaid with the values currently
# set in the manifest (used by the manifest editor, Phase 2).
# --------------------------------------------------------------------------- #



# --------------------------------------------------------------------------- #
# Environment: the variables a run reads (api.generate_env's `variables`), by
# tool. Presence only: a value is never passed in, so none can be shown.
# --------------------------------------------------------------------------- #

_NOTE_TAIL = re.compile(r" - (?:required|optional.*)$")
# The tool's heading already names the fetchers a passthrough variable reaches.
_PASSTHROUGH = re.compile(r"^Passed through to the \S+ fetchers when set$")


def _env_note(note: str) -> str:
    note = _NOTE_TAIL.sub("", note)
    return "Used when set" if _PASSTHROUGH.match(note) else note


def _read_by(fetchers: List[str]) -> str:
    if not fetchers:
        return "upload"
    if len(fetchers) == 1:
        return fetchers[0]
    return f"{len(fetchers)} fetchers"


def env_missing(variables: List[dict], use: Optional[str] = None, run: bool = False) -> List[str]:
    """Required variables with no value: every one, those fetcher `use` reads,
    or (run) those any fetcher reads. The last two leave Paramify's own out: a
    run collects without the upload token, as `paramify run` does."""
    return [v["name"] for v in variables
            if v["required"] and not v["set"]
            and (use is None or use in v["fetchers"]) and (not run or v["fetchers"])]


def _used_by(fetchers: List[str]) -> str:
    if not fetchers:
        return ""
    if len(fetchers) == 1:
        return f"Used by {fetchers[0]}."
    return f"Used by {len(fetchers)} fetchers."


def env_needed(variables: List[dict]) -> RenderableType:
    """Only the required variables with no value, split by what they block: a run
    (a fetcher reads it) or an upload (Paramify's own). Each is its name, then
    where to get it, so the note is the content rather than a squeezed column."""
    sections = (
        ("To run", [v for v in variables if v["required"] and not v["set"] and v["fetchers"]]),
        ("To upload", [v for v in variables if v["required"] and not v["set"] and not v["fetchers"]]),
    )
    parts: List[RenderableType] = []
    for heading, rows in sections:
        if not rows:
            continue
        if parts:
            parts.append(Text(""))
        parts.append(Text(heading, style=f"bold {palette.ACCENT}"))
        table = Table.grid(padding=(0, 1), expand=True)
        table.add_column(width=1)
        table.add_column(ratio=1)
        for v in rows:
            body = Text(v["name"], style=f"bold {palette.FG}")
            note = _env_note(v["note"]).rstrip(".")
            used = _used_by(v["fetchers"])
            body.append("\n" + (f"{note}. {used}" if note else used).strip(), style="dim")
            table.add_row(Text("✗", style=palette.FAIL), body)
        parts.append(table)
    return Group(*parts)

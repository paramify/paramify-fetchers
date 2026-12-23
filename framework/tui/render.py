"""Rich renderers for the JSON-able descriptors returned by framework.api.

These turn a `_fetcher_descriptor` dict (see framework/api.py) into Rich
renderables for display in a Textual `Static`. Kept separate from the screens so
later phases (the manifest editor) can reuse the same field rendering.
"""

import re
from typing import List, Optional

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


def _read_by(fetchers: List[str]) -> str:
    if not fetchers:
        return "upload"
    if len(fetchers) == 1:
        return fetchers[0]
    return f"{len(fetchers)} fetchers"

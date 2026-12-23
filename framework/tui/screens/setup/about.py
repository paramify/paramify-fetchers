"""Everything there is to know about one fetcher, as text: what Browse shows beside its list. Read-only.

The Set up page keeps a fetcher to one line; this is where the rest of it is.
"""

from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

from rich.text import Text

from framework.tool_setup import fetcher_label, label
from framework.tui import kinds, palette
from framework.tui.components.rows import value_text
from framework.tui.words import frequency

SAMPLE_LINES = 60  # enough to see the shape of the evidence


def _heading(out: Text, text: str, note: str = "") -> None:
    out.append(f"\n\n{text}", style=f"bold {palette.INFO}")
    if note:
        out.append(f"   {note}", style=palette.MUTED_LIGHT)


def _field(out: Text, field: Mapping[str, Any], note: str) -> None:
    out.append(f"\n{label(field['name'])}")
    out.append(f"   {note}", style=palette.MUTED_LIGHT)
    if field.get("description"):
        out.append(f"\n{' '.join(field['description'].split())}", style=palette.MUTED_LIGHT)


def _need(field: Mapping[str, Any]) -> str:
    if field.get("default") not in (None, ""):
        return f"{value_text(field['default'])} unless you change it"
    return "needed" if field["required"] else "optional"


def _fields(out: Text, title: str, fields: Sequence[Mapping[str, Any]]) -> None:
    if fields:
        _heading(out, title)
        for i, f in enumerate(sorted(fields, key=lambda f: _need(f) != "needed")):
            out.append("\n" if i else "")
            _field(out, f, _need(f))


def about_text(d: Mapping[str, Any], tool: str, details: Mapping[str, Any]) -> Text:
    """`d` is the fetcher in api.catalog(), `details` what api.fetcher_details() adds to it."""
    out = Text()
    out.append(f"{tool}  ›  {fetcher_label(d['name'], d['category'] or '')}", style="bold")
    out.append_text(palette.fetcher_tags(d))
    out.append(f"\n{d['name']}  v{d['version']}", style=palette.MUTED_LIGHT)
    out.append(f"\n\n{' '.join((d.get('description') or '').split())}")
    for on, note in ((d.get("source") == "community", palette.COMMUNITY_NOTE),
                     (d.get("status") == "beta", palette.BETA_NOTE)):
        if on:
            out.append(f"\n\n{note}", style=palette.WARN)

    if not d["secrets"] and not d["target_schema"]:
        _heading(out, "What it needs")
        out.append("\nNothing to enter.")
    _fields(out, "Sign in", d["secrets"])
    _fields(out, "What to read", d["target_schema"])
    if d.get("depends_on"):
        _heading(out, "Reads the evidence of")
        out.append("".join(f"\n{name}" for name in d["depends_on"]))

    kind, es = kinds.kind_of(d), d.get("evidence_set")
    _heading(out, "What you get")
    if kind == kinds.SCAN_REPORT:
        out.append(f"\nA {d['issue_report']['format']} scan report, for the Paramify assessment you pick.")
    elif es:
        out.append(f"\n{es['name']}")
        out.append(f"\n{es['reference_id']}", style=palette.MUTED_LIGHT)
        if es.get("frequency"):
            out.append(f"\nNew evidence {frequency(es['frequency'])}", style=palette.MUTED_LIGHT)
    if details["ksis"]:
        out.append("\nFedRAMP 20x: ", style=palette.MUTED_LIGHT)
        out.append(", ".join(details["ksis"]))

    if details["instructions"]:
        _heading(out, "How it collects")
        out.append(f"\n{details['instructions'].strip()}")
    _fields(out, "Settings", d["config"])
    if details["sample"] is not None:
        lines = json.dumps(details["sample"], indent=2, ensure_ascii=False).splitlines()
        _heading(out, "Sample evidence")
        out.append("\n" + "\n".join(lines[:SAMPLE_LINES]), style=palette.MUTED_LIGHT)
        if len(lines) > SAMPLE_LINES:
            out.append(f"\n… {len(lines) - SAMPLE_LINES} more lines", style=palette.MUTED)
    return out

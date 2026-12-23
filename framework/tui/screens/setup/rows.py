"""What each line of the Set up page says. Plain functions of api.tool_views(): no widget, no writes.

A row's id says what enter does on it: `cred:<VAR>`, `target:<n>`, `target:add`, `setting:<field>`,
`fetcher:<entry key>`, `pick:<fetcher>`, and a few single words. SetupPage maps them to actions.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from rich.text import Text

from framework import api, patterns
from framework.tool_setup import (
    Credential,
    EntryView,
    ToolView,
    fetcher_label,
    holds_credential,
    label,
)
from framework.tui import kinds, palette
from framework.tui.words import frequency, plural

NAME = 25  # columns for the first cell


@dataclass(frozen=True)
class Row:
    id: str
    text: Text
    help: str = ""  # shown under the list while the row is highlighted
    heading: bool = False


def _cells(first: str, second: "Text | str" = "", style: str = "", mark: Optional[Text] = None) -> Text:
    out = Text(no_wrap=True, overflow="ellipsis")
    out.append_text(mark or Text("  "))
    out.append(first.ljust(NAME) if len(first) < NAME else f"{first}  ", style=style)
    out.append_text(second if isinstance(second, Text) else Text(second, style=palette.MUTED_LIGHT))
    return out


def heading(text: str, note: str = "") -> Row:
    out = Text(no_wrap=True, overflow="ellipsis")
    out.append(text, style=f"bold {palette.INFO}")
    if note:
        out.append(f"   {note}", style=palette.MUTED_LIGHT)
    return Row(f"h:{text}", out, heading=True)


def action(id_: str, text: str, help_: str = "") -> Row:
    return Row(id_, Text(f"  {text}", style=palette.ACCENT), help_)


def _dot(ok: Optional[bool]) -> Text:
    return Text("● ", style=palette.OK if ok else palette.WARN) if ok is not None else Text("○ ", style=palette.MUTED)


def value_text(value: Any) -> str:
    """A config or target value on one line."""
    if isinstance(value, list):
        return ", ".join(str(v.get("pattern", v)) if isinstance(v, dict) else str(v) for v in value) or "none"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def target_text(target: Mapping[str, Any]) -> str:
    return "  ".join(value_text(v) for k, v in target.items() if k != "secrets" and v not in (None, ""))


def credential_row(c: Credential) -> Row:
    """Where a credential's value is; never the value."""
    where = {"shell": f"Set in your shell as {c.env}", ".env": f"Saved to .env as {c.env}"}.get(c.source or "")
    if where:
        note = Text(where, style=palette.OK)
    elif c.required:
        note = Text("Needed: enter to paste it", style=palette.WARN)
    else:
        note = Text("Optional", style=palette.MUTED_LIGHT)
    return Row(f"cred:{c.env}", _cells(label(c.name), note, mark=_dot(True if where else False if c.required else None)),
               " ".join(c.description.split()))


def setting_row(field: Mapping[str, Any], value: Any, origin: str = "") -> Row:
    """One config field with its value and where that comes from."""
    default = field.get("default")
    if value is None:
        note = Text("Needed: enter to set it", style=palette.WARN) if field.get("required") and default is None \
            else Text(f"{value_text(default)} (default)" if default not in (None, "") else "Not set",
                      style=palette.MUTED_LIGHT)
    else:
        note = Text(value_text(value))
        if origin:
            note.append(f"   {origin}", style=palette.MUTED_LIGHT)
    needed = value is None and field.get("required") and default is None
    return Row(f"setting:{field['name']}", _cells(label(field["name"]), note, mark=_dot(False) if needed else None),
               " ".join((field.get("description") or "").split()))


def noun(fields: Sequence[Mapping[str, Any]]) -> str:
    """What one target of a tool is called: its first required field, else its first ("organization")."""
    first = next((f for f in fields if f["required"]), fields[0] if fields else {"name": "target"})
    name = label(first["name"])
    return name if name[:2].isupper() else name[0].lower() + name[1:]


def _tick(on: bool) -> Text:
    return Text("[x] " if on else "[ ] ", style=palette.OK if on else palette.MUTED_LIGHT)


def _fetcher_row(f: Mapping[str, Any], category: str, entry: Optional[EntryView], note: str = "") -> Row:
    text = Text(no_wrap=True, overflow="ellipsis")
    text.append_text(_tick(entry is not None))
    text.append(fetcher_label(f["name"], category))
    if entry is not None and "#" in entry.key:
        text.append(f"  #{entry.key.split('#')[1]}", style=palette.MUTED_LIGHT)
    if kinds.kind_of(f) != kinds.EVIDENCE:
        text.append(f"  {kinds.noun(kinds.kind_of(f))}", style=palette.INFO)
    text.append_text(palette.fetcher_tags(f))
    if entry is not None and entry.needs:
        text.append(f"  needs {', '.join(entry.needs)}", style=palette.WARN)
    elif entry is not None and entry.takes_targets and not entry.follows:
        text.append("  its own values", style=palette.MUTED_LIGHT)
    if note:
        text.append(f"  {note}", style=palette.MUTED_LIGHT)
    return Row(f"fetcher:{entry.key}" if entry else f"pick:{f['name']}", text,
               f"{f['name']}: {' '.join((f.get('description') or '').split())}")


def tool_rows(category: Mapping[str, Any], view: Optional[ToolView], platform_config: Mapping[str, Any],
              show_all: bool) -> List[Row]:
    """The page of one tool. `view` is None until one of its fetchers is ticked."""
    rows: List[Row] = []
    title = category.get("display_name") or label(category["name"])
    if view:
        if view.credentials:
            rows += [heading("Sign in"), *(credential_row(c) for c in view.credentials)]
        elif not view.fields:
            rows += [heading("Sign in"), Row("info", _cells("Nothing to enter", f"{title} needs no credentials here."))]
        if any(e.takes_targets for e in view.entries) and view.fields:
            what = noun(view.fields)
            rows.append(heading("What to read", "used by every fetcher below"))
            for i, t in enumerate(view.targets):
                rows.append(Row(f"target:{i}", _cells(f"{what[0].upper()}{what[1:]}", Text(target_text(t)), mark=_dot(True)),
                                "enter to change it, x to remove it"))
            required = any(f["required"] for f in view.fields)
            if not view.targets and not required:
                rows.append(Row("info", _cells("Your default login", "Uses the account you are signed in to.")))
            if not view.targets and required:
                rows.append(Row("target:add", _cells(f"{what[0].upper()}{what[1:]}",
                                                    Text("Needed: enter to add it", style=palette.WARN),
                                                    mark=_dot(False))))
            else:
                rows.append(action("target:add", f"+ Add {'another' if view.targets else 'a'} {what}",
                                   "Each one is read separately, and gets its own evidence file."))
        if view.settings:
            rows.append(heading("Settings", f"for every {title} fetcher"))
            rows += [setting_row(f, platform_config.get(f["name"])) for f in view.settings]

    by_use: Dict[str, List[EntryView]] = {}
    for e in view.entries if view else []:
        by_use.setdefault(e.use, []).append(e)
    listed = [f for f in category["fetchers"] if f["kind"] != "discovery" or f["name"] in by_use]
    ticked = [f for f in listed if f["name"] in by_use]
    show_all = show_all or not ticked
    rows.append(heading("What to collect", f"{len(ticked)} of {len(listed)}, space to tick"))
    for f in listed if show_all else ticked:
        if f["name"] in by_use:
            rows += [_fetcher_row(f, category["name"], e) for e in by_use[f["name"]]]
        else:
            rows.append(_fetcher_row(f, category["name"], None))
    if len(ticked) < len(listed) and ticked:
        rows.append(action("toggle_all", "Show only what is ticked" if show_all else f"Show all {len(listed)}"))
    return rows


def fetcher_rows(d: Mapping[str, Any], entry: Mapping[str, Any], ev: EntryView, view: ToolView,
                 config: Sequence[Mapping[str, Any]], advanced: bool) -> List[Row]:
    """The page of one ticked fetcher: its values, each marked as its own or the tool's."""
    rows: List[Row] = []
    if ev.needs:
        rows.append(Row("info", _cells("Needs", Text(", ".join(ev.needs), style=palette.WARN), mark=_dot(False))))
    if ev.takes_targets:
        targets = entry.get("targets") or []
        rows.append(heading("What to read", f"from {view.title}" if ev.follows else "only here"))
        for i, t in enumerate(targets):
            rows.append(Row(f"target:{i}", _cells(label(noun(d["target_schema"])), Text(target_text(t)), mark=_dot(True)),
                            "enter to change it for this fetcher only" if ev.follows else "enter to change it, x to remove it"))
        if not targets:
            rows.append(Row("info", _cells("Nothing set", "Uses your default login." if not ev.needs else "")))
        rows.append(action("target:add", f"+ Add {'another' if targets else 'a'} {noun(d['target_schema'])}, only here"))
        if not ev.follows and view.targets:
            rows.append(action("follow", f"Use {view.title}'s values again"))
    if config:
        rows.append(heading("Settings"))
        origins = {"entry": "only here", "default": "default"}
        for f in config:
            own = f.get("source")
            value = f.get("value") if own not in (None, "default") else None
            rows.append(setting_row(f, value, origins.get(own or "", f"from {view.title}")))
    kind = kinds.kind_of(d)
    if kind == kinds.SCAN_REPORT:
        name = next((f.get("value") for f in config if f["name"] == "assessment_id" and f.get("value")), None)
        rows += [heading("Where it goes"),
                 Row("assessment", _cells("Paramify assessment", str(name) if name else "Not chosen: enter to pick one"))]
    if d.get("pipeline"):
        rows.append(action("preset", "Show the pipeline preset to create in Paramify"))
    rows.append(action("advanced", "Hide upload settings and variable names" if advanced
                       else "Upload settings and variable names"))
    if advanced:
        block = entry.get("paramify") or {}
        shown = "  ".join(f"{label(k).lower()}: {frequency(v) if k == 'frequency' else v}" for k, v in block.items())
        rows.append(Row("upload", _cells("Upload settings", shown or "Same as the manifest's"),
                        "Stack, owner, approval, delivery and frequency for this fetcher only."))
        for c in view.credentials:
            if ev.key in c.keys:
                rows.append(Row(f"variable:{c.env}", _cells(label(c.name), f"read from {c.env}"),
                                f"Which environment variable every {view.title} fetcher reads this from."))
    rows.append(action("remove", "Stop collecting this"))
    return rows


def upload_rows(run: Mapping[str, Any], stack: str, token: Optional[str], upload_env: str) -> List[Row]:
    """The settings of the whole manifest."""
    block = run.get("paramify") or {}
    where = {"shell": f"Set in your shell as {upload_env}", ".env": f"Saved to .env as {upload_env}"}.get(token or "")
    at = (run.get("schedule") or {}).get("every")
    return [
        heading("Paramify"),
        Row(f"cred:{upload_env}", _cells("API token", Text(where or "Needed to upload: enter to paste it",
                                                          style=palette.OK if where else palette.WARN),
                                         mark=_dot(bool(where))),
            "Create it in Paramify under Settings. Collecting evidence works without it."),
        Row("stack", _cells("Stack", stack if stack != "—" else "Not chosen"), "The Paramify stack evidence goes to."),
        Row("owner", _cells("Owner", str(block.get("owner") or "Not set")),
            "Only for a stack that has one channel per owner."),
        Row("schedule", _cells("How often", frequency(at) if at else "Each fetcher's own"),
            "How often Paramify expects new evidence. This doesn't schedule runs."),
        heading("On this computer"),
        Row("output", _cells("Evidence folder", str(run.get("output_dir") or "./evidence"))),
    ]


def status_line(view: Optional[ToolView]) -> Text:
    """What the tool still needs, in words."""
    if view is None or not view.entries:
        return Text("Tick what to collect", style=palette.WARN)
    if view.needs:
        more = f", and {plural(len(view.needs) - 2, 'more thing')}" if len(view.needs) > 2 else ""
        return Text(f"Needs {' and '.join(view.needs[:2]) if not more else ', '.join(view.needs[:2])}{more}",
                    style=palette.WARN, no_wrap=True, overflow="ellipsis")
    return Text("Ready to run", style=palette.OK)


def single_field(field: Mapping[str, Any], value: Any, inherited: Callable[[], List[patterns.Item]] | None = None) -> dict:
    """The FormModal spec for one config or target field."""
    kind = {"boolean": "bool", "integer": "int", patterns.TYPE: "patterns"}.get(field.get("type") or "", "text")
    default = field.get("default")
    spec = {
        "key": field["name"], "label": label(field["name"]), "kind": kind, "value": value,
        "placeholder": "" if default is None else f"{value_text(default)} (default)",
        "required": bool(field.get("required")) and default is None, "help": field.get("description") or "",
    }
    if kind == "bool" and value is None:
        spec["value"] = bool(default)
    if kind == "patterns":
        items = value if value is not None else [i.as_manifest() for i in (inherited() if inherited else [])]
        reference = patterns.is_reference(value)
        spec |= {
            "value": value if reference else patterns.to_lines(items), "readonly": reference,
            "prefixes": tuple(field.get("prefixes") or ()), "bare": field.get("bare", True),
            "globs": field.get("globs", True), "placeholder": "one per line: pattern  # reason",
            "note": f"Read from {value}. Change it in .env." if reference else api.grammar_text(
                field.get("prefixes") or (), field.get("bare", True), field.get("globs", True)),
        }
    return spec


def hides(name: str) -> str:
    """The form kind for a credential: masked, unless it is an address or the like."""
    return "password" if holds_credential(name) else "text"

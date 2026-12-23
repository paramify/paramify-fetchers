"""What each line of the Set up page says. Plain functions of api.tool_views(): no widget, no writes.

A row's id says what enter does on it: `cred:<VAR>`, `target:<n>`, `target:add`, `setting:<field>`,
`fetcher:<entry key>`, `pick:<fetcher>`, and a few single words. SetupPage maps them to actions.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

from rich.text import Text

from framework import api, patterns
from framework.in_use import ALWAYS, IN_USE, NOTHING, UNKNOWN, Verdict
from framework.issue_reports import (
    ASSESSMENT_ID_FIELD,
    ASSESSMENT_NAME_FIELD,
    CLOSE_CYCLE_FIELD,
)
from framework.tool_setup import (
    Credential,
    EntryView,
    ToolView,
    fetcher_label,
    holds_credential,
    label,
)
from framework.tui import kinds, palette
from framework.tui.components.rows import (
    Row,
    action,
    cells,
    dot,
    heading,
    target_text,
    tick,
    value_text,
)
from framework.tui.render import destination_cell
from framework.tui.words import a_or_an, agree, frequency, plural

_ASSESSMENT = (ASSESSMENT_ID_FIELD, ASSESSMENT_NAME_FIELD, CLOSE_CYCLE_FIELD)


# Where a fetcher's frequency came from (desired.FREQUENCY_SOURCES), in words. The page reads the default
# upload.yaml, so it says so: an upload with --config may differ.
_EVERY_FROM = {"entry": ", only here", "schedule": ", as in Upload settings",
               "upload.yaml": ", from the default upload.yaml",
               "upload.yaml defaults": ", from the default upload.yaml"}


def credential_row(c: Credential) -> Row:
    """Where a credential's value is; never the value."""
    where = {"shell": f"Set in your shell as {c.env}", ".env": f"Saved to .env as {c.env}"}.get(c.source or "")
    if where:
        note = Text(where, style=palette.MUTED_LIGHT)  # the dot says it is fine
    elif c.required:
        note = Text("Needed: enter to paste it", style=palette.WARN)
    else:
        note = Text("Optional", style=palette.MUTED_LIGHT)
    return Row(f"cred:{c.env}", cells(label(c.name), note, mark=dot(True if where else False if c.required else None)),
               " ".join(c.description.split()))


def setting_row(field: Mapping[str, Any], value: Any, origin: str = "") -> Row:
    """One config field with its value and where that comes from."""
    default = field.get("default")
    if field.get("reference"):
        # Shown as written, like a credential: never the variable's value.
        state = field.get("reference_state")
        note = Text(field["reference"], style={"set": palette.OK, "unset": palette.WARN}.get(state, palette.FAIL))
        if state != "set":
            note.append(f"  ({field.get('no_patterns') or state})", style=palette.MUTED_LIGHT)
            if state == "unset" and field.get("source"):
                # A pattern list's unset reference holds no patterns; any other gives way to the next value down.
                used = "no patterns" if field.get("value") == field["reference"] else value_text(field["value"])
                note.append(f", so {used}", style=palette.MUTED_LIGHT)
        if origin:
            note.append(f"   {origin}", style=palette.MUTED_LIGHT)
    elif value is None:
        note = Text("Needed: enter to set it", style=palette.WARN) if field.get("required") and default is None \
            else Text(f"{value_text(default)} (default)" if default not in (None, "") else "Not set",
                      style=palette.MUTED_LIGHT)
    else:
        note = Text(value_text(value))
        if origin:
            note.append(f"   {origin}", style=palette.MUTED_LIGHT)
    needed = value is None and field.get("required") and default is None and not field.get("reference")
    return Row(f"setting:{field['name']}", cells(label(field["name"]), note, mark=dot(False) if needed else None),
               " ".join((field.get("description") or "").split()))


def noun(fields: Sequence[Mapping[str, Any]]) -> str:
    """What one target of a tool is called: its first required field, else its first ("organization")."""
    first = next((f for f in fields if f["required"]), fields[0] if fields else {"name": "target"})
    name = label(first["name"])
    return name if name[:2].isupper() else name[0].lower() + name[1:]


def about(f: Mapping[str, Any]) -> str:
    """What a fetcher does, after what to know before trusting it."""
    notes = [note for on, note in ((f.get("source") == "community", palette.COMMUNITY_NOTE),
                                   (f.get("status") == "beta", palette.BETA_NOTE)) if on]
    return " ".join([*notes, *(f.get("description") or "").split()])


def verdict_note(v: Optional[Verdict]) -> Text:
    """What a check found for a fetcher, in a word or two."""
    if v is None or v.state == ALWAYS:
        return Text("")
    if v.state == IN_USE:
        return Text(f"  {v.count} in use", style=palette.OK)
    return Text("  couldn't check", style=palette.WARN) if v.state == UNKNOWN else \
        Text("  nothing here", style=palette.MUTED_LIGHT)


def _verdict_help(v: Optional[Verdict]) -> str:
    if v is None or v.state in (ALWAYS, NOTHING):
        return ""
    if v.state == UNKNOWN:
        return f"Couldn't check: {v.reason}. "
    return f"Found in {', '.join(v.regions[:4])}{' and more' if len(v.regions) > 4 else ''}. " if v.regions else ""


def _fetcher_row(f: Mapping[str, Any], category: str, entry: Optional[EntryView], v: Optional[Verdict] = None) -> Row:
    text = Text(no_wrap=True, overflow="ellipsis")
    text.append_text(tick(entry is not None))
    text.append(fetcher_label(f["name"], category))
    if entry is not None and "#" in entry.key:
        text.append(f"  #{entry.key.split('#')[1]}", style=palette.MUTED_LIGHT)
    if kinds.kind_of(f) != kinds.EVIDENCE:
        text.append(f"  {kinds.noun(kinds.kind_of(f))}", style=palette.MUTED_LIGHT)
    text.append_text(palette.fetcher_tags(f))
    if entry is not None and entry.needs:
        text.append(f"  needs {', '.join(entry.needs)}", style=palette.WARN)
    elif entry is not None and entry.takes_targets and not entry.follows:
        text.append("  its own values", style=palette.MUTED_LIGHT)
    text.append_text(verdict_note(v))
    return Row(f"fetcher:{entry.key}" if entry else f"pick:{f['name']}", text,
               f"{_verdict_help(v)}{f['name']}: {about(f)}")


def tool_rows(category: Mapping[str, Any], view: Optional[ToolView], platform_config: Mapping[str, Any],
              show_all: bool, found: Optional[Mapping[str, Verdict]] = None, more: int = 0,
              checking: bool = False) -> List[Row]:
    """The page of one tool. `view` is None until one of its fetchers is ticked. `found` is what a check of the
    account said (api.check_tool), and `more` how many fetchers it suggests that aren't ticked."""
    rows: List[Row] = []
    title = category.get("display_name") or label(category["name"])
    if view:
        if view.credentials:
            rows += [heading("Sign in"), *(credential_row(c) for c in view.credentials)]
        elif not view.fields:
            rows += [heading("Sign in"), Row("info", cells("Nothing to enter", f"{title} needs no credentials here."))]
        if any(e.takes_targets for e in view.entries) and view.fields:
            what = noun(view.fields)
            rows.append(heading("What to read", "used by every fetcher below"))
            for i, t in enumerate(view.targets):
                rows.append(Row(f"target:{i}", cells(f"{what[0].upper()}{what[1:]}", Text(target_text(t)), mark=dot(True)),
                                "enter to change it, x to remove it"))
            required = any(f["required"] for f in view.fields)
            if not view.targets and not required:
                rows.append(Row("info", cells("Your default login", "Uses the account you are signed in to.")))
            if not view.targets and required:
                rows.append(Row("target:add", cells(f"{what[0].upper()}{what[1:]}",
                                                    Text("Needed: enter to add it", style=palette.WARN),
                                                    mark=dot(False))))
            else:
                rows.append(action("target:add", f"+ Add {'another' if view.targets else a_or_an(what)} {what}",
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
    if api.discovery_of(category) and not checking:
        rows.append(action("check", f"Check {'again ' if found else ''}what you use in {title}",
                           "Looks at what the account has, about a minute. It reads only, and nothing is kept."))
    if more:
        rows.append(action("suggested", f"Tick {more} more that {agree(more, 'has', 'have')} something to read"))
    found = found or {}
    # What the account has nothing for goes last.
    for f in sorted(listed if show_all else ticked,
                    key=lambda f: f["name"] not in by_use and f["name"] in found and not found[f["name"]].applies):
        if f["name"] in by_use:
            rows += [_fetcher_row(f, category["name"], e, found.get(f["name"])) for e in by_use[f["name"]]]
        else:
            rows.append(_fetcher_row(f, category["name"], None, found.get(f["name"])))
    if len(ticked) < len(listed) and ticked:
        rows.append(action("toggle_all", "Show only what is ticked" if show_all else f"Show all {len(listed)}"))
    return rows


def fetcher_rows(d: Mapping[str, Any], entry: Mapping[str, Any], ev: EntryView, view: ToolView,
                 config: Sequence[Mapping[str, Any]], advanced: bool, every: Optional[tuple] = None) -> List[Row]:
    """The page of one ticked fetcher: its values, each marked as its own or the tool's."""
    rows: List[Row] = []
    if ev.needs:
        rows.append(Row("info", cells("Needs", Text(", ".join(ev.needs), style=palette.WARN), mark=dot(False))))
    if ev.takes_targets:
        targets = entry.get("targets") or []
        rows.append(heading("What to read", f"from {view.title}" if ev.follows else "only here"))
        for i, t in enumerate(targets):
            rows.append(Row(f"target:{i}", cells(label(noun(d["target_schema"])), Text(target_text(t)), mark=dot(True)),
                            "enter to change it for this fetcher only" if ev.follows else "enter to change it, x to remove it"))
        if not targets:
            rows.append(Row("info", cells("Nothing set", "Uses your default login." if not ev.needs else "")))
        rows.append(action("target:add", f"+ Add {'another' if targets else a_or_an(noun(d['target_schema']))} {noun(d['target_schema'])}, only here"))
        if not ev.follows and view.targets:
            rows.append(action("follow", f"Use {view.title}'s values again"))
    kind = kinds.kind_of(d)
    # The assessment has a line of its own, which sets all three of its fields.
    settings = [f for f in config if kind != kinds.SCAN_REPORT or f["name"] not in _ASSESSMENT]
    if settings:
        rows.append(heading("Settings"))
        origins = {"entry": "only here", "default": "default"}
        for f in settings:
            own = f.get("source")
            value = f.get("value") if own not in (None, "default") else None
            rows.append(setting_row(f, value, origins.get(own or "", f"from {view.title}")))
    rows.append(heading("Where it goes"))
    goes = destination_cell(d, config)
    if kind == kinds.SCAN_REPORT:
        rows.append(Row("assessment", cells("Paramify assessment", goes), "enter to pick one from your workspace"))
    else:
        if every and d.get("evidence_set"):
            goes.append(f"   new evidence {frequency(every[0])}{_EVERY_FROM.get(every[1], '')}", style=palette.MUTED_LIGHT)
        rows.append(Row("info", cells("Evidence set", goes)))
    if d.get("pipeline"):
        rows.append(action("preset", "Show the pipeline preset to create in Paramify"))
    rows.append(action("about", "About this fetcher", "What it collects and how, the access it needs, and sample evidence."))
    rows.append(action("advanced", "Hide upload settings and variable names" if advanced
                       else "Upload settings and variable names"))
    if advanced:
        block = entry.get("paramify") or {}
        shown = "  ".join(f"{label(k).lower()}: {frequency(v) if k == 'frequency' else v}" for k, v in block.items())
        rows.append(Row("upload", cells("Upload settings", shown or "Same as the manifest's"),
                        "Stack, owner, approval, delivery and frequency for this fetcher only."))
        for c in view.credentials:
            if ev.key in c.keys:
                rows.append(Row(f"variable:{c.env}", cells(label(c.name), f"read from {c.env}"),
                                f"Which environment variable every {view.title} fetcher reads this from."))
    rows.append(action("remove", "Stop collecting this"))
    return rows


def add_rows(tools: int, fetchers: int, has_key: bool) -> List[Row]:
    """The ways to choose what to collect."""
    return [
        Row("info", Text("  Each tool asks only for what it needs.")),
        heading("By tool"),
        action("add", "+ Pick the tools you use", f"{tools} tools. Then tick what to collect from each."),
        heading("From Paramify"),
        action("find", "Find my tools" + ("" if has_key else " with a Paramify API token"),
               "Reads the components in your workspace and ticks the tools that have fetchers. It changes nothing there."),
        heading("One by one"),
        action("browse", f"Browse all {fetchers} fetchers", "What each one collects, the access it needs, and sample evidence."),
    ]


def upload_rows(run: Mapping[str, Any], stack: str, token: Optional[str], upload_env: str) -> List[Row]:
    """The settings of the whole manifest."""
    block = run.get("paramify") or {}
    where = {"shell": f"Set in your shell as {upload_env}", ".env": f"Saved to .env as {upload_env}"}.get(token or "")
    at = (run.get("schedule") or {}).get("every")
    return [
        heading("Paramify"),
        Row(f"cred:{upload_env}", cells("API token", Text(where or "Needed to upload: enter to paste it",
                                                          style=palette.MUTED_LIGHT if where else palette.WARN),
                                         mark=dot(bool(where))),
            "Create it in Paramify under Settings. Collecting evidence works without it."),
        Row("stack", cells("Stack", stack if stack != "—" else "Not chosen"), "The Paramify stack evidence goes to."),
        Row("owner", cells("Owner", str(block.get("owner") or "Not set")),
            "Only for a stack that has one channel per owner."),
        Row("schedule", cells("How often", frequency(at) if at else "Each fetcher's own"),
            "How often Paramify expects new evidence. This doesn't schedule runs."),
        heading("On this computer"),
        Row("output", cells("Evidence folder", str(run.get("output_dir") or "./evidence"))),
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


def single_field(field: Mapping[str, Any], value: Any) -> dict:
    """The FormModal spec for one config or target field."""
    kind = {"boolean": "bool", "integer": "int"}.get(field.get("type") or "", "text")
    default = field.get("default")
    spec = {
        "key": field["name"], "label": label(field["name"]), "kind": kind, "value": value,
        "placeholder": "" if default is None else f"{value_text(default)} (default)",
        "required": bool(field.get("required")) and default is None, "help": field.get("description") or "",
    }
    if kind == "bool" and value is None:
        spec["value"] = bool(default)
    return spec


def patterns_field(field: Mapping[str, Any], own: Any, tools: Any, title: str) -> dict:
    """The FormModal spec for a pattern list. It opens on `own`, or on the tool's list, which a fetcher uses until it
    has one (`tools`, None on the tool's own page). A list read from a ${env:VAR} reference is read-only here: its
    patterns are in the variable."""
    name = field["name"]
    lent = [] if patterns.is_reference(tools) or patterns.reference_problem(tools) else patterns.parse(tools)[0]
    held = plural(len(lent), "pattern")
    value = tools if own is None else own
    readonly = patterns.is_reference(value)
    if readonly:
        text = value.strip()
        note = (f"{'Read' if own is not None else f'From {title}, which reads it'} from {text}. "
                f"To change it, edit {patterns.reference(value)} in .env: patterns separated by commas.")
    else:
        text = patterns.to_lines([i.as_manifest() for i in lent] if own is None else own)
        if own is None:
            note = f"From {title} ({held}) until you change it here." if lent else ""
        elif lent:
            note = f"Only here. Replaces {title}'s {held}." if text else f"Empty here, so {title}'s {held} don't apply."
        else:
            note = ""
    grammar = {"prefixes": tuple(field.get("prefixes") or ()), "bare": field.get("bare", True),
               "globs": field.get("globs", True)}
    return {"key": name, "label": label(name), "kind": "patterns", "value": text, "readonly": readonly, "note": note,
            "placeholder": "one per line: pattern  # reason", "help": api.grammar_text(*grammar.values()), **grammar}


def hides(name: str) -> str:
    """The form kind for a credential: masked, unless it is an address or the like."""
    return "password" if holds_credential(name) else "text"

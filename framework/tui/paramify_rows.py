"""What the Paramify page's grids and panes say about a workspace's status.

Plain functions from api.paramify_status() to text and table rows, so a test
needs no running app. The widget is screens/paramify.py.
"""

from __future__ import annotations

from rich.console import Group
from rich.table import Table
from rich.text import Text

from framework import api
from framework.tui import palette
from framework.tui.words import host

NO_TOKEN = "No Paramify API token. Set PARAMIFY_UPLOAD_API_TOKEN, then press ctrl+r."
EMPTY = "No fetchers in this manifest yet.\nAdd them on the Fetchers tab (1)."
ONLY_SCAN = "This manifest's fetchers all send scan reports. They are on the Pipelines tab (6)."
NO_LINKS = "No capability uses this evidence set yet.\nLink its validators to a capability in Paramify."
CAPS_OFFLINE = "Capabilities are read from Paramify.\nThey show once a token is set."
READING = "reading the workspace…"

# A set with more validators than this lists them by name in the
# linked-capabilities pane instead of one V column each.
MAX_V_COLUMNS = 6

_SCRIPT_CELLS = {
    "in_sync": ("✓", palette.OK),
    "update": ("update", palette.WARN),
    "create": ("+ create", palette.INFO),
    "drift": ("drift", palette.WARN),
    "error": ("error", palette.FAIL),
}
_SCRIPT_DETAIL = {
    "in_sync": ("✓ in sync", palette.OK),
    "update": ("update: the local script is newer", palette.WARN),
    "create": ("+ create: not in Paramify yet", palette.INFO),
    "drift": ("drift: changed in Paramify; the sync keeps that copy", palette.WARN),
    "error": ("error: press s to see why", palette.FAIL),
}


def dim(text: str) -> Text:
    return Text(text, style=palette.MUTED)


def _fraction(have: int, want: int) -> Text:
    style = palette.OK if have == want else (palette.WARN if have else palette.FAIL)
    return Text(f"{have}/{want}", style=style)


def _unknown() -> Text:
    """A cell whose read failed: unknown, never a value that looks read."""
    return Text("?", style=palette.WARN)


def pair_groups(row: dict) -> dict:
    """{(capability id, function): [validator keys]}: one fetcher's pairs, grouped
    by what they prove. Each key is one validator-evidence pair."""
    groups: dict = {}
    for pair in row["pairs"]:
        groups.setdefault((pair["capability_id"], pair["function"]), []).append(pair["validator_key"])
    return groups


def _capability_ids(row: dict) -> set:
    return {p["capability_id"] for p in row["pairs"]}


def failing_count(row: dict, results: dict | None) -> int:
    """How many of the row's paired validators failed on their latest result
    (FAIL or ERROR), from api.latest_validator_results; 0 when not read."""
    return sum(
        (api.result_for(results or {}, v.get("id"), v["name"]) or {}).get("result") in ("FAIL", "ERROR")
        for v in row["validators"] if v["paired"]
    )


def grid_cells(row: dict, online: bool, errors: dict | None = None, results: dict | None = None) -> list:
    """One status row as grid cells (spec §6.3). A cell whose read failed is
    "?", as in `paramify status`. `results` (the set's latest validator results,
    read after the status) adds "· 1 failing" to the validators cell."""
    errors = errors or {}
    validators = row["validators"]
    if not online:
        return [
            row["label"], dim("—"), dim("—"),
            dim(f"{len(validators)} in registry" if validators else "none"),
            dim("—"), dim("—"), dim("·"),
        ]
    es = row["evidence_set"]
    sets_unknown = es.get("exists") is None
    have = sum(v["paired"] is True for v in validators)
    script = _SCRIPT_CELLS.get(row["script"] or "")
    caps = len(_capability_ids(row))
    arts = es["artifact_count"]
    if sets_unknown:
        set_cell = _unknown()
    else:
        set_cell = Text("✓", style=palette.OK) if es["exists"] else Text("+ create", style=palette.INFO)
    if row["script"] is None and "scripts" in errors:
        script_cell = _unknown()
    else:
        script_cell = Text(script[0], style=script[1]) if script else dim("—")
    if not validators:
        validators_cell = dim("none")
    elif any(v["paired"] is None for v in validators):
        validators_cell = Text(f"?/{len(validators)}", style=palette.WARN)
    else:
        validators_cell = _fraction(have, len(validators))
        failing = failing_count(row, results)
        if failing:
            validators_cell.append(" · ", style=palette.MUTED)
            validators_cell.append(f"{failing} failing", style=palette.FAIL)
    if "capabilities" in errors or sets_unknown:
        caps_cell = _unknown()
    else:
        caps_cell = Text(str(caps)) if caps else dim("—")
    if arts is None:
        arts_cell = _unknown()
    else:
        arts_cell = Text(str(arts), style=palette.OK) if arts else dim("0")
    return [
        row["label"], set_cell, script_cell, validators_cell, caps_cell, arts_cell,
        palette.pill("READY", "ok") if row["ready"] else dim("·"),
    ]


def totals_text(rows: list, shown: int, errors: dict | None = None) -> Text:
    """How far each setup step has come, across the fetchers. A count whose
    read failed is "?", as in `paramify status`."""
    errors = errors or {}
    n = len(rows)
    sets_known = "evidence_sets" not in errors
    text = Text()

    def part(label: str, have: int, known: bool = True, of: int | None = None) -> None:
        total = n if of is None else of
        text.append(f"{label} ", style=palette.MUTED)
        if not known:
            text.append(f"?/{total}", style=palette.WARN)
        else:
            text.append_text(_fraction(have, total) if total else Text("0/0"))
        text.append("     ")

    part("evidence sets", sum(r["evidence_set"].get("exists") is True for r in rows), sets_known)
    part("scripts", sum(r["script"] == "in_sync" for r in rows), "scripts" not in errors)
    # Out of the fetchers with validators in the registry: one with none has
    # nothing to pair, so it is neither done nor left to do.
    with_validators = [r for r in rows if r["validators"]]
    part("validators", sum(all(v["paired"] is True for v in r["validators"]) for r in with_validators),
         sets_known, of=len(with_validators))
    text.append("capability links ", style=palette.MUTED)
    if sets_known and "capabilities" not in errors:
        text.append(f"{sum(len(r['pairs']) for r in rows)}")
    else:
        text.append("?", style=palette.WARN)
    text.append("     ")
    part("uploaded", sum((r["evidence_set"]["artifact_count"] or 0) > 0 for r in rows), sets_known)
    if shown != n:
        text.append(f"showing {shown} of {n}", style=palette.ACCENT)
    return text


def read_problem(error: str, setup: bool, clock: str | None) -> str:
    """Why the status couldn't be read. `clock` is when the one still shown was read.
    `setup`: the cause is a local file, so trying again needs a fix first."""
    since = f" This is the status from {clock}." if clock else ""
    if setup:
        return f"{error.rstrip('.')}.{since} Fix it, then press ctrl+r."
    return f"Couldn't read the workspace: {error}.{since} ctrl+r to try again."


def status_problem(status: dict) -> str | None:
    """What a status that was read still could not say: no token, or a part that failed."""
    if not status["workspace"]["token"]:
        return NO_TOKEN
    parts = [f"Couldn't read {part.replace('_', ' ')}: {msg}." for part, msg in status["errors"].items()
             if part in ("evidence_sets", "scripts")]
    return " ".join(parts) + " ctrl+r to try again." if parts else None


def summary_line(status: dict | None, reading: bool) -> Text:
    """The workspace, whether a token is set, and how many fetchers are ready."""
    line = Text()
    if status is not None:
        ws = status["workspace"]
        line.append(host(ws.get("base_url"), ""), style=palette.INFO)
        if ws["token"]:
            line.append("    token ✓", style=palette.OK)
            rows = status["fetchers"]
            if rows:
                ready = sum(r["ready"] for r in rows)
                line.append(f"    {ready}/{len(rows)} ready", style=palette.OK if ready == len(rows) else palette.WARN)
        if status["pipelines_count"]:
            line.append(f"    {status['pipelines_count']} scan-report fetchers → Pipelines (6)", style=palette.MUTED)
        if status["skipped"]:
            line.append(f"    skipped: {', '.join(status['skipped'])}", style=palette.WARN)
    if reading:
        line.append(("    " if line.plain else "") + READING, style=palette.MUTED)
    return line


def landing(keep: str | None, rows: list, shown: list) -> str | None:
    """Where the cursor goes after a redraw: the same fetcher when it is still
    shown, else the next shown one in manifest order, else the last."""
    names = [r["label"] for r in shown]
    if not names:
        return None
    if keep in names:
        return keep
    order = [r["label"] for r in rows]
    if keep in order:
        after = order[order.index(keep):]
        return next((n for n in after if n in names), names[-1])
    return names[0]


def pairs_by_capability(status: dict) -> dict:
    """{capability id: [(fetcher, function, validator names)]}, one entry per
    fetcher and function: the set plus the validators that prove it. Only
    the manifest's fetchers: their pairs come from their evidence sets."""
    out: dict = {}
    for row in status["fetchers"]:
        names = {v["key"]: v["name"] for v in row["validators"]}
        for (cap_id, function), keys in pair_groups(row).items():
            validators = [names.get(k or "", "(not in the registry)") for k in keys]
            out.setdefault(cap_id, []).append((row["label"], function, validators))
    return out


def other_pairs(status: dict) -> dict:
    """{capability id: pairs that prove it with evidence outside this manifest}.

    The capabilities read lists every pair of every capability; the ones not
    among the manifest's fetchers' pairs prove it with other evidence sets.
    """
    mine = {p["pair_id"] for row in status["fetchers"] for p in row["pairs"]}
    out: dict = {}
    for cap in status.get("capabilities") or []:
        ids = {p.get("pair_id") for fn in cap.get("functions") or [] for p in fn.get("pairs") or []}
        ids.discard(None)
        if ids - mine:
            out[cap["id"]] = len(ids - mine)
    return out


def capability_rows(status: dict, pairs: dict, others: dict, text: str) -> list[tuple[str, list]]:
    """(capability id, cells) for each capability that matches the filter `text`."""
    sets_known = "evidence_sets" not in (status.get("errors") or {})
    out = []
    for cap in status["capabilities"]:
        ref = cap.get("reference_id") or cap["id"]
        if text and text not in ref.lower() and text not in (cap.get("name") or "").lower():
            continue
        groups, other = pairs.get(cap["id"], []), others.get(cap["id"], 0)
        total = sum(len(validators) for _, _, validators in groups) + other
        # The manifest's own pairs come from the evidence-set read; the
        # capability read still counts every pair, so the total is known.
        source = (_pair_source(groups, other) if sets_known
                  else Text("? the evidence sets were not read", style=palette.WARN))
        out.append((cap["id"], [Text(ref, style=palette.INFO), cap.get("name") or "",
                                Text(str(total)) if total else dim("—"), source]))
    return out


def _pair_source(groups: list, other: int) -> Text:
    """Which fetchers' evidence proves a capability, and how much comes from outside the manifest."""
    names = sorted({fetcher for fetcher, _, _ in groups})
    source = Text(", ".join(names[:2]) + (f"  +{len(names) - 2} more" if len(names) > 2 else ""))
    if other:
        source.append(("  " if source.plain else "") + f"+{other} from other evidence sets", style=palette.MUTED)
    return source if source.plain else dim("no pairs yet")


def set_info(row: dict, online: bool, newest: str | None, results: dict) -> Group:
    """The highlighted fetcher's evidence set, script, artifacts and validators.
    `newest` and `results` come from its artifacts, once they are read."""
    info = Table.grid(padding=(0, 2))
    info.add_column(style=palette.MUTED)
    info.add_column()
    es = row["evidence_set"]
    if online:
        if es.get("exists") is None:
            info.add_row("evidence set", Text(f"{es['reference_id']}  ? not read", style=palette.WARN))
        else:
            info.add_row("evidence set", Text(es["reference_id"], style=palette.INFO) if es["exists"]
                         else Text(f"{es['reference_id']}  created by the scripts sync", style=palette.INFO))
        label, style = _SCRIPT_DETAIL.get(row["script"] or "", ("—", palette.MUTED))
        info.add_row("script", Text(label, style=style))
        arts = es["artifact_count"]
        if arts is None:
            info.add_row("artifacts", _unknown())
        else:
            info.add_row("artifacts", Text(f"{arts}" + (f"  newest {newest}" if newest else ""))
                         if arts else dim("none yet"))
    else:
        info.add_row("evidence set", Text(es["reference_id"]))
    body: list = [Text(row["label"], style="bold"), Text(""), info, Text("")]
    validators = row["validators"]
    if validators:
        table = Table.grid(padding=(0, 1))
        for i, v in enumerate(validators):
            if not online:
                mark = dim("·")
            elif v["paired"] is None:
                mark = _unknown()
            else:
                mark = Text("✓", style=palette.OK) if v["paired"] else Text("+", style=palette.INFO)
            # Its latest result in Paramify, once the artifacts are read.
            result = api.result_for(results, v.get("id"), v["name"]) if v["paired"] else None
            table.add_row(Text(f"V{i + 1}", style=palette.ACCENT), mark, Text(v["name"]),
                          palette.verdict_pill(result["result"]) if result else Text(""))
        head = dim("validators")
        if results:
            head.append("   latest result in Paramify →", style=palette.MUTED)
        body += [head, table]
    else:
        body.append(dim("validators  none yet"))
    return Group(*body)


def why_no_links(row: dict, online: bool, errors: dict) -> Text | None:
    """Why the linked-capabilities pane is empty, or None when there are links to show."""
    if not online:
        return Text(CAPS_OFFLINE)
    if errors.get("capabilities"):
        return Text(f"Couldn't read the capabilities: {errors['capabilities']}", style=palette.WARN)
    # The pairs come from the evidence-set read: unread, "no pairs" is unknown.
    if row["evidence_set"].get("exists") is None:
        return Text(f"Couldn't read the evidence sets: {errors.get('evidence_sets') or 'not read'}", style=palette.WARN)
    return None if row["pairs"] else Text(NO_LINKS)


def link_rows(row: dict, capabilities: list) -> tuple[list[str], list[list]]:
    """The linked-capabilities table, as (columns, rows): one V column per validator,
    or their names when there are too many, or one isn't in the registry."""
    caps = {c["id"]: c for c in capabilities}
    validators = row["validators"]
    index = {v["key"]: i for i, v in enumerate(validators)}
    groups = pair_groups(row)
    by_name = len(validators) > MAX_V_COLUMNS or any(k not in index for ks in groups.values() for k in ks)
    lines: list[list] = []
    for (cap_id, function), keys in groups.items():
        cap = caps.get(cap_id) or {}
        label = Text(f"{cap.get('reference_id') or cap_id}  {cap.get('name') or ''}".rstrip())
        if by_name:
            names = [validators[index[k]]["name"] if k in index else "(not in the registry)" for k in keys]
            marks: list = [" + ".join(names)]
        else:
            marks = [Text("●", style=palette.ACCENT) if v["key"] in keys else dim("·") for v in validators]
        lines.append([label, dim(function.lower().replace("_", " ")), *marks])
    last = ["validators in the pair"] if by_name else [f"V{i + 1}" for i in range(len(validators))]
    return ["capability", "function", *last], lines

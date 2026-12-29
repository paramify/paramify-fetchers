"""What the manifest editor's table and the line under it say.

Plain functions from data to text, so a test needs no running app. The widget is
screens/manifest.py.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from rich.text import Text

from framework.contract import ManifestEntry
from framework.runner.manifest_loader import entry_keys
from framework.tui import kinds, palette, render
from framework.tui.words import agree, plural


def keys_of(entries: List[dict]) -> List[str]:
    """Each entry's key: the fetcher name (`x`), then `x#1` for a second entry of it."""
    return entry_keys([ManifestEntry(use=str(e.get("use", "?"))) for e in entries])


def bucket_errors(errors: List[str], entries: List[dict]) -> Dict[str, List[str]]:
    """{entry key: its errors}. api.validate() uses two prefix conventions:
    "<entry key>: ..." / "<entry key> ..." for known entries, and
    "entry[<i>] uses unknown fetcher: <use>" for undiscovered ones. Attribute
    both so an unknown-fetcher row never shows a misleading ✓, and so an
    error about `x#1` shows on that row only."""
    keys = keys_of(entries)
    out: Dict[str, List[str]] = {}
    for msg in errors or []:
        target = None
        if msg.startswith("entry[") and "]" in msg:
            try:
                idx = int(msg[6 : msg.index("]")])
            except ValueError:
                idx = -1
            if 0 <= idx < len(keys):
                target = keys[idx]
        if target is None:
            target = next((k for k in keys if msg.startswith(f"{k}:") or msg.startswith(f"{k} ")), None)
        if target:
            out.setdefault(target, []).append(msg)
    return out


def secret_counts(d: Optional[dict], entry: dict) -> tuple[int, int]:
    """(wired, declared) for the entry's own secrets; per-target ones are counted on their target."""
    if not d:
        return (0, 0)
    top = [s for s in d.get("secrets", []) if not s.get("per_target")]
    have = entry.get("secrets") or {}
    return (sum(1 for s in top if s["name"] in have), len(top))


def config_counts(view: Optional[List[dict]]) -> tuple[int, int]:
    """(explicitly set, total applicable) from api.effective_config()'s view.

    "Set" means a value was supplied — in the entry or at the category level.
    Counting only the entry's own block reported category config as unset.
    """
    if not view:
        return (0, 0)
    return (sum(1 for c in view if c.get("source") not in (None, "default")), len(view))


def status_cell(errors: List[str], missing: List[str]) -> Text:
    """✓, or what stops the entry: manifest problems, and the variables it reads that have no value."""
    if not errors and not missing:
        return palette.pill("✓ ready", "ok")
    cell = Text()
    if errors:
        cell.append_text(palette.pill(f"⚠ {len(errors)}", "warn"))
    if missing:
        if errors:
            cell.append(" ")
        more = f" +{len(missing) - 1}" if len(missing) > 1 else ""
        cell.append_text(palette.pill(f"✗ needs {missing[0]}{more}", "fail"))
    return cell


def entry_cells(
    entry: dict, d: Optional[dict], view: Optional[List[dict]], errors: List[str], missing: List[str]
) -> List[Any]:
    """One entry's row. `d` is its fetcher from the catalog, None for an unknown one."""
    use = entry.get("use", "?")
    wired, secrets = secret_counts(d, entry)
    set_, fields = config_counts(view)
    name = Text(use)
    name.append_text(palette.fetcher_tags(d))
    return [
        name,
        render.kind_pill(kinds.kind_of(d)) if d else "—",
        f"{wired}/{secrets}" if secrets else "—",
        f"{set_}/{fields}" if fields else "—",
        str(len(entry.get("targets") or [])) if d and d.get("supports_targets") else "—",
        status_cell(errors, missing),
        render.destination_cell(d, view, entry.get("targets")) if d else "—",
    ]


def issues_line(errors: Sequence[str], missing: Sequence[str] = (), upload_missing: Sequence[str] = ()) -> Text:
    """The line under the table: manifest problems first; otherwise the variables
    a run needs, then those only an upload needs (the env button counts both)."""
    if not errors:
        if missing:
            n = len(missing)
            head = Text(f"{plural(n, 'variable')} {agree(n, 'needs', 'need')} a value before a run:  ",
                        style=palette.WARN)
            head.append(", ".join(missing), style="dim")
        else:
            head = Text("✓ ready to run", style=palette.OK)
        if upload_missing:
            head.append("   ·   ", style="dim")
            head.append(f"{', '.join(upload_missing)} before an upload", style=palette.WARN)
        if missing or upload_missing:
            head.append("   ·   E shows the environment", style="dim")
        # One line, cut at the edge: a wrapped line takes a row from the catalog.
        head.no_wrap, head.overflow = True, "ellipsis"
        return head
    head = Text(f"{plural(len(errors), 'problem')}:  ", style=palette.WARN)
    head.append("   ·   ".join(errors[:3]), style="dim")
    if len(errors) > 3:
        head.append(f"   (+{len(errors) - 3} more: p shows the manifest)", style="dim")
    return head

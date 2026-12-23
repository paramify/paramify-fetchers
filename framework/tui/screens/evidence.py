"""Evidence: what past runs collected. Runs on the left, newest first; the selected run's files on the right, by
tool. Enter on a file shows what was collected and what about.

Reads the manifest's output folder through api.list_runs() and api.read_evidence().
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import OptionList, Static

from framework import api
from framework.issue_reports import ISSUE_REPORTS_DIR
from framework.tool_setup import fetcher_label, label
from framework.tui import palette
from framework.tui.components.rows import (
    TOP,
    Row,
    RowList,
    cells,
    heading,
    target_text,
)
from framework.tui.modals import PreviewModal
from framework.tui.screens.paramify_events import output_dir
from framework.tui.words import ago, plural

NO_RUNS = "No runs yet. ctrl+r runs the manifest."


def run_row(run: dict) -> Row:
    """One run: how long ago, and how it went."""
    text = Text(no_wrap=True, overflow="ellipsis")
    if not run["complete"]:
        text.append("● ", style=palette.WARN)
        note = "stopped before the end"
    else:
        text.append("● ", style=palette.FAIL if run["fail"] else palette.OK)
        note = f"{run['ok']} collected" + (f", {run['fail']} failed" if run["fail"] else "")
    text.append(ago(run["completed_at"] or run["started_at"] or run["run_id"]).ljust(10))
    text.append(note, style=palette.MUTED_LIGHT)
    return Row(f"run:{run['dir']}", text, run["dir"])


def file_rows(run: dict, categories: List[dict]) -> List[Row]:
    """A run's files under their tools. One no fetcher claims goes last, under its own name."""
    tool = {f["name"]: c for c in categories for f in c["fetchers"]}
    groups: Dict[str, List[Row]] = {}
    names = [fetcher_label(f["fetcher"], tool[f["fetcher"]]["name"]) if f["fetcher"] in tool else Path(f["name"]).name
             for f in run["files"]]
    width = min(max(map(len, names), default=0) + 2, 44)
    for f, name in zip(run["files"], names):
        c = tool.get(f["fetcher"])
        title = (c.get("display_name") or label(c["name"])) if c else "Other files"
        note = Text(target_text(f["target"]) if isinstance(f["target"], dict) else "", style=palette.MUTED_LIGHT)
        if f["kind"] == "issue_report":
            note = Text("scan report  ", style=palette.MUTED_LIGHT).append_text(note)
        if f["exit_code"]:
            note = Text("failed part way  ", style=palette.FAIL).append_text(note)
        mark = Text("✗ ", style=palette.FAIL) if f["exit_code"] else None
        groups.setdefault(title, []).append(Row(f"file:{f['path']}", cells(name, note, mark=mark, width=width), f["name"]))
    rest = groups.pop("Other files", None)
    if rest:
        groups["Other files"] = rest
    return [row for title, rows in groups.items() for row in [heading(title), *rows]]


class EvidencePage(Horizontal):
    HINTS = [("↑↓←→", "move"), ("enter", "open")]

    BINDINGS = [
        Binding("left", "to_runs", "Back to the runs", show=False),
        Binding("right", "to_files", "Into the run", show=False),
        Binding("tab", "other_side", "Other side", show=False),
        Binding("r", "refresh_runs", "Read the runs again"),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(id="evidence-left"):
            yield RowList(id="evidence-runs")
            yield Static("", id="evidence-dir")
        with Vertical(id="evidence-right"):
            yield Static("", id="evidence-title")
            yield RowList(id="evidence-files")
            yield Static("", id="evidence-help")

    def on_mount(self) -> None:
        self._runs: Dict[str, dict] = {}
        self._rows: Dict[str, Row] = {}
        self.rebuild_runs()

    @property
    def _run_list(self) -> RowList:
        return self.query_one("#evidence-runs", RowList)

    @property
    def _files(self) -> RowList:
        return self.query_one("#evidence-files", RowList)

    def focus_default(self) -> None:
        self.rebuild_runs()  # a run that just ended shows up
        self._run_list.focus()

    # -- data ------------------------------------------------------------- #

    def rebuild_runs(self) -> None:
        out = output_dir(self.app)
        try:
            runs = api.list_runs(out)
        except Exception as exc:  # never let a disk/JSON issue kill the UI
            runs = []
            self.notify(f"Couldn't list runs: {exc}", severity="error")
        self._runs = {f"run:{r['dir']}": r for r in runs}
        self._run_list.show([run_row(r) for r in runs] or [Row("info", Text(NO_RUNS))])
        self.query_one("#evidence-dir", Static).update(Text(f"Files are in {out}", style=palette.MUTED_LIGHT))
        self._show_run(self._run_list.current if runs else None)

    def _show_run(self, key: str | None) -> None:
        run = self._runs.get(key or "")
        categories = (getattr(self.app, "catalog_data", None) or {}).get("categories") or []
        rows = file_rows(run, categories) if run else []
        title = ""
        if run:
            title = f"{ago(run['completed_at'] or run['started_at'] or run['run_id'])}  ·  {plural(len(run['files']), 'file')}"
            rows = rows or [Row("info", Text("This run collected nothing."))]
        self._rows = {r.id: r for r in rows}
        self.query_one("#evidence-title", Static).update(Text(title))
        self.query_one("#evidence-help", Static).update("")
        self._files.show(rows, keep=TOP)

    # -- moving ------------------------------------------------------------ #

    @on(OptionList.OptionHighlighted, "#evidence-runs")
    def _on_run(self, event: OptionList.OptionHighlighted) -> None:
        if event.option_id == self._run_list.current:  # not one left over from a redraw
            self._show_run(event.option_id)

    @on(OptionList.OptionHighlighted, "#evidence-files")
    def _on_file(self, event: OptionList.OptionHighlighted) -> None:
        row = self._rows.get(event.option_id or "")
        self.query_one("#evidence-help", Static).update(Text(row.help if row else ""))

    @on(OptionList.OptionSelected, "#evidence-runs")
    def action_to_files(self) -> None:
        if self._files.current is not None:
            self._files.focus()

    @on(OptionList.OptionSelected, "#evidence-files")
    def _on_open(self, event: OptionList.OptionSelected) -> None:
        self._open_file((event.option_id or "").removeprefix("file:"))

    def action_to_runs(self) -> None:
        self._run_list.focus()

    def action_other_side(self) -> None:
        self.action_to_runs() if self._files.has_focus else self.action_to_files()

    def action_refresh_runs(self) -> None:
        self.rebuild_runs()
        self.notify("Read the runs again.")

    # -- detail ----------------------------------------------------------- #

    def _open_file(self, path: str) -> None:
        p = Path(path)
        if ISSUE_REPORTS_DIR in p.parts:
            try:
                text = api.preview_issue_report(p)
            except Exception as exc:
                self.notify(f"Couldn't read the scan report: {exc}", severity="error", timeout=8)
                return
            self.app.push_screen(PreviewModal(text, title=p.name))
            return
        try:
            ev = api.read_evidence(p)
        except Exception as exc:
            self.notify(f"Couldn't read the evidence: {exc}", severity="error", timeout=8)
            return
        self.app.push_screen(PreviewModal(self._format(path, ev), title=p.name))

    @staticmethod
    def _format(path: str, ev: dict) -> str:
        # ensure_ascii=False for the same reason the CLI's evidence view does it:
        # \u2014 in place of the characters the tenant actually uses is unreadable.
        payload = json.dumps(ev.get("payload"), indent=2, default=str, ensure_ascii=False)
        if not ev.get("enveloped"):
            return f"{Path(path).name}\n\n{payload}"

        md = ev.get("metadata") or {}
        lines = [
            f"{md.get('fetcher_name', '?')}  v{md.get('fetcher_version', '?')}  [{md.get('category', '?')}]",
            f"status: {md.get('status', '?')}   exit {md.get('exit_code', '?')}   collected {md.get('collected_at', '?')}",
        ]
        tgt = md.get("target")
        if isinstance(tgt, dict) and tgt:
            lines.append("target: " + "  ".join(f"{k}={v}" for k, v in tgt.items()))
        es = md.get("evidence_set")
        if isinstance(es, dict):
            lines.append(f"evidence set: {es.get('reference_id', '')} — {es.get('name', '')}")
            if es.get("instructions"):
                lines.append(f"  instructions: {es['instructions']}")
        if md.get("error"):
            lines.append(f"error: {md['error']}")
        lines += ["", "payload:", payload]
        return "\n".join(lines)

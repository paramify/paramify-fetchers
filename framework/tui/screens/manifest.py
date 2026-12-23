"""Manifest editor (Phase 2).

Edits the App's in-memory manifest dict entirely through framework.api: a
DataTable of entries on the left, a live contract/values detail on the right,
and an issues bar (api.validate) at the bottom. Every mutation goes through a
modal -> api.* mutator -> rebuild, mirroring the Bagels write path.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence

from rich.console import RenderableType
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Input, Static

from framework import api
from framework.contract import ManifestEntry
from framework.runner.manifest_loader import entry_keys
from framework.tui import kinds, palette, render
from framework.tui.components.detail import FocusCatalog, ManifestChanged, ShowDetail
from framework.tui.components.keys import BUTTON_ROW_BINDINGS, ButtonRowNav
from framework.tui.components.table import DataTable
from framework.tui.screens.setup.assessments import AssessmentPicker
from framework.tui.screens.setup.editing import ManifestEditing
from framework.tui.screens.setup.entry_form import EntryForm
from framework.tui.screens.setup.upload_settings import UploadSettings
from framework.tui.words import agree, frequency, plural


class _ValueButton(Button):
    """A settings-row button that shows a value, and takes the width of a new one.

    Textual's Button repaints when its label changes but does not lay itself out
    again, so a `width: auto` button kept the width of the label it was first
    laid out with: "—" became "t" for tate.mccauley until the window was resized.
    """

    def watch_label(self) -> None:
        self.refresh(layout=True)


class ManifestPanel(ManifestEditing, EntryForm, AssessmentPicker, UploadSettings, ButtonRowNav, Vertical):
    """The manifest editor: settings row, entries table, and (with detail=True)
    the selected entry's detail beside the table.

    With detail=False the detail pane is left out and ShowDetail bubbles to the
    page that hosts the panel, which shows it in a shared pane.
    """

    # `a` moves to the catalog filter: fetchers are added from the catalog.
    # `s` saves too, but every change saves itself, so it is not listed.
    _HINTS = [
        ("a", "find to add"), ("e", "entry"), ("x", "remove"), ("t", "targets"),
        ("v", "validate"), ("p", "preview"),
    ]

    @property
    def HINTS(self) -> list:  # noqa: N802 — the workspace reads HINTS off every page
        # `A` only does something on a scan report and `P` on a pipeline entry, so
        # each is listed only there (the keys stay bound and explain themselves elsewhere).
        d = self._descriptors().get(self._selected) if self._selected else None
        extra = []
        if kinds.kind_of(d) == kinds.SCAN_REPORT:
            extra.append(("A", "assessment"))
        if (d or {}).get("pipeline"):
            extra.append(("P", "preset"))
        return self._HINTS[:4] + extra + self._HINTS[4:]

    BINDINGS = [
        Binding("a", "add_fetcher", "Find to add"),
        Binding("e", "edit_entry", "Entry"),
        Binding("x", "remove_entry", "Remove"),
        Binding("t", "edit_targets", "Targets"),
        Binding("A", "pick_assessment", "Assessment"),
        Binding("P", "preset_sheet", "Preset"),
        Binding("s", "save", "Save"),
        Binding("v", "validate", "Validate"),
        Binding("p", "preview", "Preview"),
        *BUTTON_ROW_BINDINGS,
    ]

    def __init__(self, *, detail: bool = True, **kwargs) -> None:
        super().__init__(**kwargs)
        self._has_detail = detail
        if not detail:
            self.add_class("no-detail")

    def compose(self) -> ComposeResult:
        with Horizontal(id="manifest-top"):
            yield Static("output dir:", classes="inline-label")
            # select_on_focus off: Textual selects the whole value on focus, so
            # the first keystroke replaced the existing path wholesale.
            yield Input(placeholder="./evidence", id="manifest-output-dir", select_on_focus=False)
            yield from self._settings_buttons()
        with Horizontal(id="manifest-body"):
            with Vertical(id="manifest-entries-panel", classes="panel"):
                yield DataTable(id="manifest-entries")
                yield Static("", id="manifest-empty-hint", classes="empty-hint")
            if self._has_detail:
                with VerticalScroll(id="manifest-detail-scroll", classes="panel"):
                    yield Static(render.empty_detail("No fetcher selected."), id="manifest-detail")
        yield Static(id="manifest-issues")

    def _settings_buttons(self) -> ComposeResult:
        yield Static("stack:", classes="inline-label after-button")
        yield _ValueButton("—", id="manifest-stack")
        yield Static("owner:", classes="inline-label after-button")
        yield _ValueButton("—", id="manifest-owner")
        yield Static("frequency:", classes="inline-label after-button")
        yield _ValueButton("—", id="manifest-schedule")
        yield Static("env:", classes="inline-label after-button")
        yield _ValueButton("—", id="manifest-env")
        yield Button("Save", id="btn-save")

    def on_mount(self) -> None:
        self._selected: Optional[str] = None  # the fetcher (use) of the selected row
        self._selected_key: Optional[str] = None  # its entry key: x, x#1
        self._key_use: Dict[str, str] = {}
        self._errors: List[str] = []
        # {entry key: merged config view}, rebuilt with the table (api.effective_config)
        self._config_view: Dict[str, List[dict]] = {}
        # api.generate_env()'s variables: names, notes and whether each is set, never a value
        self._env_vars: List[dict] = []
        # The default upload.yaml, parsed once per rebuild for the detail's frequency row.
        self._upload_cfg: Optional[dict] = None
        self.query_one("#manifest-entries-panel", Vertical).border_title = "fetchers"
        if self._has_detail:
            self.query_one("#manifest-detail-scroll", VerticalScroll).border_title = "detail"
        else:
            # On the Fetchers page an empty manifest hides its table; the hint takes
            # its place as the focus stop, so the manifest's keys stay in reach.
            self.query_one("#manifest-empty-hint", Static).can_focus = True
        dt = self.query_one("#manifest-entries", DataTable)
        dt.cursor_type = "row"
        dt.zebra_stripes = True
        # kind + sends to: the two kinds go to different places, and a scan
        # report goes nowhere until the manifest names its assessment. Sends to
        # is last because it is the widest: on a narrow terminal it is what runs
        # off the edge, not status (the detail pane shows it in full). No mode
        # column: targets already reads "—" for a fetcher that runs once.
        dt.add_columns("fetcher", "kind", "secrets", "config", "targets", "status", "sends to")
        self.rebuild()

    # -- state access ----------------------------------------------------- #


    # -- rebuild ---------------------------------------------------------- #

    def rebuild(self) -> None:
        dt = self.query_one("#manifest-entries", DataTable)
        if self._manifest is None:
            dt.clear()
            self._set_empty(f"No manifest open. Press [bold {palette.ACCENT}]m[/] to pick one.")
            self._set_issues(["no manifest open"])
            self.post_message(ManifestChanged(set()))
            return

        self._upload_cfg = None  # read again, at most once, for this rebuild's details
        out = self._run().get("output_dir", "") or ""
        odi = self.query_one("#manifest-output-dir", Input)
        if odi.value != out:
            odi.value = out

        self.query_one("#manifest-stack", Button).label = self._stack_label()
        self.query_one("#manifest-owner", Button).label = (self._run().get("paramify") or {}).get("owner") or "—"
        self.query_one("#manifest-schedule", Button).label = frequency((self._run().get("schedule") or {}).get("every"))

        descriptors = self._descriptors()
        entries = self._entries()
        # One discovery pass shared by validate + effective_config: each would
        # otherwise walk and schema-validate all ~125 fetcher.yaml files, and
        # rebuild() runs on every mutation and tab switch.
        try:
            discovered = api.discover(self.app.root_path)
        except Exception:  # never let a discovery failure kill the UI
            discovered = {"fetchers": {}, "platforms": {}}
        try:
            api.refresh_env(self.app.root_path)  # a ${env:} reference reads .env, as the run does
            self._errors = api.validate(self._manifest, self.app.root_path, **discovered)
        except Exception as exc:  # never let a validation crash kill the UI
            self._errors = [f"couldn't check the manifest: {exc}"]
        # One row per entry, keyed by entry key (`x`, `x#1`): two entries of one
        # fetcher used to share a key, which the table refuses. Everything a row
        # shows is read by that key too, so each row shows its own entry.
        keys = entry_keys([ManifestEntry(use=str(e.get("use", "?"))) for e in entries])
        by_key = self._bucket_errors(self._errors, entries)
        try:
            self._config_view = api.effective_config(self._manifest, keys, self.app.root_path, **discovered)
        except Exception:  # never let a config-merge failure kill the UI
            self._config_view = {}
        try:
            self._env_vars = api.generate_env(self.app.root_path, self._manifest, found=discovered)["variables"]
        except Exception:  # an unreadable .env must not kill the UI either
            self._env_vars = []
        self._paint_env_button()

        dt.clear()
        row_keys: List[str] = []
        self._key_use = {}
        for e, ekey in zip(entries, keys):
            use = e.get("use", "?")
            self._key_use[ekey] = use
            d = descriptors.get(use)
            fanout = bool(d and d.get("supports_targets"))
            sset, stot = self._secret_counts(d, e)
            cset, ctot = self._config_counts(self._config_view.get(ekey))
            ntargets = len(e.get("targets") or [])
            errs = by_key.get(ekey, [])
            status = self._status_cell(errs, render.env_missing(self._env_vars, use))
            name = Text(use)
            name.append_text(palette.fetcher_tags(d))
            dt.add_row(
                name,
                render.kind_pill(kinds.kind_of(d)) if d else "—",
                f"{sset}/{stot}" if stot else "—",
                f"{cset}/{ctot}" if ctot else "—",
                str(ntargets) if fanout else "—",
                status,
                render.destination_cell(d, self._config_view.get(ekey)) if d else "—",
                key=ekey,
            )
            row_keys.append(ekey)

        empty = (
            f"The manifest is empty. Press [bold {palette.ACCENT}]a[/] to add fetchers."
            if self._has_detail
            else f"Press [bold {palette.ACCENT}]a[/] on a fetcher to add it."
        )
        self._set_empty(None if entries else empty)

        # preserve selection across rebuilds
        if row_keys:
            if self._selected_key in row_keys:
                target = self._selected_key
            else:
                target = next((k for k in row_keys if self._key_use[k] == self._selected), row_keys[0])
            self._selected_key = target
            self._selected = self._key_use[target]
            try:
                dt.move_cursor(row=dt.get_row_index(target))
            except Exception:
                pass
        else:
            self._selected = self._selected_key = None

        self._refresh_detail()
        run_missing = render.env_missing(self._env_vars, run=True)
        upload_missing = [n for n in render.env_missing(self._env_vars) if n not in run_missing]
        self._set_issues(self._errors, run_missing, upload_missing)
        if not self._has_detail:
            # Under the catalog, whose list is titled "fetchers", this one is the manifest.
            self.query_one("#manifest-entries-panel", Vertical).border_title = f"manifest ({len(entries)})"
        self.post_message(ManifestChanged(self.in_manifest()))

    def _set_empty(self, hint: Optional[str]) -> None:
        """Show the hatched placeholder (with the given message) instead of the
        entries table, or the table again when hint is None."""
        if hint:
            self.query_one("#manifest-empty-hint", Static).update(hint)
        self.query_one("#manifest-entries-panel", Vertical).set_class(bool(hint), "empty")

    def _refresh_detail(self) -> None:
        # A panel with its own pane writes it at once; otherwise the host shows it.
        if self._has_detail:
            self.query_one("#manifest-detail", Static).update(self.current_detail())
        else:
            self.post_message(ShowDetail(self.current_detail(), self))
        # The hints follow the selected row (`P` is listed on a pipeline entry).
        update = getattr(self.screen, "_update_chrome", None)
        if update is not None:
            update()

    def current_detail(self) -> RenderableType:
        """What the detail pane shows for the selected entry."""
        use = self._selected
        if not use or self._manifest is None:
            return render.empty_detail("No fetcher selected. Press a to add one.")
        # The selected entry (`x#1`), not the first that uses this fetcher.
        key = self._selected_entry_key()
        entry = self._keyed_entry(key)
        d = self._descriptors().get(use)
        # Bucket against the full entry list so index-prefixed (entry[i]) errors
        # attribute correctly, then take this entry's slice.
        errs = self._bucket_errors(self._errors, self._entries()).get(key, [])
        freq = None
        if d and d.get("evidence_set"):
            if self._upload_cfg is None:
                self._upload_cfg = api.default_upload_values(self.app.root_path)
            freq = api.entry_frequency(self._manifest, entry, d["evidence_set"].get("frequency"),
                                       self.app.root_path, upload_cfg=self._upload_cfg)
        return render.entry_detail(d, entry, errs, self._config_view.get(key), frequency=freq)

    @staticmethod
    def _status_cell(errors: List[str], missing: List[str]) -> Text:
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

    def _paint_env_button(self) -> None:
        button = self.query_one("#manifest-env", Button)
        missing = render.env_missing(self._env_vars)
        if not self._env_vars:
            button.label = "—"
        elif missing:
            button.label = f"✗ {len(missing)} missing"
        else:
            button.label = "✓ all set"
        button.set_class(bool(missing), "env-missing")

    def _set_issues(self, errors: List[str], missing: Sequence[str] = (), upload_missing: Sequence[str] = ()) -> None:
        """The line under the table: manifest problems first; otherwise the variables
        a run needs, then those only an upload needs (the env button counts both)."""
        issues = self.query_one("#manifest-issues", Static)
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
            issues.update(head)
            return
        head = Text(f"{plural(len(errors), 'problem')}:  ", style=palette.WARN)
        head.append("   ·   ".join(errors[:3]), style="dim")
        if len(errors) > 3:
            head.append(f"   (+{len(errors) - 3} more: p shows the manifest)", style="dim")
        issues.update(head)

    # -- per-entry summaries --------------------------------------------- #

    @staticmethod
    def _secret_counts(d: Optional[dict], e: dict) -> tuple:
        if not d:
            return (0, 0)
        top = [s for s in d.get("secrets", []) if not s.get("per_target")]
        have = e.get("secrets") or {}
        return (sum(1 for s in top if s["name"] in have), len(top))

    @staticmethod
    def _config_counts(view: Optional[List[dict]]) -> tuple:
        """(explicitly set, total applicable) from api.effective_config()'s view.

        "Set" means a value was supplied — in the entry or at the category level.
        Counting only the entry's own block reported category config as unset.
        """
        if not view:
            return (0, 0)
        return (sum(1 for c in view if c.get("source") not in (None, "default")), len(view))

    @staticmethod
    def _bucket_errors(errors: List[str], entries: List[dict]) -> Dict[str, List[str]]:
        """{entry key: its errors}. api.validate() uses two prefix conventions:
        "<entry key>: ..." / "<entry key> ..." for known entries, and
        "entry[<i>] uses unknown fetcher: <use>" for undiscovered ones. Attribute
        both so an unknown-fetcher row never shows a misleading ✓, and so an
        error about `x#1` shows on that row only."""
        keys = entry_keys([ManifestEntry(use=str(e.get("use", "?"))) for e in entries])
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


    # -- events ----------------------------------------------------------- #

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        key = event.row_key.value
        self._selected_key = key
        self._selected = self._key_use.get(key, key)
        self._refresh_detail()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        # Enter on a row edits it — what a table row implies, and previously the
        # one key on this page that did nothing at all.
        self.action_edit_entry()

    @on(Input.Submitted, "#manifest-output-dir")
    def _on_output_dir(self, event: Input.Submitted) -> None:
        self._commit_output_dir(event.value.strip() or "./evidence")

    @on(Input.Blurred, "#manifest-output-dir")
    def _on_output_dir_blurred(self, event: Input.Blurred) -> None:
        # Commit on blur as well as enter: an edit that was never submitted got
        # silently reverted by the next rebuild(). A cleared field is left alone
        # (that's an empty field, not a request for the default).
        if event.value.strip():
            self._commit_output_dir(event.value.strip())


    @on(Button.Pressed, "#manifest-stack")
    def _on_stack(self) -> None:
        self.action_pick_stack()


    @on(Button.Pressed, "#manifest-owner")
    def _on_owner(self) -> None:
        self.action_pick_owner()


    @on(Button.Pressed, "#manifest-env")
    def _on_env(self) -> None:
        self.action_environment()

    def action_environment(self) -> None:
        self.app.open_environment()

    @on(Button.Pressed, "#manifest-schedule")
    def _on_schedule(self) -> None:
        self.action_pick_schedule()


    @on(Button.Pressed, "#btn-save")
    def _on_btn_save(self) -> None:
        self.action_save()

    # -- actions ---------------------------------------------------------- #

    def action_add_fetcher(self) -> None:
        # Fetchers are added from the catalog above, on the same page.
        self.post_message(FocusCatalog())

    def add_fetchers(self, names: List[str]) -> List[str]:
        """Add fetchers to the manifest and return the names added.

        A comparator brings its inputs with it. Each added fetcher's entry-level
        secrets are wired to their suggested env var names: the default is almost
        always correct, so the edit form is only needed where a name differs.
        (Per-target secrets are not wired: each target usually needs its own
        credential.) The table cursor moves to the last fetcher asked for.
        """
        m = self._manifest
        if m is None or not names:
            return []
        descriptors = self._descriptors()
        try:
            fetchers = api.discover(self.app.root_path)["fetchers"]
        except Exception:  # never let a discovery failure kill the UI
            fetchers = {}
        added = [a for name in names for a in api.add_entry(m, name, fetchers)]
        wired = False
        for name in added:
            d = descriptors.get(name)
            for s in (d or {}).get("secrets", []):
                if not s.get("per_target") and s.get("env"):
                    api.set_secret(m, name, s["name"], s["env"])
                    wired = True
        # Both: rebuild keeps the old row while _selected_key still names one.
        self._selected = self._selected_key = names[-1]
        self._autosave()
        self.rebuild()
        if added:
            asked = [n for n in names if n in added]
            inputs = len(added) - len(asked)
            message = f"Added {', '.join(asked) or ', '.join(added)}"
            if asked and inputs:
                message += f" and {plural(inputs, 'input')}"
            message += "."
            if wired:
                # On the Fetchers page focus stays in the catalog, where e does nothing.
                how = "e to change" if self._has_detail else "tab, then e to change"
                message += f" Its secrets use their default env vars ({how})."
            self.notify(message)
        return added

    def in_manifest(self) -> set:
        """The fetchers the manifest uses."""
        return {str(e.get("use")) for e in self._entries() if e.get("use")}

    def select(self, use: str) -> None:
        """Move the table cursor to the entry for `use`."""
        dt = self.query_one("#manifest-entries", DataTable)
        try:
            row = dt.get_row_index(use)
        except Exception:
            return
        self._selected = self._selected_key = use
        dt.move_cursor(row=row)
        self._refresh_detail()


    def action_validate(self) -> None:
        self.rebuild()
        n = len(self._errors)
        self.notify("Ready to run." if n == 0 else f"{plural(n, 'problem')}: see the detail pane.")


    # -- focus ------------------------------------------------------------ #

    def focus_default(self) -> None:
        table = self.query_one("#manifest-entries", DataTable)
        hint = self.query_one("#manifest-empty-hint", Static)
        # An empty manifest hides its table; on the Fetchers page its hint takes focus instead.
        (hint if not table.display and hint.can_focus else table).focus()

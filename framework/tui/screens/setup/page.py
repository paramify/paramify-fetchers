"""Set up: the user's tools on the left, everything about the selected one on the right.

One page per tool, because that is how the values work: a tool has one set of credentials and one list of
accounts, and nearly every fetcher of it uses them (framework.tool_setup). Enter opens or edits the line it
is on, space ticks a fetcher, esc goes back. Every other action is under `?`.

rows.py says what the lines read; this module turns a key on a line into a framework.api call, then saves
and draws the page again from the manifest.
"""

from __future__ import annotations

import os
from copy import deepcopy
from typing import Any, Callable, Dict, List, Optional

from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import OptionList, Static

from framework import api, patterns
from framework.envgen import ValueSet
from framework.paramify_auth import (
    BASE_URL_ENV,
    DEFAULT_BASE_URL,
    READ_TOKEN_ENV,
    UPLOAD_TOKEN_ENV,
    api_address,
)
from framework.secret_resolver import env_var_name
from framework.tool_setup import (
    EntryView,
    ToolView,
    env_for_target,
    fetcher_label,
    label,
)
from framework.tui import palette
from framework.tui.components.rows import TOP, Row, RowList
from framework.tui.modals import ConfirmModal, FormModal
from framework.tui.screens.setup import rows as R
from framework.tui.screens.setup.about import about_text
from framework.tui.screens.setup.add_tool import AddToolModal
from framework.tui.screens.setup.assessments import AssessmentPicker
from framework.tui.screens.setup.browse import BrowseModal, Found
from framework.tui.screens.setup.checking import ToolCheck
from framework.tui.screens.setup.editing import ManifestEditing
from framework.tui.screens.setup.upload_settings import UploadSettings
from framework.tui.words import a_or_an, agree, plural

ADD, BROWSE, UPLOAD = "add", "browse", "upload"  # the lines on the left that are not tools


class SetupPage(ManifestEditing, AssessmentPicker, UploadSettings, ToolCheck, Horizontal):
    HINTS = [("↑↓←→", "move"), ("enter", "open"), ("space", "tick"), ("i", "details")]

    BINDINGS = [
        Binding("left", "to_tools", "Back to the tools", show=False),
        Binding("right", "to_rows", "Into the tool", show=False),
        Binding("tab", "other_side", "Other side", show=False),
        Binding("a", "add_tool", "Add a tool"),
        Binding("b", "browse", "Browse all fetchers"),
        Binding("i", "about", "About this fetcher"),
        Binding("x,delete", "remove", "Remove this line"),
        Binding("plus", "tick_all", "Tick every fetcher of this tool"),
        Binding("minus", "untick_all", "Untick every fetcher of this tool"),
        Binding("p", "preview", "Show the manifest file"),
        Binding("s", "save", "Save the manifest again", show=False),
    ]

    SHORT = 26  # below this height the page drops its blank rows

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._rows: Dict[str, Row] = {}
        # ManifestEditing's selection: the fetcher whose page is open.
        self._selected: Optional[str] = None
        self._selected_key: Optional[str] = None
        self._browsing: Optional[BrowseModal] = None  # open over this page
        self._key_use: Dict[str, str] = {}
        self._start()

    def _start(self) -> None:
        """Forget the last manifest: nothing entered for one may turn up in another."""
        self._path = self.app.manifest_path if self.is_attached else None
        self._views: Dict[str, ToolView] = {}
        self._problems: List[str] = []
        self._place = ""  # the left line whose page is on the right; the first that needs something, to begin with
        self._fetcher: Optional[str] = None  # the entry key whose own page is open
        self._right_side = False  # which side had focus last
        self._new: List[str] = []  # tools added here with nothing ticked yet; the manifest can't hold them
        self._show_all: set = set()
        # Each tool's shared targets as last shown: they settle a tie between entries, and come back
        # when every fetcher was unticked and one is ticked again.
        self._shared: Dict[str, List[dict]] = {}
        self._advanced = False
        self._forget_checks()

    def compose(self) -> ComposeResult:
        with Vertical(id="setup-left"):
            yield RowList(id="setup-tools")
            yield Static("", id="setup-overall")
        with Vertical(id="setup-right"):
            yield Static("", id="setup-title")
            yield Static("", id="setup-status")
            yield RowList(id="setup-rows")
            yield Static("", id="setup-help")

    def on_mount(self) -> None:
        self.set_interval(1, self._tick_clock)
        self.rebuild()

    def on_resize(self, event: events.Resize) -> None:
        roomy = event.size.height >= self.SHORT
        self.set_class(not roomy, "short")
        if self._list.roomy != roomy:
            self._list.roomy = roomy
            self._draw_page()

    # -- what is on screen -------------------------------------------------- #

    @property
    def _tools(self) -> RowList:
        return self.query_one("#setup-tools", RowList)

    @property
    def _list(self) -> RowList:
        return self.query_one("#setup-rows", RowList)

    @property
    def _categories(self) -> Dict[str, dict]:
        return {c["name"]: c for c in (getattr(self.app, "catalog_data", None) or {}).get("categories") or []}

    @property
    def placed(self) -> List[str]:
        """Every tool on the page, with or without a fetcher ticked."""
        return [*self._views, *self._new]

    @property
    def views(self) -> List[ToolView]:
        return list(self._views.values())

    def _open_entry(self) -> Optional[EntryView]:
        view = self._views.get(self._place)
        return next((e for e in view.entries if e.key == self._fetcher), None) if view else None

    def rebuild(self) -> None:
        """Read the manifest again and draw both sides."""
        if self.app.manifest_path != self._path:
            self._start()
        m = self._manifest
        if m is None:
            self._views, self._problems = {}, ["No manifest is open. Press m to pick one."]
        else:
            try:
                out = api.tool_views(m, self.app.root_path, list(self._categories.values()), self.app.found,
                                     self._shared)
                self._views = {t.category: t for t in out["tools"]}
                self._problems = out["problems"]
                self._shared |= {t.category: t.targets for t in out["tools"]}
            except Exception as exc:  # never let a manifest the framework can't read kill the UI
                self._views, self._problems = {}, [f"Couldn't check the manifest: {exc}"]
        self._new = [c for c in self._new if c not in self._views]
        self._draw_tools()
        self._draw_page()
        if self._browsing is not None:
            self._browsing.redraw()

    def _draw_tools(self) -> None:
        rows = []
        for name in self.placed:
            view = self._views.get(name)
            text = Text(no_wrap=True, overflow="ellipsis")
            ready = view is not None and view.ready
            text.append("● ", style=palette.OK if ready else palette.WARN)
            text.append(self._title(name).ljust(17))
            text.append(f" {len(view.entries) if view else 0}", style=palette.MUTED_LIGHT)
            rows.append(Row(name, text))
        rows.append(Row(ADD, Text("+ Add a tool", style=palette.ACCENT)))
        rows.append(Row(BROWSE, Text("  Browse all fetchers", style=palette.ACCENT)))
        rows.append(Row(UPLOAD, Text("  Upload settings", style=palette.MUTED_LIGHT)))
        if self._place not in [r.id for r in rows]:
            self._place = next((v.category for v in self.views if not v.ready), rows[0].id)
        self._tools.show(rows, keep=self._place)

        overall = Text()
        if self._problems:
            overall.append(self._problems[0], style=palette.WARN)
        elif rows[0].id == ADD:
            overall.append("Start by adding a tool you use.")
        else:
            n, ready = len(self._views) + len(self._new), sum(v.ready for v in self.views)
            overall.append(f"{ready} of {n} ready", style=palette.OK if ready == n else palette.WARN)
            if ready:
                overall.append("\nctrl+r runs " + ("them" if ready > 1 else "it"))
        self.query_one("#setup-overall", Static).update(overall)

    def _draw_page(self, keep: Optional[str] = None) -> None:
        place, view = self._place, self._views.get(self._place)
        ev = self._open_entry()
        if ev is None:
            self._fetcher = self._selected = self._selected_key = None
        else:
            self._selected, self._selected_key, self._key_use = ev.use, ev.key, {ev.key: ev.use}
        status: Text = Text("")
        if place in (ADD, BROWSE):
            title = "Welcome" if not self._views else "Add a tool" if place == ADD else "Browse all fetchers"
            rows = R.add_rows(len(self._categories), len(self._listed()), bool(self._key_held()))
        elif place == UPLOAD:
            title = "Upload settings"
            source = api.value_sources(self.app.root_path, [UPLOAD_TOKEN_ENV]).get(UPLOAD_TOKEN_ENV)
            rows = R.upload_rows(self._run(), self._stack_label(), source, UPLOAD_TOKEN_ENV)
        elif ev is not None and view is not None:
            d = self._descriptors()[ev.use]
            title = f"{view.title}  ›  {fetcher_label(ev.key, place)}"
            status = Text("esc goes back", style=palette.MUTED_LIGHT)
            config = self._config_of(ev.key)
            entry = self._keyed_entry(ev.key)
            declared = (d.get("evidence_set") or {}).get("frequency")
            every = api.entry_frequency(self._manifest, entry, declared, self.app.root_path)
            rows = R.fetcher_rows(d, entry, ev, view, config, self._advanced, every)
        else:
            title = self._title(place)
            status = self._check_status() if place in self._checking else R.status_line(view)
            config = ((self._run().get("platforms") or {}).get(place) or {}).get("config") or {}
            rows = R.tool_rows(self._categories[place], view, config, place in self._show_all,
                               self._found.get(place), len(self._suggested(place)), place in self._checking)
        self._rows = {r.id: r for r in rows}
        self.query_one("#setup-title", Static).update(Text(title))
        self.query_one("#setup-status", Static).update(status)
        self._list.show(rows, keep=keep)

    def _config_of(self, key: str) -> List[dict]:
        """Every setting an entry takes: its fetcher's own and those its whole tool declares."""
        return api.effective_config(self._manifest, [key], self.app.root_path, **self.app.found)[key]

    def _title(self, category: str) -> str:
        return self._categories.get(category, {}).get("display_name") or label(category)

    # -- moving ------------------------------------------------------------- #

    @on(OptionList.OptionHighlighted, "#setup-tools")
    def _on_tool_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        # Drawing the list moves its cursor too; only a different tool opens another page.
        if self._tools.current == event.option_id and event.option_id != self._place:
            self._place, self._fetcher, self._advanced = event.option_id, None, False
            self._draw_page(keep=BROWSE if self._place == BROWSE else self._first_need() or TOP)

    @on(OptionList.OptionHighlighted, "#setup-rows")
    def _on_row_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        row = self._rows.get(event.option_id or "")
        self.query_one("#setup-help", Static).update(Text(row.help if row else ""))

    @on(OptionList.OptionSelected, "#setup-tools")
    def _on_tool_selected(self, event: OptionList.OptionSelected) -> None:
        {ADD: self.action_add_tool, BROWSE: self.action_browse}.get(event.option_id, self._list.focus)()

    def action_to_tools(self) -> None:
        self.action_back()

    def action_to_rows(self) -> None:
        self._list.focus()

    def action_other_side(self) -> None:
        (self._tools if self._list.has_focus else self._list).focus()

    def action_back(self) -> None:
        """Out of a fetcher's page to its tool, then to the tools."""
        if self._fetcher is not None:
            key, self._fetcher, self._advanced = self._fetcher, None, False
            self._draw_page(keep=f"fetcher:{key}")
        else:
            self._tools.focus()

    def on_descendant_focus(self, event) -> None:
        self._right_side = event.widget is self._list

    def focus_default(self) -> None:
        if not self._views and not self._new:
            self._tools.focus()
        elif self._list.has_focus:
            self.action_back()
        elif self._right_side:  # back from another tab: carry on where the user was
            self._list.focus()
        else:
            self._tools.focus()

    def open_tool(self, category: str, fetcher: Optional[str] = None, sign_in: bool = False) -> None:
        """Show a tool's page, on its first missing value or on one fetcher (search, a run that can't start).
        `sign_in`: on its credentials when it has them, because they were refused."""
        if category not in self._views and category not in self._new:
            self._new.append(category)
        self._place, self._fetcher, self._advanced = category, None, False
        if fetcher:
            self._show_all.add(category)
        self._draw_tools()
        self._draw_page()
        row = next((r for r in (f"fetcher:{fetcher}", f"pick:{fetcher}") if r in self._rows), None)
        if sign_in:
            row = next((r for r in self._rows if r.startswith("cred:")), row)
        self._list.show(list(self._rows.values()), keep=row or self._first_need() or self._first_pick())
        self._list.focus()

    def _first_need(self) -> Optional[str]:
        """The first line that stops the tool from being ready."""
        view = self._views.get(self._place)
        if view is None:
            return self._first_pick()
        for c in view.credentials:
            if c.required and not c.source:
                return f"cred:{c.env}"
        if not view.targets and any(not e.follows or e.needs or not self._keyed_entry(e.key).get("targets")
                                    for e in view.entries if e.takes_targets) and any(f["required"] for f in view.fields):
            return "target:add"
        needy = next((e for e in view.entries if e.needs), None)
        return f"fetcher:{needy.key}" if needy else None

    def _first_pick(self) -> Optional[str]:
        """Where to start on a tool with nothing ticked: the check that ticks for you, else the first fetcher."""
        return "check" if "check" in self._rows else next((r for r in self._rows if r.startswith("pick:")), None)

    # -- keys on a line ------------------------------------------------------ #

    @on(OptionList.OptionSelected, "#setup-rows")
    def _on_row_selected(self, event: OptionList.OptionSelected) -> None:
        kind, _, rest = (event.option_id or "").partition(":")
        run = {
            "cred": lambda: self.ask_credential(rest),
            "target": lambda: self._ask_target(None if rest == "add" else int(rest)),
            "setting": lambda: self._ask_setting(rest),
            "fetcher": lambda: self._open_fetcher(rest),
            "pick": lambda: self._tick(rest),
            "about": self.action_about,
            "find": lambda: self.action_add_tool(ask=True),
            BROWSE: self.action_browse,
            "variable": lambda: self._ask_variable(rest),
            "toggle_all": self._toggle_all,
            "check": self.check,
            "suggested": lambda: self.add(self._suggested(self._place)),
            "follow": self._follow,
            "advanced": self._toggle_advanced,
            "assessment": self.action_pick_assessment,
            "preset": self.action_preset_sheet,
            "remove": self.action_remove,
            ADD: self.action_add_tool,
            "stack": self.action_pick_stack,
            "owner": self.action_pick_owner,
            "schedule": self.action_pick_schedule,
            "output": self._ask_output,
            UPLOAD: self.edit_upload,
        }.get(kind)
        if run is not None:
            run()

    @on(RowList.Ticked)
    def _on_ticked(self, event: RowList.Ticked) -> None:
        kind, _, rest = event.row_id.partition(":")
        if kind == "pick":
            self._tick(rest)
        elif kind == "fetcher":
            self._untick([rest])

    def _changed(self, message: str = "", keep: Optional[str] = None) -> None:
        self._autosave()
        self.rebuild()
        if keep:
            self._list.show(list(self._rows.values()), keep=keep)
        if message:
            self.notify(message)

    # -- fetchers ------------------------------------------------------------- #

    def add(self, names: List[str], category: Optional[str] = None) -> None:
        m = self._manifest
        if m is None or not names:
            return
        added = api.add_fetchers(m, names, self.app.root_path, list(self._categories.values()), self.app.found,
                                 self._shared)
        self._show_all.add(category or self._place)
        self._sync_env()
        extra = [n for n in added if n not in names]
        self._changed(f"Also added {', '.join(extra)}, which {agree(len(names), 'it reads', 'they read')}." if extra else "")

    def _tick(self, name: str) -> None:
        self.add([name])
        self._list.show(list(self._rows.values()), keep=f"fetcher:{name}")

    def _untick(self, keys: List[str]) -> None:
        m, view = self._manifest, self._views.get(self._place)
        if m is None or view is None:
            return
        entries = {e.key: e for e in view.entries if e.key in keys}
        last = len(entries) == len(view.entries)
        own = self._lost_by_unticking(entries)

        def remove(ok: Optional[bool]) -> None:
            if not ok:
                return
            self._show_all.add(self._place)
            # From the last one back: removing `x` renames `x#1`.
            for key in reversed([k for k, _ in self._keyed() if k in entries]):
                api.remove_entry(m, entries[key].use, entry_key=key)
            place = self._place
            if last and place not in self._new:
                self._new.append(place)  # still on screen, with nothing ticked
            self._fetcher = None
            first = next(iter(entries.values()))
            self._autosave()
            self.rebuild()
            self._list.show(list(self._rows.values()), keep=f"pick:{first.use}")

        if own:
            what = own[0] if len(own) == 1 else plural(len(own), "fetcher")
            self.app.push_screen(ConfirmModal(
                f"{what} {agree(len(own), 'has', 'have')} values entered only there. Untick and lose them?"), remove)
        else:
            remove(True)

    def _lost_by_unticking(self, entries: Dict[str, EntryView]) -> List[str]:
        """The entries that hold something ticking them again would not bring back."""
        trial = deepcopy(self._manifest)
        for key in reversed([k for k, _ in self._keyed() if k in entries]):
            api.remove_entry(trial, entries[key].use, entry_key=key)
        api.add_fetchers(trial, dict.fromkeys(e.use for e in entries.values()), self.app.root_path,
                         list(self._categories.values()), self.app.found, self._shared)
        back = {e["use"]: e for e in trial["run"]["fetchers"]}

        def kept(entry: dict) -> bool:
            again = back[entry["use"]]
            refs = again.get("secrets") or {}
            return (all(refs.get(k) == v for k, v in (entry.get("secrets") or {}).items())
                    and all(again.get(k) == v for k, v in entry.items() if k != "secrets" and v not in (None, {}, [])))

        return [k for k in entries if not kept(self._keyed_entry(k))]

    def action_tick_all(self) -> None:
        category = self._categories.get(self._place)
        if category is None:
            return
        have = {e.use for e in self._views[self._place].entries} if self._place in self._views else set()
        self.add([f["name"] for f in category["fetchers"] if f["name"] not in have and f["kind"] != "discovery"])

    def action_untick_all(self) -> None:
        view = self._views.get(self._place)
        if view is not None:
            self._untick([e.key for e in view.entries])

    def _toggle_all(self) -> None:
        self._show_all ^= {self._place}
        self._draw_page(keep="toggle_all")

    def _open_fetcher(self, key: str) -> None:
        self._fetcher = key
        self._draw_page(keep=TOP)

    def _toggle_advanced(self) -> None:
        self._advanced = not self._advanced
        self._draw_page(keep="advanced")

    def _follow(self) -> None:
        api.use_shared_targets(self._manifest, self._fetcher, self._place, self.app.root_path,
                               list(self._categories.values()), self._shared[self._place])
        self._changed(f"Uses {self._title(self._place)}'s values again.", keep="target:0")

    # -- values ---------------------------------------------------------------- #

    def _sync_env(self) -> None:
        """Give .env a line for each variable the manifest reads. A .env that can't be written stops nothing."""
        try:
            api.sync_env(self.app.root_path, self._manifest, self.app.found)
        except OSError as exc:
            self.notify(f"Couldn't write .env: {exc.strerror or exc}", severity="warning")

    def save_value(self, env: str, value: str, replace: bool = False) -> bool:
        """Save a credential and say where it went. Never shows the value."""
        try:
            out = api.save_secret(self.app.root_path, env, value, replace)
        except ValueSet:
            raise
        except (OSError, ValueError) as exc:
            self.notify(f"Not saved: {getattr(exc, 'strerror', None) or exc}", severity="error", timeout=12)
            return False
        if out["shell_wins"]:
            self.notify(f"Saved, but your shell sets {env} to something else, and runs use that one. "
                        f"Unset it to use the saved value.", severity="warning", timeout=12)
        return True

    def ask_credential(self, env: str, after: Optional[Callable[[], None]] = None) -> None:
        """Ask for one credential and save it. `after` runs once it is saved."""
        view = self._views.get(self._place)
        c = next((c for c in view.credentials if c.env == env), None) if view else None
        name, about = (c.name, c.description) if c else ("api_token", "Create it in Paramify under Settings.")
        held = env in api.value_sources(self.app.root_path, [env])
        spec = {"key": "value", "label": label(name), "kind": R.hides(name), "must": True, "help": about,
                "placeholder": "Type or paste a new one to replace it" if held else "Paste it here"}
        groups = {"value": [spec]}
        paramify = env in (READ_TOKEN_ENV, UPLOAD_TOKEN_ENV)
        if paramify:
            address = os.environ.get(BASE_URL_ENV) or DEFAULT_BASE_URL
            groups["optional"] = [{"key": "address", "label": "Paramify address", "value": address, "pattern": r"https://\S+",
                                   "pattern_help": "must start with https://",
                                   "help": "Change it only if you sign in to Paramify somewhere else."}]

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            value = result["value"]["value"]
            typed = api_address(result.get("optional", {}).get("address") or "")
            if typed and typed != address:
                # The old address was on screen, so this edit is meant: no question about replacing it.
                self.save_value(BASE_URL_ENV, typed, replace=True)
            try:
                saved = self.save_value(env, value)
            except ValueSet:
                self.app.push_screen(
                    ConfirmModal(f"Replace the {label(name)} saved in .env?"),
                    lambda ok: self._after_credential(ok and self.save_value(env, value, True), after))
                return
            self._after_credential(saved, after)

        self.app.push_screen(FormModal(f"{'Paramify' if paramify else self._title(self._place)} {label(name)}",
                                       groups, subtitle=f"Saved to .env as {env}, never in the manifest."), done)

    def _after_credential(self, saved: Optional[bool], after: Optional[Callable[[], None]]) -> None:
        if not saved:
            return
        self.rebuild()
        if after is not None:
            after()
        else:
            self._list.show(list(self._rows.values()), keep=self._first_need() if self._place != UPLOAD else None)

    def _ask_target(self, index: Optional[int]) -> None:
        """Add or change one target: the tool's shared one, or, on a fetcher's page, that fetcher's own."""
        view, ev = self._views[self._place], self._open_entry()
        if ev is not None:
            d = self._descriptors()[ev.use]
            fields, secrets = d["target_schema"], [s for s in d["secrets"] if s.get("per_target")]
            targets = list(self._keyed_entry(ev.key).get("targets") or [])
        else:
            fields, secrets, targets = view.fields, view.target_secrets, list(view.targets)
        # A fetcher that needs one more field starts from the values the tool has.
        start = targets[index] if index is not None else (
            view.targets[0] if ev is not None and view.targets and not targets else {})
        refs = start.get("secrets") or {}
        order = sorted(fields, key=lambda f: not (f["required"] and f.get("default") is None))
        specs = [R.single_field(f, start.get(f["name"])) | {"must": bool(f["required"]) and f.get("default") is None}
                 for f in order]
        needed, extra = [s for s in specs if s["must"]], [s for s in specs if not s["must"]]
        if not needed:
            needed, extra = extra, []
        held = {s["name"]: self._ref(refs.get(s["name"])) for s in secrets}
        sources = api.value_sources(self.app.root_path, [v for v in held.values() if v])
        # Asked here only for a new target with no credential to share; later ones are lines of their own.
        asks = [{"key": s["name"], "label": label(s["name"]), "kind": R.hides(s["name"]), "required": False,
                 "help": s.get("description") or "",
                 "placeholder": "Saved. Type a new one to change it" if held[s["name"]] in sources
                 else "Paste it here, or leave blank to use the one you have" if targets else "Paste it here"}
                for s in secrets]

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            switches = {f["name"]: bool(f.get("default")) for f in fields if f["type"] == "boolean"}
            # A switch always has a value; one left at its default isn't written.
            target: Dict[str, Any] = {k: v for k, v in {**result.get("values", {}), **result.get("optional", {})}.items()
                                      if k not in switches or v != switches[k]}
            taken = [c.env for c in view.credentials]
            wired, clashes = {}, {}
            for s in secrets:
                typed = (result.get("credentials") or {}).get(s["name"])
                env = held[s["name"]]
                if not typed and env is None and refs.get(s["name"]):
                    wired[s["name"]] = refs[s["name"]]  # written by hand, not as a variable: it stays
                    continue
                if typed and (env is None or self._others_read(env, start, ev)):
                    env = env_for_target(s["env"], target, taken)
                    while api.value_sources(self.app.root_path, [env]):  # left by another manifest: not ours to use
                        taken.append(env)
                        env = env_for_target(s["env"], target, taken)
                env = env or next((self._ref((t.get("secrets") or {}).get(s["name"])) for t in targets), None) or s["env"]
                wired[s["name"]] = f"${{env:{env}}}"
                if typed:
                    try:
                        self.save_value(env, typed)
                    except ValueSet:
                        clashes[env] = typed
            if wired:
                target["secrets"] = wired
            if index is None:
                targets.append(target)
            else:
                targets[index] = target
            self._write_targets(ev, targets)
            for env, typed in clashes.items():
                self.app.push_screen(ConfirmModal(f"Replace the value of {env} saved in .env?"),
                                     lambda ok, env=env, typed=typed: ok and self.save_value(env, typed, True))

        what = R.noun(fields)
        where = "Only for this fetcher." if ev is not None else f"For every {view.title} fetcher."
        self.app.push_screen(FormModal(f"{'Change this' if index is not None else f'Add {a_or_an(what)}'} {what}",
                                       {"values": needed, "credentials": asks, "optional": extra}, subtitle=where), done)

    @staticmethod
    def _ref(value: Any) -> Optional[str]:
        return env_var_name(value) if value else None

    def _others_read(self, env: str, start: dict, ev: Optional[EntryView]) -> bool:
        """Whether anything but what is being edited reads the variable, so a new value must not change it.
        A tool's shared target is copied into each of its entries: those copies are what is being edited."""
        tool = {e.key for e in self._views[self._place].entries}
        for key, entry in self._keyed():
            for holder in [entry, *(entry.get("targets") or [])]:
                edited = holder is start if ev is not None else (
                    key in tool and holder is not entry and all(start.get(k) == v for k, v in holder.items() if k != "secrets"))
                if not edited and any(self._ref(v) == env for v in (holder.get("secrets") or {}).values()):
                    return True
        return False

    def _write_targets(self, ev: Optional[EntryView], targets: List[dict]) -> None:
        if ev is not None:
            entry = self._keyed_entry(ev.key)
            if targets:
                entry["targets"] = targets
            else:
                entry.pop("targets", None)
        else:
            api.set_shared_targets(self._manifest, self._place, targets, self.app.root_path,
                                   list(self._categories.values()), self._shared[self._place])
            self._shared[self._place] = targets
        self._sync_env()
        self._changed()
        self._list.show(list(self._rows.values()), keep=self._first_need() if ev is None else None)

    def _ask_setting(self, name: str) -> None:
        """One config field: for the whole tool, or on a fetcher's page for that fetcher only."""
        m, category, ev = self._manifest, self._place, self._open_entry()
        if ev is not None:
            field = next(f for f in self._config_of(ev.key) if f["name"] == name)
            own = (self._keyed_entry(ev.key).get("config") or {}).get(name)
        else:
            field = next(f for f in self._views[category].settings if f["name"] == name)
            own = (((self._run().get("platforms") or {}).get(category) or {}).get("config") or {}).get(name)
        lists = field["type"] == patterns.TYPE
        tools = (((self._run().get("platforms") or {}).get(category) or {}).get("config") or {}).get(name)
        blank_means = tools if ev is not None and tools is not None else field.get("default")
        shown = blank_means if own is None and field["type"] == "boolean" else own
        spec = R.patterns_field(field, own, tools if ev is not None else None, self._title(category)) if lists \
            else R.single_field(field, shown)

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            value = (result.get("value") or {}).get(name)
            if field["type"] == "boolean" and value == bool(blank_means):
                value = None
            if lists:
                if value is not None:
                    items = patterns.parse(value)[0]
                    if ev is not None:
                        api.set_pattern_list(m, ev.use, name, items, category, entry_key=ev.key)
                    elif items:
                        api.set_platform_config(m, category, name, [i.as_manifest() for i in items])
                    else:
                        api.clear_platform_config(m, category, name)
            elif value is None and ev is not None:
                api.clear_fetcher_config(m, ev.use, name, ev.key)
            elif value is None:
                api.clear_platform_config(m, category, name)
            elif ev is not None:
                api.set_fetcher_config(m, ev.use, name, value, entry_key=ev.key)
            else:
                api.set_platform_config(m, category, name, value)
            self._changed()

        blank = f"Blank uses {self._title(category)}'s setting." if ev is not None else "Blank uses the default."
        self.app.push_screen(FormModal(label(name), {"value": [spec]}, subtitle="" if lists else blank), done)

    def _ask_variable(self, old: str) -> None:
        spec = {"key": "name", "label": "Environment variable", "kind": "text", "value": old, "must": True,
                "pattern": r"[A-Z_][A-Z0-9_]*", "pattern_help": "use capital letters, digits and _"}

        def done(result: Optional[dict]) -> None:
            new = ((result or {}).get("name") or {}).get("name")
            if new and new != old:
                api.rename_variable(self._manifest, self._place, old, new, self.app.root_path,
                                    list(self._categories.values()))
                self._sync_env()
                self._changed(f"{self._title(self._place)} now reads {new}.", keep=f"variable:{new}")

        self.app.push_screen(FormModal("Which variable to read", {"name": [spec]},
                                       subtitle=f"For every {self._title(self._place)} fetcher."), done)

    def _ask_output(self) -> None:
        spec = {"key": "dir", "label": "Evidence folder", "kind": "text", "must": True,
                "value": self._run().get("output_dir") or "./evidence", "help": "Each run gets its own folder in it."}
        self.app.push_screen(FormModal("Evidence folder", {"dir": [spec]}),
                             lambda r: self._commit_output_dir(r["dir"]["dir"]) if r else None)

    # -- actions ------------------------------------------------------------- #

    def action_remove(self) -> None:
        """Remove the target or fetcher the cursor is on; on a tool, stop using it."""
        if self._tools.has_focus:
            if self._place in self._new:
                self._new.remove(self._place)
                self.rebuild()
            elif (view := self._views.get(self._place)) is not None:
                self._remove_tool(view)
            return
        row = self._list.current or ""
        kind, _, rest = row.partition(":")
        if kind == "target" and rest.isdigit():
            ev = self._open_entry()
            targets = list((self._keyed_entry(ev.key).get("targets") or []) if ev else self._views[self._place].targets)
            gone = targets.pop(int(rest))

            def done(ok: Optional[bool]) -> None:
                if ok:
                    self._write_targets(ev, targets)

            who = "this fetcher" if ev else f"every {self._title(self._place)} fetcher"
            self.app.push_screen(ConfirmModal(f"Stop reading {R.target_text(gone) or 'this one'}, for {who}?"), done)
        elif row == "remove" and self._fetcher is not None:
            self._untick([self._fetcher])
        elif kind == "fetcher":
            self._untick([rest])

    def _remove_tool(self, view: ToolView) -> None:
        def done(ok: Optional[bool]) -> None:
            if ok:
                for e in reversed(view.entries):
                    api.remove_entry(self._manifest, e.use, entry_key=e.key)
                self._changed(f"Removed {view.title}. Its tokens are still in .env.")

        self.app.push_screen(ConfirmModal(f"Stop using {view.title} and its {plural(len(view.entries), 'fetcher')}?"), done)

    def action_add_tool(self, ask: bool = False) -> None:
        have = {*self._views, *self._new}

        def done(chosen: Optional[List[str]]) -> None:
            if chosen:
                self._new += [c for c in chosen if c not in have]
                self.open_tool(chosen[0])

        root, categories = self.app.root_path, list(self._categories.values())
        held = self._key_held()
        key = READ_TOKEN_ENV if READ_TOKEN_ENV in held else UPLOAD_TOKEN_ENV  # the one a read uses
        self.app.push_screen(
            AddToolModal([c for n, c in self._categories.items() if n not in have],
                         find=lambda: api.find_tools(root, categories=categories),
                         ask_key=lambda after: self.ask_credential(key, after),
                         has_key=bool(held), ask=ask), done)

    def _key_held(self) -> Dict[str, str]:
        """The Paramify tokens that have a value, and where."""
        return api.value_sources(self.app.root_path, [READ_TOKEN_ENV, UPLOAD_TOKEN_ENV])

    def _listed(self) -> List[str]:
        """Every fetcher there is to choose from."""
        return [f["name"] for c in self._categories.values() for f in c["fetchers"] if f["kind"] != "discovery"]

    def action_browse(self) -> None:
        self._browse()

    def action_about(self) -> None:
        """All the details of the fetcher the cursor is on, or whose page is open."""
        kind, _, rest = (self._list.current or "").partition(":")
        view = self._views.get(self._place)
        key = self._fetcher or (rest if kind == "fetcher" else None)
        if kind == "pick" and self._fetcher is None:
            self._browse(rest)
        elif view is not None:
            self._browse(next((e.use for e in view.entries if e.key == key), view.entries[0].use))
        elif self._place in self._categories:
            self._browse(next(f["name"] for f in self._categories[self._place]["fetchers"] if f["kind"] != "discovery"))
        else:
            self._browse()

    def _browse(self, start: Optional[str] = None) -> None:
        """Every fetcher with its details, on `start`. Ticking there is ticking here."""
        if self._manifest is None:
            self.notify("Pick a manifest first: press m.", severity="warning")
            return
        before, had = (self._place, self._fetcher), {*self._views, *self._new}

        def ticked() -> set:
            return {e.use for v in self.views for e in v.entries}

        def toggle(category: str, name: str) -> None:
            self._place, self._fetcher = category, None
            keys = [e.key for e in self._views[category].entries if e.use == name] if category in self._views else []
            self._untick(keys) if keys else self.add([name], category)

        def done(chosen: Optional[Found]) -> None:
            self._browsing = None
            # A tool ticked and unticked in there was only looked at.
            self._new = [c for c in self._new if c in had]
            if chosen is None:
                self._place, self._fetcher = before
                self.rebuild()
                return
            category, name = chosen
            if name not in ticked():
                self.add([name], category)
            self.open_tool(category, next((e.key for e in self._views[category].entries if e.use == name), name))

        self._browsing = BrowseModal(
            list(self._categories.values()), ticked, toggle,
            about=lambda c, f: about_text(f, self._title(c["name"]), api.fetcher_details(
                self.app.root_path, f["name"], self.app.found["fetchers"])),
            start=start)
        self.app.push_screen(self._browsing, done)

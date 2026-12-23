"""WorkspaceScreen — the fetcher workspace.

Hosts the shared chrome (AppHeader + HintFooter) and the Set up / Run /
Evidence / Validators / Paramify / Pipelines tabs. The App pushes this once a manifest is chosen
(from the welcome front door, or directly via --manifest). The active manifest can be
swapped in place with the quick-picker (`m`), which reloads the pages.
"""

from __future__ import annotations

from typing import Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Input, TabbedContent, TabPane, TextArea

from framework.tui.components.chrome import AppHeader, HintFooter
from framework.tui.modals import PickerModal
from framework.tui.screens.evidence import EvidencePage
from framework.tui.screens.paramify import ParamifyPage
from framework.tui.screens.pipelines import PipelinesPage
from framework.tui.screens.run import RunPage
from framework.tui.screens.setup.page import SetupPage
from framework.tui.screens.validators import ValidatorsPage

_MOVEMENT_KEYS = {"up", "down", "left", "right", "home", "end", "pageup", "pagedown", "tab", "shift+tab", "enter", "escape",
                  "space", "question_mark", "ctrl+q", "ctrl+c", "super+c", "j", "k"}


class WorkspaceScreen(Screen):
    TAB_IDS = ["tab-setup", "tab-run", "tab-evidence", "tab-validators", "tab-paramify", "tab-pipelines"]

    # A one-shot callable that overrides the default focus for the next pane
    # activation (used by the search shortcut to land on the filter box instead
    # of the pane default). Consumed by _focus_active_pane.
    _focus_override = None

    # Screen-level bindings shown on every tab's footer (after the page-specific
    # hints). Keep in sync with BINDINGS below.
    WORKSPACE_HINTS = [("ctrl+r", "run"), ("/", "search"), ("?", "more"), ("q", "quit")]
    # While a text field has focus it takes every printable key, so the keys
    # above do nothing and esc (back to them) is the one worth showing.
    FIELD_HINTS = [("esc", "leave field")]

    BINDINGS = [
        Binding("1", "go_tab(0)", "Set up"),
        Binding("2", "go_tab(1)", "Run"),
        Binding("3", "go_tab(2)", "Evidence"),
        Binding("4", "go_tab(3)", "Validators"),
        Binding("5", "go_tab(4)", "Paramify"),
        Binding("6", "go_tab(5)", "Pipelines"),
        Binding("slash", "focus_search", "Find a fetcher"),
        Binding("question_mark", "actions", "All actions", show=False),
        Binding("ctrl+r", "run", "Run"),
        Binding("escape", "unfocus", "Unfocus", show=False),
        Binding("m", "switch_manifest", "Open another manifest"),
        Binding("r", "refresh", "Refresh", show=False),
        Binding("q", "app.quit", "Quit"),  # app.* — a bare "quit" resolves in the screen namespace (no-op)
    ]

    def compose(self) -> ComposeResult:
        yield AppHeader()
        with TabbedContent(initial="tab-setup"):
            with TabPane("Set up", id="tab-setup"):
                yield SetupPage(id="setup-page")
            with TabPane("Run", id="tab-run"):
                yield RunPage(id="run-page")
            with TabPane("Evidence", id="tab-evidence"):
                yield EvidencePage(id="evidence-page")
            # "beta": a tag after the name, in the theme's warning color.
            with TabPane("Validators [$warning]beta[/]", id="tab-validators"):
                yield ValidatorsPage(id="validators-page")
            with TabPane("Paramify", id="tab-paramify"):
                yield ParamifyPage(id="paramify-page")
            with TabPane("Pipelines [$warning]beta[/]", id="tab-pipelines"):
                yield PipelinesPage(id="pipelines-page")
        yield HintFooter()

    def on_mount(self) -> None:
        self.reload()
        # Land focus inside the opening pane so its key bindings are live from
        # the first keystroke (not only after the user clicks into it).
        self.call_after_refresh(self._focus_active_pane)

    def reload(self) -> None:
        """Refresh the manifest-dependent pages + chrome (after load / switch)."""
        self.query_one(SetupPage).rebuild()
        try:
            self.query_one(EvidencePage).rebuild_runs()
        except Exception:
            pass
        for page in (ParamifyPage, PipelinesPage, ValidatorsPage):
            try:
                self.query_one(page).rebuild()
            except Exception:
                pass
        self.query_one(RunPage).reset_state()  # clear stale run state (no-op if running)
        self._update_chrome()

    # -- chrome / tabs ---------------------------------------------------- #

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        self._update_chrome()
        # Focus the pane's default on every activation — keyboard *and* mouse —
        # so page-level bindings (ctrl+r, etc.) fire however the tab was entered.
        self.call_after_refresh(self._focus_active_pane)

    def _update_chrome(self) -> None:
        tabs = self.query_one(TabbedContent)
        tab = (tabs.active or "").removeprefix("tab-")
        name = self.app.manifest_path.name if self.app.manifest_path else "?"
        self.query_one(AppHeader).set_crumb(f"{name}  ›  {tab}")
        typing = isinstance(self.focused, (Input, TextArea))
        hints = self._hints(tabs.active_pane)
        used = {key for key, _ in hints}  # a page's own / filters its list
        self.query_one(HintFooter).set_hints(
            hints + (self.FIELD_HINTS if typing else [h for h in self.WORKSPACE_HINTS if h[0] not in used]))

    def _hints(self, pane) -> list:
        """The keys that work where focus is: the HINTS of the nearest widget
        around the focused one that has them, then the page's own.

        A page can hold more than one list, so the page's first HINTS would
        advertise keys that do nothing in the other list.
        """
        if pane is None:
            return []
        page = next((c for c in pane.walk_children() if getattr(c, "HINTS", None)), None)
        focused = self.focused
        near = None
        if focused is not None and focused in pane.walk_children():
            near = next((w for w in focused.ancestors_with_self if getattr(w, "HINTS", None)), None)
        hints = list(near.HINTS) if near is not None else []
        if page is not None and page is not near:
            hints += list(page.HINTS)
        return hints

    def on_descendant_focus(self, event) -> None:
        self._update_chrome()

    def _go_to_tab(self, tab_id: str) -> None:
        tabs = self.query_one(TabbedContent)
        if tabs.active == tab_id:
            # Assigning the active tab it already has fires no TabActivated, so
            # nothing would restore focus after set_focus(None) below — pressing
            # the number of the tab you're on would silently kill every page
            # binding. Re-home focus directly instead.
            self.call_after_refresh(self._focus_active_pane)
            return
        self.set_focus(None)  # Textual reverts an active-change while focus is in the outgoing pane
        tabs.active = tab_id
        # Focus follows via on_tabbed_content_tab_activated (fires for programmatic
        # changes too), so this is the single place pane focus is decided.

    def _focus_active_pane(self) -> None:
        # A pending one-shot override (e.g. the search box) wins once, then clears.
        override, self._focus_override = self._focus_override, None
        if override is not None:
            override()
            return
        pane = self.query_one(TabbedContent).active_pane
        if pane is None:
            return
        for child in pane.walk_children():
            if hasattr(child, "focus_default"):
                try:
                    child.focus_default()
                except Exception:
                    pass  # a not-yet-ready pane will be refocused on the next activation
                return

    # -- actions ---------------------------------------------------------- #

    def action_go_tab(self, index: int) -> None:
        if 0 <= index < len(self.TAB_IDS):
            self._go_to_tab(self.TAB_IDS[index])

    def action_unfocus(self) -> None:
        # Escape returns to the pane default rather than clearing focus entirely,
        # so global + page bindings both stay live (and a captured Input releases).
        self._focus_active_pane()

    def action_refresh(self) -> None:
        self.app.refresh_catalog()
        self.query_one(SetupPage).rebuild()

    def action_focus_search(self) -> None:
        self._go_to_tab("tab-setup")
        self.query_one(SetupPage).search()

    def on_run_page_leave(self, event: RunPage.Leave) -> None:
        def land() -> None:
            self._focus_active_pane()  # the page's own focus first: `then` may open a window over it
            if event.then is not None:
                event.then()

        self._focus_override = land
        self._go_to_tab(event.tab)

    def on_paramify_page_uploaded(self, event: ParamifyPage.Uploaded) -> None:
        self.query_one(RunPage).uploaded(event.run_dir)

    def action_run(self) -> None:
        """Run from any tab: show the Run tab, then start."""
        self._go_to_tab("tab-run")
        self.query_one(RunPage).action_run_manifest()

    @staticmethod
    def _is_movement(b: Binding) -> bool:
        """Keys a list or field needs, and that nobody looks for in a menu."""
        return b.system or b.key in _MOVEMENT_KEYS or b.action.startswith(("cursor", "scroll", "page_", "go_tab"))

    def action_actions(self) -> None:
        """Every action that works where the cursor is, searchable: the letter keys need not be known."""
        found = {}
        for key, active in self.active_bindings.items():
            b = active.binding
            if active.enabled and b.description and not self._is_movement(b):
                found.setdefault(b.description, (key, active))
        names = {"slash": "/", "plus": "+", "minus": "-", "question_mark": "?"}
        options = [(text, f"{names.get(key, key):<10} {text}") for text, (key, _) in found.items()]

        def done(chosen: Optional[str]) -> None:
            if chosen is not None:
                active = found[chosen][1]
                self.run_worker(self.app.run_action(active.binding.action, active.node))

        self.app.push_screen(PickerModal("What do you want to do?", options), done)

    def action_switch_manifest(self) -> None:
        self.app.open_manifest_picker()

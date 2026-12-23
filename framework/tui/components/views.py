"""Views: a strip of names over a ContentSwitcher, for a tab that holds more than one page. `[` and `]` go through
them, a click picks one."""

from __future__ import annotations

from typing import Dict

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import ContentSwitcher, Tab, Tabs

VIEW_BINDINGS = [
    Binding("left_square_bracket", "view(-1)", "Previous view", show=False),
    Binding("right_square_bracket", "view(1)", "Next view", show=False),
]


class Views:
    """Mixin. The page sets VIEWS ({id of the view: its name}), yields compose_strip() and a ContentSwitcher
    with id `switcher_id`, and says in `view_shown` what to do with the one that is shown."""

    VIEWS: Dict[str, str] = {}
    VIEW_HINT = ("[ ]", "view")

    @property
    def switcher_id(self) -> str:
        return f"{self.id}-views"

    @property
    def view(self) -> str:
        return self.query_one(f"#{self.switcher_id}", ContentSwitcher).current or next(iter(self.VIEWS))

    def compose_strip(self) -> ComposeResult:
        strip = Tabs(*(Tab(name, id=f"view-{key}") for key, name in self.VIEWS.items()), classes="views-strip")
        strip.can_focus = False
        yield strip

    def show_view(self, target: str, focus: bool = True) -> None:
        """Show a view. `focus` is for a key or a click on this page, so it never pulls focus off another tab."""
        self.query_one(f"#{self.switcher_id}", ContentSwitcher).current = target
        self.query_one(".views-strip", Tabs).active = f"view-{target}"
        self.view_shown(focus)

    def view_shown(self, focus: bool) -> None:
        raise NotImplementedError

    def action_view(self, step: int) -> None:
        names = list(self.VIEWS)
        self.show_view(names[(names.index(self.view) + step) % len(names)])

    def on_tabs_tab_activated(self, event: Tabs.TabActivated) -> None:
        if not event.tabs.has_class("views-strip") or event.tab is None:
            return
        event.stop()  # the workspace's own tab bar must not see this
        target = (event.tab.id or "").removeprefix("view-")
        if target != self.view:
            self.show_view(target)

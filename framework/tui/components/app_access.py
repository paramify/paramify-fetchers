"""Tells the type checker which app the screens and pages run in.

Textual types `self.app` as a plain App, which has none of the shared state in
FetcherApp (`root_path`, `manifest`, ...). With no type, a misspelled attribute
or a None that nobody handled is found only when a user opens that page.

Put this first in the bases of a screen or page that reads `self.app`:

    class RunPage(UsesFetcherApp, Vertical):

It does nothing at run time.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from textual.widget import Widget

    from framework.tui.app import FetcherApp

    _Base = Widget
else:
    _Base = object


class UsesFetcherApp(_Base):
    if TYPE_CHECKING:

        @property
        def app(self) -> FetcherApp:  # type: ignore[override]  # narrower than textual's App, on purpose
            ...
